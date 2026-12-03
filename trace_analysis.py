"""Analyze an execution trace (trace.jsonl) for evidence of autonomous operation.

The checks are computed only from what was recorded during the run; they never
assume success. Usage:  python trace_analysis.py runs/<run-id>/trace.jsonl
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

try:  # every registered verification probe (keeps the analysis in sync with the server)
    from active_checks import PROBES as _PROBES
    PROBE_TOOLS = set(_PROBES)
except Exception:  # standalone use without the project on sys.path
    PROBE_TOOLS = {"sqli_active_probe", "xss_active_inject", "cmdi_active_probe", "lfi_active_probe",
                   "open_redirect_probe", "idor_active_probe", "cors_misconfig_probe",
                   "ssrf_active_probe", "graphql_probe", "data_exposure_probe"}


def _load(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


def _verdict(result_text):
    """The strongest verdict in a result (two-direction IDOR results carry two)."""
    found = re.findall(r'"verdict"\s*:\s*"([a-z_]+)"', result_text or "")
    for v in ("verified", "detected_unverified", "inconclusive", "not_vulnerable", "false_positive"):
        if v in found:
            return v
    return found[0] if found else None


def analyze_trace(path):
    events = _load(path)
    start = next((e for e in events if e["type"] == "run_start"), {})
    responses = [e for e in events if e["type"] == "llm_response"]
    results = [e for e in events if e["type"] == "tool_result"]
    requests = [e for e in events if e["type"] == "llm_request"]
    llm_errors = [e for e in events if e["type"] == "llm_error"]

    requested_ids = {}
    for r in responses:
        for c in r.get("tool_calls") or []:
            requested_ids[c["id"]] = (r["seq"], c["name"])
    executed_not_requested = [t["call_id"] for t in results if t["call_id"] not in requested_ids]

    # Every tool result must be followed by another model request (= fed back), unless
    # the run stopped on a budget right after it.
    last_req_seq = max((r["seq"] for r in requests), default=0)
    fed_back = [t for t in results if t["seq"] < last_req_seq]

    # Decisions that use information first seen in an earlier tool result.
    baseline_text = json.dumps(start.get("user_message", "")) + (start.get("system_prompt") or "")
    seen_text = ""
    derived = []
    by_seq = sorted(results + responses, key=lambda e: e["seq"])
    for e in by_seq:
        if e["type"] == "tool_result":
            seen_text += "\n" + (e.get("result_text") or "")
            continue
        for c in e.get("tool_calls") or []:
            try:
                args = json.loads(c.get("arguments") or "{}")
            except json.JSONDecodeError:
                continue
            for s in _strings(args):
                s = s.strip()
                if len(s) < 3 or s in baseline_text:
                    continue
                if s in seen_text:
                    derived.append({"step": e["step"], "tool": c["name"], "value": s[:120]})
                    break

    # Recovery: an error / inconclusive / disproven hypothesis followed by a different call.
    recoveries = []
    for i, t in enumerate(results):
        verdict = _verdict(t.get("result_text"))
        crawl_failed = re.search(r'"crawl_status"\s*:\s*"failed"', t.get("result_text") or "")
        failed = t["is_error"] or verdict in ("inconclusive",) or bool(crawl_failed)
        disproven = verdict in ("not_vulnerable", "false_positive")
        if not (failed or disproven):
            continue
        nxt = next((u for u in results[i + 1:] if u["step"] > t["step"]), None)
        if not nxt:
            continue
        recoveries.append({
            "step": t["step"], "tool": t["tool"],
            "problem": ("error: " + (t.get("result_text") or "")[:160]) if t["is_error"]
            else ("error: crawl failed: " + (t.get("result_text") or "")[:160]) if crawl_failed
            else f"verdict={verdict}",
            "next_step": nxt["step"], "next_tool": nxt["tool"], "next_args": nxt["args"],
            "next_outcome": "error" if nxt["is_error"] else (_verdict(nxt.get("result_text")) or "ok"),
        })
    error_recoveries = [r for r in recoveries if r["problem"].startswith("error") or "inconclusive" in r["problem"]]

    verified = []
    for t in results:
        if t["tool"] in PROBE_TOOLS and _verdict(t.get("result_text")) == "verified":
            verified.append({"step": t["step"], "tool": t["tool"],
                             "path": t["args"].get("path"), "parameter": t["args"].get("parameter"),
                             "technique": t["args"].get("technique")})

    tools_used = sorted({t["tool"] for t in results})
    checks = {
        "planner_is_llm": start.get("planner") == "llm",
        "model_selected_all_tools": bool(results) and not executed_not_requested,
        "results_fed_back_to_model": bool(fed_back),
        "decisions_used_prior_results": len(derived) > 0,
        "recovered_from_error_or_inconclusive": len(error_recoveries) > 0,
        "adapted_after_disproven_hypothesis": any(not (r in error_recoveries) for r in recoveries),
        "verified_findings": len(verified) > 0,
    }
    return {
        "trace": str(path),
        "provider": start.get("provider"), "base_url": start.get("base_url"),
        "model_requested": start.get("model_requested"),
        "models_reported_by_api": sorted({r.get("model_reported") for r in responses if r.get("model_reported")}),
        "planner": start.get("planner"),
        "llm_turns": len(responses), "llm_errors": len(llm_errors),
        "tool_calls_requested_by_model": sum(len(r.get("tool_calls") or []) for r in responses),
        "tool_results": len(results), "tools_used": tools_used,
        "tool_results_fed_back": len(fed_back),
        "executed_without_model_request": executed_not_requested,
        "derived_decisions": derived[:40],
        "recoveries": recoveries[:40],
        "verified": verified,
        "checks": checks,
    }


def timeline(path):
    """Human-readable decision timeline."""
    lines = []
    for e in _load(path):
        if e["type"] == "run_start":
            lines.append(f"RUN planner={e['planner']} provider={e['provider']} model={e['model_requested']}")
        elif e["type"] == "llm_response":
            calls = ", ".join(f"{c['name']}({c['arguments'][:140]})" for c in e.get("tool_calls") or [])
            lines.append(f"[step {e['step']}] MODEL ({e.get('model_reported')}) -> {calls or 'FINAL: ' + (e.get('content') or '')[:300]}")
        elif e["type"] == "tool_result":
            v = _verdict(e.get("result_text"))
            status = "ERROR" if e["is_error"] else (f"verdict={v}" if v else "ok")
            lines.append(f"    <- {e['tool']} {status}: {(e.get('result_text') or '')[:200]}")
        elif e["type"] in ("llm_error", "nudge", "coverage_reminder", "run_end"):
            lines.append(f"    !! {e['type']}: " + json.dumps({k: v for k, v in e.items() if k not in ('seq', 'ts', 'type')})[:300])
    return "\n".join(lines)


if __name__ == "__main__":
    p = sys.argv[1]
    print(timeline(p))
    print(json.dumps(analyze_trace(p)["checks"], indent=2))
