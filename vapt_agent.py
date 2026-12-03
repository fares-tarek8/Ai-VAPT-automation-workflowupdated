#!/usr/bin/env python3
"""Command-line launcher for an LLM-driven assessment of ONE authorized target.

    python vapt_agent.py --target http://127.0.0.1:42001/ \
        --engagement lab/engagement-dvwa.json --auth-config lab/dvwa-auth.local.json

Each run gets its own folder under runs/<run-id>/ containing:
    trace.jsonl      every model decision and every tool result sent back to the model
    audit.log.jsonl  hash-chained authorization log written by the MCP server
    evidence/        raw request/response evidence for every active probe (cookies redacted)
    run.json         full machine-readable result
    report.html/.json human-readable report
    autonomy.json    automated analysis of the trace (did the model drive the run?)

The planner is always the language model. If the model endpoint is unreachable or
the key is missing, the run fails; there is no scripted fallback.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROVIDERS = {
    "nvidia": {"base_url": "https://integrate.api.nvidia.com/v1", "key_env": "NVIDIA_API_KEY",
               "default_model": "nvidia/nemotron-3.5-super-vl-120b-a12b"},
    "openai-compatible": {"base_url": None, "key_env": "VAPT_LLM_API_KEY", "default_model": None},
}


def _load_env_file(path: Path):
    """Read KEY=VALUE pairs into os.environ without echoing anything."""
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip().strip('"').strip("'")
        os.environ.setdefault(key, value)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", required=True, help="URL, hostname or IP of an AUTHORIZED target")
    ap.add_argument("--engagement", help="engagement/authorization JSON (sets ENGAGEMENT_FILE)")
    ap.add_argument("--auth-config", help="operator login config JSON (sets VAPT_AUTH_CONFIG)")
    ap.add_argument("--active", default=None,
                    help="comma list tool:technique to allow (VULN_ACTIVE_ALLOWLIST); 'all-safe' = every built-in probe")
    ap.add_argument("--mode", choices=["ctf", "assessment"], default=None)
    ap.add_argument("--provider", choices=sorted(PROVIDERS), default=None)
    ap.add_argument("--model", default=None)
    ap.add_argument("--max-steps", type=int, default=30)
    ap.add_argument("--max-calls-per-step", type=int, default=4)
    ap.add_argument("--max-tool-calls", type=int, default=None, help="server-side tool call budget")
    ap.add_argument("--max-total-tokens", type=int, default=1_200_000)
    ap.add_argument("--runs-dir", default=str(HERE / "runs"))
    ap.add_argument("--env-file", default=str(HERE / ".env"))
    args = ap.parse_args(argv)

    _load_env_file(Path(args.env_file))
    os.chdir(HERE)
    sys.path.insert(0, str(HERE))

    from openai import OpenAI
    from active_checks import PROBES
    from agent_host import run_agent, parse_target_input
    from scope_manager import validate_target, ScopeError
    from engagement import load_engagement
    from reporting import write_agent_reports
    from trace_analysis import analyze_trace
    from web_session import describe_auth_config

    # ---- scope / authorization preflight ------------------------------------
    if args.engagement:
        os.environ["ENGAGEMENT_FILE"] = str(Path(args.engagement).resolve())
    if args.auth_config:
        os.environ["VAPT_AUTH_CONFIG"] = str(Path(args.auth_config).resolve())
    mode = args.mode or os.environ.get("VAPT_MODE", "assessment")
    if args.active == "all-safe":
        os.environ["VULN_ACTIVE_ALLOWLIST"] = ",".join(
            f"{tool}:{t}" for tool, (_, techs) in PROBES.items() for t in techs)
    elif args.active is not None:
        os.environ["VULN_ACTIVE_ALLOWLIST"] = args.active
    if args.max_tool_calls:
        os.environ["MAX_TOOL_CALLS"] = str(args.max_tool_calls)

    _parsed = parse_target_input(args.target)
    host, port = _parsed["host"], _parsed.get("port")
    try:
        validate_target(host, mode, "discover")
        engagement = load_engagement(mode)
        if os.environ.get("VULN_ACTIVE_ALLOWLIST"):
            # Active testing: an explicit, complete authorization record is mandatory.
            from engagement import validate_active_engagement
            if not os.environ.get("ENGAGEMENT_FILE"):
                raise ScopeError("active testing requires --engagement (explicit authorization record)")
            validate_active_engagement(engagement)
            os.environ["VAPT_RATE_LIMIT_RPS"] = str(engagement["rate_limit_rps"])
            permitted = set(engagement["allowed_techniques"])
            requested = [x for x in os.environ["VULN_ACTIVE_ALLOWLIST"].split(",") if x]
            os.environ["VULN_ACTIVE_ALLOWLIST"] = ",".join(
                x for x in requested if x in permitted or x.split(":")[0] + ":*" in permitted)
            from web_session import load_auth_config, SessionError
            try:
                cfg = load_auth_config()
            except SessionError as exc:
                raise ScopeError(f"auth config: {exc}") from None
            for acct in (cfg or {}).get("accounts_declared", []):
                if acct not in engagement["auth_scope"]:
                    raise ScopeError(f"account '{acct}' is not in the engagement's auth_scope")
    except ScopeError as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    print(f"[scope] {host} is in TARGET_ALLOWLIST; engagement {engagement['id']} ({mode})")

    # ---- model provider -------------------------------------------------------
    provider = args.provider or os.environ.get("VAPT_LLM_PROVIDER", "nvidia")
    spec = PROVIDERS[provider]
    base_url = os.environ.get("VAPT_LLM_BASE_URL") or spec["base_url"]
    model = args.model or os.environ.get("VAPT_LLM_MODEL") or spec["default_model"]
    key = os.environ.get(spec["key_env"], "")
    if not key or not base_url or not model:
        print(f"ERROR: provider '{provider}' needs {spec['key_env']}, a base URL and a model. "
              "No scripted fallback exists.", file=sys.stderr)
        return 3
    client = OpenAI(base_url=base_url, api_key=key, timeout=180.0, max_retries=0)

    # ---- run folder -------------------------------------------------------------
    # Unique per run (concurrent runs against the same host must never share a folder).
    import secrets as _secrets
    port_tag = f"_{port}" if port else ""
    run_id = (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + host.replace(":", "_")
              + port_tag + "-" + _secrets.token_hex(3))
    run_dir = Path(args.runs_dir) / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    (run_dir / "evidence").mkdir()
    os.environ["AUDIT_LOG"] = str(run_dir / "audit.log.jsonl")
    os.environ["EVIDENCE_DIR"] = str(run_dir / "evidence")
    try:
        import playwright  # noqa: F401
        browser = True
    except ImportError:
        browser = False
    allow = sorted(x for x in os.environ.get("VULN_ACTIVE_ALLOWLIST", "").split(",") if x)
    capabilities = {
        "authentication": describe_auth_config(),
        "active_probe_techniques_allowed": allow,
        "headless_browser_available": browser,
        "burp_proxy_url_configured": bool(os.environ.get("BURP_PROXY_URL")),
        "metasploit_configured": bool(os.environ.get("METASPLOIT_MCP_URL")),
    }
    print(f"[run] {run_id}\n[llm] provider={provider} model={model} planner=llm")
    print(f"[caps] auth={capabilities['authentication'].get('configured')} active={len(allow)} techniques")

    started = datetime.now(timezone.utc).isoformat()
    result = asyncio.run(run_agent(
        client, model, args.target, mode=mode, max_steps=args.max_steps,
        max_calls_per_step=args.max_calls_per_step, trace_path=run_dir / "trace.jsonl",
        provider=provider, base_url=base_url, max_total_tokens=args.max_total_tokens,
        capabilities=capabilities))
    result.update({"run_id": run_id, "started": started,
                   "finished": datetime.now(timezone.utc).isoformat(),
                   "engagement_id": engagement["id"], "capabilities": capabilities})
    autonomy = analyze_trace(run_dir / "trace.jsonl")
    result["autonomy"] = autonomy
    from web_session import scrub_credentials
    (run_dir / "run.json").write_text(scrub_credentials(json.dumps(result, indent=2, default=str)))
    (run_dir / "autonomy.json").write_text(scrub_credentials(json.dumps(autonomy, indent=2)))
    paths = write_agent_reports(result, run_dir)

    verified = [f for f in result["findings"] if f.get("verification") == "verified"]
    print(f"[done] stop={result['stop_reason']} steps={result['steps_used']} "
          f"tool_calls={len(result['tool_calls'])} tokens={result['usage']['total_tokens']}")
    print(f"[findings] total={len(result['findings'])} verified={len(verified)} probes={len(result['probes'])}")
    for f in verified:
        print(f"   VERIFIED {f['severity']}: {f['title']}")
    print(f"[autonomy] {json.dumps(autonomy['checks'])}")
    print(f"[out] {run_dir}\n      {paths['html']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
