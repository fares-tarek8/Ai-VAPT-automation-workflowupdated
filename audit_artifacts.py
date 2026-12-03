#!/usr/bin/env python3
"""Audit saved run artifacts for unintended state changes and secret leakage.

    python audit_artifacts.py [runs_dir] [--redact]

Reports, per run:
  * every non-GET request a probe sent (method, path, submit-like fields)
  * secret-looking material in traces / evidence / reports: provider API keys,
    JWTs, bearer tokens, session-cookie values, password fields, password hashes,
    /etc/passwd entries beyond the root line used as proof
--redact rewrites evidence/trace/report text through web_session.redact_text (in place).
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from web_session import STATE_CHANGING_SUBMIT, redact_text  # noqa: E402

PATTERNS = {
    "provider_api_key": re.compile(r"nvapi-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{20,}"),
    "jwt": re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    "bearer_token": re.compile(r"Bearer\s+(?!\[REDACTED)[A-Za-z0-9._-]{12,}"),
    "session_cookie_value": re.compile(r"(PHPSESSID|token|session|sid)=(?!\[REDACTED)[A-Za-z0-9%._-]{12,}", re.I),
    "password_field": re.compile(r'"?password"?\s*[:=]\s*"?(?!\[REDACTED|")[^"\s&,}]{3,}', re.I),
    "password_hash": re.compile(r"\b[a-f0-9]{32}\b|\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}"),
    "passwd_entries_beyond_root": re.compile(r"^(?!root:)[a-z_][a-z0-9_-]*:x:\d+:\d+:", re.M),
}


def _env_secrets():
    vals = []
    env_file = Path(__file__).with_name(".env")
    if env_file.exists():
        for line in env_file.read_text().splitlines():
            if "=" in line and line.split("=", 1)[0].strip() in ("NVIDIA_API_KEY", "TEAM_API_KEY", "VAPT_AUTH_PASSWORD"):
                v = line.split("=", 1)[1].strip().strip('"\'')
                if len(v) >= 12:  # short lab passwords are covered by password_field
                    vals.append(v)
    return vals


def _walk(value):
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [_walk(v) for v in value]
    if isinstance(value, dict):
        return {k: _walk(v) for k, v in value.items()}
    return value


def _redact_file_text(path, text):
    """Redact string values structurally so JSON stays valid."""
    if path.suffix == ".json":
        return json.dumps(_walk(json.loads(text)), indent=2, ensure_ascii=False)
    if path.suffix == ".jsonl":
        return "".join(json.dumps(_walk(json.loads(l)), ensure_ascii=False) + "\n"
                       for l in text.splitlines() if l.strip())
    return redact_text(text)


def audit(runs_dir="runs", redact=False):
    secrets = _env_secrets()
    report = {}
    for run in sorted(Path(runs_dir).iterdir()):
        if not run.is_dir():
            continue
        r = {"non_get_requests": [], "secret_hits": {}}
        for ev in sorted((run / "evidence").glob("*.json")) if (run / "evidence").exists() else []:
            data = json.loads(ev.read_text())
            for a in data.get("attempts", []):
                m = a["request"]["method"]
                if m not in ("GET", "GET (browser)"):
                    body = a["request"].get("body", "")
                    r["non_get_requests"].append({
                        "file": ev.name, "method": m, "path": data["path"],
                        "write_like_fields": bool(STATE_CHANGING_SUBMIT.search(
                            " ".join(v for v in re.findall(r"=([^&]*)", body) if "vx" not in v))),
                    })
        for ex in sorted(run.glob("pocs/*/execution.json")):
            data = json.loads(ex.read_text())
            for rname, rr in (data.get("runs") or {}).items():
                for q in ((rr.get("result") or {}).get("requests") or []):
                    if q.get("method") != "GET":
                        r["non_get_requests"].append({
                            "file": f"{ex.parent.name}/{rname}", "method": q["method"] + " (PoC)",
                            "path": q["url"].split("?")[0].split("/", 3)[-1],
                            "write_like_fields": bool(STATE_CHANGING_SUBMIT.search(
                                " ".join(v for v in re.findall(r"=([^&]*)", q.get("body", "")) if "vx" not in v))),
                        })
        files = [p for p in run.rglob("*") if p.is_file() and p.suffix in (".json", ".jsonl", ".html", ".py")]
        for f in files:
            text = f.read_text(errors="replace")
            for name, rx in PATTERNS.items():
                n = len(rx.findall(text))
                if n:
                    r["secret_hits"].setdefault(name, 0)
                    r["secret_hits"][name] += n
            for s in secrets:
                if s in text:
                    r["secret_hits"]["env_secret_verbatim"] = r["secret_hits"].get("env_secret_verbatim", 0) + 1
            if redact and f.name != "audit.log.jsonl" and f.suffix != ".py":
                new = _redact_file_text(f, text)
                if new != text:
                    f.write_text(new)
        summary = {}
        for x in r["non_get_requests"]:
            k = f"{x['method']} {x['path']}" + (" WRITE-LIKE" if x["write_like_fields"] else "")
            summary[k] = summary.get(k, 0) + 1
        r["non_get_summary"] = summary
        del r["non_get_requests"]
        report[run.name] = r
    return report


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    print(json.dumps(audit(args[0] if args else "runs", "--redact" in sys.argv), indent=1))
