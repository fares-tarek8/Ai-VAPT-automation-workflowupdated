"""Proof-of-concept generation and re-execution for VERIFIED findings.

Flow (per verified probe result):
  1. the probe attaches a declarative `proof` (exact requests + assertions it satisfied)
  2. build_poc() writes poc.json (the write-up) and poc.py (standalone, stdlib-only script;
     browser proof uses Playwright when installed)
  3. execute_poc() RUNS that generated script against the same authorized target in a
     subprocess, first without credentials (is authentication required?), then with the
     current session passed through environment variables (never written to disk)
  4. the PoC is "reproduced" only if every assertion passed in that execution; otherwise
     it is marked "not_reproduced" / "error". Nothing is inferred or copied from the
     original verification.
Secrets: cookies / bearer tokens are passed to the script only via POC_COOKIE /
POC_BEARER env vars at run time; saved outputs go through redact_text.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from web_session import redact_text

META = {  # (tool, technique) -> (title, category, cwe, expected behaviour)
    ("sqli_active_probe", "error_based"): (
        "SQL injection (error-based)", "Injection", "CWE-89",
        "An unbalanced quote in the parameter breaks the SQL statement (database error or "
        "HTTP 5xx), while balanced-quote controls return normally."),
    ("sqli_active_probe", "boolean_based"): (
        "SQL injection (boolean-based blind)", "Injection", "CWE-89",
        "A TRUE SQL predicate returns the same page as the reference request; a FALSE "
        "predicate changes the response."),
    ("sqli_active_probe", "time_based"): (
        "SQL injection (time-based blind)", "Injection", "CWE-89",
        "SLEEP(n) injected into the query delays the response by about n seconds; SLEEP(0) does not."),
    ("sqli_active_probe", "auth_bypass"): (
        "SQL injection in login (authentication bypass)", "Injection / Broken Authentication", "CWE-89",
        "An OR-tautology in the username/email changes the failed-login response (login accepted) "
        "without a valid password; an OR-contradiction still fails."),
    ("xss_active_inject", "reflected"): (
        "Reflected cross-site scripting", "Cross-Site Scripting", "CWE-79",
        "The injected <img onerror> element is returned unencoded and its handler runs in a browser "
        "(sets a harmless page marker)."),
    ("xss_active_inject", "dom"): (
        "DOM-based cross-site scripting", "Cross-Site Scripting", "CWE-79",
        "Client-side JavaScript writes the URL value into the DOM; the injected handler runs in a "
        "browser and sets a harmless page marker."),
    ("cmdi_active_probe", "output_based"): (
        "OS command injection", "Injection", "CWE-78",
        "The shell evaluates injected arithmetic; its result appears in the response."),
    ("cmdi_active_probe", "time_based"): (
        "OS command injection (time-based blind)", "Injection", "CWE-78",
        "An injected `sleep 5` delays the response by ~5 s; `sleep 0` does not."),
    ("lfi_active_probe", "path_traversal"): (
        "Local file inclusion / path traversal", "Broken Access Control", "CWE-22",
        "The response contains the contents of /etc/passwd (root line); a non-existent file does not."),
    ("idor_active_probe", "cross_account"): (
        "Broken object-level authorization (IDOR)", "Broken Access Control", "CWE-639",
        "A second authorized account receives the owner's data (owner-identifying marker present) "
        "while an anonymous request does not."),
    ("cors_misconfig_probe", "origin_reflection"): (
        "CORS misconfiguration (arbitrary origin reflected)", "Security Misconfiguration", "CWE-942",
        "Access-Control-Allow-Origin echoes an attacker-chosen Origin (with credentials when "
        "Access-Control-Allow-Credentials is true), letting other sites read responses."),
    ("ssrf_active_probe", "canary_callback"): (
        "Server-side request forgery", "SSRF", "CWE-918",
        "The server fetches an attacker-supplied URL: the PoC's own canary listener receives the request."),
    ("graphql_probe", "introspection"): (
        "GraphQL introspection enabled", "Security Misconfiguration", "CWE-200",
        "An introspection query returns the full API schema (types, queries, mutations)."),
    ("data_exposure_probe", "sensitive_fields"): (
        "Excessive data exposure (sensitive fields in API response)", "Sensitive Data Exposure", "CWE-213",
        "The API response contains populated sensitive fields (passwords, secrets, keys); values are redacted in saved output."),
    ("open_redirect_probe", "external_location"): (
        "Open redirect", "Unvalidated Redirects", "CWE-601",
        "The Location header redirects to an attacker-chosen external host (*.invalid canary)."),
}

# Patterns are copied into the generated script so it is standalone.
from active_checks import SQL_ERRORS, PASSWD_RE, WININI_RE, B64_ROOT  # noqa: E402
from extra_checks import SENSITIVE_FIELD_RE  # noqa: E402

PATTERNS = {
    "SQL_ERRORS": SQL_ERRORS.pattern,
    "FILE_SIGNATURE": f"(?:{PASSWD_RE.pattern})|(?:{WININI_RE.pattern})|{B64_ROOT}",
    "SENSITIVE_FIELD": SENSITIVE_FIELD_RE.pattern,
}

SCRIPT = r'''#!/usr/bin/env python3
"""__DOC__"""
import argparse, html, json, os, re, ssl, sys, time
import urllib.error, urllib.parse, urllib.request
from difflib import SequenceMatcher
from html.parser import HTMLParser

SPEC = json.loads(__SPEC__)
PATTERNS = {k: re.compile(v, re.I) for k, v in json.loads(__PATTERNS__).items()}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # never follow redirects: the Location is evidence
        return None


def _opener():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # lab targets often use self-signed certificates
    return urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ctx),
                                       urllib.request.ProxyHandler({}))


def send(base, value, req=None):
    time.sleep(float(os.environ.get("POC_MIN_INTERVAL", "0") or 0))  # engagement rate limit
    req = req or {}
    fields = dict(SPEC["params"])
    headers = {"User-Agent": "ai-vapt-poc/1.0", **(req.get("headers") or {})}
    if SPEC.get("request_mode") == "session":
        # access-control PoC: same request, different accounts. value = owner|other|anonymous
        sfx = "_" + value.upper()
        if value != "anonymous" and os.environ.get("POC_COOKIE" + sfx):
            headers["Cookie"] = os.environ["POC_COOKIE" + sfx]
        if value != "anonymous" and os.environ.get("POC_BEARER" + sfx):
            headers["Authorization"] = "Bearer " + os.environ["POC_BEARER" + sfx]
    else:
        if req.get("inject", True):
            fields[SPEC["parameter"]] = value
        if os.environ.get("POC_COOKIE"):
            headers["Cookie"] = os.environ["POC_COOKIE"]
        if os.environ.get("POC_BEARER"):
            headers["Authorization"] = "Bearer " + os.environ["POC_BEARER"]
    path = SPEC["server_path"]
    for k in re.findall(r"\{([A-Za-z0-9_.-]+)\}", path):  # REST path parameters
        v = fields.pop(k, None)
        if v in (None, ""):
            v = (SPEC.get("path_defaults") or {}).get(k, "1")
        path = path.replace("{" + k + "}", urllib.parse.quote(str(v), safe=""))
    url, data = base + path, None
    if SPEC["method"] == "GET":
        if fields:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(fields)
    elif SPEC["body_format"] == "json":
        data = json.dumps(fields).encode()
        headers["Content-Type"] = "application/json"
    else:
        data = urllib.parse.urlencode(fields).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=data, headers=headers, method=SPEC["method"])
    t0 = time.monotonic()
    try:
        resp = _opener().open(req, timeout=40)
        status, hdrs, body = resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as e:
        status, hdrs, body = e.code, e.headers, e.read()
    return {"url": url, "method": SPEC["method"], "request_body": (data or b"").decode("utf-8", "replace"),
            "status": status, "location": hdrs.get("Location", "") if hdrs else "",
            "resp_headers": {k.lower(): v for k, v in (hdrs.items() if hdrs else [])},
            "elapsed_s": round(time.monotonic() - t0, 3),
            "body": body[:512 * 1024].decode("utf-8", "replace"), "length": len(body)}


def normalize(body, payload, repl):
    text = body
    if repl is not None:
        for v in {payload, html.escape(payload), html.escape(payload, quote=False),
                  urllib.parse.urlencode({"x": payload})[2:]}:
            text = text.replace(v, repl)
    return re.sub(r"(value|content|nonce)=(['\"])[A-Za-z0-9+/=_-]{16,}\2", r"\1=\2TOKEN\2", text)


class _Find(HTMLParser):
    def __init__(self, tag, ident, attr):
        super().__init__()
        self.tag, self.ident, self.attr, self.found = tag, ident, attr, False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == self.tag and a.get("id") == self.ident and a.get(self.attr):
            self.found = True


def excerpt(body, needle_rx=None, needle=None, width=120):
    m = needle_rx.search(body) if needle_rx else None
    i = m.start() if m else (body.find(needle) if needle else -1)
    return body[max(0, i - width): i + width] if i >= 0 else ""


def browser_check(base, screenshot=None):
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return {"checked": False, "reason": "playwright not installed (pip install playwright && playwright install chromium)"}
    url = base + SPEC["browser"]["url"]
    origin = urllib.parse.urlparse(base)
    with sync_playwright() as p:
        b = p.chromium.launch(headless=True)
        ctx = b.new_context(ignore_https_errors=True, service_workers="block")
        cookie = os.environ.get("POC_COOKIE", "")
        for part in filter(None, (c.strip() for c in cookie.split(";"))):
            k, _, v = part.partition("=")
            ctx.add_cookies([{"name": k, "value": v, "url": base + "/"}])
        page = ctx.new_page()

        def guard(route):
            u = urllib.parse.urlparse(route.request.url)
            if route.request.method not in ("GET", "HEAD") or (u.scheme, u.netloc) != (origin.scheme, origin.netloc):
                return route.abort()  # same-origin, read-only
            return route.continue_()

        page.route("**/*", guard)
        page.on("dialog", lambda d: d.dismiss())
        page.goto(url, wait_until="load", timeout=20000)
        try:
            page.wait_for_load_state("networkidle", timeout=5000)
        except Exception:
            pass
        page.wait_for_timeout(700)
        marker = page.evaluate("() => document.documentElement.dataset.vx || ''")
        if screenshot:
            page.evaluate("""m => { const d = document.createElement('div');
                d.textContent = 'AI-VAPT PoC: injected handler executed, page marker = ' + m;
                d.style.cssText = 'position:fixed;top:0;left:0;right:0;z-index:2147483647;background:#b00;color:#fff;font:16px sans-serif;padding:8px';
                document.body && document.body.appendChild(d); }""", marker or "(not set)")
            page.screenshot(path=screenshot, full_page=False)
        ctx.close()
        b.close()
    return {"checked": True, "url": url, "marker_expected": SPEC["browser"]["marker"],
            "marker_observed": marker, "executed": marker == SPEC["browser"]["marker"]}


class _Canary:
    """SSRF PoC: one-shot listener on this host; the target must fetch its unique path."""
    def __init__(self):
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        hits = self.hits = []

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                hits.append(self.path)
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")
            do_POST = do_HEAD = do_GET
        host = os.environ.get("POC_CALLBACK_HOST", "127.0.0.1")
        self.srv = ThreadingHTTPServer((host, 0), H)
        self.base = "http://%s:%d" % (host, self.srv.server_address[1])
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()


def run(base, screenshot=None):
    canary, token = None, None
    if any("{CANARY_URL}" in r["value"] for r in SPEC["requests"]):
        import secrets
        canary, token = _Canary(), "vxpoc" + secrets.token_hex(6)
    got = {}
    for r in SPEC["requests"]:
        value = r["value"].replace("{CANARY_URL}", canary.base + "/" + token) if canary else r["value"]
        got[r["id"]] = send(base, value, r)
    if canary:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not any(token in h for h in canary.hits):
            time.sleep(0.2)
    spec_req = {r["id"]: r for r in SPEC["requests"]}
    norm = {k: normalize(v["body"], spec_req[k]["value"], spec_req[k]["normalize_to"]) for k, v in got.items()}
    results, browser = [], None
    for c in SPEC["checks"]:
        t = c["type"]
        if t == "status":
            s = got[c["req"]]["status"]
            ok = s >= c["value"] if c["op"] == ">=" else s < c["value"]
            results.append({"check": f"HTTP status of '{c['req']}' {c['op']} {c['value']}", "observed": s, "passed": ok})
        elif t == "regex":
            m = PATTERNS[c["pattern"]].search(got[c["req"]]["body"])
            results.append({"check": f"'{c['req']}' response {'matches' if c['expect'] else 'does not match'} {c['pattern']}",
                            "observed": excerpt(got[c["req"]]["body"], PATTERNS[c["pattern"]]) if m else "(no match)",
                            "passed": bool(m) == c["expect"]})
        elif t == "contains":
            hit = c["text"] in got[c["req"]]["body"]
            results.append({"check": f"'{c['req']}' response {'contains' if c['expect'] else 'does not contain'} {c['text']!r}",
                            "observed": excerpt(got[c["req"]]["body"], needle=c["text"]) if hit else "(absent)",
                            "passed": hit == c["expect"]})
        elif t == "boolean":
            r, tr, fa = got[c["ref"]], got[c["true"]], got[c["false"]]
            if c["mode"] == "exact":
                true_like = norm[c["true"]] == norm[c["ref"]] and tr["status"] == r["status"]
                false_differs = norm[c["false"]] != norm[c["ref"]] or fa["status"] != r["status"]
            else:
                st = SequenceMatcher(None, norm[c["ref"]], norm[c["true"]]).ratio()
                sf = SequenceMatcher(None, norm[c["ref"]], norm[c["false"]]).ratio()
                true_like, false_differs = st > 0.98, sf < st - 0.02 or fa["status"] != tr["status"]
            results.append({"check": f"TRUE predicate matches '{c['ref']}', FALSE predicate differs ({c['mode']})",
                            "observed": {"ref": [r["status"], r["length"]], "true": [tr["status"], tr["length"]],
                                         "false": [fa["status"], fa["length"]]},
                            "passed": true_like and false_differs})
        elif t == "compare":
            a, b = got[c["a"]], got[c["b"]]
            same = norm[c["a"]] == norm[c["b"]] and a["status"] == b["status"]
            results.append({"check": f"'{c['a']}' response is {c['expect']} compared with '{c['b']}'",
                            "observed": {c["a"]: [a["status"], a["length"]], c["b"]: [b["status"], b["length"]]},
                            "passed": same if c["expect"] == "same" else not same})
        elif t == "timing":
            d = got[c["slow"]]["elapsed_s"] - got[c["fast"]]["elapsed_s"]
            results.append({"check": f"'{c['slow']}' is at least {c['min_diff']}s slower than '{c['fast']}'",
                            "observed": {c["slow"]: got[c["slow"]]["elapsed_s"], c["fast"]: got[c["fast"]]["elapsed_s"]},
                            "passed": d >= c["min_diff"]})
        elif t == "element":
            f = _Find(c["tag"], c["id"], c["attr"])
            f.feed(got[c["req"]]["body"])
            results.append({"check": f"<{c['tag']} id={c['id']} {c['attr']}=...> parsed from '{c['req']}' response",
                            "observed": excerpt(got[c["req"]]["body"], needle="id=" + c["id"]) or "(absent)",
                            "passed": f.found})
        elif t == "location_host":
            loc = got[c["req"]]["location"]
            host = (urllib.parse.urlparse(urllib.parse.urljoin(base + SPEC["server_path"], loc)).hostname or "") if loc else ""
            results.append({"check": f"Location header host == {c['host']}", "observed": loc or "(no Location)",
                            "passed": host.lower() == c["host"].lower() and 300 <= got[c["req"]]["status"] < 400})
        elif t == "header":
            v = got[c["req"]]["resp_headers"].get(c["name"], "")
            results.append({"check": f"response header {c['name']} == {c['equals']!r}", "observed": v or "(absent)",
                            "passed": v.lower() == c["equals"].lower()})
        elif t == "canary_hit":
            hit = bool(canary) and any(token in h for h in canary.hits)
            results.append({"check": "target fetched the PoC's canary URL", "observed": (canary.hits[:3] if canary else []),
                            "passed": hit})
        elif t == "browser_marker":
            browser = browser_check(base, screenshot)
            results.append({"check": "injected handler executed in headless Chromium (page marker set)",
                            "observed": browser, "passed": bool(browser.get("executed"))})
    login_redirect = any(300 <= g["status"] < 400 and "login" in g["location"].lower() for g in got.values())
    return {
        "reproduced": bool(results) and all(r["passed"] for r in results),
        "redirected_to_login": login_redirect,
        "checks": results,
        "requests": [{"id": k, "method": g["method"], "url": g["url"], "body": g["request_body"][:2000],
                      "status": g["status"], "length": g["length"], "elapsed_s": g["elapsed_s"],
                      "location": g["location"]} for k, g in got.items()],
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base-url", default=SPEC["base_url"], help="authorized target base URL")
    ap.add_argument("--json", action="store_true", help="print machine-readable result")
    ap.add_argument("--screenshot", help="save a browser screenshot (XSS PoCs)")
    a = ap.parse_args()
    try:
        out = run(a.base_url.rstrip("/"), a.screenshot)
    except Exception as exc:
        print(json.dumps({"reproduced": False, "error": f"{type(exc).__name__}: {exc}"}))
        sys.exit(2)
    if a.json:
        print(json.dumps(out))
    else:
        for r in out["checks"]:
            print(("PASS " if r["passed"] else "FAIL ") + r["check"])
        print("REPRODUCED" if out["reproduced"] else "NOT REPRODUCED"
              + (" (redirected to login: set POC_COOKIE)" if out["redirected_to_login"] else ""))
    sys.exit(0 if out["reproduced"] else 1)
'''


def _slug(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:60]


def _cleanup_note(tool, technique):
    if tool == "sqli_active_probe" and technique == "auth_bypass":
        return ("No persistent state is created: login checks are SELECT statements and the PoC "
                "discards any session/token the target issues. If the application logs failed "
                "logins or locks accounts, review/reset the lab's failed-login counters.")
    return ("None required: the PoC sends read-only requests (GET or the same non-persistent "
            "request the probe used), never follows redirects, and stores nothing on the target.")


def _request_text(spec, value, req=None):
    """Human-readable raw HTTP request for the write-up (no secrets)."""
    from urllib.parse import urlencode, urlparse
    req = req or {}
    fields = dict(spec["params"])
    host = urlparse(spec["base_url"]).netloc
    if spec.get("request_mode") == "session":
        q = ("?" + urlencode(fields)) if fields else ""
        acct = (spec.get("accounts") or {}).get(value, value)
        auth = [] if value == "anonymous" else [f"Cookie/Authorization: <session of account '{acct}'>"]
        return "\n".join([f"GET {spec['server_path']}{q} HTTP/1.1", f"Host: {host}", *auth])
    if req.get("inject", True):
        fields[spec["parameter"]] = value
    auth = [f"{k}: {v}" for k, v in (req.get("headers") or {}).items()]
    if spec["session"]["cookie_names"]:
        auth.append("Cookie: " + "; ".join(f"{n}=<{n}>" for n in spec["session"]["cookie_names"]))
    if spec["session"]["bearer"]:
        auth.append("Authorization: Bearer <token>")
    if spec["method"] == "GET":
        q = ("?" + urlencode(fields)) if fields else ""
        lines = [f"GET {spec['server_path']}{q} HTTP/1.1", f"Host: {host}", *auth]
        return "\n".join(lines)
    body = json.dumps(fields) if spec["body_format"] == "json" else urlencode(fields)
    ctype = "application/json" if spec["body_format"] == "json" else "application/x-www-form-urlencoded"
    return "\n".join([f"POST {spec['server_path']} HTTP/1.1", f"Host: {host}", *auth,
                      f"Content-Type: {ctype}", "", body])


def _prereq_text(spec, auth_cfg):
    s = spec["session"]
    if not (s["authenticated"] or s["cookie_names"] or s["bearer"]):
        return "No authentication was used during verification."
    login = (auth_cfg or {}).get("login_path")
    preset = {k: v for k, v in ((auth_cfg or {}).get("cookies") or {}).items()}
    parts = [f"Verification ran in an authenticated session ({'cookies: ' + ', '.join(s['cookie_names']) if s['cookie_names'] else ''}"
             f"{'; bearer token' if s['bearer'] else ''})."]
    if login:
        parts.append(f"Log in at {login} with an authorized test account.")
    if preset:
        parts.append("Non-secret preset cookies: " + "; ".join(f"{k}={v}" for k, v in preset.items()) + ".")
    parts.append("Export the session as POC_COOKIE='name=value; ...' (and POC_BEARER for token auth) "
                 "before running poc.py. Whether authentication is actually required is determined "
                 "by the unauthenticated execution recorded in execution.json.")
    return " ".join(parts)


def build_poc(result: dict, finding: dict, out_root: Path, auth_cfg: dict | None = None) -> Path:
    spec = result["proof"]
    tool, technique = result["tool"], result["technique"]
    title, category, cwe, expected = META[(tool, technique)]
    d = out_root / f"{finding['id']}-{_slug(technique)}"
    d.mkdir(parents=True, exist_ok=True)
    doc = (f"PoC: {title} in '{spec['parameter']}' at {spec['method']} {spec['path']}\n"
           f"Target: {spec['base_url']} (authorized engagement only)\n"
           f"Expected vulnerable behaviour: {expected}\n\n"
           "Usage:\n  export POC_COOKIE='name=value; ...'   # if authentication is required\n"
           "  python3 poc.py            # human-readable\n  python3 poc.py --json     # machine-readable\n"
           "Exit code: 0 reproduced, 1 not reproduced, 2 error.")
    script = (SCRIPT.replace("__DOC__", doc.replace("\\", "\\\\").replace('"""', "'''"))
              .replace("__SPEC__", repr(json.dumps(spec)))
              .replace("__PATTERNS__", repr(json.dumps(PATTERNS))))
    compile(script, "poc.py", "exec")  # refuse to save a script that does not parse
    (d / "poc.py").write_text(script)
    os.chmod(d / "poc.py", 0o750)
    payloads = [{"request": r["label"], "value": r["value"]} for r in spec["requests"]]
    if spec.get("browser"):
        payloads.append({"request": "browser URL", "value": spec["browser"]["url"]})
    poc = {
        "finding_id": finding["id"], "title": title, "category": category, "cwe": cwe,
        "severity": finding.get("severity"),
        "affected_url": spec["base_url"] + spec["path"], "http_method": spec["method"],
        "vulnerable_parameter": spec["parameter"],
        "parameter_location": ("url fragment (client-side)" if "#" in spec["path"] else
                               "query string" if spec["method"] == "GET" else
                               "JSON body field" if spec["body_format"] == "json" else "form body field"),
        "technique": technique,
        "prerequisites": _prereq_text(spec, auth_cfg),
        "payloads": payloads,
        "reproducible_requests": [{"id": r["id"], "label": r["label"], "raw_http": _request_text(spec, r["value"], r)}
                                  for r in spec["requests"]]
                                 + ([{"id": "browser", "label": "open in a browser",
                                      "url": spec["base_url"] + spec["browser"]["url"]}] if spec.get("browser") else []),
        "assertions": spec["checks"],
        "expected_behavior": expected,
        "observed_during_verification": {"reason": result.get("reason"), "confirmation": result.get("confirmation"),
                                         "signal_excerpt": result.get("signal_excerpt"),
                                         "requests": [{"id": r["id"], **(r["original"] or {})} for r in spec["requests"]]},
        "verification_evidence_file": result.get("evidence_file"),
        "script": "poc.py",
        "cleanup": _cleanup_note(tool, technique),
        "status": "generated_not_executed",
    }
    (d / "poc.json").write_text(json.dumps(poc, indent=2, ensure_ascii=False))
    return d


def _run_script(d: Path, env_extra: dict, screenshot: str | None, timeout=180):
    env = {k: os.environ[k] for k in ("PATH", "HOME", "PLAYWRIGHT_BROWSERS_PATH") if k in os.environ}
    try:
        env["POC_MIN_INTERVAL"] = str(round(1.0 / float(os.environ.get("VAPT_RATE_LIMIT_RPS", "10")), 3))
    except (ValueError, ZeroDivisionError):
        pass
    env.update(env_extra)
    cmd = [sys.executable, "-I", str(d / "poc.py"), "--json"] + (["--screenshot", screenshot] if screenshot else [])
    t0 = time.monotonic()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env, cwd=str(d))
    except subprocess.TimeoutExpired:
        return {"exit_code": None, "error": "timeout", "duration_s": timeout}
    out = {"exit_code": p.returncode, "duration_s": round(time.monotonic() - t0, 2)}
    try:
        out["result"] = json.loads(p.stdout.strip().splitlines()[-1])
    except (json.JSONDecodeError, IndexError):
        out["error"] = "unparseable output: " + redact_text((p.stdout + p.stderr)[-600:])
    return out


def _redact_obj(v):
    if isinstance(v, str):
        return redact_text(v)
    if isinstance(v, list):
        return [_redact_obj(x) for x in v]
    if isinstance(v, dict):
        return {k: _redact_obj(x) for k, x in v.items()}
    return v


def _session_env(sess, suffix=""):
    env = {}
    if getattr(sess, "cookies", None):
        env["POC_COOKIE" + suffix] = "; ".join(f"{k}={v}" for k, v in sess.cookies.items())
    if getattr(sess, "bearer", None):
        env["POC_BEARER" + suffix] = sess.bearer
    return env


def execute_poc(d: Path, sess, sessions: dict | None = None) -> dict:
    """Run the generated script; reproduced only if the script's own assertions pass.
    sessions: {"owner": s1, "other": s2} for access-control PoCs (one env var set per account)."""
    if sessions:
        env = {}
        for label, s in sessions.items():
            env.update(_session_env(s, "_" + label.upper()))
        run = _run_script(d, env, None)
        ok = bool(run.get("exit_code") == 0 and (run.get("result") or {}).get("reproduced"))
        status = "reproduced" if ok else ("error" if run.get("error") else "not_reproduced")
        execution = {"executed_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "status": status,
                     "authentication_required": True, "runs": _redact_obj({"per_account_sessions": run}),
                     "screenshot": None}
        (d / "execution.json").write_text(json.dumps(execution, indent=2, ensure_ascii=False))
        poc = json.loads((d / "poc.json").read_text())
        poc.update(status=status, authentication_required=True, execution_evidence="execution.json",
                   prerequisites=("Two authorized accounts are required. Export each session as "
                                  "POC_COOKIE_OWNER / POC_BEARER_OWNER and POC_COOKIE_OTHER / "
                                  "POC_BEARER_OTHER (owner = account that owns the resource; other = "
                                  "a different account). The anonymous request uses no credentials."))
        (d / "poc.json").write_text(json.dumps(poc, indent=2, ensure_ascii=False))
        return {"status": status, "dir": str(d), "authentication_required": True,
                "failed_checks": [c["check"] for c in ((run.get("result") or {}).get("checks") or []) if not c["passed"]],
                "error": run.get("error")}
    spec_has_auth = bool(sess.cookies or getattr(sess, "bearer", None))
    browser = json.loads((d / "poc.json").read_text())["reproducible_requests"][-1].get("id") == "browser"
    runs = {}
    if spec_has_auth:
        runs["unauthenticated"] = _run_script(d, {}, None)
    env = {}
    if sess.cookies:
        env["POC_COOKIE"] = "; ".join(f"{k}={v}" for k, v in sess.cookies.items())
    if getattr(sess, "bearer", None):
        env["POC_BEARER"] = sess.bearer
    shot = str(d / "screenshot.png") if browser else None
    runs["with_session" if spec_has_auth else "no_auth"] = _run_script(d, env, shot)
    main = runs.get("with_session") or runs.get("no_auth")
    ok = bool(main.get("exit_code") == 0 and (main.get("result") or {}).get("reproduced"))
    unauth = runs.get("unauthenticated", {})
    auth_required = None
    if spec_has_auth:
        auth_required = not bool(unauth.get("exit_code") == 0 and (unauth.get("result") or {}).get("reproduced"))
    status = "reproduced" if ok else ("error" if main.get("error") else "not_reproduced")
    execution = {"executed_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "status": status,
                 "authentication_required": auth_required, "runs": _redact_obj(runs),
                 "screenshot": "screenshot.png" if shot and Path(shot).exists() else None}
    (d / "execution.json").write_text(json.dumps(execution, indent=2, ensure_ascii=False))
    poc = json.loads((d / "poc.json").read_text())
    poc["status"] = status
    poc["authentication_required"] = auth_required
    if auth_required is False:
        poc["prerequisites"] = ("No authentication required: the generated PoC reproduced the "
                                "behaviour without any cookie or token (unauthenticated run in "
                                "execution.json). Cookie headers in the raw requests are optional.")
    elif auth_required:
        poc["prerequisites"] += " The unauthenticated execution did NOT reproduce: a valid session is required."
    poc["execution_evidence"] = "execution.json"
    if execution["screenshot"]:
        poc["browser_screenshot"] = "screenshot.png"
    (d / "poc.json").write_text(json.dumps(poc, indent=2, ensure_ascii=False))
    return {"status": status, "dir": str(d), "authentication_required": auth_required,
            "failed_checks": [c["check"] for c in ((main.get("result") or {}).get("checks") or []) if not c["passed"]],
            "error": main.get("error")}


def generate_and_verify(result: dict, finding: dict, sess, out_root: Path, auth_cfg=None,
                        sessions: dict | None = None) -> dict:
    if result.get("verdict") != "verified" or not result.get("proof"):
        return {"status": "not_applicable"}
    try:
        d = build_poc(result, finding, out_root, auth_cfg)
    except Exception as exc:
        return {"status": "error", "error": f"generation failed: {type(exc).__name__}: {str(exc)[:200]}"}
    return execute_poc(d, sess, sessions)
