"""Further harmless verification checks (generic, not target-specific).

cors_probe     GET with an attacker-style Origin; verified only when an arbitrary origin is
               reflected in Access-Control-Allow-Origin (confirmed with a second origin).
ssrf_probe     injects a URL of a one-shot canary HTTP listener on the agent host; verified
               only when the target itself fetches the unique canary path (twice).
graphql_probe  read-only introspection query; verified when the schema is returned.
data_exposure_probe  GET of an API endpoint; verified when the JSON response carries
               populated sensitive fields (passwords, secrets, keys) on two reads. Only
               key paths and value shapes are reported; values are never returned.
analyze_jwt    passive decoding of the operator's own session token (claims are redacted).
csrf_candidates passive: state-changing forms without an anti-CSRF token (never submitted).
"""
from __future__ import annotations

import base64
import json
import os
import re
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from active_checks import Probe, _logged_out
from web_session import BlockedRequest


# --------------------------------------------------------------------------- CORS
def cors_probe(probe: Probe):
    if probe.technique != "origin_reflection" or probe.method != "GET":
        raise BlockedRequest("cors technique is origin_reflection (GET)")
    base, _, _ = probe.send("", "baseline (no Origin)", inject=False)
    if _logged_out(probe, base):
        return probe.result("inconclusive", "baseline redirected to login; session not authenticated")

    def ask(origin, label):
        r, _, _ = probe.send(origin, label, inject=False, extra_headers={"Origin": origin})
        return r, r.headers.get("access-control-allow-origin", ""), \
            r.headers.get("access-control-allow-credentials", "").lower() == "true"

    o1 = f"https://vx{secrets.token_hex(4)}.invalid"
    r1, acao1, cred1 = ask(o1, "arbitrary Origin")
    if acao1 == "*":
        return probe.result("not_vulnerable", "Access-Control-Allow-Origin is '*' (browsers never send "
                            "credentials with a wildcard): only public data is readable cross-origin",
                            extra={"acao": "*", "credentials": cred1})
    if acao1 != o1:
        r0, acao0, cred0 = ask("null", "Origin: null")
        if acao0 == "null" and cred0:
            o1, r1, acao1, cred1 = "null", r0, acao0, cred0
        else:
            return probe.result("not_vulnerable", f"arbitrary Origin not reflected (ACAO={acao1 or 'absent'!r})")
    o2 = f"https://vx{secrets.token_hex(4)}.invalid" if o1 != "null" else "null"
    _, acao2, cred2 = ask(o2, "confirm with a second Origin")
    if acao2 != o2:
        return probe.result("detected_unverified", "Origin reflected once but not on repeat")
    sev = "credentials allowed: an attacker site can read authenticated responses" if cred1 and cred2 \
        else "without credentials: only data readable anonymously is exposed"
    proof = probe.proof(
        [("attacker_origin", o1, "request with attacker Origin", None,
          {"headers": {"Origin": o1}, "inject": False})],
        [{"type": "header", "req": "attacker_origin", "name": "access-control-allow-origin", "equals": o1}]
        + ([{"type": "header", "req": "attacker_origin", "name": "access-control-allow-credentials",
             "equals": "true"}] if cred1 else []))
    return probe.result("verified", f"Access-Control-Allow-Origin reflects an arbitrary Origin ({sev})",
                        f"Origin: {o1} -> Access-Control-Allow-Origin: {acao1}; "
                        f"Access-Control-Allow-Credentials: {str(cred1).lower()}",
                        confirmation=f"second origin {o2} reflected too",
                        extra={"credentials": cred1, "proof": proof})


# --------------------------------------------------------------------------- SSRF
class _Canary:
    """One-shot HTTP listener on the agent host; records request paths only."""

    def __init__(self):
        hits = self.hits = []

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                hits.append(self.path)
                body = b"ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_POST = do_HEAD = do_GET

        host = os.environ.get("VAPT_CALLBACK_HOST", "127.0.0.1")
        self.srv = ThreadingHTTPServer((host, 0), H)
        self.host, self.port = host, self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def url(self, token):
        return f"http://{self.host}:{self.port}/{token}"

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def ssrf_probe(probe: Probe):
    if probe.technique != "canary_callback":
        raise BlockedRequest("ssrf technique is canary_callback")
    base, _, _ = probe.send(probe.default_value("http://example.invalid/"), "baseline")
    if _logged_out(probe, base):
        return probe.result("inconclusive", "baseline redirected to login; session not authenticated")
    import time
    canary = _Canary()
    try:
        for template in ("{u}", "{u}?x=1", "{u}#"):
            tok = "vx" + secrets.token_hex(6)
            value = template.format(u=canary.url(tok))
            probe.send(value, f"canary URL {template}")
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline and not any(tok in h for h in canary.hits):
                time.sleep(0.2)
            if not any(tok in h for h in canary.hits):
                continue
            tok2 = "vx" + secrets.token_hex(6)
            probe.send(template.format(u=canary.url(tok2)), "confirm with a fresh canary")
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline and not any(tok2 in h for h in canary.hits):
                time.sleep(0.2)
            if any(tok2 in h for h in canary.hits):
                proof = probe.proof(
                    [("canary", template.replace("{u}", "{CANARY_URL}"), "canary URL (PoC starts its own listener)", None)],
                    [{"type": "canary_hit"}])
                return probe.result("verified", "the target server fetched an attacker-supplied URL "
                                    f"(canary listener received {tok})",
                                    f"listener hits: {[h for h in canary.hits if 'vx' in h][:3]}",
                                    confirmation=f"fresh canary {tok2} fetched as well",
                                    extra={"proof": proof})
            return probe.result("detected_unverified", "canary fetched once but not on repeat")
        return probe.result("not_vulnerable", "the target did not fetch the canary URL "
                            "(note: only reachable if the target can connect to the agent host)")
    finally:
        canary.close()


# ------------------------------------------------------------------------ GraphQL
INTROSPECTION = "query{__schema{queryType{name}mutationType{name}types{name kind fields{name}}}}"


def graphql_probe(probe: Probe):
    if probe.technique != "introspection":
        raise BlockedRequest("graphql technique is introspection")
    probe.parameter = "query"
    r, body, _ = probe.send(INTROSPECTION, "introspection query")
    if _logged_out(probe, r):
        return probe.result("inconclusive", "redirected to login; session not authenticated")
    try:
        data = json.loads(body)["data"]["__schema"]
    except (ValueError, KeyError, TypeError):
        return probe.result("not_vulnerable", f"introspection not available (HTTP {r.status_code})")
    r2, body2, _ = probe.send("query{__typename}", "confirm: __typename")
    if "__typename" not in body2:
        return probe.result("detected_unverified", "schema returned once; second GraphQL query failed")
    types = {t["name"]: t for t in data.get("types") or [] if not t["name"].startswith("__")}

    def fields(tn):
        return [f["name"] for f in (types.get((data.get(tn) or {}).get("name") or "", {}).get("fields") or [])]
    proof = probe.proof([("introspection", INTROSPECTION, "introspection query", None)],
                        [{"type": "contains", "req": "introspection", "text": "__schema", "expect": True},
                         {"type": "contains", "req": "introspection", "text": "queryType", "expect": True}])
    return probe.result("verified", f"GraphQL introspection is enabled ({len(types)} types disclosed)",
                        confirmation="a second, independent query (__typename) succeeded",
                        extra={"queries": fields("queryType")[:60], "mutations": fields("mutationType")[:60],
                               "proof": proof})


# ------------------------------------------------------------- data exposure
SENSITIVE_KEY = re.compile(r"^[a-z_]*(password|passwd|secret|api_?key|private_?key|card_?number|cvv)[a-z_]*$"
                           r"|^(pwd|pass|ssn|password_?hash|pin)$", re.I)
SENSITIVE_FIELD_RE = re.compile(
    r'"[A-Za-z_]*(?:password|passwd|secret|api_?key|private_?key|card_?number|cvv)[A-Za-z_]*"'
    r'\s*:\s*"(?!\*+")(?!\[REDACTED)[^"]{3,}"', re.I)
_MASKED = re.compile(r"^(\*+|x+|•+|\[redacted.*\]|null|none|)$", re.I)


def sensitive_fields(obj, prefix="", depth=0, out=None):
    """{key_path: {"count": n, "shape": ...}} for populated sensitive keys (no values)."""
    out = {} if out is None else out
    if depth > 6:
        return out
    if isinstance(obj, list):
        for item in obj[:200]:
            sensitive_fields(item, prefix + "[]", depth + 1, out)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)):
                sensitive_fields(v, path, depth + 1, out)
            elif SENSITIVE_KEY.search(str(k)) and isinstance(v, (str, int)) and not isinstance(v, bool) \
                    and not _MASKED.match(str(v).strip()) and len(str(v)) >= 3:
                rec = out.setdefault(path, {"count": 0, "shape": ""})
                rec["count"] += 1
                sv = str(v)
                rec["shape"] = ("hash-like" if HASHLIKE.match(sv) else
                                f"{len(sv)}-char value") if not rec["shape"] else rec["shape"]
    return out


def data_exposure_probe(probe: Probe):
    if probe.technique != "sensitive_fields" or probe.method != "GET":
        raise BlockedRequest("data_exposure technique is sensitive_fields (GET)")
    r, body, _ = probe.send("", "read endpoint", inject=False)
    if _logged_out(probe, r):
        return probe.result("inconclusive", "redirected to login; session not authenticated")
    try:
        data = json.loads(body)
    except ValueError:
        return probe.result("not_vulnerable", f"response is not JSON (HTTP {r.status_code}); nothing to review")
    found = sensitive_fields(data)
    if r.status_code >= 400 or not found:
        return probe.result("not_vulnerable", f"no populated sensitive fields in the JSON response (HTTP {r.status_code})")
    r2, body2, _ = probe.send("", "confirm: second read", inject=False)
    try:
        again = sensitive_fields(json.loads(body2))
    except ValueError:
        again = {}
    if not set(found) & set(again):
        return probe.result("detected_unverified", "sensitive fields seen once but not on repeat")
    summary = "; ".join(f"{k} ({v['count']}x, {v['shape']})" for k, v in list(found.items())[:8])
    proof = probe.proof([("read", "", "read endpoint", None, {"inject": False})],
                        [{"type": "status", "req": "read", "op": "<", "value": 400},
                         {"type": "regex", "req": "read", "pattern": "SENSITIVE_FIELD", "expect": True}])
    auth = "an authenticated session" if probe.sess.authenticated else "an unauthenticated request"
    return probe.result("verified", f"API response to {auth} exposes populated sensitive fields: {summary}",
                        f"sensitive key paths: {sorted(found)[:8]} (values redacted)",
                        confirmation="a second read returned the same sensitive fields",
                        extra={"sensitive_fields": {k: v for k, v in list(found.items())[:15]}, "proof": proof})


# ---------------------------------------------------------------- passive: JWT
SENSITIVE_CLAIM = re.compile(r"pass|pwd|secret|hash|ssn|card|cvv|private|totp", re.I)
HASHLIKE = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|\$2[aby]\$.{56})$")


def _b64json(part):
    part += "=" * (-len(part) % 4)
    return json.loads(base64.urlsafe_b64decode(part.encode()))


def analyze_jwt(token: str) -> dict:
    """Decode (never verify/forge) a JWT the operator's session holds. Values are redacted."""
    parts = token.split(".")
    if len(parts) != 3:
        return {"is_jwt": False}
    try:
        header, claims = _b64json(parts[0]), _b64json(parts[1])
    except (ValueError, json.JSONDecodeError):
        return {"is_jwt": False}
    issues = []
    alg = str(header.get("alg", ""))
    if alg.lower() == "none":
        issues.append(("High", "token uses alg=none"))

    def walk(obj, prefix=""):
        out = []
        if isinstance(obj, dict):
            for k, v in obj.items():
                out += walk(v, f"{prefix}{k}.")
        else:
            out.append((prefix.rstrip("."), obj))
        return out
    flat = walk(claims)
    for name, value in flat:
        if SENSITIVE_CLAIM.search(name.rsplit(".", 1)[-1]) or (isinstance(value, str) and HASHLIKE.match(value)):
            kind = "password-hash-like value" if isinstance(value, str) and HASHLIKE.match(value) else "sensitive name"
            issues.append(("High" if "hash" in kind or "pass" in name.lower() else "Medium",
                           f"claim '{name}' carries sensitive data ({kind}; value redacted)"))
    if "exp" not in claims:
        issues.append(("Low", "token has no 'exp' claim (does not expire)"))
    return {"is_jwt": True, "alg": alg, "typ": header.get("typ"), "kid_present": "kid" in header,
            "claim_names": [n for n, _ in flat][:40], "issues": issues}


# ---------------------------------------------------------------- passive: CSRF
TOKEN_FIELD = re.compile(r"csrf|token|nonce|authenticity|xsrf|_wpnonce", re.I)


def csrf_candidates(surface, cookie_attrs: dict) -> list[dict]:
    """POST forms in the attack-surface ledger that carry no anti-CSRF token field."""
    samesite = {n: (a.get("samesite") or "").lower() for n, a in (cookie_attrs or {}).items()}
    forms = {}
    for (path, method, _), rec in surface.inputs.items():
        if method != "POST" or rec.get("body_format") == "json":
            continue
        f = forms.setdefault(path, {"path": path, "fields": set(), "kind": rec.get("kind")})
        f["fields"] |= set(rec["params"])
    out = []
    for f in forms.values():
        if any(TOKEN_FIELD.search(n) for n in f["fields"]):
            continue
        out.append({"path": f["path"], "fields": sorted(f["fields"])[:15], "form_kind": f["kind"],
                    "session_cookie_samesite": samesite or "unknown",
                    "mitigated_by_samesite": bool(samesite) and all(v in ("lax", "strict") for v in samesite.values())})
    return out
