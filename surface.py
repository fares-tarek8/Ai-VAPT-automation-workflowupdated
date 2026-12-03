"""Attack-surface ledger: every discovered input, its hypotheses and test results.

Inputs come from tools (crawler forms, parameterized URLs, JS-bundle endpoints, SPA
routes, browser-observed API requests). Probe verdicts are recorded against them.
coverage_status() tells the model what is untested, what needs a different technique,
and which verified findings deserve independent corroboration. The model still decides.
"""
from __future__ import annotations

import re
from urllib.parse import parse_qs, urlparse

SKIP_TYPES = {"submit", "button", "image", "reset", "file", "checkbox", "radio"}
TOKEN_NAMES = re.compile(r"token|csrf|nonce|_wpnonce|authenticity", re.I)
# Framework transport channels (websocket/long-poll handshakes): their query values are
# protocol framing, not application input; testing them wastes the budget.
TRANSPORT_PATH = re.compile(r"/(socket\.io|sockjs(-node)?|signalr|cable|faye)(/|$)", re.I)
SECRET_NAME = re.compile(r"pass|pwd|secret|api_?key|private_?key|otp|pin$|cvv|card", re.I)
CACHE_BUSTERS = {"_", "_t", "cb", "cachebuster", "nocache"}
# Path segments that reference an object: numbers, UUIDs, or a placeholder the client
# rendered because it did not know the id (NaN/undefined/null).
OBJECT_SEGMENT = re.compile(r"^(\d{1,12}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|NaN|undefined|null)$", re.I)
PLACEHOLDER = {"nan", "undefined", "null"}

RULES = [  # (regex on parameter name, [(tool, technique), ...], priority)
    (re.compile(r"^(ip|host|hostname|addr|address|cmd|command|exec|ping|domain|server)$", re.I),
     [("cmdi_active_probe", "output_based")], 1),
    (re.compile(r"^(page|file|filename|path|include|inc|doc|document|template|folder|dir|view|load|read|lang)$", re.I),
     [("lfi_active_probe", "path_traversal")], 1),
    (re.compile(r"^(redirect|redir|url|next|return|returnto|return_url|returnurl|dest|destination|continue|to|goto|callback|forward)$", re.I),
     [("open_redirect_probe", "external_location")], 1),
    (re.compile(r"^(url|uri|link|image|image_?url|img|avatar|feed|callback|webhook|src|endpoint|fetch|proxy|site|target|path_url|remote)$", re.I),
     [("ssrf_active_probe", "canary_callback")], 1),
    (re.compile(r"^(id|uid|user_?id|item|product|pid|cat|category|order|sort|q|query|search|s|key|email|user|username|name|login)$", re.I),
     [("sqli_active_probe", "error_based"), ("sqli_active_probe", "boolean_based")], 1),
]
CORROBORATE = {  # verified via -> independent technique worth running
    ("sqli_active_probe", "boolean_based"): ("sqli_active_probe", "time_based"),
    ("sqli_active_probe", "error_based"): ("sqli_active_probe", "time_based"),
    ("cmdi_active_probe", "output_based"): ("cmdi_active_probe", "time_based"),
}
ALTERNATIVES = {
    ("sqli_active_probe", "error_based"): [("sqli_active_probe", "boolean_based"), ("sqli_active_probe", "time_based")],
    ("sqli_active_probe", "boolean_based"): [("sqli_active_probe", "time_based")],
    ("xss_active_inject", "reflected"): [("xss_active_inject", "dom")],
    ("cmdi_active_probe", "output_based"): [("cmdi_active_probe", "time_based")],
    ("sqli_active_probe", "auth_bypass"): [("sqli_active_probe", "error_based")],
}


def norm_path(url_or_path: str) -> str:
    """Server path for normal URLs; keeps '#/route' for SPA fragment routes."""
    p = urlparse(url_or_path)
    path = p.path or "/"
    if p.fragment.startswith("/"):
        return path + "#" + p.fragment.split("?", 1)[0]
    return path


def _policy_block(rec):
    """Inputs the probes would refuse anyway (state-changing paths / submit actions)."""
    from web_session import BlockedRequest, check_path_allowed, check_params_allowed
    try:
        check_path_allowed(rec["path"].split("#")[0] or "/")
        check_params_allowed({rec["parameter"]: "1"})
    except BlockedRequest as exc:
        return f"policy: {str(exc)[:120]}"
    return None


class Surface:
    def __init__(self):
        self.inputs: dict[tuple, dict] = {}
        self.origins: set[str] = set()  # netlocs of the assessed target (set by the server)
        self.objects: dict[str, dict] = {}  # "/api/x/{id}" -> example path, idor results
        self.tools_run: set[str] = set()
        self.facts: dict[str, object] = {}  # e.g. jwt_session=True, accounts=2

    # ------------------------------------------------------------------ add
    def add(self, path, method, param, source, kind="generic", fields=None, ftype="text",
            body_format="form"):
        if not param or TOKEN_NAMES.search(param) or ftype in SKIP_TYPES:
            return
        if TRANSPORT_PATH.search(path) or param in CACHE_BUSTERS or param == "_resource":
            return
        method = method.upper()
        key = (path, method, param)
        rec = self.inputs.setdefault(key, {
            "path": path, "method": method, "parameter": param, "kind": kind,
            "field_type": ftype, "sources": [], "params": {}, "results": {},
            "body_format": body_format,
        })
        if source not in rec["sources"]:
            rec["sources"].append(source)
        if kind == "auth":
            rec["kind"] = "auth"
        for k, v in (fields or {}).items():
            if SECRET_NAME.search(str(k)):  # never keep example passwords/secrets (they may be real)
                v = "vx-not-a-password"
            if not rec["params"].get(k):  # keep the first NON-EMPTY example value seen
                rec["params"][k] = v

    def add_form(self, form, source="web_crawl"):
        if not self.in_origin(form.get("action") or form.get("page") or "/"):
            return
        path = norm_path(form.get("action") or form.get("page") or "/")
        fields = form.get("fields") or []
        is_auth = any(f.get("type") == "password" for f in fields)
        names = {f["name"] for f in fields}
        kind = "auth" if is_auth else ("search" if names & {"q", "query", "search", "s"} else "generic")
        defaults = {f["name"]: f.get("value", "1" if f.get("type") not in ("password",) else "x")
                    for f in fields if f.get("name")}
        for f in fields:
            if f.get("type") == "password":
                continue
            self.add(path, form.get("method", "GET"), f["name"], source, kind, defaults, f.get("type", "text"))

    def in_origin(self, url):
        """Absolute URLs must belong to the assessed origin; relative paths always do.
        (Links to third-party sites must never become local test paths.)"""
        netloc = urlparse(url).netloc.lower()
        return not netloc or not self.origins or netloc in self.origins

    def add_url(self, url, source, method="GET"):
        if not self.in_origin(url):
            return
        p = urlparse(url)
        query = p.query or (p.fragment.split("?", 1)[1] if "?" in p.fragment else "")
        params = {k: v[0] for k, v in parse_qs(query, keep_blank_values=True).items()}
        for name in params:
            self.add(norm_path(url), method, name, source, "generic", params)

    def add_endpoint(self, path_or_url, source, method="GET"):
        """JS-bundle / browser-observed endpoint; only endpoints with known parameter
        names become testable inputs. Paths with an object-id segment are recorded as
        object endpoints (candidates for cross-account access control tests)."""
        if not self.in_origin(path_or_url):
            return
        if method.upper() == "GET":
            self.add_object(urlparse(path_or_url).path, source)
        if "?" in path_or_url:
            self.add_url(path_or_url, source, method)

    def add_object(self, path, source):
        if not path or TRANSPORT_PATH.search(path):
            return
        segs = path.split("/")
        idx = [i for i, seg in enumerate(segs) if OBJECT_SEGMENT.match(seg)]
        if not idx:
            return
        i = idx[-1]
        template = "/".join(segs[:i] + ["{id}"] + segs[i + 1:])
        rec = self.objects.setdefault(template, {"template": template, "examples": [], "sources": [],
                                                 "placeholder_seen": False, "results": {}})
        if segs[i].lower() in PLACEHOLDER:
            rec["placeholder_seen"] = True
        elif path not in rec["examples"] and len(rec["examples"]) < 5:
            rec["examples"].append(path)
        if source not in rec["sources"]:
            rec["sources"].append(source)

    def add_object_template(self, template, source):
        """An API-spec path template ('/books/{title}') is an object endpoint."""
        t = re.sub(r"\{[^}/]+\}(?=[^{]*$)", "{id}", template)
        rec = self.objects.setdefault(t, {"template": t, "examples": [], "sources": [],
                                          "placeholder_seen": True, "results": {}})
        if source not in rec["sources"]:
            rec["sources"].append(source)

    def record_object(self, path, verdict):
        self.add_object(path.split("?", 1)[0], "probe")
        segs = path.split("?", 1)[0].split("/")
        for t, rec in self.objects.items():
            tseg = t.split("/")
            if len(tseg) == len(segs) and all(a == b or a == "{id}" for a, b in zip(tseg, segs)):
                rec["results"][path.split("?", 1)[0]] = verdict

    def add_auth_endpoint(self, path, user_field, password_field, body_format, source="auth_config"):
        """Operator-configured login endpoint (field NAMES only; never the credentials)."""
        defaults = {user_field: "vx-user@example.invalid", password_field: "vx-not-a-password"}
        self.add(path, "POST", user_field, source, "auth", defaults, "text", body_format)

    # --------------------------------------------------------------- results
    def record(self, path, method, param, tool, technique, verdict):
        key = (norm_path(path) if "://" in path else path.split("?", 1)[0], method.upper(), param)
        if key not in self.inputs:
            self.add(key[0], key[1], param, "probe")
        self.inputs[key]["results"][f"{tool}:{technique}"] = verdict

    def cached(self, path, method, param, tool, technique):
        key = (path.split("?", 1)[0], method.upper(), param)
        return self.inputs.get(key, {}).get("results", {}).get(f"{tool}:{technique}")

    # -------------------------------------------------------------- planning
    @staticmethod
    def candidates(rec):
        name, kind = rec["parameter"], rec["kind"]
        out, prio = [], 3
        if kind == "auth" and re.search(r"user|login|email|mail|name|account", name, re.I):
            out += [("sqli_active_probe", "auth_bypass"), ("sqli_active_probe", "error_based")]
            prio = 1
        for rx, cands, p in RULES:
            if rx.match(name):
                out += cands
                prio = min(prio, p)
        if "#" in rec["path"]:
            out.append(("xss_active_inject", "dom"))
            prio = min(prio, 2)
        elif rec["field_type"] not in ("hidden", "password", "select-one", "select"):
            out.append(("xss_active_inject", "reflected"))
            prio = min(prio, 2)
        if not out:
            out = [("sqli_active_probe", "error_based")]
        return list(dict.fromkeys(out)), prio

    def status(self, post_allowed: list[str]):
        untested, followup, corroborate, blocked, tested = [], [], [], [], []
        for rec in self.inputs.values():
            cands, prio = self.candidates(rec)
            res = rec["results"]
            base = {"path": rec["path"], "method": rec["method"], "parameter": rec["parameter"],
                    "kind": rec["kind"], "params": dict(list(rec["params"].items())[:12])}
            if rec.get("body_format", "form") != "form":
                base["body_format"] = rec["body_format"]
            if rec["method"] != "GET" and rec["path"].split("#")[0] not in post_allowed:
                blocked.append({**base, "reason": "non-GET form outside engagement post_probe_paths"})
                continue
            reason = _policy_block(rec)
            if reason:
                blocked.append({**base, "reason": reason})
                continue
            todo = [f"{t}:{q}" for t, q in cands if f"{t}:{q}" not in res]
            if todo and not any(v == "verified" for v in res.values()):
                untested.append({**base, "priority": prio, "suggested": todo})
            for done, verdict in res.items():
                t, q = done.split(":")
                if verdict == "inconclusive" or verdict == "detected_unverified":
                    alts = [f"{a}:{b}" for a, b in ALTERNATIVES.get((t, q), []) if f"{a}:{b}" not in res]
                    if alts:
                        followup.append({**base, "previous": f"{done}={verdict}", "try": alts})
                if verdict == "verified" and (t, q) in CORROBORATE:
                    c = "%s:%s" % CORROBORATE[(t, q)]
                    if c not in res:
                        corroborate.append({**base, "verified_by": done, "independent_check": c})
            if res:
                tested.append({"path": rec["path"], "parameter": rec["parameter"], "results": res})
        untested.sort(key=lambda r: (r["priority"], r["kind"] != "auth"))
        accounts = int(self.facts.get("accounts") or 0)
        objects = [{"template": o["template"], "examples": o["examples"],
                    "id_unknown_to_client": o["placeholder_seen"] and not o["examples"],
                    "idor_results": o["results"]} for o in self.objects.values()]
        pending = []
        if accounts >= 2 and objects and "idor_active_probe" not in self.tools_run:
            pending.append("idor_active_probe: object endpoints exist and >=2 operator accounts are "
                           "configured; find objects each account owns (discover_owned_objects on a listing "
                           "endpoint, web_login own_object_ids) and test both directions (reverse_params)")
        if self.facts.get("api_get_endpoints") and "data_exposure_probe" not in self.tools_run:
            pending.append("data_exposure_probe: parameterless API GET endpoints from the spec: "
                           + ", ".join(self.facts["api_get_endpoints"][:10]))
        if self.facts.get("jwt_session") and "jwt_passive_check" not in self.tools_run:
            pending.append("jwt_passive_check: a session holds a JWT that has not been analysed")
        if any(r["method"] == "POST" and r.get("body_format", "form") == "form" for r in self.inputs.values()) \
                and "csrf_passive_check" not in self.tools_run:
            pending.append("csrf_passive_check: POST forms discovered")
        if any("browser_api" in r["sources"] or r.get("body_format") == "json" for r in self.inputs.values()) \
                and "cors_misconfig_probe" not in self.tools_run:
            pending.append("cors_misconfig_probe: API endpoints observed (try one authenticated JSON endpoint)")
        return {
            "inputs_discovered": len(self.inputs),
            "auth_form_inputs": [f"{r['method']} {r['path']} {r['parameter']}" for r in self.inputs.values() if r["kind"] == "auth"],
            "untested": untested[:25], "untested_total": len(untested),
            "needs_alternative_technique": followup[:15],
            "corroborate_critical_findings": corroborate[:10],
            "blocked_by_policy": blocked[:15],
            "tested": tested[:40],
            "object_endpoints": objects[:20],
            "checks_not_yet_run": pending,
        }


JS_ENDPOINT_RE = re.compile(r"""(?:["'`]|\})((?:\.?/)(?:rest|api|graphql|v\d|b2b|redirect|ftp|file-upload|profile|search|snippets|admin|user|users|products?)\b[A-Za-z0-9_/\-.?=&%:]*)["'`]""")
JS_QUERY_RE = re.compile(r"""(?:["'`]|\})(\.?/[A-Za-z0-9_/\-.]*\?[A-Za-z0-9_]+=)[^"'`]*["'`]""")
JS_ROUTE_RE = re.compile(r"""path\s*:\s*["']([A-Za-z0-9_\-/]+)["']""")


def extract_js_surface(js: str) -> dict:
    endpoints = set(m.group(1).lstrip(".") for m in JS_ENDPOINT_RE.finditer(js))
    endpoints |= set(m.group(1).lstrip(".") for m in JS_QUERY_RE.finditer(js))
    routes = sorted({"/#/" + m.group(1) for m in JS_ROUTE_RE.finditer(js) if not m.group(1).startswith("**")})
    return {"api_endpoints": sorted(endpoints)[:120], "spa_routes": routes[:80]}
