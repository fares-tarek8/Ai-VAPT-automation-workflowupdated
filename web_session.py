"""Operator-configured authenticated HTTP session for in-scope web testing.

Trust boundaries
  * Credentials come from an operator file (VAPT_AUTH_CONFIG), never from the
    model. The model can only ask the MCP server to log in; it never sees the
    username, password or session cookie values.
  * Every request is sent to the IP returned by the scope gate, with the
    authorized hostname (if any) in the Host header. Paths must be local
    ("/..."), so a model-supplied path cannot point at another host.
  * State-changing pages (logout, setup/reset, password change, CSRF demo,
    security-level change, uploads ...) are refused by a path/parameter
    denylist that the operator can extend but the model cannot change.

VAPT_AUTH_CONFIG (JSON) example for a form login:
{
  "type": "form",
  "login_path": "/login.php",
  "username_field": "username",
  "password_field": "password",
  "username": "admin",
  "password_env": "DVWA_PASSWORD",      # or "password": "..."
  "submit_fields": {"Login": "Login"},
  "csrf_field": "user_token",
  "success_marker": "logout.php",
  "logged_out_marker": "login.php",
  "cookies": {"security": "low"}
}
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from pathlib import Path
from urllib.parse import urlencode, urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

DEFAULT_DENY_PATH = (
    r"logout|logoff|signout|sign-out|setup\.php|/setup|reset|delete|drop|"
    r"security\.php|/csrf/|password|passwd_change|/upload/|captcha|"
    r"/authbypass/|change_|/admin/users|guestbook|comment|/xss_s/|"
    # database (re)initialisation endpoints are often plain GETs (createdb, initdb, seed ...)
    r"create_?db|init_?db|/seed|populate|/install|/migrate"
)
# Submit-button names/values that indicate the form WRITES data (stored content,
# orders, accounts ...). Probing such a form would persist payloads in the target.
STATE_CHANGING_SUBMIT = re.compile(
    r"\b(sign|post|comment|reply|save|add|create|update|insert|send|submit ?message|"
    r"register|sign ?up|buy|order|checkout|pay|publish|upload|delete|remove|edit|"
    r"subscribe|invite|transfer|book)\b", re.I)
DEFAULT_DENY_PARAMS = r"^(password_new|password_conf|password_current|new_password|"\
                      r"passwd|confirm_password|delete|drop|reset|security|seclev_submit)$"
MAX_BODY = 256 * 1024
USER_AGENT = "AI-VAPT-Agent/1.0 (authorized-testing)"


class SessionError(RuntimeError):
    pass


class BlockedRequest(PermissionError):
    pass


def _deny_path_re():
    extra = os.environ.get("VAPT_PATH_DENYLIST", "").strip()
    pattern = DEFAULT_DENY_PATH + (f"|{extra}" if extra else "")
    return re.compile(pattern, re.I)


def check_path_allowed(path: str):
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        raise BlockedRequest("path must be a local absolute path starting with a single '/'")
    if len(path) > 2048 or "\\" in path or re.search(r"[\x00-\x1f]", path):
        raise BlockedRequest("invalid path")
    parsed = urlparse(path)
    if parsed.scheme or parsed.netloc:
        raise BlockedRequest("path must not contain a scheme or host")
    if _deny_path_re().search(parsed.path):
        raise BlockedRequest(
            f"path '{parsed.path[:120]}' matches the state-changing denylist and is refused")
    return path


def check_params_allowed(params: dict | None):
    if params is None:
        return {}
    if not isinstance(params, dict) or len(params) > 25:
        raise BlockedRequest("params must be an object with at most 25 entries")
    deny = re.compile(DEFAULT_DENY_PARAMS, re.I)
    clean = {}
    for k, v in params.items():
        if not isinstance(k, str) or not k or len(k) > 100:
            raise BlockedRequest("invalid parameter name")
        if deny.match(k):
            raise BlockedRequest(f"parameter '{k}' is state-changing and is refused")
        if v is None:
            v = ""
        if not isinstance(v, (str, int, float)):
            raise BlockedRequest(f"parameter '{k}' must be a scalar")
        v = str(v)
        if len(v) > 500:
            raise BlockedRequest(f"parameter '{k}' value too long")
        clean[k] = v
    return clean


ACTION_QUERY_RE = re.compile(
    r"(?:^|[?&])[^=&]*(?:action|do|op|cmd|mode|task)=(?:[^&]*)(?:delete|remove|drop|reset|logout|"
    r"update|create|add|save|edit|buy|order|approve|confirm|unsubscribe)", re.I)


def query_is_state_changing(query: str) -> bool:
    return bool(query and (ACTION_QUERY_RE.search(query) or
                           re.search(r"(?:^|&)(password_new|password_conf|delete|remove|logout)=", query, re.I)))


def check_submission_safe(params: dict, tested: str):
    """Refuse probes whose other form fields indicate a data-writing action."""
    for k, v in params.items():
        if k == tested:
            continue
        if STATE_CHANGING_SUBMIT.search(str(v)) or re.match(r"^(btn)?(sign|post|comment|save|add|create|send|register|buy|order|publish|delete)", k, re.I):
            raise BlockedRequest(
                f"field '{k}'='{str(v)[:40]}' looks like a data-writing submission; active probes "
                "are refused on forms that store data (stored XSS / content creation is not tested)")


ANONYMOUS = "__anonymous__"  # pseudo-account: a session that never logs in


def _read_auth_file():
    path = os.environ.get("VAPT_AUTH_CONFIG", "").strip()
    if not path:
        return None
    try:
        return json.loads(Path(path).read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise SessionError(f"cannot read VAPT_AUTH_CONFIG: {type(exc).__name__}") from None


def default_account() -> str | None:
    raw = _read_auth_file()
    if not raw:
        return None
    if raw.get("accounts"):
        return raw.get("default_account") or next(iter(raw["accounts"]))
    return raw.get("account_name") or "default"


def load_auth_config(account: str | None = None) -> dict | None:
    """Operator auth config. Single-account files work as before (account 'default').
    Multi-account files: {"login_path": ..., ..., "accounts": {"admin": {"username": ...,
    "password_env": ..., "role": "admin"}, "user1": {...}}, "default_account": "admin"}."""
    raw = _read_auth_file()
    if not raw:
        return None
    if account == ANONYMOUS:
        return None
    if raw.get("accounts"):
        accounts = raw["accounts"]
        if not isinstance(accounts, dict):
            raise SessionError("auth config 'accounts' must be an object of named accounts")
        name = account or raw.get("default_account") or next(iter(accounts))
        if name not in accounts:
            raise SessionError(f"auth config has no account named '{name}'")
        cfg = {k: v for k, v in raw.items() if k not in ("accounts", "default_account")}
        cfg.update(accounts[name])
        cfg["account"] = name
        cfg["accounts_declared"] = list(accounts)
    else:
        name = raw.get("account_name") or "default"
        if account not in (None, name):
            raise SessionError(f"auth config has no account named '{account}'")
        cfg = dict(raw, account=name, accounts_declared=[name])
    if cfg.get("type", "form") not in ("form", "json"):
        raise SessionError("auth config type must be 'form' or 'json'")
    for key in ("login_path", "username_field", "password_field", "username"):
        if not cfg.get(key):
            raise SessionError(f"auth config missing '{key}'")
    if not cfg.get("password") and cfg.get("password_env"):
        cfg["password"] = os.environ.get(cfg["password_env"], "")
    if not cfg.get("password"):
        raise SessionError("auth config has no password (set 'password' or 'password_env')")
    return cfg


def describe_auth_config() -> dict:
    """Non-secret description that may be shown to the model."""
    try:
        cfg = load_auth_config()
    except SessionError as exc:
        return {"configured": False, "error": str(exc)}
    if not cfg:
        return {"configured": False}
    raw = _read_auth_file() or {}
    roles = {n: (a or {}).get("role", "") for n, a in (raw.get("accounts") or {}).items()} \
        or {cfg["account"]: raw.get("role", "")}
    return {"configured": True, "type": cfg.get("type", "form"), "login_path": cfg["login_path"],
            "preset_cookies": sorted((cfg.get("cookies") or {}).keys()),
            "accounts": roles, "default_account": cfg["account"],
            "note": "credentials are operator-held; use web_login(account=...) to log in as a named account"}


_rate_lock = threading.Lock()
_rate_next = [0.0]


def throttle():
    """Process-wide request pacing from the engagement's rate_limit_rps
    (VAPT_RATE_LIMIT_RPS, set by the operator launcher; default 10 rps)."""
    try:
        rps = float(os.environ.get("VAPT_RATE_LIMIT_RPS", "10"))
    except ValueError:
        rps = 10.0
    if rps <= 0:
        return
    with _rate_lock:
        now = time.monotonic()
        wait = _rate_next[0] - now
        _rate_next[0] = max(now, _rate_next[0]) + 1.0 / rps
    if wait > 0:
        time.sleep(wait)


_ID_KEY = re.compile(r"^(id|[a-z]*_?id|[a-z]*Id|bid|uid|basket|cart|account|profile)$")


def _own_object_ids(obj, prefix="", depth=0) -> dict:
    """Integer identifiers in the operator's OWN login response (e.g. user id, basket id).
    Only small integers under id-like keys are returned: never tokens, emails or names."""
    out = {}
    if depth > 3 or not isinstance(obj, dict):
        return out
    for k, v in obj.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict):
            out.update(_own_object_ids(v, key + ".", depth + 1))
        elif isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 10**9 and _ID_KEY.match(str(k)):
            out[key] = v
    return dict(list(out.items())[:10])


class WebSession:
    """One cookie jar per (protocol, ip, port) for the lifetime of the MCP server."""

    def __init__(self, dest: dict, protocol: str, port: int, account: str | None = None):
        self.account = account
        self.dest = dest
        self.protocol = protocol
        self.port = port
        self.host_header = dest.get("hostname") or dest["ip"]
        default = 443 if protocol == "https" else 80
        hostport = dest["ip"] if port == default else f"{dest['ip']}:{port}"
        if ":" in dest["ip"] and port == default:
            hostport = f"[{dest['ip']}]"
        elif ":" in dest["ip"]:
            hostport = f"[{dest['ip']}]:{port}"
        self.base = f"{protocol}://{hostport}"  # connection target: the validated (pinned) IP
        # What a user/browser/PoC addresses: the authorized hostname (lab hosts such as
        # *.web-security-academy.net need it for TLS SNI and virtual hosting).
        name = dest.get("hostname")
        self.public_base = (f"{protocol}://{name}" + ("" if port == default else f":{port}")) if name else self.base
        self.cookies: dict[str, str] = {}
        self.cookie_attrs: dict[str, dict] = {}
        self.bearer: str | None = None
        self.authenticated = False
        self.login_count = 0
        self.lock = threading.Lock()
        self.client = httpx.Client(follow_redirects=False, verify=False, timeout=20.0,
                                   headers={"User-Agent": USER_AGENT})

    # ------------------------------------------------------------------ raw
    def _cookie_header(self):
        return "; ".join(f"{k}={v}" for k, v in self.cookies.items())

    def _absorb(self, resp: httpx.Response):
        for raw in resp.headers.get_list("set-cookie"):
            m = re.match(r"\s*([^=;\s]+)=([^;]*)", raw)
            if m:
                name, value = m.group(1), m.group(2)
                attrs = {}
                for part in raw.split(";")[1:]:
                    k, _, v = part.strip().partition("=")
                    attrs[k.lower()] = v or True
                self.cookie_attrs[name] = attrs  # flags only (HttpOnly/Secure/SameSite)
                if value in ("deleted", "") and name in self.cookies:
                    self.cookies.pop(name, None)
                else:
                    self.cookies[name] = value

    def raw(self, method: str, path: str, params=None, data=None, enforce_denylist=True, json_body=None,
            extra_headers=None):
        if enforce_denylist:
            check_path_allowed(path)
        url = urljoin(self.base + "/", path.lstrip("/")) if not path.startswith("/") else self.base + path
        if params:
            url += ("&" if "?" in url else "?") + urlencode(params)
        headers = {"Host": self.host_header if self.port in (80, 443) else f"{self.host_header}:{self.port}"}
        if self.cookies:
            headers["Cookie"] = self._cookie_header()
        if self.bearer:
            headers["Authorization"] = f"Bearer {self.bearer}"
        for k, v in (extra_headers or {}).items():  # probe-controlled, e.g. Origin
            if k.lower() not in ("host", "cookie", "authorization", "content-length"):
                headers[k] = v
        if method == "POST" and json_body is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(json_body)
        elif method == "POST":
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            body = urlencode(data or {})
        else:
            body = None
        throttle()
        start = time.monotonic()
        ext = {"sni_hostname": self.dest["hostname"]} if self.protocol == "https" and self.dest.get("hostname") else None
        resp = self.client.request(method, url, headers=headers, content=body, extensions=ext)
        elapsed = time.monotonic() - start
        self._absorb(resp)
        return resp, elapsed

    # ---------------------------------------------------------------- login
    def login(self) -> dict:
        if self.account == ANONYMOUS:
            raise SessionError("the anonymous session never logs in")
        cfg = load_auth_config(self.account)
        if not cfg:
            raise SessionError("no auth config (VAPT_AUTH_CONFIG) is set by the operator")
        if cfg.get("type") == "json":
            return self._login_json(cfg)
        with self.lock:
            self.cookies = {}
            for k, v in (cfg.get("cookies") or {}).items():
                self.cookies[str(k)] = str(v)
            login_path = cfg["login_path"]
            resp, _ = self.raw("GET", login_path, enforce_denylist=False)
            fields = dict(cfg.get("submit_fields") or {})
            csrf_found = False
            if cfg.get("csrf_field"):
                soup = BeautifulSoup(resp.text, "html.parser")
                tag = soup.find("input", attrs={"name": cfg["csrf_field"]})
                if tag and tag.get("value"):
                    fields[cfg["csrf_field"]] = tag["value"]
                    csrf_found = True
            fields[cfg["username_field"]] = cfg["username"]
            fields[cfg["password_field"]] = cfg["password"]
            resp, _ = self.raw("POST", login_path, data=fields, enforce_denylist=False)
            # Follow up to 3 same-origin redirects to land on the post-login page.
            for _ in range(3):
                loc = resp.headers.get("location")
                if resp.status_code not in (301, 302, 303, 307, 308) or not loc:
                    break
                p = urlparse(loc)
                if p.netloc and p.hostname not in (self.dest["ip"], self.dest.get("hostname")):
                    break
                nxt = p.path or "/"
                if not nxt.startswith("/"):
                    nxt = urlparse(urljoin(self.base + login_path, loc)).path
                if p.query:
                    nxt += "?" + p.query
                resp, _ = self.raw("GET", nxt, enforce_denylist=False)
            # preset cookies (e.g. lab security level) win over server defaults
            for k, v in (cfg.get("cookies") or {}).items():
                self.cookies[str(k)] = str(v)
            marker = cfg.get("success_marker")
            body = resp.text[:MAX_BODY]
            ok = (marker in body) if marker else resp.status_code == 200
            self.authenticated = bool(ok)
            self.login_count += 1
            return {
                "authenticated": self.authenticated,
                "login_path": login_path,
                "csrf_token_found": csrf_found,
                "final_status": resp.status_code,
                "session_cookie_names": sorted(self.cookies),
                "success_marker_found": bool(ok),
            }

    def _login_json(self, cfg) -> dict:
        """JSON API login (SPAs): POST {user, password}, keep the returned token as a
        Bearer header and (optionally) a cookie. The token is never returned."""
        with self.lock:
            self.cookies = {str(k): str(v) for k, v in (cfg.get("cookies") or {}).items()}
            self.bearer = None
            body = {cfg["username_field"]: cfg["username"], cfg["password_field"]: cfg["password"]}
            resp, _ = self.raw("POST", cfg["login_path"], json_body=body, enforce_denylist=False)
            token = None
            try:
                own_ids = _own_object_ids(resp.json())
            except ValueError:
                own_ids = {}
            self.own_ids = own_ids
            try:
                data = resp.json()
                for part in cfg.get("token_json_path", "token").split("."):
                    data = data[part]
                token = data if isinstance(data, str) else None
            except (ValueError, KeyError, TypeError):
                token = None
            if token:
                self.bearer = token
                if cfg.get("token_cookie"):
                    self.cookies[cfg["token_cookie"]] = token
            self.authenticated = bool(token)
            self.login_count += 1
            return {"authenticated": self.authenticated, "login_path": cfg["login_path"],
                    "auth_type": "json", "final_status": resp.status_code,
                    "bearer_token_obtained": bool(token),
                    "own_object_ids": own_ids,
                    "session_cookie_names": sorted(self.cookies)}

    def looks_logged_out(self, resp: httpx.Response) -> bool:
        """True when the app bounced the request to its login page."""
        if resp.status_code not in (301, 302, 303, 307):
            return False
        loc = resp.headers.get("location", "").lower()
        try:
            cfg = load_auth_config(None if self.account == ANONYMOUS else self.account) \
                or (load_auth_config() if self.account == ANONYMOUS else None)
        except SessionError:
            cfg = None
        if cfg:
            marker = (cfg.get("logged_out_marker") or cfg["login_path"].rsplit("/", 1)[-1]).lower()
            return marker in loc
        return "login" in loc or "signin" in loc

    def request(self, method, path, params=None, data=None, json_body=None, extra_headers=None):
        """Request with automatic re-login once if an established session expired."""
        resp, elapsed = self.raw(method, path, params, data, json_body=json_body, extra_headers=extra_headers)
        relogin = False
        expired = self.looks_logged_out(resp) or (
            self.bearer and resp.status_code == 401
            and path.split("?")[0] != ((load_auth_config(self.account) or {}).get("login_path")))
        if self.authenticated and expired:
            self.login()
            relogin = True
            resp, elapsed = self.raw(method, path, params, data, json_body=json_body,
                                     extra_headers=extra_headers)
        return resp, elapsed, relogin


_sessions: dict[tuple, WebSession] = {}
_sessions_lock = threading.Lock()


def get_session(dest: dict, protocol: str, port: int | None, account: str | None = None) -> WebSession:
    """One session per (origin, account). account=None -> the default account."""
    if protocol not in ("http", "https"):
        raise ValueError("protocol must be http or https")
    port = int(port or (443 if protocol == "https" else 80))
    if not 1 <= port <= 65535:
        raise ValueError("invalid port")
    if account != ANONYMOUS:
        try:
            account = account or default_account()
        except SessionError:
            account = None
    key = (protocol, dest["ip"], port, dest.get("hostname"), account)
    with _sessions_lock:
        if key not in _sessions:
            _sessions[key] = WebSession(dest, protocol, port, account)
        return _sessions[key]


def _default_sessions(ip, port, protocol):
    try:
        acct = default_account()
    except SessionError:
        acct = None
    for (proto, sip, sport, _, a), sess in list(_sessions.items()):
        if proto == protocol and sip == ip and sport == port and a == acct:
            yield sess


def auth_headers_for(ip: str, port: int | None, protocol: str) -> dict:
    """Cookie / Authorization headers of the DEFAULT account's session (crawler, browser)."""
    port = int(port or (443 if protocol == "https" else 80))
    for sess in _default_sessions(ip, port, protocol):
        if True:
            h = {}
            if sess.cookies:
                h["Cookie"] = sess._cookie_header()
            if sess.bearer:
                h["Authorization"] = f"Bearer {sess.bearer}"
            return h
    return {}


def cookie_header_for(ip: str, port: int | None, protocol: str) -> str | None:
    """Cookie header of an existing authenticated session (for the crawler)."""
    port = int(port or (443 if protocol == "https" else 80))
    for sess in _default_sessions(ip, port, protocol):
        if sess.cookies:
            return sess._cookie_header()
    return None


def redact_headers(headers: dict) -> dict:
    out = {}
    for k, v in headers.items():
        lk = k.lower()
        if lk in ("authorization", "proxy-authorization", "x-api-key", "x-auth-token"):
            out[k] = "[REDACTED]"
        elif lk in ("cookie", "set-cookie"):
            out[k] = re.sub(r"=([^;,\s]+)", "=[REDACTED]", str(v))
        else:
            out[k] = redact_text(str(v))[:300]
    return out


_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_SECRET_FIELD_RE = re.compile(
    r'("?(?:[a-z_]*(?:password|passwd|secret|api_?key|private_?key|card_?number|cvv)[a-z_]*|'
    r'pwd|ssn|token|access_token|refresh_token|totp_?secret|'
    r'session(?:id)?|authorization)"?\s*[:=]\s*)("[^"]*"|[^\s&,;<"}]+)', re.I)
_PASSWD_LINE_RE = re.compile(r"^(?!root:)[a-z_][a-z0-9_-]*:[^:\n]*:\d+:\d+:[^\n]*$", re.M)
_HASH_RE = re.compile(r"\b[a-f0-9]{32}\b|\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}")


def operator_secret_values() -> list[str]:
    """Every credential value the operator configured (passwords of all accounts, preset
    cookie values). Used to scrub them from anything stored or sent to the model, even
    when the target itself echoes them (e.g. an API spec using a real password as example)."""
    vals = set()
    common = {"password", "admin", "user", "test", "guest", "root", "true", "false", "low",
              "medium", "high", "impossible", "default"}
    raw = _read_auth_file() or {}
    for name in [None, *((raw.get("accounts") or {}).keys())]:
        try:
            cfg = load_auth_config(name) or {}
        except Exception:
            continue
        if cfg.get("password"):
            vals.add(str(cfg["password"]))
        vals |= {str(v) for v in (cfg.get("cookies") or {}).values()}
        common |= {str(cfg.get(k, "")).lower() for k in ("username_field", "password_field", "csrf_field")}
    # A value that is also an ordinary word/field name (lab defaults such as 'password')
    # cannot be scrubbed by value without corrupting requests; it is never inserted by the
    # agent either (credentials are only read from the environment at login).
    return sorted((v for v in vals if len(v) >= 4 and v.lower() not in common), key=len, reverse=True)


def scrub_credentials(text: str) -> str:
    if not isinstance(text, str) or not text:
        return text
    for v in operator_secret_values():
        if v in text:
            text = text.replace(v, "[REDACTED-CREDENTIAL]")
    return text


def scrub_obj(v):
    if isinstance(v, str):
        return scrub_credentials(v)
    if isinstance(v, list):
        return [scrub_obj(x) for x in v]
    if isinstance(v, dict):
        return {k: scrub_obj(x) for k, x in v.items()}
    return v


def redact_text(text: str) -> str:
    """Mask secrets in stored evidence: JWTs, password/token fields, password hashes,
    and all /etc/passwd entries except the first 'root' line kept as proof."""
    text = scrub_credentials(text)
    text = _JWT_RE.sub("[REDACTED-JWT]", text)
    text = _SECRET_FIELD_RE.sub(lambda m: m.group(1) + '"[REDACTED]"', text)
    text = _HASH_RE.sub("[REDACTED-HASH]", text)
    if "root:" in text and ":0:0:" in text:
        text = _PASSWD_LINE_RE.sub("[redacted passwd entry]", text)
    return text
