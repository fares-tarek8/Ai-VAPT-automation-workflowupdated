"""Authorization / IDOR verification across operator-authorized accounts (read-only GET).

The same resource is requested as (1) the owner account, (2) a second authorized
account and (3) an anonymous session. An identity marker of the owner (by default the
owner account's username/email from the operator's auth config, or a short value the
model observed in the owner's response) decides:

  verified            owner sees marker, second account gets 2xx WITH the owner's marker,
                      anonymous does not  -> another user can read the owner's data
  detected_unverified second account gets the same 2xx content but no owner-identifying
                      marker is present (may be shared-by-design data)
  not_vulnerable      second account is denied / gets different data
  inconclusive        owner cannot read the resource, or anonymous can (public resource)

Only GET requests are sent; nothing is created, modified or deleted.
"""
from __future__ import annotations

import re
from difflib import SequenceMatcher

from active_checks import Probe, _normalize
from web_session import BlockedRequest, redact_headers, redact_text, throttle  # noqa: F401

RESOURCE = "_resource"  # placeholder parameter name: the object id lives in the path/query


class AuthzProbe(Probe):
    def __init__(self, sessions: dict, path: str, params: dict | None):
        super().__init__("idor_active_probe", "cross_account", sessions["owner"], path, "GET",
                         RESOURCE, params or {})
        self.sessions = sessions

    def send_as(self, who: str, label: str):
        sess = self.sessions[who]
        fields = {k: v for k, v in self.params.items() if k != RESOURCE}
        missing = [n for n in self.path_params if fields.get(n) in (None, "")]
        if missing:  # never guess an object id: an unfilled template would test nothing
            raise BlockedRequest(f"path parameter(s) {missing} need a value in params "
                                 f"(an object id/name owned by the owner account)")
        path = self._fill_path(fields)  # REST path parameters ('/books/{title}')
        resp, elapsed = sess.raw("GET", path, params=fields or None)
        body = resp.text[:256 * 1024]
        req = resp.request
        self.attempts.append({
            "label": f"{label} (as {who})", "payload": who, "session": who,
            "request": {"method": req.method, "target": req.url.raw_path.decode("ascii", "replace"),
                        "headers": redact_headers(dict(req.headers)), "body": ""},
            "response": {"status": resp.status_code, "headers": redact_headers(dict(resp.headers)),
                         "elapsed_s": round(elapsed, 3), "length": len(resp.content or b""),
                         "body": redact_text(body[:30000])},
            "relogin": False,
        })
        return resp, body


def _ok(r):
    return 200 <= r.status_code < 300


def access_control_probe(sessions: dict, path: str, params: dict | None, marker: str | None,
                         marker_source: str):
    p = AuthzProbe(sessions, path, params)
    ro, bo = p.send_as("owner", "owner account")
    if not _ok(ro) or sessions["owner"].looks_logged_out(ro):
        return p.result("inconclusive", f"owner account cannot read this resource (HTTP {ro.status_code}); "
                        "choose a resource the owner account can access")
    rx, bx = p.send_as("other", "second account")
    ra, ba = p.send_as("anonymous", "anonymous (no session)")
    sim = SequenceMatcher(None, _normalize(bo), _normalize(bx)).ratio() if _ok(rx) else 0.0
    anon_ok = _ok(ra) and not sessions["anonymous"].looks_logged_out(ra)
    anon_sim = SequenceMatcher(None, _normalize(bo), _normalize(ba)).ratio() if anon_ok else 0.0
    if anon_ok and anon_sim > 0.95:
        return p.result("inconclusive", "anonymous request returns the same content: the resource is public, "
                        "not an access-control boundary")
    marker_ok = bool(marker) and len(marker) >= 3
    in_owner = marker_ok and marker in bo
    in_other = marker_ok and _ok(rx) and marker in bx
    in_anon = marker_ok and marker in ba
    detail = (f"owner HTTP {ro.status_code} ({len(ro.content)} B); second account HTTP {rx.status_code} "
              f"({len(rx.content)} B, similarity {sim:.2f}); anonymous HTTP {ra.status_code}")
    if in_owner and in_other and not in_anon:
        i = bx.find(marker)
        proof = p.proof(
            [("owner", "owner", "request as owner account", None),
             ("other", "other", "same request as second account", None),
             ("anonymous", "anonymous", "same request without a session", None)],
            [{"type": "contains", "req": "owner", "text": marker, "expect": True},
             {"type": "status", "req": "other", "op": "<", "value": 300},
             {"type": "contains", "req": "other", "text": marker, "expect": True},
             {"type": "contains", "req": "anonymous", "text": marker, "expect": False}])
        proof["request_mode"] = "session"  # request value = which account's session to use
        proof["params"] = {k: v for k, v in p.params.items() if k != RESOURCE}
        proof["accounts"] = {"owner": getattr(sessions["owner"], "account", None),
                             "other": getattr(sessions["other"], "account", None)}
        return p.result(
            "verified",
            f"second authorized account read data identifying the owner ({marker_source} marker present): {detail}",
            redact_text(bx[max(0, i - 120): i + len(marker) + 120]),
            confirmation="anonymous session does not receive the owner's data, so the resource is "
                         "protected but not restricted to its owner (broken object-level authorization)",
            extra={"marker_source": marker_source, "proof": proof})
    if _ok(rx) and sim > 0.9 and not (marker_ok and in_owner and not in_other):
        why = ("no owner-identifying marker found in the response" if not in_owner
               else "marker check did not hold")
        return p.result("detected_unverified",
                        f"second account receives the same content as the owner ({why}); may be data "
                        f"shared with all authenticated users by design: {detail}")
    return p.result("not_vulnerable", f"second account does not receive the owner's data: {detail}")


_SECRETISH = re.compile(r"pass|pwd|secret|token|key|hash|card|cvv|ssn|otp", re.I)
_IDISH = re.compile(r"(^|_)(id|uuid|slug|name|title|key|number|ref|code)$|Id$|^(id|uuid|slug|title|name)", re.I)


def owned_records(data, identities: list[str], limit_scan=500):
    """Records (dicts) in a JSON document with a field exactly equal to one of the
    account's identities. Returns their identifier-like, non-secret scalar fields."""
    found, seen = [], 0
    idents = {i for i in identities if i and len(i) >= 2}

    def walk(node, depth=0):
        nonlocal seen
        if depth > 5 or seen > limit_scan:
            return
        if isinstance(node, list):
            for x in node:
                walk(x, depth + 1)
        elif isinstance(node, dict):
            seen += 1
            scal = {k: v for k, v in node.items() if isinstance(v, (str, int)) and not isinstance(v, bool)}
            match = [k for k, v in scal.items() if str(v) in idents and not _SECRETISH.search(k)]
            if match:
                ids = {k: v for k, v in scal.items()
                       if k not in match and _IDISH.search(k) and not _SECRETISH.search(k) and len(str(v)) <= 120}
                if ids:
                    found.append({"owner_field": match[0], "identifiers": ids})
            for v in node.values():
                if isinstance(v, (list, dict)):
                    walk(v, depth + 1)
    walk(data)
    return found, seen
