"""Engagement record, authorization guard and tamper-evident audit log.

The allowlist says *where* the tool may connect. The engagement record says
*who authorized it, for what, and until when*. Every network tool calls
``authorize_call`` before it does anything.

ENGAGEMENT_FILE (JSON), required in assessment mode:
{
  "id": "ENG-2026-001",
  "mode": "assessment",
  "client": "Example Ltd",
  "owner": "Jane Doe <jane@example.com>",
  "authorization_ref": "Signed SoW #1234, 2026-11-01",
  "targets": ["203.0.113.10", "198.51.100.0/28", "app.example.com"],
  "start": "2026-11-13T08:00:00+00:00",
  "end":   "2026-11-20T18:00:00+00:00",
  "allowed_tools": ["nmap_scan", "http_enum", "tls_check", "nuclei_scan"]
}

In ctf mode the file is optional; without it a lab engagement is synthesized
from TARGET_ALLOWLIST / TARGET_HOST_ALLOWLIST.
"""
import hashlib
import ipaddress
import json
import os
import re
import threading
try:
    import fcntl
except ImportError:  # Windows: in-process lock only
    fcntl = None
from datetime import datetime, timezone
from pathlib import Path

from scope_manager import (
    ScopeError,
    get_allowed_hosts,
    get_allowed_networks,
    resolve_destination,
)

ALL_TOOLS = {"nmap_scan", "http_enum", "tls_check", "nuclei_scan"}

MSF_READ_ONLY_TOOLS = {
    "msf_search_modules",
    "msf_module_info",
    "msf_host_info",
    "msf_service_info",
    "msf_vulnerability_info",
    "msf_module_results",
    "msf_session_list",
}

# Execution is opt-in per exact module name via MSF_MODULE_ALLOWLIST.
MSF_LAB_TOOLS = MSF_READ_ONLY_TOOLS | {
    "msf_module_check",
    "msf_module_execute",
}

VULN_READ_ONLY_TOOLS = {
    "endpoint_discovery",
    "web_crawl",
    "browser_surface_audit",
    "burp_evidence_read",
    "sqli_passive_scan",
    "xss_passive_scan",
    "idor_passive_check",
    "ssrf_passive_check",
    "auth_passive_check",
    "session_passive_check",
    "jwt_passive_check",
    "upload_passive_check",
    "api_passive_scan",
    "api_spec_import",
    "discover_owned_objects",
    "web_login",
    "csrf_passive_check",
}

VULN_ACTIVE_TOOLS = VULN_READ_ONLY_TOOLS | {
    "sqli_active_probe",
    "xss_active_inject",
    "idor_active_probe",
    "ssrf_active_probe",
    "auth_active_bypass_attempt",
    "session_active_fixation_test",
    "jwt_active_forgery_test",
    "upload_active_bypass_attempt",
    "cmdi_active_probe",
    "lfi_active_probe",
    "open_redirect_probe",
    "cors_misconfig_probe",
    "graphql_probe",
    "data_exposure_probe",
}


TOOL_ACTION = {
    "nmap_scan": "discover",
    "http_enum": "enumerate",
    "tls_check": "assess",
    "nuclei_scan": "assess",
}

_lock = threading.Lock()
_call_count = 0


def _parse_time(value, field):
    try:
        dt = datetime.fromisoformat(value)
    except (TypeError, ValueError) as exc:
        raise ScopeError(f"Engagement field '{field}' is not an ISO timestamp.") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def load_engagement(mode):
    path = os.environ.get("ENGAGEMENT_FILE", "").strip()

    if not path:
        if mode == "assessment":
            raise ScopeError(
                "Assessment mode requires ENGAGEMENT_FILE (authorization record)."
            )
        targets = [str(n) for n in get_allowed_networks()] + sorted(get_allowed_hosts())
        return {
            "id": "CTF-LAB",
            "mode": "ctf",
            "owner": "lab",
            "authorization_ref": "ctf/lab environment",
            "targets": targets,
            "start": None,
            "end": None,
            "allowed_tools": sorted(ALL_TOOLS),
            "allowed_msf_tools": sorted(MSF_LAB_TOOLS),
            "allowed_vuln_tools": sorted(VULN_ACTIVE_TOOLS),
        }

    try:
        data = json.loads(Path(path).read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise ScopeError(f"Cannot read engagement file: {exc}") from exc

    if data.get("mode") != mode:
        raise ScopeError(
            f"Engagement is for mode '{data.get('mode')}', run is '{mode}'."
        )
    if mode == "assessment":
        for key in ("id", "owner", "authorization_ref", "targets", "start", "end"):
            if not data.get(key):
                raise ScopeError(f"Engagement field '{key}' is required.")
    data.setdefault("allowed_tools", sorted(ALL_TOOLS))
    # Assessment engagements must explicitly opt in to execution tools.
    data.setdefault("allowed_msf_tools", sorted(MSF_READ_ONLY_TOOLS))
    data.setdefault("allowed_vuln_tools", sorted(VULN_READ_ONLY_TOOLS))
    return data


ACTIVE_ENGAGEMENT_FIELDS = ("id", "owner", "authorization_ref", "targets", "start", "end",
                            "allowed_ports", "rate_limit_rps", "allowed_techniques",
                            "state_changing_tests", "auth_scope")


def validate_active_engagement(data: dict) -> dict:
    """Active testing needs an EXPLICIT authorization record: hosts, ports, window,
    permitted techniques, request rate, authentication scope and whether
    state-changing tests are permitted. Missing or malformed -> refused."""
    missing = [k for k in ACTIVE_ENGAGEMENT_FIELDS if k not in data]
    if missing:
        raise ScopeError("Active testing requires these engagement fields: " + ", ".join(missing))
    ports = data["allowed_ports"]
    if not isinstance(ports, list) or not ports or not all(isinstance(p, int) and 0 < p < 65536 for p in ports):
        raise ScopeError("Engagement 'allowed_ports' must be a non-empty list of port numbers.")
    rate = data["rate_limit_rps"]
    if not isinstance(rate, (int, float)) or isinstance(rate, bool) or not 0 < rate <= 50:
        raise ScopeError("Engagement 'rate_limit_rps' must be a number in (0, 50].")
    if not isinstance(data["state_changing_tests"], bool):
        raise ScopeError("Engagement 'state_changing_tests' must be true or false.")
    tech = data["allowed_techniques"]
    if not isinstance(tech, list) or not all(isinstance(t, str) and ":" in t for t in tech):
        raise ScopeError("Engagement 'allowed_techniques' must list 'tool:technique' pairs.")
    if not isinstance(data["auth_scope"], list):
        raise ScopeError("Engagement 'auth_scope' must list the account names that may be used ([] = none).")
    _parse_time(data["start"], "start")
    _parse_time(data["end"], "end")
    return data


def _check_port(engagement, args, tool=None):
    """Enforce allowed_ports when the engagement defines it."""
    allowed = engagement.get("allowed_ports")
    if not allowed:
        return
    if tool == "nmap_scan" and not args.get("ports"):
        raise ScopeError(f"This engagement limits ports to {allowed}: call nmap_scan with explicit ports.")
    ports = []
    if args.get("port") not in (None, ""):
        ports.append(args["port"])
    elif args.get("protocol") in ("http", "https"):
        ports.append(443 if args["protocol"] == "https" else 80)
    for chunk in str(args.get("ports") or "").split(","):
        chunk = chunk.strip()
        if "-" in chunk:
            a, _, b = chunk.partition("-")
            if a.isdigit() and b.isdigit():
                if int(b) - int(a) > 2000:
                    raise ScopeError("Port range too large for this engagement.")
                ports += list(range(int(a), int(b) + 1))
        elif chunk.isdigit():
            ports.append(chunk)
    for p in ports:
        try:
            p = int(p)
        except (TypeError, ValueError):
            raise ScopeError("Invalid port argument.") from None
        if p not in allowed:
            raise ScopeError(f"Port {p} is not in the engagement's allowed_ports {allowed}.")


def _target_in_engagement(engagement, dest):
    """Check both the name the model gave and the IP it resolves to."""
    names = {dest["target"]}
    ip = ipaddress.ip_address(dest["ip"])

    for entry in engagement["targets"]:
        entry = entry.strip().lower().rstrip(".")
        if entry in names:
            return True
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if ip.version == net.version and ip in net:
            return True
    return False


def audit(event: dict):
    """Append-only JSONL, each line hashes the previous one (tamper-evident)."""
    path = Path(os.environ.get("AUDIT_LOG", "audit.log.jsonl"))
    with _lock, path.open("a+") as fh:
        if fcntl:  # several runs may append at once
            fcntl.flock(fh, fcntl.LOCK_EX)
        fh.seek(0)
        lines = fh.read().splitlines()
        prev = json.loads(lines[-1]).get("hash") if lines else "0" * 64
        event = {"ts": datetime.now(timezone.utc).isoformat(), **event, "prev": prev}
        body = json.dumps(event, sort_keys=True)
        event["hash"] = hashlib.sha256(body.encode()).hexdigest()
        fh.write(json.dumps(event, sort_keys=True) + "\n")


def verify_audit_chain(path=None):
    path = Path(path or os.environ.get("AUDIT_LOG", "audit.log.jsonl"))
    prev = "0" * 64
    for n, line in enumerate(path.read_text().splitlines(), 1):
        event = json.loads(line)
        claimed = event.pop("hash")
        if event.get("prev") != prev:
            return False, n
        if hashlib.sha256(json.dumps(event, sort_keys=True).encode()).hexdigest() != claimed:
            return False, n
        prev = claimed
    return True, None


def authorize_call(tool: str, target: str, args: dict | None = None) -> dict:
    """Single gate every network tool must pass. Returns the resolved destination.

    The mode comes from the VAPT_MODE environment of the MCP server process,
    which the host sets when it spawns the server. The model cannot change it.
    """
    global _call_count
    mode = os.environ.get("VAPT_MODE", "assessment")
    args = args or {}
    engagement_id = None

    try:
        if tool not in ALL_TOOLS:
            raise ScopeError(f"Unknown tool '{tool}'.")

        engagement = load_engagement(mode)
        engagement_id = engagement["id"]

        if tool not in engagement["allowed_tools"]:
            raise ScopeError(f"Tool '{tool}' is not allowed by this engagement.")

        if engagement["start"] and engagement["end"]:
            now = datetime.now(timezone.utc)
            if not (_parse_time(engagement["start"], "start") <= now
                    <= _parse_time(engagement["end"], "end")):
                raise ScopeError("Outside the engagement time window.")

        limit = int(os.environ.get("MAX_TOOL_CALLS", "40"))
        with _lock:
            _call_count += 1
            if _call_count > limit:
                raise ScopeError(f"Tool call budget ({limit}) exhausted for this run.")

        dest = resolve_destination(target, mode, TOOL_ACTION[tool])

        if not _target_in_engagement(engagement, dest):
            raise ScopeError(f"Target {dest['target']} is not in the engagement scope.")
        _check_port(engagement, args, tool)

    except ScopeError as exc:
        audit({"engagement": engagement_id, "mode": mode, "tool": tool,
               "target": str(target)[:200], "args": args,
               "outcome": "denied", "reason": str(exc)})
        raise

    audit({"engagement": engagement_id, "mode": mode, "tool": tool,
           "target": dest["target"], "ip": dest["ip"], "args": args,
           "outcome": "allowed"})
    return dest


def reset_call_budget():
    """For tests."""
    global _call_count
    _call_count = 0


def authorize_msf_call(tool: str, target: str, args: dict | None = None, mode: str | None = None) -> dict:
    """Authorize a read-only Metasploit request and constrain DB queries.

    The target is supplied by the host from the original engagement request,
    never taken from model-controlled tool arguments.
    Returns sanitized arguments safe to pass to the Metasploit MCP server.
    """
    global _call_count
    mode = mode or os.environ.get("VAPT_MODE", "assessment")
    args = args or {}
    engagement_id = None
    safe_args = {}

    try:
        if tool not in MSF_LAB_TOOLS:
            raise ScopeError(f"Metasploit tool '{tool}' is not permitted.")

        if not isinstance(args, dict):
            raise ScopeError("Metasploit arguments must be an object.")

        engagement = load_engagement(mode)
        engagement_id = engagement["id"]

        allowed = engagement.get("allowed_msf_tools", [])
        if tool not in allowed:
            raise ScopeError(
                f"Metasploit tool '{tool}' is not allowed by this engagement."
            )

        if engagement.get("start") and engagement.get("end"):
            now = datetime.now(timezone.utc)
            if not (_parse_time(engagement["start"], "start") <= now
                    <= _parse_time(engagement["end"], "end")):
                raise ScopeError("Outside the engagement time window.")

        dest = resolve_destination(target, mode, "assess")
        if not _target_in_engagement(engagement, dest):
            raise ScopeError(
                f"Target {dest['target']} is not in the engagement scope."
            )
        _check_port(engagement, args)

        # Module execution is limited to exact names explicitly configured
        # by the operator. Model-supplied target addresses are never trusted.
        if tool in {"msf_module_check", "msf_module_execute"}:
            module_type = args.get("type")
            name = args.get("name")
            options = args.get("options", {})

            if module_type not in {"exploit", "auxiliary"}:
                raise ScopeError("Only exploit and auxiliary modules are permitted.")
            if not isinstance(name, str) or not name.strip() or len(name) > 500:
                raise ScopeError("Invalid Metasploit module name.")
            if not isinstance(options, dict):
                raise ScopeError("Metasploit module options must be an object.")


            safe_options = {}
            blocked = {"RHOST", "RHOSTS_FILE", "PROXIES", "CHOST"}
            for key, value in options.items():
                if not isinstance(key, str) or not key or len(key) > 100:
                    raise ScopeError("Invalid Metasploit option name.")
                if key.upper() in blocked:
                    raise ScopeError(f"Metasploit option '{key}' is not permitted.")
                if not (value is None or isinstance(value, (str, int, float, bool))):
                    raise ScopeError("Metasploit option values must be scalar.")
                if isinstance(value, str) and len(value) > 1024:
                    raise ScopeError("Metasploit option value is too long.")
                if key.upper() != "RHOSTS":
                    safe_options[key] = value

            # Never trust a model-supplied target.
            safe_options["RHOSTS"] = dest["ip"]
            safe_args = {
                "type": module_type,
                "name": name.strip(),
                "options": safe_options,
            }

        elif tool == "msf_module_results":
            job_uuid = args.get("uuid")
            if not isinstance(job_uuid, str) or not re.fullmatch(r"[A-Za-z0-9]{24}", job_uuid):
                raise ScopeError("Invalid Metasploit job UUID.")
            safe_args = {"uuid": job_uuid}

        # Only accept the arguments relevant to each read-only operation.
        elif tool == "msf_search_modules":
            query = args.get("query")
            if not isinstance(query, str) or not query.strip() or len(query) > 500:
                raise ScopeError("Metasploit search requires a query of 1-500 characters.")
            safe_args = {
                "query": query.strip(),
                "limit": min(max(int(args.get("limit", 20)), 1), 25),
                "offset": 0,
            }

        elif tool == "msf_module_info":
            module_type = args.get("type")
            name = args.get("name")
            if module_type not in {
                "exploit", "auxiliary", "post", "payload",
                "encoder", "evasion", "nop"
            }:
                raise ScopeError("Invalid Metasploit module type.")
            if not isinstance(name, str) or not name.strip() or len(name) > 500:
                raise ScopeError("Invalid Metasploit module name.")
            safe_args = {"type": module_type, "name": name.strip()}

        elif tool == "msf_host_info":
            safe_args = {
                "workspace": "default",
                "addresses": dest["ip"],
                "only_up": True,
                "limit": min(max(int(args.get("limit", 100)), 1), 100),
                "offset": 0,
            }

        elif tool == "msf_service_info":
            safe_args = {
                "workspace": "default",
                "host": dest["ip"],
                "only_up": True,
                "limit": min(max(int(args.get("limit", 100)), 1), 100),
                "offset": 0,
            }

        elif tool == "msf_vulnerability_info":
            safe_args = {
                "workspace": "default",
                "host": dest["ip"],
                "limit": min(max(int(args.get("limit", 100)), 1), 100),
                "offset": 0,
            }

        limit = int(os.environ.get("MAX_TOOL_CALLS", "40"))
        with _lock:
            if _call_count >= limit:
                raise ScopeError(f"Tool call budget ({limit}) exhausted for this run.")
            _call_count += 1

    except (ScopeError, ValueError, TypeError) as exc:
        audit({
            "engagement": engagement_id,
            "mode": mode,
            "tool": tool,
            "target": str(target)[:200],
            "outcome": "denied",
            "reason": str(exc),
        })
        if isinstance(exc, ScopeError):
            raise
        raise ScopeError("Invalid Metasploit tool arguments.") from exc

    audit({
        "engagement": engagement_id,
        "mode": mode,
        "tool": tool,
        "target": dest["target"],
        "ip": dest["ip"],
        "args": safe_args,
        "outcome": "allowed",
    })
    return safe_args


def authorize_vuln_call(tool: str, target: str, args: dict | None = None, mode: str | None = None) -> dict:
    """Authorize a vulnerability-assessment tool call (passive or active tier).

    Passive tools (VULN_READ_ONLY_TOOLS) only need engagement-level class
    permission via allowed_vuln_tools. Active/exploitation-grade tools
    (the rest of VULN_ACTIVE_TOOLS) additionally require the exact
    "category:technique" pair to appear in VULN_ACTIVE_ALLOWLIST, an
    operator-controlled env var -- mirroring MSF_MODULE_ALLOWLIST.

    The target is supplied by the host from the original engagement request,
    never taken from model-controlled tool arguments.
    Returns sanitized arguments safe to pass to the underlying tool/session.
    """
    global _call_count
    mode = mode or os.environ.get("VAPT_MODE", "assessment")
    args = args or {}
    engagement_id = None
    safe_args = {}

    try:
        if tool not in VULN_ACTIVE_TOOLS:
            raise ScopeError(f"Vulnerability tool '{tool}' is not permitted.")

        if not isinstance(args, dict):
            raise ScopeError("Vulnerability tool arguments must be an object.")

        engagement = load_engagement(mode)
        engagement_id = engagement["id"]

        allowed = engagement.get("allowed_vuln_tools", [])
        if tool not in allowed:
            raise ScopeError(
                f"Vulnerability tool '{tool}' is not allowed by this engagement."
            )

        if engagement.get("start") and engagement.get("end"):
            now = datetime.now(timezone.utc)
            if not (_parse_time(engagement["start"], "start") <= now
                    <= _parse_time(engagement["end"], "end")):
                raise ScopeError("Outside the engagement time window.")

        dest = resolve_destination(target, mode, "assess")
        if not _target_in_engagement(engagement, dest):
            raise ScopeError(
                f"Target {dest['target']} is not in the engagement scope."
            )
        _check_port(engagement, args)

        # Active/exploitation-grade probes require an explicit second
        # key-turn: the exact technique must be named by the operator.
        if tool not in VULN_READ_ONLY_TOOLS:
            technique = args.get("technique")
            if not isinstance(technique, str) or not technique.strip() or len(technique) > 100:
                raise ScopeError("Invalid or missing 'technique' for an active vulnerability tool.")

            configured = {
                item.strip()
                for item in os.environ.get("VULN_ACTIVE_ALLOWLIST", "").split(",")
                if item.strip()
            }
            pair = f"{tool}:{technique.strip()}"
            if pair not in configured:
                raise ScopeError(
                    f"'{pair}' is not in VULN_ACTIVE_ALLOWLIST. Add it to the "
                    "operator-controlled allowlist before running this probe."
                )
            # The engagement itself must also permit the technique (both keys must turn).
            permitted = engagement.get("allowed_techniques")
            if permitted is not None and pair not in permitted and f"{tool}:*" not in permitted:
                raise ScopeError(f"'{pair}' is not in the engagement's allowed_techniques.")

            payload = args.get("payload")
            if payload is not None and (not isinstance(payload, str) or len(payload) > 2048):
                raise ScopeError("Invalid payload for active vulnerability tool.")

            safe_args = {
                "technique": technique.strip(),
                "payload": payload,
            }
        else:
            safe_args = {}

        # Never trust a model-supplied target/path; carry only what we resolved.
        safe_args["target"] = dest["target"]
        safe_args["ip"] = dest["ip"]
        safe_args["hostname"] = dest.get("hostname")
        if "path" in args:
            path = args["path"]
            if not isinstance(path, str) or len(path) > 2048:
                raise ScopeError("Invalid path argument.")
            safe_args["path"] = path
        for key in ("parameter", "method"):
            if key in args:
                value = args[key]
                if not isinstance(value, str) or len(value) > 100:
                    raise ScopeError(f"Invalid {key} argument.")
                safe_args[key] = value

        # Non-GET active probes are default-deny: a POST may write data. The operator
        # must list the exact path in the engagement's post_probe_paths.
        if tool not in VULN_READ_ONLY_TOOLS and str(args.get("method", "GET")).upper() != "GET":
            probe_path = str(args.get("path") or "/").split("?", 1)[0].split("#", 1)[0]
            allowed_posts = engagement.get("post_probe_paths") or []
            if probe_path not in allowed_posts:
                raise ScopeError(
                    f"{args.get('method')} probe on '{probe_path}' is not authorized: non-GET active "
                    "probes are only allowed on paths listed in the engagement's post_probe_paths.")

    except (ScopeError, ValueError, TypeError) as exc:
        audit({
            "engagement": engagement_id,
            "mode": mode,
            "tool": tool,
            "target": str(target)[:200],
            "outcome": "denied",
            "reason": str(exc),
        })
        if isinstance(exc, ScopeError):
            raise
        raise ScopeError("Invalid vulnerability tool arguments.") from exc

    limit = int(os.environ.get("MAX_TOOL_CALLS", "40"))
    with _lock:
        if _call_count >= limit:
            audit({
                "engagement": engagement_id,
                "mode": mode,
                "tool": tool,
                "target": dest["target"],
                "outcome": "denied",
                "reason": "call budget exhausted",
            })
            raise ScopeError(f"Tool call budget ({limit}) exhausted for this run.")
        _call_count += 1

    audit({
        "engagement": engagement_id,
        "mode": mode,
        "tool": tool,
        "target": dest["target"],
        "ip": dest["ip"],
        "args": safe_args,
        "outcome": "allowed",
    })
    return safe_args


def usable_techniques(tool: str, mode: str | None = None):
    """What the model may use, computed WITHOUT auditing or consuming budget (used to hide
    tools that every call would be refused for). Returns None = tool usable (no technique
    concept), a set = permitted techniques, or False = not usable in this run.
    The real gate is still authorize_call / authorize_vuln_call on every call."""
    try:
        engagement = load_engagement(mode or os.environ.get("VAPT_MODE", "assessment"))
    except Exception:
        return None
    if tool in VULN_ACTIVE_TOOLS:
        if tool not in engagement.get("allowed_vuln_tools", []):
            return False
        if tool in VULN_READ_ONLY_TOOLS:
            return None
        configured = {i.strip() for i in os.environ.get("VULN_ACTIVE_ALLOWLIST", "").split(",") if i.strip()}
        permitted = engagement.get("allowed_techniques")
        techs = {p.split(":", 1)[1] for p in configured if p.startswith(tool + ":")}
        if permitted is not None and f"{tool}:*" not in permitted:
            techs = {t for t in techs if f"{tool}:{t}" in permitted}
        return techs or False
    if tool in TOOL_ACTION:
        return None if tool in engagement.get("allowed_tools", []) else False
    return None
