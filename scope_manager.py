"""Target and action validation.

Two layers of protection live here:

1. ``validate_target``      - cheap, no network. Used by the /analyze endpoint.
2. ``resolve_destination``  - used by every tool that touches the network.
   It returns the exact IP the tool must connect to, so DNS cannot change
   between the check and the connection (DNS rebinding).

Environment variables
---------------------
TARGET_ALLOWLIST        comma separated CIDRs/IPs   (required)
TARGET_HOST_ALLOWLIST   comma separated hostnames   (optional)
"""
import ipaddress
import os
import re
import socket
from typing import Literal

Mode = Literal["ctf", "assessment"]

# "assess" = detection-only vulnerability scanning (nuclei, TLS checks...).
# It is allowed in both modes. Exploitation is not offered in either mode.
CTF_ACTIONS = {"discover", "enumerate", "assess", "verify"}
ASSESSMENT_ACTIONS = {"discover", "enumerate", "assess", "verify"}

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$"
)


class ScopeError(ValueError):
    """Raised when a target or action is outside the permitted scope."""


def get_allowed_networks():
    raw = os.environ.get("TARGET_ALLOWLIST", "").strip()

    if not raw:
        raise ScopeError("TARGET_ALLOWLIST is missing. No targets are authorized.")

    networks = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError as exc:
            raise ScopeError(
                f"Invalid network entry in TARGET_ALLOWLIST: {item}"
            ) from exc

    if not networks:
        raise ScopeError("TARGET_ALLOWLIST is empty. No targets are authorized.")
    return networks


def get_allowed_hosts():
    raw = os.environ.get("TARGET_HOST_ALLOWLIST", "").strip()
    if not raw:
        return set()
    return {h.strip().lower().rstrip(".") for h in raw.split(",") if h.strip()}


def _ip_in_networks(address, networks):
    return any(
        address.version == n.version and address in n for n in networks
    )


def resolve_hostname(hostname):
    try:
        results = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ScopeError(f"DNS resolution failed for {hostname}") from exc

    addresses = {str(ipaddress.ip_address(r[4][0].split("%")[0])) for r in results}
    if not addresses:
        raise ScopeError("DNS returned no IP addresses.")
    return sorted(addresses)


def validate_resolved_ips(hostname, addresses, mode: Mode = "assessment"):
    """Every resolved address must be acceptable, not just the first one.

    assessment: addresses must be public (no hostname that points inward).
    ctf:        addresses must fall inside TARGET_ALLOWLIST (labs are private).
    """
    if not addresses:
        raise ScopeError("DNS returned no IP addresses.")

    networks = get_allowed_networks() if mode == "ctf" else None

    for ip in addresses:
        address = ipaddress.ip_address(ip)
        if mode == "ctf":
            if not _ip_in_networks(address, networks):
                raise ScopeError(
                    f"Hostname {hostname} resolves to {ip}, outside the allowlist."
                )
        elif not address.is_global:
            raise ScopeError(
                f"Hostname {hostname} resolves to a non-public IP address: {ip}"
            )
    return addresses


def _check_mode_action(mode, action):
    if mode not in ("ctf", "assessment"):
        raise ScopeError("Mode must be 'ctf' or 'assessment'.")
    permitted = CTF_ACTIONS if mode == "ctf" else ASSESSMENT_ACTIONS
    if action not in permitted:
        raise ScopeError(f"Action '{action}' is not permitted in {mode} mode.")


def _normalize_target(target):
    if not isinstance(target, str):
        raise ScopeError("Target must be a string.")
    target = target.strip().lower().rstrip(".")
    if not target or len(target) > 253 or re.search(r"\s", target):
        raise ScopeError("Invalid target.")
    if target.startswith("-"):  # would be parsed as a CLI flag by nmap etc.
        raise ScopeError("Invalid target.")
    return target


def validate_hostname_destination(hostname, mode: Mode = "assessment"):
    hostname = _normalize_target(hostname)

    if hostname not in get_allowed_hosts():
        raise ScopeError(f"Hostname {hostname} is outside the configured allowlist.")

    addresses = validate_resolved_ips(hostname, resolve_hostname(hostname), mode)
    return {"hostname": hostname, "ip": addresses[0], "all_ips": addresses}


def validate_target(target: str, mode: Mode, action: str) -> dict:
    """Validate a target and action without performing any network activity."""
    _check_mode_action(mode, action)
    target = _normalize_target(target)

    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        if not _HOSTNAME_RE.match(target):
            raise ScopeError("Invalid target.") from None
        if target not in get_allowed_hosts():
            raise ScopeError(
                f"Hostname {target} is outside the configured allowlist."
            ) from None
        return {
            "target": target,
            "mode": mode,
            "action": action,
            "scope_status": "hostname_allowed_dns_not_checked",
            "execution_performed": False,
        }

    if not _ip_in_networks(address, get_allowed_networks()):
        raise ScopeError(f"Target {address} is outside the configured allowlist.")

    return {
        "target": str(address),
        "mode": mode,
        "action": action,
        "scope_status": "allowed",
        "execution_performed": False,
    }


def resolve_destination(target: str, mode: Mode, action: str) -> dict:
    """Validate AND resolve. Tools must connect to the returned ``ip``.

    Returns {"target", "ip", "hostname" (or None), "mode", "action"}.
    """
    _check_mode_action(mode, action)
    target = _normalize_target(target)

    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        if not _HOSTNAME_RE.match(target):
            raise ScopeError("Invalid target.") from None
        dest = validate_hostname_destination(target, mode)
        return {
            "target": dest["hostname"],
            "ip": dest["ip"],
            "hostname": dest["hostname"],
            "mode": mode,
            "action": action,
        }

    if not _ip_in_networks(address, get_allowed_networks()):
        raise ScopeError(f"Target {address} is outside the configured allowlist.")

    return {
        "target": str(address),
        "ip": str(address),
        "hostname": None,
        "mode": mode,
        "action": action,
    }
