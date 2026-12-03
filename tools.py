"""Detection-only tool implementations.

Rules for every function in this file:
  * it receives an already authorized destination (see engagement.authorize_call)
  * it connects to ``dest["ip"]`` and never re-resolves a hostname
  * subprocesses get an argument list, never a shell string
  * every argument that came from the model is validated against an allowlist
"""
import datetime as dt
import json
import re
import shutil
import socket
import ssl
import subprocess

import defusedxml.ElementTree as ET
import urllib3
from http.cookies import SimpleCookie

from findings import clean

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class ToolUnavailable(RuntimeError):
    pass


class BadArgument(ValueError):
    pass


def _host(dest):
    return dest["hostname"] or dest["ip"]


def _check_port(port):
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise BadArgument("port must be an integer 1-65535")
    return port


# --------------------------------------------------------------------------
# HTTP enumeration
# --------------------------------------------------------------------------
def redact_cookie_values(set_cookie_headers):
    return [re.sub(r"^(\s*[^=;\s]+\s*=)[^;]*", r"\1[REDACTED]", h) for h in set_cookie_headers]


def http_enum(dest, protocol="https", port=None):
    if protocol not in ("http", "https"):
        raise BadArgument("protocol must be http or https")
    port = _check_port(port or (443 if protocol == "https" else 80))
    name = _host(dest)

    kwargs = dict(host=dest["ip"], port=port, maxsize=1, retries=False)
    if protocol == "https":
        # We are observing, not sending secrets: accept any certificate here.
        # Certificate problems are reported by tls_check instead.
        pool = urllib3.HTTPSConnectionPool(
            cert_reqs="CERT_NONE", assert_hostname=False,
            server_hostname=dest["hostname"], **kwargs)
    else:
        pool = urllib3.HTTPConnectionPool(**kwargs)

    try:
        resp = pool.request(
            "GET", "/", headers={"Host": name, "User-Agent": "ai-vapt/0.2"},
            redirect=False, timeout=urllib3.Timeout(connect=5, read=10),
            preload_content=True)
    finally:
        pool.close()

    headers = {}
    for k in list(resp.headers.keys())[:60]:
        headers[clean(k, 80)] = clean(", ".join(resp.headers.getlist(k)), 300)

    raw_cookies = resp.headers.getlist("Set-Cookie")
    cookies = []
    for raw in raw_cookies:
        parsed = SimpleCookie()
        try:
            parsed.load(raw)
        except Exception:
            continue
        for cname, morsel in parsed.items():
            cookies.append({
                "name": clean(cname, 80),
                "secure": bool(morsel["secure"]),
                "httponly": bool(morsel["httponly"]),
                "samesite": morsel["samesite"] or "Missing",
            })
    if "Set-Cookie" in headers or any(k.lower() == "set-cookie" for k in headers):
        for k in list(headers):
            if k.lower() == "set-cookie":
                headers[k] = "; ".join(redact_cookie_values(raw_cookies))

    wanted = ["Content-Security-Policy", "Strict-Transport-Security",
              "X-Frame-Options", "X-Content-Type-Options"]
    lower = {k.lower(): v for k, v in headers.items()}
    return {
        "protocol": protocol,
        "port": port,
        "status_code": resp.status,
        "headers": headers,
        "security_headers": {h: lower.get(h.lower(), "Missing") for h in wanted},
        "cookies": cookies,
    }


# --------------------------------------------------------------------------
# endpoint discovery (passive -- known-path probing only, no payloads)
# --------------------------------------------------------------------------
DEFAULT_DISCOVERY_PATHS = [
    "/robots.txt", "/sitemap.xml", "/.env", "/.git/config",
    "/admin", "/admin/login", "/login", "/api", "/api/docs",
    "/swagger.json", "/swagger-ui", "/.well-known/security.txt",
    "/backup", "/config", "/.htaccess", "/wp-admin", "/wp-login.php",
]


def discover_endpoints(dest, protocol="https", port=None, paths=None):
    if protocol not in ("http", "https"):
        raise BadArgument("protocol must be http or https")
    port = _check_port(port or (443 if protocol == "https" else 80))
    name = _host(dest)
    paths = paths or DEFAULT_DISCOVERY_PATHS
    if len(paths) > 40:
        raise BadArgument("too many paths requested (max 40)")

    kwargs = dict(host=dest["ip"], port=port, maxsize=1, retries=False)
    if protocol == "https":
        pool = urllib3.HTTPSConnectionPool(
            cert_reqs="CERT_NONE", assert_hostname=False,
            server_hostname=dest["hostname"], **kwargs)
    else:
        pool = urllib3.HTTPConnectionPool(**kwargs)

    results = []
    try:
        for path in paths:
            if not path.startswith("/"):
                continue
            try:
                resp = pool.request(
                    "GET", path, headers={"Host": name, "User-Agent": "ai-vapt/0.2"},
                    redirect=False, timeout=urllib3.Timeout(connect=5, read=10),
                    preload_content=True)
                results.append({
                    "path": clean(path, 200),
                    "status_code": resp.status,
                    "content_length": len(resp.data or b""),
                })
            except Exception:
                results.append({"path": clean(path, 200), "status_code": None,
                                 "content_length": 0})
    finally:
        pool.close()

    return results


# --------------------------------------------------------------------------
# nmap
# --------------------------------------------------------------------------
_PORTS_RE = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")
NMAP_PROFILES = {
    "default": ["-p", "22,80,443"],
    "top100": ["--top-ports", "100"],
    "top1000": ["--top-ports", "1000"],
}


def parse_nmap_xml(xml_text: str) -> list[dict]:
    root = ET.fromstring(xml_text)
    ports = []
    for p in root.iter("port"):
        state = p.find("state")
        svc = p.find("service")
        entry = {
            "port": int(p.get("portid")),
            "protocol": p.get("protocol"),
            "state": state.get("state") if state is not None else "unknown",
            "service": clean(svc.get("name", ""), 60) if svc is not None else "",
            "product": clean(svc.get("product", ""), 100) if svc is not None else "",
            "version": clean(svc.get("version", ""), 100) if svc is not None else "",
            "extrainfo": clean(svc.get("extrainfo", ""), 100) if svc is not None else "",
            "vulners": "",
        }
        for s in p.findall("script"):
            if s.get("id") == "vulners":
                entry["vulners"] = s.get("output", "")
        ports.append(entry)
    return ports


def nmap_scan(dest, profile="default", ports=None, vulners=False):
    if not shutil.which("nmap"):
        raise ToolUnavailable("nmap is not installed on the MCP server host")

    if ports:
        if not _PORTS_RE.match(ports) or len(ports) > 200:
            raise BadArgument("ports must look like '22,80,8000-8100'")
        port_args = ["-p", ports]
    elif profile in NMAP_PROFILES:
        port_args = NMAP_PROFILES[profile]
    else:
        raise BadArgument(f"profile must be one of {sorted(NMAP_PROFILES)}")

    cmd = ["nmap", "-sT", "-sV", "-Pn", "-n", "-T3", "--max-retries", "1",
           "--host-timeout", "300s", *port_args]
    if vulners:
        cmd += ["--script", "vulners"]  # detection only; version -> CVE lookup
    cmd += ["-oX", "-", dest["ip"]]

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=330, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"nmap failed (exit {proc.returncode})")
    return parse_nmap_xml(proc.stdout)


# --------------------------------------------------------------------------
# TLS
# --------------------------------------------------------------------------
_TLS_VERSIONS = {
    "TLSv1.0": ssl.TLSVersion.TLSv1,
    "TLSv1.1": ssl.TLSVersion.TLSv1_1,
    "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}


def _probe_version(ip, port, sni, version):
    """True = handshake succeeded, False = server refused, None = client cannot test."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = version
        ctx.maximum_version = version
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except ssl.SSLError:
            pass
    except (ValueError, ssl.SSLError):
        return None
    try:
        with socket.create_connection((ip, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni):
                return True
    except ssl.SSLError as exc:
        msg = str(exc)
        if "NO_PROTOCOLS_AVAILABLE" in msg or (
                "UNSUPPORTED_PROTOCOL" in msg and version < ssl.TLSVersion.TLSv1_2):
            return None  # likely our OpenSSL build refuses to speak it
        return False
    except OSError:
        return False


def tls_check(dest, port=443):
    from cryptography import x509

    port = _check_port(port)
    ip, sni = dest["ip"], dest["hostname"]
    result = {"port": port, "protocols": {}, "cert": None, "verify_error": None}

    for label, ver in _TLS_VERSIONS.items():
        result["protocols"][label] = _probe_version(ip, port, sni, ver)

    # Verified handshake: tells us whether the chain/hostname validate.
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = bool(sni)
        with socket.create_connection((ip, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni) as tls:
                result["negotiated"] = tls.version()
                result["cipher"] = tls.cipher()[0] if tls.cipher() else None
    except ssl.SSLCertVerificationError as exc:
        result["verify_error"] = clean(exc.verify_message or str(exc), 200)
    except (ssl.SSLError, OSError):
        pass

    # Read the certificate without verifying it so we can still report on it.
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni) as tls:
                der = tls.getpeercert(binary_form=True)
                result.setdefault("negotiated", tls.version())
        cert = x509.load_der_x509_certificate(der)
        end = cert.not_valid_after_utc
        result["cert"] = {
            "subject": clean(cert.subject.rfc4514_string(), 200),
            "issuer": clean(cert.issuer.rfc4514_string(), 200),
            "not_after": end.isoformat(),
            "days_remaining": (end - dt.datetime.now(dt.timezone.utc)).days,
            "self_signed": cert.subject == cert.issuer,
        }
    except (ssl.SSLError, OSError, ValueError):
        pass

    if not any(v is not None for v in result["protocols"].values()) and not result["cert"]:
        raise RuntimeError("No TLS service answered on that port")
    return result


# --------------------------------------------------------------------------
# nuclei (templates only; non-intrusive tags)
# --------------------------------------------------------------------------
NUCLEI_TAGS = {"cve", "exposure", "misconfig", "tech", "panel", "config", "tls",
               "wordpress", "joomla", "drupal", "apache", "nginx", "tomcat",
               "php", "iis", "jenkins", "git", "backup", "token"}
NUCLEI_SEVERITIES = {"info", "low", "medium", "high", "critical"}
# Never run: denial of service, fuzzing, brute force, credential guessing,
# payload injection, out-of-band callbacks.
NUCLEI_EXCLUDE = "dos,fuzz,intrusive,bruteforce,brute-force,default-login,sqli,xss,oast,dast"


def build_nuclei_cmd(dest, protocol, port, tags, severity):
    if protocol not in ("http", "https"):
        raise BadArgument("protocol must be http or https")
    port = _check_port(port)
    tags = list(tags or ["cve", "exposure", "misconfig", "tech"])
    severity = list(severity or ["low", "medium", "high", "critical"])
    if not tags or any(t not in NUCLEI_TAGS for t in tags):
        raise BadArgument(f"tags must be a subset of {sorted(NUCLEI_TAGS)}")
    if any(s not in NUCLEI_SEVERITIES for s in severity):
        raise BadArgument(f"severity must be a subset of {sorted(NUCLEI_SEVERITIES)}")

    # Pin the scan to the validated IP so nuclei cannot re-resolve DNS.
    url = f"{protocol}://{dest['ip']}:{port}/"
    cmd = ["nuclei", "-u", url, "-jsonl", "-silent", "-nc", "-duc", "-ni", "-omit-raw",
           "-rl", "50", "-c", "20", "-timeout", "5", "-retries", "0",
           "-tags", ",".join(tags), "-severity", ",".join(severity),
           "-exclude-tags", NUCLEI_EXCLUDE]
    if dest["hostname"]:
        cmd += ["-H", f"Host: {dest['hostname']}", "-sni", dest["hostname"]]
    return cmd


def parse_nuclei_jsonl(text: str) -> list[dict]:
    records = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return records[:200]


def nuclei_scan(dest, protocol="https", port=None, tags=None, severity=None):
    if not shutil.which("nuclei"):
        raise ToolUnavailable("nuclei is not installed on the MCP server host")
    port = port or (443 if protocol == "https" else 80)
    cmd = build_nuclei_cmd(dest, protocol, port, tags, severity)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=900, check=False)
        stdout = proc.stdout or ""
        if proc.returncode != 0 and not stdout.strip():
            raise RuntimeError(f"nuclei failed (exit {proc.returncode})")
    except subprocess.TimeoutExpired as exc:
        stdout = (exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""))
        if not stdout.strip():
            raise
    return parse_nuclei_jsonl(stdout)
