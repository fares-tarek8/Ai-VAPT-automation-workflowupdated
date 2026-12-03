"""Finding model, deterministic rule engine and per-run store.

Findings are created by rules or by scanner output (nuclei, nmap vulners) and
always carry the evidence that triggered them. The language model never
creates findings; it only comments on the ones that exist here.
"""
import hashlib
import re
from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["Info", "Low", "Medium", "High", "Critical"]
Status = Literal["observed", "likely", "confirmed"]
Confidence = Literal["low", "medium", "high"]
# How far a finding has been verified by an active, independent check.
Verification = Literal["not_tested", "verified", "detected_unverified",
                       "false_positive", "inconclusive"]

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def clean(value, limit=500) -> str:
    """Untrusted text from a target: strip control chars and cap its length."""
    text = _CTRL.sub("", str(value))
    return text if len(text) <= limit else text[:limit] + "...[truncated]"


class Finding(BaseModel):
    id: str
    rule_id: str
    title: str
    category: str
    asset: str
    severity: Severity
    status: Status = "observed"
    confidence: Confidence = "medium"
    evidence: list[str]
    source_tool: str
    remediation: str
    references: list[str] = Field(default_factory=list)
    verification: Verification = "not_tested"
    evidence_file: str | None = None
    poc_status: str | None = None   # reproduced | not_reproduced | error (from executing the PoC)
    poc_dir: str | None = None


def make_finding(rule_id, title, category, asset, severity, evidence, source_tool,
                 remediation, status="observed", confidence="medium",
                 references=None, key="", verification="not_tested", evidence_file=None):
    ident = hashlib.sha256(f"{rule_id}|{asset}|{key}".encode()).hexdigest()[:10]
    return Finding(
        id=f"F-{ident}", rule_id=rule_id, title=title, category=category,
        asset=asset, severity=severity, status=status, confidence=confidence,
        evidence=[clean(e) for e in evidence], source_tool=source_tool,
        remediation=remediation, references=references or [],
        verification=verification, evidence_file=evidence_file,
    )


class FindingStore:
    def __init__(self):
        self._items: dict[str, Finding] = {}
        self.probes: list[dict] = []

    def upsert(self, finding):
        """Insert, or replace an existing finding when the new one is better verified."""
        rank = {"not_tested": 0, "inconclusive": 1, "false_positive": 1,
                "detected_unverified": 2, "verified": 3}
        old = self._items.get(finding.id)
        if old is None or rank[finding.verification] >= rank[old.verification]:
            self._items[finding.id] = finding
        return finding

    def add_many(self, findings):
        new = []
        for f in findings:
            if f.id not in self._items:
                self._items[f.id] = f
                new.append(f)
        return new

    def all(self):
        order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
        return sorted(self._items.values(), key=lambda f: (order[f.severity], f.id))


# --------------------------------------------------------------------------
# Rules: HTTP
# --------------------------------------------------------------------------
_HEADER_RULES = [
    ("Content-Security-Policy", "Low", "Missing Content-Security-Policy header",
     "Define a restrictive Content-Security-Policy to limit XSS impact."),
    ("X-Content-Type-Options", "Low", "Missing X-Content-Type-Options header",
     "Send 'X-Content-Type-Options: nosniff'."),
]
_VERSIONED = re.compile(r"[A-Za-z][\w\-./ ]*?/?\s?\d+\.\d+(\.\d+)*")


def http_rules(result: dict, asset: str, protocol: str):
    out = []
    sec = result.get("security_headers", {})
    headers = {k.lower(): v for k, v in result.get("headers", {}).items()}
    csp = sec.get("Content-Security-Policy", "Missing")

    for name, sev, title, fix in _HEADER_RULES:
        if sec.get(name, "Missing") == "Missing":
            out.append(make_finding(
                f"http.missing.{name.lower()}", title, "http-hardening", asset, sev,
                [f"{protocol}://{asset}/ response did not include {name}"],
                "http_enum", fix, key=protocol))

    if sec.get("X-Frame-Options", "Missing") == "Missing" and "frame-ancestors" not in csp:
        out.append(make_finding(
            "http.missing.clickjacking", "No clickjacking protection", "http-hardening",
            asset, "Low",
            ["No X-Frame-Options header and no CSP frame-ancestors directive"],
            "http_enum", "Send X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
            key=protocol))

    if protocol == "https" and sec.get("Strict-Transport-Security", "Missing") == "Missing":
        out.append(make_finding(
            "http.missing.hsts", "Missing Strict-Transport-Security header",
            "http-hardening", asset, "Low",
            ["HTTPS response did not include Strict-Transport-Security"],
            "http_enum",
            "Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains'."))

    for hdr in ("server", "x-powered-by", "x-aspnet-version"):
        val = headers.get(hdr)
        if val and _VERSIONED.search(val):
            out.append(make_finding(
                "http.version_disclosure", "Software version disclosed in HTTP header",
                "information-disclosure", asset, "Info",
                [f"{hdr}: {val}"], "http_enum",
                "Remove or genericize version details in response headers.",
                key=hdr))

    for c in result.get("cookies", []):
        name = c.get("name", "?")
        if protocol == "https" and not c.get("secure"):
            out.append(make_finding(
                "http.cookie.no_secure", "Cookie set without Secure attribute",
                "cookie-security", asset, "Low",
                [f"Set-Cookie {name}: Secure flag missing over HTTPS"], "http_enum",
                "Add the Secure attribute.", key=name))
        if not c.get("httponly"):
            out.append(make_finding(
                "http.cookie.no_httponly", "Cookie set without HttpOnly attribute",
                "cookie-security", asset, "Low",
                [f"Set-Cookie {name}: HttpOnly flag missing"], "http_enum",
                "Add HttpOnly to cookies that scripts do not need.", key=name))
        if c.get("samesite", "Missing") == "Missing":
            out.append(make_finding(
                "http.cookie.no_samesite", "Cookie set without SameSite attribute",
                "cookie-security", asset, "Low",
                [f"Set-Cookie {name}: SameSite missing"], "http_enum",
                "Add SameSite=Lax or Strict.", key=name))

    if protocol == "http" and result.get("status_code") == 200:
        out.append(make_finding(
            "http.plaintext", "Content served over plain HTTP without redirect",
            "transport-security", asset, "Low",
            [f"http://{asset}/ returned 200 without redirecting to HTTPS"],
            "http_enum", "Redirect all HTTP traffic to HTTPS."))
    return out


# --------------------------------------------------------------------------
# Rules: nmap
# --------------------------------------------------------------------------
# port -> (service label, severity, why, fix)
_RISKY_PORTS = {
    21: ("FTP", "Low", "FTP transmits credentials in cleartext.", "Use SFTP/FTPS or restrict access."),
    23: ("Telnet", "High", "Telnet transmits everything in cleartext.", "Disable Telnet; use SSH."),
    445: ("SMB", "Medium", "SMB exposed to the scan source.", "Restrict SMB to trusted networks."),
    3389: ("RDP", "Medium", "RDP exposed to the scan source.", "Restrict RDP behind VPN/NLA."),
    5900: ("VNC", "Medium", "VNC exposed to the scan source.", "Restrict VNC; require strong auth."),
    3306: ("MySQL", "Medium", "Database port exposed.", "Bind to localhost or restrict by firewall."),
    5432: ("PostgreSQL", "Medium", "Database port exposed.", "Bind to localhost or restrict by firewall."),
    6379: ("Redis", "High", "Redis is exposed; it often has no authentication.", "Bind to localhost, enable auth."),
    27017: ("MongoDB", "Medium", "Database port exposed.", "Bind to localhost or restrict by firewall."),
    11211: ("Memcached", "High", "Memcached exposed; no authentication by default.", "Bind to localhost."),
    9200: ("Elasticsearch", "Medium", "Search API exposed.", "Restrict access and enable authentication."),
}
_CVE = re.compile(r"(CVE-\d{4}-\d{4,7})\s+(\d+(?:\.\d+)?)")


def endpoint_rules(records: list[dict], asset: str):
    """Turn discovered-endpoint probe results into Info/Low findings.

    This is detection only: a non-404 response means the path exists and
    deserves a look, not that anything is vulnerable.
    """
    out = []
    for rec in records:
        status = rec.get("status_code")
        path = rec["path"]
        if status is None or status == 404:
            continue
        if status in (401, 403):
            sev, title = "Info", f"Protected endpoint discovered: {path}"
        elif 200 <= status < 300:
            sev, title = "Low", f"Accessible endpoint discovered: {path}"
        elif 300 <= status < 400:
            sev, title = "Info", f"Redirecting endpoint discovered: {path}"
        else:
            continue
        out.append(make_finding(
            rule_id="ENDPOINT_DISCOVERED",
            title=title,
            category="Endpoint Discovery",
            asset=asset,
            severity=sev,
            evidence=[f"{path} -> HTTP {status} ({rec.get('content_length', 0)} bytes)"],
            source_tool="endpoint_discovery",
            remediation="Confirm this endpoint is intended to be reachable; "
                        "restrict or remove it if not, and ensure sensitive "
                        "paths (e.g. .env, .git) are never served.",
            status="observed",
            confidence="high",
            key=path,
        ))
    return out


def _cvss_to_sev(score):
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    return "Low"


def nmap_rules(ports: list[dict], asset: str):
    out = []
    for p in ports:
        if p["state"] != "open":
            continue
        port = p["port"]
        banner = " ".join(x for x in (p.get("product"), p.get("version")) if x)
        label = f"{port}/{p['protocol']} {p.get('service') or '?'} {banner}".strip()

        if port in _RISKY_PORTS:
            name, sev, why, fix = _RISKY_PORTS[port]
            out.append(make_finding(
                f"net.exposed.{name.lower()}", f"{name} service exposed", "exposed-service",
                asset, sev, [f"{label} is open", why], "nmap_scan", fix, key=str(port)))

        if p.get("version") and p.get("product"):
            out.append(make_finding(
                "net.service_version", f"Service version detected: {p['product']} {p['version']}",
                "information-disclosure", asset, "Info", [label], "nmap_scan",
                "Confirm the version is supported and patched.", key=str(port)))

        # vulners: version-matched CVEs. These are LIKELY, never confirmed.
        cves = {}
        for cve, score in _CVE.findall(p.get("vulners", "")):
            cves[cve] = max(float(score), cves.get(cve, 0.0))
        for cve, score in sorted(cves.items(), key=lambda kv: -kv[1])[:10]:
            out.append(make_finding(
                "net.vulners.cve", f"{cve} may affect {p.get('product') or p.get('service')} "
                f"{p.get('version', '')}".strip(),
                "known-vulnerability", asset, _cvss_to_sev(score),
                [f"{label}: version-based match to {cve} (CVSS {score})",
                 "Version matching can be wrong: distros backport fixes without changing the version."],
                "nmap_scan", "Verify the installed package version/patch level, then patch.",
                status="likely", confidence="low",
                references=[f"https://nvd.nist.gov/vuln/detail/{cve}"], key=f"{port}|{cve}"))
    return out


# --------------------------------------------------------------------------
# Rules: TLS
# --------------------------------------------------------------------------
def tls_rules(result: dict, asset: str):
    out = []
    port = result.get("port", 443)
    key = str(port)
    for proto in ("SSLv3", "TLSv1.0", "TLSv1.1"):
        if result.get("protocols", {}).get(proto):
            out.append(make_finding(
                "tls.legacy_protocol", f"Deprecated protocol {proto} supported", "tls", asset,
                "Medium", [f"Server completed a {proto} handshake on port {port}"],
                "tls_check", "Disable SSLv3, TLS 1.0 and TLS 1.1; allow TLS 1.2+.",
                confidence="high", key=f"{key}|{proto}"))

    cert = result.get("cert") or {}
    days = cert.get("days_remaining")
    if days is not None:
        if days < 0:
            out.append(make_finding(
                "tls.cert_expired", "TLS certificate has expired", "tls", asset, "Medium",
                [f"notAfter={cert.get('not_after')} ({-days} days ago)"], "tls_check",
                "Renew the certificate.", confidence="high", key=key))
        elif days <= 14:
            out.append(make_finding(
                "tls.cert_expiring", "TLS certificate expires soon", "tls", asset, "Low",
                [f"notAfter={cert.get('not_after')} ({days} days left)"], "tls_check",
                "Renew the certificate.", confidence="high", key=key))

    if result.get("verify_error"):
        out.append(make_finding(
            "tls.untrusted_cert", "TLS certificate failed validation", "tls", asset, "Medium",
            [f"Validation error: {result['verify_error']}"], "tls_check",
            "Install a certificate from a trusted CA that matches the hostname.",
            confidence="medium", key=key))
    return out


# --------------------------------------------------------------------------
# Scanner output: nuclei
# --------------------------------------------------------------------------
_NUCLEI_SEV = {"info": "Info", "low": "Low", "medium": "Medium", "high": "High",
               "critical": "Critical"}


def nuclei_findings(records: list[dict], asset: str):
    out = []
    for r in records:
        info = r.get("info", {}) or {}
        cls = info.get("classification", {}) or {}
        ids = cls.get("cve-id") or []
        if isinstance(ids, str):
            ids = [ids]
        refs = [f"https://nvd.nist.gov/vuln/detail/{c}" for c in ids]
        refs += [x for x in (info.get("reference") or [])[:3] if isinstance(x, str)]
        evidence = [f"template {r.get('template-id')} matched at {r.get('matched-at')}"]
        if r.get("matcher-name"):
            evidence.append(f"matcher: {r['matcher-name']}")
        if r.get("extracted-results"):
            evidence.append(f"extracted: {r['extracted-results'][:5]}")
        sev = _NUCLEI_SEV.get(str(info.get("severity", "info")).lower(), "Info")
        out.append(make_finding(
            f"nuclei.{r.get('template-id', 'unknown')}", info.get("name") or r.get("template-id", "Nuclei match"),
            "nuclei", asset, sev, evidence, "nuclei_scan",
            "See references; verify manually, then patch or reconfigure.",
            status="likely", confidence="medium", references=refs,
            key=str(r.get("matched-at", ""))))
    return out
