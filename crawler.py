"""Controlled, read-only web crawler for HTTP evidence collection.

Enforces:
- Existing engagement authorization & tamper-evident audit logging.
- Scope validation on seed URL, every redirect hop, and every discovered link.
- Read-only HTTP GET requests only (no form submission, payloads, or JS execution).
- Strict request, depth, and response-size budgets.
- Direct compatibility with burp_reader.findings_from_evidence().
"""
from __future__ import annotations

import os
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse, urldefrag

import httpx
from bs4 import BeautifulSoup

from burp_reader import findings_from_evidence
from engagement import audit, authorize_vuln_call, load_engagement, _target_in_engagement
from scope_manager import ScopeError, resolve_destination


ALLOWED_SCHEMES = {"http", "https"}
REDIRECT_STATUSES = {301, 302, 303, 307, 308}


@dataclass
class CrawlConfig:
    max_pages: int = 15
    max_depth: int = 2
    timeout_seconds: float = 8.0
    max_bytes_per_page: int = 512 * 1024  # 512 KB cap per response
    max_redirects: int = 3
    proxy_url: str | None = field(
        default_factory=lambda: os.environ.get("BURP_PROXY_URL", "").strip() or None
    )


def decompose_url(raw_url: str) -> dict:
    """Preserve complete URL and parsed components."""
    parsed = urlparse(raw_url)
    return {
        "url": raw_url,
        "scheme": (parsed.scheme or "").lower(),
        "hostname": (parsed.hostname or "").lower(),
        "path": parsed.path or "/",
        "query": parsed.query or "",
        "fragment": parsed.fragment or "",
    }


def _normalize_crawl_url(raw_url: str) -> str:
    """Strip fragment for queue deduplication while keeping path and query."""
    clean, _ = urldefrag(raw_url.strip())
    parsed = urlparse(clean)
    path = parsed.path or "/"
    rebuilt = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{path}"
    if parsed.query:
        rebuilt += f"?{parsed.query}"
    return rebuilt


def extract_links(html: str, base_url: str) -> list[dict]:
    """Extract, resolve, and deduplicate links from HTML without executing anything."""
    soup = BeautifulSoup(html, "html.parser")
    seen: set[str] = set()
    results: list[dict] = []

    tag_attrs = (
        ("a", "href"),
        ("form", "action"),
        ("script", "src"),
        ("link", "href"),
        ("iframe", "src"),
    )
    for tag_name, attr in tag_attrs:
        for tag in soup.find_all(tag_name):
            raw_val = tag.get(attr)
            if not raw_val or not isinstance(raw_val, str):
                continue
            raw_val = raw_val.strip()
            if not raw_val or raw_val.startswith("#"):
                continue

            # Resolve relative references against current page URL
            resolved = urljoin(base_url, raw_val)
            if resolved in seen:
                continue
            seen.add(resolved)

            info = decompose_url(resolved)
            info["source_tag"] = tag_name
            results.append(info)

    return results


def extract_forms(html: str, base_url: str) -> list[dict]:
    """Inventory forms (action, method, field names/types) without submitting them."""
    soup = BeautifulSoup(html, "html.parser")
    forms = []
    for form in soup.find_all("form")[:20]:
        action = urljoin(base_url, (form.get("action") or "").strip() or base_url)
        fields = []
        for el in form.find_all(["input", "textarea", "select", "button"])[:40]:
            name = el.get("name")
            if not name:
                continue
            ftype = (el.get("type") or el.name).lower()
            value = el.get("value") if ftype in ("hidden", "submit") else None
            if ftype == "hidden" and value and len(value) >= 16:
                value = "[dynamic-token]"
            fields.append({"name": str(name)[:100], "type": ftype[:20],
                           **({"value": str(value)[:60]} if value is not None else {})})
        forms.append({"page": base_url, "action": action,
                      "method": (form.get("method") or "GET").upper()[:10],
                      "fields": fields})
    return forms


def _is_destination_in_scope(hostname: str, mode: str, engagement: dict) -> dict | None:
    """Validate hostname against scope_manager and active engagement targets."""
    if not hostname:
        return None
    try:
        dest = resolve_destination(hostname, mode, "assess")
    except ScopeError:
        return None
    if not _target_in_engagement(engagement, dest):
        return None
    return dest


def _format_raw_http(request: httpx.Request, response: httpx.Response, body_text: str) -> dict:
    """Serialize httpx request/response into Burp-compatible raw HTTP strings."""
    req_target = request.url.raw_path.decode("ascii", errors="replace") or "/"
    req_lines = [f"{request.method} {req_target} HTTP/1.1"]
    for k, v in request.headers.items():
        req_lines.append(f"{k}: {v}")
    raw_request = "\r\n".join(req_lines) + "\r\n\r\n"

    reason = response.reason_phrase or "OK"
    resp_lines = [f"HTTP/1.1 {response.status_code} {reason}"]
    for k, v in response.headers.items():
        resp_lines.append(f"{k}: {v}")
    raw_response = "\r\n".join(resp_lines) + "\r\n\r\n" + body_text

    return {
        "request": raw_request,
        "response": raw_response,
        "url": str(request.url),
        "status_code": response.status_code,
    }


def crawl_target(
    target: str,
    protocol: str = "https",
    port: int | None = None,
    start_path: str = "/",
    config: CrawlConfig | None = None,
) -> dict:
    """Perform a bounded, read-only crawl of an authorized target.

    1. Authorizes the crawl via engagement.authorize_vuln_call('web_crawl', target).
    2. Crawls in-scope HTTP(S) links using GET only, validating every redirect.
    3. Preserves non-HTTP links and out-of-scope links passively.
    4. Runs captured responses through burp_reader.findings_from_evidence().
    """
    if protocol not in ALLOWED_SCHEMES:
        raise ScopeError("Protocol must be 'http' or 'https'.")
    if not start_path.startswith("/"):
        start_path = "/" + start_path

    cfg = config or CrawlConfig()
    mode = os.environ.get("VAPT_MODE", "assessment")

    # Enforce authorization, engagement window, call budget, and initial audit log
    auth_info = authorize_vuln_call(
        "web_crawl",
        target,
        {"protocol": protocol, "port": port, "path": start_path, "max_pages": cfg.max_pages},
        mode=mode,
    )
    engagement = load_engagement(mode)
    authorized_host = auth_info["target"]

    netloc = f"{authorized_host}:{port}" if port else authorized_host
    seed_url = _normalize_crawl_url(f"{protocol}://{netloc}{start_path}")

    queue: deque[tuple[str, int]] = deque([(seed_url, 0)])
    visited: set[str] = set()

    crawled_pages: list[dict] = []
    evidence_records: list[dict] = []
    discovered_http_links: dict[str, dict] = {}
    non_http_links: dict[str, dict] = {}
    out_of_scope_links: dict[str, dict] = {}
    blocked_redirects: list[dict] = []
    errors: list[dict] = []
    forms: dict[tuple, dict] = {}
    skipped_state_changing: list[str] = []

    from web_session import check_path_allowed, cookie_header_for, BlockedRequest, query_is_state_changing, throttle
    session_cookie = cookie_header_for(auth_info["ip"], port, protocol)
    from web_session import auth_headers_for
    bearer = auth_headers_for(auth_info["ip"], port, protocol).get("Authorization")

    client_kwargs: dict = {
        "follow_redirects": False,
        "timeout": cfg.timeout_seconds,
        "verify": False if cfg.proxy_url else True,
        "headers": {"User-Agent": "AI-VAPT-PassiveCrawler/1.0 (Read-Only)",
                    **({"Cookie": session_cookie} if session_cookie else {}),
                    **({"Authorization": bearer} if bearer else {})},
    }
    if cfg.proxy_url:
        client_kwargs["proxy"] = cfg.proxy_url

    with httpx.Client(**client_kwargs) as client:
        while queue and len(crawled_pages) < cfg.max_pages:
            current_url, depth = queue.popleft()
            if current_url in visited:
                continue
            visited.add(current_url)

            parsed_curr = urlparse(current_url)
            if parsed_curr.scheme not in ALLOWED_SCHEMES:
                continue

            dest = _is_destination_in_scope(parsed_curr.hostname or "", mode, engagement)
            if not dest:
                out_of_scope_links[current_url] = decompose_url(current_url)
                continue
            try:
                check_path_allowed(parsed_curr.path or "/")
                if query_is_state_changing(parsed_curr.query):
                    raise BlockedRequest("state-changing query")
            except BlockedRequest:
                # never GET logout / reset / setup style URLs (would change state)
                skipped_state_changing.append(current_url)
                continue

            # Follow redirects manually so every hop is scope-checked
            hop_url = current_url
            response: httpx.Response | None = None
            for _ in range(cfg.max_redirects + 1):
                try:
                    throttle()
                    resp = client.get(hop_url)
                except httpx.HTTPError as exc:
                    errors.append({
                        "url": hop_url,
                        "error": type(exc).__name__,
                        "proxy_configured": bool(cfg.proxy_url),
                        "cause": (
                            type(exc.__cause__).__name__
                            if exc.__cause__ else None
                        ),
                    })
                    response = None
                    break

                if resp.status_code in REDIRECT_STATUSES and "location" in resp.headers:
                    next_url = urljoin(hop_url, resp.headers["location"])
                    next_parsed = urlparse(next_url)
                    if next_parsed.scheme not in ALLOWED_SCHEMES:
                        non_http_links[next_url] = decompose_url(next_url)
                        blocked_redirects.append({"from": hop_url, "to": next_url, "reason": "non_http_scheme"})
                        response = None
                        break
                    if not _is_destination_in_scope(next_parsed.hostname or "", mode, engagement):
                        out_of_scope_links[next_url] = decompose_url(next_url)
                        blocked_redirects.append({"from": hop_url, "to": next_url, "reason": "out_of_scope"})
                        response = None
                        break
                    try:
                        check_path_allowed(next_parsed.path or "/")
                    except BlockedRequest:
                        skipped_state_changing.append(next_url)
                        blocked_redirects.append({"from": hop_url, "to": next_url, "reason": "state_changing_path"})
                        response = None
                        break
                    hop_url = _normalize_crawl_url(next_url)
                    visited.add(hop_url)
                    continue

                response = resp
                break

            if response is None:
                continue

            raw_bytes = response.content[: cfg.max_bytes_per_page]
            body_text = raw_bytes.decode(response.encoding or "utf-8", errors="replace")
            content_type = response.headers.get("content-type", "")

            evidence_records.append(_format_raw_http(response.request, response, body_text))
            crawled_pages.append({
                "url": hop_url,
                "depth": depth,
                "status_code": response.status_code,
                "content_type": content_type,
                "bytes_captured": len(raw_bytes),
            })

            if "html" in content_type.lower() and body_text:
                for form in extract_forms(body_text, hop_url):
                    key = (form["action"], form["method"], tuple(f["name"] for f in form["fields"]))
                    forms.setdefault(key, form)
                for link_info in extract_links(body_text, hop_url):
                    full_url = link_info["url"]
                    scheme = link_info["scheme"]

                    if scheme not in ALLOWED_SCHEMES:
                        non_http_links[full_url] = link_info
                        continue

                    link_host = link_info["hostname"]
                    if not _is_destination_in_scope(link_host, mode, engagement):
                        out_of_scope_links[full_url] = link_info
                        continue

                    discovered_http_links[full_url] = link_info
                    norm_next = _normalize_crawl_url(full_url)
                    if depth + 1 <= cfg.max_depth and norm_next not in visited:
                        queue.append((norm_next, depth + 1))

    # JavaScript bundles: SPA routes and API endpoints referenced by the client code.
    from surface import extract_js_surface
    js_surface = {"api_endpoints": set(), "spa_routes": set(), "scripts_analyzed": []}
    script_urls = [u for u, l in discovered_http_links.items()
                   if l.get("source_tag") == "script" or urlparse(u).path.endswith(".js")]
    with httpx.Client(**client_kwargs) as js_client:
        for su in script_urls[:8]:
            try:
                throttle()
                r = js_client.get(su)
            except httpx.HTTPError:
                continue
            if r.status_code != 200:
                continue
            found = extract_js_surface(r.text[:2_000_000])
            js_surface["api_endpoints"].update(found["api_endpoints"])
            js_surface["spa_routes"].update(found["spa_routes"])
            js_surface["scripts_analyzed"].append(urlparse(su).path)
    js_surface = {k: sorted(v)[:120] if isinstance(v, set) else v for k, v in js_surface.items()}

    # Reuse the existing analysis pipeline directly
    findings, skipped_unparseable = findings_from_evidence(
        evidence_records,
        asset=authorized_host,
        protocol=protocol,
    )

    audit({
        "engagement": engagement["id"],
        "mode": mode,
        "tool": "web_crawl_summary",
        "target": authorized_host,
        "pages_crawled": len(crawled_pages),
        "findings_generated": len(findings),
        "blocked_redirects": len(blocked_redirects),
        "outcome": (
            "failed" if not crawled_pages
            else "partial" if errors
            else "completed"
      ),
    })

    return {
        "target": authorized_host,
        "seed_url": seed_url,
        "crawl_status": (
            "failed" if not crawled_pages
            else "partial" if errors
            else "completed"
        ),
        "burp_proxy_configured": bool(cfg.proxy_url),
        "pages_crawled": crawled_pages,
        "discovered_http_links": list(discovered_http_links.values()),
        "non_http_links": list(non_http_links.values()),
        "out_of_scope_links": list(out_of_scope_links.values()),
        "blocked_redirects": blocked_redirects,
        "errors": errors,
        "forms": list(forms.values())[:40],
        "js_surface": js_surface,
        "skipped_state_changing": skipped_state_changing[:40],
        "authenticated_session_used": bool(session_cookie),
        "evidence_records": evidence_records,
        "findings": [f.model_dump() if hasattr(f, "model_dump") else f for f in findings],
        "skipped_unparseable": skipped_unparseable,
    }
