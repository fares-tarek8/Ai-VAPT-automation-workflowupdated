"""Read-only browser-assisted web surface inventory for authorized labs.

This module never submits forms, clicks destructive controls, injects payloads,
changes application state, or follows links to another origin. Playwright is an
optional dependency; install it and its Chromium browser to enable this tool.
"""
from __future__ import annotations

from urllib.parse import urljoin, urlparse

from findings import clean


class BrowserUnavailable(RuntimeError):
    pass


def _origin(url: str) -> tuple[str, str, int | None]:
    p = urlparse(url)
    scheme = p.scheme.lower()
    host = (p.hostname or "").lower().rstrip(".")
    port = p.port or (443 if scheme == "https" else 80)
    return scheme, host, port


def browser_surface_audit(target: str, protocol: str = "https", port: int | None = None,
                          start_path: str = "/", max_pages: int = 8,
                          resolved_ip: str | None = None, extra_paths: list[str] | None = None,
                          auth_headers: dict | None = None) -> dict:
    """Inventory same-origin pages, forms, links, scripts and browser metadata."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise BrowserUnavailable(
            "Playwright is not installed. Run: pip install playwright && playwright install chromium"
        ) from exc

    if protocol not in {"http", "https"}:
        raise ValueError("protocol must be http or https")
    if not isinstance(max_pages, int) or not 1 <= max_pages <= 20:
        raise ValueError("max_pages must be between 1 and 20")
    if not start_path.startswith("/") or len(start_path) > 1024:
        raise ValueError("start_path must be a local absolute path")

    host = target.strip().lower().rstrip(".")
    port = port or (443 if protocol == "https" else 80)
    if not 1 <= int(port) <= 65535:
        raise ValueError("invalid port")
    base = f"{protocol}://{host}:{port}" if port not in (80, 443) else f"{protocol}://{host}"
    seed = urljoin(base, start_path)
    allowed_origin = _origin(seed)
    queue = [seed]
    seen: set[str] = set()
    pages: list[dict] = []
    errors: list[str] = []
    blocked_cross_origin = 0

    with sync_playwright() as p:
        launch_args = []
        if resolved_ip:
            # Keep browser traffic pinned to the IP already approved by the scope gate.
            launch_args.append(f"--host-resolver-rules=MAP {host} {resolved_ip},EXCLUDE localhost")
        browser = p.chromium.launch(headless=True, args=launch_args)
        context = browser.new_context(ignore_https_errors=True, service_workers="block")
        auth_headers = auth_headers or {}
        if auth_headers.get("Cookie"):
            context.add_cookies([{"name": c.split("=", 1)[0].strip(), "value": c.split("=", 1)[1], "url": seed}
                                 for c in auth_headers["Cookie"].split(";") if "=" in c])
        if auth_headers.get("Authorization"):
            context.set_extra_http_headers({"Authorization": auth_headers["Authorization"]})
        page = context.new_page()
        api_requests: dict[tuple, dict] = {}

        def on_request(req):
            if req.resource_type in ("xhr", "fetch") and _origin(req.url) == allowed_origin:
                u = urlparse(req.url)
                key = (req.method, u.path)
                rec = api_requests.setdefault(key, {"method": req.method, "path": u.path[:300], "params": set(), "example": ""})
                rec["params"].update(k for k in (x.split("=", 1)[0] for x in u.query.split("&")) if k)
                if not rec["example"]:
                    rec["example"] = clean(u.path + ("?" + u.query if u.query else ""), 300)

        page.on("request", on_request)

        def guard(route):
            nonlocal blocked_cross_origin
            request_url = route.request.url
            if route.request.method not in ("GET", "HEAD"):
                blocked_cross_origin += 1
                route.abort()
                return
            parsed = urlparse(request_url)
            if parsed.scheme not in {"http", "https"} or _origin(request_url) != allowed_origin:
                blocked_cross_origin += 1
                route.abort()
                return
            from web_session import throttle
            throttle()
            route.continue_()

        page.route("**/*", guard)
        for extra in (extra_paths or [])[:15]:
            if isinstance(extra, str) and extra.startswith("/") and len(extra) < 500:
                u = urljoin(base, extra)
                if u not in queue:
                    queue.append(u)
        while queue and len(pages) < max_pages:
            current = queue.pop(0)
            if current in seen:
                continue
            seen.add(current)
            try:
                response = page.goto(current, wait_until="domcontentloaded", timeout=15000)
                if "#" in current:  # SPA route: let the client-side router render and fetch data
                    try:
                        page.wait_for_load_state("networkidle", timeout=6000)
                    except Exception:
                        pass
                if response is None and "#" not in current:
                    errors.append(f"No main-document response: {current}")
                    continue
                record = page.evaluate("""() => ({
                  title: document.title || '',
                  url: location.href,
                  status: document.readyState,
                  forms: Array.from(document.forms).slice(0,30).map(f => ({
                    method: (f.method || 'get').toUpperCase(),
                    action: f.action,
                    enctype: f.enctype,
                    fields: Array.from(f.elements).slice(0,40).map(e => ({
                      name: e.name || '', type: e.type || e.tagName.toLowerCase(),
                      required: !!e.required, autocomplete: e.autocomplete || ''
                    }))
                  })),
                  links: Array.from(document.querySelectorAll('a[href]')).map(a => a.href).slice(0,200),
                  scripts: Array.from(document.scripts).map(s => s.src).filter(Boolean).slice(0,80),
                  inputs: Array.from(document.querySelectorAll('input')).length,
                  password_inputs: Array.from(document.querySelectorAll('input[type=password]')).length,
                  iframes: Array.from(document.querySelectorAll('iframe')).map(f => f.src).slice(0,30)
                })""")
                record["url"] = clean(record.get("url", current), 1000)
                record["title"] = clean(record.get("title", ""), 300)
                record["http_status"] = response.status if response else None
                record["forms"] = record.get("forms", [])[:30]
                record["scripts"] = [clean(x, 1000) for x in record.get("scripts", [])]
                record["links"] = [clean(x, 1000) for x in record.get("links", [])]
                pages.append(record)
                for link in record["links"]:
                    if _origin(link) == allowed_origin and link not in seen and link not in queue:
                        queue.append(link)
            except Exception as exc:
                errors.append(f"{current}: {type(exc).__name__}")
        context.close()
        browser.close()

    return {
        "target": host,
        "seed_url": seed,
        "pages_crawled": pages,
        "pages_crawled_count": len(pages),
        "forms_count": sum(len(p.get("forms", [])) for p in pages),
        "password_fields_count": sum(p.get("password_inputs", 0) for p in pages),
        "scripts_count": sum(len(p.get("scripts", [])) for p in pages),
        "blocked_cross_origin_requests": blocked_cross_origin,
        "errors": errors[:30],
        "mode": "read_only_browser_inventory",
        "api_requests_observed": [{**r, "params": sorted(r["params"])} for r in api_requests.values()][:60],
    }
