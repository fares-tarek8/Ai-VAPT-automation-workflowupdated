"""Conservative web checks. Detection-only: no injection, form submission or state changes."""
from urllib.parse import urljoin

API_DOC_PATHS = (
    "/openapi.json", "/swagger.json", "/api-docs", "/api/docs",
    "/swagger", "/swagger-ui/", "/v3/api-docs", "/graphql",
)


def classify_status(status):
    if status is None:
        return "unreachable"
    if status in (401, 403):
        return "protected"
    if 200 <= status < 300:
        return "accessible"
    if 300 <= status < 400:
        return "redirect"
    if status == 404:
        return "not_found"
    return "other"


def summarize_endpoints(records):
    """Summarize known-path GET results without treating existence as a vuln."""
    out = []
    for item in records:
        status = item.get("status_code")
        out.append({
            "path": str(item.get("path", ""))[:200],
            "status_code": status,
            "classification": classify_status(status),
            "content_length": int(item.get("content_length", 0) or 0),
            "security_interpretation": (
                "Review manually; endpoint existence alone is not a vulnerability"
                if status not in (None, 404) else "No accessible endpoint observed"
            ),
        })
    return out


def summarize_browser_surface(result):
    """Normalize browser inventory into a compact reviewable surface summary."""
    pages = result.get("pages", result.get("pages_crawled", [])) or []
    forms = result.get("forms", []) or []
    inputs = result.get("inputs", []) or []
    scripts = result.get("scripts", []) or []
    return {
        "page_count": len(pages), "form_count": len(forms),
        "input_count": len(inputs), "script_count": len(scripts),
        "forms": forms[:100], "inputs": inputs[:200],
        "scripts": scripts[:100],
        "review_notes": [
            "Inventory only: forms were not submitted and controls were not clicked.",
            "Review authentication, authorization, CSRF, input validation and output encoding manually or in an isolated lab.",
        ],
    }
