"""Passive API surface analysis helpers; no fuzzing or state-changing requests."""
from web_vuln_checks import classify_status

API_PATHS = [
    "/openapi.json", "/swagger.json", "/api-docs", "/api/docs",
    "/swagger-ui/", "/v3/api-docs", "/graphql", "/api",
]


def analyze_api_paths(records):
    results = []
    for row in records:
        status = row.get("status_code")
        path = str(row.get("path", ""))[:200]
        category = classify_status(status)
        is_spec = any(x in path.lower() for x in ("openapi", "swagger", "api-docs"))
        results.append({
            "path": path, "status_code": status, "classification": category,
            "api_documentation_candidate": bool(is_spec and category in {"accessible", "protected", "redirect"}),
            "finding_status": "observed" if category != "not_found" else "not_observed",
            "note": "Review whether this API/documentation endpoint should be exposed; no authorization test was performed.",
        })
    return results
