from findings import http_rules


def analyze_burp_response(
    headers: dict,
    status_code: int,
    asset: str,
    protocol: str = "http"
):
    normalized = {
        k.lower(): v for k, v in headers.items()
    }

    security_headers = {}

    for name in (
        "Content-Security-Policy",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Strict-Transport-Security"
    ):
        security_headers[name] = normalized.get(
            name.lower(), "Missing"
        )

    result = {
        "headers": headers,
        "security_headers": security_headers,
        "cookies": [],
        "status_code": status_code
    }

    findings = http_rules(result, asset, protocol)

    for finding in findings:
        finding.source_tool = "burp_analysis"

    return findings
