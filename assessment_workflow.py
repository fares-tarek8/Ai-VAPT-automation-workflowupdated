"""Assessment planning and result aggregation for the AI VAPT MCP tools."""
from datetime import datetime, timezone

WEB_SEQUENCE = [
    "http_enum", "web_crawl", "endpoint_discovery", "browser_surface_audit",
    "api_passive_scan", "web_security_review", "nuclei_scan", "get_findings",
]
NETWORK_SEQUENCE = ["nmap_scan", "tls_check", "get_findings"]


def build_assessment_plan(target_type="web"):
    if target_type not in {"web", "network"}:
        raise ValueError("target_type must be web or network")
    tools = WEB_SEQUENCE if target_type == "web" else NETWORK_SEQUENCE
    return {
        "workflow": f"{target_type}_assessment",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "execution_policy": "authorized-scope-only; detection-first; human review required",
        "steps": [{"order": i + 1, "tool": name} for i, name in enumerate(tools)],
        "completion_criteria": [
            "All planned tools either completed or reported a bounded error",
            "Findings include evidence, confidence and remediation",
            "No issue is marked confirmed without reproducible evidence",
            "Human review completed before any active validation",
        ],
    }


def aggregate_run(target, tool_results, findings):
    return {
        "target": target,
        "status": "requires_human_review",
        "tool_results": tool_results,
        "findings": findings,
        "summary": {
            "tools_attempted": len(tool_results),
            "tools_succeeded": sum(not x.get("error") for x in tool_results),
            "finding_count": len(findings),
            "severity_counts": {
                level: sum(1 for f in findings if f.get("severity") == level)
                for level in ("Critical", "High", "Medium", "Low", "Info")
            },
        },
    }
