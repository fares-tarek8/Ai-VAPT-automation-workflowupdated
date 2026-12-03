import json
import re
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client
from burp_analysis import analyze_burp_response
from scope_manager import validate_target
from engagement import load_engagement
from scope_manager import ScopeError
from datetime import datetime, timezone
from engagement import _parse_time

def parse_http_response(response: str):
    if not response:
        raise ValueError("Empty HTTP response")

    header_section = response.split("\r\n\r\n", 1)[0]
    lines = header_section.splitlines()

    status_code = int(lines[0].split()[1])

    headers = {}

    for line in lines[1:]:
        if ":" in line:
            name, value = line.split(":", 1)
            headers[name.strip()] = value.strip()

    return status_code, headers


def analyze_captured_response(response, asset, protocol="http"):
    status_code, headers = parse_http_response(response)

    return analyze_burp_response(
        headers=headers,
        status_code=status_code,
        asset=asset,
        protocol=protocol
    )



def _normalize_host(value: str) -> str:
    """Lowercase and strip a trailing :port so comparisons aren't fooled by
    an incidental port suffix. Does NOT change which host is being compared --
    only how the comparison is written. A different host still never matches."""
    value = value.strip().lower()
    if value.startswith("["):
        # IPv6 literal, e.g. [::1]:8081 -- keep the bracketed part only.
        return value.split("]")[0] + "]"
    return value.split(":")[0]


def extract_host_from_request(raw_request: str) -> str | None:
    """Pull the Host header out of a raw captured HTTP request.

    LIMITATION (documented, not fixable on our end): this is the only
    destination signal Burp's MCP history tools expose. It is client-supplied
    text embedded in the request, not metadata independently verified by
    Burp against the actual TCP connection. Treat Burp-sourced evidence as
    lower-confidence than evidence from tools that make the connection
    themselves (e.g. endpoint_discovery, http_enum).
    """
    if not raw_request:
        return None
    header_section = raw_request.split("\r\n\r\n", 1)[0]
    for line in header_section.split("\r\n")[1:]:
        if ":" in line and line.lower().startswith("host:"):
            return line.split(":", 1)[1].strip()
    return None


def filter_authorized_records(records_text: str, authorized_target: str) -> dict:
    """Split Burp's blank-line-separated record blob, parse each record
    independently, and classify it. Rejected out-of-scope records contribute
    ONLY to a count -- their request/response content is never retained,
    logged, or returned, so unrelated captured traffic cannot leak into
    findings, logs, or AI input.
    """
    import json as _json

    stats = {
        "total_retrieved": 0,
        "valid_evidence": [],
        "malformed_count": 0,
        "no_response_count": 0,
        "rejected_out_of_scope_count": 0,
    }

    authorized_norm = _normalize_host(authorized_target)
    blocks = [b for b in records_text.split("\n\n") if b.strip()]

    for block in blocks:
        stats["total_retrieved"] += 1
        try:
            record = _json.loads(block)
        except (ValueError, TypeError):
            stats["malformed_count"] += 1
            continue

        raw_request = record.get("request", "")
        raw_response = record.get("response", "")

        host = extract_host_from_request(raw_request)
        if not host or _normalize_host(host) != authorized_norm:
            # Do not retain or log any part of this record's content.
            stats["rejected_out_of_scope_count"] += 1
            continue

        if not raw_response or raw_response.strip() == "<no response>":
            stats["no_response_count"] += 1
            continue

        stats["valid_evidence"].append(record)

    return stats


def findings_from_evidence(valid_evidence: list[dict], asset: str, protocol: str = "http") -> list:
    """Convert validated Burp history records into standardized Finding
    objects, skipping (and counting) any record whose response text doesn't
    parse. Reuses the existing analyze_captured_response() -> http_rules()
    pipeline, same as the rest of the project."""
    findings = []
    skipped_unparseable = 0
    for record in valid_evidence:
        try:
            findings.extend(
                analyze_captured_response(record["response"], asset, protocol)
            )
        except (ValueError, IndexError, KeyError):
            skipped_unparseable += 1
            continue
    return findings, skipped_unparseable


async def read_burp_history(target: str, count: int = 10):
    """Retrieve Burp proxy history, authorize via the shared vuln-tool gate,
    and classify every record (valid / malformed / no-response / rejected
    out-of-scope). Rejected records contribute only to a count -- their
    content is never returned, logged, or passed downstream.

    Returns {"dest": <resolved dest>, "stats": {...}} where stats is the
    dict produced by filter_authorized_records(), with "valid_evidence"
    containing only records whose Host header matched the authorized target.
    """
    from engagement import authorize_vuln_call

    dest = authorize_vuln_call("burp_evidence_read", target)
    authorized_target = dest["target"]

    async with streamablehttp_client(
        "http://127.0.0.1:9876/mcp"
    ) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()

            result = await session.call_tool(
                "get_proxy_http_history_regex",
                {
                    "regex": re.escape(authorized_target),
                    "count": count,
                    "offset": 0
                }
            )

            if result.isError:
                raise RuntimeError("Burp history retrieval failed")

            combined_stats = {
                "total_retrieved": 0, "valid_evidence": [],
                "malformed_count": 0, "no_response_count": 0,
                "rejected_out_of_scope_count": 0,
            }
            for item in result.content:
                if item.type != "text":
                    continue
                stats = filter_authorized_records(item.text, authorized_target)
                combined_stats["total_retrieved"] += stats["total_retrieved"]
                combined_stats["valid_evidence"].extend(stats["valid_evidence"])
                combined_stats["malformed_count"] += stats["malformed_count"]
                combined_stats["no_response_count"] += stats["no_response_count"]
                combined_stats["rejected_out_of_scope_count"] += stats["rejected_out_of_scope_count"]

            return {"dest": dest, "stats": combined_stats}
