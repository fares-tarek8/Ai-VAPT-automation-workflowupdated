"""Standalone direct test of the endpoint_discovery tool, bypassing the
agent and any other tools. Run with the same env vars as uvicorn:

  VAPT_MODE=assessment ENGAGEMENT_FILE=engagement.json \
  TARGET_ALLOWLIST=127.0.0.1/32 python3 test_endpoint_discovery_direct.py
"""
import asyncio
import os

import tools as impl
from engagement import authorize_vuln_call
from findings import FindingStore, endpoint_rules


async def main():
    target = "127.0.0.1"
    protocol = "http"
    port = 8081  # change if your local test server is on a different port

    print(f"Authorizing endpoint_discovery against {target}:{port} ({protocol})...")
    dest = authorize_vuln_call("endpoint_discovery", target, {"protocol": protocol, "port": port})
    print("Authorized. Resolved destination:", dest)

    print("Running discover_endpoints() -- this sends real GET requests...")
    records = impl.discover_endpoints(dest, protocol, port)

    print(f"\nChecked {len(records)} paths:")
    for r in records:
        print(f"  {r['path']:<35} status={r['status_code']} bytes={r['content_length']}")

    store = FindingStore()
    new = store.add_many(endpoint_rules(records, dest["target"]))
    print(f"\nGenerated {len(new)} findings:")
    for f in new:
        print(f"  [{f.severity}] {f.title}")
        print(f"     evidence: {f.evidence}")

if __name__ == "__main__":
    asyncio.run(main())
