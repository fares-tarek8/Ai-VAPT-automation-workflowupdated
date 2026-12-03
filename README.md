# AI-Assisted VAPT Automation Workflow

An experimental AI-assisted Vulnerability Assessment and Penetration Testing (VAPT) project built using Python, FastAPI, NVIDIA NIM, and the Model Context Protocol (MCP).

## Project Objectives

- Integrate security assessment evidence into a unified workflow.
- Generate structured security findings.
- Use artificial intelligence to summarize and prioritize findings.
- Enforce authorization and scope restrictions.
- Provide security recommendations for human review.

## Current Features

### Backend and AI Integration

- FastAPI backend.
- NVIDIA NIM integration.
- MCP-based tool architecture.
- Pydantic response validation.
- Team API key authentication.

### Security Assessment Components

- Nmap integration.
- HTTP enumeration.
- TLS configuration analysis.
- Nuclei integration.
- Website crawling and endpoint discovery.
- Optional Playwright-based, read-only browser surface inventory (same-origin pages, forms, inputs, scripts and links).
- Burp Suite MCP evidence integration.
- HTTP security header analysis.

### Reporting and Triage

- Structured security findings.
- Severity and confidence classification.
- Evidence-based reporting.
- Finding deduplication.
- AI-generated summaries and recommendations.
- Triage summary validation.
- Crawl statistics and page inventory.
- Mandatory human review.

### Authorization and Safety

- Target allowlist validation.
- Engagement-based authorization.
- Time-limited engagement records.
- Tool-level permission management.
- Tool-call budgets.
- Hash-chained audit logging.
- Fail-closed authorization checks.

Execution-related functionality remains subject to security review.

## Project Structure

| File                 | Responsibility            |
| -------------------- | ------------------------- |
| `vapt_api.py`        | FastAPI backend           |
| `agent_host.py`      | AI integration and triage |
| `mcp_server.py`      | MCP tool interface        |
| `engagement.py`      | Engagement authorization  |
| `scope_manager.py`   | Target scope validation   |
| `tools.py`           | Assessment components     |
| `findings.py`        | Structured findings       |
| `nmap_skill.py`      | Nmap integration          |
| `http_enum_skill.py` | HTTP enumeration          |
| `crawler.py`         | HTTP website crawling     |
| `browser_audit.py`    | Read-only browser inventory |
| `burp_reader.py`     | Burp evidence retrieval   |
| `burp_analysis.py`   | HTTP evidence analysis    |
| `requirements.txt`   | Python dependencies       |
| `test_triage.py`     | Triage validation tests   |
| `tests/`             | Automated tests           |

## Requirements

- Python 3.11 or a compatible version.
- Git.
- NVIDIA NIM credentials.
- Python dependencies listed in `requirements.txt`.

External security integrations include Nmap, Nuclei and Burp Suite.

For optional Chromium-based browser inventory, install `requirements-browser.txt` and then run `playwright install chromium`.

## Installation

Create and activate a virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate
```

Install Python dependencies:

```bash
pip install -r requirements.txt
```

Verify dependencies:

```bash
python -m pip check
```

## Testing

Run the automated tests:

```bash
python -m pytest tests/ -q
```

Run the offline triage validation tests:

```bash
python test_triage.py
```

The triage tests cover:

- Clean summaries.
- Duplicated structured content.
- Extra whitespace.
- Empty summary rejection.

## Security and Privacy

- Only assess explicitly authorized systems.
- Never commit API keys, passwords or access tokens.
- Keep engagement records and audit logs outside version control.
- Treat captured target data as untrusted.
- Independently verify AI-generated findings.
- Do not treat automated findings as proof of exploitation.

## Project Status

The project is under active development. The browser inventory tool is read-only: it does not submit forms, inject payloads, perform authentication bypass, or exploit vulnerabilities. It is an attack-surface mapping component, not a complete autonomous exploit solver.

Backend integration, evidence collection, structured reporting and triage validation have been implemented. Additional security testing, authorization verification, evidence redaction and deployment hardening remain necessary.

This project is intended for authorized security research and educational purposes.

## Harness extensions (December 2026)

This package includes a detection-first assessment harness extension:

- `assessment_workflow.py`: deterministic web/network assessment plans and run aggregation.
- `web_vuln_checks.py`: safe endpoint and browser-surface normalization.
- `api_security.py`: passive API documentation/GraphQL surface analysis.
- `reporting.py`: escaped standalone HTML and JSON report generation.
- MCP tools `web_security_review` and `api_passive_scan` are registered in `mcp_server.py`.

The new MCP tools are passive: GET-only, bounded common-path checks. They do not
submit forms, fuzz parameters, attempt SQL injection/XSS/SSRF/IDOR, bypass login,
run brute force, or exploit services. Findings are observations until a human
reproduces and validates them. Existing active tool names in the engagement
allowlist are not implemented merely because they appear in `engagement.py`.

### Run tests

```bash
python -m pytest -q
```

### Generate a report from a JSON run artifact

```bash
python -c "import json; from reporting import write_reports; run=json.load(open('run.json')); print(write_reports(run))"
```

### Important readiness boundary

This is an integrated detection/recon harness, not a fully autonomous exploit
engine. Before production or client use, add independently reviewed, per-technique
active validation modules, evidence-backed regression labs, strict per-request
scope checks for every HTTP redirect and browser navigation, and human approval
for state-changing tests. Do not enable active probes by adding broad wildcards.

## LLM-driven agent with verified active probes (December 2026)

The language model is the planner: it chooses every tool call, receives every result
(wrapped as untrusted data), and decides the next step. There is no scripted fallback;
if the model endpoint is unavailable the run fails.

### Launch (DVWA lab example)

```bash
cd ~/projects/Ai-VAPT-automation-workflow-upgraded/Ai-VAPT-automation-workflowAi-VAPT-automation-workflow-A
../.venv/bin/python vapt_agent.py --target http://127.0.0.1:42001/ \
    --engagement lab/engagement-dvwa.json --auth-config lab/dvwa-auth.local.json \
    --active all-safe --max-steps 35 --max-tool-calls 90
```

Configuration (`.env`, never committed): `NVIDIA_API_KEY` (provider key, never forwarded to
the MCP server or written to traces), `TARGET_ALLOWLIST`, `VAPT_AUTH_PASSWORD` (lab login
password referenced by the auth config). Optional: `VAPT_LLM_MODEL`, `VAPT_LLM_BASE_URL`,
`VAPT_PATH_DENYLIST` (extra state-changing paths to refuse).

### Safety layers (all outside the model's control)

1. `TARGET_ALLOWLIST` + engagement file (targets, time window, allowed tools).
2. Active probes need `tool:technique` in `VULN_ACTIVE_ALLOWLIST` (`--active`).
3. The model picks path/parameter/technique only; payloads are fixed and harmless
   (read-only SQL predicates/SLEEP, `echo` arithmetic/`sleep`, reading /etc/passwd,
   Location-header canaries on `*.invalid`, `document.title` in a sandboxed browser).
4. State-changing paths/params (logout, setup/reset, CSRF/password change, security level,
   uploads ...) are refused by `web_session.py`; the crawler skips them.
5. Login credentials come from the operator auth config; the model never sees them.

### New tools

`web_login`, `sqli_active_probe` (error/boolean/time), `xss_active_inject` (reflected/dom),
`cmdi_active_probe` (output/time), `lfi_active_probe`, `open_redirect_probe`.
Each probe returns `verified | detected_unverified | false_positive | not_vulnerable |
inconclusive` and writes evidence (cookies redacted).

### Run output: `runs/<run-id>/`

`trace.jsonl` (every model decision + exact tool result sent back), `autonomy.json`
(checks computed from the trace), `report.html` / `report.json`, `run.json`,
`audit.log.jsonl` (hash-chained), `evidence/`.
Inspect a trace: `../.venv/bin/python trace_analysis.py runs/<run-id>/trace.jsonl`.
