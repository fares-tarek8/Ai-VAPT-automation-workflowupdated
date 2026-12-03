# AI VAPT workflow upgrade notes

## Added in this delivery

- Optional Playwright/Chromium browser inventory tool exposed through MCP as `browser_surface_audit`.
- Same-origin navigation only; cross-origin browser requests are blocked.
- Browser DNS is pinned to the IP returned by the existing engagement/scope authorization gate.
- Read-only inventory of pages, forms, form fields, password inputs, scripts, links and iframes.
- Browser tool is registered in the engagement's read-only vulnerability tool allowlist and included in the web-agent workflow prompt.
- Added input-validation tests and a separate optional browser dependency file.

## Important limitations

This delivery is an incremental, tested upgrade, not the complete autonomous exploitation and lab-solving system described in the roadmap. It does not yet implement dedicated SQLi, XSS, IDOR, SSRF, CSRF, JWT, upload, authentication or business-logic exploit/verification engines. It does not submit forms or send exploit payloads. The browser component maps the application surface only.

Existing Nuclei integration is constrained to non-intrusive templates. Metasploit remains an optional external MCP integration and is not automatically available unless separately configured.

## Verification performed

- Python compile check across the repository.
- Focused tests for browser input validation and existing health endpoint: 5 passed.
- Full pytest collection could not be completed in the build environment because project dependencies `mcp` and `openai` are not installed there. Install `requirements.txt` in the project's virtual environment before running the complete suite.
