# NEXT SESSION HANDOFF — AI-VAPT autonomous LLM pentest agent

Written 2026-12-03 (~13:45 UTC) at the operator's request to stop all work. No secrets in this file
(environment variables are listed by **name only**).

## 1. State at handoff

| Item | Value |
|---|---|
| Project root | `~/projects/Ai-VAPT-automation-workflow-upgraded/Ai-VAPT-automation-workflowAi-VAPT-automation-workflow-A` |
| Python venv | `../.venv` (run tools as `../.venv/bin/python ...` from the project root) |
| Git branch | `master` (no remote push done) |
| Latest commit | `635fd4e` Hostname targets: TLS SNI + Host on the pinned IP; PoC/browser URLs use the authorized hostname |
| Working tree | clean (all completed work committed; `runs/`, `.env`, `lab/*.local.json` are gitignored by design) |
| Tests | 123 collected; last full run 120/120 passed before the final hostname tests were added; the 3 hostname tests pass on their own (run the full suite first thing next session) |
| Git identity | not configured globally; commits were made with `git -c user.name="AI-VAPT dev" -c user.email="agent@localhost" commit ...` |

Processes:
- **Stopped:** every agent/assessment run, every MCP server, and the VAmPI lab server (port 42002 closed). Verified with
  `pgrep -af "vapt_agent|mcp_server|vampi"`, which returns nothing.
- **Still running (lab services, not assessments):**
  - DVWA on `127.0.0.1:42001`: Kali system service.
  - Juice Shop on `127.0.0.1:42000`: user process started via `setsid`.
  - To stop Juice Shop: `pkill -f "juice-shop/build/app"`.
- **Interrupted runs (not results):**
  - `runs/20261203T134026Z-127.0.0.1_42002-27b810` and `runs/20261203T134026Z-127.0.0.1_42001-58f8e1`: token-comparison runs stopped by the operator, each marked with `INTERRUPTED.txt`.
- **Contaminated folder (kept for audit, not counted):**
  - `runs/20261203T130646Z-127.0.0.1-CONTAMINATED-vampi+dvwamedium/`, which has `CONTAMINATED.txt`.

Recent commits, newest first:
```
635fd4e Hostname targets: TLS SNI + Host on pinned IP; hostname PoC/browser URLs   (unit-tested only)
559f0a4 Token efficiency and trace-analysis fix                                      (not yet validated by an LLM run)
38e6361 IDOR: REST path-parameter substitution, both-direction checks, owned-object discovery (validated on VAmPI)
362434d Unique run folders (port + random suffix)
caf5451 Never store or forward operator credentials echoed by the target
7904ca0 REST API support: OpenAPI import, path params, data exposure probe, object ledger
44c3b3c Deny database (re)initialisation endpoints
91fae3e CORS, SSRF canary, GraphQL, JWT/CSRF passive checks
cae8dbe Engagement contract, multi-account sessions, IDOR probe
38df325 PoC generation (standalone script, executed against the target)
```

## 2. Architecture

```
vapt_agent.py          CLI entry: scope preflight (TARGET_ALLOWLIST / TARGET_HOST_ALLOWLIST + engagement),
                       active-technique allowlist (--active), unique run folder, writes run.json/report/autonomy
agent_host.py          LLM tool loop (OpenAI-compatible API, NVIDIA NIM by default). System prompt (WSTG method),
                       tool offering (_to_openai_tools: slimmed schemas, hides tools the engagement refuses),
                       history compaction (_compact_history 36k chars, keep 5), coverage reminder (max 2),
                       credential scrubbing of tool results, JSONL Trace. No scripted fallback planner.
mcp_server.py          FastMCP stdio server: all tools. _active_probe() = gate -> probe -> finding -> PoC.
                       Tools: nmap_scan, http_enum, tls_check, nuclei_scan, endpoint_discovery, web_crawl,
                       browser_surface_audit, api_passive_scan, api_spec_import, web_security_review, web_login,
                       sqli/xss/cmdi/lfi/open_redirect/cors/ssrf/graphql/data_exposure probes, idor_active_probe
                       (+reverse_params), discover_owned_objects, jwt_passive_check, csrf_passive_check,
                       coverage_status (compact ledger), get_findings/get_probe_log (hidden from model)
engagement.py          Authorization gate: authorize_call / authorize_vuln_call (scope, ports, time window,
                       budget, technique double key: VULN_ACTIVE_ALLOWLIST AND engagement allowed_techniques,
                       post_probe_paths, hash-chained audit log). usable_techniques() = side-effect-free view for
                       tool offering. validate_active_engagement() requires the explicit contract fields.
scope_manager.py       IP/CIDR and exact-hostname allowlists, DNS resolution + public/private checks
web_session.py         Per-(target, account) sessions: form/JSON login, CSRF field, bearer, multi-account, anonymous;
                       denylist for state-changing paths; rate limit throttle(); redaction (redact_text,
                       redact_headers, scrub_credentials); public_base (hostname) vs base (pinned IP); SNI
active_checks.py       Probe base class (+REST path params, url_for, proof spec) and probes: SQLi (error/boolean/
                       time/auth_bypass), XSS (reflected + headless-browser DOM), cmdi, LFI, open redirect
extra_checks.py        CORS, SSRF canary, GraphQL introspection, data exposure, JWT/CSRF passive analysis
authz_checks.py        IDOR/BOLA: owner/other/anonymous comparison, path templates, owned_records()
api_spec.py            OpenAPI 3 / Swagger 2 parser (secret-like examples never kept)
surface.py             Attack-surface ledger: inputs, object endpoints, checks_not_yet_run, transport filtering
poc.py                 PoC builder (poc.json + standalone stdlib poc.py) and executor (execution.json, screenshot)
findings.py / reporting.py / trace_analysis.py / audit_artifacts.py   findings model, reports, autonomy checks, leak scan
crawler.py, browser_audit.py   same-origin crawling (httpx / Playwright with DNS pinning)
tests/                 123 tests; tests/vuln_lab_server.py = local vulnerable app with safe twins
lab/                   engagements (dvwa, juiceshop, vampi) + auth configs (*.example.json tracked, *.local.json ignored)
```

Safety invariants (preserve them):
- **Authorization:** an explicit engagement is required for active work, and the double technique key applies.
- **Requests:**
  - non-GET probes only on `post_probe_paths`;
  - a denylist blocks state-changing and DB-reset paths;
  - no stored-XSS writes;
  - a rate limit applies;
  - same-origin only, with redirects never followed out of scope.
- **Credentials:** they are never shown to the model, and they are scrubbed from every stored artifact.

## 3. Verified benchmark results (all LLM-autonomous runs; PoCs executed against the target)

| Lab | Run folder (`runs/…`) | Verified | PoCs reproduced | Tokens | Notes |
|---|---|---|---|---|---|
| DVWA Low | `20261203T125109Z-127.0.0.1` | 12 | 12/12 | 269,953 | cmdi×2, SQLi×6 (incl. auth_bypass, time), LFI, XSS refl+DOM, redirect |
| DVWA Medium (clean) | `20261203T131430Z-127.0.0.1_42001-184374` | 10 | 10/10 in run, **10/10 independent** | 283,768 | identical to previous Medium run `20261203T121656Z-127.0.0.1` |
| Juice Shop | `20261203T125049Z-127.0.0.1` | 3 | 3/3 | 483,429 | SQLi auth_bypass (JSON login), SQLi error+boolean (search) |
| VAmPI (clean) | `20261203T131427Z-127.0.0.1_42002-774698` | 3 | 3/3 in run, **3/3 independent** | 513,322 | SQLi path param (error+boolean), excessive data exposure `/users/v1/_debug` |
| VAmPI IDOR-only | `20261203T133429Z-127.0.0.1_42002-130488` | 2 | 2/2 in run, **2/2 independent** | 304,655 | BOLA `/books/v1/{book_title}` in **both directions** (name1↔name2) |

- **Earlier runs (pre-fix code):**
  - DVWA Low `20261203T121137Z`: 11 verified.
  - DVWA Medium `20261203T121656Z`: 10 verified.
  - Juice Shop `20261203T121709Z`: 3 verified, including DOM XSS `/#/search`.
- **False positives found:** none. Every verified finding reproduced, and the independent re-execution reproduced all 15 PoCs. The two-account IDOR negative control correctly fails.
- **Detailed report for the clean DVWA Medium + VAmPI runs:** `runs/REPORT-clean-runs-20261203.md`.
- **IDOR-only run, autonomy:** its `autonomy.json` was computed with a stale analyzer. Use `autonomy.recomputed.json` in the same folder.

## 4. Known bugs, limitations, pending work (priority order)

### P1 — VAmPI IDOR/BOLA (fixed; one validation step left)
- **Fixed in `38e6361`:**
  - `idor_active_probe` substitutes REST path parameters and refuses unfilled templates.
  - `reverse_params` tests both directions.
  - `discover_owned_objects` finds each account's objects in listing responses.
- **Validated:** the LLM run `…133429Z…130488` verified BOLA both ways, and both PoCs reproduced independently.
- **Pending:**
  - Run a full VAmPI `all-safe` run on the current code. Expected: 5 verified (2 SQLi, 1 data exposure, 2 BOLA). This has not been done yet.
  - Cosmetic: IDOR `poc.json` `affected_url` shows the template (`/books/v1/{book_title}`); the filled value is in params.
  - The IDOR probe is GET-only. Its default owner marker is the owner's username, so other identity markers must be passed as `owner_marker`.

### P1 — Token consumption (implemented, NOT validated)
- **Findings:**
  - About 13k tokens of fixed overhead per model call; about 55% of VAmPI's 495k prompt tokens.
  - Tool schemas alone were about 36k chars.
  - History compaction never triggered under the old 60k budget.
  - Many steps ran a single tool call.
- **Implemented in `559f0a4`:**
  - schema slimming;
  - hiding tools that would be refused;
  - narrowing technique enums;
  - the shared probe doc sent once (`VAPT_PROBE_DOC_IN_TOOLS=1` restores the old behavior);
  - compaction at 36k chars;
  - compact `coverage_status`;
  - a "batch independent actions" prompt rule.
- **Static effect:**
  - all-safe tool schemas: 36.1k → 19.8k chars;
  - IDOR-only schemas: 11.3k chars;
  - system prompt: 6.5k → 7.7k.
- **Pending:**
  - The comparison runs were interrupted.
  - Rerun VAmPI `all-safe` and DVWA Medium. Compare tokens with 513,322 and 283,768, and findings with 5 (VAmPI with BOLA) and 10.
  - Accept only if detection is unchanged.

### P2 — PortSwigger Web Security Academy (prepared, nothing proven)
- **Done:**
  - Exact-hostname scope already exists (`TARGET_HOST_ALLOWLIST`, public-IP check in `assessment` mode).
  - `635fd4e` keeps connections on the scope-approved IP while sending TLS SNI and Host for the lab hostname.
  - PoCs, evidence and browser checks use `https://<lab-host>`, and Chromium DNS is pinned to the approved IP.
  - Unit-tested only.
- **Not done:**
  - No PortSwigger engagement or auth config exists. A small generator for an engagement from user-supplied lab URLs was about to be written.
  - No lab has been run, and none has been solved or verified. **Do not claim PortSwigger compatibility.**
- **Expected gaps:**
  - The SSRF canary listens on the agent host (`VAPT_CALLBACK_HOST`) and is unreachable from internet labs.
  - Injection via cookies (e.g. `TrackingId`) is not supported.
  - POST probes need the lab's paths in `post_probe_paths`.
  - Stored XSS is forbidden.
  - The lab's "solved" state may need a specific exploit; the agent proves the vulnerability harmlessly.
  - `httpx` uses `verify=False` (no cert verification).

### P3 — Other known issues
- **Juice Shop** has not been rerun since the fixes. The last run:
  - missed DOM XSS `/#/search` (found in the earlier run);
  - missed basket IDOR (the SPA requested `/rest/basket/NaN`; object discovery is now in place);
  - missed open redirect (allowlist bypass via observed values was added in `7904ca0`, untested on Juice Shop);
  - did not run the JWT check (now hinted).
- **Juice Shop DB:** +2 `Captchas` rows. The app creates them on a GET of the contact page during the browser audit. Restarting Juice Shop reseeds the DB.
- **Credential incident (fixed):** in the superseded VAmPI run, the `name1` seed password (published as an OpenAPI example) was sent once to the NVIDIA model API. It is scrubbed from disk, and `caf5451` prevents a recurrence. The password is VAmPI's public default.
- **Scrubbing limit:** credentials equal to common words or field names (DVWA's `password`) cannot be scrubbed by value. They are never inserted by the agent.
- **Time-based SQLi** uses MySQL/PostgreSQL sleep functions, so it is not applicable to SQLite.
- **DVWA modules not covered:** upload, weak session IDs, CAPTCHA, CSP, JavaScript, authorisation bypass, crypto, API. CSRF is checked passively only.
- **Older traces** contain socket.io `sid` values (transient connection IDs).
- **`autonomy.json` files from runs before `559f0a4`** may undercount verified IDOR/CORS/SSRF/GraphQL/data-exposure results. Recompute with `trace_analysis.analyze_trace`.

## 5. Restart commands

Labs. All bind to 127.0.0.1 only. DVWA needs sudo and is run by the operator.
```bash
setsid ~/vapt-lab/juice-shop-start.sh > ~/vapt-lab/juice-shop.log 2>&1 < /dev/null &
```
```bash
setsid ~/vapt-lab/vampi-start.sh > ~/vapt-lab/vampi.log 2>&1 < /dev/null &
```
```bash
sudo dvwa-start
```
- Juice Shop runs on 42000 and reseeds its DB on restart.
- VAmPI runs on 42002. Its DB persists in `~/vapt-lab/thirdparty/vampi/database/database.db` (3 users, 3 books). If missing, the operator may reseed with `curl http://127.0.0.1:42002/createdb`. Book titles are random, so they change on each reseed. The agent is denied `/createdb`.
- DVWA is the Kali package on 42001, already rebound to loopback.

Health checks:
```bash
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:42000/ ; curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:42001/login.php ; curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:42002/
```

Tests (from the project root):
```bash
../.venv/bin/python -m pytest -q tests
```

Assessments (from the project root). Each creates a unique `runs/<UTC>-<host>_<port>-<rand>/`:
```bash
../.venv/bin/python vapt_agent.py --target http://127.0.0.1:42002/ --engagement lab/engagement-vampi.json --auth-config lab/vampi-auth.local.json --active all-safe --max-steps 40 --max-tool-calls 120
```
```bash
../.venv/bin/python vapt_agent.py --target http://127.0.0.1:42001/ --engagement lab/engagement-dvwa.json --auth-config lab/dvwa-auth-medium.local.json --active all-safe --max-steps 40 --max-tool-calls 120
```
```bash
../.venv/bin/python vapt_agent.py --target http://127.0.0.1:42001/ --engagement lab/engagement-dvwa.json --auth-config lab/dvwa-auth.local.json --active all-safe --max-steps 40 --max-tool-calls 120
```
```bash
../.venv/bin/python vapt_agent.py --target http://127.0.0.1:42000/ --engagement lab/engagement-juiceshop.json --auth-config lab/juiceshop-auth.local.json --active all-safe --max-steps 40 --max-tool-calls 120
```
IDOR-only (as validated):
```bash
../.venv/bin/python vapt_agent.py --target http://127.0.0.1:42002/ --engagement lab/engagement-vampi.json --auth-config lab/vampi-auth.local.json --active idor_active_probe:cross_account --max-steps 20 --max-tool-calls 60
```

Post-run checks:
```bash
../.venv/bin/python audit_artifacts.py runs/<run-folder>
```
```bash
mariadb -h127.0.0.1 -udvwa -p dvwa -e "select count(*) from users; select count(*) from guestbook;"
```
- DVWA DB baseline: users=5, guestbook=1.
- Juice Shop baseline: per-table row counts in the session scratchpad `juice-baseline.json`. The scratchpad may be cleared; re-create it after a Juice Shop restart by counting rows of each table in `~/vapt-lab/juice-shop/data/juiceshop.sqlite`.

## 6. Artifact locations

- **Run folders:** `runs/<run-id>/`. They are gitignored, so back them up if needed. Each contains:
  - `trace.jsonl`: every model decision and tool result as sent to the model;
  - `run.json`, `report.json`, `report.html`, `autonomy.json`;
  - `audit.log.jsonl`: hash-chained authorization log;
  - `evidence/probe-NNN-<tool>-<technique>.json`: every request and response, redacted;
  - `pocs/<finding-id>-<technique>/`: `poc.json`, a standalone `poc.py`, `execution.json`, and `screenshot.png` for XSS.
- **Reports:** `runs/REPORT-clean-runs-20261203.md` covers the clean DVWA Medium + VAmPI validation.
- **Independent PoC re-execution results:** session scratchpad files `indep/results.json` and `indep/idor-results.json`. The scratchpad may be cleared; the method is described in the report and is easy to redo: fresh login, run `python -I poc.py --json` with `POC_COOKIE`/`POC_BEARER` (IDOR: `POC_COOKIE_OWNER`/`_OTHER`, `POC_BEARER_OWNER`/`_OTHER`).
- **Lab harness:**
  - `~/vapt-lab/` holds `juice-shop/`, `bind-localhost.js`, `*-start.sh` and `thirdparty/vampi` (+ `venv-vampi`, py3.14 shims in `vampi-start.sh`).
  - `thirdparty/dvga` is cloned but not installed.
- **Pre-project backup:** `~/projects/backups/ai-vapt-pre-claude-20261203.tar.gz`.

## 7. Environment variables (names only; values live in `.env`, never print them)

- **In `.env`:**
  - `NVIDIA_API_KEY`, `TEAM_API_KEY`, `VAPT_MODE`, `TARGET_ALLOWLIST`, `TARGET_HOST_ALLOWLIST`, `AUDIT_LOG`, `MAX_TOOL_CALLS`, `BURP_PROXY_URL`;
  - lab passwords: `VAPT_AUTH_PASSWORD` (DVWA), `VAPT_AUTH_PASSWORD_JUICESHOP`, `VAPT_AUTH_PASSWORD_JUICESHOP_JIM`, `VAPT_AUTH_PASSWORD_VAMPI_NAME1`, `VAPT_AUTH_PASSWORD_VAMPI_NAME2`.
- **Set by the CLI or harness:**
  - `ENGAGEMENT_FILE`, `VAPT_AUTH_CONFIG`, `VULN_ACTIVE_ALLOWLIST`, `EVIDENCE_DIR`, `VAPT_RATE_LIMIT_RPS`, `VAPT_TARGET_PROTOCOL`, `VAPT_TARGET_PORT`.
- **Optional:**
  - `VAPT_LLM_PROVIDER`, `VAPT_LLM_BASE_URL`, `VAPT_LLM_MODEL`, `METASPLOIT_MCP_URL`, `VAPT_CALLBACK_HOST`, `VAPT_PATH_DENYLIST`, `VAPT_PROBE_DOC_IN_TOOLS`;
  - PoC runtime: `POC_COOKIE[_OWNER|_OTHER]`, `POC_BEARER[_OWNER|_OTHER]`, `POC_MIN_INTERVAL`, `POC_CALLBACK_HOST`.
- **Auth configs** (`lab/*-auth*.local.json`, chmod 600, gitignored) reference passwords only via `password_env`.

## 8. Exact next steps

1. **Sanity check:**
   - `git log --oneline | head -3` should show `635fd4e`.
   - Run the full test suite (expect 123 passed).
   - Start VAmPI and run the health checks.
2. **IDOR + token validation (one pair of runs, run concurrently is fine):**
   - VAmPI `all-safe` (command in section 5). Expect 5 verified: SQLi error and boolean on `/users/v1/{username}`, data exposure on `/users/v1/_debug`, and BOLA both directions on `/books/v1/{book_title}`.
   - DVWA Medium `all-safe`. Expect the same 10 verified as `…131430Z…184374`.
   - Compare `usage.total_tokens` in each `report.json` against 513,322 and 283,768.
   - Then independently re-execute every PoC, run `audit_artifacts.py`, check that each run folder is isolated, and check the DBs.
   - If detection drops, inspect the trace for hidden tools or over-compaction. Fix the cause rather than raising budgets.
3. **Cosmetic IDOR follow-up (optional):** fill path placeholders in the IDOR `poc.json` `affected_url`.
4. **PortSwigger preparation:**
   - The operator launches labs in their Academy account and gives the exact lab URLs, e.g. `https://<id>.web-security-academy.net/`, and, for login labs, the credentials named in the lab text, set as env vars only.
   - Create `lab/engagement-portswigger-<lab>.json`:
     - `mode` "assessment";
     - `targets` = [exact hostname];
     - `allowed_ports` [443];
     - `rate_limit_rps` ≤ 5;
     - `allowed_techniques` limited to the lab topic;
     - `state_changing_tests` false;
     - `auth_scope` e.g. ["wiener"];
     - `post_probe_paths` only for read-only lab handlers;
     - `allowed_vuln_tools`.
     - A generator script from URLs was planned but not written.
   - Auth config for login labs: form login `/login`, `csrf_field` "csrf", `username_field`/`password_field`, `success_marker` "Log out" (verify on the page), `password_env` name.
   - Run with `TARGET_HOST_ALLOWLIST=<exact lab host>` set for that run only (no wildcards), e.g. `TARGET_HOST_ALLOWLIST=<host> ../.venv/bin/python vapt_agent.py --target https://<host>/ --mode assessment --engagement lab/engagement-portswigger-<lab>.json [--auth-config ...] --active <lab-relevant techniques> --max-steps 30`.
   - **Start with read-only GET labs:**
     - "SQL injection vulnerability in WHERE clause allowing retrieval of hidden data" (`/filter?category=`);
     - "Reflected XSS into HTML context with nothing encoded" (`/?search=`);
     - "DOM XSS in document.write sink using source location.search";
     - "File path traversal, simple case" (`/image?filename=`).
   - **Independent verification per lab:**
     - re-execute each PoC script against the lab host;
     - fetch the lab home page and record whether the lab status widget shows "Solved";
     - save both to the run folder.
   - **Report honestly:** "vulnerability verified" and "lab marked solved" are separate claims.
5. **Juice Shop rerun on the current code** (after a restart and a new DB baseline) to measure DOM XSS, basket IDOR, the redirect allowlist bypass and the JWT check.
