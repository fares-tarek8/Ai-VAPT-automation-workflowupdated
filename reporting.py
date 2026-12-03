"""JSON and standalone HTML report generation."""
import html
import json
from pathlib import Path


def build_report(run, title="AI VAPT Assessment Report"):
    findings = run.get("findings", [])
    counts = run.get("summary", {}).get("severity_counts", {})
    rows = []
    for f in findings:
        rows.append("<tr>" + "".join([
            f"<td>{html.escape(str(f.get('severity','')))}</td>",
            f"<td>{html.escape(str(f.get('title','')))}</td>",
            f"<td>{html.escape(str(f.get('asset','')))}</td>",
            f"<td>{html.escape(str(f.get('status','')))}</td>",
            f"<td>{html.escape('; '.join(map(str, f.get('evidence', []))))}</td>",
            f"<td>{html.escape(str(f.get('remediation','')))}</td>",
        ]) + "</tr>")
    safe_title = html.escape(title)
    page = f"""<!doctype html><html lang='en'><meta charset='utf-8'><meta name='viewport' content='width=device-width'><title>{safe_title}</title><style>body{{font:15px system-ui;max-width:1200px;margin:2rem auto;padding:0 1rem;color:#222}}table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #ccc;padding:.55rem;text-align:left;vertical-align:top}}th{{background:#eee}}code{{overflow-wrap:anywhere}}</style><h1>{safe_title}</h1><p>Target: <code>{html.escape(str(run.get('target','')))}</code></p><p>Status: {html.escape(str(run.get('status','requires_human_review')))}</p><h2>Severity counts</h2><pre>{html.escape(json.dumps(counts, indent=2))}</pre><h2>Findings</h2><table><thead><tr><th>Severity</th><th>Finding</th><th>Asset</th><th>Status</th><th>Evidence</th><th>Remediation</th></tr></thead><tbody>{''.join(rows)}</tbody></table><p>Automated output requires human validation. Endpoint discovery and scanner matches are not proof of exploitability.</p></html>"""
    return page


def write_reports(run, output_dir="reports", stem="assessment"):
    folder = Path(output_dir)
    folder.mkdir(parents=True, exist_ok=True)
    json_path = folder / f"{stem}.json"
    html_path = folder / f"{stem}.html"
    json_path.write_text(json.dumps(run, indent=2, ensure_ascii=False), encoding="utf-8")
    html_path.write_text(build_report(run), encoding="utf-8")
    return {"json": str(json_path), "html": str(html_path)}


# ---------------------------------------------------------------------------
# LLM agent run report (vapt_agent.py)
# ---------------------------------------------------------------------------
_VERIFICATION_LABEL = {
    "verified": "Verified vulnerability",
    "detected_unverified": "Detected, not verified",
    "false_positive": "False positive",
    "inconclusive": "Inconclusive",
    "not_vulnerable": "Not vulnerable (hypothesis disproven)",
    "not_tested": "Observation (not actively verified)",
}


def _e(value):
    return html.escape(str(value if value is not None else ""))


def build_agent_report(run):
    findings = run.get("findings", [])
    probes = run.get("probes", [])
    autonomy = run.get("autonomy", {})
    order = {"verified": 0, "detected_unverified": 1, "inconclusive": 2,
             "false_positive": 3, "not_tested": 4}
    findings = sorted(findings, key=lambda f: (order.get(f.get("verification", "not_tested"), 9),
                                               {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}.get(f.get("severity"), 5)))
    frows = "".join(
        "<tr>" + "".join([
            f"<td>{_e(f.get('severity'))}</td>",
            f"<td>{_e(f.get('title'))}</td>",
            f"<td class='v-{_e(f.get('verification', 'not_tested'))}'>{_e(_VERIFICATION_LABEL.get(f.get('verification', 'not_tested')))}</td>",
            f"<td>{_e(f.get('source_tool'))}</td>",
            f"<td><ul>{''.join(f'<li><code>{_e(x)}</code></li>' for x in f.get('evidence', []) if x)}</ul>"
            + (f"<small>evidence file: <code>{_e(Path(f['evidence_file']).name)}</code></small>" if f.get("evidence_file") else "")
            + (f"<br><small>PoC: <b>{_e(f.get('poc_status'))}</b> (executed against the target) - "
               f"<code>pocs/{_e(Path(f['poc_dir']).name)}/poc.py</code></small>" if f.get("poc_dir") else
               (f"<br><small>PoC: {_e(f.get('poc_status'))}</small>" if f.get("poc_status") else ""))
            + "</td>",
            f"<td>{_e(f.get('remediation'))}</td>",
        ]) + "</tr>" for f in findings)
    prows = "".join(
        "<tr>" + "".join([
            f"<td>{_e(p.get('tool'))}</td><td>{_e(p.get('technique'))}</td>",
            f"<td><code>{_e(p.get('method'))} {_e(p.get('path'))}</code></td><td><code>{_e(p.get('parameter'))}</code></td>",
            f"<td class='v-{_e(p.get('verdict'))}'>{_e(_VERIFICATION_LABEL.get(p.get('verdict'), p.get('verdict')))}</td>",
            f"<td>{_e(p.get('reason'))}<br><small>{_e(p.get('confirmation'))}</small></td>",
            f"<td>{_e(p.get('requests_sent'))}</td>",
            f"<td><code>{_e(Path(p['evidence_file']).name) if p.get('evidence_file') else ''}</code></td>",
        ]) + "</tr>" for p in probes)
    trows = "".join(
        f"<tr><td>{_e(t['step'])}</td><td>{_e(t['tool'])}</td><td><code>{_e(json.dumps(t['args'])[:300])}</code></td>"
        f"<td>{'ERROR' if t['is_error'] else 'ok'}</td><td><code>{_e(t['result_preview'][:240])}</code></td></tr>"
        for t in run.get("tool_calls", []))
    triage = run.get("triage") or {}
    checks = autonomy.get("checks", {})
    crows = "".join(f"<tr><td>{_e(k)}</td><td>{'yes' if v else 'no'}</td></tr>" for k, v in checks.items())
    counts = {}
    for f in run.get("findings", []):
        counts[f.get("verification", "not_tested")] = counts.get(f.get("verification", "not_tested"), 0) + 1
    title = f"AI VAPT agent report - {run.get('target', '')}"
    return f"""<!doctype html><html lang='en'><meta charset='utf-8'><meta name='viewport' content='width=device-width'>
<title>{_e(title)}</title><style>
body{{font:14px/1.45 system-ui;max-width:1300px;margin:2rem auto;padding:0 1rem;color:#1d1d1f;background:#fff}}
table{{border-collapse:collapse;width:100%;margin:.5rem 0 1.5rem}}th,td{{border:1px solid #d0d0d0;padding:.45rem;text-align:left;vertical-align:top}}
th{{background:#f1f1f1}}code{{overflow-wrap:anywhere;font-size:12px}}ul{{margin:0;padding-left:1rem}}
.v-verified{{background:#fde2e2;font-weight:600}}.v-detected_unverified{{background:#fff3cd}}.v-false_positive,.v-not_vulnerable{{background:#e8f5e9}}.v-inconclusive{{background:#eceff1}}
.meta td:first-child{{width:16rem;font-weight:600}}
</style>
<h1>{_e(title)}</h1>
<table class='meta'>
<tr><td>Run</td><td>{_e(run.get('run_id'))} ({_e(run.get('started'))} &rarr; {_e(run.get('finished'))})</td></tr>
<tr><td>Engagement</td><td>{_e(run.get('engagement_id'))} / mode {_e(run.get('mode'))}</td></tr>
<tr><td>Planner / provider / model</td><td>{_e(run.get('planner'))} / {_e(run.get('provider'))} / {_e(run.get('model'))} (API reported: {_e(', '.join(autonomy.get('models_reported_by_api', [])))})</td></tr>
<tr><td>Stop reason</td><td>{_e(run.get('stop_reason'))}; steps {_e(run.get('steps_used'))}; tool calls {_e(len(run.get('tool_calls', [])))}; tokens {_e(run.get('usage', {}).get('total_tokens'))}</td></tr>
<tr><td>Findings by verification</td><td>{_e(json.dumps(counts))}</td></tr>
</table>
<h2>Agent conclusion</h2><pre style='white-space:pre-wrap'>{_e(run.get('agent_note'))}</pre>
<h2>Findings</h2>
<table><thead><tr><th>Severity</th><th>Finding</th><th>Verification</th><th>Tool</th><th>Evidence</th><th>Remediation</th></tr></thead><tbody>{frows}</tbody></table>
<h2>Hypotheses tested by active probes</h2>
<table><thead><tr><th>Probe</th><th>Technique</th><th>Request</th><th>Parameter</th><th>Verdict</th><th>Reason / confirmation</th><th>Requests</th><th>Evidence</th></tr></thead><tbody>{prows}</tbody></table>
<h2>Triage (model commentary, non-authoritative)</h2><pre style='white-space:pre-wrap'>{_e(json.dumps(triage, indent=2))}</pre>
<h2>Autonomy checks (computed from trace.jsonl)</h2><table><tbody>{crows}</tbody></table>
<h2>Decision trace</h2>
<table><thead><tr><th>Step</th><th>Tool chosen by model</th><th>Arguments</th><th>Outcome</th><th>Result excerpt</th></tr></thead><tbody>{trows}</tbody></table>
<p>Automated output requires human review. Only findings marked "Verified vulnerability" were confirmed by an independent check; raw requests/responses are in the evidence folder (session cookies redacted).</p>
</html>"""


def write_agent_reports(run, run_dir):
    from web_session import scrub_obj
    run = scrub_obj(json.loads(json.dumps(run, default=str)))  # operator credentials never stored
    folder = Path(run_dir)
    folder.mkdir(parents=True, exist_ok=True)
    json_path = folder / "report.json"
    html_path = folder / "report.html"
    json_path.write_text(json.dumps({k: run.get(k) for k in (
        "run_id", "target", "mode", "planner", "provider", "model", "stop_reason", "steps_used",
        "usage", "agent_note", "findings", "probes", "triage", "autonomy")}, indent=2, default=str))
    html_path.write_text(build_agent_report(run), encoding="utf-8")
    return {"json": str(json_path), "html": str(html_path)}
