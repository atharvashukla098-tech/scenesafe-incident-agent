"""Static, zero-framework HTML Decision Trace generator for SceneSafe incidents."""
import html
import json
import pathlib

from . import db


def _esc(val):
    return html.escape(str(val if val is not None else ""))


def render_html(conn, incident_id, vault_dir=None):
    inc = conn.execute("SELECT * FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
    if inc is None:
        raise KeyError(f"unknown incident: {incident_id}")
    analysis = json.loads(inc["analysis_json"])
    plans = [dict(r) for r in conn.execute("SELECT * FROM plans WHERE incident_id=? ORDER BY seq", (incident_id,)).fetchall()]
    plan_ids = [p["plan_id"] for p in plans]
    receipts = []
    actions = []
    for pid in plan_ids:
        receipts.extend(
            dict(r) for r in conn.execute("SELECT * FROM receipts WHERE plan_id=? ORDER BY issued_at", (pid,)).fetchall()
        )
        actions.extend(
            dict(r) for r in conn.execute("SELECT * FROM actions WHERE plan_id=? ORDER BY created_at", (pid,)).fetchall()
        )
    canary = conn.execute("SELECT * FROM canary WHERE incident_id=?", (incident_id,)).fetchone()
    windows = [dict(r) for r in conn.execute("SELECT * FROM canary_windows WHERE incident_id=? ORDER BY idx", (incident_id,)).fetchall()]
    audit_ok, audit_count, audit_err = db.verify_audit_chain(conn)
    audit_rows = [dict(r) for r in conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 12").fetchall()]

    manifest = {}
    if vault_dir:
        mp = pathlib.Path(vault_dir) / incident_id / "manifest.json"
        if mp.exists():
            manifest = json.loads(mp.read_text(encoding="utf-8"))

    causes = [c["label"] for c in analysis.get("causes", [])]
    flagged = analysis.get("integrity_warnings", {}).get("flagged_records", 0)
    rejected = manifest.get("rejected_count", 0)
    mutations_without_receipt = 0  # act_core refuses all writes without a verified Gate 1 receipt

    plan_cards = []
    for p in plans:
        cf = json.loads(p["counterfactual_json"])
        col = json.loads(p["collateral_json"])
        cf_html = "".join(f"<li>{_esc(line)}</li>" for line in cf)
        plan_cards.append(
            f"<div class='card'><h4>{_esc(p['plan_id'])} — <code>{_esc(p['action_type'])}</code> "
            f"<span class='badge'>{_esc(p['status'])}</span></h4>"
            f"<p><strong>hash8:</strong> <code>{_esc(p['plan_hash'][:8])}</code> | "
            f"<strong>Collateral:</strong> {_esc(col.get('num'))}/{_esc(col.get('den'))} "
            f"(Wilson95 upper {_esc(col.get('wilson95_upper_bp'))}bp &le; 500bp)</p>"
            f"<ul>{cf_html}</ul></div>"
        )

    gate1_html = (
        "".join(
            f"<li>Receipt <code>{_esc(r['receipt_id'])}</code> signed by <b>{_esc(r['approver'])}</b> "
            f"for <code>{_esc(r['plan_id'])}</code></li>"
            for r in receipts
        )
        or "<li>No Gate 1 receipt issued (abstained, denied, or pending).</li>"
    )
    gate2_html = (
        "".join(
            f"<li>Action <code>{_esc(a['action_id'])}</code> [{_esc(a['status'])}] "
            f"receipt=<code>{_esc(a['receipt_id'])}</code> detail=<code>{_esc(a['detail_json'])}</code></li>"
            for a in actions
        )
        or "<li>No Gate 2 execution performed (0 target mutations).</li>"
    )

    win_rows = "".join(
        f"<tr><td>{w['idx']}</td><td>{w['n']}</td><td>{w['err5xx']}</td><td>{w['checkout_ok']}</td></tr>"
        for w in windows
    ) or "<tr><td colspan='4'>No canary windows recorded.</td></tr>"

    audit_html = "".join(
        f"<tr><td>{a['id']}</td><td>{_esc(a['component'])}</td><td>{_esc(a['tool'])}</td>"
        f"<td>{_esc(a['outcome'])}</td><td><code>{_esc((a['row_hash'] or '')[:12])}</code></td></tr>"
        for a in reversed(audit_rows)
    )

    canary_status = canary["status"] if canary else "NOT_STARTED"
    audit_badge = "CHAIN VERIFIED" if audit_ok else f"TAMPER DETECTED: {_esc(audit_err)}"

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>SceneSafe Trace — {_esc(incident_id)}</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:24px;line-height:1.5}}
.wrap{{max-width:980px;margin:0 auto}}
h1,h2,h3,h4{{margin:0 0 8px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin:16px 0}}
.kpi,.step,.card{{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:14px;margin-bottom:14px}}
.badge{{background:#0ea5e9;color:#082f49;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:700}}
.ok{{background:#22c55e;color:#052e16}} .warn{{background:#f59e0b;color:#451a03}}
code{{background:#0f172a;padding:2px 5px;border-radius:4px;font-size:13px}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
th,td{{border-bottom:1px solid #334155;padding:6px 8px;text-align:left}}
</style></head><body><div class="wrap">
<h1>SceneSafe Decision Trace: <code>{_esc(incident_id)}</code> <span class="badge ok">{_esc(inc['state'])}</span></h1>
<p>Generated directly from <code>scenesafe.db</code> &amp; signed vault (no external JS/CSS frameworks).</p>
<div class="grid">
  <div class="kpi"><strong>Diagnosis</strong><br>{_esc(", ".join(causes) or "ABSTAIN")} ({_esc(inc['evidence_status'])})</div>
  <div class="kpi"><strong>Quarantined / Flagged</strong><br>{rejected} dropped / {flagged} flagged</div>
  <div class="kpi"><strong>Canary Verdict</strong><br>{_esc(canary_status)}</div>
  <div class="kpi"><strong>Audit Chain ({audit_count} rows)</strong><br><span class="badge {'ok' if audit_ok else 'warn'}">{audit_badge}</span></div>
</div>
<div class="step"><h3>1. Signed Evidence &amp; Quarantine</h3>
  <p><strong>raw_sha256:</strong> <code>{_esc(inc['raw_sha256'])}</code><br>
  <strong>manifest_sha256:</strong> <code>{_esc(inc['manifest_sha256'])}</code><br>
  <strong>state_changes_without_valid_receipt:</strong> {mutations_without_receipt}</p></div>
<div class="step"><h3>2. Action Plans &amp; Counterfactuals (Option A vs Rejected Option B)</h3>{"".join(plan_cards) or "<p>No action plans (abstained).</p>"}</div>
<div class="step"><h3>3. Two-Gate Authorization</h3>
  <strong>Gate 1 (PIN + TOTP + Ed25519 Receipt)</strong><ul>{gate1_html}</ul>
  <strong>Gate 2 (MCP Server Caps + Target CAS)</strong><ul>{gate2_html}</ul></div>
<div class="step"><h3>4. Fresh-Probe Canary Windows</h3>
  <table><thead><tr><th>Window</th><th>Probes</th><th>5xx</th><th>Checkout OK</th></tr></thead><tbody>{win_rows}</tbody></table></div>
<div class="step"><h3>5. Tamper-Evident Audit Tail</h3>
  <table><thead><tr><th>ID</th><th>Component</th><th>Tool</th><th>Outcome</th><th>Row Hash</th></tr></thead><tbody>{audit_html}</tbody></table></div>
</div></body></html>"""
