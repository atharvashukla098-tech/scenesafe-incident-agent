"""Ingest -> verify vault -> analyze -> propose plans. Run by the operator/policy service, not by the LLM."""
import json

from . import config, db, forensics, keys, policy
from .canon import sha256_hex
from .ingest import ingest, load_derived
from .vault import verify_vault


def vault_pub():
    return keys.read_hex(config.key_path("VAULT_PUBLIC_KEY_PATH"))


def run_ingest(incident_id):
    seed = keys.read_secret(config.key_path("VAULT_SIGNING_KEY_PATH"))
    return ingest(incident_id, config.incidents_dir(), config.vault_dir(), config.checkpoint_dir(), seed)


def verify(incident_id):
    return verify_vault(incident_id, config.incidents_dir(), config.vault_dir(), config.checkpoint_dir(), vault_pub())


def analyze_incident(conn, incident_id, adapter, pub=None):
    """Fail closed: a failed vault check records INSUFFICIENT/abstain and creates zero plans."""
    v = verify_vault(incident_id, config.incidents_dir(), config.vault_dir(), config.checkpoint_dir(),
                     pub if pub is not None else vault_pub())
    if not v["ok"]:
        analysis = {"incident_id": incident_id, "evidence_status": "INSUFFICIENT_EVIDENCE", "causes": [],
                    "contradictions": [], "recommended_actions": [], "abstain_reason": "vault integrity failed",
                    "vault": v}
        with db.tx(conn):
            conn.execute(
                "INSERT INTO incidents VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(incident_id) DO UPDATE SET "
                "evidence_status='INSUFFICIENT_EVIDENCE', state='VAULT_INTEGRITY_FAILED', analysis_json=excluded.analysis_json "
                "WHERE incidents.state='ANALYZED'",
                (incident_id, v.get("raw_sha256") or "", v.get("manifest_sha256") or "",
                 "INSUFFICIENT_EVIDENCE", "VAULT_INTEGRITY_FAILED", 0, None,
                 json.dumps(analysis, sort_keys=True), db.now()))
            conn.execute("UPDATE plans SET status='DENIED' WHERE incident_id=? AND status IN ('PENDING','APPROVED')",
                         (incident_id,))
        return analysis, []
    records = load_derived(config.vault_dir(), incident_id)
    analysis, ctx = forensics.analyze(records, config.trusted_proxies())
    manifest = {"raw_sha256": v["raw_sha256"], "manifest_sha256": v["manifest_sha256"]}
    return policy.propose(conn, incident_id, manifest, analysis, ctx, adapter.get_state())
