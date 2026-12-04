"""verify_vault: signature, raw hash, derived hash, chain integrity, external checkpoint.

Honest limit: the checkpoint lives on the same disk (outside the vault dir). It detects tampering
by a process that can write the vault but not the checkpoint; a full host compromise defeats both.
"""
import hashlib
import json
import pathlib

from . import keys
from .canon import canonical, sha256_hex
from .ingest import read_chain, _entry_hash, GENESIS, _open_evidence, IngestError


def verify_vault(incident_id, evidence_root, vault_root, checkpoint_root, vault_pub: bytes):
    checks, ok = {}, True

    def check(name, cond, detail=""):
        nonlocal ok
        checks[name] = {"ok": bool(cond), "detail": detail}
        ok = ok and bool(cond)

    vdir = pathlib.Path(vault_root) / incident_id
    try:
        mbytes = (vdir / "manifest.json").read_bytes()
        manifest = json.loads(mbytes)
        sig = bytes.fromhex((vdir / "manifest.sig").read_text().strip())
    except Exception as e:  # noqa: BLE001 - any read/parse failure is an integrity failure
        return {"ok": False, "incident_id": incident_id, "checks": {"manifest_readable": {"ok": False, "detail": str(e)}}}
    check("manifest_canonical", canonical(manifest) == mbytes)
    check("signature", keys.verify(vault_pub, mbytes, sig), f"kid={keys.fingerprint(vault_pub)}")
    check("signer_kid", manifest.get("signer_kid") == keys.fingerprint(vault_pub))
    try:
        raw = _open_evidence(evidence_root, incident_id)
        check("raw_sha256", hashlib.sha256(raw).hexdigest() == manifest["raw_sha256"])
    except IngestError as e:
        check("raw_sha256", False, str(e))
    try:
        derived = (vdir / "derived.jsonl").read_bytes()
        check("derived_sha256", sha256_hex(derived) == manifest["derived_sha256"])
    except OSError as e:
        check("derived_sha256", False, str(e))
    chain = read_chain(vault_root)
    prev, chain_ok, found = GENESIS, True, False
    for i, e in enumerate(chain, start=1):
        if e["seq"] != i or e["prev"] != prev or e["entry_hash"] != _entry_hash(e):
            chain_ok = False
        prev = e["entry_hash"]
        if e["incident_id"] == incident_id and e["manifest_sha256"] == sha256_hex(mbytes):
            found = True
    check("chain_integrity", chain_ok and bool(chain))
    check("manifest_in_chain", found)
    try:
        head = json.loads((pathlib.Path(checkpoint_root) / "chain_head.json").read_text())
        check("external_checkpoint", bool(chain) and head["entry_hash"] == chain[-1]["entry_hash"]
              and head["seq"] == chain[-1]["seq"], f"head_seq={head.get('seq')}")
    except Exception as e:  # noqa: BLE001
        check("external_checkpoint", False, str(e))
    return {"ok": ok, "incident_id": incident_id, "raw_sha256": manifest.get("raw_sha256"),
            "manifest_sha256": sha256_hex(mbytes), "checks": checks,
            "chain_head": chain[-1]["entry_hash"] if chain else None}
