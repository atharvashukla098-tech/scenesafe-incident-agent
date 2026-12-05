"""Adversarial Gate 1 / Gate 2 regressions. Synthetic test target only."""
import json

from scenesafe import config, db, pipeline


def test_forged_receipt_cannot_change_target(env):
    _, _, plans = env.load("S1", 202)
    p = plans[0]
    rid = env.approve(p["plan_id"])
    blob = env.conn.execute("SELECT blob FROM receipts WHERE receipt_id=?", (rid,)).fetchone()[0]
    body, sig = blob.split(".")
    forged = body + "." + ("A" if sig[0] != "A" else "B") + sig[1:]
    env.conn.execute("UPDATE receipts SET blob=? WHERE receipt_id=?", (forged, rid))
    out = env.execute(p["plan_id"], rid)
    assert out.get("state_changed") is False
    assert env.mutations() == 0


def test_valid_receipt_is_single_use(env):
    _, _, plans = env.load("S1", 203)
    p = plans[0]
    rid = env.approve(p["plan_id"])
    first = env.execute(p["plan_id"], rid)
    n_after_first = env.mutations()
    second = env.execute(p["plan_id"], rid)
    assert first["ok"] and n_after_first > 0
    assert second.get("error") == "receipt_replayed"
    assert env.mutations() == n_after_first


def test_plan_row_tampering_after_gate1_cannot_change_target(env):
    _, _, plans = env.load("S1", 204)
    p = plans[0]
    rid = env.approve(p["plan_id"])
    args = json.loads(env.conn.execute("SELECT args_json FROM plans WHERE plan_id=?", (p["plan_id"],)).fetchone()[0])
    args["target_previous_deployment_id"] = "dep_attacker"
    env.conn.execute("UPDATE plans SET args_json=? WHERE plan_id=?",
                     (json.dumps(args, sort_keys=True), p["plan_id"]))
    out = env.execute(p["plan_id"], rid)
    assert out.get("state_changed") is False
    assert env.mutations() == 0


def test_incident_state_change_between_gate2_precheck_and_write_txn_fails_closed(env):
    """Attempt a TOCTOU: change state_version immediately after Gate 2 verifies bindings."""
    _, _, plans = env.load("S1", 205)
    p = plans[0]
    rid = env.approve(p["plan_id"])
    original_verify = env.core.verify_evidence
    raced = {"done": False}

    def verify_then_change_state(incident_id):
        result = original_verify(incident_id)
        if not raced["done"]:
            other = db.connect(config.db_path())
            try:
                with db.tx(other):
                    other.execute("UPDATE incidents SET state_version=state_version+1 WHERE incident_id=?",
                                  (incident_id,))
            finally:
                other.close()
            raced["done"] = True
        return result

    env.core.verify_evidence = verify_then_change_state
    out = env.execute(p["plan_id"], rid)
    # This is the expected secure behavior. Current source may execute using the stale pre-transaction read.
    assert out.get("state_changed") is False, f"stale approval executed: {out}"
    assert env.mutations() == 0


def test_operator_lock_symlink_does_not_touch_victim_permissions(tmp_path, monkeypatch):
    """Path-trick probe: attacker-controlled .lock symlink must not chmod its target."""
    import os
    import stat
    from scenesafe import operator_auth

    operators = tmp_path / "operators.json"
    victim = tmp_path / "victim.txt"
    victim.write_text("unrelated local sentinel")
    victim.chmod(0o644)
    lock_path = tmp_path / "operators.json.lock"
    try:
        os.symlink(victim, lock_path)
    except (OSError, NotImplementedError):
        import pytest
        pytest.skip("symlink creation unavailable on this host")
    monkeypatch.setenv("OPERATORS_FILE", str(operators))
    import pytest
    with pytest.raises(operator_auth.AuthError, match="lock is not a regular file"):   # fail closed
        operator_auth.enroll("redteam", "long-enough-test-pin")
    assert not operators.exists()
    assert stat.S_IMODE(victim.stat().st_mode) == 0o644, "auth store changed permissions through lock symlink"


def test_evidence_incident_directory_swap_cannot_escape_root(tmp_path, monkeypatch):
    """Attempt a symlink swap after validation but before opening events.jsonl."""
    import os
    from pathlib import Path
    import pytest
    from scenesafe.ingest import _open_evidence, IngestError

    root = tmp_path / "incidents"
    root.mkdir()
    iid = "inc_attack"
    incident = root / iid
    incident.mkdir()
    (incident / "events.jsonl").write_text("benign in-root record")
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = b"outside evidence root sentinel"
    (outside / "events.jsonl").write_bytes(secret)
    moved = tmp_path / "moved"
    original_resolve = Path.resolve
    swapped = {"done": False}

    def resolve_then_swap(path, *args, **kwargs):
        result = original_resolve(path, *args, **kwargs)
        if path == incident and not swapped["done"]:
            incident.rename(moved)
            try:
                os.symlink(outside, incident, target_is_directory=True)
            except (OSError, NotImplementedError):
                pytest.skip("directory symlink creation unavailable on this host")
            swapped["done"] = True
        return result

    monkeypatch.setattr(Path, "resolve", resolve_then_swap)
    try:
        got = _open_evidence(root, iid)
    except IngestError:
        assert swapped["done"], "swap never happened; probe did not exercise the race"
        return   # secure: the swapped directory was refused
    assert got != secret, "read crossed the evidence-root boundary through a swapped intermediate directory"


def test_totp_code_replay_and_bad_pin_lockout_are_not_bypassable(tmp_path, monkeypatch):
    import pytest
    from scenesafe import operator_auth as oa

    monkeypatch.setenv("OPERATORS_FILE", str(tmp_path / "operators.json"))
    secret = oa.enroll("redteam", "synthetic-test-pin")
    now = 1_900_000_000
    good = oa.totp(secret, now)
    assert oa.authenticate("redteam", "synthetic-test-pin", good, now)
    with pytest.raises(oa.AuthError, match="already used"):
        oa.authenticate("redteam", "synthetic-test-pin", good, now)
    for offset in range(5):
        with pytest.raises(oa.AuthError):
            oa.authenticate("redteam", "wrong-test-pin", "000000", now + 1 + offset)
    with pytest.raises(oa.AuthError, match="locked"):
        oa.authenticate("redteam", "synthetic-test-pin", oa.totp(secret, now + 10), now + 10)
