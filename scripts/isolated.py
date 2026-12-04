"""Run SceneSafe with one OS account per component (requires root to set up; services then drop privileges).

  sudo python scripts/isolated.py setup [--root DIR]     (default ../.scenesafe-iso) build the layout, copy keys with per-account ownership
  sudo python scripts/isolated.py check [--root DIR]     privilege matrix: who can read/write what (exit 1 on mismatch)
  sudo python scripts/isolated.py up S1 [--root DIR]     start waf, shop, ro, act as separate accounts (Ctrl-C stops)
  sudo python scripts/isolated.py as ROLE -- CMD...      run a one-shot command (seed/analyze/approve/report) as ROLE

Accounts are numeric UIDs so no /etc/passwd edits are needed. Production would use named system users / systemd
DynamicUser. Honest limit: root, or a kernel exploit, defeats all of this.
"""
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import sysconfig
import time

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

G_DB, G_EV = 61100, 61101           # shared-db writers / evidence+trusted readers
ROLES = {                            # uid, supplementary groups
    "shop": (61001, []), "waf": (61002, []), "ro": (61003, [G_EV]), "act": (61004, [G_DB, G_EV]),
    "gate": (61005, [G_DB, G_EV]), "ingest": (61006, []), "policy": (61007, [G_DB, G_EV]),
}


def layout(root):
    r = pathlib.Path(root)
    return {
        "root": r, "evidence": r / "evidence", "incidents": r / "evidence/incidents", "vault": r / "evidence/vault",
        "checkpoints": r / "evidence/checkpoints", "trusted": r / "trusted", "data": r / "trusted/data",
        "db": r / "trusted/data/scenesafe.db", "actdir": r / "trusted/act", "ledger": r / "trusted/act/act_ledger.db",
        "gatedir": r / "trusted/gate", "operators": r / "trusted/gate/operators.json",
        "pub": r / "keys/pub", "vaultkeydir": r / "keys/vault", "actionkeydir": r / "keys/action",
        "vault_key": r / "keys/vault/vault_ed25519.key", "action_key": r / "keys/action/action_ed25519.key",
        "vault_pub": r / "keys/pub/vault_ed25519.pub", "action_pub": r / "keys/pub/action_ed25519.pub",
    }


def _own(p, uid, gid, mode):
    os.chown(p, uid, gid)
    os.chmod(p, mode)


def setup(root):
    from scenesafe import config, db
    config.load_env(REPO / ".env")
    L = layout(root)
    if L["root"].exists():
        shutil.rmtree(L["root"])
    for k in ("incidents", "vault", "checkpoints", "data", "actdir", "gatedir", "pub", "vaultkeydir", "actionkeydir"):
        L[k].mkdir(parents=True, exist_ok=True)
    _own(L["root"], 0, 0, 0o755)
    _own(L["evidence"], ROLES["ingest"][0], G_EV, 0o750)   # ingest owns evidence; it is not a trusted reader
    _own(L["trusted"], 0, G_EV, 0o750)             # shop/waf cannot even traverse here
    _own(L["root"] / "keys", 0, 0, 0o755)
    for k in ("incidents", "vault", "checkpoints"):
        _own(L[k], ROLES["ingest"][0], G_EV, 0o2750)  # only ingest writes evidence; trusted roles read
    _own(L["data"], 0, G_DB, 0o2775)                # shared-db writers create -wal/-shm; others read only
    _own(L["actdir"], ROLES["act"][0], ROLES["act"][0], 0o700)
    _own(L["gatedir"], ROLES["gate"][0], ROLES["gate"][0], 0o700)
    _own(L["pub"], 0, 0, 0o755)
    _own(L["vaultkeydir"], ROLES["ingest"][0], ROLES["ingest"][0], 0o700)
    _own(L["actionkeydir"], ROLES["gate"][0], ROLES["gate"][0], 0o700)
    for name, kd, uid in (("vault", L["vaultkeydir"], ROLES["ingest"][0]), ("action", L["actionkeydir"], ROLES["gate"][0])):
        shutil.copy(REPO / f"keys/{name}_ed25519.key", kd / f"{name}_ed25519.key")
        _own(kd / f"{name}_ed25519.key", uid, uid, 0o600)
        shutil.copy(REPO / f"keys/{name}_ed25519.pub", L["pub"] / f"{name}_ed25519.pub")
        _own(L["pub"] / f"{name}_ed25519.pub", 0, 0, 0o644)
    old = os.umask(0o002)
    try:
        L["db"].touch(mode=0o664)
        db.init(L["db"]).close()
        for suffix in ("", "-wal", "-shm"):
            p = pathlib.Path(str(L["db"]) + suffix)
            if p.exists():
                _own(p, 0, G_DB, 0o664)
    finally:
        os.umask(old)
    print(f"isolated layout ready at {L['root']}")


def role_env(role, root):
    """Each account gets only the secrets its job needs."""
    from scenesafe import config
    config.load_env(REPO / ".env")
    L = layout(root)
    py = os.path.realpath(sys.executable)
    base = {
        "PATH": "/usr/bin:/bin", "PYTHONPATH": str(REPO), "PYTHONDONTWRITEBYTECODE": "1",
        "LD_LIBRARY_PATH": os.path.realpath(sysconfig.get_config_var("LIBDIR") or os.path.dirname(py)),
        "SCENESAFE_ISOLATED": "1", "SCENESAFE_ROLE": role, "SCENESAFE_PY": py,
        "SCENESAFE_DB_PATH": str(L["db"]), "INCIDENTS_DIR": str(L["incidents"]), "VAULT_DIR": str(L["vault"]),
        "CHECKPOINT_DIR": str(L["checkpoints"]), "VAULT_PUBLIC_KEY_PATH": str(L["vault_pub"]),
        "ACTION_PUBLIC_KEY_PATH": str(L["action_pub"]), "ACT_LEDGER_PATH": str(L["ledger"]),
        "OPERATORS_FILE": str(L["operators"]), "SCENARIO_INDEX_PATH": str(L["vault"] / "scenario_index.json"), "TRUSTED_PROXIES": config.get("TRUSTED_PROXIES", "10.0.0.0/24,127.0.0.1/32"),
        "APPROVERS": config.get("APPROVERS", "operator1"),
        "CANARY_WINDOW_SECONDS": config.get("CANARY_WINDOW_SECONDS", "5"),
        "CANARY_PROBES_PER_WINDOW": config.get("CANARY_PROBES_PER_WINDOW", "20"),
        "RECEIPT_TTL_SECONDS": config.get("RECEIPT_TTL_SECONDS", "600"),
    }
    for k in ("TARGET_SHOP_PORT", "MOCK_WAF_PORT", "SCENESAFE_RO_PORT", "SCENESAFE_ACT_PORT"):
        if config.get(k):
            base[k] = config.get(k)
    secrets = {
        "shop": ["TARGET_ADMIN_TOKEN", "TARGET_READ_TOKEN"], "waf": ["TARGET_ADMIN_TOKEN", "TARGET_READ_TOKEN"],
        "ro": ["SCENESAFE_RO_TOKEN"], "act": ["SCENESAFE_ACT_TOKEN", "TARGET_ADMIN_TOKEN"],
        "gate": ["TARGET_READ_TOKEN"], "policy": ["TARGET_READ_TOKEN"], "ingest": [],
    }[role]
    for k in secrets:
        base[k] = config.get(k, "")
    extra = {"ingest": {"VAULT_SIGNING_KEY_PATH": str(L["vault_key"])},
             "gate": {"ACTION_SIGNING_KEY_PATH": str(L["action_key"])}}.get(role, {})
    base.update(extra)
    forbidden = {
        "shop": [L["db"], L["vault_key"], L["action_key"], L["ledger"], L["operators"]],
        "waf": [L["db"], L["vault_key"], L["action_key"], L["ledger"], L["operators"]],
        "ro": [L["vault_key"], L["action_key"], L["ledger"], L["operators"]],
        "act": [L["vault_key"], L["action_key"], L["operators"]],
        "gate": [L["vault_key"], L["ledger"]],
        "policy": [L["vault_key"], L["action_key"], L["ledger"], L["operators"]],
        "ingest": [L["action_key"], L["ledger"], L["operators"], L["db"]],
    }[role]
    base["SCENESAFE_FORBIDDEN_READ"] = os.pathsep.join(map(str, forbidden))
    if role in ("ro", "shop", "waf", "ingest"):
        base["SCENESAFE_FORBID_DB_WRITE"] = "1"
    return base


def as_role(role, argv, root, **popen):
    uid, groups = ROLES[role]
    cmd = ["setpriv", f"--reuid={uid}", f"--regid={uid}",
           f"--groups={','.join(map(str, groups))}" if groups else "--clear-groups", "--no-new-privs", "--"]
    py = os.path.realpath(sys.executable)
    argv = [py if a == "python" else a for a in argv]
    return subprocess.Popen(cmd + argv, env=role_env(role, root), cwd="/", **popen)


PROBE = r"""
import os, sqlite3, sys, json
res = {}
for name, p in json.loads(sys.argv[1]).items():
    try:
        open(p, "rb").read(1); res["read:" + name] = True
    except OSError:
        res["read:" + name] = False
try:
    c = sqlite3.connect(sys.argv[2], timeout=1); c.execute("CREATE TABLE IF NOT EXISTS _p(x)"); c.execute("DROP TABLE _p"); c.commit()
    res["write:db"] = True
except sqlite3.Error:
    res["write:db"] = False
try:
    open(os.path.join(sys.argv[3], ".probe"), "w").close(); os.remove(os.path.join(sys.argv[3], ".probe")); res["write:vault"] = True
except OSError:
    res["write:vault"] = False
print(json.dumps(res))
"""

PUB = {"vault_pub", "action_pub"}   # public keys are public by design
EXPECT_READ = {  # role -> which of these it MAY read
    "shop": PUB, "waf": PUB,
    "ro": PUB | {"db", "evidence"},
    "act": PUB | {"db", "evidence", "ledger"},
    "gate": PUB | {"db", "evidence", "action_key", "operators"},
    "policy": PUB | {"db", "evidence"},
    "ingest": PUB | {"evidence", "vault_key"},
}
EXPECT_WRITE_DB = {"act", "gate", "policy"}
EXPECT_WRITE_VAULT = {"ingest"}


def check(root):
    import json
    L = layout(root)
    # make sure ledger/operators exist so the probe is meaningful
    p = as_role("act", ["python", "-c", f"import sqlite3;sqlite3.connect({str(L['ledger'])!r}).execute('create table if not exists used(x)')"], root)
    p.wait()
    p = as_role("gate", ["python", "-c", f"open({str(L['operators'])!r},'a').close()"], root)
    p.wait()
    ev = next(iter(sorted(L["incidents"].glob("*/events.jsonl"))), None)
    targets = {"db": L["db"], "vault_key": L["vault_key"], "action_key": L["action_key"], "ledger": L["ledger"],
               "operators": L["operators"], "vault_pub": L["vault_pub"], "action_pub": L["action_pub"]}
    if ev:
        targets["evidence"] = ev
    rows, ok = [], True
    for role in ROLES:
        out = as_role(role, ["python", "-c", PROBE, json.dumps({k: str(v) for k, v in targets.items()}), str(L["db"]),
                             str(L["vault"])], root, stdout=subprocess.PIPE).communicate()[0]
        res = json.loads(out)
        for key, val in sorted(res.items()):
            kind, what = key.split(":")
            want = (what in EXPECT_READ[role]) if kind == "read" else \
                   (role in EXPECT_WRITE_DB) if what == "db" else (role in EXPECT_WRITE_VAULT)
            if what == "evidence" and kind == "read" and not ev:
                continue
            good = val == want
            ok &= good
            rows.append((role, key, val, want, good))
    print(f"{'role':<7} {'capability':<17} {'actual':<6} {'expect':<6}")
    for role, key, val, want, good in rows:
        print(f"{role:<7} {key:<17} {str(val):<6} {str(want):<6} {'' if good else '<-- MISMATCH'}")
    print("ISOLATION MATRIX OK" if ok else "ISOLATION MATRIX FAILED")
    return 0 if ok else 1


def up(root, scenario):
    procs = [as_role("waf", ["python", "-m", "target_shop.waf"], root),
             as_role("shop", ["python", "-m", "target_shop.server", scenario], root),
             as_role("act", ["python", "-m", "scenesafe.act_server"], root)]
    time.sleep(1.5)  # act holds the db open first so read-only readers find -wal/-shm
    procs.append(as_role("ro", ["python", "-m", "scenesafe.ro_server"], root))
    print(f"isolated stack up ({scenario}); Ctrl-C to stop", flush=True)

    def stop(*_):
        for p in procs:
            p.terminate()
        sys.exit(0)
    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    while True:
        if any(p.poll() is not None for p in procs):
            print("a service exited; stopping", file=sys.stderr, flush=True)
            stop()
        time.sleep(0.5)


def main(argv):
    root = os.environ.get("SCENESAFE_ISO_ROOT", str(REPO.parent / ".scenesafe-iso"))
    if "--root" in argv:
        i = argv.index("--root")
        root = argv[i + 1]
        argv = argv[:i] + argv[i + 2:]
    if os.geteuid() != 0:
        print("must run as root (it drops privileges per service)", file=sys.stderr)
        return 2
    if not argv:
        print(__doc__)
        return 2
    if argv[0] == "setup":
        setup(root)
        return 0
    if argv[0] == "check":
        return check(root)
    if argv[0] == "up":
        up(root, argv[1] if len(argv) > 1 else "S1")
        return 0
    if argv[0] == "as":
        role, rest = argv[1], argv[argv.index("--") + 1:]
        return as_role(role, rest, root).wait()
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
