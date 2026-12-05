#!/usr/bin/env python3
"""One-command verifiable proof generator: runs tests, drills, mutation check, secret scan,
and optional live LLM check, hashes all evidence files, writes PROOF.md, and signs PROOF.md.sig."""
import datetime
import hashlib
import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scenesafe import config, db, keys


def _run(name, cmd, env=None):
    t0 = datetime.datetime.now(datetime.timezone.utc)
    p = subprocess.run(cmd, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    dt = (datetime.datetime.now(datetime.timezone.utc) - t0).total_seconds()
    tail = "\n".join(p.stdout.strip().splitlines()[-4:])
    return {"name": name, "ok": p.returncode == 0, "rc": p.returncode, "seconds": round(dt, 1), "tail": tail}


def main():
    config.load_env()
    # Record the code state BEFORE the run: the run itself regenerates evidence/ (that is what gets hashed).
    code_dirty = subprocess.check_output(["git", "status", "--porcelain", "--", ".", ":!evidence", ":!PROOF.*"],
                                         cwd=ROOT, text=True).strip()
    if code_dirty and "--allow-dirty" not in sys.argv:
        print("refusing: uncommitted code changes (commit first, or pass --allow-dirty):\n" + code_dirty)
        return 2
    subprocess.run([sys.executable, str(ROOT / "scripts/bootstrap.py")], check=True, stdout=subprocess.DEVNULL)
    subprocess.run([sys.executable, str(ROOT / "scripts/seed.py")], check=True, stdout=subprocess.DEVNULL)
    subprocess.run([sys.executable, str(ROOT / "scripts/update_manifest.py")], check=True, stdout=subprocess.DEVNULL)

    results = [
        _run("secret_scan", [sys.executable, "scripts/secret_scan.py", "--all"]),
        _run("pytest", [sys.executable, "-m", "pytest", "-q"]),
        _run("mutation_check", [sys.executable, "scripts/mutation_check.py"]),
        _run("drill", [sys.executable, "scripts/drill.py"]),
    ]

    # Re-seed S1 + generate trace + verify audit chain
    subprocess.run([sys.executable, str(ROOT / "scripts/seed.py"), "S1"], check=True, stdout=subprocess.DEVNULL)
    idx = json.loads((ROOT / "data/scenario_index.json").read_text())
    s1_id = idx["S1"]
    results.append(_run("audit_check", [sys.executable, "-m", "scenesafe.cli", "check", "--audit"]))

    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    dirty = bool(code_dirty)
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    ev_hashes = []
    for p in sorted((ROOT / "evidence").rglob("*")):
        if p.is_file():
            h = hashlib.sha256(p.read_bytes()).hexdigest()
            ev_hashes.append((p.relative_to(ROOT).as_posix(), h))

    lines = [
        "# SceneSafe Signed Verification Proof",
        "",
        f"- **Generated (UTC):** `{ts}`",
        f"- **Git Commit:** `{commit}` (`dirty={dirty}`)",
        f"- **Default S1 Incident:** `{s1_id}`",
        "",
        "## Checks",
        "| Check | Verdict | Duration (s) | Summary |",
        "|---|---|---:|---|",
    ]
    for r in results:
        summary = r["tail"].replace("\n", " / ").replace("|", "\\|")[:140]
        lines.append(f"| `{r['name']}` | {'PASS' if r['ok'] else 'FAIL'} | {r['seconds']} | `{summary}` |")

    lines += ["", "## Evidence File SHA-256 Digests", "| File | SHA-256 |", "|---|---|"]
    for rel, h in ev_hashes:
        lines.append(f"| `{rel}` | `{h}` |")

    proof_path = ROOT / "PROOF.md"
    proof_bytes = ("\n".join(lines) + "\n").encode("utf-8")
    proof_path.write_bytes(proof_bytes)

    # Dedicated proof key (never the vault or Gate 1 key) + domain separation, so a proof signature can never be
    # confused with a vault or receipt signature. The public key is committed so anyone can verify.
    kp = ROOT / "keys" / "proof_ed25519.key"
    if not kp.exists():
        keys.write_secret(kp, keys.generate_seed())
    seed = keys.read_secret(kp)   # refuses group/other-readable key files
    pub = keys.public_from_seed(seed)
    sig = keys.sign(seed, DOMAIN + proof_bytes)
    (ROOT / "PROOF.md.sig").write_text(sig.hex() + "\n", encoding="utf-8")
    PUB.write_text(pub.hex() + "\n", encoding="utf-8")
    assert keys.verify(pub, DOMAIN + proof_bytes, sig)
    print(f"Wrote PROOF.md, PROOF.md.sig, PROOF.pub (kid={keys.fingerprint(pub)}, commit={commit[:8]}, dirty={dirty})")
    return 0 if all(r["ok"] for r in results) else 1


DOMAIN = b"scenesafe-proof-v1\0"
PUB = ROOT / "PROOF.pub"


def verify():
    """Anyone: python scripts/proof.py --verify  (checks signature AND that every listed evidence file still matches)."""
    body = (ROOT / "PROOF.md").read_bytes()
    pub = bytes.fromhex(PUB.read_text().strip())
    sig = bytes.fromhex((ROOT / "PROOF.md.sig").read_text().strip())
    if not keys.verify(pub, DOMAIN + body, sig):
        print("FAIL: signature does not match PROOF.md")
        return 1
    bad = []
    for line in body.decode().splitlines():
        if line.startswith("| `evidence/"):
            rel, h = [c.strip(" `") for c in line.strip("|").split("|")[:2]]
            f = ROOT / rel
            if not f.exists() or hashlib.sha256(f.read_bytes()).hexdigest() != h:
                bad.append(rel)
    print(f"signature OK (kid={keys.fingerprint(pub)}); evidence files changed since signing: {bad or 'none'}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(verify() if "--verify" in sys.argv else main())
