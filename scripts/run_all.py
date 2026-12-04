"""Start the loopback stack as separate processes: mock WAF, target-shop, scenesafe-ro, scenesafe-act.
Usage: python scripts/run_all.py [SCENARIO]   (default S1). Ctrl-C stops everything.
TrueForge itself is started separately (see trueforge/PHASE0.md)."""
import os
import pathlib
import signal
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
PY = sys.executable


def main():
    scenario = sys.argv[1] if len(sys.argv) > 1 else "S1"
    sys.path.insert(0, str(ROOT))
    from scenesafe import config, db
    config.load_env()
    db.init(config.db_path()).close()   # scenesafe-ro opens the DB read-only, so it must already exist
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    procs = [
        subprocess.Popen([PY, "-m", "target_shop.waf"], cwd=ROOT, env=env),
        subprocess.Popen([PY, "-m", "target_shop.server", scenario], cwd=ROOT, env=env),
        subprocess.Popen([PY, "-m", "scenesafe.ro_server"], cwd=ROOT, env=env),
        subprocess.Popen([PY, "-m", "scenesafe.act_server"], cwd=ROOT, env=env),
    ]
    print(f"stack up for scenario {scenario}. Ctrl-C to stop.", flush=True)

    def stop(*_):
        for p in procs:
            p.terminate()
        sys.exit(0)

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    while True:
        if any(p.poll() is not None for p in procs):
            print("a service exited; stopping", file=sys.stderr)
            stop()
        time.sleep(1)


if __name__ == "__main__":
    main()
