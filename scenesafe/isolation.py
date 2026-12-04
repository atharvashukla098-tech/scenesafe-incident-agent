"""Startup privilege self-check. In isolated mode (SCENESAFE_ISOLATED=1) a service refuses to start if its OS
account can read secrets it must not hold, or write state it must only read. The launcher passes the list."""
import os
import sqlite3
import sys

from . import config


def violations():
    found = []
    for p in filter(None, os.environ.get("SCENESAFE_FORBIDDEN_READ", "").split(os.pathsep)):
        try:
            with open(p, "rb") as f:
                f.read(1)
            found.append(f"can read {p}")
        except OSError:
            pass
    if os.environ.get("SCENESAFE_FORBID_DB_WRITE") == "1":
        try:
            c = sqlite3.connect(str(config.db_path()), timeout=1)
            c.execute("CREATE TABLE IF NOT EXISTS _isolation_probe(x)")
            c.execute("DROP TABLE _isolation_probe")
            c.commit()
            found.append("can write scenesafe.db")
        except sqlite3.Error:
            pass
    return found


def self_check(role):
    if os.environ.get("SCENESAFE_ISOLATED") != "1":
        return
    v = violations()
    if v:
        print(f"[{role}] REFUSING TO START, privilege violation: {'; '.join(v)}", file=sys.stderr, flush=True)
        sys.exit(3)
    print(f"[{role}] isolation self-check OK (uid={os.getuid()})", flush=True)
