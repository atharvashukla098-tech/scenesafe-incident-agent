"""Create local secrets: Ed25519 keys (mode 600) and a .env with random bearer tokens (mode 600).
Never overwrites existing files. Prints no secret values."""
import os
import pathlib
import secrets
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scenesafe import keys  # noqa: E402


def make_key(name):
    priv, pub = ROOT / "keys" / f"{name}_ed25519.key", ROOT / "keys" / f"{name}_ed25519.pub"
    if priv.exists():
        print(f"keep   {priv.relative_to(ROOT)}")
        return
    seed = keys.generate_seed()
    keys.write_secret(priv, seed)
    keys.write_public(pub, keys.public_from_seed(seed))
    print(f"create {priv.relative_to(ROOT)} (600) kid={keys.fingerprint(keys.public_from_seed(seed))}")


def main():
    os.umask(0o077)
    make_key("vault")
    make_key("action")
    env = ROOT / ".env"
    if env.exists():
        print("keep   .env")
        return
    ex = (ROOT / ".env.example").read_text().splitlines()
    out = []
    for line in ex:
        k = line.split("=", 1)[0]
        if k in ("SCENESAFE_RO_TOKEN", "SCENESAFE_ACT_TOKEN", "TARGET_ADMIN_TOKEN"):
            line = f"{k}={secrets.token_urlsafe(32)}"
        out.append(line)
    fd = os.open(env, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(out) + "\n")
    print("create .env (600) with random tokens")


if __name__ == "__main__":
    main()
