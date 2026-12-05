"""Environment-driven configuration. All services bind to 127.0.0.1."""
import os
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent


def load_env(path=None):
    """Load .env into os.environ (existing values win). Skipped in isolated mode: each account receives
    only its own secrets from the launcher and must never read the shared .env."""
    if os.environ.get("SCENESAFE_ISOLATED") == "1" and path is None:
        return
    p = pathlib.Path(path) if path else ROOT / ".env"
    try:
        text = p.read_text()
    except (FileNotFoundError, PermissionError):
        return
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        key = k.strip()
        if key in ("SCENESAFE_OPERATOR_PIN", "SCENESAFE_OPERATOR_TOTP"):
            continue
        os.environ.setdefault(key, v.strip())


def get(name, default=None):
    return os.environ.get(name, default)


def get_int(name, default):
    return int(os.environ.get(name, default))


def path(name, default):
    p = pathlib.Path(os.environ.get(name, default))
    return p if p.is_absolute() else ROOT / p


def db_path():
    return path("SCENESAFE_DB_PATH", "data/scenesafe.db")


def incidents_dir():
    return path("INCIDENTS_DIR", "incidents")


def vault_dir():
    return path("VAULT_DIR", "vault")


def checkpoint_dir():
    # Kept outside the vault directory. Same-disk limit: a full host compromise can rewrite both.
    return path("CHECKPOINT_DIR", "checkpoints")


def key_path(name):
    return path(name, {
        "VAULT_SIGNING_KEY_PATH": "keys/vault_ed25519.key",
        "VAULT_PUBLIC_KEY_PATH": "keys/vault_ed25519.pub",
        "ACTION_SIGNING_KEY_PATH": "keys/action_ed25519.key",
        "ACTION_PUBLIC_KEY_PATH": "keys/action_ed25519.pub",
    }[name])


def target_url():
    return f"http://127.0.0.1:{get_int('TARGET_SHOP_PORT', 8101)}"


def waf_url():
    return f"http://127.0.0.1:{get_int('MOCK_WAF_PORT', 8102)}"


def trusted_proxies():
    return [x.strip() for x in get("TRUSTED_PROXIES", "10.0.0.0/24,127.0.0.1/32").split(",") if x.strip()]


SUPPORTED_MCP_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26")
POLICY_VERSION = "policy-v1"
