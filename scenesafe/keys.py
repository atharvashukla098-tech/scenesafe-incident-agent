"""Ed25519 helpers. Uses `cryptography` when installed, else the pure-Python RFC 8032 fallback.

Verification is always asymmetric public-key verification (never a shared-secret compare).
"""
import hashlib
import os
import pathlib

try:  # pragma: no cover - depends on environment
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    from cryptography.hazmat.primitives import serialization
    from cryptography.exceptions import InvalidSignature
    BACKEND = "cryptography"
except ImportError:  # pragma: no cover
    from . import ed25519_pure as _pure
    BACKEND = "pure-python-rfc8032"


def generate_seed() -> bytes:
    return os.urandom(32)


def public_from_seed(seed: bytes) -> bytes:
    if BACKEND == "cryptography":
        k = Ed25519PrivateKey.from_private_bytes(seed)
        return k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return _pure.public_from_seed(seed)


def sign(seed: bytes, msg: bytes) -> bytes:
    if BACKEND == "cryptography":
        return Ed25519PrivateKey.from_private_bytes(seed).sign(msg)
    return _pure.sign(seed, msg)


def verify(public: bytes, msg: bytes, sig: bytes) -> bool:
    if BACKEND == "cryptography":
        try:
            Ed25519PublicKey.from_public_bytes(public).verify(sig, msg)
            return True
        except (InvalidSignature, ValueError):
            return False
    return _pure.verify(public, msg, sig)


def fingerprint(public: bytes) -> str:
    return hashlib.sha256(public).hexdigest()[:16]


def write_secret(path, data: bytes):
    """Create a file with mode 600; refuses to overwrite."""
    p = pathlib.Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data.hex().encode())


def read_hex(path) -> bytes:
    return bytes.fromhex(pathlib.Path(path).read_text().strip())


def read_secret(path) -> bytes:
    """Read a private key file; refuse if group/other can access it (set SCENESAFE_ALLOW_LOOSE_KEY_PERMS=1 only
    on filesystems that cannot represent mode 600, e.g. /mnt/c on WSL; not recommended)."""
    p = pathlib.Path(path)
    mode = p.stat().st_mode & 0o777
    if mode & 0o077 and os.environ.get("SCENESAFE_ALLOW_LOOSE_KEY_PERMS") != "1":
        raise PermissionError(f"{p} has mode {oct(mode)}; run: chmod 600 {p}")
    return read_hex(p)


def write_public(path, data: bytes):
    p = pathlib.Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(data.hex())
