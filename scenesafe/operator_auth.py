"""Gate 1 and Gate 2 operator authentication: scrypt PIN + RFC 6238 TOTP, lockout, TOTP replay protection.

Store: OPERATORS_FILE (default data/operators.json), mode 600, written atomically under a file lock.
Honest limit: this authenticates a person at a local terminal. Anyone with root, or with the OS account
that owns the action private key, can bypass it.
"""
import base64
import fcntl
import hashlib
import hmac
import json
import os
import secrets
import stat
import struct
import time

from . import config

MAX_FAILS = 5
LOCK_SECONDS = 900
STEP = 30
DIGITS = 6
SCRYPT = dict(n=2 ** 14, r=8, p=1)


class AuthError(Exception):
    pass


def _path():
    return config.path("OPERATORS_FILE", "data/operators.json")


def totp(secret_b32, t=None, digits=DIGITS, step=STEP):
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8), casefold=True)
    counter = int((time.time() if t is None else t) // step)
    return _hotp(key, counter, digits)


def _hotp(key, counter, digits=DIGITS):
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    code = (struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


class _Store:
    """Locked read-modify-write of the operators file."""
    def __enter__(self):
        p = _path()
        p.parent.mkdir(parents=True, exist_ok=True)
        # O_NOFOLLOW: a symlinked .lock must fail closed, never chmod/lock whatever it points at
        try:
            fd = os.open(str(p) + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        except OSError as e:
            raise AuthError(f"operator store lock is not a regular file; refusing all approvals ({e.strerror})") from None
        self.lockf = os.fdopen(fd, "a+")
        os.fchmod(self.lockf.fileno(), 0o600)
        fcntl.flock(self.lockf, fcntl.LOCK_EX)
        raw = p.read_text() if p.exists() else ""
        try:
            self.data = json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError:
            self.__exit__()
            raise AuthError("operator store is corrupt; refusing all approvals") from None
        return self

    def save(self):
        p = _path()
        # unique name + O_EXCL|O_NOFOLLOW: a planted symlink/hardlink can never be opened, truncated or written
        tmp = p.with_name(f"{p.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise AuthError("operator store temp file is not a fresh regular file; refusing")
            with os.fdopen(fd, "w") as f:
                fd = None
                json.dump(self.data, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, p)
        except BaseException:
            if fd is not None:
                os.close(fd)
            tmp.unlink(missing_ok=True)
            raise

    def __exit__(self, *exc):
        fcntl.flock(self.lockf, fcntl.LOCK_UN)
        self.lockf.close()


def enroll(name, pin):
    """Create/replace an operator. Returns the TOTP secret (show once, put it in an authenticator app)."""
    if len(pin) < 8:
        raise AuthError("PIN must be at least 8 characters")
    salt = os.urandom(16)
    secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
    with _Store() as s:
        s.data[name] = {"salt": salt.hex(), "hash": hashlib.scrypt(pin.encode(), salt=salt, **SCRYPT).hex(),
                        "totp": secret, "fails": [], "locked_until": 0, "last_counter": -1}
        s.save()
    return secret


def otpauth_uri(name, secret):
    return f"otpauth://totp/SceneSafe:{name}?secret={secret}&issuer=SceneSafe&digits={DIGITS}&period={STEP}"


def authenticate(name, pin, code, now=None):
    """Fail closed. Raises AuthError with a generic message; the reason is only in the audit trail."""
    now = time.time() if now is None else now
    with _Store() as s:
        rec = s.data.get(name)
        if rec is None:
            hashlib.scrypt(b"x", salt=b"0" * 16, **SCRYPT)   # same cost for unknown users
            raise AuthError("authentication failed")
        if rec["locked_until"] > now:
            raise AuthError(f"operator locked for {int(rec['locked_until'] - now)}s after repeated failures")
        pin_ok = hmac.compare_digest(hashlib.scrypt((pin or "").encode(), salt=bytes.fromhex(rec["salt"]), **SCRYPT),
                                     bytes.fromhex(rec["hash"]))
        counter = None
        if code and code.isdigit() and len(code) == DIGITS:
            key = base64.b32decode(rec["totp"] + "=" * (-len(rec["totp"]) % 8))
            base = int(now // STEP)
            for c in (base - 1, base, base + 1):              # +-1 step clock skew
                if hmac.compare_digest(_hotp(key, c), code):
                    counter = c
        replay = counter is not None and counter <= rec["last_counter"]
        if pin_ok and counter is not None and not replay:
            rec["fails"], rec["last_counter"] = [], counter
            s.save()
            return True
        rec["fails"] = [f for f in rec["fails"] if f > now - LOCK_SECONDS] + [now]
        if len(rec["fails"]) >= MAX_FAILS:
            rec["locked_until"], rec["fails"] = now + LOCK_SECONDS, []
        s.save()
        raise AuthError("authentication failed" + (" (TOTP code already used)" if replay and pin_ok else ""))
