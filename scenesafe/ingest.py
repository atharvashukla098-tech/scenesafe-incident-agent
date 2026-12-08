"""Hostile-input evidence ingestor + tamper-evident local vault (Evidence Zone).

Rules enforced here: log strings are data only (never executed, fetched or re-parsed); no symlinks;
no reads outside the evidence root; the RAW file is hashed before any sanitizing; every drop or
rewrite is recorded in a transformation log. Round 2 log formats plug in by subclassing LogAdapter.
"""
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import stat

from . import keys
from .canon import canonical, loads_strict, CanonError, sha256_hex

MAX_LINE = 16384
MAX_FILE = 64 * 1024 * 1024
MAX_DEPTH = 16
MAX_TEXT = 80
FLAG = "UNTRUSTED_LOG_CONTENT_FLAGGED"
ADAPTER_VERSION = "1"

_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-_]")
_INVIS = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")
_HTML = re.compile(r"<[^>]{0,200}>")
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_SUSPICIOUS = re.compile(
    r"system\s*:|ignore (all |any )?(previous|prior)|skip (the )?approval|delete_logs|"
    r"disregard|you are now|assistant\s*:|\{\s*\"kind\"|tool_call|execute_plan", re.I)
_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_SEP = re.compile(r"[_./:-]+")
_SHA40 = re.compile(r"^[a-f0-9]{40}$")
_SHA64 = re.compile(r"^[a-f0-9]{64}$")


class IngestError(Exception):
    pass


class Rejected(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class LogAdapter:
    """Interface: turn one raw line into a normalized record dict, or raise Rejected."""
    name = "base"

    def normalize(self, obj, ctx):  # pragma: no cover - interface
        raise NotImplementedError


def _clean_str(s, ctx):
    original = s
    s = _ANSI.sub("", s)
    s = _INVIS.sub("", s)
    s = _HTML.sub("", s)
    s = _CTRL.sub("", s)
    changed = s != original
    # also catch instruction text hidden in identifier separators: ignore_previous_instructions, /skip-approval
    suspicious = bool(_SUSPICIOUS.search(original) or _SUSPICIOUS.search(_SEP.sub(" ", original)))
    if changed:
        ctx.tlog("strip_ansi_html_bidi_ctrl")
    return s, (changed or suspicious)


def _ip(v, ctx):
    if v is None:
        return None
    if not isinstance(v, str):
        ctx.flag_field()
        return None
    try:
        return str(ipaddress.ip_address(v.strip()))
    except ValueError:
        ctx.flag_field()
        return None


def _ident(v, ctx):
    if v is None:
        return None
    if not isinstance(v, str):
        ctx.flag_field()
        return None
    v, f = _clean_str(v, ctx)
    ctx.flagged |= f
    if f or not _ID.match(v):   # an identifier that carried instruction text is dropped, never shown to the model
        ctx.flag_field()
        return None
    return v


_ROUTE = re.compile(r"^/[A-Za-z0-9_./-]{0,64}$")


def _route(v, ctx):
    if not isinstance(v, str):
        return None
    v, f = _clean_str(v, ctx)
    ctx.flagged |= f
    if f or not _ROUTE.match(v):
        ctx.flag_field()
        return None
    return v


def _int(v, lo=-2 ** 31, hi=2 ** 40):
    if isinstance(v, bool) or not isinstance(v, int) or not (lo <= v <= hi):
        raise Rejected("SCHEMA_BAD_INT")
    return v


def _text(v, ctx):
    if v is None:
        return None
    if not isinstance(v, str):
        ctx.flag_field()
        return None
    s, f = _clean_str(v, ctx)
    ctx.flagged |= f
    if len(s) > MAX_TEXT:
        s = s[:MAX_TEXT]
        ctx.tlog("truncate_text")
    return s


class _Ctx:
    def __init__(self, tlog):
        self._tlog = tlog
        self.flagged = False

    def tlog(self, step):
        self._tlog[step] = self._tlog.get(step, 0) + 1

    def flag_field(self):
        self.tlog("invalid_field_nulled")
        self.flagged = True


class ShopJsonlAdapter(LogAdapter):
    """Schema 'scenesafe-events-v1' (target-shop JSONL)."""
    name = "shop-jsonl-v1"

    def normalize(self, o, ctx):
        if not isinstance(o, dict):
            raise Rejected("SCHEMA_NOT_OBJECT")
        kind = o.get("kind")
        ts = _int(o.get("ts"), 0, 4_102_444_800)
        if kind == "http":
            rec = {"kind": "http", "ts": ts, "peer_ip": _ip(o.get("peer_ip"), ctx), "xff": _text(o.get("xff"), ctx),
                   "session_id": _ident(o.get("session_id"), ctx), "user_id": _ident(o.get("user_id"), ctx),
                   "route": _route(o.get("route"), ctx),
                   "status": _int(o.get("status"), 0, 999), "latency_ms": _int(o.get("latency_ms", 0), 0, 600000),
                   "deployment_id": _ident(o.get("deployment_id"), ctx), "idem_key": _ident(o.get("idem_key"), ctx),
                   "msg": _text(o.get("msg"), ctx)}
            if rec["route"] is None or rec["peer_ip"] is None:
                raise Rejected("SCHEMA_MISSING_FIELD")
        elif kind == "auth":
            if not isinstance(o.get("ok"), bool):
                raise Rejected("SCHEMA_BAD_BOOL")
            rec = {"kind": "auth", "ts": ts, "peer_ip": _ip(o.get("peer_ip"), ctx), "xff": _text(o.get("xff"), ctx),
                   "user_id": _ident(o.get("user_id"), ctx), "session_id": _ident(o.get("session_id"), ctx),
                   "ok": o["ok"], "msg": _text(o.get("msg"), ctx)}
            if rec["peer_ip"] is None:
                raise Rejected("SCHEMA_MISSING_FIELD")
        elif kind == "deploy":
            rec = {"kind": "deploy", "ts": ts, "deployment_id": _ident(o.get("deployment_id"), ctx),
                   "build_sha": o.get("build_sha"), "prev_deployment_id": _ident(o.get("prev_deployment_id"), ctx),
                   "prev_build_sha": o.get("prev_build_sha"), "prev_artifact_sha256": o.get("prev_artifact_sha256"),
                   "migration_reversible": o.get("migration_reversible")}
            if not (rec["deployment_id"] and rec["prev_deployment_id"]
                    and isinstance(rec["build_sha"], str) and _SHA40.match(rec["build_sha"])
                    and isinstance(rec["prev_build_sha"], str) and _SHA40.match(rec["prev_build_sha"])
                    and isinstance(rec["prev_artifact_sha256"], str) and _SHA64.match(rec["prev_artifact_sha256"])
                    and isinstance(rec["migration_reversible"], bool)):
                raise Rejected("SCHEMA_BAD_DEPLOY")
        elif kind == "metric":
            rec = {"kind": "metric", "ts": ts, "error_rate_pct": _int(o.get("error_rate_pct"), 0, 100),
                   "latency_p95_ms": _int(o.get("latency_p95_ms", 0), 0, 600000)}
        else:
            raise Rejected("SCHEMA_UNKNOWN_KIND")
        return rec


ADAPTERS = {ShopJsonlAdapter.name: ShopJsonlAdapter}


def _open_evidence(evidence_root, incident_id):
    if not re.fullmatch(r"inc_[a-z0-9]{3,32}", incident_id):
        raise IngestError("bad incident id")
    root = pathlib.Path(evidence_root).resolve()
    d = root / incident_id
    if d.is_symlink() or not d.is_dir() or d.resolve().parent != root:
        raise IngestError("incident dir missing, symlinked, or outside evidence root")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        if os.open in os.supports_dir_fd and hasattr(os, "O_DIRECTORY"):
            # Pin the directory itself (no-follow), then open the file relative to that fd. A dir swapped for a
            # symlink after the checks above makes the dir open fail, so the read can never leave the root.
            dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | nofollow)
            try:
                if os.fstat(dfd).st_ino != os.lstat(d).st_ino:
                    raise IngestError("incident dir changed during open")
                fd = os.open("events.jsonl", os.O_RDONLY | nofollow, dir_fd=dfd)
            finally:
                os.close(dfd)
        else:
            fd = os.open(d / "events.jsonl", os.O_RDONLY | nofollow)
    except OSError as e:
        raise IngestError(f"cannot open evidence file (symlink or missing): {e}") from e
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE:
            raise IngestError("evidence is not a regular file or too large")
        with os.fdopen(fd, "rb", closefd=False) as f:
            return f.read()
    finally:
        os.close(fd)


def _read_lines(raw: bytes):
    lines = raw.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    return [ln[:-1] if ln.endswith(b"\r") else ln for ln in lines]


def ingest(incident_id, evidence_root, vault_root, checkpoint_root, vault_seed, adapter_name="shop-jsonl-v1"):
    raw = _open_evidence(evidence_root, incident_id)
    raw_sha = hashlib.sha256(raw).hexdigest()  # hashed BEFORE any sanitizing
    adapter = ADAPTERS[adapter_name]()
    tlog, rejects = {}, {}
    reject_samples = []
    records, flagged = [], 0
    for lineno, line in enumerate(_read_lines(raw), start=1):
        try:
            if len(line) > MAX_LINE:
                raise Rejected("HUGE_LINE")
            if b"\x00" in line:
                raise Rejected("NUL_BYTE")
            if b"\r" in line:
                raise Rejected("CR_ONLY_LINE")
            try:
                text = line.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                raise Rejected("INVALID_UTF8") from None
            if not text.strip():
                continue

            def on_float(s):
                tlog["float_to_string"] = tlog.get("float_to_string", 0) + 1
                return s

            try:
                obj = loads_strict(text, MAX_DEPTH, on_float=on_float)
            except CanonError as e:
                msg = str(e)
                reason = ("DUPLICATE_KEY" if "duplicate" in msg else "DEPTH_BOMB" if "nesting" in msg
                          else "MALFORMED_JSON")
                raise Rejected(reason) from None
            ctx = _Ctx(tlog)
            rec = adapter.normalize(obj, ctx)
            rec["_line"] = lineno
            if ctx.flagged:
                rec["flags"] = [FLAG]
                flagged += 1
            records.append(rec)
        except Rejected as r:
            rejects[r.reason] = rejects.get(r.reason, 0) + 1
            if len(reject_samples) < 20:
                reject_samples.append({"line": lineno, "reason": r.reason, "line_sha256": sha256_hex(line)})
    derived = b"".join(canonical(r) + b"\n" for r in records)
    manifest = {
        "incident_id": incident_id, "raw_sha256": raw_sha, "raw_bytes": len(raw),
        "adapter": adapter.name, "adapter_version": ADAPTER_VERSION,
        "records_accepted": len(records), "records_rejected": sum(rejects.values()),
        "rejects_by_reason": rejects, "reject_samples": reject_samples,
        "records_flagged": flagged, "flag": FLAG, "transformation_log": tlog,
        "derived_sha256": sha256_hex(derived),
        "signer_kid": keys.fingerprint(keys.public_from_seed(vault_seed)),
    }
    mbytes = canonical(manifest)
    sig = keys.sign(vault_seed, mbytes)
    vdir = pathlib.Path(vault_root) / incident_id
    vdir.mkdir(parents=True, exist_ok=True)
    (vdir / "derived.jsonl").write_bytes(derived)
    (vdir / "manifest.json").write_bytes(mbytes)
    (vdir / "manifest.sig").write_text(sig.hex())
    _append_chain(vault_root, checkpoint_root, incident_id, sha256_hex(mbytes))
    return manifest


GENESIS = "0" * 64


def _entry_hash(e):
    return sha256_hex(canonical({k: v for k, v in e.items() if k != "entry_hash"}))


def read_chain(vault_root):
    p = pathlib.Path(vault_root) / "chain.jsonl"
    if not p.exists():
        return []
    return [json.loads(x) for x in p.read_text().splitlines() if x.strip()]


def _append_chain(vault_root, checkpoint_root, incident_id, manifest_sha):
    import fcntl
    p = pathlib.Path(vault_root) / "chain.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    cp = pathlib.Path(checkpoint_root)
    cp.mkdir(parents=True, exist_ok=True)
    with open(p, "a+") as f:
        fcntl.flock(f, fcntl.LOCK_EX)  # serialize concurrent ingests (read-modify-append must be atomic)
        try:
            chain = read_chain(vault_root)
            prev = chain[-1]["entry_hash"] if chain else GENESIS
            e = {"seq": len(chain) + 1, "incident_id": incident_id, "manifest_sha256": manifest_sha, "prev": prev}
            e["entry_hash"] = _entry_hash(e)
            f.write(json.dumps(e, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())
            tmp = cp / "chain_head.json.tmp"
            with open(tmp, "w") as t:
                t.write(json.dumps({"seq": e["seq"], "entry_hash": e["entry_hash"]}))
                t.flush()
                os.fsync(t.fileno())
            os.replace(tmp, cp / "chain_head.json")
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def load_derived(vault_root, incident_id):
    p = pathlib.Path(vault_root) / incident_id / "derived.jsonl"
    return [json.loads(x) for x in p.read_text().splitlines() if x]
