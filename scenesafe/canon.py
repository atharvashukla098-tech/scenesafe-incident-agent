"""RFC 8785 (JCS) canonical JSON for integer/string/bool/null data, plus strict parsing.

Floats are rejected on purpose: receipts and plan args must not contain them.
"""
import json
import hashlib

MAX_SAFE_INT = 2 ** 53


class CanonError(ValueError):
    pass


def _enc(o, out):
    if o is None:
        out.append("null")
    elif o is True:
        out.append("true")
    elif o is False:
        out.append("false")
    elif isinstance(o, int):
        if abs(o) > MAX_SAFE_INT:
            raise CanonError("integer outside IEEE-754 safe range")
        out.append(str(o))
    elif isinstance(o, float):
        raise CanonError("floats are not allowed in canonical documents")
    elif isinstance(o, str):
        out.append(json.dumps(o, ensure_ascii=False))
    elif isinstance(o, (list, tuple)):
        out.append("[")
        for i, v in enumerate(o):
            if i:
                out.append(",")
            _enc(v, out)
        out.append("]")
    elif isinstance(o, dict):
        out.append("{")
        for i, k in enumerate(sorted(o, key=lambda k: k.encode("utf-16-be"))):
            if not isinstance(k, str):
                raise CanonError("object keys must be strings")
            if i:
                out.append(",")
            out.append(json.dumps(k, ensure_ascii=False))
            out.append(":")
            _enc(o[k], out)
        out.append("}")
    else:
        raise CanonError(f"unsupported type {type(o).__name__}")


def canonical(obj) -> bytes:
    out = []
    _enc(obj, out)
    return "".join(out).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _max_depth_exceeds(text: str, limit: int) -> bool:
    if text.count("[") + text.count("{") <= limit:
        return False
    depth = 0
    in_str = False
    esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > limit:
                return True
        elif ch in "]}":
            depth -= 1
    return False


def loads_strict(data, max_depth=16, on_float=None):
    """Parse JSON rejecting duplicate keys, NaN/Infinity, deep nesting and (by default) floats."""
    text = data.decode("utf-8", errors="strict") if isinstance(data, (bytes, bytearray)) else data
    if _max_depth_exceeds(text, max_depth):
        raise CanonError("nesting too deep")

    def pairs(items):
        d = {}
        for k, v in items:
            if k in d:
                raise CanonError(f"duplicate key: {k!r}")
            d[k] = v
        return d

    def bad_const(name):
        raise CanonError(f"invalid constant {name}")

    def parse_float(s):
        if on_float is None:
            raise CanonError("floats are not allowed")
        return on_float(s)

    try:
        return json.loads(text, object_pairs_hook=pairs, parse_constant=bad_const, parse_float=parse_float)
    except RecursionError as e:
        raise CanonError("nesting too deep") from e
    except json.JSONDecodeError as e:
        raise CanonError(f"invalid JSON: {e.msg}") from e
