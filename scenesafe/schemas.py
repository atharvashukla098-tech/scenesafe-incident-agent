"""Strict JSON-Schema subset validator (extra keys forbidden) + typed action-argument schemas."""
import re

HEX64 = "^[a-f0-9]{64}$"
ID = "^[A-Za-z0-9_.:-]{1,64}$"


class SchemaError(ValueError):
    pass


def validate(schema, value, path="$"):
    t = schema.get("type")
    if t == "object":
        if not isinstance(value, dict):
            raise SchemaError(f"{path}: expected object")
        props = schema.get("properties", {})
        extra = set(value) - set(props)
        if extra:
            raise SchemaError(f"{path}: unexpected keys {sorted(extra)}")
        for k in schema.get("required", []):
            if k not in value:
                raise SchemaError(f"{path}: missing {k}")
        for k, v in value.items():
            validate(props[k], v, f"{path}.{k}")
    elif t == "array":
        if not isinstance(value, list):
            raise SchemaError(f"{path}: expected array")
        if len(value) < schema.get("minItems", 0) or len(value) > schema.get("maxItems", 10 ** 6):
            raise SchemaError(f"{path}: bad array length")
        for i, v in enumerate(value):
            validate(schema["items"], v, f"{path}[{i}]")
    elif t == "string":
        if not isinstance(value, str):
            raise SchemaError(f"{path}: expected string")
        if len(value) < schema.get("minLength", 0) or len(value) > schema.get("maxLength", 4096):
            raise SchemaError(f"{path}: bad string length")
        if "pattern" in schema and not re.fullmatch(schema["pattern"], value):
            raise SchemaError(f"{path}: pattern mismatch")
        if "enum" in schema and value not in schema["enum"]:
            raise SchemaError(f"{path}: not in enum")
    elif t == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            raise SchemaError(f"{path}: expected integer")
        if value < schema.get("minimum", -2 ** 53) or value > schema.get("maximum", 2 ** 53):
            raise SchemaError(f"{path}: out of range")
    elif t == "boolean":
        if not isinstance(value, bool):
            raise SchemaError(f"{path}: expected boolean")
    else:
        raise SchemaError(f"{path}: unsupported schema type {t}")


def obj(props, required=None):
    return {"type": "object", "properties": props, "required": list(props) if required is None else required,
            "additionalProperties": False}


S = lambda pattern=None, **kw: {"type": "string", **({"pattern": pattern} if pattern else {}), **kw}
I = lambda lo, hi: {"type": "integer", "minimum": lo, "maximum": hi}

ACTION_ARG_SCHEMAS = {
    "rollback_deploy": obj({
        "current_deployment_id": S(ID), "expected_current_build_sha": S("^[a-f0-9]{40}$"),
        "target_previous_deployment_id": S(ID), "target_artifact_sha256": S(HEX64),
        "plan_id": S("^plan_[a-z0-9_]{3,48}$"), "idempotency_key": S(ID)}),
    "block_ip_cidr": obj({
        "targets": {"type": "array", "minItems": 1, "maxItems": 8, "items": obj({
            "ip": S(r"^[0-9a-fA-F:.]{3,45}$"), "prefix": I(0, 128)})},
        "ttl_minutes": I(1, 120), "idempotency_key": S(ID)}),
    "revoke_sessions": obj({
        "session_ids": {"type": "array", "minItems": 1, "maxItems": 25, "items": S("^sess_[a-z0-9]{6,24}$")},
        "user_recovery": S(enum=["force_password_reset"]), "idempotency_key": S(ID)}),
    "enable_adaptive_rate_limit": obj({
        "route": S("^/[a-z0-9/_-]{1,40}$"), "scope": S(enum=["session"]),
        "limit_per_minute": I(1, 60), "ttl_minutes": I(1, 120), "retry_after_seconds": I(1, 60),
        "idempotency_key": S(ID)}),
}
EXECUTABLE_ACTIONS = tuple(ACTION_ARG_SCHEMAS)


def validate_action_args(action_type, args):
    if action_type not in ACTION_ARG_SCHEMAS:
        raise SchemaError(f"unknown action_type {action_type!r}")
    validate(ACTION_ARG_SCHEMAS[action_type], args)
