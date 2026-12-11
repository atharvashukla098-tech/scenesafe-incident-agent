"""Per-call Gate 2 capabilities signed by the local operator gateway.

The token is a short-lived, single-use capability bound to one Gate 1 receipt and the
full immutable plan hash. It is carried in an HTTP header, never in MCP arguments.
"""
import base64
import json
import secrets

from . import keys, receipts
from .canon import canonical, loads_strict, CanonError
from .policy import plan_hash as compute_plan_hash

AUD = "scenesafe-act"
HEADER = "X-SceneSafe-Gate2-Approval"
DOMAIN = b"scenesafe-gate2-v1\0"
DEFAULT_TTL = 60
MAX_TTL = 120
FIELDS = ("typ", "jti", "plan_id", "receipt_id", "action_type", "plan_hash", "caller_id",
          "approver_identity", "kid", "aud", "issued_at", "expires_at")


class Gate2Error(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(value):
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)


def _plan_dict(plan):
    return {"incident_id": plan["incident_id"], "action_type": plan["action_type"],
            "args": json.loads(plan["args_json"]),
            "evidence_sha256": plan["evidence_sha256"],
            "expected_deployment_id": plan["expected_deployment_id"],
            "expected_state_version": plan["expected_state_version"],
            "policy_version": plan["policy_version"]}


def issue(plan, receipt_id, receipt_blob, action_pub, action_seed, approver, confirm,
          now, ttl=DEFAULT_TTL):
    """Validate Gate 1 and mint one Gate 2 token after local operator authentication."""
    if plan["status"] != "APPROVED":
        raise Gate2Error("plan_not_approved")
    if not isinstance(ttl, int) or isinstance(ttl, bool) or not 1 <= ttl <= MAX_TTL:
        raise Gate2Error("invalid_gate2_ttl")
    if confirm != plan["plan_hash"][:8]:
        raise Gate2Error("confirmation_hash_mismatch")
    if not approver or len(approver) > 128:
        raise Gate2Error("invalid_approver")
    if keys.public_from_seed(action_seed) != action_pub:
        raise Gate2Error("action_key_mismatch")

    try:
        rc = receipts.parse_and_verify(receipt_blob, action_pub, now)
    except receipts.ReceiptError as e:
        raise Gate2Error(f"gate1_receipt_{e.code}") from None
    pd = _plan_dict(plan)
    if compute_plan_hash(pd) != plan["plan_hash"]:
        raise Gate2Error("plan_hash_mismatch")
    bindings = [
        rc["receipt_id"] == receipt_id,
        rc["caller_id"] == "executor",
        rc["action_plan_id"] == plan["plan_id"],
        rc["plan_hash"] == plan["plan_hash"],
        rc["action_type"] == plan["action_type"],
        rc["args"] == pd["args"],
        rc["incident_id"] == plan["incident_id"],
        rc["evidence_sha256"] == plan["evidence_sha256"],
        rc["expected_deployment_id"] == plan["expected_deployment_id"],
        rc["expected_state_version"] == plan["expected_state_version"],
        rc["policy_version"] == plan["policy_version"],
    ]
    if not all(bindings):
        raise Gate2Error("gate1_receipt_binding_mismatch")

    pub = keys.public_from_seed(action_seed)
    payload = {"typ": "scenesafe.gate2.v1", "jti": secrets.token_hex(16),
               "plan_id": plan["plan_id"], "receipt_id": receipt_id,
               "action_type": plan["action_type"], "plan_hash": plan["plan_hash"],
               "caller_id": "executor", "approver_identity": approver,
               "kid": keys.fingerprint(pub), "aud": AUD,
               "issued_at": now, "expires_at": now + ttl}
    body = canonical(payload)
    signature = keys.sign(action_seed, DOMAIN + body)
    return _b64(body) + "." + _b64(signature)


def parse_and_verify(token, public, now):
    """Verify signature before parsing claims; callers must still check request bindings."""
    if token is None or token == "":
        raise Gate2Error("gate2_missing")
    if not isinstance(token, str) or len(token) > 4096:
        raise Gate2Error("gate2_malformed")
    try:
        body_part, sig_part = token.split(".")
        body, sig = _unb64(body_part), _unb64(sig_part)
    except (ValueError, TypeError):
        raise Gate2Error("gate2_malformed") from None
    if not keys.verify(public, DOMAIN + body, sig):
        raise Gate2Error("gate2_bad_signature")
    try:
        payload = loads_strict(body)
        if canonical(payload) != body:
            raise Gate2Error("gate2_non_canonical")
    except CanonError:
        raise Gate2Error("gate2_malformed") from None
    if not isinstance(payload, dict) or set(payload) != set(FIELDS):
        raise Gate2Error("gate2_bad_fields")
    int_fields = ("issued_at", "expires_at")
    str_fields = tuple(f for f in FIELDS if f not in int_fields)
    if (any(isinstance(payload[f], bool) or not isinstance(payload[f], int) for f in int_fields)
            or any(not isinstance(payload[f], str) or not payload[f] for f in str_fields)):
        raise Gate2Error("gate2_bad_field_types")
    if payload["typ"] != "scenesafe.gate2.v1":
        raise Gate2Error("gate2_wrong_type")
    if payload["kid"] != keys.fingerprint(public):
        raise Gate2Error("gate2_unknown_kid")
    if payload["aud"] != AUD:
        raise Gate2Error("gate2_wrong_audience")
    if (len(payload["jti"]) != 32 or any(c not in "0123456789abcdef" for c in payload["jti"])
            or len(payload["plan_hash"]) != 64
            or any(c not in "0123456789abcdef" for c in payload["plan_hash"])
            or len(payload["approver_identity"]) > 128):
        raise Gate2Error("gate2_bad_field_types")
    ttl = payload["expires_at"] - payload["issued_at"]
    if not (1 <= ttl <= MAX_TTL and payload["issued_at"] <= now + 5 and now < payload["expires_at"]):
        raise Gate2Error("gate2_expired_or_not_yet_valid")
    return payload
