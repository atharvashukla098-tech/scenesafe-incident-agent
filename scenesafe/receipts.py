"""Gate 1 receipts: single-use Ed25519-signed approvals bound to one immutable plan.

Format: base64url(JCS(payload)) "." base64url(signature). Only the approval gateway holds the
private key; scenesafe-act holds the public key and verifies asymmetrically.
"""
import base64
import secrets

from . import config, keys
from .canon import canonical, loads_strict, CanonError

AUD = "scenesafe-act"
DEFAULT_TTL = 300
FIELDS = ("receipt_id", "incident_id", "caller_id", "action_type", "args", "evidence_sha256", "action_plan_id",
          "plan_hash", "expected_deployment_id", "expected_state_version", "policy_version", "approver_identity",
          "protocol_version", "kid", "aud", "nonce", "issued_at", "expires_at")


class ReceiptError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def build_payload(plan, approver, kid, now, caller_id="executor", ttl=DEFAULT_TTL):
    return {
        "receipt_id": "rcpt_" + secrets.token_hex(12), "incident_id": plan["incident_id"], "caller_id": caller_id,
        "action_type": plan["action_type"], "args": plan["args"], "evidence_sha256": plan["evidence_sha256"],
        "action_plan_id": plan["plan_id"], "plan_hash": plan["plan_hash"],
        "expected_deployment_id": plan["expected_deployment_id"],
        "expected_state_version": plan["expected_state_version"], "policy_version": plan["policy_version"],
        "approver_identity": approver, "protocol_version": config.SUPPORTED_MCP_VERSIONS[0], "kid": kid,
        "aud": AUD, "nonce": secrets.token_hex(16), "issued_at": now, "expires_at": now + ttl}


def sign(payload, seed):
    body = canonical(payload)
    return _b64(body) + "." + _b64(keys.sign(seed, body))


def parse_and_verify(blob, public: bytes, now, expected_aud=AUD):
    try:
        body_b64, sig_b64 = blob.split(".")
        body, sig = _unb64(body_b64), _unb64(sig_b64)
    except (ValueError, TypeError):
        raise ReceiptError("malformed_receipt") from None
    if not keys.verify(public, body, sig):  # asymmetric verify BEFORE trusting any field
        raise ReceiptError("bad_signature")
    try:
        payload = loads_strict(body)
        if canonical(payload) != body:
            raise ReceiptError("non_canonical_receipt")
    except CanonError:
        raise ReceiptError("malformed_receipt") from None
    if set(payload) != set(FIELDS):
        raise ReceiptError("bad_fields")
    ints = ("expected_state_version", "issued_at", "expires_at")
    strs = [f for f in FIELDS if f not in ints + ("args", "expected_deployment_id")]
    if any(isinstance(payload[f], bool) or not isinstance(payload[f], int) for f in ints) \
            or any(not isinstance(payload[f], str) for f in strs) or not isinstance(payload["args"], dict) \
            or not (payload["expected_deployment_id"] is None or isinstance(payload["expected_deployment_id"], str)):
        raise ReceiptError("bad_field_types")
    if payload["kid"] != keys.fingerprint(public):
        raise ReceiptError("unknown_kid")
    if payload["aud"] != expected_aud:
        raise ReceiptError("wrong_audience")
    if not (payload["issued_at"] <= now + 5 and now < payload["expires_at"]):
        raise ReceiptError("expired_or_not_yet_valid")
    return payload
