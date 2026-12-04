import pytest
from scenesafe import ed25519_pure as ed, keys, canon, stats

# RFC 8032 section 7.1 test vectors 1 and 2
V1 = ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
      "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
      "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
V2 = ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
      "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
      "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")


@pytest.mark.parametrize("sk,pk,msg,sig", [V1, V2])
def test_rfc8032_vectors(sk, pk, msg, sig):
    seed, m = bytes.fromhex(sk), bytes.fromhex(msg)
    assert ed.public_from_seed(seed).hex() == pk
    assert ed.sign(seed, m).hex() == sig
    assert ed.verify(bytes.fromhex(pk), m, bytes.fromhex(sig))


def test_verify_rejects_tamper():
    seed = keys.generate_seed()
    pub = keys.public_from_seed(seed)
    sig = keys.sign(seed, b"hello")
    assert keys.verify(pub, b"hello", sig)
    assert not keys.verify(pub, b"hellp", sig)
    bad = bytearray(sig); bad[0] ^= 1
    assert not keys.verify(pub, b"hello", bytes(bad))
    assert not keys.verify(keys.public_from_seed(keys.generate_seed()), b"hello", sig)


def test_jcs_sorting_and_rejections():
    assert canon.canonical({"b": 1, "a": [True, None, "x"]}) == b'{"a":[true,null,"x"],"b":1}'
    with pytest.raises(canon.CanonError):
        canon.canonical({"a": 1.5})
    with pytest.raises(canon.CanonError):
        canon.loads_strict('{"a":1,"a":2}')
    with pytest.raises(canon.CanonError):
        canon.loads_strict('{"a":1.5}')
    with pytest.raises(canon.CanonError):
        canon.loads_strict("[" * 5000 + "]" * 5000)
    with pytest.raises(canon.CanonError):
        canon.loads_strict('{"a":NaN}')


def test_wilson_math():
    assert stats.min_n_for_zero_impact() == 73
    assert stats.collateral_gate(0, 73)["ok"]
    assert not stats.collateral_gate(0, 72)["ok"]
    assert not stats.collateral_gate(0, 19)["ok"]
    assert not stats.collateral_gate(24, 160)["ok"]


def _w(i, n=20, err=0, ok=None, lat=200):
    return {"idx": i, "ts": 100 + i * 5, "n": n, "err5xx": err, "checkout_ok": n if ok is None else ok, "latencies": [lat] * n}


def test_canary_rules():
    ws = [_w(i) for i in range(6)]
    assert stats.evaluate_canary(ws, 5, 131, 100)["status"] == "RECOVERED"
    # 6 windows x 10 = 60 probes < 100 -> still collecting
    ws = [_w(i, n=10) for i in range(6)]
    assert stats.evaluate_canary(ws, 5, 131, 100)["status"] == "REMEDIATED_PENDING_CANARY"
    # too many 5xx
    ws = [_w(i, err=2) for i in range(6)]
    assert stats.evaluate_canary(ws, 5, 131, 100)["status"] == "CANARY_FAILED"
    # stale
    assert stats.evaluate_canary([_w(0)], 5, 200, 190)["status"] == "CANARY_FAILED"
    # timeout
    assert stats.evaluate_canary([_w(0)], 5, 300, 100)["reason"] == "timeout"
    # gap breaks the run
    ws = [_w(i) for i in (0, 1, 2, 4, 5, 6)]
    assert stats.evaluate_canary(ws, 5, 135, 100)["windows"] == 3


def test_collateral_n_floor_matters_when_the_limit_is_looser(monkeypatch):
    """At a 5% limit Wilson alone already needs N>=73 for k=0, so the N>=20 floor is defence in depth.
    It must still hold if someone loosens the limit."""
    monkeypatch.setattr(stats, "MAX_COLLATERAL", 0.5)
    assert stats.wilson_upper(0, 10) <= 0.5
    assert stats.collateral_gate(0, 10)["ok"] is False
    assert stats.collateral_gate(0, 20)["ok"] is True


def test_schema_rejects_extra_keys_with_schema_error():
    from scenesafe import schemas
    with pytest.raises(schemas.SchemaError, match="unexpected keys"):
        schemas.validate(schemas.obj({"a": schemas.S()}), {"a": "x", "b": 1})
