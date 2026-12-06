"""Tests for CarChain: hashing, signatures, rules, tampering and edge cases."""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from blockchain import Blockchain, ValidationError, make_record, merkle_root  # noqa: E402
from crypto_utils import generate_keypair, sha256_hex, sign, verify  # noqa: E402

VIN = "1HGCM82633A004352"


@pytest.fixture
def env():
    bc = Blockchain(difficulty=2)  # low difficulty keeps tests fast
    keys = {}
    for name, role in [("DMV", "DMV"), ("Garage", "MECHANIC"), ("Insurer", "INSURER"), ("Dealer", "DEALER")]:
        priv, pub = generate_keypair()
        bc.register_participant(pub, name, role)
        keys[role] = (priv, pub)
    return bc, keys


def rec(keys, role, rtype, data, vin=VIN):
    priv, pub = keys[role]
    return make_record(priv, pub, vin, rtype, data)


def register(bc, keys):
    bc.add_record(rec(keys, "DMV", "REGISTRATION", {"owner": "A", "odometer_km": 0, "registration_kind": "NEW_BUY"}))


# ---------- hashing and signatures ----------
def test_sha256_known_value():
    assert sha256_hex(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_signature_valid_and_tampered():
    priv, pub = generate_keypair()
    payload = {"vin": VIN, "x": 1}
    sig = sign(priv, payload)
    assert verify(pub, payload, sig)
    assert not verify(pub, {"vin": VIN, "x": 2}, sig)


def test_signature_wrong_key_rejected():
    priv, _ = generate_keypair()
    _, other_pub = generate_keypair()
    sig = sign(priv, {"a": 1})
    assert not verify(other_pub, {"a": 1}, sig)


def test_merkle_root_changes_with_data():
    a = [{"x": 1}, {"x": 2}, {"x": 3}]
    b = [{"x": 1}, {"x": 2}, {"x": 4}]
    assert merkle_root(a) != merkle_root(b)
    assert merkle_root([]) == sha256_hex(b"")


# ---------- blockchain mechanics ----------
def test_genesis_block_is_valid(env):
    bc, _ = env
    assert len(bc.chain) == 1
    assert bc.is_valid()[0]


def test_mine_block_meets_difficulty_and_links(env):
    bc, keys = env
    register(bc, keys)
    blk = bc.mine_pending()
    assert blk.hash.startswith("00")
    assert blk.previous_hash == bc.chain[0].hash
    assert bc.is_valid()[0]


def test_mine_with_no_pending_raises(env):
    bc, _ = env
    with pytest.raises(ValidationError):
        bc.mine_pending()


def test_history_returns_records_in_order(env):
    bc, keys = env
    register(bc, keys)
    bc.add_record(rec(keys, "MECHANIC", "SERVICE", {"odometer_km": 10000}))
    bc.mine_pending()
    h = bc.history(VIN.lower())  # lower case VIN is normalised
    assert [r["record_type"] for r in h] == ["REGISTRATION", "SERVICE"]


# ---------- validation rules and edge cases ----------
def test_unregistered_issuer_rejected(env):
    bc, keys = env
    priv, pub = generate_keypair()
    with pytest.raises(ValidationError, match="not a registered"):
        bc.add_record(make_record(priv, pub, VIN, "REGISTRATION", {}))


def test_role_permission_enforced(env):
    bc, keys = env
    register(bc, keys)
    with pytest.raises(ValidationError, match="not allowed"):
        bc.add_record(rec(keys, "INSURER", "SERVICE", {"odometer_km": 5}))


def test_bad_vin_rejected(env):
    bc, keys = env
    with pytest.raises(ValidationError, match="VIN"):
        bc.add_record(rec(keys, "DMV", "REGISTRATION", {}, vin="SHORT"))
    with pytest.raises(ValidationError, match="VIN"):
        bc.add_record(rec(keys, "DMV", "REGISTRATION", {}, vin="1HGCM82633A00435O"))  # letter O


def test_record_before_registration_rejected(env):
    bc, keys = env
    with pytest.raises(ValidationError, match="registered by the DMV"):
        bc.add_record(rec(keys, "MECHANIC", "SERVICE", {"odometer_km": 100}))


def test_duplicate_registration_rejected(env):
    bc, keys = env
    register(bc, keys)
    with pytest.raises(ValidationError, match="already registered"):
        register(bc, keys)


def test_odometer_rollback_rejected(env):
    bc, keys = env
    register(bc, keys)
    bc.add_record(rec(keys, "MECHANIC", "SERVICE", {"odometer_km": 50000}))
    bc.mine_pending()
    with pytest.raises(ValidationError, match="rollback"):
        bc.add_record(rec(keys, "MECHANIC", "ODOMETER", {"odometer_km": 30000}))


def test_odometer_rollback_checked_against_pending_too(env):
    bc, keys = env
    register(bc, keys)
    bc.add_record(rec(keys, "MECHANIC", "SERVICE", {"odometer_km": 50000}))
    with pytest.raises(ValidationError, match="rollback"):
                bc.add_record(rec(keys, "MECHANIC", "ODOMETER", {"odometer_km": 100}))


def test_negative_or_non_integer_odometer_rejected(env):
    bc, keys = env
    register(bc, keys)
    with pytest.raises(ValidationError, match="(?i)odometer"):
        bc.add_record(rec(keys, "MECHANIC", "SERVICE", {"odometer_km": -5}))
    with pytest.raises(ValidationError, match="(?i)odometer"):
        bc.add_record(rec(keys, "MECHANIC", "SERVICE", {"odometer_km": "abc"}))


def test_forged_signature_rejected(env):
    bc, keys = env
    register(bc, keys)
    r = rec(keys, "MECHANIC", "SERVICE", {"odometer_km": 100})
    r["data"]["odometer_km"] = 50  # changed after signing
    with pytest.raises(ValidationError, match="signature"):
        bc.add_record(r)


# ---------- tamper detection ----------
def build_chain(env):
    bc, keys = env
    register(bc, keys)
    bc.add_record(rec(keys, "MECHANIC", "SERVICE", {"odometer_km": 20000}))
    bc.mine_pending()
    bc.add_record(rec(keys, "INSURER", "ACCIDENT", {"odometer_km": 30000, "description": "dent"}))
    bc.mine_pending()
    return bc


def test_changing_record_data_is_detected(env):
    bc = build_chain(env)
    bc.chain[1].records[1]["data"]["odometer_km"] = 5000
    ok, problems = bc.is_valid()
    assert not ok
    assert any("Merkle" in p or "signature" in p for p in problems)


def test_changing_block_hash_link_is_detected(env):
    bc = build_chain(env)
    bc.chain[2].previous_hash = "f" * 64
    ok, problems = bc.is_valid()
    assert not ok and any("previous hash" in p for p in problems)


def test_recomputing_one_hash_still_breaks_next_block(env):
    bc = build_chain(env)
    blk = bc.chain[1]
    blk.records[0]["data"]["owner"] = "Mallory"
    blk.merkle_root = merkle_root(blk.records)
    blk.hash = blk.compute_hash()  # attacker fixes block 1 but not the rest
    ok, problems = bc.is_valid()
    assert not ok  # signature fails and block 2 no longer links


def test_persistence_round_trip(env):
    bc = build_chain(env)
    clone = Blockchain.from_dict(bc.to_dict())
    assert clone.is_valid()[0]
    assert [b.hash for b in clone.chain] == [b.hash for b in bc.chain]

def test_registration_needs_valid_kind(env):
    bc, keys = env
    with pytest.raises(ValidationError, match="kind"):
        bc.add_record(rec(keys, "DMV", "REGISTRATION", {"owner": "A", "registration_kind": "STOLEN"}))
