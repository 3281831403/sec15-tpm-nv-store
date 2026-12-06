"""Spec-level verification for the TPM2 NV index migration.

Each check maps to one clause of the migration note. Run with -I so the
untrusted working tree cannot shadow stdlib modules.
"""

from __future__ import annotations

import copy
import hashlib
import sys

sys.path.insert(0, "/home/zq/feedback/uidreczz28iRl6OniOb/src")

import pytest

from tpmnv import (
    auth_proof,
    index_name,
    parse_public,
    parse_space,
    run_nv,
)
from tpmnv.store import AUTHWRITE, LOCKED, WRITEDEFINE, WRITEONCE

AUTH = hashlib.sha256(b"auth").hexdigest()
POLICY = hashlib.sha256(b"policy").hexdigest()


def make_definition(handle=0x01500020, data_size=16, attributes=AUTHWRITE,
                    name_alg="sha256", auth_policy=POLICY):
    return {
        "handle": handle,
        "name_alg": name_alg,
        "auth_policy": auth_policy,
        "data_size": data_size,
        "attributes": attributes,
    }


def make_document(ops, definition=None, auth_value=AUTH):
    definition = definition or make_definition()
    name = index_name(definition)
    return {
        "definition": definition,
        "auth_value": auth_value,
        "proof": auth_proof(name, auth_value),
        "ops": ops,
    }


def write_op(data):
    return {"op": "write", "data": data}


# ---- definition area -------------------------------------------------------

def test_handle_boundaries():
    assert parse_public(make_definition(handle=0x01000000))["handle"] == 0x01000000
    assert parse_public(make_definition(handle=0x01FFFFFF))["handle"] == 0x01FFFFFF
    for bad in (0x00FFFFFF, 0x02000000, 0, -1, 1 << 32, True, "1"):
        with pytest.raises(ValueError):
            parse_public(make_definition(handle=bad))


def test_name_alg_only_sha256():
    assert parse_public(make_definition())["name_alg"] == "sha256"
    with pytest.raises(ValueError):
        parse_public(make_definition(name_alg="sha1"))
    with pytest.raises(ValueError):
        parse_public(make_definition(name_alg="SHA256"))


def test_data_size_one_to_1024():
    assert parse_public(make_definition(data_size=1))["data_size"] == 1
    assert parse_public(make_definition(data_size=1024))["data_size"] == 1024
    for bad in (0, 1025, 2048, -1, True, "16"):
        with pytest.raises(ValueError):
            parse_public(make_definition(data_size=bad))


def test_auth_policy_64_hex():
    good = parse_public(make_definition())
    assert good["auth_policy"] == POLICY
    for bad in ("a" * 63, "a" * 65, "g" * 64, "A" * 64):
        with pytest.raises(ValueError):
            parse_public(make_definition(auth_policy=bad))
    with pytest.raises(ValueError):
        parse_public(make_definition(auth_policy=POLICY.upper()))
    assert parse_public(make_definition(auth_policy="a" * 64))[
        "auth_policy"] == "a" * 64


def test_counter_and_bits_must_be_eight():
    counter = make_definition(data_size=8, attributes=0x0001 | AUTHWRITE)
    assert parse_space(parse_public(counter))["data_size"] == 8
    with pytest.raises(ValueError):
        parse_space(parse_public(make_definition(
            data_size=16, attributes=0x0001 | AUTHWRITE)))
    bits = make_definition(data_size=8, attributes=0x0002 | AUTHWRITE)
    assert parse_space(parse_public(bits))["data_size"] == 8
    with pytest.raises(ValueError):
        parse_space(parse_public(make_definition(
            data_size=16, attributes=0x0002 | AUTHWRITE)))


def test_name_changes_with_every_field():
    base = make_definition()
    baseline = index_name(base)
    for mutated in (
        make_definition(handle=0x01500021),
        make_definition(name_alg="sha256", auth_policy=("b" * 64)),
        make_definition(auth_policy=("b" * 64)),
        make_definition(data_size=32),
        make_definition(attributes=AUTHWRITE | WRITEONCE),
    ):
        assert index_name(mutated) != baseline


# ---- authorization ---------------------------------------------------------

def test_proof_binds_name_and_auth_value():
    name = index_name(make_definition())
    assert auth_proof(name, AUTH) == hashlib.sha256(
        (name + AUTH).encode("ascii")).hexdigest()
    assert auth_proof(name, hashlib.sha256(b"other").hexdigest()) != \
        auth_proof(name, AUTH)
    other_name = index_name(make_definition(handle=0x01000001))
    assert auth_proof(other_name, AUTH) != auth_proof(name, AUTH)


def test_wrong_auth_value_rejected_at_auth_stage():
    doc = make_document([write_op("ab" * 16)])
    doc["auth_value"] = hashlib.sha256(b"other").hexdigest()
    out = run_nv(doc)
    assert out["stage"] == "auth" and out["state"] == "rejected"
    assert out["name"] == "" and out["writes"] == 0


def test_tuned_proof_is_accepted():
    doc = make_document([write_op("ab" * 16)],
                        auth_value=hashlib.sha256(b"x").hexdigest())
    out = run_nv(doc)
    assert out["state"] == "accepted"


# ---- write sequencing ------------------------------------------------------

def test_write_length_must_match_definition():
    doc = make_document([write_op("ab" * 15)],
                        definition=make_definition(data_size=16))
    out = run_nv(doc)
    assert out["stage"] == "write" and out["state"] == "rejected"
    ok = make_document([write_op("ab" * 16)])
    assert run_nv(ok)["state"] == "accepted"


def test_write_requires_authwrite_attribute():
    doc = make_document([write_op("ab" * 16)],
                        definition=make_definition(attributes=0))
    out = run_nv(doc)
    assert out["stage"] == "write" and out["state"] == "rejected"
    assert out["writes"] == 0


def test_writeonce_allows_only_one_write():
    definition = make_definition(attributes=AUTHWRITE | WRITEONCE)
    first = make_document([write_op("ab" * 16)], definition)
    assert run_nv(first)["state"] == "accepted"
    second = make_document(
        [write_op("ab" * 16), write_op("cd" * 16)], definition)
    out = run_nv(second)
    assert out["stage"] == "write" and out["state"] == "rejected"
    assert out["writes"] == 0 and out["content"] == ""


def test_repeated_write_allowed_without_writeonce():
    doc = make_document([write_op("ab" * 16), write_op("cd" * 16)])
    out = run_nv(doc)
    assert out["state"] == "accepted" and out["writes"] == 2
    assert out["content"] == hashlib.sha256(
        ("ab" * 16 + "cd" * 16).encode("ascii")).hexdigest()


def test_lock_requires_lock_attribute():
    doc = make_document([{"op": "lock"}],
                        definition=make_definition(attributes=AUTHWRITE))
    out = run_nv(doc)
    assert out["stage"] == "write" and out["state"] == "rejected"


def test_write_after_lock_rejected():
    definition = make_definition(attributes=AUTHWRITE | LOCKED)
    doc = make_document(
        [{"op": "lock"}, write_op("ab" * 16)], definition)
    out = run_nv(doc)
    assert out["stage"] == "write" and out["state"] == "rejected"
    assert out["writes"] == 0


def test_lock_is_idempotent_and_reportable():
    definition = make_definition(attributes=AUTHWRITE | LOCKED)
    doc = make_document(
        [write_op("ab" * 16), {"op": "lock"}, {"op": "lock"}], definition)
    out = run_nv(doc)
    assert out["state"] == "accepted"
    assert out["locked"] is True and out["writes"] == 1


def test_seal_only_sets_flag():
    definition = make_definition(
        attributes=AUTHWRITE | WRITEDEFINE)
    doc = make_document(
        [{"op": "seal"}, write_op("ab" * 16), {"op": "seal"}], definition)
    out = run_nv(doc)
    assert out["state"] == "accepted"
    assert out["sealed"] is True and out["writes"] == 1


def test_writedefine_requires_seal_at_end():
    definition = make_definition(attributes=AUTHWRITE | WRITEDEFINE)
    missing = make_document([write_op("ab" * 16)], definition)
    out = run_nv(missing)
    assert out["stage"] == "report" and out["state"] == "rejected"
    # failure at report still wipes everything
    assert out["name"] == "" and out["content"] == ""
    assert out["writes"] == 0 and not out["locked"] and not out["sealed"]


# ---- report ----------------------------------------------------------------

def test_report_digest_concatenates_all_writes():
    doc = make_document([write_op("ab" * 16), write_op("cd" * 16)])
    out = run_nv(doc)
    assert out["content"] == hashlib.sha256(
        ("ab" * 16 + "cd" * 16).encode("ascii")).hexdigest()
    assert out["writes"] == 2
    assert out["locked"] is False and out["sealed"] is False


# ---- stage ordering and cleanup --------------------------------------------

def test_stages_stop_at_first_failure_and_clear_state():
    bad_def = make_document([write_op("ab" * 16)])
    bad_def["definition"]["handle"] = 0x09000000
    out = run_nv(bad_def)
    assert out["stage"] == "public"
    assert out["stages"] == ["public"]
    assert out["name"] == "" and out["content"] == ""
    assert out["writes"] == 0 and not out["locked"] and not out["sealed"]


def test_space_failure_clears_state():
    definition = make_definition(data_size=16, attributes=0x0001 | AUTHWRITE)
    doc = make_document([write_op("ab" * 16)], definition)
    out = run_nv(doc)
    assert out["stage"] == "space" and out["state"] == "rejected"
    assert out["name"] == "" and out["writes"] == 0


def test_unknown_op_rejected_at_space_stage():
    doc = make_document([{"op": "delete"}])
    out = run_nv(doc)
    assert out["stage"] == "space"


# ---- input immutability and determinism ------------------------------------

def test_input_is_never_mutated_and_calls_are_deterministic():
    definition = make_definition(
        attributes=AUTHWRITE | LOCKED | WRITEDEFINE)
    doc = make_document(
        [write_op("ab" * 16), {"op": "lock"}, {"op": "seal"}], definition)
    snapshot = copy.deepcopy(doc)
    first = run_nv(doc)
    second = run_nv(copy.deepcopy(doc))
    assert doc == snapshot
    assert first == second


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
