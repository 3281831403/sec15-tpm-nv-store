"""Public smoke tests for the TPM2 NV index reader."""

from __future__ import annotations

import hashlib

import pytest

from tpmnv import (
    STAGES,
    auth_proof,
    index_name,
    parse_public,
    parse_space,
    profile,
    run_nv,
)

AUTH = hashlib.sha256(b"auth").hexdigest()
POLICY = hashlib.sha256(b"policy").hexdigest()
HANDLE = 0x01500020
ATTRS = 0x0004 | 0x0008


def definition(
    handle=HANDLE,
    name_alg="sha256",
    auth_policy=POLICY,
    data_size=16,
    attributes=ATTRS,
):
    return {
        "handle": handle,
        "name_alg": name_alg,
        "auth_policy": auth_policy,
        "data_size": data_size,
        "attributes": attributes,
    }


def document(ops=None, defn=None, auth_value=AUTH):
    defn = defn or definition()
    name = index_name(defn)
    return {
        "definition": defn,
        "auth_value": auth_value,
        "proof": auth_proof(name, AUTH),
        "ops": ops if ops is not None else [{"op": "write", "data": "ab" * 16}],
    }


def test_profile_and_handle_range():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["max_data"] == 1024
    with pytest.raises(ValueError):
        parse_public(definition(handle=0x02000000))
    with pytest.raises(ValueError):
        parse_public(definition(handle=0x00FFFFFF))
    assert parse_public(definition())["handle"] == HANDLE


def test_name_algorithm_and_data_size():
    assert parse_public(definition())["name_alg"] == "sha256"
    with pytest.raises(ValueError):
        parse_public(definition(name_alg="sha1"))
    with pytest.raises(ValueError):
        parse_public(definition(data_size=2048))
    with pytest.raises(ValueError):
        parse_public(definition(data_size=0))


def test_counter_and_bits_sizes():
    counter = definition(data_size=8, attributes=0x0001 | 0x0004)
    assert parse_space(parse_public(counter))["data_size"] == 8
    with pytest.raises(ValueError):
        parse_space(parse_public(definition(data_size=16, attributes=0x0001 | 0x0004)))
    bits = definition(data_size=8, attributes=0x0002 | 0x0004)
    assert parse_space(parse_public(bits))["data_size"] == 8


def test_write_then_report():
    out = run_nv(document())
    assert out["state"] == "accepted" and out["writes"] == 1
    assert out["content"] == hashlib.sha256(("ab" * 16).encode("ascii")).hexdigest()
    assert out["locked"] is False and out["sealed"] is False


def test_authorization_binds_auth_value():
    wrong = document()
    wrong["auth_value"] = hashlib.sha256(b"other").hexdigest()
    assert run_nv(wrong)["stage"] == "auth"
    tuned = document()
    tuned["proof"] = auth_proof(index_name(definition()), tuned["auth_value"])
    assert run_nv(tuned)["state"] == "accepted"