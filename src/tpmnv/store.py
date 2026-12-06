"""TPM2 NV index definition, authorization and write sequencing."""

from __future__ import annotations

import hashlib

ERROR = "invalid nv index state"
STAGES = ("public", "auth", "space", "write", "report")
POLICIES = ("strict", "audit")
NAME_ALGS = ("sha256",)
HANDLE_MIN = 0x01000000
HANDLE_MAX = 0x01FFFFFF
MAX_DATA = 1024
COUNTER_SIZE = 8
BITS_SIZE = 8
AUTHWRITE = 0x0004
AUTHREAD = 0x0008
WRITEONCE = 0x0010
WRITEDEFINE = 0x0020
LOCKED = 0x0040
OPS = ("write", "lock", "seal")
HEX = frozenset("0123456789abcdef")


def _uint(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hex(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def profile(policy="strict"):
    """Expose the vocabulary, the stage list and the attribute masks."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "name_algs": list(NAME_ALGS),
        "stages": list(STAGES),
        "ops": list(OPS),
        "max_data": MAX_DATA,
        "attributes": {
            "authwrite": AUTHWRITE,
            "authread": AUTHREAD,
            "writeonce": WRITEONCE,
            "writedefine": WRITEDEFINE,
            "locked": LOCKED,
        },
    }


def index_name(definition):
    """Derive the NV index name from its public area."""
    parts = (
        "nv",
        str(definition["handle"]),
        definition["name_alg"],
        definition["auth_policy"],
        str(definition["data_size"]),
        str(definition["attributes"]),
    )
    return hashlib.sha256("|".join(parts).encode("ascii")).hexdigest()


def auth_proof(name, auth_value):
    """Derive the authorization proof of one NV operation.

    The proof binds the index name and the authorization value: it is the
    sha256 digest of their concatenation, so a proof computed without the
    auth value can never cover the one presented in the document.
    """
    return hashlib.sha256((name + auth_value).encode("ascii")).hexdigest()


def parse_public(definition):
    """Validate the public area of the NV index."""
    if not isinstance(definition, dict):
        raise ValueError(ERROR)
    expected = {"handle", "name_alg", "auth_policy", "data_size", "attributes"}
    if set(definition) != expected:
        raise ValueError(ERROR)
    handle = _uint(definition["handle"], HANDLE_MIN, HANDLE_MAX)
    if definition["name_alg"] not in NAME_ALGS:
        raise ValueError(ERROR)
    _hex(definition["auth_policy"], 64)
    data_size = _uint(definition["data_size"], 1, MAX_DATA)
    attributes = _uint(definition["attributes"], 0, 0xFFFF)
    return {
        "handle": handle,
        "name_alg": definition["name_alg"],
        "auth_policy": definition["auth_policy"],
        "data_size": data_size,
        "attributes": attributes,
    }


def parse_space(definition):
    """Validate the data size against the declared index type."""
    attributes = definition["attributes"]
    data_size = definition["data_size"]
    if attributes & 0x0001:
        if data_size != COUNTER_SIZE:
            raise ValueError(ERROR)
    elif attributes & 0x0002:
        if data_size != BITS_SIZE:
            raise ValueError(ERROR)
    return definition


def _reject(stage, reason, policy):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "name": "",
        "content": "",
        "writes": 0,
        "locked": False,
        "sealed": False,
        "policy": policy,
    }


def run_nv(document, policy="strict"):
    """Walk public, auth, space, write and report in order."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"definition", "auth_value", "proof", "ops"}:
        raise ValueError(ERROR)
    try:
        definition = parse_public(document["definition"])
        name = index_name(definition)
    except (ValueError, TypeError, KeyError):
        return _reject("public", "public_area", policy)
    try:
        auth_value = _hex(document["auth_value"], 64)
        proof = _hex(document["proof"], 64)
        if proof != auth_proof(name, auth_value):
            raise ValueError(ERROR)
    except (ValueError, TypeError, KeyError):
        return _reject("auth", "authorization", policy)
    try:
        definition = parse_space(definition)
        ops = document["ops"]
        if not isinstance(ops, list):
            raise ValueError(ERROR)
        for op in ops:
            if not isinstance(op, dict) or op.get("op") not in OPS:
                raise ValueError(ERROR)
    except (ValueError, TypeError, KeyError):
        return _reject("space", "data_space", policy)
    content = ""
    writes = 0
    written = False
    locked = False
    sealed = False
    try:
        for op in document["ops"]:
            kind = op["op"]
            if kind == "write":
                if set(op) != {"op", "data"}:
                    raise ValueError(ERROR)
                # The write needs the writable attribute, must not follow a
                # lock, and a write-once index accepts exactly one write.
                if not definition["attributes"] & AUTHWRITE:
                    raise ValueError(ERROR)
                if locked:
                    raise ValueError(ERROR)
                if written and definition["attributes"] & WRITEONCE:
                    raise ValueError(ERROR)
                # The payload length must match the definition byte for byte.
                data = _hex(op["data"], definition["data_size"] * 2)
                content += data
                writes += 1
                written = True
            elif kind == "lock":
                if set(op) != {"op"}:
                    raise ValueError(ERROR)
                if not definition["attributes"] & LOCKED:
                    raise ValueError(ERROR)
                locked = True
            else:
                if set(op) != {"op"}:
                    raise ValueError(ERROR)
                # Sealing only sets the flag; it never blocks later writes.
                sealed = True
    except (ValueError, TypeError, KeyError):
        return _reject("write", "operation_state", policy)
    try:
        if definition["attributes"] & WRITEDEFINE and not sealed:
            raise ValueError(ERROR)
        digest = hashlib.sha256(content.encode("ascii")).hexdigest()
    except (ValueError, TypeError, KeyError):
        return _reject("report", "report_invariants", policy)
    return {
        "state": "accepted",
        "stage": "report",
        "reason": "",
        "stages": list(STAGES),
        "name": name,
        "content": digest,
        "writes": writes,
        "locked": locked,
        "sealed": sealed,
        "policy": policy,
    }