"""The cross-language vectors (vectors/v1.json): the JS suite checks the same file."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vault_handoff.kdf import KdfParams, check_verifier, derive_keys, make_verifier
from vault_handoff.protocol import VaultError, context, from_b64u, pad, to_b64u
from vault_handoff.seal import (
    handoff_code,
    open_sealed,
    private_key_from_jwk,
    seal_for_test_vector,
)

VECTORS = json.loads(
    (Path(__file__).resolve().parents[2] / "vectors" / "v1.json").read_text("utf-8")
)


def test_verifier_matches_dapi_pinned_vector() -> None:
    v = VECTORS["verifier"]
    kdf = KdfParams(**v["kdf"])
    assert make_verifier(v["password"], kdf, from_b64u(v["salt"])) == v["verifier"]
    assert check_verifier(v["verifier"], v["password"])
    assert not check_verifier(v["verifier"], v["password"] + "x")
    assert not check_verifier("scrypt:1:2", v["password"])


def test_subkeys_match_deployed_labels() -> None:
    for s in VECTORS["subkeys"]:
        keys = derive_keys(
            s["password"], from_b64u(s["salt_kdf"]), KdfParams(**s["kdf"]), s["labels"]
        )
        assert {k: bytes(b).hex() for k, b in keys.items()} == s["keys"]


def test_contexts_and_padding_match() -> None:
    for c in VECTORS["contexts"]:
        assert context(*c["fields"]) == c["context"]
    for p in VECTORS["padding"]:
        assert len(pad(p["payload"])) == p["length"]


def test_deterministic_seals_match_and_open() -> None:
    s = VECTORS["seal"]
    recipient = private_key_from_jwk(s["recipient"])
    for case in s["cases"]:
        sealed = seal_for_test_vector(
            case["ephemeral"],
            from_b64u(case["iv"]),
            s["recipientPublicKey"],
            case["context"],
            case["payload"],
        )
        assert sealed == case["sealed"]
        opened = open_sealed(
            recipient, s["recipientPublicKey"], case["context"], case["sealed"]
        )
        assert opened == case["payload"]
        # Bound to the context: any other one fails.
        with pytest.raises(VaultError) as e:
            open_sealed(
                recipient, s["recipientPublicKey"], case["context"] + "x", sealed
            )
        assert e.value.code == "invalid"
        ct = bytearray(from_b64u(sealed["ct"]))
        ct[0] ^= 1
        tampered = dict(sealed, ct=to_b64u(bytes(ct)))
        with pytest.raises(VaultError):
            open_sealed(recipient, s["recipientPublicKey"], case["context"], tampered)


def test_handoff_codes_match() -> None:
    for c in VECTORS["handoffCodes"]:
        assert handoff_code(c["publicKey"]) == c["code"]
