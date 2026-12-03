"""ECIES over P-256 (SPEC section 4) on ``cryptography``. Private keys are
generated fresh, live only in this process's memory and are dropped after
use, which is what keeps a recorded message undecryptable later."""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .protocol import (
    IV_LENGTH,
    MAX_PADDED_BYTES,
    P256_RAW_LENGTH,
    TAG_LENGTH,
    VaultError,
    from_b64u,
    pad,
    to_b64u,
    unpad,
)

_INFO_PREFIX = b"vault-handoff/v1/seal\x00"
_CURVE = ec.SECP256R1()


@dataclass
class KeyPair:
    private_key: ec.EllipticCurvePrivateKey
    public_key: str  # b64u raw point


def raw_public(key: ec.EllipticCurvePublicKey) -> bytes:
    return key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def new_key_pair() -> KeyPair:
    private_key = ec.generate_private_key(_CURVE)
    return KeyPair(private_key, to_b64u(raw_public(private_key.public_key())))


def public_key_bytes(value: object) -> bytes:
    if not isinstance(value, str):
        raise VaultError("invalid", "Missing public key")
    raw = from_b64u(value)
    if len(raw) != P256_RAW_LENGTH or raw[0] != 0x04:
        raise VaultError("invalid", "Malformed public key")
    return raw


def _import_public(raw: bytes) -> ec.EllipticCurvePublicKey:
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(_CURVE, raw)
    except ValueError:
        raise VaultError("invalid", "Public key is not on P-256") from None


def handoff_code(public_key: object) -> str:
    """The hand-off verification code (SPEC section 8.5): six digits from the
    requester's public key, shown on both screens so people can compare."""
    raw = public_key_bytes(public_key)
    digest = hashlib.sha256(b"vault-handoff/v1 code\0" + raw).digest()
    n = f"{int.from_bytes(digest[:4], 'big') % 1_000_000:06d}"
    return f"{n[:3]} {n[3:]}"


def check_sealed_shape(value: object) -> dict[str, str]:
    """Validates a sealed envelope's shape without opening it (relays use this)."""
    if not isinstance(value, dict):
        raise VaultError("invalid", "Missing sealed payload")
    public_key_bytes(value.get("epk"))
    iv, ct = value.get("iv"), value.get("ct")
    if not isinstance(iv, str) or len(from_b64u(iv)) != IV_LENGTH:
        raise VaultError("invalid", "Malformed iv")
    if not isinstance(ct, str):
        raise VaultError("invalid", "Missing ciphertext")
    size = len(from_b64u(ct))
    if size < TAG_LENGTH + 1 or size > MAX_PADDED_BYTES + TAG_LENGTH:
        raise VaultError("invalid", "Malformed ciphertext")
    return {"epk": value["epk"], "iv": iv, "ct": ct}


def _aes_key(
    private_key: ec.EllipticCurvePrivateKey,
    peer: bytes,
    epk: bytes,
    recipient: bytes,
    ctx: str,
) -> AESGCM:
    z = private_key.exchange(ec.ECDH(), _import_public(peer))
    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=epk + recipient,
        info=_INFO_PREFIX + ctx.encode("utf-8"),
    ).derive(z)
    return AESGCM(key)


def _seal_with(
    ephemeral: ec.EllipticCurvePrivateKey,
    iv: bytes,
    recipient_public_key: str,
    ctx: str,
    payload: dict[str, Any],
) -> dict[str, str]:
    recipient = public_key_bytes(recipient_public_key)
    epk = raw_public(ephemeral.public_key())
    aead = _aes_key(ephemeral, recipient, epk, recipient, ctx)
    plain = pad(payload)
    try:
        ct = aead.encrypt(iv, bytes(plain), ctx.encode("utf-8"))
    finally:
        plain[:] = b"\x00" * len(plain)
    return {"epk": to_b64u(epk), "iv": to_b64u(iv), "ct": to_b64u(ct)}


def seal(
    recipient_public_key: str, ctx: str, payload: dict[str, Any]
) -> dict[str, str]:
    """Encrypts ``payload`` to ``recipient_public_key``, bound to ``ctx``."""
    return _seal_with(
        ec.generate_private_key(_CURVE),
        os.urandom(IV_LENGTH),
        recipient_public_key,
        ctx,
        payload,
    )


def private_key_from_jwk(jwk: dict[str, str]) -> ec.EllipticCurvePrivateKey:
    """A fixed key for test vectors only."""
    return ec.derive_private_key(int.from_bytes(from_b64u(jwk["d"]), "big"), _CURVE)


def seal_for_test_vector(
    ephemeral_jwk: dict[str, str],
    iv: bytes,
    recipient_public_key: str,
    ctx: str,
    payload: dict[str, Any],
) -> dict[str, str]:
    """Deterministic seal. Test vectors only: reusing a key kills forward secrecy."""
    return _seal_with(
        private_key_from_jwk(ephemeral_jwk), iv, recipient_public_key, ctx, payload
    )


def open_sealed(
    private_key: ec.EllipticCurvePrivateKey,
    recipient_public_key: str,
    ctx: str,
    sealed: object,
) -> dict[str, Any]:
    """Opens a sealed payload. ``invalid`` when it wasn't sealed to this key and context."""
    s = check_sealed_shape(sealed)
    epk = public_key_bytes(s["epk"])
    aead = _aes_key(private_key, epk, epk, public_key_bytes(recipient_public_key), ctx)
    try:
        plain = bytearray(
            aead.decrypt(from_b64u(s["iv"]), from_b64u(s["ct"]), ctx.encode("utf-8"))
        )
    except InvalidTag:
        raise VaultError(
            "invalid", "The sealed payload wasn't made for this key and context"
        ) from None
    try:
        return unpad(plain)
    finally:
        plain[:] = b"\x00" * len(plain)
