"""Wire contract of vault-handoff v1 (SPEC.md): constants, error codes,
base64url, the context string and padding."""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from typing import Any, Literal

PROTOCOL = "vault-handoff/v1"
CHALLENGE_TTL_MS = 60_000
HANDOFF_TTL_MS = 60_000
MAX_PASSWORD_LENGTH = 1024
MAX_PADDED_BYTES = 8192
PAD_BLOCK = 256
P256_RAW_LENGTH = 65
IV_LENGTH = 12
TAG_LENGTH = 16

Purpose = Literal["submit", "create", "change"]
PURPOSES: tuple[str, ...] = ("submit", "create", "change")

HTTP_STATUS: dict[str, int] = {
    "invalid": 400,
    "unauthenticated": 401,
    "refresh": 401,
    "forbidden": 403,
    "unverified": 403,
    "not_found": 404,
    "conflict": 409,
    "not_initialized": 409,
    "pending_change": 409,
    "gone": 410,
    "locked": 423,
    "rate_limited": 429,
    "unavailable": 503,
}


class VaultError(Exception):
    """An error with a SPEC section 9 code. Apps translate by ``code``."""

    def __init__(
        self, code: str, message: str, retry_after_ms: int | None = None
    ) -> None:
        super().__init__(message)
        if code not in HTTP_STATUS:
            raise ValueError(f"Unknown error code {code!r}")
        self.code = code
        self.message = message
        self.retry_after_ms = retry_after_ms

    @property
    def status(self) -> int:
        return HTTP_STATUS[self.code]

    def to_body(self) -> dict[str, Any]:
        error: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.retry_after_ms is not None:
            error["retryAfterMs"] = self.retry_after_ms
        return {"error": error}


@dataclass(frozen=True)
class Principal:
    """What the app tells the library about the caller."""

    sid: str | None
    user_id: str
    name: str
    can_share: bool
    #: The Hive username: what the shared hand-off policy matches (SPEC 8.3).
    username: str | None = None
    #: The client's network address, for security alerts only.
    ip: str | None = None
    #: The user's Hive API token, for Hive key attestations (SPEC 8.7). Sent
    #: only to Hive, never logged.
    hive_token: str | None = field(default=None, repr=False)


_B64U = re.compile(r"^[A-Za-z0-9_-]*$")


def to_b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def from_b64u(value: object) -> bytes:
    """Decodes base64url without padding; anything else is ``invalid``."""
    if not isinstance(value, str) or not _B64U.match(value) or len(value) % 4 == 1:
        raise VaultError("invalid", "Malformed base64url value")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def context(*fields: str) -> str:
    """SPEC section 4.1: ``vault-handoff/v1`` then ``.b64u(field)`` per field."""
    return ".".join([PROTOCOL, *(to_b64u(f.encode("utf-8")) for f in fields)])


def server_context(app_id: str, purpose: str, challenge_id: str) -> str:
    return context(app_id, purpose, challenge_id)


def handoff_context(app_id: str, request_id: str, requester_user_id: str) -> str:
    return context(app_id, "handoff", request_id, requester_user_id)


def _json(payload: dict[str, Any]) -> bytes:
    # Same bytes as JavaScript's JSON.stringify for these payloads.
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()


def pad(payload: dict[str, Any]) -> bytearray:
    """SPEC section 4.4: JSON, space-padded to a multiple of 256 bytes."""
    data = _json(payload)
    length = max(PAD_BLOCK, -(-len(data) // PAD_BLOCK) * PAD_BLOCK)
    if length > MAX_PADDED_BYTES:
        raise VaultError("invalid", "Payload too large")
    out = bytearray(b" " * length)
    out[: len(data)] = data
    return out


def unpad(data: bytes | bytearray) -> dict[str, Any]:
    try:
        parsed = json.loads(bytes(data).decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise VaultError("invalid", "Malformed sealed payload") from None
    if not isinstance(parsed, dict):
        raise VaultError("invalid", "Malformed sealed payload")
    return parsed


def password_field(payload: dict[str, Any], key: str) -> str:
    value = payload.get(key)
    if (
        not isinstance(value, str)
        or not value
        or _js_length(value) > (MAX_PASSWORD_LENGTH)
    ):
        raise VaultError("invalid", f'Missing or invalid "{key}"')
    return value


def _js_length(value: str) -> int:
    """String length in UTF-16 code units, as JavaScript counts it."""
    return len(value.encode("utf-16-le")) // 2
