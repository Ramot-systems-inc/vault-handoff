"""Password -> keys (SPEC section 6.1), the verifier (6.2) and key files (6.3).

The verifier is sb90-deploy's ``scrypt_hash`` format, which Dapi's
``scripts/dbkey.py`` also writes; ``vectors/v1.json`` pins it.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import tempfile
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


@dataclass(frozen=True)
class KdfParams:
    N: int = 131072
    r: int = 8
    p: int = 1

    def as_dict(self) -> dict[str, int]:
        return {"N": self.N, "r": self.r, "p": self.p}


DEFAULT_KDF = KdfParams()


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64u(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _valid(n: Any, r: Any, p: Any) -> bool:
    return all(
        isinstance(v, int) and not isinstance(v, bool) and v > 0 for v in (n, r, p)
    )


def scrypt(password: str, salt: bytes, dklen: int, params: KdfParams) -> bytes:
    """scrypt of the NFC-normalised password (maxmem raised for N = 2**17)."""
    return hashlib.scrypt(
        unicodedata.normalize("NFC", password).encode("utf-8"),
        salt=salt,
        n=params.N,
        r=params.r,
        p=params.p,
        maxmem=256 * params.N * params.r,
        dklen=dklen,
    )


def make_verifier(
    password: str, params: KdfParams = DEFAULT_KDF, salt: bytes | None = None
) -> str:
    salt = salt if salt is not None else secrets.token_bytes(16)
    digest = scrypt(password, salt, 64, params)
    return f"scrypt:{params.N}:{params.r}:{params.p}:{_b64u(salt)}:{_b64u(digest)}"


def check_verifier(verifier: str, password: str) -> bool:
    """Constant-time check of a password against a verifier."""
    parts = verifier.split(":") if isinstance(verifier, str) else []
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        salt, expected = _unb64u(parts[4]), _unb64u(parts[5])
    except ValueError:
        return False
    if not _valid(n, r, p) or len(expected) < 32:
        return False
    candidate = scrypt(password, salt, len(expected), KdfParams(n, r, p))
    return hmac.compare_digest(candidate, expected)


def derive_subkeys(master: bytes, labels: dict[str, str]) -> dict[str, bytearray]:
    return {
        name: bytearray(
            HKDF(
                algorithm=hashes.SHA256(), length=32, salt=None, info=label.encode()
            ).derive(master)
        )
        for name, label in labels.items()
    }


def derive_keys(
    password: str, salt_kdf: bytes, params: KdfParams, labels: dict[str, str]
) -> dict[str, bytearray]:
    master = bytearray(scrypt(password, salt_kdf, 32, params))
    try:
        return derive_subkeys(bytes(master), labels)
    finally:
        master[:] = b"\x00" * len(master)


def zero(keys: dict[str, bytearray] | None) -> None:
    """Best effort: Python can't guarantee no copies remain elsewhere in memory."""
    for key in (keys or {}).values():
        key[:] = b"\x00" * len(key)


# --- key files --------------------------------------------------------------------


@dataclass(frozen=True)
class KeyFile:
    verifier: str
    salt_kdf: str
    kdf: KdfParams

    def to_json(self) -> dict[str, Any]:
        return {
            "version": 1,
            "verifier": self.verifier,
            "salt_kdf": self.salt_kdf,
            "kdf": self.kdf.as_dict(),
        }

    @property
    def salt(self) -> bytes:
        return _unb64u(self.salt_kdf)


def parse_key_file(data: Any, name: str = "key file") -> KeyFile:
    d = data if isinstance(data, dict) else {}
    salt = d.get("salt_kdf", d.get("saltKdf"))  # saltKdf: an earlier Madash format
    kdf = d.get("kdf")
    if (
        d.get("version") != 1
        or not isinstance(d.get("verifier"), str)
        or not isinstance(salt, str)
        or not isinstance(kdf, dict)
        or not _valid(kdf.get("N"), kdf.get("r"), kdf.get("p"))
    ):
        raise ValueError(f"{name} is malformed")
    return KeyFile(d["verifier"], salt, KdfParams(kdf["N"], kdf["r"], kdf["p"]))


def read_key_file(path: Path) -> KeyFile | None:
    if not path.exists():
        return None
    return parse_key_file(json.loads(path.read_text("utf-8")), path.name)


def new_key_file(password: str, kdf: KdfParams = DEFAULT_KDF) -> KeyFile:
    return KeyFile(make_verifier(password, kdf), _b64u(secrets.token_bytes(16)), kdf)


def write_json_atomic(path: Path, content: Any) -> None:
    """Temp file + rename, mode 0600."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(content, handle, indent=2)
            handle.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def read_pending(path: Path, current: KeyFile | None) -> tuple[KeyFile, KeyFile] | None:
    """The pending change as ``(old, next)``."""
    if not path.exists():
        return None
    raw = json.loads(path.read_text("utf-8"))
    if isinstance(raw, dict) and "next" in raw:
        return parse_key_file(raw.get("old"), path.name), parse_key_file(
            raw["next"], path.name
        )
    nxt = parse_key_file(raw, path.name)  # an earlier Madash format: the bare next file
    return (current, nxt) if current else None
