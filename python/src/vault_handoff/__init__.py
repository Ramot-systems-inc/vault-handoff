"""vault-handoff: a password-unlocked server vault with forward-secret,
end-to-end encrypted password hand-off between logged-in browsers.

See SPEC.md in the repository for the protocol and the threat model.
"""

from .http import NO_STORE_HEADERS, handle_request
from .kdf import DEFAULT_KDF, KdfParams, check_verifier, derive_keys, make_verifier
from .protocol import Principal, VaultError
from .vault import AuditEvent, StorageAdapter, Vault, WrongKeyError

__all__ = [
    "DEFAULT_KDF",
    "NO_STORE_HEADERS",
    "AuditEvent",
    "KdfParams",
    "Principal",
    "StorageAdapter",
    "Vault",
    "VaultError",
    "WrongKeyError",
    "check_verifier",
    "derive_keys",
    "handle_request",
    "make_verifier",
]

__version__ = "0.1.0"
