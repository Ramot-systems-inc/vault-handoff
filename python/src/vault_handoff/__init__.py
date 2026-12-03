"""vault-handoff: a password-unlocked server vault with forward-secret,
end-to-end encrypted password hand-off between logged-in browsers.

See SPEC.md in the repository for the protocol and the threat model.
"""

from .alerts import (
    SECURITY_EVENT_TEXT,
    AlertSink,
    SecurityEvent,
    alerts_from_env,
    format_security_alert,
    markdown_code_span,
    mattermost_bot_alerts,
    mattermost_webhook_alerts,
    peekaboo_alerts,
)
from .attestation import (
    AttestationError,
    HiveAttestation,
    verify_key_attestation,
)
from .http import NO_STORE_HEADERS, handle_request
from .kdf import DEFAULT_KDF, KdfParams, check_verifier, derive_keys, make_verifier
from .policy import DEFAULT_POLICY, HandoffPolicy, approval_for, parse_handoff_policy
from .protocol import Principal, VaultError
from .seal import handoff_code
from .vault import AuditEvent, StorageAdapter, Vault, WrongKeyError

__all__ = [
    "DEFAULT_KDF",
    "DEFAULT_POLICY",
    "NO_STORE_HEADERS",
    "SECURITY_EVENT_TEXT",
    "AlertSink",
    "AttestationError",
    "AuditEvent",
    "HandoffPolicy",
    "HiveAttestation",
    "KdfParams",
    "Principal",
    "SecurityEvent",
    "StorageAdapter",
    "Vault",
    "VaultError",
    "WrongKeyError",
    "alerts_from_env",
    "approval_for",
    "check_verifier",
    "derive_keys",
    "format_security_alert",
    "handle_request",
    "handoff_code",
    "make_verifier",
    "markdown_code_span",
    "mattermost_bot_alerts",
    "mattermost_webhook_alerts",
    "parse_handoff_policy",
    "peekaboo_alerts",
    "verify_key_attestation",
]

__version__ = "0.1.0"
