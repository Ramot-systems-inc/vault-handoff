/*
 * Server side (Node): the vault, its storage-adapter contract, the KDF, and
 * the framework-agnostic HTTP binding.
 */
export * from "../protocol.js";
export {
    alertsFromEnv,
    formatSecurityAlert,
    markdownCodeSpan,
    mattermostBotAlerts,
    mattermostWebhookAlerts,
    peekabooAlerts,
    SECURITY_EVENT_TEXT,
    type AlertSink,
    type AlertsOption,
    type SecurityEvent,
    type SecurityEventKind,
} from "./alerts.js";
export {
    AttestationError,
    ATTESTATION_TYPE,
    createJwksCache,
    verifyKeyAttestation,
    type AttestationExpectations,
    type HiveAttestationClaims,
} from "../attestation.js";
export { type HiveAttestationOption, type HiveAttestationOptions } from "./hive.js";
export {
    approvalFor,
    DEFAULT_POLICY,
    parseHandoffPolicy,
    type HandoffPolicy,
    type HandoffPolicySource,
} from "./policy.js";
export {
    handleVaultRequest,
    NO_STORE_HEADERS,
    type VaultHttpRequest,
    type VaultHttpResponse,
} from "./http.js";
export {
    checkVerifier,
    DEFAULT_KDF,
    deriveKeys,
    makeVerifier,
    type KdfParams,
    type SubkeyLabels,
    type Subkeys,
} from "./kdf.js";
export { parseKeyFile, readKeyFile, type KeyFile } from "./keyfile.js";
export {
    createVault,
    WrongKeyError,
    type AuditAction,
    type AuditEvent,
    type StorageAdapter,
    type Vault,
    type VaultOptions,
} from "./vault.js";
