/*
 * Server side (Node): the vault, its storage-adapter contract, the KDF, and
 * the framework-agnostic HTTP binding.
 */
export * from "../protocol.js";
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
