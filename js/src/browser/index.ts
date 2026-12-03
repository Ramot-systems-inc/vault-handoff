/*
 * Browser side: the API client (every password sealed to a single-use server
 * challenge), the hand-off donor, the memory-only keeper, and `autoVerify`,
 * which strings them together for a login screen.
 */
import { VaultError } from "../protocol.js";
import type { VaultClient } from "./client.js";
import type { MemoryKeeper } from "./keeper.js";

export * from "../protocol.js";
export {
    AttestationError,
    createJwksCache,
    verifyKeyAttestation,
    type AttestationExpectations,
    type HiveAttestationClaims,
} from "../attestation.js";
export { allowInsecureContext, handoffCode } from "../seal.js";
export {
    createVaultClient,
    type ColleagueOptions,
    type VaultClient,
    type VaultClientOptions,
} from "./client.js";
export {
    createDonor,
    type Donor,
    type DonorDecision,
    type DonorOptions,
    type DonorPrompt,
} from "./donor.js";
export { createMemoryKeeper, type MemoryKeeper } from "./keeper.js";

export type AutoVerifyResult = "verified" | "needs_password" | "not_initialized" | "needs_refresh";

/**
 * Verifies this login without typing when possible: with the password this
 * tab (or another of this user's tabs) holds, which also re-unlocks a vault
 * locked by a server restart. A stale password (changed meanwhile) is
 * forgotten everywhere. Hand-off from a colleague is a separate, visible
 * step: `client.requestFromColleague()`.
 */
export async function autoVerify(
    client: VaultClient,
    keeper: MemoryKeeper,
): Promise<AutoVerifyResult> {
    const status = await client.status();
    if (status.needsRefresh) return "needs_refresh";
    if (status.verified) return "verified";
    if (status.vault === "not_initialized") return "not_initialized";
    const password = keeper.get() ?? (await keeper.ask());
    if (!password) return "needs_password";
    try {
        await client.submitPassword(password);
        return "verified";
    } catch (e) {
        if (e instanceof VaultError && (e.code === "forbidden" || e.code === "pending_change")) {
            keeper.forget(true);
            return "needs_password";
        }
        throw e;
    }
}
