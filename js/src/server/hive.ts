/*
 * Asking Hive to attest a requester's key (SPEC section 8.7). The vault calls
 * Hive's `POST <issuer>/attest-key/` with the user's own Hive token and
 * checks the answer against Hive's JWKS before it relays the request.
 */
import {
    AttestationError,
    createJwksCache,
    DEFAULT_MIN_CLEARANCE,
    verifyKeyAttestation,
} from "../attestation.js";
import { VaultError, type Principal } from "../protocol.js";

export type HiveAttestationOptions = {
    /** Hive's SSO issuer, e.g. `https://hive.example/api/core/sso`. */
    issuer: string;
    /** Lowest Hive clearance that may receive the password. Default 3 (Segel). */
    minClearance?: number;
    /** HTTP client (tests, proxies). Default the global `fetch`. */
    fetch?: typeof fetch;
    /** How long to wait for Hive. Default 5000 ms. */
    timeoutMs?: number;
};

/** `false` turns attestation off even when `VAULT_HANDOFF_HIVE_URL` is set. */
export type HiveAttestationOption = HiveAttestationOptions | false;

export type HiveAttestor = {
    issuer: string;
    minClearance: number;
    /** Hive's attestation of `publicKey` for `p`, checked. Throws VaultError. */
    attest(p: Principal, publicKey: string): Promise<string>;
};

type Context = {
    appId: string;
    env: Record<string, string | undefined>;
    now: () => number;
    /** Hive refused, or answered something that doesn't check out. */
    refused: (p: Principal, detail: string) => void;
};

/** The options, else `VAULT_HANDOFF_HIVE_URL` (and `..._MIN_CLEARANCE`), else null (off). */
export function hiveAttestorFrom(
    option: HiveAttestationOption | undefined,
    { appId, env, now, refused }: Context,
): HiveAttestor | null {
    if (option === false) return null;
    const issuer = (option?.issuer ?? env.VAULT_HANDOFF_HIVE_URL ?? "").trim().replace(/\/+$/, "");
    if (!issuer) return null;
    if (!/^https?:\/\/[^/]/.test(issuer))
        throw new Error("vault-handoff: the Hive issuer must be an http(s) URL");
    const fromEnv = env.VAULT_HANDOFF_HIVE_MIN_CLEARANCE;
    const minClearance =
        option?.minClearance ?? (fromEnv ? Number(fromEnv) : DEFAULT_MIN_CLEARANCE);
    if (!Number.isInteger(minClearance))
        throw new Error("vault-handoff: the minimum Hive clearance must be an integer");
    const http = option?.fetch ?? fetch;
    const timeoutMs = option?.timeoutMs ?? 5000;
    const getKey = createJwksCache(
        issuer,
        async (url) => {
            const response = await http(url, {
                headers: { Accept: "application/json" },
                signal: AbortSignal.timeout(timeoutMs),
            });
            if (!response.ok) throw new Error(`HTTP ${response.status}`);
            return response.json();
        },
        now,
    );
    const unreachable = () =>
        new VaultError("unavailable", "Hive can't confirm who you are right now. Try again.");

    async function attest(p: Principal, publicKey: string): Promise<string> {
        if (!p.username)
            throw new VaultError("forbidden", "This login has no Hive username to attest");
        if (!p.hiveToken)
            throw new VaultError("refresh", "Sign in through Hive again to ask a colleague");
        let response: Response;
        try {
            response = await http(`${issuer}/attest-key/`, {
                method: "POST",
                headers: {
                    Authorization: `Bearer ${p.hiveToken}`,
                    "Content-Type": "application/json",
                    Accept: "application/json",
                },
                body: JSON.stringify({ public_key: publicKey, audience: appId }),
                signal: AbortSignal.timeout(timeoutMs),
            });
        } catch {
            throw unreachable();
        }
        if (response.status === 401)
            throw new VaultError("refresh", "Your Hive login expired: sign in again");
        if (response.status === 403) {
            refused(p, "Hive refused to attest this login's key");
            throw new VaultError("forbidden", "Hive won't vouch for this login");
        }
        if (!response.ok) throw unreachable();
        let token: unknown;
        try {
            token = ((await response.json()) as { token?: unknown })?.token;
        } catch {
            throw unreachable();
        }
        try {
            await verifyKeyAttestation(
                token,
                { issuer, audience: appId, publicKey, username: p.username, minClearance, now },
                getKey,
            );
        } catch (error) {
            if (!(error instanceof AttestationError)) throw unreachable();
            refused(p, `Hive's attestation didn't check out: ${error.message}`);
            throw new VaultError(
                "forbidden",
                "Hive doesn't confirm this login may get the password",
            );
        }
        return token as string;
    }

    return { issuer, minClearance, attest };
}
