/*
 * The donor side of the hand-off (SPEC section 8.4): a verified tab that
 * holds the password answers colleagues' requests. In `policy` mode (the
 * default) it answers unattended only the requests the shared policy marks
 * `auto` and asks its user about the rest; in `approve` mode it always asks.
 * With `hive` set, it first checks Hive's attestation of the requester's key
 * itself (SPEC section 8.7).
 */
import {
    AttestationError,
    createJwksCache,
    type FetchJson,
    verifyKeyAttestation,
} from "../attestation.js";
import { type HandoffRequestForDonor, VaultError } from "../protocol.js";
import { handoffCode } from "../seal.js";
import type { VaultClient } from "./client.js";

/** A request as the approval prompt sees it: with the verification code to compare. */
export type DonorPrompt = HandoffRequestForDonor & { code: string };

/** `approve`: hand it over. `skip`: not me, leave it to others. `decline`: refuse and report it. */
export type DonorDecision = "approve" | "skip" | "decline" | boolean;

export type DonorOptions = {
    client: VaultClient;
    /** The password this tab holds (e.g. `keeper.get`), or null. */
    getPassword: () => string | null;
    mode?: "policy" | "approve";
    /**
     * Ask the user about a request that needs a person. Show `requesterName`
     * and `code`, and ask the requester to read their code out. `true` means
     * approve, `false` means skip. Without it, such requests are left to
     * other colleagues.
     */
    confirm?: (request: DonorPrompt) => Promise<DonorDecision>;
    /** Poll for requests every N ms as well as on `check()`. 0 (default): only on `check()`. */
    pollMs?: number;
    onAnswered?: (request: HandoffRequestForDonor) => void;
    onDeclined?: (request: HandoffRequestForDonor) => void;
    onError?: (error: unknown) => void;
    /**
     * Check Hive's attestation of each request (SPEC section 8.7) before
     * prompting or answering. Requests without a valid one are skipped and
     * reported to `onError` as an AttestationError. Use with a vault that has
     * Hive attestation on.
     */
    hive?: {
        /** Hive's SSO issuer, e.g. `https://hive.example/api/core/sso`. */
        issuer: string;
        /** Default 3 (Segel). */
        minClearance?: number;
        /** Fetches Hive's JWKS (Hive allows any origin). Default `fetch`. */
        fetchJson?: FetchJson;
        /** Clock for expiry checks (tests). Default `Date.now`. */
        now?: () => number;
    };
};

export type Donor = {
    /** Looks for open requests now (call it when the server nudges). */
    check(): Promise<void>;
    stop(): void;
};

export function createDonor(options: DonorOptions): Donor {
    const {
        client,
        getPassword,
        mode = "policy",
        confirm,
        pollMs = 0,
        onAnswered,
        onDeclined,
        onError,
        hive,
    } = options;
    if (mode === "approve" && !confirm)
        throw new Error('vault-handoff: mode "approve" needs a confirm callback');
    const getKey = hive ? createJwksCache(hive.issuer, hive.fetchJson, hive.now) : null;
    const seen = new Set<string>();

    /** Hive vouches for this requester's key; otherwise the request is left alone. */
    async function attested(request: HandoffRequestForDonor): Promise<boolean> {
        if (!hive || !getKey) return true;
        try {
            if (!request.requesterUsername)
                throw new AttestationError("The request names no Hive username");
            await verifyKeyAttestation(
                request.requesterAttestation,
                {
                    issuer: hive.issuer,
                    audience: client.appId,
                    publicKey: request.publicKey,
                    username: request.requesterUsername,
                    ...(hive.minClearance === undefined ? {} : { minClearance: hive.minClearance }),
                    ...(hive.now ? { now: hive.now } : {}),
                },
                getKey,
            );
            return true;
        } catch (e) {
            onError?.(e);
            return false;
        }
    }
    let running: Promise<void> | null = null;
    let stopped = false;

    async function decide(request: HandoffRequestForDonor): Promise<DonorDecision> {
        if (mode === "policy" && request.approval === "auto") return "approve";
        if (!confirm) return "skip";
        return confirm({ ...request, code: await handoffCode(request.publicKey) });
    }

    async function handle(request: HandoffRequestForDonor): Promise<void> {
        seen.add(request.id);
        if (!(await attested(request))) return;
        const decision = await decide(request);
        if (stopped || Date.now() > request.expiresAt) return;
        try {
            if (decision === "decline") {
                await client.decline(request);
                onDeclined?.(request);
                return;
            }
            if (decision !== "approve" && decision !== true) return;
            const password = getPassword();
            if (!password) return;
            await client.answer(request, password);
            onAnswered?.(request);
        } catch (e) {
            // Another colleague was first, or the request closed meanwhile.
            if (e instanceof VaultError && (e.code === "conflict" || e.code === "gone")) return;
            throw e;
        }
    }

    async function run(): Promise<void> {
        if (stopped || !getPassword()) return;
        let open: Array<HandoffRequestForDonor>;
        try {
            open = await client.openRequests();
        } catch (e) {
            // Not verified (yet), or locked: nothing to give.
            if (
                e instanceof VaultError &&
                ["unverified", "locked", "forbidden", "refresh"].includes(e.code)
            )
                return;
            throw e;
        }
        await Promise.all(open.filter((r) => !seen.has(r.id)).map(handle));
    }

    function check(): Promise<void> {
        running ??= run()
            .catch((e) => onError?.(e))
            .finally(() => {
                running = null;
            });
        return running;
    }

    const timer = pollMs > 0 ? setInterval(() => void check(), pollMs) : null;

    return {
        check,
        stop() {
            stopped = true;
            if (timer) clearInterval(timer);
        },
    };
}
