/*
 * Browser client for the HTTP binding (SPEC section 9). Every password it
 * sends is sealed to a fresh single-use server challenge (SPEC section 5),
 * so a recorded request stays undecryptable even if TLS is later broken.
 */
import {
    fromB64u,
    handoffContext,
    passwordField,
    serverContext,
    VaultError,
    type Challenge,
    type ErrorBody,
    type HandoffCreated,
    type HandoffRequestForDonor,
    type HandoffState,
    type Purpose,
    type SubmitResult,
    type VaultStatus,
} from "../protocol.js";
import { allowInsecureContext, handoffCode, newKeyPair, open, seal } from "../seal.js";

export type VaultClientOptions = {
    appId: string;
    /** Where the routes are mounted. Default `/api/vault`. */
    baseUrl?: string;
    fetch?: typeof fetch;
    /**
     * Allow running outside a secure context. Default: true when
     * `process.env.NODE_ENV` is set and isn't "production" (bundlers inline
     * it), false otherwise.
     */
    allowInsecureContext?: boolean;
};

export type ColleagueOptions = {
    signal?: AbortSignal;
    /** How often to poll the request. Default 1000 ms. */
    pollMs?: number;
    /**
     * Called once the request is open: show "waiting for a colleague…" and the
     * verification `code` the colleague's prompt shows too (SPEC section 8.5).
     */
    onRequested?: (request: { id: string; expiresAt: number; code: string }) => void;
};

function devDefault(): boolean {
    try {
        const env = (globalThis as { process?: { env?: Record<string, string | undefined> } })
            .process?.env;
        return Boolean(env?.NODE_ENV && env.NODE_ENV !== "production");
    } catch {
        return false;
    }
}

const sleep = (ms: number, signal?: AbortSignal) =>
    new Promise<void>((resolve, reject) => {
        if (signal?.aborted) return reject(signal.reason);
        const t = setTimeout(resolve, ms);
        signal?.addEventListener(
            "abort",
            () => {
                clearTimeout(t);
                reject(signal.reason);
            },
            { once: true },
        );
    });

export type VaultClient = ReturnType<typeof createVaultClient>;

export function createVaultClient(options: VaultClientOptions) {
    const { appId } = options;
    const base = (options.baseUrl ?? "/api/vault").replace(/\/+$/, "");
    const doFetch =
        options.fetch ?? ((...args: Parameters<typeof fetch>) => globalThis.fetch(...args));
    allowInsecureContext(options.allowInsecureContext ?? devDefault());

    async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
        const response = await doFetch(`${base}/${path}`, {
            method,
            cache: "no-store",
            credentials: "same-origin",
            headers: body === undefined ? undefined : { "Content-Type": "application/json" },
            body: body === undefined ? undefined : JSON.stringify(body),
        });
        let data: unknown = null;
        try {
            data = await response.json();
        } catch {
            // Fall through to the status check.
        }
        if (!response.ok) {
            const e = (data as ErrorBody | null)?.error;
            if (e?.code) throw new VaultError(e.code, e.message, e.retryAfterMs);
            throw new Error(`vault-handoff: ${method} ${path} failed with HTTP ${response.status}`);
        }
        return data as T;
    }

    async function sealedToServer(purpose: Purpose, payload: object) {
        const c = await call<Challenge>("POST", "challenge", { purpose });
        const sealed = await seal(c.publicKey, serverContext(appId, purpose, c.id), payload);
        return { ...sealed, challenge: c.id };
    }

    const status = () => call<VaultStatus>("GET", "status");

    /** Unlocks or verifies (or, with `create`, chooses the password of a new store). */
    async function submitPassword(
        password: string,
        opts: { create?: boolean } = {},
    ): Promise<SubmitResult> {
        const purpose = opts.create ? "create" : "submit";
        return call<SubmitResult>("POST", "submit", {
            purpose,
            sealed: await sealedToServer(purpose, { password }),
        });
    }

    async function changePassword(current: string, next: string): Promise<{ changed: true }> {
        return call("POST", "change", {
            sealed: await sealedToServer("change", { current, next }),
        });
    }

    const lock = () => call<{ locked: true }>("POST", "lock", {});

    /**
     * Asks colleagues' browsers for the password and waits for one to answer.
     * Resolves with the decrypted password (not yet submitted); throws
     * VaultError("gone") when the request expires unanswered, and
     * VaultError("forbidden") when a colleague declines it.
     */
    async function requestFromColleague(
        opts: ColleagueOptions = {},
    ): Promise<{ password: string; donorName: string }> {
        const mine = await newKeyPair();
        const request = await call<HandoffCreated>("POST", "handoff", {
            publicKey: mine.publicKey,
        });
        opts.onRequested?.({ ...request, code: await handoffCode(mine.publicKey) });
        const ctx = handoffContext(appId, request.id, request.requesterUserId);
        for (;;) {
            await sleep(opts.pollMs ?? 1000, opts.signal);
            const state = await call<HandoffState>(
                "GET",
                `handoff/${encodeURIComponent(request.id)}`,
            );
            if (state.state === "expired")
                throw new VaultError("gone", "Nobody handed the password over in time");
            if (state.state === "declined")
                throw new VaultError("forbidden", "A colleague declined the request");
            if (state.state === "pending") continue;
            const payload = await open(mine.privateKey, mine.publicKey, ctx, state.answer);
            return {
                password: passwordField(payload, "password"),
                donorName: state.answer.donorName,
            };
        }
    }

    const openRequests = () => call<Array<HandoffRequestForDonor>>("GET", "handoff");

    /** Seals the password to a requester and posts it. */
    async function answer(request: HandoffRequestForDonor, password: string): Promise<void> {
        fromB64u(request.publicKey);
        const sealed = await seal(
            request.publicKey,
            handoffContext(appId, request.id, request.requesterUserId),
            { password },
        );
        await call("PUT", `handoff/${encodeURIComponent(request.id)}`, { sealed });
    }

    /** Refuses a request: it closes for everyone and staff get a security alert. */
    async function decline(request: Pick<HandoffRequestForDonor, "id">): Promise<void> {
        await call("POST", `handoff/${encodeURIComponent(request.id)}/decline`, {});
    }

    return {
        appId,
        status,
        submitPassword,
        changePassword,
        lock,
        requestFromColleague,
        openRequests,
        answer,
        decline,
    };
}
