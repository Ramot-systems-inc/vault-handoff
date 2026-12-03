/*
 * Wire contract of vault-handoff v1 (SPEC.md): types, constants, error codes,
 * base64url, the context string and padding. Runs anywhere (browser, Node,
 * edge): no imports.
 */

export const PROTOCOL = "vault-handoff/v1";

/** How long a challenge stays usable (SPEC section 5). */
export const CHALLENGE_TTL_MS = 60_000;
/** How long a hand-off request stays open (SPEC section 8.2). */
export const HANDOFF_TTL_MS = 60_000;
export const MAX_PASSWORD_LENGTH = 1024;
export const MAX_PADDED_BYTES = 8192;
export const PAD_BLOCK = 256;
export const P256_RAW_LENGTH = 65;
export const IV_LENGTH = 12;
export const TAG_LENGTH = 16;

export type Purpose = "submit" | "create" | "change";
export const PURPOSES: ReadonlyArray<Purpose> = ["submit", "create", "change"];

export type VaultState = "not_initialized" | "locked" | "ok";

export type VaultStatus = {
    vault: VaultState;
    /** This session gave (or got) the password in the current epoch. */
    verified: boolean;
    /** May receive the password from a colleague, and give it. */
    canShare: boolean;
    /** Other sessions verified right now: who could hand the password over. */
    colleaguesVerified: number;
    /** The principal has no session id: refresh the login and ask again. */
    needsRefresh: boolean;
    /**
     * How a colleague's browser treats this login's hand-off requests under the
     * shared policy (SPEC section 8.3): deny means don't offer the hand-off.
     */
    handoffApproval: HandoffApproval;
};

/** Hand-off policy tiers (SPEC section 8.3). */
export type HandoffApproval = "auto" | "manual" | "deny";

/** What the app tells the library about the caller. */
export type Principal = {
    /** A per-login id (not per user). Null for logins that predate one. */
    sid: string | null;
    userId: string;
    /** For audit lines and the donor's approval prompt. */
    name: string;
    /** May take part in hand-offs (both directions). */
    canShare: boolean;
    /** The Hive username: what the shared hand-off policy matches (SPEC section 8.3). */
    username?: string;
    /** The client's network address, for security alerts only. */
    ip?: string;
    /**
     * The user's Hive API token, for Hive key attestations (SPEC section 8.7).
     * Sent only to Hive, never logged.
     */
    hiveToken?: string;
};

export type Challenge = { id: string; publicKey: string; expiresAt: number };

/** ECIES output (SPEC section 4). */
export type Sealed = { epk: string; iv: string; ct: string };
/** A message sealed to a challenge. */
export type SealedToServer = Sealed & { challenge: string };

export type SubmitResult = { unlocked: boolean; created: boolean };

/** `POST /handoff`: the request, and the user id the server bound it to. */
export type HandoffCreated = { id: string; expiresAt: number; requesterUserId: string };

export type HandoffRequestForDonor = {
    id: string;
    requesterUserId: string;
    requesterName: string;
    requesterUsername?: string;
    publicKey: string;
    expiresAt: number;
    /** auto: the policy lets a donor browser answer unattended. manual: ask a person. */
    approval: "auto" | "manual";
    /** Hive's attestation of publicKey (SPEC section 8.7), when the vault requires one. */
    requesterAttestation?: string;
};

export type HandoffAnswer = Sealed & { donorName: string; donorUserId: string };

export type HandoffState =
    | { state: "pending"; expiresAt: number }
    | { state: "answered"; answer: HandoffAnswer }
    | { state: "declined" }
    | { state: "expired" };

export type ErrorCode =
    | "invalid"
    | "unauthenticated"
    | "refresh"
    | "forbidden"
    | "unverified"
    | "not_found"
    | "conflict"
    | "not_initialized"
    | "pending_change"
    | "gone"
    | "locked"
    | "rate_limited"
    | "unavailable";

export const HTTP_STATUS: Readonly<Record<ErrorCode, number>> = {
    invalid: 400,
    unauthenticated: 401,
    refresh: 401,
    forbidden: 403,
    unverified: 403,
    not_found: 404,
    conflict: 409,
    not_initialized: 409,
    pending_change: 409,
    gone: 410,
    locked: 423,
    rate_limited: 429,
    unavailable: 503,
};

export type ErrorBody = {
    error: { code: ErrorCode; message: string; retryAfterMs?: number };
};

export class VaultError extends Error {
    readonly code: ErrorCode;
    readonly retryAfterMs?: number;

    constructor(code: ErrorCode, message: string, retryAfterMs?: number) {
        super(message);
        this.name = "VaultError";
        this.code = code;
        if (retryAfterMs !== undefined) this.retryAfterMs = retryAfterMs;
    }

    get status(): number {
        return HTTP_STATUS[this.code];
    }

    toBody(): ErrorBody {
        const error: ErrorBody["error"] = {
            code: this.code,
            message: this.message,
        };
        if (this.retryAfterMs !== undefined) error.retryAfterMs = this.retryAfterMs;
        return { error };
    }
}

// --- base64url -----------------------------------------------------------------

const B64U = /^[A-Za-z0-9_-]*$/;

export function toB64u(bytes: ArrayBuffer | Uint8Array): string {
    const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let bin = "";
    for (const b of view) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Throws on anything but the base64url alphabet (no padding). */
export function fromB64u(value: string): Uint8Array<ArrayBuffer> {
    if (typeof value !== "string" || !B64U.test(value) || value.length % 4 === 1)
        throw new VaultError("invalid", "Malformed base64url value");
    const bin = atob(
        value.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((value.length + 3) % 4),
    );
    const out = new Uint8Array(new ArrayBuffer(bin.length));
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}

/** The base64url X and Y of a raw uncompressed P-256 point (a JWK's `x` and `y`). */
export function publicKeyB64uParts(publicKey: string): { x: string; y: string } {
    const raw = fromB64u(publicKey);
    if (raw.length !== P256_RAW_LENGTH || raw[0] !== 0x04)
        throw new VaultError("invalid", "Malformed public key");
    return { x: toB64u(raw.subarray(1, 33)), y: toB64u(raw.subarray(33)) };
}

const utf8 = new TextEncoder();

// --- context & padding -----------------------------------------------------------

/** SPEC section 4.1: `vault-handoff/v1` then `.b64u(field)` per field. */
export function context(...fields: Array<string>): string {
    return [PROTOCOL, ...fields.map((f) => toB64u(utf8.encode(f)))].join(".");
}

export const serverContext = (appId: string, purpose: Purpose, challengeId: string): string =>
    context(appId, purpose, challengeId);

export const handoffContext = (appId: string, requestId: string, requesterUserId: string): string =>
    context(appId, "handoff", requestId, requesterUserId);

/** SPEC section 4.4: JSON, space-padded to a multiple of 256 bytes. */
export function pad(payload: object): Uint8Array<ArrayBuffer> {
    const json = utf8.encode(JSON.stringify(payload));
    const length = Math.max(PAD_BLOCK, Math.ceil(json.length / PAD_BLOCK) * PAD_BLOCK);
    if (length > MAX_PADDED_BYTES) throw new VaultError("invalid", "Payload too large");
    const out = new Uint8Array(new ArrayBuffer(length)).fill(0x20);
    out.set(json);
    return out;
}

export function unpad(bytes: Uint8Array): Record<string, unknown> {
    let parsed: unknown;
    try {
        parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    } catch {
        throw new VaultError("invalid", "Malformed sealed payload");
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed))
        throw new VaultError("invalid", "Malformed sealed payload");
    return parsed as Record<string, unknown>;
}

/** A required string field of an opened payload. */
export function passwordField(payload: Record<string, unknown>, key: string): string {
    const v = payload[key];
    if (typeof v !== "string" || !v || v.length > MAX_PASSWORD_LENGTH)
        throw new VaultError("invalid", `Missing or invalid "${key}"`);
    return v;
}
