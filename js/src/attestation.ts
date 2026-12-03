/*
 * Hive key attestations (SPEC section 8.7): Hive vouches, in a short-lived
 * RS256 JWT checkable against its published JWKS, that a signed-in user holds
 * an ephemeral P-256 public key. The vault checks one before relaying a
 * hand-off request, and a donor's browser may check it again before handing
 * the password over. WebCrypto and fetch only: runs in browsers, Node and
 * edge runtimes.
 */
import { fromB64u, publicKeyB64uParts, VaultError } from "./protocol.js";

export const ATTESTATION_TYPE = "hive-key-attestation+jwt";
/** Hive's staff clearances start at Segel (3). */
export const DEFAULT_MIN_CLEARANCE = 3;
/** Clock skew allowed on `exp` and `iat`. */
export const ATTESTATION_LEEWAY_MS = 30_000;
const JWKS_MAX_AGE_MS = 10 * 60_000;
const JWKS_MIN_REFETCH_MS = 60_000;
const RS256 = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" } as const;

export type HiveAttestationClaims = {
    iss: string;
    aud: string | Array<string>;
    sub: string;
    preferred_username: string;
    name?: string;
    clearance: number;
    iat: number;
    exp: number;
    jti?: string;
    cnf: { jwk: { kty: string; crv: string; x: string; y: string } };
};

export type AttestationExpectations = {
    /** Hive's SSO issuer, e.g. `https://hive.example/api/core/sso`. */
    issuer: string;
    /** Who the attestation must be for: the app id. */
    audience: string;
    /** The requester's ephemeral public key (raw P-256, base64url). */
    publicKey: string;
    /** The Hive username it must name (case-insensitive). */
    username: string;
    minClearance?: number;
    now?: () => number;
};

/** Why an attestation was refused: a message for logs and alerts. */
export class AttestationError extends Error {
    constructor(message: string) {
        super(message);
        this.name = "AttestationError";
    }
}

type Jwk = JsonWebKey & { kid?: string };
export type FetchJson = (url: string) => Promise<unknown>;

const defaultFetchJson: FetchJson = async (url) => {
    const response = await fetch(url, { headers: { Accept: "application/json" } });
    if (!response.ok) throw new Error(`HTTP ${response.status} from ${url}`);
    return response.json();
};

/** `<issuer>/.well-known/jwks.json`, as django-oauth-toolkit serves it. */
export const jwksUrl = (issuer: string): string =>
    `${issuer.replace(/\/+$/, "")}/.well-known/jwks.json`;

/**
 * Hive's signing keys, cached for 10 minutes. A key id it doesn't know
 * refetches the set, at most once a minute (Hive rotated its key).
 */
export function createJwksCache(
    issuer: string,
    fetchJson: FetchJson = defaultFetchJson,
    now: () => number = Date.now,
): (kid: string) => Promise<CryptoKey> {
    let keys = new Map<string, CryptoKey>();
    let fetchedAt = -Infinity;
    let inflight: Promise<void> | null = null;

    async function refresh(): Promise<void> {
        const body = await fetchJson(jwksUrl(issuer));
        const list = (body as { keys?: unknown })?.keys;
        if (!Array.isArray(list)) throw new Error("Hive's JWKS has no keys");
        const next = new Map<string, CryptoKey>();
        for (const jwk of list as Array<Jwk>) {
            if (jwk?.kty !== "RSA" || typeof jwk.kid !== "string") continue;
            if (jwk.use !== undefined && jwk.use !== "sig") continue;
            const { kty, n, e } = jwk;
            next.set(
                jwk.kid,
                await crypto.subtle.importKey("jwk", { kty, n, e }, RS256, false, ["verify"]),
            );
        }
        keys = next;
        fetchedAt = now();
    }

    return async (kid) => {
        const age = now() - fetchedAt;
        if (age > JWKS_MAX_AGE_MS || (!keys.has(kid) && age > JWKS_MIN_REFETCH_MS)) {
            inflight ??= refresh().finally(() => {
                inflight = null;
            });
            await inflight;
        }
        const key = keys.get(kid);
        if (!key) throw new AttestationError(`Hive has no signing key "${kid}"`);
        return key;
    };
}

function part(segment: string, what: string): Record<string, unknown> {
    try {
        const value: unknown = JSON.parse(new TextDecoder().decode(fromB64u(segment)));
        if (value && typeof value === "object" && !Array.isArray(value))
            return value as Record<string, unknown>;
    } catch {
        // fall through
    }
    throw new AttestationError(`Malformed attestation ${what}`);
}

/**
 * Checks a Hive key attestation (SPEC section 8.7) and returns its claims, or
 * throws AttestationError saying why not.
 */
export async function verifyKeyAttestation(
    token: unknown,
    expected: AttestationExpectations,
    getKey: (kid: string) => Promise<CryptoKey>,
): Promise<HiveAttestationClaims> {
    if (typeof token !== "string" || token.length > 8192)
        throw new AttestationError("Missing attestation");
    const segments = token.split(".");
    if (segments.length !== 3) throw new AttestationError("Malformed attestation");
    const [h, c, s] = segments as [string, string, string];
    const header = part(h, "header");
    if (header.alg !== "RS256") throw new AttestationError("Attestation is not RS256");
    if (header.typ !== ATTESTATION_TYPE) throw new AttestationError("Not a Hive key attestation");
    if (typeof header.kid !== "string") throw new AttestationError("Attestation has no key id");

    let signature: Uint8Array<ArrayBuffer>;
    try {
        signature = fromB64u(s);
    } catch {
        throw new AttestationError("Malformed attestation signature");
    }
    const key = await getKey(header.kid);
    const signed = new TextEncoder().encode(`${h}.${c}`);
    if (!(await crypto.subtle.verify(RS256, key, signature, signed)))
        throw new AttestationError("Attestation signature is invalid");

    const claims = part(c, "claims") as Partial<HiveAttestationClaims>;
    const now = (expected.now ?? Date.now)();
    if (claims.iss !== expected.issuer.replace(/\/+$/, ""))
        throw new AttestationError(`Attestation issued by ${String(claims.iss)}`);
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!audiences.includes(expected.audience))
        throw new AttestationError("Attestation is for another app");
    if (typeof claims.exp !== "number" || claims.exp * 1000 + ATTESTATION_LEEWAY_MS < now)
        throw new AttestationError("Attestation expired");
    if (typeof claims.iat !== "number" || claims.iat * 1000 - ATTESTATION_LEEWAY_MS > now)
        throw new AttestationError("Attestation issued in the future");
    if (
        typeof claims.preferred_username !== "string" ||
        claims.preferred_username.toLowerCase() !== expected.username.toLowerCase()
    )
        throw new AttestationError(
            `Attestation names ${String(claims.preferred_username)}, not ${expected.username}`,
        );
    const minClearance = expected.minClearance ?? DEFAULT_MIN_CLEARANCE;
    if (typeof claims.clearance !== "number" || claims.clearance < minClearance)
        throw new AttestationError(
            `Clearance ${String(claims.clearance)} is below ${minClearance}`,
        );
    const jwk = claims.cnf?.jwk;
    let mine: { x: string; y: string };
    try {
        mine = publicKeyB64uParts(expected.publicKey);
    } catch (error) {
        if (error instanceof VaultError) throw new AttestationError("Malformed public key");
        throw error;
    }
    if (jwk?.kty !== "EC" || jwk.crv !== "P-256" || jwk.x !== mine.x || jwk.y !== mine.y)
        throw new AttestationError("Attestation is for another key");
    return claims as HiveAttestationClaims;
}
