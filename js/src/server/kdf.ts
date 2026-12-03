/*
 * Password -> keys (SPEC section 6.1) and the verifier (6.2).
 *
 *   password -NFC- scrypt(salt_kdf) -> master (memory only) -HKDF(label)-> one subkey per label
 *   password -NFC- scrypt(salt_v)   -> verifier: the only password-derived value on disk
 */
import { hkdfSync, randomBytes, scrypt, timingSafeEqual } from "node:crypto";

export type KdfParams = { N: number; r: number; p: number };

export const DEFAULT_KDF: KdfParams = { N: 131072, r: 8, p: 1 };

/** Labels of the subkeys to derive, e.g. `{ db: "dapi-db", files: "dapi-files" }`. */
export type SubkeyLabels = Readonly<Record<string, string>>;
export type Subkeys = Record<string, Buffer>;

const maxmem = (params: KdfParams) => 256 * params.N * params.r;

export function validKdf(params: unknown): params is KdfParams {
    if (!params || typeof params !== "object") return false;
    const { N, r, p } = params as Record<string, unknown>;
    return [N, r, p].every((v) => Number.isInteger(v) && (v as number) > 0);
}

export function scryptAsync(
    password: string,
    salt: Buffer,
    keylen: number,
    params: KdfParams,
): Promise<Buffer> {
    return new Promise((resolve, reject) => {
        scrypt(
            password.normalize("NFC"),
            salt,
            keylen,
            { N: params.N, r: params.r, p: params.p, maxmem: maxmem(params) },
            (err, key) => (err ? reject(err) : resolve(key)),
        );
    });
}

type ParsedVerifier = KdfParams & { salt: Buffer; hash: Buffer };

function parseVerifier(verifier: string): ParsedVerifier {
    const parts = verifier.split(":");
    if (parts.length !== 6 || parts[0] !== "scrypt") throw new Error("Malformed verifier");
    const [, n, r, p, salt, hash] = parts;
    const parsed = {
        N: Number(n),
        r: Number(r),
        p: Number(p),
        salt: Buffer.from(salt, "base64url"),
        hash: Buffer.from(hash, "base64url"),
    };
    if (!validKdf(parsed) || parsed.hash.length < 32) throw new Error("Malformed verifier");
    return parsed;
}

export async function makeVerifier(
    password: string,
    params: KdfParams = DEFAULT_KDF,
    salt: Buffer = randomBytes(16),
): Promise<string> {
    const hash = await scryptAsync(password, salt, 64, params);
    return `scrypt:${params.N}:${params.r}:${params.p}:${salt.toString("base64url")}:${hash.toString("base64url")}`;
}

/** Constant-time check of a password against a verifier. */
export async function checkVerifier(verifier: string, password: string): Promise<boolean> {
    let parsed: ParsedVerifier;
    try {
        parsed = parseVerifier(verifier);
    } catch {
        return false;
    }
    const candidate = await scryptAsync(password, parsed.salt, parsed.hash.length, parsed);
    try {
        return timingSafeEqual(candidate, parsed.hash);
    } finally {
        candidate.fill(0);
    }
}

export function deriveSubkeys(master: Buffer, labels: SubkeyLabels): Subkeys {
    const out: Subkeys = {};
    for (const [name, label] of Object.entries(labels)) {
        out[name] = Buffer.from(
            hkdfSync("sha256", master, Buffer.alloc(0), Buffer.from(label, "utf8"), 32),
        );
    }
    return out;
}

export async function deriveKeys(
    password: string,
    saltKdf: Buffer,
    params: KdfParams,
    labels: SubkeyLabels,
): Promise<Subkeys> {
    const master = await scryptAsync(password, saltKdf, 32, params);
    try {
        return deriveSubkeys(master, labels);
    } finally {
        master.fill(0);
    }
}

export function zero(keys: Subkeys | null | undefined): void {
    if (!keys) return;
    for (const k of Object.values(keys)) k.fill(0);
}
