/*
 * The key file (SPEC section 6.3) and the pending-change file (6.4). They
 * hold no key material: the verifier, the KDF salt and its parameters.
 */
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";

import { DEFAULT_KDF, type KdfParams, makeVerifier, validKdf } from "./kdf.js";

export type KeyFile = {
    version: 1;
    verifier: string;
    salt_kdf: string;
    kdf: KdfParams;
};

export type PendingChange = { old: KeyFile; next: KeyFile };

export function parseKeyFile(data: unknown, name = "key file"): KeyFile {
    const d = (data ?? {}) as Record<string, unknown>;
    const salt = d.salt_kdf ?? d.saltKdf; // saltKdf: an earlier Madash format
    if (
        d.version !== 1 ||
        typeof d.verifier !== "string" ||
        typeof salt !== "string" ||
        !validKdf(d.kdf)
    )
        throw new Error(`${name} is malformed`);
    const { N, r, p } = d.kdf;
    return { version: 1, verifier: d.verifier, salt_kdf: salt, kdf: { N, r, p } };
}

export function readKeyFile(file: string): KeyFile | null {
    if (!existsSync(file)) return null;
    return parseKeyFile(JSON.parse(readFileSync(file, "utf8")), path.basename(file));
}

/** Atomic (temp file + rename), mode 0600. */
export function writeJsonAtomic(file: string, content: unknown): void {
    mkdirSync(path.dirname(file), { recursive: true });
    const tmp = `${file}.tmp-${process.pid}`;
    writeFileSync(tmp, JSON.stringify(content, null, 2) + "\n", { mode: 0o600 });
    renameSync(tmp, file);
}

export function removeFile(file: string): void {
    rmSync(file, { force: true });
}

export function readPending(file: string, current: KeyFile | null): PendingChange | null {
    if (!existsSync(file)) return null;
    const raw = JSON.parse(readFileSync(file, "utf8")) as Record<string, unknown>;
    if (raw && typeof raw === "object" && "next" in raw) {
        return {
            old: parseKeyFile(raw.old, path.basename(file)),
            next: parseKeyFile(raw.next, path.basename(file)),
        };
    }
    // An earlier Madash format: the pending file is the bare next key file.
    const next = parseKeyFile(raw, path.basename(file));
    return current ? { old: current, next } : null;
}

export async function newKeyFile(password: string, kdf: KdfParams = DEFAULT_KDF): Promise<KeyFile> {
    return {
        version: 1,
        verifier: await makeVerifier(password, kdf),
        salt_kdf: randomBytes(16).toString("base64url"),
        kdf: { ...kdf },
    };
}

export const saltOf = (file: KeyFile): Buffer => Buffer.from(file.salt_kdf, "base64url");
