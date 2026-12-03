/*
 * ECIES over P-256 (SPEC section 4), on WebCrypto only, so the same code runs
 * in browsers, Node (>= 20) and edge runtimes. Private keys are generated
 * non-extractable: they exist only in this process's memory and vanish with
 * it, which is what keeps a recorded message undecryptable later.
 */
import {
    fromB64u,
    IV_LENGTH,
    MAX_PADDED_BYTES,
    P256_RAW_LENGTH,
    pad,
    TAG_LENGTH,
    toB64u,
    unpad,
    VaultError,
    type Sealed,
} from "./protocol.js";

const ECDH = { name: "ECDH", namedCurve: "P-256" } as const;
const INFO_PREFIX = new TextEncoder().encode("vault-handoff/v1/seal\0");
const utf8 = new TextEncoder();

export type EphemeralKeyPair = { privateKey: CryptoKey; publicKey: string };

let insecureAllowed = false;

/** Lets a browser use the crypto outside a secure context (development only). */
export function allowInsecureContext(allow: boolean): void {
    insecureAllowed = allow;
}

function subtle(): SubtleCrypto {
    const g = globalThis as typeof globalThis & { isSecureContext?: boolean };
    if (g.isSecureContext === false && !insecureAllowed)
        throw new Error(
            "vault-handoff needs a secure context (HTTPS). In development, call allowInsecureContext(true).",
        );
    const s = g.crypto?.subtle;
    if (!s)
        throw new Error("WebCrypto is unavailable. Browsers only expose it on HTTPS or localhost.");
    return s;
}

function bytes(value: unknown, what: string): Uint8Array<ArrayBuffer> {
    if (typeof value !== "string") throw new VaultError("invalid", `Missing ${what}`);
    return fromB64u(value);
}

/** Decodes and shape-checks a raw P-256 point (the curve check is importKey's). */
export function publicKeyBytes(value: unknown): Uint8Array<ArrayBuffer> {
    const raw = bytes(value, "public key");
    if (raw.length !== P256_RAW_LENGTH || raw[0] !== 0x04)
        throw new VaultError("invalid", "Malformed public key");
    return raw;
}

async function importPublic(raw: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
    try {
        return await subtle().importKey("raw", raw, ECDH, true, []);
    } catch {
        throw new VaultError("invalid", "Public key is not on P-256");
    }
}

/** Validates a sealed envelope's shape without opening it (relays use this). */
/**
 * The hand-off verification code (SPEC section 8.5): six digits from the
 * requester's public key. The requester's screen and the donor's approval
 * prompt both show it; comparing them (aloud, on chat) proves the server
 * relayed the requester's own key and not one of its own.
 */
export async function handoffCode(publicKey: string): Promise<string> {
    const raw = publicKeyBytes(publicKey);
    const label = new TextEncoder().encode("vault-handoff/v1 code\0");
    const input = new Uint8Array(label.length + raw.length);
    input.set(label);
    input.set(raw, label.length);
    const digest = new DataView(await subtle().digest("SHA-256", input));
    const n = String(digest.getUint32(0) % 1_000_000).padStart(6, "0");
    return `${n.slice(0, 3)} ${n.slice(3)}`;
}

export function checkSealedShape(value: unknown): Sealed {
    if (!value || typeof value !== "object")
        throw new VaultError("invalid", "Missing sealed payload");
    const v = value as Record<string, unknown>;
    publicKeyBytes(v.epk);
    if (bytes(v.iv, "iv").length !== IV_LENGTH) throw new VaultError("invalid", "Malformed iv");
    const ct = bytes(v.ct, "ciphertext");
    if (ct.length < TAG_LENGTH + 1 || ct.length > MAX_PADDED_BYTES + TAG_LENGTH)
        throw new VaultError("invalid", "Malformed ciphertext");
    return { epk: v.epk as string, iv: v.iv as string, ct: v.ct as string };
}

/** A fresh P-256 key pair whose private key can't be exported. */
export async function newKeyPair(): Promise<EphemeralKeyPair> {
    const pair = await subtle().generateKey(ECDH, false, ["deriveBits"]);
    return {
        privateKey: pair.privateKey,
        publicKey: toB64u(await subtle().exportKey("raw", pair.publicKey)),
    };
}

async function aesKey(
    privateKey: CryptoKey,
    peer: Uint8Array<ArrayBuffer>,
    epk: Uint8Array<ArrayBuffer>,
    recipient: Uint8Array<ArrayBuffer>,
    ctx: string,
    usage: KeyUsage,
): Promise<CryptoKey> {
    const z = await subtle().deriveBits(
        { name: "ECDH", public: await importPublic(peer) },
        privateKey,
        256,
    );
    const ikm = await subtle().importKey("raw", z, "HKDF", false, ["deriveKey"]);
    const salt = new Uint8Array(new ArrayBuffer(epk.length + recipient.length));
    salt.set(epk);
    salt.set(recipient, epk.length);
    const ctxBytes = utf8.encode(ctx);
    const info = new Uint8Array(new ArrayBuffer(INFO_PREFIX.length + ctxBytes.length));
    info.set(INFO_PREFIX);
    info.set(ctxBytes, INFO_PREFIX.length);
    return subtle().deriveKey(
        { name: "HKDF", hash: "SHA-256", salt, info },
        ikm,
        { name: "AES-GCM", length: 256 },
        false,
        [usage],
    );
}

async function sealWith(
    ephemeral: { privateKey: CryptoKey; publicKey: Uint8Array<ArrayBuffer> },
    iv: Uint8Array<ArrayBuffer>,
    recipientPublicKey: string,
    ctx: string,
    payload: object,
): Promise<Sealed> {
    const recipient = publicKeyBytes(recipientPublicKey);
    const key = await aesKey(
        ephemeral.privateKey,
        recipient,
        ephemeral.publicKey,
        recipient,
        ctx,
        "encrypt",
    );
    const plain = pad(payload);
    try {
        const ct = await subtle().encrypt(
            { name: "AES-GCM", iv, additionalData: utf8.encode(ctx) },
            key,
            plain,
        );
        return { epk: toB64u(ephemeral.publicKey), iv: toB64u(iv), ct: toB64u(ct) };
    } finally {
        plain.fill(0);
    }
}

/** Encrypts `payload` to `recipientPublicKey`, bound to `ctx`. */
export async function seal(
    recipientPublicKey: string,
    ctx: string,
    payload: object,
): Promise<Sealed> {
    const mine = await newKeyPair();
    const iv = globalThis.crypto.getRandomValues(new Uint8Array(new ArrayBuffer(IV_LENGTH)));
    return sealWith(
        { privateKey: mine.privateKey, publicKey: fromB64u(mine.publicKey) },
        iv,
        recipientPublicKey,
        ctx,
        payload,
    );
}

/**
 * Deterministic seal from a fixed ephemeral key (a P-256 JWK with `d`) and IV.
 * For test vectors only: reusing an ephemeral key destroys forward secrecy.
 */
export async function sealForTestVector(
    ephemeralJwk: JsonWebKey,
    iv: Uint8Array<ArrayBuffer>,
    recipientPublicKey: string,
    ctx: string,
    payload: object,
): Promise<Sealed> {
    const privateKey = await subtle().importKey("jwk", ephemeralJwk, ECDH, false, ["deriveBits"]);
    const { d: _d, ...pub } = ephemeralJwk;
    const publicKey = new Uint8Array(
        await subtle().exportKey(
            "raw",
            await subtle().importKey("jwk", { ...pub, key_ops: [] }, ECDH, true, []),
        ),
    );
    return sealWith({ privateKey, publicKey }, iv, recipientPublicKey, ctx, payload);
}

/** Imports a fixed private key (JWK with `d`) for test vectors. */
export async function importPrivateKeyForTestVector(jwk: JsonWebKey): Promise<CryptoKey> {
    return subtle().importKey("jwk", jwk, ECDH, false, ["deriveBits"]);
}

/**
 * Opens a sealed payload with the recipient's private key. Throws
 * VaultError("invalid") when it wasn't sealed to this key and context.
 */
export async function open(
    privateKey: CryptoKey,
    recipientPublicKey: string,
    ctx: string,
    sealed: unknown,
): Promise<Record<string, unknown>> {
    const s = checkSealedShape(sealed);
    const epk = publicKeyBytes(s.epk);
    const key = await aesKey(
        privateKey,
        epk,
        epk,
        publicKeyBytes(recipientPublicKey),
        ctx,
        "decrypt",
    );
    let plain: Uint8Array;
    try {
        plain = new Uint8Array(
            await subtle().decrypt(
                { name: "AES-GCM", iv: fromB64u(s.iv), additionalData: utf8.encode(ctx) },
                key,
                fromB64u(s.ct),
            ),
        );
    } catch {
        throw new VaultError("invalid", "The sealed payload wasn't made for this key and context");
    }
    try {
        return unpad(plain);
    } finally {
        plain.fill(0);
    }
}
