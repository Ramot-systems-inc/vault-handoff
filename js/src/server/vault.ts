/*
 * The vault (SPEC sections 5-8): lock state, single-use challenges, unlock,
 * per-session verification, rate limiting, crash-safe password change, the
 * hand-off relay, and locking on SIGTERM/SIGINT.
 *
 * Everything that could decrypt a recorded message lives only in this
 * process's memory: challenge private keys (non-extractable, dropped after one
 * use), derived keys (zeroed once the storage adapter has them), verified
 * sessions and open requests. On disk: the key file (verifier + salt) and
 * whatever the storage adapter writes, encrypted.
 *
 * One process, one vault per data dir: the state lives on globalThis so
 * bundler module duplication (Next route bundles, HMR) can't fork it.
 */
import { randomBytes, randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import path from "node:path";

import {
    CHALLENGE_TTL_MS,
    HANDOFF_TTL_MS,
    passwordField,
    PURPOSES,
    serverContext,
    VaultError,
    type Challenge,
    type HandoffCreated,
    type HandoffRequestForDonor,
    type HandoffState,
    type Principal,
    type Purpose,
    type Sealed,
    type SubmitResult,
    type VaultStatus,
} from "../protocol.js";
import { checkSealedShape, newKeyPair, open, publicKeyBytes } from "../seal.js";
import { type AlertsOption, createAlerter, type SecurityEventKind } from "./alerts.js";
import { type HiveAttestationOption, hiveAttestorFrom } from "./hive.js";
import { approvalFor, type HandoffPolicySource, policyGetter } from "./policy.js";
import {
    checkVerifier,
    DEFAULT_KDF,
    deriveKeys,
    type KdfParams,
    type SubkeyLabels,
    type Subkeys,
    zero,
} from "./kdf.js";
import {
    type KeyFile,
    newKeyFile,
    readKeyFile,
    readPending,
    removeFile,
    saltOf,
    writeJsonAtomic,
} from "./keyfile.js";

/** Thrown by a storage adapter when the key doesn't open the store. */
export class WrongKeyError extends Error {
    constructor(message = "Wrong key for the encrypted store") {
        super(message);
        this.name = "WrongKeyError";
    }
}

/**
 * What the app's encrypted store must offer. The vault zeroes the key
 * buffers it passes as soon as the call returns: copy what you keep, and zero
 * your copy in `close`.
 */
export interface StorageAdapter<H> {
    /** The store exists (e.g. the SQLCipher file is there). */
    exists(): boolean;
    /** Opens the store, or creates it when `create`. Throw WrongKeyError for a wrong key. */
    open(keys: Subkeys, opts: { create: boolean }): H | Promise<H>;
    /** Atomically re-encrypts the store under `next`: the commit point of a password change. */
    rekey(handle: H, next: Subkeys): void | Promise<void>;
    close(handle: H): void | Promise<void>;
    /** Before `rekey`: re-encrypt side files aside (e.g. `<file>.new`), originals untouched. */
    prepareRekey?(handle: H, next: Subkeys): void | Promise<void>;
    /** After the key file names the new password: promote what prepareRekey wrote. */
    commitRekey?(): void | Promise<void>;
    /** The rekey never committed: discard what prepareRekey wrote. */
    rollbackRekey?(): void | Promise<void>;
}

export type AuditAction =
    | "vault.created"
    | "vault.unlocked"
    | "vault.verified"
    | "vault.password_failed"
    | "vault.password_changed"
    | "vault.locked"
    | "handoff.requested"
    | "handoff.answered"
    | "handoff.declined"
    | "security.alert";

export type AuditEvent = {
    action: AuditAction;
    /** The principal's name, or "system". */
    actor: string;
    actorUserId?: string;
    /** The other party of a hand-off. */
    subject?: string;
    at: number;
    /** The store is open (an app can write the event into it). */
    unlocked: boolean;
};

export type VaultOptions<H> = {
    /** Short ASCII name bound into every sealed message (SPEC section 4.1). */
    appId: string;
    dataDir: string;
    /** Key file name inside dataDir. Default `dbkey.json`. */
    keyFile?: string;
    storage: StorageAdapter<H>;
    /** HKDF labels of the subkeys handed to the storage adapter. */
    subkeys: SubkeyLabels;
    /** scrypt cost for new key files. Default N=131072, r=8, p=1. */
    kdf?: KdfParams;
    /** For new passwords (create, change). Default 10. */
    minPasswordLength?: number;
    /** Let a logged-in user choose the password of a store that has no key file. Default false. */
    allowCreate?: boolean;
    rateLimit?: { maxFailures: number; windowMs: number };
    /** Lock (zero keys, close the store) on SIGTERM/SIGINT. Default true. */
    lockOnSignals?: boolean;
    audit?: (event: AuditEvent) => void;
    /** A hand-off request is waiting: tell verified browsers (e.g. over a WebSocket). */
    nudge?: () => void;
    /** After a store was created (by `create`, or on unlock when only the key file existed). */
    onCreated?: (handle: H, actor: string) => void | Promise<void>;
    /**
     * Who a donor's browser may hand the password to unattended (SPEC section
     * 8.3). Default: the file `VAULT_HANDOFF_POLICY` names, else everyone manual.
     */
    handoffPolicy?: HandoffPolicySource;
    /**
     * Where security alerts go (SPEC section 10). Default: from the environment
     * (`alertsFromEnv`). `false` turns them off; events are still logged.
     */
    alerts?: AlertsOption;
    /**
     * Require Hive to attest each requester's key (SPEC section 8.7). Default:
     * on when `VAULT_HANDOFF_HIVE_URL` is set. `false` turns it off.
     */
    hiveAttestation?: HiveAttestationOption;
    /** Hand-off requests one user may make per rate-limit window. Default 10. */
    maxHandoffRequests?: number;
    now?: () => number;
    /** Where the defaults read their settings. Default `process.env`. */
    env?: Record<string, string | undefined>;
};

type OpenChallenge = {
    sid: string;
    purpose: Purpose;
    privateKey: CryptoKey;
    publicKey: string;
    expiresAt: number;
};

type HandoffRequest = {
    id: string;
    sid: string;
    userId: string;
    username?: string;
    name: string;
    ip?: string;
    publicKey: string;
    createdAt: number;
    approval: "auto" | "manual";
    attestation?: string;
    answer: (Sealed & { donorName: string; donorUserId: string }) | null;
    declined: boolean;
};

type State = {
    handle: unknown;
    epoch: string | null;
    verified: Map<string, string>;
    failures: Map<string, Array<number>>;
    handoffRequests: Map<string, Array<number>>;
    challenges: Map<string, OpenChallenge>;
    handoffs: Map<string, HandoffRequest>;
    busy: Promise<unknown>;
    unlockHooks: Array<() => void | Promise<void>>;
};

const MAX_CHALLENGES_PER_SID = 8;
const MAX_CHALLENGES = 1000;
const MAX_HANDOFFS = 50;

const g = globalThis as typeof globalThis & {
    __vaultHandoff?: Map<string, State>;
    __vaultHandoffSignals?: Set<string>;
};

function stateFor(key: string): State {
    g.__vaultHandoff ??= new Map();
    let s = g.__vaultHandoff.get(key);
    if (!s) {
        s = {
            handle: null,
            epoch: null,
            verified: new Map(),
            failures: new Map(),
            handoffRequests: new Map(),
            challenges: new Map(),
            handoffs: new Map(),
            busy: Promise.resolve(),
            unlockHooks: [],
        };
        g.__vaultHandoff.set(key, s);
    }
    return s;
}

const id = () => randomBytes(18).toString("base64url");

export type Vault<H> = ReturnType<typeof createVault<H>>;

export function createVault<H>(options: VaultOptions<H>) {
    const {
        appId,
        storage,
        subkeys,
        audit,
        nudge,
        onCreated,
        allowCreate = false,
        lockOnSignals = true,
        minPasswordLength = 10,
    } = options;
    if (!/^[\x21-\x7e]{1,64}$/.test(appId))
        throw new Error("appId must be 1-64 printable ASCII characters");
    if (!Object.keys(subkeys).length) throw new Error("At least one subkey label is required");
    const kdf = options.kdf ?? DEFAULT_KDF;
    const maxFailures = options.rateLimit?.maxFailures ?? 5;
    const windowMs = options.rateLimit?.windowMs ?? 15 * 60_000;
    const now = options.now ?? Date.now;
    const dataDir = path.resolve(options.dataDir);
    const keyName = options.keyFile ?? "dbkey.json";
    const keyPath = path.join(dataDir, keyName);
    const pendingPath = path.join(dataDir, keyName.replace(/\.json$/, "") + ".pending.json");
    const stateKey = `${appId}\0${dataDir}`;
    const s = stateFor(stateKey);
    const env = options.env ?? process.env;
    const policy = policyGetter(options.handoffPolicy, env);
    const maxHandoffRequests = options.maxHandoffRequests ?? 10;
    const alert = createAlerter(appId, options.alerts, now, env);
    const hive = hiveAttestorFrom(options.hiveAttestation, {
        appId,
        env,
        now,
        refused: (p, detail) => security("attestation_failed", p, detail),
    });

    /** Raises a security alert (and an audit line) about `who`. */
    function security(
        kind: SecurityEventKind,
        who: Principal | null,
        detail: string,
        about?: Pick<Principal, "userId" | "username" | "name" | "ip">,
    ): void {
        const suspect = about ?? who;
        alert(kind, suspect, detail);
        log("security.alert", who, { subject: kind });
    }

    /** Runs `fn`; a VaultError of one of `codes` also raises an alert. */
    async function alerting<T>(
        kind: SecurityEventKind,
        p: Principal | null,
        codes: ReadonlyArray<string>,
        fn: () => T | Promise<T>,
    ): Promise<T> {
        try {
            return await fn();
        } catch (error) {
            if (error instanceof VaultError && codes.includes(error.code))
                security(kind, p, error.message);
            throw error;
        }
    }

    const handle = (): H | null => s.handle as H | null;

    function serialised<T>(fn: () => Promise<T>): Promise<T> {
        const run = s.busy.then(fn, fn);
        s.busy = run.catch(() => undefined);
        return run;
    }

    function log(
        action: AuditAction,
        actor: Principal | null,
        extra: Partial<AuditEvent> = {},
    ): void {
        if (!audit) return;
        try {
            audit({
                action,
                actor: actor?.name ?? "system",
                ...(actor ? { actorUserId: actor.userId } : {}),
                at: now(),
                unlocked: s.handle !== null,
                ...extra,
            });
        } catch (e) {
            console.error("[vault-handoff] audit hook failed:", e instanceof Error ? e.message : e);
        }
    }

    // --- status ---------------------------------------------------------------------

    const initialized = () => existsSync(keyPath);

    function vaultState(): VaultStatus["vault"] {
        if (s.handle !== null) return "ok";
        return initialized() ? "locked" : "not_initialized";
    }

    function isVerified(sid: string | null | undefined): boolean {
        return Boolean(sid && s.epoch && s.verified.get(sid) === s.epoch);
    }

    function colleaguesVerified(exceptSid: string | null): number {
        let n = 0;
        for (const [sid, epoch] of s.verified) if (epoch === s.epoch && sid !== exceptSid) n++;
        return n;
    }

    function status(p: Principal): VaultStatus {
        return {
            vault: vaultState(),
            verified: isVerified(p.sid),
            canShare: p.canShare && p.sid !== null,
            colleaguesVerified: colleaguesVerified(p.sid),
            needsRefresh: p.sid === null,
            handoffApproval: p.canShare ? approvalFor(policy(), p) : "deny",
        };
    }

    /** The open store. Throws VaultError("locked" | "not_initialized"). */
    function requireHandle(): H {
        const h = handle();
        if (h !== null) return h;
        if (!initialized())
            throw new VaultError("not_initialized", "The vault has not been set up yet");
        throw new VaultError("locked", "The vault is locked: log in and enter the DB password");
    }

    function onUnlocked(hook: () => void | Promise<void>): void {
        s.unlockHooks.push(hook);
        if (s.handle !== null) runHook(hook);
    }

    function runHook(hook: () => void | Promise<void>): void {
        Promise.resolve()
            .then(hook)
            .catch((e) =>
                console.error(
                    "[vault-handoff] unlock hook failed:",
                    e instanceof Error ? e.message : e,
                ),
            );
    }

    // --- principals & rate limiting ------------------------------------------------------

    function requireSid(p: Principal | null): asserts p is Principal & { sid: string } {
        if (!p) throw new VaultError("unauthenticated", "Log in first");
        if (!p.sid) throw new VaultError("refresh", "Refresh the login and try again");
    }

    function recentFailures(userId: string, t: number): Array<number> {
        const list = (s.failures.get(userId) ?? []).filter((x) => t - x < windowMs);
        if (list.length) s.failures.set(userId, list);
        else s.failures.delete(userId);
        return list;
    }

    function assertNotRateLimited(p: Principal, t: number): void {
        const list = recentFailures(p.userId, t);
        if (list.length >= maxFailures) {
            security("password_guessing", p, "Another attempt while rate-limited");
            throw new VaultError(
                "rate_limited",
                "Too many wrong passwords. Try again later.",
                windowMs - (t - list[0]),
            );
        }
    }

    function recordFailure(p: Principal, t: number): void {
        const list = recentFailures(p.userId, t);
        list.push(t);
        s.failures.set(p.userId, list);
        log("vault.password_failed", p);
        if (list.length === maxFailures)
            security(
                "password_guessing",
                p,
                `${maxFailures} wrong DB passwords within ${Math.round(windowMs / 60_000)} minutes`,
            );
        if (s.handle === null) console.warn(`[vault-handoff] wrong DB password (user=${p.userId})`);
    }

    // --- challenges (SPEC section 5) ------------------------------------------------------

    function sweepChallenges(t: number): void {
        for (const [cid, c] of s.challenges) if (c.expiresAt <= t) s.challenges.delete(cid);
    }

    async function issueChallenge(p: Principal | null, purpose: unknown): Promise<Challenge> {
        requireSid(p);
        if (!PURPOSES.includes(purpose as Purpose)) {
            security("tampered_message", p, "Challenge requested for an unknown purpose");
            throw new VaultError("invalid", "Unknown purpose");
        }
        const t = now();
        sweepChallenges(t);
        const mine = [...s.challenges].filter(([, c]) => c.sid === p.sid);
        for (const [cid] of mine.slice(0, Math.max(0, mine.length - MAX_CHALLENGES_PER_SID + 1)))
            s.challenges.delete(cid);
        if (s.challenges.size >= MAX_CHALLENGES)
            throw new VaultError("conflict", "Too many open challenges. Try again in a minute.");
        const pair = await newKeyPair();
        const cid = id();
        const expiresAt = t + CHALLENGE_TTL_MS;
        s.challenges.set(cid, { sid: p.sid, purpose: purpose as Purpose, ...pair, expiresAt });
        return { id: cid, publicKey: pair.publicKey, expiresAt };
    }

    /**
     * Consumes the challenge (whatever happens next), opens the message and
     * reads its password fields. Anything but a clean, current challenge of
     * this session and purpose raises an alert; so does a message that fails
     * to open (only a forged or altered one does).
     */
    async function openSealed(
        p: Principal & { sid: string },
        purpose: Purpose,
        sealed: unknown,
        fields: ReadonlyArray<string>,
    ): Promise<Record<string, string>> {
        const cid = (sealed as { challenge?: unknown } | null)?.challenge;
        if (typeof cid !== "string") {
            security("tampered_message", p, `A ${purpose} request without a sealed message`);
            throw new VaultError("invalid", "Missing challenge");
        }
        const c = s.challenges.get(cid);
        s.challenges.delete(cid);
        const gone = () =>
            new VaultError("gone", "The challenge is unknown or expired. Try again.");
        if (!c) {
            security(
                "challenge_misuse",
                p,
                `A ${purpose} message for a challenge this server never issued (a replay, or a restart mid-login)`,
            );
            throw gone();
        }
        if (c.sid !== p.sid || c.purpose !== purpose) {
            security(
                "challenge_misuse",
                p,
                c.sid !== p.sid
                    ? `A ${purpose} message sealed to another login's challenge`
                    : `A ${purpose} message sealed to a ${c.purpose} challenge`,
            );
            throw gone();
        }
        if (c.expiresAt <= now()) throw gone();
        return alerting("tampered_message", p, ["invalid"], async () => {
            const payload = await open(
                c.privateKey,
                c.publicKey,
                serverContext(appId, purpose, cid),
                sealed,
            );
            return Object.fromEntries(fields.map((f) => [f, passwordField(payload, f)]));
        });
    }

    // --- unlock -------------------------------------------------------------------------

    function setUnlocked(h: H): string {
        s.handle = h;
        s.epoch = randomUUID();
        s.verified.clear();
        return s.epoch;
    }

    function runUnlockHooks(): void {
        for (const hook of s.unlockHooks) runHook(hook);
    }

    const keysFor = (password: string, file: KeyFile) =>
        deriveKeys(password, saltOf(file), file.kdf, subkeys);

    async function openStore(keys: Subkeys, create: boolean): Promise<H> {
        try {
            return await storage.open(keys, { create });
        } finally {
            zero(keys);
        }
    }

    /** SPEC section 6.4. Null for a wrong password. */
    async function openWithPassword(
        password: string,
    ): Promise<{ handle: H; created: boolean } | null> {
        const current = readKeyFile(keyPath);
        if (!current) throw new VaultError("not_initialized", "The vault has not been set up yet");
        const pending = readPending(pendingPath, current);
        const pendingDiffers = pending !== null && pending.next.verifier !== current.verifier;

        if (await checkVerifier(current.verifier, password)) {
            const keys = await keysFor(password, current);
            if (!storage.exists()) return { handle: await openStore(keys, true), created: true };
            let h: H;
            try {
                h = await openStore(keys, false);
            } catch (error) {
                if (error instanceof WrongKeyError && pendingDiffers)
                    throw new VaultError(
                        "pending_change",
                        "The last password change was interrupted after it took effect: enter the new password",
                    );
                throw error;
            }
            if (pending) {
                if (pendingDiffers) await storage.rollbackRekey?.();
                else await storage.commitRekey?.();
                removeFile(pendingPath);
            }
            return { handle: h, created: false };
        }

        if (pending && pendingDiffers && (await checkVerifier(pending.next.verifier, password))) {
            let h: H;
            try {
                h = await openStore(await keysFor(password, pending.next), false);
            } catch (error) {
                if (error instanceof WrongKeyError) return null; // the rekey never committed
                throw error;
            }
            writeJsonAtomic(keyPath, pending.next);
            await storage.commitRekey?.();
            removeFile(pendingPath);
            return { handle: h, created: false };
        }
        return null;
    }

    async function createStore(
        p: Principal & { sid: string },
        password: string,
    ): Promise<SubmitResult> {
        if (!allowCreate)
            throw new VaultError("forbidden", "Creating the vault from the app is disabled");
        if (initialized())
            throw new VaultError("conflict", "The vault already has a password: enter it");
        if (storage.exists())
            throw new VaultError(
                "conflict",
                `The data directory already holds a store without its key file (${keyName}). Restore the key file, or move the old store aside.`,
            );
        if (password.length < minPasswordLength)
            throw new VaultError(
                "invalid",
                `The password must be at least ${minPasswordLength} characters`,
            );
        const file = await newKeyFile(password, kdf);
        const h = await openStore(await keysFor(password, file), true);
        writeJsonAtomic(keyPath, file);
        s.verified.set(p.sid, setUnlocked(h));
        log("vault.created", p);
        console.info(`[vault-handoff] ${appId}: created and unlocked by user=${p.userId}`);
        if (onCreated) await onCreated(h, p.name);
        runUnlockHooks();
        return { unlocked: true, created: true };
    }

    /**
     * The DB-password step of a login: `submit` unlocks a locked vault or
     * verifies the password of an open one; `create` chooses the password of
     * a new store. Either way the session ends up verified for this epoch.
     */
    async function submit(
        p: Principal | null,
        purpose: unknown,
        sealed: unknown,
    ): Promise<SubmitResult> {
        requireSid(p);
        if (purpose !== "submit" && purpose !== "create") {
            security("tampered_message", p, "A password submitted for an unknown purpose");
            throw new VaultError("invalid", 'purpose must be "submit" or "create"');
        }
        return serialised(async () => {
            const t = now();
            assertNotRateLimited(p, t);
            const { password } = await openSealed(p, purpose, sealed, ["password"]);
            if (purpose === "create") return createStore(p, password);

            if (s.handle !== null) {
                const file = readKeyFile(keyPath);
                if (!file || !(await checkVerifier(file.verifier, password))) {
                    recordFailure(p, t);
                    throw new VaultError("forbidden", "Wrong DB password");
                }
                s.verified.set(p.sid, s.epoch!);
                log("vault.verified", p);
                return { unlocked: false, created: false };
            }

            const outcome = await openWithPassword(password);
            if (!outcome) {
                recordFailure(p, t);
                throw new VaultError("forbidden", "Wrong DB password");
            }
            s.verified.set(p.sid, setUnlocked(outcome.handle));
            log(outcome.created ? "vault.created" : "vault.unlocked", p);
            console.info(
                `[vault-handoff] ${appId}: unlocked by user=${p.userId}${outcome.created ? " (new store)" : ""}`,
            );
            if (outcome.created && onCreated) await onCreated(outcome.handle, p.name);
            runUnlockHooks();
            return { unlocked: true, created: outcome.created };
        });
    }

    // --- password change (SPEC section 6.4) ---------------------------------------------------

    /** Changes the password. Every other session must verify again. */
    async function change(p: Principal | null, sealed: unknown): Promise<{ changed: true }> {
        requireSid(p);
        return serialised(async () => {
            const h = requireHandle();
            if (!isVerified(p.sid))
                throw new VaultError("unverified", "Enter the DB password first");
            const t = now();
            assertNotRateLimited(p, t);
            const { current, next } = await openSealed(p, "change", sealed, ["current", "next"]);
            const file = readKeyFile(keyPath);
            if (!file || !(await checkVerifier(file.verifier, current))) {
                recordFailure(p, t);
                throw new VaultError("forbidden", "The current password is wrong");
            }
            if (next.length < minPasswordLength)
                throw new VaultError(
                    "invalid",
                    `The new password must be at least ${minPasswordLength} characters`,
                );
            if (next === current)
                throw new VaultError("invalid", "The new password is the same as the current one");

            const nextFile = await newKeyFile(next, kdf);
            const newKeys = await keysFor(next, nextFile);
            writeJsonAtomic(pendingPath, { old: file, next: nextFile });
            try {
                await storage.prepareRekey?.(h, newKeys);
                await storage.rekey(h, newKeys);
            } catch (error) {
                await storage.rollbackRekey?.();
                removeFile(pendingPath);
                throw error;
            } finally {
                zero(newKeys);
            }
            writeJsonAtomic(keyPath, nextFile);
            await storage.commitRekey?.();
            removeFile(pendingPath);

            s.epoch = randomUUID();
            s.verified.clear();
            s.verified.set(p.sid, s.epoch);
            log("vault.password_changed", p);
            console.info(`[vault-handoff] ${appId}: password changed by user=${p.userId}`);
            return { changed: true as const };
        });
    }

    // --- hand-off relay (SPEC section 8) -------------------------------------------------------

    function sweepHandoffs(t: number): void {
        for (const [rid, r] of s.handoffs)
            if (t - r.createdAt > HANDOFF_TTL_MS || isVerified(r.sid)) s.handoffs.delete(rid);
    }

    /**
     * `alertAs`: the app never offers this call to such a login (e.g. answering
     * without the password), so a refusal is suspicious, not a UI race.
     */
    function requireSharer(
        p: Principal | null,
        role: "requester" | "donor",
        alertAs?: string,
    ): asserts p is Principal & { sid: string } {
        requireSid(p);
        if (!p.canShare) {
            if (alertAs)
                security("unauthorized_action", p, `${alertAs} by a login that can't share`);
            throw new VaultError("forbidden", "This login can't take part in password hand-offs");
        }
        if (role === "donor" && !isVerified(p.sid)) {
            if (alertAs)
                security("unauthorized_action", p, `${alertAs} by a login without the password`);
            throw new VaultError(
                "unverified",
                "Only a login that entered the DB password can hand it over",
            );
        }
    }

    /** A requester asks colleagues' browsers for the password. */
    async function requestHandoff(
        p: Principal | null,
        publicKey: unknown,
    ): Promise<HandoffCreated> {
        requireSharer(p, "requester", "A hand-off request");
        const approval = approvalFor(policy(), p);
        if (approval === "deny") {
            security("handoff_denied", p, "Asked colleagues for the DB password");
            throw new VaultError(
                "forbidden",
                "This login may not receive the password from a colleague: type it",
            );
        }
        if (s.handle === null)
            throw new VaultError(
                "locked",
                "The vault is locked: nobody can hand the password over",
            );
        if (isVerified(p.sid)) throw new VaultError("conflict", "This login is already verified");
        try {
            publicKeyBytes(publicKey);
        } catch (error) {
            security("tampered_message", p, "A hand-off request with an invalid public key");
            throw error;
        }
        const t = now();
        const recent = (s.handoffRequests.get(p.userId) ?? []).filter((x) => t - x < windowMs);
        if (recent.length >= maxHandoffRequests) {
            s.handoffRequests.set(p.userId, recent);
            security(
                "handoff_flood",
                p,
                `More than ${maxHandoffRequests} hand-off requests within ${Math.round(windowMs / 60_000)} minutes`,
            );
            throw new VaultError(
                "rate_limited",
                "Too many requests for the password. Try again later.",
                windowMs - (t - recent[0]),
            );
        }
        recent.push(t);
        s.handoffRequests.set(p.userId, recent);
        const attestation = hive ? await hive.attest(p, publicKey as string) : undefined;
        // Hive took a moment: the vault may have locked, or this login got verified, meanwhile.
        if (s.handle === null)
            throw new VaultError(
                "locked",
                "The vault is locked: nobody can hand the password over",
            );
        if (isVerified(p.sid)) throw new VaultError("conflict", "This login is already verified");
        const created = now();
        sweepHandoffs(created);
        for (const [rid, r] of s.handoffs) if (r.sid === p.sid) s.handoffs.delete(rid);
        if (s.handoffs.size >= MAX_HANDOFFS)
            throw new VaultError("conflict", "Too many open requests. Try again in a minute.");
        const rid = id();
        s.handoffs.set(rid, {
            id: rid,
            sid: p.sid,
            userId: p.userId,
            ...(p.username ? { username: p.username } : {}),
            name: p.name,
            ...(p.ip ? { ip: p.ip } : {}),
            publicKey: publicKey as string,
            createdAt: created,
            approval,
            ...(attestation ? { attestation } : {}),
            answer: null,
            declined: false,
        });
        log("handoff.requested", p);
        try {
            nudge?.();
        } catch (e) {
            console.error("[vault-handoff] nudge failed:", e instanceof Error ? e.message : e);
        }
        return { id: rid, expiresAt: created + HANDOFF_TTL_MS, requesterUserId: p.userId };
    }

    /** The open requests a donor may answer (never its own session's). */
    function listHandoffs(p: Principal | null): Array<HandoffRequestForDonor> {
        requireSharer(p, "donor");
        sweepHandoffs(now());
        // The policy may have changed since the request was made: re-read it.
        const tier = policy();
        return [...s.handoffs.values()]
            .filter((r) => !r.answer && !r.declined && r.sid !== p.sid)
            .flatMap((r) => {
                const current = approvalFor(tier, r);
                if (current === "deny") return [];
                return [
                    {
                        id: r.id,
                        requesterUserId: r.userId,
                        requesterName: r.name,
                        ...(r.username ? { requesterUsername: r.username } : {}),
                        publicKey: r.publicKey,
                        expiresAt: r.createdAt + HANDOFF_TTL_MS,
                        approval: current === "auto" && r.approval === "auto" ? "auto" : "manual",
                        ...(r.attestation ? { requesterAttestation: r.attestation } : {}),
                    } satisfies HandoffRequestForDonor,
                ];
            });
    }

    /** An open request another login may answer or decline, or throws. */
    function openRequestFor(p: Principal & { sid: string }, requestId: string): HandoffRequest {
        sweepHandoffs(now());
        const r = s.handoffs.get(requestId);
        if (!r || r.declined) throw new VaultError("gone", "The request is no longer open");
        if (r.sid === p.sid) {
            security("handoff_probe", p, "A login tried to answer its own hand-off request");
            throw new VaultError("forbidden", "A login can't hand the password to itself");
        }
        if (r.answer)
            throw new VaultError("conflict", "A colleague already handed the password over");
        return r;
    }

    /** A donor's sealed answer. The first one wins. */
    function answerHandoff(p: Principal | null, requestId: string, sealed: unknown): { ok: true } {
        requireSharer(p, "donor", "A hand-off answer");
        const r = openRequestFor(p, requestId);
        if (approvalFor(policy(), r) === "deny") {
            security("handoff_denied", p, "A colleague answered a request the policy denies", r);
            throw new VaultError("forbidden", "This login may not receive the password");
        }
        let shape: Sealed;
        try {
            shape = checkSealedShape(sealed);
        } catch (error) {
            security("tampered_message", p, "A hand-off answer that isn't a sealed message");
            throw error;
        }
        r.answer = { ...shape, donorName: p.name, donorUserId: p.userId };
        log("handoff.answered", p, { subject: r.name });
        return { ok: true };
    }

    /**
     * A donor refuses a request ("I don't know this person"): it closes for
     * every donor, the requester sees `declined`, and staff get an alert about
     * the requester.
     */
    function declineHandoff(p: Principal | null, requestId: string): { declined: true } {
        requireSharer(p, "donor", "A hand-off decline");
        const r = openRequestFor(p, requestId);
        r.declined = true;
        log("handoff.declined", p, { subject: r.name });
        security(
            "handoff_declined",
            p,
            `${p.name} (${p.username ?? `user id ${p.userId}`}) declined the request`,
            r,
        );
        return { declined: true };
    }

    /** The requester polls its request. An answer is delivered once. */
    function pollHandoff(p: Principal | null, requestId: string): HandoffState {
        requireSharer(p, "requester");
        const t = now();
        sweepHandoffs(t);
        const r = s.handoffs.get(requestId);
        if (r && r.sid !== p.sid) {
            security(
                "handoff_probe",
                p,
                `A login polled another login's hand-off request (${r.name})`,
            );
            return { state: "expired" };
        }
        if (!r) return { state: "expired" };
        if (r.declined) {
            s.handoffs.delete(requestId);
            return { state: "declined" };
        }
        if (!r.answer) return { state: "pending", expiresAt: r.createdAt + HANDOFF_TTL_MS };
        s.handoffs.delete(requestId);
        return { state: "answered", answer: r.answer };
    }

    // --- lock -------------------------------------------------------------------------

    /** Closes the store and forgets every key, session, challenge and request: what a restart does. */
    function lock(actor: Principal | null = null): void {
        const h = s.handle as H | null;
        if (h !== null) log("vault.locked", actor);
        s.handle = null;
        s.epoch = null;
        s.verified.clear();
        s.challenges.clear();
        s.handoffs.clear();
        if (h !== null) {
            try {
                const done = storage.close(h);
                if (done instanceof Promise)
                    done.catch((e) =>
                        console.error(
                            "[vault-handoff] close failed:",
                            e instanceof Error ? e.message : e,
                        ),
                    );
            } catch (e) {
                console.error("[vault-handoff] close failed:", e instanceof Error ? e.message : e);
            }
        }
    }

    /** `POST /lock`: a verified session locks the vault (e.g. before a snapshot). */
    function lockBy(p: Principal | null): { locked: true } {
        requireSid(p);
        if (!isVerified(p.sid)) {
            security("unauthorized_action", p, "A lock request by a login without the password");
            throw new VaultError("unverified", "Only a verified login can lock the vault");
        }
        lock(p);
        return { locked: true };
    }

    if (lockOnSignals && typeof process !== "undefined" && typeof process.on === "function") {
        g.__vaultHandoffSignals ??= new Set();
        if (!g.__vaultHandoffSignals.has(stateKey)) {
            g.__vaultHandoffSignals.add(stateKey);
            for (const signal of ["SIGTERM", "SIGINT"] as const) {
                const handler = () => {
                    lock();
                    // We were the only listener: restore the default (exit) behaviour.
                    if (process.listenerCount(signal) === 1) {
                        process.removeListener(signal, handler);
                        process.kill(process.pid, signal);
                    }
                };
                process.on(signal, handler);
            }
            process.on("exit", () => lock());
        }
    }

    return {
        appId,
        status,
        isVerified,
        handle,
        requireHandle,
        onUnlocked,
        issueChallenge,
        submit,
        change,
        requestHandoff,
        listHandoffs,
        answerHandoff,
        declineHandoff,
        pollHandoff,
        lock,
        lockBy,
        /** Raises a security alert from app code (e.g. the HTTP binding). */
        security,
        /** Test support: lock and forget rate-limit counters and hooks. */
        resetForTests(): void {
            lock();
            s.failures.clear();
            s.handoffRequests.clear();
            s.unlockHooks = [];
        },
    };
}
