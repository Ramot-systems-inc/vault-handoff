// Test helpers: a fake encrypted store, an in-process fetch that records the
// wire, and principals.
import { createHash } from "node:crypto";
import {
    existsSync,
    mkdtempSync,
    readFileSync,
    rmSync,
    writeFileSync,
    readdirSync,
    renameSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import { createVault, handleVaultRequest, WrongKeyError } from "../dist/server/index.js";

export const FAST_KDF = { N: 1024, r: 8, p: 1 };
export const PASSWORD = "correct horse battery staple";
export const NEW_PASSWORD = "a brand new passphrase 2027";

export function tempDir(t) {
    const dir = mkdtempSync(path.join(tmpdir(), "vault-handoff-"));
    t?.after(() => rmSync(dir, { recursive: true, force: true }));
    return dir;
}

const digest = (key) => createHash("sha256").update(key).digest("hex");

/**
 * A "store" that only opens with the right db key: store.fake holds the key's
 * hash. Side files (store.side, store.side.new) mimic Dapi's attachments for
 * the prepare/commit/rollback hooks.
 */
export function fakeStorage(dir) {
    const file = path.join(dir, "store.fake");
    const side = path.join(dir, "store.side");
    const calls = [];
    return {
        calls,
        file,
        exists: () => existsSync(file),
        open(keys, { create }) {
            calls.push(create ? "create" : "open");
            if (create) {
                writeFileSync(file, digest(keys.db));
                writeFileSync(side, digest(keys.files ?? keys.db));
                return { dir };
            }
            if (readFileSync(file, "utf8") !== digest(keys.db)) throw new WrongKeyError();
            return { dir };
        },
        rekey(_handle, next) {
            calls.push("rekey");
            writeFileSync(file, digest(next.db));
        },
        close() {
            calls.push("close");
        },
        prepareRekey(_handle, next) {
            calls.push("prepare");
            writeFileSync(side + ".new", digest(next.files ?? next.db));
        },
        commitRekey() {
            calls.push("commit");
            if (existsSync(side + ".new")) renameSync(side + ".new", side);
        },
        rollbackRekey() {
            calls.push("rollback");
            rmSync(side + ".new", { force: true });
        },
        /** Simulates a rekey that committed (for crash tests). */
        forceKey(key) {
            writeFileSync(file, digest(key));
        },
    };
}

export function principal(n, extra = {}) {
    return {
        sid: `sid-${n}`,
        userId: `user-${n}`,
        username: `staff${n}`,
        name: `User ${n}`,
        canShare: true,
        ...extra,
    };
}

export function clock(start = 1_800_000_000_000) {
    const c = { t: start, now: () => c.t, advance: (ms) => (c.t += ms) };
    return c;
}

export function makeVault(t, opts = {}) {
    const dir = opts.dataDir ?? tempDir(t);
    const storage = opts.storage ?? fakeStorage(dir);
    const events = [];
    const alerts = [];
    const vault = createVault({
        appId: "test-app",
        dataDir: dir,
        storage,
        subkeys: { db: "test-db", files: "test-files" },
        kdf: FAST_KDF,
        allowCreate: true,
        lockOnSignals: false,
        audit: (e) => events.push(e),
        alerts: (e) => alerts.push(e),
        env: {},
        ...opts,
    });
    t?.after(() => vault.resetForTests());
    return { vault, dir, storage, events, alerts };
}

/**
 * A fetch that routes /api/vault/* into the vault for `who()`'s principal and
 * records every request and response body (what a network sniffer sees once
 * TLS is stripped).
 */
export function inProcessFetch(vault, who, wire = []) {
    return async (url, init = {}) => {
        const method = init.method ?? "GET";
        const rel = String(url).replace(/^.*\/api\/vault\/?/, "");
        const body = init.body === undefined ? undefined : JSON.parse(init.body);
        const result = await handleVaultRequest(vault, {
            method,
            path: rel.split("/").filter(Boolean).map(decodeURIComponent),
            body,
            principal: who(),
        });
        wire.push({
            method,
            path: rel,
            principal: who(),
            request: init.body ?? null,
            response: JSON.stringify(result.body),
        });
        return new Response(JSON.stringify(result.body), {
            status: result.status,
            headers: { "Content-Type": "application/json" },
        });
    };
}

export function listFiles(dir) {
    return readdirSync(dir, { recursive: true, withFileTypes: true })
        .filter((d) => d.isFile())
        .map((d) => path.join(d.parentPath ?? d.path, d.name));
}
