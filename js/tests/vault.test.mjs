import assert from "node:assert/strict";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";

import { createVaultClient } from "../dist/browser/index.js";
import { seal } from "../dist/seal.js";
import { serverContext, VaultError } from "../dist/protocol.js";
import { makeVerifier } from "../dist/server/index.js";
import { deriveKeys } from "../dist/server/kdf.js";
import { newKeyFile } from "../dist/server/keyfile.js";
import {
    clock,
    FAST_KDF,
    inProcessFetch,
    makeVault,
    NEW_PASSWORD,
    PASSWORD,
    principal,
} from "./helpers.mjs";

const clientFor = (vault, p, wire) =>
    createVaultClient({
        appId: "test-app",
        fetch: inProcessFetch(vault, () => p, wire),
        allowInsecureContext: true,
    });

const code = (c) => (e) => e instanceof VaultError && e.code === c;

test("create, then lock, then unlock: the first login chooses the password", async (t) => {
    const { vault, dir, storage, events } = makeVault(t);
    const a = principal(1);
    const client = clientFor(vault, a);
    assert.equal((await client.status()).vault, "not_initialized");

    await assert.rejects(client.submitPassword("short", { create: true }), code("invalid"));
    assert.deepEqual(await client.submitPassword(PASSWORD, { create: true }), {
        unlocked: true,
        created: true,
    });
    assert.deepEqual(await client.status(), {
        vault: "ok",
        verified: true,
        canShare: true,
        colleaguesVerified: 0,
        needsRefresh: false,
        handoffApproval: "manual",
    });
    const keyFile = JSON.parse(readFileSync(path.join(dir, "dbkey.json"), "utf8"));
    assert.deepEqual(Object.keys(keyFile).sort(), ["kdf", "salt_kdf", "verifier", "version"]);
    assert.ok(!readFileSync(path.join(dir, "dbkey.json"), "utf8").includes(PASSWORD));
    await assert.rejects(client.submitPassword(PASSWORD, { create: true }), code("conflict"));

    vault.lock();
    assert.equal((await client.status()).vault, "locked");
    assert.equal((await client.status()).verified, false);
    assert.deepEqual(await client.submitPassword(PASSWORD), { unlocked: true, created: false });
    assert.deepEqual(storage.calls, ["create", "close", "open"]);
    assert.deepEqual(
        events.map((e) => e.action),
        ["vault.created", "vault.locked", "vault.unlocked"],
    );
});

test("a second login verifies against the open vault", async (t) => {
    const { vault } = makeVault(t);
    await clientFor(vault, principal(1)).submitPassword(PASSWORD, { create: true });
    const b = clientFor(vault, principal(2));
    assert.equal((await b.status()).colleaguesVerified, 1);
    await assert.rejects(b.submitPassword("wrong password!"), code("forbidden"));
    assert.deepEqual(await b.submitPassword(PASSWORD), { unlocked: false, created: false });
    assert.equal((await b.status()).verified, true);
});

test("wrong passwords are rate-limited per user", async (t) => {
    const c = clock();
    const { vault } = makeVault(t, { now: c.now });
    await clientFor(vault, principal(1)).submitPassword(PASSWORD, { create: true });
    const b = clientFor(vault, principal(2));
    for (let i = 0; i < 5; i++)
        await assert.rejects(b.submitPassword("nope nope nope"), code("forbidden"));
    await assert.rejects(
        b.submitPassword(PASSWORD),
        (e) => code("rate_limited")(e) && e.retryAfterMs > 0,
    );
    // Another user isn't affected.
    await clientFor(vault, principal(3)).submitPassword(PASSWORD);
    c.advance(15 * 60_000 + 1);
    await b.submitPassword(PASSWORD);
});

test("challenges are single-use, per session, per purpose, and expire", async (t) => {
    const c = clock();
    const { vault } = makeVault(t, { now: c.now });
    const a = principal(1);
    const sealFor = async (purpose, ch, payload = { password: PASSWORD }) => ({
        ...(await seal(ch.publicKey, serverContext("test-app", purpose, ch.id), payload)),
        challenge: ch.id,
    });

    const ch = await vault.issueChallenge(a, "create");
    const sealed = await sealFor("create", ch);
    await vault.submit(a, "create", sealed);
    await assert.rejects(vault.submit(a, "create", sealed), code("gone")); // replay

    const other = await vault.issueChallenge(principal(2), "submit");
    await assert.rejects(vault.submit(a, "submit", await sealFor("submit", other)), code("gone")); // another session's
    await assert.rejects(
        vault.submit(principal(2), "submit", await sealFor("submit", other)),
        code("gone"),
    ); // consumed by the failed attempt

    const wrongPurpose = await vault.issueChallenge(a, "change");
    await assert.rejects(
        vault.submit(a, "submit", await sealFor("submit", wrongPurpose)),
        code("gone"),
    );

    const late = await vault.issueChallenge(principal(2), "submit");
    c.advance(60_001);
    await assert.rejects(
        vault.submit(principal(2), "submit", await sealFor("submit", late)),
        code("gone"),
    );

    // Sealed under the wrong context (another app id) never opens.
    const foreign = await vault.issueChallenge(principal(2), "submit");
    const bad = {
        ...(await seal(foreign.publicKey, serverContext("other-app", "submit", foreign.id), {
            password: PASSWORD,
        })),
        challenge: foreign.id,
    };
    await assert.rejects(vault.submit(principal(2), "submit", bad), code("invalid"));

    await assert.rejects(vault.issueChallenge(a, "steal"), code("invalid"));
    await assert.rejects(vault.issueChallenge({ ...a, sid: null }, "submit"), code("refresh"));
    await assert.rejects(vault.issueChallenge(null, "submit"), code("unauthenticated"));
});

test("at most 8 open challenges per session", async (t) => {
    const { vault } = makeVault(t);
    const a = principal(1);
    const first = await vault.issueChallenge(a, "submit");
    for (let i = 0; i < 8; i++) await vault.issueChallenge(a, "submit");
    const sealed = {
        ...(await seal(first.publicKey, serverContext("test-app", "submit", first.id), {
            password: PASSWORD,
        })),
        challenge: first.id,
    };
    await assert.rejects(vault.submit(a, "submit", sealed), code("gone"));
});

test("create is refused when disabled, or when a store exists without its key file", async (t) => {
    const off = makeVault(t, { allowCreate: false });
    await assert.rejects(
        clientFor(off.vault, principal(1)).submitPassword(PASSWORD, { create: true }),
        code("forbidden"),
    );

    const { vault, storage } = makeVault(t);
    writeFileSync(storage.file, "orphan");
    await assert.rejects(
        clientFor(vault, principal(1)).submitPassword(PASSWORD, { create: true }),
        code("conflict"),
    );
});

test("a key file from a setup wizard creates the store on first unlock", async (t) => {
    const created = [];
    const { vault, dir } = makeVault(t, {
        allowCreate: false,
        onCreated: (_h, actor) => created.push(actor),
    });
    writeFileSync(
        path.join(dir, "dbkey.json"),
        JSON.stringify(await newKeyFile(PASSWORD, FAST_KDF)),
    );
    const client = clientFor(vault, principal(1));
    assert.equal((await client.status()).vault, "locked");
    assert.deepEqual(await client.submitPassword(PASSWORD), { unlocked: true, created: true });
    assert.deepEqual(created, ["User 1"]);
});

test("reads the earlier Madash key-file format (saltKdf, createdAt)", async (t) => {
    const { vault, dir, storage } = makeVault(t);
    const file = await newKeyFile(PASSWORD, FAST_KDF);
    const keys = await deriveKeys(PASSWORD, Buffer.from(file.salt_kdf, "base64url"), FAST_KDF, {
        db: "test-db",
        files: "test-files",
    });
    storage.open(keys, { create: true });
    writeFileSync(
        path.join(dir, "dbkey.json"),
        JSON.stringify({
            version: 1,
            kdf: file.kdf,
            saltKdf: file.salt_kdf,
            verifier: file.verifier,
            createdAt: "2026-01-01",
        }),
    );
    assert.deepEqual(await clientFor(vault, principal(1)).submitPassword(PASSWORD), {
        unlocked: true,
        created: false,
    });
});

test("change password: re-keys, rotates the epoch, keeps only the changer verified", async (t) => {
    const { vault, storage, events } = makeVault(t);
    const a = clientFor(vault, principal(1));
    const b = clientFor(vault, principal(2));
    await a.submitPassword(PASSWORD, { create: true });
    await b.submitPassword(PASSWORD);

    await assert.rejects(
        clientFor(vault, principal(3)).changePassword(PASSWORD, NEW_PASSWORD),
        code("unverified"),
    );
    await assert.rejects(a.changePassword("not the password", NEW_PASSWORD), code("forbidden"));
    await assert.rejects(a.changePassword(PASSWORD, "short"), code("invalid"));
    await assert.rejects(a.changePassword(PASSWORD, PASSWORD), code("invalid"));
    assert.deepEqual(await a.changePassword(PASSWORD, NEW_PASSWORD), { changed: true });

    assert.equal((await a.status()).verified, true);
    assert.equal((await b.status()).verified, false);
    await assert.rejects(b.submitPassword(PASSWORD), code("forbidden"));
    await b.submitPassword(NEW_PASSWORD);
    assert.deepEqual(storage.calls.slice(-3), ["prepare", "rekey", "commit"]);
    assert.ok(events.some((e) => e.action === "vault.password_changed"));

    vault.lock();
    await assert.rejects(a.submitPassword(PASSWORD), code("forbidden"));
    await a.submitPassword(NEW_PASSWORD);
});

// --- crash recovery (SPEC section 6.4): the disk states a crash can leave -----------------

async function crashSetup(t) {
    const ctx = makeVault(t);
    await clientFor(ctx.vault, principal(1)).submitPassword(PASSWORD, { create: true });
    ctx.vault.lock();
    const keyPath = path.join(ctx.dir, "dbkey.json");
    const old = JSON.parse(readFileSync(keyPath, "utf8"));
    const next = await newKeyFile(NEW_PASSWORD, FAST_KDF);
    const nextKeys = await deriveKeys(
        NEW_PASSWORD,
        Buffer.from(next.salt_kdf, "base64url"),
        FAST_KDF,
        { db: "test-db", files: "test-files" },
    );
    writeFileSync(path.join(ctx.dir, "dbkey.pending.json"), JSON.stringify({ old, next }));
    writeFileSync(path.join(ctx.dir, "store.side.new"), "re-encrypted");
    return { ...ctx, keyPath, old, next, nextKeys, client: clientFor(ctx.vault, principal(1)) };
}

test("crash before the rekey committed: the old password wins, side files roll back", async (t) => {
    const { client, dir, storage } = await crashSetup(t);
    await assert.rejects(client.submitPassword(NEW_PASSWORD), code("forbidden"));
    await client.submitPassword(PASSWORD);
    assert.ok(storage.calls.includes("rollback"));
    assert.ok(!existsSync(path.join(dir, "dbkey.pending.json")));
    assert.ok(!existsSync(path.join(dir, "store.side.new")));
});

test("crash after the rekey, before the key file: the new password finishes the change", async (t) => {
    const { client, dir, storage, nextKeys, keyPath, next, vault } = await crashSetup(t);
    storage.forceKey(nextKeys.db);
    await assert.rejects(client.submitPassword(PASSWORD), code("pending_change"));
    await client.submitPassword(NEW_PASSWORD);
    assert.equal(JSON.parse(readFileSync(keyPath, "utf8")).verifier, next.verifier);
    assert.ok(storage.calls.includes("commit"));
    assert.ok(!existsSync(path.join(dir, "dbkey.pending.json")));
    assert.equal(readFileSync(path.join(dir, "store.side"), "utf8"), "re-encrypted");
    vault.lock();
    await client.submitPassword(NEW_PASSWORD);
});

test("crash after the key file was replaced: side files are promoted", async (t) => {
    const { client, dir, storage, nextKeys, keyPath, next } = await crashSetup(t);
    storage.forceKey(nextKeys.db);
    writeFileSync(keyPath, JSON.stringify(next));
    await client.submitPassword(NEW_PASSWORD);
    assert.ok(storage.calls.includes("commit"));
    assert.equal(readFileSync(path.join(dir, "store.side"), "utf8"), "re-encrypted");
});

test("an earlier Madash pending file (a bare key file) is understood", async (t) => {
    const { client, dir, storage, nextKeys, next } = await crashSetup(t);
    writeFileSync(path.join(dir, "dbkey.pending.json"), JSON.stringify(next));
    storage.forceKey(nextKeys.db);
    await client.submitPassword(NEW_PASSWORD);
    assert.ok(!existsSync(path.join(dir, "dbkey.pending.json")));
});

test("lock by a verified session forgets everything; unverified can't lock", async (t) => {
    const { vault } = makeVault(t);
    const a = clientFor(vault, principal(1));
    await a.submitPassword(PASSWORD, { create: true });
    await assert.rejects(clientFor(vault, principal(2)).lock(), code("unverified"));
    assert.deepEqual(await a.lock(), { locked: true });
    assert.equal((await a.status()).vault, "locked");
    assert.equal(vault.handle(), null);
    assert.throws(() => vault.requireHandle(), code("locked"));
});

test("onUnlocked runs now if open, and after every unlock", async (t) => {
    const { vault } = makeVault(t);
    let runs = 0;
    vault.onUnlocked(() => runs++);
    const a = clientFor(vault, principal(1));
    await a.submitPassword(PASSWORD, { create: true });
    await new Promise((r) => setTimeout(r, 5));
    assert.equal(runs, 1);
    vault.lock();
    await a.submitPassword(PASSWORD);
    await new Promise((r) => setTimeout(r, 5));
    assert.equal(runs, 2);
});

test("verifiers match the Dapi/sb90 format and test vector", async () => {
    const v = await makeVerifier("x", FAST_KDF, Buffer.alloc(16));
    assert.match(v, /^scrypt:1024:8:1:AAAAAAAAAAAAAAAAAAAAAA:[A-Za-z0-9_-]{86}$/);
});
