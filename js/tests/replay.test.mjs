// Acceptance test for the threat model (SPEC section 2): an attacker records
// every request and response of a whole generation (as if TLS were stripped),
// later boots a disk snapshot of the vault server, and replays it all. With
// nobody who knows the password online, the vault must stay locked, and
// nothing recorded or on disk may contain the password.
import assert from "node:assert/strict";
import { cpSync, readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";

import { createDonor, createVaultClient } from "../dist/browser/index.js";
import { handleVaultRequest } from "../dist/server/index.js";
import {
    inProcessFetch,
    listFiles,
    makeVault,
    NEW_PASSWORD,
    PASSWORD,
    principal,
    tempDir,
} from "./helpers.mjs";

/** Every encoding a careless implementation might leak a password in. */
function encodings(password) {
    const bytes = Buffer.from(password, "utf8");
    return [
        password,
        JSON.stringify(password).slice(1, -1),
        bytes.toString("base64"),
        bytes.toString("base64url"),
        bytes.toString("hex"),
        encodeURIComponent(password),
        password.slice(4, 16), // fragments too
    ];
}

function assertNoLeak(haystack, where) {
    for (const pw of [PASSWORD, NEW_PASSWORD])
        for (const form of encodings(pw))
            assert.ok(!haystack.includes(form), `${where} contains the password (${form})`);
}

test("a recorded generation plus a disk snapshot can't unlock the vault", async (t) => {
    const wire = [];
    const { vault, dir } = makeVault(t, { handoffPolicy: { default: "auto" } });
    const clientFor = (p) =>
        createVaultClient({
            appId: "test-app",
            fetch: inProcessFetch(vault, () => p, wire),
            allowInsecureContext: true,
        });
    const [u1, u2, u3] = [principal(1), principal(2), principal(3)];
    const [c1, c2, c3] = [clientFor(u1), clientFor(u2), clientFor(u3)];

    // --- a generation's life, all recorded -------------------------------------------------
    await c1.submitPassword(PASSWORD, { create: true }); // the first login chooses it
    await c2.submitPassword(PASSWORD); // a colleague types it
    const donor = createDonor({ client: c1, getPassword: () => PASSWORD });
    const handed = await c3.requestFromColleague({
        pollMs: 5,
        onRequested: () => void donor.check(),
    });
    await c3.submitPassword(handed.password); // the hand-off, then its submit
    vault.lock(); // a restart…
    await c2.submitPassword(PASSWORD); // …re-unlocked
    await c3.submitPassword(PASSWORD);
    const midLife = tempDir(t);
    cpSync(dir, midLife, { recursive: true }); // a snapshot taken mid-life
    await c1.submitPassword(PASSWORD);
    await c1.changePassword(PASSWORD, NEW_PASSWORD); // a password change
    await c2.submitPassword(NEW_PASSWORD);
    const donor2 = createDonor({ client: c2, getPassword: () => NEW_PASSWORD });
    const handed2 = await clientFor(principal(4)).requestFromColleague({
        pollMs: 5,
        onRequested: () => void donor2.check(),
    });
    await clientFor(principal(4)).submitPassword(handed2.password);
    donor.stop();
    donor2.stop();
    const endOfLife = tempDir(t);
    cpSync(dir, endOfLife, { recursive: true });
    vault.lock(); // the generation is torn down: everybody gone

    assert.ok(wire.length > 20, "the scenario exercised the wire");
    assert.ok(wire.some((w) => w.path === "change"));
    assert.ok(wire.some((w) => w.path.startsWith("handoff/") && w.method === "PUT"));

    // --- nothing recorded carries the password ------------------------------------------------
    for (const w of wire) {
        assertNoLeak(w.request ?? "", `request ${w.method} ${w.path}`);
        assertNoLeak(w.response, `response ${w.method} ${w.path}`);
    }

    for (const snapshot of [midLife, endOfLife]) {
        // --- nothing on disk carries it either, and no key material is kept --------------------
        const files = listFiles(snapshot)
            .map((f) => path.relative(snapshot, f))
            .sort();
        assert.deepEqual(files, ["dbkey.json", "store.fake", "store.side"]);
        for (const f of files) assertNoLeak(readFileSync(path.join(snapshot, f), "latin1"), f);

        // --- boot the snapshot and replay everything --------------------------------------------
        const { vault: booted, alerts } = makeVault(t, { dataDir: snapshot });
        assert.equal(booted.status(u1).vault, "locked");
        for (const w of wire) {
            const result = await handleVaultRequest(booted, {
                method: w.method,
                path: w.path.split("/").filter(Boolean).map(decodeURIComponent),
                body: w.request === null ? undefined : JSON.parse(w.request),
                principal: w.principal, // even with every session cookie forged
            });
            const body = JSON.stringify(result.body);
            assert.ok(
                !/"unlocked":true|"answered"|"changed":true/.test(body),
                `replay of ${w.method} ${w.path} succeeded: ${body}`,
            );
            // A replayed password message names a challenge the booted process never issued
            // (`change` is refused even earlier: the snapshot boots locked).
            if (w.path === "submit")
                assert.equal(JSON.parse(body).error?.code, "gone", `replayed submit: ${body}`);
            if (w.path === "change")
                assert.equal(JSON.parse(body).error?.code, "locked", `replayed change: ${body}`);
        }
        for (const p of [u1, u2, u3, principal(4)]) {
            const s = booted.status(p);
            assert.equal(s.vault, "locked", "the booted snapshot stayed locked");
            assert.equal(s.verified, false);
        }
        assert.equal(booted.handle(), null);
        // …and the replay is loud: staff hear about it.
        assert.ok(alerts.some((a) => a.kind === "challenge_misuse"));
        booted.resetForTests();
    }
});

test("only the password, typed by someone who knows it, opens a booted snapshot", async (t) => {
    const { vault, dir } = makeVault(t);
    await createVaultClient({
        appId: "test-app",
        fetch: inProcessFetch(vault, () => principal(1)),
        allowInsecureContext: true,
    }).submitPassword(PASSWORD, {
        create: true,
    });
    vault.lock();
    const snapshot = tempDir(t);
    cpSync(dir, snapshot, { recursive: true });
    const { vault: booted } = makeVault(t, { dataDir: snapshot });
    const client = createVaultClient({
        appId: "test-app",
        fetch: inProcessFetch(booted, () => principal(9)),
        allowInsecureContext: true,
    });
    // Sanity: the snapshot is a real, openable copy; the previous test's
    // failure to unlock it is the protocol's doing, not a broken fixture.
    assert.deepEqual(await client.submitPassword(PASSWORD), { unlocked: true, created: false });
});
