import assert from "node:assert/strict";
import { test } from "node:test";

import {
    autoVerify,
    createDonor,
    createMemoryKeeper,
    createVaultClient,
    VaultError,
} from "../dist/browser/index.js";
import { seal } from "../dist/seal.js";
import { handoffContext } from "../dist/protocol.js";
import { newKeyPair } from "../dist/seal.js";
import { clock, inProcessFetch, makeVault, PASSWORD, principal } from "./helpers.mjs";

const clientFor = (vault, p, wire) =>
    createVaultClient({
        appId: "test-app",
        fetch: inProcessFetch(vault, () => p, wire),
        allowInsecureContext: true,
    });
const code = (c) => (e) => e instanceof VaultError && e.code === c;

async function setup(t, opts) {
    const ctx = makeVault(t, opts);
    const donorClient = clientFor(ctx.vault, principal(1));
    await donorClient.submitPassword(PASSWORD, { create: true });
    return { ...ctx, donorClient };
}

test("a colleague approves: the requester gets the password and verifies with it", async (t) => {
    const { vault, donorClient, events } = await setup(t);
    const asked = [];
    const donor = createDonor({
        client: donorClient,
        getPassword: () => PASSWORD,
        confirm: async (r) => (asked.push(r.requesterName), true),
    });
    const requester = clientFor(vault, principal(2));

    const got = requester.requestFromColleague({
        pollMs: 5,
        onRequested: () => void donor.check(),
    });
    const { password, donorName } = await got;
    assert.equal(password, PASSWORD);
    assert.equal(donorName, "User 1");
    assert.deepEqual(asked, ["User 2"]);
    await requester.submitPassword(password);
    assert.equal((await requester.status()).verified, true);
    assert.deepEqual(
        events.map((e) => e.action).filter((a) => a.startsWith("handoff")),
        ["handoff.requested", "handoff.answered"],
    );
    donor.stop();
});

test("a denied request is never answered, and the donor doesn't ask twice", async (t) => {
    const c = clock();
    const { vault, donorClient } = await setup(t, { now: c.now });
    let asked = 0;
    const donor = createDonor({
        client: donorClient,
        getPassword: () => PASSWORD,
        confirm: async () => (asked++, false),
    });
    const requester = clientFor(vault, principal(2));
    const pending = requester.requestFromColleague({
        pollMs: 5,
        onRequested: async () => {
            await donor.check();
            await donor.check();
            c.advance(60_001);
        },
    });
    await assert.rejects(pending, code("gone"));
    assert.equal(asked, 1);
});

test("policy auto: the donor answers without asking; the first answer wins", async (t) => {
    const { vault, donorClient } = await setup(t, { handoffPolicy: { default: "auto" } });
    const second = clientFor(vault, principal(3));
    await second.submitPassword(PASSWORD);
    const pub = await newKeyPair();
    const req = await vault.requestHandoff(principal(2), pub.publicKey);
    const [open] = await donorClient.openRequests();
    assert.equal(open.id, req.id);
    await donorClient.answer(open, PASSWORD);
    await assert.rejects(second.answer(open, PASSWORD), code("conflict"));
    assert.deepEqual(await second.openRequests(), []); // answered requests leave the list

    const donor = createDonor({ client: second, getPassword: () => PASSWORD });
    const got = clientFor(vault, principal(4)).requestFromColleague({
        pollMs: 5,
        onRequested: () => void donor.check(),
    });
    assert.equal((await got).password, PASSWORD);
});

test("the relay's rules: donors must be verified sharers, never the requester itself", async (t) => {
    const { vault } = await setup(t);
    const pub = (await newKeyPair()).publicKey;
    await assert.rejects(
        async () => vault.requestHandoff(principal(2, { canShare: false }), pub),
        code("forbidden"),
    );
    await assert.rejects(async () => vault.requestHandoff(principal(1), pub), code("conflict")); // already verified
    await assert.rejects(
        async () => vault.requestHandoff(principal(2), "not-a-key"),
        code("invalid"),
    );
    const r = await vault.requestHandoff(principal(2), pub);
    assert.equal(r.requesterUserId, "user-2");
    assert.throws(() => vault.listHandoffs(principal(3)), code("unverified"));
    const sealed = await seal(pub, handoffContext("test-app", r.id, "user-2"), {
        password: PASSWORD,
    });
    assert.throws(() => vault.answerHandoff(principal(2), r.id, sealed), code("unverified"));
    assert.throws(() => vault.answerHandoff(principal(1), "nope", sealed), code("gone"));
    assert.throws(
        () => vault.answerHandoff(principal(1), r.id, { ...sealed, iv: "AAAA" }),
        code("invalid"),
    );
    assert.deepEqual(vault.pollHandoff(principal(3), r.id), { state: "expired" }); // not yours
    vault.answerHandoff(principal(1), r.id, sealed);
    assert.throws(() => vault.answerHandoff(principal(1), r.id, sealed), code("conflict"));
    assert.equal(vault.pollHandoff(principal(2), r.id).state, "answered");
    assert.deepEqual(vault.pollHandoff(principal(2), r.id), { state: "expired" }); // delivered once
});

test("a locked vault has nobody to hand over; locking drops open requests", async (t) => {
    const { vault } = await setup(t);
    const pub = (await newKeyPair()).publicKey;
    const r = await vault.requestHandoff(principal(2), pub);
    vault.lock();
    await assert.rejects(async () => vault.requestHandoff(principal(2), pub), code("locked"));
    assert.deepEqual(vault.pollHandoff(principal(2), r.id), { state: "expired" });
});

test("a request disappears once its login verifies by typing", async (t) => {
    const { vault, donorClient } = await setup(t);
    await vault.requestHandoff(principal(2), (await newKeyPair()).publicKey);
    assert.equal((await donorClient.openRequests()).length, 1);
    await clientFor(vault, principal(2)).submitPassword(PASSWORD);
    assert.equal((await donorClient.openRequests()).length, 0);
});

test("nudge fires on every request", async (t) => {
    let nudges = 0;
    const { vault } = await setup(t, { nudge: () => nudges++ });
    await vault.requestHandoff(principal(2), (await newKeyPair()).publicKey);
    assert.equal(nudges, 1);
});

test("memory keeper: tabs of the same user share it, other users don't, forget clears all", async (t) => {
    const a1 = createMemoryKeeper({ appId: "test-app", userId: "u1" });
    const a2 = createMemoryKeeper({ appId: "test-app", userId: "u1" });
    const b = createMemoryKeeper({ appId: "test-app", userId: "u2" });
    const otherApp = createMemoryKeeper({ appId: "other", userId: "u1" });
    t.after(() => [a1, a2, b, otherApp].forEach((k) => k.close()));

    assert.equal(await a2.ask(50), null);
    a1.set(PASSWORD);
    assert.equal(await a2.ask(200), PASSWORD);
    assert.equal(await b.ask(50), null);
    assert.equal(await otherApp.ask(50), null);
    a1.forget();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(a2.get(), null);
});

test("autoVerify re-unlocks after a restart with the kept password, forgets a stale one", async (t) => {
    const { vault } = await setup(t);
    const keeper = createMemoryKeeper({ appId: "test-app", userId: "user-1" });
    t.after(() => keeper.close());
    const client = clientFor(vault, principal(1));
    assert.equal(await autoVerify(client, keeper), "verified");

    vault.lock(); // a server restart
    assert.equal(await autoVerify(client, keeper), "needs_password");
    keeper.set(PASSWORD);
    assert.equal(await autoVerify(client, keeper), "verified");
    assert.equal((await client.status()).vault, "ok");

    vault.lock();
    keeper.set("an outdated password");
    assert.equal(await autoVerify(client, keeper), "needs_password");
    assert.equal(keeper.get(), null);
    assert.equal(
        await autoVerify(clientFor(vault, principal(5, { sid: null })), keeper),
        "needs_refresh",
    );
});
