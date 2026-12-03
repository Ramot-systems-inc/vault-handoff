// The shared hand-off policy, the verification code, and security alerts
// (SPEC sections 8.3-8.5 and 10).
import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";

import { createDonor, createVaultClient, handoffCode, VaultError } from "../dist/browser/index.js";
import { createVaultRouteHandlers } from "../dist/next.js";
import { handoffContext, serverContext } from "../dist/protocol.js";
import { newKeyPair, seal } from "../dist/seal.js";
import { createAlerter } from "../dist/server/alerts.js";
import {
    alertsFromEnv,
    approvalFor,
    formatSecurityAlert,
    handleVaultRequest,
    markdownCodeSpan,
    mattermostBotAlerts,
    mattermostWebhookAlerts,
    parseHandoffPolicy,
    peekabooAlerts,
} from "../dist/server/index.js";
import { clock, inProcessFetch, makeVault, PASSWORD, principal, tempDir } from "./helpers.mjs";

const code = (c) => (e) => e instanceof VaultError && e.code === c;
const clientFor = (vault, p) =>
    createVaultClient({
        appId: "test-app",
        fetch: inProcessFetch(vault, () => p),
        allowInsecureContext: true,
    });
const kinds = (alerts) => alerts.map((a) => a.kind);

async function unlocked(t, opts) {
    const ctx = makeVault(t, opts);
    await clientFor(ctx.vault, principal(1)).submitPassword(PASSWORD, { create: true });
    ctx.alerts.length = 0;
    return ctx;
}

// --- policy -------------------------------------------------------------------------

test("policy: most restrictive match wins; usernames are case-insensitive; id: entries", () => {
    const policy = parseHandoffPolicy({
        default: "manual",
        auto: ["Dana", "id:7", "both"],
        manual: ["both"],
        deny: ["id:42", "Mallory"],
    });
    const who = (userId, username) => approvalFor(policy, { userId, username });
    assert.equal(who("1", "dana"), "auto");
    assert.equal(who("7"), "auto");
    assert.equal(who("2", "BOTH"), "manual");
    assert.equal(who("42", "dana"), "deny");
    assert.equal(who("3", "mallory"), "deny");
    assert.equal(who("4", "someone"), "manual");
    assert.equal(approvalFor(parseHandoffPolicy({}), { userId: "1" }), "manual");
    for (const bad of [[], { default: "maybe" }, { auto: "dana" }, { auto: [""] }, { allow: [] }])
        assert.throws(() => parseHandoffPolicy(bad), Error);
});

test("policy file: shared via VAULT_HANDOFF_POLICY, re-read on change, fails closed", async (t) => {
    const file = path.join(tempDir(t), "handoff-policy.json");
    writeFileSync(file, JSON.stringify({ auto: ["staff2"], deny: ["staff3"] }));
    const { vault } = await unlocked(t, { env: { VAULT_HANDOFF_POLICY: file } });
    assert.equal(vault.status(principal(2)).handoffApproval, "auto");
    assert.equal(vault.status(principal(3)).handoffApproval, "deny");
    assert.equal(vault.status(principal(4)).handoffApproval, "manual");
    assert.equal(vault.status(principal(5, { canShare: false })).handoffApproval, "deny");

    writeFileSync(file, JSON.stringify({ default: "auto" }));
    const future = new Date(Date.now() + 5000);
    (await import("node:fs")).utimesSync(file, future, future);
    assert.equal(vault.status(principal(3)).handoffApproval, "auto");

    writeFileSync(file, "{ broken");
    const later = new Date(Date.now() + 10000);
    (await import("node:fs")).utimesSync(file, later, later);
    assert.equal(vault.status(principal(2)).handoffApproval, "manual"); // nobody automatic

    assert.throws(
        () =>
            makeVault(t, {
                env: { VAULT_HANDOFF_POLICY: path.join(path.dirname(file), "nope.json") },
            }),
        Error,
    );
});

test("a denied login can't ask for the password, and staff hear about it", async (t) => {
    const { vault, alerts } = await unlocked(t, { handoffPolicy: { deny: ["staff2"] } });
    const pub = (await newKeyPair()).publicKey;
    await assert.rejects(async () => vault.requestHandoff(principal(2), pub), code("forbidden"));
    assert.deepEqual(kinds(alerts), ["handoff_denied"]);
    assert.equal(alerts[0].username, "staff2");
});

test("donors see each request's approval; a later deny hides an open request", async (t) => {
    let policy = parseHandoffPolicy({ auto: ["staff2"] });
    const { vault } = await unlocked(t, { handoffPolicy: () => policy });
    const pub = (await newKeyPair()).publicKey;
    await vault.requestHandoff(principal(2), pub);
    await vault.requestHandoff(principal(3), pub);
    const approvals = Object.fromEntries(
        vault.listHandoffs(principal(1)).map((r) => [r.requesterUsername, r.approval]),
    );
    assert.deepEqual(approvals, { staff2: "auto", staff3: "manual" });

    policy = parseHandoffPolicy({ deny: ["staff2"] });
    assert.deepEqual(
        vault.listHandoffs(principal(1)).map((r) => r.requesterUsername),
        ["staff3"],
    );
});

test("policy mode: manual requests wait for a person; without confirm they're left alone", async (t) => {
    const c = clock();
    const { vault } = await unlocked(t, { now: c.now });
    const donor = createDonor({
        client: clientFor(vault, principal(1)),
        getPassword: () => PASSWORD,
    });
    const pending = clientFor(vault, principal(2)).requestFromColleague({
        pollMs: 5,
        onRequested: async () => {
            await donor.check();
            c.advance(60_001);
        },
    });
    await assert.rejects(pending, code("gone"));
});

test("a declined request closes for everyone and raises an alert about the requester", async (t) => {
    const { vault, alerts, events } = await unlocked(t);
    const prompts = [];
    const declined = [];
    const donor = createDonor({
        client: clientFor(vault, principal(1)),
        getPassword: () => PASSWORD,
        confirm: async (r) => (prompts.push(r), "decline"),
        onDeclined: (r) => declined.push(r.id),
    });
    let shownCode = null;
    const pending = clientFor(vault, principal(2)).requestFromColleague({
        pollMs: 5,
        onRequested: (r) => {
            shownCode = r.code;
            void donor.check();
        },
    });
    await assert.rejects(pending, code("forbidden"));
    assert.match(shownCode, /^\d{3} \d{3}$/);
    assert.equal(prompts[0].code, shownCode, "the donor's prompt shows the requester's code");
    assert.equal(declined.length, 1);
    assert.deepEqual(kinds(alerts), ["handoff_declined"]);
    assert.equal(alerts[0].userId, "user-2");
    assert.match(alerts[0].detail, /User 1/);
    assert.ok(events.some((e) => e.action === "handoff.declined"));
});

test("verification code: six digits, stable per key, differs between keys", async () => {
    const a = (await newKeyPair()).publicKey;
    const b = (await newKeyPair()).publicKey;
    assert.equal(await handoffCode(a), await handoffCode(a));
    assert.notEqual(await handoffCode(a), await handoffCode(b));
    await assert.rejects(handoffCode("not-a-key"), VaultError);
});

// --- alerts from the vault -----------------------------------------------------------------

test("password guessing: one alert when the limit is reached, then while limited", async (t) => {
    const { vault, alerts } = await unlocked(t);
    const guesser = clientFor(vault, principal(2, { ip: "10.0.0.66" }));
    for (let i = 0; i < 5; i++)
        await assert.rejects(guesser.submitPassword(`guess ${i} xxxxxx`), code("forbidden"));
    assert.deepEqual(kinds(alerts), ["password_guessing"]);
    assert.equal(alerts[0].ip, "10.0.0.66");
    // Further attempts are refused; the same alert about the same login is
    // held back for 5 minutes so the channel isn't flooded.
    await assert.rejects(guesser.submitPassword(PASSWORD), code("rate_limited"));
    assert.deepEqual(kinds(alerts), ["password_guessing"]);
});

test("tampering: forged or altered messages and misused challenges are loud", async (t) => {
    const { vault, alerts } = await unlocked(t);
    const p2 = principal(2);
    const p3 = principal(3);

    let ch = await vault.issueChallenge(p2, "submit");
    let sealed = await seal(ch.publicKey, serverContext("other-app", "submit", ch.id), {
        password: PASSWORD,
    });
    await assert.rejects(
        vault.submit(p2, "submit", { ...sealed, challenge: ch.id }),
        code("invalid"),
    );
    assert.deepEqual(kinds(alerts), ["tampered_message"]);

    ch = await vault.issueChallenge(p3, "submit");
    sealed = await seal(ch.publicKey, serverContext("test-app", "submit", ch.id), {
        password: PASSWORD,
    });
    // (A different login each time: repeats about one login are throttled.)
    await assert.rejects(vault.submit(p2, "submit", { ...sealed, challenge: ch.id }), code("gone"));
    const p4 = principal(4);
    await assert.rejects(
        vault.submit(p4, "submit", { ...sealed, challenge: "never" }),
        code("gone"),
    );
    await assert.rejects(vault.submit(principal(5), "submit", { nothing: true }), code("invalid"));
    await assert.rejects(vault.issueChallenge(principal(6), "steal"), code("invalid"));
    assert.deepEqual(kinds(alerts), [
        "tampered_message",
        "challenge_misuse",
        "challenge_misuse",
        "tampered_message",
        "tampered_message",
    ]);
});

test("an expired challenge is not an alert (a slow login, not an attack)", async (t) => {
    const c = clock();
    const { vault, alerts } = await unlocked(t, { now: c.now });
    const ch = await vault.issueChallenge(principal(2), "submit");
    const sealed = await seal(ch.publicKey, serverContext("test-app", "submit", ch.id), {
        password: PASSWORD,
    });
    c.advance(60_001);
    await assert.rejects(
        vault.submit(principal(2), "submit", { ...sealed, challenge: ch.id }),
        code("gone"),
    );
    assert.deepEqual(alerts, []);
});

test("hand-off abuse: probing, unauthorized answers, floods, unknown routes, unverified lock", async (t) => {
    const { vault, alerts } = await unlocked(t, { maxHandoffRequests: 3 });
    const pub = (await newKeyPair()).publicKey;
    const r = await vault.requestHandoff(principal(2), pub);
    const sealed = await seal(pub, handoffContext("test-app", r.id, "user-2"), { password: "x" });

    assert.deepEqual(vault.pollHandoff(principal(3), r.id), { state: "expired" });
    assert.throws(() => vault.answerHandoff(principal(3), r.id, sealed), code("unverified"));
    assert.throws(() => vault.answerHandoff(principal(1), r.id, { iv: 1 }), code("invalid"));
    assert.throws(() => vault.lockBy(principal(5)), code("unverified"));
    await assert.rejects(
        async () => vault.requestHandoff(principal(4, { canShare: false }), pub),
        code("forbidden"),
    );
    const unknown = await handleVaultRequest(vault, {
        method: "DELETE",
        path: ["handoff", r.id],
        body: undefined,
        principal: principal(3),
    });
    assert.equal(unknown.status, 404);
    assert.deepEqual(kinds(alerts), [
        "handoff_probe",
        "unauthorized_action",
        "tampered_message",
        "unauthorized_action",
        "unauthorized_action",
        "unknown_route",
    ]);

    alerts.length = 0;
    await vault.requestHandoff(principal(2), pub);
    await vault.requestHandoff(principal(2), pub);
    await assert.rejects(async () => vault.requestHandoff(principal(2), pub), code("rate_limited"));
    assert.deepEqual(kinds(alerts), ["handoff_flood"]);
});

test("the Next binding passes the client address into alerts", async (t) => {
    const { vault, alerts } = await unlocked(t);
    const { POST } = createVaultRouteHandlers(vault, { getPrincipal: () => principal(2) });
    const response = await POST(
        new Request("https://app/api/vault/nope", {
            method: "POST",
            headers: { "x-forwarded-for": "10.9.8.7, 172.16.0.1" },
            body: "{}",
        }),
        { params: { op: ["nope"] } },
    );
    assert.equal(response.status, 404);
    assert.equal(alerts[0].ip, "10.9.8.7");
});

// --- the alerter and its sinks -----------------------------------------------------------------

test("alerter: throttles repeats per login and kind, caps floods, reports what it held back", () => {
    let t = 0;
    const sent = [];
    const alert = createAlerter(
        "app",
        (e) => sent.push(e),
        () => t,
    );
    const who = { userId: "u1", name: "Eve" };
    alert("password_guessing", who, "a");
    alert("password_guessing", who, "b"); // throttled
    alert("tampered_message", who, "c"); // other kind
    t += 5 * 60_000;
    alert("password_guessing", who, "d");
    assert.deepEqual(
        sent.map((e) => e.detail),
        ["a", "c", "d"],
    );

    sent.length = 0;
    t = 10 * 60 * 60_000;
    for (let i = 0; i < 40; i++) alert("unknown_route", { userId: `u${i}`, name: "x" }, `${i}`);
    assert.equal(sent.length, 30);
    t += 10 * 60_000;
    alert("unknown_route", { userId: "late", name: "x" }, "late");
    assert.equal(sent.at(-1).suppressed, 10);

    const long = [];
    createAlerter(
        "app",
        (e) => long.push(e),
        () => 0,
    )("unknown_route", null, "x".repeat(1000));
    assert.ok(long[0].detail.length <= 301);
});

test("alerter: a failing sink never throws into the request", async () => {
    const alert = createAlerter(
        "app",
        () => Promise.reject(new Error("mattermost down")),
        () => 0,
    );
    assert.doesNotThrow(() => alert("unknown_route", null, "x"));
    await new Promise((r) => setTimeout(r, 10));
});

test("the alert text keeps attacker input inside unbreakable code spans", () => {
    assert.equal(markdownCodeSpan("a`b"), "``a`b``");
    assert.equal(markdownCodeSpan("`x"), "`` `x ``");
    assert.equal(markdownCodeSpan("line1\n\nline2"), "`line1 line2`");
    const text = formatSecurityAlert({
        kind: "unknown_route",
        appId: "madash",
        at: 0,
        userId: "7",
        username: "eve",
        name: "Eve ``` @all [click](http://evil)",
        ip: "1.2.3.4\n@channel",
        detail: "GET /x```\n@all",
    });
    for (const line of text.split("\n")) {
        // Outside code spans nothing of the attacker's appears.
        const outside = line.replace(/(`+)(?:(?!\1).)*?\1/g, "");
        assert.ok(!/@all|@channel|evil/.test(outside), `leaked: ${line}`);
    }
    assert.match(text, /Vault API probing/);
});

function fakeFetch(responses) {
    const calls = [];
    const fn = async (url, init = {}) => {
        calls.push({ url: String(url), init });
        const next = responses.shift() ?? { status: 200, body: {} };
        return new Response(JSON.stringify(next.body), { status: next.status });
    };
    return { fn, calls };
}

const EVENT = { kind: "handoff_denied", appId: "dapi", at: 0, userId: "9", detail: "d" };

test("sinks: Mattermost webhook, bot (channel URL looked up once), Peek-a-Boo", async () => {
    const hook = fakeFetch([]);
    await mattermostWebhookAlerts("https://chat/hooks/abc", { fetch: hook.fn })(EVENT);
    assert.equal(hook.calls[0].url, "https://chat/hooks/abc");
    assert.match(JSON.parse(hook.calls[0].init.body).text, /Banned login/);

    const bot = fakeFetch([{ status: 200, body: { id: "c".repeat(26) } }]);
    const sink = mattermostBotAlerts({
        serverUrl: "https://chat/",
        token: "tok",
        channel: "https://chat.example/staff/channels/security",
        fetch: bot.fn,
    });
    await sink(EVENT);
    await sink(EVENT);
    assert.deepEqual(
        bot.calls.map((c) => c.url),
        [
            "https://chat/api/v4/teams/name/staff/channels/name/security",
            "https://chat/api/v4/posts",
            "https://chat/api/v4/posts",
        ],
    );
    assert.equal(bot.calls[1].init.headers.Authorization, "Bearer tok");
    assert.equal(JSON.parse(bot.calls[1].init.body).channel_id, "c".repeat(26));

    const pab = fakeFetch([
        { status: 200, body: { status: 0 } },
        { status: 200, body: { status: -1 } },
    ]);
    const tweet = peekabooAlerts({
        url: "https://pab",
        getAccessToken: () => "hive",
        fetch: pab.fn,
    });
    await tweet(EVENT);
    assert.equal(pab.calls[0].url, "https://pab/api/tweet/student");
    assert.equal(pab.calls[0].init.headers.Authorization, "Bearer hive");
    assert.equal(JSON.parse(pab.calls[0].init.body).commander, "vault-handoff");
    await assert.rejects(tweet(EVENT), /Peek-a-Boo/);

    const failing = fakeFetch([{ status: 500, body: "nope" }]);
    await assert.rejects(mattermostWebhookAlerts("https://x", { fetch: failing.fn })(EVENT), /500/);
});

test("alertsFromEnv: the shared settings; off opts out", () => {
    assert.equal(alertsFromEnv({ VAULT_HANDOFF_ALERTS: "off" }), false);
    assert.deepEqual(alertsFromEnv({}), []);
    assert.equal(alertsFromEnv({ VAULT_HANDOFF_ALERT_WEBHOOK: "https://h" }).length, 1);
    assert.equal(
        alertsFromEnv({
            MATTERMOST_URL: "https://chat",
            MATTERMOST_ACCESS_TOKEN: "t",
            TWEET_CHANNEL_URL: "https://chat/team/channels/staff",
        }).length,
        1,
    );
    assert.deepEqual(alertsFromEnv({ MATTERMOST_URL: "https://chat" }), []);
});
