// Hive key attestation (SPEC section 8.7), against a fake Hive that signs real
// RS256 attestations the way Hive's POST /api/core/sso/attest-key/ does.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";

import {
    AttestationError,
    createDonor,
    createJwksCache,
    createVaultClient,
    VaultError,
    verifyKeyAttestation,
} from "../dist/browser/index.js";
import { publicKeyB64uParts } from "../dist/protocol.js";
import { newKeyPair } from "../dist/seal.js";
import { clock, inProcessFetch, makeVault, PASSWORD, principal } from "./helpers.mjs";

const ISSUER = "https://hive.test/api/core/sso";
const RS256 = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
const b64u = (bytes) => Buffer.from(bytes).toString("base64url");
const code = (c) => (e) => e instanceof VaultError && e.code === c;

async function rsaKey() {
    const pair = await crypto.subtle.generateKey(
        { ...RS256, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) },
        true,
        ["sign", "verify"],
    );
    const { n, e } = await crypto.subtle.exportKey("jwk", pair.publicKey);
    // RFC 7638 thumbprint, as django-oauth-toolkit's JWKS puts in kid
    const kid = b64u(
        createHash("sha256")
            .update(JSON.stringify({ e, kty: "RSA", n }))
            .digest(),
    );
    return { privateKey: pair.privateKey, jwk: { kty: "RSA", n, e }, kid };
}

/** Hive's attest-key endpoint and JWKS. Tokens map to [username, clearance]. */
async function fakeHive(c) {
    const hive = {
        key: await rsaKey(),
        users: new Map([["tok-2", ["staff2", 3]]]),
        calls: [],
        down: false,
        tamper: {},
        header: {},
        rotate: async () => (hive.key = await rsaKey()),
        jwks: () => ({ keys: [{ alg: "RS256", use: "sig", kid: hive.key.kid, ...hive.key.jwk }] }),
        claims(username, clearance, publicKey, aud) {
            const { x, y } = publicKeyB64uParts(publicKey);
            const iat = Math.floor(c.now() / 1000);
            return {
                iss: ISSUER,
                aud,
                sub: "42",
                preferred_username: username,
                name: username,
                clearance,
                iat,
                exp: iat + 120,
                jti: "j",
                cnf: { jwk: { kty: "EC", crv: "P-256", x, y } },
            };
        },
        async sign(claims, header = {}) {
            const head = {
                alg: "RS256",
                kid: hive.key.kid,
                typ: "hive-key-attestation+jwt",
                ...header,
            };
            const input = [head, claims].map((p) => b64u(JSON.stringify(p))).join(".");
            const sig = await crypto.subtle.sign(RS256, hive.key.privateKey, Buffer.from(input));
            return `${input}.${b64u(sig)}`;
        },
        async fetch(url, init = {}) {
            const method = init.method ?? "GET";
            hive.calls.push(`${method} ${url}`);
            if (hive.down) throw new TypeError("fetch failed");
            const json = (status, body) =>
                new Response(JSON.stringify(body), {
                    status,
                    headers: { "Content-Type": "application/json" },
                });
            if (method === "GET" && url === `${ISSUER}/.well-known/jwks.json`)
                return json(200, hive.jwks());
            if (method === "POST" && url === `${ISSUER}/attest-key/`) {
                const token = (init.headers?.Authorization ?? "").replace(/^Bearer /, "");
                const user = hive.users.get(token);
                if (!user) return json(401, { detail: "Given token not valid" });
                const { public_key, audience } = JSON.parse(init.body);
                const claims = { ...hive.claims(...user, public_key, audience), ...hive.tamper };
                return json(200, {
                    token: await hive.sign(claims, hive.header),
                    expires_at: claims.exp,
                });
            }
            return json(404, {});
        },
    };
    return hive;
}

async function attestedVault(t, extra = {}) {
    const c = clock();
    const hive = await fakeHive(c);
    const ctx = makeVault(t, {
        now: c.now,
        hiveAttestation: { issuer: ISSUER, fetch: hive.fetch },
        ...extra,
    });
    const donorClient = clientFor(ctx.vault, principal(1));
    await donorClient.submitPassword(PASSWORD, { create: true });
    ctx.alerts.length = 0;
    return { ...ctx, c, hive, donorClient };
}

const clientFor = (vault, p) =>
    createVaultClient({
        appId: "test-app",
        fetch: inProcessFetch(vault, () => p),
        allowInsecureContext: true,
    });
const requester = (extra = {}) => principal(2, { hiveToken: "tok-2", ...extra });

test("an attested request reaches donors with the attestation, which they can check", async (t) => {
    const { vault, c, hive, alerts } = await attestedVault(t);
    const { publicKey } = await newKeyPair();

    const created = await vault.requestHandoff(requester(), publicKey);

    const [listed] = vault.listHandoffs(principal(1));
    assert.equal(listed.id, created.id);
    const claims = await verifyKeyAttestation(
        listed.requesterAttestation,
        { issuer: ISSUER, audience: "test-app", publicKey, username: "STAFF2", now: c.now },
        createJwksCache(ISSUER, async () => hive.jwks(), c.now),
    );
    assert.equal(claims.clearance, 3);
    assert.deepEqual(alerts, []);
    assert.ok(hive.calls.includes(`POST ${ISSUER}/attest-key/`));
});

test("a login without a Hive token, or with an expired one, must sign in again", async (t) => {
    const { vault, alerts } = await attestedVault(t);
    const { publicKey } = await newKeyPair();
    await assert.rejects(vault.requestHandoff(principal(2), publicKey), code("refresh"));
    await assert.rejects(
        vault.requestHandoff(principal(2, { hiveToken: "stale" }), publicKey),
        code("refresh"),
    );
    assert.deepEqual(vault.listHandoffs(principal(1)), []);
    assert.deepEqual(alerts, []);
});

test("Hive down is unavailable (503), not an alert", async (t) => {
    const { vault, hive, alerts } = await attestedVault(t);
    hive.down = true;
    const error = await vault
        .requestHandoff(requester(), (await newKeyPair()).publicKey)
        .catch((e) => e);
    assert.ok(code("unavailable")(error));
    assert.equal(error.status, 503);
    assert.deepEqual(alerts, []);
});

for (const [label, tamper, header] of [
    ["a checker, not staff", { clearance: 2 }, {}],
    ["another user", { preferred_username: "someone.else" }, {}],
    ["another app", { aud: "dapi" }, {}],
    ["another issuer", { iss: "https://evil.test/api/core/sso" }, {}],
    ["expired", { exp: 1 }, {}],
    ["another key", { cnf: { jwk: { kty: "EC", crv: "P-256", x: "AA", y: "AA" } } }, {}],
    ["not an attestation", {}, { typ: "JWT" }],
    ["an unknown signing key", {}, { kid: "unknown" }],
]) {
    test(`an attestation for ${label} is refused loudly`, async (t) => {
        const { vault, hive, alerts } = await attestedVault(t);
        hive.tamper = tamper;
        hive.header = header;
        await assert.rejects(
            vault.requestHandoff(requester(), (await newKeyPair()).publicKey),
            code("forbidden"),
        );
        assert.deepEqual(
            alerts.map((a) => a.kind),
            ["attestation_failed"],
        );
        assert.equal(alerts[0].userId, "user-2");
        assert.deepEqual(vault.listHandoffs(principal(1)), []);
    });
}

test("a forged signature is refused", async () => {
    const c = clock();
    const hive = await fakeHive(c);
    const { publicKey } = await newKeyPair();
    const [h, claims, s] = (await hive.sign(hive.claims("staff2", 5, publicKey, "test-app"))).split(
        ".",
    );
    await assert.rejects(
        verifyKeyAttestation(
            `${h}.${claims.slice(0, -2)}xx.${s}`,
            { issuer: ISSUER, audience: "test-app", publicKey, username: "staff2", now: c.now },
            createJwksCache(ISSUER, async () => hive.jwks(), c.now),
        ),
        AttestationError,
    );
});

test("a rotated Hive key is fetched, but not more than once a minute", async (t) => {
    const { vault, c, hive } = await attestedVault(t);
    const jwks = () => hive.calls.filter((x) => x.startsWith("GET")).length;
    await vault.requestHandoff(requester(), (await newKeyPair()).publicKey);
    await hive.rotate();

    await assert.rejects(vault.requestHandoff(requester(), (await newKeyPair()).publicKey));
    assert.equal(jwks(), 1);

    c.advance(61_000);
    await vault.requestHandoff(requester(), (await newKeyPair()).publicKey);
    assert.equal(jwks(), 2);
});

test("a donor with hive set checks the attestation itself before handing over", async (t) => {
    const { vault, c, hive, donorClient } = await attestedVault(t);
    const errors = [];
    const answered = [];
    const donor = createDonor({
        client: donorClient,
        getPassword: () => PASSWORD,
        confirm: async () => true,
        hive: { issuer: ISSUER, fetchJson: async () => hive.jwks(), now: c.now },
        onAnswered: (r) => answered.push(r.id),
        onError: (e) => errors.push(e),
    });
    const created = await vault.requestHandoff(requester(), (await newKeyPair()).publicKey);
    await donor.check();
    assert.deepEqual(answered, [created.id]);
    assert.deepEqual(errors, []);
    donor.stop();
});

test("a donor with hive set skips a request whose attestation doesn't match it", async (t) => {
    // A vault without attestation relays a request with no (or someone else's) attestation.
    const { vault, donorClient } = await attestedVault(t, { hiveAttestation: false });
    const c = clock();
    const hive = await fakeHive(c);
    const errors = [];
    const answered = [];
    const donor = createDonor({
        client: donorClient,
        getPassword: () => PASSWORD,
        confirm: async () => true,
        hive: { issuer: ISSUER, fetchJson: async () => hive.jwks() },
        onAnswered: (r) => answered.push(r.id),
        onError: (e) => errors.push(e),
    });
    await vault.requestHandoff(requester(), (await newKeyPair()).publicKey);
    await donor.check();
    assert.deepEqual(answered, []);
    assert.equal(errors.length, 1);
    assert.ok(errors[0] instanceof AttestationError);
    donor.stop();
});

test("on from the environment, off with hiveAttestation: false", async (t) => {
    const { vault } = makeVault(t, {
        env: { VAULT_HANDOFF_HIVE_URL: ISSUER, VAULT_HANDOFF_HIVE_MIN_CLEARANCE: "5" },
    });
    const donorClient = clientFor(vault, principal(1));
    await donorClient.submitPassword(PASSWORD, { create: true });
    // No Hive token: the vault now needs an attestation.
    await assert.rejects(
        vault.requestHandoff(principal(2), (await newKeyPair()).publicKey),
        code("refresh"),
    );
    assert.throws(
        () => makeVault(t, { env: { VAULT_HANDOFF_HIVE_URL: "ftp://hive" } }),
        /http\(s\) URL/,
    );
});
