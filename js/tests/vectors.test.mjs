// The cross-language vectors (vectors/v1.json): the Python suite checks the same file.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { context, pad } from "../dist/protocol.js";
import {
    handoffCode,
    importPrivateKeyForTestVector,
    open,
    sealForTestVector,
} from "../dist/seal.js";
import { checkVerifier, deriveKeys, makeVerifier } from "../dist/server/index.js";
import { fromB64u } from "../dist/protocol.js";

const v = JSON.parse(readFileSync(new URL("../../vectors/v1.json", import.meta.url), "utf8"));

test("verifier matches Dapi's pinned vector", async () => {
    assert.equal(
        await makeVerifier(
            v.verifier.password,
            v.verifier.kdf,
            Buffer.from(v.verifier.salt, "base64url"),
        ),
        v.verifier.verifier,
    );
    assert.equal(await checkVerifier(v.verifier.verifier, v.verifier.password), true);
    assert.equal(await checkVerifier(v.verifier.verifier, v.verifier.password + "x"), false);
});

test("subkeys match (deployed Dapi and Madash labels)", async () => {
    for (const s of v.subkeys) {
        const keys = await deriveKeys(
            s.password,
            Buffer.from(s.salt_kdf, "base64url"),
            s.kdf,
            s.labels,
        );
        assert.deepEqual(
            Object.fromEntries(Object.entries(keys).map(([k, b]) => [k, b.toString("hex")])),
            s.keys,
        );
    }
});

test("contexts and padding match", () => {
    for (const c of v.contexts) assert.equal(context(...c.fields), c.context);
    for (const p of v.padding) assert.equal(pad(p.payload).length, p.length);
});

test("deterministic seals match and open", async () => {
    const recipientKey = await importPrivateKeyForTestVector(v.seal.recipient);
    for (const c of v.seal.cases) {
        const sealed = await sealForTestVector(
            c.ephemeral,
            fromB64u(c.iv),
            v.seal.recipientPublicKey,
            c.context,
            c.payload,
        );
        assert.deepEqual(sealed, c.sealed);
        assert.deepEqual(
            await open(recipientKey, v.seal.recipientPublicKey, c.context, c.sealed),
            c.payload,
        );
    }
});

test("hand-off verification codes match", async () => {
    for (const c of v.handoffCodes) assert.equal(await handoffCode(c.publicKey), c.code);
});
