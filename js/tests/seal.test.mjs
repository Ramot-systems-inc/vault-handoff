import assert from "node:assert/strict";
import { test } from "node:test";

import {
    context,
    fromB64u,
    handoffContext,
    pad,
    serverContext,
    toB64u,
    unpad,
    VaultError,
} from "../dist/protocol.js";
import { checkSealedShape, newKeyPair, open, seal } from "../dist/seal.js";

test("base64url round-trips and rejects other alphabets", () => {
    const bytes = new Uint8Array([0, 1, 250, 251, 252, 253, 254, 255]);
    assert.deepEqual(fromB64u(toB64u(bytes)), bytes);
    assert.equal(toB64u(new Uint8Array([0xfb, 0xff])), "-_8");
    for (const bad of ["ab+c", "ab/c", "abc=", "a b", "a"])
        assert.throws(() => fromB64u(bad), VaultError);
});

test("context encodes every field unambiguously", () => {
    assert.equal(context("a", "b"), "vault-handoff/v1.YQ.Yg");
    assert.notEqual(context("a.b", "c"), context("a", "b.c"));
    assert.notEqual(serverContext("app", "submit", "x"), serverContext("app", "create", "x"));
    assert.notEqual(handoffContext("app", "r", "u1"), handoffContext("app", "r", "u2"));
    assert.equal(context("שלום"), "vault-handoff/v1.16nXnNeV150");
});

test("padding hides the password length in 256-byte blocks", () => {
    assert.equal(pad({ password: "a" }).length, 256);
    assert.equal(pad({ password: "a".repeat(200) }).length, 256);
    assert.equal(pad({ password: "a".repeat(260) }).length, 512);
    assert.deepEqual(unpad(pad({ password: "x" })), { password: "x" });
    assert.throws(() => pad({ password: "a".repeat(9000) }), VaultError);
    assert.throws(() => unpad(new TextEncoder().encode("[1]")), VaultError);
    assert.throws(() => unpad(new Uint8Array([0xff, 0xfe])), VaultError);
});

test("seal/open round-trips and binds the context", async () => {
    const me = await newKeyPair();
    const ctx = serverContext("app", "submit", "challenge-1");
    const sealed = await seal(me.publicKey, ctx, { password: "שלום world" });
    assert.deepEqual(await open(me.privateKey, me.publicKey, ctx, sealed), {
        password: "שלום world",
    });
    assert.equal(fromB64u(sealed.ct).length, 256 + 16);

    await assert.rejects(
        open(me.privateKey, me.publicKey, serverContext("app", "submit", "challenge-2"), sealed),
        VaultError,
    );
    await assert.rejects(
        open(me.privateKey, me.publicKey, serverContext("other", "submit", "challenge-1"), sealed),
        VaultError,
    );

    const other = await newKeyPair();
    await assert.rejects(open(other.privateKey, other.publicKey, ctx, sealed), VaultError);

    const tampered = {
        ...sealed,
        ct: toB64u(fromB64u(sealed.ct).map((b, i) => (i === 5 ? b ^ 1 : b))),
    };
    await assert.rejects(open(me.privateKey, me.publicKey, ctx, tampered), VaultError);
});

test("every seal uses a fresh ephemeral key and IV", async () => {
    const me = await newKeyPair();
    const a = await seal(me.publicKey, "ctx", { password: "same" });
    const b = await seal(me.publicKey, "ctx", { password: "same" });
    assert.notEqual(a.epk, b.epk);
    assert.notEqual(a.iv, b.iv);
    assert.notEqual(a.ct, b.ct);
});

test("rejects public keys that aren't P-256 points", async () => {
    const me = await newKeyPair();
    const raw = fromB64u(me.publicKey);
    raw[64] ^= 1; // off the curve
    await assert.rejects(seal(toB64u(raw), "ctx", { password: "x" }), VaultError);
    await assert.rejects(seal(toB64u(raw.subarray(0, 33)), "ctx", { password: "x" }), VaultError);
    const sealed = await seal(me.publicKey, "ctx", { password: "x" });
    assert.throws(
        () => checkSealedShape({ ...sealed, iv: toB64u(new Uint8Array(11)) }),
        VaultError,
    );
    assert.throws(
        () => checkSealedShape({ ...sealed, ct: toB64u(new Uint8Array(16)) }),
        VaultError,
    );
    assert.throws(() => checkSealedShape(null), VaultError);
});
