// src/protocol.ts
var PROTOCOL = "vault-handoff/v1";
var CHALLENGE_TTL_MS = 6e4;
var HANDOFF_TTL_MS = 6e4;
var MAX_PASSWORD_LENGTH = 1024;
var MAX_PADDED_BYTES = 8192;
var PAD_BLOCK = 256;
var P256_RAW_LENGTH = 65;
var IV_LENGTH = 12;
var TAG_LENGTH = 16;
var PURPOSES = ["submit", "create", "change"];
var HTTP_STATUS = {
  invalid: 400,
  unauthenticated: 401,
  refresh: 401,
  forbidden: 403,
  unverified: 403,
  not_found: 404,
  conflict: 409,
  not_initialized: 409,
  pending_change: 409,
  gone: 410,
  locked: 423,
  rate_limited: 429,
  unavailable: 503
};
var VaultError = class extends Error {
  code;
  retryAfterMs;
  constructor(code, message, retryAfterMs) {
    super(message);
    this.name = "VaultError";
    this.code = code;
    if (retryAfterMs !== void 0) this.retryAfterMs = retryAfterMs;
  }
  get status() {
    return HTTP_STATUS[this.code];
  }
  toBody() {
    const error = {
      code: this.code,
      message: this.message
    };
    if (this.retryAfterMs !== void 0) error.retryAfterMs = this.retryAfterMs;
    return { error };
  }
};
var B64U = /^[A-Za-z0-9_-]*$/;
function toB64u(bytes2) {
  const view = bytes2 instanceof Uint8Array ? bytes2 : new Uint8Array(bytes2);
  let bin = "";
  for (const b of view) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function fromB64u(value) {
  if (typeof value !== "string" || !B64U.test(value) || value.length % 4 === 1)
    throw new VaultError("invalid", "Malformed base64url value");
  const bin = atob(
    value.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((value.length + 3) % 4)
  );
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function publicKeyB64uParts(publicKey) {
  const raw = fromB64u(publicKey);
  if (raw.length !== P256_RAW_LENGTH || raw[0] !== 4)
    throw new VaultError("invalid", "Malformed public key");
  return { x: toB64u(raw.subarray(1, 33)), y: toB64u(raw.subarray(33)) };
}
var utf8 = new TextEncoder();
function context(...fields) {
  return [PROTOCOL, ...fields.map((f) => toB64u(utf8.encode(f)))].join(".");
}
var serverContext = (appId, purpose, challengeId) => context(appId, purpose, challengeId);
var handoffContext = (appId, requestId, requesterUserId) => context(appId, "handoff", requestId, requesterUserId);
function pad(payload) {
  const json = utf8.encode(JSON.stringify(payload));
  const length = Math.max(PAD_BLOCK, Math.ceil(json.length / PAD_BLOCK) * PAD_BLOCK);
  if (length > MAX_PADDED_BYTES) throw new VaultError("invalid", "Payload too large");
  const out = new Uint8Array(new ArrayBuffer(length)).fill(32);
  out.set(json);
  return out;
}
function unpad(bytes2) {
  let parsed;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes2));
  } catch {
    throw new VaultError("invalid", "Malformed sealed payload");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed))
    throw new VaultError("invalid", "Malformed sealed payload");
  return parsed;
}
function passwordField(payload, key) {
  const v = payload[key];
  if (typeof v !== "string" || !v || v.length > MAX_PASSWORD_LENGTH)
    throw new VaultError("invalid", `Missing or invalid "${key}"`);
  return v;
}

// src/attestation.ts
var ATTESTATION_TYPE = "hive-key-attestation+jwt";
var DEFAULT_MIN_CLEARANCE = 3;
var ATTESTATION_LEEWAY_MS = 3e4;
var JWKS_MAX_AGE_MS = 10 * 6e4;
var JWKS_MIN_REFETCH_MS = 6e4;
var RS256 = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
var AttestationError = class extends Error {
  constructor(message) {
    super(message);
    this.name = "AttestationError";
  }
};
var defaultFetchJson = async (url) => {
  const response = await fetch(url, { headers: { Accept: "application/json" } });
  if (!response.ok) throw new Error(`HTTP ${response.status} from ${url}`);
  return response.json();
};
var jwksUrl = (issuer) => `${issuer.replace(/\/+$/, "")}/.well-known/jwks.json`;
function createJwksCache(issuer, fetchJson = defaultFetchJson, now = Date.now) {
  let keys = /* @__PURE__ */ new Map();
  let fetchedAt = -Infinity;
  let inflight = null;
  async function refresh() {
    const body = await fetchJson(jwksUrl(issuer));
    const list = body?.keys;
    if (!Array.isArray(list)) throw new Error("Hive's JWKS has no keys");
    const next = /* @__PURE__ */ new Map();
    for (const jwk of list) {
      if (jwk?.kty !== "RSA" || typeof jwk.kid !== "string") continue;
      if (jwk.use !== void 0 && jwk.use !== "sig") continue;
      const { kty, n, e } = jwk;
      next.set(
        jwk.kid,
        await crypto.subtle.importKey("jwk", { kty, n, e }, RS256, false, ["verify"])
      );
    }
    keys = next;
    fetchedAt = now();
  }
  return async (kid) => {
    const age = now() - fetchedAt;
    if (age > JWKS_MAX_AGE_MS || !keys.has(kid) && age > JWKS_MIN_REFETCH_MS) {
      inflight ??= refresh().finally(() => {
        inflight = null;
      });
      await inflight;
    }
    const key = keys.get(kid);
    if (!key) throw new AttestationError(`Hive has no signing key "${kid}"`);
    return key;
  };
}
function part(segment, what) {
  try {
    const value = JSON.parse(new TextDecoder().decode(fromB64u(segment)));
    if (value && typeof value === "object" && !Array.isArray(value))
      return value;
  } catch {
  }
  throw new AttestationError(`Malformed attestation ${what}`);
}
async function verifyKeyAttestation(token, expected, getKey) {
  if (typeof token !== "string" || token.length > 8192)
    throw new AttestationError("Missing attestation");
  const segments = token.split(".");
  if (segments.length !== 3) throw new AttestationError("Malformed attestation");
  const [h, c, s] = segments;
  const header = part(h, "header");
  if (header.alg !== "RS256") throw new AttestationError("Attestation is not RS256");
  if (header.typ !== ATTESTATION_TYPE) throw new AttestationError("Not a Hive key attestation");
  if (typeof header.kid !== "string") throw new AttestationError("Attestation has no key id");
  let signature;
  try {
    signature = fromB64u(s);
  } catch {
    throw new AttestationError("Malformed attestation signature");
  }
  const key = await getKey(header.kid);
  const signed = new TextEncoder().encode(`${h}.${c}`);
  if (!await crypto.subtle.verify(RS256, key, signature, signed))
    throw new AttestationError("Attestation signature is invalid");
  const claims = part(c, "claims");
  const now = (expected.now ?? Date.now)();
  if (claims.iss !== expected.issuer.replace(/\/+$/, ""))
    throw new AttestationError(`Attestation issued by ${String(claims.iss)}`);
  const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!audiences.includes(expected.audience))
    throw new AttestationError("Attestation is for another app");
  if (typeof claims.exp !== "number" || claims.exp * 1e3 + ATTESTATION_LEEWAY_MS < now)
    throw new AttestationError("Attestation expired");
  if (typeof claims.iat !== "number" || claims.iat * 1e3 - ATTESTATION_LEEWAY_MS > now)
    throw new AttestationError("Attestation issued in the future");
  if (typeof claims.preferred_username !== "string" || claims.preferred_username.toLowerCase() !== expected.username.toLowerCase())
    throw new AttestationError(
      `Attestation names ${String(claims.preferred_username)}, not ${expected.username}`
    );
  const minClearance = expected.minClearance ?? DEFAULT_MIN_CLEARANCE;
  if (typeof claims.clearance !== "number" || claims.clearance < minClearance)
    throw new AttestationError(
      `Clearance ${String(claims.clearance)} is below ${minClearance}`
    );
  const jwk = claims.cnf?.jwk;
  let mine;
  try {
    mine = publicKeyB64uParts(expected.publicKey);
  } catch (error) {
    if (error instanceof VaultError) throw new AttestationError("Malformed public key");
    throw error;
  }
  if (jwk?.kty !== "EC" || jwk.crv !== "P-256" || jwk.x !== mine.x || jwk.y !== mine.y)
    throw new AttestationError("Attestation is for another key");
  return claims;
}

// src/seal.ts
var ECDH = { name: "ECDH", namedCurve: "P-256" };
var INFO_PREFIX = new TextEncoder().encode("vault-handoff/v1/seal\0");
var utf82 = new TextEncoder();
var insecureAllowed = false;
function allowInsecureContext(allow) {
  insecureAllowed = allow;
}
function subtle() {
  const g = globalThis;
  if (g.isSecureContext === false && !insecureAllowed)
    throw new Error(
      "vault-handoff needs a secure context (HTTPS). In development, call allowInsecureContext(true)."
    );
  const s = g.crypto?.subtle;
  if (!s)
    throw new Error("WebCrypto is unavailable. Browsers only expose it on HTTPS or localhost.");
  return s;
}
function bytes(value, what) {
  if (typeof value !== "string") throw new VaultError("invalid", `Missing ${what}`);
  return fromB64u(value);
}
function publicKeyBytes(value) {
  const raw = bytes(value, "public key");
  if (raw.length !== P256_RAW_LENGTH || raw[0] !== 4)
    throw new VaultError("invalid", "Malformed public key");
  return raw;
}
async function importPublic(raw) {
  try {
    return await subtle().importKey("raw", raw, ECDH, true, []);
  } catch {
    throw new VaultError("invalid", "Public key is not on P-256");
  }
}
async function handoffCode(publicKey) {
  const raw = publicKeyBytes(publicKey);
  const label = new TextEncoder().encode("vault-handoff/v1 code\0");
  const input = new Uint8Array(label.length + raw.length);
  input.set(label);
  input.set(raw, label.length);
  const digest = new DataView(await subtle().digest("SHA-256", input));
  const n = String(digest.getUint32(0) % 1e6).padStart(6, "0");
  return `${n.slice(0, 3)} ${n.slice(3)}`;
}
function checkSealedShape(value) {
  if (!value || typeof value !== "object")
    throw new VaultError("invalid", "Missing sealed payload");
  const v = value;
  publicKeyBytes(v.epk);
  if (bytes(v.iv, "iv").length !== IV_LENGTH) throw new VaultError("invalid", "Malformed iv");
  const ct = bytes(v.ct, "ciphertext");
  if (ct.length < TAG_LENGTH + 1 || ct.length > MAX_PADDED_BYTES + TAG_LENGTH)
    throw new VaultError("invalid", "Malformed ciphertext");
  return { epk: v.epk, iv: v.iv, ct: v.ct };
}
async function newKeyPair() {
  const pair = await subtle().generateKey(ECDH, false, ["deriveBits"]);
  return {
    privateKey: pair.privateKey,
    publicKey: toB64u(await subtle().exportKey("raw", pair.publicKey))
  };
}
async function aesKey(privateKey, peer, epk, recipient, ctx, usage) {
  const z = await subtle().deriveBits(
    { name: "ECDH", public: await importPublic(peer) },
    privateKey,
    256
  );
  const ikm = await subtle().importKey("raw", z, "HKDF", false, ["deriveKey"]);
  const salt = new Uint8Array(new ArrayBuffer(epk.length + recipient.length));
  salt.set(epk);
  salt.set(recipient, epk.length);
  const ctxBytes = utf82.encode(ctx);
  const info = new Uint8Array(new ArrayBuffer(INFO_PREFIX.length + ctxBytes.length));
  info.set(INFO_PREFIX);
  info.set(ctxBytes, INFO_PREFIX.length);
  return subtle().deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    [usage]
  );
}
async function sealWith(ephemeral, iv, recipientPublicKey, ctx, payload) {
  const recipient = publicKeyBytes(recipientPublicKey);
  const key = await aesKey(
    ephemeral.privateKey,
    recipient,
    ephemeral.publicKey,
    recipient,
    ctx,
    "encrypt"
  );
  const plain = pad(payload);
  try {
    const ct = await subtle().encrypt(
      { name: "AES-GCM", iv, additionalData: utf82.encode(ctx) },
      key,
      plain
    );
    return { epk: toB64u(ephemeral.publicKey), iv: toB64u(iv), ct: toB64u(ct) };
  } finally {
    plain.fill(0);
  }
}
async function seal(recipientPublicKey, ctx, payload) {
  const mine = await newKeyPair();
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(new ArrayBuffer(IV_LENGTH)));
  return sealWith(
    { privateKey: mine.privateKey, publicKey: fromB64u(mine.publicKey) },
    iv,
    recipientPublicKey,
    ctx,
    payload
  );
}
async function open(privateKey, recipientPublicKey, ctx, sealed) {
  const s = checkSealedShape(sealed);
  const epk = publicKeyBytes(s.epk);
  const key = await aesKey(
    privateKey,
    epk,
    epk,
    publicKeyBytes(recipientPublicKey),
    ctx,
    "decrypt"
  );
  let plain;
  try {
    plain = new Uint8Array(
      await subtle().decrypt(
        { name: "AES-GCM", iv: fromB64u(s.iv), additionalData: utf82.encode(ctx) },
        key,
        fromB64u(s.ct)
      )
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

// src/browser/client.ts
function devDefault() {
  try {
    const env = globalThis.process?.env;
    return Boolean(env?.NODE_ENV && env.NODE_ENV !== "production");
  } catch {
    return false;
  }
}
var sleep = (ms, signal) => new Promise((resolve, reject) => {
  if (signal?.aborted) return reject(signal.reason);
  const t = setTimeout(resolve, ms);
  signal?.addEventListener(
    "abort",
    () => {
      clearTimeout(t);
      reject(signal.reason);
    },
    { once: true }
  );
});
function createVaultClient(options) {
  const { appId } = options;
  const base = (options.baseUrl ?? "/api/vault").replace(/\/+$/, "");
  const doFetch = options.fetch ?? ((...args) => globalThis.fetch(...args));
  allowInsecureContext(options.allowInsecureContext ?? devDefault());
  async function call(method, path, body) {
    const response = await doFetch(`${base}/${path}`, {
      method,
      cache: "no-store",
      credentials: "same-origin",
      headers: body === void 0 ? void 0 : { "Content-Type": "application/json" },
      body: body === void 0 ? void 0 : JSON.stringify(body)
    });
    let data = null;
    try {
      data = await response.json();
    } catch {
    }
    if (!response.ok) {
      const e = data?.error;
      if (e?.code) throw new VaultError(e.code, e.message, e.retryAfterMs);
      throw new Error(`vault-handoff: ${method} ${path} failed with HTTP ${response.status}`);
    }
    return data;
  }
  async function sealedToServer(purpose, payload) {
    const c = await call("POST", "challenge", { purpose });
    const sealed = await seal(c.publicKey, serverContext(appId, purpose, c.id), payload);
    return { ...sealed, challenge: c.id };
  }
  const status = () => call("GET", "status");
  async function submitPassword(password, opts = {}) {
    const purpose = opts.create ? "create" : "submit";
    return call("POST", "submit", {
      purpose,
      sealed: await sealedToServer(purpose, { password })
    });
  }
  async function changePassword(current, next) {
    return call("POST", "change", {
      sealed: await sealedToServer("change", { current, next })
    });
  }
  const lock = () => call("POST", "lock", {});
  async function requestFromColleague(opts = {}) {
    const mine = await newKeyPair();
    const request = await call("POST", "handoff", {
      publicKey: mine.publicKey
    });
    opts.onRequested?.({ ...request, code: await handoffCode(mine.publicKey) });
    const ctx = handoffContext(appId, request.id, request.requesterUserId);
    for (; ; ) {
      await sleep(opts.pollMs ?? 1e3, opts.signal);
      const state = await call(
        "GET",
        `handoff/${encodeURIComponent(request.id)}`
      );
      if (state.state === "expired")
        throw new VaultError("gone", "Nobody handed the password over in time");
      if (state.state === "declined")
        throw new VaultError("forbidden", "A colleague declined the request");
      if (state.state === "pending") continue;
      const payload = await open(mine.privateKey, mine.publicKey, ctx, state.answer);
      return {
        password: passwordField(payload, "password"),
        donorName: state.answer.donorName
      };
    }
  }
  const openRequests = () => call("GET", "handoff");
  async function answer(request, password) {
    fromB64u(request.publicKey);
    const sealed = await seal(
      request.publicKey,
      handoffContext(appId, request.id, request.requesterUserId),
      { password }
    );
    await call("PUT", `handoff/${encodeURIComponent(request.id)}`, { sealed });
  }
  async function decline(request) {
    await call("POST", `handoff/${encodeURIComponent(request.id)}/decline`, {});
  }
  return {
    appId,
    status,
    submitPassword,
    changePassword,
    lock,
    requestFromColleague,
    openRequests,
    answer,
    decline
  };
}

// src/browser/donor.ts
function createDonor(options) {
  const {
    client,
    getPassword,
    mode = "policy",
    confirm,
    pollMs = 0,
    onAnswered,
    onDeclined,
    onError,
    hive
  } = options;
  if (mode === "approve" && !confirm)
    throw new Error('vault-handoff: mode "approve" needs a confirm callback');
  const getKey = hive ? createJwksCache(hive.issuer, hive.fetchJson, hive.now) : null;
  const seen = /* @__PURE__ */ new Set();
  async function attested(request) {
    if (!hive || !getKey) return true;
    try {
      if (!request.requesterUsername)
        throw new AttestationError("The request names no Hive username");
      await verifyKeyAttestation(
        request.requesterAttestation,
        {
          issuer: hive.issuer,
          audience: client.appId,
          publicKey: request.publicKey,
          username: request.requesterUsername,
          ...hive.minClearance === void 0 ? {} : { minClearance: hive.minClearance },
          ...hive.now ? { now: hive.now } : {}
        },
        getKey
      );
      return true;
    } catch (e) {
      onError?.(e);
      return false;
    }
  }
  let running = null;
  let stopped = false;
  async function decide(request) {
    if (mode === "policy" && request.approval === "auto") return "approve";
    if (!confirm) return "skip";
    return confirm({ ...request, code: await handoffCode(request.publicKey) });
  }
  async function handle(request) {
    seen.add(request.id);
    if (!await attested(request)) return;
    const decision = await decide(request);
    if (stopped || Date.now() > request.expiresAt) return;
    try {
      if (decision === "decline") {
        await client.decline(request);
        onDeclined?.(request);
        return;
      }
      if (decision !== "approve" && decision !== true) return;
      const password = getPassword();
      if (!password) return;
      await client.answer(request, password);
      onAnswered?.(request);
    } catch (e) {
      if (e instanceof VaultError && (e.code === "conflict" || e.code === "gone")) return;
      throw e;
    }
  }
  async function run() {
    if (stopped || !getPassword()) return;
    let open2;
    try {
      open2 = await client.openRequests();
    } catch (e) {
      if (e instanceof VaultError && ["unverified", "locked", "forbidden", "refresh"].includes(e.code))
        return;
      throw e;
    }
    await Promise.all(open2.filter((r) => !seen.has(r.id)).map(handle));
  }
  function check() {
    running ??= run().catch((e) => onError?.(e)).finally(() => {
      running = null;
    });
    return running;
  }
  const timer = pollMs > 0 ? setInterval(() => void check(), pollMs) : null;
  return {
    check,
    stop() {
      stopped = true;
      if (timer) clearInterval(timer);
    }
  };
}

// src/browser/keeper.ts
function createMemoryKeeper(options) {
  const { appId, userId } = options;
  let password = null;
  const waiters = /* @__PURE__ */ new Set();
  const channel = typeof BroadcastChannel === "undefined" ? null : new BroadcastChannel(`vault-handoff:${appId}`);
  const post = (m) => channel?.postMessage(m);
  if (channel) {
    channel.onmessage = (event) => {
      const m = event.data;
      if (!m || typeof m !== "object") return;
      if (m.type === "forget") {
        password = null;
        return;
      }
      if (m.userId !== userId) return;
      if (m.type === "ask" && password) post({ type: "give", userId, password });
      if (m.type === "give" && typeof m.password === "string") {
        password = m.password;
        for (const w of waiters) w(m.password);
        waiters.clear();
      }
    };
  }
  return {
    get: () => password,
    set(value) {
      password = value;
      post({ type: "give", userId, password: value });
    },
    ask(timeoutMs = 300) {
      if (password) return Promise.resolve(password);
      if (!channel) return Promise.resolve(null);
      return new Promise((resolve) => {
        const done = (p) => {
          clearTimeout(timer);
          waiters.delete(done);
          resolve(p);
        };
        const timer = setTimeout(() => done(null), timeoutMs);
        waiters.add(done);
        post({ type: "ask", userId });
      });
    },
    forget(everywhere = true) {
      password = null;
      if (everywhere) post({ type: "forget" });
    },
    close() {
      password = null;
      waiters.clear();
      channel?.close();
    }
  };
}

// src/browser/index.ts
async function autoVerify(client, keeper) {
  const status = await client.status();
  if (status.needsRefresh) return "needs_refresh";
  if (status.verified) return "verified";
  if (status.vault === "not_initialized") return "not_initialized";
  const password = keeper.get() ?? await keeper.ask();
  if (!password) return "needs_password";
  try {
    await client.submitPassword(password);
    return "verified";
  } catch (e) {
    if (e instanceof VaultError && (e.code === "forbidden" || e.code === "pending_change")) {
      keeper.forget(true);
      return "needs_password";
    }
    throw e;
  }
}
export {
  AttestationError,
  CHALLENGE_TTL_MS,
  HANDOFF_TTL_MS,
  HTTP_STATUS,
  IV_LENGTH,
  MAX_PADDED_BYTES,
  MAX_PASSWORD_LENGTH,
  P256_RAW_LENGTH,
  PAD_BLOCK,
  PROTOCOL,
  PURPOSES,
  TAG_LENGTH,
  VaultError,
  allowInsecureContext,
  autoVerify,
  context,
  createDonor,
  createJwksCache,
  createMemoryKeeper,
  createVaultClient,
  fromB64u,
  handoffCode,
  handoffContext,
  pad,
  passwordField,
  publicKeyB64uParts,
  serverContext,
  toB64u,
  unpad,
  verifyKeyAttestation
};
