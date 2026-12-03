# vault-handoff protocol, version 1

This document is normative. The npm package (`js/`) and the PyPI package
(`python/`) both implement it, and `vectors/v1.json` pins them together: a
change to anything below is a protocol version bump.

## 1. What it is for

A server keeps its data in a store encrypted under a key derived from one
shared **DB password**. The password is never written anywhere by this
library: it lives in the heads of the people who use the app, and, while they
are logged in, in the memory of their browser tabs. The server starts
**locked** after every restart. A logged-in user unlocks it by typing the
password, or gets the password from a colleague's browser that already holds
it (the **hand-off**), without typing.

## 2. Threat model

### In scope

**The snapshot-and-replay attacker.** Someone records every packet on the
network today. Months later (system instances are torn down and re-created
periodically, each generation with a new password) they obtain a disk snapshot
of an old vault server, including its TLS private key and everything else on
disk, and boot it. They hold every recorded packet and can strip TLS from them
(assume static-RSA key exchange, or any other failure of TLS forward secrecy).

Requirement: **if nobody who knows that generation's password is online, the
recording plus the snapshot do not unlock the server.**

How v1 meets it:

- Every message that carries the password is encrypted to an **ephemeral**
  P-256 public key whose private key only ever existed in RAM and is
  discarded after one use (section 5). Nothing on disk can decrypt a recorded
  message, with or without TLS.
- A recorded message cannot be replayed: it names a single-use challenge (or
  hand-off request) that only the process that issued it knew, and that is
  gone after one attempt, a restart, or its TTL.
- Session state (which logins are verified, open challenges, open hand-off
  requests, the derived keys) is memory-only. A booted snapshot starts locked
  with nobody verified, so nobody can hand the password over.
- Sealed payloads are padded (section 4.4), so ciphertext lengths do not leak
  the password's length.
- On disk there is only the encrypted store, a scrypt **verifier**, and the
  KDF salt (section 6). An offline guess against the verifier costs the same
  as one against the encrypted store, which the attacker holds anyway.

**Stolen disk or backup.** Same as above: the store is encrypted, and the
password is not on disk.

### Conditions (deployments must ensure)

1. **Snapshots and backups must not contain RAM** of an unlocked server (VM
   memory snapshots, suspend images, hibernation files, swap). That memory
   holds the derived keys. Implementations lock and zero keys on `SIGTERM` /
   `SIGINT` and expose an explicit lock operation; hosts should run without
   swap (or with encrypted swap) and without hibernation.
2. **The password must resist offline guessing.** The encrypted store alone
   lets an attacker test guesses at scrypt cost. Use a long passphrase and a
   new one per generation.

### Out of scope

- **A compromised or malicious running server, and active man-in-the-middle.**
  The server relays the hand-off and receives the password to derive the key;
  it could substitute public keys. Against an active network attacker, the
  only defence is TLS with a certificate the browser verifies (the JavaScript
  doing the encryption arrives over that same channel).
- **Real-time passive sniffing** is handled by TLS; the application-layer
  encryption is defence in depth there.
- **XSS** or a malicious browser extension in a logged-in tab.
- **Insiders**: any principal the app marks `canShare` may receive the
  password from a colleague. The donor's `approve` mode (section 8.3) puts a
  person in the loop, which also stops a phished login from getting the
  password silently.

## 3. Encoding

- **b64u**: base64url without padding (RFC 4648 section 5). Decoders reject
  any other alphabet character.
- **Public keys**: uncompressed P-256 points, `0x04 || X || Y`, 65 bytes,
  b64u-encoded. Receivers validate the point is on the curve.
- **Text** is UTF-8. Passwords are NFC-normalised before any KDF, never
  before encryption (the server normalises after decrypting).

## 4. Sealing (ECIES over P-256)

`seal(recipientPub, context, plaintext) -> { epk, iv, ct }`

1. Generate an ephemeral key pair `(esk, epk)` on P-256.
2. `z = ECDH(esk, recipientPub)`: the 32-byte X coordinate.
3. `key = HKDF-SHA256(ikm = z, salt = epk || recipientPub, info = "vault-handoff/v1/seal" || 0x00 || context, L = 32)`,
   where `epk` and `recipientPub` are the 65-byte raw points.
4. `iv` = 12 random bytes.
5. `ct = AES-256-GCM(key, iv, aad = context, padded(plaintext))`, with the
   16-byte tag appended.
6. Discard `esk`.

`open(recipientSk, context, { epk, iv, ct })` reverses it, rejecting:
an invalid `epk`, `iv` not 12 bytes, `ct` shorter than 17 bytes or longer
than 8192 + 16 bytes, a tag mismatch, or a plaintext that isn't valid padded
JSON.

### 4.1 Context

`context` is the ASCII string `vault-handoff/v1` followed by, for every
field, `.` and b64u(UTF-8 of the field). Each field is therefore unambiguous
whatever characters it holds.

| Use | Fields |
|---|---|
| Sealed to the server | `appId`, `purpose`, `challengeId` |
| Hand-off | `appId`, `"handoff"`, `requestId`, `requesterUserId` |

`appId` is a short ASCII name chosen per app (`madash`, `dapi`), so two
apps on one origin can't accept each other's messages.

### 4.2 Purposes and plaintexts

| purpose | plaintext JSON |
|---|---|
| `submit` | `{"password": "<password>"}` (unlock, or verify an unlocked server) |
| `create` | `{"password": "<password>"}` (choose the password of a new store) |
| `change` | `{"current": "<password>", "next": "<password>"}` |
| `handoff` | `{"password": "<password>"}` |

Receivers ignore unknown keys and reject a missing or non-string value.

### 4.3 Sizes

Passwords are at most 1024 UTF-16 code units. Padded plaintexts are at most
8192 bytes.

### 4.4 Padding

`padded(p)` = the UTF-8 JSON `p`, then ASCII spaces (0x20) up to the next
multiple of 256 bytes (a JSON of exactly 256·k bytes is not padded further;
the minimum length is 256). JSON parsers ignore the trailing whitespace.

## 5. Challenges (messages to the server)

Every message that carries the password to the server is sealed to a
**challenge**:

1. The client asks for one: `purpose`.
2. The server generates a fresh P-256 key pair (non-extractable where the
   platform allows) and keeps `{ id, sid, purpose, privateKey, expiresAt }` in
   memory. `id` is 18 random bytes, b64u. TTL: 60 seconds.
3. It returns `{ id, publicKey, expiresAt }`.
4. The client seals the plaintext with context `(appId, purpose, id)` and
   sends `{ challenge: id, epk, iv, ct }`.
5. The server **removes the challenge before opening the message**, whatever
   the outcome. It rejects a challenge that is unknown, expired, issued to
   another session id, or issued for another purpose.

Limits: at most 8 open challenges per session id (issuing a 9th drops the
oldest) and 1000 in total.

The private key is never logged, exported or persisted.

## 6. Keys and files

### 6.1 Derivation

```
password ─NFC─ scrypt(salt_kdf, N, r, p, dkLen=32) ─▶ master (memory only)
master ─HKDF-SHA256(salt = empty, info = <label>, L = 32)─▶ one subkey per label
password ─NFC─ scrypt(salt_v, N, r, p, dkLen=64)  ─▶ verifier hash
```

The labels are configuration (for example `{ db: "madash sqlcipher v2" }` or
`{ db: "dapi-db", files: "dapi-files" }`), so existing deployments open
unchanged. The master key and every subkey are zeroed as soon as they've been
handed to the storage adapter. Default scrypt cost: `N = 131072, r = 8, p = 1`.

### 6.2 Verifier

`scrypt:<N>:<r>:<p>:<b64u salt_v>:<b64u hash>`, salt 16 bytes, hash 64 bytes.
Checked in constant time.

### 6.3 Key file

`<dataDir>/<keyFile>` (default `dbkey.json`), written atomically (temporary
file + rename) with mode 0600:

```json
{ "version": 1, "verifier": "scrypt:…", "salt_kdf": "<b64u 16 bytes>", "kdf": { "N": 131072, "r": 8, "p": 1 } }
```

Readers also accept `saltKdf` for `salt_kdf` (an earlier Madash format) and
ignore unknown keys.

### 6.4 Password change (crash-safe)

1. Write `<keyFile stem>.pending.json` = `{ "old": <key file>, "next": <new key file> }`.
2. Storage `prepareRekey(oldKeys, newKeys)` (optional: re-encrypt side files aside).
3. Storage `rekey(newKeys)`: the atomic commit point.
4. Replace the key file with `next`.
5. Storage `commitRekey()` (optional), then delete the pending file.

On unlock with a pending file present:

- The password matches the current key file and the store opens: if
  `pending.next` equals the current file, step 4 happened (`commitRekey`);
  otherwise the rekey never committed (`rollbackRekey`). Delete the pending file.
- The password matches the current key file but the store refuses it, and
  `pending.next` differs: the rekey committed; answer `pending_change`
  (enter the new password).
- The password matches `pending.next`: open with the new keys; on success
  write the key file, `commitRekey`, delete the pending file.

Readers also accept a pending file that is a bare key file (earlier Madash
format) as `{ old: <current>, next: <it> }`.

## 7. Vault state

In memory, per process:

- `epoch`: a random id, renewed at every unlock and every password change.
- `verified`: session id → the epoch it was verified in. A session is
  verified only if its entry equals the current epoch.
- `failures`: per user, timestamps of wrong passwords. 5 within 15 minutes
  blocks that user for the rest of the window (`rate_limited`, with
  `retryAfterMs`).

Status for a principal: `{ vault: "not_initialized" | "locked" | "ok", verified, canShare, colleaguesVerified, needsRefresh }`,
where `colleaguesVerified` counts other verified sessions and
`needsRefresh` means the principal has no session id.

Operations serialise (one unlock, create or change at a time).

**Locking** (`lock()`, `SIGTERM`, `SIGINT`): close the store, zero every key,
clear the epoch, verified sessions, challenges and hand-off requests.

Implementations run in **one process**: the Python package takes an exclusive
lock on `<dataDir>/vault-handoff.lock` and refuses to start a second vault
on the same directory.

## 8. Hand-off

### 8.1 Flow

```
requester tab                       server (relay, memory only)            donor tab (holds the password)
ephemeral key pair ── publicKey ──▶ request {id, sid, userId, name, pub} ── nudge ─▶ list open requests
                                                                          ◀── answer ─ seal(pub, ctx(appId,"handoff",id,userId), {password})
poll ◀──────────── sealed answer (delivered once, then deleted)
open, then submit it like a typed password: challenge + seal (section 5)
```

### 8.2 Rules

- Requester: a principal with `canShare` and a session id, not verified, while
  the vault is `ok`. One open request per session (a new one replaces it).
  At most 50 open requests. TTL 60 seconds. A request is dropped once its
  session is verified by other means.
- Donor: a principal with `canShare` whose session is verified in the current
  epoch, never the requester's own session.
- The first answer wins; later answers get `conflict`.
- The relay validates shapes (point, IV and ciphertext sizes) and never sees
  plaintext.

### 8.3 Donor modes (client side)

- `approve` (default): the app asks its user ("Dana asks for the DB password:
  Approve / Deny") before sealing.
- `auto`: answer every open request without asking.

A donor never prompts twice for the same request id.

### 8.4 Keeping the password in the browser

Only in memory: the tab holds it after the user typed or received it, and
shares it with other tabs of the same origin, for the same user, over
`BroadcastChannel("vault-handoff:<appId>")` (in-browser IPC: no network, no
disk). Closing every tab forgets it; logout broadcasts `forget`. A tab
holding it re-submits it (sealed) when it sees the vault locked after a
server restart.

## 9. HTTP binding

Mounted under a prefix (default `/api/vault`). JSON bodies; every response
has `Cache-Control: no-store`. The app authenticates the request and
supplies the principal `{ sid, userId, name, canShare }`.

| Method & path | Body | Response |
|---|---|---|
| `GET /status` | | status (section 7) |
| `POST /challenge` | `{ purpose }` | `{ id, publicKey, expiresAt }` |
| `POST /submit` | `{ purpose: "submit" \| "create", sealed }` | `{ unlocked, created }` |
| `POST /change` | `{ sealed }` | `{ changed: true }` |
| `POST /handoff` | `{ publicKey }` | `{ id, expiresAt, requesterUserId }` (the user id bound into the context) |
| `GET /handoff` | | `[ { id, requesterUserId, requesterName, publicKey, expiresAt } ]` |
| `GET /handoff/<id>` | | `{ state: "pending", expiresAt }` \| `{ state: "answered", answer: { epk, iv, ct, donorName, donorUserId } }` \| `{ state: "expired" }` |
| `PUT /handoff/<id>` | `{ sealed: { epk, iv, ct } }` | `{ ok: true }` |
| `POST /lock` | | `{ locked: true }` (verified sessions only) |

`sealed` for `/submit` and `/change` is `{ challenge, epk, iv, ct }`.

Errors: `{ error: { code, message, retryAfterMs? } }` with

| code | HTTP | meaning |
|---|---|---|
| `invalid` | 400 | malformed input, password too short, … |
| `unauthenticated` | 401 | no principal |
| `refresh` | 401 | the principal has no session id |
| `forbidden` | 403 | wrong password, or not allowed |
| `unverified` | 403 | the session must verify first |
| `not_found` | 404 | unknown route |
| `conflict` | 409 | already created / already verified / already answered / too many open requests |
| `not_initialized` | 409 | no key file yet |
| `pending_change` | 409 | an interrupted password change committed: enter the new password |
| `gone` | 410 | the challenge or request is unknown or expired |
| `locked` | 423 | the vault is locked |
| `rate_limited` | 429 | too many wrong passwords |

Messages are English defaults; apps translate by `code`.
