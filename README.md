# vault-handoff

A password-unlocked server vault, with forward-secret, end-to-end encrypted
password hand-off between logged-in browsers. For Node/Next.js and
Python/Flask (WSGI) apps.

The app's data sits in a store (for example SQLCipher) encrypted under keys
derived from **one shared DB password**. Nothing ever writes that password
down: the server starts **locked** after every restart. A logged-in user either
types the password, or gets it from a colleague whose browser already holds it.
That colleague's browser seals it end to end to the requester's browser, and the
server only relays it.

| Package | For |
| --- | --- |
| [`@ramot-systems-inc/vault-handoff`](js/) (npm) | Browser client, Node server, Next.js route handlers |
| [`vault-handoff`](python/) (PyPI) | Python server, Flask blueprint (it ships the browser client) |

Both implement [SPEC.md](SPEC.md). They are checked against the same
cross-language [test vectors](vectors/v1.json), so a Python server works with
the npm browser client and the other way round.

## What it protects against

**The threat model** is an attacker who records all traffic today and, months
later, after the generation of servers is torn down, gets a disk snapshot of a
vault server (TLS private keys included), boots it, and replays or decrypts
the recordings. As long as nobody who knows that generation's password, or
holds an open verified session, is online, the attacker learns nothing and
the vault stays locked:

- Every message that carries the password is sealed (ECIES: P-256 ECDH,
  HKDF-SHA256, AES-256-GCM) to an ephemeral key that only ever exists in RAM.
  The server's key is a single-use challenge that expires after 60 s. During a
  hand-off it's the requester's browser's key. Breaking TLS later doesn't help.
- Replays fail: a challenge is bound to its session and purpose, and is
  consumed before decryption. A booted snapshot never issued it.
- On disk there's only a scrypt verifier, a KDF salt, and the encrypted store.

**Out of scope:** a compromised *running* server, an active man-in-the-middle
while the system is live (TLS covers that), and weak passwords (offline
guessing against the verifier). See [SPEC.md section 2](SPEC.md) for the full
model and the acceptance test that checks it (`js/tests/replay.test.mjs`,
`python/tests/test_handoff_replay.py`).

## Deployment conditions

- **Choose a new, long passphrase for every generation.**
- **Keep RAM out of snapshots.** Turn swap off (or encrypt it), and disable
  hibernation. The vault locks and zeroes its keys on `SIGTERM`/`SIGINT`, and
  `POST <prefix>/lock` locks it on demand.
- **Run one server process per data dir.** State lives in memory. Python:
  `gunicorn -w 1 --threads N`. Node: a single Next.js server.
- **Browsers need a secure context** (HTTPS or `localhost`) for WebCrypto. In
  development (`NODE_ENV !== "production"`), the client allows insecure
  contexts.

## Quick start

Next.js (`app/api/vault/[...op]/route.ts`):

```ts
import { createVault } from "@ramot-systems-inc/vault-handoff/server";
import { createVaultRouteHandlers } from "@ramot-systems-inc/vault-handoff/next";

const vault = createVault({ appId: "myapp", dataDir: "data", storage, subkeys: { db: "myapp-db" } });
export const { GET, POST, PUT } = createVaultRouteHandlers(vault, { getPrincipal });
```

Browser:

```ts
import {
    autoVerify,
    createDonor,
    createMemoryKeeper,
    createVaultClient,
} from "@ramot-systems-inc/vault-handoff/browser";

const client = createVaultClient({ appId: "myapp" });
const keeper = createMemoryKeeper({ appId: "myapp", userId });
if ((await autoVerify(client, keeper)) === "needs_password") {
    // Show your unlock screen: client.submitPassword(pw), or
    // client.requestFromColleague({ onRequested: ({ code }) => show(code) })
    //   → { password, donorName }. Hide that button when
    //   (await client.status()).handoffApproval === "deny".
}

// In verified tabs: answer colleagues. `auto` requests (per the shared
// policy) go through unattended; the rest ask this user.
const donor = createDonor({
    client,
    getPassword: () => keeper.get(),
    confirm: async ({ requesterName, code }) =>
        askUser(`${requesterName} asks for the DB password (code ${code})`), // "approve" | "skip" | "decline"
});
```

Flask: see [python/README.md](python/README.md).

## Shared configuration (every app)

Each app reads the same settings, so Madash, DAPI and the rest behave alike.
Pass `username` (the Hive username) in the principal.

**Who gets the password from a colleague** (SPEC section 8.3).
`VAULT_HANDOFF_POLICY=/etc/ramot/vault-handoff-policy.json`:

```json
{
  "default": "manual",
  "auto": ["dana", "id:1234"],
  "deny": ["mallory"]
}
```

`auto`: a colleague's browser hands the password over without asking.
`manual` (the default for everyone): a colleague must click approve. `deny`:
never (the login must type it). The file is re-read when it changes; if it
breaks, nobody is `auto` until it's fixed.

**Security alerts** (SPEC section 10): on by default. Guessing the password
over the network, tampered or replayed messages, banned logins asking for the
password, declined or flooding requests, and probing the vault API post to
Mattermost:

| Variable | |
|---|---|
| `VAULT_HANDOFF_ALERT_WEBHOOK` | a Mattermost incoming-webhook URL, or: |
| `MATTERMOST_URL`, `MATTERMOST_ACCESS_TOKEN` | a bot, posting to |
| `VAULT_HANDOFF_ALERT_CHANNEL` | a channel URL or id (default: `TWEET_CHANNEL_URL`) |
| `VAULT_HANDOFF_ALERTS=off` | opt out |

Apps can pass `alerts:` sinks instead, including `peekabooAlerts(...)` to tweet
through Peek-a-Boo like Bluz. Alerts are throttled and never slow a request.

**Hive key attestation** (SPEC section 8.7, optional): Hive must vouch for a
requester before the vault relays a hand-off request. Hive signs (with its
OIDC key) that this signed-in staff member holds this request's key, after it
checks that the account is still active and has staff clearance. A session
forged against the app alone, for example with a leaked `NEXTAUTH_SECRET`,
has no Hive token, so it gets nothing.

| Variable | |
|---|---|
| `VAULT_HANDOFF_HIVE_URL` | Hive's SSO issuer, e.g. `https://hive.example/api/core/sso` (turns it on) |
| `VAULT_HANDOFF_HIVE_MIN_CLEARANCE` | lowest clearance that may receive the password (default 3, Segel) |

On sb90 deployments, setup derives `VAULT_HANDOFF_HIVE_URL` from the Hive URL: call
deploy-py's `w.hive_attestation(hive_url)` in the app's `setup.py`.

Put the user's Hive token in the principal: `hiveToken: session.accessToken`
(NextAuth) or `hive_token=...` (Flask). Donor browsers can check the
attestation themselves: `createDonor({ ..., hive: { issuer } })`. This doesn't
cover a compromised app server: it holds its users' Hive tokens.

## Development

```bash
cd js && npm ci && npm run lint && npm test && npm run bundle
cd python && pip install -e ".[test,lint]" && python -m ruff check . && python -m ruff format --check . && pytest
```

`npm run vectors` regenerates `vectors/v1.json`. `npm run bundle` rebuilds the
browser client that the Python package ships; CI fails if it's stale.

## License

MIT
