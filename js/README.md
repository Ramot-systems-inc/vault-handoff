# @ramot-systems-inc/vault-handoff

The browser client, Node server and Next.js route handlers for
[vault-handoff](https://github.com/Ramot-systems-inc/vault-handoff): a
password-unlocked server vault, with forward-secret, end-to-end encrypted
password hand-off between logged-in browsers.

The app's data sits in a store (for example SQLCipher) encrypted under keys
derived from **one shared DB password**. Nothing ever writes that password
down: the server starts **locked** after every restart. A logged-in user either
types the password, or gets it from a colleague whose browser already holds it.
That colleague's browser seals it end to end to the requester's browser, and the
server only relays it.

Every message that carries the password is sealed to an ephemeral key that only
ever exists in RAM. A recording of today's traffic stays useless, even to
someone who later boots a disk snapshot of the server with its TLS keys. See
[SPEC.md](https://github.com/Ramot-systems-inc/vault-handoff/blob/master/SPEC.md)
for the protocol and the threat model. A Python/Flask server is on PyPI as
[`vault-handoff`](https://pypi.org/project/vault-handoff/), and it works with
this browser client.

## Install

```bash
npm install @ramot-systems-inc/vault-handoff
```

| Entry point                                | For                                                 |
| ------------------------------------------ | --------------------------------------------------- |
| `@ramot-systems-inc/vault-handoff/browser` | client, memory keeper (shared across tabs), donor   |
| `@ramot-systems-inc/vault-handoff/server`  | Node vault, framework-agnostic `handleVaultRequest` |
| `@ramot-systems-inc/vault-handoff/next`    | Next.js App Router catch-all route handlers         |

## Quick start

Next.js (`app/api/vault/[...op]/route.ts`):

```ts
import { createVault } from "@ramot-systems-inc/vault-handoff/server";
import { createVaultRouteHandlers } from "@ramot-systems-inc/vault-handoff/next";

const vault = createVault({
    appId: "myapp",
    dataDir: "data",
    storage,
    subkeys: { db: "myapp-db" },
});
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

## Deployment conditions

- **Choose a new, long passphrase for every generation.**
- **Keep RAM out of snapshots.** Turn swap off (or encrypt it), and disable
  hibernation. The vault locks and zeroes its keys on `SIGTERM`/`SIGINT`, and
  `POST <prefix>/lock` locks it on demand.
- **Run one server process per data dir.** State lives in memory, so use a
  single Next.js server.
- **Browsers need a secure context** (HTTPS or `localhost`) for WebCrypto. In
  development (`NODE_ENV !== "production"`), the client allows insecure
  contexts.

The shared hand-off policy, security alerts and optional Hive key attestation
are configured with environment variables. They're the same for every app; see
the [repository README](https://github.com/Ramot-systems-inc/vault-handoff#shared-configuration-every-app).

## License

MIT
