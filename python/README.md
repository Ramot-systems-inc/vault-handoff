# vault-handoff (Python)

Server side of [vault-handoff](https://github.com/Ramot-systems-inc/vault-handoff)
for Flask and other WSGI apps. Your data lives in a store encrypted under a key
derived from one shared DB password. The password is never written anywhere:
the server starts **locked** after every restart, and a logged-in user unlocks
it by typing the password, or gets it end-to-end encrypted from a colleague's
browser that already holds it.

Every message that carries the password is sealed to an ephemeral key that only
ever exists in RAM, so a recording of today's traffic stays useless even to
someone who later boots a disk snapshot of the server with its TLS keys. See
[SPEC.md](https://github.com/Ramot-systems-inc/vault-handoff/blob/master/SPEC.md)
for the protocol and the threat model.

## Install

```bash
pip install "vault-handoff[flask]"
```

## Use

```python
from vault_handoff import Principal, Vault, WrongKeyError
from vault_handoff.flask import create_blueprint


class SqlCipherStore:
    """Your encrypted store. Copy the keys you keep: the vault zeroes its buffers."""

    def __init__(self, path):
        self.path = path

    def exists(self):
        return self.path.exists()

    def open(self, keys, *, create):
        conn = sqlcipher3.connect(self.path)
        conn.execute(f"PRAGMA key = \"x'{bytes(keys['db']).hex()}'\"")
        try:
            conn.execute("SELECT count(*) FROM sqlite_master")
        except sqlcipher3.DatabaseError:
            conn.close()
            raise WrongKeyError() from None
        return conn

    def rekey(self, conn, next_keys):
        conn.execute(f"PRAGMA rekey = \"x'{bytes(next_keys['db']).hex()}'\"")

    def close(self, conn):
        conn.close()


vault = Vault(
    app_id="myapp",
    data_dir="data",
    storage=SqlCipherStore(Path("data/app.db")),
    subkeys={"db": "myapp-db"},
    allow_create=True,  # the first login chooses the password
)


def current_principal():
    if not current_user.is_authenticated:
        return None
    return Principal(
        sid=session["sid"],
        user_id=current_user.id,
        name=current_user.name,
        can_share=current_user.is_staff,
        username=current_user.username,  # what the hand-off policy matches
        hive_token=session.get("hive_token"),  # only with Hive key attestation
    )


app.register_blueprint(create_blueprint(vault, current_principal))
```

Routes go under `/api/vault`, and the browser client under
`/api/vault/static/vault-handoff.browser.mjs` (the same code as the npm
package's `@ramot-systems-inc/vault-handoff/browser`).

In request handlers, `vault.require_handle()` returns the open store, or raises
`VaultError("locked")`. `vault.is_verified(sid)` tells whether this login has
entered (or received) the password since the last unlock.

The hand-off policy and security alerts are configured from the environment,
the same way for every app (see the repository README): `Vault(...,
handoff_policy=..., alerts=...)` overrides them, and `alerts=False` turns
alerts off. Alerts go out on a background thread. Behind a proxy that doesn't
set `X-Real-IP` or `X-Forwarded-For`, pass `create_blueprint(..., get_ip=...)`.

## Run one process

The vault keeps its keys and sessions in memory, so run a single process
(threads are fine): `gunicorn -w 1 --threads 8 app:app`. A second process on the
same data directory refuses to start.

## Hosts

Turn swap off (or encrypt it), and disable hibernation: memory of an unlocked
server holds the keys. The vault locks and zeroes its keys on `SIGTERM` and
`SIGINT`, and `POST /api/vault/lock` locks it on demand (for example before a
snapshot).
