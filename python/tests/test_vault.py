from __future__ import annotations

import json

import pytest
from conftest import (
    FAST_KDF,
    NEW_PASSWORD,
    PASSWORD,
    Clock,
    principal,
    sealed_for,
    submit,
)

from vault_handoff import VaultError
from vault_handoff.kdf import derive_keys, new_key_file, write_json_atomic
from vault_handoff.protocol import server_context
from vault_handoff.seal import seal


def raises(c: str):
    """pytest.raises(VaultError) that also checks the error code."""

    class _Ctx:
        def __enter__(self):
            self.ctx = pytest.raises(VaultError)
            self.info = self.ctx.__enter__()
            return self.info

        def __exit__(self, *exc):
            result = self.ctx.__exit__(*exc)
            assert self.info.value.code == c, (
                f"expected {c}, got {self.info.value.code}"
            )
            return result

    return _Ctx()


def test_create_lock_unlock(make_vault) -> None:
    vault, data, storage, events = make_vault()
    a = principal(1)
    assert vault.status(a)["vault"] == "not_initialized"
    with raises("invalid"):
        submit(vault, a, "short", create=True)
    assert submit(vault, a, PASSWORD, create=True) == {
        "unlocked": True,
        "created": True,
    }
    assert vault.status(a) == {
        "vault": "ok",
        "verified": True,
        "canShare": True,
        "colleaguesVerified": 0,
        "needsRefresh": False,
        "handoffApproval": "manual",
    }
    key_file = json.loads((data / "dbkey.json").read_text())
    assert sorted(key_file) == ["kdf", "salt_kdf", "verifier", "version"]
    assert PASSWORD not in (data / "dbkey.json").read_text()
    with raises("conflict"):
        submit(vault, a, PASSWORD, create=True)

    vault.lock()
    assert vault.status(a)["vault"] == "locked"
    assert submit(vault, a, PASSWORD) == {"unlocked": True, "created": False}
    assert storage.calls == ["create", "close", "open"]
    assert [e.action for e in events] == [
        "vault.created",
        "vault.locked",
        "vault.unlocked",
    ]


def test_second_login_verifies_and_rate_limit(make_vault) -> None:
    clock = Clock()
    vault, *_ = make_vault(now=clock)
    submit(vault, principal(1), PASSWORD, create=True)
    b = principal(2)
    assert vault.status(b)["colleaguesVerified"] == 1
    for _ in range(5):
        with raises("forbidden"):
            submit(vault, b, "nope nope nope")
    with raises("rate_limited") as info:
        submit(vault, b, PASSWORD)
    assert info.value.retry_after_ms > 0
    submit(vault, principal(3), PASSWORD)  # another user isn't affected
    clock.advance(15 * 60_000 + 1)
    assert submit(vault, b, PASSWORD) == {"unlocked": False, "created": False}


def test_challenges_single_use_per_session_purpose_ttl(make_vault) -> None:
    clock = Clock()
    vault, *_ = make_vault(now=clock)
    a, b = principal(1), principal(2)
    sealed = sealed_for(vault, a, "create", {"password": PASSWORD})
    vault.submit(a, "create", sealed)
    with raises("gone"):
        vault.submit(a, "create", sealed)  # replay

    other = sealed_for(vault, b, "submit", {"password": PASSWORD})
    with raises("gone"):
        vault.submit(a, "submit", other)  # another session's
    with raises("gone"):
        vault.submit(b, "submit", other)  # consumed by the failed attempt

    wrong = sealed_for(vault, a, "change", {"password": PASSWORD})
    with raises("gone"):
        vault.submit(a, "submit", wrong)

    late = sealed_for(vault, b, "submit", {"password": PASSWORD})
    clock.advance(60_001)
    with raises("gone"):
        vault.submit(b, "submit", late)

    ch = vault.issue_challenge(b, "submit")
    foreign = seal(
        ch["publicKey"],
        server_context("other-app", "submit", ch["id"]),
        {"password": PASSWORD},
    )
    with raises("invalid"):
        vault.submit(b, "submit", {**foreign, "challenge": ch["id"]})

    with raises("invalid"):
        vault.issue_challenge(a, "steal")
    with raises("refresh"):
        vault.issue_challenge(principal(1, sid=None), "submit")
    with raises("unauthenticated"):
        vault.issue_challenge(None, "submit")


def test_at_most_8_challenges_per_session(make_vault) -> None:
    vault, *_ = make_vault()
    a = principal(1)
    first = sealed_for(vault, a, "submit", {"password": PASSWORD})
    for _ in range(8):
        vault.issue_challenge(a, "submit")
    with raises("gone"):
        vault.submit(a, "submit", first)


def test_create_refused_when_disabled_or_orphan_store(make_vault) -> None:
    vault, *_ = make_vault(allow_create=False)
    with raises("forbidden"):
        submit(vault, principal(1), PASSWORD, create=True)
    vault2, _, storage, _ = make_vault()
    storage.file.write_text("orphan")
    with raises("conflict"):
        submit(vault2, principal(1), PASSWORD, create=True)


def test_wizard_key_file_creates_store_on_unlock(make_vault) -> None:
    created = []
    vault, data, *_ = make_vault(
        allow_create=False, on_created=lambda _h, actor: created.append(actor)
    )
    write_json_atomic(data / "dbkey.json", new_key_file(PASSWORD, FAST_KDF).to_json())
    assert vault.status(principal(1))["vault"] == "locked"
    assert submit(vault, principal(1), PASSWORD) == {"unlocked": True, "created": True}
    assert created == ["User 1"]


def test_earlier_madash_key_file_format(make_vault) -> None:
    vault, data, storage, _ = make_vault()
    file = new_key_file(PASSWORD, FAST_KDF)
    keys = derive_keys(PASSWORD, file.salt, FAST_KDF, {"db": "test-db", "files": "x"})
    storage.open(keys, create=True)
    (data / "dbkey.json").write_text(
        json.dumps(
            {
                "version": 1,
                "kdf": file.kdf.as_dict(),
                "saltKdf": file.salt_kdf,
                "verifier": file.verifier,
                "createdAt": "2026-01-01",
            }
        )
    )
    assert submit(vault, principal(1), PASSWORD) == {"unlocked": True, "created": False}


def change(vault, p, current, nxt):
    return vault.change(
        p, sealed_for(vault, p, "change", {"current": current, "next": nxt})
    )


def test_change_password(make_vault) -> None:
    vault, _, storage, events = make_vault()
    a, b = principal(1), principal(2)
    submit(vault, a, PASSWORD, create=True)
    submit(vault, b, PASSWORD)
    with raises("unverified"):
        change(vault, principal(3), PASSWORD, NEW_PASSWORD)
    with raises("forbidden"):
        change(vault, a, "not the password", NEW_PASSWORD)
    with raises("invalid"):
        change(vault, a, PASSWORD, "short")
    with raises("invalid"):
        change(vault, a, PASSWORD, PASSWORD)
    assert change(vault, a, PASSWORD, NEW_PASSWORD) == {"changed": True}
    assert vault.is_verified(a.sid)
    assert not vault.is_verified(b.sid)
    with raises("forbidden"):
        submit(vault, b, PASSWORD)
    submit(vault, b, NEW_PASSWORD)
    assert storage.calls[-3:] == ["prepare", "rekey", "commit"]
    assert any(e.action == "vault.password_changed" for e in events)
    vault.lock()
    with raises("forbidden"):
        submit(vault, a, PASSWORD)
    submit(vault, a, NEW_PASSWORD)


# --- crash recovery (SPEC section 6.4) ------------------------------------------------


def crash_setup(make_vault):
    vault, data, storage, _ = make_vault()
    submit(vault, principal(1), PASSWORD, create=True)
    vault.lock()
    old = json.loads((data / "dbkey.json").read_text())
    nxt = new_key_file(NEW_PASSWORD, FAST_KDF)
    keys = derive_keys(
        NEW_PASSWORD, nxt.salt, FAST_KDF, {"db": "test-db", "files": "test-files"}
    )
    (data / "dbkey.pending.json").write_text(
        json.dumps({"old": old, "next": nxt.to_json()})
    )
    (data / "store.side.new").write_text("re-encrypted")
    return vault, data, storage, nxt, keys


def test_crash_before_rekey_rolls_back(make_vault) -> None:
    vault, data, storage, *_ = crash_setup(make_vault)
    with raises("forbidden"):
        submit(vault, principal(1), NEW_PASSWORD)
    submit(vault, principal(1), PASSWORD)
    assert "rollback" in storage.calls
    assert not (data / "dbkey.pending.json").exists()
    assert not (data / "store.side.new").exists()


def test_crash_after_rekey_before_key_file(make_vault) -> None:
    vault, data, storage, nxt, keys = crash_setup(make_vault)
    storage.force_key(keys["db"])
    with raises("pending_change"):
        submit(vault, principal(1), PASSWORD)
    submit(vault, principal(1), NEW_PASSWORD)
    assert json.loads((data / "dbkey.json").read_text())["verifier"] == nxt.verifier
    assert "commit" in storage.calls
    assert (data / "store.side").read_text() == "re-encrypted"
    vault.lock()
    submit(vault, principal(1), NEW_PASSWORD)


def test_crash_after_key_file(make_vault) -> None:
    vault, data, storage, nxt, keys = crash_setup(make_vault)
    storage.force_key(keys["db"])
    write_json_atomic(data / "dbkey.json", nxt.to_json())
    submit(vault, principal(1), NEW_PASSWORD)
    assert "commit" in storage.calls
    assert (data / "store.side").read_text() == "re-encrypted"


def test_earlier_madash_pending_file(make_vault) -> None:
    vault, data, storage, nxt, keys = crash_setup(make_vault)
    (data / "dbkey.pending.json").write_text(json.dumps(nxt.to_json()))
    storage.force_key(keys["db"])
    submit(vault, principal(1), NEW_PASSWORD)
    assert not (data / "dbkey.pending.json").exists()


def test_lock_by_and_unlock_hooks(make_vault) -> None:
    vault, *_ = make_vault()
    runs = []
    vault.on_unlocked(lambda: runs.append(1))
    submit(vault, principal(1), PASSWORD, create=True)
    with raises("unverified"):
        vault.lock_by(principal(2))
    assert vault.lock_by(principal(1)) == {"locked": True}
    assert vault.handle is None
    with raises("locked"):
        vault.require_handle()
    submit(vault, principal(1), PASSWORD)
    assert len(runs) == 2


def test_one_process_per_data_dir(make_vault) -> None:
    _, data, *_ = make_vault(process_lock=True)
    with pytest.raises(RuntimeError, match="Another process"):
        make_vault(data_dir=data, process_lock=True)
