"""Hand-off relay, and the threat-model acceptance test (SPEC section 2):
record a whole generation's wire, boot a disk snapshot, replay everything."""

from __future__ import annotations

import base64
import json
from typing import Any

from conftest import NEW_PASSWORD, PASSWORD, principal, sealed_for, submit
from test_vault import raises

from vault_handoff import handle_request
from vault_handoff.protocol import handoff_context, password_field
from vault_handoff.seal import new_key_pair, open_sealed, seal


def handoff(vault, requester, donor, password: str) -> str:
    """The full hand-off as the browsers do it; returns what the requester decrypted."""
    mine = new_key_pair()
    req = vault.request_handoff(requester, mine.public_key)
    [open_req] = vault.list_handoffs(donor)
    sealed = seal(
        open_req["publicKey"],
        handoff_context(vault.app_id, open_req["id"], open_req["requesterUserId"]),
        {"password": password},
    )
    vault.answer_handoff(donor, open_req["id"], sealed)
    state = vault.poll_handoff(requester, req["id"])
    assert state["state"] == "answered"
    ctx = handoff_context(vault.app_id, req["id"], req["requesterUserId"])
    payload = open_sealed(mine.private_key, mine.public_key, ctx, state["answer"])
    return password_field(payload, "password")


def test_handoff_flow_and_relay_rules(make_vault) -> None:
    nudges = []
    vault, _, _, events = make_vault(nudge=lambda: nudges.append(1))
    a, b = principal(1), principal(2)
    submit(vault, a, PASSWORD, create=True)
    assert handoff(vault, b, a, PASSWORD) == PASSWORD
    submit(vault, b, PASSWORD)
    assert vault.is_verified(b.sid)
    assert nudges == [1]
    assert [e.action for e in events if e.action.startswith("handoff")] == [
        "handoff.requested",
        "handoff.answered",
    ]

    pub = new_key_pair().public_key
    with raises("forbidden"):
        vault.request_handoff(principal(3, can_share=False), pub)
    with raises("conflict"):
        vault.request_handoff(a, pub)
    with raises("invalid"):
        vault.request_handoff(principal(3), "not-a-key")
    req = vault.request_handoff(principal(3), pub)
    with raises("unverified"):
        vault.list_handoffs(principal(4))
    sealed = seal(
        pub, handoff_context("test-app", req["id"], "user-3"), {"password": "x"}
    )
    with raises("gone"):
        vault.answer_handoff(a, "nope", sealed)
    with raises("invalid"):
        vault.answer_handoff(a, req["id"], {**sealed, "iv": "AAAA"})
    assert vault.poll_handoff(principal(4), req["id"]) == {"state": "expired"}
    vault.answer_handoff(a, req["id"], sealed)
    with raises("conflict"):
        vault.answer_handoff(b, req["id"], sealed)
    assert vault.poll_handoff(principal(3), req["id"])["state"] == "answered"
    assert vault.poll_handoff(principal(3), req["id"]) == {"state": "expired"}

    vault.request_handoff(principal(5), pub)
    vault.lock()
    with raises("locked"):
        vault.request_handoff(principal(5), pub)


def encodings(password: str) -> list[str]:
    raw = password.encode()
    return [
        password,
        json.dumps(password)[1:-1],
        base64.b64encode(raw).decode(),
        base64.urlsafe_b64encode(raw).decode().rstrip("="),
        raw.hex(),
        password[4:16],
    ]


def assert_no_leak(haystack: str, where: str) -> None:
    for pw in (PASSWORD, NEW_PASSWORD):
        for form in encodings(pw):
            assert form not in haystack, f"{where} contains the password ({form})"


class Recorder:
    """Drives the vault through the HTTP binding and records the wire."""

    def __init__(self, vault) -> None:
        self.vault = vault
        self.wire: list[dict[str, Any]] = []

    def call(self, p, method: str, path: str, body: Any = None) -> Any:
        status, response = handle_request(
            self.vault, method, [s for s in path.split("/") if s], body, p
        )
        self.wire.append(
            {
                "principal": p,
                "method": method,
                "path": path,
                "request": json.dumps(body),
                "response": json.dumps(response),
            }
        )
        assert status == 200, response
        return response

    def sealed(self, p, purpose: str, payload: dict) -> dict:
        ch = self.call(p, "POST", "challenge", {"purpose": purpose})
        from vault_handoff.protocol import server_context

        ctx = server_context(self.vault.app_id, purpose, ch["id"])
        return {**seal(ch["publicKey"], ctx, payload), "challenge": ch["id"]}

    def submit(self, p, password: str, create: bool = False) -> Any:
        purpose = "create" if create else "submit"
        body = {
            "purpose": purpose,
            "sealed": self.sealed(p, purpose, {"password": password}),
        }
        return self.call(p, "POST", "submit", body)

    def handoff(self, requester, donor, password: str) -> str:
        mine = new_key_pair()
        req = self.call(requester, "POST", "handoff", {"publicKey": mine.public_key})
        [r] = self.call(donor, "GET", "handoff")
        ctx = handoff_context(self.vault.app_id, r["id"], r["requesterUserId"])
        sealed = seal(r["publicKey"], ctx, {"password": password})
        self.call(donor, "PUT", f"handoff/{r['id']}", {"sealed": sealed})
        state = self.call(requester, "GET", f"handoff/{req['id']}")
        ctx = handoff_context(self.vault.app_id, req["id"], req["requesterUserId"])
        opened = open_sealed(mine.private_key, mine.public_key, ctx, state["answer"])
        return opened["password"]


def test_recorded_generation_plus_snapshot_cannot_unlock(make_vault) -> None:
    vault, data, *_ = make_vault()
    rec = Recorder(vault)
    u1, u2, u3, u4 = (principal(n) for n in (1, 2, 3, 4))

    rec.submit(u1, PASSWORD, create=True)
    rec.submit(u2, PASSWORD)
    rec.submit(u3, rec.handoff(u3, u1, PASSWORD))
    vault.lock()  # a restart
    rec.submit(u2, PASSWORD)
    mid_life = make_vault.copy(data)
    rec.submit(u1, PASSWORD)
    rec.call(
        u1,
        "POST",
        "change",
        {
            "sealed": rec.sealed(
                u1, "change", {"current": PASSWORD, "next": NEW_PASSWORD}
            )
        },
    )
    rec.submit(u2, NEW_PASSWORD)
    rec.submit(u4, rec.handoff(u4, u2, NEW_PASSWORD))
    end_of_life = make_vault.copy(data)
    vault.lock()  # torn down: everybody gone

    assert len(rec.wire) > 20
    for w in rec.wire:
        assert_no_leak(w["request"], f"request {w['method']} {w['path']}")
        assert_no_leak(w["response"], f"response {w['method']} {w['path']}")

    for snapshot in (mid_life, end_of_life):
        files = sorted(p.name for p in snapshot.iterdir())
        assert files == ["dbkey.json", "store.fake", "store.side"]
        for f in files:
            assert_no_leak((snapshot / f).read_text("latin-1"), f)

        booted, *_ = make_vault(data_dir=snapshot)
        for w in rec.wire:
            _status, response = handle_request(
                booted,
                w["method"],
                [s for s in w["path"].split("/") if s],
                json.loads(w["request"]),
                w["principal"],  # even with every session cookie forged
            )
            body = json.dumps(response)
            assert '"unlocked": true' not in body and '"answered"' not in body
            assert '"changed": true' not in body
            if w["path"] == "submit":
                assert response["error"]["code"] == "gone", body
            if w["path"] == "change":
                assert response["error"]["code"] == "locked", body
        for p in (u1, u2, u3, u4):
            assert booted.status(p)["vault"] == "locked"
            assert not booted.status(p)["verified"]
        booted.close()

        # Sanity: the snapshot is a real copy; the password itself opens it.
        again, *_ = make_vault(data_dir=snapshot)
        pw = PASSWORD if snapshot == mid_life else NEW_PASSWORD
        assert submit(again, principal(9), pw)["unlocked"] is True
        again.close()


def test_sealed_for_helper_is_single_use(make_vault) -> None:
    vault, *_ = make_vault()
    s = sealed_for(vault, principal(1), "create", {"password": PASSWORD})
    vault.submit(principal(1), "create", s)
    with raises("gone"):
        vault.submit(principal(1), "create", s)
