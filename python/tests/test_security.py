"""The shared hand-off policy, the verification code and security alerts
(SPEC sections 8.3-8.5 and 10)."""

from __future__ import annotations

import json
import os
import re
from typing import Any

import pytest
from conftest import PASSWORD, Clock, principal, sealed_for, submit
from flask import Flask

from vault_handoff import (
    alerts_from_env,
    approval_for,
    format_security_alert,
    handle_request,
    handoff_code,
    markdown_code_span,
    mattermost_bot_alerts,
    mattermost_webhook_alerts,
    parse_handoff_policy,
    peekaboo_alerts,
)
from vault_handoff.alerts import Alerter, SecurityEvent
from vault_handoff.flask import create_blueprint
from vault_handoff.protocol import VaultError, handoff_context, server_context
from vault_handoff.seal import new_key_pair, seal


def kinds(alerts: list[Any]) -> list[str]:
    return [a.kind for a in alerts]


def unlocked(make_vault, **options: Any):
    vault, *_rest = make_vault(**options)
    submit(vault, principal(1), PASSWORD, create=True)
    alerts = make_vault.alerts_of(vault)
    alerts.clear()
    return vault, alerts


class _Code:
    """``with code("gone"):`` expects a VaultError with that code."""

    def __init__(self, c: str) -> None:
        self.c = c

    def __enter__(self) -> None:
        return None

    def __exit__(self, kind: object, error: object, tb: object) -> bool:
        assert isinstance(error, VaultError), f"expected VaultError({self.c})"
        assert error.code == self.c, f"{error.code} != {self.c}"
        return True


def code(c: str) -> _Code:
    return _Code(c)


# --- policy ----------------------------------------------------------------------


def test_policy_precedence_case_and_ids() -> None:
    policy = parse_handoff_policy(
        {
            "default": "manual",
            "auto": ["Dana", "id:7", "both"],
            "manual": ["both"],
            "deny": ["id:42", "Mallory"],
        }
    )
    assert approval_for(policy, "1", "dana") == "auto"
    assert approval_for(policy, "7", None) == "auto"
    assert approval_for(policy, "2", "BOTH") == "manual"
    assert approval_for(policy, "42", "dana") == "deny"
    assert approval_for(policy, "3", "mallory") == "deny"
    assert approval_for(policy, "4", "someone") == "manual"
    assert approval_for(parse_handoff_policy({}), "1", None) == "manual"
    for bad in (
        [],
        {"default": "maybe"},
        {"auto": "dana"},
        {"auto": [""]},
        {"allow": []},
    ):
        with pytest.raises((TypeError, ValueError)):
            parse_handoff_policy(bad)


def test_policy_file_shared_reloaded_fails_closed(make_vault, tmp_path) -> None:
    file = tmp_path / "handoff-policy.json"
    file.write_text(json.dumps({"auto": ["staff2"], "deny": ["staff3"]}))
    vault, _ = unlocked(make_vault, env={"VAULT_HANDOFF_POLICY": str(file)})
    assert vault.status(principal(2))["handoffApproval"] == "auto"
    assert vault.status(principal(3))["handoffApproval"] == "deny"
    assert vault.status(principal(4))["handoffApproval"] == "manual"
    assert vault.status(principal(5, can_share=False))["handoffApproval"] == "deny"

    st = file.stat()
    file.write_text(json.dumps({"default": "auto"}))
    os.utime(file, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
    assert vault.status(principal(3))["handoffApproval"] == "auto"

    file.write_text("{ broken")
    os.utime(file, ns=(st.st_atime_ns, st.st_mtime_ns + 10_000_000_000))
    assert vault.status(principal(2))["handoffApproval"] == "manual"

    with pytest.raises(OSError):
        make_vault(env={"VAULT_HANDOFF_POLICY": str(tmp_path / "nope.json")})


def test_denied_login_cannot_ask_and_staff_hear(make_vault) -> None:
    vault, alerts = unlocked(make_vault, handoff_policy={"deny": ["staff2"]})
    with code("forbidden"):
        vault.request_handoff(principal(2), new_key_pair().public_key)
    assert kinds(alerts) == ["handoff_denied"]
    assert alerts[0].username == "staff2"


def test_donors_see_approval_and_later_deny_hides(make_vault) -> None:
    current = {"p": parse_handoff_policy({"auto": ["staff2"]})}
    vault, _ = unlocked(make_vault, handoff_policy=lambda: current["p"])
    pub = new_key_pair().public_key
    vault.request_handoff(principal(2), pub)
    vault.request_handoff(principal(3), pub)
    approvals = {
        r["requesterUsername"]: r["approval"] for r in vault.list_handoffs(principal(1))
    }
    assert approvals == {"staff2": "auto", "staff3": "manual"}
    current["p"] = parse_handoff_policy({"deny": ["staff2"]})
    assert [r["requesterUsername"] for r in vault.list_handoffs(principal(1))] == [
        "staff3"
    ]


def test_decline_closes_request_and_alerts_about_requester(make_vault) -> None:
    vault, alerts = unlocked(make_vault)
    events: list[Any] = []
    vault._audit = events.append
    r = vault.request_handoff(principal(2), new_key_pair().public_key)
    assert vault.decline_handoff(principal(1), r["id"]) == {"declined": True}
    assert vault.list_handoffs(principal(1)) == []
    with code("gone"):
        vault.decline_handoff(principal(1), r["id"])
    assert vault.poll_handoff(principal(2), r["id"]) == {"state": "declined"}
    assert vault.poll_handoff(principal(2), r["id"]) == {"state": "expired"}
    assert kinds(alerts) == ["handoff_declined"]
    assert alerts[0].user_id == "user-2"
    assert "User 1" in alerts[0].detail
    assert any(e.action == "handoff.declined" for e in events)


def test_verification_code_matches_js_rule() -> None:
    a, b = new_key_pair().public_key, new_key_pair().public_key
    assert re.fullmatch(r"\d{3} \d{3}", handoff_code(a))
    assert handoff_code(a) == handoff_code(a)
    assert handoff_code(a) != handoff_code(b)
    with code("invalid"):
        handoff_code("not-a-key")


# --- alerts from the vault -----------------------------------------------------------


def test_password_guessing_alerts_once_then_throttled(make_vault) -> None:
    vault, alerts = unlocked(make_vault)
    guesser = principal(2, ip="10.0.0.66")
    for i in range(5):
        with code("forbidden"):
            submit(vault, guesser, f"guess {i} xxxxxx")
    assert kinds(alerts) == ["password_guessing"]
    assert alerts[0].ip == "10.0.0.66"
    with code("rate_limited"):
        submit(vault, guesser, PASSWORD)
    assert kinds(alerts) == ["password_guessing"]  # same login, same kind: held back


def test_tampering_and_challenge_misuse_are_loud(make_vault) -> None:
    vault, alerts = unlocked(make_vault)
    p2 = principal(2)
    ch = vault.issue_challenge(p2, "submit")
    sealed = seal(
        ch["publicKey"],
        server_context("other-app", "submit", ch["id"]),
        {"password": PASSWORD},
    )
    with code("invalid"):
        vault.submit(p2, "submit", {**sealed, "challenge": ch["id"]})
    assert kinds(alerts) == ["tampered_message"]

    other = sealed_for(vault, principal(3), "submit", {"password": PASSWORD})
    with code("gone"):
        vault.submit(p2, "submit", other)
    with code("gone"):
        vault.submit(principal(4), "submit", {**other, "challenge": "never"})
    with code("invalid"):
        vault.submit(principal(5), "submit", {"nothing": True})
    with code("invalid"):
        vault.issue_challenge(principal(6), "steal")
    assert kinds(alerts) == [
        "tampered_message",
        "challenge_misuse",
        "challenge_misuse",
        "tampered_message",
        "tampered_message",
    ]


def test_expired_challenge_is_not_an_alert(make_vault) -> None:
    clock = Clock()
    vault, alerts = unlocked(make_vault, now=clock)
    sealed = sealed_for(vault, principal(2), "submit", {"password": PASSWORD})
    clock.advance(60_001)
    with code("gone"):
        vault.submit(principal(2), "submit", sealed)
    assert alerts == []


def test_handoff_abuse_kinds(make_vault) -> None:
    vault, alerts = unlocked(make_vault, max_handoff_requests=3)
    pub = new_key_pair().public_key
    r = vault.request_handoff(principal(2), pub)
    sealed = seal(
        pub, handoff_context("test-app", r["id"], "user-2"), {"password": "x"}
    )

    assert vault.poll_handoff(principal(3), r["id"]) == {"state": "expired"}
    with code("unverified"):
        vault.answer_handoff(principal(3), r["id"], sealed)
    with code("invalid"):
        vault.answer_handoff(principal(1), r["id"], {"iv": 1})
    with code("unverified"):
        vault.lock_by(principal(5))
    with code("forbidden"):
        vault.request_handoff(principal(4, can_share=False), pub)
    status, _ = handle_request(
        vault, "DELETE", ["handoff", r["id"]], None, principal(3)
    )
    assert status == 404
    assert kinds(alerts) == [
        "handoff_probe",
        "unauthorized_action",
        "tampered_message",
        "unauthorized_action",
        "unauthorized_action",
        "unknown_route",
    ]
    # The probe alert names the prober, not the login it probed.
    assert alerts[0].user_id == "user-3"

    alerts.clear()
    vault.request_handoff(principal(2), pub)
    vault.request_handoff(principal(2), pub)
    with code("rate_limited"):
        vault.request_handoff(principal(2), pub)
    assert kinds(alerts) == ["handoff_flood"]


def test_flask_decline_route_and_client_address(make_vault) -> None:
    vault, alerts = unlocked(make_vault)
    who: dict[str, Any] = {"p": principal(2)}
    app = Flask(__name__)
    app.register_blueprint(create_blueprint(vault, lambda: who["p"]))
    client = app.test_client()
    r = client.post("/api/vault/handoff", json={"publicKey": new_key_pair().public_key})
    rid = r.get_json()["id"]
    who["p"] = principal(1)
    r = client.post(f"/api/vault/handoff/{rid}/decline", json={})
    assert r.get_json() == {"declined": True}
    who["p"] = principal(2)
    assert client.get(f"/api/vault/handoff/{rid}").get_json() == {"state": "declined"}

    alerts.clear()
    who["p"] = principal(3)
    r = client.post(
        "/api/vault/nope/a/b/c",
        json={},
        headers={"X-Forwarded-For": "10.9.8.7, 172.16.0.1"},
    )
    assert r.status_code == 404
    assert alerts[0].kind == "unknown_route"
    assert alerts[0].ip == "10.9.8.7"


# --- the alerter and its sinks ---------------------------------------------------------


class _Who:
    def __init__(self, user_id: str, name: str = "x") -> None:
        self.user_id = user_id
        self.name = name


def test_alerter_throttles_caps_and_reports_suppressed() -> None:
    t = {"now": 0}
    sent: list[SecurityEvent] = []
    alert = Alerter("app", sent.append, lambda: t["now"], background=False)
    eve = _Who("u1", "Eve")
    alert("password_guessing", eve, "a")
    alert("password_guessing", eve, "b")
    alert("tampered_message", eve, "c")
    t["now"] += 5 * 60_000
    alert("password_guessing", eve, "d")
    assert [e.detail for e in sent] == ["a", "c", "d"]

    sent.clear()
    t["now"] = 10 * 60 * 60_000
    for i in range(40):
        alert("unknown_route", _Who(f"u{i}"), str(i))
    assert len(sent) == 30
    t["now"] += 10 * 60_000
    alert("unknown_route", _Who("late"), "late")
    assert sent[-1].suppressed == 10

    long: list[SecurityEvent] = []
    Alerter("app", long.append, lambda: 0, background=False)(
        "unknown_route", None, "x" * 1000
    )
    assert len(long[0].detail) <= 301


def test_alerter_failing_sink_never_raises() -> None:
    def broken(_event: SecurityEvent) -> None:
        raise RuntimeError("mattermost down")

    Alerter("app", broken, lambda: 0, background=False)("unknown_route", None, "x")
    Alerter("app", broken, lambda: 0)("unknown_route", None, "x")  # on the worker


def test_alert_text_keeps_attacker_input_in_code_spans() -> None:
    assert markdown_code_span("a`b") == "``a`b``"
    assert markdown_code_span("`x") == "`` `x ``"
    assert markdown_code_span("line1\n\nline2") == "`line1 line2`"
    text = format_security_alert(
        SecurityEvent(
            kind="unknown_route",
            app_id="madash",
            at=0,
            user_id="7",
            username="eve",
            name="Eve ``` @all [click](http://evil)",
            ip="1.2.3.4\n@channel",
            detail="GET /x```\n@all",
        )
    )
    span = re.compile(r"(`+)(?:(?!\1).)*?\1")
    for line in text.split("\n"):
        outside = span.sub("", line)
        assert not re.search(r"@all|@channel|evil", outside), line
    assert "Vault API probing" in text


class FakePoster:
    def __init__(self, responses: list[tuple[int, Any]]) -> None:
        self.responses = responses
        self.calls: list[dict[str, Any]] = []

    def __call__(
        self, url: str, headers: dict[str, str], body: bytes | None, method: str
    ) -> tuple[int, bytes]:
        self.calls.append(
            {"url": url, "headers": headers, "body": body, "method": method}
        )
        status, payload = self.responses.pop(0) if self.responses else (200, {})
        return status, json.dumps(payload).encode()


EVENT = SecurityEvent(
    kind="handoff_denied", app_id="dapi", at=0, user_id="9", detail="d"
)


def test_sinks_webhook_bot_peekaboo() -> None:
    hook = FakePoster([])
    mattermost_webhook_alerts("https://chat/hooks/abc", poster=hook)(EVENT)
    assert hook.calls[0]["url"] == "https://chat/hooks/abc"
    assert "Banned login" in json.loads(hook.calls[0]["body"])["text"]

    bot = FakePoster([(200, {"id": "c" * 26})])
    sink = mattermost_bot_alerts(
        server_url="https://chat/",
        token="tok",
        channel="https://chat.example/staff/channels/security",
        poster=bot,
    )
    sink(EVENT)
    sink(EVENT)
    assert [c["url"] for c in bot.calls] == [
        "https://chat/api/v4/teams/name/staff/channels/name/security",
        "https://chat/api/v4/posts",
        "https://chat/api/v4/posts",
    ]
    assert bot.calls[1]["headers"]["Authorization"] == "Bearer tok"
    assert json.loads(bot.calls[1]["body"])["channel_id"] == "c" * 26

    pab = FakePoster([(200, {"status": 0}), (200, {"status": -1})])
    tweet = peekaboo_alerts(
        url="https://pab", get_access_token=lambda: "hive", poster=pab
    )
    tweet(EVENT)
    assert pab.calls[0]["url"] == "https://pab/api/tweet/student"
    assert pab.calls[0]["headers"]["Authorization"] == "Bearer hive"
    assert json.loads(pab.calls[0]["body"])["commander"] == "vault-handoff"
    with pytest.raises(RuntimeError, match="Peek-a-Boo"):
        tweet(EVENT)

    with pytest.raises(RuntimeError, match="500"):
        mattermost_webhook_alerts("https://x", poster=FakePoster([(500, "nope")]))(
            EVENT
        )


def test_alerts_from_env() -> None:
    assert alerts_from_env({"VAULT_HANDOFF_ALERTS": "off"}) is None
    assert alerts_from_env({}) == []
    assert len(alerts_from_env({"VAULT_HANDOFF_ALERT_WEBHOOK": "https://h"}) or []) == 1
    env = {
        "MATTERMOST_URL": "https://chat",
        "MATTERMOST_ACCESS_TOKEN": "t",
        "TWEET_CHANNEL_URL": "https://chat/team/channels/staff",
    }
    assert len(alerts_from_env(env) or []) == 1
    assert alerts_from_env({"MATTERMOST_URL": "https://chat"}) == []
