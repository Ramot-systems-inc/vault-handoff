from __future__ import annotations

from typing import Any

from conftest import PASSWORD, principal
from flask import Flask

from vault_handoff.flask import create_blueprint
from vault_handoff.protocol import server_context
from vault_handoff.seal import seal


def make_app(vault, who: dict[str, Any]) -> Flask:
    app = Flask(__name__)
    app.register_blueprint(create_blueprint(vault, lambda: who.get("p")))
    return app


def test_flask_routes_end_to_end(make_vault) -> None:
    vault, *_ = make_vault()
    who: dict[str, Any] = {"p": None}
    client = make_app(vault, who).test_client()

    r = client.get("/api/vault/status")
    assert r.status_code == 401
    assert r.get_json()["error"]["code"] == "unauthenticated"
    assert r.headers["Cache-Control"] == "no-store"

    who["p"] = principal(1)
    assert client.get("/api/vault/status").get_json()["vault"] == "not_initialized"
    ch = client.post("/api/vault/challenge", json={"purpose": "create"}).get_json()
    sealed = seal(
        ch["publicKey"],
        server_context("test-app", "create", ch["id"]),
        {"password": PASSWORD},
    )
    r = client.post(
        "/api/vault/submit",
        json={"purpose": "create", "sealed": {**sealed, "challenge": ch["id"]}},
    )
    assert r.status_code == 200, r.get_json()
    assert r.get_json() == {"unlocked": True, "created": True}
    assert client.get("/api/vault/status").get_json()["verified"] is True

    assert client.get("/api/vault/nope").status_code == 404
    assert client.post("/api/vault/submit", data="not json").status_code == 400
    assert client.post("/api/vault/lock").get_json() == {"locked": True}


def test_flask_serves_the_browser_bundle(make_vault) -> None:
    vault, *_ = make_vault()
    client = make_app(vault, {"p": principal(1)}).test_client()
    r = client.get("/api/vault/static/vault-handoff.browser.mjs")
    assert r.status_code == 200
    assert b"vault-handoff/v1" in r.data
