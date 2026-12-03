"""Flask binding: a Blueprint serving the HTTP routes (SPEC section 9) and
the prebuilt browser client.

    from vault_handoff import Principal, Vault
    from vault_handoff.flask import create_blueprint

    vault = Vault(app_id="myapp", data_dir="data", storage=..., subkeys={"db": "myapp-db"})

    def current_principal():
        user = flask_login.current_user
        if not user.is_authenticated:
            return None
        return Principal(sid=session["sid"], user_id=user.id, name=user.name, can_share=True)

    app.register_blueprint(create_blueprint(vault, current_principal))

The browser client is then at ``/api/vault/static/vault-handoff.browser.mjs``.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from flask import Blueprint, Response, request

from .http import NO_STORE_HEADERS, handle_request
from .protocol import Principal
from .vault import Vault

MAX_BODY_BYTES = 64 * 1024


def default_ip() -> str | None:
    real = request.headers.get("X-Real-IP", "").strip()
    if real:
        return real
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return forwarded or request.remote_addr


def create_blueprint(
    vault: Vault[Any],
    get_principal: Callable[[], Principal | None],
    *,
    url_prefix: str = "/api/vault",
    name: str = "vault_handoff",
    get_ip: Callable[[], str | None] | None = None,
) -> Blueprint:
    """``get_ip``: the client's address for security alerts. Default:
    ``X-Real-IP``, else the first ``X-Forwarded-For`` entry, else the socket
    peer. Override it if your proxy sets something else."""
    bp = Blueprint(
        name,
        __name__,
        url_prefix=url_prefix,
        static_folder="static",
        static_url_path="/static",
    )

    @bp.route("/<path:subpath>", methods=["GET", "POST", "PUT"])
    def vault_route(subpath: str) -> Response:
        body: Any = None
        if request.method != "GET":
            raw = request.get_data(cache=False)
            if raw:
                if len(raw) > MAX_BODY_BYTES:
                    body = None
                else:
                    try:
                        body = json.loads(raw)
                    except ValueError:
                        body = None
        status, payload = handle_request(
            vault,
            request.method,
            [s for s in subpath.split("/") if s],
            body,
            get_principal(),
            (get_ip or default_ip)(),
        )
        return Response(json.dumps(payload), status=status, headers=NO_STORE_HEADERS)

    return bp
