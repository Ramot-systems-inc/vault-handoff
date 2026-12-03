"""The HTTP binding (SPEC section 9), framework-agnostic: method, path
segments below the mount prefix, parsed JSON body and principal in; status
and JSON body out. ``flask.py`` wraps it; any WSGI framework can."""

from __future__ import annotations

import logging
from collections.abc import Sequence
from typing import Any

from .protocol import Principal, VaultError
from .vault import Vault

log = logging.getLogger("vault_handoff")

NO_STORE_HEADERS = {"Cache-Control": "no-store", "Content-Type": "application/json"}


def _field(body: Any, key: str) -> Any:
    return body.get(key) if isinstance(body, dict) else None


def _route(
    vault: Vault[Any],
    method: str,
    path: Sequence[str],
    body: Any,
    p: Principal | None,
) -> Any:
    head = path[0] if path else ""
    rid = path[1] if len(path) > 1 else None
    if len(path) > 2:
        raise VaultError("not_found", "Unknown route")
    key = f"{method.upper()} {head}{'' if rid is None else '/:id'}"
    if p is None:
        raise VaultError("unauthenticated", "Log in first")
    if key == "GET status":
        return vault.status(p)
    if key == "POST challenge":
        return vault.issue_challenge(p, _field(body, "purpose"))
    if key == "POST submit":
        return vault.submit(p, _field(body, "purpose"), _field(body, "sealed"))
    if key == "POST change":
        return vault.change(p, _field(body, "sealed"))
    if key == "POST lock":
        return vault.lock_by(p)
    if key == "POST handoff":
        return vault.request_handoff(p, _field(body, "publicKey"))
    if key == "GET handoff":
        return vault.list_handoffs(p)
    if key == "GET handoff/:id":
        return vault.poll_handoff(p, rid or "")
    if key == "PUT handoff/:id":
        return vault.answer_handoff(p, rid or "", _field(body, "sealed"))
    raise VaultError("not_found", "Unknown route")


def handle_request(
    vault: Vault[Any],
    method: str,
    path: Sequence[str],
    body: Any,
    principal: Principal | None,
) -> tuple[int, Any]:
    """Never raises: errors become SPEC section 9 error bodies."""
    try:
        return 200, _route(vault, method, path, body, principal)
    except VaultError as error:
        return error.status, error.to_body()
    except Exception:
        log.exception("vault request failed")
        return 500, {"error": {"code": "internal", "message": "Internal error"}}
