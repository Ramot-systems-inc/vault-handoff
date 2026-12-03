"""The shared hand-off policy (SPEC section 8.3): which staff a donor's
browser may hand the password to unattended (``auto``), only after a person
approves (``manual``), or never (``deny``). One JSON file, the same format
for every app (the npm package reads it too)::

    {"default": "manual", "auto": ["dana"], "manual": ["guest.staff"], "deny": ["id:42"]}

Entries are Hive usernames (case-insensitive) or ``id:<user id>``. The most
restrictive match wins: deny, then manual, then auto, then ``default``.
"""

from __future__ import annotations

import json
import logging
import os
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from .protocol import Principal

log = logging.getLogger("vault_handoff")

APPROVALS = ("auto", "manual", "deny")
_KEYS = {"default", "auto", "manual", "deny", "comment", "$schema"}


@dataclass(frozen=True)
class HandoffPolicy:
    default: str = "manual"
    auto: tuple[str, ...] = field(default_factory=tuple)
    manual: tuple[str, ...] = field(default_factory=tuple)
    deny: tuple[str, ...] = field(default_factory=tuple)


DEFAULT_POLICY = HandoffPolicy()

#: None (the file VAULT_HANDOFF_POLICY names, else everyone manual), a dict,
#: a HandoffPolicy, a path (re-read when it changes), or a callable.
HandoffPolicySource = (
    HandoffPolicy
    | Mapping[str, Any]
    | str
    | os.PathLike[str]
    | Callable[[], HandoffPolicy]
)


def _norm(entry: str) -> str:
    return entry.strip().lower()


def parse_handoff_policy(raw: object, where: str = "hand-off policy") -> HandoffPolicy:
    if not isinstance(raw, Mapping):
        raise TypeError(f"{where}: must be a JSON object")
    unknown = set(raw) - _KEYS
    if unknown:
        raise ValueError(f'{where}: unknown key "{min(unknown)}"')
    default = raw.get("default", "manual")
    if default not in APPROVALS:
        raise ValueError(f'{where}: "default" must be "auto", "manual" or "deny"')

    def entries(key: str) -> tuple[str, ...]:
        value = raw.get(key, [])
        if not isinstance(value, list) or any(
            not isinstance(x, str) or not x.strip() for x in value
        ):
            raise ValueError(
                f'{where}: "{key}" must be a list of usernames or "id:<user id>"'
            )
        return tuple(_norm(x) for x in value)

    return HandoffPolicy(default, entries("auto"), entries("manual"), entries("deny"))


def approval_for(policy: HandoffPolicy, user_id: str, username: str | None) -> str:
    """The tier of a requester."""
    keys = {_norm(f"id:{user_id}")}
    if username:
        keys.add(_norm(username))
    if keys & set(policy.deny):
        return "deny"
    if keys & set(policy.manual):
        return "manual"
    if keys & set(policy.auto):
        return "auto"
    return policy.default


def approval_of(policy: HandoffPolicy, p: Principal) -> str:
    return approval_for(policy, p.user_id, p.username)


class _FilePolicy:
    """A policy file, re-read when its mtime changes. Broken at startup:
    raises. Broken later: fails closed (nobody automatic, deny list kept)."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._path = Path(path)
        self._lock = threading.Lock()
        self._good = self._load()
        self._mtime = self._path.stat().st_mtime_ns
        self._failed = False

    def _load(self) -> HandoffPolicy:
        raw = json.loads(self._path.read_text("utf-8"))
        return parse_handoff_policy(raw, str(self._path))

    def __call__(self) -> HandoffPolicy:
        with self._lock:
            try:
                mtime = self._path.stat().st_mtime_ns
                if mtime != self._mtime or self._failed:
                    self._good = self._load()
                    self._mtime = mtime
                    self._failed = False
                return self._good
            except (OSError, ValueError) as error:
                if not self._failed:
                    log.error(
                        "%s is unreadable or invalid; nobody gets the password "
                        "unattended until it's fixed: %s",
                        self._path,
                        error,
                    )
                self._failed = True
                return replace(DEFAULT_POLICY, deny=self._good.deny)


def policy_getter(
    source: HandoffPolicySource | None,
    env: Mapping[str, str] | None = None,
) -> Callable[[], HandoffPolicy]:
    if isinstance(source, HandoffPolicy):
        return lambda: source
    if isinstance(source, Mapping):
        parsed = parse_handoff_policy(source)
        return lambda: parsed
    if isinstance(source, (str, os.PathLike)):
        return _FilePolicy(source)
    if callable(source):
        return source
    file = (os.environ if env is None else env).get("VAULT_HANDOFF_POLICY", "").strip()
    return _FilePolicy(file) if file else (lambda: DEFAULT_POLICY)
