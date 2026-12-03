from __future__ import annotations

import hashlib
import shutil
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from vault_handoff import KdfParams, Principal, Vault, WrongKeyError
from vault_handoff.protocol import server_context
from vault_handoff.seal import seal

FAST_KDF = KdfParams(1024, 8, 1)
PASSWORD = "correct horse battery staple"
NEW_PASSWORD = "a brand new passphrase 2027"


def digest(key: bytes | bytearray) -> str:
    return hashlib.sha256(bytes(key)).hexdigest()


class FakeStorage:
    """A store that only opens with the right db key (store.fake holds its
    hash), plus side files for the prepare/commit/rollback hooks."""

    def __init__(self, directory: Path) -> None:
        self.file = directory / "store.fake"
        self.side = directory / "store.side"
        self.calls: list[str] = []

    def exists(self) -> bool:
        return self.file.exists()

    def open(self, keys: dict[str, bytearray], *, create: bool) -> dict[str, Any]:
        self.calls.append("create" if create else "open")
        if create:
            self.file.write_text(digest(keys["db"]))
            self.side.write_text(digest(keys.get("files", keys["db"])))
        elif self.file.read_text() != digest(keys["db"]):
            raise WrongKeyError()
        return {}

    def rekey(self, handle: Any, next_keys: dict[str, bytearray]) -> None:
        self.calls.append("rekey")
        self.file.write_text(digest(next_keys["db"]))

    def close(self, handle: Any) -> None:
        self.calls.append("close")

    def prepare_rekey(self, handle: Any, next_keys: dict[str, bytearray]) -> None:
        self.calls.append("prepare")
        self.side.with_name("store.side.new").write_text(
            digest(next_keys.get("files", next_keys["db"]))
        )

    def commit_rekey(self) -> None:
        self.calls.append("commit")
        new = self.side.with_name("store.side.new")
        if new.exists():
            new.replace(self.side)

    def rollback_rekey(self) -> None:
        self.calls.append("rollback")
        self.side.with_name("store.side.new").unlink(missing_ok=True)

    def force_key(self, key: bytes | bytearray) -> None:
        self.file.write_text(digest(key))


class Clock:
    def __init__(self) -> None:
        self.t = 1_800_000_000_000

    def __call__(self) -> int:
        return self.t

    def advance(self, ms: int) -> None:
        self.t += ms


def principal(n: int, **extra: Any) -> Principal:
    fields = {
        "sid": f"sid-{n}",
        "user_id": f"user-{n}",
        "name": f"User {n}",
        "username": f"staff{n}",
        "can_share": True,
    }
    fields.update(extra)
    return Principal(**fields)


def sealed_for(vault: Vault[Any], p: Principal, purpose: str, payload: dict) -> dict:
    challenge = vault.issue_challenge(p, purpose)
    ctx = server_context(vault.app_id, purpose, challenge["id"])
    return {**seal(challenge["publicKey"], ctx, payload), "challenge": challenge["id"]}


def submit(vault: Vault[Any], p: Principal, password: str, create: bool = False):
    purpose = "create" if create else "submit"
    return vault.submit(
        p, purpose, sealed_for(vault, p, purpose, {"password": password})
    )


class Factory:
    def __init__(self, tmp_path: Path) -> None:
        self.tmp_path = tmp_path
        self.vaults: list[Vault[Any]] = []
        self.alerts: dict[int, list[Any]] = {}
        self.count = 0

    def alerts_of(self, vault: Vault[Any]) -> list[Any]:
        """Security alerts the vault raised (sinks run inline in tests)."""
        return self.alerts[id(vault)]

    def __call__(self, data_dir: Path | None = None, **options: Any):
        if data_dir is None:
            self.count += 1
            data_dir = self.tmp_path / f"data{self.count}"
            data_dir.mkdir()
        storage = options.pop("storage", None) or FakeStorage(data_dir)
        events: list[Any] = []
        alerts: list[Any] = []
        defaults: dict[str, Any] = {
            "app_id": "test-app",
            "data_dir": data_dir,
            "storage": storage,
            "subkeys": {"db": "test-db", "files": "test-files"},
            "kdf": FAST_KDF,
            "allow_create": True,
            "lock_on_signals": False,
            "audit": events.append,
            "alerts": alerts.append,
            "env": {},
        }
        defaults.update(options)
        vault = Vault(**defaults)
        vault._alert._background = False  # deliver inline so tests can assert
        self.vaults.append(vault)
        self.alerts[id(vault)] = alerts
        return vault, data_dir, storage, events

    def copy(self, source: Path) -> Path:
        self.count += 1
        target = self.tmp_path / f"snapshot{self.count}"
        shutil.copytree(source, target, ignore=shutil.ignore_patterns("*.lock"))
        return target


@pytest.fixture
def make_vault(tmp_path: Path) -> Iterator[Factory]:
    factory = Factory(tmp_path)
    yield factory
    for vault in factory.vaults:
        vault.close()
