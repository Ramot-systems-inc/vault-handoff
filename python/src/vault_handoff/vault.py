"""The vault (SPEC sections 5-8), for WSGI apps.

Everything that could decrypt a recorded message lives only in this
process's memory: challenge private keys (dropped after one use), derived
keys (zeroed once the storage adapter has them), verified sessions and open
hand-off requests. On disk: the key file (verifier + salt) and whatever the
storage adapter writes, encrypted.

One process per data dir (SPEC section 7): run ``gunicorn -w 1 --threads N``.
A second process on the same directory fails loudly on the lock file.
"""

from __future__ import annotations

import atexit
import logging
import os
import re
import secrets
import signal
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Generic, Protocol, TypeVar

from cryptography.hazmat.primitives.asymmetric import ec

from . import kdf as _kdf
from .alerts import Alerter, AlertsOption
from .attestation import HiveAttestation, hive_attestor_from
from .kdf import DEFAULT_KDF, KdfParams, KeyFile
from .policy import HandoffPolicySource, approval_for, approval_of, policy_getter
from .protocol import (
    CHALLENGE_TTL_MS,
    HANDOFF_TTL_MS,
    PURPOSES,
    Principal,
    VaultError,
    password_field,
    server_context,
)
from .seal import check_sealed_shape, new_key_pair, open_sealed, public_key_bytes

log = logging.getLogger("vault_handoff")

H = TypeVar("H")

MAX_CHALLENGES_PER_SID = 8
MAX_CHALLENGES = 1000
MAX_HANDOFFS = 50


class WrongKeyError(Exception):
    """Raised by a storage adapter when the key doesn't open the store."""


class StorageAdapter(Protocol[H]):
    """The app's encrypted store. The vault zeroes the key buffers it passes
    once the call returns: copy what you keep, and zero your copy in close()."""

    def exists(self) -> bool: ...
    def open(self, keys: dict[str, bytearray], *, create: bool) -> H: ...
    def rekey(self, handle: H, next_keys: dict[str, bytearray]) -> None: ...
    def close(self, handle: H) -> None: ...

    # Optional (looked up with getattr): prepare_rekey(handle, next_keys),
    # commit_rekey(), rollback_rekey(). See SPEC section 6.4.


@dataclass
class AuditEvent:
    action: str
    actor: str
    at: int
    unlocked: bool
    actor_user_id: str | None = None
    subject: str | None = None


@dataclass
class _Challenge:
    sid: str
    purpose: str
    private_key: ec.EllipticCurvePrivateKey
    public_key: str
    expires_at: int


@dataclass
class _Handoff:
    id: str
    sid: str
    user_id: str
    name: str
    public_key: str
    created_at: int
    approval: str = "manual"
    username: str | None = None
    ip: str | None = None
    attestation: str | None = None
    answer: dict[str, str] | None = None
    declined: bool = False


@dataclass
class _State:
    handle: Any = None
    epoch: str | None = None
    verified: dict[str, str] = field(default_factory=dict)
    failures: dict[str, list[int]] = field(default_factory=dict)
    handoff_requests: dict[str, list[int]] = field(default_factory=dict)
    challenges: dict[str, _Challenge] = field(default_factory=dict)
    handoffs: dict[str, _Handoff] = field(default_factory=dict)
    unlock_hooks: list[Callable[[], None]] = field(default_factory=list)


def _now_ms() -> int:
    return int(time.time() * 1000)


def _id() -> str:
    return secrets.token_urlsafe(18)


class _ProcessLock:
    """An exclusive, non-blocking lock on a file, held for the process's life."""

    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        # A raw descriptor, held until release().
        self._fd: int | None = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            self._lock(unlock=False)
        except OSError:
            os.close(self._fd)
            self._fd = None
            raise RuntimeError(
                f"Another process already runs a vault on {path.parent}. "
                "vault-handoff keeps its state in memory: run one process "
                "(e.g. gunicorn -w 1 --threads 8)."
            ) from None

    def _lock(self, *, unlock: bool) -> None:
        assert self._fd is not None
        if os.name == "nt":
            import msvcrt

            os.lseek(self._fd, 0, os.SEEK_SET)
            msvcrt.locking(self._fd, msvcrt.LK_UNLCK if unlock else msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(
                self._fd, fcntl.LOCK_UN if unlock else fcntl.LOCK_EX | fcntl.LOCK_NB
            )

    def release(self) -> None:
        if self._fd is None:
            return
        try:
            self._lock(unlock=True)
        finally:
            os.close(self._fd)
            self._fd = None


class Vault(Generic[H]):
    def __init__(
        self,
        *,
        app_id: str,
        data_dir: str | os.PathLike[str],
        storage: StorageAdapter[H],
        subkeys: dict[str, str],
        key_file: str = "dbkey.json",
        kdf: KdfParams = DEFAULT_KDF,
        min_password_length: int = 10,
        allow_create: bool = False,
        max_failures: int = 5,
        failure_window_ms: int = 15 * 60_000,
        lock_on_signals: bool = True,
        process_lock: bool = True,
        audit: Callable[[AuditEvent], None] | None = None,
        nudge: Callable[[], None] | None = None,
        on_created: Callable[[H, str], None] | None = None,
        now: Callable[[], int] = _now_ms,
        handoff_policy: HandoffPolicySource | None = None,
        alerts: AlertsOption | None = None,
        max_handoff_requests: int = 10,
        env: Mapping[str, str] | None = None,
        hive_attestation: HiveAttestation | bool | None = None,
    ) -> None:
        """``handoff_policy``: who may get the password unattended (SPEC 8.3);
        default: the file ``VAULT_HANDOFF_POLICY`` names, else everyone manual.
        ``alerts``: where security alerts go (SPEC 10); default: from the
        environment; ``False`` turns them off. ``hive_attestation``: require
        Hive to attest each requester's key (SPEC 8.7); default: on when
        ``VAULT_HANDOFF_HIVE_URL`` is set; ``False`` turns it off."""
        if not re.fullmatch(r"[\x21-\x7e]{1,64}", app_id):
            raise ValueError("app_id must be 1-64 printable ASCII characters")
        if not subkeys:
            raise ValueError("At least one subkey label is required")
        self.app_id = app_id
        self._storage = storage
        self._subkeys = dict(subkeys)
        self._kdf = kdf
        self._min_length = min_password_length
        self._allow_create = allow_create
        self._max_failures = max_failures
        self._window = failure_window_ms
        self._audit = audit
        self._nudge = nudge
        self._on_created = on_created
        self._now = now
        self._policy = policy_getter(handoff_policy, env)
        self._max_handoff_requests = max_handoff_requests
        self._alert = Alerter(app_id, alerts, now, env)
        self._hive = hive_attestor_from(
            hive_attestation,
            app_id=app_id,
            env=os.environ if env is None else env,
            now=now,
            refused=lambda who, detail: self.security(
                "attestation_failed", who, detail
            ),
        )
        self._dir = Path(data_dir).resolve()
        self._key_path = self._dir / key_file
        stem = key_file.removesuffix(".json")
        self._pending_path = self._dir / f"{stem}.pending.json"
        self._s = _State()
        self._mutex = threading.RLock()  # state
        self._serial = threading.Lock()  # one unlock / create / change at a time
        self._lock_file = (
            _ProcessLock(self._dir / "vault-handoff.lock") if process_lock else None
        )
        if lock_on_signals:
            self._install_signal_handlers()
        atexit.register(self.lock)

    # --- status --------------------------------------------------------------------

    def _initialized(self) -> bool:
        return self._key_path.exists()

    def _vault_state(self) -> str:
        if self._s.handle is not None:
            return "ok"
        return "locked" if self._initialized() else "not_initialized"

    def is_verified(self, sid: str | None) -> bool:
        s = self._s
        return bool(sid and s.epoch and s.verified.get(sid) == s.epoch)

    def status(self, p: Principal) -> dict[str, Any]:
        with self._mutex:
            s = self._s
            colleagues = sum(
                1 for sid, e in s.verified.items() if e == s.epoch and sid != p.sid
            )
            return {
                "vault": self._vault_state(),
                "verified": self.is_verified(p.sid),
                "canShare": p.can_share and p.sid is not None,
                "colleaguesVerified": colleagues,
                "needsRefresh": p.sid is None,
                "handoffApproval": (
                    approval_of(self._policy(), p) if p.can_share else "deny"
                ),
            }

    @property
    def handle(self) -> H | None:
        return self._s.handle

    def require_handle(self) -> H:
        handle = self._s.handle
        if handle is not None:
            return handle
        if not self._initialized():
            raise VaultError("not_initialized", "The vault has not been set up yet")
        raise VaultError(
            "locked", "The vault is locked: log in and enter the DB password"
        )

    def on_unlocked(self, hook: Callable[[], None]) -> None:
        """Runs now if open, and after every future unlock."""
        self._s.unlock_hooks.append(hook)
        if self._s.handle is not None:
            self._run_hook(hook)

    @staticmethod
    def _run_hook(hook: Callable[[], None]) -> None:
        try:
            hook()
        except Exception:
            log.exception("unlock hook failed")

    def _log(
        self, action: str, actor: Principal | None, subject: str | None = None
    ) -> None:
        if not self._audit:
            return
        try:
            self._audit(
                AuditEvent(
                    action=action,
                    actor=actor.name if actor else "system",
                    actor_user_id=actor.user_id if actor else None,
                    subject=subject,
                    at=self._now(),
                    unlocked=self._s.handle is not None,
                )
            )
        except Exception:
            log.exception("audit hook failed")

    def security(
        self,
        kind: str,
        who: Principal | None,
        detail: str,
        about: Any = None,
    ) -> None:
        """Raises a security alert (SPEC section 10) about ``about`` (default:
        ``who``) and audits it. Never raises."""
        self._alert(kind, about if about is not None else who, detail)
        self._log("security.alert", who, subject=kind)

    # --- principals & rate limiting ---------------------------------------------------

    @staticmethod
    def _require_sid(p: Principal | None) -> Principal:
        if p is None:
            raise VaultError("unauthenticated", "Log in first")
        if not p.sid:
            raise VaultError("refresh", "Refresh the login and try again")
        return p

    def _recent_failures(self, user_id: str, t: int) -> list[int]:
        recent = [x for x in self._s.failures.get(user_id, []) if t - x < self._window]
        if recent:
            self._s.failures[user_id] = recent
        else:
            self._s.failures.pop(user_id, None)
        return recent

    def _assert_not_rate_limited(self, p: Principal, t: int) -> None:
        recent = self._recent_failures(p.user_id, t)
        if len(recent) >= self._max_failures:
            self.security("password_guessing", p, "Another attempt while rate-limited")
            raise VaultError(
                "rate_limited",
                "Too many wrong passwords. Try again later.",
                self._window - (t - recent[0]),
            )

    def _record_failure(self, p: Principal, t: int) -> None:
        recent = self._recent_failures(p.user_id, t)
        recent.append(t)
        self._s.failures[p.user_id] = recent
        self._log("vault.password_failed", p)
        if len(recent) == self._max_failures:
            self.security(
                "password_guessing",
                p,
                f"{self._max_failures} wrong DB passwords within "
                f"{round(self._window / 60_000)} minutes",
            )
        if self._s.handle is None:
            log.warning("wrong DB password (user=%s)", p.user_id)

    # --- challenges (SPEC section 5) --------------------------------------------------

    def issue_challenge(self, p: Principal | None, purpose: object) -> dict[str, Any]:
        p = self._require_sid(p)
        if purpose not in PURPOSES:
            self.security(
                "tampered_message", p, "Challenge requested for an unknown purpose"
            )
            raise VaultError("invalid", "Unknown purpose")
        pair = new_key_pair()
        with self._mutex:
            t = self._now()
            challenges = self._s.challenges
            for cid in [c for c, v in challenges.items() if v.expires_at <= t]:
                del challenges[cid]
            mine = [c for c, v in challenges.items() if v.sid == p.sid]
            for cid in mine[: max(0, len(mine) - MAX_CHALLENGES_PER_SID + 1)]:
                del challenges[cid]
            if len(challenges) >= MAX_CHALLENGES:
                raise VaultError(
                    "conflict", "Too many open challenges. Try again in a minute."
                )
            cid = _id()
            expires_at = t + CHALLENGE_TTL_MS
            challenges[cid] = _Challenge(
                p.sid, str(purpose), pair.private_key, pair.public_key, expires_at
            )
        return {"id": cid, "publicKey": pair.public_key, "expiresAt": expires_at}

    def _open_sealed(
        self, p: Principal, purpose: str, sealed: object, fields: tuple[str, ...]
    ) -> dict[str, str]:
        """Consumes the challenge (whatever happens next), opens the message and
        reads its password fields. Anything but a clean, current challenge of
        this session and purpose raises an alert; so does a message that fails
        to open (only a forged or altered one does)."""
        cid = sealed.get("challenge") if isinstance(sealed, dict) else None
        if not isinstance(cid, str):
            self.security(
                "tampered_message", p, f"A {purpose} request without a sealed message"
            )
            raise VaultError("invalid", "Missing challenge")
        with self._mutex:
            c = self._s.challenges.pop(cid, None)
        gone = VaultError("gone", "The challenge is unknown or expired. Try again.")
        if c is None:
            self.security(
                "challenge_misuse",
                p,
                f"A {purpose} message for a challenge this server never issued "
                "(a replay, or a restart mid-login)",
            )
            raise gone
        if c.sid != p.sid or c.purpose != purpose:
            self.security(
                "challenge_misuse",
                p,
                f"A {purpose} message sealed to another login's challenge"
                if c.sid != p.sid
                else f"A {purpose} message sealed to a {c.purpose} challenge",
            )
            raise gone
        if c.expires_at <= self._now():
            raise gone
        try:
            payload = open_sealed(
                c.private_key,
                c.public_key,
                server_context(self.app_id, purpose, cid),
                sealed,
            )
            return {f: password_field(payload, f) for f in fields}
        except VaultError as error:
            if error.code == "invalid":
                self.security("tampered_message", p, error.message)
            raise

    # --- unlock ---------------------------------------------------------------------

    def _set_unlocked(self, handle: H) -> str:
        with self._mutex:
            self._s.handle = handle
            self._s.epoch = str(uuid.uuid4())
            self._s.verified.clear()
            return self._s.epoch

    def _keys_for(self, password: str, file: KeyFile) -> dict[str, bytearray]:
        return _kdf.derive_keys(password, file.salt, file.kdf, self._subkeys)

    def _open_store(self, keys: dict[str, bytearray], create: bool) -> H:
        try:
            return self._storage.open(keys, create=create)
        finally:
            _kdf.zero(keys)

    def _hook(self, name: str) -> None:
        fn = getattr(self._storage, name, None)
        if fn is not None:
            fn()

    def _open_with_password(self, password: str) -> tuple[H, bool] | None:
        """SPEC section 6.4. None for a wrong password."""
        current = _kdf.read_key_file(self._key_path)
        if current is None:
            raise VaultError("not_initialized", "The vault has not been set up yet")
        pending = _kdf.read_pending(self._pending_path, current)
        differs = pending is not None and pending[1].verifier != current.verifier

        if _kdf.check_verifier(current.verifier, password):
            keys = self._keys_for(password, current)
            if not self._storage.exists():
                return self._open_store(keys, True), True
            try:
                handle = self._open_store(keys, False)
            except WrongKeyError:
                if differs:
                    raise VaultError(
                        "pending_change",
                        "The last password change was interrupted after it took "
                        "effect: enter the new password",
                    ) from None
                raise
            if pending is not None:
                self._hook("rollback_rekey" if differs else "commit_rekey")
                self._pending_path.unlink(missing_ok=True)
            return handle, False

        if (
            pending is not None
            and differs
            and _kdf.check_verifier(pending[1].verifier, password)
        ):
            try:
                handle = self._open_store(self._keys_for(password, pending[1]), False)
            except WrongKeyError:
                return None  # the rekey never committed
            _kdf.write_json_atomic(self._key_path, pending[1].to_json())
            self._hook("commit_rekey")
            self._pending_path.unlink(missing_ok=True)
            return handle, False
        return None

    def _create(self, p: Principal, password: str) -> dict[str, bool]:
        if not self._allow_create:
            raise VaultError("forbidden", "Creating the vault from the app is disabled")
        if self._initialized():
            raise VaultError("conflict", "The vault already has a password: enter it")
        if self._storage.exists():
            raise VaultError(
                "conflict",
                "The data directory already holds a store without its key file "
                f"({self._key_path.name}). Restore the key file, or move the old "
                "store aside.",
            )
        if len(password) < self._min_length:
            raise VaultError(
                "invalid",
                f"The password must be at least {self._min_length} characters",
            )
        file = _kdf.new_key_file(password, self._kdf)
        handle = self._open_store(self._keys_for(password, file), True)
        _kdf.write_json_atomic(self._key_path, file.to_json())
        epoch = self._set_unlocked(handle)
        with self._mutex:
            self._s.verified[p.sid] = epoch  # type: ignore[index]
        self._log("vault.created", p)
        log.info("%s: created and unlocked by user=%s", self.app_id, p.user_id)
        if self._on_created:
            self._on_created(handle, p.name)
        for hook in list(self._s.unlock_hooks):
            self._run_hook(hook)
        return {"unlocked": True, "created": True}

    def submit(
        self, p: Principal | None, purpose: object, sealed: object
    ) -> dict[str, bool]:
        """Unlocks or verifies (``submit``), or chooses a new store's password (``create``)."""
        p = self._require_sid(p)
        if purpose not in ("submit", "create"):
            self.security(
                "tampered_message", p, "A password submitted for an unknown purpose"
            )
            raise VaultError("invalid", 'purpose must be "submit" or "create"')
        with self._serial:
            t = self._now()
            with self._mutex:
                self._assert_not_rate_limited(p, t)
            password = self._open_sealed(p, str(purpose), sealed, ("password",))[
                "password"
            ]
            if purpose == "create":
                return self._create(p, password)

            if self._s.handle is not None:
                file = _kdf.read_key_file(self._key_path)
                if file is None or not _kdf.check_verifier(file.verifier, password):
                    with self._mutex:
                        self._record_failure(p, t)
                    raise VaultError("forbidden", "Wrong DB password")
                with self._mutex:
                    self._s.verified[p.sid] = self._s.epoch  # type: ignore[index,assignment]
                self._log("vault.verified", p)
                return {"unlocked": False, "created": False}

            outcome = self._open_with_password(password)
            if outcome is None:
                with self._mutex:
                    self._record_failure(p, t)
                raise VaultError("forbidden", "Wrong DB password")
            handle, created = outcome
            epoch = self._set_unlocked(handle)
            with self._mutex:
                self._s.verified[p.sid] = epoch  # type: ignore[index]
            self._log("vault.created" if created else "vault.unlocked", p)
            log.info("%s: unlocked by user=%s", self.app_id, p.user_id)
            if created and self._on_created:
                self._on_created(handle, p.name)
            for hook in list(self._s.unlock_hooks):
                self._run_hook(hook)
            return {"unlocked": True, "created": created}

    # --- password change (SPEC section 6.4) ----------------------------------------------

    def change(self, p: Principal | None, sealed: object) -> dict[str, bool]:
        """Changes the password. Every other session must verify again."""
        p = self._require_sid(p)
        with self._serial:
            handle = self.require_handle()
            if not self.is_verified(p.sid):
                raise VaultError("unverified", "Enter the DB password first")
            t = self._now()
            with self._mutex:
                self._assert_not_rate_limited(p, t)
            fields = self._open_sealed(p, "change", sealed, ("current", "next"))
            current, nxt = fields["current"], fields["next"]
            file = _kdf.read_key_file(self._key_path)
            if file is None or not _kdf.check_verifier(file.verifier, current):
                with self._mutex:
                    self._record_failure(p, t)
                raise VaultError("forbidden", "The current password is wrong")
            if len(nxt) < self._min_length:
                raise VaultError(
                    "invalid",
                    f"The new password must be at least {self._min_length} characters",
                )
            if nxt == current:
                raise VaultError(
                    "invalid", "The new password is the same as the current one"
                )

            next_file = _kdf.new_key_file(nxt, self._kdf)
            new_keys = self._keys_for(nxt, next_file)
            _kdf.write_json_atomic(
                self._pending_path, {"old": file.to_json(), "next": next_file.to_json()}
            )
            try:
                prepare = getattr(self._storage, "prepare_rekey", None)
                if prepare is not None:
                    prepare(handle, new_keys)
                self._storage.rekey(handle, new_keys)
            except BaseException:
                self._hook("rollback_rekey")
                self._pending_path.unlink(missing_ok=True)
                raise
            finally:
                _kdf.zero(new_keys)
            _kdf.write_json_atomic(self._key_path, next_file.to_json())
            self._hook("commit_rekey")
            self._pending_path.unlink(missing_ok=True)

            with self._mutex:
                self._s.epoch = str(uuid.uuid4())
                self._s.verified.clear()
                self._s.verified[p.sid] = self._s.epoch  # type: ignore[index]
            self._log("vault.password_changed", p)
            log.info("%s: password changed by user=%s", self.app_id, p.user_id)
            return {"changed": True}

    # --- hand-off relay (SPEC section 8) --------------------------------------------------

    def _sweep_handoffs(self, t: int) -> None:
        for rid in [
            rid
            for rid, r in self._s.handoffs.items()
            if t - r.created_at > HANDOFF_TTL_MS or self.is_verified(r.sid)
        ]:
            del self._s.handoffs[rid]

    def _require_sharer(
        self, p: Principal | None, role: str, alert_as: str | None = None
    ) -> Principal:
        """``alert_as``: the app never offers this call to such a login (e.g.
        answering without the password), so a refusal is suspicious."""
        p = self._require_sid(p)
        if not p.can_share:
            if alert_as:
                self.security(
                    "unauthorized_action", p, f"{alert_as} by a login that can't share"
                )
            raise VaultError(
                "forbidden", "This login can't take part in password hand-offs"
            )
        if role == "donor" and not self.is_verified(p.sid):
            if alert_as:
                self.security(
                    "unauthorized_action",
                    p,
                    f"{alert_as} by a login without the password",
                )
            raise VaultError(
                "unverified",
                "Only a login that entered the DB password can hand it over",
            )
        return p

    def request_handoff(
        self, p: Principal | None, public_key: object
    ) -> dict[str, Any]:
        p = self._require_sharer(p, "requester", "A hand-off request")
        approval = approval_of(self._policy(), p)
        if approval == "deny":
            self.security("handoff_denied", p, "Asked colleagues for the DB password")
            raise VaultError(
                "forbidden",
                "This login may not receive the password from a colleague: type it",
            )
        with self._mutex:
            if self._s.handle is None:
                raise VaultError(
                    "locked", "The vault is locked: nobody can hand the password over"
                )
            if self.is_verified(p.sid):
                raise VaultError("conflict", "This login is already verified")
            try:
                public_key_bytes(public_key)
            except VaultError:
                self.security(
                    "tampered_message",
                    p,
                    "A hand-off request with an invalid public key",
                )
                raise
            t = self._now()
            recent = [
                x
                for x in self._s.handoff_requests.get(p.user_id, [])
                if t - x < self._window
            ]
            if len(recent) >= self._max_handoff_requests:
                self._s.handoff_requests[p.user_id] = recent
                self.security(
                    "handoff_flood",
                    p,
                    f"More than {self._max_handoff_requests} hand-off requests "
                    f"within {round(self._window / 60_000)} minutes",
                )
                raise VaultError(
                    "rate_limited",
                    "Too many requests for the password. Try again later.",
                    self._window - (t - recent[0]),
                )
            recent.append(t)
            self._s.handoff_requests[p.user_id] = recent
        # Outside the mutex: Hive may take a moment.
        attestation = self._hive.attest(p, str(public_key)) if self._hive else None
        with self._mutex:
            if self._s.handle is None:
                raise VaultError(
                    "locked", "The vault is locked: nobody can hand the password over"
                )
            if self.is_verified(p.sid):
                raise VaultError("conflict", "This login is already verified")
            t = self._now()
            self._sweep_handoffs(t)
            for rid in [rid for rid, r in self._s.handoffs.items() if r.sid == p.sid]:
                del self._s.handoffs[rid]
            if len(self._s.handoffs) >= MAX_HANDOFFS:
                raise VaultError(
                    "conflict", "Too many open requests. Try again in a minute."
                )
            rid = _id()
            self._s.handoffs[rid] = _Handoff(
                id=rid,
                sid=p.sid,  # type: ignore[arg-type]
                user_id=p.user_id,
                name=p.name,
                public_key=str(public_key),
                created_at=t,
                approval=approval,
                username=p.username,
                ip=p.ip,
                attestation=attestation,
            )
        self._log("handoff.requested", p)
        if self._nudge:
            try:
                self._nudge()
            except Exception:
                log.exception("nudge failed")
        return {
            "id": rid,
            "expiresAt": t + HANDOFF_TTL_MS,
            "requesterUserId": p.user_id,
        }

    def list_handoffs(self, p: Principal | None) -> list[dict[str, Any]]:
        """The open requests a donor may answer (never its own session's)."""
        p = self._require_sharer(p, "donor")
        # The policy may have changed since the request was made: re-read it.
        policy = self._policy()
        out: list[dict[str, Any]] = []
        with self._mutex:
            self._sweep_handoffs(self._now())
            for r in self._s.handoffs.values():
                if r.answer is not None or r.declined or r.sid == p.sid:
                    continue
                current = approval_for(policy, r.user_id, r.username)
                if current == "deny":
                    continue
                item: dict[str, Any] = {
                    "id": r.id,
                    "requesterUserId": r.user_id,
                    "requesterName": r.name,
                }
                if r.username:
                    item["requesterUsername"] = r.username
                item["publicKey"] = r.public_key
                item["expiresAt"] = r.created_at + HANDOFF_TTL_MS
                item["approval"] = (
                    "auto" if current == "auto" and r.approval == "auto" else "manual"
                )
                if r.attestation:
                    item["requesterAttestation"] = r.attestation
                out.append(item)
        return out

    def _open_request_for(self, p: Principal, request_id: str) -> _Handoff:
        """An open request another login may answer or decline. Call with the mutex."""
        self._sweep_handoffs(self._now())
        r = self._s.handoffs.get(request_id)
        if r is None or r.declined:
            raise VaultError("gone", "The request is no longer open")
        if r.sid == p.sid:
            self.security(
                "handoff_probe", p, "A login tried to answer its own hand-off request"
            )
            raise VaultError("forbidden", "A login can't hand the password to itself")
        if r.answer is not None:
            raise VaultError("conflict", "A colleague already handed the password over")
        return r

    def answer_handoff(
        self, p: Principal | None, request_id: str, sealed: object
    ) -> dict[str, bool]:
        """A donor's sealed answer. The first one wins."""
        p = self._require_sharer(p, "donor", "A hand-off answer")
        policy = self._policy()
        with self._mutex:
            r = self._open_request_for(p, request_id)
            if approval_for(policy, r.user_id, r.username) == "deny":
                self.security(
                    "handoff_denied",
                    p,
                    "A colleague answered a request the policy denies",
                    about=r,
                )
                raise VaultError("forbidden", "This login may not receive the password")
            try:
                shape = check_sealed_shape(sealed)
            except VaultError:
                self.security(
                    "tampered_message",
                    p,
                    "A hand-off answer that isn't a sealed message",
                )
                raise
            r.answer = {**shape, "donorName": p.name, "donorUserId": p.user_id}
        self._log("handoff.answered", p, subject=r.name)
        return {"ok": True}

    def decline_handoff(self, p: Principal | None, request_id: str) -> dict[str, bool]:
        """A donor refuses a request ("I don't know this person"): it closes for
        every donor, the requester sees ``declined``, and staff get an alert
        about the requester."""
        p = self._require_sharer(p, "donor", "A hand-off decline")
        with self._mutex:
            r = self._open_request_for(p, request_id)
            r.declined = True
        self._log("handoff.declined", p, subject=r.name)
        self.security(
            "handoff_declined",
            p,
            f"{p.name} ({p.username or f'user id {p.user_id}'}) declined the request",
            about=r,
        )
        return {"declined": True}

    def poll_handoff(self, p: Principal | None, request_id: str) -> dict[str, Any]:
        """The requester polls its request. An answer is delivered once."""
        p = self._require_sharer(p, "requester")
        with self._mutex:
            t = self._now()
            self._sweep_handoffs(t)
            r = self._s.handoffs.get(request_id)
            if r is not None and r.sid != p.sid:
                self.security(
                    "handoff_probe",
                    p,
                    f"A login polled another login's hand-off request ({r.name})",
                )
                return {"state": "expired"}
            if r is None:
                return {"state": "expired"}
            if r.declined:
                del self._s.handoffs[request_id]
                return {"state": "declined"}
            if r.answer is None:
                return {"state": "pending", "expiresAt": r.created_at + HANDOFF_TTL_MS}
            del self._s.handoffs[request_id]
            return {"state": "answered", "answer": r.answer}

    # --- lock -----------------------------------------------------------------------

    def lock(self, actor: Principal | None = None) -> None:
        """Closes the store and forgets every key, session, challenge and request."""
        with self._mutex:
            handle = self._s.handle
            if handle is not None:
                self._log("vault.locked", actor)
            self._s.handle = None
            self._s.epoch = None
            self._s.verified.clear()
            self._s.challenges.clear()
            self._s.handoffs.clear()
        if handle is not None:
            try:
                self._storage.close(handle)
            except Exception:
                log.exception("closing the store failed")

    def lock_by(self, p: Principal | None) -> dict[str, bool]:
        """``POST /lock``: a verified session locks the vault (e.g. before a snapshot)."""
        p = self._require_sid(p)
        if not self.is_verified(p.sid):
            self.security(
                "unauthorized_action",
                p,
                "A lock request by a login without the password",
            )
            raise VaultError("unverified", "Only a verified login can lock the vault")
        self.lock(p)
        return {"locked": True}

    def close(self) -> None:
        """Locks and releases the data-dir lock (tests, or a clean shutdown)."""
        self.lock()
        if self._lock_file is not None:
            self._lock_file.release()
            self._lock_file = None

    def reset_for_tests(self) -> None:
        self.lock()
        self._s.failures.clear()
        self._s.handoff_requests.clear()
        self._s.unlock_hooks.clear()

    def _install_signal_handlers(self) -> None:
        if threading.current_thread() is not threading.main_thread():
            return
        for sig in (signal.SIGTERM, signal.SIGINT):
            previous = signal.getsignal(sig)

            def handler(signum: int, frame: Any, previous: Any = previous) -> None:
                self.lock()
                if callable(previous):
                    previous(signum, frame)
                elif previous == signal.SIG_DFL:
                    signal.signal(signum, signal.SIG_DFL)
                    os.kill(os.getpid(), signum)

            signal.signal(sig, handler)
