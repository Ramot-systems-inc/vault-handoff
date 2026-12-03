"""Security alerts (SPEC section 10): attempts to guess the password over the
network, tamper with the protocol, or talk a colleague's browser into handing
the password over raise a loud event in a staff channel.

On by default: with no ``alerts`` argument the destination comes from the
environment (:func:`alerts_from_env`), the same settings every app (and the
npm package) reads. ``alerts=False`` or ``VAULT_HANDOFF_ALERTS=off`` opts
out. Every event is also logged.

Sinks run on one background thread, so a request never waits for Mattermost.
"""

from __future__ import annotations

import json
import logging
import os
import queue
import re
import ssl
import threading
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any, Literal

from .protocol import Principal

log = logging.getLogger("vault_handoff")

SecurityEventKind = Literal[
    "password_guessing",
    "tampered_message",
    "challenge_misuse",
    "handoff_denied",
    "handoff_declined",
    "handoff_flood",
    "handoff_probe",
    "unauthorized_action",
    "unknown_route",
    "attestation_failed",
]


@dataclass(frozen=True)
class SecurityEvent:
    kind: str
    app_id: str
    at: int
    #: What happened. May hold attacker-chosen text: format it safely.
    detail: str
    #: The suspect (for ``handoff_declined``, the requester).
    user_id: str | None = None
    username: str | None = None
    name: str | None = None
    ip: str | None = None
    #: Alerts dropped by the flood guard since the last one sent.
    suppressed: int = 0


AlertSink = Callable[[SecurityEvent], None]
AlertsOption = Literal[False] | AlertSink | Sequence[AlertSink]

SECURITY_EVENT_TEXT: dict[str, tuple[str, str]] = {
    "password_guessing": (
        "DB password guessing",
        "Repeated wrong DB passwords from one login: the rate limit kicked in.",
    ),
    "tampered_message": (
        "Tampered message",
        (
            "A sealed message or request body didn't come from the real client "
            "(it failed to decrypt or was malformed)."
        ),
    ),
    "challenge_misuse": (
        "Challenge misuse",
        (
            "A sealed password named a challenge of another login or purpose, or one "
            "this server never issued (a replay?)."
        ),
    ),
    "handoff_denied": (
        "Banned login asked for the password",
        "A login the hand-off policy denies asked colleagues for the DB password.",
    ),
    "handoff_declined": (
        "Password request declined",
        (
            "A colleague refused to hand the DB password to this login. "
            "Check who made the request."
        ),
    ),
    "handoff_flood": (
        "Password request flood",
        (
            "One login keeps asking colleagues for the DB password "
            "(trying to get someone to click approve?)."
        ),
    ),
    "handoff_probe": (
        "Hand-off probing",
        (
            "A login poked at a hand-off it has no part in "
            "(another login's request, or its own as a donor)."
        ),
    ),
    "unauthorized_action": (
        "Unauthorized vault action",
        (
            "A login without the DB password (or the right to share it) tried an "
            "action the app never offers it."
        ),
    ),
    "unknown_route": (
        "Vault API probing",
        "A request to a vault API route that doesn't exist.",
    ),
    "attestation_failed": (
        "Hive didn't vouch for a requester",
        (
            "Hive refused to attest the key of a login asking for the DB password, "
            "or its attestation didn't check out."
        ),
    ),
}


def markdown_code_span(text: str) -> str:
    """``text`` as one inline code span it can't break out of (the detail is
    the attacker's own input): a fence longer than any backtick run inside
    never closes early, and Mattermost doesn't notify mentions inside code."""
    flat = re.sub(r"\s*[\r\n]+\s*", " ", text) or "-"
    longest = max((len(run) for run in re.findall(r"`+", flat)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if flat.startswith("`") or flat.endswith("`") else ""
    return f"{fence}{pad}{flat}{pad}{fence}"


def format_security_alert(e: SecurityEvent) -> str:
    title, description = SECURITY_EVENT_TEXT[e.kind]
    if e.user_id:
        parts = [markdown_code_span(e.name)] if e.name else []
        if e.username:
            parts.append(f"username {markdown_code_span(e.username)}")
        parts.append(f"user id {markdown_code_span(e.user_id)}")
        who = ", ".join(parts)
    else:
        who = "not logged in"
    at = datetime.fromtimestamp(e.at / 1000, timezone.utc)
    lines = [
        (
            f":rotating_light: **Security alert ({markdown_code_span(e.app_id)}): "
            f"{title}**"
        ),
        description,
        f"Who: {who}",
        f"Network address: {markdown_code_span(e.ip) if e.ip else 'unknown'}",
        f"Details: {markdown_code_span(e.detail)}",
        f"Time: {at.isoformat(timespec='milliseconds').replace('+00:00', 'Z')}",
    ]
    if e.suppressed:
        lines.append(f"({e.suppressed} more alerts were held back by the flood guard)")
    return "\n".join(lines)


# --- sinks ---------------------------------------------------------------------------

Poster = Callable[[str, dict[str, str], bytes | None, str], tuple[int, bytes]]


def _context(verify: bool | ssl.SSLContext) -> ssl.SSLContext:
    if isinstance(verify, ssl.SSLContext):
        return verify
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _http(verify: bool | ssl.SSLContext, timeout: float = 10) -> Poster:
    def send(
        url: str, headers: dict[str, str], body: bytes | None, method: str
    ) -> tuple[int, bytes]:
        if not url.startswith(("https://", "http://")):
            raise ValueError(f"not an http(s) URL: {url!r}")
        request = urllib.request.Request(url, body, headers, method=method)
        try:
            with urllib.request.urlopen(  # scheme checked above
                request, timeout=timeout, context=_context(verify)
            ) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.read()

    return send


def _expect_ok(status: int, body: bytes, what: str) -> None:
    if not 200 <= status < 300:
        raise RuntimeError(f"{what} failed (HTTP {status}): {body[:200]!r}")


def mattermost_webhook_alerts(
    url: str,
    *,
    verify: bool | ssl.SSLContext = True,
    format: Callable[[SecurityEvent], str] = format_security_alert,
    poster: Poster | None = None,
) -> AlertSink:
    """Posts to a Mattermost incoming webhook."""
    send = poster or _http(verify)

    def sink(event: SecurityEvent) -> None:
        body = json.dumps({"text": format(event)}).encode()
        status, raw = send(url, {"Content-Type": "application/json"}, body, "POST")
        _expect_ok(status, raw, "Mattermost webhook")

    return sink


_CHANNEL_ID = re.compile(r"[a-z0-9]{26}")


def mattermost_bot_alerts(
    *,
    server_url: str,
    token: str,
    channel: str,
    verify: bool | ssl.SSLContext = True,
    format: Callable[[SecurityEvent], str] = format_security_alert,
    poster: Poster | None = None,
) -> AlertSink:
    """Posts as a Mattermost bot. ``channel`` is a channel URL
    (``https://chat/<team>/channels/<name>``, looked up once) or a channel id."""
    send = poster or _http(verify)
    base = server_url.rstrip("/")
    auth = {"Authorization": f"Bearer {token}"}
    resolved: list[str] = (
        [channel.strip()] if _CHANNEL_ID.fullmatch(channel.strip()) else []
    )

    def channel_id() -> str:
        if resolved:
            return resolved[0]
        parts = [p for p in urllib.parse.urlparse(channel.strip()).path.split("/") if p]
        if len(parts) < 3 or parts[-2] != "channels":
            raise ValueError(f"{channel!r} is not a Mattermost channel URL")
        team, name = (urllib.parse.unquote(parts[-3]), urllib.parse.unquote(parts[-1]))
        url = (
            f"{base}/api/v4/teams/name/{urllib.parse.quote(team, safe='')}"
            f"/channels/name/{urllib.parse.quote(name, safe='')}"
        )
        status, raw = send(url, auth, None, "GET")
        _expect_ok(status, raw, "Mattermost channel lookup")
        resolved.append(json.loads(raw)["id"])
        return resolved[0]

    def sink(event: SecurityEvent) -> None:
        body = json.dumps({"channel_id": channel_id(), "message": format(event)})
        status, raw = send(
            f"{base}/api/v4/posts",
            {**auth, "Content-Type": "application/json"},
            body.encode(),
            "POST",
        )
        _expect_ok(status, raw, "Mattermost post")

    return sink


def peekaboo_alerts(
    *,
    url: str,
    get_access_token: Callable[[], str],
    commander: str = "vault-handoff",
    verify: bool | ssl.SSLContext = True,
    format: Callable[[SecurityEvent], str] = format_security_alert,
    poster: Poster | None = None,
) -> AlertSink:
    """Tweets through Peek-a-Boo's staff tweet channel, as Bluz does
    (``POST <url>/api/tweet/student`` with a Hive bearer token)."""
    send = poster or _http(verify)
    endpoint = f"{url.rstrip('/')}/api/tweet/student"

    def sink(event: SecurityEvent) -> None:
        body = json.dumps({"commander": commander, "message": format(event)})
        status, raw = send(
            endpoint,
            {
                "Authorization": f"Bearer {get_access_token()}",
                "Content-Type": "application/json",
            },
            body.encode(),
            "POST",
        )
        try:
            ok = 200 <= status < 300 and json.loads(raw).get("status") == 0
        except ValueError:
            ok = False
        if not ok:
            raise RuntimeError(f"Peek-a-Boo tweet failed (HTTP {status})")

    return sink


_OFF = re.compile(r"(0|off|false|no|disabled?)", re.IGNORECASE)


def alerts_from_env(env: Mapping[str, str] | None = None) -> list[AlertSink] | None:
    """The destinations every app shares, from the environment. None when
    ``VAULT_HANDOFF_ALERTS`` is off; an empty list when nothing is set.

    - ``VAULT_HANDOFF_ALERT_WEBHOOK``: a Mattermost incoming-webhook URL, or
    - ``MATTERMOST_URL`` + ``MATTERMOST_ACCESS_TOKEN`` +
      ``VAULT_HANDOFF_ALERT_CHANNEL`` (falls back to ``TWEET_CHANNEL_URL``).
    """
    env = os.environ if env is None else env

    def get(key: str) -> str:
        return env.get(key, "").strip()

    if _OFF.fullmatch(get("VAULT_HANDOFF_ALERTS")):
        return None
    if get("VAULT_HANDOFF_ALERT_WEBHOOK"):
        return [mattermost_webhook_alerts(get("VAULT_HANDOFF_ALERT_WEBHOOK"))]
    channel = get("VAULT_HANDOFF_ALERT_CHANNEL") or get("TWEET_CHANNEL_URL")
    if get("MATTERMOST_URL") and get("MATTERMOST_ACCESS_TOKEN") and channel:
        return [
            mattermost_bot_alerts(
                server_url=get("MATTERMOST_URL"),
                token=get("MATTERMOST_ACCESS_TOKEN"),
                channel=channel,
            )
        ]
    return []


# --- the alerter ----------------------------------------------------------------------

THROTTLE_MS = 5 * 60_000
GLOBAL_WINDOW_MS = 10 * 60_000
GLOBAL_MAX = 30
MAX_DETAIL = 300


class Alerter:
    """Logs every event and sends it to the sinks, unless the same kind about
    the same login went out in the last 5 minutes or 30 alerts went out in the
    last 10 (so an attacker can't flood the channel). Never raises.

    ``background=False`` runs sinks inline (tests)."""

    def __init__(
        self,
        app_id: str,
        option: AlertsOption | None,
        now: Callable[[], int],
        env: Mapping[str, str] | None = None,
        *,
        background: bool = True,
    ) -> None:
        self._app_id = app_id
        self._now = now
        if option is False:
            self._sinks: Sequence[AlertSink] = []
        elif callable(option):
            self._sinks = [option]
        elif option is not None:
            self._sinks = list(option)
        else:
            from_env = alerts_from_env(env)
            self._sinks = from_env or []
            if from_env is not None and not from_env:
                log.warning(
                    "%s: security alerts have no destination. Set "
                    "VAULT_HANDOFF_ALERT_WEBHOOK, or MATTERMOST_URL + "
                    "MATTERMOST_ACCESS_TOKEN + VAULT_HANDOFF_ALERT_CHANNEL; "
                    "VAULT_HANDOFF_ALERTS=off turns them off.",
                    app_id,
                )
        self._lock = threading.Lock()
        self._last: dict[str, int] = {}
        self._window_start = 0
        self._sent_in_window = 0
        self._suppressed = 0
        self._background = background
        self._queue: queue.Queue[SecurityEvent] | None = None

    def __call__(self, kind: str, who: Principal | Any | None, detail: str) -> None:
        t = self._now()
        if len(detail) > MAX_DETAIL:
            detail = detail[:MAX_DETAIL] + "…"
        event = SecurityEvent(
            kind=kind,
            app_id=self._app_id,
            at=t,
            detail=detail,
            user_id=getattr(who, "user_id", None) or None,
            username=getattr(who, "username", None) or None,
            name=getattr(who, "name", None) or None,
            ip=getattr(who, "ip", None) or None,
        )
        log.warning(
            "SECURITY %s %s user=%s ip=%s %s",
            self._app_id,
            kind,
            json.dumps(event.user_id),
            json.dumps(event.ip),
            json.dumps(event.detail, ensure_ascii=False),
        )
        if not self._sinks:
            return
        with self._lock:
            key = f"{kind}\0{event.user_id or event.ip or '-'}"
            last = self._last.get(key)
            if last is not None and t - last < THROTTLE_MS:
                return
            if t - self._window_start >= GLOBAL_WINDOW_MS:
                self._window_start = t
                self._sent_in_window = 0
            if self._sent_in_window >= GLOBAL_MAX:
                self._suppressed += 1
                return
            self._sent_in_window += 1
            if len(self._last) > 1000:
                self._last.clear()
            self._last[key] = t
            if self._suppressed:
                event = replace(event, suppressed=self._suppressed)
                self._suppressed = 0
        if self._background:
            self._enqueue(event)
        else:
            self._deliver(event)

    def _deliver(self, event: SecurityEvent) -> None:
        for sink in self._sinks:
            try:
                sink(event)
            except Exception as error:  # noqa: BLE001 (an alert must never break a request)
                log.error("security alert failed to send: %s", error)

    def _enqueue(self, event: SecurityEvent) -> None:
        with self._lock:
            if self._queue is None:
                self._queue = queue.Queue(maxsize=200)
                threading.Thread(
                    target=self._worker, name="vault-handoff-alerts", daemon=True
                ).start()
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            log.error("security alert queue is full; dropped %s", event.kind)

    def _worker(self) -> None:
        assert self._queue is not None
        while True:
            self._deliver(self._queue.get())
