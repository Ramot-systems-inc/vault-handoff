"""Hive key attestations (SPEC section 8.7).

Hive vouches, in a short-lived RS256 JWT checkable against its published JWKS,
that a signed-in user holds an ephemeral P-256 public key. With attestation on,
the vault asks Hive for one (``POST <issuer>/attest-key/`` with the user's own
Hive token) and checks it before relaying a hand-off request.
"""

from __future__ import annotations

import json
import re
import threading
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .protocol import P256_RAW_LENGTH, Principal, VaultError, from_b64u, to_b64u

ATTESTATION_TYPE = "hive-key-attestation+jwt"
#: Hive's staff clearances start at Segel (3).
DEFAULT_MIN_CLEARANCE = 3
#: Clock skew allowed on ``exp`` and ``iat``.
ATTESTATION_LEEWAY_MS = 30_000
_JWKS_MAX_AGE_MS = 10 * 60_000
_JWKS_MIN_REFETCH_MS = 60_000
_MAX_TOKEN_LENGTH = 8192

#: ``(method, url, headers, body, timeout_s) -> (status, body)``; raises OSError
#: when the server can't be reached.
HttpClient = Callable[
    [str, str, Mapping[str, str], bytes | None, float], tuple[int, bytes]
]


class AttestationError(Exception):
    """Why an attestation was refused: a message for logs and alerts."""


class HiveUnavailableError(Exception):
    """Hive (or its JWKS) answered something unusable."""


def _urllib_http(
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: bytes | None,
    timeout: float,
) -> tuple[int, bytes]:
    if not url.startswith(("https://", "http://")):
        raise OSError(f"Not an http(s) URL: {url}")
    request = urllib.request.Request(
        url, data=body, headers=dict(headers), method=method
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def jwks_url(issuer: str) -> str:
    """``<issuer>/.well-known/jwks.json``, as django-oauth-toolkit serves it."""
    return f"{issuer.rstrip('/')}/.well-known/jwks.json"


def public_key_parts(public_key: str) -> tuple[str, str]:
    """The base64url X and Y of a raw uncompressed P-256 point."""
    raw = from_b64u(public_key)
    if len(raw) != P256_RAW_LENGTH or raw[0] != 0x04:
        raise VaultError("invalid", "Malformed public key")
    return to_b64u(raw[1:33]), to_b64u(raw[33:])


class JwksCache:
    """Hive's signing keys, cached for 10 minutes. An unknown key id refetches
    the set, at most once a minute (Hive rotated its key)."""

    def __init__(
        self,
        issuer: str,
        fetch_json: Callable[[str], Any],
        now: Callable[[], int],
    ) -> None:
        self._issuer = issuer
        self._fetch_json = fetch_json
        self._now = now
        self._keys: dict[str, rsa.RSAPublicKey] = {}
        self._fetched_at: int | None = None
        self._lock = threading.Lock()

    def _refresh(self) -> None:
        body = self._fetch_json(jwks_url(self._issuer))
        keys = body.get("keys") if isinstance(body, dict) else None
        if not isinstance(keys, list):
            raise HiveUnavailableError("Hive's JWKS has no keys")
        found: dict[str, rsa.RSAPublicKey] = {}
        for jwk in keys:
            if not isinstance(jwk, dict) or jwk.get("kty") != "RSA":
                continue
            kid = jwk.get("kid")
            if not isinstance(kid, str) or jwk.get("use", "sig") != "sig":
                continue
            try:
                n = int.from_bytes(from_b64u(jwk.get("n")), "big")
                e = int.from_bytes(from_b64u(jwk.get("e")), "big")
                found[kid] = rsa.RSAPublicNumbers(e, n).public_key()
            except (VaultError, ValueError):
                continue
        self._keys = found
        self._fetched_at = self._now()

    def __call__(self, kid: str) -> rsa.RSAPublicKey:
        with self._lock:
            age = None if self._fetched_at is None else self._now() - self._fetched_at
            if (
                age is None
                or age > _JWKS_MAX_AGE_MS
                or (kid not in self._keys and age > _JWKS_MIN_REFETCH_MS)
            ):
                self._refresh()
            key = self._keys.get(kid)
        if key is None:
            raise AttestationError(f'Hive has no signing key "{kid}"')
        return key


def _part(segment: str, what: str) -> dict[str, Any]:
    try:
        value = json.loads(from_b64u(segment).decode("utf-8"))
    except (VaultError, UnicodeDecodeError, ValueError):
        value = None
    if not isinstance(value, dict):
        raise AttestationError(f"Malformed attestation {what}")
    return value


def _number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def verify_key_attestation(
    token: object,
    *,
    issuer: str,
    audience: str,
    public_key: str,
    username: str,
    get_key: Callable[[str], rsa.RSAPublicKey],
    now_ms: int,
    min_clearance: int = DEFAULT_MIN_CLEARANCE,
) -> dict[str, Any]:
    """Checks a Hive key attestation (SPEC section 8.7) and returns its claims,
    or raises AttestationError saying why not."""
    if not isinstance(token, str) or len(token) > _MAX_TOKEN_LENGTH:
        raise AttestationError("Missing attestation")
    segments = token.split(".")
    if len(segments) != 3:
        raise AttestationError("Malformed attestation")
    h, c, s = segments
    header = _part(h, "header")
    if header.get("alg") != "RS256":
        raise AttestationError("Attestation is not RS256")
    if header.get("typ") != ATTESTATION_TYPE:
        raise AttestationError("Not a Hive key attestation")
    kid = header.get("kid")
    if not isinstance(kid, str):
        raise AttestationError("Attestation has no key id")
    try:
        signature = from_b64u(s)
    except VaultError:
        raise AttestationError("Malformed attestation signature") from None
    key = get_key(kid)
    try:
        key.verify(
            signature, f"{h}.{c}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256()
        )
    except InvalidSignature:
        raise AttestationError("Attestation signature is invalid") from None

    claims = _part(c, "claims")
    if claims.get("iss") != issuer.rstrip("/"):
        raise AttestationError(f"Attestation issued by {claims.get('iss')}")
    aud = claims.get("aud")
    if audience not in (aud if isinstance(aud, list) else [aud]):
        raise AttestationError("Attestation is for another app")
    exp, iat = claims.get("exp"), claims.get("iat")
    if not _number(exp) or exp * 1000 + ATTESTATION_LEEWAY_MS < now_ms:
        raise AttestationError("Attestation expired")
    if not _number(iat) or iat * 1000 - ATTESTATION_LEEWAY_MS > now_ms:
        raise AttestationError("Attestation issued in the future")
    named = claims.get("preferred_username")
    if not isinstance(named, str) or named.lower() != username.lower():
        raise AttestationError(f"Attestation names {named}, not {username}")
    clearance = claims.get("clearance")
    if not _number(clearance) or clearance < min_clearance:
        raise AttestationError(f"Clearance {clearance} is below {min_clearance}")
    try:
        x, y = public_key_parts(public_key)
    except VaultError:
        raise AttestationError("Malformed public key") from None
    cnf = claims.get("cnf")
    jwk = cnf.get("jwk") if isinstance(cnf, dict) else None
    if not isinstance(jwk, dict) or (
        jwk.get("kty"),
        jwk.get("crv"),
        jwk.get("x"),
        jwk.get("y"),
    ) != ("EC", "P-256", x, y):
        raise AttestationError("Attestation is for another key")
    return claims


@dataclass(frozen=True)
class HiveAttestation:
    """Options for Hive key attestation (SPEC section 8.7)."""

    #: Hive's SSO issuer, e.g. ``https://hive.example/api/core/sso``.
    issuer: str
    #: Lowest Hive clearance that may receive the password (3 = Segel).
    min_clearance: int = DEFAULT_MIN_CLEARANCE
    #: HTTP client (tests, proxies); default urllib.
    http: HttpClient | None = None
    timeout_s: float = 5.0


class HiveAttestor:
    """Asks Hive to attest a requester's key and checks the answer."""

    def __init__(
        self,
        options: HiveAttestation,
        *,
        app_id: str,
        now: Callable[[], int],
        refused: Callable[[Principal, str], None],
    ) -> None:
        issuer = options.issuer.strip().rstrip("/")
        if not re.match(r"^https?://[^/]", issuer):
            raise ValueError("The Hive issuer must be an http(s) URL")
        self.issuer = issuer
        self.min_clearance = options.min_clearance
        self._app_id = app_id
        self._now = now
        self._refused = refused
        self._http = options.http or _urllib_http
        self._timeout = options.timeout_s
        self._get_key = JwksCache(issuer, self._fetch_json, now)

    def _fetch_json(self, url: str) -> Any:
        status, body = self._http(
            "GET", url, {"Accept": "application/json"}, None, self._timeout
        )
        if status != 200:
            raise HiveUnavailableError(f"HTTP {status}")
        return json.loads(body)

    @staticmethod
    def _unreachable() -> VaultError:
        return VaultError(
            "unavailable", "Hive can't confirm who you are right now. Try again."
        )

    def attest(self, p: Principal, public_key: str) -> str:
        """Hive's attestation of ``public_key`` for ``p``, checked. Raises VaultError."""
        if not p.username:
            raise VaultError("forbidden", "This login has no Hive username to attest")
        if not p.hive_token:
            raise VaultError("refresh", "Sign in through Hive again to ask a colleague")
        body = json.dumps({"public_key": public_key, "audience": self._app_id})
        try:
            status, answer = self._http(
                "POST",
                f"{self.issuer}/attest-key/",
                {
                    "Authorization": f"Bearer {p.hive_token}",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
                body.encode(),
                self._timeout,
            )
        except OSError:
            raise self._unreachable() from None
        if status == 401:
            raise VaultError("refresh", "Your Hive login expired: sign in again")
        if status == 403:
            self._refused(p, "Hive refused to attest this login's key")
            raise VaultError("forbidden", "Hive won't vouch for this login")
        if status != 200:
            raise self._unreachable()
        try:
            parsed = json.loads(answer)
        except ValueError:
            raise self._unreachable() from None
        token = parsed.get("token") if isinstance(parsed, dict) else None
        try:
            verify_key_attestation(
                token,
                issuer=self.issuer,
                audience=self._app_id,
                public_key=public_key,
                username=p.username,
                get_key=self._get_key,
                now_ms=self._now(),
                min_clearance=self.min_clearance,
            )
        except AttestationError as error:
            self._refused(p, f"Hive's attestation didn't check out: {error}")
            raise VaultError(
                "forbidden", "Hive doesn't confirm this login may get the password"
            ) from None
        except (OSError, ValueError, HiveUnavailableError):
            raise self._unreachable() from None
        assert isinstance(token, str)
        return token


def hive_attestor_from(
    option: HiveAttestation | bool | None,
    *,
    app_id: str,
    env: Mapping[str, str],
    now: Callable[[], int],
    refused: Callable[[Principal, str], None],
) -> HiveAttestor | None:
    """The option, else ``VAULT_HANDOFF_HIVE_URL`` (and ``..._MIN_CLEARANCE``),
    else None (off). ``False`` turns it off."""
    if option is False:
        return None
    if not isinstance(option, HiveAttestation):
        issuer = env.get("VAULT_HANDOFF_HIVE_URL", "").strip()
        if not issuer:
            return None
        minimum = env.get("VAULT_HANDOFF_HIVE_MIN_CLEARANCE")
        option = HiveAttestation(
            issuer=issuer,
            min_clearance=int(minimum) if minimum else DEFAULT_MIN_CLEARANCE,
        )
    return HiveAttestor(option, app_id=app_id, now=now, refused=refused)
