"""Hive key attestation (SPEC section 8.7), against a fake Hive that signs
real RS256 attestations the way Hive's ``POST /api/core/sso/attest-key/`` does."""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping
from typing import Any

import pytest
from conftest import PASSWORD, Clock, principal, submit
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from vault_handoff import AttestationError, HiveAttestation, verify_key_attestation
from vault_handoff.attestation import JwksCache, public_key_parts
from vault_handoff.protocol import VaultError
from vault_handoff.seal import new_key_pair

ISSUER = "https://hive.test/api/core/sso"


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _int(value: int) -> str:
    return b64u(value.to_bytes((value.bit_length() + 7) // 8, "big"))


class FakeHive:
    """Hive's attest-key endpoint and JWKS. Tokens map to (username, clearance)."""

    def __init__(self, clock: Clock) -> None:
        self.clock = clock
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.users: dict[str, tuple[str, int]] = {"tok-2": ("staff2", 3)}
        self.calls: list[tuple[str, str]] = []
        self.down = False
        self.tamper: dict[str, Any] = {}
        self.header: dict[str, Any] = {}

    @property
    def kid(self) -> str:
        numbers = self.key.public_key().public_numbers()
        members = {"e": _int(numbers.e), "kty": "RSA", "n": _int(numbers.n)}
        canonical = json.dumps(members, separators=(",", ":"), sort_keys=True)
        return b64u(hashlib.sha256(canonical.encode()).digest())

    def jwks(self) -> dict[str, Any]:
        numbers = self.key.public_key().public_numbers()
        jwk = {"kty": "RSA", "n": _int(numbers.n), "e": _int(numbers.e)}
        return {"keys": [{"alg": "RS256", "use": "sig", "kid": self.kid, **jwk}]}

    def sign(self, claims: dict[str, Any], header: dict[str, Any] | None = None) -> str:
        head = {
            "alg": "RS256",
            "kid": self.kid,
            "typ": "hive-key-attestation+jwt",
            **(header or {}),
        }
        signing_input = ".".join(
            b64u(json.dumps(part, separators=(",", ":")).encode())
            for part in (head, claims)
        )
        signature = self.key.sign(
            signing_input.encode(), padding.PKCS1v15(), hashes.SHA256()
        )
        return f"{signing_input}.{b64u(signature)}"

    def claims(self, username: str, clearance: int, public_key: str, aud: str):
        x, y = public_key_parts(public_key)
        iat = self.clock() // 1000
        return {
            "iss": ISSUER,
            "aud": aud,
            "sub": "42",
            "preferred_username": username,
            "name": username.title(),
            "clearance": clearance,
            "iat": iat,
            "exp": iat + 120,
            "jti": "j",
            "cnf": {"jwk": {"kty": "EC", "crv": "P-256", "x": x, "y": y}},
        }

    def http(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout: float,
    ) -> tuple[int, bytes]:
        self.calls.append((method, url))
        if self.down:
            raise OSError("connection refused")
        if method == "GET" and url == f"{ISSUER}/.well-known/jwks.json":
            return 200, json.dumps(self.jwks()).encode()
        if method == "POST" and url == f"{ISSUER}/attest-key/":
            token = headers.get("Authorization", "").removeprefix("Bearer ")
            if token not in self.users:
                return 401, b'{"detail":"Given token not valid"}'
            request = json.loads(body or b"{}")
            username, clearance = self.users[token]
            claims = self.claims(
                username, clearance, request["public_key"], request["audience"]
            )
            claims.update(self.tamper)
            return 200, json.dumps(
                {"token": self.sign(claims, self.header), "expires_at": claims["exp"]}
            ).encode()
        return 404, b"{}"


@pytest.fixture
def hive() -> FakeHive:
    return FakeHive(Clock())


def attested_vault(make_vault, hive: FakeHive, **options: Any):
    vault, *_rest = make_vault(
        now=hive.clock,
        hive_attestation=HiveAttestation(issuer=ISSUER, http=hive.http),
        **options,
    )
    submit(vault, principal(1), PASSWORD, create=True)
    alerts = make_vault.alerts_of(vault)
    alerts.clear()
    return vault, alerts


def requester(**extra: Any):
    return principal(2, hive_token="tok-2", **extra)


def test_attested_request_reaches_donors_with_the_attestation(make_vault, hive) -> None:
    vault, alerts = attested_vault(make_vault, hive)
    key = new_key_pair().public_key

    created = vault.request_handoff(requester(), key)

    (listed,) = vault.list_handoffs(principal(1))
    assert listed["id"] == created["id"]
    token = listed["requesterAttestation"]
    claims = verify_key_attestation(
        token,
        issuer=ISSUER,
        audience="test-app",
        public_key=key,
        username="STAFF2",
        get_key=JwksCache(ISSUER, lambda _url: hive.jwks(), hive.clock),
        now_ms=hive.clock(),
    )
    assert claims["clearance"] == 3
    assert alerts == []
    assert ("POST", f"{ISSUER}/attest-key/") in hive.calls


def test_the_hive_token_is_never_logged_or_shown() -> None:
    assert "tok-2" not in repr(requester())


def test_login_without_a_hive_token_must_sign_in_again(make_vault, hive) -> None:
    vault, alerts = attested_vault(make_vault, hive)
    with pytest.raises(VaultError) as error:
        vault.request_handoff(principal(2), new_key_pair().public_key)
    assert error.value.code == "refresh"
    assert vault.list_handoffs(principal(1)) == []
    assert alerts == []


def test_expired_hive_login_must_sign_in_again(make_vault, hive) -> None:
    vault, alerts = attested_vault(make_vault, hive)
    with pytest.raises(VaultError) as error:
        vault.request_handoff(
            principal(2, hive_token="stale"), new_key_pair().public_key
        )
    assert error.value.code == "refresh"
    assert alerts == []


def test_hive_down_is_unavailable_not_an_alert(make_vault, hive) -> None:
    vault, alerts = attested_vault(make_vault, hive)
    hive.down = True
    with pytest.raises(VaultError) as error:
        vault.request_handoff(requester(), new_key_pair().public_key)
    assert error.value.code == "unavailable"
    assert error.value.status == 503
    assert alerts == []


@pytest.mark.parametrize(
    ("tamper", "header"),
    [
        ({"clearance": 2}, {}),  # a checker, not staff
        ({"preferred_username": "someone.else"}, {}),
        ({"aud": "dapi"}, {}),
        ({"iss": "https://evil.test/api/core/sso"}, {}),
        ({"exp": 1}, {}),
        ({"cnf": {"jwk": {"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"}}}, {}),
        ({}, {"typ": "JWT"}),
        ({}, {"kid": "unknown"}),
    ],
)
def test_attestations_that_dont_check_out_are_refused_loudly(
    make_vault, hive, tamper, header
) -> None:
    vault, alerts = attested_vault(make_vault, hive)
    hive.tamper = tamper
    hive.header = header
    with pytest.raises(VaultError) as error:
        vault.request_handoff(requester(), new_key_pair().public_key)
    assert error.value.code == "forbidden"
    assert [a.kind for a in alerts] == ["attestation_failed"]
    assert alerts[0].user_id == "user-2"
    assert vault.list_handoffs(principal(1)) == []


def test_a_forged_signature_is_refused(hive) -> None:
    key = new_key_pair().public_key
    token = hive.sign(hive.claims("staff2", 5, key, "test-app"))
    head, claims, signature = token.split(".")
    forged = f"{head}.{claims[:-2]}xx.{signature}"
    with pytest.raises(AttestationError):
        verify_key_attestation(
            forged,
            issuer=ISSUER,
            audience="test-app",
            public_key=key,
            username="staff2",
            get_key=JwksCache(ISSUER, lambda _url: hive.jwks(), hive.clock),
            now_ms=hive.clock(),
        )


def test_a_rotated_hive_key_is_fetched_but_not_too_often(make_vault, hive) -> None:
    vault, _alerts = attested_vault(make_vault, hive)
    vault.request_handoff(requester(), new_key_pair().public_key)
    hive.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwks = ("GET", f"{ISSUER}/.well-known/jwks.json")

    with pytest.raises(VaultError):  # unknown kid within a minute: no refetch
        vault.request_handoff(requester(), new_key_pair().public_key)
    assert hive.calls.count(jwks) == 1

    hive.clock.advance(61_000)
    vault.request_handoff(requester(), new_key_pair().public_key)
    assert hive.calls.count(jwks) == 2


def test_minimum_clearance_and_url_come_from_the_environment(make_vault, hive) -> None:
    vault, *_rest = make_vault(
        now=hive.clock,
        env={
            "VAULT_HANDOFF_HIVE_URL": ISSUER + "/",
            "VAULT_HANDOFF_HIVE_MIN_CLEARANCE": "5",
        },
    )
    assert vault._hive is not None
    assert vault._hive.issuer == ISSUER
    assert vault._hive.min_clearance == 5


def test_off_unless_configured(make_vault) -> None:
    vault, *_rest = make_vault()
    assert vault._hive is None
    vault, *_rest = make_vault(
        env={"VAULT_HANDOFF_HIVE_URL": ISSUER}, hive_attestation=False
    )
    assert vault._hive is None
