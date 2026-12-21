#!/usr/bin/env python3
"""
Manual integration check of keycloak_oauth against a real (development) Keycloak server.

It imports the library from this repository checkout, not from an installed package, so it
tests exactly the code on the current branch. Secrets are read from environment variables
or prompted for, never taken from the command line, and never printed.

Keycloak setup (use a throwaway realm and test users):
  * A confidential client with "Client authentication" ON and:
      - Standard flow ON, valid redirect URI exactly: http://localhost/callback
      - Service accounts roles ON                (for the client credentials checks)
      - OAuth 2.0 Device Authorization Grant ON  (only for --device)
  * A test user with a password and no required actions.
  * Optional: a second user with OTP configured, to check the MFA error message.

Environment variables:
  KC_BASE_URL         e.g. https://keycloak.local:8443   (required)
  KC_REALM            realm name                          (required)
  KC_CLIENT_ID        client id                           (required)
  KC_CLIENT_SECRET    client secret                       (prompted if unset)
  KC_USERNAME         test user                           (required for auth code checks)
  KC_PASSWORD         test user's password                (prompted if unset)
  KC_OTP_USERNAME     optional user with OTP set up
  KC_OTP_PASSWORD     that user's password                (prompted if KC_OTP_USERNAME is set)
  KC_ALLOW_HTTP       set to 1 if the dev server is plain http://
  KC_EXPECTED_ISSUER  only if Keycloak's frontend URL differs from KC_BASE_URL

Usage:
  python tests/integration/check_against_keycloak.py               # auth code + client credentials
  python tests/integration/check_against_keycloak.py --device      # also run the interactive device flow
  python tests/integration/check_against_keycloak.py --only auth   # one group: auth | client | offline
"""
import argparse
import getpass
import os
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path

import requests

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

from keycloak_oauth import AuthCodeFlow, ClientCredentialsFlow, DeviceCodeFlow  # noqa: E402

RESULTS: list[tuple[str, str, str]] = []
SECRETS: list[str] = []


def redact(text: str) -> str:
    for secret in SECRETS:
        if secret:
            text = text.replace(secret, "<redacted>")
    return text


def record(status: str, name: str, detail: str = "") -> None:
    RESULTS.append((status, name, redact(detail)))
    print(f"[{status}] {name}" + (f" - {redact(detail)}" if detail else ""))


def check(name: str, fn, *, expect_error: str | None = None, expect_type=Exception):
    """
    Run fn. With expect_error, PASS only if it raises expect_type containing that text.
    Returns fn's result (or True if it returned None) on success, and None on failure.
    """
    try:
        result = fn()
    except Exception as exc:  # noqa: BLE001 - we report every failure
        message = f"{type(exc).__name__}: {exc}"
        if expect_error is not None and isinstance(exc, expect_type) and expect_error in str(exc):
            record("PASS", name, message)
        else:
            record("FAIL", name, message)
            if os.environ.get("KC_DEBUG"):
                print(redact(traceback.format_exc()))
        return None
    if expect_error is not None:
        record("FAIL", name, f"expected an error containing {expect_error!r}, got none")
    else:
        record("PASS", name)
    return True if result is None else result


def env(name: str, required: bool = True) -> str | None:
    value = os.environ.get(name)
    if required and not value:
        sys.exit(f"Missing environment variable {name}. See the docstring at the top of this file.")
    return value


def secret_env(name: str, prompt: str) -> str:
    value = os.environ.get(name) or getpass.getpass(prompt)
    SECRETS.append(value)
    return value


class Config:
    def __init__(self, need_user: bool):
        self.base_url = env("KC_BASE_URL")
        self.realm = env("KC_REALM")
        self.client_id = env("KC_CLIENT_ID")
        self.client_secret = secret_env("KC_CLIENT_SECRET", "Client secret: ")
        self.allow_http = os.environ.get("KC_ALLOW_HTTP") == "1"
        self.expected_issuer = os.environ.get("KC_EXPECTED_ISSUER") or None
        self.username = env("KC_USERNAME", required=need_user)
        self.password = secret_env("KC_PASSWORD", f"Password for {self.username}: ") if need_user else None
        self.otp_username = os.environ.get("KC_OTP_USERNAME")
        self.otp_password = (secret_env("KC_OTP_PASSWORD", f"Password for {self.otp_username}: ")
                             if self.otp_username else None)

    def common(self, **overrides) -> dict:
        kwargs = dict(auth_server=self.base_url, realm=self.realm, client_id=self.client_id,
                      client_secret=self.client_secret, allow_insecure_http=self.allow_http,
                      expected_issuer=self.expected_issuer)
        kwargs.update(overrides)
        return kwargs

    def auth_flow(self, **overrides) -> AuthCodeFlow:
        kwargs = self.common(user_id=self.username, user_password=self.password)
        kwargs.update(overrides)
        return AuthCodeFlow(**kwargs)


def introspect(flow, token: str) -> dict:
    """Ask Keycloak itself whether a token is genuine and active (RFC 7662)."""
    endpoint = flow.openid_configuration["introspection_endpoint"]
    resp = requests.post(endpoint, data={"token": token, "client_id": flow.client_id,
                                         "client_secret": flow.client_secret}, timeout=30)
    resp.raise_for_status()
    return resp.json()


def assert_active(flow, token: str, label: str) -> None:
    data = introspect(flow, token)
    if not data.get("active"):
        raise AssertionError(f"Keycloak reports the {label} as not active")


def assert_future(expiry: datetime | None, label: str) -> None:
    if expiry is None or expiry <= datetime.now(tz=timezone.utc):
        raise AssertionError(f"{label} expiry is missing or in the past: {expiry}")


def assert_masked(flow, values: list[str]) -> None:
    dump = repr(vars(flow)) + repr(flow)
    leaked = [v for v in values if v and v in dump]
    if leaked:
        raise AssertionError(f"{len(leaked)} secret value(s) visible in vars()/repr()")


# --------------------------------------------------------------------------------------------
def offline_checks(cfg: Config) -> None:
    """Input validation that fails before any request reaches the server."""
    print("\n== Offline input validation ==")
    https_url = cfg.base_url.replace("http://", "https://", 1)
    http_url = https_url.replace("https://", "http://", 1)
    check("http:// refused without allow_insecure_http",
          lambda: ClientCredentialsFlow(**cfg.common(auth_server=http_url, allow_insecure_http=False)),
          expect_error="must use 'https://'", expect_type=ValueError)
    check("realm '..' refused",
          lambda: ClientCredentialsFlow(**cfg.common(realm="..")),
          expect_error="Invalid realm", expect_type=ValueError)
    check("non-http(s) scheme refused",
          lambda: ClientCredentialsFlow(**cfg.common(auth_server="ftp://example.invalid")),
          expect_type=ValueError, expect_error="proper base URL")


def discovery_checks(cfg: Config) -> None:
    print("\n== Discovery document ==")
    check("discovery succeeds and issuer matches",
          lambda: ClientCredentialsFlow(**cfg.common()))
    check("unknown realm is refused",
          lambda: ClientCredentialsFlow(**cfg.common(realm="this-realm-does-not-exist-kc-check")),
          expect_error="Could not get requisite information", expect_type=RuntimeError)
    check("wrong expected_issuer is refused",
          lambda: ClientCredentialsFlow(**cfg.common(expected_issuer="https://wrong.invalid/realms/x")),
          expect_error="does not match expected issuer", expect_type=RuntimeError)


def auth_code_checks(cfg: Config) -> None:
    print("\n== Authorization code flow ==")
    flow = check("construct AuthCodeFlow (PKCE on by default)", cfg.auth_flow)
    if flow is None:
        return

    def first_login():
        tokens = flow.run_auth_flow()
        assert_future(flow.access_token_expiry, "access token")
        if not flow.id_token:
            raise AssertionError("no ID token stored")
        assert_active(flow, flow.access_token, "access token")
        return tokens

    if check("login, code exchange, ID token checks, token is active", first_login) is None:
        return

    def refresh():
        old = flow.access_token
        flow.run_refresh_flow()
        if flow.access_token == old:
            raise AssertionError("access token did not change after refresh")
        assert_active(flow, flow.access_token, "refreshed access token")
    check("refresh flow returns a new, active access token", refresh)

    check("second full login on the same object (fresh state/nonce/PKCE)",
          lambda: flow.run_auth_flow())

    check("secrets and tokens masked in vars()/repr()",
          lambda: assert_masked(flow, [cfg.client_secret, cfg.password,
                                       flow.access_token, flow.refresh_token, flow.id_token]))

    check("wrong password gives a clear error",
          lambda: cfg.auth_flow(user_password=cfg.password + "-wrong").run_auth_flow(),
          expect_error="invalid username or password", expect_type=RuntimeError)

    check("wrong client secret is refused at the token endpoint",
          lambda: cfg.auth_flow(client_secret="wrong-secret").run_auth_flow(),
          expect_error="Unable to exchange authorization code", expect_type=RuntimeError)

    # Informational: whether this client also accepts requests without PKCE. If the client
    # has "PKCE method" set in Keycloak, a failure here is the correct server behaviour.
    try:
        cfg.auth_flow(use_pkce=False).run_auth_flow()
        record("INFO", "use_pkce=False accepted (client does not enforce PKCE)")
    except Exception as exc:  # noqa: BLE001
        record("INFO", "use_pkce=False rejected (client enforces PKCE)", f"{exc}")

    if cfg.otp_username:
        check("OTP user gives the MFA error message",
              lambda: cfg.auth_flow(user_id=cfg.otp_username,
                                    user_password=cfg.otp_password).run_auth_flow(),
              expect_error="MFA", expect_type=RuntimeError)
    else:
        record("SKIP", "OTP user check", "KC_OTP_USERNAME not set")


def client_credentials_checks(cfg: Config) -> None:
    print("\n== Client credentials flow ==")
    flow = check("construct ClientCredentialsFlow", lambda: ClientCredentialsFlow(**cfg.common()))
    if flow is None:
        return

    def get_tokens():
        flow.get_tokens()
        assert_future(flow.access_token_expiry, "access token")
        assert_active(flow, flow.access_token, "access token")
    if check("get_tokens returns an active access token", get_tokens) is None:
        return

    def refresh():
        path = "refresh grant" if flow.refresh_token else "re-run of client credentials grant"
        flow.refresh_access_token()
        assert_active(flow, flow.access_token, "refreshed access token")
        return path
    path = check("refresh_access_token works", refresh)
    if path:
        record("INFO", f"client credentials refresh used: {path}")

    check("repr() works", lambda: repr(flow))
    check("secrets and tokens masked in vars()/repr()",
          lambda: assert_masked(flow, [cfg.client_secret, flow.access_token, flow.refresh_token]))

    check("wrong client secret gives an HTTP error",
          lambda: ClientCredentialsFlow(**cfg.common(client_secret="wrong-secret")).get_tokens(),
          expect_error="HTTP 401", expect_type=RuntimeError)


def device_checks(cfg: Config) -> None:
    print("\n== Device flow (interactive) ==")
    print("Complete the login in a browser when prompted. Check that the printed code is the")
    print("short user code (e.g. ABCD-EFGH), not a long device_code.\n")
    flow = check("construct DeviceCodeFlow", lambda: DeviceCodeFlow(**cfg.common()))
    if flow is None:
        return

    def run():
        flow.authenticate()
        assert_active(flow, flow.access_token, "access token")
    check("device login completes and token is active", run)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--device", action="store_true", help="also run the interactive device flow")
    parser.add_argument("--only", choices=["auth", "client", "offline"],
                        help="run only one group of checks")
    args = parser.parse_args()

    need_user = args.only in (None, "auth")
    cfg = Config(need_user=need_user)

    offline_checks(cfg)
    if args.only != "offline":
        discovery_checks(cfg)
    if args.only in (None, "auth"):
        auth_code_checks(cfg)
    if args.only in (None, "client"):
        client_credentials_checks(cfg)
    if args.device:
        device_checks(cfg)

    counts = {s: sum(1 for r in RESULTS if r[0] == s) for s in ("PASS", "FAIL", "SKIP", "INFO")}
    print(f"\nSummary: {counts['PASS']} passed, {counts['FAIL']} failed, "
          f"{counts['SKIP']} skipped, {counts['INFO']} informational")
    for status, name, detail in RESULTS:
        if status == "FAIL":
            print(f"  FAIL {name}: {detail}")
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
