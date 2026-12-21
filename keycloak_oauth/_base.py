from datetime import datetime
from urllib.parse import quote, urlparse

import requests

from .util import Secret, generate_random_string, is_expired, token_expiry

# Default timeout (seconds) applied to every HTTP request made by this library.
DEFAULT_TIMEOUT = 30

_DEFAULT_PORTS = {"http": 80, "https": 443}


def _origin(url: str) -> tuple[str, str, int | None]:
    """Return the (scheme, host, port) origin of a URL, normalized for comparison."""
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    return scheme, (parsed.hostname or "").lower(), parsed.port or _DEFAULT_PORTS.get(scheme)


def _validate_base_url(url: str, allow_insecure_http: bool) -> None:
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if not parsed.hostname:
        raise ValueError("The Keycloak base URL has no host name.")
    if scheme == "https":
        return
    if scheme == "http":
        if allow_insecure_http:
            return
        raise ValueError("The Keycloak base URL must use 'https://'. Plain 'http://' sends "
                         "passwords, client secrets and tokens unencrypted; pass "
                         "allow_insecure_http=True only for local development.")
    raise ValueError("You did not provide a proper base URL for the Keycloak server you "
                     "wish to use. It must start with 'https://' (or 'http://' with "
                     "allow_insecure_http=True).")


def _validate_realm(realm: str) -> None:
    # Percent-encoding does not touch '.', and HTTP clients collapse '.' and '..' path
    # segments, so those would escape /realms/. Control characters are never valid.
    if not realm or realm in (".", "..") or any(ord(c) < 0x20 or ord(c) == 0x7f for c in realm):
        raise ValueError(f"Invalid realm name: {realm!r}")


def _realm_base(auth_server: str, realm: str) -> str:
    # Keep any path prefix on the base URL (e.g. '/auth' on older Keycloak releases)
    # and percent-encode the realm so it cannot inject path segments or a query string.
    _validate_realm(realm)
    return f"{auth_server.rstrip('/')}/realms/{quote(realm, safe='')}"


# noinspection HttpUrlsUsage
class BaseAuthHandler:
    _repr_name = "KeycloakOAuth.BaseAuthHandler"

    def __init__(self, auth_server_base_url: str, realm: str, client_id: str, client_secret: str,
                 allow_insecure_http: bool = False, expected_issuer: str | None = None,
                 timeout: float = DEFAULT_TIMEOUT):
        # Initialize a new HTTP requests Session for cookie integrity
        self._session = requests.Session()
        self._timeout = timeout
        self._allow_insecure_http = allow_insecure_http

        # Initialize certain static data values we'll need.
        _validate_base_url(auth_server_base_url, allow_insecure_http)
        self._auth_server = auth_server_base_url  # Keycloak URL
        self._redirect_uri = "http://localhost/callback"

        # Some values are from input. Secrets are wrapped so that repr(), logging of
        # vars(obj) or a debugger's variable view shows a mask instead of the value.
        self._realm = realm  # auth realm in Keycloak
        self.client_id = client_id
        self.client_secret = client_secret

        # Token state, shared by every flow. Also wrapped in Secret.
        self._access_token: Secret | None = None
        self._access_token_expiry: datetime | None = None
        self._refresh_token: Secret | None = None
        self._refresh_token_expiry: datetime | None = None

        # And now we also provide some fetched and calculated items.
        ## _oidc is used to get the OpenID Connect configuration which includes
        ## requisite items for the auth flows.  This is stored in _openid_config if
        ## the request returned a 200 OK response.
        realm_base = _realm_base(self._auth_server, realm)
        _oidc = self._get(f"{realm_base}/.well-known/openid-configuration",
                          allow_redirects=False)
        if _oidc.status_code != 200:
            raise RuntimeError("Could not get requisite information from specified auth server "
                               f"(HTTP {_oidc.status_code}). Double check the base URL and the "
                               "realm you specified; redirects are not followed.")
        ## We store the OpenID Configuration data here
        self._openid_config = _oidc.json()

        ## OIDC Discovery 1.0 section 4.3: the issuer in the document MUST match the issuer
        ## the client expected. If Keycloak's frontend hostname differs from the URL used to
        ## reach it, pass expected_issuer explicitly.
        self._issuer = expected_issuer or realm_base
        if self._openid_config.get("issuer") != self._issuer:
            raise RuntimeError(f"OpenID configuration issuer {self._openid_config.get('issuer')!r} "
                               f"does not match expected issuer {self._issuer!r}.")

        ## Only instantiate token endpoint which is common to all auth formats
        self._token_endpoint = self._trusted_endpoint("token_endpoint")

    def __repr__(self):
        struct = [f"<{self._repr_name}",
                  f"realm={self._realm}",
                  f"ClientID={self.client_id}"]
        struct.extend(self._repr_extra())
        for name, token, expiry in (("access_token", self._access_token, self._access_token_expiry),
                                    ("refresh_token", self._refresh_token, self._refresh_token_expiry)):
            if not token:
                struct.append(f"{name}=empty")
            elif is_expired(expiry):
                struct.append(f"{name}=expired")
            else:
                struct.append(f"{name}=available")

        return " ".join(struct) + ">"

    def _repr_extra(self) -> list[str]:
        return []

    def _same_origin_as_issuer(self, url: str) -> bool:
        return _origin(url) == _origin(self._issuer)

    def _trusted_endpoint(self, key: str) -> str:
        """
        Fetch an endpoint URL from the discovery document, refusing it unless it shares
        the issuer's origin (scheme + host + port). This stops a tampered discovery document
        from redirecting credentials or tokens to another server.
        """
        try:
            url = self._openid_config[key]
        except KeyError:
            raise RuntimeError(f"The auth server's OpenID configuration has no '{key}'.") from None
        if not self._same_origin_as_issuer(url):
            raise RuntimeError(f"Refusing to use {key} {url!r}: it is not on the same origin "
                               f"as the issuer {self._issuer!r}.")
        return url

    def _get(self, url: str, **kwargs) -> requests.Response:
        kwargs.setdefault("timeout", self._timeout)
        return self._session.get(url, **kwargs)

    def _post(self, url: str, **kwargs) -> requests.Response:
        kwargs.setdefault("timeout", self._timeout)
        return self._session.post(url, **kwargs)

    def _clean_session(self):
        # Used to reset the session to 'clean' - Keycloak related cookies don't like persisting.
        # So, we need a base helper function elsewhere for subclasses that inherit this one
        # to allow easy reset of the session BEFORE reinitializing an auth flow.
        self._session.close()
        self._session = requests.Session()

    def _store_tokens(self, tokens: dict) -> None:
        """Store a token endpoint response. Keeps the old refresh token if none was issued."""
        access_token = tokens['access_token']
        self._access_token = Secret(access_token)
        self._access_token_expiry = token_expiry(access_token)

        # Keycloak omits refresh_token when refresh-token rotation is off or for client
        # credentials; keep the one we already hold in that case.
        if tokens.get('refresh_token'):
            self._refresh_token = Secret(tokens['refresh_token'])
            self._refresh_token_expiry = token_expiry(tokens['refresh_token'])

    def _refresh_grant(self, refresh_token: str) -> dict:
        if not refresh_token:
            raise RuntimeError("No refresh token available; run the full auth flow first.")
        if is_expired(token_expiry(refresh_token)):
            raise RuntimeError("Your refresh token has expired. You must start over with "
                               "the entire OAuth flow from the beginning.")

        refresh_req = self._post(
            self.token_endpoint,
            data={
                "refresh_token": refresh_token,
                "grant_type": "refresh_token",
                "client_id": self.client_id,
                "client_secret": self.client_secret
            },
            allow_redirects=False
        )
        if refresh_req.status_code != 200:
            raise RuntimeError(f"Unable to refresh token (HTTP {refresh_req.status_code}).")

        tokens = refresh_req.json()
        self._store_tokens(tokens)
        return tokens

    @property
    def client_secret(self) -> str:
        return self._client_secret.reveal()

    @client_secret.setter
    def client_secret(self, value: str) -> None:
        self._client_secret = Secret(value)

    @property
    def realm(self) -> str:
        return self._realm

    @property
    def auth_server(self) -> str:
        return self._auth_server

    @property
    def issuer(self) -> str:
        return self._issuer

    @property
    def token_endpoint(self) -> str:
        return self._token_endpoint

    @property
    def openid_configuration(self) -> dict:
        return self._openid_config

    @property
    def access_token(self) -> str | None:
        if self._access_token and is_expired(self._access_token_expiry):
            raise RuntimeWarning("WARNING: The retrieved access key is expired.")
        return self._access_token.reveal() if self._access_token else None

    @property
    def access_token_expiry(self) -> datetime | None:
        return self._access_token_expiry

    @property
    def refresh_token(self) -> str | None:
        if self._refresh_token and is_expired(self._refresh_token_expiry):
            raise RuntimeWarning("WARNING: The retrieved refresh key is expired.")
        return self._refresh_token.reveal() if self._refresh_token else None

    @property
    def refresh_token_expiry(self) -> datetime | None:
        return self._refresh_token_expiry


class BaseAuthParameterGenerator:
    def __init__(self, auth_server: str, realm: str, client_id: str, client_secret: str,
                 allow_insecure_http: bool = False):
        # Initialize a new HTTP requests Session for cookie integrity
        self._session = requests.Session()

        # Initialize certain static data values we'll need.
        _validate_base_url(auth_server, allow_insecure_http)
        self._auth_server = auth_server
        self._redirect_uri = "http://localhost/callback"

        # Some values are from input
        self._realm = realm  # auth realm in Keycloak
        self.client_id = client_id
        self._client_secret = Secret(client_secret)

        ## Only instantiate token endpoint which is common to all auth formats
        self._token_endpoint = f"{_realm_base(self._auth_server, realm)}/protocol/openid-connect/token"

        ## State is not used in every type of request, but it doesn't hurt to generate.
        self._state = generate_random_string(32)

    @property
    def client_secret(self) -> str:
        return self._client_secret.reveal()

    @property
    def realm(self) -> str:
        return self._realm

    @property
    def auth_server(self) -> str:
        return self._auth_server

    @property
    def token_endpoint(self) -> str:
        return self._token_endpoint
