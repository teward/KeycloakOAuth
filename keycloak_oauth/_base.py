from urllib.parse import quote, urlparse

import requests

from .util import generate_random_string

# Default timeout (seconds) applied to every HTTP request made by this library.
DEFAULT_TIMEOUT = 30


def _origin(url: str) -> tuple[str, str]:
    """Return the (scheme, netloc) origin of a URL, lower-cased for comparison."""
    parsed = urlparse(url)
    return parsed.scheme.lower(), parsed.netloc.lower()


def _validate_base_url(url: str, allow_insecure_http: bool) -> None:
    scheme = urlparse(url).scheme.lower()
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


def _realm_base(auth_server: str, realm: str) -> str:
    # Keep any path prefix on the base URL (e.g. '/auth' on older Keycloak releases)
    # and percent-encode the realm so it cannot inject path segments or a query string.
    return f"{auth_server.rstrip('/')}/realms/{quote(realm, safe='')}"


# noinspection HttpUrlsUsage
class BaseAuthHandler:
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

        # Some values are from input
        self._realm = realm  # auth realm in Keycloak
        self.client_id = client_id
        self.client_secret = client_secret

        # And now we also provide some fetched and calculated items.
        ## _oidc is used to get the OpenID Connect configuration which includes
        ## requisite items for the auth flows.  This is stored in _openid_config if
        ## the request returned a 200 OK response.
        realm_base = _realm_base(self._auth_server, realm)
        _oidc = self._get(f"{realm_base}/.well-known/openid-configuration",
                          allow_redirects=False)
        if _oidc.status_code != 200:
            raise RuntimeError("Could not get requisite information from specified auth server. "
                               "Double check the realm you specified.")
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
        if _origin(url) != _origin(self._issuer):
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
        self.client_secret = client_secret

        ## Only instantiate token endpoint which is common to all auth formats
        self._token_endpoint = f"{_realm_base(self._auth_server, realm)}/protocol/openid-connect/token"

        ## State is not used in every type of request, but it doesn't hurt to generate.
        self._state = generate_random_string(32)

    @property
    def realm(self) -> str:
        return self._realm

    @property
    def auth_server(self) -> str:
        return self._auth_server

    @property
    def token_endpoint(self) -> str:
        return self._token_endpoint
