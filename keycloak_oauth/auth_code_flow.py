from datetime import datetime
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, parse_qs

from ._base import BaseAuthHandler, DEFAULT_TIMEOUT, _origin
from .util import generate_pkce, generate_random_string, is_expired, jwt_decode, token_expiry


class _LoginFormFinder(HTMLParser):
    """Collect the action of Keycloak's login form (id='kc-form-login'), plus every form action."""

    def __init__(self):
        super().__init__()
        self.login_action: str | None = None
        self.actions: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag != "form":
            return
        attrs = dict(attrs)
        action = attrs.get("action")
        if not action:
            return
        self.actions.append(action)
        if attrs.get("id") == "kc-form-login" and self.login_action is None:
            self.login_action = action


class AuthCodeFlow(BaseAuthHandler):
    # noinspection PyTypeChecker
    def __init__(self, auth_server: str, realm: str, client_id: str, client_secret: str,
                 user_id: str, user_password: str, use_pkce: bool = True,
                 allow_insecure_http: bool = False, expected_issuer: str | None = None,
                 timeout: float = DEFAULT_TIMEOUT):
        super().__init__(auth_server, realm, client_id, client_secret,
                         allow_insecure_http=allow_insecure_http,
                         expected_issuer=expected_issuer, timeout=timeout)

        # Initialize certain properties as Empty
        self._access_token: str = None
        self._access_token_expiry: datetime = None
        self._refresh_token: str = None
        self._refresh_token_expiry: datetime = None
        self._id_token: str = None

        # Auth Code Flow uses the BaseAuthHandler but also has some extra bits we have to do.
        # Namely, we need user credentials, and determine if we need PKCE or not.

        # Auth Code Flow depends on the authorization endpoint, which is NOT
        # instantiated as a property in the Base Auth handler
        self._authorization_endpoint = self._trusted_endpoint("authorization_endpoint")

        # PKCE is on by default (RFC 9700 / OAuth 2.1). The verifier, state and nonce are
        # single-use, so they are regenerated for every authorization request.
        self._use_pkce = use_pkce
        self._pkce: dict = {}
        self._state: str | None = None
        self._nonce: str | None = None

        # We can now, however, set up dictionaries we'll need later.
        self._user_credentials = {
            "username": user_id,
            "password": user_password
        }

    def __repr__(self):
        struct = ["<KeycloakOAuth.AuthCodeFlow",
                  f"pkce={'yes' if self._use_pkce else 'no'}",
                  f"realm={self._realm}",
                  f"ClientID={self.client_id}"]
        for name, token, expiry in (("access_token", self._access_token, self._access_token_expiry),
                                    ("refresh_token", self._refresh_token, self._refresh_token_expiry)):
            if not token:
                struct.append(f"{name}=empty")
            elif is_expired(expiry):
                struct.append(f"{name}=expired")
            else:
                struct.append(f"{name}=available")

        return " ".join(struct) + ">"

    @property
    def authorization_endpoint(self) -> str:
        # This is added here because it is not part of the core BaseAuthHandler class
        return self._authorization_endpoint

    # noinspection PyUnresolvedReferences
    @property
    def access_token(self) -> str | None:
        if self._access_token and is_expired(self.access_token_expiry):
            raise RuntimeWarning("WARNING: The retrieved access key is expired.")
        return self._access_token

    @property
    def access_token_expiry(self) -> datetime | None:
        return self._access_token_expiry

    # noinspection PyUnresolvedReferences
    @property
    def refresh_token(self) -> str | None:
        if self._refresh_token and is_expired(self.refresh_token_expiry):
            raise RuntimeWarning("WARNING: The retrieved refresh key is expired.")
        return self._refresh_token

    @property
    def refresh_token_expiry(self) -> datetime | None:
        return self._refresh_token_expiry

    @property
    def id_token(self) -> str | None:
        return self._id_token

    def _new_authorization_request(self) -> dict:
        """Generate fresh single-use state, nonce and PKCE values for one authorization request."""
        self._state = generate_random_string(32)
        self._nonce = generate_random_string(32)
        self._pkce = generate_pkce() if self._use_pkce else {}

        params = {
            "response_type": "code",
            "client_id": self.client_id,
            "scope": "openid",
            "redirect_uri": self._redirect_uri,
            "state": self._state,
            "nonce": self._nonce,
        }
        if self._pkce:
            params["code_challenge"] = self._pkce["challenge"]
            params["code_challenge_method"] = "S256"
        return params

    def _login_form_action(self, login_page) -> str:
        finder = _LoginFormFinder()
        finder.feed(login_page.text)
        action = finder.login_action
        if action is None:
            if len(finder.actions) != 1:
                raise RuntimeError("Could not identify the Keycloak login form on the login page.")
            action = finder.actions[0]

        # Resolve relative actions against the page, then refuse to send credentials
        # anywhere except the authorization server's own origin.
        action = urljoin(login_page.url, action)
        if _origin(action) != _origin(self.authorization_endpoint):
            raise RuntimeError(f"Refusing to submit credentials to {action!r}: it is not on the "
                               "same origin as the authorization endpoint.")
        return action

    def _code_from_redirect(self, location: str) -> str:
        redirect = urlparse(location)
        expected = urlparse(self._redirect_uri)
        if (redirect.scheme, redirect.netloc, redirect.path) != \
                (expected.scheme, expected.netloc, expected.path):
            raise RuntimeError("Login did not redirect to the registered redirect URI; Keycloak "
                               "may require an extra step (OTP, required action, consent).")

        params = parse_qs(redirect.query)
        if "error" in params:
            description = params.get("error_description", [""])[0]
            raise RuntimeError(f"Authorization failed: {params['error'][0]} {description}".strip())

        if params.get("state", [None])[0] != self._state:
            raise RuntimeError("State mismatch in authorization response; aborting.")

        try:
            return params["code"][0]
        except KeyError:
            raise RuntimeError("No code in response.") from None

    # noinspection PyUnresolvedReferences
    def get_authorization_code(self) -> str:
        login_page = self._get(
            self.authorization_endpoint, params=self._new_authorization_request(),
            allow_redirects=False
        )
        if login_page.status_code != 200:
            raise RuntimeError("Could not get login page or login endpoint URL, invalid response"
                               f"code from server: {login_page.status_code}")

        form_action = self._login_form_action(login_page)

        auth_resp = self._post(
            form_action, data=self._user_credentials, allow_redirects=False
        )
        if auth_resp.status_code not in [301, 302, 303, 307, 308]:
            raise RuntimeError("Unable to get an authorization code with provided login "
                               "credentials; possible login failure or invalid creds.")

        return self._code_from_redirect(auth_resp.headers["Location"])

    def _validate_id_token(self, id_token: str) -> None:
        # The ID token comes straight from the token endpoint over TLS, which OIDC Core
        # 3.1.3.7 accepts in place of a signature check. iss, aud and nonce are still checked.
        claims = jwt_decode(id_token)
        audience = claims.get("aud")
        audiences = audience if isinstance(audience, list) else [audience]
        if claims.get("iss") != self.issuer:
            raise RuntimeError("ID token issuer does not match the expected issuer.")
        if self.client_id not in audiences:
            raise RuntimeError("ID token audience does not include this client.")
        if claims.get("nonce") != self._nonce:
            raise RuntimeError("ID token nonce does not match the authorization request.")

    def _store_tokens(self, tokens: dict) -> None:
        self._access_token = tokens['access_token']
        self._access_token_expiry = token_expiry(self._access_token)

        self._refresh_token = tokens.get('refresh_token')
        self._refresh_token_expiry = (token_expiry(self._refresh_token)
                                      if self._refresh_token else None)

    def get_tokens_from_code(self, code: str) -> dict:
        data = {
            "grant_type": "authorization_code",
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "redirect_uri": self._redirect_uri,
            "code": code,
        }
        if self._pkce:
            data["code_verifier"] = self._pkce["verifier"]

        token_request = self._post(
            self.token_endpoint, data=data, allow_redirects=False
        )
        # The verifier must never be reused, whatever the outcome.
        self._pkce = {}
        if token_request.status_code != 200:
            raise RuntimeError("Unable to exchange authorization code for token.")

        tokens = token_request.json()
        if "id_token" in tokens:
            self._validate_id_token(tokens["id_token"])
            self._id_token = tokens["id_token"]
        self._store_tokens(tokens)

        return tokens

    # noinspection PyTypeChecker
    def refresh_access_token(self, refresh_token: str):
        # First we need to check the refresh token, which is a JWT,
        # and its embedded 'exp' UNIX timestamp against now.
        if not refresh_token:
            raise RuntimeError("No refresh token available; run the full auth flow first.")
        if is_expired(token_expiry(refresh_token)):
            raise RuntimeError("Your refresh token has expired. You must start over with "
                               "the entire OAuth flow from the beginning.")

        data = {
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
            "client_id": self.client_id,
            "client_secret": self.client_secret
        }

        refresh_req = self._post(
            self.token_endpoint, data=data, allow_redirects=False
        )
        if refresh_req.status_code != 200:
            raise RuntimeError("Unable to refresh token.")

        tokens = refresh_req.json()
        self._store_tokens(tokens)

        return tokens

    def run_auth_flow(self) -> dict:
        self._clean_session()  # Clean up existing Session, reset it.

        auth_code = self.get_authorization_code()
        tokens = self.get_tokens_from_code(auth_code)

        return tokens

    # noinspection PyTypeChecker
    def run_refresh_flow(self) -> dict:
        # Clean up existing session so there are no cookies that would break things left.
        self._clean_session()

        return self.refresh_access_token(self.refresh_token)
