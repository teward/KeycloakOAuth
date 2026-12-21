import secrets
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, parse_qs

from ._base import BaseAuthHandler, DEFAULT_TIMEOUT, _origin
from .util import Secret, generate_pkce, generate_random_string, jwt_decode, safe_text


class _LoginPageParser(HTMLParser):
    """Collect form actions (noting Keycloak's id='kc-form-login') and input names on a page."""

    def __init__(self):
        super().__init__()
        self.login_action: str | None = None
        self.actions: list[str] = []
        self.input_names: set[str] = set()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "input" and attrs.get("name"):
            self.input_names.add(attrs["name"].lower())
            return
        if tag != "form":
            return
        action = attrs.get("action")
        if not action:
            return
        self.actions.append(action)
        if attrs.get("id") == "kc-form-login" and self.login_action is None:
            self.login_action = action


def _parse_page(text: str) -> _LoginPageParser:
    parser = _LoginPageParser()
    parser.feed(text)
    return parser


class AuthCodeFlow(BaseAuthHandler):
    """
    Authorization Code flow driven programmatically: this class fetches the Keycloak login
    page, submits the user's username and password to it, and captures the redirect to
    http://localhost/callback without running a callback server.

    Limitations (by design): it cannot complete MFA/OTP, consent screens, required actions
    (e.g. "update password") or identity-provider logins, and it handles the user's password
    directly. Prefer DeviceCodeFlow for interactive users where possible.
    """
    _repr_name = "KeycloakOAuth.AuthCodeFlow"

    # noinspection PyTypeChecker
    def __init__(self, auth_server: str, realm: str, client_id: str, client_secret: str,
                 user_id: str, user_password: str, use_pkce: bool = True,
                 allow_insecure_http: bool = False, expected_issuer: str | None = None,
                 timeout: float = DEFAULT_TIMEOUT):
        super().__init__(auth_server, realm, client_id, client_secret,
                         allow_insecure_http=allow_insecure_http,
                         expected_issuer=expected_issuer, timeout=timeout)

        self._id_token: Secret | None = None

        # Auth Code Flow depends on the authorization endpoint, which is NOT
        # instantiated as a property in the Base Auth handler
        self._authorization_endpoint = self._trusted_endpoint("authorization_endpoint")

        # PKCE is on by default (RFC 9700 / OAuth 2.1). The verifier, state and nonce are
        # single-use, so they are regenerated for every authorization request.
        self._use_pkce = use_pkce
        self._pkce: dict = {}
        self._state: str | None = None
        self._nonce: str | None = None

        # The password is kept masked and only revealed for the login form POST.
        self._username = user_id
        self._password = Secret(user_password)

    def _repr_extra(self) -> list[str]:
        return [f"pkce={'yes' if self._use_pkce else 'no'}"]

    @property
    def authorization_endpoint(self) -> str:
        # This is added here because it is not part of the core BaseAuthHandler class
        return self._authorization_endpoint

    @property
    def id_token(self) -> str | None:
        return self._id_token.reveal() if self._id_token else None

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
        page = _parse_page(login_page.text)
        action = page.login_action
        if action is None:
            if len(page.actions) != 1:
                raise RuntimeError("Could not identify the Keycloak login form on the login page.")
            action = page.actions[0]

        # Resolve relative actions against the page, then refuse to send credentials
        # anywhere except the authorization server's own origin.
        action = urljoin(login_page.url, action)
        if _origin(action) != _origin(self.authorization_endpoint):
            raise RuntimeError(f"Refusing to submit credentials to {action!r}: it is not on the "
                               "same origin as the authorization endpoint.")
        return action

    @staticmethod
    def _login_failure_reason(auth_resp) -> str:
        if auth_resp.status_code == 200:
            page = _parse_page(auth_resp.text)
            if page.input_names & {"otp", "totp"}:
                return ("Keycloak asked for a one-time code (MFA/OTP). This flow cannot complete "
                        "MFA; use DeviceCodeFlow or a service account instead.")
            if page.login_action is not None:
                return "Login failed: invalid username or password."
            return ("Keycloak returned an extra page after login (e.g. consent, terms or a "
                    "required action). Complete it once in a browser, then retry.")
        return f"Login failed with unexpected HTTP {auth_resp.status_code}."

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
            raise RuntimeError("Authorization failed: "
                               f"{safe_text(params['error'][0])} {safe_text(description)}".strip())

        returned_state = params.get("state", [""])[0]
        if not self._state or not secrets.compare_digest(returned_state, self._state):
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
            raise RuntimeError("Could not get login page or login endpoint URL, invalid response "
                               f"code from server: {login_page.status_code}")

        form_action = self._login_form_action(login_page)

        auth_resp = self._post(
            form_action,
            data={"username": self._username, "password": self._password.reveal()},
            allow_redirects=False
        )
        if auth_resp.status_code not in [301, 302, 303, 307, 308]:
            raise RuntimeError(self._login_failure_reason(auth_resp))

        return self._code_from_redirect(auth_resp.headers["Location"])

    def _validate_id_token(self, id_token: str, nonce: str | None) -> None:
        # The ID token comes straight from the token endpoint over TLS, which OIDC Core
        # 3.1.3.7 accepts in place of a signature check. iss, aud, azp and nonce are still
        # checked. With allow_insecure_http=True there is no TLS, so no such guarantee.
        claims = jwt_decode(id_token)
        audience = claims.get("aud")
        audiences = audience if isinstance(audience, list) else [audience]
        if claims.get("iss") != self.issuer:
            raise RuntimeError("ID token issuer does not match the expected issuer.")
        if self.client_id not in audiences:
            raise RuntimeError("ID token audience does not include this client.")
        if len(audiences) > 1 and claims.get("azp") != self.client_id:
            raise RuntimeError("ID token authorized party (azp) is not this client.")
        if not nonce or claims.get("nonce") != nonce:
            raise RuntimeError("ID token nonce does not match the authorization request.")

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
        # The verifier and nonce must never be reused, whatever the outcome.
        self._pkce = {}
        nonce = self._nonce
        self._nonce = None
        if token_request.status_code != 200:
            raise RuntimeError("Unable to exchange authorization code for token "
                               f"(HTTP {token_request.status_code}).")

        tokens = token_request.json()
        # We always request scope=openid, so an ID token is required: a missing one means
        # the response cannot be bound to our authorization request.
        if "id_token" not in tokens:
            raise RuntimeError("Token response did not include an ID token.")
        self._validate_id_token(tokens["id_token"], nonce)
        self._id_token = Secret(tokens["id_token"])
        self._store_tokens(tokens)

        return tokens

    # noinspection PyTypeChecker
    def refresh_access_token(self, refresh_token: str):
        return self._refresh_grant(refresh_token)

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
