from ._base import BaseAuthHandler, DEFAULT_TIMEOUT


class ClientCredentialsFlow(BaseAuthHandler):
    _repr_name = "KeycloakOAuth.ClientCredentialFlow"

    # noinspection PyTypeChecker
    def __init__(self, auth_server: str, realm: str, client_id: str, client_secret: str,
                 allow_insecure_http: bool = False, expected_issuer: str | None = None,
                 timeout: float = DEFAULT_TIMEOUT):
        super().__init__(auth_server, realm, client_id, client_secret,
                         allow_insecure_http=allow_insecure_http,
                         expected_issuer=expected_issuer, timeout=timeout)

    def get_tokens(self) -> dict:
        self._clean_session()

        token_request = self._post(
            self.token_endpoint,
            data={
                "grant_type": "client_credentials",
                "client_id": self.client_id,
                "client_secret": self.client_secret
            },
            allow_redirects=False
        )
        if token_request.status_code != 200:
            raise RuntimeError("Unable to get a token with the client credentials "
                               f"(HTTP {token_request.status_code}).")

        # Keycloak only issues a refresh token here if "Use refresh tokens for client
        # credentials grant" is enabled on the client; _store_tokens handles both cases.
        tokens = token_request.json()
        self._store_tokens(tokens)
        return tokens

    # noinspection PyTypeChecker
    def refresh_access_token(self) -> dict:
        self._clean_session()

        if self._refresh_token is None:
            if self._access_token is None:
                raise RuntimeError("You do not have any tokens yet. Have you run through "
                                   "the client credentials flow yet?")
            # No refresh token was issued: the client credentials grant itself is the
            # way to get a new access token.
            return self.get_tokens()

        return self._refresh_grant(self.refresh_token)
