import time

import segno

from ._base import BaseAuthHandler, DEFAULT_TIMEOUT
from .util import safe_text


class DeviceCodeFlow(BaseAuthHandler):
    _repr_name = "KeycloakOAuth.DeviceCodeFlow"

    # noinspection PyTypeChecker
    def __init__(self, auth_server: str, realm: str, client_id: str, client_secret: str,
                 allow_insecure_http: bool = False, expected_issuer: str | None = None,
                 timeout: float = DEFAULT_TIMEOUT):
        super().__init__(auth_server, realm, client_id, client_secret,
                         allow_insecure_http=allow_insecure_http,
                         expected_issuer=expected_issuer, timeout=timeout)

        self._device_code_endpoint = self._trusted_endpoint('device_authorization_endpoint')

    def _get_user_code(self) -> dict:
        req = self._post(
            self._device_code_endpoint,
            data={"client_id": self.client_id, "client_secret": self.client_secret},
            allow_redirects=False
        )
        if req.status_code != 200:
            raise RuntimeError("Unable to start device authorization: the auth server returned "
                               f"HTTP {req.status_code}.")

        user_code = req.json()
        # The user is sent to this URL to log in, so it must be the auth server's own page.
        if not self._same_origin_as_issuer(user_code["verification_uri_complete"]):
            raise RuntimeError("Refusing to show a verification URL that is not on the "
                               "issuer's origin.")
        return user_code

    def authenticate(self) -> dict:
        self._clean_session()

        print("To finish authentication, please scan the QR code (or use the link)")
        print("and confirm the code shown below on the next screen.\n")
        input("Press Enter to generate the QR code, URL, and user code.")

        user_code = self._get_user_code()
        verification_url = safe_text(user_code["verification_uri_complete"], limit=2048)
        segno.make(verification_url).terminal(border=1, compact=True)
        print(f"URL: {verification_url}")
        # RFC 8628 section 3.2: show the user_code. The device_code is the secret this client
        # polls with and must never be displayed or logged.
        print(f"User code: {safe_text(user_code['user_code'])}\n")

        print("Waiting for authentication to complete...")

        # RFC 8628 section 3.5 polling rules. The interval has a floor so a bad server
        # value cannot turn this into a tight request loop.
        interval = max(int(user_code.get("interval", 5)), 1)
        deadline = time.monotonic() + int(user_code["expires_in"])
        while time.monotonic() < deadline:
            time.sleep(interval)
            token_request = self._post(
                self._token_endpoint,
                data={"device_code": user_code["device_code"],
                      "client_id": self.client_id,
                      "client_secret": self.client_secret,
                      "grant_type": "urn:ietf:params:oauth:grant-type:device_code"},
                allow_redirects=False)
            body = token_request.json()

            if token_request.status_code == 200 and "access_token" in body:
                self._store_tokens(body)
                return body

            error = body.get("error")
            if error == "authorization_pending":
                continue
            if error == "slow_down":
                interval += 5
                continue
            if error == "access_denied":
                raise RuntimeError("The user denied the device authorization request.")
            if error == "expired_token":
                break
            raise RuntimeError(f"Unable to authenticate: {safe_text(error or 'unknown error')}.")

        raise RuntimeError("Device login timed out, restart auth process.")
