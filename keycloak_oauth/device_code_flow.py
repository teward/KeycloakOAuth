import time
from datetime import datetime

import pyqrcode

from ._base import BaseAuthHandler, DEFAULT_TIMEOUT
from .util import token_expiry


class DeviceCodeFlow(BaseAuthHandler):
    # noinspection PyTypeChecker
    def __init__(self, auth_server: str, realm: str, client_id: str, client_secret: str,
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

        return req.json()

    def authenticate(self) -> dict:
        self._clean_session()

        print("To finish authentication, please scan the QR code (or use the link)")
        print("and confirm the code shown below on the next screen.\n")
        input("Press Enter to generate the QR code, URL, and user code.")

        user_code = self._get_user_code()
        qr = pyqrcode.create(user_code["verification_uri_complete"])
        print(qr.terminal(quiet_zone=1))
        print(f"URL: {user_code["verification_uri_complete"]}")
        # RFC 8628 section 3.2: show the user_code. The device_code is the secret this client
        # polls with and must never be displayed or logged.
        print(f"User code: {user_code["user_code"]}\n")

        print("Waiting for authentication to complete...")

        # RFC 8628 section 3.5 polling rules.
        interval = int(user_code.get("interval", 5))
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
                self._access_token = body['access_token']
                self._access_token_expiry = token_expiry(self._access_token)

                self._refresh_token = body.get('refresh_token')
                self._refresh_token_expiry = (token_expiry(self._refresh_token)
                                              if self._refresh_token else None)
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
            raise RuntimeError(f"Unable to authenticate: {error or 'unknown error'}.")

        raise RuntimeError("Device login timed out, restart auth process.")
