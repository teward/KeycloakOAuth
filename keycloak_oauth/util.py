import base64
import time
from datetime import datetime, timezone
import hashlib
import json
import secrets

from string import ascii_letters, digits


class Secret:
    """
    Holds a sensitive string (password, client secret, token) so that repr(), str(),
    vars(obj) dumps, tracebacks with locals and debugger views show a mask instead of the
    value. Call reveal() at the point the raw value is actually needed.
    """
    __slots__ = ("_value",)

    def __init__(self, value: str):
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __bool__(self) -> bool:
        return bool(self._value)

    def __repr__(self) -> str:
        return "Secret('**********')"

    __str__ = __repr__

    def __reduce__(self):
        # Refuse pickling so secrets are not written to disk or caches by accident.
        raise TypeError("Secret values cannot be pickled.")


def safe_text(value, limit: int = 200) -> str:
    """Strip control characters (e.g. terminal escape sequences) from server-supplied text."""
    text = "".join(c for c in str(value) if c.isprintable())
    return text[:limit]


def generate_random_string(length: int = 32) -> str:
    """
    Helper function used to generate random cryptographically-safe strings
    :param length: (int) length of string to generate, defaults to 32
    :return: random string of letters and numbers of specified length.
    """
    return "".join(secrets.choice(ascii_letters + digits) for _ in range(length))


def generate_pkce(length: int = 64) -> dict[str, str]:
    """
    Helper function that can generate PKCE parameters.
    :param length:
    :return:
    """
    verifier = generate_random_string(length)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(
            verifier.encode('utf-8')
        ).digest()).decode('utf-8').replace('=', '')
    return {
        'verifier': verifier,
        'challenge': challenge
    }


def jwt_decode(jwt: str) -> dict:
    """
    Decode a JWT's payload WITHOUT verifying its signature.

    Only use the result for local hints such as expiry times. Never base an authorization
    decision on it; the auth server (or a proper JWKS signature check) is the authority.
    """
    _, payload, _ = jwt.split('.')
    # JWTs use unpadded base64url (RFC 7515 section 2); restore padding for the payload only.
    data = payload + "=" * (-len(payload) % 4)
    decoded = base64.urlsafe_b64decode(data).decode('utf-8')
    return json.loads(decoded)


def token_expiry(token: str) -> datetime | None:
    """
    Return a token's 'exp' as an aware UTC datetime, or None if the token carries no expiry
    (Keycloak offline tokens use exp=0 or omit it).
    """
    exp = int(jwt_decode(token).get('exp') or 0)
    return datetime.fromtimestamp(exp, tz=timezone.utc) if exp else None


def is_expired(expiry: datetime | None) -> bool:
    return expiry is not None and expiry < datetime.now(tz=timezone.utc)


def token_is_valid(token: str) -> tuple[bool, str | None]:
    """
    Local, UNVERIFIED check of a token's expiry. This does not check the signature, issuer
    or audience, so it is not a security check: a forged token will pass it.
    """
    # noinspection PyBroadException
    try:
        expiry = token_expiry(token)
    except Exception:
        return False, "Token could not be decoded"
    if is_expired(expiry):
        return False, "Expired"

    return True, "Presumed valid, but can only be confirmed against the auth server."


def max_seconds(max_seconds: int, interval: int = 5):
    start_time = time.time()
    end_time = start_time + max_seconds
    yield 0
    while time.time() < end_time:
        if interval > 0:
            next_time = start_time
            while next_time < time.time():
                next_time += interval
            time.sleep(int(round(next_time - time.time())))
        yield int(round(time.time() - start_time))
        if int(round(time.time() + interval)) > int(round(end_time)):
            return
