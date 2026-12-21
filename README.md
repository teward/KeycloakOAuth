# keycloak-oauth-system

A small Python library for getting OAuth 2.0 / OpenID Connect tokens from Keycloak
without running a callback web server.

```bash
pip install keycloak-oauth-system
```

## Flows

| Class | Grant | Use it for |
|---|---|---|
| `ClientCredentialsFlow` | `client_credentials` | Service-to-service calls with no user involved. |
| `DeviceCodeFlow` | Device authorization (RFC 8628) | Interactive users on a CLI or headless device. The user logs in in their own browser, so MFA and identity providers work. |
| `AuthCodeFlow` | Authorization code, driven programmatically | Automation that must act as a specific user with a username and password. Read the limitations below first. |

## Security behaviour

- **HTTPS is required.** A `http://` base URL is refused unless you pass
  `allow_insecure_http=True`. Only do that for a local development Keycloak: over plain
  HTTP, passwords, client secrets and tokens are sent unencrypted, and the ID token checks
  below lose their guarantee.
- **The server's configuration is checked.** The `issuer` in Keycloak's
  `.well-known/openid-configuration` must equal `{base_url}/realms/{realm}`, and every
  endpoint the library uses must be on that issuer's scheme, host and port. If Keycloak's
  public hostname differs from the URL you connect with, pass `expected_issuer=`.
- **Credentials only go to Keycloak's login form** on the authorization endpoint's own
  origin.
- **`AuthCodeFlow` uses PKCE by default** and fresh `state`, `nonce` and PKCE values on
  every run. It checks the redirect, `state`, and the ID token's `iss`, `aud`, `azp` and
  `nonce`.
- **Secrets are masked in memory dumps.** Client secrets, passwords and tokens are held in
  a `Secret` wrapper, so `repr()`, `vars(obj)` and debugger views show
  `Secret('**********')`. The public properties (`client_secret`, `access_token`, ...)
  still return the raw strings, so take care not to log those.
- **Every request has a timeout** (30 seconds by default; change it with `timeout=`).
- **`token_is_valid()` and `jwt_decode()` do not verify signatures.** They read a token's
  expiry for local convenience only. Never use them to decide whether to trust a token;
  your API should validate tokens against Keycloak's keys.

## `AuthCodeFlow` limitations

`AuthCodeFlow` fetches Keycloak's login page, posts the user's username and password to
it, and reads the authorization code from the redirect to `http://localhost/callback`.
Nothing listens on that address. In practice this behaves like the deprecated
resource-owner password grant:

- Your program handles the user's password directly.
- It cannot complete MFA/OTP, consent screens, terms and conditions, required actions
  (such as "update password") or logins through an external identity provider. These
  raise a `RuntimeError` that says which one Keycloak asked for.
- A heavily customised login theme may need to keep the standard `kc-form-login` form id.

Keycloak client setup:

- Confidential client with "Standard flow" enabled.
- Valid redirect URI: exactly `http://localhost/callback`. Do not use a wildcard.

For people at a keyboard, prefer `DeviceCodeFlow`. For automation that does not need
to be a specific user, prefer `ClientCredentialsFlow` with a service account.

## Example

See [`examples/authorization-code-flow.py`](examples/authorization-code-flow.py).
