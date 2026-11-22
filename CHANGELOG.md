# Changelog

## 0.1.0

First release of the official Python SDK for 9in (`pip install 9in`, `import nine`). Python 3.10+,
one dependency (`cryptography`).

- `WebAppAuth`: sign-in for server-rendered apps. Authorization code flow with PKCE (S256),
  endpoints from OIDC discovery, single-use `state` compared in constant time, `nonce`, the
  RFC 9207 `iss` check, ID tokens verified against the tenant's keys (signature, issuer,
  audience, `azp`, expiry, nonce), refresh token rotation (`refresh`, `ensure_fresh`), `revoke`,
  `userinfo`, `logout_url` (RP-initiated logout), `client_credentials`, `screen="signup"`, and
  `return_to` limited to same-site paths. `TokenSet` serialises to a dict for sessions.
- `TokenVerifier` / `verify_access_token`: local verification of access tokens with every
  algorithm of the key library (RS256/384/512, PS256/384/512, ES256, ES384, EdDSA from the
  JWKS; HS256/384/512 with the API's secret). Requires `typ: at+jwt` and the key's own `alg` and
  type; checks issuer, expiry, not-before, audience and scopes (`InsufficientScopeError`, 403).
  JWKS cached for 10 minutes, refetched once for an unknown key id, unknown ids throttled for 60 s.
- `HybridTokenVerifier` / `create_token_verifier`: `local`, `hybrid` and `introspect` modes.
  Opaque `9in_at_` tokens are introspected; answers cached (at most `cache_ttl`, never past
  expiry; refusals until expiry) in memory or a shared cache, and evicted by `handle_event` for
  `token.revoked`, `session.revoked` and `user.*` webhooks.
- `verify_id_token`.
- `ManagementClient`: users (list, iterate, get, look up by email / phone number / username,
  create, import, update, delete, block, unblock), single-use login links, and sessions (list,
  revoke all, revoke one), with client-credentials tokens cached per scope.
- `AdapterHandler`, `Adapter`, `AdapterUser`: adapter protocol v2 (`/authenticate`, `/user`,
  `/event`) with signed requests and responses.
- `verify_webhook` and `EventDeduplicator` (process each event once: `processed`, `duplicate`,
  `in_progress`).
- `sign_payload`, `verify_signature`, `check_signature`: the `9in-signature` scheme, with
  several secrets for rotation.
- `nine.flask` (sign-in blueprint, `login_required`, `require_auth`, `get_access_token`) and
  `nine.fastapi` (`require_auth` and `webhook_event` dependencies), imported only when used.
- Issuers must use https (`insecure_issuer`), except for localhost; opt out with
  `allow_insecure_issuer` or `NINE_ALLOW_INSECURE_ISSUER=true`.
- Settings from `NINE_*` environment variables (`nine.env`, `from_env()`).
