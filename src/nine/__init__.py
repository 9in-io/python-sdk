"""Official Python SDK for 9in (https://9in.io): hosted login, OpenID Connect and single sign-on.

- Sign users in: :class:`WebAppAuth` (authorization code + PKCE, ID token verification,
  refresh rotation, logout).
- Protect your API: :class:`TokenVerifier` / :func:`verify_access_token` (local) and
  :class:`HybridTokenVerifier` / :func:`create_token_verifier` (revocation-aware).
- Manage users: :class:`ManagementClient`.
- Keep users in your own database: :class:`AdapterHandler` with your :class:`Adapter`.
- Webhooks: :func:`verify_webhook` and :class:`EventDeduplicator`.

Framework helpers: :mod:`nine.flask` and :mod:`nine.fastapi` (imported on demand). For Django,
use the ``9in-django`` package.
"""

from __future__ import annotations

from . import env
from ._jwt import clear_caches
from ._util import normalize_issuer, safe_return_to
from ._version import __version__
from .adapter import Adapter, AdapterHandler, AdapterResponse, AdapterUser
from .cache import Cache, MemoryCache
from .errors import InsufficientScopeError, InvalidStateError, InvalidTokenError, NineError, SignatureError
from .http import HttpClient, HttpResponse, UrllibHttpClient
from .management import ManagementClient
from .signature import (
    REQUEST_ID_HEADER,
    SIGNATURE_HEADER,
    SignatureCheck,
    assert_signature,
    check_signature,
    parse_signature_header,
    sign_payload,
    verify_signature,
)
from .tokens import (
    HybridTokenVerifier,
    TokenVerifier,
    create_token_verifier,
    strip_bearer,
    verify_access_token,
    verify_id_token,
)
from .webapp import Login, TokenSet, WebAppAuth, code_challenge
from .webhooks import EVENTS, EventDeduplicator, verify_webhook

__all__ = [
    "__version__",
    # configuration
    "env",
    "normalize_issuer",
    # errors
    "NineError",
    "InvalidTokenError",
    "InsufficientScopeError",
    "InvalidStateError",
    "SignatureError",
    # caching
    "Cache",
    "MemoryCache",
    "clear_caches",
    # HTTP
    "HttpClient",
    "HttpResponse",
    "UrllibHttpClient",
    # sign-in
    "WebAppAuth",
    "Login",
    "TokenSet",
    "code_challenge",
    "safe_return_to",
    # tokens
    "TokenVerifier",
    "HybridTokenVerifier",
    "verify_access_token",
    "create_token_verifier",
    "verify_id_token",
    "strip_bearer",
    # management
    "ManagementClient",
    # adapter
    "Adapter",
    "AdapterUser",
    "AdapterHandler",
    "AdapterResponse",
    # webhooks and signatures
    "verify_webhook",
    "EventDeduplicator",
    "EVENTS",
    "sign_payload",
    "verify_signature",
    "check_signature",
    "assert_signature",
    "parse_signature_header",
    "SignatureCheck",
    "SIGNATURE_HEADER",
    "REQUEST_ID_HEADER",
]
