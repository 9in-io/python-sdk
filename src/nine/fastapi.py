"""FastAPI helpers: an access-token dependency and a verified-webhook dependency.

    from fastapi import Depends, FastAPI, Response
    from nine.fastapi import require_auth, webhook_event

    app = FastAPI()

    @app.get("/api/orders")
    def orders(claims: dict = Depends(require_auth(scope="orders:read"))):
        return {"user": claims["sub"]}

    @app.post("/nine/webhook")
    def webhook(event: dict = Depends(webhook_event())):
        verifier.handle_event(event)
        return Response(status_code=204)

Tokens are verified with :func:`nine.create_token_verifier` (from ``NINE_*``) unless you pass
a verifier. The dependencies are plain functions, so FastAPI runs them in its thread pool and
the network calls (JWKS, introspection) never block the event loop.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from typing import Any

from fastapi import HTTPException, Request

from . import env
from ._framework import default_verifier, error_body, scope_text, status_for, www_authenticate
from .errors import NineError
from .tokens import HybridTokenVerifier, TokenVerifier
from .webhooks import verify_webhook

__all__ = ["require_auth", "webhook_event"]


def require_auth(
    scope: str | list[str] | None = None,
    *,
    verifier: TokenVerifier | HybridTokenVerifier | None = None,
    audience: str | list[str] | None = None,
) -> Callable[[Request], dict[str, Any]]:
    """A dependency returning the verified access token's claims.

    Raises ``HTTPException`` 401 (``invalid_token``) or 403 (``insufficient_scope``) with a
    ``WWW-Authenticate`` header, or 503 when the keys or 9in can't be reached.
    """

    def dependency(request: Request) -> dict[str, Any]:
        active = verifier or default_verifier()
        try:
            return active.verify(request.headers.get("authorization"), audience=audience, scope=scope)
        except NineError as error:
            challenge = www_authenticate(error, scope_text(scope))
            raise HTTPException(
                status_code=status_for(error),
                detail=error_body(error),
                headers={"WWW-Authenticate": challenge} if challenge else None,
            ) from None

    return dependency


def webhook_event(
    secret: str | Sequence[str] | None = None,
    *,
    path: str | None = None,
    tolerance: int = 300,
) -> Callable[[Request], Awaitable[dict[str, Any]]]:
    """A dependency returning the verified webhook event (401 / 400 otherwise).

    ``secret`` defaults to ``NINE_WEBHOOK_SECRET`` (comma-separated for rotation); ``path`` to
    the request's path (set it when a proxy rewrites the path 9in posted to).
    """

    async def dependency(request: Request) -> dict[str, Any]:
        secrets = secret if secret is not None else env.get_list("WEBHOOK_SECRET")
        if not secrets:
            raise HTTPException(status_code=500, detail={"error": "server_error", "error_description": "NINE_WEBHOOK_SECRET is not set"})
        body = await request.body()
        try:
            return verify_webhook(
                secrets,
                body,
                request.headers.get("9in-signature"),
                path or request.url.path,
                method=request.method,
                tolerance=tolerance,
            )
        except NineError as error:
            raise HTTPException(status_code=error.status or 400, detail={"error": error.error}) from None

    return dependency
