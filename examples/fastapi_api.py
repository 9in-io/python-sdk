"""A FastAPI API protected by 9in access tokens, with a webhook that evicts revoked tokens.

pip install "9in[fastapi]" uvicorn
export NINE_ISSUER=https://acme.9in.io NINE_AUDIENCE=https://api.acme.com
# hybrid (revocation-aware) verification: NINE_CLIENT_ID and NINE_CLIENT_SECRET of a confidential app
# webhooks: NINE_WEBHOOK_SECRET
uvicorn examples.fastapi_api:app

curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8000/orders
"""

from __future__ import annotations

from typing import Any

from fastapi import Depends, FastAPI, Response

from nine import create_token_verifier
from nine.fastapi import require_auth, webhook_event

app = FastAPI(title="Orders API")
verifier = create_token_verifier()


@app.get("/orders")
def list_orders(claims: dict = Depends(require_auth(scope="read:things", verifier=verifier))) -> dict[str, Any]:  # noqa: B008
    return {"user": claims["sub"], "client": claims.get("client_id"), "orders": []}


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "mode": verifier.mode}


@app.post("/webhooks/9in")
def webhook(event: dict = Depends(webhook_event())) -> Response:  # noqa: B008
    verifier.handle_event(event)  # token.revoked, session.revoked, user.* drop cached answers
    return Response(status_code=204)
