"""HTTP-level protections: authentication, body-size limit, headers."""

from __future__ import annotations

import hmac
import logging
import time
from collections.abc import Awaitable, Callable

from fastapi import HTTPException, Request, Response, status
from starlette.types import ASGIApp, Message, Receive, Scope, Send

logger = logging.getLogger("cybersentinel.api")

API_KEY_HEADER = "X-API-Key"
_DOCS_PATHS = ("/docs", "/redoc", "/openapi.json")


def require_api_key(request: Request) -> None:
    """If an API key is configured, every request must present it.

    ``hmac.compare_digest`` compares in constant time, so response timing
    does not reveal how much of a guessed key was correct.
    """
    expected: str | None = request.app.state.settings.api_key
    if expected is None:
        return
    supplied = request.headers.get(API_KEY_HEADER, "")
    if not hmac.compare_digest(supplied.encode(), expected.encode()):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="missing or invalid API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )


class BodySizeLimitMiddleware:
    """Reject request bodies larger than ``max_bytes`` (HTTP 413).

    Checks the declared Content-Length up front, then reads and counts the
    body before the application sees it, so a chunked body without a length
    cannot bypass the limit. (Raising from inside the app's own body read
    does not work: FastAPI turns any error there into a generic 400.) The
    buffered body is then replayed to the application; bodies are capped at
    ``max_bytes``, so buffering is bounded.
    """

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        for name, value in scope.get("headers", []):
            if name == b"content-length":
                try:
                    declared = int(value)
                except ValueError:
                    await _plain_error(send, 400, "invalid Content-Length")
                    return
                if declared > self.max_bytes:
                    await _plain_error(send, 413, "request body too large")
                    return

        chunks: list[bytes] = []
        size = 0
        while True:
            message = await receive()
            if message["type"] != "http.request":  # client disconnected early
                return
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > self.max_bytes:
                await _plain_error(send, 413, "request body too large")
                return
            chunks.append(chunk)
            if not message.get("more_body", False):
                break

        body = b"".join(chunks)
        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()  # e.g. http.disconnect

        await self.app(scope, replay, send)


async def _plain_error(send: Send, code: int, detail: str) -> None:
    body = ('{"detail":"' + detail + '","errors":[]}').encode()
    await send(
        {
            "type": "http.response.start",
            "status": code,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


async def security_headers(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    """Add defensive headers and log one line per request (no bodies)."""
    started = time.perf_counter()
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    if not request.url.path.startswith(_DOCS_PATHS):
        # API responses are data, never pages: forbid scripts and framing.
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    logger.info(
        "%s %s -> %d (%.1f ms)",
        request.method,
        request.url.path,
        response.status_code,
        (time.perf_counter() - started) * 1000,
    )
    return response
