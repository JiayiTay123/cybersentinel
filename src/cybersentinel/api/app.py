"""FastAPI application factory.

``create_app()`` wires configuration, database, middleware, error handling
and routes together. Interactive OpenAPI documentation is served at /docs.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import Engine
from starlette.exceptions import HTTPException as StarletteHTTPException

from cybersentinel import __version__, service
from cybersentinel.api.routes import api, public
from cybersentinel.api.security import API_KEY_HEADER, BodySizeLimitMiddleware, security_headers
from cybersentinel.config import Settings
from cybersentinel.detection import DetectionRule, load_rules
from cybersentinel.storage import init_database, make_engine
from cybersentinel.storage import repository as repo

logger = logging.getLogger("cybersentinel.api")

DESCRIPTION = """
Explainable security alert investigation: import alerts, extract and enrich
indicators, run evidence-based detection, correlation and MITRE ATT&CK®
mapping, and generate investigation reports.

Automated findings are decision support and require analyst validation.
"""


def _error(
    status_code: int, detail: str, errors: list[dict[str, str]] | None = None
) -> JSONResponse:
    return JSONResponse(status_code=status_code, content={"detail": detail, "errors": errors or []})


def create_app(
    settings: Settings | None = None,
    *,
    engine: Engine | None = None,
    rules: Sequence[DetectionRule] | None = None,
) -> FastAPI:
    settings = settings or Settings.from_env()
    engine = engine or make_engine(settings.database_url)
    loaded_rules = list(rules) if rules is not None else load_rules()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.sessions = init_database(engine)
        with app.state.sessions() as session:
            repo.sync_rules(session, loaded_rules)
            session.commit()
        logger.info("CyberSentinel API %s ready (%d rules)", __version__, len(loaded_rules))
        yield
        engine.dispose()

    app = FastAPI(
        title="CyberSentinel API",
        version=__version__,
        description=DESCRIPTION,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.rules = loaded_rules

    # Middleware: the last one added runs first (outermost).
    app.middleware("http")(security_headers)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", API_KEY_HEADER],
        allow_credentials=False,
    )
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_input_bytes)

    @app.exception_handler(service.NotFoundError)
    async def not_found(_: Request, exc: service.NotFoundError) -> JSONResponse:
        return _error(404, str(exc))

    @app.exception_handler(service.ConflictError)
    async def conflict(_: Request, exc: service.ConflictError) -> JSONResponse:
        return _error(409, str(exc))

    @app.exception_handler(service.InvalidInputError)
    async def invalid(_: Request, exc: service.InvalidInputError) -> JSONResponse:
        issues = [{"field": i.field, "message": i.message} for i in exc.issues]
        return _error(422, str(exc), issues)

    @app.exception_handler(RequestValidationError)
    async def request_invalid(_: Request, exc: RequestValidationError) -> JSONResponse:
        # FastAPI's default response echoes the rejected input; ours does not.
        errors = [
            {
                "field": ".".join(str(p) for p in e.get("loc", ()) if p != "body") or "body",
                "message": str(e.get("msg", "invalid value")),
            }
            for e in exc.errors()
        ]
        return _error(422, "request validation failed", errors)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        response = _error(exc.status_code, str(exc.detail))
        if exc.headers:
            response.headers.update(exc.headers)
        return response

    @app.exception_handler(Exception)
    async def unexpected(request: Request, exc: Exception) -> JSONResponse:
        # Full details go to the server log only; clients get a generic error.
        logger.exception("unhandled error on %s %s", request.method, request.url.path)
        return _error(500, "internal server error")

    app.include_router(public)
    app.include_router(api)
    return app
