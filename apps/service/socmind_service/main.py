"""FastAPI application entrypoint with request IDs, no-store headers, and sanitized errors."""

from __future__ import annotations

import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from socmind_service.db import Base, get_engine, session_scope
from socmind_service.routes import router
from socmind_service.routes_auth import router_auth
from socmind_service.routes_gemini import router_gemini
from socmind_service.routes_infra import router_infra
from socmind_service.routes_infra_ext import router_infra_ext
from socmind_service.routes_router import router_intel
from socmind_service.routes_edge_intel import router_edge
from socmind_service.routes_nac import router_nac
from socmind_service.routes_github_intel import router_github_intel
from socmind_service.routes_github_mgmt import router_github_mgmt
from socmind_service.routes_github_account import router_github_account
from socmind_service.routes_phase3 import router_v3
from socmind_service.security import get_request_id
from socmind_service.seed import ensure_seed_data


@asynccontextmanager
async def lifespan(_app: FastAPI):
    engine = get_engine()
    if engine.dialect.name == "sqlite":
        Base.metadata.create_all(engine)
    with session_scope() as db:
        ensure_seed_data(db)
    yield


app = FastAPI(
    title="SOCMind AI Service",
    version="1.0.0",
    docs_url="/api/v1/docs",
    openapi_url="/api/v1/openapi.json",
    lifespan=lifespan,
)


@app.middleware("http")
async def security_and_request_id_middleware(request: Request, call_next):
    rid = uuid.uuid4()
    request.state.request_id = rid
    response = await call_next(request)
    import os
    from socmind_service.config import get_settings

    response.headers["X-Request-ID"] = str(rid)
    response.headers["X-SOCMind-Instance"] = f"{get_settings().api_instance_id}:{os.getpid()}"
    response.headers["X-Content-Type-Options"] = "nosniff"
    if request.url.path.startswith("/api/v1"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
    rid = str(get_request_id(request))
    if isinstance(exc.detail, dict) and "code" in exc.detail:
        payload = dict(exc.detail)
        payload.setdefault("request_id", rid)
    else:
        payload = {
            "code": f"HTTP_{exc.status_code}",
            "message": str(exc.detail),
            "request_id": rid,
        }
    resp_headers = dict(exc.headers or {})
    resp_headers["Cache-Control"] = "no-store"
    return JSONResponse(status_code=exc.status_code, content=payload, headers=resp_headers)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    rid = str(get_request_id(request))
    rows = [
        {"field": ".".join(str(p) for p in err.get("loc", [])), "message": err.get("msg", "Invalid value")}
        for err in exc.errors()[:20]
    ]
    return JSONResponse(
        status_code=422,
        content={
            "code": "VALIDATION_ERROR",
            "message": "Request validation failed.",
            "request_id": rid,
            "rows": rows,
        },
        headers={"Cache-Control": "no-store"},
    )


app.include_router(router)
app.include_router(router_auth)
app.include_router(router_v3)
app.include_router(router_gemini)
app.include_router(router_infra)
app.include_router(router_infra_ext)
app.include_router(router_intel)

app.include_router(router_edge)
app.include_router(router_nac)
app.include_router(router_github_intel)
app.include_router(router_github_mgmt)
app.include_router(router_github_account)
