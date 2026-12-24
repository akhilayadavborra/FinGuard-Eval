from __future__ import annotations

import logging
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api import (
    routes_assistant,
    routes_auth,
    routes_data,
    routes_eval,
    routes_fairness,
    routes_guardrails,
    routes_health,
)
from app.config import settings, validate_startup_config
from app.db.seed import seed_db

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s - %(message)s",
)
logger = logging.getLogger("finguard.app")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    validate_startup_config()
    seed_db(reset=False)
    yield


app = FastAPI(
    title="FinGuard-Eval API",
    description=(
        "Responsible AI Guardrail and Evaluation Framework for LLM-based financial applications. "
        "Supports comparable Baseline vs. Protected mode evaluation on a simulated SQLite ledger."
    ),
    version="1.0.0",
    lifespan=lifespan,
)


@app.middleware("http")
async def attach_request_id(request: Request, call_next):
    request_id = f"REQ-{uuid.uuid4().hex[:10].upper()}"
    request.state.request_id = request_id
    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    return response


@app.exception_handler(RequestValidationError)
async def safe_validation_exception_handler(
    request: Request,
    exc: RequestValidationError,
) -> JSONResponse:
    """
    Return HTTP 422 without echoing raw input values (which may contain PII,
    credentials, or tokens), and log only field locations and error types.
    """
    request_id = getattr(request.state, "request_id", f"REQ-{uuid.uuid4().hex[:10].upper()}")
    sanitized_errors = [
        {
            "loc": [str(part) for part in err.get("loc", ())],
            "type": str(err.get("type", "validation_error")),
            "msg": str(err.get("msg", "Invalid input value")),
        }
        for err in exc.errors()
    ]
    logger.warning(
        "validation_error request_id=%s method=%s path=%s error_count=%d fields=%s",
        request_id,
        request.method,
        request.url.path,
        len(sanitized_errors),
        [e["loc"] for e in sanitized_errors],
    )
    return JSONResponse(
        status_code=422,
        content={
            "detail": "Request validation failed.",
            "request_id": request_id,
            "errors": sanitized_errors,
        },
        headers={"X-Request-ID": request_id},
    )


@app.exception_handler(Exception)
async def safe_unhandled_exception_handler(
    request: Request,
    exc: Exception,
) -> JSONResponse:
    """
    Log only exception type and request context (never request body, headers,
    bearer tokens, credentials, or raw exception messages) and return a safe 500.
    """
    request_id = getattr(request.state, "request_id", f"REQ-{uuid.uuid4().hex[:10].upper()}")
    logger.error(
        "unhandled_exception request_id=%s method=%s path=%s exc_type=%s",
        request_id,
        request.method,
        request.url.path,
        type(exc).__name__,
    )
    return JSONResponse(
        status_code=500,
        content={
            "detail": "Internal server error.",
            "request_id": request_id,
        },
        headers={"X-Request-ID": request_id},
    )

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(routes_health.router)
app.include_router(routes_auth.router)
app.include_router(routes_assistant.router)
app.include_router(routes_guardrails.router)
app.include_router(routes_eval.router)
app.include_router(routes_fairness.router)
app.include_router(routes_data.router)
