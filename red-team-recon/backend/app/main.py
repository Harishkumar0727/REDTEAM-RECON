from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.api.agent_routes import agent_router
from app.api.auth_routes import auth_router
from app.api.drift_routes import drift_router
from app.api.graph_routes import graph_router
from app.api.integration_routes import integration_router
from app.api.integrity_routes import integrity_router
from app.api.policy_routes import policy_router
from app.api.remediation_routes import remediation_router
from app.api.risk_routes import risk_router
from app.api.routes import router
from app.api.threat_intel_routes import threat_intel_router
from app.core.config import settings
from app.database.seed import initialize_database
from app.database.session import SessionLocal


@asynccontextmanager
async def lifespan(_app: FastAPI):
    db = SessionLocal()
    try:
        initialize_database(db)
    finally:
        db.close()
    yield


app = FastAPI(
    title="RED TEAM RECON API",
    description="Internal Attack Surface Intelligence & Reconnaissance Platform",
    version="1.0.0",
    lifespan=lifespan,
)


@app.middleware("http")
async def rbac_and_tenant_middleware(request, call_next):
    import logging
    import uuid
    from app.intelligence.evidence_service import sanitize_observed_value

    req_id = request.headers.get("x-request-id") or f"req-{uuid.uuid4().hex[:12]}"
    path = request.url.path
    method = request.method.upper()
    auth_hdr = request.headers.get("authorization")
    from app.core.config import settings as _cfg
    # Enforce RBAC & cross-tenant scope whenever session Bearer token is supplied OR rtr_require_auth=True
    public_paths = (
        "/api/v1/auth/login",
        "/api/v1/auth/oidc/callback",
        "/api/v1/health",
        "/api/v1/ready",
        "/api/v1/ingest",
        "/api/v1/agents/enroll",
        "/api/v1/agents/ingest",
    )
    is_agent_device_call = (
        path.startswith("/api/v1/agents/") and (path.endswith("/heartbeat") or path.endswith("/policy") or path.endswith("/rotate-key"))
    )
    if (
        method != "OPTIONS"
        and path.startswith("/api/v1/")
        and not any(path == p or path.startswith(p + "/") for p in public_paths)
        and not is_agent_device_call
        and (auth_hdr or _cfg.rtr_require_auth)
    ):
        from fastapi.responses import JSONResponse
        from app.database.session import get_db
        from app.services.auth_service import decode_and_verify_session_token, enforce_tenant_assessment_scope
        if not auth_hdr or not auth_hdr.lower().startswith("bearer "):
            resp = JSONResponse(status_code=401, content={"detail": "Bearer authentication required."})
            resp.headers["X-Request-ID"] = req_id
            return resp
        try:
            principal = decode_and_verify_session_token(auth_hdr.split(" ", 1)[1].strip())
            req_perm = "assessment:read" if method == "GET" else "assessment:write"
            if "/integrity/keys/rotate" in path or "/ai/policy" in path or path.startswith("/api/v1/orgs") or path.startswith("/api/v1/users"):
                req_perm = "org:read" if method == "GET" else "org:write"
                if "/integrity/keys/rotate" in path or "/ai/policy" in path:
                    req_perm = "*"
            elif "/remediation-tasks" in path and method != "GET":
                req_perm = "remediation:write"
            elif "/rule-exceptions" in path and method == "POST" and not path.endswith("/approve") and not path.endswith("/revoke"):
                req_perm = "exception:request"
            elif "/policies" in path and method != "GET":
                req_perm = "policy:write"
            elif "/risk-policies" in path and method != "GET":
                req_perm = "risk:write"
            asm_id = request.query_params.get("assessmentId")
            db_dep = app.dependency_overrides.get(get_db, get_db)
            gen = db_dep()
            db_sess = next(gen)
            try:
                enforce_tenant_assessment_scope(db_sess, principal, required_perm=req_perm, assessment_id=asm_id)
            finally:
                try:
                    next(gen)
                except StopIteration:
                    pass
        except Exception as exc:
            from fastapi import HTTPException
            if isinstance(exc, HTTPException):
                resp = JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
            else:
                resp = JSONResponse(status_code=401, content={"detail": str(exc)})
            resp.headers["X-Request-ID"] = req_id
            return resp

    response = await call_next(request)
    response.headers["X-Request-ID"] = req_id
    logging.getLogger("rtr.http").info(
        sanitize_observed_value(f"request_id={req_id} method={method} path={path} status={response.status_code}")
    )
    return response

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

app.include_router(agent_router)
app.include_router(threat_intel_router)
app.include_router(policy_router)
app.include_router(risk_router)
app.include_router(graph_router)
app.include_router(drift_router)
app.include_router(remediation_router)
app.include_router(integrity_router)
app.include_router(auth_router)
app.include_router(integration_router)
app.include_router(router)
