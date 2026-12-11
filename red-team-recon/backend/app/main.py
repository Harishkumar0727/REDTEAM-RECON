from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.api.agent_routes import agent_router
from app.api.drift_routes import drift_router
from app.api.graph_routes import graph_router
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
    description="Internal Attack Surface Intelligence & Reconnaissance Platform (Phase 2 Local Prototype)",
    version="0.2.0",
    lifespan=lifespan,
)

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
app.include_router(router)
