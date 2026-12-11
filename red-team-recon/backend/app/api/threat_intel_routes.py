"""Phase 3 Threat Intelligence Feeds and Advisory Provenance routes."""

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.db_models import Advisory
from app.services.query_service import envelope
from app.services.threat_intel_service import (
    list_threat_feeds_status,
    serialize_advisory,
    sync_threat_feed,
)

threat_intel_router = APIRouter(prefix="/api/v1")


class SyncThreatFeedInput(BaseModel):
    triggeredBy: str = "M. Vance (Platform Admin)"
    fixturePayload: dict | None = None


@threat_intel_router.get("/threat-feeds")
def get_threat_feeds(db: Session = Depends(get_db)):
    return envelope(list_threat_feeds_status(db), is_synthetic=False)


@threat_intel_router.post("/threat-feeds/{source_id}/sync")
def trigger_threat_feed_sync(
    source_id: str,
    payload: SyncThreatFeedInput | None = None,
    db: Session = Depends(get_db),
):
    res = sync_threat_feed(
        db,
        source_id=source_id,
        triggered_by=payload.triggeredBy if payload else "Admin",
        fixture_payload=payload.fixturePayload if payload else None,
    )
    return envelope(res, is_synthetic=False)


@threat_intel_router.get("/advisories")
def list_advisories(
    q: str = Query(default=""),
    kevOnly: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    query = db.query(Advisory)
    if kevOnly:
        query = query.filter(Advisory.is_kev.is_(True))
    if q.strip():
        pat = f"%{q.strip()}%"
        query = query.filter(Advisory.id.ilike(pat) | Advisory.title.ilike(pat))
    rows = query.order_by(Advisory.last_verified_at.desc()).limit(limit).all()
    return envelope([serialize_advisory(db, a) for a in rows], is_synthetic=False)


@threat_intel_router.get("/advisories/{advisory_id}")
def get_advisory_detail(advisory_id: str, db: Session = Depends(get_db)):
    adv = db.get(Advisory, advisory_id)
    if adv is None:
        raise HTTPException(status_code=404, detail=f"Advisory '{advisory_id}' not found.")
    return envelope(serialize_advisory(db, adv, include_details=True), is_synthetic=False)
