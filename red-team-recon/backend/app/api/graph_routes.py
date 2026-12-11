"""Phase 6 Multi-Asset Attack Path Graph & Crown-Jewel routes."""

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.intelligence.attack_path_engine import compute_bounded_attack_paths
from app.models.db_models import Asset, GraphEdge, GraphNode
from app.services.audit_service import record_audit
from app.services.query_service import envelope

graph_router = APIRouter(prefix="/api/v1")


class UpdateCrownJewelInput(BaseModel):
    isCrownJewel: bool
    actor: str = "R. Chen (Lead Security Analyst)"


@graph_router.get("/attack-paths")
def get_attack_paths(
    assessmentId: str = Query(default="ASM-INTERNAL-BASELINE"),
    maxDepth: int = Query(default=5, ge=1, le=8),
    maxPaths: int = Query(default=25, ge=1, le=50),
    includeInferred: bool = Query(default=True),
    db: Session = Depends(get_db),
):
    result = compute_bounded_attack_paths(
        db,
        assessment_id=assessmentId,
        max_depth=maxDepth,
        max_paths=maxPaths,
        include_inferred=includeInferred,
    )
    return envelope(result, assessment_id=assessmentId, is_synthetic=False)


@graph_router.get("/graph/elements")
def get_graph_elements(
    assessmentId: str = Query(default="ASM-INTERNAL-BASELINE"),
    db: Session = Depends(get_db),
):
    nodes = (
        db.query(GraphNode)
        .filter(GraphNode.assessment_id == assessmentId, GraphNode.is_current.is_(True))
        .all()
    )
    edges = (
        db.query(GraphEdge)
        .filter(GraphEdge.assessment_id == assessmentId, GraphEdge.is_current.is_(True))
        .all()
    )
    return envelope(
        {
            "nodes": [
                {
                    "id": n.id,
                    "nodeType": n.node_type,
                    "label": n.label,
                    "assetId": n.asset_id,
                    "isCrownJewel": n.is_crown_jewel,
                    "metadata": n.metadata_json,
                }
                for n in nodes
            ],
            "edges": [
                {
                    "id": e.id,
                    "source": e.source_node_id,
                    "target": e.target_node_id,
                    "edgeType": e.edge_type,
                    "provenance": e.provenance,
                    "confidence": e.confidence,
                    "evidenceId": e.evidence_id,
                    "note": e.note,
                }
                for e in edges
            ],
        },
        assessment_id=assessmentId,
        is_synthetic=False,
    )


@graph_router.put("/assets/{asset_id}/crown-jewel")
def toggle_crown_jewel(
    asset_id: str,
    payload: UpdateCrownJewelInput,
    db: Session = Depends(get_db),
):
    asset = db.get(Asset, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail=f"Asset '{asset_id}' not found.")
    asset.is_crown_jewel = payload.isCrownJewel
    node = db.get(GraphNode, asset.id)
    if node is not None:
        node.is_crown_jewel = payload.isCrownJewel
    db.commit()
    record_audit(
        db,
        event_type="CROWN_JEWEL_UPDATED",
        actor=payload.actor,
        assessment_id=asset.assessment_id,
        result="SUCCESS",
        details=f"Asset {asset.hostname} ({asset.id}) crown jewel tag set to {payload.isCrownJewel}",
    )
    return envelope(
        {"assetId": asset.id, "hostname": asset.hostname, "isCrownJewel": asset.is_crown_jewel},
        assessment_id=asset.assessment_id,
        is_synthetic=asset.is_synthetic,
    )
