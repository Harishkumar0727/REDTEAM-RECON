"""Multi-asset typed graph construction & bounded attack path computation (Phase 6)."""

from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
import uuid
from sqlalchemy.orm import Session
from app.models.db_models import (
    Asset,
    AttackSurfaceExposure,
    ConfigurationFinding,
    GraphEdge,
    GraphNode,
    NetworkSegment,
    ServiceObservation,
    SoftwareObservation,
    VulnerabilityFinding,
)


def persist_asset_graph_elements(
    db: Session,
    *,
    asset: Asset,
    observation_id: str,
    collected_at: datetime,
    segment: NetworkSegment | None,
    software_rows: list[SoftwareObservation],
    service_rows: list[ServiceObservation],
    exposures: list[AttackSurfaceExposure],
    vuln_findings: list[VulnerabilityFinding],
    config_findings: list[ConfigurationFinding],
) -> tuple[list[GraphNode], list[GraphEdge]]:
    """Build typed multi-asset graph nodes and provenance-qualified edges for an asset observation."""
    # Clear prior current rows for this asset observation on idempotent reprocess
    db.query(GraphEdge).filter(GraphEdge.asset_id == asset.id, GraphEdge.observation_id == observation_id).delete()
    db.query(GraphNode).filter(GraphNode.asset_id == asset.id, GraphNode.observation_id == observation_id).delete()
    db.query(GraphEdge).filter(GraphEdge.asset_id == asset.id, GraphEdge.observation_id != observation_id, GraphEdge.is_current.is_(True)).update({"is_current": False}, synchronize_session=False)
    db.query(GraphNode).filter(GraphNode.asset_id == asset.id, GraphNode.observation_id != observation_id, GraphNode.is_current.is_(True)).update({"is_current": False}, synchronize_session=False)

    nodes: dict[str, GraphNode] = {}
    edges: list[GraphEdge] = []

    def ensure_node(
        node_id: str,
        node_type: str,
        label: str,
        *,
        owner_asset_id: str | None = asset.id,
        is_crown_jewel: bool = False,
        metadata: dict | None = None,
    ) -> GraphNode:
        existing = nodes.get(node_id) or db.get(GraphNode, node_id)
        if existing is not None:
            existing.label = label
            existing.is_crown_jewel = existing.is_crown_jewel or is_crown_jewel
            existing.metadata_json = metadata or existing.metadata_json
            existing.is_current = True
            existing.observation_id = observation_id
            nodes[node_id] = existing
            return existing
        node = GraphNode(
            id=node_id,
            assessment_id=asset.assessment_id,
            asset_id=owner_asset_id,
            node_type=node_type,
            label=label,
            is_crown_jewel=is_crown_jewel,
            metadata_json=metadata or {},
            observation_id=observation_id,
            is_current=True,
            updated_at=datetime.now(timezone.utc),
        )
        db.add(node)
        nodes[node_id] = node
        return node

    def add_edge(
        src: str,
        tgt: str,
        edge_type: str,
        *,
        provenance: str,
        confidence: float,
        evidence_id: str = "",
        note: str = "",
    ) -> None:
        edge = GraphEdge(
            id=f"GEDGE-{uuid.uuid4().hex[:12].upper()}",
            assessment_id=asset.assessment_id,
            asset_id=asset.id,
            source_node_id=src,
            target_node_id=tgt,
            edge_type=edge_type,
            provenance=provenance,
            confidence=confidence,
            evidence_id=evidence_id,
            valid_from=collected_at,
            note=note,
            observation_id=observation_id,
            is_current=True,
        )
        db.add(edge)
        edges.append(edge)

    is_cj = bool(getattr(asset, "is_crown_jewel", False)) or (
        asset.business_criticality == "Critical" and asset.device_type == "Server"
    )
    if is_cj and not asset.is_crown_jewel:
        asset.is_crown_jewel = True

    asset_node_id = asset.id
    ensure_node(
        asset_node_id,
        "asset",
        asset.hostname,
        is_crown_jewel=asset.is_crown_jewel,
        metadata={"ip": asset.primary_ip, "criticality": asset.business_criticality, "deviceType": asset.device_type},
    )

    seg_node_id = f"segment:{asset.segment_id}"
    ensure_node(
        seg_node_id,
        "network_segment",
        segment.name if segment else asset.segment_id,
        owner_asset_id=None,
        metadata={"cidr": segment.cidr if segment else "", "isolation": segment.isolation_level if segment else "Unknown"},
    )
    add_edge(
        seg_node_id,
        asset_node_id,
        "SEGMENT_CONTAINS_ASSET",
        provenance="observed",
        confidence=1.0,
        note="Observed host primary IP falls within network segment CIDR.",
    )

    # Unknown upstream ACL/Firewall control node when host listens beyond localhost without network telemetry
    if any(e.listen_scope in ("AllInterfaces", "Segment") for e in exposures):
        unk_ctrl_id = f"unknown_ctrl:{asset.segment_id}:{asset.id}"
        ensure_node(
            unk_ctrl_id,
            "unknown_control",
            "Upstream Firewall / ACL Posture (Unknown)",
            metadata={"status": "UNKNOWN", "caveat": "Host telemetry cannot verify network perimeter/ACL rules."},
        )
        add_edge(
            seg_node_id,
            unk_ctrl_id,
            "UPSTREAM_CONTROL_UNVERIFIED",
            provenance="unknown_control",
            confidence=0.35,
            note="Perimeter/segment ACL/VPN rule state is uncollected (UNKNOWN — neither assumed open nor blocked).",
        )
        for exp in exposures:
            if exp.listen_scope in ("AllInterfaces", "Segment"):
                svc_node_id = f"service:{asset.id}:{exp.service_name}:{exp.local_port or 'local'}"
                ensure_node(
                    svc_node_id,
                    "service",
                    f"{exp.service_name} ({exp.protocol or 'TCP'}:{exp.local_port or '*'})",
                    metadata={"listenScope": exp.listen_scope, "exposure": exp.exposure_classification},
                )
                add_edge(
                    unk_ctrl_id,
                    svc_node_id,
                    "POTENTIAL_REACHABLE_IF_UNFILTERED",
                    provenance="inferred",
                    confidence=0.65 if exp.listen_scope == "AllInterfaces" else 0.45,
                    evidence_id=exp.evidence_id,
                    note=f"Inferred exposure candidate: socket listens on {exp.bind_address}:{exp.local_port}; upstream firewall unknown.",
                )
                add_edge(
                    svc_node_id,
                    asset_node_id,
                    "HOSTED_ON_ASSET",
                    provenance="observed",
                    confidence=1.0,
                    evidence_id=exp.evidence_id,
                    note=f"Observed local service listener bound on {asset.hostname}.",
                )

    for svc in service_rows:
        svc_node_id = f"service:{asset.id}:{svc.name}:{svc.bound_port or 'local'}"
        ensure_node(svc_node_id, "service", svc.display_name or svc.name)
        add_edge(
            svc_node_id,
            asset_node_id,
            "SERVICE_RUNS_ON_ASSET",
            provenance="observed",
            confidence=1.0,
            note=f"Observed service '{svc.name}' ({svc.status}).",
        )

    for sw in software_rows[:25]:
        pkg_node_id = f"package:{asset.id}:{sw.id}"
        ensure_node(pkg_node_id, "package", f"{sw.name} {sw.version}")
        add_edge(
            asset_node_id,
            pkg_node_id,
            "PACKAGE_INSTALLED",
            provenance="observed",
            confidence=1.0,
            note=f"Observed package {sw.name} {sw.version}.",
        )

    for vf in vuln_findings:
        f_node_id = f"finding:{vf.id}"
        ensure_node(
            f_node_id,
            "finding",
            f"{vf.reference_id} ({vf.severity})",
            metadata={"findingType": "Vulnerability", "severity": vf.severity, "isKev": bool(getattr(vf, "is_kev", False))},
        )
        add_edge(
            asset_node_id,
            f_node_id,
            "HAS_VULNERABILITY_FINDING",
            provenance="observed",
            confidence=0.95 if vf.applicability_status == "APPLICABLE" else 0.65,
            evidence_id=vf.evidence_id,
            note=f"{vf.reference_id} on {vf.affected_product} {vf.installed_version}",
        )

    for cf in config_findings:
        if cf.result == "FAIL":
            c_node_id = f"finding:{cf.id}"
            ensure_node(
                c_node_id,
                "finding",
                f"{cf.rule_id} FAIL ({cf.severity})",
                metadata={"findingType": "Configuration", "severity": cf.severity},
            )
            add_edge(
                asset_node_id,
                c_node_id,
                "HAS_CONFIG_FAILURE",
                provenance="observed",
                confidence=1.0,
                evidence_id=cf.evidence_id,
                note=f"Configuration rule {cf.rule_id} failed on {asset.hostname}.",
            )

    return list(nodes.values()), edges


def compute_bounded_attack_paths(
    db: Session,
    *,
    assessment_id: str,
    max_depth: int = 5,
    max_paths: int = 25,
    include_inferred: bool = True,
) -> dict:
    """Compute bounded multi-asset / multi-hop attack paths with explicit provenance & remediation breakpoints."""
    bounded_depth = max(1, min(max_depth, 8))
    bounded_limit = max(1, min(max_paths, 50))

    assets = db.query(Asset).filter(Asset.assessment_id == assessment_id).all()
    asset_map = {a.id: a for a in assets}
    nodes = (
        db.query(GraphNode)
        .filter(GraphNode.assessment_id == assessment_id, GraphNode.is_current.is_(True))
        .all()
    )
    edges_q = db.query(GraphEdge).filter(GraphEdge.assessment_id == assessment_id, GraphEdge.is_current.is_(True))
    if not include_inferred:
        edges_q = edges_q.filter(GraphEdge.provenance != "inferred")
    edges = edges_q.all()

    node_map = {n.id: n for n in nodes}
    adj: dict[str, list[GraphEdge]] = defaultdict(list)
    for e in edges:
        adj[e.source_node_id].append(e)

    # Also allow bounded inferred lateral adjacency within SAME segment ONLY when source has failed credential/network hygiene & target exposes services
    inferred_lateral_edges: list[GraphEdge] = []
    if include_inferred and len(assets) >= 2:
        by_seg: dict[str, list[Asset]] = defaultdict(list)
        for a in assets:
            by_seg[a.segment_id].append(a)
        for seg_id, seg_assets in by_seg.items():
            targets = [a for a in seg_assets if a.is_crown_jewel or a.business_criticality in ("Critical", "High")]
            sources = [a for a in seg_assets if a.config_failure_count > 0 or a.vulnerability_count > 0]
            for s_a in sources[:10]:
                for t_a in targets[:10]:
                    if s_a.id == t_a.id:
                        continue
                    lat_edge = GraphEdge(
                        id=f"GEDGE-LAT-{s_a.id[:6]}-{t_a.id[:6]}",
                        assessment_id=assessment_id,
                        asset_id=s_a.id,
                        source_node_id=s_a.id,
                        target_node_id=t_a.id,
                        edge_type="SAME_SEGMENT_LATERAL_CANDIDATE",
                        provenance="inferred",
                        confidence=0.40,
                        evidence_id="",
                        valid_from=datetime.now(timezone.utc),
                        note=f"Inferred shared-segment lateral reachability candidate in {seg_id}; host firewall/microsegmentation state requires verification.",
                        observation_id="computed",
                        is_current=True,
                    )
                    adj[s_a.id].append(lat_edge)
                    inferred_lateral_edges.append(lat_edge)

    entry_nodes = [n.id for n in nodes if n.node_type == "network_segment"]
    crown_targets = {n.id for n in nodes if n.node_type == "asset" and (n.is_crown_jewel or (n.asset_id in asset_map and asset_map[n.asset_id].business_criticality in ("Critical", "High")))}

    discovered_paths: list[dict] = []
    truncated = False
    breakpoint_counter: Counter[str] = Counter()

    for start_id in entry_nodes:
        # Bounded BFS queue items: (current_node, node_path, edge_path)
        queue: deque[tuple[str, list[str], list[GraphEdge]]] = deque([(start_id, [start_id], [])])
        while queue:
            curr, n_path, e_path = queue.popleft()
            if len(e_path) > 0 and curr in crown_targets:
                # Found valid bounded path reaching a crown-jewel / high-criticality asset
                provenances = [ed.provenance for ed in e_path]
                has_unknown_ctrl = any(ed.provenance == "unknown_control" for ed in e_path)
                min_conf = min(ed.confidence for ed in e_path)
                target_asset = asset_map.get(curr)
                path_risk = (target_asset.risk_score or 50) if target_asset else 50
                steps = [
                    {
                        "nodeId": nid,
                        "nodeType": node_map[nid].node_type if nid in node_map else "asset",
                        "label": node_map[nid].label if nid in node_map else nid,
                    }
                    for nid in n_path
                ]
                edge_dicts = [
                    {
                        "id": ed.id,
                        "source": ed.source_node_id,
                        "target": ed.target_node_id,
                        "edgeType": ed.edge_type,
                        "provenance": ed.provenance,
                        "confidence": round(ed.confidence, 2),
                        "note": ed.note,
                    }
                    for ed in e_path
                ]
                # Track remediation chokepoints (intermediate service, unknown control, or source asset)
                for mid in n_path[1:-1]:
                    breakpoint_counter[mid] += 1
                breakpoint_counter[curr] += 1

                discovered_paths.append(
                    {
                        "id": f"PATH-{len(discovered_paths) + 1:03d}",
                        "sourceNodeId": start_id,
                        "targetAssetId": curr,
                        "targetHostname": target_asset.hostname if target_asset else curr,
                        "isCrownJewel": bool(target_asset.is_crown_jewel) if target_asset else False,
                        "hopCount": len(e_path),
                        "confidence": round(min_conf, 2),
                        "estimatedPathRisk": path_risk,
                        "hasInferredEdges": "inferred" in provenances,
                        "hasUnknownUpstreamControls": has_unknown_ctrl,
                        "caveat": (
                            "Path includes inferred or unknown-control edges; treat as potential exposure requiring firewall/ACL verification."
                            if ("inferred" in provenances or has_unknown_ctrl)
                            else "All hops backed by observed host telemetry."
                        ),
                        "steps": steps,
                        "edges": edge_dicts,
                    }
                )
                if len(discovered_paths) >= bounded_limit:
                    truncated = True
                    break

            if len(e_path) >= bounded_depth:
                if adj.get(curr):
                    truncated = True
                continue

            for edge in adj.get(curr, []):
                if edge.target_node_id in n_path:
                    continue
                queue.append((edge.target_node_id, [*n_path, edge.target_node_id], [*e_path, edge]))
        if truncated and len(discovered_paths) >= bounded_limit:
            break

    discovered_paths.sort(key=lambda p: (-p["estimatedPathRisk"], p["hopCount"], -p["confidence"]))

    breakpoints = []
    for nid, count in breakpoint_counter.most_common(10):
        nd = node_map.get(nid)
        breakpoints.append(
            {
                "nodeId": nid,
                "label": nd.label if nd else nid,
                "nodeType": nd.node_type if nd else "asset",
                "pathsImpacted": count,
                "recommendation": (
                    "Verify and restrict upstream perimeter/ACL rules"
                    if nd and nd.node_type == "unknown_control"
                    else "Restrict listening scope / patch vulnerable asset or isolate segment"
                ),
            }
        )

    all_edges = [*edges, *inferred_lateral_edges]
    unknown_ctrls = [n for n in nodes if n.node_type == "unknown_control"]

    return {
        "assessmentId": assessment_id,
        "bounds": {"maxDepth": bounded_depth, "maxPaths": bounded_limit, "truncatedByBound": truncated},
        "summary": {
            "totalNodes": len(nodes),
            "totalEdges": len(all_edges),
            "observedEdges": sum(1 for e in all_edges if e.provenance == "observed"),
            "inferredEdges": sum(1 for e in all_edges if e.provenance == "inferred"),
            "unknownControlNodes": len(unknown_ctrls),
            "crownJewelCount": sum(1 for a in assets if a.is_crown_jewel),
            "attackPathCount": len(discovered_paths),
        },
        "unknownControlCaveats": [
            {"nodeId": u.id, "label": u.label, "status": "UNKNOWN"} for u in unknown_ctrls
        ],
        "paths": discovered_paths,
        "remediationBreakpoints": breakpoints,
    }
