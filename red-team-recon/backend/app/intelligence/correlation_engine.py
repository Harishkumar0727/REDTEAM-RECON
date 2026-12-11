from datetime import datetime, timezone
import uuid
from sqlalchemy.orm import Session

from app.intelligence.schemas import ANALYSIS_POLICY_VERSION, NormalizedObservation
from app.models.db_models import (
    Asset,
    AttackSurfaceExposure,
    ConfigurationFinding,
    CorrelatedFinding,
    VulnerabilityFinding,
)


def evaluate_correlations(
    db: Session,
    *,
    asset: Asset,
    norm: NormalizedObservation,
    observation_id: str,
    vuln_findings: list[VulnerabilityFinding],
    config_findings: list[ConfigurationFinding],
    exposures: list[AttackSurfaceExposure],
) -> list[CorrelatedFinding]:
    """Derive evidence-backed cross-engine correlation indicators without fabricating
    remote reachability or runtime exploitability.
    """
    db.query(CorrelatedFinding).filter(
        CorrelatedFinding.asset_id == asset.id,
        CorrelatedFinding.observation_id == observation_id,
    ).delete()
    db.query(CorrelatedFinding).filter(
        CorrelatedFinding.asset_id == asset.id,
        CorrelatedFinding.observation_id != observation_id,
        CorrelatedFinding.is_current.is_(True),
    ).update({"is_current": False}, synchronize_session=False)
    db.flush()

    created: list[CorrelatedFinding] = []
    seen_rules: set[str] = set()
    now = datetime.now(timezone.utc)

    cfg_by_rule = {c.rule_id: c for c in config_findings}
    exposed_listeners = [e for e in exposures if e.listen_scope in ("AllInterfaces", "Segment")]
    remote_listeners = [
        e
        for e in exposed_listeners
        if e.service_category == "Remote Access" or (e.local_port in {22, 3389, 5985, 5986})
    ]

    def _add_corr(
        rule_id: str,
        title: str,
        finding_ids: list[str],
        evidence_ids: list[str],
        explanation: str,
        priority: str,
        coverage: int,
        limitations: str,
    ) -> None:
        if rule_id in seen_rules:
            return
        seen_rules.add(rule_id)
        dedup_findings = list(dict.fromkeys(fid for fid in finding_ids if fid))
        dedup_evidence = list(dict.fromkeys(eid for eid in evidence_ids if eid))
        row = CorrelatedFinding(
            id=f"CORR-{uuid.uuid4().hex[:12].upper()}",
            assessment_id=asset.assessment_id,
            asset_id=asset.id,
            observation_id=observation_id,
            is_current=True,
            correlation_rule_id=rule_id,
            title=title,
            related_finding_ids_json=dedup_findings,
            evidence_references_json=dedup_evidence,
            explanation=explanation,
            investigation_priority=priority,
            evidence_coverage=coverage,
            limitations=limitations,
            analysis_policy_version=ANALYSIS_POLICY_VERSION,
            created_at=now,
        )
        db.add(row)
        created.append(row)

    # Rule 1: Vulnerable package + Exposed listener + Disabled host firewall
    fw_cfg = cfg_by_rule.get("RTR-CFG-001")
    if vuln_findings and exposed_listeners and fw_cfg and fw_cfg.result == "FAIL":
        _add_corr(
            rule_id="RTR-CORR-001",
            title="Vulnerable Software Co-Located with Non-Local Listener & Disabled Firewall",
            finding_ids=[v.id for v in vuln_findings] + [fw_cfg.id],
            evidence_ids=[v.evidence_id for v in vuln_findings]
            + [e.evidence_id for e in exposed_listeners]
            + [fw_cfg.evidence_id],
            explanation=(
                f"{asset.hostname} exhibits {len(vuln_findings)} potential CVE match(es), "
                f"{len(exposed_listeners)} segment/all-interface local listener(s), and a disabled host firewall "
                f"(RTR-CFG-001 FAIL)."
            ),
            priority="Critical" if asset.business_criticality in ("Critical", "High") else "High",
            coverage=100 if norm.collection_status == "Complete" else 75,
            limitations=(
                "Combined host-side telemetry correlation only. Does not verify perimeter routing, "
                "external firewall rules, or active exploitability."
            ),
        )

    # Rule 2: Exposed Remote Access / Admin Listener + Weak Authentication Control
    auth_failures = [
        cfg_by_rule[rid]
        for rid in ("RTR-CFG-002", "RTR-CFG-003", "RTR-CFG-010", "RTR-CFG-012")
        if rid in cfg_by_rule and cfg_by_rule[rid].result == "FAIL"
    ]
    if (remote_listeners or exposed_listeners) and auth_failures:
        target_listeners = remote_listeners or exposed_listeners
        _add_corr(
            rule_id="RTR-CORR-002",
            title="Non-Local Service Listener Combined with Authentication Hardening Deviations",
            finding_ids=[c.id for c in auth_failures],
            evidence_ids=[e.evidence_id for e in target_listeners] + [c.evidence_id for c in auth_failures],
            explanation=(
                f"{len(target_listeners)} non-localhost listener(s) ({', '.join(e.service_name for e in target_listeners[:3])}) "
                f"co-exist with failed authentication baseline check(s): "
                f"{', '.join(c.rule_id for c in auth_failures)}."
            ),
            priority="High",
            coverage=100 if norm.collection_status == "Complete" else 75,
            limitations=(
                "Socket bind scope and host authentication configuration do not confirm upstream VPN, "
                "jump-host, or ACL restrictions."
            ),
        )

    # Rule 3: High/Critical Asset with Compounded Weakness Indicators
    failed_cfgs = [c for c in config_findings if c.result == "FAIL"]
    total_weaknesses = len(vuln_findings) + len(failed_cfgs)
    if asset.business_criticality in ("Critical", "High") and total_weaknesses >= 3:
        _add_corr(
            rule_id="RTR-CORR-003",
            title="High-Criticality Endpoint with Compounded Vulnerability & Baseline Deviations",
            finding_ids=[v.id for v in vuln_findings] + [c.id for c in failed_cfgs],
            evidence_ids=[v.evidence_id for v in vuln_findings] + [c.evidence_id for c in failed_cfgs],
            explanation=(
                f"{asset.business_criticality}-criticality asset {asset.hostname} carries {len(vuln_findings)} "
                f"potential vulnerability match(es) and {len(failed_cfgs)} configuration deviation(s)."
            ),
            priority="Critical" if len(vuln_findings) > 0 and asset.business_criticality == "Critical" else "High",
            coverage=100 if norm.collection_status == "Complete" else 70,
            limitations=(
                "Aggregation counts co-located indicators per asset; individual evidence items remain deduplicated "
                "without summing duplicate CVSS risk scores."
            ),
        )

    # Rule 4: Patch/Logging Gaps Combined with Software Advisory Matches
    patch_log_fails = [
        cfg_by_rule[rid]
        for rid in ("RTR-CFG-005", "RTR-CFG-007")
        if rid in cfg_by_rule and cfg_by_rule[rid].result == "FAIL"
    ]
    if vuln_findings and patch_log_fails:
        _add_corr(
            rule_id="RTR-CORR-004",
            title="Potential Software Advisories Paired with Disabled Auto-Updates or Audit Forwarding",
            finding_ids=[v.id for v in vuln_findings] + [c.id for c in patch_log_fails],
            evidence_ids=[v.evidence_id for v in vuln_findings] + [c.evidence_id for c in patch_log_fails],
            explanation=(
                f"Correlated software findings ({', '.join(v.reference_id for v in vuln_findings[:3])}) appear alongside "
                f"{', '.join(c.rule_id for c in patch_log_fails)}, increasing remediation urgency and audit blind spots."
            ),
            priority="Medium",
            coverage=90 if norm.collection_status == "Complete" else 70,
            limitations="Advisory correlation still depends on distro security backport verification.",
        )

    return created
