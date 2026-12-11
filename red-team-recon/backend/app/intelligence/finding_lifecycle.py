from datetime import datetime, timezone
import uuid
from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.models.db_models import (
    Asset,
    ConfigurationFinding,
    FindingLifecycle,
    VulnerabilityFinding,
)
from app.services.audit_service import record_audit

VALID_ANALYST_STATUSES = {
    "Open",
    "Under review",
    "Resolved based on evidence",
    "Accepted risk",
    "Not applicable",
    "No longer assessed",
}


def sync_finding_lifecycles(
    db: Session,
    *,
    asset: Asset,
    observation_id: str,
    observed_at: datetime,
    collection_status: str,
    vuln_findings: list[VulnerabilityFinding],
    config_findings: list[ConfigurationFinding],
    software_names: set[str],
) -> list[FindingLifecycle]:
    """Maintain stable finding identities across consecutive endpoint observations.
    Never overwrites analyst-locked decisions or resolves missing telemetry without evidence.
    """
    existing_rows = (
        db.query(FindingLifecycle)
        .filter(FindingLifecycle.asset_id == asset.id)
        .all()
    )
    by_key = {row.stable_key: row for row in existing_rows}
    seen_keys: set[str] = set()
    now = datetime.now(timezone.utc)
    iso_obs = observed_at.isoformat()

    def _upsert(
        category: str,
        ref_id: str,
        finding_id: str,
        auto_state: str,
        summary_str: str,
    ) -> None:
        skey = f"{asset.id}::{category}::{ref_id}"
        seen_keys.add(skey)
        row = by_key.get(skey)
        if row is None:
            row = FindingLifecycle(
                id=f"FLC-{uuid.uuid4().hex[:12].upper()}",
                stable_key=skey,
                assessment_id=asset.assessment_id,
                asset_id=asset.id,
                finding_category=category,
                reference_or_rule_id=ref_id,
                current_finding_id=finding_id,
                auto_status=auto_state,
                analyst_status=auto_state,
                analyst_locked=False,
                first_observed_at=observed_at,
                last_observed_at=observed_at,
                current_observation_id=observation_id,
                historical_observations_json=[
                    {
                        "observationId": observation_id,
                        "observedAt": iso_obs,
                        "findingId": finding_id,
                        "status": auto_state,
                        "summary": summary_str,
                    }
                ],
                status_history_json=[
                    {
                        "timestamp": now.isoformat(),
                        "actor": "Recon Intelligence Engine",
                        "status": auto_state,
                        "note": f"Initial detection from observation {observation_id}.",
                    }
                ],
                updated_by="Recon Intelligence Engine",
                updated_at=now,
            )
            db.add(row)
            by_key[skey] = row
            return

        row.current_finding_id = finding_id
        row.last_observed_at = observed_at
        row.current_observation_id = observation_id
        hist_obs = list(row.historical_observations_json or [])
        if not any(h.get("observationId") == observation_id for h in hist_obs):
            hist_obs.append(
                {
                    "observationId": observation_id,
                    "observedAt": iso_obs,
                    "findingId": finding_id,
                    "status": auto_state,
                    "summary": summary_str,
                }
            )
            row.historical_observations_json = hist_obs[-25:]

        if row.auto_status != auto_state:
            row.auto_status = auto_state
            if not row.analyst_locked:
                row.analyst_status = auto_state
                sh = list(row.status_history_json or [])
                sh.append(
                    {
                        "timestamp": now.isoformat(),
                        "actor": "Recon Intelligence Engine",
                        "status": auto_state,
                        "note": f"Observation {observation_id} updated evaluation state.",
                    }
                )
                row.status_history_json = sh[-30:]
        row.updated_at = now

    for vf in vuln_findings:
        _upsert(
            "Vulnerability",
            f"{vf.reference_id}::{vf.affected_product}",
            vf.id,
            "Open",
            f"{vf.affected_product} {vf.installed_version} ({vf.applicability_status})",
        )

    cfg_map = {c.rule_id: c for c in config_findings}
    for cf in config_findings:
        if cf.result == "FAIL":
            _upsert(
                "Configuration",
                cf.rule_id,
                cf.id,
                "Open",
                f"{cf.rule_id}={cf.observed_value}",
            )

    # Evaluate prior lifecycle records no longer present as failing
    for skey, row in by_key.items():
        if skey in seen_keys:
            continue
        if row.finding_category == "Configuration":
            cf = cfg_map.get(row.reference_or_rule_id)
            if cf and cf.result == "PASS":
                new_auto = "Resolved based on evidence"
                res_ev = f"Rule {cf.rule_id} observed PASS ({cf.observed_value}) in {observation_id}."
            elif cf and cf.result == "NOT_APPLICABLE":
                new_auto = "Not applicable"
                res_ev = f"Rule {cf.rule_id} is Not Applicable for current OS/device profile."
            else:
                new_auto = "No longer assessed"
                res_ev = f"Missing/unknown telemetry for {row.reference_or_rule_id}; not resolved."
        else:
            # Vulnerability lifecycle transition requires verified complete collection
            prod_name = row.reference_or_rule_id.split("::", 1)[-1].lower()
            if collection_status == "Complete" and prod_name in software_names:
                new_auto = "Resolved based on evidence"
                res_ev = f"Package '{prod_name}' observed in Complete collection outside vulnerable range."
            else:
                new_auto = "No longer assessed"
                res_ev = "Incomplete collection or package absent from observation; requires confirmation."

        row.last_observed_at = observed_at
        row.current_finding_id = None
        row.resolution_evidence = res_ev
        if row.auto_status != new_auto:
            row.auto_status = new_auto
            if not row.analyst_locked:
                row.analyst_status = new_auto
                sh = list(row.status_history_json or [])
                sh.append(
                    {
                        "timestamp": now.isoformat(),
                        "actor": "Recon Intelligence Engine",
                        "status": new_auto,
                        "note": res_ev,
                    }
                )
                row.status_history_json = sh[-30:]
        row.updated_at = now

    return list(by_key.values())


def update_lifecycle_status(
    db: Session,
    lifecycle_id: str,
    analyst_status: str,
    analyst_notes: str | None = None,
    actor: str = "M. Vance (Lead Analyst)",
) -> FindingLifecycle:
    if analyst_status not in VALID_ANALYST_STATUSES:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid lifecycle status '{analyst_status}'. Must be one of {sorted(VALID_ANALYST_STATUSES)}.",
        )
    row = db.get(FindingLifecycle, lifecycle_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Finding lifecycle '{lifecycle_id}' not found.")

    now = datetime.now(timezone.utc)
    row.analyst_status = analyst_status
    row.analyst_locked = True
    if analyst_notes is not None:
        row.analyst_notes = analyst_notes
    sh = list(row.status_history_json or [])
    sh.append(
        {
            "timestamp": now.isoformat(),
            "actor": actor,
            "status": analyst_status,
            "note": analyst_notes or "Analyst status update.",
        }
    )
    row.status_history_json = sh[-30:]
    row.updated_by = actor
    row.updated_at = now

    record_audit(
        db,
        "FINDING_LIFECYCLE_UPDATED",
        actor,
        row.assessment_id,
        "Success",
        f"Updated lifecycle {row.id} ({row.reference_or_rule_id}) to '{analyst_status}'.",
    )
    db.commit()
    return row
