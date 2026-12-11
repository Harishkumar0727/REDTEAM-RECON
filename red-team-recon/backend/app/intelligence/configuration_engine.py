from datetime import datetime, timezone
import uuid
from sqlalchemy.orm import Session
from app.intelligence.evidence_service import record_evidence
from app.intelligence.schemas import NormalizedObservation
from app.models.db_models import Asset, ConfigurationFinding, ConfigurationRule


def is_rule_applicable(applicable_systems: str, os_family: str, device_type: str) -> bool:
    spec = applicable_systems.strip().lower()
    if spec in ("all infrastructure assets", "all"):
        return True
    if "workstations" in spec and "servers" in spec:
        return device_type in ("Workstation", "Server")
    if "workstations" in spec:
        return device_type == "Workstation"
    if "servers" in spec:
        return device_type == "Server"
    families = [f.strip().lower() for f in applicable_systems.split(",")]
    return os_family.lower() in families


def evaluate_configurations(
    db: Session,
    *,
    asset: Asset,
    norm: NormalizedObservation,
    observation_id: str,
) -> tuple[list[ConfigurationFinding], bool, int]:
    """Evaluate OS-aware security baseline rules deterministically.
    Missing or unknown observations yield UNKNOWN (never FAIL).
    """
    rules = db.query(ConfigurationRule).order_by(ConfigurationRule.rule_id.asc()).all()
    config_findings: list[ConfigurationFinding] = []
    firewall_enabled = False
    unknown_cfg_count = 0

    for rule in rules:
        if not is_rule_applicable(rule.applicable_systems, norm.os_family, asset.device_type):
            result = "NOT_APPLICABLE"
            observed_val = f"N/A ({norm.os_family})"
            evidence_text = (
                f"Rule {rule.rule_id} (v{rule.rule_version}) targets {rule.applicable_systems}; "
                f"observed OS is {norm.os_family} ({asset.device_type})."
            )
            obs_status = "Not applicable"
        else:
            obs = norm.security_configs.get(rule.setting_key.lower())
            if obs is None or obs.status in ("Not collected", "Unknown"):
                result = "UNKNOWN"
                observed_val = None
                unknown_cfg_count += 1
                obs_status = obs.status if obs is not None else "Not collected"
                evidence_text = (
                    f"{obs_status} telemetry for setting '{rule.setting_key}' "
                    f"at {norm.collected_at.isoformat()}; classified as UNKNOWN rather than FAIL."
                )
            else:
                assert obs.observed_value is not None
                observed_val = obs.observed_value
                obs_status = obs.status
                if observed_val.lower() == rule.expected_value.lower():
                    result = "PASS"
                    evidence_text = (
                        f"Observed '{rule.setting_key}' = '{observed_val}', "
                        f"matching baseline expected '{rule.expected_value}' (v{rule.rule_version})."
                    )
                    if rule.setting_key == "firewall_status":
                        firewall_enabled = True
                else:
                    result = "FAIL"
                    evidence_text = (
                        f"Observed '{rule.setting_key}' = '{observed_val}', "
                        f"diverging from baseline expected '{rule.expected_value}' (v{rule.rule_version})."
                    )

        ev = record_evidence(
            db,
            assessment_id=asset.assessment_id,
            asset_id=asset.id,
            observation_id=observation_id,
            observation_category="SecurityConfiguration",
            observed_value=f"{rule.setting_key}={observed_val if observed_val is not None else obs_status} -> {result}",
            collected_at=norm.collected_at,
            data_source=norm.data_source,
            reference_or_rule_id=rule.rule_id,
        )

        cf = ConfigurationFinding(
            id=f"CFGF-{uuid.uuid4().hex[:12].upper()}",
            assessment_id=asset.assessment_id,
            asset_id=asset.id,
            rule_id=rule.rule_id,
            rule_version=rule.rule_version,
            evidence_id=ev.id,
            observed_value=observed_val,
            expected_value=rule.expected_value,
            result=result,
            severity=rule.severity,
            evidence=evidence_text,
            observation_id=observation_id,
            is_current=True,
            evaluated_at=datetime.now(timezone.utc),
        )
        db.add(cf)
        config_findings.append(cf)

    return config_findings, firewall_enabled, unknown_cfg_count
