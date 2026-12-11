"""Declarative, versioned, OS- and profile-aware security configuration evaluation engine (Phase 4)."""

from datetime import datetime, timezone
import uuid
from sqlalchemy.orm import Session
from app.intelligence.evidence_service import record_evidence
from app.intelligence.schemas import NormalizedObservation
from app.intelligence.version_utils import compare_upstream_versions, is_valid_version_format
from app.models.db_models import (
    Assessment,
    Asset,
    ConfigurationFinding,
    ConfigurationRule,
    PolicyPack,
    RuleException,
)

STALE_EVIDENCE_SECONDS = 7 * 24 * 3600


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


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _evaluate_operator(operator: str, observed_val: str, expected_val: str) -> bool:
    obs_low = observed_val.strip().lower()
    exp_low = expected_val.strip().lower()
    if operator == "in":
        allowed = [x.strip().lower() for x in exp_low.split(",") if x.strip()]
        return obs_low in allowed
    if operator == "not_equals":
        return obs_low != exp_low
    return obs_low == exp_low


def _resolve_active_rules(db: Session, profile: str) -> list[dict]:
    """Resolve declarative policy pack rules for the assessment's policy profile."""
    packs = (
        db.query(PolicyPack)
        .filter(PolicyPack.is_active.is_(True))
        .order_by(PolicyPack.created_at.asc(), PolicyPack.id.asc())
        .all()
    )
    resolved_by_id: dict[str, dict] = {}
    for pack in packs:
        for rule in pack.rules_json or []:
            profiles = rule.get("profiles") or [pack.profile]
            if profile in profiles or pack.profile == profile:
                resolved_by_id[rule["id"]] = {
                    "pack_id": pack.id,
                    "pack_version": pack.version,
                    "rule": rule,
                }
    if resolved_by_id:
        return [resolved_by_id[k] for k in sorted(resolved_by_id.keys())]

    # Fallback to legacy ConfigurationRule catalog if PolicyPacks are absent
    legacy_rules = db.query(ConfigurationRule).order_by(ConfigurationRule.rule_id.asc()).all()
    items: list[dict] = []
    for r in legacy_rules:
        items.append(
            {
                "pack_id": "baseline",
                "pack_version": "2.1.0",
                "rule": {
                    "id": r.rule_id,
                    "version": r.rule_version,
                    "family": r.category,
                    "title": r.rule_title,
                    "rationale": r.rationale,
                    "applicability": {
                        "os_families_legacy": r.applicable_systems,
                    },
                    "severity": r.severity,
                    "check_logic": {
                        "setting_key": r.setting_key,
                        "operator": "equals",
                        "expected_value": r.expected_value,
                    },
                    "references": [{"framework": r.reference_doc, "control": "baseline", "note": "Advisory mapping only"}],
                },
            }
        )
    return items


def _check_rule_applicability(rule: dict, norm: NormalizedObservation, device_type: str) -> tuple[bool, str | None]:
    """Return (is_applicable, optional_unknown_reason_if_unparseable_version)."""
    app_spec = rule.get("applicability") or {}
    if "os_families_legacy" in app_spec:
        return is_rule_applicable(app_spec["os_families_legacy"], norm.os_family, device_type), None

    os_families = [f.lower() for f in app_spec.get("os_families", [])]
    device_types = [d.lower() for d in app_spec.get("device_types", [])]
    if os_families and norm.os_family.lower() not in os_families:
        return False, None
    if device_types and device_type.lower() not in device_types:
        return False, None

    min_ver = app_spec.get("min_os_version")
    max_ver = app_spec.get("max_os_version")
    if min_ver or max_ver:
        if not is_valid_version_format(norm.os_version):
            return True, "missing_telemetry"
        if min_ver and is_valid_version_format(min_ver):
            if compare_upstream_versions(norm.os_version, min_ver) < 0:
                return False, None
        if max_ver and is_valid_version_format(max_ver):
            if compare_upstream_versions(norm.os_version, max_ver) > 0:
                return False, None
    return True, None


def _ensure_rule_row(db: Session, rule: dict) -> None:
    if db.get(ConfigurationRule, rule["id"]) is None:
        refs = rule.get("references") or []
        ref_doc = (
            f"{refs[0]['framework']} {refs[0]['control']} (Advisory Only)"
            if refs
            else "Project Security Baseline"
        )
        app_spec = rule.get("applicability") or {}
        app_str = ", ".join(app_spec.get("os_families", ["All"]))
        db.add(
            ConfigurationRule(
                rule_id=rule["id"],
                rule_title=rule.get("title", rule["id"]),
                rule_description=rule.get("expected_evidence", ""),
                category=rule.get("family", "EndpointHardening"),
                applicable_systems=app_str,
                setting_key=rule["check_logic"]["setting_key"],
                expected_value=rule["check_logic"]["expected_value"],
                severity=rule.get("severity", "MEDIUM"),
                rationale=rule.get("rationale", ""),
                recommendation=rule.get("remediation", ""),
                reference_doc=ref_doc,
                rule_version=rule.get("version", "1.0"),
            )
        )
        db.flush()


def _active_exception_for_rule(db: Session, assessment_id: str, asset_id: str, rule_id: str, now: datetime) -> RuleException | None:
    rows = (
        db.query(RuleException)
        .filter(
            RuleException.assessment_id == assessment_id,
            RuleException.rule_id == rule_id,
            RuleException.status == "Approved",
        )
        .order_by(RuleException.expires_at.desc())
        .all()
    )
    for exc in rows:
        if exc.asset_id not in (None, asset_id):
            continue
        if _as_utc(exc.expires_at) <= now:
            exc.status = "Expired"
            continue
        return exc
    return None


def evaluate_configurations(
    db: Session,
    *,
    asset: Asset,
    norm: NormalizedObservation,
    observation_id: str,
) -> tuple[list[ConfigurationFinding], bool, int]:
    """Evaluate declarative, versioned OS-aware baseline rules deterministically.
    Missing, stale, unsupported, or unparsed telemetry yields UNKNOWN with explicit reason (never FAIL).
    """
    now = datetime.now(timezone.utc)
    assessment = db.get(Assessment, asset.assessment_id)
    profile = (assessment.policy_profile if assessment and assessment.policy_profile else "baseline")
    active_rules = _resolve_active_rules(db, profile)
    collected_utc = _as_utc(norm.collected_at)
    is_stale_obs = norm.collection_status.lower() == "stale" or (
        not norm.is_synthetic and (now - collected_utc).total_seconds() > STALE_EVIDENCE_SECONDS
    )

    config_findings: list[ConfigurationFinding] = []
    firewall_enabled = False
    unknown_cfg_count = 0

    for entry in active_rules:
        pack_id = entry["pack_id"]
        pack_version = entry["pack_version"]
        rule = entry["rule"]
        rule_id = rule["id"]
        rule_version = rule.get("version", "2.1")
        rule_family = rule.get("family", "EndpointHardening")
        setting_key = rule["check_logic"]["setting_key"]
        operator = rule["check_logic"].get("operator", "equals")
        expected_value = rule["check_logic"]["expected_value"]
        severity = rule.get("severity", "MEDIUM")
        refs = rule.get("references") or []
        benchmark_ref = (
            f"{refs[0]['framework']} {refs[0]['control']} (Advisory only)"
            if refs
            else None
        )

        _ensure_rule_row(db, rule)
        applicable, version_unknown_reason = _check_rule_applicability(rule, norm, asset.device_type)
        unknown_reason: str | None = None

        if not applicable:
            result = "NOT_APPLICABLE"
            observed_val = f"N/A ({norm.os_family} {norm.os_version})"
            evidence_text = (
                f"Rule {rule_id} (v{rule_version}, pack {pack_id} v{pack_version}) is not applicable to "
                f"{norm.os_family} {norm.os_version} ({asset.device_type})."
            )
            obs_status = "Not applicable"
        elif version_unknown_reason:
            result = "UNKNOWN"
            observed_val = None
            unknown_reason = version_unknown_reason
            unknown_cfg_count += 1
            obs_status = "Unknown"
            evidence_text = (
                f"OS version '{norm.os_version}' could not be parsed for version-bound rule {rule_id}; "
                f"classified as UNKNOWN ({unknown_reason})."
            )
        else:
            obs = norm.security_configs.get(setting_key.lower())
            if obs is None or obs.status in ("Not collected", "Unknown"):
                result = "UNKNOWN"
                observed_val = None
                unknown_reason = "missing_telemetry"
                unknown_cfg_count += 1
                obs_status = obs.status if obs is not None else "Not collected"
                evidence_text = (
                    f"{obs_status} telemetry for setting '{setting_key}' "
                    f"at {norm.collected_at.isoformat()}; classified as UNKNOWN ({unknown_reason}) rather than FAIL."
                )
            elif obs.status == "Invalid observation":
                result = "UNKNOWN"
                observed_val = None
                unknown_reason = "parser_failure"
                unknown_cfg_count += 1
                obs_status = obs.status
                evidence_text = (
                    f"Telemetry parser failure for setting '{setting_key}' at {norm.collected_at.isoformat()}; "
                    f"classified as UNKNOWN ({unknown_reason})."
                )
            elif obs.status == "Not applicable":
                result = "UNKNOWN"
                observed_val = None
                unknown_reason = "unsupported_platform"
                unknown_cfg_count += 1
                obs_status = obs.status
                evidence_text = (
                    f"Collector reported unsupported platform for setting '{setting_key}' on {norm.os_family}; "
                    f"classified as UNKNOWN ({unknown_reason})."
                )
            elif is_stale_obs:
                result = "UNKNOWN"
                observed_val = obs.observed_value
                unknown_reason = "stale_evidence"
                unknown_cfg_count += 1
                obs_status = "Stale"
                evidence_text = (
                    f"Evidence for setting '{setting_key}' collected at {norm.collected_at.isoformat()} is stale "
                    f"(age > 7d or collector marked Stale); classified as UNKNOWN ({unknown_reason})."
                )
            else:
                assert obs.observed_value is not None
                observed_val = obs.observed_value
                obs_status = obs.status
                if _evaluate_operator(operator, observed_val, expected_value):
                    result = "PASS"
                    evidence_text = (
                        f"Observed '{setting_key}' = '{observed_val}', matching pack '{pack_id}' v{pack_version} "
                        f"expected '{expected_value}' (rule v{rule_version})."
                    )
                    if setting_key == "firewall_status":
                        firewall_enabled = True
                else:
                    result = "FAIL"
                    evidence_text = (
                        f"Observed '{setting_key}' = '{observed_val}', diverging from pack '{pack_id}' v{pack_version} "
                        f"expected '{expected_value}' (rule v{rule_version})."
                    )

        ev = record_evidence(
            db,
            assessment_id=asset.assessment_id,
            asset_id=asset.id,
            observation_id=observation_id,
            observation_category="SecurityConfiguration",
            observed_value=f"{setting_key}={observed_val if observed_val is not None else obs_status} -> {result}",
            collected_at=norm.collected_at,
            data_source=norm.data_source,
            reference_or_rule_id=rule_id,
        )
        assert ev.id, "Configuration evidence record ID must never be empty"

        exc = _active_exception_for_rule(db, asset.assessment_id, asset.id, rule_id, now)

        cf = ConfigurationFinding(
            id=f"CFGF-{uuid.uuid4().hex[:12].upper()}",
            assessment_id=asset.assessment_id,
            asset_id=asset.id,
            rule_id=rule_id,
            rule_version=rule_version,
            evidence_id=ev.id,
            observed_value=observed_val,
            expected_value=expected_value,
            result=result,
            severity=severity,
            evidence=evidence_text,
            observation_id=observation_id,
            is_current=True,
            evaluated_at=now,
            policy_pack_id=pack_id,
            policy_version=pack_version,
            rule_family=rule_family,
            unknown_reason=unknown_reason,
            exception_id=exc.id if exc else None,
            exception_status=exc.status if exc else None,
            benchmark_ref=benchmark_ref,
        )
        db.add(cf)
        config_findings.append(cf)

    return config_findings, firewall_enabled, unknown_cfg_count
