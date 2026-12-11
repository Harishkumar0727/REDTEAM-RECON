from collections import deque
import time
from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.ai.context_builder import build_compact_ai_context
from app.ai.evidence_retriever import (
    get_assessment_coverage,
    get_assessment_summary,
    get_asset_details,
    get_asset_findings,
    get_correlated_findings,
    get_finding_lifecycle_evidence,
    get_firewall_evidence,
    get_os_and_count_evidence,
    get_priority_intelligence_evidence,
    get_remediation_recommendations,
    get_risk_explanation,
    get_snapshot_comparison,
    get_software_cve_evidence,
    search_assets,
)
from app.ai.intent_router import classify_question_intent
from app.ai.providers.configured_provider import AiProviderError, ConfiguredOpenAiCompatibleProvider
from app.ai.providers.deterministic_fallback import (
    DeterministicFallbackProvider,
    FALLBACK_SOURCE_LABEL,
)
from app.ai.response_validator import validate_and_ground_response
from app.ai.schemas import AiStructuredResponse
from app.core.config import settings
from app.services.query_service import get_snapshots_for_assessment, resolve_snapshot

_RATE_TIMESTAMPS: deque[float] = deque()
_MAX_REQUESTS_PER_MINUTE = 60


def _enforce_rate_limit() -> None:
    now = time.monotonic()
    while _RATE_TIMESTAMPS and now - _RATE_TIMESTAMPS[0] > 60.0:
        _RATE_TIMESTAMPS.popleft()
    if len(_RATE_TIMESTAMPS) >= _MAX_REQUESTS_PER_MINUTE:
        raise HTTPException(
            status_code=429,
            detail="AI assistant rate limit exceeded (max 60 requests/minute).",
        )
    _RATE_TIMESTAMPS.append(now)


def get_ai_status() -> dict:
    provider = ConfiguredOpenAiCompatibleProvider()
    configured = provider.is_configured()
    if not settings.ai_enabled:
        ai_state = "AI_DISABLED"
        mode_label = FALLBACK_SOURCE_LABEL
    elif not configured:
        ai_state = "PROVIDER_NOT_CONFIGURED"
        mode_label = FALLBACK_SOURCE_LABEL
    else:
        ai_state = "PROVIDER_CONFIGURED"
        mode_label = f"Configured AI ({settings.ai_model})"

    return {
        "aiEnabled": settings.ai_enabled,
        "providerConfigured": configured,
        "connectionVerified": False,
        "fallbackActive": not configured,
        "aiState": ai_state,
        "provider": settings.ai_provider if configured else "Deterministic Fallback",
        "model": settings.ai_model if configured else "Rule-Based Intelligence Engine",
        "modeLabel": mode_label,
        "externalTransmission": configured,
    }


def _execute_with_provider_or_fallback(
    db: Session,
    *,
    intent: str,
    question: str,
    payload: dict,
    assessment_id: str,
    snapshot_id: str | None,
) -> AiStructuredResponse:
    prompt_context, raw_context = build_compact_ai_context(
        assessment_id=assessment_id,
        snapshot_id=snapshot_id,
        intent=intent,
        payload=payload,
    )
    fallback = DeterministicFallbackProvider()

    def _run_fallback() -> AiStructuredResponse:
        return fallback.generate(
            intent=intent,
            question=question,
            prompt_context=prompt_context,
            raw_context=raw_context,
            assessment_id=assessment_id,
            snapshot_id=snapshot_id,
        )

    if intent in ("out_of_scope_safety", "unsupported_question"):
        return validate_and_ground_response(
            db,
            _run_fallback(),
            assessment_id=assessment_id,
            snapshot_id=snapshot_id,
            raw_context=raw_context,
            fallback_fn=_run_fallback,
            from_external_provider=False,
        )

    configured = ConfiguredOpenAiCompatibleProvider()
    from app.models.db_models import AiRuntimePolicy
    runtime_pol = db.get(AiRuntimePolicy, "default")
    transmission_allowed = runtime_pol.external_transmission_allowed if runtime_pol is not None else True

    if configured.is_configured() and transmission_allowed:
        try:
            ai_res = configured.generate(
                intent=intent,
                question=question,
                prompt_context=prompt_context,
                raw_context=raw_context,
                assessment_id=assessment_id,
                snapshot_id=snapshot_id,
            )
            return validate_and_ground_response(
                db,
                ai_res,
                assessment_id=assessment_id,
                snapshot_id=snapshot_id,
                raw_context=raw_context,
                fallback_fn=_run_fallback,
                from_external_provider=True,
            )
        except AiProviderError as exc:
            fb = _run_fallback()
            fb.limitations.append(f"Configured AI provider fallback triggered: {exc}")
            return validate_and_ground_response(
                db,
                fb,
                assessment_id=assessment_id,
                snapshot_id=snapshot_id,
                raw_context=raw_context,
                fallback_fn=_run_fallback,
                from_external_provider=False,
            )

    return validate_and_ground_response(
        db,
        _run_fallback(),
        assessment_id=assessment_id,
        snapshot_id=snapshot_id,
        raw_context=raw_context,
        fallback_fn=_run_fallback,
        from_external_provider=False,
    )


def ask_ai_assistant(
    db: Session,
    *,
    assessment_id: str,
    question: str,
    snapshot_id: str = "current",
    asset_id: str | None = None,
) -> dict:
    _enforce_rate_limit()
    resolve_snapshot(db, assessment_id, snapshot_id)
    route = classify_question_intent(question, has_asset_id=bool(asset_id))
    intent = route.intent
    params = route.params
    payload: dict = {}

    if intent == "out_of_scope_safety":
        payload = {}
    elif intent == "unsupported_question":
        payload = {"reason": params.get("reason", "Unsupported capability.")}
    elif intent == "asset_analysis" and asset_id:
        payload = get_asset_details(db, assessment_id, asset_id, snapshot_id=snapshot_id)
    elif intent == "asset_lookup" and params.get("asset_hint"):
        matches = search_assets(db, assessment_id, query=params["asset_hint"], snapshot_id=snapshot_id)
        if matches:
            payload = get_asset_details(db, assessment_id, matches[0]["id"], snapshot_id=snapshot_id)
        else:
            payload = {"summary": get_assessment_summary(db, assessment_id, snapshot_id)}
    elif intent in ("disabled_firewalls", "firewall_enabled", "firewall_unknown", "firewall_coverage", "firewall_overview", "firewall_changes"):
        mode_map = {
            "disabled_firewalls": "disabled",
            "firewall_enabled": "enabled",
            "firewall_unknown": "unknown",
            "firewall_coverage": "coverage",
            "firewall_overview": "overview",
            "firewall_changes": "changes",
        }
        payload = get_firewall_evidence(
            db,
            assessment_id,
            snapshot_id=snapshot_id,
            asset_id=asset_id,
            mode=mode_map[intent],
        )
    elif intent == "incomplete_coverage":
        cov = get_assessment_coverage(db, assessment_id, snapshot_id=snapshot_id)
        assets = search_assets(db, assessment_id, snapshot_id=snapshot_id)
        incomplete = [
            {
                "assetId": a["id"],
                "hostname": a["hostname"],
                "assessmentPosture": a.get("assessmentPosture"),
                "unknownConfigCount": a.get("unknownConfigCount", 0),
            }
            for a in assets
            if a.get("assessmentPosture") in ("Insufficient Evidence", "Partially Assessed", "Not Assessed")
        ]
        payload = {"coverage": cov, "incompleteAssets": incomplete}
    elif intent == "software_cve_query":
        payload = get_software_cve_evidence(
            db,
            assessment_id,
            snapshot_id=snapshot_id,
            cve_id=params.get("cve_id"),
            software_name=params.get("software_name"),
            version_hint=params.get("version_hint"),
            asset_id=asset_id,
        )
    elif intent in ("os_inventory", "asset_counts"):
        payload = get_os_and_count_evidence(
            db,
            assessment_id,
            snapshot_id=snapshot_id,
            os_filter=params.get("os_filter"),
        )
    elif intent == "finding_lifecycle":
        payload = get_finding_lifecycle_evidence(
            db,
            assessment_id,
            snapshot_id=snapshot_id,
            asset_id=asset_id,
        )
    elif intent == "historical_changes":
        snaps = get_snapshots_for_assessment(db, assessment_id)
        if len(snaps) >= 2:
            payload = {"comparison": get_snapshot_comparison(db, assessment_id, snaps[-1]["id"], snaps[0]["id"])}
        else:
            payload = {"summary": get_assessment_summary(db, assessment_id, snapshot_id)}
    elif intent == "remediation":
        payload = {
            "remediation": get_remediation_recommendations(
                db, assessment_id, snapshot_id=snapshot_id, asset_id=asset_id
            )
        }
    elif intent in ("priority_assets", "priority_comparison", "priority_configurations"):
        payload = get_priority_intelligence_evidence(
            db,
            assessment_id,
            snapshot_id=snapshot_id,
            priority_filters=params.get("priority_filters"),
        )
    elif intent == "correlations":
        payload = {
            "summary": get_assessment_summary(db, assessment_id, snapshot_id),
            "correlations": get_correlated_findings(db, assessment_id, snapshot_id, asset_id=asset_id),
        }
    else:
        payload = {"summary": get_assessment_summary(db, assessment_id, snapshot_id)}

    return _execute_with_provider_or_fallback(
        db,
        intent=intent,
        question=question,
        payload=payload,
        assessment_id=assessment_id,
        snapshot_id=snapshot_id,
    ).model_dump()


def ai_summarize_assessment(
    db: Session,
    *,
    assessment_id: str,
    snapshot_id: str = "current",
    precomputed_summary: dict | None = None,
) -> dict:
    _enforce_rate_limit()
    summary = (
        precomputed_summary
        if precomputed_summary is not None
        else get_assessment_summary(db, assessment_id, snapshot_id)
    )
    return _execute_with_provider_or_fallback(
        db,
        intent="assessment_summary",
        question=f"Summarize assessment {assessment_id} ({snapshot_id}).",
        payload={"summary": summary},
        assessment_id=assessment_id,
        snapshot_id=snapshot_id,
    ).model_dump()


def ai_explain_finding(
    db: Session, *, assessment_id: str, finding_id: str, snapshot_id: str = "current"
) -> dict:
    _enforce_rate_limit()
    finding_ctx = get_asset_findings(
        db, assessment_id, snapshot_id=snapshot_id, finding_id=finding_id
    )
    return _execute_with_provider_or_fallback(
        db,
        intent="explain_finding",
        question=f"Explain finding {finding_id} in snapshot {snapshot_id}.",
        payload=finding_ctx,
        assessment_id=assessment_id,
        snapshot_id=snapshot_id,
    ).model_dump()


def ai_explain_risk(
    db: Session, *, assessment_id: str, risk_id: str, snapshot_id: str = "current"
) -> dict:
    _enforce_rate_limit()
    risk_ctx = get_risk_explanation(
        db, assessment_id, risk_id=risk_id, snapshot_id=snapshot_id
    )
    return _execute_with_provider_or_fallback(
        db,
        intent="explain_risk",
        question=f"Explain weighted investigation priority score for {risk_id} in snapshot {snapshot_id}.",
        payload={"risk": risk_ctx},
        assessment_id=assessment_id,
        snapshot_id=snapshot_id,
    ).model_dump()


def ai_compare_snapshots(
    db: Session, *, assessment_id: str, from_snapshot_id: str, to_snapshot_id: str
) -> dict:
    _enforce_rate_limit()
    comp = get_snapshot_comparison(db, assessment_id, from_snapshot_id, to_snapshot_id)
    return _execute_with_provider_or_fallback(
        db,
        intent="compare_snapshots",
        question=f"Compare snapshots {from_snapshot_id} and {to_snapshot_id}.",
        payload={"comparison": comp},
        assessment_id=assessment_id,
        snapshot_id=to_snapshot_id,
    ).model_dump()
