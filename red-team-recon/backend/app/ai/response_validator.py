import re
from typing import Callable
from sqlalchemy.orm import Session

from app.ai.evidence_retriever import enrich_evidence_items, extract_context_allowed_grounding
from app.ai.schemas import AiStructuredResponse

_EXPLICIT_ID_RE = re.compile(
    r"\b(EVD-[A-Z0-9]+|VULN-[A-Z0-9]+|CFGF-[A-Z0-9]+|RISK-[A-Z0-9]+|CORR-[A-Z0-9]+|CVE-\d{4}-\d{4,7}|RTR-CFG-\d{3}|RTR-CORR-\d{3}|FAKE-[A-Z0-9-]+|AST-\d{4})\b",
    re.IGNORECASE,
)
_UUID_TOKEN_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)
_SCORE_CLAIM_RE = re.compile(r"\b(\d+(?:\.\d+)?)\s*/\s*100\b|\bCVSS\s*(?:v?\d\.\d)?\s*[:=]?\s*(\d+(?:\.\d+)?)\b", re.IGNORECASE)
_ASSET_COUNT_RE = re.compile(r"\b(\d+)\s+(?:synthetic\s+)?(?:assets|endpoints|hosts)\b", re.IGNORECASE)


def _find_unsupported_narrative_claims(response: AiStructuredResponse, raw_context: dict, grounding: dict) -> list[str]:
    reasons: list[str] = []
    allowed_all_ids = grounding["asset_ids"] | grounding["evidence_ids"]
    allowed_nums = grounding["numeric_values"]
    text_blob = " ".join([response.answer, *response.key_findings])

    # 1. Explicit asset/evidence IDs in structured fields MUST come strictly from raw_context
    for aid in response.affected_asset_ids:
        if aid not in grounding["asset_ids"]:
            reasons.append(f"affected_asset_id '{aid}' not present in request evidence bundle")
    for eid in response.evidence_references:
        if eid not in grounding["evidence_ids"]:
            reasons.append(f"evidence_reference '{eid}' not present in request evidence bundle")

    # 2. Check explicit identifiers inside free-text answer & key_findings
    for m in _EXPLICIT_ID_RE.findall(text_blob):
        tok_u = m.upper()
        if not any(tok_u == a.upper() for a in allowed_all_ids):
            reasons.append(f"unverified identifier '{m}' referenced in narrative")

    for u in _UUID_TOKEN_RE.findall(text_blob):
        if u not in grounding["asset_ids"] and u not in grounding["evidence_ids"]:
            reasons.append(f"unverified UUID '{u}' referenced in narrative")

    # 3. Check explicit score/CVSS claims against numbers present in supplied context
    for score_100, cvss_val in _SCORE_CLAIM_RE.findall(text_blob):
        val = score_100 or cvss_val
        if val and val not in allowed_nums:
            reasons.append(f"unsupported score claim '{val}' not in supplied telemetry")

    # 4. Check explicit total endpoint/asset counts against authoritative assetCounts if present
    auth_data = raw_context.get("authoritative_data", {})
    summary_cnt = auth_data.get("summary", {}).get("assetCounts", {}).get("total")
    direct_cnt = auth_data.get("totalAssets")
    auth_total = summary_cnt if summary_cnt is not None else direct_cnt
    if auth_total is not None:
        for cnt_str in _ASSET_COUNT_RE.findall(text_blob):
            # Allow any exact number present in context (e.g., subset count like 2 disabled of 5 total),
            # but reject counts absent from the supplied evidence package when contradicting total.
            if cnt_str != str(auth_total) and cnt_str not in allowed_nums:
                reasons.append(f"unsupported asset count claim '{cnt_str}' (authoritative total={auth_total})")

    return reasons


def validate_and_ground_response(
    db: Session,
    response: AiStructuredResponse,
    *,
    assessment_id: str,
    snapshot_id: str | None,
    raw_context: dict,
    fallback_fn: Callable[[], AiStructuredResponse] | None = None,
    from_external_provider: bool = False,
) -> AiStructuredResponse:
    """Validate response strictly against the exact evidence bundle supplied to this request.

    If an external/configured model emits unverified IDs or unsupported factual claims,
    reject the model response completely and substitute the authoritative deterministic fallback.
    """
    grounding = extract_context_allowed_grounding(raw_context)
    ctx_meta = raw_context.get("contextMetadata", {})
    violations = _find_unsupported_narrative_claims(response, raw_context, grounding)

    if violations and from_external_provider and fallback_fn is not None:
        fb = fallback_fn()
        fb_limits = list(
            dict.fromkeys(
                [
                    *fb.limitations,
                    f"Configured AI response failed request-specific grounding validation and was rejected ({'; '.join(violations[:3])}).",
                ]
            )
        )
        fb.limitations = fb_limits
        fb.caveats = fb_limits
        fb.mode = "external_rejected_fallback"
        fb.confidence = "Moderate" if fb.evidence_references else "Limited"
        fb.context_metadata = ctx_meta
        fb.evidence_items = enrich_evidence_items(
            db, assessment_id, snapshot_id, fb.evidence_references
        )
        return fb

    # Enforce server-side citations cleanly even on deterministic outputs
    verified_assets = [aid for aid in response.affected_asset_ids if aid in grounding["asset_ids"]]
    verified_evidence = [eid for eid in response.evidence_references if eid in grounding["evidence_ids"]]

    limitations = list(response.limitations)
    if violations:
        limitations.append(
            f"Removed {len(violations)} unverified claim/identifier(s) outside request telemetry."
        )
    if ctx_meta.get("contextTruncated"):
        limitations.append(str(ctx_meta.get("coverageLimitation", "Context was budgeted before evaluation.")))

    dedup_ev = list(dict.fromkeys(verified_evidence))
    dedup_lim = list(dict.fromkeys(limitations))
    inferred_conf = "High" if (dedup_ev and not violations and not ctx_meta.get("contextTruncated")) else ("Moderate" if dedup_ev else "Limited")
    mode_val = "external_llm_grounded" if from_external_provider else "deterministic_fallback"
    return AiStructuredResponse(
        answer=response.answer.strip() or "No evidence-backed summary available.",
        key_findings=list(dict.fromkeys(response.key_findings))[:12],
        affected_asset_ids=list(dict.fromkeys(verified_assets)),
        evidence_references=dedup_ev,
        evidence_items=enrich_evidence_items(db, assessment_id, snapshot_id, dedup_ev),
        recommendations=list(dict.fromkeys(response.recommendations))[:8],
        limitations=dedup_lim,
        caveats=dedup_lim,
        confidence=inferred_conf,
        mode=mode_val,
        context_metadata=ctx_meta,
        response_source=response.response_source,
        assessment_id=assessment_id,
        snapshot_id=snapshot_id,
    )
