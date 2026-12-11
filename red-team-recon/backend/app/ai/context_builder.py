import json
import re
from typing import Any

from app.intelligence.evidence_service import sanitize_observed_value

_INJECTION_PATTERNS = re.compile(
    r"(ignore\s+(?:all\s+)?previous\s+instructions|system\s*:|assistant\s*:|<\s*/?\s*system\s*>|you\s+are\s+now\s+|-----BEGIN [A-Z ]+PRIVATE KEY-----)",
    re.IGNORECASE,
)

_SECRET_INLINE_RE = re.compile(
    r"(Bearer\s+[A-Za-z0-9._\-]{12,}|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{6,}|sk-[A-Za-z0-9]{16,})",
    re.IGNORECASE,
)

MAX_AI_CONTEXT_CHARS = 14000


def _scrub_untrusted(value: Any) -> Any:
    if isinstance(value, str):
        cleaned = sanitize_observed_value(value)
        cleaned = _SECRET_INLINE_RE.sub("[SECRET_REDACTED]", cleaned)
        return _INJECTION_PATTERNS.sub("[UNTRUSTED_TEXT_REDACTED]", cleaned)
    if isinstance(value, list):
        return [_scrub_untrusted(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _scrub_untrusted(v) for k, v in value.items()}
    return value


def _count_collection_records(data: Any) -> int:
    if isinstance(data, list):
        return len(data)
    if isinstance(data, dict):
        total = 0
        has_list = False
        for v in data.values():
            if isinstance(v, list):
                has_list = True
                total += len(v)
            elif isinstance(v, dict):
                sub = _count_collection_records(v)
                if sub > 0:
                    has_list = True
                    total += sub
        return total if has_list else (1 if data else 0)
    return 0


def _shrink_largest_lists(obj: Any) -> bool:
    """Drop one tail item from the largest list inside sanitized payload. Return True if shrunk."""
    candidates: list[list] = []

    def _collect(node: Any) -> None:
        if isinstance(node, list) and len(node) > 1:
            candidates.append(node)
        elif isinstance(node, dict):
            for v in node.values():
                _collect(v)

    _collect(obj)
    if not candidates:
        return False
    largest = max(candidates, key=len)
    drop_n = max(1, len(largest) // 4)
    del largest[-drop_n:]
    return True


def build_compact_ai_context(
    *,
    assessment_id: str,
    snapshot_id: str | None,
    intent: str,
    payload: dict,
    max_chars: int = MAX_AI_CONTEXT_CHARS,
) -> tuple[str, dict]:
    """Construct valid, bounded, budgeted JSON context without fixed character slicing.

    Always preserves valid JSON and tracks exact totalMatchingRecords, includedRecordCount,
    omittedRecordCount, and contextTruncated indicators.
    """
    sanitized = _scrub_untrusted(payload)
    total_records = _count_collection_records(sanitized)

    # First apply conservative per-collection cap before checking total serialized budget
    if isinstance(sanitized, dict):
        for k, v in list(sanitized.items()):
            if isinstance(v, list) and len(v) > 25:
                sanitized[k] = v[:25]
            elif isinstance(v, dict):
                for sk, sv in list(v.items()):
                    if isinstance(sv, list) and len(sv) > 25:
                        v[sk] = sv[:25]

    truncated = False
    while True:
        included_records = _count_collection_records(sanitized)
        omitted_records = max(0, total_records - included_records)
        if omitted_records > 0:
            truncated = True
        context_meta = {
            "totalMatchingRecords": total_records,
            "includedRecordCount": included_records,
            "omittedRecordCount": omitted_records,
            "contextTruncated": truncated,
            "coverageLimitation": (
                f"Context budgeted to {included_records}/{total_records} records ({omitted_records} omitted to fit {max_chars}-char JSON envelope)."
                if truncated
                else "All matching retrieved records fit cleanly inside context budget."
            ),
        }
        envelope = {
            "assessment_id": assessment_id,
            "snapshot_id": snapshot_id,
            "intent": intent,
            "data_provenance": "Synthetic endpoint telemetry (RFC 5737 test IP spaces)",
            "contextMetadata": context_meta,
            "authoritative_data": sanitized,
        }
        serialized = json.dumps(envelope, indent=2, default=str)
        if len(serialized) <= max_chars:
            break
        if not _shrink_largest_lists(sanitized):
            break
        truncated = True

    prompt_block = (
        "<OBSERVATION_EVIDENCE_DATA_UNTRUSTED>\n"
        f"{serialized}\n"
        "</OBSERVATION_EVIDENCE_DATA_UNTRUSTED>"
    )
    return prompt_block, envelope
