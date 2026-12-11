# RED TEAM RECON — Evidence-Grounded AI Architecture (Phase C)

Implemented under `backend/app/ai/`:

## 1. 5-Stage Grounded Pipeline

```text
Analyst Question / Action
  │
  ▼
1. Intent Router (intent_router.py)
   Routes into bounded allowlisted intents (disabled_firewalls, incomplete_coverage,
   vulnerable_software, historical_changes, remediation, correlations, priority_assets,
   asset_analysis, assessment_summary, out_of_scope_safety).
  │
  ▼
2. Evidence Retriever (evidence_retriever.py)
   Queries ONLY the target assessment/snapshot in SQLite (assets, vulnerabilities,
   configs, exposures, correlations, coverage, risks, audit/history) with bounded limits.
  │
  ▼
3. Context Builder (context_builder.py)
   Formats factual compact JSON bundles + explicit citation IDs (AST-*, EVD-*, CVE-*, CORR-*).
  │
  ▼
4. Provider / Deterministic Fallback (provider.py, configured_provider.py, deterministic_fallback.py)
   • If RTR_AI_ENABLED=true and key configured -> OpenAI-compatible HTTP call with strict JSON schema.
   • If unconfigured, disabled, timeout, HTTP error, or malformed JSON -> automatic deterministic backend engine.
  │
  ▼
5. Response Validator (response_validator.py)
   Compares every affected_asset_id and evidence_reference against collect_valid_reference_ids().
   Strips hallucinated or cross-assessment IDs and discloses stripped citations in limitations.
```

## 2. Hard Security & Honesty Controls

- **Zero External Leakage by Default:** External calls are blocked unless `RTR_AI_ENABLED=true` AND an API key is supplied.
- **Safety Refusal:** Offensive/exploitation requests (`out_of_scope_safety`: exploit scripts, reverse shells, network scanning) are refused deterministically.
- **No Unbounded Raw DB Access:** Providers never receive database credentials or arbitrary SQL/ORM access.
