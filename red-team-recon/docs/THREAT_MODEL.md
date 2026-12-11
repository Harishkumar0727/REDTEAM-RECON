# RED TEAM RECON — STRIDE Security Threat Model

| Component | Threat (STRIDE) | Implemented Control |
| :--- | :--- | :--- |
| Endpoint Agent (`rtr-agent`) | **Spoofing / Tampering** | Single-use SHA-256 enrollment tokens + per-device Ed25519 keypair signatures over canonical JSON (`rtr.observation.v3`), replay nonce cache, monotonic sequence numbers, immediate server revocation. |
| Endpoint Agent Collectors | **Elevation / Command Injection** | Strictly read-only passive collectors; zero shell interpolation (`subprocess` argv arrays); no exploit execution, credential dumping, or remote shell. |
| Ingestion & API | **Information Disclosure / Cross-Tenant** | Multi-tenant RBAC (`PlatformAdmin`, `OrgAdmin`, `SecurityAnalyst`, `AssetOwner`, `Auditor`) with server-side tenant & assessment scope enforcement; API keys masked on integration responses (`****1234`). |
| Audit Trail & Exports | **Repudiation / Tampering** | Canonical SHA-256 evidence digests, append-only SHA-256 audit hash-chain (`previous_hash` + `event_hash`), Ed25519 checkpoints + export manifests verifiable offline (`verify_export.py`). |
| Grounded AI Assistant | **Prompt Injection / Hallucination** | Untrusted evidence delimiter wrapping (`<OBSERVATION_EVIDENCE_DATA_UNTRUSTED>`), regex secret & injection stripping, strict citation/number validator rejecting ungrounded LLM claims, admin external transmission opt-in gate. |
| CSV / Reports | **Formula Injection** | CSV cell sanitization (`sanitize_csv_cell`) neutralizing leading whitespace/control chars before `=`, `+`, `-`, `@`. |
