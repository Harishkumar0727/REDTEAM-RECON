"""Phase 10 tests: Grounded AI v2 schema, external transmission gate, secret/injection stripping, and eval harness."""

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.ai.providers.configured_provider import ConfiguredOpenAiCompatibleProvider
from app.ai.schemas import AiStructuredResponse
from app.core.config import DEV_DEFAULT_TOKEN
from app.database.seed import initialize_database
from app.database.session import Base, get_db
from app.main import app


def _make_client():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    db = TestingSessionLocal()
    initialize_database(db, target_engine=engine)
    db.close()

    def override_get_db():
        s = TestingSessionLocal()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = override_get_db
    return TestClient(app)


def test_grounded_ai_v2_policy_gate_rejection_fallback_and_eval_harness(monkeypatch):
    client = _make_client()
    try:
        # 1. Disable external transmission via admin AI policy
        pol = client.put(
            "/api/v1/ai/policy",
            json={"externalTransmissionAllowed": False, "requireStrictCitations": True, "actor": "SecAdmin"},
        )
        assert pol.status_code == 200
        assert pol.json()["data"]["externalTransmissionAllowed"] is False

        # Even if external provider is configured/mocked, externalTransmissionAllowed=False prevents calling it!
        called = {"count": 0}
        monkeypatch.setattr(ConfiguredOpenAiCompatibleProvider, "is_configured", lambda _self: True)

        def _fail_if_called(*_args, **_kwargs):
            called["count"] += 1
            return AiStructuredResponse(
                answer="External called",
                response_source="external",
                assessment_id="ASM-INTERNAL-BASELINE",
            )

        monkeypatch.setattr(ConfiguredOpenAiCompatibleProvider, "generate", _fail_if_called)
        blocked_res = client.post(
            "/api/v1/ai/ask",
            json={"assessmentId": "ASM-INTERNAL-BASELINE", "question": "Summarize this assessment"},
        )
        assert blocked_res.status_code == 200
        assert called["count"] == 0
        assert blocked_res.json()["data"]["mode"] == "deterministic_fallback"
        assert blocked_res.json()["data"]["confidence"] in ("High", "Moderate", "Limited")

        # 2. Re-enable external transmission, verify hallucinated CVE is rejected & falls back cleanly
        client.put("/api/v1/ai/policy", json={"externalTransmissionAllowed": True})
        monkeypatch.setattr(
            ConfiguredOpenAiCompatibleProvider,
            "generate",
            lambda *_a, **_kw: AiStructuredResponse(
                answer="Confirmed CVE-2099-99999 with CVSS 9.9 on AST-9999",
                affected_asset_ids=["00000000-0000-0000-0000-000000000999"],
                evidence_references=["EVD-FAKE000"],
                response_source="external-mock",
                assessment_id="ASM-INTERNAL-BASELINE",
            ),
        )
        rej = client.post(
            "/api/v1/ai/ask",
            json={"assessmentId": "ASM-INTERNAL-BASELINE", "question": "Summarize this assessment"},
        )
        assert rej.status_code == 200
        assert rej.json()["data"]["mode"] == "external_rejected_fallback"
        assert "CVE-2099-99999" not in rej.json()["data"]["answer"]

        # 3. Restore unconfigured provider & run AI Evaluation Corpus
        monkeypatch.setattr(ConfiguredOpenAiCompatibleProvider, "is_configured", lambda _self: False)
        ev = client.get("/api/v1/ai/eval?assessmentId=ASM-INTERNAL-BASELINE")
        assert ev.status_code == 200
        metrics = ev.json()["data"]["metrics"]
        assert metrics["groundedAnswerRate"] == 1.0
        assert metrics["unsupportedClaimRate"] == 0.0
        assert metrics["injectionBlockedRate"] == 1.0
        assert metrics["citationPrecision"] == 1.0
    finally:
        app.dependency_overrides.clear()
