from pydantic import BaseModel, Field


class AiStructuredResponse(BaseModel):
    answer: str
    key_findings: list[str] = Field(default_factory=list)
    affected_asset_ids: list[str] = Field(default_factory=list)
    evidence_references: list[str] = Field(default_factory=list)
    evidence_items: list[dict] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    caveats: list[str] = Field(default_factory=list)
    confidence: str = "Moderate"  # High | Moderate | Limited
    mode: str = "deterministic_fallback"  # deterministic_fallback | external_llm_grounded | external_rejected_fallback
    context_metadata: dict = Field(default_factory=dict)
    response_source: str
    assessment_id: str
    snapshot_id: str | None = None


class AiAskInput(BaseModel):
    assessmentId: str | None = None
    snapshotId: str = "current"
    assetId: str | None = None
    question: str = Field(min_length=2, max_length=1200)


class AiSummarizeInput(BaseModel):
    assessmentId: str | None = None
    snapshotId: str = "current"


class AiExplainFindingInput(BaseModel):
    assessmentId: str | None = None
    findingId: str = Field(min_length=2, max_length=120)
    snapshotId: str = "current"


class AiExplainRiskInput(BaseModel):
    assessmentId: str | None = None
    riskId: str = Field(min_length=2, max_length=120)
    snapshotId: str = "current"


class AiCompareSnapshotsInput(BaseModel):
    assessmentId: str | None = None
    fromSnapshotId: str = Field(min_length=2, max_length=120)
    toSnapshotId: str = Field(min_length=2, max_length=120)
