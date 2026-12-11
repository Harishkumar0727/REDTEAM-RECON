"""Declarative configuration policy pack schema and loader."""

import json
from pathlib import Path
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field


class BenchmarkReferenceSchema(BaseModel):
    model_config = ConfigDict(extra="forbid")

    framework: str = Field(min_length=2, max_length=120)
    control: str = Field(min_length=1, max_length=64)
    note: str = Field(default="Advisory mapping only — not formal certification", max_length=240)


class RuleApplicabilitySchema(BaseModel):
    model_config = ConfigDict(extra="forbid")

    os_families: list[Literal["Windows", "Linux", "macOS", "NetworkOS"]] = Field(min_length=1)
    device_types: list[Literal["Workstation", "Server", "NetworkDevice"]] = Field(min_length=1)
    min_os_version: str | None = None
    max_os_version: str | None = None


class RuleCheckLogicSchema(BaseModel):
    model_config = ConfigDict(extra="forbid")

    setting_key: str = Field(min_length=2, max_length=120)
    operator: Literal["equals", "in", "not_equals"] = "equals"
    expected_value: str = Field(min_length=1, max_length=160)


class PolicyRuleSchema(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^RTR-CFG-\d{3,}$")
    version: str = Field(min_length=1, max_length=32)
    family: Literal["Network", "Authentication", "Encryption", "Logging", "EndpointHardening"]
    title: str = Field(min_length=3, max_length=200)
    rationale: str = Field(min_length=5)
    applicability: RuleApplicabilitySchema
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    check_logic: RuleCheckLogicSchema
    expected_evidence: str = Field(min_length=3)
    remediation: str = Field(min_length=3)
    references: list[BenchmarkReferenceSchema] = Field(default_factory=list)
    profiles: list[Literal["baseline", "hardened", "server", "workstation", "custom"]] = Field(min_length=1)


class PolicyPackSchema(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pack_id: str = Field(min_length=2, max_length=64)
    name: str = Field(min_length=3, max_length=200)
    profile: Literal["baseline", "hardened", "server", "workstation", "custom"]
    version: str = Field(min_length=1, max_length=32)
    description: str = Field(min_length=3)
    rules: list[PolicyRuleSchema] = Field(min_length=1)


def load_policy_packs_from_dir(policies_dir: Path) -> list[PolicyPackSchema]:
    packs: list[PolicyPackSchema] = []
    if not policies_dir.exists():
        return packs
    for fp in sorted(policies_dir.glob("*.json")):
        raw = json.loads(fp.read_text(encoding="utf-8"))
        packs.append(PolicyPackSchema.model_validate(raw))
    return packs
