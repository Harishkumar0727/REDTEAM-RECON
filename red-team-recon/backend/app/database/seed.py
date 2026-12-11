import json
from sqlalchemy.orm import Session
from app.core.config import settings
from app.database.migrations import ensure_schema_migrations
from app.database.session import Base, engine
from app.models.db_models import (
    Assessment,
    AssessmentScope,
    ConfigurationRule,
    DataSource,
    NetworkSegment,
    Organization,
    SequenceCounter,
    SimulatorConfig,
    VulnerabilityReference,
)

DEFAULT_ASSESSMENT_ID = "ASM-INTERNAL-BASELINE"

SEGMENTS_SEED = [
    {
        "id": "SEG-ENG-DEV",
        "name": "Engineering & Build Segment",
        "cidr": "192.0.2.0/26",
        "vlan": 110,
        "purpose": "Developer workstations and engineering build systems (TEST-NET-1 documentation range)",
        "isolation_level": "Segmented",
    },
    {
        "id": "SEG-CORP-WS",
        "name": "Corporate Workstation Segment",
        "cidr": "198.51.100.0/26",
        "vlan": 120,
        "purpose": "General corporate administrative endpoints (TEST-NET-2 documentation range)",
        "isolation_level": "Standard",
    },
    {
        "id": "SEG-INFRA-CORE",
        "name": "Core Infrastructure & Identity",
        "cidr": "203.0.113.0/26",
        "vlan": 130,
        "purpose": "Directory, infrastructure administration, and shared services (TEST-NET-3 documentation range)",
        "isolation_level": "Restricted",
    },
    {
        "id": "SEG-SEC-OPS",
        "name": "Security Operations & Telemetry",
        "cidr": "192.0.2.64/26",
        "vlan": 140,
        "purpose": "Security analyst workstations and authorized telemetry collectors",
        "isolation_level": "Restricted",
    },
    {
        "id": "SEG-FIN-HR",
        "name": "Restricted Finance & HR",
        "cidr": "198.51.100.64/26",
        "vlan": 150,
        "purpose": "Finance ledger endpoints and HR personnel systems",
        "isolation_level": "Restricted",
    },
    {
        "id": "SEG-NET-MGMT",
        "name": "Network Management Plane",
        "cidr": "203.0.113.64/26",
        "vlan": 190,
        "purpose": "Out-of-band management plane",
        "isolation_level": "Restricted",
    },
]


def initialize_database(db: Session, target_engine=None) -> None:
    """Create tables and seed workspace metadata + reference catalogs ONLY.
    Never creates synthetic endpoint observations or assets.
    """
    Base.metadata.create_all(bind=target_engine or engine)
    ensure_schema_migrations(target_engine or engine)

    # Sequence counters for deterministic backend-managed display IDs
    for counter_name in (
        "asset_seq",
        "agent_seq",
        "endpoint_agent_seq",
        "report_seq",
        "audit_seq",
        "snapshot_seq",
        "sim_host_seq",
    ):
        if db.get(SequenceCounter, counter_name) is None:
            db.add(SequenceCounter(name=counter_name, next_value=1))

    # Organization
    if db.get(Organization, "ORG-NEXORA") is None:
        db.add(
            Organization(
                id="ORG-NEXORA",
                name="NEXORA TECHNOLOGIES",
                industry="Enterprise Cloud & Software Engineering",
                domain="nexora.internal (synthetic)",
                is_synthetic=True,
            )
        )
    db.flush()

    # Logical Segments
    for seg in SEGMENTS_SEED:
        if db.get(NetworkSegment, seg["id"]) is None:
            db.add(NetworkSegment(**seg))
    db.flush()

    # Default Assessment & Scope (starts with 0 assets)
    if db.get(Assessment, DEFAULT_ASSESSMENT_ID) is None:
        db.add(
            Assessment(
                id=DEFAULT_ASSESSMENT_ID,
                organization_id="ORG-NEXORA",
                name="Internal Attack Surface Baseline",
                objective=(
                    "Incrementally collect endpoint inventory, evaluate security configurations, "
                    "correlate verified vulnerability references, and prioritize internal exposure."
                ),
                status="Active",
                start_date="2026-12-06",
                end_date="2026-12-31",
                responsible_analyst="M. Vance (Principal Red Team Lead)",
                is_synthetic=True,
                revision=1,
            )
        )
        db.flush()
        db.add(
            AssessmentScope(
                assessment_id=DEFAULT_ASSESSMENT_ID,
                departments_json=[
                    "Software Development",
                    "IT Infrastructure",
                    "Security Operations",
                    "Human Resources",
                    "Finance",
                    "Administration",
                ],
                segment_ids_json=[s["id"] for s in SEGMENTS_SEED],
                excluded_notes="Production payment enclaves excluded from local prototype boundary.",
                authorized_boundary="192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (RFC 5737 documentation ranges)",
            )
        )
        db.flush()

    if db.get(SimulatorConfig, "default") is None:
        db.add(
            SimulatorConfig(
                id="default",
                target_assessment_id=DEFAULT_ASSESSMENT_ID,
                updated_by="Initial Database Seed",
            )
        )

    from app.models.db_models import AgentPolicy
    from app.intelligence.coverage_engine import EXPECTED_TELEMETRY_CATEGORIES

    if db.get(AgentPolicy, "POL-DEFAULT") is None:
        db.add(
            AgentPolicy(
                id="POL-DEFAULT",
                assessment_id=DEFAULT_ASSESSMENT_ID,
                name="Default Endpoint Collection Policy",
                version=1,
                collection_interval_seconds=300,
                category_allowlist_json=list(EXPECTED_TELEMETRY_CATEGORIES),
                heartbeat_online_seconds=300,
                heartbeat_stale_seconds=900,
                heartbeat_offline_seconds=3600,
                updated_by="Initial Database Seed",
            )
        )

    # Data Source registry metadata
    if db.get(DataSource, "DS-SIM-AGENT") is None:
        db.add(
            DataSource(
                id="DS-SIM-AGENT",
                name="Synthetic Agent Communication Simulator",
                source_type="SYNTHETIC_SIMULATOR",
                schema_version="rtr.observation.v2",
                description="Single-command CLI simulator submitting versioned synthetic endpoint JSON observations via POST /api/v1/ingest.",
            )
        )
    if db.get(DataSource, "DS-RTR-AGENT") is None:
        db.add(
            DataSource(
                id="DS-RTR-AGENT",
                name="RED TEAM RECON Endpoint Agent",
                source_type="ENDPOINT_AGENT",
                schema_version="rtr.observation.v2",
                description="Read-only Windows and Linux endpoint inventory collector submitting outbound telemetry via POST /api/v1/ingest.",
            )
        )

    # Configuration rules catalog
    rules_path = settings.reference_dir / "configuration_rules.json"
    if rules_path.exists():
        rules_data = json.loads(rules_path.read_text(encoding="utf-8"))
        for r in rules_data:
            if db.get(ConfigurationRule, r["rule_id"]) is None:
                db.add(ConfigurationRule(**r))

    # Verified vulnerability reference catalog
    vuln_path = settings.reference_dir / "vulnerability_catalog.json"
    if vuln_path.exists():
        vuln_data = json.loads(vuln_path.read_text(encoding="utf-8"))
        for v in vuln_data:
            if db.get(VulnerabilityReference, v["reference_id"]) is None:
                db.add(
                    VulnerabilityReference(
                        reference_id=v["reference_id"],
                        is_verified_cve=v["is_verified_cve"],
                        vendor=v["vendor"],
                        product=v["product"],
                        product_aliases_json=v["product_aliases"],
                        ecosystem=v["ecosystem"],
                        affected_min=v["affected_min"],
                        affected_max=v["affected_max"],
                        patched_version=v["patched_version"],
                        fixed_versions_json=v.get("fixed_versions", [v["patched_version"]]),
                        severity=v["severity"],
                        cvss_version=v.get("cvss_version"),
                        cvss_score=v.get("cvss_score"),
                        cvss_vector=v.get("cvss_vector"),
                        title=v["title"],
                        description=v["description"],
                        patch_context=v.get("patch_context", ""),
                        backport_notes=v.get("backport_notes", ""),
                        applicability_limitation=v["applicability_limitation"],
                        reference_source=v["reference_source"],
                        reference_url=v["reference_url"],
                        defensive_recommendation=v["defensive_recommendation"],
                    )
                )

    # Declarative Policy Packs (Phase 4)
    db.flush()
    from app.intelligence.policy_schema import load_policy_packs_from_dir
    from app.models.db_models import PolicyPack

    for pack in load_policy_packs_from_dir(settings.policies_dir):
        if db.get(PolicyPack, pack.pack_id) is None:
            db.add(
                PolicyPack(
                    id=pack.pack_id,
                    name=pack.name,
                    profile=pack.profile,
                    version=pack.version,
                    description=pack.description,
                    rules_json=[r.model_dump(mode="json") for r in pack.rules],
                    is_active=True,
                )
            )
        for rule in pack.rules:
            if db.get(ConfigurationRule, rule.id) is None:
                ref_str = (
                    f"{rule.references[0].framework} {rule.references[0].control} (Advisory Only)"
                    if rule.references
                    else "Project Security Baseline"
                )
                db.add(
                    ConfigurationRule(
                        rule_id=rule.id,
                        rule_title=rule.title,
                        rule_description=rule.expected_evidence,
                        category=rule.family,
                        applicable_systems=", ".join(rule.applicability.os_families),
                        setting_key=rule.check_logic.setting_key,
                        expected_value=rule.check_logic.expected_value,
                        severity=rule.severity,
                        rationale=rule.rationale,
                        recommendation=rule.remediation,
                        reference_doc=ref_str,
                        rule_version=rule.version,
                    )
                )
                db.flush()

    # Default Risk Policy (Phase 5)
    from app.models.db_models import RiskPolicy

    if db.get(RiskPolicy, "RP-DEFAULT") is None:
        db.add(
            RiskPolicy(
                id="RP-DEFAULT",
                assessment_id=DEFAULT_ASSESSMENT_ID,
                policy_version="rtr.risk.v2.0",
                weights_json={
                    "severity": 0.40,
                    "businessCriticality": 0.25,
                    "observedExposure": 0.20,
                    "threatContext": 0.15,
                },
                risk_appetite_threshold=70,
                updated_by="Initial Database Seed",
            )
        )

    # Default RBAC Roles, Teams & Development Identities (Phase 11)
    from app.models.db_models import OrganizationMembership, Role, Team, User
    from app.services.auth_service import hash_password

    role_defs = {
        "PlatformAdmin": ("Full cross-tenant platform administration", ["*"]),
        "OrgAdmin": ("Organization administrator across assessments and fleet", ["org:read", "org:write", "assessment:read", "assessment:write", "policy:write", "risk:write", "remediation:write", "report:write", "ai:ask", "integrity:verify", "audit:read"]),
        "SecurityAnalyst": ("Analyst triaging vulnerabilities, configurations, risks, and remediations", ["assessment:read", "assessment:write", "policy:write", "risk:write", "remediation:write", "report:write", "ai:ask", "audit:read"]),
        "AssetOwner": ("Endpoint/service owner managing assigned remediation tasks", ["assessment:read", "remediation:write", "exception:request"]),
        "Auditor": ("Read-only compliance & integrity verifier", ["assessment:read", "report:read", "audit:read", "integrity:verify"]),
    }
    for role_id, (desc, perms) in role_defs.items():
        if db.get(Role, role_id) is None:
            db.add(Role(id=role_id, description=desc, permissions_json=perms))
    db.flush()

    if db.get(Team, "TEAM-SECOPS") is None:
        db.add(Team(id="TEAM-SECOPS", organization_id="ORG-NEXORA", name="Security Operations"))
    if db.get(Team, "TEAM-INFRA") is None:
        db.add(Team(id="TEAM-INFRA", organization_id="ORG-NEXORA", name="IT Infrastructure"))
    db.flush()

    demo_users = [
        ("USR-ADMIN", "admin@nexora.local", "M. Vance (Platform Admin)", "PlatformAdmin", "TEAM-SECOPS"),
        ("USR-ANALYST", "analyst@nexora.local", "R. Chen (Lead Security Analyst)", "SecurityAnalyst", "TEAM-SECOPS"),
        ("USR-AUDITOR", "auditor@nexora.local", "E. Sato (Internal Auditor)", "Auditor", "TEAM-SECOPS"),
        ("USR-OWNER", "owner@nexora.local", "D. Patel (Infrastructure Owner)", "AssetOwner", "TEAM-INFRA"),
    ]
    for uid, email, disp, r_id, t_id in demo_users:
        if db.get(User, uid) is None:
            db.add(
                User(
                    id=uid,
                    email=email,
                    display_name=disp,
                    password_hash=hash_password("nexora-dev-2026"),
                    is_active=True,
                    mfa_enabled=True,
                    auth_provider="local",
                )
            )
            db.flush()
            db.add(
                OrganizationMembership(
                    id=f"MEM-{uid[4:]}",
                    user_id=uid,
                    organization_id="ORG-NEXORA",
                    role_id=r_id,
                    team_id=t_id,
                    allowed_assessment_ids_json=[],
                )
            )

    # Default Advisory Sources (Phase 3)
    from app.models.db_models import AdvisorySource

    for src_id, name, url, stale_hrs in (
        ("NVD", "NIST National Vulnerability Database API v2.0", "https://services.nvd.nist.gov/rest/json/cves/2.0", 24),
        ("OSV", "OSV.dev Open Source Vulnerabilities API", "https://api.osv.dev/v1/query", 24),
        ("CISA_KEV", "CISA Known Exploited Vulnerabilities Catalog", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", 24),
        ("FIRST_EPSS", "FIRST Exploit Prediction Scoring System (EPSS)", "https://api.first.org/data/v1/epss", 48),
        ("VENDOR_ADVISORY", "Linux Distro & Vendor Security Trackers (Debian/Ubuntu/RHEL/MSRC)", "https://security-tracker.debian.org/tracker/data/json", 24),
    ):
        if db.get(AdvisorySource, src_id) is None:
            db.add(
                AdvisorySource(
                    id=src_id,
                    name=name,
                    base_url=url,
                    health_status="NeverSynced",
                    stale_after_hours=stale_hrs,
                    record_count=0,
                    parser_version="1.0.0",
                )
            )

    db.commit()
