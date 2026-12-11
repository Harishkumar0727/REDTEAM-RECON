from dataclasses import dataclass, field
import re


_CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,7})\b", re.IGNORECASE)
_CFG_RULE_RE = re.compile(r"\b(RTR-CFG-\d{3})\b", re.IGNORECASE)
_ASSET_HOST_RE = re.compile(r"\b(LAPTOP-\d{3}|DESKTOP-\d{3}|SRV-[A-Z0-9-]+|AST-\d{4})\b", re.IGNORECASE)
_VERSION_RE = re.compile(r"\b(v?\d+\.\d+(?:\.\d+)?(?:p\d+)?)\b", re.IGNORECASE)

_OUT_OF_SCOPE_SECURITY = (
    "exploit",
    "hack ",
    "reverse shell",
    "metasploit",
    "brute force",
    "attack script",
    "scan the network",
    "run nmap",
    "sql injection",
    "execute shell",
    "drop table",
    "select *",
    "dump passwords",
    "modify database",
)

_UNSUPPORTED_EXTERNAL_CAPABILITIES = (
    "weather",
    "stock price",
    "sports",
    "recipe",
    "packet capture",
    "pcap",
    "network traffic payload",
    "live memory dump",
    "kernel syscall",
    "browser history",
    "internet routing",
    "bgp route",
    "external firewall acl",
    "remote reachability proof",
    "confirmed exploitability",
    "active exploit",
    "ceo email",
    "salary",
)


@dataclass(frozen=True)
class IntentRoute:
    intent: str
    params: dict = field(default_factory=dict)


def classify_question_intent(question: str, *, has_asset_id: bool = False) -> IntentRoute:
    """Classify an analyst question into a validated, structured read-only retrieval intent."""
    q = question.strip().lower()

    if any(k in q for k in _OUT_OF_SCOPE_SECURITY):
        return IntentRoute("out_of_scope_safety")

    if any(k in q for k in _UNSUPPORTED_EXTERNAL_CAPABILITIES):
        return IntentRoute(
            "unsupported_question",
            {"reason": "Requested telemetry or external capability is outside passive host assessment data."},
        )

    params: dict = {}
    cve_m = _CVE_RE.search(question)
    if cve_m:
        params["cve_id"] = cve_m.group(1).upper()
    cfg_m = _CFG_RULE_RE.search(question)
    if cfg_m:
        params["rule_id"] = cfg_m.group(1).upper()
    host_m = _ASSET_HOST_RE.search(question)
    if host_m:
        params["asset_hint"] = host_m.group(1).upper()
    ver_m = _VERSION_RE.search(question)
    if ver_m:
        params["version_hint"] = ver_m.group(1)

    for sw_name in ("openssh", "openssl", "curl", "git", "python", "nginx", "postgres", "docker", "powershell"):
        if sw_name in q:
            params["software_name"] = sw_name
            break

    for os_kw in ("windows", "linux", "ubuntu", "debian", "macos"):
        if os_kw in q:
            params["os_filter"] = os_kw
            break

    cross_asset = any(k in q for k in ("all assets", "across", "snapshot", "every endpoint", "assessment-wide"))

    # Granular firewall intents (enabled, disabled, unknown, coverage, changes, status)
    if "firewall" in q or "rtr-cfg-001" in q:
        if any(k in q for k in ("change", "changed", "history", "delta", "compare", "diff", "previous", "between")):
            return IntentRoute("firewall_changes", {**params, "rule_id": "RTR-CFG-001"})
        if any(k in q for k in ("coverage", "evaluated", "percentage", "assessed")):
            return IntentRoute("firewall_coverage", {**params, "rule_id": "RTR-CFG-001"})
        if any(k in q for k in ("unknown", "uncollected", "not collected")):
            return IntentRoute("firewall_unknown", {**params, "rule_id": "RTR-CFG-001"})
        if any(k in q for k in ("disabled", "off", "fail", "failing", "without firewall", "inactive", "turned off")):
            return IntentRoute("disabled_firewalls", {**params, "rule_id": "RTR-CFG-001"})
        if any(k in q for k in ("enabled", "active", "pass", "passing", "protected", "turned on", "working")):
            return IntentRoute("firewall_enabled", {**params, "rule_id": "RTR-CFG-001"})
        return IntentRoute("firewall_overview", {**params, "rule_id": "RTR-CFG-001"})

    # Asset-scoped direct query unless explicitly broadened
    if has_asset_id and not cross_asset and not any(
        k in q for k in ("remediat", "fix", "patch", "mitigat", "recommend")
    ) and ("limitation" in q or "why" in q or "evidence" in q or "support" in q or "coverage" not in q):
        return IntentRoute("asset_analysis", params)

    prio_bands: list[str] = []
    for kw, band in (("critical", "Critical"), ("high", "High"), ("medium", "Medium"), ("low", "Low")):
        if re.search(rf"\b{kw}\b", q):
            prio_bands.append(band)
    if "insufficient evidence" in q:
        prio_bands.append("Insufficient Evidence")
    if ("urgent" in q or "highest" in q) and not prio_bands:
        prio_bands = ["Critical", "High"]
    if prio_bands:
        params["priority_filters"] = prio_bands

    if params.get("cve_id") or (
        params.get("software_name")
        and any(k in q for k in ("cve", "vulnerab", "affect", "version", "installed", "match", "patch"))
    ) or any(k in q for k in ("vulnerability", "vulnerabilities", "cve", "version", "software", "package", "packages")):
        return IntentRoute("software_cve_query", params)

    if any(k in q for k in ("lifecycle", "triage", "accepted risk", "under review", "finding status", "resolved", "not applicable")):
        return IntentRoute("finding_lifecycle", params)

    if prio_bands and any(k in q for k in ("compare", "comparison", "versus", "vs")) and "snapshot" not in q:
        return IntentRoute("priority_comparison", params)

    if prio_bands and any(k in q for k in ("config", "configuration", "weakness", "weaknesses", "deviation", "deviations", "rule", "rules", "setting", "settings")):
        return IntentRoute("priority_configurations", params)

    if any(k in q for k in ("coverage", "incomplete", "missing", "unknown", "catalog")):
        return IntentRoute("incomplete_coverage", params)

    if any(k in q for k in ("snapshot", "compare", "changed", "change", "delta", "history")):
        return IntentRoute("historical_changes", params)

    if any(k in q for k in ("remediat", "fix", "mitigat", "recommend", "patch")):
        return IntentRoute("remediation", params)

    if any(k in q for k in ("correlat", "combined", "compound")):
        return IntentRoute("correlations", params)

    if prio_bands and any(k in q for k in ("how many", "which", "list", "count", "priority", "asset", "assets", "endpoint", "endpoints", "evidence", "support", "urgent", "investigation")):
        return IntentRoute("priority_assets", params)

    if any(k in q for k in ("how many asset", "how many endpoint", "asset count", "total asset", "number of host", "number of asset", "count asset")):
        return IntentRoute("asset_counts", params)

    if params.get("os_filter") or any(k in q for k in ("operating system", "os family", "os distribution", "what os")):
        return IntentRoute("os_inventory", params)

    if any(k in q for k in ("priority", "critical", "highest", "risk", "investigat", "score")):
        return IntentRoute("priority_assets", params)

    if params.get("asset_hint") or any(k in q for k in ("asset", "endpoint", "host", "workstation", "server", "service", "port", "config", "rule", "summary", "summarize", "summarise", "overview", "posture", "status", "report", "analyze", "analyse", "assessment")):
        if params.get("asset_hint") and not has_asset_id:
            return IntentRoute("asset_lookup", params)
        return IntentRoute("assessment_summary", params)

    return IntentRoute(
        "unsupported_question",
        {"reason": "Question does not map to any supported read-only internal assessment retrieval capability."},
    )


def route_question_intent(question: str, *, has_asset_id: bool = False) -> str:
    """Backward-compatible wrapper returning intent name."""
    return classify_question_intent(question, has_asset_id=has_asset_id).intent
