import uuid
from sqlalchemy.orm import Session
from app.intelligence.schemas import NormalizedObservation
from app.models.db_models import (
    Asset,
    ConfigurationFinding,
    HistoricalEvent,
    VulnerabilityFinding,
)


def detect_observation_changes(
    db: Session,
    *,
    asset: Asset,
    is_new_asset: bool,
    prior_payload: dict | None,
    prior_vulns: list[dict],
    prior_configs: list[dict],
    new_norm: NormalizedObservation,
    new_vulns: list[VulnerabilityFinding],
    new_configs: list[ConfigurationFinding],
    observation_id: str,
) -> list[HistoricalEvent]:
    """Compare consecutive observations for the same stable asset_uid.
    Produces evidence-backed before/after HistoricalEvent deltas across asset,
    OS, interface, software, service, configuration, and finding dimensions.
    """
    events: list[HistoricalEvent] = []

    def _emit(
        category: str,
        state: str,
        attribute: str,
        before_val: str | None,
        after_val: str | None,
        note: str,
        evidence_id: str | None = None,
    ) -> None:
        ev = HistoricalEvent(
            id=f"CHG-{uuid.uuid4().hex[:12].upper()}",
            assessment_id=asset.assessment_id,
            asset_id=asset.id,
            observation_id=observation_id,
            evidence_id=evidence_id,
            asset_hostname=asset.hostname,
            department=asset.department,
            snapshot_id="current",
            change_category=category,
            change_state=state,
            attribute=attribute,
            before_value=before_val,
            after_value=after_val,
            observed_at=new_norm.collected_at,
            note=note,
        )
        db.add(ev)
        events.append(ev)

    if is_new_asset or prior_payload is None:
        _emit(
            "Asset",
            "NEWLY_OBSERVED",
            "Asset Registration",
            None,
            f"{asset.hostname} ({asset.primary_ip})",
            f"Registered via submission {new_norm.submission_id} ({new_norm.data_source}).",
        )
        return events

    # 1. Operating system version/build changes
    p_os = prior_payload.get("operating_system", {})
    before_os = f"{p_os.get('name', '')} {p_os.get('version', '')} ({p_os.get('build', '')})".strip()
    after_os = f"{new_norm.os_name} {new_norm.os_version} ({new_norm.os_build})".strip()
    if before_os != after_os:
        _emit(
            "Asset",
            "CHANGED",
            "Operating System",
            before_os,
            after_os,
            f"Operating system metadata changed in submission {new_norm.submission_id}.",
        )

    # 2. Network interface IP/VLAN changes
    p_nics = {n.get("name"): n for n in prior_payload.get("network_interfaces", [])}
    a_nics = {n.name: n for n in new_norm.interfaces}
    for nic_name in sorted(set(p_nics.keys()) | set(a_nics.keys())):
        if nic_name not in p_nics:
            an = a_nics[nic_name]
            _emit(
                "Asset",
                "NEWLY_OBSERVED",
                f"Interface: {nic_name}",
                None,
                f"{an.ip_address} (VLAN {an.vlan_id})",
                "New network interface observed.",
            )
        elif nic_name not in a_nics:
            pn = p_nics[nic_name]
            _emit(
                "Asset",
                "NOT_OBSERVED",
                f"Interface: {nic_name}",
                f"{pn.get('ip_address')} (VLAN {pn.get('vlan_id')})",
                None,
                "Network interface not present in latest observation.",
            )
        else:
            pn = p_nics[nic_name]
            an = a_nics[nic_name]
            b_str = f"{pn.get('ip_address')} / VLAN {pn.get('vlan_id')} ({pn.get('status')})"
            a_str = f"{an.ip_address} / VLAN {an.vlan_id} ({an.status})"
            if b_str != a_str:
                _emit(
                    "Asset",
                    "CHANGED",
                    f"Interface: {nic_name}",
                    b_str,
                    a_str,
                    "Network interface binding or link state changed.",
                )

    # 3. Software additions, removals, version updates
    p_sw = {s.get("name"): s.get("version") for s in prior_payload.get("installed_software", [])}
    a_sw = {s.name: s.version for s in new_norm.software}
    for pkg in sorted(set(p_sw.keys()) | set(a_sw.keys())):
        if pkg not in p_sw:
            _emit("Software", "NEWLY_OBSERVED", f"Package: {pkg}", None, a_sw[pkg], "Software newly observed.")
        elif pkg not in a_sw:
            _emit("Software", "NOT_OBSERVED", f"Package: {pkg}", p_sw[pkg], None, "Software absent in latest observation.")
        elif p_sw[pkg] != a_sw[pkg]:
            _emit("Software", "CHANGED", f"Package: {pkg}", p_sw[pkg], a_sw[pkg], f"Package updated {p_sw[pkg]} -> {a_sw[pkg]}.")

    # 4. Service additions & state/port changes
    p_svcs = {s.get("name"): s for s in prior_payload.get("system_services", [])}
    a_svcs = {s.name: s for s in new_norm.services}
    for s_name in sorted(set(p_svcs.keys()) | set(a_svcs.keys())):
        if s_name not in p_svcs:
            asv = a_svcs[s_name]
            _emit(
                "Service",
                "NEWLY_OBSERVED",
                f"Service: {s_name}",
                None,
                f"{asv.status} ({asv.listen_scope}:{asv.bound_port or 'N/A'})",
                "New system service observed.",
            )
        elif s_name not in a_svcs:
            psv = p_svcs[s_name]
            _emit(
                "Service",
                "NOT_OBSERVED",
                f"Service: {s_name}",
                f"{psv.get('status')} ({psv.get('listen_scope')}:{psv.get('bound_port') or 'N/A'})",
                None,
                "Service absent in latest observation.",
            )
        else:
            psv = p_svcs[s_name]
            asv = a_svcs[s_name]
            b_st = f"{psv.get('status')} ({psv.get('listen_scope')}:{psv.get('bound_port') or 'N/A'})"
            a_st = f"{asv.status} ({asv.listen_scope}:{asv.bound_port or 'N/A'})"
            if b_st != a_st:
                _emit(
                    "Service",
                    "CHANGED",
                    f"Service: {s_name}",
                    b_st,
                    a_st,
                    "Service state, port, or listen scope changed.",
                )

    # 5. Configuration rule outcome transitions
    p_cfg_map = {c["rule_id"]: c["result"] for c in prior_configs}
    a_cfg_map = {c.rule_id: c for c in new_configs}
    for rid in sorted(set(p_cfg_map.keys()) | set(a_cfg_map.keys())):
        b_res = p_cfg_map.get(rid)
        a_cf = a_cfg_map.get(rid)
        a_res = a_cf.result if a_cf else None
        if b_res != a_res:
            _emit(
                "Configuration",
                "CHANGED",
                f"Rule {rid}",
                b_res,
                a_res,
                f"Configuration rule {rid} changed from {b_res} to {a_res}.",
                evidence_id=a_cf.evidence_id if a_cf else None,
            )

    # 6. Newly identified & resolved vulnerability findings
    p_vkeys = {(v["reference_id"], v["affected_product"], v["installed_version"]) for v in prior_vulns}
    a_vmap = {(v.reference_id, v.affected_product, v.installed_version): v for v in new_vulns}
    for k, vf in a_vmap.items():
        if k not in p_vkeys:
            _emit(
                "Finding",
                "NEWLY_OBSERVED",
                f"{vf.reference_id} ({vf.affected_product})",
                None,
                f"{vf.installed_version} [{vf.applicability_status}]",
                "Newly correlated vulnerability finding.",
                evidence_id=vf.evidence_id,
            )
    for k in p_vkeys:
        if k not in a_vmap:
            _emit(
                "Finding",
                "CHANGED",
                f"{k[0]} ({k[1]})",
                f"{k[2]} [Matched]",
                "Resolved / No Longer Matched",
                "Previously correlated vulnerability reference no longer matches current software observation.",
            )

    return events
