from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

NAVY = colors.HexColor("#111111")
SLATE = colors.HexColor("#262626")
MUTED = colors.HexColor("#525252")
BORDER = colors.HexColor("#D4D4D4")
LIGHT_BG = colors.HexColor("#F7F7F7")
BLUE = colors.HexColor("#262626")
RED = colors.HexColor("#DC2626")


def _fmt_utc_short(ts: object) -> str:
    if not ts:
        return "-"
    s = str(ts)
    if len(s) >= 19 and "T" in s:
        return f"{s[:10]} {s[11:19]}Z"
    return s


def _p(text: object, style: ParagraphStyle) -> Paragraph:
    raw = "-" if text is None or text == "" else str(text)
    return Paragraph(escape(raw), style)


def _table(headers: list[str], rows: list[list[object]], col_widths: list[float], body_style: ParagraphStyle, hdr_style: ParagraphStyle) -> Table:
    data = [[_p(h, hdr_style) for h in headers]]
    for row in rows:
        data.append([_p(cell, body_style) for cell in row])
    tbl = Table(data, colWidths=col_widths, repeatRows=1)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
                ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return tbl


def _build_findings_chart(vulns: list[dict], cfgs: list[dict]) -> Drawing:
    sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    v_counts = [sum(1 for v in vulns if v.get("severity") == s) for s in sev_order]
    c_counts = [sum(1 for c in cfgs if c.get("result") == "FAIL" and c.get("severity") == s) for s in sev_order]

    drawing = Drawing(450, 145)
    drawing.add(String(10, 130, "Finding Severity Overview (Vulnerabilities vs. Failed Configs)", fontName="Helvetica-Bold", fontSize=9, fillColor=NAVY))

    chart = VerticalBarChart()
    chart.x = 35
    chart.y = 20
    chart.height = 95
    chart.width = 390
    chart.data = [v_counts, c_counts]
    chart.categoryAxis.categoryNames = sev_order
    chart.categoryAxis.labels.fontSize = 8
    chart.valueAxis.valueMin = 0
    max_val = max([1, *v_counts, *c_counts])
    chart.valueAxis.valueMax = max_val + 1
    chart.valueAxis.valueStep = max(1, (max_val + 1) // 4)
    chart.bars[0].fillColor = RED
    chart.bars[1].fillColor = BLUE
    drawing.add(chart)
    return drawing


def build_assessment_pdf_bytes(report: dict) -> bytes:
    """Render an A4 professional assessment PDF from an immutable structured report payload."""
    buf = BytesIO()
    meta = report.get("metadata", {})
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=20 * mm,
        bottomMargin=18 * mm,
        title=meta.get("title", "RED TEAM RECON Assessment Report"),
        author=meta.get("generatedBy", "RED TEAM RECON"),
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("RTRTitle", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=20, textColor=NAVY, alignment=0, spaceAfter=6)
    subtitle_style = ParagraphStyle("RTRSub", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=10, textColor=RED, spaceAfter=12)
    h1 = ParagraphStyle("RTRH1", parent=styles["Heading1"], fontName="Helvetica-Bold", fontSize=13, textColor=NAVY, spaceBefore=10, spaceAfter=6)
    h2 = ParagraphStyle("RTRH2", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=10.5, textColor=SLATE, spaceBefore=8, spaceAfter=4)
    body = ParagraphStyle("RTRBody", parent=styles["Normal"], fontName="Helvetica", fontSize=9, leading=13, textColor=colors.HexColor("#171717"))
    small = ParagraphStyle("RTRSmall", parent=styles["Normal"], fontName="Helvetica", fontSize=7.5, leading=10.2, textColor=colors.HexColor("#171717"))
    mono_wrap = ParagraphStyle("RTRMonoWrap", parent=small, wordWrap="CJK")
    hdr_cell = ParagraphStyle("RTRHdrCell", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=8, leading=10, textColor=colors.white)

    def _draw_chrome(canvas, doc_obj):
        canvas.saveState()
        width, height = A4
        canvas.setStrokeColor(RED)
        canvas.setLineWidth(1.2)
        canvas.line(16 * mm, height - 13 * mm, width - 16 * mm, height - 13 * mm)
        canvas.setFont("Helvetica-Bold", 7.5)
        canvas.setFillColor(RED)
        canvas.drawString(16 * mm, height - 11 * mm, "RED TEAM")
        canvas.setFillColor(NAVY)
        canvas.drawString(30.5 * mm, height - 11 * mm, "RECON — INTERNAL ATTACK SURFACE INTELLIGENCE PLATFORM")
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawRightString(width - 16 * mm, height - 11 * mm, f"{meta.get('id', '')} | {meta.get('snapshotId', '')}")

        canvas.setStrokeColor(BORDER)
        canvas.setLineWidth(0.6)
        canvas.line(16 * mm, 13 * mm, width - 16 * mm, 13 * mm)
        canvas.drawString(16 * mm, 8.5 * mm, "CONFIDENTIAL ACADEMIC PROTOTYPE — SYNTHETIC RFC 5737 TELEMETRY ONLY")
        canvas.drawRightString(width - 16 * mm, 8.5 * mm, f"Page {doc_obj.page}")
        canvas.restoreState()

    sections_selected = set(report.get("sections", []) or [])
    show_all = len(sections_selected) == 0

    def _want(sec: str) -> bool:
        return show_all or sec in sections_selected

    story = []
    org = report.get("organization", {})
    asm = report.get("assessment", {})
    summary_metrics = report.get("summaryMetrics", {})
    assets = report.get("assets", [])
    exposures = report.get("exposures", [])
    vulns = report.get("vulnerabilities", [])
    cfgs = report.get("configurations", [])
    risks = report.get("risks", [])
    correlations = report.get("correlations", [])
    coverage = report.get("coverage", {})
    remediation = report.get("remediation", {}).get("groupedActions", [])
    history = report.get("history", [])
    evidence = report.get("evidence", [])
    ai_narrative = report.get("aiNarrative") or {}
    limitations = report.get("limitations", [])

    # Cover Page
    if _want("cover"):
        story.append(Spacer(1, 18 * mm))
        story.append(Paragraph("INTERNAL ATTACK SURFACE INTELLIGENCE &amp; RECONNAISSANCE PLATFORM", subtitle_style))
        story.append(Paragraph(escape(meta.get("title", "RED TEAM RECON Assessment Report")), title_style))
        story.append(Paragraph("Discover. Map. Analyze. Prioritize.", ParagraphStyle("Tag", parent=body, fontName="Helvetica-Oblique", fontSize=10, textColor=MUTED, spaceAfter=14)))

        dist = summary_metrics.get("assetRiskDistribution") or {
            "low": sum(1 for a in assets if a.get("investigationPriority") == "Low"),
            "medium": sum(1 for a in assets if a.get("investigationPriority") == "Medium"),
            "high": sum(1 for a in assets if a.get("investigationPriority") == "High"),
            "critical": sum(1 for a in assets if a.get("investigationPriority") == "Critical"),
            "insufficientEvidence": sum(
                1
                for a in assets
                if a.get("investigationPriority") not in ("Low", "Medium", "High", "Critical")
            ),
        }
        selected_asset_line = (
            f"{assets[0].get('hostname')} ({assets[0].get('displayId') or assets[0].get('id')}) — "
            f"{assets[0].get('investigationPriority')} ({assets[0].get('riskScore') if assets[0].get('riskScore') is not None else 'N/A'}/100)"
            if len(assets) == 1
            else f"{len(assets)} Scoped Asset(s) (C:{dist['critical']} H:{dist['high']} M:{dist['medium']} L:{dist['low']} IE:{dist['insufficientEvidence']})"
        )
        cover_rows = [
            ["Organization", f"{org.get('name', 'NEXORA TECHNOLOGIES')} ({org.get('domain', '')})"],
            ["Assessment", f"{asm.get('name', '')} ({asm.get('id', '')})"],
            ["Report Type", meta.get("reportType", "Comprehensive Assessment")],
            ["Report ID", meta.get("id", "")],
            ["Asset Scope", selected_asset_line],
            ["Snapshot Scope", f"{meta.get('snapshotId', 'current')} (DB Revision #{meta.get('dataRevision', 1)})"],
            ["Generated At (UTC)", _fmt_utc_short(meta.get("generatedAt", ""))],
            ["Generated By", meta.get("generatedBy", "")],
            ["Classification", "CONFIDENTIAL — AUTHORIZED INTERNAL ASSESSMENT DEMONSTRATION"],
            ["Synthetic Disclosure", "Telemetry originates strictly from synthetic endpoint simulations over RFC 5737 documentation IP space. Zero real host scanning or live exploitation performed."],
        ]
        story.append(_table(["Field", "Value"], cover_rows, [45 * mm, 133 * mm], body, hdr_cell))
        story.append(PageBreak())

    # 1. Executive Summary
    if _want("executive_summary"):
        story.append(Paragraph("1. Executive Summary", h1))
        dist = summary_metrics.get("assetRiskDistribution") or {
            "low": sum(1 for a in assets if a.get("investigationPriority") == "Low"),
            "medium": sum(1 for a in assets if a.get("investigationPriority") == "Medium"),
            "high": sum(1 for a in assets if a.get("investigationPriority") == "High"),
            "critical": sum(1 for a in assets if a.get("investigationPriority") == "Critical"),
            "insufficientEvidence": sum(
                1
                for a in assets
                if a.get("investigationPriority") not in ("Low", "Medium", "High", "Critical")
            ),
        }
        exec_text = (
            f"Assessment {asm.get('name', '')} ({asm.get('id', '')}) inventoried {summary_metrics.get('assets', len(assets))} "
            f"filtered endpoint(s) within snapshot '{meta.get('snapshotId', 'current')}'. Deterministic reconnaissance correlated "
            f"{summary_metrics.get('vulnerabilities', len(vulns))} potential CVE match(es), "
            f"{summary_metrics.get('configFailures', 0)} configuration baseline deviation(s), and "
            f"{summary_metrics.get('correlations', len(correlations))} cross-engine correlation indicator(s), with "
            f"{summary_metrics.get('criticalPriority', 0)} Critical finding risk item(s)."
        )
        story.append(_p(exec_text, body))
        story.append(Spacer(1, 2.5 * mm))
        if len(assets) == 1:
            sa = assets[0]
            story.append(
                _p(
                    f"Selected Asset Posture: {sa.get('hostname')} ({sa.get('primaryIp')}) — "
                    f"Calculated Priority: {sa.get('investigationPriority')} "
                    f"(Composite Heuristic Score: {sa.get('riskScore') if sa.get('riskScore') is not None else 'N/A'}/100, "
                    f"Posture: {sa.get('assessmentPosture', 'Assessed')}). "
                    f"{sa.get('aggregationRationale', '')}",
                    body,
                )
            )
            story.append(Spacer(1, 2 * mm))
        else:
            story.append(
                _table(
                    ["Total Assets", "Critical", "High", "Medium", "Low", "Insufficient Evidence"],
                    [[len(assets), dist["critical"], dist["high"], dist["medium"], dist["low"], dist["insufficientEvidence"]]],
                    [30 * mm, 26 * mm, 26 * mm, 26 * mm, 26 * mm, 44 * mm],
                    small,
                    hdr_cell,
                )
            )
            story.append(Spacer(1, 3 * mm))
        if ai_narrative and ai_narrative.get("answer"):
            story.append(Paragraph(f"Optional Narrative ({ai_narrative.get('response_source', 'Deterministic')})", h2))
            story.append(_p(ai_narrative.get("answer", ""), body))
            story.append(Spacer(1, 3 * mm))
        if vulns or cfgs:
            story.append(_build_findings_chart(vulns, cfgs))
            story.append(Spacer(1, 4 * mm))

    # 2. Scope & Methodology
    if _want("scope_methodology"):
        story.append(Paragraph("2. Scope &amp; Methodology", h1))
        scope = asm.get("scope", {})
        excl = (scope.get("excludedNotes", "") or "None documented").rstrip(".")
        story.append(_p(
            f"Authorized Boundary: {scope.get('authorizedBoundary', 'RFC 5737')} | "
            f"Scoped Segments: {', '.join(scope.get('segmentIds', []))} | "
            f"Excluded Scope: {excl}. "
            "Observations enter via authenticated JSON ingestion (rtr.observation.v2), undergo deterministic "
            "normalization, OS-aware configuration rule checking, catalog version matching, and 40/25/20/15 priority scoring.",
            body,
        ))

    # 3. Infrastructure Inventory & Per-Asset Technical Profiles
    if _want("inventory"):
        story.append(Paragraph(f"3. Infrastructure Inventory ({len(assets)} Assets)", h1))
        if assets:
            rows = [
                [
                    a.get("hostname"),
                    a.get("primaryIp"),
                    f"{a.get('operatingSystem', {}).get('name', '')} {a.get('operatingSystem', {}).get('version', '')}",
                    a.get("department"),
                    a.get("assessmentPosture", ""),
                    f"{a.get('investigationPriority')} ({a.get('riskScore') if a.get('riskScore') is not None else 'N/A'})",
                ]
                for a in assets
            ]
            story.append(_table(["Hostname", "Synthetic IP", "Operating System", "Department", "Posture", "Priority"], rows, [26 * mm, 24 * mm, 38 * mm, 32 * mm, 32 * mm, 26 * mm], small, hdr_cell))
            for a in assets[:20]:
                os_i = a.get("operatingSystem", {})
                hw_i = a.get("hardware", {})
                nics = a.get("interfaces", [])
                sws = a.get("software", [])
                prov = a.get("syntheticProfileProvenance") or {}
                story.append(Spacer(1, 2.5 * mm))
                story.append(
                    Paragraph(
                        escape(
                            f"Asset Profile: {a.get('hostname')} ({a.get('displayId') or a.get('id')}) — "
                            f"{a.get('investigationPriority')} ({a.get('riskScore') if a.get('riskScore') is not None else 'N/A'}/100)"
                        ),
                        h2,
                    )
                )
                sys_rows = [
                    ["Identity / Type", f"{a.get('deviceType')} | Dept: {a.get('department')} | Criticality: {a.get('businessCriticality')}"],
                    ["First / Last Seen", f"{_fmt_utc_short(a.get('firstSeenAt'))} | {_fmt_utc_short(a.get('lastObservedAt'))}"],
                    ["Operating System", f"{os_i.get('name')} {os_i.get('version')} ({os_i.get('architecture')}, Build {os_i.get('build')}, Uptime {os_i.get('uptimeHours') or 'N/A'}h)"],
                    ["Hardware", f"{hw_i.get('manufacturer')} {hw_i.get('model')} | {hw_i.get('cpu')} ({hw_i.get('cpuCores')}c, {hw_i.get('ramGb')} GB RAM, {hw_i.get('storageGb')} GB Disk)"],
                    ["Network / Segment", f"{a.get('segmentId')} ({a.get('segmentName')}) | Interfaces: " + ", ".join(f"{n.get('name')} {n.get('ipAddress')} ({n.get('subnetCidr')}, VLAN {n.get('vlanId')})" for n in nics)],
                    ["Collection / Source", f"{a.get('collectionStatus')} via {a.get('dataSource')}" + (f" | Requested Profile: {prov.get('requestedProfile')} ({prov.get('profileTemplateId')})" if prov else "")],
                ]
                story.append(_table(["Attribute", "Observed Value"], sys_rows, [38 * mm, 140 * mm], small, hdr_cell))
                if sws and (len(assets) == 1 or len(assets) <= 8):
                    story.append(Spacer(1, 1.5 * mm))
                    sw_rows = [
                        [
                            s.get("name"),
                            s.get("vendor"),
                            s.get("version"),
                            s.get("ecosystem"),
                            ", ".join(s.get("potentialFindingIds") or []) or "No catalog match",
                        ]
                        for s in sws[:20]
                    ]
                    story.append(_table(["Product", "Vendor", "Installed Ver", "Ecosystem", "Catalog Status"], sw_rows, [36 * mm, 36 * mm, 26 * mm, 28 * mm, 52 * mm], small, hdr_cell))
        else:
            story.append(_p("No assets matched the selected report filters.", body))

    # 4. Attack Surface Intelligence
    if _want("attack_surface"):
        story.append(Paragraph(f"4. Passive Attack Surface Intelligence ({len(exposures)} Listeners)", h1))
        if exposures:
            rows = [
                [e.get("serviceName"), f"{e.get('protocol') or 'LOCAL'}:{e.get('localPort') or 'N/A'}", e.get("bindAddress"), e.get("listenScope"), e.get("exposureClassification"), e.get("evidenceId")]
                for e in exposures[:35]
            ]
            story.append(_table(["Service", "Port", "Bind", "Scope", "Classification", "Evidence ID"], rows, [26 * mm, 19 * mm, 23 * mm, 23 * mm, 52 * mm, 35 * mm], small, hdr_cell))
        else:
            story.append(_p("No local listener exposures recorded for filtered assets.", body))

    # 5. Vulnerability Intelligence
    if _want("vulnerabilities"):
        story.append(Paragraph(f"5. Vulnerability Intelligence ({len(vulns)} Potential Matches)", h1))
        if vulns:
            rows = [
                [
                    v.get("referenceId"),
                    v.get("assetHostname"),
                    f"{v.get('affectedProduct')} {v.get('installedVersion')}",
                    f"{v.get('severity')} (CVSS {v.get('cvssScore') or 'N/A'})",
                    f"{v.get('applicabilityStatus')} — {str(v.get('matchingRationale', ''))[:95]}",
                    f"{v.get('evidenceId')}\n{v.get('referenceUrl', '')}",
                ]
                for v in vulns[:40]
            ]
            story.append(_table(["CVE / Ref", "Asset", "Software & Ver", "Severity / CVSS", "Applicability & Rationale", "Evidence & Reference"], rows, [23 * mm, 21 * mm, 28 * mm, 22 * mm, 48 * mm, 36 * mm], small, hdr_cell))
        else:
            story.append(_p("Zero potential CVE reference matches identified in filtered scope (passive version check only).", body))

    # 6. Configuration Assessment
    if _want("configurations"):
        story.append(Paragraph(f"6. Configuration Baseline Assessment ({len(cfgs)} Evaluations)", h1))
        deviations = [c for c in cfgs if c.get("result") in ("FAIL", "UNKNOWN")]
        story.append(_p(
            f"Summary — PASS: {sum(1 for c in cfgs if c.get('result') == 'PASS')}, "
            f"FAIL: {sum(1 for c in cfgs if c.get('result') == 'FAIL')}, "
            f"UNKNOWN: {sum(1 for c in cfgs if c.get('result') == 'UNKNOWN')}, "
            f"NOT_APPLICABLE: {sum(1 for c in cfgs if c.get('result') == 'NOT_APPLICABLE')}.",
            body,
        ))
        cfg_rows_source = cfgs if (len(assets) <= 5 and len(cfgs) <= 75) else deviations
        if cfg_rows_source:
            rows = [
                [c.get("ruleId"), c.get("assetHostname"), c.get("result"), c.get("observedValue") or "Unknown", c.get("expectedValue"), c.get("evidenceId")]
                for c in cfg_rows_source[:75]
            ]
            story.append(_table(["Rule ID", "Asset", "Result", "Observed", "Expected", "Evidence ID"], rows, [22 * mm, 26 * mm, 24 * mm, 36 * mm, 35 * mm, 35 * mm], small, hdr_cell))

    # 7. Risk Intelligence
    if _want("risk_intelligence"):
        story.append(Paragraph(f"7. Investigation Priority &amp; Detailed Risk Analysis ({len(risks)} Scored Items)", h1))
        story.append(_p(
            "Priority scores reflect an internal 40% Severity / 25% Business Criticality / 20% Observed Exposure / 15% Threat Context heuristic (not official CVSS). "
            "Missing factors remain null and are omitted via weight renormalization.",
            body,
        ))
        if risks:
            rows = [
                [
                    r.get("findingTitle"),
                    r.get("assetHostname"),
                    f"{r.get('priorityBand')} ({r.get('compositeScore') if r.get('compositeScore') is not None else 'N/A'})",
                    f"S:{r.get('severityScore') if r.get('severityScore') is not None else '-'} C:{r.get('businessCriticalityScore') if r.get('businessCriticalityScore') is not None else '-'} E:{r.get('observedExposureScore') if r.get('observedExposureScore') is not None else '-'} T:{r.get('threatContextScore') if r.get('threatContextScore') is not None else '-'}",
                    f"{r.get('scoreCoveragePercent')}% ({r.get('evidenceConfidence')})",
                    ", ".join(r.get("missingFactors") or ["None"]),
                ]
                for r in risks[:35]
            ]
            story.append(_table(["Finding", "Asset", "Score (Band)", "Factors (S/C/E/T)", "Cov (Conf)", "Missing Factors"], rows, [42 * mm, 24 * mm, 24 * mm, 34 * mm, 22 * mm, 32 * mm], small, hdr_cell))
        else:
            story.append(_p("Zero elevated finding risk records scored in report scope.", body))

    # 8. Advanced Intelligence (Correlations, Coverage, Historical Changes)
    if _want("advanced_intelligence"):
        story.append(Paragraph("8. Advanced Intelligence: Correlations, Coverage &amp; Changes", h1))
        rf_cov = coverage.get("riskFactorCoveragePercent")
        rf_str = f"{rf_cov}%" if rf_cov is not None else "N/A (0 finding risks)"
        story.append(_p(
            f"Assessment Coverage — Collection: {coverage.get('collectionCoveragePercent', 0)}% | "
            f"Configuration: {coverage.get('configurationCoveragePercent', 0)}% | "
            f"Version Parseability: {coverage.get('vulnerabilityVersionCoveragePercent', 0)}% | "
            f"Catalog Product Coverage: {coverage.get('catalogProductCoveragePercent', 0)}% | "
            f"Risk Factors: {rf_str}.",
            body,
        ))
        if correlations:
            rows = [
                [c.get("correlationRuleId"), c.get("title"), c.get("investigationPriority"), ", ".join(c.get("evidenceReferences", [])[:4])]
                for c in correlations[:25]
            ]
            story.append(_table(["Rule", "Correlation Indicator", "Priority", "Evidence IDs"], rows, [24 * mm, 82 * mm, 22 * mm, 50 * mm], small, hdr_cell))
        if history:
            story.append(Paragraph(f"Recent Historical Changes ({len(history)})", h2))
            hrows = [
                [h.get("assetHostname"), h.get("attribute"), h.get("changeState"), h.get("beforeValue") or "None", h.get("afterValue") or "None"]
                for h in history[:20]
            ]
            story.append(_table(["Asset", "Attribute", "State", "Before", "After"], hrows, [28 * mm, 40 * mm, 26 * mm, 42 * mm, 42 * mm], small, hdr_cell))

    # 9. Remediation Recommendations
    maintenance_guidance = report.get("remediation", {}).get("maintenanceGuidance", [])
    if _want("remediation"):
        story.append(Paragraph("9. Prioritized Defensive Remediation &amp; Maintenance Guidance", h1))
        if remediation:
            rrows = [
                [g.get("priority"), g.get("title"), ", ".join(g.get("affectedHostnames", [])[:4]), g.get("recommendedAction"), g.get("verificationGuidance")]
                for g in remediation[:20]
            ]
            story.append(_table(["Priority", "Action Group", "Affected Hosts", "Recommended Action", "Verification"], rrows, [18 * mm, 42 * mm, 30 * mm, 50 * mm, 38 * mm], small, hdr_cell))
        elif maintenance_guidance:
            story.append(_p("Zero active findings flagged in scope. Recommended baseline maintenance and monitoring:", body))
            for mg in maintenance_guidance:
                story.append(_p(f"• {mg}", body))
        else:
            story.append(_p("No remediation actions required for filtered findings.", body))

    # 10. Limitations
    if _want("limitations"):
        story.append(Paragraph("10. Methodology &amp; Evidence Limitations", h1))
        for lim in limitations:
            story.append(_p(f"• {lim}", body))

    # 11. Evidence Appendix
    if _want("evidence_appendix"):
        story.append(Paragraph(f"11. Evidence Appendix ({len(evidence)} Persisted Records)", h1))
        if evidence:
            data = [[_p(h, hdr_cell) for h in ["Evidence ID", "Category", "Ref / Rule", "Observed Value", "Collected (UTC)"]]]
            for e in evidence[:60]:
                data.append([
                    _p(e.get("id"), small),
                    _p(e.get("observationCategory"), small),
                    _p(e.get("referenceOrRuleId"), mono_wrap),
                    _p(str(e.get("observedValue", ""))[:160], mono_wrap),
                    _p(_fmt_utc_short(e.get("collectedAt")), small),
                ])
            ev_tbl = Table(data, colWidths=[33 * mm, 31 * mm, 27 * mm, 58 * mm, 29 * mm], repeatRows=1)
            ev_tbl.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
                        ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                        ("LEFTPADDING", (0, 0), (-1, -1), 5),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                        ("TOPPADDING", (0, 0), (-1, -1), 4),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ]
                )
            )
            story.append(ev_tbl)

    doc.build(story, onFirstPage=_draw_chrome, onLaterPages=_draw_chrome)
    return buf.getvalue()
