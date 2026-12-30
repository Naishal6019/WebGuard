import io
from xml.sax.saxutils import escape
from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    KeepTogether,
    HRFlowable
)

SEVERITY_COLORS = {
    "Critical": colors.HexColor("#dc2626"),
    "High": colors.HexColor("#ea580c"),
    "Medium": colors.HexColor("#d97706"),
    "Low": colors.HexColor("#2563eb"),
    "Info": colors.HexColor("#4b5563")
}

def generate_pdf_report(scan_data, output_stream=None):
    """
    Generates a professional cybersecurity audit PDF report using ReportLab.
    Returns: BytesIO stream containing the PDF bytes.
    """
    if output_stream is None:
        output_stream = io.BytesIO()

    doc = SimpleDocTemplate(
        output_stream,
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=36,
        bottomMargin=36
    )

    styles = getSampleStyleSheet()

    # Custom styles
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=22,
        leading=26,
        textColor=colors.HexColor("#0f172a")
    )

    subtitle_style = ParagraphStyle(
        "ReportSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#64748b")
    )

    h2_style = ParagraphStyle(
        "ReportH2",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=13,
        leading=17,
        textColor=colors.HexColor("#1e293b"),
        spaceBefore=14,
        spaceAfter=6
    )

    body_style = ParagraphStyle(
        "ReportBody",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#334155")
    )

    bold_label = ParagraphStyle(
        "BoldLabel",
        parent=body_style,
        fontName="Helvetica-Bold"
    )

    code_style = ParagraphStyle(
        "CodeStyle",
        parent=body_style,
        fontName="Courier",
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#0f172a")
    )

    elements = []

    # 1. Header Banner
    elements.append(Paragraph("WEBLGUARD CYBERSECURITY AUDIT REPORT", title_style))
    elements.append(Paragraph(
        f"Automated Non-Destructive Vulnerability Assessment | Generated: {scan_data.get('scanned_at', datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC'))}",
        subtitle_style
    ))
    elements.append(Spacer(1, 10))
    elements.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor("#0284c7"), spaceAfter=12))

    # 2. Executive Assessment Summary Table
    score = scan_data.get("score", 0)
    grade = scan_data.get("grade", "N/A")
    url = scan_data.get("url", "N/A")
    resolved_ip = scan_data.get("resolved_ip", "N/A")
    duration = scan_data.get("duration_seconds", 0)

    waf_name = scan_data.get("waf_info", {}).get("primary_waf", "Direct Origin / None Detected")
    summary_table_data = [
        [
            Paragraph("<b>Target URL:</b>", bold_label),
            Paragraph(url, body_style),
            Paragraph("<b>Security Score:</b>", bold_label),
            Paragraph(f"<b>{score}/100 (Grade {grade})</b>", bold_label)
        ],
        [
            Paragraph("<b>Resolved IP:</b>", bold_label),
            Paragraph(str(resolved_ip), body_style),
            Paragraph("<b>Scan Duration:</b>", bold_label),
            Paragraph(f"{duration}s", body_style)
        ],
        [
            Paragraph("<b>Edge / WAF:</b>", bold_label),
            Paragraph(str(waf_name), body_style),
            Paragraph("<b>Open Ports:</b>", bold_label),
            Paragraph(f"{len(scan_data.get('open_ports', []))} Services Active", body_style)
        ],
        [
            Paragraph("<b>ASN & Org:</b>", bold_label),
            Paragraph(f"{scan_data.get('asn_data', {}).get('asn', 'N/A')} ({scan_data.get('asn_data', {}).get('org', 'Unknown')[:20]})", body_style),
            Paragraph("<b>Appliance/Stack:</b>", bold_label),
            Paragraph(str(scan_data.get('favicon_data', {}).get('matched_framework', 'Standard Web Application')), body_style)
        ]
    ]

    t_summary = Table(summary_table_data, colWidths=[90, 200, 100, 150])
    t_summary.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
        ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#cbd5e1")),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    elements.append(t_summary)
    elements.append(Spacer(1, 10))

    # 3. Severity Distribution Block
    counts = scan_data.get("counts", {})
    sev_table_data = [
        [
            Paragraph("<b>Critical</b>", bold_label),
            Paragraph("<b>High</b>", bold_label),
            Paragraph("<b>Medium</b>", bold_label),
            Paragraph("<b>Low</b>", bold_label),
            Paragraph("<b>Info</b>", bold_label)
        ],
        [
            Paragraph(f"<font color='#dc2626'><b>{counts.get('Critical', 0)}</b></font>", bold_label),
            Paragraph(f"<font color='#ea580c'><b>{counts.get('High', 0)}</b></font>", bold_label),
            Paragraph(f"<font color='#d97706'><b>{counts.get('Medium', 0)}</b></font>", bold_label),
            Paragraph(f"<font color='#2563eb'><b>{counts.get('Low', 0)}</b></font>", bold_label),
            Paragraph(f"<font color='#4b5563'><b>{counts.get('Info', 0)}</b></font>", bold_label)
        ]
    ]
    t_sev = Table(sev_table_data, colWidths=[108, 108, 108, 108, 108])
    t_sev.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
        ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#ffffff")),
        ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#cbd5e1")),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    elements.append(t_sev)
    elements.append(Spacer(1, 12))

    # Executive Narrative
    exec_summary = scan_data.get("executive_summary", {})
    if exec_summary.get("summary"):
        elements.append(Paragraph(f"<b>Executive Overview:</b> {exec_summary.get('summary')}", body_style))
        elements.append(Spacer(1, 10))

    coverage = scan_data.get("coverage") or {}
    if coverage:
        elements.append(Paragraph(
            f"<b>Check coverage:</b> {coverage.get('status', 'unrecorded')} — "
            f"{coverage.get('completed', 0)} completed, {coverage.get('partial', 0)} partial, "
            f"{coverage.get('failed', 0)} failed, {coverage.get('skipped', 0)} skipped; "
            f"{coverage.get('requests_sent', 0)}/{coverage.get('request_limit', 0)} requests sent; "
            f"rate limited: {'yes' if coverage.get('rate_limited') else 'no'}.",
            body_style,
        ))
        elements.append(Spacer(1, 6))
        for check in coverage.get("checks", []):
            status = check.get("status", "unknown")
            detail = f" — {escape(str(check.get('error')))}" if check.get("error") else ""
            elements.append(Paragraph(
                f"&#8226; {escape(str(check.get('name', 'Check')))}: {escape(str(status))}; {check.get('duration_ms', 0)} ms{detail}",
                subtitle_style,
            ))
        elements.append(Spacer(1, 8))

    cve_context = scan_data.get("cve_context") or {}
    if cve_context:
        elements.append(Paragraph("Potential CVE Matches", h2_style))
        elements.append(Paragraph(escape(str(cve_context.get("message", "NVD correlation was not enabled."))), body_style))
        for match in cve_context.get("matches", []):
            line = (
                f"<b>{escape(str(match.get('cve_id', 'CVE')))}</b> — "
                f"{'<b>CISA KEV listed</b> — ' if match.get('cisa_kev') else ''}"
                f"{escape(str(match.get('product', 'Observed product')))} {escape(str(match.get('version', '')))}; "
                f"CVSS {escape(str(match.get('cvss_score', 'Unscored')))} {escape(str(match.get('severity', 'Unknown')))}. "
                f"{escape(str(match.get('description', '')))}"
            )
            elements.append(Paragraph(line, body_style))
        elements.append(Paragraph("Matches use exact exposed version/CPE data and require manual verification; they do not prove the affected code path is reachable.", subtitle_style))

    # 4. Detailed Findings
    elements.append(Paragraph("Detected Vulnerabilities and Security Findings", h2_style))
    elements.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#cbd5e1"), spaceAfter=10))

    findings = scan_data.get("findings", [])
    if not findings:
        elements.append(Paragraph("No vulnerabilities were identified during this assessment.", body_style))
    else:
        for idx, f in enumerate(findings, 1):
            sev = f.get("severity", "Low")
            hex_color = SEVERITY_COLORS.get(sev, colors.HexColor("#64748b")).hexval()

            finding_block = []
            f_title = f"{idx}. {f.get('title', 'Unknown Finding')}"
            
            # Header line with badge
            hdr_text = f"<b>{f_title}</b> &nbsp;&nbsp; [<font color='#{hex_color}'><b>{sev.upper()}</b></font>]"
            finding_block.append(Paragraph(hdr_text, bold_label))
            
            # Metadata & CVSS
            cvss_info = f" &nbsp;|&nbsp; <b>CVSS:</b> {f.get('cvss_score', 'N/A')} ({f.get('cvss_vector', 'N/A')})" if f.get('cvss_score') else ""
            confidence = f.get("confidence")
            confidence_info = f" &nbsp;|&nbsp; <b>Confidence:</b> {confidence.title()}" if confidence else ""
            meta_str = f"<b>OWASP:</b> {f.get('owasp', 'N/A')} &nbsp;|&nbsp; <b>CWE:</b> {f.get('cwe', 'N/A')}{cvss_info}{confidence_info}"
            finding_block.append(Paragraph(meta_str, subtitle_style))
            finding_block.append(Spacer(1, 4))

            # Details & Threat Model
            finding_block.append(Paragraph(f"<b>Technical Impact:</b> {f.get('details', '')}", body_style))
            if f.get("threat_scenario"):
                finding_block.append(Paragraph(f"<b>Threat Scenario:</b> {f.get('threat_scenario', '')}", body_style))
            if f.get("blast_radius"):
                finding_block.append(Paragraph(f"<b>Blast Radius:</b> {f.get('blast_radius', '')}", body_style))
            if f.get("compliance"):
                comp_str = ", ".join(f.get('compliance', []))
                finding_block.append(Paragraph(f"<b>Compliance Violations:</b> {comp_str}", subtitle_style))
            if f.get("compliance_matrix"):
                matrix = f["compliance_matrix"]
                m_parts = [f"PCI-DSS: {matrix.get('PCI_DSS_v4', 'N/A')}", f"ISO 27001: {matrix.get('ISO_27001_2022', 'N/A')}", f"SOC 2: {matrix.get('SOC2_Type_II', 'N/A')}", f"HIPAA: {matrix.get('HIPAA_Security', 'N/A')}"]
                finding_block.append(Paragraph(f"<b>Regulatory Cross-Map:</b> {' &nbsp;|&nbsp; '.join(m_parts)}", subtitle_style))
            
            if f.get("evidence"):
                finding_block.append(Paragraph(f"<b>Evidence:</b> {f.get('evidence', '')}", code_style))

            if f.get("recommendation"):
                finding_block.append(Paragraph(f"<b>Recommendation:</b> {f.get('recommendation', '')}", body_style))

            finding_block.append(Spacer(1, 8))
            finding_block.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#e2e8f0"), spaceAfter=6))

            elements.append(KeepTogether(finding_block))

    # 5. Open Ports & DNS Recon Summary
    open_ports = scan_data.get("open_ports", [])
    dns_data = scan_data.get("dns_data", {})
    if open_ports or dns_data:
        recon_block = []
        recon_block.append(Paragraph("Network Reconnaissance & Host Footprint", h2_style))
        recon_block.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#cbd5e1"), spaceAfter=8))
        
        if open_ports:
            ports_summary = ", ".join([f"Port {p['port']} ({p['service']})" for p in open_ports])
            recon_block.append(Paragraph(f"<b>Active Monitored Ports:</b> {ports_summary}", body_style))
            recon_block.append(Spacer(1, 4))

        if dns_data:
            dmarc = dns_data.get("dmarc_policy", "Missing")
            spf = "Configured" if dns_data.get("spf_record") else "Missing"
            recon_block.append(Paragraph(f"<b>Email Security:</b> DMARC Policy: {dmarc} | SPF Record: {spf}", body_style))
            recon_block.append(Spacer(1, 4))

        elements.append(KeepTogether(recon_block))

    # Build PDF
    doc.build(elements)
    output_stream.seek(0)
    return output_stream

