"""Generate the current WebGuard operator and capability guide."""

import os
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


PDF_OUTPUT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "WebGuard_Operator_Guide.pdf")


def build_pdf():
    doc = SimpleDocTemplate(PDF_OUTPUT_PATH, pagesize=letter, rightMargin=44, leftMargin=44, topMargin=44, bottomMargin=44)
    styles = getSampleStyleSheet()
    title = ParagraphStyle("WebGuardTitle", parent=styles["Title"], alignment=TA_LEFT, textColor=colors.HexColor("#0f172a"), spaceAfter=8)
    subtitle = ParagraphStyle("WebGuardSubtitle", parent=styles["Normal"], textColor=colors.HexColor("#0369a1"), spaceAfter=14)
    heading = ParagraphStyle("WebGuardHeading", parent=styles["Heading2"], textColor=colors.HexColor("#0f172a"), spaceBefore=12, spaceAfter=6)
    body = ParagraphStyle("WebGuardBody", parent=styles["BodyText"], leading=14, spaceAfter=6)
    small = ParagraphStyle("WebGuardSmall", parent=body, fontSize=8, leading=11)

    def p(text, style=body):
        return Paragraph(text, style)

    story = [
        p("WebGuard", title),
        p("Standalone recon & enumeration · operator guide · generated " + datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), subtitle),
        p("WebGuard maps a website's public surface, enumerates exposed routes and assets, and flags potential weaknesses from collected evidence. It does not exploit findings or require Kali. Results are a triage aid; review evidence and coverage.", body),
        p("Capabilities", heading),
    ]
    rows = [
        [p("Area", small), p("What it does", small)],
        [p("Recon & enumeration", small), p("Collects same-host links, forms and parameters, technology and WAF observations, DNS and mail records, common API routes, selected ports, and bounded directory, sensitive-file, and backup path checks.", small)],
        [p("Wordlist selector", small), p("Choose SecLists sources by purpose: common web paths, RAFT web paths, high-value paths, API routes, or DNS prefixes. Paste custom entries for a single scan or upload reusable text lists. Selected files are cached locally and bounded by the scan profile; an offline built-in mix remains available.", small)],
        [p("Directory discovery", small), p("Run a standalone same-host path enumeration pass with per-profile request caps, HTTP response inventory, filtering, CSV export, and optional custom entries. HTTP responses are presented as observations, not automatic vulnerability claims.", small)],
        [p("Subdomain discovery", small), p("Uses bounded quick, standard, or deep profiles. Public crt.sh and HackerTarget lookups are optional. Active probes skip non-public DNS answers and do not follow redirects.", small)],
        [p("CVE context", small), p("Optionally queries NVD for exact CPEs built from software versions exposed in supported HTTP headers. Generic configuration findings are not assigned guessed CVEs; matches remain candidates for manual verification.", small)],
        [p("Reports", small), p("Stores local scan history; compares findings; supports finding review; exports PDF, JSON, and SARIF.", small)],
        [p("Evidence-based findings", small), p("Flags potential header, TLS, cookie, CORS, DNS mail-policy, exposure, API, and JWT issues with evidence and coverage. Findings need manual verification.", small)],
    ]
    table = Table(rows, colWidths=[112, 410], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e0f2fe")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.extend([table, p("Scope and request controls", heading)])
    for item in (
        "The app listens on localhost by default and blocks remote browser clients.",
        "A scan is limited to the entered hostname plus any exact hostnames explicitly approved in the scan form or CLI. Wildcards are rejected.",
        "The regular scan defaults to at most 300 outbound requests and a 0.1-second gap between requests. Responses are capped at 1.5 MiB.",
        "A target HTTP 429 stops subsequent outbound requests. Coverage records the request count, status counts, request budget, and rate-limit details.",
        "ASN and archive lookups are off by default. Enabling them sends the target IP/domain to third-party lookup services. Subdomain passive sources are also opt-in.",
        "NVD lookup is separately opt-in and sends only an observed product/version CPE. It does not send the target URL. An NVD API key can be supplied through the NVD_API_KEY environment variable.",
        "Selected recon wordlists are fetched from fixed paths in the SecLists repository; WebGuard does not clone or bundle the full repository. SecLists is MIT licensed; review the upstream license before redistributing list data.",
        "Pasted web/API paths or DNS prefixes are used only for that scan. Reusable custom text lists can be uploaded through Wordlist Management in scan history.",
        "The main scan records per-check status and duration. Some best-effort modules can still suppress individual subrequest failures; a completed check does not prove complete coverage.",
    ):
        story.append(p("• " + escape(item), body))

    story.extend([
        p("Run WebGuard", heading),
        p("From PowerShell in the project directory, create and activate a virtual environment, install requirements, then run <font name='Courier'>python app.py</font>. Open <font name='Courier'>http://127.0.0.1:5000</font> in the same computer's browser.", body),
        p("Example CI scan: <font name='Courier'>python app.py --cli --url https://example.com --profile deep --cve-lookup --json results.json --sarif results.sarif --fail-on High --request-limit 800</font>", body),
        p("Use repeatable <font name='Courier'>--allow-host HOST</font> flags for approved redirect aliases. Add <font name='Courier'>--external-intel</font> only when third-party IP/domain lookups are acceptable. Exit codes: 0 below threshold, 2 at/above threshold, 1 for scan or configuration errors.", body),
        p("Verification", heading),
        p("Run the focused unit suite with <font name='Courier'>python -m unittest discover -s tests -v</font>. Tests use local fixtures and mocked network responses; they do not assess a live target.", body),
        Spacer(1, 10),
        p("Use only on systems you own or have explicit permission to assess. No exploit execution or credential attacks are included. Do not expose the local web app to a network or treat its score as proof of security.", small),
    ])
    doc.build(story)


if __name__ == "__main__":
    build_pdf()
