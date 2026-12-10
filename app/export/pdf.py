"""PDF rendering of a report, for handing to a client.

reportlab is pure Python, so the export works on any host without system
libraries. The layout mirrors the HTML report: score first, then findings ranked
by severity, then the raw facts the scan collected.
"""
from __future__ import annotations

import io
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    BaseDocTemplate, Frame, KeepTogether, PageTemplate, Paragraph, Spacer, Table, TableStyle,
)

from app.config import Settings
from app.models.report import Report

SEVERITY_COLORS = {
    "critical": colors.HexColor("#b91c1c"),
    "high": colors.HexColor("#dc2626"),
    "medium": colors.HexColor("#d97706"),
    "low": colors.HexColor("#2563eb"),
    "info": colors.HexColor("#6b7280"),
}
INK = colors.HexColor("#0b1220")
MUTED = colors.HexColor("#5b6472")
RULE = colors.HexColor("#d7dbe2")


def build_pdf(report: Report, settings: Settings) -> bytes:
    buffer = io.BytesIO()
    styles = _styles()
    doc = BaseDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=20 * mm,
        bottomMargin=18 * mm,
        title=f"Security audit - {report.target.host}",
        author=settings.author_name,
        subject="Website security audit report",
    )
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="body")
    doc.addPageTemplates([PageTemplate(id="report", frames=[frame], onPage=_footer(settings))])

    story: list = []
    story.append(Paragraph("Security audit report", styles["eyebrow"]))
    story.append(Paragraph(escape(report.target.host), styles["title"]))
    story.append(Paragraph(
        f"{escape(report.target.url)}<br/>"
        f"Scanned {report.scanned_at.strftime('%d %B %Y, %H:%M')} UTC &nbsp;|&nbsp; "
        f"Report {report.id} &nbsp;|&nbsp; Prepared by {escape(settings.author_name)}",
        styles["meta"],
    ))
    story.append(Spacer(1, 6 * mm))
    story.append(_score_table(report, styles))
    story.append(Spacer(1, 6 * mm))

    story.append(Paragraph("Summary", styles["h2"]))
    story.append(Paragraph(escape(report.headline) + ".", styles["body"]))
    story.append(Paragraph(
        "Findings are ranked by severity. Each one states what was observed, what it means, and the "
        "specific change that fixes it. This is a passive review of what the site exposes publicly: it "
        "does not attempt to log in, brute force credentials, or modify anything.",
        styles["body"],
    ))
    story.append(Spacer(1, 5 * mm))

    for category, findings in report.by_category().items():
        story.append(Paragraph(escape(category), styles["h2"]))
        for finding in findings:
            story.append(KeepTogether(_finding_block(finding, styles)))
        story.append(Spacer(1, 3 * mm))

    story.append(Paragraph("Facts collected", styles["h2"]))
    story.extend(_facts_block(report, styles))

    doc.build(story)
    return buffer.getvalue()


def _styles() -> dict:
    base = getSampleStyleSheet()
    return {
        "eyebrow": ParagraphStyle("eyebrow", parent=base["Normal"], fontName="Helvetica-Bold",
                                  fontSize=8, textColor=MUTED, spaceAfter=2, tracking=1.2),
        "title": ParagraphStyle("title", parent=base["Title"], fontName="Helvetica-Bold", fontSize=19,
                                textColor=INK, alignment=TA_LEFT, spaceAfter=3, leading=23),
        "meta": ParagraphStyle("meta", parent=base["Normal"], fontName="Helvetica", fontSize=8.5,
                               textColor=MUTED, leading=12),
        "h2": ParagraphStyle("h2", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=11.5,
                             textColor=INK, spaceBefore=4, spaceAfter=3, leading=14),
        "h3": ParagraphStyle("h3", parent=base["Heading3"], fontName="Helvetica-Bold", fontSize=10,
                             textColor=INK, spaceBefore=2, spaceAfter=1.5, leading=13),
        "body": ParagraphStyle("body", parent=base["Normal"], fontName="Helvetica", fontSize=9,
                               textColor=INK, leading=13, spaceAfter=2),
        "small": ParagraphStyle("small", parent=base["Normal"], fontName="Helvetica", fontSize=8,
                                textColor=MUTED, leading=11),
        "label": ParagraphStyle("label", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=7.5,
                                textColor=MUTED, leading=10, spaceBefore=3),
        "mono": ParagraphStyle("mono", parent=base["Normal"], fontName="Courier", fontSize=7.8,
                               textColor=colors.HexColor("#1f2937"), leading=10.5),
        "monoLight": ParagraphStyle("monoLight", parent=base["Normal"], fontName="Courier", fontSize=7.8,
                                    textColor=colors.HexColor("#e5edff"), leading=10.5),
    }


def _score_table(report: Report, styles: dict) -> Table:
    counts = report.counts
    cells = [
        Paragraph(f"<font size=30><b>{report.grade}</b></font><br/><font size=8 color='#5b6472'>GRADE</font>", styles["body"]),
        Paragraph(f"<font size=30><b>{report.score}</b></font><font size=9>/100</font><br/>"
                  f"<font size=8 color='#5b6472'>SCORE</font>", styles["body"]),
    ]
    severity_cells = []
    for name in ("critical", "high", "medium", "low", "info"):
        color = SEVERITY_COLORS[name].hexval()
        severity_cells.append(Paragraph(
            f"<font size=15 color='{color}'><b>{counts[name]}</b></font><br/>"
            f"<font size=7.5 color='#5b6472'>{name.upper()}</font>", styles["body"]
        ))
    table = Table([cells + severity_cells], colWidths=[26 * mm, 30 * mm] + [22 * mm] * 5)
    table.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 0.6, RULE),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, RULE),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    return table


def _finding_block(finding, styles: dict) -> list:
    color = SEVERITY_COLORS[finding.severity.value]
    header = Table([[
        Paragraph(f"<font color='{color.hexval()}'><b>{finding.severity.label.upper()}</b></font>", styles["small"]),
        Paragraph(f"<b>{escape(finding.title)}</b>", styles["h3"]),
        Paragraph(f"<font color='#8a93a3'>{escape(finding.id)}</font>", styles["small"]),
    ]], colWidths=[22 * mm, 118 * mm, 16 * mm])
    header.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ("LINEBELOW", (0, 0), (-1, -1), 0.5, RULE),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    evidence = Table([[Paragraph(_escape_pre(finding.evidence), styles["monoLight"])]],
                     colWidths=[156 * mm])
    evidence.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#0b1220")),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    block = [
        header,
        Paragraph(escape(finding.summary), styles["body"]),
        Paragraph("WHAT IT MEANS", styles["label"]),
        Paragraph(escape(finding.impact), styles["body"]),
        Paragraph("EVIDENCE", styles["label"]),
        evidence,
        Paragraph("HOW TO FIX", styles["label"]),
    ]
    block.extend(_remediation(finding.remediation, styles))
    if finding.references:
        block.append(Paragraph("References: " + ", ".join(escape(r) for r in finding.references), styles["small"]))
    block.append(Spacer(1, 4 * mm))
    return block


def _facts_block(report: Report, styles: dict) -> list:
    facts = report.facts
    rows: list[tuple[str, str]] = [("Target", report.target.url)]
    tls = facts.get("tls") or {}
    if tls:
        rows += [
            ("TLS protocol", str(tls.get("protocol") or "n/a")),
            ("Certificate issuer", str(tls.get("issuer") or "n/a")),
            ("Certificate valid to", str(tls.get("valid_to") or "n/a")),
            ("Certificate days left", str(tls.get("days_left") if tls.get("days_left") is not None else "n/a")),
        ]
    page = facts.get("page") or {}
    rows += [
        ("Server", str(facts.get("server") or "not disclosed")),
        ("Page title", str(page.get("title") or "n/a")),
        ("Paths probed", str((facts.get("probes") or {}).get("checked", 0))),
        ("Scan duration", f"{report.duration_ms} ms"),
        ("Ownership proof", str(facts.get("verified_by") or "n/a")),
    ]
    data = [[Paragraph(k, styles["small"]), Paragraph(escape(v), styles["mono"])] for k, v in rows]
    table = Table(data, colWidths=[45 * mm, 111 * mm])
    table.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, -2), 0.3, RULE),
        ("TOPPADDING", (0, 0), (-1, -1), 2.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
    ]))
    return [table]


def _remediation(text: str, styles: dict) -> list:
    """Prose in the body font, directive lines in a monospace box."""
    flowables: list = []
    for paragraph in [p.strip() for p in (text or "").split("\n\n") if p.strip()]:
        first_word = paragraph.split(" ", 1)[0]
        prose_start = first_word in (
            "Add", "Send", "Remove", "Turn", "Delete", "Stop", "Start", "Use", "Set", "Rename",
            "Publish", "Either", "List", "Require", "Move", "Point", "Restrict", "Disable", "Serve",
        )
        code_like = (
            len(paragraph.splitlines()) <= 2
            and not paragraph.endswith(".")
            and not prose_start
            and (";" in paragraph or "=" in paragraph or ":" in paragraph)
        )
        if code_like:
            flowables.append(Table([[Paragraph(_escape_pre(paragraph), styles["monoLight"])]],
                                   colWidths=[156 * mm],
                                   style=TableStyle([
                                       ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#0b1220")),
                                       ("LEFTPADDING", (0, 0), (-1, -1), 6),
                                       ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                                       ("TOPPADDING", (0, 0), (-1, -1), 4),
                                       ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                                   ])))
        else:
            flowables.append(Paragraph(escape(paragraph), styles["body"]))
    return flowables


def _escape_pre(text: str) -> str:
    """Keep line breaks in a Paragraph and escape markup."""
    return escape(text).replace("\n", "<br/>")


def _footer(settings: Settings):
    def draw(canvas, doc):  # noqa: ANN001 - reportlab callback signature
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(doc.leftMargin, 12 * mm, f"{settings.app_name} security audit - {settings.author_name}")
        canvas.drawRightString(A4[0] - doc.rightMargin, 12 * mm, f"Page {doc.page}")
        canvas.restoreState()
    return draw
