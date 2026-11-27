"""Report rendering: CSV (formula-injection safe) and PDF (ReportLab).

CSV: a header block (report, period, generated at), the key figures, then one section per table. Every text
cell that starts with ``= + - @``, TAB or CR is prefixed with ``'`` so spreadsheet apps never evaluate it.

PDF: title + period, KPI cards, one table per section (header row repeated on page breaks), a running header,
a footer with the generation time and ``Page X of Y``, and a SHA-256 integrity note (the digest of the file
itself is stored with the report and sent in the delivery notification). All text is XML-escaped before it
reaches ReportLab's paragraph markup.
"""

from __future__ import annotations

import csv
import datetime as dt
import io
from decimal import Decimal
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, TableStyle
from reportlab.platypus import Table as PdfTable

from app import __version__
from app.reports.generators import ReportData, Table

FORMULA_TRIGGERS = ("=", "+", "-", "@", "\t", "\r")
NOT_AVAILABLE = "n/a"
INK = colors.HexColor("#1f2933")
MUTED = colors.HexColor("#616e7c")
ACCENT = colors.HexColor("#0b4f8a")
ZEBRA = colors.HexColor("#f3f6f9")
RULE = colors.HexColor("#cbd2d9")
MARGIN = 15 * mm


def safe_cell(value: Any) -> Any:
    if value is None:
        return ""
    if isinstance(value, str) and value.startswith(FORMULA_TRIGGERS):
        return "'" + value
    return value


def iso(ts: dt.datetime) -> str:
    return ts.astimezone(dt.UTC).isoformat().replace("+00:00", "Z")


def human_ts(ts: dt.datetime) -> str:
    return ts.astimezone(dt.UTC).strftime("%Y-%m-%d %H:%M UTC")


def display(value: Any) -> str:
    if value is None:
        return NOT_AVAILABLE
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, dt.datetime):
        return human_ts(value)
    if isinstance(value, dt.date):
        return value.isoformat()
    if isinstance(value, float | Decimal):
        return f"{value:.1f}"
    if isinstance(value, list | tuple):
        return ", ".join(str(v) for v in value)
    return str(value)


def _cell(value: Any) -> Any:
    if value is None or (isinstance(value, int | float | Decimal) and not isinstance(value, bool)):
        return safe_cell(value)
    return safe_cell(display(value))


# --------------------------------------------------------------------------- csv


def render_csv(data: ReportData) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    head: list[list[Any]] = [
        ["SentinelCTI report", data.title],
        ["Report type", data.report_type],
        ["Report id", str(data.report_id) if data.report_id else ""],
        ["Period start", iso(data.period_start)],
        ["Period end", iso(data.period_end)],
        ["Generated at", iso(data.generated_at)],
    ]
    for row in head:
        writer.writerow([safe_cell(c) for c in row])
    if data.kpis:
        writer.writerow([])
        writer.writerow(["Key figures"])
        for label, value in data.kpis:
            writer.writerow([safe_cell(label), safe_cell(display(value))])
    for table in data.tables:
        writer.writerow([])
        writer.writerow([safe_cell(table.title)])
        if table.note:
            writer.writerow([safe_cell(table.note)])
        writer.writerow([safe_cell(c) for c in table.columns])
        for row in table.rows:
            writer.writerow([_cell(v) for v in row])
    for note in data.notes:
        writer.writerow([])
        writer.writerow([safe_cell(note)])
    return buf.getvalue().encode("utf-8-sig")


# --------------------------------------------------------------------------- pdf


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle(
            "title", parent=base["Title"], alignment=TA_LEFT, textColor=INK, fontSize=20, leading=24
        ),
        "subtitle": ParagraphStyle("subtitle", parent=base["Normal"], textColor=MUTED, fontSize=10, leading=14),
        "h2": ParagraphStyle(
            "h2", parent=base["Heading2"], textColor=ACCENT, fontSize=12, leading=15, spaceBefore=10, spaceAfter=4
        ),
        "cell": ParagraphStyle("cell", parent=base["Normal"], fontSize=8, leading=10, textColor=INK),
        "head": ParagraphStyle(
            "head", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=8, leading=10, textColor=colors.white
        ),
        "kpi_value": ParagraphStyle(
            "kpi_value", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=15, leading=18, textColor=INK
        ),
        "kpi_label": ParagraphStyle("kpi_label", parent=base["Normal"], fontSize=8, leading=10, textColor=MUTED),
        "note": ParagraphStyle("note", parent=base["Normal"], fontSize=8, leading=11, textColor=MUTED),
    }


def _para(text: Any, style: ParagraphStyle) -> Paragraph:
    return Paragraph(escape(display(text) if not isinstance(text, str) else text).replace("\n", "<br/>"), style)


def _widths(table: Table, total: float) -> list[float]:
    weights = []
    for i, column in enumerate(table.columns):
        longest = max([len(column)] + [len(display(r[i])) for r in table.rows[:200] if i < len(r)])
        weights.append(min(max(longest, 4), 60))
    scale = total / sum(weights)
    return [w * scale for w in weights]


def _kpi_cards(data: ReportData, styles: dict[str, ParagraphStyle], width: float) -> PdfTable:
    per_row = 4
    cells: list[Any] = [
        [_para(display(value), styles["kpi_value"]), _para(label, styles["kpi_label"])] for label, value in data.kpis
    ]
    while len(cells) % per_row:
        cells.append("")
    rows = [cells[i : i + per_row] for i in range(0, len(cells), per_row)]
    grid = PdfTable(rows, colWidths=[width / per_row] * per_row)
    grid.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("BOX", (0, 0), (-1, -1), 0.5, RULE),
                ("INNERGRID", (0, 0), (-1, -1), 0.5, RULE),
                ("BACKGROUND", (0, 0), (-1, -1), ZEBRA),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    return grid


def _table(table: Table, styles: dict[str, ParagraphStyle], width: float) -> PdfTable:
    header = [_para(c, styles["head"]) for c in table.columns]
    body = [[_para(v if v is not None else "", styles["cell"]) for v in row] for row in table.rows]
    grid = PdfTable([header, *body], colWidths=_widths(table, width), repeatRows=1)
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), INK),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.25, RULE),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]
    style += [("BACKGROUND", (0, r), (-1, r), ZEBRA) for r in range(2, len(body) + 1, 2)]
    grid.setStyle(TableStyle(style))
    return grid


def _canvas_class(data: ReportData) -> type[canvas.Canvas]:
    footer = f"Generated at {human_ts(data.generated_at)} by SentinelCTI {__version__}"
    header = f"SentinelCTI · {data.title}"

    class NumberedCanvas(canvas.Canvas):
        """Two-pass page numbering: pages are buffered so the footer can say ``Page X of Y``."""

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self._pages: list[dict[str, Any]] = []

        def showPage(self) -> None:
            self._pages.append(dict(self.__dict__))
            self._startPage()

        def save(self) -> None:
            total = len(self._pages)
            for state in self._pages:
                self.__dict__.update(state)
                self._decorate(total)
                super().showPage()
            super().save()

        def _decorate(self, total: int) -> None:
            page_width, page_height = A4
            self.saveState()
            self.setStrokeColor(RULE)
            self.setLineWidth(0.5)
            self.line(MARGIN, page_height - 11 * mm, page_width - MARGIN, page_height - 11 * mm)
            self.line(MARGIN, 11 * mm, page_width - MARGIN, 11 * mm)
            self.setFont("Helvetica", 7.5)
            self.setFillColor(MUTED)
            self.drawString(MARGIN, page_height - 9.5 * mm, header)
            self.drawRightString(page_width - MARGIN, page_height - 9.5 * mm, "Internal - security operations")
            self.drawString(MARGIN, 7 * mm, footer)
            self.drawRightString(page_width - MARGIN, 7 * mm, f"Page {self._pageNumber} of {total}")
            self.restoreState()

    return NumberedCanvas


def render_pdf(data: ReportData) -> bytes:
    buf = io.BytesIO()
    styles = _styles()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=MARGIN,
        rightMargin=MARGIN,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=f"SentinelCTI - {data.title}",
        author="SentinelCTI",
        subject=data.report_type,
        creator=f"SentinelCTI {__version__}",
    )
    width = doc.width
    story: list[Any] = [
        _para(data.title, styles["title"]),
        _para(
            f"Period: {human_ts(data.period_start)} to {human_ts(data.period_end)} (end exclusive)", styles["subtitle"]
        ),
        _para(f"Report type: {data.report_type}", styles["subtitle"]),
        Spacer(1, 6 * mm),
    ]
    if data.kpis:
        story += [_para("Key figures", styles["h2"]), _kpi_cards(data, styles, width)]
    for table in data.tables:
        story.append(_para(table.title, styles["h2"]))
        if table.note:
            story.append(_para(table.note, styles["note"]))
        story.append(_table(table, styles, width) if table.rows else _para("No data for this period.", styles["note"]))
    story.append(Spacer(1, 6 * mm))
    for note in data.notes:
        story.append(_para(note, styles["note"]))
    report_ref = f" {data.report_id}" if data.report_id else ""
    story.append(
        _para(
            f"Integrity: the SHA-256 digest of this file is recorded with report{report_ref} in SentinelCTI and "
            "included in the delivery notification; verify it with sha256sum before relying on a copy.",
            styles["note"],
        )
    )
    doc.build(story, canvasmaker=_canvas_class(data))
    return buf.getvalue()
