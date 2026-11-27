"""Report rendering (CSV formula-injection protection, ReportLab PDF), scheduling and file storage."""

from __future__ import annotations

import base64
import csv
import datetime as dt
import hashlib
import io
import os
import re
import uuid
import zlib

import pytest

from app.reports import render, schedule, storage
from app.reports.generators import ReportData, Table

START = dt.datetime(2026, 11, 19, tzinfo=dt.UTC)
END = dt.datetime(2026, 11, 26, tzinfo=dt.UTC)


def sample(rows: int = 3) -> ReportData:
    return ReportData(
        report_type="alert_digest",
        title="Alert digest",
        period_start=START,
        period_end=END,
        generated_at=dt.datetime(2026, 11, 26, 6, 0, tzinfo=dt.UTC),
        report_id=uuid.UUID(int=42),
        kpis=[("Alerts created", 3), ("Critical", 1), ("MTTR (hours)", None)],
        tables=[
            Table(
                title="Alerts",
                columns=["Created", "Severity", "Risk", "Title"],
                rows=[
                    ["2026-11-20 10:00", "critical", 100, '=HYPERLINK("http://evil.example","click")'],
                    ["2026-11-21 11:00", "high", 80, "+cmd|' /C calc'!A0"],
                    ["2026-11-22 12:00", "low", 20, "multi\nline <b>&amp; markup</b>"],
                ]
                + [["2026-11-23 13:00", "info", 5, f"row {i}"] for i in range(rows - 3)],
            )
        ],
    )


# --------------------------------------------------------------------------- csv


@pytest.mark.parametrize("value", ["=1+1", "+1", "-1+2", "@SUM(A1)", "\tcmd", "\rcmd"])
def test_safe_cell_prefixes_formula_triggers(value):
    assert render.safe_cell(value) == "'" + value


@pytest.mark.parametrize(("value", "expected"), [("normal", "normal"), (5, 5), (None, ""), ("a=b", "a=b"), (2.5, 2.5)])
def test_safe_cell_leaves_other_values(value, expected):
    assert render.safe_cell(value) == expected


def test_csv_has_header_block_kpis_and_protected_cells():
    content = render.render_csv(sample())
    assert content.startswith(b"\xef\xbb\xbf")  # UTF-8 BOM so spreadsheet apps detect the encoding
    rows = list(csv.reader(io.StringIO(content.decode("utf-8-sig"))))
    assert rows[0] == ["SentinelCTI report", "Alert digest"]
    assert ["Period start", "2026-11-19T00:00:00Z"] in rows and ["Period end", "2026-11-26T00:00:00Z"] in rows
    assert ["Alerts created", "3"] in rows and ["MTTR (hours)", "n/a"] in rows
    header = rows.index(["Created", "Severity", "Risk", "Title"])
    data = rows[header + 1 : header + 4]
    assert data[0][3] == '\'=HYPERLINK("http://evil.example","click")'
    assert data[1][3] == "'+cmd|' /C calc'!A0"
    assert data[2][3] == "multi\nline <b>&amp; markup</b>"
    assert all(not cell.startswith(("=", "+", "-", "@", "\t", "\r")) for row in rows for cell in row)


# --------------------------------------------------------------------------- pdf


def pdf_text(content: bytes) -> str:
    """Concatenated decoded content streams (ReportLab: ASCII85 + Flate), enough to look for rendered strings."""
    out = []
    for body in re.findall(rb"(?<!end)stream\r?\n(.*?)endstream", content, re.S):
        body = body.strip()
        if body.endswith(b"~>"):
            body = base64.a85decode(body[:-2].replace(b"\n", b"").replace(b"\r", b""))
        try:
            out.append(zlib.decompress(body).decode("latin-1"))
        except zlib.error:
            out.append(body.decode("latin-1"))
    return "\n".join(out)


def test_pdf_layout_has_title_period_kpis_table_footer_and_sha_note():
    content = render.render_pdf(sample())
    assert content.startswith(b"%PDF-") and content.rstrip().endswith(b"%%EOF")
    text = pdf_text(content)
    for expected in (
        "Alert digest",
        "2026-11-19 00:00 UTC",
        "2026-11-26 00:00 UTC",
        "Alerts created",
        "Page 1 of 1",
        "Generated at 2026-11-26 06:00 UTC",
        "SHA-256",
        "00000000-0000-0000-0000-00000000002a",
    ):
        assert expected in text, expected


def test_pdf_escapes_markup_and_numbers_every_page():
    text = pdf_text(render.render_pdf(sample(rows=150)))
    assert "Page 1 of " in text and "Page 2 of " in text
    flat = re.sub(r"\)\s*Tj\s*\(", "", text)  # ReportLab splits text runs at entity boundaries
    assert "(line <b>&amp; markup</b>) Tj" in flat  # escaped: rendered literally, not as bold markup


# --------------------------------------------------------------------------- schedule


@pytest.mark.parametrize("expr", ["0 7 * * 1", "30 6 1 * *", "0 */6 * * *"])
def test_valid_cron(expr):
    assert schedule.validate_cron(expr) == expr


@pytest.mark.parametrize("expr", ["61 * * * *", "* * * *", "@reboot", "0 7 * * 1 2026", "*/5 * * * *", "", "x" * 200])
def test_invalid_or_too_frequent_cron(expr):
    with pytest.raises(ValueError):
        schedule.validate_cron(expr)


def test_timezone_validation():
    assert schedule.validate_timezone("Asia/Tashkent") == "Asia/Tashkent"
    for bad in ("Mars/Olympus", "../../etc/passwd", "", "UTC" * 30):
        with pytest.raises(ValueError):
            schedule.validate_timezone(bad)


def test_next_run_is_computed_in_the_definition_timezone_and_stored_as_utc():
    after = dt.datetime(2026, 11, 25, 0, 0, tzinfo=dt.UTC)  # a Wednesday
    nxt = schedule.next_run("0 7 * * 1", "Asia/Tashkent", after)
    assert nxt == dt.datetime(2026, 11, 30, 2, 0, tzinfo=dt.UTC) and nxt.tzinfo == dt.UTC


def test_next_run_follows_daylight_saving_time():
    before_dst = dt.datetime(2026, 3, 28, 7, 0, tzinfo=dt.UTC)  # 08:00 CET
    assert schedule.next_run("0 7 * * *", "Europe/Berlin", before_dst) == dt.datetime(2026, 3, 29, 5, 0, tzinfo=dt.UTC)


# --------------------------------------------------------------------------- storage


def test_storage_layout_hash_and_size(tmp_path, settings_env):
    settings_env(report_storage_dir=str(tmp_path))
    report_id = uuid.uuid4()
    stored = storage.write_report(report_id, dt.datetime(2026, 11, 26, tzinfo=dt.UTC), "pdf", b"%PDF-1.4 test")
    assert stored.key == f"2026/11/{report_id}.pdf"
    assert stored.sha256 == hashlib.sha256(b"%PDF-1.4 test").hexdigest() and stored.size_bytes == 13
    path = tmp_path / "2026" / "11" / f"{report_id}.pdf"
    assert path.read_bytes() == b"%PDF-1.4 test"
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    assert storage.resolve(stored.key) == path.resolve()


@pytest.mark.parametrize("key", ["../../etc/passwd", "/etc/passwd", "2026/11/../../../x.pdf", ""])
def test_storage_rejects_paths_outside_the_root(tmp_path, settings_env, key):
    settings_env(report_storage_dir=str(tmp_path))
    with pytest.raises(storage.UnsafePath):
        storage.resolve(key)


def test_storage_rejects_symlinks_escaping_the_root(tmp_path, settings_env):
    root = tmp_path / "reports"
    root.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("x")
    os.symlink(outside, root / "link.pdf")
    settings_env(report_storage_dir=str(root))
    with pytest.raises(storage.UnsafePath):
        storage.resolve("link.pdf")


def test_storage_rejects_unknown_extensions(tmp_path, settings_env):
    settings_env(report_storage_dir=str(tmp_path))
    with pytest.raises(ValueError):
        storage.write_report(uuid.uuid4(), END, "exe", b"MZ")
