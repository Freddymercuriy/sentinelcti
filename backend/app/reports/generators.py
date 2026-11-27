"""Report data: aggregate queries per report type over ``[period_start, period_end)``."""

from __future__ import annotations

import datetime as dt
import uuid
from dataclasses import dataclass, field
from typing import Any

DEFAULT_PERIOD = dt.timedelta(days=7)


@dataclass
class Table:
    title: str
    columns: list[str]
    rows: list[list[Any]]
    note: str | None = None


@dataclass
class ReportData:
    report_type: str
    title: str
    period_start: dt.datetime
    period_end: dt.datetime
    generated_at: dt.datetime
    report_id: uuid.UUID | None = None
    kpis: list[tuple[str, Any]] = field(default_factory=list)
    tables: list[Table] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def row_count(self) -> int:
        return sum(len(t.rows) for t in self.tables)
