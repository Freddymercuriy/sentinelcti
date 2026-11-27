"""Module 7 reports (docs/ARCHITECTURE.md §3.4).

* ``generators``: aggregate queries per ``REPORT_TYPES`` over ``[period_start, period_end)`` -> ``ReportData``.
* ``render``: CSV (formula-injection safe) and ReportLab PDF.
* ``storage``: ``<report_storage_dir>/<YYYY>/<MM>/<uuid>.<ext>`` with SHA-256, confined to the storage root.
* ``schedule``: cron + timezone validation and ``next_run_at`` (computed in the definition's zone, stored UTC).
* ``service``: generation (processing record, status, expiry), scheduled runs and delivery to channels.
* ``tasks``: ``sentinel.reports.schedule`` (beat, 60 s) and ``sentinel.reports.generate(report_id)``.
"""
