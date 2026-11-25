import datetime as dt

from app.feeds import base


def test_batch_counts_and_registration(monkeypatch):
    monkeypatch.setattr(base, "CONNECTORS", {})
    monkeypatch.setattr(base, "SINKS", {})

    @base.register_connector
    class Demo:
        key = "urlhaus"

        async def fetch(self, ctx):
            yield base.Batch(indicators=[base.IndicatorObservation(type="url", value="hxxp://bad[.]example/x")])

    @base.register_sink("indicator")
    async def sink(ctx, items):
        return base.SinkCounts(created=len(items))

    assert base.CONNECTORS == {"urlhaus": Demo}
    assert base.SINKS["indicator"] is sink
    batch = base.Batch(vulnerabilities=[base.VulnerabilityObservation(cve_id="CVE-2024-3400", kev=True)])
    assert batch.fetched_count == 1 and base.Batch(fetched=7).fetched_count == 7
    total = base.SinkCounts(created=1)
    total += base.SinkCounts(created=2, rejected=1)
    assert (total.created, total.rejected) == (3, 1)
    assert base.IndicatorObservation(type="ipv4", value="1.2.3.4", last_seen=dt.datetime.now(dt.UTC)).tlp is None


def test_load_plugins_tolerates_packages_without_connectors(monkeypatch):
    monkeypatch.setattr(base, "_plugins_loaded", False)
    base.load_plugins()
    assert base._plugins_loaded is True
