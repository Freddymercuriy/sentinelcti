"""Indicator sink: canonicalize, allowlist, upsert IOCs + sightings, confidence, events, asset matches."""

import datetime as dt

import pytest
from sqlalchemy import event, select

from app.core.events import emit
from app.feeds.base import SinkCounts
from app.intel import stix as stix_mod
from app.intel.sink import CHUNK_SIZE, indicator_sink
from app.models import AttackTechnique, EventOutbox, Ioc, IocSighting
from app.models.intel import ioc_id
from tests.helpers.factories import make_asset
from tests.helpers.intel_factories import (
    make_allowlist_entry,
    make_feed_source,
    make_intel_ioc,
    make_sink_context,
    obs,
)

NOW = dt.datetime(2026, 11, 25, 12, 0, tzinfo=dt.UTC)
CREATED_KEYS = {
    "ioc_id",
    "type",
    "value",
    "confidence",
    "sources",
    "tags",
    "threat_types",
    "malware_families",
    "tlp",
    "attack_techniques",
}


async def load_ioc(session, ioc_type, value):
    stmt = select(Ioc).where(Ioc.id == ioc_id(ioc_type, value)).execution_options(populate_existing=True)
    return await session.scalar(stmt)


async def sightings_of(session, ioc):
    stmt = select(IocSighting).where(IocSighting.ioc_id == ioc.id).execution_options(populate_existing=True)
    return list((await session.execute(stmt)).scalars())


async def events_of(session, event_type=None):
    stmt = select(EventOutbox).order_by(EventOutbox.id)
    if event_type:
        stmt = stmt.where(EventOutbox.event_type == event_type)
    return list((await session.execute(stmt)).scalars())


async def test_new_observations_create_canonical_iocs_with_sightings_stix_and_events(session):
    ctx = await make_sink_context(session, "urlhaus", now=NOW, reliability="B", default_confidence=80)
    counts = await indicator_sink(
        ctx,
        [
            obs(
                "url",
                "hxxp://Evil[.]EXAMPLE/payload.exe#x",
                first_seen=NOW - dt.timedelta(hours=2),
                last_seen=NOW,
                source_ref="223622",
                threat_types=("malware_download",),
                tags=("ELF", "Mirai"),
                malware_families=("Mirai",),
                context={"url_status": "online", "reporter": "someone", "comment": "free text"},
            )
        ],
    )
    await session.commit()
    assert counts == SinkCounts(created=1)

    ioc = await load_ioc(session, "url", "http://evil.example/payload.exe")
    assert ioc is not None and ioc.id == ioc_id("url", "http://evil.example/payload.exe")
    assert ioc.status == "active"
    assert (ioc.base_confidence, ioc.confidence) == (68, 68)  # B (0.85) x 80
    assert ioc.first_seen == NOW - dt.timedelta(hours=2) and ioc.last_seen == NOW
    assert ioc.ttl_seconds == 30 * 86400 and ioc.expires_at == NOW + dt.timedelta(days=30)
    assert ioc.tlp == "clear" and ioc.source_count == 1
    assert ioc.tags == ["elf", "mirai"]
    assert ioc.threat_types == ["malware_download"] and ioc.malware_families == ["Mirai"]
    assert ioc.attack_techniques == ["T1105", "T1204"]  # heuristic, catalogue empty -> format-valid kept
    assert ioc.stix["objects"][0]["id"] == f"indicator--{ioc.id}"

    (sighting,) = await sightings_of(session, ioc)
    assert sighting.source_id == ctx.source.id and sighting.source_ref == "223622"
    assert sighting.times_seen == 1 and sighting.source_confidence == 80
    assert sighting.context == {"url_status": "online"}  # reporter and free-text comment dropped

    (created,) = await events_of(session)
    assert created.event_type == "ioc.created" and created.entity_id == str(ioc.id)
    assert set(created.payload) == CREATED_KEYS
    assert created.payload["sources"] == ["urlhaus"]
    assert created.payload["value"] == "http://evil.example/payload.exe"
    assert created.payload["confidence"] == 68


@pytest.mark.parametrize(
    ("ioc_type", "value"),
    [("ipv4", "10.1.2.3"), ("domain", "localhost"), ("url", "javascript:alert(1)"), ("md5", "abc"), ("ipv4", "::1")],
)
async def test_invalid_observations_are_rejected(session, ioc_type, value):
    ctx = await make_sink_context(session, "threatfox", now=NOW)
    counts = await indicator_sink(ctx, [obs(ioc_type, value), obs("domain", "fine.example")])
    await session.commit()
    assert counts == SinkCounts(created=1, rejected=1)
    assert len((await session.execute(select(Ioc))).scalars().all()) == 1


async def test_allowlisted_observations_are_not_stored(session):
    ctx = await make_sink_context(session, "threatfox", now=NOW)
    await make_allowlist_entry(session, "ipv4", "8.8.8.8")
    await make_allowlist_entry(session, "cidr", "1.1.1.0/24")
    await make_allowlist_entry(session, "domain_suffix", "google.com")
    await make_allowlist_entry(session, "url_prefix", "https://updates.vendor.example/")
    await make_allowlist_entry(session, "sha256", "a" * 64)
    await make_allowlist_entry(session, "domain", "old.example", expires_at=NOW - dt.timedelta(days=1))
    counts = await indicator_sink(
        ctx,
        [
            obs("ipv4", "8.8.8.8"),
            obs("ipv4", "1.1.1.9"),
            obs("domain", "mail.google.com"),
            obs("url", "https://docs.google.com/forms/d/x"),
            obs("url", "https://updates.vendor.example/setup.exe"),
            obs("sha256", "A" * 64),
            obs("domain", "old.example"),  # the entry expired -> stored
        ],
    )
    await session.commit()
    assert counts == SinkCounts(created=1, allowlisted=6)
    assert [i.value for i in (await session.execute(select(Ioc))).scalars()] == ["old.example"]


async def test_resighting_updates_sighting_and_emits_update(session):
    ctx = await make_sink_context(session, "threatfox", now=NOW, reliability="B", default_confidence=50)
    first = obs("domain", "gaga.example", first_seen=NOW - dt.timedelta(days=2), last_seen=NOW - dt.timedelta(days=2))
    await indicator_sink(ctx, [first])
    await session.commit()
    counts = await indicator_sink(
        ctx,
        [
            obs("domain", "gaga.example", first_seen=NOW - dt.timedelta(days=3), last_seen=NOW, confidence=75),
        ],
    )
    await session.commit()
    assert counts == SinkCounts(updated=1)
    ioc = await load_ioc(session, "domain", "gaga.example")
    (sighting,) = await sightings_of(session, ioc)
    assert sighting.times_seen == 2
    assert sighting.first_seen == NOW - dt.timedelta(days=3) and sighting.last_seen == NOW
    assert sighting.source_confidence == 75
    assert ioc.first_seen == NOW - dt.timedelta(days=3) and ioc.last_seen == NOW
    assert ioc.base_confidence == 64  # 0.85 x 75 = 63.75
    assert ioc.expires_at == NOW + dt.timedelta(days=60)
    assert [e.event_type for e in await events_of(session)] == ["ioc.created", "ioc.updated"]
    assert (await events_of(session, "ioc.updated"))[0].payload == {"ioc_id": str(ioc.id)}


async def test_unchanged_resighting_does_not_emit_update(session):
    ctx = await make_sink_context(session, "threatfox", now=NOW)
    observation = obs("domain", "same.example", first_seen=NOW, last_seen=NOW)
    await indicator_sink(ctx, [observation])
    counts = await indicator_sink(ctx, [observation])
    await session.commit()
    assert counts == SinkCounts(updated=1)
    assert [e.event_type for e in await events_of(session)] == ["ioc.created"]


async def test_corroboration_across_sources_raises_confidence(session):
    urlhaus = await make_sink_context(session, "urlhaus", now=NOW, reliability="A", default_confidence=80)
    threatfox = await make_sink_context(session, "threatfox", now=NOW, reliability="B", default_confidence=50)
    url = "http://evil.example/x"
    await indicator_sink(urlhaus, [obs("url", url, last_seen=NOW, tlp="green", tags=("exe",))])
    await indicator_sink(
        threatfox,
        [obs("url", url, last_seen=NOW, confidence=75, tlp="amber", tags=("loader",), threat_types=("botnet_cc",))],
    )
    await session.commit()
    ioc = await load_ioc(session, "url", url)
    # 1 - (1 - 1.0 x 0.80) x (1 - 0.85 x 0.75) = 1 - 0.2 x 0.3625 = 0.9275 -> 93
    assert ioc.base_confidence == 93 and ioc.confidence == 93
    assert ioc.source_count == 2
    assert ioc.tlp == "amber"  # most restrictive
    assert ioc.tags == ["exe", "loader"]
    assert ioc.threat_types == ["botnet_cc"]
    assert ioc.attack_techniques == ["T1071"]
    assert {s.source_id for s in await sightings_of(session, ioc)} == {urlhaus.source.id, threatfox.source.id}


async def test_tlp_never_downgrades_and_defaults_to_the_source(session):
    ctx = await make_sink_context(session, "otx", now=NOW, default_tlp="green")
    await indicator_sink(ctx, [obs("domain", "tlp.example", tlp="red")])
    await indicator_sink(ctx, [obs("domain", "tlp.example", tlp="white")])
    await indicator_sink(ctx, [obs("domain", "default.example")])
    await session.commit()
    assert (await load_ioc(session, "domain", "tlp.example")).tlp == "red"
    assert (await load_ioc(session, "domain", "default.example")).tlp == "green"


async def test_attack_techniques_are_validated_against_the_catalogue(session):
    session.add_all(
        [
            AttackTechnique(id="T1566", name="Phishing"),
            AttackTechnique(id="T1059", name="Command and Scripting Interpreter"),
        ]
    )
    ctx = await make_sink_context(session, "otx", now=NOW)
    await indicator_sink(
        ctx,
        [
            obs(
                "domain",
                "phish.example",
                attack_techniques=("T1059", "T9999", "TA0001", "bogus"),
                threat_types=("phishing",),
            )
        ],
    )
    await session.commit()
    assert (await load_ioc(session, "domain", "phish.example")).attack_techniques == ["T1059", "T1566"]


async def test_ttl_override_and_decay(session):
    ctx = await make_sink_context(session, "urlhaus", now=NOW, reliability="A", default_confidence=80)
    await indicator_sink(
        ctx,
        [
            obs("url", "http://offline.example/a", last_seen=NOW, ttl_seconds=7 * 86400),
            obs("ipv4", "45.61.49.78", last_seen=NOW - dt.timedelta(days=7)),
        ],
    )
    await session.commit()
    offline = await load_ioc(session, "url", "http://offline.example/a")
    assert offline.ttl_seconds == 7 * 86400 and offline.expires_at == NOW + dt.timedelta(days=7)
    ip = await load_ioc(session, "ipv4", "45.61.49.78")
    assert (ip.base_confidence, ip.confidence) == (80, 40)  # one half-life (7 d) later
    assert ip.expires_at == NOW + dt.timedelta(days=7)


async def test_status_transitions(session):
    source = await make_feed_source(session, "threatfox")
    old = NOW - dt.timedelta(days=90)
    expired = await make_intel_ioc(
        session, "domain", "expired.example", status="expired", last_seen=old, expires_at=old, sources=(source,)
    )
    fp = await make_intel_ioc(session, "domain", "fp.example", status="false_positive", sources=(source,))
    allowed = await make_intel_ioc(session, "domain", "allowed.example", status="allowlisted", sources=(source,))
    stale = await make_intel_ioc(
        session, "domain", "stale.example", status="expired", last_seen=old, expires_at=old, sources=(source,)
    )
    ctx = await make_sink_context(session, "threatfox", now=NOW)
    await indicator_sink(
        ctx,
        [
            obs("domain", expired.value, last_seen=NOW),
            obs("domain", fp.value, last_seen=NOW),
            obs("domain", allowed.value, last_seen=NOW),
            obs("domain", stale.value, last_seen=old - dt.timedelta(days=1)),  # not a fresh sighting
            obs("ipv4", "185.220.101.42", last_seen=NOW - dt.timedelta(days=30)),  # new but already past its TTL
        ],
    )
    await session.commit()
    assert (await load_ioc(session, "domain", "expired.example")).status == "active"
    assert (await load_ioc(session, "domain", "fp.example")).status == "false_positive"
    assert (await load_ioc(session, "domain", "allowed.example")).status == "allowlisted"
    assert (await load_ioc(session, "domain", "stale.example")).status == "expired"
    assert (await load_ioc(session, "ipv4", "185.220.101.42")).status == "expired"


async def test_asset_match_events_once_per_ioc_and_verified_asset(session):
    domain_asset = await make_asset(session, type="domain", value="acme-corp.example")
    host_asset = await make_asset(session, type="hostname", value="vpn.acme-corp.example")
    ip_asset = await make_asset(session, type="ipv4", value="185.220.101.42")
    net_asset = await make_asset(session, type="cidr", value="45.61.49.0/24")
    await make_asset(session, type="domain", value="unverified.example", verified=False)
    ctx = await make_sink_context(session, "urlhaus", now=NOW)
    batch = [
        obs("url", "https://vpn.acme-corp.example/login.php", last_seen=NOW, threat_types=("phishing",)),
        obs("ipv4", "185.220.101.42", last_seen=NOW),
        obs("url", "http://45.61.49.78/r4z0r.mips", last_seen=NOW),
        obs("domain", "x.unverified.example", last_seen=NOW),
        obs("domain", "notacme-corp.example", last_seen=NOW),
    ]
    await indicator_sink(ctx, batch)
    await session.commit()
    matches = await events_of(session, "ioc.asset_match")
    pairs = {(m.payload["value"], m.payload["asset_id"]) for m in matches}
    assert pairs == {
        ("https://vpn.acme-corp.example/login.php", str(domain_asset.id)),
        ("https://vpn.acme-corp.example/login.php", str(host_asset.id)),
        ("185.220.101.42", str(ip_asset.id)),
        ("http://45.61.49.78/r4z0r.mips", str(net_asset.id)),
    }
    assert all(set(m.payload) == CREATED_KEYS | {"asset_id"} for m in matches)
    phish = await load_ioc(session, "url", "https://vpn.acme-corp.example/login.php")
    assert set(phish.attributes["matched_asset_ids"]) == {str(domain_asset.id), str(host_asset.id)}

    await indicator_sink(ctx, [*batch, obs("domain", "new.acme-corp.example", last_seen=NOW)])
    await session.commit()
    again = await events_of(session, "ioc.asset_match")
    assert len(again) == len(matches) + 1  # only the new subdomain matches; no duplicates
    assert again[-1].payload["value"] == "new.acme-corp.example"


async def test_inactive_iocs_do_not_raise_asset_matches(session):
    await make_asset(session, type="domain", value="acme-corp.example")
    source = await make_feed_source(session, "threatfox")
    await make_intel_ioc(session, "domain", "fp.acme-corp.example", status="false_positive", sources=(source,))
    ctx = await make_sink_context(session, "threatfox", now=NOW)
    await indicator_sink(ctx, [obs("domain", "fp.acme-corp.example", last_seen=NOW)])
    await session.commit()
    assert await events_of(session, "ioc.asset_match") == []


async def test_duplicates_in_a_batch_collapse_into_one_ioc(session):
    ctx = await make_sink_context(session, "urlhaus", now=NOW)
    counts = await indicator_sink(
        ctx,
        [
            obs("domain", "dup.example", last_seen=NOW - dt.timedelta(hours=1), tags=("a",)),
            obs("domain", "DUP.example.", last_seen=NOW, tags=("b",)),
        ],
    )
    await session.commit()
    assert counts == SinkCounts(created=1)
    ioc = await load_ioc(session, "domain", "dup.example")
    assert ioc.tags == ["a", "b"] and ioc.last_seen == NOW
    (sighting,) = await sightings_of(session, ioc)
    assert sighting.times_seen == 2
    assert len(await events_of(session, "ioc.created")) == 1


async def test_hash_siblings_and_file_type_are_lifted_into_attributes(session):
    ctx = await make_sink_context(session, "malwarebazaar", now=NOW)
    sha256 = "e167b20f1acf48f7ce0ae33a218e2c1b300b41c012ededf03e7a3522a4ebe95e"
    await indicator_sink(
        ctx,
        [
            obs(
                "sha256",
                sha256,
                context={
                    "md5": "7338b335ad5471cb67658f27836374f0",
                    "sha1": "eb0e81598d8526d88cac4695a3e9360cc8fbb331",
                    "file_type": "exe",
                    "file_name": "invoice_john_doe.exe",
                },
            )
        ],
    )
    await session.commit()
    ioc = await load_ioc(session, "sha256", sha256)
    assert ioc.attributes["sibling_hashes"] == {
        "md5": "7338b335ad5471cb67658f27836374f0",
        "sha1": "eb0e81598d8526d88cac4695a3e9360cc8fbb331",
    }
    assert ioc.attributes["file_type"] == "exe"
    (sighting,) = await sightings_of(session, ioc)
    assert "file_name" not in sighting.context


async def test_stored_stix_is_valid(session):
    import stix2

    ctx = await make_sink_context(session, "threatfox", now=NOW)
    await indicator_sink(
        ctx, [obs("domain", "stix.example", malware_families=("Dridex",), attack_techniques=("T1071",), tlp="amber")]
    )
    await session.commit()
    ioc = await load_ioc(session, "domain", "stix.example")
    for obj in ioc.stix["objects"]:
        stix2.parse(obj, allow_custom=False)
    indicator = ioc.stix["objects"][0]
    assert indicator["object_marking_refs"] == [stix_mod.TLP_MARKING_IDS["amber"]]
    assert indicator["confidence"] == ioc.confidence


async def test_large_batches_are_chunked_without_n_plus_one_queries(session, monkeypatch):
    from app.intel import sink as sink_mod

    ctx = await make_sink_context(session, "urlhaus", now=NOW)
    engine = session.bind
    statements: list[str] = []

    def count(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    monkeypatch.setattr(sink_mod, "CHUNK_SIZE", 50)
    event.listen(engine.sync_engine, "before_cursor_execute", count)
    try:
        small = await indicator_sink(ctx, [obs("domain", f"n{i}.chunk.example") for i in range(10)])
        small_statements = len(statements)
        statements.clear()
        large = await indicator_sink(ctx, [obs("domain", f"m{i}.chunk.example") for i in range(50)])
        large_statements = len(statements)
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", count)
    await session.commit()
    assert small.created == 10 and large.created == 50
    assert large_statements <= small_statements + 2  # bulk statements, not one query per indicator
    assert CHUNK_SIZE == 2000


async def test_events_are_written_in_the_callers_transaction(session):
    ctx = await make_sink_context(session, "urlhaus", now=NOW)
    await indicator_sink(ctx, [obs("domain", "rollback.example")])
    await emit(session, "test.marker", entity_type="test", entity_id="1", payload={})
    await session.rollback()
    assert await events_of(session) == []
    assert (await session.execute(select(Ioc))).scalars().all() == []
