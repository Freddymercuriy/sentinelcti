"""``/regional`` API (Module 8 stage 1): registry, candidates, dictionary, items and settings."""

import datetime as dt
import uuid

import pytest
from sqlalchemy import func, select

from app.core import ssrf
from app.core.privacy import SYSTEM_PURPOSES
from app.models import (
    AuditLog,
    FeedSource,
    RegionalDictionaryTerm,
    RegionalSettings,
    RegionalSourceCandidate,
    RegionalSourceProfile,
)
from app.regional import dictionary
from app.regional.seeds import candidate_id
from tests.helpers.regional_factories import make_item, make_regional_source

RSS = {
    "key": "example_cert_rss",
    "name": "Example CERT",
    "connector": "rss",
    "config": {"url": "https://cert.example/feed/"},
    "reliability": "A",
    "source_type": "cert",
    "legal_ref": "LIA-REG-2026-01",
    "country_focus": ["UZ"],
    "language": "uz",
}


@pytest.fixture(autouse=True)
def public_dns(monkeypatch):
    async def resolve(host):
        return ["10.0.0.9"] if host.startswith("intranet") else ["93.184.216.34"]

    monkeypatch.setattr(ssrf, "system_resolve", resolve)


@pytest.fixture(autouse=True)
def fresh_matcher():
    dictionary.invalidate_cache()
    yield
    dictionary.invalidate_cache()


async def audits(session, action):
    rows = await session.execute(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id))
    return list(rows.scalars())


# --------------------------------------------------------------------------- sources


async def test_admin_registers_a_disabled_source_with_profile_and_lawful_basis(make_client, session):
    admin = await make_client("admin")
    resp = await admin.post("/api/v1/regional/sources", json=RSS)
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert (body["key"], body["connector"], body["enabled"], body["status"]) == (
        "example_cert_rss",
        "rss",
        False,
        "disabled",
    )
    assert body["connector_available"] is True  # stage 2 ships rss, html, gdelt and ransomwarelive
    assert body["config"] == {"url": "https://cert.example/feed/"}
    assert body["lawful_basis"] == "legitimate_interests" and body["lia_ref"] == "LIA-SENTINEL-001"
    assert body["purpose"] == SYSTEM_PURPOSES["regional_watch"]
    profile = body["profile"]
    assert profile["publication_policy"] == "auto"  # settings default for reliability A
    assert profile["legal_ref"] == "LIA-REG-2026-01" and profile["approved_by"] == str(admin.login.user_id)
    assert profile["source_family"] == "cert.example"

    source = await session.scalar(select(FeedSource).where(FeedSource.key == "example_cert_rss"))
    assert (source.module, source.enabled, source.interval_seconds) == ("regional", False, 3600)
    [entry] = await audits(session, "regional.source.create")
    assert entry.target_id == "example_cert_rss" and entry.details["legal_ref"] == "LIA-REG-2026-01"

    listed = (await admin.get("/api/v1/regional/sources")).json()
    assert [s["key"] for s in listed] == ["example_cert_rss"]


async def test_source_creation_validates_connector_config_and_refuses_secrets(make_client, session):
    admin = await make_client("admin")
    cases = [
        ({"config": {"url": "http://cert.example/feed/"}}, "https"),
        ({"config": {"url": "https://intranet.example/feed"}}, "non-public"),
        ({"config": {"url": "https://cert.example/feed/", "api_key": "s3cr3t-value"}}, "secret"),
        ({"connector": "telegram_web", "config": {"channel": "1bad"}}, "channel"),
        ({"connector": "onion", "config": {"base_url": "http://short.onion", "list_paths": ["/"]}}, "base_url"),
    ]
    for change, message in cases:
        resp = await admin.post("/api/v1/regional/sources", json=RSS | change)
        assert resp.status_code == 422, (change, resp.text)
        assert resp.json()["error"]["code"] == "invalid_config"
        assert message in resp.json()["error"]["message"]
        assert "s3cr3t" not in resp.text
    for change in ({"legal_ref": "x"}, {"legal_ref": None}, {"country_focus": ["RU"]}, {"interval_seconds": 60}):
        assert (await admin.post("/api/v1/regional/sources", json=RSS | change)).status_code == 422
    assert await session.scalar(select(func.count()).select_from(RegionalSourceProfile)) == 0


async def test_duplicate_keys_conflict_including_built_in_feeds(make_client):
    admin = await make_client("admin")
    assert (await admin.post("/api/v1/regional/sources", json=RSS)).status_code == 201
    assert (await admin.post("/api/v1/regional/sources", json=RSS)).status_code == 409
    assert (await admin.post("/api/v1/regional/sources", json=RSS | {"key": "nvd"})).status_code == 409


async def test_patch_updates_profile_and_config_and_resets_the_cursor(make_client, session):
    admin = await make_client("admin")
    await admin.post("/api/v1/regional/sources", json=RSS)
    source = await session.scalar(select(FeedSource).where(FeedSource.key == "example_cert_rss"))
    source.cursor = {"etag": "abc"}
    await session.commit()

    resp = await admin.patch(
        "/api/v1/regional/sources/example_cert_rss",
        json={"config": {"url": "https://cert.example/rss2/"}, "publication_policy": "review", "reliability": "B"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["profile"]["publication_policy"] == "review" and resp.json()["reliability"] == "B"
    session.expire_all()
    source = await session.scalar(select(FeedSource).where(FeedSource.key == "example_cert_rss"))
    assert source.config == {"url": "https://cert.example/rss2/"} and source.cursor == {}
    [entry] = await audits(session, "regional.source.update")
    assert set(entry.details["changes"]) == {"config", "publication_policy", "reliability"}

    bad = await admin.patch("/api/v1/regional/sources/example_cert_rss", json={"config": {"url": "ftp://x"}})
    assert bad.status_code == 422
    assert (
        await admin.patch("/api/v1/regional/sources/example_cert_rss", json={"connector": "html"})
    ).status_code == 422
    assert (await admin.patch("/api/v1/regional/sources/missing_key", json={"notes": "x"})).status_code == 404
    assert (await admin.patch("/api/v1/regional/sources/nvd", json={"notes": "x"})).status_code == 404


async def test_enabling_needs_a_registered_connector(make_client, session, monkeypatch):
    admin = await make_client("admin")
    telegram = RSS | {"key": "example_tg", "connector": "telegram_web", "config": {"channel": "example_channel"}}
    assert (await admin.post("/api/v1/regional/sources", json=telegram)).status_code == 201
    resp = await admin.post("/api/v1/regional/sources/example_tg/enable")
    assert resp.status_code == 409 and resp.json()["error"]["code"] == "connector_unavailable"

    await admin.post("/api/v1/regional/sources", json=RSS)
    resp = await admin.post("/api/v1/regional/sources/example_cert_rss/enable")
    assert resp.status_code == 200 and resp.json()["enabled"] is True
    resp = await admin.post("/api/v1/regional/sources/example_cert_rss/disable")
    assert resp.status_code == 200 and resp.json()["enabled"] is False
    assert len(await audits(session, "regional.source.enable")) == 1
    assert len(await audits(session, "regional.source.disable")) == 1


async def test_an_html_source_needs_its_selector_profile_before_enabling(make_client):
    admin = await make_client("admin")
    page = RSS | {"key": "example_cert_html", "connector": "html", "config": {"url": "https://cert.example/news/"}}
    assert (await admin.post("/api/v1/regional/sources", json=page)).status_code == 201
    resp = await admin.post("/api/v1/regional/sources/example_cert_html/enable")
    assert resp.status_code == 409 and resp.json()["error"]["code"] == "config_incomplete"

    profile = {
        "url": "https://cert.example/news/",
        "item_selector": "div.news-item",
        "link_selector": "a",
        "title_selector": "h3",
    }
    assert (
        await admin.patch("/api/v1/regional/sources/example_cert_html", json={"config": profile})
    ).status_code == 200
    resp = await admin.post("/api/v1/regional/sources/example_cert_html/enable")
    assert resp.status_code == 200 and resp.json()["enabled"] is True
    resp = await admin.patch(
        "/api/v1/regional/sources/example_cert_html", json={"config": {"url": "https://cert.example/news/"}}
    )
    assert resp.status_code == 422  # an enabled source keeps a complete profile

    bad = profile | {"item_selector": "div[["}
    resp = await admin.patch("/api/v1/regional/sources/example_cert_html", json={"config": bad})
    assert resp.status_code == 422


async def test_ransomwarelive_sources_are_keyed_and_locked_to_never_publish(make_client, session):
    admin = await make_client("admin")
    rl = {
        "key": "rl_central_asia",
        "name": "ransomware.live claims",
        "connector": "ransomwarelive",
        "config": {"countries": ["UZ", "KZ"]},
        "reliability": "C",
        "source_type": "aggregator",
        "legal_ref": "LIA-REG-2026-09",
        "country_focus": ["UZ", "KZ"],
    }
    resp = await admin.post("/api/v1/regional/sources", json=rl | {"publication_policy": "auto"})
    assert resp.status_code == 409 and resp.json()["error"]["code"] == "publication_policy_locked"

    resp = await admin.post("/api/v1/regional/sources", json=rl)
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["profile"]["publication_policy"] == "never"
    assert body["requires_key"] is True and body["integration_name"] == "ransomwarelive"

    resp = await admin.patch("/api/v1/regional/sources/rl_central_asia", json={"publication_policy": "review"})
    assert resp.status_code == 409 and resp.json()["error"]["code"] == "publication_policy_locked"
    resp = await admin.patch("/api/v1/regional/sources/rl_central_asia", json={"publication_policy": "never"})
    assert resp.status_code == 200


async def test_source_routes_follow_the_permission_matrix(make_client):
    viewer = await make_client("viewer")
    analyst = await make_client("analyst")
    assert (await viewer.get("/api/v1/regional/sources")).status_code == 200
    for client in (viewer, analyst):
        assert (await client.post("/api/v1/regional/sources", json=RSS)).status_code == 403
        assert (await client.post("/api/v1/regional/sources/example_cert_rss/enable")).status_code == 403
        assert (
            await client.post(f"/api/v1/regional/candidates/{candidate_id('uzcert_rss')}/reject", json={"note": "no"})
        ).status_code == 403


# --------------------------------------------------------------------------- candidates


async def test_candidates_are_listed_and_filtered_by_status(make_client):
    viewer = await make_client("viewer")
    body = (await viewer.get("/api/v1/regional/candidates")).json()
    assert len(body) == 29 and {c["status"] for c in body} == {"proposed"}
    assert not any(c["connector"] == "onion" for c in body)
    assert (await viewer.get("/api/v1/regional/candidates?status=approved")).json() == []
    assert (await viewer.get("/api/v1/regional/candidates?status=bogus")).status_code == 422


async def test_approving_a_candidate_creates_a_disabled_source(make_client, session):
    admin = await make_client("admin")
    cid = candidate_id("uzcert_rss")
    assert (await admin.post(f"/api/v1/regional/candidates/{cid}/approve", json={})).status_code == 422

    resp = await admin.post(f"/api/v1/regional/candidates/{cid}/approve", json={"legal_ref": "LIA-REG-2026-02"})
    assert resp.status_code == 200, resp.text
    candidate = resp.json()
    assert (candidate["status"], candidate["source_key"]) == ("approved", "uzcert_rss")
    assert candidate["decided_by"] == str(admin.login.user_id)

    [source] = (await admin.get("/api/v1/regional/sources")).json()
    assert (source["key"], source["connector"], source["enabled"], source["reliability"]) == (
        "uzcert_rss",
        "rss",
        False,
        "A",
    )
    assert source["config"] == {"url": "https://uzcert.uz/feed/"}
    assert source["profile"]["country_focus"] == ["UZ"] and source["profile"]["language"] == "uz"
    assert source["profile"]["legal_ref"] == "LIA-REG-2026-02" and source["profile"]["source_family"] == "uzcert.uz"
    [entry] = await audits(session, "regional.candidate.approve")
    assert entry.details["source_key"] == "uzcert_rss"

    again = await admin.post(f"/api/v1/regional/candidates/{cid}/approve", json={"legal_ref": "LIA-REG-2026-02"})
    assert again.status_code == 409


async def test_approval_overrides_and_connector_defaults(make_client):
    admin = await make_client("admin")
    gdelt = await admin.post(
        f"/api/v1/regional/candidates/{candidate_id('gdelt')}/approve",
        json={"legal_ref": "LIA-REG-2026-03", "reliability": "D", "publication_policy": "review", "key": "gdelt_ca"},
    )
    assert gdelt.status_code == 200, gdelt.text
    rwl = await admin.post(
        f"/api/v1/regional/candidates/{candidate_id('ransomwarelive')}/approve", json={"legal_ref": "LIA-REG-2026-04"}
    )
    assert rwl.status_code == 200
    html = await admin.post(
        f"/api/v1/regional/candidates/{candidate_id('csec_html')}/approve",
        json={"legal_ref": "LIA-REG-2026-05", "config": {"url": "https://csec.uz/uz/news", "item_selector": "article"}},
    )
    assert html.status_code == 200
    sources = {s["key"]: s for s in (await admin.get("/api/v1/regional/sources")).json()}
    assert sources["gdelt_ca"]["config"]["countries"] == ["UZ", "KZ", "KG", "TI", "TX"]
    assert (
        sources["gdelt_ca"]["reliability"] == "D" and sources["gdelt_ca"]["profile"]["publication_policy"] == "review"
    )
    assert sources["ransomwarelive"]["config"] == {"countries": ["UZ", "KZ", "KG", "TJ", "TM"]}
    assert sources["csec_html"]["config"]["item_selector"] == "article"


async def test_rejecting_a_candidate_needs_a_note(make_client, session):
    admin = await make_client("admin")
    cid = candidate_id("thehackernews_rss")
    assert (await admin.post(f"/api/v1/regional/candidates/{cid}/reject", json={})).status_code == 422
    resp = await admin.post(f"/api/v1/regional/candidates/{cid}/reject", json={"note": "duplicates other news feeds"})
    assert resp.status_code == 200 and resp.json()["status"] == "rejected"
    assert resp.json()["decision_note"] == "duplicates other news feeds"
    assert (await admin.post(f"/api/v1/regional/candidates/{cid}/reject", json={"note": "again"})).status_code == 409
    assert (
        await admin.post(f"/api/v1/regional/candidates/{uuid.uuid4()}/reject", json={"note": "x"})
    ).status_code == 404
    assert len(await audits(session, "regional.candidate.reject")) == 1
    candidate = await session.get(RegionalSourceCandidate, cid)
    assert candidate.status == "rejected"


# --------------------------------------------------------------------------- dictionary


async def test_dictionary_list_filters(make_client):
    viewer = await make_client("viewer")
    page = (await viewer.get("/api/v1/regional/dictionary?kind=city&country=KG&limit=200")).json()
    assert {t["value"] for t in page["items"]} >= {"Bishkek", "Osh", "Jalal-Abad"}
    assert {t["country"] for t in page["items"]} == {"KG"} and all(t["seeded"] for t in page["items"])
    found = (await viewer.get("/api/v1/regional/dictionary?q=lynx")).json()["items"]
    assert {t["value"] for t in found} == {"Silent Lynx", "TAG-193"}  # value or alias

    first = await viewer.get("/api/v1/regional/dictionary?limit=50")
    second = await viewer.get(f"/api/v1/regional/dictionary?limit=50&cursor={first.json()['next_cursor']}")
    ids = [t["id"] for t in first.json()["items"]] + [t["id"] for t in second.json()["items"]]
    assert len(ids) == len(set(ids)) == 100


async def test_analysts_curate_terms_and_seeded_terms_are_disabled_not_deleted(make_client, session):
    analyst = await make_client("analyst")
    resp = await analyst.post(
        "/api/v1/regional/dictionary",
        json={"kind": "keyword", "value": "Kiberxavfsizlik", "country": "UZ", "weight": 15, "lang": "uz"},
    )
    assert resp.status_code == 201, resp.text
    term = resp.json()
    assert (term["normalized"], term["script"], term["seeded"]) == ("kiberxavfsizlik", "latn", False)
    assert term["created_by"] == str(analyst.login.user_id)
    dup = await analyst.post(
        "/api/v1/regional/dictionary", json={"kind": "keyword", "value": "KIBERXAVFSIZLIK", "country": "UZ"}
    )
    assert dup.status_code == 409

    no_ref = await analyst.post("/api/v1/regional/dictionary", json={"kind": "actor", "value": "Example Panda"})
    assert no_ref.status_code == 422
    actor = await analyst.post(
        "/api/v1/regional/dictionary",
        json={"kind": "actor", "value": "Example Panda", "source_ref": "https://vendor.example/report", "weight": 40},
    )
    assert actor.status_code == 201

    patched = await analyst.patch(
        f"/api/v1/regional/dictionary/{term['id']}", json={"weight": 25, "aliases": ["Kiber xavfsizlik"]}
    )
    assert patched.status_code == 200 and patched.json()["weight"] == 25
    assert (await analyst.patch(f"/api/v1/regional/dictionary/{term['id']}", json={"kind": "city"})).status_code == 422
    assert (await analyst.delete(f"/api/v1/regional/dictionary/{term['id']}")).status_code == 204
    assert await session.get(RegionalDictionaryTerm, uuid.UUID(term["id"])) is None

    seeded = await session.scalar(select(RegionalDictionaryTerm).where(RegionalDictionaryTerm.value == "Tashkent"))
    resp = await analyst.delete(f"/api/v1/regional/dictionary/{seeded.id}")
    assert resp.status_code == 409 and resp.json()["error"]["code"] == "seeded_term"
    assert (await analyst.patch(f"/api/v1/regional/dictionary/{seeded.id}", json={"enabled": False})).status_code == 200

    actions = [a.action for a in (await session.execute(select(AuditLog).order_by(AuditLog.id))).scalars()]
    assert actions.count("regional.dictionary.create") == 2
    assert actions.count("regional.dictionary.update") == 2 and actions.count("regional.dictionary.delete") == 1

    viewer = await make_client("viewer")
    assert (await viewer.post("/api/v1/regional/dictionary", json={"kind": "keyword", "value": "x"})).status_code == 403


async def test_dictionary_test_endpoint_matches_without_storing(make_client, session, caplog):
    viewer = await make_client("viewer")
    text = "Toshkentdagi banklar mijozlariga fishing: a.karimov@pochta.example.uz"
    audit_rows = await session.scalar(select(func.count()).select_from(AuditLog))
    resp = await viewer.post("/api/v1/regional/dictionary/test", json={"text": text})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["scores"]["UZ"] >= 40 and body["relevant"] is True and body["threshold"] == 40
    [match] = [m for m in body["matches"] if m["kind"] == "city"]
    assert (match["value"], match["matched"], match["span"]) == ("Toshkent", "Toshkentdagi", [0, 12])
    assert "a.karimov" not in caplog.text
    assert await session.scalar(select(func.count()).select_from(AuditLog)) == audit_rows
    assert (await viewer.post("/api/v1/regional/dictionary/test", json={"text": "x" * 5001})).status_code == 422


async def test_the_matcher_follows_dictionary_edits(make_client, session):
    admin = await make_client("admin")
    before = (await admin.post("/api/v1/regional/dictionary/test", json={"text": "Exampleville"})).json()
    assert before["matches"] == []
    await admin.post(
        "/api/v1/regional/dictionary", json={"kind": "city", "value": "Exampleville", "country": "TM", "weight": 30}
    )
    after = (await admin.post("/api/v1/regional/dictionary/test", json={"text": "Exampleville"})).json()
    assert after["scores"] == {"TM": 30} and after["relevant"] is False


# --------------------------------------------------------------------------- items


async def test_items_are_listed_masked_with_filters_and_keyset_pages(make_client, session):
    alpha = await make_regional_source(session, "alpha_rss")
    beta = await make_regional_source(session, "beta_rss")
    base_time = dt.datetime(2026, 12, 1, tzinfo=dt.UTC)
    for i in range(5):
        await make_item(
            session, alpha, title=f"Alpha {i}", fetched_at=base_time + dt.timedelta(hours=i), countries=["UZ"]
        )
    await make_item(session, beta, title="Beta", fetched_at=base_time, status="needs_review", countries=["KZ"])
    await session.commit()
    viewer = await make_client("viewer")

    page = (await viewer.get("/api/v1/regional/items?limit=2")).json()
    assert [i["title"] for i in page["items"]] == ["Alpha 4", "Alpha 3"] and page["next_cursor"]
    nxt = (await viewer.get(f"/api/v1/regional/items?limit=2&cursor={page['next_cursor']}")).json()
    assert [i["title"] for i in nxt["items"]] == ["Alpha 2", "Alpha 1"]
    assert set(page["items"][0]) == {
        "id", "source_key", "title", "snippet", "canonical_url", "language", "published_at", "fetched_at",
        "last_seen_at", "status", "countries", "category", "severity", "contains_personal_data", "redaction_counts",
    }  # fmt: skip

    by_source = (await viewer.get("/api/v1/regional/items?source=beta_rss")).json()["items"]
    assert [i["title"] for i in by_source] == ["Beta"] and by_source[0]["source_key"] == "beta_rss"
    assert [i["title"] for i in (await viewer.get("/api/v1/regional/items?status=needs_review")).json()["items"]] == [
        "Beta"
    ]
    assert len((await viewer.get("/api/v1/regional/items?country=UZ")).json()["items"]) == 5
    since = (base_time + dt.timedelta(hours=3)).isoformat().replace("+00:00", "Z")
    assert len((await viewer.get(f"/api/v1/regional/items?since={since}")).json()["items"]) == 2
    assert (await viewer.get("/api/v1/regional/items?country=RU")).status_code == 422
    assert (await viewer.get("/api/v1/regional/items?cursor=@@@")).status_code == 422


# --------------------------------------------------------------------------- settings

SETTINGS = {
    "publication_policy_by_reliability": {
        "A": "auto", "B": "auto", "C": "auto_labeled", "D": "review", "E": "review", "F": "never",
    },
    "thresholds": {"immediate_min_severity": "critical", "region_min_score": 50},
    "digest": {"time": "08:30", "timezone": "Asia/Almaty", "enabled": True},
    "global_critical_enabled": False,
    "llm": {"enabled": True, "telegram_content_allowed": False, "daily_budget_usd": 5},
}  # fmt: skip


async def test_settings_read_and_replace(make_client, session):
    viewer = await make_client("viewer")
    current = (await viewer.get("/api/v1/regional/settings")).json()
    assert current["llm"] == {
        "enabled": False,
        "telegram_content_allowed": False,
        "daily_budget_usd": 0,
        "telegram_legal_ref": None,
    }
    assert (await viewer.put("/api/v1/regional/settings", json=SETTINGS)).status_code == 403

    admin = await make_client("admin")
    resp = await admin.put("/api/v1/regional/settings", json=SETTINGS)
    assert resp.status_code == 200, resp.text
    assert resp.json()["thresholds"] == {"immediate_min_severity": "critical", "region_min_score": 50}
    assert resp.json()["updated_by"] == str(admin.login.user_id)
    row = await session.get(RegionalSettings, 1)
    assert row.digest["timezone"] == "Asia/Almaty" and row.global_critical_enabled is False
    [entry] = await audits(session, "regional.settings.update")
    assert set(entry.details["changes"]) >= {"thresholds", "digest", "global_critical_enabled", "llm"}

    for broken in (
        SETTINGS | {"publication_policy_by_reliability": {"A": "auto"}},
        SETTINGS | {"digest": {"time": "25:00", "timezone": "Asia/Tashkent", "enabled": True}},
        SETTINGS | {"digest": {"time": "09:00", "timezone": "Mars/Base", "enabled": True}},
        SETTINGS | {"thresholds": {"immediate_min_severity": "urgent", "region_min_score": 40}},
        SETTINGS | {"extra": 1},
    ):
        assert (await admin.put("/api/v1/regional/settings", json=broken)).status_code == 422


async def test_allowing_telegram_content_into_an_llm_needs_a_legal_ref(make_client, session):
    admin = await make_client("admin")
    allow = SETTINGS | {"llm": {"enabled": True, "telegram_content_allowed": True, "daily_budget_usd": 5}}
    resp = await admin.put("/api/v1/regional/settings", json=allow)
    assert resp.status_code == 422 and resp.json()["error"]["code"] == "legal_ref_required"

    resp = await admin.put("/api/v1/regional/settings", json=allow | {"legal_ref": "LEGAL-TG-2027-01"})
    assert resp.status_code == 200
    assert resp.json()["llm"]["telegram_content_allowed"] is True
    assert resp.json()["llm"]["telegram_legal_ref"] == "LEGAL-TG-2027-01"
    [entry] = await audits(session, "regional.settings.telegram_content_allowed")
    assert entry.details == {"allowed": True, "legal_ref": "LEGAL-TG-2027-01"}

    # keeping it on needs no new reference; switching it off clears the reference and is audited too
    assert (await admin.put("/api/v1/regional/settings", json=allow)).json()["llm"]["telegram_legal_ref"] == (
        "LEGAL-TG-2027-01"
    )
    off = (await admin.put("/api/v1/regional/settings", json=SETTINGS)).json()
    assert off["llm"]["telegram_content_allowed"] is False and off["llm"]["telegram_legal_ref"] is None
    assert len(await audits(session, "regional.settings.telegram_content_allowed")) == 2
