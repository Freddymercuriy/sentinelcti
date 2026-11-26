"""ATT&CK catalogue sync: download the enterprise-attack bundle and upsert attack_techniques."""

import copy

import httpx
import pytest
import respx
from sqlalchemy import select

from app.core.http import OutboundHTTPError, ResponseTooLarge
from app.models import AttackTechnique
from app.vulns import attack
from tests.helpers.vulns_factories import load_fixture


async def catalogue(session):
    session.expire_all()
    return {row.id: row for row in (await session.execute(select(AttackTechnique))).scalars()}


async def _no_sleep(_seconds):
    return None


@respx.mock
async def test_the_bundle_is_downloaded_with_a_raised_size_cap_and_stored(session, settings_env):
    settings_env(http_max_response_bytes=4096)  # the default cap must not apply (live bundle is ~55 MB)
    route = respx.get(attack.ATTACK_URL).mock(return_value=httpx.Response(200, json=load_fixture("attack_bundle.json")))

    result = await attack.sync_attack(sleep=_no_sleep)

    assert route.called
    assert (result.fetched, result.created, result.updated, result.rejected) == (6, 6, 0, 0)
    rows = await catalogue(session)
    assert sorted(rows) == ["T1066", "T1078", "T1153", "T1190", "T1566", "T1566.001"]
    sub = rows["T1566.001"]
    assert (sub.name, sub.tactics, sub.is_subtechnique, sub.deprecated) == (
        "Spearphishing Attachment",
        ["initial-access"],
        True,
        False,
    )
    assert (sub.url, sub.attack_version) == ("https://attack.mitre.org/techniques/T1566/001", "2.2")
    assert rows["T1078"].tactics == ["stealth", "persistence", "privilege-escalation", "initial-access"]
    assert rows["T1066"].deprecated and rows["T1153"].deprecated and not rows["T1190"].deprecated


@respx.mock
async def test_a_resync_updates_changed_techniques_and_never_deletes(session):
    first = load_fixture("attack_bundle.json")
    respx.get(attack.ATTACK_URL).mock(return_value=httpx.Response(200, json=first))
    await attack.sync_attack(sleep=_no_sleep)

    second = copy.deepcopy(first)
    by_id = {
        ref["external_id"]: o
        for o in second["objects"]
        for ref in o.get("external_references", [])
        if ref.get("source_name") == "mitre-attack"
    }
    by_id["T1566"]["name"] = "Phishing (renamed)"
    by_id["T1566"]["x_mitre_version"] = "2.9"
    by_id["T1190"]["revoked"] = True
    second["objects"].remove(by_id["T1153"])  # gone from the bundle: kept in the catalogue
    newcomer = copy.deepcopy(by_id["T1566.001"])
    newcomer["external_references"][0].update(
        external_id="T1566.004", url="https://attack.mitre.org/techniques/T1566/004"
    )
    newcomer["name"] = "Spearphishing Voice"
    second["objects"].append(newcomer)
    respx.get(attack.ATTACK_URL).mock(return_value=httpx.Response(200, json=second))

    result = await attack.sync_attack(sleep=_no_sleep)

    assert (result.fetched, result.created, result.updated) == (6, 1, 2)
    rows = await catalogue(session)
    assert len(rows) == 7 and rows["T1153"].name == "Source"
    assert (rows["T1566"].name, rows["T1566"].attack_version) == ("Phishing (renamed)", "2.9")
    assert rows["T1190"].deprecated and rows["T1566.004"].name == "Spearphishing Voice"


@respx.mock
async def test_download_problems_raise_and_store_nothing(session, monkeypatch):
    respx.get(attack.ATTACK_URL).mock(return_value=httpx.Response(503))
    with pytest.raises(OutboundHTTPError):
        await attack.sync_attack(sleep=_no_sleep)

    monkeypatch.setattr(attack, "MAX_BUNDLE_BYTES", 1024)
    respx.get(attack.ATTACK_URL).mock(return_value=httpx.Response(200, json=load_fixture("attack_bundle.json")))
    with pytest.raises(ResponseTooLarge):
        await attack.sync_attack(sleep=_no_sleep)
    assert await catalogue(session) == {}
