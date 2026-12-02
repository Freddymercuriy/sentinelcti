"""RIPE delegated-extended parsing, IP -> country lookup and the (disabled by default) refresh."""

import datetime as dt
import ipaddress

import httpx
import pytest
import respx
from sqlalchemy import func, select

from app.models import IpCountryRange
from app.regional import ipcountry

FIXTURE = """\
# synthetic sample in the RIPE NCC delegated-extended format (documentation ranges only)
2|ripencc|20261201|9|19830705|20261201|+0100
ripencc|*|ipv4|*|5|summary
ripencc|*|ipv6|*|2|summary
ripencc|*|asn|*|1|summary
ripencc|UZ|ipv4|198.51.100.0|256|20050630|allocated|aaaa-1
ripencc|KZ|ipv4|203.0.113.0|192|20070101|assigned|aaaa-2
ripencc|KG|ipv6|2001:db8:100::|40|20120101|allocated|aaaa-3
ripencc|TJ|asn|65536|1|20100101|allocated|aaaa-4
ripencc|RU|ipv4|192.0.2.0|256|20000101|allocated|aaaa-5
ripencc|TM|ipv4|192.0.2.0|64|20000101|reserved|aaaa-6
ripencc||ipv4|100.64.0.0|1024||available|
ripencc|TJ|ipv4|bad-address|256|20000101|allocated|aaaa-7
ripencc|TM|ipv6|2001:db8:200::|48|20150101|allocated|aaaa-8
"""


def test_parser_keeps_only_allocated_ranges_of_the_five_countries():
    parsed = ipcountry.parse_delegated(FIXTURE.splitlines())
    assert parsed.source_date == dt.date(2026, 12, 1)
    assert [(str(net), country) for net, country in parsed.ranges] == [
        ("198.51.100.0/24", "UZ"),
        ("203.0.113.0/25", "KZ"),  # 192 addresses are not one CIDR block
        ("203.0.113.128/26", "KZ"),
        ("2001:db8:100::/40", "KG"),
        ("2001:db8:200::/48", "TM"),
    ]
    assert parsed.skipped == 1  # the malformed line


def test_parser_requires_a_header():
    with pytest.raises(ipcountry.InvalidDelegatedFile):
        ipcountry.parse_delegated(["ripencc|UZ|ipv4|198.51.100.0|256|20050630|allocated|x"])


async def _load(session):
    parsed = ipcountry.parse_delegated(FIXTURE.splitlines())
    await ipcountry.replace_ranges(session, parsed)
    await session.commit()


async def test_lookup_country_uses_the_most_specific_range(session):
    await _load(session)
    session.add(IpCountryRange(cidr="198.51.100.128/25", country="KZ", source_date=dt.date(2026, 12, 1)))
    await session.commit()
    assert await ipcountry.lookup_country(session, "198.51.100.10") == "UZ"
    assert await ipcountry.lookup_country(session, "198.51.100.200") == "KZ"
    assert await ipcountry.lookup_country(session, "2001:db8:1ff:ffff::1") == "KG"
    assert await ipcountry.lookup_country(session, "192.0.2.1") is None
    assert await ipcountry.lookup_country(session, "not-an-ip") is None
    assert await ipcountry.lookup_country(session, ipaddress.ip_address("203.0.113.130")) == "KZ"


async def test_replace_ranges_swaps_the_whole_table(session):
    await _load(session)
    smaller = ipcountry.ParsedRanges(
        source_date=dt.date(2026, 12, 2), ranges=[(ipaddress.ip_network("198.51.100.0/24"), "UZ")], skipped=0
    )
    assert await ipcountry.replace_ranges(session, smaller) == 1
    await session.commit()
    rows = (await session.execute(select(IpCountryRange.country, IpCountryRange.source_date))).all()
    assert rows == [("UZ", dt.date(2026, 12, 2))]


async def test_refresh_is_disabled_by_default_and_never_fetches(session, settings_env):
    with respx.mock(assert_all_called=False) as router:
        route = router.get(url__startswith="https://ftp.ripe.net/")
        with pytest.raises(ipcountry.IpCountryDisabled):
            await ipcountry.refresh(session)
        assert not route.called
    assert await session.scalar(select(func.count()).select_from(IpCountryRange)) == 0


async def test_refresh_loads_the_file_when_enabled(session, settings_env):
    settings_env(regional_ipcountry_enabled=True)
    with respx.mock() as router:
        router.get("https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest").mock(
            return_value=httpx.Response(200, text=FIXTURE)
        )
        count = await ipcountry.refresh(session)
    await session.commit()
    assert count == 5
    assert await ipcountry.lookup_country(session, "203.0.113.5") == "KZ"


def test_the_refresh_task_is_not_scheduled():
    from app.regional import tasks

    scheduled = {entry["task"] for entry in tasks.BEAT_SCHEDULE.values()}
    assert "sentinel.regional.refresh_ip_country" not in scheduled  # Stage 2 schedules process_pending only
    assert tasks.refresh_ip_country.name == "sentinel.regional.refresh_ip_country"
