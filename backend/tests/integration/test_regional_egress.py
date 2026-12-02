"""``python -m app.cli egress-allowlist``: the egress proxy's FQDN list from the enabled regional sources."""

import argparse

from app import cli
from app.regional.egress import STATIC_HOSTS, egress_hosts
from tests.helpers.regional_factories import make_regional_source


async def test_allowlist_holds_enabled_source_hosts_and_only_the_api_hosts_in_use(session):
    await make_regional_source(
        session, "cert_rss", config={"url": "https://cert.example/feed/", "allowed_hosts": ["cdn.cert.example"]}
    )
    await make_regional_source(session, "news_html", connector="html", config={"url": "https://News.Example./sec"})
    await make_regional_source(session, "dup_rss", config={"url": "https://cert.example/other.xml"})
    await make_regional_source(session, "off_rss", enabled=False, config={"url": "https://disabled.example/rss"})
    await make_regional_source(session, "gdelt_ca", connector="gdelt", config={"query": "ransomware"})
    await make_regional_source(session, "onion_x", connector="onion", config={"base_url": f"http://{'a' * 56}.onion/"})
    await session.commit()

    hosts = await egress_hosts(session)

    # gdelt is enabled, ransomware.live is not used by any enabled source: least privilege leaves its host out.
    assert hosts == sorted({"cert.example", "cdn.cert.example", "news.example", "api.gdeltproject.org"})
    assert STATIC_HOSTS == {"api.gdeltproject.org", "api-pro.ransomware.live", "t.me"}


async def test_an_api_host_is_listed_only_while_an_enabled_source_uses_it(session):
    await make_regional_source(session, "rl_ca", connector="ransomwarelive", enabled=False, config={})
    await session.commit()
    assert await egress_hosts(session) == []

    await make_regional_source(session, "rl_ca2", connector="ransomwarelive", config={})
    await session.commit()
    assert await egress_hosts(session) == ["api-pro.ransomware.live"]


async def test_the_cli_prints_one_host_per_line(session, capsys):
    await make_regional_source(session, "cert_rss", config={"url": "https://cert.example/feed/"})
    await session.commit()

    assert "egress-allowlist" in cli.COMMANDS
    assert await cli.COMMANDS["egress-allowlist"](argparse.Namespace()) == 0  # main() wraps it in asyncio.run

    assert capsys.readouterr().out.splitlines() == ["cert.example"]


async def test_the_bot_api_host_is_listed_only_with_an_enabled_telegram_channel(session):
    from app.models import NotificationChannel

    channel = NotificationChannel(type="telegram", name="Feed", enabled=False, config={"chat_id": "@example_channel"})
    session.add(channel)
    await session.flush()
    assert "api.telegram.org" not in await egress_hosts(session)
    channel.enabled = True
    await session.flush()
    assert "api.telegram.org" in await egress_hosts(session)


async def test_the_telegram_cdn_is_listed_only_while_image_analysis_is_on(session):
    from app.models import RegionalSettings

    await make_regional_source(session, "tg_web", connector="telegram_web", config={"username": "example_channel"})
    await session.commit()
    assert await egress_hosts(session) == ["t.me"]

    row = await session.get(RegionalSettings, 1)
    row.media = {"enabled": True, "vision_enabled": False}
    await session.commit()
    assert await egress_hosts(session) == ["cdn1.telesco.pe", "cdn2.telesco.pe", "cdn3.telesco.pe",
                                           "cdn4.telesco.pe", "cdn5.telesco.pe", "t.me"]  # fmt: skip
