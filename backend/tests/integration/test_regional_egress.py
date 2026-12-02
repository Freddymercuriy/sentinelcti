"""``python -m app.cli egress-allowlist``: the egress proxy's FQDN list from the enabled regional sources."""

import argparse

from app import cli
from app.regional.egress import STATIC_HOSTS, egress_hosts
from tests.helpers.regional_factories import make_regional_source


async def test_allowlist_holds_enabled_source_hosts_and_the_static_api_hosts(session):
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

    assert hosts == sorted({"cert.example", "cdn.cert.example", "news.example", *STATIC_HOSTS})
    assert STATIC_HOSTS == {"api.gdeltproject.org", "api-pro.ransomware.live"}


async def test_the_cli_prints_one_host_per_line(session, capsys):
    await make_regional_source(session, "cert_rss", config={"url": "https://cert.example/feed/"})
    await session.commit()

    assert "egress-allowlist" in cli.COMMANDS
    assert await cli.COMMANDS["egress-allowlist"](argparse.Namespace()) == 0  # main() wraps it in asyncio.run

    assert capsys.readouterr().out.splitlines() == ["api-pro.ransomware.live", "api.gdeltproject.org", "cert.example"]
