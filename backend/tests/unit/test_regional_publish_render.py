"""Telegram post rendering: escaping, allowed tags, defanging, the single safe link, the 4096 limit after entity
parsing (hypothesis with hostile strings: HTML, entities, RTL marks, surrogates, very long text) and the digest."""

from __future__ import annotations

import datetime as dt
import re
from html.parser import HTMLParser

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from app.outputs.channels.telegram import MAX_TEXT, alert_html, visible_length, visible_text
from app.regional.publish.render import (
    DigestEntry,
    PostView,
    defang_text,
    render_digest,
    render_post,
    safe_source_url,
)
from tests.helpers.outputs_factories import sample_message

ALLOWED_TAGS = {"b", "i", "a"}
HOSTILE = st.one_of(
    st.text(max_size=6000),
    st.sampled_from(
        [
            "<script>alert(1)</script>",
            '<a href="javascript:alert(1)">x</a>',
            "&lt;b&gt; &amp;amp; &#x3C; &nbsp; &copy;",
            "‮evil‬ ‏ RTL ؜",
            "</b></i><b><i>",
            '" onmouseover="x',
            "visit http://evil.example/payload.exe or 10.0.0.1 and evil.example",
            "😀" * 3000,
            "x" * 10000,
        ]
    ),
)


class _Checker(HTMLParser):
    """Strict structural check: only allowed tags, balanced, ``a`` only with an http(s) href."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[str] = []
        self.tags: set[str] = set()
        self.links: list[str] = []

    def handle_starttag(self, tag, attrs):
        self.tags.add(tag)
        assert tag in ALLOWED_TAGS, tag
        if tag == "a":
            assert len(attrs) == 1 and attrs[0][0] == "href"
            assert attrs[0][1].startswith(("https://", "http://"))
            self.links.append(attrs[0][1])
        else:
            assert attrs == []
        self.stack.append(tag)

    def handle_endtag(self, tag):
        assert self.stack and self.stack[-1] == tag, (self.stack, tag)
        self.stack.pop()


def check_markup(markup: str) -> _Checker:
    checker = _Checker()
    checker.feed(markup)
    checker.close()
    assert checker.stack == []
    # every & starts one of the entities Telegram supports
    for match in re.finditer(r"&", markup):
        assert re.match(r"&(lt|gt|amp|quot);", markup[match.start() :]), markup[match.start() : match.start() + 10]
    return checker


def view(**kw) -> PostView:
    values = {
        "severity": "high",
        "category": "ransomware",
        "countries": ["UZ"],
        "sectors": ["banking"],
        "is_claim": False,
        "confidence": 0.72,
        "source_count": 3,
        "independent_source_count": 2,
        "summary_uz": "Bank tizimiga hujum qayd etildi.",
        "decision": "auto",
    }
    values.update(kw)
    return PostView(**values)


@settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(summary=HOSTILE, victim=HOSTILE, sector=HOSTILE, url=HOSTILE, cve=HOSTILE)
def test_hostile_input_stays_valid_and_within_the_limit(summary, victim, sector, url, cve):
    markup = render_post(
        view(
            summary_uz=summary,
            victim=victim or None,
            sectors=[sector],
            cves=[cve],
            source_url=safe_source_url(url),
            is_claim=True,
            decision="auto_labeled",
            update=True,
        )
    )
    checker = check_markup(markup)
    assert len(checker.links) <= 1
    assert 1 <= visible_length(markup) <= MAX_TEXT


@settings(max_examples=50, deadline=None)
@given(summaries=st.lists(HOSTILE, min_size=1, max_size=60))
def test_hostile_digest_stays_valid_and_within_the_limit(summaries):
    entries = [
        DigestEntry(severity="medium", category="data_leak", countries=["KZ"], summary_uz=s, is_claim=bool(i % 2))
        for i, s in enumerate(summaries)
    ]
    markup = render_digest(dt.date(2026, 12, 6), entries)
    check_markup(markup)
    assert visible_length(markup) <= MAX_TEXT


def test_long_summary_is_cut_with_an_ellipsis_and_never_splits_a_surrogate_pair():
    markup = render_post(view(summary_uz="😀" * 5000))
    assert visible_length(markup) <= MAX_TEXT
    assert "…" in markup
    markup.encode("utf-16-le")  # no lone surrogate


def test_post_content_labels_hashtags_and_link():
    markup = render_post(
        view(
            is_claim=True, decision="auto_labeled", source_url="https://cert.example/advisory/1", countries=["UZ", "KZ"]
        )
    )
    check_markup(markup)
    assert "Da'vo" in markup and "Avtomatik e'lon" in markup
    assert "#UZ #KZ #ransomware" in markup
    assert '<a href="https://cert.example/advisory/1">Manba</a>' in markup
    assert "72%" in markup and "Manbalar:</b> 3" in markup
    assert "Soha:</b> bank va moliya" in markup  # sector + country, no organization


def test_victim_is_shown_only_when_given():
    assert "Tashkilot" not in render_post(view())
    assert "Tashkilot:</b> Example Bank" in render_post(view(victim="Example Bank"))


def test_body_urls_domains_and_ips_are_defanged():
    markup = render_post(view(summary_uz="See https://evil.example/x and 203.0.113.5 or bad-domain.uz now"))
    assert "hxxps://evil[.]example/x" in markup
    assert "203[.]0[.]113[.]5" in markup and "bad-domain[.]uz" in markup
    assert "https://evil" not in markup


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("http://a.example/b", "hxxp://a[.]example/b"),
        ("hxxp://a[.]example", "hxxp://a[.]example"),
        ("1.2.3.4", "1[.]2[.]3[.]4"),
        ("O'zbekiston. Toshkent", "O'zbekiston. Toshkent"),
        ("version 1.2", "version 1.2"),
    ],
)
def test_defang_text(text, expected):
    assert defang_text(text) == expected


@pytest.mark.parametrize(
    "url",
    [
        "http://abcdefghijklmnop.onion/leak",
        "https://files.example/dump.zip",
        "https://files.example/setup.EXE",
        "javascript:alert(1)",
        "ftp://files.example/x",
        "https://user:pw@news.example/x",
        "https://news.example/a b",
        "",
        None,
    ],
)
def test_onion_download_and_unsafe_urls_are_never_linked(url):
    assert safe_source_url(url) is None


def test_safe_source_url_keeps_ordinary_article_links():
    assert safe_source_url("https://t.me/example_channel/42") == "https://t.me/example_channel/42"
    assert safe_source_url("https://cert.example/advisory.pdf") == "https://cert.example/advisory.pdf"


def test_digest_counts_what_does_not_fit():
    entries = [
        DigestEntry(severity="low", category="phishing_fraud", countries=["UZ"], summary_uz="x" * 400, is_claim=False)
        for _ in range(80)
    ]
    markup = render_digest(dt.date(2026, 12, 6), entries)
    assert "80 ta hodisa" in markup and "va yana" in markup
    assert visible_length(markup) <= MAX_TEXT


def test_digest_entries_carry_claim_unverified_and_confidence():
    entry = DigestEntry(
        severity="medium", category="data_leak", countries=["KZ"], summary_uz=None, is_claim=True,
        unverified=True, confidence=0.6,
    )  # fmt: skip
    markup = render_digest(dt.date(2026, 12, 6), [entry])
    check_markup(markup)
    line = visible_text(markup).splitlines()[3]
    assert "da'vo" in line and "tasdiqlanmagan" in line and "60%" in line
    plain = render_digest(dt.date(2026, 12, 6), [DigestEntry("low", "phishing_fraud", ["UZ"], None, False)])
    assert "tasdiqlanmagan" not in plain and "%" not in plain


def test_alert_html_is_escaped_and_bounded():
    message = sample_message()
    markup = alert_html(message)
    check_markup(markup)
    assert visible_length(markup) <= MAX_TEXT
