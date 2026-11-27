"""Breach descriptions are HIBP HTML: only a small allowlist survives, links are http(s) and get rel=noopener."""

from __future__ import annotations

import pytest

from app.exposure.catalog import sanitize_description
from tests.helpers.exposure_factories import load_fixture


def test_hibp_description_keeps_emphasis_and_links_with_safe_rel():
    cleaned = sanitize_description(load_fixture("hibp_breach_adobe.json")["Description"])

    assert "<em>encrypted</em>" in cleaned
    assert (
        '<a href="http://www.troyhunt.com/2013/11/adobe-credentials-and-serious.html" rel="noopener noreferrer">'
        "disclosed much about the passwords</a>"
    ) in cleaned
    assert "target=" not in cleaned


def test_allowed_tags_and_link_title_survive():
    html = '<p><b>b</b> <strong>s</strong> <i>i</i><br><a href="https://x.example/" title="t">l</a></p>'

    assert sanitize_description(html) == (
        '<p><b>b</b> <strong>s</strong> <i>i</i><br><a href="https://x.example/" title="t" rel="noopener noreferrer">'
        "l</a></p>"
    )


@pytest.mark.parametrize(
    ("html", "expected"),
    [
        ("<script>alert(1)</script>Hi", "Hi"),
        ('<img src="x" onerror="alert(1)">Hi', "Hi"),
        ('<b onclick="alert(1)" style="color:red">Hi</b>', "<b>Hi</b>"),
        ('<iframe src="https://evil.example"></iframe><div><span>Hi</span></div>', "Hi"),
        ('<a href="javascript:alert(1)">x</a>', '<a rel="noopener noreferrer">x</a>'),
        ('<a href="data:text/html;base64,PHNjcmlwdD4=">x</a>', '<a rel="noopener noreferrer">x</a>'),
        ('<a href="mailto:privacy@example.com">x</a>', '<a rel="noopener noreferrer">x</a>'),
        ('<a href="/FAQs#SensitiveBreach">x</a>', '<a rel="noopener noreferrer">x</a>'),
        ('<a href="//evil.example/x">x</a>', '<a rel="noopener noreferrer">x</a>'),
        (
            '<a href="https://ok.example/" rel="opener" target="_blank">x</a>',
            '<a href="https://ok.example/" rel="noopener noreferrer">x</a>',
        ),
    ],
)
def test_dangerous_markup_is_removed(html, expected):
    assert sanitize_description(html) == expected


def test_missing_description():
    assert sanitize_description(None) is None
    assert sanitize_description("") is None
