# ruff: noqa: RUF001 - multilingual synthetic fixtures on purpose
"""Module 8 pipeline steps without a database: language, extraction, SimHash, region score and rules."""

import pytest

from app.regional.dictionary import Matcher
from app.regional.pipeline import classify, region
from app.regional.pipeline.cluster import ADMIRALTY, victim_key
from app.regional.pipeline.extract import extract, extract_cves, extract_iocs, extract_mentions
from app.regional.pipeline.language import detect_language
from app.regional.pipeline.simhash import hamming, simhash
from app.regional.pipeline.summary import template_summary
from app.regional.seeds import seed_term_specs

MATCHER = Matcher(seed_term_specs())
THRESHOLDS = {"region_min_score": 40, "region_borderline_score": 20}


# --------------------------------------------------------------------------- language


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Bank mijozlariga qarshi fishing kampaniyasi aniqlandi, foydalanuvchilar ehtiyot bo'lsin", "uz"),
        ("Toshkentdagi tashkilotlarga qarshi yangi hujum haqida ma'lumot berildi", "uz"),
        ("Oʻzbekistonda kiberxavfsizlik boʻyicha ogohlantirish eʼlon qilindi", "uz"),
        ("Ўзбекистонда банк мижозларига қарши фишинг ҳужуми аниқланди", "uz"),
        ("Қазақстанда мемлекеттік сайттарға DDoS шабуылы тіркелді", "kk"),
        ("Бишкекте өкмөттүк сайттарга кибер чабуул катталды, адистер текшерүүдө", "ky"),
        ("Дар Тоҷикистон ҳамлаи фишинг ба муштариёни бонкҳо ошкор шуд", "tg"),
        ("Türkmenistanda kiberhowpsuzlyk boýunça duýduryş berildi we gözegçilik edilýär", "tk"),
        ("В Казахстане зафиксированы DDoS-атаки на государственные сайты", "ru"),
        ("A phishing campaign targets bank customers in the region this week", "en"),
        ("Короткий", None),
        ("", None),
        ("Azərbaycanda kibertəhlükəsizlik üzrə yeni xəbərdarlıq edildi", None),
    ],
)
def test_language_heuristic(text, expected):
    assert detect_language(text) == expected


# --------------------------------------------------------------------------- extraction


def test_only_defanged_indicators_become_iocs():
    text = (
        "Attackers used hxxps://bank-secure-login[.]example[.]net/kz and update-check[.]example[.]org, "
        "C2 91[.]203[.]10[.]7 and evil(.)example{.}com. The victim's own site bank-victim.uz and 8.8.8.8 "
        "were not malicious. Docs at report.pdf. 203[.]0[.]113[.]9 is a documentation address."
    )
    iocs = extract_iocs(text)
    assert iocs == [
        {"type": "url", "value": "https://bank-secure-login.example.net/kz"},
        {"type": "domain", "value": "update-check.example.org"},
        {"type": "ipv4", "value": "91.203.10.7"},
        {"type": "domain", "value": "evil.example.com"},
    ]
    mentions = extract_mentions(text, exclude={i["value"] for i in iocs})
    assert mentions == ["bank-victim.uz", "8.8.8.8"]  # recorded as mentions, never IOCs
    assert all(m["value"] != "bank-victim.uz" for m in iocs)


def test_cves_are_taken_only_verbatim():
    assert extract_cves("Patch CVE-2026-11111 and cve-2025-0001; CVE 2024 1234 and CVE-24-1 are not ids") == [
        "CVE-2026-11111",
        "CVE-2025-0001",
    ]


def test_extract_combines_everything():
    found = extract("CVE-2026-1234 exploited from hxxp[:]//bad[.]example[.]org/x against portal.gov.example")
    assert found.cves == ["CVE-2026-1234"]
    assert found.iocs == [{"type": "url", "value": "http://bad.example.org/x"}]
    assert found.mentions == ["portal.gov.example"]


# --------------------------------------------------------------------------- simhash


def test_simhash_is_stable_and_near_duplicates_are_close():
    a = simhash("Хакеры атаковали сайты государственных органов Казахстана в понедельник утром")
    b = simhash("Хакеры атаковали сайты государственных органов Казахстана в понедельник утром.")
    c = simhash("ХАКЕРЫ атаковали сайты государственных органов Казахстана в понедельник, утром")
    d = simhash("Researchers published a new report on banking malware in Latin America")
    assert a == b and a is not None and -(2**63) <= a < 2**63
    assert hamming(a, c) <= 3
    assert hamming(a, d) > 10
    assert simhash("") is None


# --------------------------------------------------------------------------- region score


def score(text, *, url=None, source_type="news", focus=(), structured=()):
    return region.score_region(
        MATCHER,
        texts=[text],
        url=url,
        source_type=source_type,
        country_focus=list(focus),
        structured_countries=list(structured),
        thresholds=THRESHOLDS,
    )


@pytest.mark.parametrize(
    ("text", "countries"),
    [
        ("Phishing wave hits bank customers in Uzbekistan", ["UZ"]),
        ("O'zbekistonda bank mijozlariga qarshi fishing hujumi", ["UZ"]),
        ("Ўзбекистонда фишинг ҳужуми аниқланди", ["UZ"]),
        ("В Казахстане зафиксированы DDoS-атаки", ["KZ"]),
        ("Қазақстанда DDoS шабуылы тіркелді", ["KZ"]),
        ("Кыргызстанда кибер чабуул катталды", ["KG"]),
        ("Дар Тоҷикистон ҳамлаи фишинг ошкор шуд", ["TJ"]),
        ("Türkmenistanda kiberhüjüm hasaba alyndy", ["TM"]),
        ("Ransomware attack on a logistics firm in Almaty", ["KZ"]),
        ("Вредоносная рассылка в Бишкеке и Ташкенте", ["KG", "UZ"]),
    ],
)
def test_region_filter_finds_the_five_countries_in_seven_languages(text, countries):
    result = score(text)
    assert result.decision == "relevant"
    assert sorted(result.countries) == sorted(countries)


@pytest.mark.parametrize(
    "text",
    [
        "Ransomware attack on a hospital in Afghanistan",
        "Хакеры атаковали банки в России",
        "Phishing campaign targets users in China and Hong Kong",
        "Azərbaycanda bank müştərilərinə qarşı fişinq hücumu",
        "DDoS attack on government sites in Azerbaijan and Georgia",
        "Mary said the patch fixes the issue",  # ambiguous TM city alone
        "Osh restoranida yangi menyu",  # ambiguous KG city alone
        "Rossiyaga qarshi yangi kiberhujum",  # "qarshi" = "against", not the city
    ],
)
def test_neighbouring_countries_and_ambiguous_words_are_irrelevant(text):
    result = score(text)
    assert result.decision == "irrelevant" and result.countries == []


def test_url_tld_alone_stays_below_borderline_and_helps_weak_terms():
    assert score("A new phishing kit is sold online", url="https://news.example.uz/a").decision == "irrelevant"
    combined = score("Phishing attack reported in Karshi", url="https://news.example.uz/a")  # city 25 + TLD 15
    assert combined.decision == "relevant" and combined.countries == ["UZ"]


def test_cert_focus_and_vendor_research_bonuses():
    cert = score("Critical update for a popular CMS", source_type="cert", focus=["KZ"])
    assert cert.decision == "borderline" and cert.countries == ["KZ"] and cert.bonuses == {"KZ": 30}
    assert score("Critical update for a popular CMS", source_type="regulator", focus=["RU"]).decision == "irrelevant"
    vendor = score("Campaign seen in Karshi", source_type="vendor_research")  # city 25 + bonus 10
    assert vendor.score == 35 and vendor.decision == "borderline"
    assert score("Global malware report", source_type="vendor_research").score == 0  # never from nothing


def test_structured_country_from_a_claim_source_is_decisive():
    result = score("examplegroup ransomware group claims an attack", structured=["TJ"])
    assert result.decision == "relevant" and result.countries == ["TJ"]


def test_keyword_terms_never_count_toward_the_region_score():
    result = score("ransomware phishing DDoS defacement exploit")
    assert result.score == 0 and result.decision == "irrelevant"


def test_thresholds_default_borderline_to_half_the_minimum():
    assert region.thresholds_of({"region_min_score": 60}) == (60, 30)
    assert region.thresholds_of({"region_min_score": 40, "region_borderline_score": 90}) == (40, 40)


# --------------------------------------------------------------------------- rules classifier


def test_rules_category_from_keyword_terms():
    matches = MATCHER.match("Ransomware hujumi: fayllar shifrlandi, to'lov talab qilindi")
    assert classify.rules_category(matches, is_claim=False, actors=[]) == "ransomware"
    matches = MATCHER.match("Мошенники рассылают фишинговые письма от имени банка")
    assert classify.rules_category(matches, is_claim=False, actors=[]) == "phishing_fraud"
    assert classify.rules_category(MATCHER.match("Weather is nice"), is_claim=False, actors=[]) == "other"
    assert classify.rules_category([], is_claim=True, actors=["examplegroup"]) == "ransomware"


def test_rules_severity_floors():
    assert classify.rules_severity("ransomware", [], is_claim=False, kev=False) == "high"
    assert classify.rules_severity("ransomware", ["banking"], is_claim=False, kev=False) == "critical"
    assert classify.rules_severity("ransomware", ["banking"], is_claim=True, kev=False) == "high"
    assert classify.rules_severity("other", [], is_claim=True, kev=False) == "low"
    assert classify.rules_severity("vulnerability", [], is_claim=False, kev=True) == "high"
    assert classify.apply_floors("low", kev=False, global_critical=True) == "critical"


def test_rules_sectors_from_structured_data_and_org_terms():
    matches = MATCHER.match("Uzcard va Beeline mijozlari")
    sectors = classify.rules_sectors(matches, ["Transportation/Logistics"])
    assert sectors[0] == "transport" and "payments" in sectors


# --------------------------------------------------------------------------- clustering helpers


def test_victim_key_ignores_case_legal_forms_and_script_lookalikes():
    assert victim_key("Example Logistics LLC") == victim_key("EXAMPLE logistics")
    assert victim_key("ООО Example Logistics") == victim_key("Example Logistics")
    assert victim_key("Other Org") != victim_key("Example Logistics")
    assert victim_key(None) is None and victim_key("LLC") is None


def test_admiralty_map_is_documented():
    assert ADMIRALTY == {"A": 0.9, "B": 0.75, "C": 0.6, "D": 0.4, "E": 0.2, "F": 0.3}


def test_template_summary_states_structured_facts_in_uzbek_latin():
    text = template_summary(
        category="ransomware",
        severity="high",
        countries=["UZ", "KZ"],
        cves=["CVE-2026-1"],
        is_claim=True,
        sources=2,
        global_critical=False,
    )
    assert text.startswith("O'zbekiston, Qozog'iston bo'yicha")
    assert "tasdiqlanmagan" in text and "CVE-2026-1" in text and "Manbalar soni: 2." in text
    assert not any("Ѐ" <= ch <= "ӿ" for ch in text)
