# ruff: noqa: RUF001
"""Region dictionary matcher: script-insensitive normalization, stem matching, domains/TLDs and scoring."""

import uuid

import pytest
from hypothesis import given
from hypothesis import strategies as st

from app.regional.dictionary import REGION_WIDE, Matcher, TermSpec, normalize, normalize_term
from app.regional.seeds import DICTIONARY_SEEDS, seed_term_specs

THRESHOLD = 40  # regional_settings.thresholds.region_min_score default
SEED_MATCHER = Matcher(seed_term_specs())


@pytest.fixture
def matcher():
    return SEED_MATCHER


def countries(matcher, text):
    return {c for c, s in matcher.score(matcher.match(text)).items() if s >= THRESHOLD}


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("O‘zbekiston", "o'zbekiston"),
        ("Oʻzbekiston", "o'zbekiston"),
        ("Oʼzbekiston", "o'zbekiston"),
        ("O`zbekiston", "o'zbekiston"),
        ("Ўзбекистон", "o'zbekiston"),
        ("УЗБЕКИСТАН", "uzbekistan"),
        ("Uzbekistan", "uzbekistan"),
        ("Қазақстан", "qazaqstan"),
        ("Türkmenistan", "turkmenistan"),
        ("Aşgabat", "ashgabat"),
        ("Тоҷикистон", "tojikiston"),
        ("  «Toshkent»,  shahri! ", "toshkent shahri"),
        ("ＵＺＢＥＫＩＳＴＡＮ", "uzbekistan"),  # NFKC full-width
        ("Jalal-Abad", "jalal-abad"),
    ],
)
def test_normalize_folds_case_scripts_apostrophes_and_edge_punctuation(raw, expected):
    assert normalize(raw) == expected


def test_term_normalization_for_domains_and_tlds():
    assert normalize_term("tld", ".қаз") == "xn--80ao21a"
    assert normalize_term("tld", ".UZ") == "uz"
    assert normalize_term("org", "My.Gov.UZ") == "my.gov.uz"
    assert normalize_term("org", "Kapitalbank") == "kapitalbank"
    assert normalize_term("actor", "Ajina.Banker") == "ajina.banker"


@pytest.mark.parametrize(
    ("lang", "text", "expected"),
    [
        ("uz-latn", "O‘zbekistonda yangi fishing hujumi qayd etildi", {"UZ"}),
        ("uz-latn", "Toshkentdagi banklar mijozlari ogohlantirildi", {"UZ"}),
        ("uz-cyrl", "Ўзбекистонда кибер ҳужум аниқланди", {"UZ"}),
        ("ru", "В Казахстане выявлена утечка данных клиентов", {"KZ"}),
        ("ru", "Киргизии и Таджикистану угрожает новая кампания", {"KG", "TJ"}),
        ("ru", "Хакеры атаковали банки Узбекистана", {"UZ"}),
        ("en", "Kazakhstan's CERT warns about ransomware", {"KZ"}),
        ("en", "Phishing wave hits banks in Tashkent and Almaty", {"UZ", "KZ"}),
        ("kk", "Қазақстанда деректер жылыстауы тіркелді", {"KZ"}),
        ("ky", "Кыргызстанда кибер чабуул катталды", {"KG"}),
        ("tg", "Дар Тоҷикистон ҳамлаи киберӣ ба қайд гирифта шуд", {"TJ"}),
        ("tk", "Türkmenistanda kiberhüjüm hasaba alyndy", {"TM"}),
        ("en", "Attack on Dushanbe ministry websites", {"TJ"}),
        ("en", "Defacement of sites under .kg", {"KG"}),
        ("ru", "Взлом сайтов в зоне .қаз", {"KZ"}),
        ("en", "Fake portal mimics https://my.gov.uz/ru/services", {"UZ"}),
        ("en", "Credential theft targeting Kapitalbank and Hamkorbank customers", {"UZ"}),
    ],
)
def test_country_detection_across_languages_and_scripts(matcher, lang, text, expected):
    assert countries(matcher, text) == expected, lang


@pytest.mark.parametrize(
    "text",
    [
        "Click here to download the report",
        "Mary said the patch was released yesterday",
        "We use Beeline as an example of a brand name",
        "A new Humo song was released",
        "Osh is a traditional dish",
        "The Maryland office was closed",
    ],
)
def test_ambiguous_words_alone_stay_below_the_threshold(matcher, text):
    assert countries(matcher, text) == set()


def test_ambiguous_names_count_once_their_domain_is_present(matcher):
    assert countries(matcher, "Fake Click app; real site is click.uz") == {"UZ"}


def test_actor_names_score_region_wide_and_aliases_resolve(matcher):
    matches = matcher.match("Report: UAT-6275 (a.k.a. Silent Lynx) and YoroTrooper reuse tooling")
    actors = {m.value for m in matches if m.kind == "actor"}
    assert actors == {"TAG-193", "Silent Lynx", "YoroTrooper"}
    assert matcher.score(matches)[REGION_WIDE] >= THRESHOLD
    assert all(m.country is None for m in matches if m.kind == "actor")


def test_spans_point_into_the_original_text(matcher):
    text = "Hujum: Oʻzbekistonda va Ташкенте."
    found = {(m.country, text[m.span[0] : m.span[1]]) for m in matcher.match(text)}
    assert found == {("UZ", "Oʻzbekistonda"), ("UZ", "Ташкенте")}


def test_scores_count_each_term_once_and_cap_at_100(matcher):
    once = matcher.score(matcher.match("Uzbekistan"))["UZ"]
    assert matcher.score(matcher.match("Uzbekistan, Uzbekistan, Uzbekistan"))["UZ"] == once
    many = "Uzbekistan Tashkent Samarkand Bukhara Andijan Namangan Fergana Nukus Kapitalbank Uzcard"
    assert matcher.score(matcher.match(many))["UZ"] == 100


def test_disabled_terms_and_word_boundaries():
    term = TermSpec(id=uuid.uuid4(), kind="keyword", value="Kiber", normalized="kiber", country="UZ", weight=50)
    off = TermSpec(id=uuid.uuid4(), kind="city", value="Nukus", normalized="nukus", country="UZ", weight=50)
    m = Matcher([term, off.with_enabled(False)])
    assert [x.value for x in m.match("kiberhujum")] == ["Kiber"]  # stem
    assert m.match("superkiber") == []  # no match inside a word
    assert m.match("Nukus") == []


def test_short_terms_match_whole_words_only():
    osh = TermSpec(id=uuid.uuid4(), kind="city", value="Osh", normalized="osh", country="KG", weight=20)
    m = Matcher([osh])
    assert [x.value for x in m.match("Attack in Osh.")] == ["Osh"]
    assert m.match("oshxona") == []


def test_seed_dictionary_is_consistent():
    specs = seed_term_specs()
    keys = [(s.kind, s.normalized, s.country) for s in specs]
    assert len(keys) == len(set(keys))
    for seed in DICTIONARY_SEEDS:
        if seed.kind in ("actor", "campaign"):
            assert seed.source_ref and seed.source_ref.startswith("https://") and seed.country is None
        assert 1 <= seed.weight <= 100


@given(st.text(max_size=300))
def test_matching_never_fails_and_spans_are_valid(text):
    m = SEED_MATCHER
    for match in m.match(text):
        assert 0 <= match.span[0] < match.span[1] <= len(text)
    for score in m.score(m.match(text)).values():
        assert 0 < score <= 100
