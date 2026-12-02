"""PII masking before storage (``app.core.redact``): table-driven cases per language/script plus properties.

All personal data below is synthetic: example.* domains, made-up names and numbers (cards are generated to pass
Luhn, IDs to pass their check digits).
"""

import ipaddress
import re

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from app.core.redact import PLACEHOLDERS, Redaction, iin_is_valid, luhn_ok, redact_text


def luhn_complete(prefix: str, length: int) -> str:
    body = prefix + "0" * (length - len(prefix) - 1)
    for check in "0123456789":
        if luhn_ok(body + check):
            return body + check
    raise AssertionError("unreachable")


def iin_complete(first11: str) -> str:
    for check in "0123456789":
        if iin_is_valid(first11 + check):
            return first11 + check
    raise AssertionError("no valid check digit for this prefix")


UZCARD = luhn_complete("860012345678", 16)
HUMO = luhn_complete("986001234567", 16)
VISA = luhn_complete("411111111111", 16)
IIN = iin_complete("90010130012")  # born 1990-01-01, male, 20th century


def grouped(card: str, sep: str = " ") -> str:
    return sep.join(card[i : i + 4] for i in range(0, len(card), 4))


# --------------------------------------------------------------------------- helpers


def test_luhn_and_iin_helpers():
    assert luhn_ok("4111111111111111") and not luhn_ok("4111111111111112")
    assert luhn_ok(UZCARD) and luhn_ok(HUMO)
    assert iin_is_valid(IIN) and not iin_is_valid(IIN[:-1] + str((int(IIN[-1]) + 1) % 10))
    assert not iin_is_valid("123")


def test_result_shape_and_placeholders():
    result = redact_text("write to a.person@example.com")
    assert isinstance(result, Redaction)
    assert result.text == "write to [EMAIL]"
    assert result.counts == {"email": 1}
    assert set(PLACEHOLDERS.values()) == {
        "[EMAIL]",
        "[PHONE]",
        "[CARD]",
        "[NATIONAL_ID]",
        "[PASSPORT]",
        "[SECRET]",
        "[ADDRESS]",
    }
    assert redact_text("").text == "" and redact_text("").counts == {}


# --------------------------------------------------------------------------- table: what gets masked


MASKED = [
    # --- emails
    ("en", "Contact admin@example.com today", "Contact [EMAIL] today", {"email": 1}),
    ("ru", "Пишите на ivan.petrov+cti@mail.example.ru.", "Пишите на [EMAIL].", {"email": 1}),
    ("uz-latn", "Murojaat: a.karimov@pochta.example.uz", "Murojaat: [EMAIL]", {"email": 1}),
    ("en", "combo list: victim@example.org:Qwerty123!", "combo list: [EMAIL]:[SECRET]", {"email": 1, "secret": 1}),
    # --- phones: UZ
    ("uz-latn", "Tel: +998 90 123 45 67", "Tel: [PHONE]", {"phone": 1}),
    ("uz-latn", "Telefon +998(90)123-45-67 orqali", "Telefon [PHONE] orqali", {"phone": 1}),
    ("uz-latn", "raqam +998901234567.", "raqam [PHONE].", {"phone": 1}),
    ("uz-cyrl", "Тел.: 998 93 555 12 34", "Тел.: [PHONE]", {"phone": 1}),
    ("uz-cyrl", "Қўнғироқ қилинг (90) 123-45-67", "Қўнғироқ қилинг [PHONE]", {"phone": 1}),
    ("uz-latn", "uy telefoni 71 200 00 00", "uy telefoni [PHONE]", {"phone": 1}),
    # --- phones: KZ / RU
    ("kk", "Байланыс: +7 701 123 45 67", "Байланыс: [PHONE]", {"phone": 1}),
    ("ru", "звоните +7 (727) 123-45-67", "звоните [PHONE]", {"phone": 1}),
    ("ru", "или 8 (701) 123-45-67", "или [PHONE]", {"phone": 1}),
    ("ru", "номер 87011234567", "номер [PHONE]", {"phone": 1}),
    # --- phones: KG
    ("ky", "Телефон: +996 555 123 456", "Телефон: [PHONE]", {"phone": 1}),
    ("ky", "Байланыш үчүн 0555 123 456", "Байланыш үчүн [PHONE]", {"phone": 1}),
    ("ky", "тел +996 (312) 12-34-56", "тел [PHONE]", {"phone": 1}),
    # --- phones: TJ / TM
    ("tg", "Телефон: +992 93 123 4567", "Телефон: [PHONE]", {"phone": 1}),
    ("tg", "Тамос: +992-918-12-34-56", "Тамос: [PHONE]", {"phone": 1}),
    ("tk", "Telefon: +993 65 12 34 56", "Telefon: [PHONE]", {"phone": 1}),
    ("tk", "Jaň ediň 8 65 12 34 56", "Jaň ediň [PHONE]", {"phone": 1}),
    # --- cards
    ("uz-latn", f"Karta {grouped(UZCARD)} bloklandi", "Karta [CARD] bloklandi", {"card": 1}),
    ("uz-cyrl", f"Карта: {grouped(HUMO, '-')}", "Карта: [CARD]", {"card": 1}),
    ("en", f"card {VISA} leaked", "card [CARD] leaked", {"card": 1}),
    # --- national ids
    ("uz-latn", "JShShIR: 31234567890123", "JShShIR: [NATIONAL_ID]", {"national_id": 1}),
    ("uz-cyrl", "ЖШШИР 51234567890123 бўйича", "ЖШШИР [NATIONAL_ID] бўйича", {"national_id": 1}),
    ("ru", "ПИНФЛ: 30101199912345", "ПИНФЛ: [NATIONAL_ID]", {"national_id": 1}),
    ("kk", "ИИН 123456789012 көрсетілген", "ИИН [NATIONAL_ID] көрсетілген", {"national_id": 1}),
    ("ru", "БИН организации 987654321098", "БИН организации [NATIONAL_ID]", {"national_id": 1}),
    ("en", f"dump row {IIN} end", "dump row [NATIONAL_ID] end", {"national_id": 1}),
    ("ru", f"в дампе {IIN} и ещё", "в дампе [NATIONAL_ID] и ещё", {"national_id": 1}),
    # --- passports
    ("uz-latn", "pasport AB1234567 berilgan", "pasport [PASSPORT] berilgan", {"passport": 1}),
    ("uz-cyrl", "паспорт серияси AA 7654321", "паспорт серияси [PASSPORT]", {"passport": 1}),
    ("kk", "төлқұжат N12345678", "төлқұжат [PASSPORT]", {"passport": 1}),
    ("ky", "паспорт ID1234567 жана AN7654321", "паспорт [PASSPORT] жана [PASSPORT]", {"passport": 2}),
    # --- secrets
    ("en", "password=hunter2", "password=[SECRET]", {"secret": 1}),
    ("en", 'config {"api_key": "abcd1234efgh"}', 'config {"api_key": [SECRET]}', {"secret": 1}),
    ("uz-latn", "login: admin parol: Toshkent2026", "login: admin parol: [SECRET]", {"secret": 1}),
    ("ru", "пароль: qwerty123", "пароль: [SECRET]", {"secret": 1}),
    ("en", "DB_PASSWORD=s3cr3t TOKEN: abc.def", "DB_PASSWORD=[SECRET] TOKEN: [SECRET]", {"secret": 2}),
    ("en", "Authorization: Bearer abcdef123456", "Authorization: Bearer [SECRET]", {"secret": 1}),
    ("en", "curl -H 'bearer zyxwvu987654'", "curl -H 'bearer [SECRET]'", {"secret": 1}),
    (
        "en",
        "bot 123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw2 found",
        "bot [SECRET] found",
        {"secret": 1},
    ),
    (
        "en",
        "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U ok",
        "jwt [SECRET] ok",
        {"secret": 1},
    ),
    ("en", "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8 leaked", "[SECRET] leaked", {"secret": 1}),
    ("en", "github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuv", "[SECRET]", {"secret": 1}),
    ("en", "slack xoxb-1234567890-abcdefghijkl", "slack [SECRET]", {"secret": 1}),
    (
        "en",
        "keys sk-ant-api03-abcdefghijklmnopqrstuvwxyz and sk-proj1234567890abcdefghij",
        "keys [SECRET] and [SECRET]",
        {"secret": 2},
    ),
    ("en", "aws AKIAIOSFODNN7EXAMPLE", "aws [SECRET]", {"secret": 1}),
    (
        "en",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nabc+/=\n-----END RSA PRIVATE KEY-----\nafter",
        "[SECRET]\nafter",
        {"secret": 1},
    ),
    ("en", "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC", "[SECRET]", {"secret": 1}),
    # --- addresses
    ("uz-latn", "Manzil: Navoiy ko'chasi 12-uy, 5-xonadon", "Manzil: [ADDRESS]", {"address": 1}),
    ("uz-latn", "Yunusobod tumani, Bodomzor mahallasi 7", "Yunusobod tumani, [ADDRESS]", {"address": 1}),
    ("uz-cyrl", "Манзил: Амир Темур кўчаси 15-уй", "Манзил: [ADDRESS]", {"address": 1}),
    ("ru", "Адрес: ул. Ленина, д. 5, кв. 12.", "Адрес: [ADDRESS].", {"address": 1}),
    ("ru", "проживает: улица Мира 7", "проживает: [ADDRESS]", {"address": 1}),
    ("en", "lives at 12 Main St., Apt. 4", "lives at [ADDRESS]", {"address": 1}),
    ("en", "office on Baker Street 221", "office on [ADDRESS]", {"address": 1}),
    ("kk", "Мекенжай: Абай көшесі 10", "Мекенжай: [ADDRESS]", {"address": 1}),
    ("ky", "Дареги: Чүй көчөсү 120", "Дареги: [ADDRESS]", {"address": 1}),
    ("tg", "Суроға: кӯчаи Рӯдакӣ 25", "Суроға: [ADDRESS]", {"address": 1}),
    ("tk", "Salgysy: Magtymguly köçesi 44", "Salgysy: [ADDRESS]", {"address": 1}),
    # --- emails inside URLs, secrets in URLs
    (
        "en",
        "see https://portal.example.com/reset?email=victim@example.org&lang=ru now",
        "see https://portal.example.com/reset?email=[EMAIL]&lang=ru now",
        {"email": 1},
    ),
    (
        "en",
        "https://portal.example.com/u/victim%40example.org/profile",
        "https://portal.example.com/u/[EMAIL]/profile",
        {"email": 1},
    ),
    (
        "en",
        "https://api.example.com/v1?token=abc123def&page=2",
        "https://api.example.com/v1?token=[SECRET]&page=2",
        {"secret": 1},
    ),
    ("en", "https://admin:hunter2@files.example.com/x", "https://[SECRET]@files.example.com/x", {"secret": 1}),
    (
        "en",
        "https://api.telegram.org/bot123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw2/sendMessage",
        "https://api.telegram.org/bot[SECRET]/sendMessage",
        {"secret": 1},
    ),
]


@pytest.mark.parametrize(
    ("lang", "raw", "expected", "counts"), MASKED, ids=[f"{c[0]}-{i}" for i, c in enumerate(MASKED)]
)
def test_personal_data_and_secrets_are_masked(lang, raw, expected, counts):
    result = redact_text(raw)
    assert result.text == expected
    assert result.counts == counts
    assert redact_text(result.text) == Redaction(expected, {})


# --------------------------------------------------------------------------- table: what must survive


KEPT = [
    # IOCs and CVEs
    "C2 at 185.100.87.202 and 2a03:2880:f12f:83:face:b00c::25de",
    "Defanged: hxxp://evil[.]example/payload.bin and 45.61.49[.]78",
    "Domains: login-uzcard.example.uz, xn--80ao21a, пример.қаз",
    "URL https://evil.example.com/a/b?id=42&page=3#frag",
    "MD5 44d88612fea8a8f36de82e1278abb02f",
    "SHA1 3395856ce81f2b7382dee72602f798b642f14140",
    "SHA256 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
    "Exploited: CVE-2024-3400, CVE-2023-12345 and cve-2021-44228",
    "Range 2001:db8::/32 and 10.0.0.0/8 and 8.8.8.8:53",
    # dates, years, amounts, versions, ordinary numbers
    "On 02.12.2026 at 10:30 the attack started (2025-11-30).",
    "Zarar 1 500 000 000 so'm yoki $125,000; 12 345 678,90 сум",
    "In 2024 2025 2026 2027 the group was active.",
    "Version 1.2.3, build 20261202, KB5034441 and MS17-010",
    "St. Petersburg 2026 conference",
    "Ўзбекистонда 2026 йилда 1250 та ҳужум қайд этилди",
    "Қазақстанда 2026 жылы 300 шабуыл тіркелді",
    "Telegram kanali @uzcert_news va https://t.me/uzcert_news",
    "Order #123456 and ticket 98765",
    "bearer of bad news",
    "a secret meeting",
    "Ваш токен устарел",
]


@pytest.mark.parametrize("text", KEPT)
def test_iocs_dates_amounts_and_prose_survive(text):
    result = redact_text(text)
    assert result.text == text
    assert result.counts == {}


def test_url_masking_keeps_the_rest_of_the_url():
    url = "https://phish.example.com/login.php?user=victim@example.org&next=%2Fhome"
    out = redact_text(f"Phishing page {url}").text
    assert out == "Phishing page https://phish.example.com/login.php?user=[EMAIL]&next=%2Fhome"


def test_private_use_characters_do_not_confuse_the_masker():
    out = redact_text("x a@example.com")
    assert "a@example.com" not in out.text and "[EMAIL]" in out.text


# --------------------------------------------------------------------------- properties

_word = st.sampled_from(
    [
        "hujum",
        "ataka",
        "attack",
        "банк",
        "Toshkent",
        "Алматы",
        "report",
        "фишинг",
        "zarar",
        "2026",
        "12.11.2026",
        "1 500 000",
        "so'm",
        "the",
        "va",
        "и",
    ]
)
_label = st.from_regex(r"[a-z]([a-z0-9-]{0,8}[a-z0-9])?", fullmatch=True)
_tld = st.sampled_from(["com", "uz", "kz", "kg", "tj", "tm", "example", "ru", "org"])
domains = st.builds(lambda labels, tld: ".".join([*labels, tld]), st.lists(_label, min_size=1, max_size=3), _tld)
public_v4 = st.ip_addresses(v=4).filter(lambda ip: ip.is_global).map(str)
public_v6 = st.ip_addresses(v=6).filter(lambda ip: ip.is_global).map(lambda ip: ipaddress.IPv6Address(ip).compressed)
hashes = st.one_of(
    st.from_regex(r"[0-9a-f]{32}", fullmatch=True),
    st.from_regex(r"[0-9a-f]{40}", fullmatch=True),
    st.from_regex(r"[0-9A-F]{64}", fullmatch=True),
)
cves = st.builds(lambda y, n: f"CVE-{y}-{n}", st.integers(1999, 2030), st.integers(1000, 9999999))
urls = st.builds(
    lambda scheme, host, path, q: f"{scheme}://{host}{path}{q}",
    st.sampled_from(["http", "https"]),
    domains,
    st.from_regex(r"(/[A-Za-z0-9._~-]{1,10}){0,3}", fullmatch=True),
    st.one_of(st.just(""), st.from_regex(r"\?(id|page|lang|q)=[a-z0-9]{1,8}", fullmatch=True)),
)
iocs = st.one_of(domains, public_v4, public_v6, hashes, cves, urls)

emails = st.builds(
    lambda local, domain: f"{local}@{domain}",
    st.from_regex(r"[a-z][a-z0-9._+-]{0,10}[a-z0-9]", fullmatch=True),
    domains,
)
_d = st.integers(0, 9).map(str)


def _digits(n: int) -> st.SearchStrategy[str]:
    return st.lists(_d, min_size=n, max_size=n).map("".join)


uz_phones = st.builds(
    lambda op, a, b, c, fmt: fmt.format(op=op, a=a, b=b, c=c),
    st.sampled_from(["90", "91", "93", "94", "95", "97", "98", "99", "33", "88"]),
    _digits(3),
    _digits(2),
    _digits(2),
    st.sampled_from(
        [
            "+998 {op} {a} {b} {c}",
            "+998({op}){a}-{b}-{c}",
            "+998{op}{a}{b}{c}",
            "998 {op} {a} {b} {c}",
            "({op}) {a}-{b}-{c}",
        ]
    ),
)
kz_phones = st.builds(
    lambda op, a, b, c, fmt: fmt.format(op=op, a=a, b=b, c=c),
    st.sampled_from(["701", "702", "705", "707", "747", "771", "777", "727"]),
    _digits(3),
    _digits(2),
    _digits(2),
    st.sampled_from(
        ["+7 {op} {a} {b} {c}", "+7 ({op}) {a}-{b}-{c}", "8 ({op}) {a}-{b}-{c}", "8{op}{a}{b}{c}", "+7{op}{a}{b}{c}"]
    ),
)
kg_phones = st.builds(
    lambda op, a, b, fmt: fmt.format(op=op, a=a, b=b),
    st.sampled_from(["555", "700", "770", "500", "312"]),
    _digits(3),
    _digits(3),
    st.sampled_from(["+996 {op} {a} {b}", "+996{op}{a}{b}", "0{op} {a} {b}", "996 {op} {a}{b}"]),
)
tj_phones = st.builds(lambda a, b: f"+992 {a} {b}", st.sampled_from(["93", "92", "918", "900"]), _digits(7)).filter(
    lambda p: len(re.sub(r"\D", "", p)) == 12
)
tm_phones = st.builds(lambda a, b: f"+993 {a} {b}", st.sampled_from(["61", "62", "63", "64", "65"]), _digits(6))
phones = st.one_of(uz_phones, kz_phones, kg_phones, tj_phones, tm_phones)


def _luhn_card(prefix: str, length: int, middle: str) -> str:
    body = (prefix + middle)[: length - 1].ljust(length - 1, "0")
    return next(body + c for c in "0123456789" if luhn_ok(body + c))


cards = st.builds(
    lambda pl, middle, sep: (
        grouped(_luhn_card(pl[0], pl[1], middle), sep) if pl[1] == 16 else _luhn_card(pl[0], pl[1], middle)
    ),
    st.sampled_from(
        [("4", 16), ("51", 16), ("8600", 16), ("9860", 16), ("2200", 16), ("4", 13), ("37", 15), ("62", 19)]
    ),
    _digits(18),
    st.sampled_from([" ", "-", ""]),
)
labelled_ids = st.builds(
    lambda kw, n: f"{kw} {n}",
    st.sampled_from(["ПИНФЛ", "JShShIR", "ЖШШИР", "PINFL", "ИИН", "IIN", "БИН", "BIN", "ПИНФЛ:", "IIN:"]),
    st.one_of(_digits(12), _digits(14)),
)
tokens = st.one_of(
    st.builds(lambda n, s: f"{n}:{s}", _digits(9), st.from_regex(r"[A-Za-z0-9_-]{35}", fullmatch=True)),
    st.from_regex(r"ghp_[A-Za-z0-9]{36}", fullmatch=True),
    st.from_regex(r"AKIA[0-9A-Z]{16}", fullmatch=True),
    st.from_regex(r"xoxb-[0-9]{10}-[A-Za-z0-9]{12}", fullmatch=True),
    st.from_regex(r"sk-ant-api03-[A-Za-z0-9]{32}", fullmatch=True),
    st.builds(
        lambda kw, v: f"{kw}={v}",
        st.sampled_from(["password", "pwd", "token", "api_key", "secret"]),
        st.from_regex(r"[A-Za-z0-9!#%]{6,16}", fullmatch=True),
    ),
)
pii = st.one_of(
    emails.map(lambda v: ("email", v)),
    phones.map(lambda v: ("phone", v)),
    cards.map(lambda v: ("card", v)),
    labelled_ids.map(lambda v: ("national_id", v)),
    tokens.map(lambda v: ("secret", v)),
)
_sep = st.sampled_from([" ", ", ", "; ", "\n", " — ", " va ", " и "])


def _secret_part(kind: str, value: str) -> str:
    """The part of a PII sample that must disappear (labelled ids keep their keyword, key=value keeps the key)."""
    if kind == "national_id":
        return value.split(" ", 1)[1]
    return value


@settings(max_examples=400, deadline=None)
@given(
    st.lists(st.one_of(iocs.map(lambda v: ("ioc", v)), pii, _word.map(lambda v: ("word", v))), min_size=1, max_size=12),
    st.data(),
)
def test_no_pii_survives_and_every_ioc_survives_byte_for_byte(parts, data):
    text = ""
    for i, (_, value) in enumerate(parts):
        text += (data.draw(_sep) if i else "") + value
    result = redact_text(text)
    for kind, value in parts:
        if kind == "ioc":
            assert value in result.text, (value, text, result.text)
        elif kind != "word":
            secret = _secret_part(kind, value)
            assert secret not in result.text, (kind, value, text, result.text)
            if kind in ("phone", "card", "national_id"):
                assert re.sub(r"\D", "", secret) not in re.sub(r"\D", " ", result.text).split(), (value, result.text)


@settings(max_examples=400, deadline=None)
@given(st.text(max_size=300))
def test_masking_is_idempotent_on_arbitrary_text(text):
    once = redact_text(text).text
    assert redact_text(once).text == once


@settings(max_examples=300, deadline=None)
@given(st.lists(st.one_of(iocs, pii.map(lambda p: p[1]), _word), min_size=1, max_size=10), _sep)
def test_masking_is_idempotent_on_mixed_text(parts, sep):
    once = redact_text(sep.join(parts))
    twice = redact_text(once.text)
    assert twice.text == once.text and twice.counts == {}


@settings(max_examples=200, deadline=None)
@given(iocs)
def test_iocs_alone_are_never_touched(value):
    result = redact_text(value)
    assert result == Redaction(value, {})
