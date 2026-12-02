# ruff: noqa: RUF001 - the patterns are multilingual on purpose (Cyrillic and Latin look-alikes are distinct letters)
"""PII and secret masking for published text before anything is stored (Module 8, Central Asia threat feed).

``redact_text(text)`` returns a ``Redaction``: the masked text and a count per category. Masked values become
placeholders: ``[EMAIL] [PHONE] [CARD] [NATIONAL_ID] [PASSPORT] [SECRET] [ADDRESS]``.

What is masked:

* e-mail addresses (also inside URLs, ``%40``-encoded, and the password of ``email:password`` combo lines);
* phone numbers of UZ (+998), KZ (+7 / 8 7xx), KG (+996 / 0xxx), TJ (+992) and TM (+993 / 8 6x) in international
  and common local forms, with spaces, dashes, dots and parentheses;
* payment card numbers (13-19 digits, contiguous or in 4-digit groups) that pass Luhn and have a plausible
  issuer prefix (Visa/MC/Mir/Amex/UnionPay, Uzcard 8600, Humo 9860, other 9xxx local schemes);
* national ids: JShShIR/PINFL (14 digits) and KZ IIN/BIN (12 digits) next to a label (ПИНФЛ, JShShIR, ЖШШИР,
  PINFL, ИИН, IIN, БИН, BIN, ИНН, INN), bare 12-digit numbers that pass the IIN/BIN check digit and structure,
  and bare 14-digit numbers shaped like a PINFL (century digit + valid birth day/month);
* passport numbers: UZ ``AA1234567`` (known series), KZ ``N12345678``, KG ``ID/AN/AC1234567``, and any
  ``[A-Z]{1,2}\\d{6,9}`` right after a passport label;
* secrets: ``key=value`` / ``key: value`` / JSON pairs for password-like keys, ``Authorization``/``Bearer``
  credentials, Telegram bot tokens, JWTs, GitHub/Slack/OpenAI/Anthropic/AWS keys, PEM private key blocks,
  URL user-info and secret-looking query/fragment parameters;
* street addresses introduced by a keyword (ko'chasi, mahalla, uy, kv., ул., улица, д., кв., street, st. ...)
  together with a house number.

What is never changed: IOCs and CVE ids. IPv4/IPv6 addresses, domains, URLs (apart from embedded e-mails,
secrets and numbers in query values), MD5/SHA1/SHA256 hex hashes and ``CVE-YYYY-NNNN`` are protected before the
number detectors run, so they survive byte-for-byte. Dates, years, times and amounts do not match any detector.

The function is idempotent (``redact(redact(x)) == redact(x)``): placeholders never match a detector. It is a
heuristic: it errs on the side of masking, and it is the only place where raw published text is turned into
storable text. Never log the input.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field

PLACEHOLDERS = {
    "email": "[EMAIL]",
    "phone": "[PHONE]",
    "card": "[CARD]",
    "national_id": "[NATIONAL_ID]",
    "passport": "[PASSPORT]",
    "secret": "[SECRET]",
    "address": "[ADDRESS]",
}
_PLACEHOLDER_VALUE = re.compile(r"\[(?:EMAIL|PHONE|CARD|NATIONAL_ID|PASSPORT|SECRET|ADDRESS)\]")

# Protected spans are swapped for private-use markers while the number detectors run.
_MARK_OPEN, _MARK_CLOSE, _MARK_DIGIT0 = "", "", 0xE100
_PRIVATE_USE = re.compile("[-]")
_MARKER = re.compile("([-]+)")

_APOS = "'ʻʼ`‘’"  # Uzbek Latin uses these interchangeably for the o' / g' letters
_UPPER = "A-ZÇŞÜÖÄŇÝŽА-ЯЁЎҚҒҲӘӨҮҰІҢҺӮҶӢ"
_SEP = r"[\s\-.()]{0,2}"


@dataclass(frozen=True)
class Redaction:
    text: str
    counts: dict[str, int] = field(default_factory=dict)


# --------------------------------------------------------------------------- check digits


def luhn_ok(digits: str) -> bool:
    if not digits.isdigit() or not digits.isascii():
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0


def _valid_date(year: int, month: int, day: int) -> bool:
    try:
        dt.date(year, month, day)
    except ValueError:
        return False
    return True


def _iin_checksum(digits: str) -> bool:
    d = [int(c) for c in digits]
    check = sum(d[i] * (i + 1) for i in range(11)) % 11
    if check == 10:
        check = sum(d[i] * w for i, w in enumerate((3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2))) % 11
        if check == 10:
            return False
    return check == d[11]


def iin_is_valid(digits: str) -> bool:
    """KZ IIN (individual: YYMMDD + century/sex digit) or BIN (legal entity: YYMM + type 4-6) with check digit."""
    if len(digits) != 12 or not digits.isdigit() or not digits.isascii():
        return False
    if not _iin_checksum(digits):
        return False
    yy, mm, dd, kind = int(digits[0:2]), int(digits[2:4]), int(digits[4:6]), digits[6]
    if kind in "123456":
        century = {"1": 1800, "2": 1800, "3": 1900, "4": 1900, "5": 2000, "6": 2000}[kind]
        if _valid_date(century + yy, mm, dd):
            return True
    return 1 <= mm <= 12 and digits[4] in "456"


def pinfl_is_plausible(digits: str) -> bool:
    """UZ JShShIR/PINFL and KG PIN shape: century/sex digit 1-6, then birth day and month."""
    if len(digits) != 14 or not digits.isdigit() or not digits.isascii():
        return False
    return digits[0] in "123456" and 1 <= int(digits[1:3]) <= 31 and 1 <= int(digits[3:5]) <= 12


def _plausible_card(digits: str) -> bool:
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1 or not luhn_ok(digits):
        return False
    first, p4 = digits[0], int(digits[:4])
    if first == "2":
        return 2200 <= p4 <= 2204 or 2221 <= p4 <= 2720  # Mir, Mastercard 2-series
    if first == "8":
        return digits.startswith("8600")  # Uzcard
    return first in "34569"  # Amex/JCB/Diners, Visa, Mastercard/Maestro, UnionPay/Discover, local 9xxx (Humo ...)


# --------------------------------------------------------------------------- the engine


class _Masker:
    def __init__(self, text: str) -> None:
        self.text = text
        self.counts: Counter[str] = Counter()
        self.protected: list[str] = []

    def mask(self, kind: str) -> str:
        self.counts[kind] += 1
        return PLACEHOLDERS[kind]

    def protect(self, value: str) -> str:
        index = len(self.protected)
        self.protected.append(value)
        digits = ""
        while True:
            digits = chr(_MARK_DIGIT0 + index % 256) + digits
            index //= 256
            if not index:
                break
        return _MARK_OPEN + digits + _MARK_CLOSE

    def restore(self) -> str:
        def back(m: re.Match[str]) -> str:
            index = 0
            for ch in m.group(1):
                index = index * 256 + (ord(ch) - _MARK_DIGIT0)
            return self.protected[index]

        return _MARKER.sub(back, self.text)

    def sub(self, pattern: re.Pattern[str], repl: Callable[[re.Match[str]], str]) -> None:
        self.text = pattern.sub(repl, self.text)

    def sub_validated(self, pattern: re.Pattern[str], repl: Callable[[re.Match[str]], str | None]) -> None:
        """Like ``sub`` but a rejected candidate (``repl`` returns None) does not consume its span: the scan
        resumes one character later, so a real match overlapping a false candidate is still found."""
        out: list[str] = []
        pos = done = 0
        text = self.text
        while pos <= len(text):
            m = pattern.search(text, pos)
            if m is None:
                break
            replacement = repl(m)
            if replacement is None:
                pos = m.start() + 1
                continue
            out.append(text[done : m.start()])
            out.append(replacement)
            done = pos = max(m.end(), m.start() + 1)
        out.append(text[done:])
        self.text = "".join(out)


# --------------------------------------------------------------------------- secrets

_PRIVATE_KEY = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"
    r"(?:[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----|[A-Za-z0-9+/=\s:,-]*)"  # terminated or truncated block
)
_TOKEN_SHAPES = re.compile(
    r"(?:(?<=bot)|(?<![\w:]))\d{6,12}:[A-Za-z0-9_-]{30,}"  # Telegram bot token (also in /bot<token>/ URLs)
    r"|(?<![\w-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?"  # JWT
    r"|(?<![\w-])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}"  # GitHub tokens
    r"|(?<![\w-])github_pat_[A-Za-z0-9_]{22,}"
    r"|(?<![\w-])xox[abpr]-[A-Za-z0-9-]{10,}"  # Slack
    r"|(?<![\w-])sk-(?:ant-)?[A-Za-z0-9_-]{20,}"  # OpenAI / Anthropic
    r"|(?<![\w-])AKIA[0-9A-Z]{16}(?![0-9A-Za-z])"  # AWS access key id
)
_SECRET_KEYS = (
    r"password|passwd|passwort|pwd|pass|parol|пароль|парол|token|access_token|refresh_token|auth_token|"  # noqa: S105
    r"api[_-]?key|apikey|secret|client_secret|secret_key|private_key"
)
_KV_SECRET = re.compile(
    rf"(?<![A-Za-z0-9])((?:[A-Za-z0-9]+[_-])*(?i:{_SECRET_KEYS})(?:[_-][A-Za-z0-9]+)*)"
    r"([\"']?\s*[:=]\s*)"
    r"(\"[^\"\n]*\"|'[^'\n]*'|[^\s,;&\"'<>-]+)"
)
_AUTH_HEADER = re.compile(
    r"(?i)\b((?:proxy-)?authorization)(\s*[:=]\s*)(?:(bearer|basic|token|digest)\s+)?([^\s,;\"'<>]+)"
)
_BEARER = re.compile(r"(?i)\b(bearer)(\s+)([A-Za-z0-9._~+/=-]{8,})")


def _mask_secrets(m: _Masker) -> None:
    m.sub(_TOKEN_SHAPES, lambda _: m.mask("secret"))

    def auth(x: re.Match[str]) -> str:
        if _PLACEHOLDER_VALUE.match(x.group(4)):
            return x.group(0)
        scheme = f"{x.group(3)} " if x.group(3) else ""
        return f"{x.group(1)}{x.group(2)}{scheme}{m.mask('secret')}"

    m.sub(_AUTH_HEADER, auth)
    m.sub(
        _BEARER,
        lambda x: x.group(0) if _PLACEHOLDER_VALUE.match(x.group(3)) else f"{x.group(1)}{x.group(2)}{m.mask('secret')}",
    )

    def kv(x: re.Match[str]) -> str:
        value = x.group(3).strip("\"'")
        if not value or _PLACEHOLDER_VALUE.match(value):
            return x.group(0)
        return f"{x.group(1)}{x.group(2)}{m.mask('secret')}"

    m.sub(_KV_SECRET, kv)


# --------------------------------------------------------------------------- e-mails

_EMAIL = re.compile(
    r"(?<![\w.%+-])[\w.%+-]+@[\w-]+(?:\.[\w-]+)*\.[^\W\d_]{2,}(?![\w-])"
    rf"(?:([:;|])([^\s{_APOS}\"<>-]{{3,}}))?"
)
_URL_EMAIL = re.compile(r"[\w.+-]+(?:@|%40)[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}(?![\w-])")


def _mask_emails(m: _Masker) -> None:
    def email(x: re.Match[str]) -> str:
        out = m.mask("email")
        if x.group(2) and not _PLACEHOLDER_VALUE.match(x.group(2)):
            out += x.group(1) + m.mask("secret")  # email:password combo lines
        elif x.group(1):
            out += x.group(1) + x.group(2)
        return out

    m.sub(_EMAIL, email)


# --------------------------------------------------------------------------- URLs

_URL = re.compile(r"(?i)\b(?:https?|hxxps?|ftp|fxp|wss?)(?:://|\[://\])[^\s<>\"'`-]+")
_URL_PAIRS = {")": "(", "]": "[", "}": "{", ">": "<"}
_URL_USERINFO = re.compile(r"^([A-Za-z]+(?:://|\[://\]))([^/?#@\s]+)@")
_SECRET_PARAM = re.compile(
    rf"(?i)^(?:{_SECRET_KEYS}|key|auth|signature|sig|session|sessionid|sid|otp)$|_(?:token|secret|key)$"
)
_PARAM = re.compile(r"([?&#;])([^=&#;?]+)=([^&#;]*)")


def _redact_url(m: _Masker, url: str) -> str:
    def userinfo(x: re.Match[str]) -> str:
        return x.group(1) + (x.group(2) if _PLACEHOLDER_VALUE.match(x.group(2)) else m.mask("secret")) + "@"

    url = _URL_USERINFO.sub(userinfo, url)
    url = _TOKEN_SHAPES.sub(lambda _: m.mask("secret"), url)
    url = _URL_EMAIL.sub(lambda _: m.mask("email"), url)

    def param(x: re.Match[str]) -> str:
        sep, key, value = x.group(1), x.group(2), x.group(3)
        if not value or _PLACEHOLDER_VALUE.match(value):
            return x.group(0)
        if _SECRET_PARAM.search(key):
            return f"{sep}{key}={m.mask('secret')}"
        return f"{sep}{key}={_mask_numbers_in(m, value)}"

    return _PARAM.sub(param, url)


def _protect_urls(m: _Masker) -> None:
    def url(x: re.Match[str]) -> str:
        raw = stripped = x.group(0)
        while stripped:
            last = stripped[-1]
            if last in ".,;:!?'\"" or (last in _URL_PAIRS and stripped.count(last) > stripped.count(_URL_PAIRS[last])):
                stripped = stripped[:-1]  # sentence punctuation and unbalanced closing brackets are not part of it
                continue
            break
        return m.protect(_redact_url(m, stripped)) + raw[len(stripped) :]

    m.sub(_URL, url)


# --------------------------------------------------------------------------- IOCs (protected, never changed)

_CVE = re.compile(r"(?i)(?<![\w-])CVE-\d{4}-\d{4,}(?![\w])")
_HASH = re.compile(r"(?<![\w])(?:[0-9A-Fa-f]{128}|[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![\w])")
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_DOT = r"(?:\.|\[\.\]|\(\.\)|\{\.\})"
_IPV4 = re.compile(rf"(?<![\w.]){_OCTET}(?:{_DOT}{_OCTET}){{3}}(?:/\d{{1,2}})?(?![\w]|\.\d)")
_IPV6 = re.compile(
    r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9A-Fa-f]{1,4}|(?:\d{1,3}\.){3}\d{1,3})?(?:/\d{1,3})?(?![\w:])"
)
_IDN_TLDS = "рф|қаз|укр|бел|срб|мкд|рус|онлайн|сайт|орг|ком"
_DOMAIN = re.compile(
    rf"(?i)(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?{_DOT})+(?:xn--[a-z0-9-]{{1,59}}|[a-z]{{2,63}})(?![\w-])"
    rf"|(?<![\w@.-])(?:[^\W_](?:[\w-]{{0,61}}[^\W_])?\.)+(?:{_IDN_TLDS})(?![\w-])"
)


def _protect_iocs(m: _Masker) -> None:
    m.sub(_CVE, lambda x: m.protect(x.group(0)))
    m.sub(_HASH, lambda x: m.protect(x.group(0)))

    def ipv6(x: re.Match[str]) -> str:
        candidate = x.group(0).split("/", 1)[0]
        try:
            ipaddress.IPv6Address(candidate)
        except ValueError:
            return x.group(0)
        return m.protect(x.group(0))

    m.sub(_IPV6, ipv6)
    m.sub(_IPV4, lambda x: m.protect(x.group(0)))
    m.sub(_DOMAIN, lambda x: m.protect(x.group(0)))


# --------------------------------------------------------------------------- numbers: ids, cards, phones

_ID_LABEL = r"(?i:ПИНФЛ|ЖШШИР|JSHSHIR|PINFL|ИИН|БИН|ИНН|ЖСН|ЖШН)|IIN|BIN|INN"
_LABELLED_ID = re.compile(rf"(?<![\w])({_ID_LABEL})(?![\w])([^\d\n-]{{0,30}}?)(?<!\d)(\d{{14}}|\d{{12}})(?!\d)")
_BARE_ID = re.compile(r"(?<![\w+])(\d{14}|\d{12})(?!\w)")
_CARD = re.compile(
    r"(?<![\w+])(?:\d{13,19}|\d{4}([ -])\d{4}\1\d{4}\1\d{4}(?:\1\d{1,3})?|\d{4}([ -])\d{6}\2\d{4,5})(?![\w])"
)
_PHONE = re.compile(
    rf"(?<![\w+])(?:"
    rf"\+\s?998{_SEP}(?:\d{_SEP}){{8}}\d|(?<!\d)998{_SEP}(?:\d{_SEP}){{8}}\d"  # UZ
    rf"|\+\s?996{_SEP}(?:\d{_SEP}){{8}}\d|(?<!\d)996{_SEP}(?:\d{_SEP}){{8}}\d"  # KG
    rf"|\+\s?992{_SEP}(?:\d{_SEP}){{8}}\d|(?<!\d)992{_SEP}(?:\d{_SEP}){{8}}\d"  # TJ
    rf"|\+\s?993{_SEP}(?:\d{_SEP}){{7}}\d|(?<!\d)993{_SEP}(?:\d{_SEP}){{7}}\d"  # TM
    rf"|\+\s?7{_SEP}(?:\d{_SEP}){{9}}\d"  # KZ/RU
    rf"|8[\s\-.(]{{0,2}}[679]\d\d(?:{_SEP}\d){{7}}"  # KZ/RU domestic 8 7xx / 8 9xx
    rf"|8[\s\-.(]{{0,2}}(?:6\d|12)(?:{_SEP}\d){{6}}"  # TM domestic 8 6x / 8 12
    rf"|0[\s\-(]{{0,2}}\d{{3}}(?:{_SEP}\d){{6}}"  # KG domestic 0xxx
    r"|\(?\d{2}\)?[\s-]\d{3}[\s-]\d{2}[\s-]\d{2}"  # UZ local 90 123 45 67
    r"|\(?\d{2,3}\)?[\s-]\d{3}[\s-]\d{4}|\d{3}[\s-]\d{2}[\s-]\d{2}[\s-]\d{2}"  # TJ local 93 123 4567 / 918 12 34 56
    r")(?![\w])"
)
_PASSPORT_LABEL = re.compile(
    rf"(?<![\w])((?i:паспорт|pasport|passport|төлқұжат|шиноснома|seriya|серия)[\w{_APOS}]*)"
    r"([^\n\d-]{0,20}?)(?<![A-Z])([A-Z]{1,2}\s?\d{6,9})(?![\w])"
)
# UZ series seen on passports/ID cards (AA..AH, FA/FB, KA = Karakalpakstan); review against official data.
_PASSPORT = re.compile(r"(?<![\w])(?:(?:A[A-HK]|F[AB]|KA)\s?\d{7}|N\d{8}|(?:ID|AN|AC)\d{7})(?![\w])")


def _mask_numbers_in(m: _Masker, text: str) -> str:
    """Number detectors on a fragment (URL query values); the main text uses ``_mask_numbers``."""
    inner = _Masker(text)
    inner.counts = m.counts
    _mask_numbers(inner)
    return inner.text


def _mask_numbers(m: _Masker) -> None:
    m.sub(_LABELLED_ID, lambda x: f"{x.group(1)}{x.group(2)}{m.mask('national_id')}")

    def bare_id(x: re.Match[str]) -> str | None:
        digits = x.group(1)
        if (len(digits) == 12 and iin_is_valid(digits)) or (len(digits) == 14 and pinfl_is_plausible(digits)):
            return m.mask("national_id")
        return None

    m.sub_validated(_BARE_ID, bare_id)
    m.sub_validated(_CARD, lambda x: m.mask("card") if _plausible_card(re.sub(r"\D", "", x.group(0))) else None)
    m.sub(_PASSPORT_LABEL, lambda x: f"{x.group(1)}{x.group(2)}{m.mask('passport')}")
    m.sub(_PASSPORT, lambda _: m.mask("passport"))
    m.sub(_PHONE, lambda _: m.mask("phone"))


# --------------------------------------------------------------------------- street addresses

_W = rf"[\w{_APOS}.-]"
_NUMBER = (
    r"(?:№\s?)?\d{1,5}(?:[a-zA-Zа-яА-Я](?![\w]))?(?:/\d{1,4})?"
    rf"(?:\s?-\s?(?:uy|уй|үй|xonadon|хонадон|jaý|хона)(?![\w{_APOS}]))?"
)
_HOUSE_WORD = r"(?i:д\.|дом|uy|уй|үй|house|h\.|bino|бино)"
_UNIT_WORD = (
    r"(?i:кв\.|квартира|kv\.?|apt\.?|apartment|xonadon|хонадон|пәтер|батир|корпус|корп\.|blok|блок|jaý"
    r"|д\.|дом|uy|уй|үй)"
)
_CONTINUATION = rf"(?:\s?,?\s?(?:{_UNIT_WORD}\s?{_NUMBER}|{_NUMBER}))*"
_POSTFIX_STREET = (
    rf"ko[{_APOS}]?chasi|ko[{_APOS}]?cha|mahallasi|mahalla|tor ko[{_APOS}]?chasi|shoh ko[{_APOS}]?chasi|"
    r"кўчаси|кўча|маҳалласи|маҳалла|көшесі|көшөсү|көчөсү|köçesi|köçe|street|st\.|avenue|ave\.|"
    r"проспекти|prospekti|шоҳкўчаси|shohko'chasi"
)
_PREFIX_STREET = r"ул\.|улица|улицы|пр-т|проспект|пр\.|кӯчаи|кучаи|хиёбони|даҳаи"
_PRE_TOKEN = rf"(?:\d{{1,5}}[a-zA-Zа-яА-Я]?|[{_UPPER}]{_W}*)\s+"
_ADDRESS = re.compile(
    rf"(?<![\w{_APOS}-])(?:"
    rf"(?P<pre>(?:{_PRE_TOKEN}){{0,3}})(?i:{_POSTFIX_STREET})(?![\w])(?:,?\s?(?:{_HOUSE_WORD}\s?)?(?P<n1>{_NUMBER}))?{_CONTINUATION}"
    rf"|(?i:{_PREFIX_STREET})(?![\w])\s?(?:[^\W\d_]{_W}*\s?){{1,3}}?,?\s?(?:{_HOUSE_WORD}\s?)?(?P<n2>{_NUMBER}){_CONTINUATION}"
    rf"|{_UNIT_WORD}(?![\w])\s?(?P<n3>{_NUMBER}){_CONTINUATION}"
    rf"|(?P<n4>\d{{1,5}}\s?-\s?(?i:uy|уй|үй|xonadon|хонадон)(?![\w])){_CONTINUATION}"
    r")"
)
_YEAR = re.compile(r"(?:19|20)\d\d")


def _house_number(value: str | None) -> bool:
    if not value:
        return False
    digits = re.search(r"\d+", value)
    return digits is not None and not (len(digits.group(0)) == 4 and _YEAR.fullmatch(digits.group(0)))


def _mask_addresses(m: _Masker) -> None:
    def address(x: re.Match[str]) -> str | None:
        pre = x.group("pre") or ""
        numbered = any(_house_number(x.group(g)) for g in ("n1", "n2", "n3", "n4"))
        if not numbered and not (pre and _house_number(pre.split()[0]) and pre.split()[0][0].isdigit()):
            return None
        return m.mask("address")

    m.sub_validated(_ADDRESS, address)


# --------------------------------------------------------------------------- public API


def redact_text(text: str) -> Redaction:
    """Mask personal data and secrets in ``text`` (see the module docstring). Never log ``text``."""
    if not text:
        return Redaction(text or "", {})
    m = _Masker(_PRIVATE_USE.sub("�", text))
    _mask_secrets_blocks(m)
    _protect_urls(m)
    _mask_secrets(m)
    _mask_emails(m)
    _protect_iocs(m)
    _mask_numbers(m)
    _mask_addresses(m)
    return Redaction(m.restore(), {k: v for k, v in m.counts.items() if v})


def _mask_secrets_blocks(m: _Masker) -> None:
    """PEM private keys first: their base64 body must not be mistaken for URLs, tokens or numbers."""
    m.sub(_PRIVATE_KEY, lambda _: m.mask("secret"))
