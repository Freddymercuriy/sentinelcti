"""Module 8 reference data: the settings row, verified source candidates and the region dictionary.

Idempotent (``ON CONFLICT DO NOTHING``): rows edited by operators are never overwritten on a later seed run. Seeded
rows have stable ids (uuid5), so every environment refers to the same rows. A seeded dictionary term cannot be
deleted through the API (it would come back on the next seed run); disable it instead.

Candidates: only the URLs verified on 2026-12-02, all ``proposed``; an admin approves them into ``feed_sources``
(``POST /regional/candidates/{id}/approve``). Never onion candidates (a CHECK enforces it).

Dictionary weights: an unambiguous country name, capital or domain reaches the default ``region_min_score`` (40) on its
own; other cities, demonyms, companies 25-35; ambiguous words (``Click``, ``Humo``, ``Beeline``, ``Mary``, ``Osh``)
5-15, so alone they never pass. ``keyword`` terms (stage 2) carry an incident ``category`` for the rules classifier
and never count toward the region score; distinctive words weigh 30, generic ones (``fraud``, ``exploit``) 15.
Spellings marked ``# review`` are best effort and should be checked by a native speaker.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any, cast

from sqlalchemy import Table, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncConnection

from app.models import RegionalDictionaryTerm, RegionalSourceCandidate
from app.models.regional import COUNTRIES
from app.regional.dictionary import TermSpec, detect_script, normalize_term

SEED_NAMESPACE = uuid.UUID("0c6f5b8e-6a59-4c1e-9b1d-7e2f3a4c5d60")
ALL = list(COUNTRIES)


# --------------------------------------------------------------------------- candidates


@dataclass(frozen=True)
class CandidateSeed:
    key: str
    name: str
    url: str
    connector: str
    source_type: str
    country_focus: list[str]
    language: str | None
    suggested_reliability: str
    evidence_url: str | None = None
    rationale: str | None = None


def _c(key: str, name: str, url: str, connector: str, source_type: str, countries: list[str], language: str | None,
       reliability: str, **kw: Any) -> CandidateSeed:  # fmt: skip
    return CandidateSeed(key, name, url, connector, source_type, countries, language, reliability, **kw)


CANDIDATE_SEEDS: tuple[CandidateSeed, ...] = (
    _c("uzcert_rss", "UZCERT", "https://uzcert.uz/feed/", "rss", "cert", ["UZ"], "uz", "A",
       evidence_url="https://uzcert.uz/"),
    _c("csec_html", "CSEC", "https://csec.uz/uz/news", "html", "regulator", ["UZ"], "uz", "A",
       evidence_url="https://csec.uz/"),
    _c("certkz_html", "TSARKA cert.kz", "https://cert.kz/category/novosti/", "html", "cert", ["KZ"], "ru", "B"),
    _c("kgcert_html", "KG CERT", "https://cert.gov.kg/ru/news/", "html", "cert", ["KG"], "ru", "A"),
    _c("securelist_rss", "Securelist", "https://securelist.com/feed/", "rss", "vendor_research", [], None, "B"),
    _c("groupib_rss", "Group-IB", "https://www.group-ib.com/feed/blogfeed/", "rss", "vendor_research", [], None, "B"),
    _c("talos_rss", "Cisco Talos", "https://blog.talosintelligence.com/rss/", "rss", "vendor_research", [], None, "B"),
    _c("recordedfuture_rss", "Recorded Future", "https://www.recordedfuture.com/feed", "rss", "vendor_research", [],
       None, "B"),
    _c("seqrite_rss", "Seqrite", "https://www.seqrite.com/blog/feed/", "rss", "vendor_research", [], None, "B"),
    _c("sekoia_rss", "Sekoia", "https://www.sekoia.com/blog/rss.xml", "rss", "vendor_research", [], None, "B"),
    _c("eset_rss", "ESET", "https://feeds.feedburner.com/eset/blog", "rss", "vendor_research", [], None, "B"),
    _c("unit42_rss", "Unit 42", "https://unit42.paloaltonetworks.com/feed/", "rss", "vendor_research", [], None, "B"),
    _c("checkpoint_rss", "Check Point Research", "https://research.checkpoint.com/feed/", "rss", "vendor_research",
       [], None, "B"),
    _c("therecord_rss", "The Record", "https://therecord.media/feed/", "rss", "news", [], None, "B"),
    _c("bleepingcomputer_rss", "BleepingComputer", "https://www.bleepingcomputer.com/feed/", "rss", "news", [], None,
       "B"),
    _c("thehackernews_rss", "The Hacker News", "https://feeds.feedburner.com/TheHackersNews", "rss", "news", [], None,
       "C"),
    _c("securityweek_rss", "SecurityWeek", "https://www.securityweek.com/feed/", "rss", "news", [], None, "B"),
    _c("darkreading_rss", "Dark Reading", "https://www.darkreading.com/rss.xml", "rss", "news", [], None, "B"),
    _c("gazetauz_rss", "gazeta.uz", "https://www.gazeta.uz/ru/rss/", "rss", "regional_media", ["UZ"], None, "C"),
    _c("kunuz_rss", "kun.uz", "https://kun.uz/news/rss", "rss", "regional_media", ["UZ"], None, "C"),
    _c("spotuz_rss", "spot.uz", "https://www.spot.uz/ru/rss/", "rss", "regional_media", ["UZ"], None, "C"),
    _c("tengrinews_rss", "tengrinews", "https://tengrinews.kz/news.rss", "rss", "regional_media", ["KZ"], None, "C"),
    _c("profitkz_rss", "profit.kz", "https://profit.kz/rss/", "rss", "regional_media", ["KZ"], None, "C"),
    _c("24kg_rss", "24.kg", "https://24.kg/rss/", "rss", "regional_media", ["KG"], None, "C"),
    _c("kaktus_rss", "kaktus.media", "https://kaktus.media/?rss", "rss", "regional_media", ["KG"], None, "C"),
    _c("asiaplus_rss", "asiaplus", "https://asiaplus.news/feed/", "rss", "regional_media", ["TJ"], None, "C"),
    _c("timesca_rss", "Times of Central Asia", "https://timesca.com/feed/", "rss", "regional_media", ALL, None, "C"),
    _c("gdelt", "GDELT", "https://api.gdeltproject.org/api/v2/doc/doc", "gdelt", "aggregator", ALL, None, "C",
       rationale="use FIPS TI/TX for TJ/TM"),
    _c("ransomwarelive", "ransomware.live", "https://api-pro.ransomware.live", "ransomwarelive", "aggregator", ALL,
       None, "B",
       rationale="PRO API, X-API-KEY; terms restrict redistribution; internal corroboration only until legal review"),
)  # fmt: skip


def candidate_id(key: str) -> uuid.UUID:
    return uuid.uuid5(SEED_NAMESPACE, f"candidate:{key}")


# --------------------------------------------------------------------------- dictionary


@dataclass(frozen=True)
class TermSeed:
    kind: str
    value: str
    country: str | None
    weight: int
    lang: str | None = None
    script: str | None = None
    sector: str | None = None
    aliases: tuple[str, ...] = field(default_factory=tuple)
    source_ref: str | None = None
    category: str | None = None


def _terms(kind: str, country: str | None, weight: int, *forms: tuple[str, str | None], **kw: Any) -> list[TermSeed]:
    """One seed per (value, lang); the script follows from the value."""
    return [
        TermSeed(kind, value, country, weight, lang=lang, script=detect_script(value), **kw) for value, lang in forms
    ]


COUNTRY_TERMS = [
    # Uzbekistan
    *_terms("country", "UZ", 40, ("Uzbekistan", "en"), ("O'zbekiston", "uz"), ("Ўзбекистон", "uz"),
            ("Узбекистан", "ru"), ("Өзбекстан", "kk"), ("Ӯзбекистон", "tg"), ("Özbegistan", "tk")),
    *_terms("country", "UZ", 35, ("Uzbek", "en"), ("O'zbek", "uz"), ("Узбек", "ru")),
    # Kazakhstan
    *_terms("country", "KZ", 40, ("Kazakhstan", "en"), ("Qozog'iston", "uz"), ("Қозоғистон", "uz"),
            ("Казахстан", "ru"), ("Қазақстан", "kk"), ("Qazaqstan", "kk"), ("Казакстан", "ky"),
            ("Қазоқистон", "tg"),  # review
            ("Gazagystan", "tk")),
    *_terms("country", "KZ", 35, ("Kazakh", "en"), ("Казах", "ru"), ("Qozoq", "uz")),
    # Kyrgyzstan
    *_terms("country", "KG", 40, ("Kyrgyzstan", "en"), ("Qirg'iziston", "uz"), ("Қирғизистон", "uz"),
            ("Кыргызстан", "ru"), ("Қырғызстан", "kk"), ("Gyrgyzystan", "tk")),
    TermSeed("country", "Киргизия", "KG", 40, lang="ru", script="cyrl", aliases=("Киргизи",)),  # Киргизии, Киргизию
    *_terms("country", "KG", 35, ("Kyrgyz", "en"), ("Кыргыз", "ru"), ("Киргиз", "ru")),
    # Tajikistan
    *_terms("country", "TJ", 40, ("Tajikistan", "en"), ("Tojikiston", "uz"), ("Тоҷикистон", "tg"),
            ("Таджикистан", "ru"), ("Тәжікстан", "kk"), ("Täjigistan", "tk")),
    *_terms("country", "TJ", 35, ("Tajik", "en"), ("Таджик", "ru")),
    # Turkmenistan
    *_terms("country", "TM", 40, ("Turkmenistan", "en"), ("Turkmaniston", "uz"), ("Туркманистон", "uz"),
            ("Туркменистан", "ru"), ("Türkmenistan", "tk"), ("Түрікменстан", "kk"),
            ("Түркмөнстан", "ky")),  # review
    TermSeed("country", "Туркмения", "TM", 40, lang="ru", script="cyrl", aliases=("Туркмени",)),
    *_terms("country", "TM", 35, ("Turkmen", "en"), ("Туркмен", "ru")),
]  # fmt: skip

CITY_TERMS = [
    # Uzbekistan
    *_terms("city", "UZ", 40, ("Tashkent", "en"), ("Toshkent", "uz"), ("Ташкент", "ru"), ("Тошкент", "uz")),
    *_terms("city", "UZ", 35, ("Samarkand", "en"), ("Samarqand", "uz"), ("Самарканд", "ru"), ("Bukhara", "en"),
            ("Buxoro", "uz"), ("Бухара", "ru"), ("Andijan", "en"), ("Andijon", "uz"), ("Андижан", "ru"),
            ("Namangan", "en"), ("Наманган", "ru")),
    *_terms("city", "UZ", 30, ("Fergana", "en"), ("Ferghana", "en"), ("Farg'ona", "uz"), ("Фергана", "ru"),
            ("Nukus", "en"), ("Нукус", "ru"), ("Urgench", "en"), ("Urganch", "uz"), ("Ургенч", "ru"),
            ("Termez", "en"), ("Termiz", "uz"), ("Термез", "ru"), ("Jizzakh", "en"), ("Jizzax", "uz"),
            ("Джизак", "ru")),
    *_terms("city", "UZ", 25, ("Karshi", "en"), ("Карши", "ru")),
    # "qarshi" is also the Uzbek word for "against" (Azerbaijani/Turkish "qarsi" folds the same): never decisive alone
    *_terms("city", "UZ", 10, ("Qarshi", "uz")),
    *_terms("city", "UZ", 20, ("Navoi", "en"), ("Navoiy", "uz"), ("Навои", "ru")),  # also the poet's name
    # Kazakhstan
    *_terms("city", "KZ", 40, ("Almaty", "en"), ("Алматы", "ru")),
    *_terms("city", "KZ", 35, ("Astana", "en"), ("Астана", "ru"), ("Shymkent", "en"), ("Шымкент", "ru"),
            ("Karaganda", "en"), ("Qaraghandy", "kk"), ("Караганда", "ru"), ("Aktobe", "en"), ("Aqtöbe", "kk"),
            ("Актобе", "ru"), ("Atyrau", "en"), ("Атырау", "ru")),
    # Kyrgyzstan
    *_terms("city", "KG", 40, ("Bishkek", "en"), ("Бишкек", "ru")),
    *_terms("city", "KG", 35, ("Jalal-Abad", "en"), ("Джалал-Абад", "ru"), ("Jalolobod", "uz")),
    *_terms("city", "KG", 10, ("Osh", "en"), ("Ош", "ru")),  # "osh" is also a common Uzbek word (pilaf)
    # Tajikistan
    *_terms("city", "TJ", 40, ("Dushanbe", "en"), ("Душанбе", "ru")),
    *_terms("city", "TJ", 35, ("Khujand", "en"), ("Худжанд", "ru"), ("Xo'jand", "uz")),
    *_terms("city", "TJ", 30, ("Bokhtar", "en"), ("Бохтар", "ru")),
    # Turkmenistan
    *_terms("city", "TM", 40, ("Ashgabat", "en"), ("Ашхабад", "ru"), ("Aşgabat", "tk")),
    *_terms("city", "TM", 35, ("Turkmenabat", "en"), ("Туркменабад", "ru"), ("Dashoguz", "en"), ("Дашогуз", "ru")),
    *_terms("city", "TM", 5, ("Mary", "en"), ("Мары", "ru")),  # also a first name: never decisive alone
]  # fmt: skip

TLD_TERMS = [
    TermSeed("tld", ".uz", "UZ", 40),
    TermSeed("tld", ".kz", "KZ", 40),
    TermSeed("tld", ".қаз", "KZ", 40, script="cyrl"),  # xn--80ao21a
    TermSeed("tld", ".kg", "KG", 40),
    TermSeed("tld", ".tj", "TJ", 40),
    TermSeed("tld", ".tm", "TM", 40),
]


def _org(value: str, country: str | None, sector: str, weight: int, *aliases: str) -> TermSeed:
    return TermSeed("org", value, country, weight, script=detect_script(value), sector=sector, aliases=aliases)


ORG_TERMS = [
    # government portals (domain form)
    _org("my.gov.uz", "UZ", "government", 40),
    _org("gov.uz", "UZ", "government", 40),
    _org("egov.kz", "KZ", "government", 40),
    # payments: ambiguous brand words stay low, their domains are decisive
    _org("Uzcard", "UZ", "payments", 35),
    _org("Humo", "UZ", "payments", 5),
    _org("Click", "UZ", "payments", 5),
    _org("click.uz", "UZ", "payments", 40),
    _org("Payme", "UZ", "payments", 15),
    _org("payme.uz", "UZ", "payments", 40),
    _org("Kaspi", "KZ", "payments", 25),
    _org("kaspi.kz", "KZ", "payments", 40),
    _org("Halyk", "KZ", "banking", 25),
    # banks
    _org("O'zmilliybank", "UZ", "banking", 35, "National Bank of Uzbekistan", "Uzmilliybank"),
    _org("NBU", "UZ", "banking", 10),
    _org("Kapitalbank", "UZ", "banking", 35),
    _org("Hamkorbank", "UZ", "banking", 35),
    _org("Ipoteka bank", "UZ", "banking", 30, "Ipoteka-bank"),
    _org("Agrobank", "UZ", "banking", 20),
    _org("Asakabank", "UZ", "banking", 35),
    _org("SQB", "UZ", "banking", 15, "Sanoatqurilishbank"),
    _org("Xalq banki", "UZ", "banking", 35),
    _org("Aloqabank", "UZ", "banking", 35),
    _org("TBC Bank Uzbekistan", "UZ", "banking", 40),
    _org("Anorbank", "UZ", "banking", 35),
    _org("Kaspi Bank", "KZ", "banking", 35),
    _org("Halyk Bank", "KZ", "banking", 35),
    _org("ForteBank", "KZ", "banking", 35),
    _org("Jusan", "KZ", "banking", 25, "Jusan Bank"),
    _org("Bank CenterCredit", "KZ", "banking", 35),
    # telecom
    _org("Uztelecom", "UZ", "telecom", 35, "O'zbektelekom"),
    _org("Ucell", "UZ", "telecom", 35),
    _org("Beeline Uzbekistan", "UZ", "telecom", 40),
    _org("Beeline", None, "telecom", 5),  # several countries; a common word elsewhere
    _org("Mobiuz", "UZ", "telecom", 35),
    _org("Uzmobile", "UZ", "telecom", 35),
    _org("Kazakhtelecom", "KZ", "telecom", 35),
    _org("Kcell", "KZ", "telecom", 35),
    _org("Beeline Kazakhstan", "KZ", "telecom", 40, "Beeline KZ"),
    _org("MegaCom", "KG", "telecom", 25),
    _org("o.kg", "KG", "telecom", 40),  # O! (its name alone is not matchable)
    _org("Tcell", "TJ", "telecom", 30),
    _org("Babilon-M", "TJ", "telecom", 35, "Babilon Mobile"),
    _org("Altyn Asyr", "TM", "telecom", 35),
    # energy
    _org("Uzbekneftegaz", "UZ", "energy", 35, "O'zbekneftgaz"),
    _org("Hududgaz", "UZ", "energy", 35),
    _org("Uzbekenergo", "UZ", "energy", 35),
    _org("Hududiy elektr tarmoqlari", "UZ", "energy", 35),
    _org("KazMunayGas", "KZ", "energy", 35, "KazMunaiGas"),
    _org("KEGOC", "KZ", "energy", 35),
]

ACTOR_TERMS = [
    TermSeed("actor", "TAG-193", None, 40, aliases=("UAT-6275", "Silent Lynx"),
             source_ref="https://www.recordedfuture.com/blog/tag193-regional-espionage-operations"),
    TermSeed("actor", "Silent Lynx", None, 40,
             source_ref="https://www.seqrite.com/blog/silent-lynx-apt-targeting-central-asian-entities/"),
    TermSeed("actor", "YoroTrooper", None, 40, source_ref="https://blog.talosintelligence.com/attributing-yorotrooper/"),
    TermSeed("actor", "Bloody Wolf", None, 40, source_ref="https://www.group-ib.com/blog/bloody-wolf/"),
    TermSeed("actor", "SilkParasite", None, 40,
             source_ref="https://www.bitdefender.com/en-us/blog/businessinsights/silkparasite-tracking-china-nexus-apt-across-central-asia"),
    # Tomiris is also a common Kazakh given name and a historical queen: lower weight
    TermSeed("actor", "Tomiris", None, 25, source_ref="https://securelist.com/tomiris-new-tools/118143/"),
    TermSeed("actor", "ShadowSilk", None, 40, source_ref="https://www.group-ib.com/blog/shadowsilk/"),
    TermSeed("campaign", "Ajina.Banker", None, 40, aliases=("Ajina",),
             source_ref="https://www.group-ib.com/blog/ajina-malware/"),
    TermSeed("campaign", "Qwizzserial", None, 40, source_ref="https://www.group-ib.com/blog/rise-of-qwizzserial/"),
]  # fmt: skip


def _kw(category: str, weight: int, *forms: tuple[str, str]) -> list[TermSeed]:
    """Keyword terms of one category: (value, lang) pairs; lang ``uz`` with a Cyrillic value is Uzbek Cyrillic."""
    return [
        TermSeed("keyword", value, None, weight, lang=lang, script=detect_script(value), category=category)
        for value, lang in forms
    ]


# Category hints in en, ru, uz (Latin and Cyrillic), kk, ky and tg. Terms of 5+ characters match inflections, so
# stems are used where a language inflects (``утечк`` -> утечка/утечки). Cyrillic and Latin spellings that fold to the
# same form are stored once. Entries marked ``# review`` are best effort and should be checked by a native speaker.
KEYWORD_TERMS = [
    *_kw("ransomware", 30, ("ransomware", "en"), ("вымогател", "ru"), ("шифровальщик", "ru"),
         ("shifrlovchi", "uz"), ("tovlamachi dastur", "uz"),  # review
         ("шифрлаушы", "kk"), ("шифрлөөчү", "ky"), ("барномаи тамаъҷӯ", "tg")),  # review: kk, ky, tg
    *_kw("data_leak", 30, ("data breach", "en"), ("data leak", "en"), ("leaked database", "en"),
         ("утечк", "ru"), ("слив базы", "ru"), ("sizib chiq", "uz"), ("сизиб чиқ", "uz"),
         ("деректер жылыстау", "kk"), ("маалымат агып", "ky"), ("ифшои маълумот", "tg")),  # review: kk, ky, tg
    *_kw("phishing_fraud", 30, ("phishing", "en"), ("фишинг", "ru"), ("мошенни", "ru"), ("firibgar", "uz"),
         ("фирибгар", "uz"), ("алаяқ", "kk"), ("алдамчы", "ky"), ("қаллоб", "tg")),  # review: ky, tg
    *_kw("phishing_fraud", 15, ("fraud", "en"), ("scam", "en")),
    *_kw("ddos_hacktivism", 30, ("DDoS", "en"), ("hacktivist", "en"), ("хактивист", "ru"),
         ("xakerlar hujum", "uz")),  # review
    *_kw("defacement", 30, ("defacement", "en"), ("defaced", "en"), ("дефейс", "ru"),
         ("sayt buzib", "uz")),  # review
    *_kw("apt_espionage", 30, ("espionage", "en"), ("cyberespionage", "en"), ("state-sponsored", "en"),
         ("шпионаж", "ru"), ("josuslik", "uz"), ("жосуслик", "uz"), ("тыңшылық", "kk"), ("тыңчылык", "ky"),
         ("ҷосусӣ", "tg")),  # review: kk, ky, tg
    *_kw("malware_campaign", 25, ("malware", "en"), ("trojan", "en"), ("backdoor", "en"), ("infostealer", "en"),
         ("botnet", "en"), ("вредонос", "ru"), ("троян", "ru"), ("бэкдор", "ru"), ("стилер", "ru"),
         ("zararli dastur", "uz"), ("зарарли дастур", "uz"), ("зиянды бағдарлама", "kk"),
         ("зыяндуу программа", "ky"), ("барномаи зараровар", "tg")),  # review: kk, ky, tg
    *_kw("vulnerability", 30, ("vulnerability", "en"), ("zero-day", "en"), ("уязвимост", "ru"), ("zaiflik", "uz"),
         ("заифлик", "uz"), ("осалдық", "kk"), ("аялуулук", "ky"), ("осебпазир", "tg")),  # review: ky, tg
    *_kw("vulnerability", 15, ("exploit", "en"), ("эксплойт", "ru")),
    *_kw("access_sale", 30, ("initial access", "en"), ("access broker", "en"), ("selling access", "en"),
         ("продажа доступа", "ru"), ("брокер доступа", "ru"), ("kirish huquqini sot", "uz")),  # review: uz
]  # fmt: skip

DICTIONARY_SEEDS: tuple[TermSeed, ...] = (
    *COUNTRY_TERMS,
    *CITY_TERMS,
    *TLD_TERMS,
    *ORG_TERMS,
    *ACTOR_TERMS,
    *KEYWORD_TERMS,
)


def term_id(kind: str, normalized: str, country: str | None) -> uuid.UUID:
    return uuid.uuid5(SEED_NAMESPACE, f"term:{kind}|{normalized}|{country or ''}")


def _unique_seeds() -> list[tuple[TermSeed, str]]:
    """Seeds whose normalized form is new (``Ташкент`` folds to ``tashkent`` like ``Tashkent``: the first wins)."""
    seen: set[tuple[str, str, str | None]] = set()
    out = []
    for seed in DICTIONARY_SEEDS:
        normalized = normalize_term(seed.kind, seed.value)
        key = (seed.kind, normalized, seed.country)
        if key not in seen:
            seen.add(key)
            out.append((seed, normalized))
    return out


def seed_term_specs() -> list[TermSpec]:
    return [
        TermSpec(
            id=term_id(seed.kind, normalized, seed.country),
            kind=seed.kind,
            value=seed.value,
            normalized=normalized,
            country=seed.country,
            weight=seed.weight,
            aliases=seed.aliases,
            category=seed.category,
            sector=seed.sector,
        )
        for seed, normalized in _unique_seeds()
    ]


SEEDED_TERM_IDS = frozenset(spec.id for spec in seed_term_specs())


# --------------------------------------------------------------------------- apply


async def apply(conn: AsyncConnection) -> None:
    await conn.execute(text("INSERT INTO regional_settings (id) VALUES (1) ON CONFLICT DO NOTHING"))

    candidates = cast(Table, RegionalSourceCandidate.__table__)
    await conn.execute(
        pg_insert(candidates)
        .values(
            [
                {
                    "id": candidate_id(c.key),
                    "key": c.key,
                    "name": c.name,
                    "url": c.url,
                    "connector": c.connector,
                    "source_type": c.source_type,
                    "country_focus": c.country_focus,
                    "language": c.language,
                    "suggested_reliability": c.suggested_reliability,
                    "evidence_url": c.evidence_url,
                    "rationale": c.rationale,
                    "status": "proposed",
                }
                for c in CANDIDATE_SEEDS
            ]
        )
        .on_conflict_do_nothing()
    )

    terms = cast(Table, RegionalDictionaryTerm.__table__)
    await conn.execute(
        pg_insert(terms)
        .values(
            [
                {
                    "id": term_id(seed.kind, normalized, seed.country),
                    "kind": seed.kind,
                    "value": seed.value,
                    "normalized": normalized,
                    "country": seed.country,
                    "lang": seed.lang,
                    "script": seed.script,
                    "weight": seed.weight,
                    "sector": seed.sector,
                    "aliases": list(seed.aliases),
                    "enabled": True,
                    "source_ref": seed.source_ref,
                    "category": seed.category,
                }
                for seed, normalized in _unique_seeds()
            ]
        )
        .on_conflict_do_nothing()
    )
