"""Deterministic Uzbek (Latin) incident summary used when no validated LLM summary exists (``summary_source``
``template``). It states only structured facts (category, countries, severity, claim state, CVE ids, number of
sources), never item text. Wording marked ``# review`` should be checked by a native speaker.
"""

from __future__ import annotations

from collections.abc import Sequence

CATEGORY_UZ = {  # review
    "ransomware": "to'lov talab qiluvchi dastur (ransomware) hujumi",
    "data_leak": "ma'lumotlar sizib chiqishi",
    "phishing_fraud": "fishing va firibgarlik",
    "ddos_hacktivism": "DDoS hujumi yoki xaktivistlar faoliyati",
    "defacement": "veb-sayt ko'rinishini buzish (defacement)",
    "apt_espionage": "APT guruhlarining josuslik faoliyati",
    "malware_campaign": "zararli dastur tarqatish kampaniyasi",
    "vulnerability": "zaiflik",
    "access_sale": "tizimlarga kirish huquqini sotish",
    "other": "kiberxavfsizlik hodisasi",
}
COUNTRY_UZ = {"UZ": "O'zbekiston", "KZ": "Qozog'iston", "KG": "Qirg'iziston", "TJ": "Tojikiston", "TM": "Turkmaniston"}
SEVERITY_UZ = {"critical": "kritik", "high": "yuqori", "medium": "o'rta", "low": "past", "info": "axborot"}  # review


def template_summary(
    *,
    category: str,
    severity: str,
    countries: Sequence[str],
    cves: Sequence[str],
    is_claim: bool,
    sources: int,
    global_critical: bool,
) -> str:
    where = ", ".join(COUNTRY_UZ[c] for c in countries if c in COUNTRY_UZ)
    what = CATEGORY_UZ.get(category, CATEGORY_UZ["other"])
    if global_critical and not where:
        first = f"Global ahamiyatga ega {what} qayd etildi (CISA KEV)."
    elif where:
        first = f"{where} bo'yicha {what} haqida xabar qayd etildi."
    else:
        first = f"Mintaqa bo'yicha {what} haqida xabar qayd etildi."
    parts = [first, f"Xavf darajasi: {SEVERITY_UZ.get(severity, severity)}."]
    if is_claim:
        parts.append("Bu hujumchilarning tasdiqlanmagan da'vosi.")
    if cves:
        parts.append("Tegishli zaifliklar: " + ", ".join(cves[:3]) + ("." if len(cves) <= 3 else " va boshqalar."))
    parts.append(f"Manbalar soni: {sources}.")
    return " ".join(parts)
