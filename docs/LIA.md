# LIA-SENTINEL-001 — Legitimate Interests Assessment

| Field | Value |
|---|---|
| Reference | **LIA-SENTINEL-001**, version 1.1-draft (Part D added) |
| Date | 2026-12-02; Part D 2026-12-03 |
| Controller | `<Organization legal name>` (placeholder) |
| Owner | SOC manager (role); reviewed by the DPO |
| Basis assessed | GDPR Art. 6(1)(f), with Recital 47 (fraud prevention) and Recital 49 (network and information security) |
| Covers | (A) threat-intelligence ingestion, (B) HIBP monitoring of employee accounts on organization domains, (C) alerting and reporting, (D) the Central Asia threat feed (Module 8) |
| Related | [DPIA.md](DPIA.md) (risks R-xx, actions DA-xx), [THREAT_MODEL.md](THREAT_MODEL.md) (TM-xx) |

Paths are relative to `backend/`. Status words follow the DPIA: **Implemented**, **Designed (contract)**, **Planned (feat/web / feat/deploy)**, **Gap**.

---

## 0. How the system uses this reference

| Where | What | Evidence |
|---|---|---|
| Configuration | `default_lia_ref = "LIA-SENTINEL-001"` (env `SENTINEL_DEFAULT_LIA_REF`) | `app/config.py` |
| Scheduled checks | `system_basis(check_type)` returns basis `legitimate_interests`, a fixed purpose per check type and this reference | `app/core/privacy.py::system_basis`; `tests/integration/test_privacy.py::test_system_basis_uses_legitimate_interests_with_configured_lia` |
| Feed runs | Each run copies the source's basis and purpose; when the source has no `lia_ref`, this reference is used | `app/feeds/runner.py`; `tests/integration/test_feeds_runner.py::test_source_lia_reference_and_previous_cursor_are_used` |
| Database | `ck_processing_records_lia_required`: a record with basis `legitimate_interests` must carry an `lia_ref` | `app/models/foundation.py::ProcessingRecord`; `tests/integration/test_privacy.py::test_database_rejects_checks_without_a_valid_lawful_basis` |
| Manual HIBP checks | The caller supplies `lia_ref` with the request; it is required for `legitimate_interests` | `app/api/v1/exposures.py::request_check`; `tests/integration/test_exposure_api.py::test_check_requires_a_valid_lawful_basis` |
| Module 8 sources (Part D) | Each regional source's registry profile stores its basis, purpose and `lia_ref` (this reference unless another is given); runs copy them into `regional_watch` or `darkweb_watch` records, image intake into `media_analysis` records | `app/regional/registry.py`, `app/regional/media/intake.py`; `tests/integration/test_regional_api.py::test_admin_registers_a_disabled_source_with_profile_and_lawful_basis` |

Versioning rule: editorial changes keep the reference. A change to purposes, data categories or safeguards that alters the balance needs a new reference (`LIA-SENTINEL-002`) and a config change, so that processing records show which assessment applied. Today any non-empty string passes as `lia_ref` on manual checks; validating it against a register of approved references is action DA-10 / TM-27.

---

## Part A — Threat-intelligence ingestion (`feed_ingest`, Module 1)

### A.1 Purpose test
| Question | Answer |
|---|---|
| What is the interest? | Ensuring the security of the organization's networks and information systems: detect malicious IPs, domains, URLs and files, and known-exploited vulnerabilities, that target or affect organization assets. |
| Is it legitimate? | Yes. Recital 49 names processing "strictly necessary and proportionate for the purposes of ensuring network and information security" as a legitimate interest, including preventing unauthorized access and stopping attacks. Art. 32 requires appropriate security; NIS2-type obligations may also apply (`<confirm applicability>`). |
| Who benefits? | The organization, its employees and customers (fewer intrusions and fraud), and the wider community through shared intelligence. |
| Is it specific and current? | Yes: continuous, documented threat activity; the purpose text is stored on every processing record ("Threat intelligence collection for network and information security (GDPR Recital 49)", `app/core/privacy.py::SYSTEM_PURPOSES`). |

### A.2 Necessity test
| Question | Answer |
|---|---|
| Does the processing achieve the purpose? | Yes. Indicators are matched against organization assets and raise alerts (`app/intel/sink.py`, `ioc.asset_match`). |
| Is personal data necessary? | The indicator values are the detection signal. IP addresses and URLs can be personal data (they may relate to an identifiable subscriber or embed a person's details), but they cannot be replaced by anonymous data without losing the ability to detect. |
| Less intrusive alternatives? | Vendor appliances with opaque feeds give no control over minimization or retention. Hash-only feeds miss network indicators. Neither achieves the purpose as well. |
| Minimization in place | **Implemented**: email is not an indicator type (`app/intel/connectors/otx.py::TYPE_MAP`, `app/intel/connectors/misp.py::SIMPLE_TYPES`); reporter and submitter names, sample file names and comments are dropped (docstrings of `app/intel/connectors/urlhaus.py`, `threatfox.py`, `malwarebazaar.py`); URL user-info and fragments are removed and non-global IPs dropped (`app/intel/canonical.py`; `tests/unit/test_intel_canonical.py::test_never_returns_a_non_global_ip`); raw feed payloads are not stored (ARCHITECTURE §1). **Gap**: URL query strings are kept verbatim and can hold a phishing victim's address (TM-17, DA-07). |

### A.3 Balancing test
| Factor | Assessment |
|---|---|
| Nature of the data | IP addresses, domains, URLs and hashes. No special-category data expected. Some IPs belong to compromised home or small-business devices whose owners are victims, not attackers. |
| Reasonable expectations | Operators of malicious infrastructure cannot expect it to stay out of security tools. Owners of compromised devices: the indicators are already published by public or community feeds whose purpose is defence; Recital 49 makes this processing foreseeable. Shared IPs (CGNAT, hosting) affect innocent users only if an indicator is used to block, which this platform does not do itself. |
| Impact on individuals | Low. The platform takes no decision about any person. Indicators feed analyst triage. Possible downstream effect: a SIEM or firewall that consumes exports may block an address used by others. |
| Safeguards | **Implemented**: time-to-live and confidence decay per type (IPs 14-day TTL, 7-day half-life; ARCHITECTURE §5.2; `tests/unit/test_intel_scoring.py::test_ttl_and_half_life_tables`); expired and false-positive indicators purged 180 days after expiry (`app/core/privacy.py::purge_expired`); allowlist and `false_positive` status (`tests/integration/test_intel_allowlist_api.py::test_create_allowlists_matching_active_iocs`); most-restrictive TLP kept (`tests/integration/test_intel_sink.py::test_tlp_never_downgrades_and_defaults_to_the_source`); exports audited and capped (`tests/integration/test_intel_iocs_api.py::test_csv_export_is_attachment_formula_safe_and_audited`, `::test_export_is_capped`); a processing record per run with counts only. **Gaps**: TLP not enforced on API reads and exports (TM-08). |
| Data-subject rights | Art. 11(2): the controller cannot identify these individuals without information they provide; a requester can be served by searching the value they give (DPIA §6). |

### A.4 Conclusion for Part A
Legitimate interests can be relied on. The interest is strong (Recital 49), the data are minimized and short-lived, and the impact on individuals is low. Conditions: close TM-08 and DA-07.

Outcome: `<approved / approved with conditions / rejected>` — decided by `<name, role>` on `<date>`.

---

## Part B — HIBP monitoring of employee accounts on organization domains (`hibp_domain_search`, Module 2)

### B.1 Purpose test
| Question | Answer |
|---|---|
| What is the interest? | Preventing account takeover: find organization accounts whose credentials appeared in third-party breaches and get them reset before attackers use them (credential stuffing, password reuse). |
| Is it legitimate? | Yes: Recital 49 (preventing unauthorized access to electronic communications networks and systems); Art. 32 security of processing for the data those accounts protect. |
| Who benefits? | The organization, and the employees themselves (their accounts are protected and they are told to change a compromised password). |
| Is it specific and current? | Yes. Breaches are published continuously; stealer logs and password dumps are used in real attacks. Purpose text on every record: "Detect compromised credentials of employee accounts on organization-owned domains". |

### B.2 Necessity test
| Question | Answer |
|---|---|
| Does the processing achieve the purpose? | Yes: each new (address, breach) pair becomes an exposure and an alert; analysts trigger a reset through the corporate IdP (`app/exposure/reset.py`). |
| Is there a less intrusive way? | Per-address HIBP queries would send every employee address to a third party: more intrusive. IdP-native leaked-credential detection (where available) covers only IdP accounts and is complementary. The domain search sends only a domain name and needs the domain to be verified with HIBP. |
| Scope limits | **Implemented**: only `assets` rows with `type='domain'`, `verified_at` set and `monitor_hibp` on; enforced by a DB CHECK and a service guard (`app/models/foundation.py`; `app/exposure/service.py::is_monitorable`; `tests/integration/test_exposure_service.py::test_guard_refuses_domains_that_are_not_verified_and_monitored`); no endpoint accepts an individual address (`app/exposure/schemas.py::CheckRequest` takes an `asset_id`). **Gap**: asset verification is an admin attestation (TM-01, DA-06); HIBP's own domain verification is the external backstop (`tests/unit/test_exposure_hibp.py::test_unverified_domain_is_a_typed_error`). |
| Data kept | Only aliases that appear in a breach; fabricated and spam-list breaches skipped; address stored encrypted with a blind index and a masked form; no passwords are received or stored (`app/exposure/service.py::_store`; `tests/integration/test_exposure_service.py::test_new_pairs_become_encrypted_scored_exposures`, `::test_records_counts_only_and_skips_spam_and_fabricated_breaches`). |
| Frequency | Daily sweep (`sentinel.exposure.check_domains`, 04:40) plus on-demand checks by analysts, each with its own processing record. |

### B.3 Balancing test
| Factor | Assessment |
|---|---|
| Nature of the data | Work email address plus the fact of appearing in a named breach and the data classes exposed. Mostly low sensitivity, but membership of a breach that HIBP flags as **sensitive** (e.g., an adult or dating site) can suggest special-category information. Former employees and functional mailboxes are also covered. |
| Relationship and power imbalance | Employer–employee: consent is not appropriate; monitoring must be transparent and limited. The platform must not be used to evaluate performance or conduct (DPIA §7.1 item 9). |
| Reasonable expectations | Employees can reasonably expect their employer to secure corporate accounts and to act when a work address shows up in a breach, especially after a privacy notice. They would not expect the SOC to learn about personal use of the work address on sensitive sites: hence the restriction of sensitive breaches. |
| Impact on individuals | Positive: account protection. Negative: perceived surveillance (R-01), wrong attribution (R-02), inference from sensitive breaches (R-06), forced password reset (minor inconvenience). |
| Safeguards (implemented) | Masked by default; full address only with `exposures:read_pii` (analysts, admins) and each view audited as `exposure.pii_view` (`tests/integration/test_exposure_api.py::test_list_returns_full_emails_to_pii_readers_and_audits_the_view`); sensitive breach names and data classes visible only with `exposures:read_sensitive` (admins) (`::test_sensitive_breaches_are_restricted_without_read_sensitive`); reset webhook never names a sensitive breach (`tests/integration/test_exposure_reset.py::test_webhook_never_names_a_sensitive_breach`); events, alerts, notifications and reports carry the masked form or aggregates only (`tests/integration/test_alerting_engine.py::test_exposure_alert_evidence_holds_no_personal_data`, `tests/integration/test_reports_generate.py::test_breach_exposure_is_aggregates_only`); every state change audited, notes masked (`tests/integration/test_exposure_workflow.py::test_emails_typed_into_notes_are_masked_in_the_audit_log`); closed cases deleted 365 days after closure (`app/core/privacy.py::purge_expired`); MFA for all analysts (`tests/integration/test_auth_flow.py::test_login_without_mfa_is_denied`). |
| Safeguards (open) | DA-01 reveal-on-demand and volume alert; DA-02 mask the address on sensitive exposures unless the caller also has `read_sensitive`; DA-04 close exposures of leavers and non-existent mailboxes; DA-05 suppression list; DA-06 real asset verification; DA-11 employee notice and works agreement. |

### B.4 Conclusion for Part B
Legitimate interests can be relied on **with conditions**. The interest is strong and the method is the least intrusive available, but the employment context and the sensitive-breach inference require the open safeguards. Conditions before go-live: DA-01, DA-02, DA-04, DA-06, DA-11.

Outcome: `<approved / approved with conditions / rejected>` — decided by `<name, role>` on `<date>`.

---

## Part C — Alerting and reporting (Module 7, `report_generation`)

### C.1 Purpose test
| Question | Answer |
|---|---|
| What is the interest? | Timely response to detections (alerts and notifications to responders) and accountability to management (periodic security reports). |
| Is it legitimate? | Yes: it is the operational part of the security purpose in Parts A and B, and supports accountability (Art. 5(2)). |
| Who benefits? | The organization, employees and customers through faster response. |

### C.2 Necessity test
| Question | Answer |
|---|---|
| Is personal data needed in alerts? | Only references. Exposure alerts hold the exposure id and the masked address; titles never contain the address (`app/alerting/templates.py`). IOC alerts hold indicator values needed for response. |
| In notifications? | Messages are built from alert title, summary, severity, risk, ATT&CK ids and a link; addresses in free text are masked; evidence and score breakdowns are never sent (`app/outputs/messages.py`; `tests/unit/test_outputs_messages.py::test_alert_message_masks_email_addresses_in_free_text`). |
| In reports? | Default templates are aggregates; breach-exposure reports hold no addresses; restricted-TLP values are counted, not listed (`app/reports/generators.py`; `tests/integration/test_reports_generate.py::test_ioc_digest_counts_everything_but_withholds_restricted_tlp_values`). Attachments are opt-in and email-only, ≤ 5 MB (`app/reports/service.py`). |

### C.3 Balancing test
| Factor | Assessment |
|---|---|
| Nature and recipients | Internal responders and stakeholders; channels configured by admins only (`channels:write`). Slack and SaaS SIEMs are processors, possibly outside the EEA (DPIA §2.4). |
| Reasonable expectations | Employees expect security findings to reach the security team; they do not expect their address in chat tools, so only masked forms are sent. |
| Impact | Low with masking and aggregation. |
| Safeguards (implemented) | Masking; aggregation; channel secrets write-only; delivery errors scrubbed (`tests/integration/test_outputs_delivery.py::test_errors_never_store_secrets`); report downloads audited (`tests/integration/test_reports_api.py::test_download_is_an_audited_attachment`); retention: notifications 90 d, closed alerts 395 d, reports 90 d; a processing record per report (`tests/integration/test_reports_generate.py::test_ad_hoc_generation_stores_file_hash_expiry_and_processing_record`). |
| Safeguards (open) | Restrict email recipients to organization domains (TM-09); TLP-aware exports (TM-08); alert-storm control (TM-07); DPAs and transfer tools for Slack and SIEM (DA-09). |

### C.4 Conclusion for Part C
Legitimate interests can be relied on. Condition: DA-09 and TM-09 before external processors receive notifications.

Outcome: `<approved / approved with conditions / rejected>` — decided by `<name, role>` on `<date>`.

---

## Part D — Central Asia threat feed (Module 8: `regional_watch`, `darkweb_watch`, `media_analysis`, publishing)

Module 8 as built through its Stage 7 (DPIA §8.2, ARCHITECTURE §3.1a–§3.1g). Every source and every processing
switch is off by default (DPIA §8.2.1). Points that depend on a lawyer are marked **Pending (lawyer)** with their
question id in LEGAL_QUESTIONS.md (listed per country in DPIA §8.2.11); this part states no legal conclusion on them.

### D.1 Purpose test
| Question | Answer |
|---|---|
| What is the interest? | Network and information security of the organisation: early knowledge of attacks, leaks, fraud campaigns and exploited vulnerabilities that hit organisations in Uzbekistan, Kazakhstan, Kyrgyzstan, Tajikistan and Turkmenistan, the organisation's own sector and its verified assets (asset matches). If the owner switches publishing on, also warning the public through the organisation's Telegram channel. |
| Is it legitimate? | The internal processing serves the interest Part A relies on: Recital 49 names network and information security as a legitimate interest. Publishing to the public is a further interest that Part A does not cover; whether it is lawful, and what duties the channel has, is **Pending (lawyer)**: L3, L4 and L12. |
| Who benefits? | The organisation and its customers; if publishing is on, organisations in the region and the public. |
| Is it specific and current? | Yes: each processing record stores its purpose: "Network and information security: regional threat intelligence from published sources" (`regional_watch`), "... from published leak-site listings" (`darkweb_watch`), "... analysis of images attached to published threat reports" (`media_analysis`) (`app/core/privacy.py::SYSTEM_PURPOSES`). |

### D.2 Necessity test
| Question | Answer |
|---|---|
| Does the processing achieve the purpose? | Collection, the region filter, clustering and classification turn scattered reports into incidents with a confidence and a severity (`app/regional/pipeline/`); matches with verified assets raise `regional.asset_match` alerts. |
| Is personal data necessary? | The purpose needs reports about organisations, not about people. Personal data comes along because published reports mention people (DPIA §8.2.2); it is not the target: names are not extracted, contact data and identifiers are masked before storage, and the victim is an organisation. |
| Less intrusive alternatives? | Titles and links only would miss the evidence the region filter needs, so a masked snippet of at most 1000 characters is kept, never the full text. Telegram is read through the public web preview without an account by default; MTProto is chosen per channel. Rules work without a model; the model is local (no transfer) and off by default. Leak sites are read only at addresses the owner enters, and an enabled ransomware.live source that already reports the group triggers a warning. |
| Minimization in place | **Implemented**: masking with `redact_text` before storage, no raw or full text, tombstones instead of irrelevant items, the Telegram observation boundary, onion listings without files, links or URLs, images kept as derived text with files deleted within 7 days (DPIA §8.2.3); retention per class (DPIA §8.2.4). **Gap**: person names in report text are not masked (DPIA R-12). |

### D.3 Balancing test
| Factor | Assessment |
|---|---|
| Nature of the data | Masked published report text that can name organisations and people (officials, employees, suspects, researchers); claimed victims, which are organisations but can be a sole trader; images that can show people or documents (files for at most 7 days, derived text after). Special-category data is not sought, but a report on a breach at a clinic or on a criminal case can touch it. |
| Reasonable expectations | The text was published by its authors (CERTs, vendors, news sites, public Telegram channels). Leak-site claims are published by criminals against the victims' will, so a victim cannot be assumed to expect its name repeated: the default is `sector_only`, and ransomware.live and onion claims are never published. Whether reading public Telegram channels with a program fits Telegram's terms is **Pending (lawyer)**: L7 (Q7.1–Q7.5). |
| Impact on individuals | Internal processing: no decision about any person, no profile, no search by person. Publishing: an organisation, or a sole trader, named in a false claim could suffer harm to its reputation (DPIA R-11); liability and the rebuttal procedure are **Pending (lawyer)**: L5. |
| Safeguards | **Implemented**: the registry (a `legal_ref` and an approver per source); every switch off by default and audited; masking before storage; a local model only, behind the Telegram and onion gates; the personal-data image detector; the publication matrix, the review queue, the victim-naming rule, template summaries and no incident title in posts; retention per class. **Gaps**: no correction procedure for a sent post (BACKLOG RG-14, THREAT_MODEL TM-28); photos of people without text (RG-05c, DPIA DA-15); names in text not masked (R-12). |
| Cross-border and local-law aspects | The model runs on the platform host, so the LLM step transfers nothing. Telegram (Bot API, MTProto) is outside the organisation's control and location (DPIA §2.4). Which local law applies to the processing and to posts about organisations in the five countries is **Pending (lawyer)**: L1, L11, L12, Q7.9 and Q7.10 (DPIA §8.2.11). |
| Data-subject rights | As in Part A, Art. 11(2): the platform holds no identifier for the people mentioned; a request can be served by searching the text the requester gives (DPIA §6). An objection to a sent post has no correction flow yet (RG-14). |

### D.4 Conclusion for Part D
Not concluded. The balance above is factual and is for the DPO. The internal processing rests on the interest of
Part A; publishing, Telegram content in the LLM and onion reading also wait for the lawyer's answers named above
and stay off until then (DPIA DA-14). Conditions for any decision: DA-14, DA-15, and RG-14 before publishing (TM-28).

Reference: Part D is added to LIA-SENTINEL-001 because Module 8's processing records already carry that reference
(the platform default). The DPO decides whether Module 8 needs its own reference (`LIA-SENTINEL-002`); it would then
be set in each regional source profile or as `SENTINEL_DEFAULT_LIA_REF` (§0, versioning rule).

Outcome: `<approved / approved with conditions / rejected>` — decided by `<name, role>` on `<date>`.

---

## Overall outcome

| Part | Can rely on Art. 6(1)(f)? | Conditions | Decision |
|---|---|---|---|
| A Threat intelligence | Yes | TM-08, DA-07 | `<…>` |
| B HIBP employee monitoring | Yes, with conditions | DA-01, DA-02, DA-04, DA-06, DA-11 | `<…>` |
| C Alerting and reporting | Yes | DA-09, TM-09 | `<…>` |
| D Central Asia threat feed | Pending: DPO review; the lawyer's answers for publishing, Telegram content in the LLM and onion reading (DPIA §8.2.11) | DA-14, DA-15, RG-14, TM-28 | `<…>` |

Module 8 is Part D. Out of scope for this LIA: Modules 3–6. Module 6 relies on contract or consent (DPIA §3.1, §8.1); Modules 3–5 need an extension of this LIA (or a new reference) before build.

## Review
| Item | Value |
|---|---|
| Next review date | `<YYYY-MM-DD>` (at most 12 months after approval) |
| Review triggers | New data source or recipient; change of HIBP terms or verification model; new module; a lawyer's answer to a Module 8 question, or switching on a Module 8 feature (publishing, Telegram content in the LLM, onion reading, image description); a personal-data breach involving the platform; any objection under Art. 21 that is upheld; closure of the conditions above |
| Sign-off | Owner `<…>`; DPO `<…>`; date `<…>` |
