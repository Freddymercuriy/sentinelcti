# Intel connector fixtures

Recorded-style payloads for the keyed feeds (no API keys exist in CI, so no live calls are made). Shapes and
field names follow the official documentation, checked when the fixtures were written:

| File | Source of the format |
|---|---|
| `urlhaus_urls_recent.json` | https://urlhaus-api.abuse.ch/ "Query recent URLs" response example (`query_status`, `urls[]` with `id`, `urlhaus_reference`, `url`, `url_status`, `host`, `date_added`, `threat`, `blacklists`, `reporter`, `larted`, `tags`) |
| `malwarebazaar_get_recent.json` | https://bazaar.abuse.ch/api/ "Query latest malware samples" (`query=get_recent&selector=time`) response example |
| `threatfox_get_iocs.json` | https://threatfox.abuse.ch/api/ "Query recent IOCs" (`{"query": "get_iocs", "days": 1}`) and "Search an IOC" (`ip:port` example) |
| `otx_pulses_subscribed_page{1,2}.json` | OTX DirectConnect `/api/v1/pulses/subscribed` (OTX Python SDK `getall`, Elastic `ti_otx` integration mock): `results[]`, `count`, `next`, `previous`; pulse `tlp`, `tags`, `malware_families`, `attack_ids`, `indicators[]` |
| `misp_attributes_restsearch.json` | MISP OpenAPI (`app/webroot/doc/openapi.yaml`): `AttributesRestSearchResponse` = `{"response": {"Attribute": [...]}}` with `Event` and `Tag` |

Personal data in the fixtures (reporter handles, file names with person names, e-mail addresses, comments) is
deliberately present so the tests can prove the connectors drop it. All hosts use reserved `example.*` names or
public addresses taken from the vendors' own documentation examples.
