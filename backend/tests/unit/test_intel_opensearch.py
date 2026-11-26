"""OpenSearch client (app.intel.opensearch) against respx-mocked OpenSearch REST responses."""

import base64
import datetime as dt
import json
import uuid
from types import SimpleNamespace

import httpx
import pytest
import respx

from app.intel import opensearch as osx
from tests.helpers.intel_factories import OS_URL, bulk_actions, opensearch_bulk_responder, os_fixture

BULK = f"{OS_URL}/_bulk"
T0 = dt.datetime(2026, 11, 20, 8, 30, tzinfo=dt.UTC)


def ioc(**kw):
    values = {
        "id": uuid.UUID("0b8f8f0e-0d1e-5c8a-9c55-2a3f6d1e4b10"),
        "type": "domain",
        "value": "c2.evil.example",
        "status": "active",
        "confidence": 68,
        "tlp": "amber",
        "first_seen": T0,
        "last_seen": T0 + dt.timedelta(days=2),
        "expires_at": T0 + dt.timedelta(days=62),
        "tags": ["c2", "cobaltstrike"],
        "threat_types": ["botnet_cc"],
        "malware_families": ["Cobalt Strike"],
        "attack_techniques": ["T1071"],
    }
    values.update(kw)
    return SimpleNamespace(**values)


@pytest.fixture
def client():
    return osx.OpenSearchClient(OS_URL, alias="sentinel-iocs", username="sentinel", password="s3cret-pw")


# --------------------------------------------------------------------------- configuration


def test_disabled_without_url():
    assert osx.enabled() is False
    assert osx.OpenSearchClient.from_settings() is None


def test_enabled_from_settings(settings_env):
    settings_env(opensearch_url=OS_URL, opensearch_index="cti-iocs", opensearch_username="svc")
    assert osx.enabled() is True
    client = osx.OpenSearchClient.from_settings()
    assert client is not None
    assert (client.alias, client.base_index) == ("cti-iocs", "cti-iocs-v1")


# --------------------------------------------------------------------------- mapping and documents


def test_mapping_follows_the_data_model():
    props = osx.INDEX_BODY["mappings"]["properties"]
    assert osx.INDEX_BODY["mappings"]["dynamic"] == "strict"
    for name in ("id", "type", "status", "tlp", "tags", "sources", "threat_types", "malware_families"):
        assert props[name] == {"type": "keyword"}, name
    assert props["attack_techniques"] == {"type": "keyword"}
    assert props["confidence"] == {"type": "short"}
    for name in ("first_seen", "last_seen", "expires_at"):
        assert props[name] == {"type": "date"}
    value = props["value"]
    assert value["type"] == "keyword"
    text = value["fields"]["text"]
    assert text["type"] == "text"
    analysis = osx.INDEX_BODY["settings"]["analysis"]
    tokenizer = analysis["analyzer"][text["analyzer"]]["tokenizer"]
    assert analysis["tokenizer"][tokenizer]["type"] == "edge_ngram"
    assert text["search_analyzer"] in analysis["analyzer"]


def test_document_for_has_exactly_the_mapped_fields():
    doc = osx.document_for(ioc(), ["urlhaus", "threatfox"])
    assert set(doc) == set(osx.INDEX_BODY["mappings"]["properties"])
    assert doc == {
        "id": "0b8f8f0e-0d1e-5c8a-9c55-2a3f6d1e4b10",
        "type": "domain",
        "value": "c2.evil.example",
        "status": "active",
        "confidence": 68,
        "tlp": "amber",
        "first_seen": "2026-11-20T08:30:00+00:00",
        "last_seen": "2026-11-22T08:30:00+00:00",
        "expires_at": "2027-01-21T08:30:00+00:00",
        "tags": ["c2", "cobaltstrike"],
        "sources": ["urlhaus", "threatfox"],
        "threat_types": ["botnet_cc"],
        "malware_families": ["Cobalt Strike"],
        "attack_techniques": ["T1071"],
    }


# --------------------------------------------------------------------------- bulk


@respx.mock
async def test_index_documents_bulk_upserts_through_the_alias(client):
    route = respx.post(BULK, params={"require_alias": "true"}).mock(side_effect=opensearch_bulk_responder())
    docs = [osx.document_for(ioc(), ["otx"]), osx.document_for(ioc(id=uuid.uuid4(), value="b.example"), [])]
    async with client:
        result = await client.index_documents(docs)
    assert result == osx.BulkResult(indexed=2, deleted=0)
    request = route.calls.last.request
    assert request.headers["content-type"] == "application/x-ndjson"
    assert request.headers["authorization"] == "Basic " + base64.b64encode(b"sentinel:s3cret-pw").decode()
    assert request.content.endswith(b"\n")
    actions = bulk_actions(request)
    assert [(a, m) for a, m, _ in actions] == [
        ("index", {"_index": "sentinel-iocs", "_id": docs[0]["id"]}),
        ("index", {"_index": "sentinel-iocs", "_id": docs[1]["id"]}),
    ]
    assert [source for _, _, source in actions] == docs


@respx.mock
async def test_bulk_is_split_into_chunks(client, monkeypatch):
    monkeypatch.setattr(osx, "BULK_CHUNK", 2)
    route = respx.post(BULK).mock(side_effect=opensearch_bulk_responder())
    docs = [osx.document_for(ioc(id=uuid.uuid4()), []) for _ in range(5)]
    async with client:
        result = await client.index_documents(docs)
    assert result.indexed == 5
    assert [len(bulk_actions(c.request)) for c in route.calls] == [2, 2, 1]


@respx.mock
async def test_empty_bulk_sends_nothing(client):
    async with client:
        assert await client.index_documents([]) == osx.BulkResult()
        assert await client.delete_documents([]) == osx.BulkResult()
    assert not respx.calls


@respx.mock
async def test_delete_documents_tolerates_missing_documents(client):
    route = respx.post(BULK, params={"require_alias": "true"}).mock(side_effect=opensearch_bulk_responder())
    async with client:
        result = await client.delete_documents(["a", "b"])
    assert result == osx.BulkResult(indexed=0, deleted=2)
    assert [(a, m) for a, m, _ in bulk_actions(route.calls.last.request)] == [
        ("delete", {"_index": "sentinel-iocs", "_id": "a"}),
        ("delete", {"_index": "sentinel-iocs", "_id": "b"}),
    ]


@respx.mock
async def test_missing_alias_is_created_with_the_mapping_then_retried(client):
    bulk = respx.post(BULK).mock(side_effect=opensearch_bulk_responder("bulk_item_alias_missing", "bulk_item_ok"))
    get_alias = respx.get(f"{OS_URL}/_alias/sentinel-iocs").mock(
        return_value=httpx.Response(404, json=os_fixture("alias_missing"))
    )
    create = respx.put(f"{OS_URL}/sentinel-iocs-v1").mock(
        return_value=httpx.Response(200, json=os_fixture("create_index"))
    )
    async with client:
        result = await client.index_documents([osx.document_for(ioc(), [])])
    assert result.indexed == 1
    assert bulk.call_count == 2 and get_alias.call_count == 1
    body = json.loads(create.calls.last.request.content)
    assert body["aliases"] == {"sentinel-iocs": {}}
    assert body["mappings"] == osx.INDEX_BODY["mappings"]
    assert body["settings"] == osx.INDEX_BODY["settings"]


@respx.mock
async def test_existing_index_without_alias_gets_the_alias(client):
    respx.get(f"{OS_URL}/_alias/sentinel-iocs").mock(return_value=httpx.Response(404, json=os_fixture("alias_missing")))
    respx.put(f"{OS_URL}/sentinel-iocs-v1").mock(return_value=httpx.Response(400, json=os_fixture("index_exists")))
    aliases = respx.post(f"{OS_URL}/_aliases").mock(return_value=httpx.Response(200, json=os_fixture("acknowledged")))
    async with client:
        assert await client.ensure_index() == ["sentinel-iocs-v1"]
    assert json.loads(aliases.calls.last.request.content) == {
        "actions": [{"add": {"index": "sentinel-iocs-v1", "alias": "sentinel-iocs"}}]
    }


@respx.mock
async def test_ensure_index_is_a_no_op_when_the_alias_exists(client):
    respx.get(f"{OS_URL}/_alias/sentinel-iocs").mock(return_value=httpx.Response(200, json=os_fixture("get_alias")))
    async with client:
        assert await client.ensure_index() == ["sentinel-iocs-v1"]
    assert len(respx.calls) == 1


@respx.mock
async def test_item_failures_raise(client):
    respx.post(BULK).mock(side_effect=opensearch_bulk_responder("bulk_item_mapping_error"))
    async with client:
        with pytest.raises(osx.OpenSearchError, match=r"1 of 1 .*strict_dynamic_mapping_exception"):
            await client.index_documents([osx.document_for(ioc(), [])])


@respx.mock
async def test_http_errors_raise_without_leaking_credentials():
    client = osx.OpenSearchClient("http://admin:hunter22@opensearch.test:9200", alias="sentinel-iocs", password="pw-x1")
    respx.post(BULK).mock(return_value=httpx.Response(401, text="Unauthorized"))
    async with client:
        with pytest.raises(osx.OpenSearchError) as info:
            await client.index_documents([osx.document_for(ioc(), [])])
    message = str(info.value)
    assert "HTTP 401" in message and "/_bulk" in message
    for secret in ("hunter22", "admin", "pw-x1"):
        assert secret not in message


async def test_client_requires_the_context_manager(client):
    with pytest.raises(RuntimeError):
        await client.index_documents([osx.document_for(ioc(), [])])
