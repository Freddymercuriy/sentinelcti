from sqlalchemy import select

from app.core import integrations
from app.models import AuditLog, Integration


async def test_secret_is_write_only_encrypted_and_retrievable_by_workers(make_client, session):
    admin = await make_client("admin")
    r = await admin.put("/api/v1/integrations/nvd", json={"kind": "nvd", "secret": "nvd-key-123", "config": {}})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["has_secret"] is True
    assert len(body["secret_fingerprint"]) == 8
    assert "secret" not in body and "secret_ciphertext" not in body
    listing = (await admin.get("/api/v1/integrations")).json()
    assert "nvd-key-123" not in str(listing)

    row = (await session.execute(select(Integration))).scalar_one()
    assert row.secret_ciphertext.startswith("local:v1:")
    assert "nvd-key-123" not in row.secret_ciphertext
    assert await integrations.get_secret(session, "nvd") == "nvd-key-123"

    entry = (await session.execute(select(AuditLog).where(AuditLog.action == "integration.update"))).scalar_one()
    assert "nvd-key-123" not in str(entry.details)
    assert entry.details["secret_changed"] is True


async def test_update_without_secret_keeps_it_and_clear_removes_it(make_client, session):
    admin = await make_client("admin")
    await admin.put("/api/v1/integrations/otx", json={"kind": "otx", "secret": "otx-key"})
    r = await admin.put("/api/v1/integrations/otx", json={"kind": "otx", "config": {"page_size": 50}})
    assert r.json()["has_secret"] is True and r.json()["config"] == {"page_size": 50}
    assert await integrations.get_secret(session, "otx") == "otx-key"
    r = await admin.put("/api/v1/integrations/otx", json={"kind": "otx", "clear_secret": True})
    assert r.json()["has_secret"] is False
    assert await integrations.get_secret(session, "otx") is None


async def test_disabled_integration_returns_no_secret(make_client, session):
    admin = await make_client("admin")
    await admin.put("/api/v1/integrations/hibp", json={"kind": "hibp", "secret": "k", "enabled": False})
    assert await integrations.get_secret(session, "hibp") is None


async def test_secrets_in_config_are_refused(make_client):
    admin = await make_client("admin")
    r = await admin.put("/api/v1/integrations/misp", json={"kind": "misp", "config": {"api_key": "oops"}})
    assert r.status_code == 422


async def test_kind_and_name_are_validated(make_client):
    admin = await make_client("admin")
    assert (await admin.put("/api/v1/integrations/x", json={"kind": "nope"})).status_code == 422
    assert (await admin.put("/api/v1/integrations/Bad Name", json={"kind": "nvd"})).status_code == 422


async def test_only_admins_manage_integrations(make_client):
    analyst = await make_client("analyst")
    assert (await analyst.get("/api/v1/integrations")).status_code == 403
    assert (await analyst.put("/api/v1/integrations/nvd", json={"kind": "nvd"})).status_code == 403


async def test_delete_integration(make_client):
    admin = await make_client("admin")
    await admin.put("/api/v1/integrations/shodan", json={"kind": "shodan"})
    assert (await admin.delete("/api/v1/integrations/shodan")).status_code == 204
    assert (await admin.delete("/api/v1/integrations/shodan")).status_code == 404
