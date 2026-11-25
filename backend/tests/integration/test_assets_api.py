import pytest
from sqlalchemy import select

from app.models import AuditLog


async def create(client, **payload):
    body = {"type": "domain", "value": "example.com", **payload}
    return await client.post("/api/v1/assets", json=body)


async def test_admin_creates_asset_with_canonical_value_and_audit_entry(make_client, session):
    admin = await make_client("admin")
    r = await create(admin, value="Example.COM.", criticality=4, tags=["corp"])
    assert r.status_code == 201, r.text
    asset = r.json()
    assert asset["value"] == "example.com"
    assert asset["criticality"] == 4
    assert asset["verified"] is False
    assert asset["software"] == []
    entries = (await session.execute(select(AuditLog).where(AuditLog.action == "asset.create"))).scalars().all()
    assert entries[0].target_id == asset["id"]


@pytest.mark.parametrize(
    ("asset_type", "raw", "canonical"),
    [
        ("domain", "bücher.example", "xn--bcher-kva.example"),
        ("hostname", "VPN.Example.com", "vpn.example.com"),
        ("ipv4", " 203.0.113.10 ", "203.0.113.10"),
        ("ipv6", "2001:DB8:0:0::1", "2001:db8::1"),
        ("cidr", "198.51.100.77/24", "198.51.100.0/24"),
        ("brand", "  Acme Corp ", "Acme Corp"),
    ],
)
async def test_values_are_canonicalized(make_client, asset_type, raw, canonical):
    admin = await make_client("admin")
    r = await create(admin, type=asset_type, value=raw)
    assert r.status_code == 201, r.text
    assert r.json()["value"] == canonical


@pytest.mark.parametrize(
    ("asset_type", "raw"),
    [
        ("domain", "exa mple.com"),
        ("domain", "localhost"),
        ("ipv4", "999.1.1.1"),
        ("ipv4", "2001:db8::1"),
        ("cidr", "10.0.0.0/33"),
        ("brand", ""),
        ("domain", "-bad-.example.com"),
    ],
)
async def test_invalid_values_are_rejected(make_client, asset_type, raw):
    admin = await make_client("admin")
    r = await create(admin, type=asset_type, value=raw)
    assert r.status_code == 422


async def test_duplicates_conflict(make_client):
    admin = await make_client("admin")
    assert (await create(admin)).status_code == 201
    r = await create(admin, value="EXAMPLE.com")
    assert r.status_code == 409


async def test_viewers_and_analysts_cannot_write_assets(make_client):
    for role in ("viewer", "analyst"):
        c = await make_client(role)
        assert (await create(c)).status_code == 403
        assert (await c.get("/api/v1/assets")).status_code == 200


async def test_hibp_monitoring_requires_a_verified_domain(make_client):
    admin = await make_client("admin")
    r = await create(admin, monitor_hibp=True)
    assert r.status_code == 422
    asset = (await create(admin)).json()
    r = await admin.patch(f"/api/v1/assets/{asset['id']}", json={"monitor_hibp": True})
    assert r.status_code == 422
    r = await admin.post(f"/api/v1/assets/{asset['id']}/verify", json={"method": "dns_txt", "evidence": "TXT ok"})
    assert r.status_code == 200
    assert r.json()["verified"] is True and r.json()["verification_method"] == "dns_txt"
    r = await admin.patch(f"/api/v1/assets/{asset['id']}", json={"monitor_hibp": True})
    assert r.status_code == 200 and r.json()["monitor_hibp"] is True


async def test_unverify_disables_monitoring(make_client):
    admin = await make_client("admin")
    asset = (await create(admin)).json()
    await admin.post(f"/api/v1/assets/{asset['id']}/verify", json={"method": "manual_approval"})
    await admin.patch(f"/api/v1/assets/{asset['id']}", json={"monitor_hibp": True})
    r = await admin.post(f"/api/v1/assets/{asset['id']}/unverify")
    assert r.status_code == 200
    assert r.json()["verified"] is False and r.json()["monitor_hibp"] is False


async def test_list_filters_and_paginates(make_client):
    admin = await make_client("admin")
    for i in range(5):
        await create(admin, value=f"site{i}.example.com")
    await create(admin, type="ipv4", value="203.0.113.5")
    r = await admin.get("/api/v1/assets", params={"type": "domain", "limit": 2})
    page1 = r.json()
    assert len(page1["items"]) == 2 and page1["next_cursor"]
    page2 = (
        await admin.get("/api/v1/assets", params={"type": "domain", "limit": 2, "cursor": page1["next_cursor"]})
    ).json()
    ids = {a["id"] for a in page1["items"]} | {a["id"] for a in page2["items"]}
    assert len(ids) == 4
    q = (await admin.get("/api/v1/assets", params={"q": "site3"})).json()
    assert [a["value"] for a in q["items"]] == ["site3.example.com"]
    bad = await admin.get("/api/v1/assets", params={"cursor": "not-a-cursor"})
    assert bad.status_code == 422


async def test_software_inventory(make_client):
    admin = await make_client("admin")
    asset = (await create(admin, type="hostname", value="fw1.example.com")).json()
    r = await admin.post(
        f"/api/v1/assets/{asset['id']}/software",
        json={"vendor": "Palo Alto Networks", "product": "PAN-OS", "version": "10.2.9"},
    )
    assert r.status_code == 201, r.text
    sw = r.json()
    assert (sw["vendor"], sw["product"]) == ("paloaltonetworks", "pan-os")
    got = (await admin.get(f"/api/v1/assets/{asset['id']}")).json()
    assert [s["id"] for s in got["software"]] == [sw["id"]]
    assert (await admin.delete(f"/api/v1/assets/{asset['id']}/software/{sw['id']}")).status_code == 204


async def test_delete_is_audited(make_client, session):
    admin = await make_client("admin")
    asset = (await create(admin)).json()
    assert (await admin.delete(f"/api/v1/assets/{asset['id']}")).status_code == 204
    assert (await admin.get(f"/api/v1/assets/{asset['id']}")).status_code == 404
    actions = (await session.execute(select(AuditLog.action))).scalars().all()
    assert "asset.delete" in actions
