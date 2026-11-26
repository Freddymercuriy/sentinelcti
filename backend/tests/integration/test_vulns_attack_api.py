"""/api/v1/attack/techniques (docs/API.md, "MITRE ATT&CK")."""

from app.models import AttackTechnique

CATALOGUE = [
    ("T1566", "Phishing", ["initial-access"], False, False),
    ("T1566.001", "Spearphishing Attachment", ["initial-access"], True, False),
    ("T1566.002", "Spearphishing Link", ["initial-access"], True, False),
    ("T1190", "Exploit Public-Facing Application", ["initial-access"], False, False),
    ("T1078", "Valid Accounts", ["stealth", "persistence", "privilege-escalation", "initial-access"], False, False),
    ("T1153", "Source", ["execution"], False, True),  # deprecated: never offered
]


async def seed(session):
    for technique_id, name, tactics, sub, deprecated in CATALOGUE:
        session.add(
            AttackTechnique(
                id=technique_id,
                name=name,
                tactics=tactics,
                is_subtechnique=sub,
                deprecated=deprecated,
                url=f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}",
                attack_version="1.0",
            )
        )
    await session.commit()


async def ids(client, **params):
    r = await client.get("/api/v1/attack/techniques", params=params)
    assert r.status_code == 200, r.text
    return [t["id"] for t in r.json()]


async def test_active_techniques_are_listed_in_id_order(make_client, session):
    await seed(session)
    viewer = await make_client("viewer")

    r = await viewer.get("/api/v1/attack/techniques")

    assert r.status_code == 200, r.text
    body = r.json()
    assert [t["id"] for t in body] == ["T1078", "T1190", "T1566", "T1566.001", "T1566.002"]
    assert body[3] == {
        "id": "T1566.001",
        "name": "Spearphishing Attachment",
        "tactics": ["initial-access"],
        "is_subtechnique": True,
        "url": "https://attack.mitre.org/techniques/T1566/001",
    }
    assert await ids(viewer, limit=2) == ["T1078", "T1190"]


async def test_techniques_are_searchable_by_id_prefix_or_name(make_client, session):
    await seed(session)
    analyst = await make_client("analyst")
    assert await ids(analyst, q="t1566") == ["T1566", "T1566.001", "T1566.002"]
    assert await ids(analyst, q="T1566.00") == ["T1566.001", "T1566.002"]
    assert await ids(analyst, q="spearphishing") == ["T1566.001", "T1566.002"]
    assert await ids(analyst, q="LINK") == ["T1566.002"]
    assert await ids(analyst, q="source") == []  # deprecated
    assert await ids(analyst, q="%") == []  # LIKE wildcards are literal


async def test_invalid_queries_and_permissions(make_client):
    viewer, service = await make_client("viewer"), await make_client("service_reader")
    for params in ({"limit": 0}, {"limit": 201}, {"q": "x" * 101}):
        r = await viewer.get("/api/v1/attack/techniques", params=params)
        assert (r.status_code, r.json()["error"]["code"]) == (422, "validation_error"), params
    assert (await service.get("/api/v1/attack/techniques")).status_code == 403
