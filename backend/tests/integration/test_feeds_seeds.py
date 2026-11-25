from sqlalchemy import func, select

from app.feeds import seeds
from app.models import FeedSource
from app.models.intel import FEED_KEYS

# key: (reliability, default_confidence or None for "not applicable", interval, requires_key, integration, enabled)
EXPECTED = {
    "nvd": ("A", None, 3600, False, "nvd", True),
    "cisa_kev": ("A", None, 3600, False, None, True),
    "urlhaus": ("B", 80, 900, True, "abusech", True),
    "malwarebazaar": ("B", 75, 900, True, "abusech", True),
    "threatfox": ("B", 75, 900, True, "abusech", True),
    "otx": ("C", 60, 3600, True, "otx", True),
    "misp": ("B", 70, 3600, True, "misp", False),
}


async def test_every_feed_key_is_seeded_with_the_documented_defaults(session):
    rows = {s.key: s for s in (await session.execute(select(FeedSource))).scalars()}
    assert set(rows) == set(FEED_KEYS) == set(EXPECTED)
    for key, (reliability, confidence, interval, requires_key, integration, enabled) in EXPECTED.items():
        source = rows[key]
        assert source.reliability == reliability, key
        assert source.interval_seconds == interval, key
        assert source.requires_key is requires_key, key
        assert source.integration_name == integration, key
        assert source.enabled is enabled, key
        if confidence is not None:
            assert source.default_confidence == confidence, key
        assert source.name and source.name != key, "each source gets a display name"
        assert source.lawful_basis == "legitimate_interests"
        assert source.cursor == {}
        assert source.last_run_at is None and source.consecutive_failures == 0


async def test_seeding_is_idempotent_and_keeps_operator_changes(db, session):
    nvd = await session.scalar(select(FeedSource).where(FeedSource.key == "nvd"))
    nvd.interval_seconds = 7200
    nvd.enabled = False
    await session.commit()

    async with db.begin() as conn:
        await seeds.apply(conn)
        await seeds.apply(conn)

    session.expire_all()
    assert await session.scalar(select(func.count()).select_from(FeedSource)) == len(FEED_KEYS)
    nvd = await session.scalar(select(FeedSource).where(FeedSource.key == "nvd"))
    assert (nvd.interval_seconds, nvd.enabled) == (7200, False)
