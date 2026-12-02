"""Module 8 stage 4: Telegram readers without any network (respx for t.me/s, a faked Telethon boundary for MTProto).

Fixtures are synthetic: ``example_channel`` and ``other_example`` are placeholder usernames, the texts are invented.
"""

import contextlib
import dataclasses
import datetime as dt
import hashlib
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from telethon import TelegramClient, errors
from telethon.sessions import StringSession
from telethon.tl.functions import account, auth, channels, contacts, messages, users
from telethon.tl.types import (
    Channel,
    ChatPhotoEmpty,
    Document,
    InputChannel,
    InputPeerChannel,
    InputPeerUser,
    InputUser,
    InputUserSelf,
    Message,
    MessageFwdHeader,
    MessageMediaDocument,
    MessageMediaPhoto,
    MessageReactions,
    MessageReplies,
    MessageReplyHeader,
    PeerChannel,
    PeerUser,
    Photo,
    PhotoSize,
    ReactionCount,
    ReactionEmoji,
    SendMessageTypingAction,
)
from telethon.tl.types.contacts import ResolvedPeer

from app.feeds import base
from app.feeds.base import FeedContext
from app.regional import fetch as rf
from app.regional.connector_configs import ConfigError, parse_source_config
from app.regional.connectors import telegram_mtproto, telegram_web
from app.regional.telegram import allowlist
from app.regional.telegram.client import (
    ApiCredentials,
    GuardedTelegramClient,
    ResolvedChannel,
    TelethonReader,
    encode_api_credentials,
    last_flood_wait,
    parse_api_credentials,
)
from app.regional.telegram.errors import (
    ForbiddenTelegramMethod,
    InviteJoinNotImplemented,
    TelegramChannelUnavailable,
    TelegramFloodWait,
    TelegramNotLoggedIn,
)
from app.regional.telegram.observe import (
    TELEGRAM_EXTRA_KEYS,
    build_observation,
    check_minimal,
    media_fingerprint,
    observation_from_message,
)
from app.regional.telegram.web import parse_page

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "regional" / "telegram"
NOW = dt.datetime(2026, 12, 2, 10, 0, tzinfo=dt.UTC)
API = ApiCredentials(12345, "0123456789abcdef0123456789abcdef")
MARKERS = (
    "AUTHOR-MARKER",
    "SIGNATURE-MARKER",
    "FORWARD-MARKER",
    "REACTION-MARKER",
    "VIEWS-MARKER",
    "REPLY-AUTHOR-MARKER",
    "REPLY-QUOTE-MARKER",
    "FOREIGN-CHANNEL-MARKER",
    "SYNTHETIC-VIEW-TOKEN",
    "drop me",
)


def page(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


async def public_resolver(host: str) -> list[str]:
    return ["93.184.216.34"]


@pytest.fixture(autouse=True)
def _resolver(monkeypatch, fake_redis):
    monkeypatch.setattr(rf, "RESOLVER", public_resolver)


@pytest.fixture
async def http():
    async with httpx.AsyncClient() as client:
        yield client


class FakeClock:
    def __init__(self) -> None:
        self.now = 3_000_000.0

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.now += seconds


def ctx(http=None, source_config=None, *, cursor=None, secrets=None, key="tg_example"):
    return FeedContext(
        source_key=key,
        cursor=cursor or {},
        api_key=None,
        config={},
        client=http,
        now=NOW,
        default_confidence=50,
        source_config=source_config or {"username": "example_channel"},
        secrets=secrets or {},
    )


async def collect(connector, context):
    return [batch async for batch in connector.fetch(context)]


def all_text(value: Any) -> str:
    """Everything an observation carries, flattened (fields, extra, nested lists)."""
    if dataclasses.is_dataclass(value):
        return " ".join(all_text(getattr(value, f.name)) for f in dataclasses.fields(value))
    if isinstance(value, dict):
        return " ".join(f"{k} {all_text(v)}" for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return " ".join(all_text(v) for v in value)
    return str(value)


def test_both_telegram_connectors_register():
    base.load_plugins()
    assert {"telegram_web", "telegram_mtproto"} <= set(base.CONNECTORS)
    assert base.CONNECTORS["telegram_mtproto"].integrations == ("telegram_mtproto", "telegram_session")


# --------------------------------------------------------------------------- configs


@pytest.mark.parametrize("username", ["example_channel", "@example_channel", "abcde", "A" * 32, "1channel_9"])
def test_usernames_follow_the_telegram_pattern(username):
    assert parse_source_config("telegram_web", {"username": username}) == {"username": username.removeprefix("@")}


@pytest.mark.parametrize("username", ["abcd", "a" * 33, "bad-name", "has space", "t.me/x", "кирилл_канал"])
def test_bad_usernames_are_refused(username):
    with pytest.raises(ConfigError, match="username: invalid format"):
        parse_source_config("telegram_web", {"username": username})


def test_web_sources_take_no_invite_links_and_no_extra_keys():
    with pytest.raises(ConfigError, match="extra fields"):
        parse_source_config("telegram_web", {"username": "example_channel", "invite_link": "https://t.me/+abcdefgh12"})
    with pytest.raises(ConfigError):
        parse_source_config("telegram_web", {"username": "example_channel", "session": "x"})


def test_invite_links_need_an_owner_approval_reference():
    link = "https://t.me/+AbCdEfGh1234"
    with pytest.raises(ConfigError, match="invite_approval_ref"):
        parse_source_config("telegram_mtproto", {"invite_link": link})
    assert parse_source_config("telegram_mtproto", {"invite_link": link, "invite_approval_ref": "OWNER-TG-1"}) == {
        "invite_link": link,
        "invite_approval_ref": "OWNER-TG-1",
    }
    assert parse_source_config(
        "telegram_mtproto", {"invite_link": "https://t.me/joinchat/AbCdEfGh1234", "invite_approval_ref": "OWNER-TG-2"}
    )
    with pytest.raises(ConfigError, match="exactly one"):
        parse_source_config("telegram_mtproto", {})
    with pytest.raises(ConfigError, match="only applies"):
        parse_source_config("telegram_mtproto", {"username": "example_channel", "invite_approval_ref": "OWNER-1"})
    with pytest.raises(ConfigError, match="invite_link: invalid format"):
        parse_source_config(
            "telegram_mtproto", {"invite_link": "https://evil.example/+abc", "invite_approval_ref": "X1"}
        )


def test_api_credentials_round_trip_and_never_show_the_hash():
    secret = encode_api_credentials(" 12345 ", API.api_hash)
    parsed = parse_api_credentials(secret)
    assert parsed == API and API.api_hash not in repr(parsed)
    for bad in (None, "", "not json", '{"api_id": "x", "api_hash": "y"}'):
        with pytest.raises(TelegramNotLoggedIn) as info:
            parse_api_credentials(bad)
        assert "0123456789abcdef" not in str(info.value)
    with pytest.raises(ValueError, match="TELEGRAM_API_ID"):
        encode_api_credentials("12a", API.api_hash)


# --------------------------------------------------------------------------- t.me/s parsing


def test_preview_page_gives_ids_dates_text_and_media_flags_only():
    parsed = parse_page(page("tme_s_page1.html"), "Example_Channel")
    assert [p.message_id for p in parsed.posts] == [101, 102, 103]
    first, second, third = parsed.posts
    assert first.date == dt.datetime(2026, 12, 1, 8, 0, tzinfo=dt.UTC)
    assert "fishing" in first.text and "CVE-2026-0001" in first.text and not first.has_media
    assert second.text.strip() == "Almatyda DDoS hujumi davom etmoqda." and second.has_media
    assert third.text == "" and third.has_media
    assert parsed.foreign == 1
    flattened = all_text(parsed.posts)
    for marker in MARKERS:
        assert marker not in flattened


def test_observations_from_web_posts_carry_the_message_url_and_nothing_personal():
    parsed = parse_page(page("tme_s_page1.html"), "example_channel")
    observation = build_observation("example_channel", parsed.posts[0])
    assert observation.external_id == "example_channel/101"
    assert observation.url == "https://t.me/example_channel/101"
    assert observation.title == "" and observation.extra == {"has_media": False}
    for marker in MARKERS:
        assert marker not in all_text(observation)


@respx.mock
async def test_first_run_pages_back_with_before_and_sets_the_cursor(http):
    clock = FakeClock()
    respx.get("https://t.me/robots.txt").respond(404)
    listing = respx.get("https://t.me/s/example_channel")
    listing.side_effect = lambda request: httpx.Response(
        200,
        content={
            None: page("tme_s_page1.html"),
            "101": page("tme_s_page0.html"),
            "99": b"<html><body></body></html>",
        }[request.url.params.get("before")],
    )
    connector = telegram_web.TelegramWebConnector(sleep=clock.sleep, clock=clock)

    (batch,) = await collect(connector, ctx(http))

    assert [r.external_id for r in batch.reports] == [f"example_channel/{i}" for i in (99, 100, 101, 102)]
    assert batch.cursor == {"min_id": 103}
    assert batch.stats["pages"] == 3 and batch.stats["empty_posts"] == 1 and batch.stats["foreign_posts"] == 1
    assert [c.request.url.params.get("before") for c in listing.calls] == [None, "101", "99"]


@respx.mock
async def test_later_runs_read_one_page_and_keep_only_newer_posts(http):
    clock = FakeClock()
    respx.get("https://t.me/robots.txt").respond(404)
    listing = respx.get("https://t.me/s/example_channel").respond(200, content=page("tme_s_page1.html"))
    connector = telegram_web.TelegramWebConnector(sleep=clock.sleep, clock=clock)

    (batch,) = await collect(connector, ctx(http, cursor={"min_id": 101}))

    assert [r.external_id for r in batch.reports] == ["example_channel/102"]
    assert batch.reports[0].extra == {"has_media": True}
    assert batch.cursor == {"min_id": 103} and listing.call_count == 1


def test_at_most_100_posts_are_kept():
    posts = {i: telegram_web.TelegramPost(message_id=i, date=None, text=f"post {i}") for i in range(1, 251)}
    kept, empty = telegram_web.keep(posts, 0)
    assert len(kept) == 100 and kept[0].message_id == 151 and empty == 0


@respx.mock
async def test_the_preview_never_leaves_t_me(http):
    clock = FakeClock()
    respx.get("https://t.me/robots.txt").respond(404)
    respx.get("https://t.me/s/example_channel").respond(302, headers={"location": "https://evil.example/s/x"})
    connector = telegram_web.TelegramWebConnector(sleep=clock.sleep, clock=clock)
    with pytest.raises(rf.RedirectRefused):
        await collect(connector, ctx(http))


# --------------------------------------------------------------------------- the request allowlist


def _peer():
    return InputPeerChannel(1, 2)


FORBIDDEN = {
    "send": messages.SendMessageRequest(peer=_peer(), message="x"),
    "forward": messages.ForwardMessagesRequest(from_peer=_peer(), id=[1], to_peer=_peer()),
    "edit": messages.EditMessageRequest(peer=_peer(), id=1, message="x"),
    "delete": messages.DeleteMessagesRequest(id=[1]),
    "delete_channel": channels.DeleteMessagesRequest(channel=InputChannel(1, 2), id=[1]),
    "read_ack": messages.ReadHistoryRequest(peer=_peer(), max_id=1),
    "read_ack_channel": channels.ReadHistoryRequest(channel=InputChannel(1, 2), max_id=1),
    "views": messages.GetMessagesViewsRequest(peer=_peer(), id=[1], increment=True),
    "join": channels.JoinChannelRequest(channel=InputChannel(1, 2)),
    "leave": channels.LeaveChannelRequest(channel=InputChannel(1, 2)),
    "import_invite": messages.ImportChatInviteRequest(hash="abcdefgh"),
    "check_invite": messages.CheckChatInviteRequest(hash="abcdefgh"),
    "contacts": contacts.GetContactsRequest(hash=0),
    "import_contacts": contacts.ImportContactsRequest(contacts=[]),
    "typing": messages.SetTypingRequest(peer=_peer(), action=SendMessageTypingAction()),
    "reaction": messages.SendReactionRequest(peer=_peer(), msg_id=1),
    "vote": messages.SendVoteRequest(peer=_peer(), msg_id=1, options=[b"0"]),
    "profile": account.UpdateProfileRequest(first_name="x"),
    "full_user": users.GetFullUserRequest(id=InputUser(5, 6)),
    "history_of_a_user": messages.GetHistoryRequest(
        peer=InputPeerUser(5, 6), offset_id=0, offset_date=None, add_offset=0, limit=10, max_id=0, min_id=0, hash=0
    ),
    "login_call_in_read_mode": auth.SendCodeRequest("+10000000000", 1, "x", None),
    "getme_in_read_mode": users.GetUsersRequest([InputUserSelf()]),
}


@pytest.fixture
def spy_call(monkeypatch):
    calls: list[Any] = []

    async def fake_call(self, sender, request, ordered=False, flood_sleep_threshold=None):
        calls.append((request, flood_sleep_threshold))
        return "sent"

    monkeypatch.setattr(TelegramClient, "_call", fake_call)
    return calls


@pytest.mark.parametrize("name", sorted(FORBIDDEN))
async def test_forbidden_requests_raise_and_nothing_is_sent(name, spy_call):
    client = GuardedTelegramClient(StringSession(), API, mode="read")
    with pytest.raises(ForbiddenTelegramMethod):
        await client(FORBIDDEN[name])
    with pytest.raises(ForbiddenTelegramMethod):
        await client([messages.GetHistoryRequest(_peer(), 0, None, 0, 1, 0, 0, 0), FORBIDDEN[name]])
    assert spy_call == []


async def test_login_mode_refuses_reads_and_anyone_but_self(spy_call):
    client = GuardedTelegramClient(StringSession(), API, mode="login")
    for request in (
        contacts.ResolveUsernameRequest("example_channel"),
        users.GetUsersRequest([InputUser(5, 6)]),
        messages.SendMessageRequest(peer=_peer(), message="x"),
    ):
        with pytest.raises(ForbiddenTelegramMethod):
            await client(request)
    assert spy_call == []
    assert await client(users.GetUsersRequest([InputUserSelf()])) == "sent"


ALLOWED_READS = [
    contacts.ResolveUsernameRequest("example_channel"),
    channels.GetChannelsRequest(id=[InputChannel(1, 2)]),
    channels.GetFullChannelRequest(channel=InputChannel(1, 2)),
    messages.GetHistoryRequest(_peer(), 0, None, 0, 100, 0, 5, 0),
    channels.GetMessagesRequest(channel=InputChannel(1, 2), id=[]),
]


async def test_allowed_reads_go_through_without_telethon_flood_sleeping(spy_call):
    client = GuardedTelegramClient(StringSession(), API, mode="read")
    for request in ALLOWED_READS:
        assert await client(request) == "sent"
    assert [r for r, _ in spy_call] == ALLOWED_READS
    assert {threshold for _, threshold in spy_call} == {0}
    assert allowlist.READ_REQUESTS == {type(r) for r in ALLOWED_READS}


async def test_connect_never_asks_for_getme_or_update_state():
    client = GuardedTelegramClient(StringSession(), API, mode="read")
    assert await client.get_me() is None
    assert client._no_updates is True and client.flood_sleep_threshold == 0


# --------------------------------------------------------------------------- the minimisation boundary


def _message(message_id=7, *, media=None, text="Toshkentda fishing hujumi. CVE-2026-0002"):
    return Message(
        id=message_id,
        peer_id=PeerChannel(1001),
        date=dt.datetime(2026, 12, 1, 12, 0, tzinfo=dt.UTC),
        message=text,
        from_id=PeerUser(987654321),
        fwd_from=MessageFwdHeader(date=NOW, from_id=PeerUser(123456789), from_name="FORWARD-MARKER-NAME"),
        reply_to=MessageReplyHeader(reply_to_msg_id=3, quote_text="REPLY-QUOTE-MARKER"),
        post_author="SIGNATURE-MARKER-AUTHOR",
        views=424242,
        forwards=313131,
        replies=MessageReplies(replies=5, replies_pts=1, recent_repliers=[PeerUser(555555555)]),
        reactions=MessageReactions(results=[ReactionCount(reaction=ReactionEmoji("REACTION-MARKER"), count=9)]),
        media=media,
        via_bot_id=777777777,
    )


FORBIDDEN_VALUES = (
    "987654321",
    "123456789",
    "FORWARD-MARKER-NAME",
    "REPLY-QUOTE-MARKER",
    "SIGNATURE-MARKER-AUTHOR",
    "424242",
    "313131",
    "555555555",
    "REACTION-MARKER",
    "777777777",
)


def test_no_forbidden_message_attribute_reaches_a_report_observation():
    observation = observation_from_message("example_channel", _message())
    assert observation is not None
    assert observation.external_id == "example_channel/7" and observation.url == "https://t.me/example_channel/7"
    assert observation.published_at == dt.datetime(2026, 12, 1, 12, 0, tzinfo=dt.UTC)
    assert "fishing" in observation.text
    flattened = all_text(observation)
    for value in FORBIDDEN_VALUES:
        assert value not in flattened, value
    assert set(observation.extra) <= TELEGRAM_EXTRA_KEYS


def test_check_minimal_refuses_unknown_extra_keys():
    observation = build_observation(
        "example_channel", telegram_web.TelegramPost(message_id=1, date=None, text="x", has_media=False)
    )
    with pytest.raises(ValueError, match="non-minimal"):
        check_minimal(dataclasses.replace(observation, extra={**observation.extra, "post_author": "someone"}))


def test_media_is_hashed_from_metadata_and_never_kept():
    photo = Photo(
        id=4242,
        access_hash=1,
        file_reference=b"rotating-ref-1",
        date=NOW,
        sizes=[PhotoSize(type="x", w=800, h=600, size=12345)],
        dc_id=2,
    )
    first = observation_from_message("example_channel", _message(media=MessageMediaPhoto(photo=photo)))
    photo.file_reference = b"rotating-ref-2"  # Telegram rotates file references; the hash must not change
    second = observation_from_message("example_channel", _message(media=MessageMediaPhoto(photo=photo)))
    expected = hashlib.sha256(b"photo|4242|2|12345|image/jpeg").hexdigest()
    assert first.extra == second.extra == {"has_media": True, "media_sha256": [expected]}
    document = Document(
        id=99,
        access_hash=1,
        file_reference=b"r",
        date=NOW,
        mime_type="application/pdf",
        size=2048,
        dc_id=4,
        attributes=[],
    )
    assert (
        media_fingerprint(MessageMediaDocument(document=document))
        == hashlib.sha256(b"document|99|4|2048|application/pdf").hexdigest()
    )
    assert media_fingerprint(None) is None


# --------------------------------------------------------------------------- the MTProto reader and connector


class FakeTelethon:
    """The Telethon boundary: records requests, returns canned results or raises canned errors."""

    def __init__(self, *results: Any) -> None:
        self.results = list(results)
        self.requests: list[Any] = []
        self.connected = False
        self.disconnected = False

    def is_connected(self) -> bool:
        return self.connected

    async def connect(self) -> None:
        self.connected = True

    async def disconnect(self) -> None:
        self.disconnected = True

    async def __call__(self, request: Any) -> Any:
        allowlist.check_request(request, "read")
        self.requests.append(request)
        result = self.results.pop(0)
        if isinstance(result, Exception):
            raise result
        return result


def _channel(*, broadcast=True, megagroup=False):
    return Channel(
        id=1001,
        title="Example channel",
        photo=ChatPhotoEmpty(),
        date=NOW,
        broadcast=broadcast,
        megagroup=megagroup,
        access_hash=55,
        username="example_channel",
    )


def _resolved(**kw):
    return ResolvedPeer(peer=PeerChannel(1001), chats=[_channel(**kw)], users=[])


class History:
    def __init__(self, items):
        self.messages = items
        self.users = ["USER-LIST-MARKER"]


async def test_reader_resolves_broadcast_channels_and_reads_above_min_id():
    fake = FakeTelethon(_resolved(), History([_message(12), _message(11), _message(10)]))
    reader = TelethonReader(fake)
    channel = await reader.resolve_channel("example_channel")
    assert channel == ResolvedChannel("example_channel", 1001, 55)
    got = await reader.history(channel, min_id=10, limit=500)
    assert [m.id for m in got] == [12, 11]
    request = fake.requests[1]
    assert isinstance(request, messages.GetHistoryRequest)
    assert request.min_id == 10 and request.limit == 100 and request.peer == InputPeerChannel(1001, 55)


async def test_groups_are_never_read():
    with pytest.raises(TelegramChannelUnavailable):
        await TelethonReader(FakeTelethon(_resolved(broadcast=False, megagroup=True))).resolve_channel("example_group")
    unknown = errors.UsernameNotOccupiedError(request=None)
    with pytest.raises(TelegramChannelUnavailable):
        await TelethonReader(FakeTelethon(unknown)).resolve_channel("example_none")


async def test_short_flood_waits_are_slept_through(fake_redis):
    slept: list[float] = []

    async def sleep(seconds):
        slept.append(seconds)

    fake = FakeTelethon(errors.FloodWaitError(request=None, capture=30), _resolved())
    reader = TelethonReader(fake, sleep=sleep, source_key="tg_example", redis=fake_redis)
    await reader.resolve_channel("example_channel")
    assert slept == [30] and reader.flood_sleeps == 1
    assert (await last_flood_wait(redis=fake_redis))["seconds"] == 30


async def test_long_flood_waits_fail_with_a_retry_time(fake_redis):
    slept: list[float] = []

    async def sleep(seconds):
        slept.append(seconds)

    fake = FakeTelethon(errors.FloodWaitError(request=None, capture=61))
    reader = TelethonReader(fake, sleep=sleep, source_key="tg_example", redis=fake_redis)
    with pytest.raises(TelegramFloodWait) as info:
        await reader.resolve_channel("example_channel")
    assert info.value.retry_after_seconds == 61 and slept == []
    assert (await last_flood_wait(redis=fake_redis)) == {
        "seconds": 61,
        "at": (await last_flood_wait(redis=fake_redis))["at"],
        "source_key": "tg_example",
    }


async def test_an_invalid_session_means_not_logged_in():
    fake = FakeTelethon(errors.AuthKeyUnregisteredError(request=None))
    with pytest.raises(TelegramNotLoggedIn):
        await TelethonReader(fake).resolve_channel("example_channel")


@contextlib.asynccontextmanager
async def no_lock():
    yield


class FakeReader:
    def __init__(self, items):
        self.items = items
        self.calls: list[tuple[str, Any]] = []
        self.closed = False
        self.flood_sleeps = 0
        self.flood_slept_seconds = 0

    async def resolve_channel(self, username):
        self.calls.append(("resolve", username))
        return ResolvedChannel(username, 1001, 55)

    async def history(self, channel, *, min_id, limit):
        self.calls.append(("history", (min_id, limit)))
        return [m for m in self.items if m.id > min_id]

    async def aclose(self):
        self.closed = True


SECRETS = {"telegram_mtproto": encode_api_credentials("12345", API.api_hash), "telegram_session": "1SESSION"}


def mtproto(reader, seen=None):
    def factory(api, session, **kwargs):
        if seen is not None:
            seen.append((api, session, kwargs))
        return reader

    return telegram_mtproto.TelegramMtprotoConnector(reader_factory=factory, slot=no_lock)


async def test_mtproto_maps_messages_like_the_web_connector_and_moves_min_id():
    reader = FakeReader([_message(11), _message(12, text=""), _message(13)])
    seen: list[Any] = []
    (batch,) = await collect(mtproto(reader, seen), ctx(cursor={"min_id": 10}, secrets=SECRETS))

    assert seen[0][0] == API and seen[0][1] == "1SESSION"
    assert reader.calls == [("resolve", "example_channel"), ("history", (10, 100))] and reader.closed
    assert [r.url for r in batch.reports] == ["https://t.me/example_channel/11", "https://t.me/example_channel/13"]
    assert batch.cursor == {"min_id": 13} and batch.stats == {"empty_posts": 1} and batch.fetched == 3
    for value in FORBIDDEN_VALUES:
        assert value not in all_text(batch.reports)


async def test_mtproto_keeps_the_cursor_when_nothing_is_new():
    (batch,) = await collect(mtproto(FakeReader([])), ctx(cursor={"min_id": 40}, secrets=SECRETS))
    assert batch.reports == [] and batch.cursor == {"min_id": 40}


@pytest.mark.parametrize(
    "secrets", [{}, {"telegram_mtproto": SECRETS["telegram_mtproto"]}, {"telegram_session": "1SESSION"}]
)
async def test_mtproto_without_credentials_or_session_is_not_logged_in(secrets):
    reader = FakeReader([_message(1)])
    with pytest.raises(TelegramNotLoggedIn):
        await collect(mtproto(reader), ctx(secrets=secrets))
    assert reader.calls == []


async def test_invite_link_sources_never_join():
    reader = FakeReader([])
    config = {"invite_link": "https://t.me/+AbCdEfGh1234", "invite_approval_ref": "OWNER-TG-1"}
    with pytest.raises(InviteJoinNotImplemented, match="invite_join_not_implemented"):
        await collect(mtproto(reader), ctx(source_config=config, secrets=SECRETS))
    assert reader.calls == []
