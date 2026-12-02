"""The read-only request allowlist of the MTProto client (Telethon 1.46, ``telethon.tl.functions``).

Every request object goes through ``check_request`` before Telethon sends it (``client.GuardedTelegramClient._call``
is the single path of ``client(request)``). Anything not listed raises ``ForbiddenTelegramMethod`` and nothing is sent:
sending, forwarding, editing or deleting messages, read acknowledgements, joining or leaving channels, importing or
checking invites, contacts, typing, reactions, votes, view counters, dialogs, account changes ...

``READ_REQUESTS`` (the ``telegram_mtproto`` connector):

* ``contacts.ResolveUsernameRequest``: resolve a public username;
* ``channels.GetChannelsRequest`` / ``channels.GetFullChannelRequest``: channel or full-channel info;
* ``messages.GetHistoryRequest`` / ``channels.GetMessagesRequest``: read channel history or messages; the peer must be
  a channel.

``LOGIN_REQUESTS`` (only ``python -m app.cli telegram-login`` / ``telegram-logout``): ``auth.SendCodeRequest``,
``auth.SignInRequest``, ``account.GetPasswordRequest`` + ``auth.CheckPasswordRequest`` (2FA),
``auth.LogOutRequest`` and "GetMe", i.e. ``users.GetUsersRequest`` with exactly ``[InputUserSelf()]``.

Not covered (by design, they are not API requests): the MTProto connection set-up Telethon's sender performs itself
(``InvokeWithLayer(InitConnection(help.GetConfig))``) and keep-alive pings. The class names were checked against the
installed Telethon 1.46.0 (``telethon.tl.functions``) and https://tl.telethon.dev.
"""

from __future__ import annotations

from typing import Any

from telethon.tl.functions import account, auth, channels, contacts, messages, users
from telethon.tl.types import InputPeerChannel, InputUserSelf

from app.regional.telegram.errors import ForbiddenTelegramMethod

READ_REQUESTS: frozenset[type] = frozenset(
    {
        contacts.ResolveUsernameRequest,
        channels.GetChannelsRequest,
        channels.GetFullChannelRequest,
        messages.GetHistoryRequest,
        channels.GetMessagesRequest,
    }
)
LOGIN_REQUESTS: frozenset[type] = frozenset(
    {
        auth.SendCodeRequest,
        auth.SignInRequest,
        account.GetPasswordRequest,
        auth.CheckPasswordRequest,
        auth.LogOutRequest,
        users.GetUsersRequest,
    }
)
MODES: dict[str, frozenset[type]] = {"read": READ_REQUESTS, "login": LOGIN_REQUESTS}


def _name(request: Any) -> str:
    cls = type(request)
    module = cls.__module__.rsplit(".", 1)[-1]
    return f"{module}.{cls.__name__}"


def check_request(request: Any, mode: str) -> None:
    """Raise ``ForbiddenTelegramMethod`` unless ``request`` (or every request of a list) is allowed in ``mode``."""
    allowed = MODES.get(mode)
    if allowed is None:
        raise ForbiddenTelegramMethod(f"(unknown mode {mode})")
    requests = list(request) if isinstance(request, (list, tuple)) else [request]
    if not requests:
        raise ForbiddenTelegramMethod("(empty request list)")
    for item in requests:
        if type(item) not in allowed:
            raise ForbiddenTelegramMethod(_name(item))
        if isinstance(item, messages.GetHistoryRequest) and not isinstance(item.peer, InputPeerChannel):
            raise ForbiddenTelegramMethod(f"{_name(item)} on a non-channel peer")
        if isinstance(item, users.GetUsersRequest) and not (
            len(item.id) == 1 and isinstance(item.id[0], InputUserSelf)
        ):
            raise ForbiddenTelegramMethod(f"{_name(item)} for anyone but the logged-in account")
