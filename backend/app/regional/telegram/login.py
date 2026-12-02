"""The owner's interactive Telegram login and logout (``python -m app.cli telegram-login`` / ``telegram-logout``).

Login (``make telegram-login`` runs it in the worker image with a TTY):

1. read the API credentials from integration ``telegram_mtproto`` (``make load-secrets`` put them there);
2. take the single MTProto client slot, connect with an empty StringSession in ``login`` mode (allowlist: send code,
   sign in, 2FA password check, GetMe, log out);
3. prompt for the phone number, the login code and, when the account has one, the 2FA password, all with ``getpass``
   (nothing is echoed);
4. store only the StringSession, Vault-encrypted, as integration ``telegram_session`` (config: the account's first
   name and the login time), audit ``telegram.login`` without any secret, and print exactly
   ``logged in as <first name> (session stored)``.

The phone number, the code, the password, the api_hash and the session string are never printed, logged or audited;
errors are printed as a sanitized one-liner (``sanitize_error`` with all of them as secrets).

Logout: log the session out on Telegram (``auth.logOut``) and delete the ``telegram_session`` integration. When
Telegram cannot be reached the local secret is still deleted and the owner is told to end the session from an official
app (Settings > Devices).
"""

from __future__ import annotations

import contextlib
import getpass
import logging
import re
import sys
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from typing import Any

from telethon import errors
from telethon.password import compute_check
from telethon.tl.functions.account import GetPasswordRequest
from telethon.tl.functions.auth import CheckPasswordRequest, LogOutRequest, SendCodeRequest, SignInRequest
from telethon.tl.functions.users import GetUsersRequest
from telethon.tl.types import CodeSettings, InputUserSelf
from telethon.tl.types.auth import AuthorizationSignUpRequired, SentCodeSuccess

from app import db
from app.core import audit, integrations
from app.core.crypto import CryptoError
from app.feeds.runner import sanitize_error
from app.models import Integration, utcnow
from app.regional.telegram.client import (
    API_INTEGRATION,
    SESSION_INTEGRATION,
    ApiCredentials,
    GuardedTelegramClient,
    mtproto_slot,
    parse_api_credentials,
)
from app.regional.telegram.errors import TelegramError

Prompt = Callable[[str], str]
Output = Callable[[str], None]
ClientFactory = Callable[[str, ApiCredentials], Any]

_PHONE = re.compile(r"^\+?[0-9][0-9 ()-]{5,22}$")


class LoginFailed(TelegramError):
    code = "telegram_login_failed"


def _client(session: str, api: ApiCredentials) -> Any:
    return GuardedTelegramClient(session, api, mode="login")


def _stderr(message: str) -> None:
    print(message, file=sys.stderr)


def _quiet_telethon() -> None:
    logging.getLogger("telethon").setLevel(logging.WARNING)


UNREADABLE_API = (
    "the stored Telegram API credentials can no longer be decrypted (the Vault keys changed, e.g. the dev stack's "
    "vault restarted); run make load-secrets, then try again"
)


async def _load(name: str) -> str | None:
    async with db.get_sessionmaker()() as session:
        return await integrations.get_secret(session, name)


async def _store_session(session_string: str, first_name: str) -> None:
    async with db.get_sessionmaker()() as session:
        integ = await integrations.get_integration(session, SESSION_INTEGRATION)
        created = integ is None
        if integ is None:
            integ = Integration(kind=SESSION_INTEGRATION, name=SESSION_INTEGRATION, config={}, enabled=True)
            session.add(integ)
        integ.enabled = True
        integ.config = integrations.validate_config({"first_name": first_name, "logged_in_at": utcnow().isoformat()})
        await integrations.set_secret(integ, session_string)
        await session.flush()
        await audit.record(
            session,
            action="telegram.login",
            actor_id="cli:telegram-login",
            target_type="integration",
            target_id=SESSION_INTEGRATION,
            details={"created": created, "session_stored": True},
            actor_type="system",
            actor_display="CLI telegram-login",
        )
        await session.commit()


async def _delete_session(*, remote_logout: bool) -> None:
    async with db.get_sessionmaker()() as session:
        integ = await integrations.get_integration(session, SESSION_INTEGRATION)
        if integ is not None:
            await session.delete(integ)
        await audit.record(
            session,
            action="telegram.logout",
            actor_id="cli:telegram-logout",
            target_type="integration",
            target_id=SESSION_INTEGRATION,
            details={"remote_logout": remote_logout, "session_deleted": integ is not None},
            actor_type="system",
            actor_display="CLI telegram-logout",
        )
        await session.commit()


def _phone_forms(phone: str | None) -> list[str]:
    if not phone:
        return []
    digits = re.sub(r"\D", "", phone)
    return [phone, digits, f"+{digits}"]


async def login(
    *,
    prompt: Prompt = getpass.getpass,
    out: Output = print,
    err: Output = _stderr,
    client_factory: ClientFactory = _client,
    slot: Callable[[], AbstractAsyncContextManager[None]] = mtproto_slot,
) -> int:
    _quiet_telethon()
    try:
        api_secret = await _load(API_INTEGRATION)
    except CryptoError:
        err(f"telegram-login: {UNREADABLE_API}")
        return 2
    phone = code = password = session_string = None
    try:
        api = parse_api_credentials(api_secret)
    except TelegramError as exc:
        err(f"telegram-login: {exc}")
        return 2
    client: Any = None
    try:
        async with slot():
            client = client_factory("", api)
            await client.connect()
            phone = prompt("Phone number of the reader account (international format, not shown): ").strip()
            if not _PHONE.match(phone):
                raise LoginFailed("the phone number must be in international format, e.g. +998...")
            sent = await client(SendCodeRequest(phone, api.api_id, api.api_hash, CodeSettings()))
            if isinstance(sent, SentCodeSuccess):
                authorization = sent.authorization
            else:
                code = prompt("Login code sent by Telegram (not shown): ").strip()
                try:
                    authorization = await client(
                        SignInRequest(phone_number=phone, phone_code_hash=sent.phone_code_hash, phone_code=code)
                    )
                except errors.SessionPasswordNeededError:
                    password = prompt("Two-step verification password (not shown): ")
                    current = await client(GetPasswordRequest())
                    authorization = await client(CheckPasswordRequest(compute_check(current, password)))
            if isinstance(authorization, AuthorizationSignUpRequired):
                raise LoginFailed("this number has no Telegram account; create it in an official Telegram app first")
            users = await client(GetUsersRequest([InputUserSelf()]))
            first_name = " ".join(str(getattr(users[0], "first_name", "") or "").split())[:64] if users else ""
            session_string = client.session.save()
            if not session_string:
                raise LoginFailed("Telegram returned no session")
            await client.disconnect()
            client = None
        await _store_session(session_string, first_name)
    except Exception as exc:
        secrets = [api.api_hash, code, password, session_string, *_phone_forms(phone)]
        err(f"telegram-login failed: {sanitize_error(exc, secrets=secrets)}")
        return 1
    finally:
        if client is not None:
            with contextlib.suppress(Exception):
                await client.disconnect()
    out(f"logged in as {first_name or '(no first name)'} (session stored)")
    return 0


async def logout(
    *,
    out: Output = print,
    err: Output = _stderr,
    client_factory: ClientFactory = _client,
    slot: Callable[[], AbstractAsyncContextManager[None]] = mtproto_slot,
) -> int:
    _quiet_telethon()
    try:
        session_string = await _load(SESSION_INTEGRATION)
    except CryptoError:
        # Nothing to log out with: delete the unreadable session here; Telegram still lists it under Devices.
        await _delete_session(remote_logout=False)
        err("telegram-logout: the stored session can no longer be decrypted (the Vault keys changed), so it cannot")
        err("log out on Telegram; it was deleted here. End it from an official Telegram app: Settings > Devices.")
        return 1
    try:
        api_secret = await _load(API_INTEGRATION)
    except CryptoError:
        api_secret = None  # the logout below then fails, deletes the session and names Settings > Devices
    if not session_string:
        await _delete_session(remote_logout=False)
        out("no Telegram session was stored")
        return 0
    remote = False
    problem: str | None = None
    try:
        api = parse_api_credentials(api_secret)
        async with slot():
            client = client_factory(session_string, api)
            try:
                await client.connect()
                await client(LogOutRequest())
                remote = True
            finally:
                await client.disconnect()
    except Exception as exc:
        secrets = [session_string, api_secret, *(_api_hash(api_secret))]
        problem = sanitize_error(exc, secrets=secrets)
    await _delete_session(remote_logout=remote)
    if remote:
        out("logged out (session deleted)")
        return 0
    err(f"telegram-logout: Telegram logout failed ({problem}); the stored session was deleted anyway.")
    err("End the session from an official Telegram app: Settings > Devices.")
    return 1


def _api_hash(api_secret: str | None) -> list[str]:
    try:
        return [parse_api_credentials(api_secret).api_hash]
    except TelegramError:
        return []
