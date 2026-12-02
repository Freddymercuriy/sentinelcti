import pytest
from sqlalchemy import select

from app import cli
from app.core import crypto, integrations
from app.models import AuditLog


async def test_load_secrets_stores_encrypted_keys_and_audits_without_values(session):
    env = {"NVD_API_KEY": "nvd-secret-value-123", "HIBP_API_KEY": "hibp-secret-456", "OTX_API_KEY": "  "}
    result = await cli.load_secrets(env)

    assert result["nvd"] == "set" and result["hibp"] == "set"
    assert result["otx"] == "skipped" and result["abusech"] == "skipped"
    nvd = await integrations.get_integration(session, "nvd")
    assert nvd is not None and nvd.kind == "nvd" and nvd.enabled
    assert nvd.secret_ciphertext.startswith("local:v1:") and "nvd-secret-value-123" not in nvd.secret_ciphertext
    assert nvd.secret_fingerprint == crypto.secret_fingerprint("nvd-secret-value-123")
    assert await integrations.get_secret(session, "nvd") == "nvd-secret-value-123"

    entries = (await session.execute(select(AuditLog).where(AuditLog.action == "integration.update"))).scalars().all()
    assert {e.target_id for e in entries} == {"nvd", "hibp"}
    assert all(e.actor_type == "system" and e.actor_id == "cli:load-secrets" for e in entries)
    assert "secret-value" not in str([e.details for e in entries])


async def test_load_secrets_is_idempotent_and_keeps_config(session):
    env = {"MISP_API_KEY": "misp-key", "MISP_BASE_URL": "https://misp.example.org"}
    assert (await cli.load_secrets(env))["misp"] == "set"
    assert (await cli.load_secrets(env))["misp"] == "unchanged"
    misp = await integrations.get_integration(session, "misp")
    assert misp.config == {"base_url": "https://misp.example.org"}
    rows = (await session.execute(select(AuditLog).where(AuditLog.target_id == "misp"))).scalars().all()
    assert len(rows) == 1  # the unchanged second run writes nothing
    assert (await cli.load_secrets({**env, "MISP_API_KEY": "rotated"}))["misp"] == "set"
    session.expire_all()  # the CLI wrote through its own session; drop this session's cached row
    assert await integrations.get_secret(session, "misp") == "rotated"


async def test_load_secrets_replaces_a_secret_that_can_no_longer_be_decrypted(session):
    """The dev stack's Vault keeps its Transit keys in memory: after its container restarts, every earlier ciphertext
    is unreadable. ``make up`` runs load-secrets each time, so it must store the .env value again, not crash."""
    env = {"NVD_API_KEY": "nvd-key-before-restart"}
    assert (await cli.load_secrets(env))["nvd"] == "set"
    nvd = await integrations.get_integration(session, "nvd")
    nvd.secret_ciphertext = await crypto.encrypt_secret("nvd-key-before-restart", context="another-key")
    await session.commit()
    with pytest.raises(crypto.CryptoError):
        await integrations.get_secret(session, "nvd")

    assert (await cli.load_secrets(env))["nvd"] == "replaced"
    session.expire_all()
    assert await integrations.get_secret(session, "nvd") == "nvd-key-before-restart"
    assert (await cli.load_secrets(env))["nvd"] == "unchanged"
    rows = (await session.execute(select(AuditLog).where(AuditLog.target_id == "nvd"))).scalars().all()
    assert [r.details["previous_secret_unreadable"] for r in rows] == [False, True]
    assert "nvd-key-before-restart" not in str([r.details for r in rows])


async def test_load_secrets_still_fails_when_vault_cannot_encrypt(session, monkeypatch):
    """An unreachable Vault is not an unreadable secret: storing the new value fails, so the command fails."""
    env = {"NVD_API_KEY": "nvd-key"}
    assert (await cli.load_secrets(env))["nvd"] == "set"
    nvd = await integrations.get_integration(session, "nvd")
    nvd.secret_ciphertext = await crypto.encrypt_secret("nvd-key", context="another-key")
    await session.commit()

    async def vault_down(*args, **kwargs):
        raise crypto.CryptoError("vault encrypt failed (ConnectError)")

    monkeypatch.setattr(crypto, "encrypt_secret", vault_down)
    with pytest.raises(crypto.CryptoError):
        await cli.load_secrets(env)


async def test_load_secrets_refuses_kind_mismatch(session):
    from app.models import Integration

    session.add(Integration(kind="otx", name="nvd", config={}, enabled=True))
    await session.commit()
    result = await cli.load_secrets({"NVD_API_KEY": "abc"})
    assert result["nvd"] == "error:kind_mismatch"


def test_env_file_parser(tmp_path):
    path = tmp_path / ".env"
    path.write_text(
        "# comment\nNVD_API_KEY=abc123\nexport OTX_API_KEY='quoted value'\nHIBP_API_KEY=\"dq\"\n\nBROKEN LINE\nEMPTY=\n"
    )
    assert cli.parse_env_file(path) == {
        "NVD_API_KEY": "abc123",
        "OTX_API_KEY": "quoted value",
        "HIBP_API_KEY": "dq",
        "EMPTY": "",
    }
