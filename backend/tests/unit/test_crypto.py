import pytest

from app.core.crypto import BlindIndex, CryptoError, LocalAesGcmProvider, mask_email, secret_fingerprint

KEY = bytes(range(32))


async def test_local_provider_round_trips_and_hides_plaintext():
    p = LocalAesGcmProvider(KEY)
    ct = await p.encrypt(b"api-key-123", key="integrations", context="integration:nvd")
    assert ct.startswith("local:v1:")
    assert "api-key-123" not in ct
    assert await p.decrypt(ct, key="integrations", context="integration:nvd") == b"api-key-123"


async def test_encryption_is_randomized():
    p = LocalAesGcmProvider(KEY)
    a = await p.encrypt(b"same", key="k", context="c")
    b = await p.encrypt(b"same", key="k", context="c")
    assert a != b


async def test_wrong_context_fails_to_decrypt():
    p = LocalAesGcmProvider(KEY)
    ct = await p.encrypt(b"secret", key="integrations", context="integration:nvd")
    with pytest.raises(CryptoError):
        await p.decrypt(ct, key="integrations", context="integration:otx")


async def test_wrong_key_name_fails_to_decrypt():
    p = LocalAesGcmProvider(KEY)
    ct = await p.encrypt(b"secret", key="integrations", context="c")
    with pytest.raises(CryptoError):
        await p.decrypt(ct, key="pii", context="c")


async def test_tampered_ciphertext_is_rejected():
    p = LocalAesGcmProvider(KEY)
    ct = await p.encrypt(b"secret", key="k", context="c")
    tampered = ct[:-2] + ("A" if ct[-2] != "A" else "B") + ct[-1]
    with pytest.raises(CryptoError):
        await p.decrypt(tampered, key="k", context="c")


async def test_foreign_ciphertext_format_is_rejected():
    p = LocalAesGcmProvider(KEY)
    with pytest.raises(CryptoError):
        await p.decrypt("vault:v1:abcdef", key="k", context="c")


def test_master_key_must_be_32_bytes():
    with pytest.raises(ValueError):
        LocalAesGcmProvider(b"short")


def test_blind_index_is_deterministic_and_case_insensitive():
    bi = BlindIndex(KEY)
    a = bi.compute("Alice@Example.COM ", domain="email")
    b = bi.compute("alice@example.com", domain="email")
    assert a == b
    assert len(a) == 32


def test_blind_index_separates_domains_and_keys():
    bi = BlindIndex(KEY)
    assert bi.compute("x@example.com", domain="email") != bi.compute("x@example.com", domain="phone")
    assert BlindIndex(bytes(32)).compute("x@example.com", domain="email") != bi.compute("x@example.com", domain="email")


@pytest.mark.parametrize(
    ("email", "masked"),
    [
        ("john.doe@example.com", "j***@example.com"),
        ("ab@example.com", "a***@example.com"),
        ("a@example.com", "*@example.com"),
        ("not-an-email", "***"),
    ],
)
def test_mask_email(email, masked):
    assert mask_email(email) == masked


def test_secret_fingerprint_is_stable_and_does_not_reveal_secret():
    fp = secret_fingerprint("abcd-SECRET-1234")
    assert fp == secret_fingerprint("abcd-SECRET-1234")
    assert len(fp) == 8
    assert "1234" not in fp and "abcd" not in fp
