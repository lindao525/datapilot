"""Password KDF behavior and canonical opaque credential boundaries."""

import hashlib

import pytest

from datapilot.identity import passwords


def test_real_scrypt_roundtrip_random_salt_and_fixed_version():
    first = passwords.hash_password("correct horse battery staple")
    second = passwords.hash_password("correct horse battery staple")
    assert first != second
    assert first.startswith("datapilot-scrypt-v1$")
    assert passwords.verify_password("correct horse battery staple", first)
    assert not passwords.verify_password("incorrect horse battery staple", first)
    assert passwords.N == 2**15 and passwords.R == 8 and passwords.P == 3
    assert passwords.MAXMEM == 64 * 1024 * 1024


@pytest.mark.parametrize("encoded", [None, "", "secret", "v2$00$00", "datapilot-scrypt-v1$xx$yy"])
def test_absent_malformed_and_unknown_versions_always_run_one_dummy_kdf(monkeypatch, encoded):
    calls = []
    monkeypatch.setattr(
        passwords, "_derive", lambda raw, salt: calls.append((raw, salt)) or bytes(32)
    )
    assert not passwords.verify_password("sensitive-value", encoded)
    assert len(calls) == 1
    assert calls[0][1] == passwords._DUMMY_SALT


@pytest.mark.parametrize("value", [None, 42, "", "x" * 1025, "a" * 11])
def test_new_password_policy_rejects_without_echoing_input(value):
    with pytest.raises(ValueError) as error:
        passwords.hash_password(value)
    assert "1025" not in str(error.value)
    if isinstance(value, str) and len(value) > 30:
        assert value not in str(error.value)


@pytest.mark.parametrize("value", [None, "", "x" * 1025, "\ud800"])
def test_bad_login_password_still_performs_one_kdf(monkeypatch, value):
    calls = []
    monkeypatch.setattr(passwords, "_derive", lambda raw, salt: calls.append(raw) or bytes(32))
    assert not passwords.verify_password(value, None)
    assert len(calls) == 1


def test_tokens_are_canonical_256_bit_random_and_hashes_are_one_way():
    values = [passwords.new_token() for _ in range(100)]
    assert len(set(values)) == 100
    for raw in values:
        assert len(raw) == 43
        assert passwords.token_hash(raw) == hashlib.sha256(raw.encode("ascii")).hexdigest()


@pytest.mark.parametrize(
    "raw", [None, 123, "", "x" * 42, "x" * 44, "+" * 43, "=" * 43, "A" * 42 + "B", "中" * 43]
)
def test_tokens_reject_wrong_length_alphabet_or_noncanonical_tail(raw):
    with pytest.raises(ValueError, match="invalid credential"):
        passwords.token_hash(raw)
