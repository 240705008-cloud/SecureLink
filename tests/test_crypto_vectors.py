"""Vektor acuan publik: menguji algoritma, bukan hanya round-trip sendiri.

Semua nilai key pada file ini adalah vektor uji yang dipublikasikan, bukan
kredensial atau kunci pengguna. Referensi lengkap ada di docs/crypto-integration.md.
"""

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

from crypto import (
    EncryptedMessage,
    decrypt,
    derive_session_key,
    derive_shared_secret,
    deserialize_ecdh_public_key,
    deserialize_identity_public_key,
    encrypt,
    serialize_ecdh_public_key,
    serialize_identity_public_key,
    sign_transcript,
    verify_transcript,
)


def test_x25519_rfc7748_section_6_1() -> None:
    alice_private = x25519.X25519PrivateKey.from_private_bytes(bytes.fromhex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
    ))
    bob_private = x25519.X25519PrivateKey.from_private_bytes(bytes.fromhex(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
    ))
    alice_public_bytes = bytes.fromhex(
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    )
    bob_public_bytes = bytes.fromhex(
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    )
    expected_secret = bytes.fromhex(
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    )
    assert serialize_ecdh_public_key(alice_private.public_key()) == alice_public_bytes
    assert serialize_ecdh_public_key(bob_private.public_key()) == bob_public_bytes
    assert derive_shared_secret(alice_private, deserialize_ecdh_public_key(bob_public_bytes)) == expected_secret
    assert derive_shared_secret(bob_private, deserialize_ecdh_public_key(alice_public_bytes)) == expected_secret


def test_ed25519_rfc8032_section_7_1_vector_2() -> None:
    private_key = ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
    ))
    public_bytes = bytes.fromhex(
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
    )
    message = bytes.fromhex("72")
    signature = bytes.fromhex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da08"
        "5ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    )
    assert serialize_identity_public_key(private_key.public_key()) == public_bytes
    assert sign_transcript(private_key, message) == signature
    public_key = deserialize_identity_public_key(public_bytes)
    assert verify_transcript(public_key, message, signature) is True
    assert verify_transcript(public_key, b"\x73", signature) is False


def test_hkdf_sha256_rfc5869_appendix_a_1_prefix_32_bytes() -> None:
    # RFC menghasilkan 42 byte; API SecureLink selalu mengambil 32 byte AES-256.
    # Prefix HKDF-Expand tidak berubah ketika panjang output lebih pendek.
    ikm = b"\x0b" * 22
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    expected_key = bytes.fromhex(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
    )
    assert derive_session_key(ikm, info, salt=salt) == expected_key


def test_aes256_gcm_nist_zero_key_and_one_block() -> None:
    packet = EncryptedMessage(
        nonce=bytes(12),
        ciphertext=bytes.fromhex("cea7403d4d606b6e074ec5d3baf39d18"),
        tag=bytes.fromhex("d0d1c8a799996bf0265b98b5d48ab919"),
    )
    assert decrypt(bytes(32), packet) == bytes(16)


def test_aes256_gcm_nist_zero_key_and_empty_message() -> None:
    packet = EncryptedMessage(
        nonce=bytes(12), ciphertext=b"",
        tag=bytes.fromhex("530f8afbc74536b9a963b4f1c4cb738b"),
    )
    assert decrypt(bytes(32), packet) == b""


@pytest.mark.parametrize("plaintext,ciphertext,tag", [
    (bytes(16), "cea7403d4d606b6e074ec5d3baf39d18", "d0d1c8a799996bf0265b98b5d48ab919"),
    (b"", "", "530f8afbc74536b9a963b4f1c4cb738b"),
])
def test_enkripsi_aes256_gcm_cocok_vektor_nist(monkeypatch, plaintext, ciphertext, tag) -> None:
    # Nonce tetap HANYA untuk vektor uji publik; tidak dipakai di aplikasi/demo.
    monkeypatch.setattr("crypto.encryption.os.urandom", lambda length: bytes(length))
    packet = encrypt(bytes(32), plaintext)
    assert packet.nonce == bytes(12)
    assert packet.ciphertext == bytes.fromhex(ciphertext)
    assert packet.tag == bytes.fromhex(tag)
