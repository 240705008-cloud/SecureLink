"""Pengujian unit mesin kriptografi SecureLink KDI (Anggota 1)."""

from __future__ import annotations

import pytest
from cryptography.exceptions import InvalidTag

from crypto import (
    EncryptedMessage,
    decrypt,
    derive_session_key,
    derive_shared_secret,
    deserialize_ecdh_public_key,
    deserialize_identity_public_key,
    encrypt,
    fingerprint,
    generate_ephemeral_keypair,
    generate_identity_keypair,
    serialize_ecdh_public_key,
    serialize_identity_public_key,
    sha256_hex,
    sign_transcript,
    verify_transcript,
)


def _flip_first_byte(data: bytes) -> bytes:
    return bytes([data[0] ^ 0x01]) + data[1:]


# ---------------------------------------------------------------------------
# ECDH
# ---------------------------------------------------------------------------


def test_ecdh_menghasilkan_shared_secret_yang_sama() -> None:
    alice_private, alice_public = generate_ephemeral_keypair()
    bob_private, bob_public = generate_ephemeral_keypair()

    alice_secret = derive_shared_secret(alice_private, bob_public)
    bob_secret = derive_shared_secret(bob_private, alice_public)

    assert alice_secret == bob_secret
    assert len(alice_secret) == 32


def test_serialisasi_public_key_ecdh_bolak_balik() -> None:
    alice_private, alice_public = generate_ephemeral_keypair()
    bob_private, bob_public = generate_ephemeral_keypair()

    alice_raw = serialize_ecdh_public_key(alice_public)
    bob_raw = serialize_ecdh_public_key(bob_public)

    assert len(alice_raw) == 32
    assert len(bob_raw) == 32

    restored_alice = deserialize_ecdh_public_key(alice_raw)
    restored_bob = deserialize_ecdh_public_key(bob_raw)

    assert derive_shared_secret(alice_private, restored_bob) == derive_shared_secret(
        bob_private, restored_alice
    )


def test_public_key_ecdh_dengan_panjang_salah_ditolak() -> None:
    with pytest.raises(ValueError):
        deserialize_ecdh_public_key(b"x" * 31)


# ---------------------------------------------------------------------------
# Ed25519
# ---------------------------------------------------------------------------


def test_tanda_tangan_ed25519_valid() -> None:
    private_key, public_key = generate_identity_keypair()
    transcript = b"SecureLink|Alice|Bob|handshake-transcript"

    signature = sign_transcript(private_key, transcript)

    assert len(signature) == 64
    assert verify_transcript(public_key, transcript, signature) is True


def test_tanda_tangan_gagal_jika_transcript_diubah() -> None:
    private_key, public_key = generate_identity_keypair()
    transcript = b"transcript-asli"
    signature = sign_transcript(private_key, transcript)

    assert verify_transcript(public_key, b"transcript-palsu", signature) is False


def test_tanda_tangan_gagal_dengan_public_key_lain() -> None:
    private_key, _ = generate_identity_keypair()
    _, public_key_lain = generate_identity_keypair()
    transcript = b"transcript"
    signature = sign_transcript(private_key, transcript)

    assert verify_transcript(public_key_lain, transcript, signature) is False


def test_tanda_tangan_dengan_format_salah_ditolak() -> None:
    _, public_key = generate_identity_keypair()
    transcript = b"transcript"

    assert verify_transcript(public_key, transcript, b"pendek") is False


def test_serialisasi_public_key_identitas_bolak_balik() -> None:
    private_key, public_key = generate_identity_keypair()
    transcript = b"transcript"
    signature = sign_transcript(private_key, transcript)

    raw = serialize_identity_public_key(public_key)
    assert len(raw) == 32

    restored = deserialize_identity_public_key(raw)
    assert verify_transcript(restored, transcript, signature) is True

    with pytest.raises(ValueError):
        deserialize_identity_public_key(b"x" * 31)


# ---------------------------------------------------------------------------
# HKDF-SHA256
# ---------------------------------------------------------------------------


def test_hkdf_menghasilkan_session_key_yang_sama() -> None:
    shared_secret = bytes(range(32))
    transcript = b"SecureLink|Alice|Bob|parameter|public-key"

    key_alice = derive_session_key(shared_secret, transcript)
    key_bob = derive_session_key(shared_secret, transcript)

    assert key_alice == key_bob
    assert len(key_alice) == 32


def test_hkdf_terikat_pada_transcript_dan_salt() -> None:
    shared_secret = bytes(range(32))
    transcript = b"transcript-asli"

    base = derive_session_key(shared_secret, transcript)

    assert derive_session_key(shared_secret, transcript + b"-berubah") != base
    assert derive_session_key(shared_secret, transcript, salt=b"salt-lain") != base


def test_hkdf_menolak_input_tidak_valid() -> None:
    with pytest.raises(ValueError):
        derive_session_key(b"pendek", b"transcript")

    with pytest.raises(ValueError):
        derive_session_key(bytes(32), b"")


# ---------------------------------------------------------------------------
# AES-256-GCM
# ---------------------------------------------------------------------------


def test_aes_gcm_enkripsi_dekripsi_normal() -> None:
    key = bytes(range(32))
    plaintext = b"Pesan rahasia dari Alice untuk Bob."
    associated_data = b"SecureLink|handshake-context"

    message = encrypt(key, plaintext, associated_data)

    assert len(message.nonce) == 12
    assert len(message.tag) == 16
    assert message.ciphertext != plaintext
    assert decrypt(key, message, associated_data) == plaintext


def test_aes_gcm_nonce_selalu_unik() -> None:
    key = bytes(range(32))
    nonces = {encrypt(key, b"plaintext-sama").nonce for _ in range(200)}

    assert len(nonces) == 200


def test_aes_gcm_menolak_ciphertext_yang_diubah() -> None:
    key = bytes(range(32))
    message = encrypt(key, b"data penting", b"aad")

    rusak = EncryptedMessage(
        nonce=message.nonce,
        ciphertext=_flip_first_byte(message.ciphertext),
        tag=message.tag,
    )

    with pytest.raises(InvalidTag):
        decrypt(key, rusak, b"aad")


def test_aes_gcm_menolak_tag_yang_diubah() -> None:
    key = bytes(range(32))
    message = encrypt(key, b"data penting", b"aad")

    rusak = EncryptedMessage(
        nonce=message.nonce,
        ciphertext=message.ciphertext,
        tag=_flip_first_byte(message.tag),
    )

    with pytest.raises(InvalidTag):
        decrypt(key, rusak, b"aad")


def test_aes_gcm_menolak_nonce_yang_diubah() -> None:
    key = bytes(range(32))
    message = encrypt(key, b"data penting", b"aad")

    rusak = EncryptedMessage(
        nonce=_flip_first_byte(message.nonce),
        ciphertext=message.ciphertext,
        tag=message.tag,
    )

    with pytest.raises(InvalidTag):
        decrypt(key, rusak, b"aad")


def test_aes_gcm_menolak_associated_data_berbeda() -> None:
    key = bytes(range(32))
    message = encrypt(key, b"data penting", b"aad-asli")

    with pytest.raises(InvalidTag):
        decrypt(key, message, b"aad-palsu")


def test_aes_gcm_menolak_key_yang_salah() -> None:
    message = encrypt(bytes(range(32)), b"data penting")

    with pytest.raises(InvalidTag):
        decrypt(bytes(reversed(range(32))), message)


def test_aes_gcm_menolak_panjang_key_yang_salah() -> None:
    with pytest.raises(ValueError):
        encrypt(b"k" * 31, b"data")


# ---------------------------------------------------------------------------
# SHA-256 dan fingerprint
# ---------------------------------------------------------------------------


def test_sha256_vektor_dikenal() -> None:
    assert sha256_hex(b"") == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )


def test_fingerprint_deterministik_dan_terbaca() -> None:
    data = b"SecureLink|public-key"
    hasil = fingerprint(data)

    assert hasil == fingerprint(data)
    assert len(hasil.split(":")) == 32
    assert fingerprint(data + b"-lain") != hasil


# ---------------------------------------------------------------------------
# Integrasi alur kriptografi
# ---------------------------------------------------------------------------


def test_alur_lengkap_handshake_dan_pesan() -> None:
    alice_private, alice_public = generate_ephemeral_keypair()
    bob_private, bob_public = generate_ephemeral_keypair()

    alice_public_raw = serialize_ecdh_public_key(alice_public)
    bob_public_raw = serialize_ecdh_public_key(bob_public)

    transcript = b"SecureLink|Alice|Bob|" + alice_public_raw + bob_public_raw

    alice_secret = derive_shared_secret(alice_private, bob_public)
    bob_secret = derive_shared_secret(bob_private, alice_public)

    alice_key = derive_session_key(alice_secret, transcript)
    bob_key = derive_session_key(bob_secret, transcript)

    assert alice_key == bob_key

    message = encrypt(alice_key, b"Halo Bob, channel aman.", transcript)
    assert decrypt(bob_key, message, transcript) == b"Halo Bob, channel aman."


def test_mitm_transcript_palsu_gagal_diverifikasi() -> None:
    bob_identity_private, bob_identity_public = generate_identity_keypair()
    _, mallory_public = generate_ephemeral_keypair()

    transcript_asli = b"SecureLink|Alice|Bob|" + b"bob-public-key"
    tanda_tangan = sign_transcript(bob_identity_private, transcript_asli)

    transcript_palsu = b"SecureLink|Alice|Bob|" + serialize_ecdh_public_key(
        mallory_public
    )

    assert verify_transcript(bob_identity_public, transcript_asli, tanda_tangan) is True
    assert (
        verify_transcript(bob_identity_public, transcript_palsu, tanda_tangan) is False
    )


def test_mitm_public_key_menghasilkan_shared_secret_berbeda() -> None:
    alice_private, alice_public = generate_ephemeral_keypair()
    bob_private, bob_public = generate_ephemeral_keypair()
    mallory_private, mallory_public = generate_ephemeral_keypair()

    secret_alice_bob = derive_shared_secret(alice_private, bob_public)
    secret_alice_mallory = derive_shared_secret(alice_private, mallory_public)
    secret_mallory_alice = derive_shared_secret(mallory_private, alice_public)

    assert secret_alice_bob != secret_alice_mallory
    assert secret_alice_mallory == secret_mallory_alice
    assert secret_alice_bob != secret_mallory_alice

    # Bob tetap memakai public key Alice yang asli, sehingga ia tidak pernah
    # memperoleh session key yang sama dengan Alice dalam skenario MITM ini.
    secret_bob_alice = derive_shared_secret(bob_private, alice_public)
    assert secret_bob_alice == secret_alice_bob
    assert secret_bob_alice != secret_alice_mallory
