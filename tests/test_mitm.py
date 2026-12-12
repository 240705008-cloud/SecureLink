"""Pengujian skenario handshake normal, serangan MITM, dan manipulasi ciphertext (Anggota 2)."""

from __future__ import annotations

import pytest
from cryptography.exceptions import InvalidTag

from simulation import (
    Alice,
    Bob,
    Mallory,
    build_transcript,
    run_ciphertext_tampering_simulation,
    run_mitm_simulation,
    run_normal_handshake,
)


def test_transcript_deterministik_dan_sensitif_terhadap_perubahan() -> None:
    bob = Bob()
    alice = Alice(trusted_bob_public_key=bob.identity_public_key)
    mallory = Mallory()

    client_hello = alice.create_client_hello()
    server_hello = bob.respond_to_client_hello(client_hello)

    t1 = build_transcript(client_hello, server_hello)
    t2 = build_transcript(client_hello, server_hello)
    assert t1 == t2

    tampered_server = mallory.intercept_and_tamper_transcript(server_hello)
    assert build_transcript(client_hello, tampered_server) != t1

    replaced_key_server = mallory.intercept_and_replace_server_ecdh_key(server_hello)
    assert build_transcript(client_hello, replaced_key_server) != t1


def test_handshake_normal_berhasil_dan_session_key_identik() -> None:
    bob = Bob()
    alice = Alice(trusted_bob_public_key=bob.identity_public_key)

    client_hello = alice.create_client_hello()
    server_hello = bob.respond_to_client_hello(client_hello)
    verified = alice.process_server_hello(server_hello)

    assert verified is True
    assert alice.secure_channel_established is True
    assert bob.secure_channel_established is True
    assert alice._session_key is not None
    assert alice._session_key == bob._session_key
    assert alice.session_key_fingerprint() == bob.session_key_fingerprint()

    pesan_asli = "Pesan rahasia dari Alice ke Bob!"
    terenkripsi = alice.send_message(pesan_asli)
    hasil_dekripsi = bob.receive_message(terenkripsi).decode("utf-8")
    assert hasil_dekripsi == pesan_asli

    balasan_bob = "Pesan diterima dengan aman, Alice!"
    balasan_terenkripsi = bob.send_message(balasan_bob)
    assert alice.receive_message(balasan_terenkripsi).decode("utf-8") == balasan_bob


def test_mitm_ganti_public_key_ecdh_server_menggagalkan_handshake() -> None:
    bob = Bob()
    alice = Alice(trusted_bob_public_key=bob.identity_public_key)
    mallory = Mallory()

    client_hello = alice.create_client_hello()
    server_hello = bob.respond_to_client_hello(client_hello)
    serangan = mallory.intercept_and_replace_server_ecdh_key(server_hello)

    assert alice.process_server_hello(serangan) is False
    assert alice.secure_channel_established is False
    assert alice._session_key is None
    assert alice.last_error is not None

    with pytest.raises(RuntimeError):
        alice.send_message("Tidak boleh terkirim saat handshake gagal")


def test_mitm_dengan_tanda_tangan_palsu_mallory_tetap_ditolak() -> None:
    bob = Bob()
    alice = Alice(trusted_bob_public_key=bob.identity_public_key)
    mallory = Mallory()

    client_hello = alice.create_client_hello()
    server_hello = bob.respond_to_client_hello(client_hello)
    serangan = mallory.intercept_and_replace_server_key_with_fake_signature(
        client_hello, server_hello
    )

    assert alice.process_server_hello(serangan) is False
    assert alice.secure_channel_established is False
    assert alice._session_key is None


def test_mitm_ganti_public_key_ecdh_client_menggagalkan_handshake() -> None:
    bob = Bob()
    alice = Alice(trusted_bob_public_key=bob.identity_public_key)
    mallory = Mallory()

    client_hello = alice.create_client_hello()
    client_hello_palsu = mallory.intercept_and_tamper_client_hello(client_hello)
    server_hello = bob.respond_to_client_hello(client_hello_palsu)

    assert alice.process_server_hello(server_hello) is False
    assert alice.secure_channel_established is False
    assert alice._session_key is None


def test_mitm_modifikasi_transcript_handshake_menggagalkan_verifikasi() -> None:
    bob = Bob()
    alice = Alice(trusted_bob_public_key=bob.identity_public_key)
    mallory = Mallory()

    client_hello = alice.create_client_hello()
    server_hello = bob.respond_to_client_hello(client_hello)
    serangan = mallory.intercept_and_tamper_transcript(server_hello)

    assert alice.process_server_hello(serangan) is False
    assert alice.secure_channel_established is False
    assert alice._session_key is None


def test_modifikasi_ciphertext_ditolak_aes_gcm() -> None:
    bob = Bob()
    alice = Alice(trusted_bob_public_key=bob.identity_public_key)
    mallory = Mallory()

    client_hello = alice.create_client_hello()
    server_hello = bob.respond_to_client_hello(client_hello)
    assert alice.process_server_hello(server_hello) is True

    encrypted = alice.send_message("Data sensitif yang tidak boleh diubah")
    tampered = mallory.tamper_ciphertext(encrypted)

    with pytest.raises(InvalidTag):
        bob.receive_message(tampered)


def test_helper_orkestrasi_untuk_integrasi_main() -> None:
    normal = run_normal_handshake("Tes integrasi SecureLink")
    assert normal.handshake_succeeded is True
    assert normal.secure_channel_established is True
    assert normal.message_delivered is True
    assert normal.decrypted_plaintext == "Tes integrasi SecureLink"
    assert normal.alice_key_fingerprint == normal.bob_key_fingerprint

    for mode in (
        "replace_server_key",
        "fake_signature",
        "tamper_transcript",
        "replace_client_key",
    ):
        mitm = run_mitm_simulation(mode)
        assert mitm.handshake_succeeded is False
        assert mitm.secure_channel_established is False
        assert mitm.message_delivered is False

    tamper = run_ciphertext_tampering_simulation()
    assert tamper.handshake_succeeded is True
    assert tamper.message_delivered is False