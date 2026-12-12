"""Pengujian skenario handshake normal dan MITM."""

from __future__ import annotations

import pytest
from cryptography.exceptions import InvalidTag

from crypto import EncryptedMessage
from simulation.alice import Alice
from simulation.bob import Bob
from simulation.handshake import HandshakeStatus
from simulation.mallory import Mallory


def test_handshake_normal_membentuk_channel_dan_mengirim_pesan() -> None:
    bob = Bob()
    alice = Alice(bob.identity_public_key)

    client_hello = alice.create_client_hello()
    server_hello = bob.create_server_hello(client_hello)

    alice_result = alice.process_server_hello(client_hello, server_hello)
    bob_result = bob.complete_handshake(client_hello, server_hello)

    assert alice_result.success is True
    assert bob_result.success is True
    assert alice_result.session_key == bob_result.session_key
    assert alice.channel_established is True
    assert bob.channel_established is True

    plaintext = b"Pesan aman dari Alice untuk Bob"
    message = alice.send_message(plaintext)
    assert bob.receive_message(message) == plaintext


def test_mitm_mengubah_public_key_membatalkan_handshake() -> None:
    bob = Bob()
    alice = Alice(bob.identity_public_key)
    mallory = Mallory()

    client_hello = alice.create_client_hello()
    original_server_hello = bob.create_server_hello(client_hello)
    tampered_server_hello = mallory.replace_ecdh_public_key(original_server_hello)

    result = alice.process_server_hello(client_hello, tampered_server_hello)

    assert result.status is HandshakeStatus.SIGNATURE_INVALID
    assert result.session_key is None
    assert alice.channel_established is False


def test_mitm_mengubah_random_membatalkan_handshake() -> None:
    bob = Bob()
    alice = Alice(bob.identity_public_key)
    mallory = Mallory()

    client_hello = alice.create_client_hello()
    original_server_hello = bob.create_server_hello(client_hello)
    tampered_server_hello = mallory.replace_server_random(original_server_hello)

    result = alice.process_server_hello(client_hello, tampered_server_hello)

    assert result.status is HandshakeStatus.SIGNATURE_INVALID
    assert alice.channel_established is False


def test_ciphertext_yang_dimodifikasi_ditolak_bob() -> None:
    bob = Bob()
    alice = Alice(bob.identity_public_key)

    client_hello = alice.create_client_hello()
    server_hello = bob.create_server_hello(client_hello)
    assert alice.process_server_hello(client_hello, server_hello).success
    assert bob.complete_handshake(client_hello, server_hello).success

    message = alice.send_message(b"pesan penting")
    tampered = EncryptedMessage(
        nonce=message.nonce,
        ciphertext=bytes([message.ciphertext[0] ^ 1]) + message.ciphertext[1:],
        tag=message.tag,
    )

    with pytest.raises(InvalidTag):
        bob.receive_message(tampered)