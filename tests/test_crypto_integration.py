"""Review Anggota 1: kontrak crypto pada implementasi simulasi Anggota 2.

Tidak mengganti algoritma dengan hasil palsu. Spy hanya mencatat pemanggilan
atau memastikan derivasi key tidak terjadi pada Alice setelah signature gagal.
"""

from __future__ import annotations

import base64
import importlib
from dataclasses import asdict, replace

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization

from crypto import (
    derive_session_key,
    derive_shared_secret,
    generate_ephemeral_keypair,
    generate_identity_keypair,
    sign_transcript,
    verify_transcript,
)
from simulation import (
    Alice,
    Bob,
    Mallory,
    build_transcript,
    run_ciphertext_tampering_simulation,
    run_mitm_simulation,
    run_normal_handshake,
)

alice_module = importlib.import_module("simulation.alice")
bob_module = importlib.import_module("simulation.bob")
ATTACK_MODES = (
    "replace_server_key", "fake_signature", "tamper_transcript", "replace_client_key",
)


@pytest.fixture
def connected_pair():
    bob = Bob()
    alice = Alice(trusted_bob_public_key=bob.identity_public_key)
    client_hello = alice.create_client_hello()
    server_hello = bob.respond_to_client_hello(client_hello)
    assert alice.process_server_hello(server_hello) is True
    return alice, bob


def _flip(data: bytes) -> bytes:
    return bytes([data[0] ^ 1]) + data[1:]


def test_sign_verify_dan_hkdf_memakai_transcript_kanonik_yang_sama(monkeypatch) -> None:
    contexts = {}

    def track_derivation(actor):
        def derive(secret, transcript, *args, **kwargs):
            contexts[actor] = transcript
            return derive_session_key(secret, transcript, *args, **kwargs)
        return derive

    monkeypatch.setattr(alice_module, "derive_session_key", track_derivation("Alice"))
    monkeypatch.setattr(bob_module, "derive_session_key", track_derivation("Bob"))
    bob = Bob()
    alice = Alice(trusted_bob_public_key=bob.identity_public_key)
    client_hello = alice.create_client_hello()
    server_hello = bob.respond_to_client_hello(client_hello)
    transcript = build_transcript(client_hello, server_hello)
    assert verify_transcript(bob.identity_public_key, transcript, server_hello.signature)
    assert alice.process_server_hello(server_hello) is True
    assert contexts == {"Alice": transcript, "Bob": transcript}
    assert alice.last_transcript == bob.last_transcript == transcript
    assert bob.receive_message(alice.send_message("Pesan integrasi", transcript), transcript) == b"Pesan integrasi"


@pytest.mark.parametrize("side,field,value", [
    ("client", "client_id", "Eve"),
    ("client", "client_random", bytes(32)),
    ("client", "supported_algorithms", ("X25519",)),
    ("client", "ecdh_public_key", bytes(32)),
    ("server", "server_id", "Mallory"),
    ("server", "server_random", bytes(32)),
    ("server", "selected_algorithms", ("X25519",)),
    ("server", "ecdh_public_key", bytes(32)),
])
def test_identitas_random_algoritma_dan_key_terikat_signature_dan_hkdf(side, field, value) -> None:
    bob = Bob()
    alice = Alice(trusted_bob_public_key=bob.identity_public_key)
    client = alice.create_client_hello()
    server = bob.respond_to_client_hello(client)
    original = build_transcript(client, server)
    changed_client = replace(client, **{field: value}) if side == "client" else client
    changed_server = replace(server, **{field: value}) if side == "server" else server
    changed = build_transcript(changed_client, changed_server)
    assert original != changed
    assert verify_transcript(bob.identity_public_key, original, server.signature) is True
    assert verify_transcript(bob.identity_public_key, changed, server.signature) is False
    # Input deterministik hanya untuk pembuktian pengikatan konteks HKDF.
    secret = bytes(range(32))
    assert derive_session_key(secret, original) != derive_session_key(secret, changed)


@pytest.mark.parametrize("attack_mode", ATTACK_MODES)
def test_alice_tidak_menghitung_ecdh_atau_hkdf_setelah_mitm(monkeypatch, attack_mode) -> None:
    bob = Bob()
    alice = Alice(trusted_bob_public_key=bob.identity_public_key)
    mallory = Mallory()
    client = alice.create_client_hello()
    forwarded_client = mallory.intercept_and_tamper_client_hello(client) if attack_mode == "replace_client_key" else client
    server = bob.respond_to_client_hello(forwarded_client)
    if attack_mode == "replace_server_key":
        server = mallory.intercept_and_replace_server_ecdh_key(server)
    elif attack_mode == "fake_signature":
        server = mallory.intercept_and_replace_server_key_with_fake_signature(forwarded_client, server)
    elif attack_mode == "tamper_transcript":
        server = mallory.intercept_and_tamper_transcript(server)

    def must_not_derive(*_args, **_kwargs):
        pytest.fail("Alice tidak boleh menghitung key setelah autentikasi gagal")

    # Bob sudah memproses ClientHello; larangan ini khusus Alice setelah verify.
    monkeypatch.setattr(alice_module, "derive_shared_secret", must_not_derive)
    monkeypatch.setattr(alice_module, "derive_session_key", must_not_derive)
    assert alice.process_server_hello(server) is False
    assert alice.secure_channel_established is False
    assert alice.session_key_fingerprint() is None
    with pytest.raises(RuntimeError):
        alice.send_message("Pesan ini tidak boleh dikirim")


def test_public_key_identitas_yang_tidak_dipercaya_ditolak() -> None:
    bob = Bob()
    other_bob = Bob()
    alice = Alice(trusted_bob_public_key=other_bob.identity_public_key)
    client = alice.create_client_hello()
    server = bob.respond_to_client_hello(client)
    assert alice.process_server_hello(server) is False
    assert alice.secure_channel_established is False


@pytest.mark.parametrize("sender_name", ["Alice", "Bob"])
@pytest.mark.parametrize("field", ["ciphertext", "nonce", "tag", "associated_data"])
def test_integritas_aes_gcm_di_kedua_arah(connected_pair, sender_name, field) -> None:
    alice, bob = connected_pair
    sender, recipient = (alice, bob) if sender_name == "Alice" else (bob, alice)
    context = alice.last_transcript
    packet = sender.send_message("Pesan utuh 🔐", context)
    assert recipient.receive_message(packet, context) == "Pesan utuh 🔐".encode()
    if field == "associated_data":
        context = context + b"changed"
    else:
        packet = replace(packet, **{field: _flip(getattr(packet, field))})
    with pytest.raises(InvalidTag):
        recipient.receive_message(packet, context)


@pytest.mark.parametrize("message", ["", "Pesan Unicode — Alice ke Bob 🔐", b"\x00\xff\x01"])
def test_pesan_kosong_unicode_dan_binary_bolak_balik(connected_pair, message) -> None:
    alice, bob = connected_pair
    expected = message.encode() if isinstance(message, str) else message
    context = alice.last_transcript
    assert bob.receive_message(alice.send_message(message, context), context) == expected
    assert alice.receive_message(bob.send_message(message, context), context) == expected


def test_nonce_tidak_berulang_pada_sampel_dua_arah(connected_pair) -> None:
    alice, bob = connected_pair
    packets = [party.send_message(b"message") for _ in range(50) for party in (alice, bob)]
    assert len({packet.nonce for packet in packets}) == len(packets)


def test_handshake_baru_mereset_sesi_dan_menolak_pesan_lama(connected_pair) -> None:
    alice, bob = connected_pair
    old_transcript = alice.last_transcript
    old_fingerprint = alice.session_key_fingerprint()
    old_packet = alice.send_message(b"pesan sesi lama", old_transcript)
    bob_identity = bob.identity_fingerprint()

    client = alice.create_client_hello()
    assert alice.secure_channel_established is False
    assert alice.session_key_fingerprint() is None
    with pytest.raises(RuntimeError):
        alice.send_message(b"belum login handshake")
    server = bob.respond_to_client_hello(client)
    assert alice.process_server_hello(server) is True
    assert alice.last_transcript != old_transcript
    assert alice.session_key_fingerprint() != old_fingerprint
    assert alice.session_key_fingerprint() == bob.session_key_fingerprint()
    assert bob.identity_fingerprint() == bob_identity
    with pytest.raises(InvalidTag):
        bob.receive_message(old_packet, old_transcript)


def test_signature_gagal_menonaktifkan_sesi_alice_yang_sebelumnya_aktif(connected_pair) -> None:
    alice, bob = connected_pair
    # Handshake berikutnya berhasil diproses Bob, tetapi signature dirusak Mallory.
    client = alice.create_client_hello()
    server = bob.respond_to_client_hello(client)
    assert alice.process_server_hello(server) is True
    assert alice.process_server_hello(replace(server, signature=_flip(server.signature))) is False
    assert alice.secure_channel_established is False
    assert alice.session_key_fingerprint() is None


def test_hasil_simulasi_dan_output_tidak_memuat_material_key_mentah(monkeypatch, capsys, caplog) -> None:
    secrets = []

    def track_pair(generator):
        def generate():
            private, public = generator()
            secrets.append(private.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            ))
            return private, public
        return generate

    def track_secret(function):
        def derive(*args, **kwargs):
            result = function(*args, **kwargs)
            secrets.append(result)
            return result
        return derive

    for module in (alice_module, bob_module):
        monkeypatch.setattr(module, "generate_ephemeral_keypair", track_pair(generate_ephemeral_keypair))
        monkeypatch.setattr(module, "derive_shared_secret", track_secret(derive_shared_secret))
        monkeypatch.setattr(module, "derive_session_key", track_secret(derive_session_key))
    monkeypatch.setattr(bob_module, "generate_identity_keypair", track_pair(generate_identity_keypair))
    results = [run_normal_handshake(), run_ciphertext_tampering_simulation()]
    results.extend(run_mitm_simulation(mode) for mode in ATTACK_MODES)
    captured = capsys.readouterr()
    assert captured.out == captured.err == ""
    output = repr([asdict(result) for result in results]) + caplog.text
    assert secrets
    for secret in secrets:
        assert secret.hex() not in output
        assert base64.b64encode(secret).decode() not in output
        assert repr(secret) not in output


# Temuan lintas anggota dicatat sebagai xfail strict, bukan diam-diam dianggap
# lulus. Implementasi simulation/ tetap diserahkan ke pemiliknya (Anggota 2).
# Jika diperbaiki, XPASS mengingatkan tim untuk melepas tanda xfail setelah review.


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="KDI-CRYPTO-01: kegagalan ECDH belum membersihkan state sesi lama")
@pytest.mark.parametrize("party", ["Alice", "Bob"])
def test_regresi_state_sesi_harus_nonaktif_setelah_ecdh_gagal(connected_pair, party) -> None:
    alice, bob = connected_pair
    client = alice._client_hello
    if party == "Alice":
        # Signature valid dibuat dengan key fixture Bob: ini menguji input
        # peer rusak, BUKAN klaim bahwa Mallory bisa memalsukan signature Bob.
        server = bob.respond_to_client_hello(client)
        invalid = replace(server, ecdh_public_key=bytes(32), signature=b"")
        signature = sign_transcript(bob._identity_private_key, build_transcript(client, invalid))
        message = replace(invalid, signature=signature)
        process = alice.process_server_hello
        peer = alice
    else:
        message = replace(client, ecdh_public_key=bytes(32))
        process = bob.respond_to_client_hello
        peer = bob
    try:
        process(message)
    except ValueError:
        pass
    assert peer.secure_channel_established is False
    assert peer.session_key_fingerprint() is None
    with pytest.raises(RuntimeError):
        peer.send_message(b"sesi lama tidak boleh tetap aktif")


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="KDI-CRYPTO-02: suite algoritma parsial masih diterima")
def test_regresi_negosiasi_harus_memastikan_seluruh_algoritma_wajib() -> None:
    bob = Bob()
    alice = Alice(bob.identity_public_key, supported_algorithms=("X25519",))
    client = alice.create_client_hello()
    try:
        server = bob.respond_to_client_hello(client)
        accepted = alice.process_server_hello(server)
    except ValueError:
        accepted = False
    assert accepted is False


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="KDI-CRYPTO-03: encoding daftar algoritma ambigu untuk nama berkoma")
def test_regresi_transcript_harus_membedakan_batas_item_algoritma() -> None:
    bob = Bob()
    alice = Alice(bob.identity_public_key)
    client = alice.create_client_hello()
    server = bob.respond_to_client_hello(client)
    single_name = replace(client, supported_algorithms=("X25519,Ed25519",))
    two_names = replace(client, supported_algorithms=("X25519", "Ed25519"))
    try:
        first = build_transcript(single_name, server)
        second = build_transcript(two_names, server)
    except ValueError:
        # Menolak nama di luar whitelist juga menyelesaikan ambiguitas ini.
        return
    assert first != second
