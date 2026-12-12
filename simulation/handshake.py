"""Struktur pesan handshake, pembentuk transcript kanonik, dan orkestrasi skenario."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from cryptography.exceptions import InvalidTag

from crypto import fingerprint

if TYPE_CHECKING:
    from .alice import Alice
    from .bob import Bob
    from .mallory import Mallory

PROTOCOL_VERSION = b"SecureLink-Handshake-v1"
DEFAULT_ALGORITHMS: tuple[str, ...] = (
    "X25519",
    "Ed25519",
    "HKDF-SHA256",
    "AES-256-GCM",
)
ALLOWED_ALGORITHMS: frozenset[str] = frozenset(DEFAULT_ALGORITHMS)


@dataclass(frozen=True)
class ClientHello:
    """Pesan pembuka dari Alice (Client) ke Bob (Server)."""

    client_id: str
    client_random: bytes
    supported_algorithms: tuple[str, ...]
    ecdh_public_key: bytes


@dataclass(frozen=True)
class ServerHello:
    """Pesan balasan dari Bob (Server) ke Alice (Client) beserta tanda tangan Ed25519."""

    server_id: str
    server_random: bytes
    selected_algorithms: tuple[str, ...]
    ecdh_public_key: bytes
    signature: bytes = b""


@dataclass(frozen=True)
class SimulationStep:
    """Catatan satu tahap simulasi untuk ditampilkan rapi oleh main.py."""

    stage: str
    actor: str
    status: str  # "OK", "WARNING", "ATTACK", "ABORTED"
    detail: str


@dataclass
class SimulationResult:
    """Hasil ringkas dari satu skenario simulasi (Normal, MITM, atau Tampering)."""

    scenario: str
    handshake_succeeded: bool
    secure_channel_established: bool
    message_delivered: bool
    reason: str
    alice_key_fingerprint: str | None = None
    bob_key_fingerprint: str | None = None
    transcript_fingerprint: str | None = None
    decrypted_plaintext: str | None = None
    steps: list[SimulationStep] = field(default_factory=list)


def validate_algorithm_suite(
    algorithms: tuple[str, ...] | list[str],
    *,
    label: str = "daftar algoritma",
) -> tuple[str, ...]:
    """Memvalidasi suite algoritma: wajib lengkap, sesuai whitelist, dan tanpa duplikat."""
    if not isinstance(algorithms, (tuple, list)):
        raise ValueError(f"{label} harus berupa tuple atau list string.")

    seen: set[str] = set()
    normalized: list[str] = []
    for algo in algorithms:
        if not isinstance(algo, str) or not algo:
            raise ValueError(f"{label} mengandung identifier tidak valid: {algo!r}")
        if algo in seen:
            raise ValueError(f"{label} mengandung algoritma duplikat: {algo!r}")
        if algo not in ALLOWED_ALGORITHMS:
            raise ValueError(f"{label} mengandung algoritma tidak dikenal: {algo!r}")
        seen.add(algo)
        normalized.append(algo)

    missing = [algo for algo in DEFAULT_ALGORITHMS if algo not in seen]
    if missing:
        raise ValueError(
            f"{label} tidak lengkap; wajib mendukung seluruh suite "
            f"{', '.join(DEFAULT_ALGORITHMS)} (kurang: {', '.join(missing)})."
        )

    return tuple(normalized)


def _encode_field(data: bytes) -> bytes:
    """Memberi prefix panjang 4 byte (big-endian) agar serialisasi bebas ambiguitas."""
    return struct.pack("!I", len(data)) + data


def _encode_string_list(items: tuple[str, ...]) -> bytes:
    """Meng-encode daftar string dengan jumlah item dan length-prefix tiap item.

    Menghilangkan ambiguitas delimiter koma sehingga ("X25519,Ed25519",) dan
    ("X25519", "Ed25519") selalu menghasilkan rangkaian byte yang berbeda.
    """
    encoded_items = b"".join(_encode_field(item.encode("utf-8")) for item in items)
    return struct.pack("!I", len(items)) + encoded_items


def build_transcript(client_hello: ClientHello, server_hello: ServerHello) -> bytes:
    """Menyusun transcript handshake deterministik (bytes) dari ClientHello & ServerHello.

    Field ``server_hello.signature`` tidak dimasukkan karena tanda tangan justru
    dihitung atas transcript ini. Perubahan 1 byte saja pada identitas, random,
    algoritma, atau public key ECDH akan menghasilkan transcript berbeda.
    """
    parts = [
        PROTOCOL_VERSION,
        client_hello.client_id.encode("utf-8"),
        client_hello.client_random,
        _encode_string_list(client_hello.supported_algorithms),
        client_hello.ecdh_public_key,
        server_hello.server_id.encode("utf-8"),
        server_hello.server_random,
        _encode_string_list(server_hello.selected_algorithms),
        server_hello.ecdh_public_key,
    ]
    return b"".join(_encode_field(part) for part in parts)


def run_normal_handshake(
    message: str = "Halo Bob, ini pesan rahasia melalui SecureLink!",
) -> SimulationResult:
    """Menjalankan skenario normal: handshake valid, session key sama, AES-GCM berhasil."""
    from .alice import Alice
    from .bob import Bob

    steps: list[SimulationStep] = []

    bob = Bob()
    alice = Alice(trusted_bob_public_key=bob.identity_public_key)
    steps.append(
        SimulationStep(
            stage="Inisialisasi Trust",
            actor="Alice & Bob",
            status="OK",
            detail=(
                "Alice sudah mempercayai public key identitas Ed25519 Bob "
                f"(fingerprint: {bob.identity_fingerprint()[:23]}...)."
            ),
        )
    )

    client_hello = alice.create_client_hello()
    steps.append(
        SimulationStep(
            stage="Client Hello",
            actor="Alice -> Bob",
            status="OK",
            detail=(
                "Alice mengirim client_random, parameter algoritma, dan public key ECDH sementara "
                f"(fingerprint: {fingerprint(client_hello.ecdh_public_key)[:23]}...)."
            ),
        )
    )

    server_hello = bob.respond_to_client_hello(client_hello)
    steps.append(
        SimulationStep(
            stage="Server Hello & Sign",
            actor="Bob -> Alice",
            status="OK",
            detail=(
                "Bob membangkitkan ECDH sementara, menyusun transcript handshake, "
                "dan menandatanganinya dengan private key Ed25519 Bob."
            ),
        )
    )

    verified = alice.process_server_hello(server_hello)
    if not verified:
        steps.append(
            SimulationStep(
                stage="Verifikasi Tanda Tangan",
                actor="Alice",
                status="ABORTED",
                detail=alice.last_error or "Verifikasi gagal.",
            )
        )
        return SimulationResult(
            scenario="normal",
            handshake_succeeded=False,
            secure_channel_established=False,
            message_delivered=False,
            reason=alice.last_error or "Verifikasi gagal.",
            steps=steps,
        )

    alice_fp = alice.session_key_fingerprint()
    bob_fp = bob.session_key_fingerprint()
    transcript_fp = (
        fingerprint(alice.last_transcript) if alice.last_transcript else None
    )

    steps.append(
        SimulationStep(
            stage="Verifikasi & Key Derivation",
            actor="Alice",
            status="OK",
            detail=(
                "Tanda tangan Ed25519 Bob VALID. Session key HKDF-SHA256 identik "
                f"(fingerprint: {alice_fp[:23] if alice_fp else '-'}...)."
            ),
        )
    )

    encrypted = alice.send_message(message)
    steps.append(
        SimulationStep(
            stage="Enkripsi AES-256-GCM",
            actor="Alice -> Bob",
            status="OK",
            detail=(
                f"Pesan dienkripsi dengan nonce unik 12 byte "
                f"(ciphertext={len(encrypted.ciphertext)} byte, tag={len(encrypted.tag)} byte)."
            ),
        )
    )

    decrypted_bytes = bob.receive_message(encrypted)
    decrypted_text = decrypted_bytes.decode("utf-8")
    steps.append(
        SimulationStep(
            stage="Dekripsi & Verifikasi Tag",
            actor="Bob",
            status="OK",
            detail=f"Pesan berhasil didekripsi dan terverifikasi utuh: '{decrypted_text}'.",
        )
    )

    return SimulationResult(
        scenario="normal",
        handshake_succeeded=True,
        secure_channel_established=alice.secure_channel_established
        and bob.secure_channel_established,
        message_delivered=decrypted_text == message,
        reason="Handshake berhasil dan pesan terenkripsi diterima utuh oleh Bob.",
        alice_key_fingerprint=alice_fp,
        bob_key_fingerprint=bob_fp,
        transcript_fingerprint=transcript_fp,
        decrypted_plaintext=decrypted_text,
        steps=steps,
    )


def run_mitm_simulation(attack_mode: str = "replace_server_key") -> SimulationResult:
    """Menjalankan skenario serangan MITM oleh Mallory.

    Pilihan ``attack_mode``:
    - ``"replace_server_key"``: Mallory mengganti public key ECDH Bob di ServerHello.
    - ``"fake_signature"``: Mallory mengganti public key ECDH Bob dan memalsukan tanda tangan.
    - ``"tamper_transcript"``: Mallory mengubah isi parameter/transcript di ServerHello.
    - ``"replace_client_key"``: Mallory mengganti public key ECDH Alice di ClientHello.
    """
    from .alice import Alice
    from .bob import Bob
    from .mallory import Mallory

    steps: list[SimulationStep] = []

    bob = Bob()
    alice = Alice(trusted_bob_public_key=bob.identity_public_key)
    mallory = Mallory()

    steps.append(
        SimulationStep(
            stage="Inisialisasi Trust",
            actor="Alice & Bob",
            status="OK",
            detail="Alice menyimpan public key identitas Ed25519 Bob yang sudah dipercaya.",
        )
    )

    client_hello = alice.create_client_hello()
    steps.append(
        SimulationStep(
            stage="Client Hello",
            actor="Alice -> Jaringan",
            status="OK",
            detail="Alice mengirim ClientHello menuju Bob.",
        )
    )

    if attack_mode == "replace_client_key":
        client_hello_for_bob = mallory.intercept_and_tamper_client_hello(client_hello)
        steps.append(
            SimulationStep(
                stage="Intersepsi MITM",
                actor="Mallory",
                status="ATTACK",
                detail="Mallory mencegat ClientHello dan mengganti public key ECDH Alice dengan miliknya.",
            )
        )
    else:
        client_hello_for_bob = client_hello

    server_hello = bob.respond_to_client_hello(client_hello_for_bob)
    steps.append(
        SimulationStep(
            stage="Server Hello & Sign",
            actor="Bob -> Jaringan",
            status="OK",
            detail="Bob menandatangani transcript versi yang diterimanya dan mengirim ServerHello.",
        )
    )

    if attack_mode == "replace_server_key":
        server_hello_for_alice = mallory.intercept_and_replace_server_ecdh_key(
            server_hello
        )
        steps.append(
            SimulationStep(
                stage="Intersepsi MITM",
                actor="Mallory",
                status="ATTACK",
                detail="Mallory mencegat ServerHello dan mengganti public key ECDH Bob dengan miliknya.",
            )
        )
    elif attack_mode == "fake_signature":
        server_hello_for_alice = (
            mallory.intercept_and_replace_server_key_with_fake_signature(
                client_hello_for_bob, server_hello
            )
        )
        steps.append(
            SimulationStep(
                stage="Intersepsi MITM",
                actor="Mallory",
                status="ATTACK",
                detail=(
                    "Mallory mengganti public key ECDH Bob dan menandatangani ulang transcript "
                    "memakai private key Ed25519 palsu milik Mallory."
                ),
            )
        )
    elif attack_mode == "tamper_transcript":
        server_hello_for_alice = mallory.intercept_and_tamper_transcript(server_hello)
        steps.append(
            SimulationStep(
                stage="Intersepsi MITM",
                actor="Mallory",
                status="ATTACK",
                detail="Mallory memodifikasi parameter algoritma/isi transcript di dalam ServerHello.",
            )
        )
    elif attack_mode == "replace_client_key":
        server_hello_for_alice = server_hello
    else:
        raise ValueError(f"attack_mode tidak dikenal: {attack_mode}")

    verified = alice.process_server_hello(server_hello_for_alice)
    if not verified:
        reason = (
            alice.last_error
            or "Verifikasi tanda tangan Bob gagal; handshake dibatalkan."
        )
        steps.append(
            SimulationStep(
                stage="Deteksi MITM & Pembatalan",
                actor="Alice",
                status="ABORTED",
                detail=reason,
            )
        )
        return SimulationResult(
            scenario=f"mitm:{attack_mode}",
            handshake_succeeded=False,
            secure_channel_established=alice.secure_channel_established,
            message_delivered=False,
            reason=reason,
            alice_key_fingerprint=alice.session_key_fingerprint(),
            bob_key_fingerprint=bob.session_key_fingerprint(),
            steps=steps,
        )

    # Seharusnya tidak pernah tercapai pada serangan MITM yang valid
    return SimulationResult(
        scenario=f"mitm:{attack_mode}",
        handshake_succeeded=True,
        secure_channel_established=True,
        message_delivered=False,
        reason="Peringatan: serangan MITM tidak terdeteksi.",
        steps=steps,
    )


def run_ciphertext_tampering_simulation(
    message: str = "Transfer Rp100.000 ke rekening A",
) -> SimulationResult:
    """Menjalankan skenario manipulasi ciphertext setelah handshake normal berhasil."""
    from .alice import Alice
    from .bob import Bob
    from .mallory import Mallory

    steps: list[SimulationStep] = []

    bob = Bob()
    alice = Alice(trusted_bob_public_key=bob.identity_public_key)
    mallory = Mallory()

    client_hello = alice.create_client_hello()
    server_hello = bob.respond_to_client_hello(client_hello)
    assert alice.process_server_hello(server_hello) is True

    steps.append(
        SimulationStep(
            stage="Handshake Normal",
            actor="Alice & Bob",
            status="OK",
            detail="Handshake berhasil dan saluran aman AES-256-GCM terbentuk.",
        )
    )

    encrypted = alice.send_message(message)
    tampered = mallory.tamper_ciphertext(encrypted)
    steps.append(
        SimulationStep(
            stage="Manipulasi Ciphertext",
            actor="Mallory",
            status="ATTACK",
            detail="Mallory mengubah 1 bit pada ciphertext sebelum pesan sampai ke Bob.",
        )
    )

    try:
        bob.receive_message(tampered)
    except InvalidTag:
        reason = (
            "Dekripsi AES-256-GCM ditolak (InvalidTag): integritas ciphertext atau tag "
            "telah dimodifikasi di perjalanan."
        )
        steps.append(
            SimulationStep(
                stage="Deteksi Integritas AES-GCM",
                actor="Bob",
                status="ABORTED",
                detail=reason,
            )
        )
        return SimulationResult(
            scenario="ciphertext_tampering",
            handshake_succeeded=True,
            secure_channel_established=True,
            message_delivered=False,
            reason=reason,
            alice_key_fingerprint=alice.session_key_fingerprint(),
            bob_key_fingerprint=bob.session_key_fingerprint(),
            steps=steps,
        )

    return SimulationResult(
        scenario="ciphertext_tampering",
        handshake_succeeded=True,
        secure_channel_established=True,
        message_delivered=True,
        reason="Peringatan: modifikasi ciphertext tidak terdeteksi.",
        steps=steps,
    )