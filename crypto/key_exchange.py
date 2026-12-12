"""Pertukaran kunci ephemeral menggunakan X25519 (ECDH).

Modul ini hanya menangani pembentukan *shared secret*. Nilai tersebut tidak
boleh dikirim ke jaringan, dicetak ke log normal, atau disimpan di repository.
"""

from __future__ import annotations

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

PUBLIC_KEY_LENGTH = 32
PRIVATE_KEY_LENGTH = 32
SHARED_SECRET_LENGTH = 32

EcdhPrivateKey = x25519.X25519PrivateKey
EcdhPublicKey = x25519.X25519PublicKey


def generate_ephemeral_keypair() -> tuple[EcdhPrivateKey, EcdhPublicKey]:
    """Membuat pasangan kunci ECDH ephemeral untuk satu sesi handshake."""
    private_key = x25519.X25519PrivateKey.generate()
    return private_key, private_key.public_key()


def serialize_public_key(public_key: EcdhPublicKey) -> bytes:
    """Mengubah public key ECDH menjadi 32 byte mentah untuk dikirim di hello message."""
    if not isinstance(public_key, x25519.X25519PublicKey):
        raise TypeError("public_key harus berupa X25519PublicKey")
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def deserialize_public_key(data: bytes) -> EcdhPublicKey:
    """Membangun kembali public key ECDH dari 32 byte mentah."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data public key harus berupa bytes")
    if len(data) != PUBLIC_KEY_LENGTH:
        raise ValueError(
            f"public key ECDH harus {PUBLIC_KEY_LENGTH} byte, diterima {len(data)} byte"
        )
    return x25519.X25519PublicKey.from_public_bytes(bytes(data))


def derive_shared_secret(
    private_key: EcdhPrivateKey,
    peer_public_key: EcdhPublicKey,
) -> bytes:
    """Menghitung shared secret ECDH dari private key lokal dan public key pihak lawan.

    Shared secret yang dihasilkan hanya boleh dipakai sebagai input HKDF dan
    tidak boleh dikembalikan ke frontend atau ditulis ke event log.
    Public key low-order yang menghasilkan secret nol ditolak dengan
    ``ValueError``; pemanggil harus membatalkan handshake, bukan lanjut HKDF.
    """
    if not isinstance(private_key, x25519.X25519PrivateKey):
        raise TypeError("private_key harus berupa X25519PrivateKey")
    if not isinstance(peer_public_key, x25519.X25519PublicKey):
        raise TypeError("peer_public_key harus berupa X25519PublicKey")

    try:
        secret = private_key.exchange(peer_public_key)
    except ValueError:
        # Public key 32 byte belum tentu aman dipakai: titik low-order ditolak
        # oleh backend X25519. Jangan mengganti kegagalan ini dengan secret nol.
        raise ValueError("Public key ECDH lawan tidak valid; pertukaran kunci ditolak") from None
    if len(secret) != SHARED_SECRET_LENGTH:  # pragma: no cover - pengaman API
        raise ValueError("panjang shared secret ECDH tidak sesuai")
    return secret
