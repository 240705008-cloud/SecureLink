"""Autentikasi identitas dan transcript handshake menggunakan Ed25519."""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

PUBLIC_KEY_LENGTH = 32
PRIVATE_KEY_LENGTH = 32
SIGNATURE_LENGTH = 64

IdentityPrivateKey = ed25519.Ed25519PrivateKey
IdentityPublicKey = ed25519.Ed25519PublicKey


def generate_identity_keypair() -> tuple[IdentityPrivateKey, IdentityPublicKey]:
    """Membuat pasangan kunci identitas Ed25519 (misalnya identitas Bob)."""
    private_key = ed25519.Ed25519PrivateKey.generate()
    return private_key, private_key.public_key()


def serialize_public_key(public_key: IdentityPublicKey) -> bytes:
    """Mengubah public key identitas menjadi 32 byte mentah."""
    if not isinstance(public_key, ed25519.Ed25519PublicKey):
        raise TypeError("public_key harus berupa Ed25519PublicKey")
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def deserialize_public_key(data: bytes) -> IdentityPublicKey:
    """Membangun kembali public key identitas dari 32 byte mentah."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data public key harus berupa bytes")
    if len(data) != PUBLIC_KEY_LENGTH:
        raise ValueError(
            f"public key Ed25519 harus {PUBLIC_KEY_LENGTH} byte, diterima {len(data)} byte"
        )
    return ed25519.Ed25519PublicKey.from_public_bytes(bytes(data))


def sign_transcript(private_key: IdentityPrivateKey, transcript: bytes) -> bytes:
    """Menandatangani transcript handshake dengan private key Ed25519."""
    if not isinstance(private_key, ed25519.Ed25519PrivateKey):
        raise TypeError("private_key harus berupa Ed25519PrivateKey")
    if not isinstance(transcript, (bytes, bytearray)):
        raise TypeError("transcript harus berupa bytes")
    if not transcript:
        raise ValueError("transcript tidak boleh kosong")

    return private_key.sign(bytes(transcript))


def verify_transcript(
    public_key: IdentityPublicKey,
    transcript: bytes,
    signature: bytes,
) -> bool:
    """Memverifikasi tanda tangan transcript.

    Mengembalikan ``False`` untuk tanda tangan yang tidak valid, bukan
    melempar exception, agar pemanggil dapat membatalkan handshake dengan alur
    yang terkendali.
    """
    if not isinstance(public_key, ed25519.Ed25519PublicKey):
        raise TypeError("public_key harus berupa Ed25519PublicKey")
    if not isinstance(transcript, (bytes, bytearray)):
        raise TypeError("transcript harus berupa bytes")
    if not isinstance(signature, (bytes, bytearray)):
        raise TypeError("signature harus berupa bytes")
    if len(signature) != SIGNATURE_LENGTH:
        return False

    try:
        public_key.verify(bytes(signature), bytes(transcript))
    except InvalidSignature:
        return False
    return True
