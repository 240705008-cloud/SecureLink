"""Utilitas hash dan fingerprint SHA-256 untuk kebutuhan tampilan edukatif."""

from __future__ import annotations

import hashlib

SHA256_DIGEST_LENGTH = 32


def sha256_digest(data: bytes) -> bytes:
    """Menghasilkan digest SHA-256 mentah (32 byte)."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data harus berupa bytes")
    return hashlib.sha256(bytes(data)).digest()


def sha256_hex(data: bytes) -> str:
    """Menghasilkan digest SHA-256 dalam bentuk hex lowercase."""
    return sha256_digest(data).hex()


def format_fingerprint(digest: bytes) -> str:
    """Memformat digest menjadi fingerprint yang mudah dibaca, misalnya ``AB:CD:...``."""
    if not isinstance(digest, (bytes, bytearray)):
        raise TypeError("digest harus berupa bytes")
    if not digest:
        raise ValueError("digest tidak boleh kosong")
    return ":".join(f"{byte:02X}" for byte in digest)


def fingerprint(data: bytes) -> str:
    """Membuat fingerprint SHA-256 dari data apa pun (public key atau transcript).

    Fingerprint hanya untuk tampilan/verifikasi edukatif. Jangan memakai nilai
    yang dipotong sebagai satu-satunya mekanisme kepercayaan.
    """
    return format_fingerprint(sha256_digest(data))
