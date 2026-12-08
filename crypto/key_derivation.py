"""Penurunan session key menggunakan HKDF-SHA256."""

from __future__ import annotations

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SESSION_KEY_LENGTH = 32
DEFAULT_SALT = b"SecureLink-KDI-v1"


def derive_session_key(
    shared_secret: bytes,
    transcript: bytes,
    salt: bytes = DEFAULT_SALT,
) -> bytes:
    """Menurunkan session key AES-256 (32 byte) dari shared secret ECDH.

    ``transcript`` menjadi parameter ``info`` HKDF sehingga session key terikat
    pada konteks handshake. Alice dan Bob harus memakai transcript, salt, dan
    urutan byte yang sama agar memperoleh key yang identik.
    """
    if not isinstance(shared_secret, (bytes, bytearray)):
        raise TypeError("shared_secret harus berupa bytes")
    if len(shared_secret) < 16:
        raise ValueError("shared_secret terlalu pendek")
    if not isinstance(transcript, (bytes, bytearray)):
        raise TypeError("transcript harus berupa bytes")
    if not transcript:
        raise ValueError("transcript tidak boleh kosong")
    if not isinstance(salt, (bytes, bytearray)):
        raise TypeError("salt harus berupa bytes")

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=SESSION_KEY_LENGTH,
        salt=bytes(salt) if salt else None,
        info=bytes(transcript),
    )
    return hkdf.derive(bytes(shared_secret))
