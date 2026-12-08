"""Enkripsi dan dekripsi terautentikasi menggunakan AES-256-GCM."""

from __future__ import annotations

import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_LENGTH = 32
NONCE_LENGTH = 12
TAG_LENGTH = 16


@dataclass(frozen=True)
class EncryptedMessage:
    """Hasil enkripsi AES-GCM: nonce, ciphertext, dan authentication tag."""

    nonce: bytes
    ciphertext: bytes
    tag: bytes


def _validate_key(key: bytes) -> None:
    if not isinstance(key, (bytes, bytearray)):
        raise TypeError("key harus berupa bytes")
    if len(key) != KEY_LENGTH:
        raise ValueError(f"key AES-256 harus {KEY_LENGTH} byte, diterima {len(key)} byte")


def _validate_associated_data(associated_data: bytes | None) -> None:
    if associated_data is not None and not isinstance(associated_data, (bytes, bytearray)):
        raise TypeError("associated_data harus berupa bytes atau None")


def encrypt(
    key: bytes,
    plaintext: bytes,
    associated_data: bytes | None = None,
) -> EncryptedMessage:
    """Mengenkripsi plaintext dengan AES-256-GCM dan nonce acak 12 byte.

    Setiap pemanggilan menghasilkan nonce baru. Nonce tidak boleh digunakan
    ulang dengan key yang sama. ``associated_data`` ikut diautentikasi tetapi
    tidak dienkripsi.
    """
    _validate_key(key)
    _validate_associated_data(associated_data)
    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("plaintext harus berupa bytes")

    nonce = os.urandom(NONCE_LENGTH)
    combined = AESGCM(bytes(key)).encrypt(
        nonce,
        bytes(plaintext),
        bytes(associated_data) if associated_data is not None else None,
    )
    return EncryptedMessage(
        nonce=nonce,
        ciphertext=combined[:-TAG_LENGTH],
        tag=combined[-TAG_LENGTH:],
    )


def decrypt(
    key: bytes,
    message: EncryptedMessage,
    associated_data: bytes | None = None,
) -> bytes:
    """Mendekripsi dan memverifikasi pesan AES-256-GCM.

    ``cryptography.exceptions.InvalidTag`` dilempar jika ciphertext, tag,
    nonce, key, atau associated data tidak cocok. Pemanggil harus menangkap
    exception tersebut dan menampilkan penolakan yang aman.
    """
    _validate_key(key)
    _validate_associated_data(associated_data)
    if not isinstance(message, EncryptedMessage):
        raise TypeError("message harus berupa EncryptedMessage")
    if len(message.nonce) != NONCE_LENGTH:
        raise ValueError(
            f"nonce AES-GCM harus {NONCE_LENGTH} byte, diterima {len(message.nonce)} byte"
        )
    if len(message.tag) != TAG_LENGTH:
        raise ValueError(
            f"tag AES-GCM harus {TAG_LENGTH} byte, diterima {len(message.tag)} byte"
        )

    combined = message.ciphertext + message.tag
    return AESGCM(bytes(key)).decrypt(
        message.nonce,
        combined,
        bytes(associated_data) if associated_data is not None else None,
    )
