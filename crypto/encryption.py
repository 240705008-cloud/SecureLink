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

    Setiap pemanggilan mengambil nonce dari CSPRNG. Ini cocok untuk volume
    kecil simulasi, bukan jaminan matematis tidak ada tabrakan. Jangan memakai
    ulang paket nonce/ciphertext untuk enkripsi baru dengan key yang sama.
    ``associated_data`` ikut diautentikasi tetapi tidak dienkripsi.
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
    nonce, key, atau associated data tidak cocok. Format paket yang salah
    ditolak dengan ``TypeError``/``ValueError`` sebelum masuk AES-GCM.
    Pemanggil harus menangkap error tersebut dan menampilkan penolakan aman;
    tidak ada plaintext yang dikembalikan ketika autentikasi gagal.
    """
    _validate_key(key)
    _validate_associated_data(associated_data)
    if not isinstance(message, EncryptedMessage):
        raise TypeError("message harus berupa EncryptedMessage")
    for field in ("nonce", "ciphertext", "tag"):
        if not isinstance(getattr(message, field), (bytes, bytearray)):
            raise TypeError(f"{field} harus berupa bytes")

    # Salinan bytes memberi perilaku yang konsisten untuk buffer bytearray,
    # termasuk pada versi cryptography berbeda yang dipakai anggota tim.
    nonce = bytes(message.nonce)
    ciphertext = bytes(message.ciphertext)
    tag = bytes(message.tag)
    if len(nonce) != NONCE_LENGTH:
        raise ValueError(
            f"nonce AES-GCM harus {NONCE_LENGTH} byte, diterima {len(nonce)} byte"
        )
    if len(tag) != TAG_LENGTH:
        raise ValueError(
            f"tag AES-GCM harus {TAG_LENGTH} byte, diterima {len(tag)} byte"
        )

    combined = ciphertext + tag
    return AESGCM(bytes(key)).decrypt(
        nonce,
        combined,
        bytes(associated_data) if associated_data is not None else None,
    )
