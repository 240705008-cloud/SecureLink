"""Simulasi penyerang Man-in-the-Middle (Mallory) pada jaringan tidak tepercaya."""

from __future__ import annotations

from dataclasses import replace

from crypto import (
    EncryptedMessage,
    generate_ephemeral_keypair,
    generate_identity_keypair,
    serialize_ecdh_public_key,
    sign_transcript,
)
from .handshake import ClientHello, ServerHello, build_transcript


class Mallory:
    """Penyerang aktif yang mencegat dan memanipulasi pesan di tengah jaringan."""

    def __init__(self, attacker_id: str = "Mallory") -> None:
        self.attacker_id = attacker_id
        self._ecdh_private_key, self._ecdh_public_key = generate_ephemeral_keypair()
        self._fake_identity_private, self._fake_identity_public = (
            generate_identity_keypair()
        )

    @property
    def ecdh_public_key_bytes(self) -> bytes:
        """Public key ECDH milik Mallory dalam bentuk 32 byte mentah."""
        return serialize_ecdh_public_key(self._ecdh_public_key)

    def intercept_and_replace_server_ecdh_key(
        self, server_hello: ServerHello
    ) -> ServerHello:
        """Mengganti public key ECDH Bob di ServerHello dengan kunci milik Mallory."""
        return replace(server_hello, ecdh_public_key=self.ecdh_public_key_bytes)

    def intercept_and_replace_server_key_with_fake_signature(
        self,
        client_hello: ClientHello,
        server_hello: ServerHello,
    ) -> ServerHello:
        """Mengganti public key ECDH Bob lalu menandatanganinya dengan kunci palsu Mallory.

        Tetap harus ditolak Alice karena Alice memverifikasi memakai public key
        identitas Bob yang sudah dipercaya sebelumnya.
        """
        forged_unsigned = replace(
            server_hello,
            ecdh_public_key=self.ecdh_public_key_bytes,
            signature=b"",
        )
        forged_transcript = build_transcript(client_hello, forged_unsigned)
        fake_signature = sign_transcript(self._fake_identity_private, forged_transcript)
        return replace(forged_unsigned, signature=fake_signature)

    def intercept_and_tamper_client_hello(
        self, client_hello: ClientHello
    ) -> ClientHello:
        """Mengganti public key ECDH Alice di ClientHello sebelum sampai ke Bob."""
        return replace(client_hello, ecdh_public_key=self.ecdh_public_key_bytes)

    def intercept_and_tamper_transcript(
        self, server_hello: ServerHello
    ) -> ServerHello:
        """Mengubah isi parameter handshake (transcript) pada ServerHello."""
        altered_random = (
            bytes([server_hello.server_random[0] ^ 0xFF])
            + server_hello.server_random[1:]
        )
        return replace(
            server_hello,
            server_random=altered_random,
            selected_algorithms=("X25519", "Ed25519", "HKDF-SHA256", "AES-128-ECB"),
        )

    def tamper_ciphertext(self, message: EncryptedMessage) -> EncryptedMessage:
        """Memodifikasi 1 bit pada ciphertext (atau tag jika ciphertext kosong)."""
        if message.ciphertext:
            tampered_ct = (
                bytes([message.ciphertext[0] ^ 0x01]) + message.ciphertext[1:]
            )
            return replace(message, ciphertext=tampered_ct)

        tampered_tag = bytes([message.tag[0] ^ 0x01]) + message.tag[1:]
        return replace(message, tag=tampered_tag)