"""Logika Alice sebagai client dalam handshake SecureLink."""

from __future__ import annotations

import os
from dataclasses import dataclass

from crypto import (
    EncryptedMessage,
    IdentityPublicKey,
    decrypt,
    derive_session_key,
    derive_shared_secret,
    deserialize_ecdh_public_key,
    encrypt,
    generate_ephemeral_keypair,
    serialize_ecdh_public_key,
    verify_transcript,
)

from .handshake import (
    ALGORITHM,
    ClientHello,
    HandshakeResult,
    HandshakeStatus,
    ServerHello,
    build_transcript,
)


@dataclass
class _SecureChannel:
    session_key: bytes
    transcript: bytes


class Alice:
    """Client yang hanya menerima ServerHello yang ditandatangani Bob."""

    def __init__(self, trusted_bob_public_key: IdentityPublicKey):
        if not isinstance(trusted_bob_public_key, IdentityPublicKey):
            raise TypeError("trusted_bob_public_key harus berupa Ed25519PublicKey")
        self._trusted_bob_public_key = trusted_bob_public_key
        self._channel: _SecureChannel | None = None

    @property
    def channel_established(self) -> bool:
        return self._channel is not None

    def create_client_hello(self) -> ClientHello:
        """Membuat ClientHello dengan ECDH ephemeral baru."""
        private_key, public_key = generate_ephemeral_keypair()
        self._client_private_key = private_key
        return ClientHello(
            random=os.urandom(32),
            algorithm=ALGORITHM,
            ecdh_public_key=serialize_ecdh_public_key(public_key),
        )

    def process_server_hello(
        self,
        client_hello: ClientHello,
        server_hello: ServerHello,
    ) -> HandshakeResult:
        """Memverifikasi transcript lalu membentuk session key."""
        self._channel = None
        if not isinstance(client_hello, ClientHello) or not isinstance(
            server_hello, ServerHello
        ):
            return HandshakeResult(
                HandshakeStatus.INVALID_MESSAGE,
                "ClientHello atau ServerHello tidak valid",
            )
        if client_hello.algorithm != ALGORITHM or server_hello.algorithm != ALGORITHM:
            return HandshakeResult(
                HandshakeStatus.INVALID_MESSAGE,
                "parameter algoritma tidak didukung",
            )
        if not hasattr(self, "_client_private_key"):
            return HandshakeResult(
                HandshakeStatus.INVALID_MESSAGE,
                "ClientHello tidak dibuat oleh Alice ini",
            )

        transcript = build_transcript(client_hello, server_hello)
        if not verify_transcript(
            self._trusted_bob_public_key,
            transcript,
            server_hello.signature,
        ):
            return HandshakeResult(
                HandshakeStatus.SIGNATURE_INVALID,
                "tanda tangan transcript Bob tidak valid",
            )

        try:
            bob_public_key = deserialize_ecdh_public_key(server_hello.ecdh_public_key)
        except (TypeError, ValueError) as error:
            return HandshakeResult(
                HandshakeStatus.INVALID_MESSAGE,
                f"public key ECDH Bob tidak valid: {error}",
            )

        shared_secret = derive_shared_secret(
            self._client_private_key,
            bob_public_key,
        )
        session_key = derive_session_key(shared_secret, transcript)
        self._channel = _SecureChannel(session_key, transcript)
        return HandshakeResult(
            HandshakeStatus.SUCCESS,
            "handshake berhasil",
            session_key,
        )

    def send_message(self, plaintext: bytes) -> EncryptedMessage:
        """Mengenkripsi pesan menggunakan channel yang sudah terbangun."""
        if self._channel is None:
            raise RuntimeError("secure channel belum terbentuk")
        return encrypt(
            self._channel.session_key,
            plaintext,
            self._channel.transcript,
        )