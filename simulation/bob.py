"""Logika Bob sebagai server dalam handshake SecureLink."""

from __future__ import annotations

import os
from dataclasses import dataclass

from crypto import (
    EncryptedMessage,
    IdentityPrivateKey,
    IdentityPublicKey,
    decrypt,
    derive_session_key,
    derive_shared_secret,
    deserialize_ecdh_public_key,
    generate_ephemeral_keypair,
    generate_identity_keypair,
    serialize_ecdh_public_key,
    sign_transcript,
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


class Bob:
    """Server yang menandatangani transcript dan mendekripsi pesan Alice."""

    def __init__(
        self,
        identity_private_key: IdentityPrivateKey | None = None,
        identity_public_key: IdentityPublicKey | None = None,
    ):
        if identity_private_key is None or identity_public_key is None:
            if identity_private_key is not None or identity_public_key is not None:
                raise ValueError(
                    "identity_private_key dan identity_public_key harus diberikan bersama"
                )
            identity_private_key, identity_public_key = generate_identity_keypair()
        elif not isinstance(identity_private_key, IdentityPrivateKey):
            raise TypeError("identity_private_key harus berupa Ed25519PrivateKey")
        elif not isinstance(identity_public_key, IdentityPublicKey):
            raise TypeError("identity_public_key harus berupa Ed25519PublicKey")

        self._identity_private_key = identity_private_key
        self.identity_public_key = identity_public_key
        self._channel: _SecureChannel | None = None

    @property
    def channel_established(self) -> bool:
        return self._channel is not None

    def create_server_hello(self, client_hello: ClientHello) -> ServerHello:
        """Membuat ServerHello dan menandatangani transcript."""
        if not isinstance(client_hello, ClientHello):
            raise TypeError("client_hello harus berupa ClientHello")
        if client_hello.algorithm != ALGORITHM:
            raise ValueError("parameter algoritma client tidak didukung")

        self._server_private_key, server_public_key = generate_ephemeral_keypair()
        server_hello_without_signature = ServerHello(
            random=os.urandom(32),
            algorithm=ALGORITHM,
            ecdh_public_key=serialize_ecdh_public_key(server_public_key),
            signature=b"",
        )
        transcript = build_transcript(
            client_hello,
            server_hello_without_signature,
        )
        signature = sign_transcript(self._identity_private_key, transcript)
        return ServerHello(
            random=server_hello_without_signature.random,
            algorithm=server_hello_without_signature.algorithm,
            ecdh_public_key=server_hello_without_signature.ecdh_public_key,
            signature=signature,
        )

    def complete_handshake(
        self,
        client_hello: ClientHello,
        server_hello: ServerHello,
    ) -> HandshakeResult:
        """Menurunkan session key Bob untuk transcript yang ditandatangani."""
        self._channel = None
        if not isinstance(client_hello, ClientHello) or not isinstance(
            server_hello, ServerHello
        ):
            return HandshakeResult(
                HandshakeStatus.INVALID_MESSAGE,
                "ClientHello atau ServerHello tidak valid",
            )
        if not hasattr(self, "_server_private_key"):
            return HandshakeResult(
                HandshakeStatus.INVALID_MESSAGE,
                "ServerHello tidak dibuat oleh Bob ini",
            )

        transcript = build_transcript(client_hello, server_hello)
        if not verify_transcript(
            self.identity_public_key,
            transcript,
            server_hello.signature,
        ):
            return HandshakeResult(
                HandshakeStatus.SIGNATURE_INVALID,
                "tanda tangan transcript Bob tidak valid",
            )
        try:
            alice_public_key = deserialize_ecdh_public_key(
                client_hello.ecdh_public_key
            )
        except (TypeError, ValueError) as error:
            return HandshakeResult(
                HandshakeStatus.INVALID_MESSAGE,
                f"public key ECDH Alice tidak valid: {error}",
            )

        shared_secret = derive_shared_secret(
            self._server_private_key,
            alice_public_key,
        )
        session_key = derive_session_key(shared_secret, transcript)
        self._channel = _SecureChannel(session_key, transcript)
        return HandshakeResult(
            HandshakeStatus.SUCCESS,
            "handshake Bob selesai",
            session_key,
        )

    def receive_message(self, message: EncryptedMessage) -> bytes:
        """Memverifikasi dan mendekripsi pesan dari Alice."""
        if self._channel is None:
            raise RuntimeError("secure channel belum terbentuk")
        return decrypt(
            self._channel.session_key,
            message,
            self._channel.transcript,
        )