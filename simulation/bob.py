"""Logika Server (Bob) pada simulasi SecureLink."""

from __future__ import annotations

import os

from crypto import (
    EncryptedMessage,
    IdentityPrivateKey,
    IdentityPublicKey,
    decrypt,
    derive_session_key,
    derive_shared_secret,
    deserialize_ecdh_public_key,
    encrypt,
    fingerprint,
    generate_ephemeral_keypair,
    generate_identity_keypair,
    serialize_ecdh_public_key,
    serialize_identity_public_key,
    sign_transcript,
)
from .handshake import (
    DEFAULT_ALGORITHMS,
    ClientHello,
    ServerHello,
    build_transcript,
    validate_algorithm_suite,
)


class Bob:
    """Pihak Server dengan identitas Ed25519 yang memproses handshake dan pesan aman."""

    def __init__(
        self,
        server_id: str = "Bob",
        supported_algorithms: tuple[str, ...] = DEFAULT_ALGORITHMS,
    ) -> None:
        self.server_id = server_id
        self.supported_algorithms = tuple(supported_algorithms)

        identity_private, identity_public = generate_identity_keypair()
        self._identity_private_key: IdentityPrivateKey = identity_private
        self._identity_public_key: IdentityPublicKey = identity_public

        self._session_key: bytes | None = None
        self.secure_channel_established: bool = False
        self.last_transcript: bytes | None = None

    @property
    def identity_public_key(self) -> IdentityPublicKey:
        """Public key identitas Ed25519 Bob (diberikan ke Alice secara tepercaya)."""
        return self._identity_public_key

    def identity_fingerprint(self) -> str:
        """Fingerprint SHA-256 public key identitas Bob untuk tampilan log."""
        return fingerprint(serialize_identity_public_key(self._identity_public_key))

    def _reset_session(self) -> None:
        """Menonaktifkan sesi lama agar tidak pernah tertinggal saat handshake gagal."""
        self._session_key = None
        self.secure_channel_established = False
        self.last_transcript = None

    def respond_to_client_hello(self, client_hello: ClientHello) -> ServerHello:
        """Memproses ClientHello, menandatangani transcript, dan membentuk session key."""
        # Selalu nonaktifkan sesi lama sejak awal memproses handshake baru
        self._reset_session()

        # Validasi ketat suite algoritma Bob dan penawaran ClientHello (lengkap, dikenal, tanpa duplikat)
        bob_suite = validate_algorithm_suite(
            self.supported_algorithms,
            label="supported_algorithms Bob",
        )
        client_suite = validate_algorithm_suite(
            client_hello.supported_algorithms,
            label="supported_algorithms ClientHello",
        )
        selected_algorithms = tuple(
            algo for algo in bob_suite if algo in client_suite
        )

        # Validasi public key ECDH client terlebih dahulu sebelum membangun ServerHello
        try:
            alice_ecdh_public = deserialize_ecdh_public_key(client_hello.ecdh_public_key)
            ecdh_private, ecdh_public = generate_ephemeral_keypair()

            unsigned_server_hello = ServerHello(
                server_id=self.server_id,
                server_random=os.urandom(32),
                selected_algorithms=selected_algorithms,
                ecdh_public_key=serialize_ecdh_public_key(ecdh_public),
                signature=b"",
            )

            transcript = build_transcript(client_hello, unsigned_server_hello)
            signature = sign_transcript(self._identity_private_key, transcript)
            signed_server_hello = ServerHello(
                server_id=unsigned_server_hello.server_id,
                server_random=unsigned_server_hello.server_random,
                selected_algorithms=unsigned_server_hello.selected_algorithms,
                ecdh_public_key=unsigned_server_hello.ecdh_public_key,
                signature=signature,
            )

            shared_secret = derive_shared_secret(ecdh_private, alice_ecdh_public)
            session_key = derive_session_key(shared_secret, transcript)
        except Exception:
            self._reset_session()
            raise

        # Aktifkan sesi hanya setelah seluruh proses berhasil
        self._session_key = session_key
        self.last_transcript = transcript
        self.secure_channel_established = True

        return signed_server_hello

    def receive_message(
        self,
        encrypted_message: EncryptedMessage,
        associated_data: bytes | None = None,
    ) -> bytes:
        """Mendekripsi dan memverifikasi pesan AES-256-GCM dari Alice.

        Akan melempar ``cryptography.exceptions.InvalidTag`` jika ciphertext,
        nonce, tag, atau associated data telah dimodifikasi.
        """
        if not self.secure_channel_established or self._session_key is None:
            raise RuntimeError(
                "Secure channel di sisi Bob belum terbentuk. Selesaikan handshake dulu."
            )

        return decrypt(
            self._session_key,
            encrypted_message,
            associated_data=associated_data,
        )

    def send_message(
        self,
        plaintext: str | bytes,
        associated_data: bytes | None = None,
    ) -> EncryptedMessage:
        """Mengenkripsi pesan balasan dari Bob ke Alice menggunakan AES-256-GCM."""
        if not self.secure_channel_established or self._session_key is None:
            raise RuntimeError(
                "Secure channel di sisi Bob belum terbentuk. Selesaikan handshake dulu."
            )

        data = plaintext.encode("utf-8") if isinstance(plaintext, str) else plaintext
        return encrypt(self._session_key, data, associated_data=associated_data)

    def session_key_fingerprint(self) -> str | None:
        """Mengembalikan fingerprint SHA-256 dari session key (aman untuk log)."""
        if self._session_key is None:
            return None
        return fingerprint(self._session_key)