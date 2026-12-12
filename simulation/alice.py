"""Logika Client (Alice) pada simulasi SecureLink."""

from __future__ import annotations

import os

from crypto import (
    EcdhPrivateKey,
    EncryptedMessage,
    IdentityPublicKey,
    decrypt,
    derive_session_key,
    derive_shared_secret,
    deserialize_ecdh_public_key,
    encrypt,
    fingerprint,
    generate_ephemeral_keypair,
    serialize_ecdh_public_key,
    verify_transcript,
)
from .handshake import (
    DEFAULT_ALGORITHMS,
    ClientHello,
    ServerHello,
    build_transcript,
)


class Alice:
    """Pihak Client yang memulai handshake dan memverifikasi identitas Bob."""

    def __init__(
        self,
        trusted_bob_public_key: IdentityPublicKey,
        client_id: str = "Alice",
        supported_algorithms: tuple[str, ...] = DEFAULT_ALGORITHMS,
    ) -> None:
        # Public key identitas Bob sudah dipercaya sebelumnya (bukan dari jaringan mentah)
        self._trusted_bob_public_key = trusted_bob_public_key
        self.client_id = client_id
        self.supported_algorithms = supported_algorithms

        self._ecdh_private_key: EcdhPrivateKey | None = None
        self._client_hello: ClientHello | None = None
        self._session_key: bytes | None = None

        self.secure_channel_established: bool = False
        self.last_transcript: bytes | None = None
        self.last_error: str | None = None

    def create_client_hello(self) -> ClientHello:
        """Membuat pasangan kunci ECDH ephemeral baru dan menyusun ClientHello."""
        ecdh_private, ecdh_public = generate_ephemeral_keypair()
        self._ecdh_private_key = ecdh_private
        self._session_key = None
        self.secure_channel_established = False
        self.last_transcript = None
        self.last_error = None

        self._client_hello = ClientHello(
            client_id=self.client_id,
            client_random=os.urandom(32),
            supported_algorithms=self.supported_algorithms,
            ecdh_public_key=serialize_ecdh_public_key(ecdh_public),
        )
        return self._client_hello

    def process_server_hello(self, server_hello: ServerHello) -> bool:
        """Memverifikasi tanda tangan Bob atas transcript lalu menurunkan session key.

        Mengembalikan ``True`` jika autentikasi valid dan secure channel terbentuk.
        Mengembalikan ``False`` jika verifikasi gagal (handshake dibatalkan).
        """
        if self._client_hello is None or self._ecdh_private_key is None:
            raise RuntimeError(
                "Alice harus memanggil create_client_hello() sebelum memproses ServerHello."
            )

        transcript = build_transcript(self._client_hello, server_hello)
        self.last_transcript = transcript

        # Langkah kritis: verifikasi tanda tangan Ed25519 SEBELUM menghitung session key
        is_valid = verify_transcript(
            self._trusted_bob_public_key,
            transcript,
            server_hello.signature,
        )
        if not is_valid:
            self._session_key = None
            self.secure_channel_established = False
            self.last_error = (
                "Verifikasi tanda tangan Ed25519 Bob GAGAL! "
                "Kemungkinan serangan Man-in-the-Middle (MITM) terdeteksi. "
                "Handshake dibatalkan dan secure channel tidak dibentuk."
            )
            return False

        # Tanda tangan valid -> lanjut hitung shared secret ECDH dan turunkan session key
        bob_ecdh_public = deserialize_ecdh_public_key(server_hello.ecdh_public_key)
        shared_secret = derive_shared_secret(self._ecdh_private_key, bob_ecdh_public)
        self._session_key = derive_session_key(shared_secret, transcript)
        self.secure_channel_established = True
        self.last_error = None
        return True

    def send_message(
        self,
        plaintext: str | bytes,
        associated_data: bytes | None = None,
    ) -> EncryptedMessage:
        """Mengenkripsi pesan dengan AES-256-GCM melalui secure channel aktif."""
        if not self.secure_channel_established or self._session_key is None:
            raise RuntimeError(
                "Secure channel belum terbentuk. Handshake harus berhasil terlebih dahulu."
            )

        data = plaintext.encode("utf-8") if isinstance(plaintext, str) else plaintext
        return encrypt(self._session_key, data, associated_data=associated_data)

    def receive_message(
        self,
        encrypted_message: EncryptedMessage,
        associated_data: bytes | None = None,
    ) -> bytes:
        """Mendekripsi dan memverifikasi pesan AES-256-GCM dari Bob."""
        if not self.secure_channel_established or self._session_key is None:
            raise RuntimeError(
                "Secure channel belum terbentuk. Tidak dapat mendekripsi pesan."
            )

        return decrypt(
            self._session_key,
            encrypted_message,
            associated_data=associated_data,
        )

    def session_key_fingerprint(self) -> str | None:
        """Mengembalikan fingerprint SHA-256 dari session key (aman untuk log)."""
        if self._session_key is None:
            return None
        return fingerprint(self._session_key)