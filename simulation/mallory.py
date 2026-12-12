"""Simulasi penyerang MITM untuk mengubah ServerHello."""

from __future__ import annotations

from dataclasses import replace

from crypto import generate_ephemeral_keypair, serialize_ecdh_public_key

from .handshake import ServerHello


class Mallory:
    """Mengubah field ServerHello sambil mempertahankan signature lama."""

    def replace_ecdh_public_key(self, server_hello: ServerHello) -> ServerHello:
        """Mengganti public key ECDH Bob dengan key Mallory."""
        if not isinstance(server_hello, ServerHello):
            raise TypeError("server_hello harus berupa ServerHello")
        _, mallory_public_key = generate_ephemeral_keypair()
        return replace(
            server_hello,
            ecdh_public_key=serialize_ecdh_public_key(mallory_public_key),
        )

    def replace_server_random(self, server_hello: ServerHello) -> ServerHello:
        """Mengubah random server agar transcript yang diterima berbeda."""
        if not isinstance(server_hello, ServerHello):
            raise TypeError("server_hello harus berupa ServerHello")
        return replace(server_hello, random=server_hello.random + b"\x00")