"""Struktur pesan dan transcript kanonik untuk handshake SecureLink."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

ALGORITHM = b"X25519/Ed25519/HKDF-SHA256/AES-256-GCM"
PROTOCOL_VERSION = b"SecureLink-v1"


@dataclass(frozen=True)
class ClientHello:
    random: bytes
    algorithm: bytes
    ecdh_public_key: bytes


@dataclass(frozen=True)
class ServerHello:
    random: bytes
    algorithm: bytes
    ecdh_public_key: bytes
    signature: bytes


class HandshakeStatus(Enum):
    SUCCESS = "success"
    SIGNATURE_INVALID = "signature_invalid"
    INVALID_MESSAGE = "invalid_message"


@dataclass(frozen=True)
class HandshakeResult:
    status: HandshakeStatus
    reason: str
    session_key: bytes | None = None

    @property
    def success(self) -> bool:
        return self.status is HandshakeStatus.SUCCESS


def _field(data: bytes) -> bytes:
    """Mengenkode field dengan panjang agar transcript tidak ambigu."""
    if not isinstance(data, bytes):
        raise TypeError("field transcript harus berupa bytes")
    return len(data).to_bytes(4, "big") + data


def build_transcript(client_hello: ClientHello, server_hello: ServerHello) -> bytes:
    """Membentuk transcript byte kanonik yang ditandatangani Bob."""
    if not isinstance(client_hello, ClientHello):
        raise TypeError("client_hello harus berupa ClientHello")
    if not isinstance(server_hello, ServerHello):
        raise TypeError("server_hello harus berupa ServerHello")

    fields = (
        PROTOCOL_VERSION,
        b"Alice",
        b"Bob",
        client_hello.random,
        client_hello.algorithm,
        client_hello.ecdh_public_key,
        server_hello.random,
        server_hello.algorithm,
        server_hello.ecdh_public_key,
    )
    return b"".join(_field(field) for field in fields)