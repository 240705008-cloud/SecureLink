"""Public API mesin kriptografi SecureLink KDI.

Nama fungsi di-export dengan alias agar fungsi public key ECDH dan public key
identitas tidak saling menimpa.
"""

from __future__ import annotations

from .authentication import (
    IdentityPrivateKey,
    IdentityPublicKey,
    deserialize_public_key as deserialize_identity_public_key,
    generate_identity_keypair,
    serialize_public_key as serialize_identity_public_key,
    sign_transcript,
    verify_transcript,
)
from .encryption import (
    KEY_LENGTH,
    NONCE_LENGTH,
    TAG_LENGTH,
    EncryptedMessage,
    decrypt,
    encrypt,
)
from .hashing import fingerprint, format_fingerprint, sha256_digest, sha256_hex
from .key_derivation import (
    DEFAULT_SALT,
    SESSION_KEY_LENGTH,
    derive_session_key,
)
from .key_exchange import (
    EcdhPrivateKey,
    EcdhPublicKey,
    derive_shared_secret,
    deserialize_public_key as deserialize_ecdh_public_key,
    generate_ephemeral_keypair,
    serialize_public_key as serialize_ecdh_public_key,
)

__all__ = [
    "DEFAULT_SALT",
    "EcdhPrivateKey",
    "EcdhPublicKey",
    "EncryptedMessage",
    "IdentityPrivateKey",
    "IdentityPublicKey",
    "KEY_LENGTH",
    "NONCE_LENGTH",
    "SESSION_KEY_LENGTH",
    "TAG_LENGTH",
    "decrypt",
    "derive_session_key",
    "derive_shared_secret",
    "deserialize_ecdh_public_key",
    "deserialize_identity_public_key",
    "encrypt",
    "fingerprint",
    "format_fingerprint",
    "generate_ephemeral_keypair",
    "generate_identity_keypair",
    "serialize_ecdh_public_key",
    "serialize_identity_public_key",
    "sha256_digest",
    "sha256_hex",
    "sign_transcript",
    "verify_transcript",
]
