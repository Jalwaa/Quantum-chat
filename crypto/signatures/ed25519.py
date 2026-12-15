"""Classical Ed25519 signature provider (baseline comparison only; not quantum-safe)."""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from crypto.base import InvalidInputError
from crypto.signatures.base import Signature


class Ed25519(Signature):
    """Digital signature provider using Ed25519 via ``cryptography``."""

    name = "Ed25519"
    public_key_length = 32
    signature_length = 64

    def keygen(self) -> tuple[bytes, bytes]:
        """Generate an Ed25519 key pair and return ``(raw_public_key_32B, pkcs8_private_key_der)``."""
        private_key = ed25519.Ed25519PrivateKey.generate()
        vk_bytes = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        sk_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        return vk_bytes, sk_bytes

    def export_public_key(self, vk: bytes) -> bytes:
        """Validate and return the 32-byte raw Ed25519 public key."""
        if not isinstance(vk, (bytes, bytearray)) or len(vk) != self.public_key_length:
            raise InvalidInputError("Ed25519 public key must be 32 bytes.")
        return bytes(vk)

    def sign(self, sk: bytes, msg: bytes) -> bytes:
        """Sign ``msg`` with ``sk`` using Ed25519."""
        if not isinstance(sk, (bytes, bytearray)) or not sk:
            raise InvalidInputError("Ed25519 private key must be non-empty bytes.")
        if not isinstance(msg, (bytes, bytearray)):
            raise InvalidInputError("Message to sign must be bytes.")

        try:
            private_key = serialization.load_der_private_key(bytes(sk), password=None)
        except Exception as exc:
            raise InvalidInputError("Invalid DER-encoded Ed25519 private key.") from exc

        if not isinstance(private_key, ed25519.Ed25519PrivateKey):
            raise InvalidInputError("Expected an Ed25519 private key.")

        return private_key.sign(bytes(msg))

    def verify(self, vk: bytes, msg: bytes, sig: bytes) -> bool:
        """Verify an Ed25519 signature. Returns ``False`` on invalid signature."""
        vk_bytes = self.export_public_key(vk)
        if not isinstance(msg, (bytes, bytearray)):
            raise InvalidInputError("Message to verify must be bytes.")
        if not isinstance(sig, (bytes, bytearray)) or len(sig) != self.signature_length:
            return False

        try:
            public_key = ed25519.Ed25519PublicKey.from_public_bytes(vk_bytes)
        except Exception as exc:
            raise InvalidInputError("Invalid raw Ed25519 public key.") from exc

        try:
            public_key.verify(bytes(sig), bytes(msg))
            return True
        except InvalidSignature:
            return False
