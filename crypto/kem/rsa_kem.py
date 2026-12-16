"""Classical RSA-OAEP KEM wrapper (baseline comparison only; not quantum-safe)."""

from __future__ import annotations

import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from crypto.base import (
    CryptographicVerificationError,
    InvalidInputError,
    KEM,
    UnsupportedAlgorithmError,
)

SUPPORTED_RSA_ALGORITHMS: dict[str, int] = {
    "RSA-2048": 2048,
    "RSA-3072": 3072,
}

_SHARED_SECRET_LEN = 32


def _oaep_padding() -> padding.OAEP:
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


class RSAKEM(KEM):
    """RSA-OAEP (SHA-256) wrapped as a KEM for classical baseline benchmarking."""

    def __init__(self, name: str = "RSA-3072") -> None:
        if name not in SUPPORTED_RSA_ALGORITHMS:
            raise UnsupportedAlgorithmError(
                f"Unsupported RSA-KEM algorithm '{name}'. "
                f"Supported algorithms: {', '.join(SUPPORTED_RSA_ALGORITHMS)}"
            )
        self.name = name
        self.key_size = SUPPORTED_RSA_ALGORITHMS[name]
        self.ciphertext_length = self.key_size // 8
        self.shared_secret_length = _SHARED_SECRET_LEN

    def keygen(self) -> tuple[bytes, bytes]:
        """Generate an RSA key pair and return ``(public_key_der, private_key_der)``."""
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=self.key_size,
        )
        pk_bytes = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        sk_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        return pk_bytes, sk_bytes

    def encaps(self, pk: bytes) -> tuple[bytes, bytes]:
        """Generate a random 32-byte secret and encrypt it with RSA-OAEP (SHA-256)."""
        if not isinstance(pk, (bytes, bytearray)) or not pk:
            raise InvalidInputError("RSA public key must be non-empty bytes.")
        try:
            public_key = serialization.load_der_public_key(bytes(pk))
        except Exception as exc:
            raise InvalidInputError("Invalid DER-encoded RSA public key.") from exc

        if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size != self.key_size:
            raise InvalidInputError(
                f"Expected {self.name} public key ({self.key_size} bits)."
            )

        shared_secret = os.urandom(_SHARED_SECRET_LEN)
        ciphertext = public_key.encrypt(shared_secret, _oaep_padding())
        return ciphertext, shared_secret

    def decaps(self, sk: bytes, ct: bytes) -> bytes:
        """Decrypt ``ct`` using RSA-OAEP (SHA-256) and return the 32-byte shared secret."""
        if not isinstance(sk, (bytes, bytearray)) or not sk:
            raise InvalidInputError("RSA private key must be non-empty bytes.")
        if not isinstance(ct, (bytes, bytearray)) or len(ct) != self.ciphertext_length:
            raise InvalidInputError(
                f"{self.name} ciphertext must be {self.ciphertext_length} bytes."
            )

        try:
            private_key = serialization.load_der_private_key(bytes(sk), password=None)
        except Exception as exc:
            raise InvalidInputError("Invalid DER-encoded RSA private key.") from exc

        if not isinstance(private_key, rsa.RSAPrivateKey) or private_key.key_size != self.key_size:
            raise InvalidInputError(
                f"Expected {self.name} private key ({self.key_size} bits)."
            )

        try:
            shared_secret = private_key.decrypt(bytes(ct), _oaep_padding())
        except Exception as exc:
            raise CryptographicVerificationError(
                f"{self.name} OAEP decapsulation failed."
            ) from exc

        if len(shared_secret) != _SHARED_SECRET_LEN:
            raise CryptographicVerificationError(
                f"{self.name} decapsulated secret has unexpected length."
            )
        return shared_secret
