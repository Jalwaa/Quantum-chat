"""Classical ECDH KEM wrapper (X25519 and P-256; baseline comparison only).

Note: Raw ECDH shared secrets are not uniformly random session keys and must
always be processed through the protocol's HKDF-SHA256 key schedule before use.
"""

from __future__ import annotations

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519

from crypto.base import (
    CryptographicVerificationError,
    InvalidInputError,
    KEM,
    UnsupportedAlgorithmError,
)

SUPPORTED_ECDH_ALGORITHMS: tuple[str, ...] = ("X25519", "P-256")


class ECDHKEM(KEM):
    """Ephemeral-static ECDH wrapped as a KEM for X25519 (32 B) and P-256 (65 B)."""

    def __init__(self, name: str = "X25519") -> None:
        if name not in SUPPORTED_ECDH_ALGORITHMS:
            raise UnsupportedAlgorithmError(
                f"Unsupported ECDH-KEM algorithm '{name}'. "
                f"Supported algorithms: {', '.join(SUPPORTED_ECDH_ALGORITHMS)}"
            )
        self.name = name
        self.public_key_length = 32 if name == "X25519" else 65
        self.ciphertext_length = self.public_key_length
        self.shared_secret_length = 32

    def _serialize_public_key(self, public_key: object) -> bytes:
        if self.name == "X25519":
            assert isinstance(public_key, x25519.X25519PublicKey)
            return public_key.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        assert isinstance(public_key, ec.EllipticCurvePublicKey)
        return public_key.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )

    def _deserialize_public_key(self, pk_bytes: bytes) -> object:
        if not isinstance(pk_bytes, (bytes, bytearray)) or len(pk_bytes) != self.public_key_length:
            raise InvalidInputError(
                f"{self.name} public key must be {self.public_key_length} bytes."
            )
        raw = bytes(pk_bytes)
        try:
            if self.name == "X25519":
                return x25519.X25519PublicKey.from_public_bytes(raw)
            return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
        except Exception as exc:
            raise InvalidInputError(f"Invalid {self.name} public key.") from exc

    def keygen(self) -> tuple[bytes, bytes]:
        """Generate an ECDH key pair and return ``(public_key_bytes, private_key_der)``."""
        if self.name == "X25519":
            private_key = x25519.X25519PrivateKey.generate()
        else:
            private_key = ec.generate_private_key(ec.SECP256R1())

        pk_bytes = self._serialize_public_key(private_key.public_key())
        sk_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        return pk_bytes, sk_bytes

    def encaps(self, pk: bytes) -> tuple[bytes, bytes]:
        """Generate an ephemeral key pair and compute the ECDH shared secret."""
        peer_public_key = self._deserialize_public_key(pk)

        if self.name == "X25519":
            assert isinstance(peer_public_key, x25519.X25519PublicKey)
            ephemeral_sk = x25519.X25519PrivateKey.generate()
            shared_secret = ephemeral_sk.exchange(peer_public_key)
        else:
            assert isinstance(peer_public_key, ec.EllipticCurvePublicKey)
            ephemeral_sk = ec.generate_private_key(ec.SECP256R1())
            shared_secret = ephemeral_sk.exchange(ec.ECDH(), peer_public_key)

        ciphertext = self._serialize_public_key(ephemeral_sk.public_key())
        return ciphertext, shared_secret

    def decaps(self, sk: bytes, ct: bytes) -> bytes:
        """Deserialize the ephemeral public key from ``ct`` and compute the ECDH shared secret."""
        if not isinstance(sk, (bytes, bytearray)) or not sk:
            raise InvalidInputError(f"{self.name} private key must be non-empty bytes.")

        ephemeral_pk = self._deserialize_public_key(ct)

        try:
            private_key = serialization.load_der_private_key(bytes(sk), password=None)
        except Exception as exc:
            raise InvalidInputError(f"Invalid DER-encoded {self.name} private key.") from exc

        try:
            if self.name == "X25519":
                if not isinstance(private_key, x25519.X25519PrivateKey):
                    raise InvalidInputError("Expected an X25519 private key.")
                assert isinstance(ephemeral_pk, x25519.X25519PublicKey)
                return private_key.exchange(ephemeral_pk)

            if not isinstance(private_key, ec.EllipticCurvePrivateKey) or not isinstance(
                private_key.curve, ec.SECP256R1
            ):
                raise InvalidInputError("Expected a P-256 (SECP256R1) private key.")
            assert isinstance(ephemeral_pk, ec.EllipticCurvePublicKey)
            return private_key.exchange(ec.ECDH(), ephemeral_pk)
        except InvalidInputError:
            raise
        except Exception as exc:
            raise CryptographicVerificationError(f"{self.name} decapsulation failed.") from exc
