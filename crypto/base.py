"""Base cryptographic interfaces and exception hierarchy for QuantumChat."""

from __future__ import annotations

from abc import ABC, abstractmethod


class CryptoError(Exception):
    """Base exception for all QuantumChat cryptographic errors."""


class InvalidInputError(CryptoError, ValueError):
    """Raised when caller-supplied keys, nonces, ciphertexts, or parameters are invalid."""


class UnsupportedAlgorithmError(CryptoError, ValueError):
    """Raised when a requested cryptographic algorithm is unsupported or unavailable."""


class CryptographicVerificationError(CryptoError):
    """Raised when a signature or cryptographic verification fails."""


class AuthenticationError(CryptoError):
    """Raised when AEAD authentication tag verification fails."""


class CryptoRuntimeError(CryptoError, RuntimeError):
    """Raised when an underlying cryptographic library fails unexpectedly."""


class KEM(ABC):
    """Abstract Key Encapsulation Mechanism interface.

    All post-quantum (ML-KEM) and classical (RSA-OAEP, ECDH) KEM providers
    implement this interface so they can be swapped without changing protocol code.
    """

    name: str

    @abstractmethod
    def keygen(self) -> tuple[bytes, bytes]:
        """Generate a key pair and return ``(public_key, secret_key)``."""

    @abstractmethod
    def encaps(self, pk: bytes) -> tuple[bytes, bytes]:
        """Encapsulate a 32-byte shared secret to ``pk`` and return ``(ciphertext, shared_secret)``."""

    @abstractmethod
    def decaps(self, sk: bytes, ct: bytes) -> bytes:
        """Decapsulate ``ct`` using ``sk`` and return the 32-byte ``shared_secret``."""
