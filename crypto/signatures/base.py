"""Abstract Signature interface for QuantumChat."""

from __future__ import annotations

from abc import ABC, abstractmethod


class Signature(ABC):
    """Abstract digital signature interface implemented by MLDSA65 and Ed25519."""

    name: str

    @abstractmethod
    def keygen(self) -> tuple[bytes, bytes]:
        """Generate a signing key pair and return ``(verification_key, secret_key)``."""

    @abstractmethod
    def sign(self, sk: bytes, msg: bytes) -> bytes:
        """Sign ``msg`` using ``sk`` and return the signature bytes."""

    @abstractmethod
    def verify(self, vk: bytes, msg: bytes, sig: bytes) -> bool:
        """Verify ``sig`` over ``msg`` using ``vk``. Returns ``True`` if valid, ``False`` otherwise."""

    @abstractmethod
    def export_public_key(self, vk: bytes) -> bytes:
        """Validate and return the canonical raw public key bytes."""
