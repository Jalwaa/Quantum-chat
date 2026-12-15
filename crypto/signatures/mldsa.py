"""Post-quantum ML-DSA-65 (NIST FIPS 204) signature provider backed by liboqs."""

from __future__ import annotations

from crypto._liboqs import load_oqs
from crypto.base import CryptoRuntimeError, InvalidInputError, UnsupportedAlgorithmError
from crypto.signatures.base import Signature

MLDSA_ALGORITHM = "ML-DSA-65"


class MLDSA65(Signature):
    """Digital signature provider using standardized NIST ML-DSA-65 via liboqs."""

    def __init__(self) -> None:
        oqs = load_oqs()
        enabled = oqs.get_enabled_sig_mechanisms()
        if MLDSA_ALGORITHM not in enabled:
            raise UnsupportedAlgorithmError(
                f"Algorithm '{MLDSA_ALGORITHM}' is not enabled in the installed liboqs build."
            )

        self._oqs = oqs
        self.name = MLDSA_ALGORITHM

        with self._oqs.Signature(self.name) as sig_ctx:
            details = sig_ctx.details
            self.public_key_length: int = int(details["length_public_key"])
            self.secret_key_length: int = int(details["length_secret_key"])
            self.max_signature_length: int = int(details["length_signature"])

    def keygen(self) -> tuple[bytes, bytes]:
        """Generate an ML-DSA-65 key pair and return ``(public_key, secret_key)``."""
        try:
            with self._oqs.Signature(self.name) as sig_ctx:
                vk = sig_ctx.generate_keypair()
                sk = sig_ctx.export_secret_key()
                return bytes(vk), bytes(sk)
        except Exception as exc:
            raise CryptoRuntimeError(f"{self.name} keygen failed.") from exc

    def export_public_key(self, vk: bytes) -> bytes:
        """Validate and return the raw ML-DSA-65 public key bytes."""
        if not isinstance(vk, (bytes, bytearray)) or len(vk) != self.public_key_length:
            raise InvalidInputError(
                f"{self.name} public key must be {self.public_key_length} bytes."
            )
        return bytes(vk)

    def sign(self, sk: bytes, msg: bytes) -> bytes:
        """Sign ``msg`` with ``sk`` using ML-DSA-65."""
        if not isinstance(sk, (bytes, bytearray)) or len(sk) != self.secret_key_length:
            raise InvalidInputError(
                f"{self.name} secret key must be {self.secret_key_length} bytes."
            )
        if not isinstance(msg, (bytes, bytearray)):
            raise InvalidInputError("Message to sign must be bytes.")

        try:
            with self._oqs.Signature(self.name, secret_key=bytes(sk)) as sig_ctx:
                signature = sig_ctx.sign(bytes(msg))
                return bytes(signature)
        except InvalidInputError:
            raise
        except Exception as exc:
            raise CryptoRuntimeError(f"{self.name} signing failed.") from exc

    def verify(self, vk: bytes, msg: bytes, sig: bytes) -> bool:
        """Verify an ML-DSA-65 signature. Returns ``False`` on invalid signature."""
        vk_bytes = self.export_public_key(vk)
        if not isinstance(msg, (bytes, bytearray)):
            raise InvalidInputError("Message to verify must be bytes.")
        if not isinstance(sig, (bytes, bytearray)) or not sig:
            return False

        try:
            with self._oqs.Signature(self.name) as sig_ctx:
                return bool(sig_ctx.verify(bytes(msg), bytes(sig), vk_bytes))
        except Exception as exc:
            raise CryptoRuntimeError(f"{self.name} verification failed unexpectedly.") from exc
