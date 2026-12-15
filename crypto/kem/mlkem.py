"""Post-quantum ML-KEM (NIST FIPS 203) provider backed by liboqs."""

from __future__ import annotations

from crypto._liboqs import load_oqs
from crypto.base import CryptoRuntimeError, InvalidInputError, KEM, UnsupportedAlgorithmError

SUPPORTED_MLKEM_ALGORITHMS: tuple[str, ...] = (
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024",
)


class MLKEMProvider(KEM):
    """Key Encapsulation Mechanism using standardized NIST ML-KEM via liboqs."""

    def __init__(self, name: str = "ML-KEM-768") -> None:
        if name not in SUPPORTED_MLKEM_ALGORITHMS:
            raise UnsupportedAlgorithmError(
                f"Unsupported ML-KEM algorithm '{name}'. "
                f"Supported algorithms: {', '.join(SUPPORTED_MLKEM_ALGORITHMS)}"
            )

        oqs = load_oqs()
        enabled = oqs.get_enabled_kem_mechanisms()
        if name not in enabled:
            raise UnsupportedAlgorithmError(
                f"Algorithm '{name}' is not enabled in the installed liboqs build."
            )

        self._oqs = oqs
        self.name = name

        # Query expected key/ciphertext lengths from liboqs metadata without retaining secret state.
        with self._oqs.KeyEncapsulation(self.name) as kem:
            details = kem.details
            self.public_key_length: int = int(details["length_public_key"])
            self.secret_key_length: int = int(details["length_secret_key"])
            self.ciphertext_length: int = int(details["length_ciphertext"])
            self.shared_secret_length: int = int(details["length_shared_secret"])

    def keygen(self) -> tuple[bytes, bytes]:
        """Generate an ML-KEM key pair and return ``(public_key, secret_key)``."""
        try:
            with self._oqs.KeyEncapsulation(self.name) as kem:
                pk = kem.generate_keypair()
                sk = kem.export_secret_key()
                return bytes(pk), bytes(sk)
        except Exception as exc:
            raise CryptoRuntimeError(f"{self.name} keygen failed.") from exc

    def encaps(self, pk: bytes) -> tuple[bytes, bytes]:
        """Encapsulate a 32-byte shared secret under ``pk``."""
        if not isinstance(pk, (bytes, bytearray)) or len(pk) != self.public_key_length:
            raise InvalidInputError(
                f"{self.name} public key must be {self.public_key_length} bytes."
            )
        try:
            with self._oqs.KeyEncapsulation(self.name) as kem:
                ct, ss = kem.encap_secret(bytes(pk))
                return bytes(ct), bytes(ss)
        except InvalidInputError:
            raise
        except Exception as exc:
            raise CryptoRuntimeError(f"{self.name} encapsulation failed.") from exc

    def decaps(self, sk: bytes, ct: bytes) -> bytes:
        """Decapsulate ``ct`` using ``sk`` (uses ML-KEM implicit rejection on tampered ``ct``)."""
        if not isinstance(sk, (bytes, bytearray)) or len(sk) != self.secret_key_length:
            raise InvalidInputError(
                f"{self.name} secret key must be {self.secret_key_length} bytes."
            )
        if not isinstance(ct, (bytes, bytearray)) or len(ct) != self.ciphertext_length:
            raise InvalidInputError(
                f"{self.name} ciphertext must be {self.ciphertext_length} bytes."
            )
        try:
            with self._oqs.KeyEncapsulation(self.name, secret_key=bytes(sk)) as kem:
                ss = kem.decap_secret(bytes(ct))
                return bytes(ss)
        except InvalidInputError:
            raise
        except Exception as exc:
            raise CryptoRuntimeError(f"{self.name} decapsulation failed.") from exc
