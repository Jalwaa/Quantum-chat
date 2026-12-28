"""Benchmark provider registry for the 8 pluggable KEM + Signature configurations (Day 26)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from crypto.base import KEM, UnsupportedAlgorithmError
from crypto.kem.ecdh_kem import ECDHKEM, SUPPORTED_ECDH_ALGORITHMS
from crypto.kem.mlkem import MLKEMProvider, SUPPORTED_MLKEM_ALGORITHMS
from crypto.kem.rsa_kem import RSAKEM, SUPPORTED_RSA_ALGORITHMS
from crypto.signatures.base import Signature
from crypto.signatures.ed25519 import Ed25519
from crypto.signatures.mldsa import MLDSA65


def create_kem(name: str) -> KEM:
    """Instantiate a KEM provider by standardized benchmark name."""
    if name in SUPPORTED_MLKEM_ALGORITHMS:
        return MLKEMProvider(name)
    if name in SUPPORTED_RSA_ALGORITHMS:
        return RSAKEM(name)
    if name in SUPPORTED_ECDH_ALGORITHMS:
        return ECDHKEM(name)
    raise UnsupportedAlgorithmError(f"Unsupported KEM algorithm '{name}'.")


def create_signature(name: str) -> Signature:
    """Instantiate a Signature provider by standardized benchmark name."""
    if name == "ML-DSA-65":
        return MLDSA65()
    if name == "Ed25519":
        return Ed25519()
    raise UnsupportedAlgorithmError(f"Unsupported Signature algorithm '{name}'.")


@dataclass(frozen=True, slots=True)
class CryptoSuiteConfig:
    """Named KEM + Signature pair evaluated in Experiments C, E, and F."""

    label: str
    kem_name: str
    sig_name: str
    is_post_quantum_kem: bool
    is_post_quantum_sig: bool

    def make_kem(self) -> KEM:
        return create_kem(self.kem_name)

    def make_sig(self) -> Signature:
        return create_signature(self.sig_name)


BENCHMARK_SUITES: tuple[CryptoSuiteConfig, ...] = (
    CryptoSuiteConfig("ML-KEM-512+ML-DSA-65", "ML-KEM-512", "ML-DSA-65", True, True),
    CryptoSuiteConfig("ML-KEM-768+ML-DSA-65", "ML-KEM-768", "ML-DSA-65", True, True),
    CryptoSuiteConfig("ML-KEM-1024+ML-DSA-65", "ML-KEM-1024", "ML-DSA-65", True, True),
    CryptoSuiteConfig("ML-KEM-768+Ed25519", "ML-KEM-768", "Ed25519", True, False),
    CryptoSuiteConfig("X25519+Ed25519", "X25519", "Ed25519", False, False),
    CryptoSuiteConfig("RSA-2048+Ed25519", "RSA-2048", "Ed25519", False, False),
    CryptoSuiteConfig("RSA-3072+Ed25519", "RSA-3072", "Ed25519", False, False),
    CryptoSuiteConfig("P-256+Ed25519", "P-256", "Ed25519", False, False),
)

_SUITE_BY_LABEL: dict[str, CryptoSuiteConfig] = {s.label: s for s in BENCHMARK_SUITES}


def get_suite(label: str) -> CryptoSuiteConfig:
    """Look up one of the 8 Experiment C suites by label."""
    suite = _SUITE_BY_LABEL.get(label)
    if suite is None:
        valid = ", ".join(s.label for s in BENCHMARK_SUITES)
        raise UnsupportedAlgorithmError(f"Unknown benchmark suite '{label}'. Valid: {valid}")
    return suite


def build_providers(label: str) -> tuple[KEM, Signature]:
    """Convenience helper returning ``(kem, sig)`` instances for ``label``."""
    suite = get_suite(label)
    return suite.make_kem(), suite.make_sig()
