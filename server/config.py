"""Configuration settings for the QuantumChat relay server."""

from __future__ import annotations

import os
from dataclasses import dataclass

from protocol.messages import DEFAULT_MAX_FRAME_SIZE

AUTH_DOMAIN_SEPARATOR = b"QuantumChat-auth"


@dataclass(slots=True)
class ServerConfig:
    """Runtime configuration for the FastAPI relay server."""

    database_url: str = os.environ.get("QUANTUMCHAT_DB_URL", "sqlite:///./quantumchat_server.db")
    max_frame_size: int = DEFAULT_MAX_FRAME_SIZE
    auth_nonce_bytes: int = 32
    fetch_rate_limit_max: int = 30
    fetch_rate_limit_window_seconds: float = 60.0
    low_key_threshold: int = 5
    # Benchmark-only toggles: off by default so production relay enforces ML-KEM + ML-DSA-65 and rate limits.
    allow_benchmark_algorithms: bool = os.environ.get("QUANTUMCHAT_BENCH_ALGORITHMS") == "1"
    disable_fetch_rate_limit: bool = os.environ.get("QUANTUMCHAT_BENCH_DISABLE_RATE_LIMIT") == "1"
    # Demo aid: print every forwarded handshake/DATA frame exactly as the relay sees it
    # (routing fields plus opaque ciphertext bytes). Off unless QUANTUMCHAT_RELAY_VIEW=1.
    relay_view: bool = os.environ.get("QUANTUMCHAT_RELAY_VIEW") == "1"
