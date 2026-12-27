"""Demo-only "relay view": show what the untrusted relay actually sees.

When ``ServerConfig.relay_view`` is enabled, the WebSocket endpoint prints one entry
per forwarded HANDSHAKE_INIT / DATA frame. Each entry shows only the fields the relay
needs for routing plus the opaque encrypted bytes, which is everything the server ever
gets. It holds no session keys, so it cannot turn those bytes back into plaintext.
"""

from __future__ import annotations

from typing import Any

PREVIEW_BYTES = 16
INDENT = "    "


def _hex_preview(data: bytes, limit: int = PREVIEW_BYTES) -> str:
    preview = data[:limit].hex(" ")
    return preview + " ..." if len(data) > limit else preview


def format_relay_view(msg: dict[str, Any]) -> list[str] | None:
    """Return printable lines for a forwardable frame, or ``None`` for other types."""
    msg_type = msg.get("type")
    if msg_type == "HANDSHAKE_INIT":
        ct: bytes = msg["ct"]
        return [
            f"{msg['from']} -> {msg['to']}  [key exchange]  ML-KEM ciphertext {len(ct)} B",
            f"{INDENT}{_hex_preview(ct)}",
        ]
    if msg_type == "DATA":
        body: bytes = msg["ciphertext_tag"]
        group_id = msg.get("group_id")
        scope = f"group {group_id}" if group_id is not None else "direct"
        return [
            f"{msg['sender']} -> {msg['receiver']}  [{scope}]  #{msg['counter']}  "
            f"encrypted {len(body)} B",
            f"{INDENT}{_hex_preview(body)}",
        ]
    return None


def print_relay_view(msg: dict[str, Any]) -> None:
    lines = format_relay_view(msg)
    if lines:
        print("\n".join(lines), flush=True)


RELAY_VIEW_BANNER = (
    "Relay view ON: frames exactly as the server receives them.\n"
    "The server routes these bytes but has no keys to decrypt them.\n"
)
