"""Secure end-to-end encrypted message forwarder (untrusted relay)."""

from __future__ import annotations

import logging
from typing import Any

from protocol.errors import ERR_MALFORMED_FRAME, ERR_SENDER_MISMATCH, ProtocolError
from server.connection_manager import ConnectionManager

logger = logging.getLogger(__name__)

ERR_RECIPIENT_OFFLINE = "ERR_RECIPIENT_OFFLINE"
FORWARDABLE_MESSAGE_TYPES: frozenset[str] = frozenset(
    {"HANDSHAKE_INIT", "HANDSHAKE_ACK", "DATA"}
)


class ForwardingError(ProtocolError):
    """Raised when a protocol message cannot be forwarded."""


class MessageForwarder:
    """Routes validated binary CBOR frames between authenticated online clients."""

    def __init__(self, connection_manager: ConnectionManager) -> None:
        self._manager = connection_manager

    @staticmethod
    def _extract_sender_and_recipient(msg: dict[str, Any]) -> tuple[str, str]:
        msg_type = msg["type"]
        if msg_type in ("HANDSHAKE_INIT", "HANDSHAKE_ACK"):
            return msg["from"], msg["to"]
        if msg_type == "DATA":
            return msg["sender"], msg["receiver"]
        raise ForwardingError(
            f"Unsupported message type '{msg_type}' for forwarding.",
            code=ERR_MALFORMED_FRAME,
        )

    async def forward(
        self,
        authenticated_user_id: str,
        msg: dict[str, Any],
        raw_frame: bytes,
    ) -> None:
        """Verify sender identity, look up online recipient, and forward ``raw_frame``.

        Never decrypts, inspects, queues, or persists message payloads.
        """
        msg_type = msg["type"]
        if msg_type not in FORWARDABLE_MESSAGE_TYPES:
            raise ForwardingError(
                f"Unsupported message type '{msg_type}'.",
                code=ERR_MALFORMED_FRAME,
            )

        claimed_sender, recipient_id = self._extract_sender_and_recipient(msg)
        if claimed_sender != authenticated_user_id:
            logger.warning(
                "Sender spoofing blocked: authenticated=%r claimed=%r type=%s",
                authenticated_user_id,
                claimed_sender,
                msg_type,
            )
            raise ForwardingError(
                "Sender identity does not match authenticated WebSocket session.",
                code=ERR_SENDER_MISMATCH,
            )

        recipient_ws = self._manager.get_connection(recipient_id)
        if recipient_ws is None:
            raise ForwardingError(
                f"Recipient '{recipient_id}' is offline.",
                code=ERR_RECIPIENT_OFFLINE,
            )

        try:
            await recipient_ws.send_bytes(raw_frame)
        except Exception as exc:
            await self._manager.remove_connection(recipient_id, recipient_ws)
            raise ForwardingError(
                f"Recipient '{recipient_id}' is offline.",
                code=ERR_RECIPIENT_OFFLINE,
            ) from exc
