"""Pure in-memory authenticated handshake state machine (SPEC Sections 8-10)."""

from __future__ import annotations

import os
import secrets
import time
from dataclasses import dataclass
from typing import Any, Callable, MutableMapping

from crypto.aead import aead_decrypt, aead_encrypt
from crypto.base import AuthenticationError, KEM
from crypto.kdf import hkdf
from crypto.signatures.base import Signature
from protocol.encoding import build_init_signed_payload, build_transcript_hash
from protocol.errors import (
    ERR_AEAD_TAG_FAILED,
    ERR_INVALID_SIGNATURE,
    ERR_KEY_CONSUMED_OR_MISSING,
    ERR_MALFORMED_FRAME,
    ERR_SENDER_MISMATCH,
    ERR_TIMESTAMP_OUT_OF_RANGE,
    HandshakeError,
)
from protocol.messages import (
    build_bundle,
    build_handshake_ack,
    build_handshake_init,
    validate_message,
)
from protocol.session import Session, wipe_bytearray

HANDSHAKE_CONFIRM_PLAINTEXT = b"confirm"
DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS = 300


@dataclass
class LocalPrekey:
    """Responder-side one-time KEM key record held until decapsulation."""

    key_id: str
    kem_name: str
    kem_pk: bytes
    kem_sk: bytearray
    signature: bytes


@dataclass
class InitiatorState:
    """Ephemeral initiator handshake state held while waiting for ``HANDSHAKE_ACK``."""

    initiator_id: str
    responder_id: str
    session_id: bytes
    th: bytes
    k_a2b: bytearray
    k_b2a: bytearray
    kem_name: str
    sig_name: str


def _derive_session_material(
    ss: bytes,
    th: bytes,
) -> tuple[bytes, bytearray, bytearray]:
    okm = hkdf(ikm=ss, salt=th, info=b"QuantumChat v1", length=64)
    k_a2b = bytearray(okm[0:32])
    k_b2a = bytearray(okm[32:64])
    session_id = th[0:16]
    return session_id, k_a2b, k_b2a


def create_bundle(
    user_id: str,
    kem: KEM,
    sig: Signature,
    dsa_pk: bytes,
    dsa_sk: bytes,
    key_id: str | None = None,
) -> tuple[dict[str, Any], LocalPrekey]:
    """Generate one signed one-time KEM prekey bundle and its local secret record."""
    kem_pk, kem_sk = kem.keygen()
    resolved_key_id = key_id or secrets.token_hex(16)
    signature = sig.sign(dsa_sk, kem_pk)

    bundle = build_bundle(
        user_id=user_id,
        dsa_pk=dsa_pk,
        key_id=resolved_key_id,
        kem_name=kem.name,
        kem_pk=kem_pk,
        signature=signature,
    )
    local_prekey = LocalPrekey(
        key_id=resolved_key_id,
        kem_name=kem.name,
        kem_pk=kem_pk,
        kem_sk=bytearray(kem_sk),
        signature=signature,
    )
    return bundle, local_prekey


def initiate(
    initiator_id: str,
    initiator_dsa_sk: bytes,
    bundle: dict[str, Any],
    kem: KEM,
    sig: Signature,
    *,
    now: int | None = None,
) -> tuple[dict[str, Any], InitiatorState]:
    """Verify responder bundle, encapsulate shared secret, and build ``HANDSHAKE_INIT``."""
    validated = validate_message(bundle)
    if validated["type"] != "BUNDLE":
        raise HandshakeError(
            f"Expected BUNDLE message, got {validated['type']}.",
            code=ERR_MALFORMED_FRAME,
        )
    if validated["kem_name"] != kem.name:
        raise HandshakeError(
            f"Bundle KEM '{validated['kem_name']}' does not match provider '{kem.name}'.",
            code=ERR_MALFORMED_FRAME,
        )

    if not sig.verify(validated["dsa_pk"], validated["kem_pk"], validated["signature"]):
        raise HandshakeError(
            "Prekey bundle signature verification failed.",
            code=ERR_INVALID_SIGNATURE,
        )

    ct, ss = kem.encaps(validated["kem_pk"])
    timestamp = int(time.time()) if now is None else int(now)

    init_payload = build_init_signed_payload(
        sender_id=initiator_id,
        receiver_id=validated["user_id"],
        key_id=validated["key_id"],
        ct=ct,
        kem_pk=validated["kem_pk"],
        timestamp=timestamp,
    )
    init_signature = sig.sign(initiator_dsa_sk, init_payload)

    th = build_transcript_hash(
        id_a=initiator_id,
        id_b=validated["user_id"],
        key_id=validated["key_id"],
        kem_name=kem.name,
        sig_name=sig.name,
        kem_pk_b=validated["kem_pk"],
        ct=ct,
    )
    session_id, k_a2b, k_b2a = _derive_session_material(ss, th)

    init_msg = build_handshake_init(
        sender=initiator_id,
        receiver=validated["user_id"],
        key_id=validated["key_id"],
        ct=ct,
        timestamp=timestamp,
        signature=init_signature,
    )
    state = InitiatorState(
        initiator_id=initiator_id,
        responder_id=validated["user_id"],
        session_id=session_id,
        th=th,
        k_a2b=k_a2b,
        k_b2a=k_b2a,
        kem_name=kem.name,
        sig_name=sig.name,
    )
    return init_msg, state


def respond(
    responder_id: str,
    init_msg: dict[str, Any],
    peer_dsa_pk: bytes,
    local_prekeys: MutableMapping[str, LocalPrekey],
    kem: KEM,
    sig: Signature,
    *,
    now: int | None = None,
    max_skew_seconds: int = DEFAULT_MAX_TIMESTAMP_SKEW_SECONDS,
    session_clock: Callable[[], float] = time.monotonic,
) -> tuple[dict[str, Any], Session]:
    """Validate ``HANDSHAKE_INIT``, decapsulate, delete ``sk_B``, and emit ``HANDSHAKE_ACK``."""
    validated = validate_message(init_msg)
    if validated["type"] != "HANDSHAKE_INIT":
        raise HandshakeError(
            f"Expected HANDSHAKE_INIT message, got {validated['type']}.",
            code=ERR_MALFORMED_FRAME,
        )
    if validated["to"] != responder_id:
        raise HandshakeError(
            f"HANDSHAKE_INIT addressed to {validated['to']!r}, not {responder_id!r}.",
            code=ERR_SENDER_MISMATCH,
        )

    current_time = int(time.time()) if now is None else int(now)
    if abs(current_time - validated["timestamp"]) > max_skew_seconds:
        raise HandshakeError(
            "HANDSHAKE_INIT timestamp outside allowed +/- 5 minute window.",
            code=ERR_TIMESTAMP_OUT_OF_RANGE,
        )

    key_id = validated["key_id"]
    local_key = local_prekeys.get(key_id)
    if local_key is None:
        raise HandshakeError(
            f"One-time key '{key_id}' is missing or already consumed.",
            code=ERR_KEY_CONSUMED_OR_MISSING,
        )
    if local_key.kem_name != kem.name:
        raise HandshakeError(
            f"Stored prekey '{key_id}' uses '{local_key.kem_name}', expected '{kem.name}'.",
            code=ERR_MALFORMED_FRAME,
        )

    signed_payload = build_init_signed_payload(
        sender_id=validated["from"],
        receiver_id=validated["to"],
        key_id=key_id,
        ct=validated["ct"],
        kem_pk=local_key.kem_pk,
        timestamp=validated["timestamp"],
    )
    if not sig.verify(peer_dsa_pk, signed_payload, validated["signature"]):
        raise HandshakeError(
            "HANDSHAKE_INIT signature verification failed.",
            code=ERR_INVALID_SIGNATURE,
        )

    # Consume and delete sk_B immediately after decapsulation (SPEC Section 10).
    consumed_key = local_prekeys.pop(key_id)
    try:
        ss = kem.decaps(bytes(consumed_key.kem_sk), validated["ct"])
    finally:
        wipe_bytearray(consumed_key.kem_sk)

    th = build_transcript_hash(
        id_a=validated["from"],
        id_b=responder_id,
        key_id=key_id,
        kem_name=kem.name,
        sig_name=sig.name,
        kem_pk_b=consumed_key.kem_pk,
        ct=validated["ct"],
    )
    session_id, k_a2b, k_b2a = _derive_session_material(ss, th)

    nonce = os.urandom(12)
    confirmation = aead_encrypt(bytes(k_b2a), nonce, HANDSHAKE_CONFIRM_PLAINTEXT, aad=th)
    ack_msg = build_handshake_ack(
        sender=responder_id,
        receiver=validated["from"],
        session_id=session_id,
        nonce=nonce,
        confirmation=confirmation,
    )

    session = Session(
        session_id=session_id,
        local_id=responder_id,
        peer_id=validated["from"],
        role="responder",
        send_key=k_b2a,
        recv_key=k_a2b,
        clock=session_clock,
    )
    wipe_bytearray(k_a2b)
    wipe_bytearray(k_b2a)
    return ack_msg, session


def finish(
    initiator_state: InitiatorState,
    ack_msg: dict[str, Any],
    *,
    session_clock: Callable[[], float] = time.monotonic,
) -> Session:
    """Verify ``HANDSHAKE_ACK`` key confirmation and construct the initiator ``Session``."""
    validated = validate_message(ack_msg)
    if validated["type"] != "HANDSHAKE_ACK":
        raise HandshakeError(
            f"Expected HANDSHAKE_ACK message, got {validated['type']}.",
            code=ERR_MALFORMED_FRAME,
        )
    if (
        validated["from"] != initiator_state.responder_id
        or validated["to"] != initiator_state.initiator_id
    ):
        raise HandshakeError(
            "HANDSHAKE_ACK sender/receiver mismatch.",
            code=ERR_SENDER_MISMATCH,
        )
    if validated["session_id"] != initiator_state.session_id:
        raise HandshakeError(
            "HANDSHAKE_ACK session_id mismatch.",
            code=ERR_AEAD_TAG_FAILED,
        )

    try:
        confirm = aead_decrypt(
            bytes(initiator_state.k_b2a),
            validated["nonce"],
            validated["confirmation"],
            aad=initiator_state.th,
        )
    except AuthenticationError as exc:
        raise HandshakeError(
            "HANDSHAKE_ACK confirmation tag verification failed.",
            code=ERR_AEAD_TAG_FAILED,
        ) from exc

    if confirm != HANDSHAKE_CONFIRM_PLAINTEXT:
        raise HandshakeError(
            "HANDSHAKE_ACK confirmation plaintext mismatch.",
            code=ERR_AEAD_TAG_FAILED,
        )

    session = Session(
        session_id=initiator_state.session_id,
        local_id=initiator_state.initiator_id,
        peer_id=initiator_state.responder_id,
        role="initiator",
        send_key=initiator_state.k_a2b,
        recv_key=initiator_state.k_b2a,
        clock=session_clock,
    )
    wipe_bytearray(initiator_state.k_a2b)
    wipe_bytearray(initiator_state.k_b2a)
    return session

