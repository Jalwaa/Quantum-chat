"""Phase 6 (Day 24): automated attack tests against the real relay and clients.

Every scenario runs real clients over a real relay. The attacker is either a malicious
*user* (an authenticated account sending forged frames) or a compromised *relay*: the
``MaliciousRelay`` hook below sits inside the server's forwarding path and can drop,
rewrite, duplicate or inject frames, which is exactly the power an untrusted server has.

Each test carries ``@pytest.mark.attack(id, attack, defence)`` and records what the
victim actually observed via ``record_property("observed", ...)``. ``bench/security_validation.py``
runs this file and turns those into the Phase 6 pass/fail table.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import threading
import time
from pathlib import Path
from typing import Any, Callable

import pytest
import uvicorn

import server.websocket as relay_ws
from client import ClientConfig, QuantumChatClient
from client.transport import ClientError
from crypto.kem.mlkem import MLKEMProvider
from crypto.signatures.mldsa import MLDSA65
from protocol.errors import (
    ERR_AEAD_TAG_FAILED,
    ERR_INVALID_SIGNATURE,
    ERR_KEY_CONSUMED_OR_MISSING,
    ERR_KEY_PINNING_VIOLATION,
    ERR_REPLAY_DETECTED,
    ERR_SENDER_MISMATCH,
    ERR_TIMESTAMP_OUT_OF_RANGE,
    HandshakeError,
    KeyStoreError,
)
from protocol.handshake import create_bundle, finish, initiate, respond
from protocol.keystore import ClientKeyStore
from protocol.messages import build_data, encode_frame
from server.config import ServerConfig
from server.main import create_app
from server.services.key_service import FetchedBundleResult

RECV_TIMEOUT = 10.0
QUIET_WAIT = 1.0  # how long a victim must stay silent to count as "nothing delivered"

Rewrite = Callable[[dict[str, Any]], "list[dict[str, Any]] | None"]


# ---------------------------------------------------------------------------
# Harness: live relay with a malicious-relay hook
# ---------------------------------------------------------------------------


class MaliciousRelay:
    """Turns the relay's forwarder into an attacker-controlled one.

    ``rewrite(msg)`` sees every HANDSHAKE_INIT / HANDSHAKE_ACK / DATA frame before the
    honest forwarder does. Returning ``None`` forwards it honestly; returning a list
    delivers exactly those frames instead (``[]`` drops it, ``[m, m]`` duplicates it).
    Frames it delivers bypass the relay's own sender checks, as a compromised server would.
    """

    def __init__(self, app) -> None:
        self._app = app
        self._honest_forward = app.state.forwarder.forward
        self.rewrite: Rewrite | None = None
        self.seen: list[dict[str, Any]] = []
        app.state.forwarder.forward = self._forward

    async def _forward(self, authenticated_user_id: str, msg: dict[str, Any], raw: bytes) -> None:
        self.seen.append(msg)
        replacement = self.rewrite(msg) if self.rewrite is not None else None
        if replacement is None:
            await self._honest_forward(authenticated_user_id, msg, raw)
            return
        for frame in replacement:
            target = frame.get("to") or frame.get("receiver")
            ws = self._app.state.connection_manager.get_connection(target)
            if ws is not None:
                await ws.send_bytes(encode_frame(frame))

    def tamper_once(self, msg_type: str, change: Callable[[dict[str, Any]], "list[dict[str, Any]]"]) -> None:
        """Apply ``change`` to the next frame of ``msg_type`` only, then behave honestly."""

        def rewrite(msg: dict[str, Any]):
            if msg["type"] != msg_type:
                return None
            self.rewrite = None
            return change(msg)

        self.rewrite = rewrite


@pytest.fixture()
def relay(tmp_path: Path):
    from test_group_chat import _find_free_port

    port = _find_free_port()
    cfg = ServerConfig(
        database_url=f"sqlite:///{tmp_path / 'attacks.db'}",
        fetch_rate_limit_max=1000,
        low_key_threshold=1,
    )
    app = create_app(cfg)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 5.0
    while not server.started:
        assert time.monotonic() < deadline, "relay did not start"
        time.sleep(0.02)
    try:
        yield f"ws://127.0.0.1:{port}/ws", MaliciousRelay(app)
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        app.state.engine.dispose()


@pytest.fixture(scope="module")
def sig() -> MLDSA65:
    return MLDSA65()


@pytest.fixture(scope="module")
def kem() -> MLKEMProvider:
    return MLKEMProvider("ML-KEM-768")


@contextlib.asynccontextmanager
async def _clients(url: str, tmp_path: Path, names: list[str], sig, kem, **client_kwargs):
    cfg = ClientConfig(url=url, connect_timeout=5.0, auth_timeout=5.0, io_timeout=RECV_TIMEOUT)
    clients: dict[str, QuantumChatClient] = {}
    try:
        for name in names:
            store = ClientKeyStore.create(
                path=tmp_path / f"{name}.keystore",
                passphrase=f"pass-{name}",
                user_id=name,
                display_name=name.title(),
                sig=sig,
                scrypt_n=2**10,
            )
            clients[name] = QuantumChatClient(cfg, store, kem=kem, sig=sig, **client_kwargs)
            await clients[name].connect(register=True, prekey_count=6)
        yield clients
    finally:
        for client in clients.values():
            await client.close()


async def _until(predicate: Callable[[], bool], timeout: float = RECV_TIMEOUT) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline, "condition not reached in time"
        await asyncio.sleep(0.02)


async def _assert_nothing_delivered(victim: QuantumChatClient) -> None:
    with pytest.raises(ClientError):
        await victim.receive_message(timeout=QUIET_WAIT)


def _rejections(victim: QuantumChatClient, peer: str) -> list[str]:
    return [code for p, _, code in victim.rejected_messages if p == peer]


def _flip_bit(data: bytes, index: int = 0) -> bytes:
    out = bytearray(data)
    out[index] ^= 0x01
    return bytes(out)


# ---------------------------------------------------------------------------
# A1  Bit-flip tamper
# ---------------------------------------------------------------------------


@pytest.mark.attack("A1", "Bit-flip tamper on a DATA frame", "AES-256-GCM tag over ciphertext and header (AAD)")
@pytest.mark.parametrize("field", ["ciphertext_tag", "nonce", "counter"])
def test_A1_bit_flip_tamper_is_rejected(relay, tmp_path, sig, kem, field, record_property) -> None:
    url, evil = relay

    def flip(msg: dict[str, Any]) -> list[dict[str, Any]]:
        value = msg[field]
        changed = value ^ 0b10 if isinstance(value, int) else _flip_bit(value)  # counter 1 -> 3
        return [dict(msg, **{field: changed})]

    async def scenario() -> None:
        async with _clients(url, tmp_path, ["alice", "bob"], sig, kem) as c:
            await c["alice"].initiate_handshake("bob")
            evil.tamper_once("DATA", flip)
            await c["alice"].send_message("bob", b"pay carol 100")
            await _until(lambda: _rejections(c["bob"], "alice"))
            await _assert_nothing_delivered(c["bob"])
            assert _rejections(c["bob"], "alice") == [ERR_AEAD_TAG_FAILED]

            # The forged frame did not advance any state: the next genuine message works.
            await c["alice"].send_message("bob", b"genuine follow-up")
            assert (await c["bob"].receive_message(timeout=RECV_TIMEOUT))[1] == b"genuine follow-up"
            record_property("observed", f"{field} flipped -> {ERR_AEAD_TAG_FAILED}, not delivered")

    asyncio.run(scenario())


# ---------------------------------------------------------------------------
# A2  Replay
# ---------------------------------------------------------------------------


@pytest.mark.attack("A2", "Replay of a captured DATA frame", "Strictly increasing per-session counter")
def test_A2_replayed_data_is_rejected(relay, tmp_path, sig, kem, record_property) -> None:
    url, evil = relay

    async def scenario() -> None:
        async with _clients(url, tmp_path, ["alice", "bob"], sig, kem) as c:
            await c["alice"].initiate_handshake("bob")
            evil.tamper_once("DATA", lambda m: [m, m, m])  # deliver once, then replay twice
            await c["alice"].send_message("bob", b"transfer approved")
            assert (await c["bob"].receive_message(timeout=RECV_TIMEOUT))[1] == b"transfer approved"
            await _until(lambda: len(_rejections(c["bob"], "alice")) == 2)
            await _assert_nothing_delivered(c["bob"])
            assert _rejections(c["bob"], "alice") == [ERR_REPLAY_DETECTED, ERR_REPLAY_DETECTED]
            record_property("observed", f"delivered once; 2 replays -> {ERR_REPLAY_DETECTED}")

    asyncio.run(scenario())


# ---------------------------------------------------------------------------
# A3  Key substitution by a malicious server
# ---------------------------------------------------------------------------


@pytest.mark.attack("A3", "Server swaps the responder's kem_pk in the bundle", "ML-DSA signature on kem_pk")
def test_A3_swapped_kem_pk_is_rejected(relay, tmp_path, sig, kem, monkeypatch, record_property) -> None:
    url, evil = relay
    attacker_kem_pk, _ = kem.keygen()
    honest_fetch = relay_ws.fetch_bundle_sync

    def swap_kem_pk(*args):
        result = honest_fetch(*args)
        return FetchedBundleResult(dict(result.bundle, kem_pk=attacker_kem_pk), result.remaining_keys)

    monkeypatch.setattr(relay_ws, "fetch_bundle_sync", swap_kem_pk)

    async def scenario() -> None:
        async with _clients(url, tmp_path, ["alice", "bob"], sig, kem) as c:
            with pytest.raises(HandshakeError) as exc:
                await c["alice"].initiate_handshake("bob")
            assert exc.value.code == ERR_INVALID_SIGNATURE
            # Alice aborted before encapsulating to the attacker's key: no INIT was sent.
            assert not any(m["type"] == "HANDSHAKE_INIT" for m in evil.seen)
            assert "bob" not in c["alice"].sessions
            record_property("observed", f"{ERR_INVALID_SIGNATURE}; no HANDSHAKE_INIT sent")

    asyncio.run(scenario())


@pytest.mark.attack(
    "A3",
    "Server swaps the whole identity (dsa_pk + kem_pk) of a known contact",
    "TOFU pinning of the contact's ML-DSA key",
)
def test_A3_swapped_identity_of_pinned_contact_is_rejected(
    relay, tmp_path, sig, kem, monkeypatch, record_property
) -> None:
    url, _ = relay
    mallory_dsa_pk, mallory_dsa_sk = sig.keygen()

    async def scenario() -> None:
        async with _clients(url, tmp_path, ["alice", "bob"], sig, kem) as c:
            await c["alice"].initiate_handshake("bob")  # honest first contact: alice pins bob

            honest_fetch = relay_ws.fetch_bundle_sync

            def impersonate_bob(*args):
                result = honest_fetch(*args)
                kem_pk, _ = kem.keygen()
                forged = dict(
                    result.bundle,
                    dsa_pk=mallory_dsa_pk,
                    kem_pk=kem_pk,
                    signature=sig.sign(mallory_dsa_sk, kem_pk),
                )
                return FetchedBundleResult(forged, result.remaining_keys)

            monkeypatch.setattr(relay_ws, "fetch_bundle_sync", impersonate_bob)
            with pytest.raises(KeyStoreError) as exc:
                await c["alice"].initiate_handshake("bob")
            assert exc.value.code == ERR_KEY_PINNING_VIOLATION
            record_property("observed", f"{ERR_KEY_PINNING_VIOLATION}; handshake aborted")

    asyncio.run(scenario())


# ---------------------------------------------------------------------------
# A4  Replayed HANDSHAKE_INIT
# ---------------------------------------------------------------------------


@pytest.mark.attack("A4", "Replay of a captured HANDSHAKE_INIT", "One-time prekey deleted after first use")
def test_A4_replayed_init_is_rejected(relay, tmp_path, sig, kem, record_property) -> None:
    url, evil = relay

    async def scenario() -> None:
        async with _clients(url, tmp_path, ["alice", "bob"], sig, kem) as c:
            evil.tamper_once("HANDSHAKE_INIT", lambda m: [m, m])
            session = await c["alice"].initiate_handshake("bob")
            await _until(lambda: c["bob"].last_incoming_error is not None)
            err = c["bob"].last_incoming_error
            assert isinstance(err, HandshakeError) and err.code == ERR_KEY_CONSUMED_OR_MISSING

            # The replay did not replace or fork Bob's session.
            assert c["bob"].sessions["alice"].session_id == session.session_id
            await c["alice"].send_message("bob", b"still the same session")
            assert (await c["bob"].receive_message(timeout=RECV_TIMEOUT))[1] == b"still the same session"
            record_property("observed", f"replay -> {ERR_KEY_CONSUMED_OR_MISSING}; session unchanged")

    asyncio.run(scenario())


# ---------------------------------------------------------------------------
# A5  Stale timestamp
# ---------------------------------------------------------------------------


@pytest.mark.attack("A5", "HANDSHAKE_INIT with a stale timestamp", "+/-5 minute window; timestamp is signed")
def test_A5_stale_init_is_rejected_and_cannot_be_restamped(relay, tmp_path, sig, kem, record_property) -> None:
    url, _ = relay

    async def scenario() -> None:
        async with _clients(url, tmp_path, ["alice", "bob"], sig, kem) as c:
            alice, bob = c["alice"], c["bob"]
            bundle = await alice.fetch_bundle("bob")
            alice.keystore.pin_or_verify_contact("bob", bundle["dsa_pk"])
            # An INIT recorded 10 minutes ago and held back by the attacker.
            stale, _ = initiate("alice", bytes(alice.keystore.dsa_sk), bundle, kem, sig, now=int(time.time()) - 600)

            await alice.transport.send(stale)
            await _until(lambda: bob.last_incoming_error is not None)
            assert bob.last_incoming_error.code == ERR_TIMESTAMP_OUT_OF_RANGE

            # Rewriting the timestamp to look fresh breaks Alice's signature instead.
            bob.last_incoming_error = None
            await alice.transport.send(dict(stale, timestamp=int(time.time())))
            await _until(lambda: bob.last_incoming_error is not None)
            assert bob.last_incoming_error.code == ERR_INVALID_SIGNATURE

            # Rejected before decapsulation: Bob's one-time key was not burned.
            assert bundle["key_id"] in bob.keystore.prekey_pool()
            assert "alice" not in bob.sessions
            record_property(
                "observed",
                f"stale -> {ERR_TIMESTAMP_OUT_OF_RANGE}; re-stamped -> {ERR_INVALID_SIGNATURE}; prekey kept",
            )

    asyncio.run(scenario())


# ---------------------------------------------------------------------------
# A6  Spoofed sender
# ---------------------------------------------------------------------------


@pytest.mark.attack("A6", "Authenticated user sends frames claiming another sender", "Relay binds sender to the authenticated account")
def test_A6_relay_rejects_spoofed_sender(relay, tmp_path, sig, kem, record_property) -> None:
    url, _ = relay

    async def scenario() -> None:
        async with _clients(url, tmp_path, ["alice", "bob", "mallory"], sig, kem) as c:
            mallory = c["mallory"]
            fake_data = build_data(
                session_id=os.urandom(16),
                sender="alice",
                receiver="bob",
                group_id=None,
                counter=1,
                nonce=os.urandom(12),
                ciphertext_tag=os.urandom(48),
            )
            await mallory.transport.send(fake_data)
            alert = await asyncio.wait_for(mallory.security_alerts.get(), timeout=RECV_TIMEOUT)
            assert alert[:2] == ("relay", ERR_SENDER_MISMATCH)

            bundle = await mallory.fetch_bundle("bob")
            fake_init, _ = initiate("alice", bytes(mallory.keystore.dsa_sk), bundle, kem, sig)
            await mallory.transport.send(fake_init)
            alert = await asyncio.wait_for(mallory.security_alerts.get(), timeout=RECV_TIMEOUT)
            assert alert[:2] == ("relay", ERR_SENDER_MISMATCH)

            assert c["bob"].incoming_data.empty() and c["bob"].last_incoming_error is None
            record_property("observed", f"DATA and INIT -> {ERR_SENDER_MISMATCH} at relay; bob received nothing")

    asyncio.run(scenario())


@pytest.mark.attack("A6", "Compromised relay delivers frames with a spoofed sender", "Client checks ML-DSA signature / session keys")
def test_A6_client_rejects_spoofed_sender_from_compromised_relay(relay, tmp_path, sig, kem, record_property) -> None:
    url, evil = relay

    async def scenario() -> None:
        async with _clients(url, tmp_path, ["alice", "bob", "mallory"], sig, kem) as c:
            await c["alice"].initiate_handshake("bob")
            evil.rewrite = lambda m: [m] if m.get("sender", m.get("from")) == "alice" and m["receiver" if m["type"] == "DATA" else "to"] == "bob" else None

            # 1. A DATA frame "from alice" that mallory encrypted under her own key.
            real = c["alice"].sessions["bob"]
            forged = build_data(
                session_id=real.session_id,
                sender="alice",
                receiver="bob",
                group_id=None,
                counter=real.send_counter + 1,
                nonce=os.urandom(12),
                ciphertext_tag=os.urandom(48),
            )
            await c["mallory"].transport.send(forged)
            await _until(lambda: _rejections(c["bob"], "alice"))
            assert _rejections(c["bob"], "alice") == [ERR_AEAD_TAG_FAILED]

            # 2. A HANDSHAKE_INIT "from alice" signed with mallory's key.
            bundle = await c["mallory"].fetch_bundle("bob")
            fake_init, _ = initiate("alice", bytes(c["mallory"].keystore.dsa_sk), bundle, kem, sig)
            await c["mallory"].transport.send(fake_init)
            await _until(lambda: c["bob"].last_incoming_error is not None)
            assert c["bob"].last_incoming_error.code == ERR_INVALID_SIGNATURE

            await _assert_nothing_delivered(c["bob"])
            record_property("observed", f"DATA -> {ERR_AEAD_TAG_FAILED}; INIT -> {ERR_INVALID_SIGNATURE}")

    asyncio.run(scenario())


# ---------------------------------------------------------------------------
# A7  Wrong-identity ACK
# ---------------------------------------------------------------------------


@pytest.mark.attack("A7", "HANDSHAKE_ACK from the wrong identity", "ACK must come from the expected peer")
def test_A7_ack_from_wrong_identity_is_ignored(relay, tmp_path, sig, kem, record_property) -> None:
    url, evil = relay

    async def scenario() -> None:
        async with _clients(url, tmp_path, ["alice", "bob"], sig, kem) as c:
            evil.tamper_once("HANDSHAKE_ACK", lambda m: [dict(m, **{"from": "mallory"})])
            with pytest.raises(ClientError):
                await c["alice"].initiate_handshake("bob", timeout=2.0)
            assert "bob" not in c["alice"].sessions and "mallory" not in c["alice"].sessions
            record_property("observed", "ACK relabelled as mallory ignored; no session created")

    asyncio.run(scenario())


@pytest.mark.attack("A7", "HANDSHAKE_ACK with a forged key confirmation", "AES-GCM key confirmation bound to the transcript")
def test_A7_ack_with_forged_confirmation_is_rejected(relay, tmp_path, sig, kem, record_property) -> None:
    url, evil = relay

    async def scenario() -> None:
        async with _clients(url, tmp_path, ["alice", "bob"], sig, kem) as c:
            evil.tamper_once(
                "HANDSHAKE_ACK", lambda m: [dict(m, confirmation=os.urandom(len(m["confirmation"])))]
            )
            with pytest.raises(HandshakeError) as exc:
                await c["alice"].initiate_handshake("bob")
            assert exc.value.code == ERR_AEAD_TAG_FAILED
            assert "bob" not in c["alice"].sessions
            record_property("observed", f"{ERR_AEAD_TAG_FAILED}; no session created")

    asyncio.run(scenario())


@pytest.mark.attack("A7", "ACK whose sender field names another user (protocol level)", "finish() checks from/to")
def test_A7_finish_rejects_ack_from_other_identity(sig, kem, record_property) -> None:
    alice_pk, alice_sk = sig.keygen()
    bob_pk, bob_sk = sig.keygen()
    bundle, prekey = create_bundle("bob", kem, sig, bob_pk, bob_sk)
    init_msg, state = initiate("alice", alice_sk, bundle, kem, sig)
    ack, _ = respond("bob", init_msg, alice_pk, {prekey.key_id: prekey}, kem, sig)

    with pytest.raises(HandshakeError) as exc:
        finish(state, dict(ack, **{"from": "mallory"}))
    assert exc.value.code == ERR_SENDER_MISMATCH
    record_property("observed", ERR_SENDER_MISMATCH)


# ---------------------------------------------------------------------------
# A8  Frames from a different session
# ---------------------------------------------------------------------------


@pytest.mark.attack("A8", "DATA relabelled with an unknown session_id", "Receiver only accepts its own sessions")
def test_A8_unknown_session_id_is_rejected(relay, tmp_path, sig, kem, record_property) -> None:
    url, evil = relay

    async def scenario() -> None:
        async with _clients(url, tmp_path, ["alice", "bob"], sig, kem) as c:
            await c["alice"].initiate_handshake("bob")
            evil.tamper_once("DATA", lambda m: [dict(m, session_id=os.urandom(16))])
            await c["alice"].send_message("bob", b"hello")
            await _until(lambda: _rejections(c["bob"], "alice"))
            assert _rejections(c["bob"], "alice") == ["ERR_UNKNOWN_SESSION"]
            await _assert_nothing_delivered(c["bob"])
            record_property("observed", "ERR_UNKNOWN_SESSION; not delivered")

    asyncio.run(scenario())


@pytest.mark.attack("A8", "DATA from the new session relabelled as the previous session", "session_id is in the AAD; keys differ per session")
def test_A8_cross_session_relabel_is_rejected(relay, tmp_path, sig, kem, record_property) -> None:
    url, evil = relay

    async def scenario() -> None:
        async with _clients(url, tmp_path, ["alice", "bob"], sig, kem) as c:
            old = await c["alice"].initiate_handshake("bob")
            new = await c["alice"].initiate_handshake("bob")  # rekey: bob keeps old briefly
            assert old.session_id != new.session_id
            await _until(lambda: c["bob"].sessions["alice"].session_id == new.session_id)
            assert old.session_id in c["bob"]._old_sessions

            evil.tamper_once("DATA", lambda m: [dict(m, session_id=old.session_id)])
            await c["alice"].send_message("bob", b"meant for the new session")
            await _until(lambda: _rejections(c["bob"], "alice"))
            assert _rejections(c["bob"], "alice") == [ERR_AEAD_TAG_FAILED]
            await _assert_nothing_delivered(c["bob"])
            record_property("observed", f"{ERR_AEAD_TAG_FAILED}; not delivered")

    asyncio.run(scenario())


# ---------------------------------------------------------------------------
# G1  Group context (Phase 5 requirement, re-checked under attack)
# ---------------------------------------------------------------------------


@pytest.mark.attack("G1", "Group message replayed into a different group", "group_id is in the AAD")
def test_G1_group_message_moved_to_another_group_is_rejected(relay, tmp_path, sig, kem, record_property) -> None:
    url, evil = relay

    async def scenario() -> None:
        async with _clients(url, tmp_path, ["alice", "bob", "carol"], sig, kem) as c:
            await c["alice"].create_group("board", ["bob", "carol"])
            await c["alice"].create_group("party", ["bob"])
            await _until(lambda: {"board", "party"} <= set(c["bob"].groups))

            def move_to_party(msg):
                if msg["type"] == "DATA" and msg["group_id"] == "board" and msg["receiver"] == "bob":
                    evil.rewrite = None
                    return [dict(msg, group_id="party")]
                return None

            evil.rewrite = move_to_party
            await c["alice"].send_group_message("board", b"board-only: merger on friday")
            assert (await c["carol"].receive_message(timeout=RECV_TIMEOUT))[1] == b"board-only: merger on friday"
            await _until(lambda: _rejections(c["bob"], "alice"))
            assert _rejections(c["bob"], "alice") == [ERR_AEAD_TAG_FAILED]
            await _assert_nothing_delivered(c["bob"])
            record_property("observed", f"{ERR_AEAD_TAG_FAILED}; not shown in 'party'")

    asyncio.run(scenario())
