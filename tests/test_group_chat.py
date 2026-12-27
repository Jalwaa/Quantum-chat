"""Phase 5 (Days 20-22) end-to-end group chat tests against the real relay server.

Pairwise fan-out with 3, 5 and 10 clients; membership removal; admin-only changes;
forged membership rejected by clients; and fan-out metrics for Experiment E.
"""

from __future__ import annotations

import asyncio
import contextlib
import socket
import threading
import time
from pathlib import Path

import pytest
import uvicorn

from client import ClientConfig, QuantumChatClient
from client.client import GroupEvent
from client.transport import ClientError
from crypto.kem.mlkem import MLKEMProvider
from crypto.signatures.mldsa import MLDSA65
from protocol.errors import ERR_INVALID_SIGNATURE, ERR_UNAUTHORIZED_GROUP_OP
from protocol.group import GroupError, sign_group_op
from protocol.keystore import ClientKeyStore
from protocol.messages import build_group_change
from server.config import ServerConfig
from server.main import create_app

RECV_TIMEOUT = 10.0


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture()
def live_relay(tmp_path: Path):
    port = _find_free_port()
    cfg = ServerConfig(
        database_url=f"sqlite:///{tmp_path / 'groups_e2e.db'}",
        fetch_rate_limit_max=1000,
        fetch_rate_limit_window_seconds=60.0,
        low_key_threshold=1,
    )
    app = create_app(cfg)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 5.0
    while not server.started:
        if time.monotonic() > deadline:
            raise AssertionError("relay did not start")
        time.sleep(0.02)
    try:
        yield f"ws://127.0.0.1:{port}/ws"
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
async def _clients(ws_url: str, tmp_path: Path, names: list[str], sig: MLDSA65, kem: MLKEMProvider):
    cfg = ClientConfig(url=ws_url, connect_timeout=5.0, auth_timeout=5.0, io_timeout=RECV_TIMEOUT)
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
            client = QuantumChatClient(cfg, store, kem=kem, sig=sig)
            await client.connect(register=True)
            clients[name] = client
        yield clients
    finally:
        for client in clients.values():
            await client.close()


async def _next_event(client: QuantumChatClient) -> GroupEvent:
    return await asyncio.wait_for(client.group_events.get(), timeout=RECV_TIMEOUT)


async def _assert_nothing_received(client: QuantumChatClient, wait: float = 1.5) -> None:
    with pytest.raises(ClientError):
        await client.receive_message(timeout=wait)


@pytest.mark.parametrize("group_size", [3, 5, 10])
def test_pairwise_fanout_reaches_every_member(live_relay, tmp_path, sig, kem, group_size: int) -> None:
    names = [f"user{i:02d}" for i in range(group_size)]
    admin, others = names[0], names[1:]

    async def scenario() -> None:
        async with _clients(live_relay, tmp_path, names, sig, kem) as c:
            state = await c[admin].create_group("team", others)
            assert state.members == frozenset(names) and state.epoch == 0

            # Every member verifies the admin-signed CREATE and learns the full member list.
            for name in others:
                event = await _next_event(c[name])
                assert (event.op_type, event.group_id, event.admin_id) == ("GROUP_CREATE", "team", admin)
                assert set(event.members) == set(names)

            report = await c[admin].send_group_message("team", b"hello team")
            assert sorted(report.recipients) == sorted(others)  # N-1 copies, never to self
            assert not report.failed

            for name in others:
                peer, plaintext, group_id = await c[name].receive_message(timeout=RECV_TIMEOUT)
                assert (peer, plaintext, group_id) == (admin, b"hello team", "team")

            # Any member (not only the admin) can post to the group.
            poster = others[0]
            await c[poster].send_group_message("team", b"reply from a member")
            for name in [admin, *others[1:]]:
                peer, plaintext, group_id = await c[name].receive_message(timeout=RECV_TIMEOUT)
                assert (peer, plaintext, group_id) == (poster, b"reply from a member", "team")

            # Day 22 metrics: with sessions now warm, one fan-out sends N-1 packets at once.
            warm = await c[admin].send_group_message("team", b"metrics run")
            assert len(warm.sent_now) == group_size - 1 and not warm.queued
            assert warm.wire_bytes > 0 and warm.elapsed_seconds > 0
            group_metrics = [m for m in c[admin].message_metrics if m.group_id == "team" and m.direction == "sent"]
            assert len(group_metrics) >= group_size - 1

    asyncio.run(scenario())


@pytest.mark.attack("G2", "Removed member tries to read or post to the group", "Fan-out excludes them; relay refuses non-member group DATA")
def test_removed_member_cannot_read_new_messages(live_relay, tmp_path, sig, kem, record_property) -> None:
    async def scenario() -> None:
        async with _clients(live_relay, tmp_path, ["alice", "bob", "carol"], sig, kem) as c:
            await c["alice"].create_group("proj", ["bob", "carol"])
            for name in ("bob", "carol"):
                await _next_event(c[name])

            await c["alice"].send_group_message("proj", b"before removal")
            for name in ("bob", "carol"):
                assert (await c[name].receive_message(timeout=RECV_TIMEOUT))[1] == b"before removal"

            state = await c["alice"].remove_group_member("proj", "carol")
            assert state.members == frozenset({"alice", "bob"}) and state.epoch == 1

            bob_event = await _next_event(c["bob"])
            assert bob_event.op_type == "GROUP_REMOVE" and bob_event.member_id == "carol"
            carol_event = await _next_event(c["carol"])
            assert not carol_event.local_is_member
            assert "proj" not in c["carol"].groups

            report = await c["alice"].send_group_message("proj", b"after removal")
            assert report.recipients == ("bob",)
            assert (await c["bob"].receive_message(timeout=RECV_TIMEOUT))[1] == b"after removal"
            await _assert_nothing_received(c["carol"])

            # carol still has a pairwise session with alice, but the relay refuses to route
            # group traffic from a non-member, so alice never receives it.
            await c["carol"].send_message("alice", b"sneaky", group_id="proj")
            relay_error = await asyncio.wait_for(c["carol"].security_alerts.get(), timeout=RECV_TIMEOUT)
            assert relay_error[:2] == ("relay", ERR_UNAUTHORIZED_GROUP_OP)
            await _assert_nothing_received(c["alice"])
            record_property("observed", f"no copy sent to carol; her group DATA -> {ERR_UNAUTHORIZED_GROUP_OP}")

    asyncio.run(scenario())


def test_only_admin_can_change_membership(live_relay, tmp_path, sig, kem) -> None:
    async def scenario() -> None:
        async with _clients(live_relay, tmp_path, ["alice", "bob", "carol", "dave"], sig, kem) as c:
            await c["alice"].create_group("proj", ["bob", "carol"])
            await _next_event(c["bob"])

            # The client refuses locally...
            with pytest.raises(GroupError) as local:
                await c["bob"].add_group_member("proj", "dave")
            assert local.value.code == ERR_UNAUTHORIZED_GROUP_OP

            # ...and the relay refuses a hand-crafted op signed by bob claiming to be admin.
            unsigned = {
                "type": "GROUP_ADD",
                "group_id": "proj",
                "epoch": 1,
                "admin_id": "bob",
                "member_id": "dave",
                "members": ["alice", "bob", "carol", "dave"],
            }
            forged = build_group_change(
                "GROUP_ADD", "proj", 1, "bob", "dave", unsigned["members"],
                sign_group_op(unsigned, bytes(c["bob"].keystore.dsa_sk), sig),
            )
            with pytest.raises(ClientError) as remote:
                await c["bob"]._submit_group_op(forged, timeout=5.0)
            assert remote.value.code == ERR_UNAUTHORIZED_GROUP_OP
            assert c["alice"].groups["proj"].members == frozenset({"alice", "bob", "carol"})

    asyncio.run(scenario())


def test_client_rejects_membership_change_not_signed_by_admin(live_relay, tmp_path, sig, kem) -> None:
    """A malicious relay injects a GROUP_ADD adding its own account; members reject it."""

    async def scenario() -> None:
        async with _clients(live_relay, tmp_path, ["alice", "bob", "carol"], sig, kem) as c:
            await c["alice"].create_group("proj", ["bob", "carol"])
            await _next_event(c["bob"])

            mallory_pk, mallory_sk = sig.keygen()
            unsigned = {
                "type": "GROUP_ADD",
                "group_id": "proj",
                "epoch": 1,
                "admin_id": "alice",
                "member_id": "mallory",
                "members": ["alice", "bob", "carol", "mallory"],
            }
            injected = build_group_change(
                "GROUP_ADD", "proj", 1, "alice", "mallory", unsigned["members"],
                sign_group_op(unsigned, mallory_sk, sig),  # not alice's key
            )
            c["bob"]._on_group_op(injected)

            assert c["bob"].groups["proj"].members == frozenset({"alice", "bob", "carol"})
            assert ("proj", 1, ERR_INVALID_SIGNATURE) in c["bob"].rejected_group_ops
            alert = await asyncio.wait_for(c["bob"].security_alerts.get(), timeout=RECV_TIMEOUT)
            assert alert[0] == "alice" and alert[1] == ERR_INVALID_SIGNATURE

            # Defence in depth: even an authenticated group message from a non-member
            # (e.g. relayed by a malicious server) is dropped by the client.
            c["bob"]._deliver_group_message("mallory", 7, b"let me in", "proj")
            assert ("mallory", 7, ERR_UNAUTHORIZED_GROUP_OP) in c["bob"].rejected_messages
            await _assert_nothing_received(c["bob"], wait=0.5)

    asyncio.run(scenario())


def test_cli_group_commands(live_relay, tmp_path, sig, kem) -> None:
    from client import QuantumChatCLI

    async def scenario() -> None:
        async with _clients(live_relay, tmp_path, ["alice", "bob", "carol"], sig, kem) as c:
            out = {name: [] for name in c}
            cli = {name: QuantumChatCLI(client, output_fn=out[name].append) for name, client in c.items()}
            for name in cli:
                cli[name].running = True
            loops = [
                asyncio.create_task(cli[name]._incoming_loop()) for name in cli
            ] + [asyncio.create_task(cli[name]._group_events_loop()) for name in cli]

            async def wait_for_line(name: str, text: str) -> None:
                deadline = time.monotonic() + RECV_TIMEOUT
                while not any(text in line for line in out[name]):
                    assert time.monotonic() < deadline, f"{name} never printed {text!r}: {out[name]}"
                    await asyncio.sleep(0.05)

            try:
                await cli["alice"].handle_line("/group create proj bob carol")
                assert cli["alice"].active_group == "proj"
                await wait_for_line("bob", "alice created 'proj' with alice, bob, carol")

                await cli["alice"].handle_line("hello group")
                await wait_for_line("bob", "[proj] alice: hello group")
                await wait_for_line("carol", "[proj] alice: hello group")
                # The sender sees their own message in the same group-log format.
                assert "[proj] you: hello group" in out["alice"]
                # The admin's own create is announced once, not again via the relay echo.
                assert sum("proj" in line and "reated" in line for line in out["alice"]) == 1

                await cli["bob"].handle_line("/group open proj")
                await cli["bob"].handle_line("hi from bob")
                await wait_for_line("alice", "[proj] bob: hi from bob")

                await cli["bob"].handle_line("/group remove proj carol")
                await wait_for_line("bob", "[group error]")

                await cli["alice"].handle_line("/group remove proj carol")
                await wait_for_line("carol", "alice removed you from 'proj'")
                await cli["alice"].handle_line("/group members proj")
                await wait_for_line("alice", "'proj' (epoch 1, admin alice): alice, bob")
            finally:
                for task in loops:
                    task.cancel()
                await asyncio.gather(*loops, return_exceptions=True)

    asyncio.run(scenario())


def test_concurrent_identity_fetches_for_same_peer_share_one_request(live_relay, tmp_path, sig, kem) -> None:
    """A group op and an incoming handshake can fetch the same admin's identity at once."""

    async def scenario() -> None:
        async with _clients(live_relay, tmp_path, ["alice", "bob"], sig, kem) as c:
            first, second = await asyncio.gather(
                c["bob"].fetch_identity("alice", timeout=5.0),
                c["bob"].fetch_identity("alice", timeout=5.0),
            )
            assert first["dsa_pk"] == second["dsa_pk"] == c["alice"].keystore.dsa_pk

    asyncio.run(scenario())
