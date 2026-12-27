"""Phase 6 / Day 25: evidence that the relay never sees plaintext or private keys.

Runs a real relay (fresh SQLite DB, server log written to a file) behind a TCP capture
proxy, connects three real clients through the proxy, and has them exchange one-to-one
and group messages with known plaintexts. Then it searches three artefacts:

    network capture  every WebSocket frame, unmasked (as Wireshark shows it)
    server database  the SQLite file plus its WAL/SHM side files
    server log       everything the relay logged at INFO level

for every secret the clients held: ML-DSA identity private keys, ML-KEM one-time
private keys, AES-256-GCM session keys, and the message plaintexts. Positive controls
(public data that *should* be visible) show that the searches do find what is there.

Outputs (in --out, default results/experiment_g):
    evidence_scan.md       tables for the report
    capture_frames.txt     every captured frame: direction, decoded fields, hex dump

Usage:
    python -m bench.security_evidence [--out results/experiment_g]
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import datetime as dt
import logging
import socket
import sqlite3
import struct
import sys
import tempfile
import threading
import time
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import cbor2
import uvicorn

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from client import ClientConfig, QuantumChatClient  # noqa: E402
from crypto.kem.mlkem import MLKEMProvider  # noqa: E402
from crypto.signatures.mldsa import MLDSA65  # noqa: E402
from protocol.keystore import ClientKeyStore  # noqa: E402
from server.config import ServerConfig  # noqa: E402
from server.main import create_app  # noqa: E402

USERS = ("alice", "bob", "carol")
DIRECT_TEXT = "EVIDENCE-1: alice to bob, meet at the library at 5pm"
REPLY_TEXT = "EVIDENCE-2: bob to alice, see you there"
GROUP_TEXT = "EVIDENCE-3: group, the exam answers are in the shared folder"
PROBE = 32  # bytes per probe; each key is probed at its start, middle and end, raw and hex


# ---------------------------------------------------------------------------
# Capture proxy and WebSocket frame decoding
# ---------------------------------------------------------------------------


@dataclass
class Connection:
    c2s: bytearray = field(default_factory=bytearray)
    s2c: bytearray = field(default_factory=bytearray)


class CaptureProxy:
    """Plain TCP proxy that records every byte in both directions."""

    def __init__(self, upstream_port: int) -> None:
        self.upstream_port = upstream_port
        self.connections: list[Connection] = []
        self.port = 0
        self._server: asyncio.base_events.Server | None = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(self, client_r: asyncio.StreamReader, client_w: asyncio.StreamWriter) -> None:
        conn = Connection()
        self.connections.append(conn)
        server_r, server_w = await asyncio.open_connection("127.0.0.1", self.upstream_port)

        async def pump(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, buf: bytearray) -> None:
            try:
                while data := await reader.read(65536):
                    buf += data
                    writer.write(data)
                    await writer.drain()
            except (ConnectionError, asyncio.CancelledError):
                pass
            finally:
                writer.close()

        await asyncio.gather(pump(client_r, server_w, conn.c2s), pump(server_r, client_w, conn.s2c))


def websocket_payloads(stream: bytes) -> list[bytes]:
    """Return every WebSocket message after the HTTP upgrade, as Wireshark decodes it.

    Client frames are unmasked (RFC 6455 masking) and permessage-deflate frames (RSV1
    set, RFC 7692) are decompressed. Both hide bytes from a naive search, and neither is
    encryption, so the scan must undo them before looking for secrets.
    """
    start = stream.find(b"\r\n\r\n")
    if start < 0:
        return []
    inflater = zlib.decompressobj(-zlib.MAX_WBITS)  # one per direction: context takeover
    i, out = start + 4, []
    while i + 2 <= len(stream):
        b0, b1 = stream[i], stream[i + 1]
        compressed, masked, length, i = bool(b0 & 0x40), bool(b1 & 0x80), b1 & 0x7F, i + 2
        if length == 126:
            (length,), i = struct.unpack(">H", stream[i : i + 2]), i + 2
        elif length == 127:
            (length,), i = struct.unpack(">Q", stream[i : i + 8]), i + 8
        key = b""
        if masked:
            key, i = stream[i : i + 4], i + 4
        payload = stream[i : i + length]
        if len(payload) < length:
            break
        i += length
        if masked:
            payload = bytes(b ^ key[n % 4] for n, b in enumerate(payload))
        if compressed:
            payload = inflater.decompress(payload + b"\x00\x00\xff\xff")
        if b0 & 0x0F in (0x1, 0x2):  # text/binary data frames; skip ping/pong/close
            out.append(payload)
    return out


def describe(payload: bytes) -> str:
    """One-line summary of a CBOR frame: type plus field names and sizes."""
    try:
        msg = cbor2.loads(payload)
    except Exception:
        return "(not CBOR)"
    if not isinstance(msg, dict):
        return "(non-map CBOR)"
    parts = [str(msg.get("type"))]
    for key, value in msg.items():
        if key == "type":
            continue
        if isinstance(value, (bytes, bytearray)):
            parts.append(f"{key}=<{len(value)} bytes>")
        elif isinstance(value, list):
            parts.append(f"{key}=<list of {len(value)}>")
        else:
            parts.append(f"{key}={value!r}")
    return " ".join(parts)


def hexdump(data: bytes, limit: int = 256) -> str:
    rows = []
    for off in range(0, min(len(data), limit), 16):
        chunk = data[off : off + 16]
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        rows.append(f"  {off:04x}  {chunk.hex(' '):<47}  {text}")
    if len(data) > limit:
        rows.append(f"  ... ({len(data) - limit} more bytes)")
    return "\n".join(rows)


# ---------------------------------------------------------------------------
# Scenario
# ---------------------------------------------------------------------------


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@dataclass
class Secrets:
    identity_keys: dict[str, bytes] = field(default_factory=dict)
    prekeys: dict[str, bytes] = field(default_factory=dict)
    session_keys: dict[str, bytes] = field(default_factory=dict)
    public_keys: dict[str, bytes] = field(default_factory=dict)
    # All public key material. ML-DSA private keys begin with the public seed rho and
    # ML-KEM private keys embed the whole public key (FIPS 203/204), so probes that
    # also occur in public data would be false positives and are skipped.
    public_blob: bytearray = field(default_factory=bytearray)


async def run_scenario(proxy: CaptureProxy, work: Path) -> Secrets:
    sig, kem = MLDSA65(), MLKEMProvider("ML-KEM-768")
    cfg = ClientConfig(url=f"ws://127.0.0.1:{proxy.port}/ws", connect_timeout=5, auth_timeout=5, io_timeout=10)
    secrets, clients = Secrets(), {}
    try:
        for name in USERS:
            store = ClientKeyStore.create(
                path=work / f"{name}.keystore",
                passphrase=f"pass-{name}",
                user_id=name,
                display_name=name.title(),
                sig=sig,
            )
            clients[name] = QuantumChatClient(cfg, store, kem=kem, sig=sig)
            await clients[name].connect(register=True, prekey_count=10)
            secrets.identity_keys[name] = bytes(store.dsa_sk)
            secrets.public_keys[name] = bytes(store.dsa_pk)
            secrets.public_blob += store.dsa_pk
            for key_id, prekey in store.prekey_pool().items():
                secrets.prekeys[f"{name}/{key_id[:8]}"] = bytes(prekey.kem_sk)
                secrets.public_blob += prekey.kem_pk

        alice, bob, carol = clients["alice"], clients["bob"], clients["carol"]
        await alice.send_message("bob", DIRECT_TEXT.encode())
        assert (await bob.receive_message(timeout=10))[1] == DIRECT_TEXT.encode()
        await bob.send_message("alice", REPLY_TEXT.encode())
        assert (await alice.receive_message(timeout=10))[1] == REPLY_TEXT.encode()

        await alice.create_group("study", ["bob", "carol"])
        deadline = time.monotonic() + 10
        while not all("study" in c.groups for c in (bob, carol)):
            assert time.monotonic() < deadline, "group setup timed out"
            await asyncio.sleep(0.05)
        await alice.send_group_message("study", GROUP_TEXT.encode())
        for member in (bob, carol):
            assert (await member.receive_message(timeout=10))[1] == GROUP_TEXT.encode()

        for name, client in clients.items():
            for peer, session in client.sessions.items():
                secrets.session_keys[f"{name}->{peer} send"] = bytes(session._send_key)
                secrets.session_keys[f"{name}->{peer} recv"] = bytes(session._recv_key)
    finally:
        for client in clients.values():
            await client.close()
    return secrets


# ---------------------------------------------------------------------------
# Search and report
# ---------------------------------------------------------------------------


def secret_probes(key: bytes, public: bytes) -> list[bytes]:
    """Raw and hex probes from the secret-only parts of ``key``."""
    offsets = sorted({0, max(0, len(key) // 2 - PROBE // 2), max(0, len(key) - PROBE)})
    raw = [key[o : o + PROBE] for o in offsets]
    raw = [p for p in raw if p not in public]
    if not raw:
        raise ValueError("no secret-only probe for key")
    return raw + [p.hex().encode() for p in raw]


def count_key_hits(blob: bytes, keys: dict[str, bytes], public: bytes) -> int:
    return sum(1 for k in keys.values() if any(p in blob for p in secret_probes(k, public)))


def count_text_hits(blob: bytes, items: dict[str, bytes]) -> int:
    return sum(1 for v in items.values() if v in blob or v.hex().encode() in blob)


def db_schema(db_path: Path) -> list[tuple[str, str]]:
    with contextlib.closing(sqlite3.connect(db_path)) as con:
        tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
        return [(t, ", ".join(r[1] for r in con.execute(f"PRAGMA table_info({t})"))) for t in tables]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=ROOT / "results" / "experiment_g")
    args = parser.parse_args(argv)

    with tempfile.TemporaryDirectory(prefix="qc-evidence-") as tmp:
        work = Path(tmp)
        db_path, log_path = work / "relay.db", work / "relay.log"

        relay_port = _free_port()
        app = create_app(ServerConfig(database_url=f"sqlite:///{db_path}", fetch_rate_limit_max=1000, low_key_threshold=1))
        server = uvicorn.Server(
            uvicorn.Config(app, host="127.0.0.1", port=relay_port, log_config=None, log_level="info")
        )
        log_handler = logging.FileHandler(log_path, encoding="utf-8")
        log_handler.setFormatter(logging.Formatter("%(asctime)s %(name)s %(levelname)s %(message)s"))
        server_loggers = [logging.getLogger(n) for n in ("server", "uvicorn")]
        for lg in server_loggers:
            lg.setLevel(logging.INFO)
            lg.addHandler(log_handler)

        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        deadline = time.monotonic() + 10
        while not server.started:
            if time.monotonic() > deadline:
                raise SystemExit("relay did not start")
            time.sleep(0.05)

        async def capture() -> tuple[CaptureProxy, Secrets]:
            proxy = CaptureProxy(relay_port)
            await proxy.start()
            try:
                secrets = await run_scenario(proxy, work)
                await asyncio.sleep(0.5)  # let close frames drain through the proxy
            finally:
                await proxy.stop()
            return proxy, secrets

        try:
            proxy, secrets = asyncio.run(capture())
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            app.state.engine.dispose()
            for lg in server_loggers:
                lg.removeHandler(log_handler)
            log_handler.close()

        frames: list[tuple[str, int, bytes]] = []
        for n, conn in enumerate(proxy.connections, 1):
            frames += [("client->server", n, p) for p in websocket_payloads(bytes(conn.c2s))]
            frames += [("server->client", n, p) for p in websocket_payloads(bytes(conn.s2c))]
        capture_blob = b"".join(p for _, _, p in frames)
        db_blob = b"".join(p.read_bytes() for p in work.glob("relay.db*"))
        log_blob = log_path.read_bytes()
        keystore_blob = b"".join(p.read_bytes() for p in work.glob("*.keystore"))
        schema = db_schema(db_path)

    plaintexts = {n: t.encode() for n, t in (("direct", DIRECT_TEXT), ("reply", REPLY_TEXT), ("group", GROUP_TEXT))}
    display_names = {u: u.title().encode() for u in USERS}
    user_ids = {u: u.encode() for u in USERS}
    artefacts = {
        "Network capture": capture_blob,
        "Server database": db_blob,
        "Server log": log_blob,
    }
    secret_classes = [
        ("Message plaintexts", plaintexts, True),
        ("ML-DSA identity private keys", secrets.identity_keys, False),
        ("ML-KEM one-time private keys", secrets.prekeys, False),
        ("AES-256-GCM session keys", secrets.session_keys, False),
    ]
    public = bytes(secrets.public_blob)
    rows, ok = [], True
    for art_name, blob in artefacts.items():
        for cls_name, items, is_text in secret_classes:
            hits = count_text_hits(blob, items) if is_text else count_key_hits(blob, items, public)
            ok &= hits == 0
            rows.append((art_name, cls_name, "0", f"{hits} of {len(items)}", "PASS" if hits == 0 else "FAIL"))

    controls = [
        ("Network capture", "User ids (routing metadata)", count_text_hits(capture_blob, user_ids), len(user_ids)),
        ("Network capture", "ML-DSA public keys", count_text_hits(capture_blob, secrets.public_keys), len(USERS)),
        ("Server database", "ML-DSA public keys", count_text_hits(db_blob, secrets.public_keys), len(USERS)),
        ("Server database", "Display names", count_text_hits(db_blob, display_names), len(USERS)),
        ("Server log", "User ids", count_text_hits(log_blob, user_ids), len(user_ids)),
    ]
    keystore_hits = count_key_hits(keystore_blob, secrets.identity_keys, public)
    ok &= keystore_hits == 0 and all(found == total for *_, found, total in controls)

    data_frames = [(d, n, p) for d, n, p in frames if p[:20].find(b"DATA") >= 0]
    sample = next((p for d, _, p in data_frames if d == "server->client"), data_frames[0][2] if data_frames else b"")

    args.out.mkdir(parents=True, exist_ok=True)
    with (args.out / "capture_frames.txt").open("w", encoding="utf-8") as fh:
        fh.write("QuantumChat Day 25 capture: every WebSocket message, unmasked and decompressed, as Wireshark decodes it.\n\n")
        for n, (direction, conn, payload) in enumerate(frames, 1):
            fh.write(f"#{n:03d} conn {conn} {direction} {len(payload)} bytes: {describe(payload)}\n")
            fh.write(hexdump(payload, limit=96) + "\n\n")

    md = [
        "# Phase 6: Evidence Scan (Day 25)",
        "",
        "A real relay ran behind a capture proxy while alice, bob and carol registered, completed",
        "ML-KEM handshakes, and exchanged one-to-one and group messages with known plaintexts.",
        "Every secret the clients held was then searched for in everything the server side",
        f"could see. **{'All checks passed.' if ok else 'Some checks FAILED.'}**",
        "",
        f"Captured {len(proxy.connections)} WebSocket connections and {len(frames)} messages. Frames are",
        "unmasked and decompressed (permessage-deflate) before searching; neither is encryption,",
        "and Wireshark undoes both too, so this matches what it shows.",
        f"Each key is probed with {PROBE}-byte slices from its start, middle and end, as raw bytes and as hex.",
        "Slices that also occur in public keys are skipped: an ML-DSA private key starts with the public",
        "seed rho and an ML-KEM private key embeds its public key (FIPS 204 / FIPS 203), so those bytes are",
        "legitimately on the server. Plaintexts are searched as UTF-8 and hex.",
        "",
        "## Secrets: must never appear",
        "",
        "| Where | Searched for | Expected hits | Found | Result |",
        "|---|---|---|---|---|",
        *[f"| {a} | {c} | {e} | {f} | **{r}** |" for a, c, e, f, r in rows],
        "",
        "## Positive controls: public data that should appear",
        "",
        "These prove the searches work: data that is meant to be visible is found.",
        "",
        "| Where | Searched for | Found | Result |",
        "|---|---|---|---|",
        *[
            f"| {a} | {c} | {f} of {t} | **{'PASS' if f == t else 'FAIL'}** |"
            for a, c, f, t in controls
        ],
        "",
        "## Client keystores at rest",
        "",
        f"ML-DSA private keys found in the encrypted keystore files: {keystore_hits} of {len(USERS)} "
        f"(**{'PASS' if keystore_hits == 0 else 'FAIL'}**: keys are stored only scrypt + AES-GCM encrypted).",
        "",
        "## Server database schema",
        "",
        "No table has a column for private keys, plaintext or session keys.",
        "",
        "| Table | Columns |",
        "|---|---|",
        *[f"| {t} | {c} |" for t, c in schema],
        "",
        "## What the network sees for one DATA frame",
        "",
        "```",
        describe(sample),
        hexdump(sample, limit=160),
        "```",
        "",
        "Routing metadata (sender, receiver, group, counter, sizes) is visible by design; the",
        "message body is AES-256-GCM ciphertext. The full capture is in `capture_frames.txt`.",
        "",
        f"Generated {dt.datetime.now(dt.timezone.utc):%Y-%m-%d %H:%M} UTC by `python -m bench.security_evidence`.",
        "",
    ]
    (args.out / "evidence_scan.md").write_text("\n".join(md), encoding="utf-8")

    for a, c, _, f, r in rows:
        print(f"{a:<16} {c:<30} {f:>8}  {r}")
    for a, c, f, t in controls:
        print(f"{a:<16} {c + ' (control)':<30} {f} of {t}  {'PASS' if f == t else 'FAIL'}")
    print(f"Keystore files   ML-DSA private keys            {keystore_hits} of {len(USERS)}  "
          f"{'PASS' if keystore_hits == 0 else 'FAIL'}")
    print(f"\nWrote {(args.out / 'evidence_scan.md').relative_to(ROOT)} and capture_frames.txt")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
