"""Compare complete client requests with the original ELF on local test peers.

Only the test process runs the external reference binary through QEMU.
"""

import asyncio
import base64
import ssl
import struct
import tempfile
from pathlib import Path

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived as H2Data
from h2.events import RequestReceived

from tools.interop.common import new_credentials

from . import compile_client
from .original import run_original

HOST = "127.0.0.1"
PAGE = (
    b"<link href='/site.css'><script src='assets/../main.js?v=7'></script>"
    b"<img src='a.png'><img src='//other.invalid/ignored.jpg'>"
    b"<link href='/site.css#duplicate'>"
)
AUTH = b"Basic " + base64.b64encode("demo?é:pa=ss/,;:+#@".encode())
SIZES = (1, 99, 100, 201, 1023, 1024, 44, 57, 4096, 127)


def checked_padding(value):
    assert 16 <= len(value) <= 32 and value[16:] == b"X" * (len(value) - 16), value
    assert all(c in b"!\"#$&'()*+,;<>?@" for c in value[:16]), value
    return b"<random>"


class Trace:
    def __init__(self, mode, peek=None):
        self.mode = mode
        self.peek = peek
        self.requests = []
        self.tunnels = {}
        self.failures = []
        self.http1_preambles = asyncio.Semaphore(0)
        self.tls_connections = 0
        self.pairs = {3: asyncio.Event(), 5: asyncio.Event()}

    def headers(self, items, priority=None, sid=None):
        fields = {k.lower(): v for k, v in items}
        target = fields[b":authority"]
        capture = [
            (k, checked_padding(v) if k.lower() == b"padding" else v) for k, v in items
        ]
        self.requests.append((sid, capture, priority))
        if fields[b":method"] == b"CONNECT":
            assert fields[b"proxy-authorization"] == AUTH
            assert fields[b"x-probe"] == b"last" and fields[b"x-extra"] == b"value"
            assert fields[b"padding-type-request"] == b"1, 0"
            if target == b"preamble:0":
                return None, b""
            assert target not in self.tunnels, target
            self.tunnels[target] = bytearray()
            return self.tunnels[target], b""
        assert b"proxy-authorization" not in fields and b"x-probe" not in fields
        path = fields[b":path"]
        return None, (
            (PAGE if self.mode == "resources" else b"plain") if path == b"/" else b""
        )

    def check(self, expected):
        if self.failures:
            raise self.failures[0]
        assert len(self.tunnels) == expected, self.requests
        for index, data in enumerate(self.tunnels.values()):
            pos = 0
            for step, size in enumerate(SIZES):
                if step < 8:
                    length, padding = struct.unpack_from("!HB", data, pos)
                    assert length == size, (length, size)
                    assert size >= 100 or size + padding >= 255
                    pos += 3
                else:
                    padding = 0
                assert (
                    data[pos : pos + size] == bytes([0x30 + step + index * 16]) * size
                )
                pos += size
                assert data[pos : pos + padding] == bytes(padding)
                pos += padding
            assert len(data) == pos


async def relay(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except ConnectionError:
        pass
    finally:
        writer.close()


async def paired_tls(reader, writer, trace, tls_port):
    # The first preamble must finish before the first target is dialed.
    # Later TLS jobs run independently. Hold each subsequent ClientHello
    # until its companion TCP socket arrives, regardless of dial order.
    trace.tls_connections += 1
    number = trace.tls_connections
    try:
        if number in trace.pairs:
            await asyncio.wait_for(trace.pairs[number].wait(), 4)
        elif number - 1 in trace.pairs:
            trace.pairs[number - 1].set()
        upstream, peer = await asyncio.open_connection(HOST, tls_port)
        await asyncio.gather(relay(reader, peer), relay(upstream, writer))
    except Exception as exc:  # noqa: BLE001 - forward callback failures to the test
        trace.failures.append(exc)
        writer.close()


async def http1(reader, writer, trace):
    raw = (await reader.readuntil(b"\r\n\r\n")).split(b"\r\n")
    method, authority, version = raw[0].split()
    assert version == b"HTTP/1.1"
    headers = [(b":method", method), (b":authority", authority)]
    for line in raw[1:-2]:
        key, value = line.split(b":", 1)
        headers.append((key, value.strip()))
    tunnel, _ = trace.headers(headers)
    if tunnel is None:
        if trace.mode == "buffered":
            # Separate the server's header record from data arriving
            # later on the parked connection. Wait to finish CONNECT until
            # the byte has reached the client, well before the next dial.
            await asyncio.sleep(0.12)
            writer.write(b"HTTP/1.1 200 OK\r\nPadding-Type-Reply: 1\r\n\r\n")
            await writer.drain()
            await asyncio.sleep(0.08)
            writer.write(b"x")
            await writer.drain()
            await asyncio.sleep(0.04)
            trace.http1_preambles.release()
            await reader.read()
            return
        trace.http1_preambles.release()
        if trace.mode == "accepted":
            # Extra data and delays belong only to the optional observation.
            if trace.peek and trace.peek[0]:
                await asyncio.sleep(trace.peek[0] / 1000)
            writer.write(b"HTTP/1.1 200 OK\r\nPadding-Type-Reply: 1\r\n\r\n")
            await writer.drain()
            if trace.peek:
                await asyncio.sleep(trace.peek[1] / 1000)
                writer.write(b"x")
                await writer.drain()
            assert not await reader.read(1)
            return
        # Both independent HTTP/1 requests update a shared padding state.
        # Announce the same capability, independent of response arrival.
        writer.write(
            b"HTTP/1.1 403 Forbidden\r\nPadding-Type-Reply: 1\r\nContent-Length: 0\r\n\r\n"
        )
        await writer.drain()
        return
    if trace.peek:
        # Deliver the extra record before the next dial on both clients.
        await asyncio.sleep(0.08)
    if writer.get_extra_info("ssl_object") and trace.mode != "accepted":
        await asyncio.wait_for(trace.http1_preambles.acquire(), 5)
    writer.write(b"HTTP/1.1 200 OK\r\nPadding-Type-Reply: 1\r\n\r\n")
    await writer.drain()
    while data := await reader.read(65536):
        tunnel.extend(data)
        writer.write(data)
        await writer.drain()


async def http2(reader, writer, trace):
    h2 = H2Connection(H2Configuration(client_side=False))
    h2.initiate_connection()
    writer.write(h2.data_to_send())
    streams, waiting = {}, []
    while data := await reader.read(65536):
        for event in h2.receive_data(data):
            if isinstance(event, RequestReceived):
                p = event.priority_updated
                priority = (p.weight, p.depends_on, p.exclusive) if p else None
                stream, body = trace.headers(event.headers, priority, event.stream_id)
                fields = [(b":status", b"200")]
                if stream is not None:
                    streams[event.stream_id] = stream
                    fields.append((b"padding-type-reply", b"1"))
                # Keep asynchronous preambles outstanding until CONNECT.
                # With immediate replies the original SOCKS handshake can
                # let them finish first, changing the active dependency tree.
                if stream is None and event.stream_id != 1:
                    waiting.append((event.stream_id, fields, body))
                    continue
                for sid, headers, content in waiting:
                    h2.send_headers(sid, headers, end_stream=not content)
                    if content:
                        h2.send_data(sid, content, end_stream=True)
                waiting.clear()
                h2.send_headers(
                    event.stream_id, fields, end_stream=stream is None and not body
                )
                if body:
                    h2.send_data(event.stream_id, body, end_stream=True)
            elif isinstance(event, H2Data) and event.data:
                streams[event.stream_id].extend(event.data)
                h2.acknowledge_received_data(
                    event.flow_controlled_length, event.stream_id
                )
                h2.send_data(event.stream_id, event.data)
        writer.write(h2.data_to_send())
        await writer.drain()


class HTTP3(QuicConnectionProtocol):
    def __init__(self, *args, trace, **kwargs):
        super().__init__(*args, **kwargs)
        self.trace, self.h3, self.streams = trace, None, {}

    def quic_event_received(self, event):
        try:
            if isinstance(event, ProtocolNegotiated):
                self.h3 = H3Connection(self._quic)
            if self.h3:
                for message in self.h3.handle_event(event):
                    if isinstance(message, HeadersReceived):
                        stream, body = self.trace.headers(
                            message.headers, sid=message.stream_id
                        )
                        fields = [(b":status", b"200")]
                        if stream is not None:
                            self.streams[message.stream_id] = stream
                            fields.append((b"padding-type-reply", b"1"))
                        self.h3.send_headers(
                            message.stream_id,
                            fields,
                            end_stream=stream is None and not body,
                        )
                        if body:
                            self.h3.send_data(message.stream_id, body, end_stream=True)
                    elif isinstance(message, DataReceived) and message.data:
                        self.streams[message.stream_id].extend(message.data)
                        self.h3.send_data(
                            message.stream_id, message.data, end_stream=False
                        )
        except Exception as exc:  # noqa: BLE001 - forward callback failures to the test
            self.trace.failures.append(exc)
            self.close()


async def compare(probes, root, key, protocol, mode, qemu, *, peek=None):
    trace = None

    async def incoming(reader, writer):
        target = trace
        try:
            if protocol != "http":
                assert (
                    writer.get_extra_info("ssl_object").selected_alpn_protocol()
                    == protocol
                )
            await (http2 if protocol == "h2" else http1)(reader, writer, target)
        except (ConnectionError, ssl.SSLError):
            pass
        except Exception as exc:  # noqa: BLE001 - forward callback failures to the test
            target.failures.append(exc)
        finally:
            writer.close()

    if protocol == "quic":
        cfg = QuicConfiguration(is_client=False, alpn_protocols=["h3"])
        cfg.load_cert_chain(root, key)
        server = await serve(
            HOST,
            0,
            configuration=cfg,
            create_protocol=lambda *a, **kw: HTTP3(*a, trace=trace, **kw),
        )
        port = server._transport.get_extra_info("sockname")[1]
    else:
        ctx = None
        if protocol != "http":
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(root, key)
            ctx.set_alpn_protocols([protocol])
        server = await asyncio.start_server(incoming, HOST, 0, ssl=ctx)
        port = server.sockets[0].getsockname()[1]
    gate = None
    if protocol == "http/1.1" and mode != "accepted":
        tls_port = port
        gate = await asyncio.start_server(
            lambda r, w: paired_tls(r, w, trace, tls_port), HOST, 0
        )
        port = gate.sockets[0].getsockname()[1]
    reports = []
    try:
        for index, binary in enumerate(probes):
            trace = Trace(mode, peek)
            client_protocol = protocol if protocol in ("http", "quic") else "https"
            if index:
                await asyncio.wait_for(
                    run_original(
                        qemu, binary, root, client_protocol, port, mode, SIZES
                    ),
                    55,
                )
            else:
                proc = await asyncio.create_subprocess_exec(
                    binary, client_protocol, str(port), mode, str(root)
                )
                try:
                    await asyncio.wait_for(proc.wait(), 55)
                finally:
                    if proc.returncode is None:
                        proc.kill()
                        await proc.wait()
                assert proc.returncode == 0, (protocol, mode, binary, proc.returncode)
            try:
                trace.check(1 if mode == "resources" else 3)
            except Exception:
                requests = [
                    (sid, dict(items).get(b":authority"), prio)
                    for sid, items, prio in trace.requests
                ]
                print(protocol, mode, Path(binary).name, requests, flush=True)
                raise
            if protocol == "http/1.1" and mode != "accepted":
                # After the first root, two independent TCP connections
                # race to finish TLS. Compare both requests in each pair
                # without asserting which TCP handshake completed first.
                assert trace.tls_connections == 6
                assert dict(trace.requests[0][1])[b":authority"] == b"preamble:0"
                for j in (2, 4):
                    group = trace.requests[j : j + 2]
                    assert (
                        sum(dict(v[1])[b":authority"] == b"preamble:0" for v in group)
                        == 1
                    )
                    trace.requests[j : j + 2] = sorted(
                        group, key=lambda v: dict(v[1])[b":authority"]
                    )
            reports.append(trace.requests)
    finally:
        if gate:
            gate.close()
            await gate.wait_closed()
        server.close()
        if protocol != "quic":
            await server.wait_closed()
    native, original = reports
    if peek is not None:
        # A generic net.Conn cannot tell if a read could complete inline.
        # Keep this timing observation separate from deterministic comparisons.
        targets = [
            [r for r in rows if dict(r[1])[b":authority"] != b"preamble:0"]
            for rows in reports
        ]
        assert len(targets[0]) == 3 and targets[0] == targets[1]
        print(
            f"HTTP/1.1 preambles (3 dials, header +{peek[0]}ms, data +{peek[1]}ms) "
            f"Go {len(native) - 3}, ELF {len(original) - 3}",
            flush=True,
        )
        return
    if native != original:
        for i, (left, right) in enumerate(zip(native, original)):
            if left != right:
                raise AssertionError((protocol, mode, i, "Go", left, "Naive", right))
        raise AssertionError((protocol, mode, len(native), len(original)))
    if mode == "resources":
        assert [dict(headers).get(b":path") for _, headers, _ in native] == [
            b"/",
            b"/site.css",
            b"/main.js?v=7",
            b"/a.png",
            None,
        ]
    elif mode == "accepted":
        assert len(native) == 4 and dict(native[0][1])[b":authority"] == b"preamble:0"
    else:
        assert len(native) == {"http": 3, "http/1.1": 6, "h2": 6, "quic": 4}[protocol]
    print(
        protocol,
        mode,
        len(native),
        "requests match, all padding and payload checks passed",
        flush=True,
    )


async def run(args):
    with tempfile.TemporaryDirectory(prefix="naive-diff-") as tmp:
        root, key = new_credentials(Path(tmp))
        native = compile_client(tmp, Path(__file__).with_name("testdata") / "client.go")
        probes = [native, args.reference.resolve()]
        if args.observe_peek:
            for timing in ((0, 5), (5, 5), (20, 5), (50, 5), (0, 30), (20, 30)):
                for _ in range(args.repeat):
                    await compare(
                        probes,
                        root,
                        key,
                        "http/1.1",
                        "accepted",
                        args.qemu,
                        peek=timing,
                    )
            return
        for protocol in args.protocol or ["http", "http/1.1", "h2", "quic"]:
            for _ in range(args.repeat):
                await compare(probes, root, key, protocol, "repeat", args.qemu)
                if protocol == "http/1.1":
                    await compare(probes, root, key, protocol, "accepted", args.qemu)
                    await compare(probes, root, key, protocol, "buffered", args.qemu)
                if protocol in ("h2", "quic"):
                    await compare(probes, root, key, protocol, "resources", args.qemu)
