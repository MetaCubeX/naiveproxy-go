"""Independent HTTP/3 loopback peer for the Go proxy integration tests.

The only destinations are the echo listener and QUIC listener created by
this script. Tested with Python 3.11, aioquic 1.9.3, pylsqpack and cryptography.
"""

import asyncio
import secrets
import socket
import sys
from pathlib import Path

import pylsqpack
from aioquic import tls
from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.buffer import Buffer, encode_uint_var
from aioquic.h3.connection import H3Connection, encode_frame
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import (
    ConnectionTerminated,
    HandshakeCompleted,
    ProtocolNegotiated,
    StopSendingReceived,
    StreamDataReceived,
    StreamReset,
)
from aioquic.quic.logger import QuicLogger
from common import echo_listener, new_credentials


class Proxy(QuicConnectionProtocol):
    def __init__(self, *args, target, fin_on_control_type=False, **kwargs):
        super().__init__(*args, **kwargs)
        self.target = target
        self.targets = {}
        self.reset_on_data = set()
        self.stop_after_reset = set()
        self.resume_request = None
        self.resume_on_data = {}
        self.goaway_monitor = None
        self.reply_before_goaway = None
        self.posted_reply = None
        self.pending_unknown = {}
        self.reset_encoder_after_ack = False
        self.fin_on_control_type = fin_on_control_type
        self.authority = f"{target[0]}:{target[1]}".encode("ascii")
        self.h3 = None

    def transmit(self):
        # A 0-RTT CONNECT can arrive before even the stream type went out.
        # RESET_STREAM discards unsent bytes. Without an acknowledged type
        # the client would see an unclassified stream, not a critical one.
        if self.reset_encoder_after_ack:
            sid = self.h3._local_encoder_stream_id
            if self._quic._streams[sid].sender._buffer_start:
                self.reset_encoder_after_ack = False
                self._quic.reset_stream(sid, 0x104)
        # The first CONNECT may share a packet with the client's SETTINGS.
        # aioquic then queues a QPACK capacity update on stream 7. Wait for
        # all startup bytes to be acknowledged before building the two-frame
        # packet whose exact stream order is checked by trace-posted.
        if self.posted_reply is not None and self.h3.received_settings is not None:
            streams = (
                self.h3._local_control_stream_id,
                self.h3._local_encoder_stream_id,
                self.h3._local_decoder_stream_id,
            )
            if all(not self._quic._streams[sid].sender._buffer for sid in streams):
                event, self.posted_reply = self.posted_reply, None
                self.reply_and_goaway(event)
        super().transmit()

    def quic_event_received(self, event):
        if isinstance(event, HandshakeCompleted) and "two-tickets" in sys.argv:
            # aioquic emits one ticket. Send another from the same handshake,
            # with a distinct ticket identity, nonce and resumption secret.
            ctx = self._quic.tls
            ticket = tls.NewSessionTicket(
                ticket_lifetime=86400,
                ticket_age_add=secrets.randbits(32),
                ticket_nonce=b"\x01",
                ticket=secrets.token_bytes(64),
                max_early_data_size=0xFFFFFFFF,
            )
            buf = Buffer(capacity=256)
            tls.push_new_session_ticket(buf, ticket)
            ctx.new_session_ticket_cb(
                ctx._build_session_ticket(ticket, ctx.handshake_extensions)
            )
            self._quic._crypto_streams[tls.Epoch.ONE_RTT].sender.write(buf.data)
        if isinstance(event, ProtocolNegotiated):
            self.h3 = H3Connection(
                self._quic,
                enable_datagrams=self._quic.configuration.max_datagram_frame_size is not None,
            )
            if self.fin_on_control_type:
                # The stream type and SETTINGS are still in the send buffer.
                # Queue FIN now so they arrive in one STREAM at offset zero.
                self._quic.send_stream_data(
                    self.h3._local_control_stream_id, b"", end_stream=True
                )
        if (
            self.goaway_monitor is not None
            and isinstance(event, StreamDataReceived)
            and event.stream_id == 6
        ):
            # Report the actual QPACK decoder stream through the CONNECT
            # preceding GOAWAY. The other proxy handle is already detached.
            self.h3.send_data(self.goaway_monitor, event.data, end_stream=False)
        if isinstance(event, ConnectionTerminated):
            for client in self.targets.values():
                client.close()
            self.targets.clear()
            return
        if isinstance(event, StopSendingReceived):
            request = self.pending_unknown.pop(event.stream_id, None)
            if request is not None:
                self.h3.send_headers(
                    request,
                    [
                        (b":status", b"200"),
                        (b"x-stop-sending", str(event.error_code).encode("ascii")),
                    ],
                    end_stream=True,
                )
        if isinstance(event, StreamReset):
            sock = self.targets.pop(event.stream_id, None)
            if sock is not None:
                sock.close()
        if self.h3 is not None:
            for item in self.h3.handle_event(event):
                if isinstance(item, HeadersReceived):
                    self.headers(item)
                elif isinstance(item, DataReceived):
                    self.data(item)
            if (
                self.resume_request is not None
                and self.h3.received_settings is not None
            ):
                stream, self.resume_request = self.resume_request, None
                # Repetition makes pylsqpack insert x-unblocked and refer
                # to it in the second block. Hold back just the insert.
                headers = [(b":status", b"200"), (b"x-unblocked", b"yes")]
                encoder, _ = self.h3._encoder.encode(stream, headers)
                assert not encoder
                encoder, block = self.h3._encoder.encode(stream, headers)
                assert encoder
                self.resume_on_data[stream] = encoder
                data = encode_frame(1, block) + encode_frame(0, b"resumed" * 5000)
                self._quic.send_stream_data(stream, data, end_stream=True)

    def send_control(self, kind, payload):
        self._quic.send_stream_data(
            self.h3._local_control_stream_id, encode_frame(kind, payload)
        )

    def headers(self, event):
        headers = dict(event.headers)
        stream = event.stream_id
        if headers[b":method"] == b"GET":
            assert event.stream_ended
            path = headers[b":path"]
            if path in (b"/continuous.css", b"/continuous.js"):
                # Trailers let the test establish that the whole response is
                # available before its single 64-KiB subresource read.
                self.h3.send_headers(stream, [(b":status", b"200")])
                blocks = 12 if path.endswith(b".css") else 20
                for i in range(blocks):
                    self.h3.send_data(stream, bytes([i]) * 4096, end_stream=False)
                self.h3.send_data(stream, b"!", end_stream=False)
                self.h3.send_headers(
                    stream, [(b"x-continuous", b"done")], end_stream=True
                )
            else:
                self.h3.send_headers(stream, [(b":status", b"200")], end_stream=True)
            return
        assert headers[b":method"] == b"CONNECT"
        assert headers[b":authority"] == self.authority
        assert b":scheme" not in headers and b":path" not in headers
        assert headers[b"proxy-authorization"] == b"Basic ZGVtbzpwYXNz"
        op = headers.get(b"x-test", b"connect")
        if op == b"invalid-quarter-id":
            # Truncated ID, active CONNECT without a visitor, unknown
            # stream, and the first quarter ID outside QUICHE's range.
            for data in (
                b"\x40",
                b"\0payload",
                encode_uint_var((1 << 30) - 1),
                encode_uint_var(1 << 30),
            ):
                self._quic.send_datagram_frame(data)
            return
        if op == b"hang":
            return
        if op == b"goaway":
            self.send_control(7, encode_uint_var(stream))
            return
        if op == b"reply-before-goaway":
            self.reply_before_goaway = stream
            return
        if op == b"goaway-monitor":
            assert stream == 0
            self.goaway_monitor = stream
            self.h3.send_headers(stream, [(b":status", b"200")])
            return
        if op == b"goaway-target":
            assert stream == 4
            self.h3.send_headers(stream, [(b":status", b"200")])
            return
        if op == b"blocked-resume":
            self.resume_request = stream
            return
        if op == b"blocked-reset":
            # RIC 64, Base 64, static :status 200 and dynamic entry 63.
            # Withhold the corresponding inserts until the client has
            # explicitly signalled that the header section is blocked.
            self._quic.send_stream_data(stream, encode_frame(1, b"\x41\x00\xd9\x80"))
            self.reset_on_data.add(stream)
            self.stop_after_reset.add(stream)
            return
        if op in (b"reset-after-response", b"reset-unread-data", b"reset-pending"):
            self.h3.send_headers(stream, [(b":status", b"200")])
            if op == b"reset-unread-data":
                self.h3.send_data(stream, b"x" * 65536, end_stream=False)
            if op == b"reset-pending":
                self.stop_after_reset.add(stream)
            self.reset_on_data.add(stream)
            return
        if op == b"reset":
            self._quic.reset_stream(stream, 0x10C)
            return
        if op == b"duplicate-settings":
            self.send_control(4, b"")
            return
        if op == b"stop-control":
            self._quic.stop_stream(2, 0x104)
            return
        if op == b"fin-control":
            self._quic.send_stream_data(
                self.h3._local_control_stream_id, b"", end_stream=True
            )
            return
        if op == b"unknown-unidirectional":
            sid = self._quic.get_next_available_stream_id(is_unidirectional=True)
            self.pending_unknown[sid] = stream
            self._quic.send_stream_data(sid, encode_uint_var(0x1FFFFFFF) + b"ignored")
            return
        if op == b"second-control":
            sid = self._quic.get_next_available_stream_id(is_unidirectional=True)
            self._quic.send_stream_data(sid, b"\0")
            return
        if op == b"reset-encoder":
            self.reset_encoder_after_ack = True
            return
        if op == b"invalid-priority":
            self.send_control(0xF0700, encode_uint_var(stream) + b"u=")
            return
        if op == b"bad-data":
            self._quic.send_stream_data(stream, encode_frame(0, b"no headers"))
            return
        if op == b"invalid-headers":
            _, block = pylsqpack.Encoder().encode(stream, [(b":status", b"101")])
            self._quic.send_stream_data(stream, encode_frame(1, block))
            return
        self.targets[stream] = socket.create_connection(self.target, timeout=5)
        response = [
            (b":status", b"200"),
            (b"padding-type-reply", b"0"),
            (b"x-proxy", b"Independent QUIC loopback peer"),
        ]
        self.h3.send_headers(stream, response)

    def after_goaway(self, command):
        stream = 4
        if command == ord("B"):
            trailers = [(b"x-end", b"yes")]
            self.h3._encoder.encode(stream, trailers)
            encoder, block = self.h3._encoder.encode(stream, trailers)
            assert encoder
            self.resume_on_data[stream] = encoder
            self._quic.send_stream_data(stream, encode_frame(1, block))
        elif command == ord("G"):
            self.send_control(7, encode_uint_var(stream))
        elif command == ord("U"):
            self._quic.send_stream_data(
                self.h3._local_encoder_stream_id, self.resume_on_data.pop(stream)
            )
        elif command == ord("R"):
            self._quic.reset_stream(stream, 0x10C)
        elif command == ord("S"):
            self._quic.stop_stream(stream, 0x10C)
        else:
            raise ValueError(command)

    def reply_and_goaway(self, event):
        stream = event.stream_id
        if event.data == b"hints":
            _, block = pylsqpack.Encoder().encode(stream, [(b":status", b"103")])
            self._quic.send_stream_data(stream, encode_frame(1, block))
        self.h3.send_headers(stream, [(b":status", b"200")])
        accepted = event.data in (b"accept", b"accept-close")
        self.send_control(7, encode_uint_var(stream + 4 if accepted else stream))
        if event.data.endswith(b"-close"):
            # Duplicate SETTINGS closes the connection in this read,
            # before the transport yields to the task runner.
            self.send_control(4, b"")
        self._quic._streams_queue.sort(key=lambda s: s.stream_id != stream)

    def data(self, event):
        if event.stream_id == self.reply_before_goaway:
            # The client registers a pending ReadInitialHeaders before
            # sending the DATA that triggers this response.
            self.posted_reply = event
            return
        if event.stream_id == self.goaway_monitor:
            for command in event.data:
                self.after_goaway(command)
            return
        resume = self.resume_on_data.pop(event.stream_id, None)
        if resume is not None:
            self._quic.send_stream_data(self.h3._local_encoder_stream_id, resume)
            return
        if event.stream_id in self.reset_on_data:
            self.reset_on_data.remove(event.stream_id)
            self._quic.reset_stream(event.stream_id, 0x10C)
            return
        if event.stream_id in self.stop_after_reset:
            self.stop_after_reset.remove(event.stream_id)
            self._quic.stop_stream(event.stream_id, 0x10C)
            return
        client = self.targets.get(event.stream_id)
        if client is None:
            return
        client.sendall(event.data)
        remaining = len(event.data)
        while remaining:
            echoed = client.recv(remaining)
            assert echoed
            remaining -= len(echoed)
            self.h3.send_data(event.stream_id, echoed, end_stream=False)
        if event.stream_ended:
            self.targets.pop(event.stream_id).close()
            self.h3.send_data(event.stream_id, b"", end_stream=True)


def check_reset_frames(logger, mode):
    # Check decrypted frames, not StopSendingReceived. aioquic no longer
    # emits that event when its sending side has already been reset.
    traces = logger.to_dict()["traces"]
    assert len(traces) == 1
    frames = {}
    previous, lost = {}, set()
    for event in traces[0]["events"]:
        direction = event["name"].split(":")[-1]
        if direction == "packet_lost":
            lost.add(event["data"]["header"]["packet_number"])
            continue
        if direction not in ("packet_received", "packet_sent"):
            continue
        packet = {}
        for frame in event["data"].get("frames", []):
            if frame["frame_type"] in ("stop_sending", "reset_stream"):
                packet.setdefault(frame["stream_id"], []).append(frame)
        for sid, controls in packet.items():
            number = event["data"]["header"]["packet_number"]
            # The peer can send RESET_STREAM and STOP_SENDING at distinct
            # application checkpoints. Retransmissions repeat the same kind.
            key = (direction, sid, tuple(f["frame_type"] for f in controls))
            old = previous.get(key)
            previous[key] = number, controls
            if old:
                # PTO may repeat the entire pair, including RESET's final
                # size, in a later packet. aioquic logs its own losses only.
                # Core TestLocalResetAfterPeerReset checks the actual number
                # of sends before any retransmission alarm can fire.
                if (
                    number <= old[0]
                    or controls != old[1]
                    or direction == "packet_sent"
                    and old[0] not in lost
                ):
                    raise AssertionError(
                        f"unexpected repeated reset on {sid}: {old!r}, {number}, {controls!r}"
                    )
                print(
                    f"{direction} repeated stream {sid} reset in packets {old[0]} and {number}",
                    file=sys.stderr,
                )
                continue
            stream = frames.setdefault(sid, [])
            stream.extend(
                (direction, f["frame_type"], f["error_code"]) for f in controls
            )

    def client_reset(code):
        return [
            ("packet_received", "stop_sending", code),
            ("packet_received", "reset_stream", code),
        ]

    peer_reset = [("packet_sent", "reset_stream", 0x10C)]
    if mode == "trace-cancel":
        expected = {
            0: client_reset(0x10C) + peer_reset,  # locally timed out
            4: peer_reset + client_reset(0x10C),  # header wait timed out
            8: client_reset(0x101) + [("packet_sent", "reset_stream", 0x101)],
        }
    elif mode == "trace-resets":
        peer_both = peer_reset + [
            ("packet_sent", "stop_sending", 0x10C),
            ("packet_received", "reset_stream", 0x10C),
        ]
        expected = {
            0: peer_both,  # QPACK blocked
            4: peer_reset,  # response already delivered
            8: peer_both,  # outstanding body read
        }
    else:
        expected = {
            0: client_reset(0x10C),  # GET closed explicitly after both FINs
            4: client_reset(0x10C),  # CONNECT closed explicitly after both FINs
        }
    if frames != expected:
        raise AssertionError(f"reset frames {frames!r}, expected {expected!r}")


async def main(errors):
    # By default asyncio prints callback failures, continues serving and
    # exits with code zero. Preserve the traceback and also fail the test.
    def on_error(loop, context):
        errors.append(context["message"])
        loop.default_exception_handler(context)

    asyncio.get_running_loop().set_exception_handler(on_error)
    directory, mode = Path(sys.argv[1]), sys.argv[2]
    target = echo_listener(128)
    tickets = {}

    def save(ticket):
        tickets[ticket.ticket] = ticket

    def fetch(label):
        if mode not in ("reject", "reject-static-limit"):
            return tickets.pop(label, None)

    config = QuicConfiguration(is_client=False, alpn_protocols=["h3"])
    if mode == "datagram":
        config.max_datagram_frame_size = 65536
    if mode in ("trace-cancel", "trace-resets", "trace-eof", "trace-posted"):
        config.quic_logger = QuicLogger()
    config.load_cert_chain(*new_credentials(directory))
    limited = []

    def create_protocol(*args, **kwargs):
        peer = Proxy(
            *args, target=target, fin_on_control_type=mode == "pending-control-fin", **kwargs
        )
        if mode == "untyped":
            # Reset the first unidirectional stream before assigning its
            # type. The actual control stream will use the next stream ID.
            sid = peer._quic.get_next_available_stream_id(is_unidirectional=True)
            peer._quic.reset_stream(sid, 0x104)
        if mode == "exact-static-limit":
            limit = peer._quic._local_max_streams_uni
            limit.sent = limit.value = 3
        if mode == "short-static-limit" or (mode == "reject-static-limit" and tickets):
            # No space for the third critical stream. In the latter case
            # reduce the limit only when rejecting a resumed connection.
            limit = peer._quic._local_max_streams_uni
            limit.sent = limit.value = 2
        if mode == "limited":
            limit = peer._quic._local_max_streams_bidi
            limit.sent = limit.value = 0
            limited.append(peer)
        return peer

    server = await serve(
        "127.0.0.1",
        0,
        configuration=config,
        create_protocol=create_protocol,
        retry=mode == "retry",
        session_ticket_handler=save,
        session_ticket_fetcher=fetch,
    )
    print(server._transport.get_extra_info("sockname")[1], target[1], flush=True)
    while True:
        command = await asyncio.get_running_loop().run_in_executor(
            None, sys.stdin.buffer.read, 1
        )
        if not command:
            break
        for peer in limited:
            if command == b"+":
                peer._quic._local_max_streams_bidi.value = 2
            elif command == b"F":
                peer._quic._local_max_streams_bidi.value = 12
            elif command == b"-":
                peer.send_control(7, encode_uint_var(0))
            peer.transmit()
    server.close()
    if mode == "trace-posted":
        traces = config.quic_logger.to_dict()["traces"]
        assert len(traces) == 1
        packets = [
            [f["stream_id"] for f in event["data"]["frames"] if f["frame_type"] == "stream"]
            for event in traces[0]["events"]
            if event["name"].endswith(":packet_sent")
        ]
        assert [0, 3] in packets, f"expected response then GOAWAY in one packet, got {packets}"
    elif config.quic_logger is not None:
        check_reset_frames(config.quic_logger, mode)


if __name__ == "__main__":
    if sys.platform == "win32" and sys.version_info < (3, 14):
        # A reset of a previous UDP peer can stop the proactor's datagram
        # read loop. Keep serving subsequent connections on this socket.
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    errors = []
    asyncio.run(main(errors))
    if errors:
        raise RuntimeError(f"{len(errors)} peer callback failures, first: {errors[0]}")
