"""Local independent RFC 9000 peer for quic_interop_test.go. Requires aioquic."""

import asyncio
import pathlib
import secrets
import sys

from aioquic import tls
from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.buffer import Buffer
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import HandshakeCompleted, StreamDataReceived
from common import certificate
from cryptography.hazmat.primitives import serialization


def config(root_path):
    root, key = certificate()
    pathlib.Path(root_path).write_bytes(root.public_bytes(serialization.Encoding.PEM))
    return QuicConfiguration(
        is_client=False, alpn_protocols=["h3"], certificate=root, private_key=key
    )


class Peer(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.finished = set()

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
        if not isinstance(event, StreamDataReceived):
            return
        sid = event.stream_id
        # aioquic 1.2 re-emits an empty EOF on a duplicate FIN while
        # the reply is outstanding. Only the first EOF closes the echo.
        if sid in self.finished:
            assert event.end_stream and not event.data
            return
        if event.end_stream:
            self.finished.add(sid)
        if sid % 4 == 2:
            if event.data == b"stop":
                self._quic.stop_stream(sid, 0x112)
                return
            sid += 1
            # When the first 0-RTT datagram is lost, stream 6 or 10 can
            # arrive before stream 2. Reserve the skipped reply IDs in
            # order: aioquic treats any unallocated lower IDs as discarded.
            first = self._quic.get_next_available_stream_id(is_unidirectional=True)
            for lower in range(first, sid, 4):
                self._quic.send_stream_data(lower, b"")
        if event.data == b"oversize":
            self._transport.sendto(bytes(3000), self._quic._network_paths[0].addr)
        if event.data == b"reset":
            self._quic.reset_stream(sid, 0x113)
        else:
            if event.data == b"key_update":
                self._quic.request_key_update()
            self._quic.send_stream_data(sid, event.data, event.end_stream)


async def main(errors):
    # asyncio normally reports callback failures without changing the
    # subprocess exit status. Propagate them to echoServer's cmd.Wait.
    def on_error(loop, context):
        errors.append(context["message"])
        loop.default_exception_handler(context)

    asyncio.get_running_loop().set_exception_handler(on_error)
    tickets = {}

    def save(t):
        tickets[t.ticket] = t

    def fetch(label):
        if "reject" not in sys.argv:
            return tickets.pop(label, None)

    server = await serve(
        "127.0.0.1",
        0,
        configuration=config(sys.argv[1]),
        create_protocol=Peer,
        retry="retry" in sys.argv,
        session_ticket_handler=save,
        session_ticket_fetcher=fetch,
    )
    print(server._transport.get_extra_info("sockname")[1], flush=True)
    await asyncio.get_running_loop().run_in_executor(None, sys.stdin.buffer.read, 1)
    server.close()


if __name__ == "__main__":
    # The previous client disappears mid-handshake in the two-ticket test.
    # Windows reports a port-unreachable ICMP as WSAECONNRESET. Python 3.11's
    # Proactor datagram transport then stops submitting reads for every peer.
    # The selector transport keeps the listener alive after this UDP error.
    if sys.platform == "win32" and sys.version_info < (3, 14):
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    errors = []
    asyncio.run(main(errors))
    if errors:
        raise RuntimeError(errors)
