"""Independent loopback-only TLS and CONNECT test peer.

Requires Python 3.11+, h2 4.4 or newer with ordinary CONNECT validation,
and cryptography. No Python code or server dependency is used by the client.
"""

import socket
import ssl
import sys
from pathlib import Path

from common import echo_listener, new_credentials


def peer(directory, version, count):
    from h2.config import H2Configuration
    from h2.connection import H2Connection
    from h2.events import DataReceived, RequestReceived, SettingsAcknowledged, StreamEnded

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = getattr(ssl.TLSVersion, version)
    ctx.load_cert_chain(*new_credentials(directory))
    ctx.set_alpn_protocols(["h2"])
    target = echo_listener(count)
    authority = f"{target[0]}:{target[1]}".encode("ascii")
    with socket.create_server(("127.0.0.1", 0)) as listener:
        print(listener.getsockname()[1], target[1], flush=True)
        client, _ = listener.accept()
    with ctx.wrap_socket(client, server_side=True) as client:
        assert client.selected_alpn_protocol() == "h2"
        client.settimeout(10)
        h2 = H2Connection(H2Configuration(client_side=False))
        h2.initiate_connection()
        client.sendall(h2.data_to_send())
        targets = {}
        finished = 0
        while data := client.recv(65536):
            for event in h2.receive_data(data):
                if isinstance(event, RequestReceived):
                    headers = dict(event.headers)
                    assert headers[b":method"] == b"CONNECT"
                    assert headers[b":authority"] == authority
                    assert headers[b"proxy-authorization"] == b"Basic ZGVtbzpwYXNz"
                    assert event.priority_updated is not None
                    targets[event.stream_id] = socket.create_connection(
                        target, timeout=5
                    )
                    h2.send_headers(
                        event.stream_id,
                        [(b":status", b"200"), (b"padding-type-reply", b"0")],
                    )
                elif isinstance(event, SettingsAcknowledged):
                    # Wire SETTINGS are read after the initial CONNECT write.
                    assert targets or finished, "SETTINGS ACK before the first CONNECT"
                elif isinstance(event, DataReceived):
                    sock = targets[event.stream_id]
                    sock.sendall(event.data)
                    remaining = len(event.data)
                    while remaining:
                        echoed = sock.recv(remaining)
                        assert echoed
                        remaining -= len(echoed)
                        h2.send_data(event.stream_id, echoed)
                    h2.acknowledge_received_data(
                        event.flow_controlled_length, event.stream_id
                    )
                elif isinstance(event, StreamEnded):
                    targets.pop(event.stream_id).close()
                    h2.end_stream(event.stream_id)
                    finished += 1
            client.sendall(h2.data_to_send())
            if finished == count:
                return
        raise RuntimeError("client closed before all streams finished")


if __name__ == "__main__":
    peer(Path(sys.argv[1]), sys.argv[2], int(sys.argv[3]))
