"""TLS proxy that forces an HTTP/1.1 retry for each new network partition."""

import socket
import ssl
import sys
from pathlib import Path

from common import new_credentials
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.errors import ErrorCodes
from h2.events import RequestReceived


def require_http11(client, use_goaway):
    assert client.selected_alpn_protocol() == "h2"
    h2 = H2Connection(H2Configuration(client_side=False))
    h2.initiate_connection()
    client.sendall(h2.data_to_send())
    while data := client.recv(65536):
        for event in h2.receive_data(data):
            if isinstance(event, RequestReceived):
                headers = dict(event.headers)
                assert headers[b":method"] == b"GET" and headers[b":path"] == b"/"
                assert b"proxy-authorization" not in headers
                if use_goaway:
                    h2.close_connection(ErrorCodes.HTTP_1_1_REQUIRED, last_stream_id=0)
                else:
                    h2.reset_stream(event.stream_id, ErrorCodes.HTTP_1_1_REQUIRED)
                client.sendall(h2.data_to_send())
                # Allow OpenSSL to deliver the TLS record before closing.
                while client.recv(65536):
                    pass
                return
        client.sendall(h2.data_to_send())
    raise RuntimeError("missing preamble")


def serve_tunnel(client, authority):
    assert client.selected_alpn_protocol() == "http/1.1"
    with client.makefile("rb") as stream:
        line = stream.readline()
        assert line == b"CONNECT " + authority + b" HTTP/1.1\r\n", line
        headers = {}
        while (line := stream.readline()) != b"\r\n":
            key, val = line.strip().split(b":", 1)
            headers[key.lower()] = val.strip()
        assert headers[b"proxy-authorization"] == b"Basic ZGVtbzpwYXNz"
        assert headers[b"host"] == authority
        assert headers[b"padding-type-request"] == b"1, 0"
        client.sendall(b"HTTP/1.1 200 OK\r\nPadding-Type-Reply: 0\r\n\r\n")
        assert stream.read(4) == b"ping"
        client.sendall(b"pong")


def main(directory, version):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = getattr(ssl.TLSVersion, version)
    ctx.load_cert_chain(*new_credentials(directory))
    # Both remain available on every connection. The client has to remove
    # h2 from its own ALPN list after the first request for this partition.
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(10)
        print(listener.getsockname()[1], flush=True)
        for use_goaway in (False, True):
            raw, _ = listener.accept()
            raw.settimeout(6)
            with ctx.wrap_socket(raw, server_side=True) as client:
                require_http11(client, use_goaway)
            raw, _ = listener.accept()
            raw.settimeout(6)
            with ctx.wrap_socket(raw, server_side=True) as client:
                serve_tunnel(client, b"target.invalid:443")


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2])
