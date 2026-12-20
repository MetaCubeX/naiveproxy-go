"""Shared test credentials and loopback echo server for interoperability tests."""

import socket
import threading
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def certificate():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "proxy.example")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .issuer_name(name)
        .subject_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(True, None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("proxy.example")]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    return cert, key


def new_credentials(directory):
    cert, key = certificate()
    root = directory / "root.pem"
    secret = directory / "test.key"
    root.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    secret.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return root, secret


def echo_listener(count):
    def echo(client):
        with client:
            client.settimeout(10)
            while data := client.recv(65536):
                client.sendall(data)

    def serve():
        for _ in range(count):
            client, _ = listener.accept()
            threading.Thread(target=echo, args=(client,), daemon=True).start()
        listener.close()

    listener = socket.create_server(("127.0.0.1", 0))
    addr = listener.getsockname()
    threading.Thread(target=serve, daemon=True).start()
    return addr
