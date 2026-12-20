"""End-to-end test of Mihomo routing, TLS and Caddy's Naive forwardproxy."""

import asyncio
import json
import os
import ssl
import subprocess
from collections import Counter
from contextlib import AsyncExitStack

from .smoke import (
    HOST,
    NODES,
    REPEATS,
    TRANSFORM,
    available_port,
    close,
    destination,
    open_tunnel,
    port,
    running_mihomo,
    sock,
    stop_process,
)


def issue_certificate(directory, name="proxy.example"):
    (directory / "cert.cnf").write_text(
        "[req]\ndistinguished_name = dn\nx509_extensions = extensions\n[dn]\n"
        f"[extensions]\nsubjectAltName=DNS:{name}\nbasicConstraints=critical,CA:TRUE\n",
        encoding="ascii",
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-nodes",
            "-newkey",
            "rsa:2048",
            "-days",
            "1",
            "-sha256",
            "-subj",
            "/CN=" + name,
            "-config",
            "cert.cnf",
            "-keyout",
            "key.pem",
            "-out",
            "root.pem",
        ],
        cwd=directory,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    return (directory / "root.pem").read_text(encoding="ascii")


def caddy_config(proxy_port, destinations):
    ports = " ".join(str(p) for p in destinations.values())
    return f"""{{
 admin off
 persist_config off
 auto_https off
}}
https://:{proxy_port} {{
 bind {HOST}
 tls root.pem key.pem
 log {{
  output file access.log
  format json
 }}
 route {{
  forward_proxy {{
   basic_auth first sample
   basic_auth second sample
   hide_ip
   hide_via
   probe_resistance
   ports {ports}
   acl {{
    allow 127.0.0.1/32
    deny all
   }}
  }}
  respond "OK" 200
 }}
}}
"""


def mihomo_config(entry, proxy_port, destinations, root_pem, timeouts):
    config = f"""socks-port: {entry}
allow-lan: false
bind-address: {HOST}
mode: rule
log-level: info
ipv6: false
proxies:
"""
    for proto, node in destinations:
        name = proto + "-" + node
        # In the rotation case the first idle stream belongs to a retired
        # partition. 120s would not expire at the 60s sweep, but 120s/10 does.
        rotate = timeouts and node == "second"
        config += f"""  - name: {name}
    type: naive
    protocol: {proto}
    server: {HOST}
    port: {proxy_port}
    sni: proxy.example
    username: {node}
    password: sample
    extra-headers: 'X-Outbound: {name}'
    insecure-concurrency: {1 if timeouts else 2}
    idle-timeout: {120 if rotate else 2}
    tunnel-timeout: {10 if rotate else 1800}
    ca: {json.dumps(root_pem)}
"""
    config += "rules:\n"
    for (proto, node), target in destinations.items():
        config += f"  - DST-PORT,{target},{proto}-{node}\n"
    return config + "  - MATCH,REJECT\n"


def check_log(directory, destinations, timeouts):
    accepted, sessions = Counter(), {}
    for line in (directory / "access.log").read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        request = record["request"]
        if request["method"] != "CONNECT":
            continue
        target = int(request["host"].split(":")[-1])
        # parseHosts in Mihomo maps localhost to 127.0.0.1 before handing
        # the destination to outbound. Inner TLS must still use localhost.
        if request["host"] != f"{HOST}:{target}":
            raise ValueError("unexpected CONNECT target: " + request["host"])
        proto, node = next(key for key, p in destinations.items() if p == target)
        expected = "HTTP/2.0" if proto == "https" else "HTTP/3.0"
        name = proto + "-" + node
        if request["proto"] != expected or record["status"] != 200:
            raise ValueError("incorrect protocol or status: " + line)
        if request["headers"].get("X-Outbound") != [name] or record["user_id"] != node:
            raise ValueError("unexpected outgoing identity: " + line)
        accepted[name] += 1
        sessions.setdefault(name, set()).add(request["remote_port"])

    def expected_counts(node):
        if timeouts:
            return (4, 2) if node == "second" else (2, 1)
        return REPEATS, 2

    if sum(accepted.values()) < sum(
        expected_counts(node)[0] for _, node in destinations
    ):
        return False
    for proto, node in destinations:
        name = proto + "-" + node
        if (accepted[name], len(sessions.get(name, set()))) != expected_counts(node):
            raise ValueError(
                f"unexpected multiplexing for {name}: {accepted} {sessions}"
            )
    print(
        "SOCKS -> Mihomo -> authenticated Caddy -> TCP target",
        dict(accepted),
        flush=True,
    )
    return True


async def website(reader, writer):
    try:
        if await reader.readline() != b"POST /upload HTTP/1.1\r\n":
            raise ValueError("unexpected request to test site")
        fields = {}
        while (line := await reader.readline()) != b"\r\n":
            k, v = line.split(b":", 1)
            fields[k.lower()] = v.strip()
        if not fields[b"host"].startswith(b"localhost:") or set(fields) & {
            b"proxy-authorization",
            b"x-outbound",
        }:
            raise ValueError(
                "wrong origin or proxy credentials reached the inner request"
            )
        body = await reader.readexactly(int(fields[b"content-length"]))
        writer.write(
            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "
            + str(len(body)).encode("ascii")
            + b"\r\n\r\n"
            + body.translate(TRANSFORM)
        )
        await writer.drain()
    finally:
        await close(writer)


async def web_request(curl, site, entry, index, target):
    # Target TLS uses a different key and trust anchor from the proxy.
    # -q disables user curl configuration. socks5h forwards the hostname.
    payload = bytes(range(256)) * 1024 + bytes([index])
    process = await asyncio.create_subprocess_exec(
        curl,
        "-q",
        "--noproxy",
        "",
        "--proxy",
        f"socks5h://{HOST}:{entry}",
        "--cacert",
        site / "root.pem",
        "--max-time",
        "15",
        "--http1.1",
        "--silent",
        "--show-error",
        "--fail",
        "-H",
        "Expect:",
        "--data-binary",
        "@-",
        f"https://localhost:{target}/upload",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        body, stderr = await process.communicate(payload)
        if process.returncode:
            raise RuntimeError(stderr.decode("utf-8", "replace"))
        if body != payload.translate(TRANSFORM):
            raise RuntimeError("inner HTTPS content mismatch")
    finally:
        await stop_process(process)


async def verify_timeouts(entry, destinations):
    """Keep a second stream active on each transport so QUIC cannot time out."""
    loop = asyncio.get_running_loop()
    start = loop.time()
    active, idle = [], []

    async def pulse(pair):
        reader, writer = pair
        writer.write(b"test")
        await writer.drain()
        if await reader.readexactly(4) != b"test".translate(TRANSFORM):
            raise RuntimeError("echo failed")

    async with AsyncExitStack() as stack:

        async def connect(target):
            pair = await stack.enter_async_context(open_tunnel(entry, HOST, target))
            await pulse(pair)
            return pair

        for target in destinations.values():
            active.append(await connect(target))
            idle.append(await connect(target))
        rotated = False
        while loop.time() - start < 70:
            elapsed = loop.time() - start
            if elapsed < 55 and any(r.at_eof() for r, _ in idle):
                raise RuntimeError(f"idle sweep too early at {elapsed:.2f}s")
            if not rotated and elapsed > 10:
                for (_, node), target in destinations.items():
                    if node == "second":
                        active.append(await connect(target))
                        active.append(await connect(target))
                rotated = True
            await asyncio.gather(*(pulse(pair) for pair in active))
            if all(r.at_eof() for r, _ in idle):
                print(
                    f"Idle sweep after {elapsed:.2f}s: {len(idle)} idle streams closed, "
                    f"{len(active)} active streams live across rotation",
                    flush=True,
                )
                return
            await asyncio.sleep(0.5)
        raise RuntimeError("idle streams survived the first sweep")


async def exercise(binary, caddy, directory, curl=None, *, timeouts=False):
    root_pem = issue_certificate(directory)
    handler, ctx = destination, None
    site = directory / "site"
    if curl:
        site.mkdir()
        issue_certificate(site, "localhost")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(site / "root.pem", site / "key.pem")
        handler = website

    def request(entry, index, target):
        if curl:
            return web_request(curl, site, entry, index, target)
        return sock(entry, HOST, index, target)

    servers = {
        (proto, node): await asyncio.start_server(handler, HOST, 0, ssl=ctx)
        for proto in ("https", "quic")
        for node in NODES
    }
    destinations = {key: port(value) for key, value in servers.items()}
    proxy_port = available_port()
    (directory / "Caddyfile").write_text(
        caddy_config(proxy_port, destinations), encoding="utf-8"
    )
    env = dict(
        os.environ,
        HOME=str(directory),
        XDG_CONFIG_HOME=str(directory),
        XDG_DATA_HOME=str(directory),
    )
    with (directory / "caddy.log").open("wb") as log:
        process = await asyncio.create_subprocess_exec(
            str(caddy),
            "run",
            "--config",
            "Caddyfile",
            "--adapter",
            "caddyfile",
            cwd=directory,
            env=env,
            stdout=log,
            stderr=log,
        )
        try:
            for _ in range(120):
                if process.returncode is not None:
                    raise RuntimeError("Caddy exited during startup")
                try:
                    _, writer = await asyncio.open_connection(HOST, proxy_port)
                    writer.close()
                    await writer.wait_closed()
                    break
                except OSError:
                    await asyncio.sleep(0.05)
            else:
                raise RuntimeError("Caddy failed to bind")
            entry = available_port()
            (directory / "config.yaml").write_text(
                mihomo_config(entry, proxy_port, destinations, root_pem, timeouts),
                encoding="utf-8",
            )
            async with running_mihomo(binary, directory, entry):
                if timeouts:
                    await asyncio.wait_for(verify_timeouts(entry, destinations), 80)
                else:
                    await asyncio.wait_for(
                        asyncio.gather(
                            *(
                                request(entry, i, target)
                                for i in range(REPEATS)
                                for target in destinations.values()
                            )
                        ),
                        30,
                    )
                for _ in range(100):
                    if check_log(directory, destinations, timeouts):
                        if curl:
                            count = REPEATS * len(destinations)
                            print(
                                f"curl verified both directions on {count} HTTPS requests through SOCKS5h"
                            )
                        return
                    await asyncio.sleep(0.05)
                raise RuntimeError("missing CONNECTs in Caddy log")
        except Exception:
            for name in ("caddy.log", "access.log"):
                path = directory / name
                if path.exists():
                    print(path.read_text(encoding="utf-8", errors="replace")[-2200:])
            raise
        finally:
            await stop_process(process)
            for server in servers.values():
                server.close()
            await asyncio.gather(*(s.wait_closed() for s in servers.values()))
