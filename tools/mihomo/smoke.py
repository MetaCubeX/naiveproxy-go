"""Exercise a built Mihomo on loopback, from SOCKS entry to two Naive outbounds."""

import asyncio
import base64
import socket
import struct
from collections import Counter
from contextlib import asynccontextmanager

HOST = "127.0.0.1"
REPEATS = 4
NODES = ("first", "second")
TRANSFORM = bytes(b ^ 183 for b in range(256))


async def close(writer):
    writer.close()
    try:
        await writer.wait_closed()
    except (ConnectionError, OSError):
        pass


async def destination(reader, writer):
    try:
        while True:
            data = await reader.read(17023)
            if not data:
                break
            writer.write(data.translate(TRANSFORM))
            await writer.drain()
    finally:
        await close(writer)


async def upload(reader, writer):
    for _ in range(8):
        header = await reader.readexactly(3)
        size, padding = struct.unpack("!HB", header)
        data = await reader.readexactly(size)
        tail = await reader.readexactly(padding)
        if tail != bytes(padding):
            raise ValueError("incorrect upload padding")
        writer.write(data)
        await writer.drain()
    while True:
        data = await reader.read(65536)
        if not data:
            return
        writer.write(data)
        await writer.drain()


async def download(reader, writer):
    count = 0
    while True:
        data = await reader.read(16384)
        if not data:
            return
        if count < 8:
            writer.write(struct.pack("!HB", len(data), 29) + data + bytes(29))
        else:
            writer.write(data)
        count += 1
        await writer.drain()


def available_port():
    # Both Mihomo SOCKS and Caddy need the same port for TCP and UDP.
    # Consecutive ephemeral ports for one protocol can all fall within
    # a reserved range for the other, particularly on Windows.
    for attempt in range(32):
        with socket.socket(type=socket.SOCK_DGRAM) as udp, socket.socket() as tcp:
            first, second = (udp, tcp) if attempt % 2 == 0 else (tcp, udp)
            first.bind((HOST, 0))
            try:
                second.bind(first.getsockname())
            except OSError:
                continue
            return tcp.getsockname()[1]
    raise OSError("no free TCP/UDP loopback port")


def port(server):
    return server.sockets[0].getsockname()[1]


@asynccontextmanager
async def open_tunnel(entry, node, target_port):
    reader, writer = await asyncio.open_connection(HOST, entry)
    try:
        writer.write(b"\x05\x01\x00")
        if await reader.readexactly(2) != b"\x05\x00":
            raise ValueError("SOCKS negotiation failed")
        host = node.encode("ascii")
        writer.write(
            b"\x05\x01\x00\x03"
            + bytes([len(host)])
            + host
            + struct.pack("!H", target_port)
        )
        response = await reader.readexactly(4)
        if response[:3] != b"\x05\x00\x00":
            raise ValueError("SOCKS request failed: " + repr(response))
        size = {1: 4, 4: 16}.get(response[3])
        if size is None:
            size = (await reader.readexactly(1))[0]
        await reader.readexactly(size + 2)
        yield reader, writer
    finally:
        await close(writer)


async def sock(
    entry,
    node,
    index,
    target_port=443,
    sizes=(1, 99, 100, 201, 1023, 1024, 44, 57, 65535, 131072),
):
    async with open_tunnel(entry, node, target_port) as (reader, writer):
        for n in sizes:
            msg = bytes([index + n % 245]) * n
            writer.write(msg)
            await writer.drain()
            if await reader.readexactly(n) != msg.translate(TRANSFORM):
                raise ValueError("payload mismatch")


async def run(binary, directory):
    accepted, failures = Counter(), []
    target = await asyncio.start_server(destination, HOST, 0)

    async def forward_proxy(reader, writer):
        try:
            request = (
                (await reader.readuntil(b"\r\n\r\n")).decode("ascii").split("\r\n")
            )
            method, address, version = request[0].split()
            fields = {
                k.lower(): v.strip()
                for k, v in (row.split(":", 1) for row in request[1:] if row)
            }
            if method != "CONNECT" or version != "HTTP/1.1":
                raise ValueError("not a CONNECT request")
            node = address.split(".")[0]
            if node not in NODES or address != node + ".invalid:443":
                raise ValueError("unexpected target address")
            token = base64.b64encode((node + ":sample").encode()).decode()
            if fields.get("proxy-authorization") != "Basic " + token:
                raise ValueError("credentials mixed between outbounds")
            if (
                fields.get("x-outbound") != node
                or fields.get("padding-type-request") != "1, 0"
            ):
                raise ValueError("incorrect outbound headers")
            accepted[node] += 1
            upstream, out = await asyncio.open_connection(HOST, port(target))
            try:
                writer.write(b"HTTP/1.1 200 OK\r\nPadding-Type-Reply: 1\r\n\r\n")
                await writer.drain()
                tasks = {
                    asyncio.create_task(upload(reader, out)),
                    asyncio.create_task(download(upstream, writer)),
                }
                done, pending = await asyncio.wait(
                    tasks, return_when=asyncio.FIRST_COMPLETED
                )
                for job in pending:
                    job.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                for job in done:
                    job.result()
            finally:
                await close(out)
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        except Exception as exc:  # noqa: BLE001 - forward callback failures to the test
            failures.append(exc)
        finally:
            await close(writer)

    proxy = await asyncio.start_server(forward_proxy, HOST, 0)
    entry = available_port()
    config = f"""socks-port: {entry}
allow-lan: false
bind-address: {HOST}
mode: rule
log-level: info
ipv6: false
proxies:
"""
    for name in NODES:
        config += f"""  - name: {name}
    type: naive
    protocol: http
    server: {HOST}
    port: {port(proxy)}
    username: {name}
    password: sample
    extra-headers: 'X-Outbound: {name}'
    idle-timeout: 1
"""
    config += """rules:
  - DOMAIN,first.invalid,first
  - DOMAIN,second.invalid,second
  - MATCH,REJECT
"""
    (directory / "config.yaml").write_text(config, encoding="utf-8")

    try:
        async with running_mihomo(binary, directory, entry):
            await asyncio.wait_for(
                asyncio.gather(
                    *(
                        sock(entry, node + ".invalid", i)
                        for i in range(REPEATS)
                        for node in NODES
                    )
                ),
                20,
            )
            if failures:
                raise failures[0]
            if any(accepted[name] != REPEATS for name in NODES):
                raise ValueError(accepted)
            print(
                "SOCKS -> Mihomo -> authenticated Naive -> TCP target", dict(accepted)
            )
    finally:
        proxy.close()
        target.close()
        await asyncio.gather(proxy.wait_closed(), target.wait_closed())


async def stop_process(process):
    if process.returncode is None:
        process.terminate()
        try:
            await asyncio.wait_for(process.wait(), 4)
        except TimeoutError:
            process.kill()
            await process.wait()


@asynccontextmanager
async def running_mihomo(binary, directory, entry):
    with (directory / "mihomo.log").open("wb") as log:
        process = await asyncio.create_subprocess_exec(
            str(binary),
            "-d",
            str(directory),
            "-f",
            str(directory / "config.yaml"),
            cwd=directory,
            stdout=log,
            stderr=log,
        )
        try:
            for _ in range(100):
                if process.returncode is not None:
                    raise RuntimeError("Mihomo exited at startup")
                try:
                    # ApplyConfig starts listeners before OnRunning. The
                    # final MATCH,REJECT only logs after routing is ready.
                    await asyncio.wait_for(
                        sock(entry, "ready.invalid", 0, 1, (1,)), 0.3
                    )
                except (TimeoutError, OSError, asyncio.IncompleteReadError):
                    pass
                if b"ready.invalid" in (directory / "mihomo.log").read_bytes():
                    break
                await asyncio.sleep(0.05)
            else:
                raise RuntimeError("SOCKS listener did not start")
            yield
        except Exception:
            print(
                (directory / "mihomo.log").read_text(
                    encoding="utf-8", errors="replace"
                )[-3000:]
            )
            raise
        finally:
            await stop_process(process)
        output = (directory / "mihomo.log").read_text(
            encoding="utf-8", errors="replace"
        )
        if "WARNING: DATA RACE" in output or "panic:" in output:
            raise RuntimeError(output[-6000:])
