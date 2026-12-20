"""Test-only SOCKS driver for the pinned Linux AArch64 NaiveProxy binary."""

import asyncio
import hashlib
import json
import os
import socket
import struct
import tempfile
from pathlib import Path

HOST = "127.0.0.1"
ELF_SHA256 = "a031fae678eda1cabeae80d4a0819eca94074acc53c09908d776aaa83f09caea"


async def tunnel(process, port, target, index, sizes):
    for _ in range(400):
        if process.returncode is not None:
            raise RuntimeError(f"Naive exited with {process.returncode} at startup")
        try:
            reader, writer = await asyncio.open_connection(HOST, port)
            break
        except ConnectionRefusedError:
            await asyncio.sleep(0.025)
    else:
        raise TimeoutError("SOCKS listener did not start")
    try:
        writer.write(b"\x05\x01\x00")
        assert await reader.readexactly(2) == b"\x05\x00"
        writer.write(b"\x05\x01\x00" + target)
        reply = await reader.readexactly(4)
        assert reply[:3] == b"\x05\x00\x00", reply
        await reader.readexactly({1: 4, 4: 16}[reply[3]] + 2)
        for step, size in enumerate(sizes):
            data = bytes([0x30 + step + index * 16]) * size
            writer.write(data)
            await writer.drain()
            assert await reader.readexactly(size) == data
    finally:
        writer.close()
        await writer.wait_closed()


async def run_original(qemu, binary, root, protocol, port, mode, sizes):
    if hashlib.sha256(binary.read_bytes()).hexdigest() != ELF_SHA256:
        raise ValueError("the original ELF differs from the pinned reference")
    with tempfile.TemporaryDirectory(prefix="naive-elf-") as tmp:
        with socket.socket() as listener:
            listener.bind((HOST, 0))
            local = listener.getsockname()[1]
        empty = Path(tmp) / "empty"
        empty.mkdir()
        env = dict(
            os.environ, HOME=tmp, SSL_CERT_FILE=str(root), SSL_CERT_DIR=str(empty)
        )
        # URL-escape the credentials from testdata/client.go for the
        # original JSON configuration. All dials are local.
        config = {
            "log": "",
            "listen": f"socks://{HOST}:{local}",
            "proxy": protocol
            + "://demo%3F%C3%A9:pa=ss%2F%2C%3B%3A+%23%40@proxy.example:"
            + str(port),
            "host-resolver-rules": "MAP * 127.0.0.1",
            "extra-headers": "X-Probe: first\r\nX-Extra: value\r\nx-probe: last",
        }
        (Path(tmp) / "probe.json").write_text(json.dumps(config), encoding="utf-8")
        process = await asyncio.create_subprocess_exec(
            qemu.resolve(),
            binary,
            "probe.json",
            cwd=tmp,
            env=env,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            targets = [
                b"\x03\x0eTarget.Example" + struct.pack("!H", 443),
                b"\x04"
                + socket.inet_pton(socket.AF_INET6, "2001:db8::10")
                + struct.pack("!H", 8080),
                b"\x01" + socket.inet_aton("192.0.2.2") + struct.pack("!H", 9000),
            ]
            for index, target in enumerate(
                targets[:1] if mode == "resources" else targets
            ):
                await tunnel(process, local, target, index, sizes)
        except Exception:
            if process.returncode is not None:
                print((await process.stderr.read()).decode("utf-8", "replace")[-2048:])
            raise
        finally:
            if process.returncode is None:
                process.terminate()
            try:
                await asyncio.wait_for(process.wait(), 2)
            except TimeoutError:
                process.kill()
                await process.wait()
