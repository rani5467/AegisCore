"""P1-F: native TCP interaction service — no subprocess, no interpreter.

The MCP bridge previously built ``python3 -c <one-liner>`` commands for TCP
connect/send/dump interactions. The execution gate bans interpreters outright
(correctly), so those tools were structurally dead — and re-enabling them via
the shell would have been a regression. This module implements the same
capabilities with plain asyncio sockets inside the server process:

- ``tcp_request``        connect → optional send → read until EOF/timeout
- ``tcp_hex_dump``       same, returning a hex+ascii dump
- ``tcp_interact``       multi-step send/wait-for/receive on ONE connection

Outbound connection policy: loopback targets are always permitted; any other
destination requires an explicit HITL approval (parity with ncat/socat,
which are PRIVILEGED-class in the exec gate).
"""
from __future__ import annotations

import asyncio
import json
import string


def _printable(data: bytes) -> str:
    return "".join(chr(b) if chr(b) in string.printable and chr(b) not in "\x0b\x0c"
                   else "." for b in data)


def hexdump(data: bytes) -> str:
    lines = []
    for off in range(0, min(len(data), 4096), 16):
        chunk = data[off:off + 16]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        ascpart = _printable(chunk)
        lines.append(f"{off:04x}  {hexpart:<47}  |{ascpart}|")
    if len(data) > 4096:
        lines.append(f"... ({len(data) - 4096} more bytes truncated)")
    return "\n".join(lines)


async def _require_connection_approval(host: str) -> None:
    """Loopback destinations are always permitted; any other destination
    requires an explicit HITL approval (parity with ncat/socat, which are
    PRIVILEGED-class in the exec gate)."""
    try:
        import ipaddress as _ipa
        ip = _ipa.ip_address(host)
        if ip.is_loopback:
            return
    except ValueError:
        pass  # hostname — treat as remote
    from app.nexus.enterprise.gate import approval_store
    approved = await approval_store.request_approval(
        f"outbound TCP connect to {host}", user="mcp")
    if not approved:
        raise PermissionError(
            f"outbound TCP connect to {host} was not approved")


async def tcp_request(host: str, port: int, send_data: str = "",
                      timeout: float = 10.0) -> dict:
    await _require_connection_approval(host)
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port), timeout=timeout)
    received = b""
    try:
        if send_data:
            writer.write(send_data.encode())
            await writer.drain()
        try:
            received = await asyncio.wait_for(reader.read(65536),
                                              timeout=timeout)
        except asyncio.TimeoutError:
            pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    text = received.decode(errors="replace")
    return {"host": host, "port": port, "bytes": len(received),
            "output": text[:20000]}


async def tcp_hex(host: str, port: int, timeout: float = 10.0) -> dict:
    res = await tcp_request(host, port, send_data="", timeout=timeout)
    res["hex"] = hexdump(res["output"].encode(errors="replace")[:4096])
    return res


async def tcp_interact(host: str, port: int, steps: list[dict],
                       timeout: float = 10.0) -> dict:
    """Multi-step protocol interaction over ONE connection.

    P1-F: Connection scope enforcement — loopback targets are always
    permitted; any other destination requires explicit HITL approval,
    matching the policy already applied in ``tcp_request``/``tcp_hex``.
    """
    if not isinstance(steps, list) or not steps or len(steps) > 20:
        raise ValueError("steps must be a non-empty JSON array (max 20)")
    # Enforce outbound scope before opening the socket (same guard as tcp_request).
    await _require_connection_approval(host)
    transcript = []
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port), timeout=timeout)
    try:
        banner = b""
        try:
            banner = await asyncio.wait_for(reader.read(4096), timeout=2.0)
        except asyncio.TimeoutError:
            pass
        if banner:
            transcript.append({"recv": banner.decode(errors="replace")[:4000]})
        for idx, step in enumerate(steps):
            payload = str(step.get("send", ""))
            wait_for = step.get("expect")
            step_timeout = float(step.get("timeout", timeout))
            if payload:
                writer.write(payload.encode())
                await writer.drain()
                transcript.append({"send": payload})
            buf = b""
            try:
                while True:
                    chunk = await asyncio.wait_for(reader.read(4096),
                                                   timeout=step_timeout)
                    if not chunk:
                        break
                    buf += chunk
                    if wait_for and wait_for.encode() in buf:
                        break
                    if len(buf) > 262144:
                        break
            except asyncio.TimeoutError:
                pass
            entry = {"step": idx + 1,
                     "recv": buf.decode(errors="replace")[:8000]}
            if wait_for:
                entry["expect_met"] = bool(wait_for.encode() in buf)
            transcript.append(entry)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    ok = all(t.get("expect_met", True) for t in transcript if "step" in t)
    return {"host": host, "port": port, "transcript": transcript,
            "success": ok}


def parse_steps(steps_json) -> list[dict]:
    steps = json.loads(steps_json) if isinstance(steps_json, str) else steps_json
    if not isinstance(steps, list):
        raise ValueError("steps_json must be a JSON array")
    return steps
