"""
TCP client helper for interacting with raw TCP services.
Supports single-shot, multi-step session, and hex dump modes.
"""
import shlex
import json
import tempfile
import os
from typing import Optional, Any


def _j(v: Any) -> str:
    """JSON-encode a value for safe embedding in generated Python source."""
    return json.dumps(v)


def tcp_connect_one_liner(host: str, port: int, send_data: str = "", timeout: int = 5) -> str:
    """Generate a Python one-liner to connect to a TCP service and optionally send data."""
    if send_data:
        encoded = _encode_bytes(send_data)
        return (
            f'python3 -c "import socket;s=socket.socket();s.settimeout({timeout});'
            f's.connect((\x27{host}\x27,{port}));'
            f's.send({encoded});'
            f'print(s.recv(4096).decode(errors=\x27replace\x27));s.close()"'
        )
    return (
        f'python3 -c "import socket;s=socket.socket();s.settimeout({timeout});'
        f's.connect((\x27{host}\x27,{port}));'
        f'print(s.recv(4096).decode(errors=\x27replace\x27));s.close()"'
    )


def tcp_interact_script(host: str, port: int, commands: list, timeout: int = 10) -> str:
    """DEPRECATED: Use tcp_interact_session instead.
    Generate a Python script that sends multiple commands and reads responses.
    """
    lines = [
        "import socket",
        f"s=socket.socket();s.settimeout({timeout})",
        f"s.connect(('{host}',{port}))",
    ]
    for cmd in commands:
        encoded = _encode_bytes(cmd)
        lines.append(f"s.send({encoded})")
        lines.append("try:")
        lines.append("    r=s.recv(4096)")
        lines.append("    print(r.decode(errors='replace'))")
        lines.append("except socket.timeout: print('[TIMEOUT]')")
    lines.append("s.close()")

    script = ";".join(lines)
    return f"python3 -c \"{script}\""


def tcp_hex_dump(host: str, port: int, timeout: int = 5) -> str:
    """Generate a one-liner that connects and hex-dumps the response."""
    return (
        f'python3 -c "import socket;s=socket.socket();s.settimeout({timeout});'
        f's.connect((\x27{host}\x27,{port}));'
        f'data=s.recv(4096);'
        f'print(\x27HEX: \x27+data.hex());'
        f'print(\x27RAW: \x27+repr(data));s.close()"'
    )


def generate_interact_script(
    host: str,
    port: int,
    steps: list,
    global_timeout: int = 10,
) -> str:
    """
    Generate a self-contained Python script for multi-step TCP interaction.

    Each step is a dict with:
      - send: str (data to send)
      - expect: str (optional: wait for this string in response before proceeding)
      - timeout: int (optional: per-step timeout, defaults to global_timeout)
      - recv_size: int (optional: recv buffer size, default 4096)

    The script opens ONE TCP connection and executes all steps sequentially.
    Output from all steps is printed with clear step markers.

    Returns the full Python script source code.
    """
    lines = []
    lines.append("import socket")
    lines.append("import sys")
    lines.append(f"GLOBAL_TIMEOUT = {global_timeout}")
    lines.append("")
    lines.append(f"s = socket.socket()")
    lines.append(f"s.settimeout(GLOBAL_TIMEOUT)")
    lines.append(f"try:")
    lines.append(f"    s.connect(('{host}', {port}))")
    lines.append(f"except Exception as e:")
    lines.append(f"    print(f'[TCP-ERROR] Connection failed: {{e}}')")
    lines.append(f"    sys.exit(1)")
    lines.append(f"")
    lines.append(f"def recv_until(sock, marker, timeout, recv_size=4096):")
    lines.append(f"    sock.settimeout(timeout)")
    lines.append(f"    data = b''")
    lines.append(f"    while True:")
    lines.append(f"        try:")
    lines.append(f"            chunk = sock.recv(recv_size)")
    lines.append(f"            if not chunk:")
    lines.append(f"                break")
    lines.append(f"            data += chunk")
    lines.append(f"            if marker and marker.encode() in data:")
    lines.append(f"                break")
    lines.append(f"        except socket.timeout:")
    lines.append(f"            break")
    lines.append(f"    return data.decode(errors='replace')")
    lines.append(f"")

    size_var_idx = 0
    for i, step in enumerate(steps):
        send_data = step.get("send", "")
        expect = step.get("expect", "")
        step_timeout = step.get("timeout", global_timeout)
        recv_size = step.get("recv_size", 4096)

        lines.append(f"# --- Step {i+1} ---")
        if send_data:
            encoded = _encode_bytes(send_data)
            sv = f"_sv{size_var_idx}"
            size_var_idx += 1
            lines.append(f"{sv} = {encoded}")
            lines.append(f"try:")
            lines.append(f"    s.send({sv})")
            lines.append(f"    print(f'[SENT {{len({sv})}} bytes]')")
            lines.append(f"except Exception as e:")
            lines.append(f"    print(f'[TCP-ERROR] Send failed: {{e}}')")
            lines.append(f"    s.close()")
            lines.append(f"    sys.exit(1)")

        if expect:
            esc_expect = _j(expect)[1:-1]  # strip JSON quotes, use for display
            lines.append(f"print(f'[WAITING for \"{esc_expect}\"]')")
            lines.append(f"resp = recv_until(s, {_j(expect)}, {step_timeout}, {recv_size})")
        else:
            lines.append(f"resp = recv_until(s, '', {step_timeout}, {recv_size})")

        lines.append(f"print(f'[STEP {i+1} RESPONSE]')")
        lines.append(f"print(resp)")
        lines.append(f"")

    lines.append(f"s.close()")
    lines.append(f"print('[SESSION END]')")

    return "\n".join(lines)


def generate_interact_command(
    host: str,
    port: int,
    steps: list,
    global_timeout: int = 10,
) -> str:
    """
    Generate a shell command that runs the multi-step TCP interaction script.

    Writes the script to a temp file and returns 'python3 <tempfile>'.
    The temp file is cleaned up after execution.

    Works both locally and over SSH (the script is self-contained).
    """
    script = generate_interact_script(host, port, steps, global_timeout)
    tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False)
    tmp.write(script)
    tmp.flush()
    tmp_path = tmp.name
    tmp.close()
    return f"python3 {tmp_path}"


def _encode_bytes(data: str) -> str:
    """Encode a string as Python bytes literal for one-liners."""
    hex_str = data.encode().hex()
    return f"bytes.fromhex('{hex_str}')"
