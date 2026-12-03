"""Startup helpers must not terminate an unrelated process by default."""

import socket

from run import _port_is_available


def test_port_probe_reports_an_owned_socket_as_occupied():
    holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    holder.bind(("127.0.0.1", 0))
    port = holder.getsockname()[1]
    try:
        assert _port_is_available("127.0.0.1", port) is False
    finally:
        holder.close()
    assert _port_is_available("127.0.0.1", port) is True
