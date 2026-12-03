"""P0-2 ServiceProcessGate authorization validation tests.

Verifies pre-execution validation for service daemon processes (BrowserAgent and StrixProxy).
Ensures fail-closed behavior when given unapproved binaries, forbidden flags, non-headless flags,
or invalid port parameters before subprocess.Popen can be called.
"""
import sys
import os
import pytest
from unittest.mock import MagicMock

from app.services.process_manager_service import (
    validate_service_process,
    ServiceProcessValidationError,
)
from app.services.browser_agent import ObserveBrowser
from app.services.strix_service import ProxyCapture


def test_unapproved_service_name_rejected():
    with pytest.raises(ServiceProcessValidationError, match="Unapproved service process name"):
        validate_service_process("malicious_service", sys.executable, [])


def test_browser_agent_unapproved_executable():
    with pytest.raises(ServiceProcessValidationError, match="Unapproved chromium executable"):
        validate_service_process(
            "browser_agent",
            "/bin/bash",
            ["--headless=new", "--remote-debugging-port=9222"]
        )


def test_browser_agent_forbidden_flag():
    with pytest.raises(ServiceProcessValidationError, match="Forbidden browser flag detected"):
        validate_service_process(
            "browser_agent",
            "/usr/bin/chromium",
            ["--headless=new", "--remote-debugging-port=9222", "--disable-web-security"]
        )


def test_browser_agent_missing_headless():
    with pytest.raises(ServiceProcessValidationError, match="Browser process must run in headless mode"):
        validate_service_process(
            "browser_agent",
            "/usr/bin/chromium",
            ["--remote-debugging-port=9222"]
        )


def test_browser_agent_missing_devtools_port():
    with pytest.raises(ServiceProcessValidationError, match="Browser process missing DevTools port flag"):
        validate_service_process(
            "browser_agent",
            "/usr/bin/chromium",
            ["--headless=new"]
        )


def test_browser_agent_valid_pass():
    assert validate_service_process(
        "browser_agent",
        "/usr/bin/chromium",
        ["--headless=new", "--remote-debugging-port=9222"]
    ) is True


def test_strix_proxy_non_python_executable():
    with pytest.raises(ServiceProcessValidationError, match="Strix proxy must execute via python interpreter"):
        validate_service_process(
            "strix_proxy",
            "/bin/sh",
            ["proxy_script.py", "48080"]
        )


def test_strix_proxy_non_py_script():
    with pytest.raises(ServiceProcessValidationError, match="Strix proxy script must be a .py file"):
        validate_service_process(
            "strix_proxy",
            sys.executable,
            ["proxy_script.sh", "48080"]
        )


def test_strix_proxy_invalid_port():
    with pytest.raises(ServiceProcessValidationError, match="Invalid Strix proxy port"):
        validate_service_process(
            "strix_proxy",
            sys.executable,
            ["proxy_script.py", "999999"]
        )
    with pytest.raises(ServiceProcessValidationError, match="Invalid Strix proxy port"):
        validate_service_process(
            "strix_proxy",
            sys.executable,
            ["proxy_script.py", "not_a_number"]
        )


def test_strix_proxy_valid_pass():
    assert validate_service_process(
        "strix_proxy",
        sys.executable,
        ["/tmp/test_proxy.py", "48080"]
    ) is True


@pytest.mark.asyncio
async def test_browser_agent_launch_fail_closed_prevents_popen(monkeypatch):
    popen_mock = MagicMock()
    monkeypatch.setattr("subprocess.Popen", popen_mock)
    monkeypatch.setattr("os.path.exists", lambda path: True)
    
    # Inject a forbidden flag into chromium_launch_args
    from app.services import browser_agent
    monkeypatch.setattr(
        browser_agent,
        "chromium_launch_args",
        lambda u_dir: ["--headless=new", "--remote-debugging-port=9222", "--disable-web-security"]
    )

    session = ObserveBrowser("http://127.0.0.1")
    with pytest.raises(ServiceProcessValidationError):
        await session._launch()

    popen_mock.assert_not_called()


def test_strix_proxy_launch_fail_closed_prevents_popen(monkeypatch):
    popen_mock = MagicMock()
    monkeypatch.setattr("subprocess.Popen", popen_mock)
    
    proxy = ProxyCapture()
    proxy._proxy_port = 99999  # Invalid port, fails validation

    success = proxy._ensure_proxy()
    assert success is False
    popen_mock.assert_not_called()
