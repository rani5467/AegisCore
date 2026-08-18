import pytest
from app.nexus.executor import _split_chain, shell_exec, _mission_target, set_mission_target
from app.nexus.models import ExecutionResult


# ── _split_chain unit tests ──

class TestSplitChain:
    def test_no_operator(self):
        assert _split_chain("echo hello") == [("echo hello", "")]

    def test_and_operator(self):
        assert _split_chain("echo a && echo b") == [("echo a", "&&"), ("echo b", "")]

    def test_or_operator(self):
        assert _split_chain("echo a || echo b") == [("echo a", "||"), ("echo b", "")]

    def test_semicolon_operator(self):
        assert _split_chain("echo a; echo b; echo c") == [("echo a", ";"), ("echo b", ";"), ("echo c", "")]

    def test_mixed_operators(self):
        result = _split_chain("cmd1 || cmd2 && cmd3")
        assert result == [("cmd1", "||"), ("cmd2", "&&"), ("cmd3", "")]

    def test_quoted_and_within_strings(self):
        result = _split_chain('echo "foo && bar"')
        assert result == [('echo "foo && bar"', "")]

    def test_quoted_semicolon_within_strings(self):
        result = _split_chain("echo 'foo ; bar'")
        assert result == [("echo 'foo ; bar'", "")]

    def test_mixed_quoted_and_real_operator(self):
        result = _split_chain("echo 'foo && bar' && echo baz")
        assert result == [("echo 'foo && bar'", "&&"), ("echo baz", "")]

    def test_semicolon_with_spaces(self):
        result = _split_chain("cmd1 ; cmd2")
        assert result == [("cmd1", ";"), ("cmd2", "")]

    def test_double_pipe_no_spaces(self):
        result = _split_chain("cmd1||cmd2")
        assert result == [("cmd1", "||"), ("cmd2", "")]


# ── shell_exec integration tests ──

@pytest.mark.asyncio
async def test_empty_command():
    result = await shell_exec("")
    assert result.return_code == -1
    assert "Empty command" in result.stderr


@pytest.mark.asyncio
async def test_basic_echo():
    result = await shell_exec("echo hello world")
    assert result.return_code == 0
    assert "hello world" in result.stdout


@pytest.mark.asyncio
async def test_and_chain_success():
    result = await shell_exec("echo a && echo b && echo c")
    assert result.return_code == 0
    assert "a" in result.stdout
    assert "b" in result.stdout
    assert "c" in result.stdout


@pytest.mark.asyncio
async def test_and_chain_failure_stops():
    result = await shell_exec("echo a && nonexistent_cmd_xyz && echo c")
    assert result.return_code != 0
    assert "a" in result.stdout


@pytest.mark.asyncio
async def test_semicolon_chain_all_run():
    result = await shell_exec("echo a; echo b; echo c")
    assert result.return_code == 0
    assert "a" in result.stdout
    assert "b" in result.stdout
    assert "c" in result.stdout


@pytest.mark.asyncio
async def test_or_chain_stops_on_success():
    result = await shell_exec("echo a || echo b")
    assert result.return_code == 0
    assert "a" in result.stdout


@pytest.mark.asyncio
async def test_pipeline():
    result = await shell_exec("echo hello world | wc -w")
    assert result.return_code == 0
    assert "2" in result.stdout


@pytest.mark.asyncio
async def test_redirect():
    import os, tempfile
    tmp = tempfile.mktemp()
    try:
        result = await shell_exec(f"echo hello123 > {tmp}")
        assert result.return_code == 0
        with open(tmp) as f:
            content = f.read()
        assert "hello123" in content
    finally:
        os.unlink(tmp)


@pytest.mark.asyncio
async def test_redirect_append():
    import os, tempfile
    tmp = tempfile.mktemp()
    try:
        with open(tmp, "w") as f:
            f.write("first\n")
        result = await shell_exec(f"echo second >> {tmp}")
        assert result.return_code == 0
        with open(tmp) as f:
            content = f.read()
        assert "first" in content
        assert "second" in content
    finally:
        os.unlink(tmp)


@pytest.mark.asyncio
async def test_chain_with_pipe():
    result = await shell_exec("echo hello world && echo goodbye | wc -w")
    assert result.return_code == 0


@pytest.mark.asyncio
async def test_mcp_converter_basic():
    result = await shell_exec("run_grep('hello', '/dev/null')")
    assert result.return_code in (0, 1)  # grep returns 1 if no match


@pytest.mark.asyncio
async def test_mcp_converter_with_redirect():
    import os, tempfile
    tmp = tempfile.mktemp()
    try:
        result = await shell_exec(f"run_echo('test123') > {tmp}")
        assert result.return_code == 0
    finally:
        os.unlink(tmp)


@pytest.mark.asyncio
async def test_verifier_rejects_blocked_command():
    result = await shell_exec("reboot")
    assert result.return_code == -1
    assert "not allowed" in result.stderr.lower()


@pytest.mark.asyncio
async def test_allowed_command_ssh_detection():
    set_mission_target("127.0.0.1")
    result = await shell_exec("ssh user@host 'whoami'")
    # Verifier blocks SSH without StrictHostKeyChecking=no
    assert result.return_code == -2


@pytest.mark.asyncio
async def test_verifier_rejects_placeholder():
    set_mission_target("127.0.0.1")
    # cat is a safe command (no HITL gate trigger), but [placeholder] triggers verifier
    result = await shell_exec("cat [filename]")
    assert result.return_code == -2  # verifier blocks placeholder
