import asyncio
from shutil import which
import sys
import time
import warnings
from unittest.mock import patch

import pytest

from rzpipe import open_async


_FAKE_RIZIN_SCRIPT = (
    "import sys, time\n"
    "sys.stdout.buffer.write(b'Warning: startup banner\\n\\x00')\n"
    "sys.stdout.buffer.flush()\n"
    "for line in sys.stdin.buffer:\n"
    "    cmd = line.strip()\n"
    "    if cmd == b'q':\n"
    "        sys.stdout.buffer.write(b'\\x00')\n"
    "        sys.stdout.buffer.flush()\n"
    "        break\n"
    "    if cmd == b'aflj':\n"
    "        sys.stdout.buffer.write(b'[{\"name\":\"main\",\"is-lib\":false,\"is-pure\":\"true\"}]\\x00')\n"
    "        sys.stdout.buffer.flush()\n"
    "    elif cmd == b'big':\n"
    "        sys.stdout.buffer.write(b'Z' * 131072 + b'\\x00')\n"
    "        sys.stdout.buffer.flush()\n"
    "    elif cmd == b'slow':\n"
    "        time.sleep(5.0)\n"
    "        sys.stdout.buffer.write(b'STALE\\x00')\n"
    "        sys.stdout.buffer.flush()\n"
    "    elif cmd == b'crash':\n"
    "        sys.exit(2)\n"
    "    else:\n"
    "        sys.stdout.buffer.write(b'echo:' + cmd + b'\\x00')\n"
    "        sys.stdout.buffer.flush()\n"
)


def _patch_async_subprocess(script, spawned):
    real_exec = asyncio.create_subprocess_exec

    async def fake_exec(program, *args, **kwargs):
        proc = await real_exec(sys.executable, "-c", script, **kwargs)
        spawned.append(proc)
        return proc

    return patch.object(asyncio, "create_subprocess_exec", side_effect=fake_exec)


def test_open_async_startup_banner_large_output_and_cleanup():
    """
    open_async must work on Python 3.10+/3.14 (no loop= kwarg, no get_child_watcher),
    consume full multi-byte startup banners up to NUL, stream >64 KiB outputs via
    readuntil(b'\\x00'), invoke callbacks, and reap the subprocess on exit.
    """
    spawned = []
    callbacks = []

    with patch.object(open_async, "get_rizin_path", return_value="rizin"):
        with _patch_async_subprocess(_FAKE_RIZIN_SCRIPT, spawned):
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", RuntimeWarning)
                with open_async.open("dummy") as rz:
                    out = rz.cmd("ping\r\n", callback=callbacks.append)
                    assert out == "echo:ping"
                    assert callbacks == ["echo:ping"]

                    big = rz.cmd("big")
                    assert len(big) == 131072
                    assert big == "Z" * 131072

                    funcs = rz.cmdJ("aflj")
                    assert len(funcs) == 1
                    assert funcs[0].name == "main"
                    assert funcs[0].is_lib is False
                    assert funcs[0].is_pure == "true"

                    with pytest.raises(ValueError, match=r"NUL"):
                        rz.cmd("i\x00evil")

                assert rz._loop.is_closed()

    runtime_warnings = [w for w in caught if issubclass(w.category, RuntimeWarning)]
    assert runtime_warnings == []
    assert len(spawned) == 1
    assert spawned[0].returncode is not None


def test_open_async_quit_idempotent_and_unused_context():
    """
    Unused context manager must not spawn a process on exit; quit() must reap the
    child, be idempotent, and make subsequent cmd() calls fail with BrokenPipeError.
    """
    spawned = []

    with patch.object(open_async, "get_rizin_path", return_value="rizin"):
        with _patch_async_subprocess(_FAKE_RIZIN_SCRIPT, spawned):
            with open_async.open("dummy"):
                pass
            assert spawned == []

            with open_async.open("dummy") as rz:
                assert rz.cmd("hi") == "echo:hi"
                rz.quit()
                rz.quit()
                with pytest.raises(BrokenPipeError, match=r"not running"):
                    rz.cmd("hi")

    assert len(spawned) == 1
    assert spawned[0].returncode is not None


def test_open_async_aenter_aexit_reaps_process():
    """
    async with open_async.open(...) must terminate and reap self.process and
    close the private loop cleanly on __aexit__.
    """
    spawned = []

    async def run():
        async with open_async.open("dummy") as rz:
            fut = asyncio.get_running_loop().create_future()
            out = await rz._cmd_process("hello", fut, None)
            assert out == "echo:hello"
            assert hasattr(rz, "process")
        assert not hasattr(rz, "process")
        assert rz._loop.is_closed()

    with patch.object(open_async, "get_rizin_path", return_value="rizin"):
        with _patch_async_subprocess(_FAKE_RIZIN_SCRIPT, spawned):
            asyncio.run(run())

    assert len(spawned) == 1
    assert spawned[0].returncode is not None


def test_open_async_wait_runs_tasks_without_unawaited_warning():
    """
    wait() must actually await asyncio tasks/futures/coroutines without passing
    loop= or leaving unawaited coroutines.
    """
    completed = []

    async def worker(tag):
        await asyncio.sleep(0.01)
        completed.append(tag)
        return tag

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", RuntimeWarning)
        with open_async.open("") as rz:
            t1 = rz._loop.create_task(worker("a"))
            t2 = rz._loop.create_task(worker("b"))
            done, pending = rz.wait([t1, t2])
            assert t1 in done and t2 in done
            assert not pending
            assert sorted(completed) == ["a", "b"]

            t3 = rz._loop.create_task(worker("c"))
            done_single, pending_single = rz.wait(t3)
            assert t3 in done_single
            assert not pending_single

            done_coro, pending_coro = rz.wait(worker("d"))
            assert len(done_coro) == 1
            assert not pending_coro
            assert "d" in completed

            # Non-awaitables (e.g. strings already returned by cmd()) are clean no-ops
            assert rz.wait("already-done") is None
            assert rz.wait(None) is None

    runtime_warnings = [w for w in caught if issubclass(w.category, RuntimeWarning)]
    assert runtime_warnings == []


def test_open_async_startup_and_mid_session_eof_reaps():
    """
    Early exit before initial NUL or mid-session EOF must raise BrokenPipeError
    and reap the child process without leaking zombies.
    """
    spawned = []
    early_exit_script = "import sys; sys.exit(1)"

    with patch.object(open_async, "get_rizin_path", return_value="rizin"):
        with _patch_async_subprocess(early_exit_script, spawned):
            with open_async.open("dummy") as rz:
                with pytest.raises(BrokenPipeError, match=r"before initializing"):
                    rz.cmd("i")

    assert len(spawned) == 1
    assert spawned[0].returncode == 1

    spawned_mid = []
    with patch.object(open_async, "get_rizin_path", return_value="rizin"):
        with _patch_async_subprocess(_FAKE_RIZIN_SCRIPT, spawned_mid):
            with open_async.open("dummy") as rz:
                assert rz.cmd("ok") == "echo:ok"
                with pytest.raises(BrokenPipeError, match=r"closed stdout unexpectedly"):
                    rz.cmd("crash")
                assert not hasattr(rz, "process")

    assert len(spawned_mid) == 1
    assert spawned_mid[0].returncode == 2


def test_open_async_timeout_terminates_process_prevents_stale_reads():
    """
    TimerTimeout interrupting open_async cmd() must fire promptly and terminate/reap
    the child so subsequent calls cannot silently read stale output.
    """
    spawned = []

    with patch.object(open_async, "get_rizin_path", return_value="rizin"):
        with _patch_async_subprocess(_FAKE_RIZIN_SCRIPT, spawned):
            with open_async.open("dummy") as rz:
                assert rz.cmd("ok") == "echo:ok"
                rz.set_timeout(0.1)
                t0 = time.monotonic()
                with pytest.raises(TimeoutError, match=r"Timeout reached on cmd: 'slow'"):
                    rz.cmd("slow")
                assert time.monotonic() - t0 < 2.0
                assert not hasattr(rz, "process")
                with pytest.raises(BrokenPipeError, match=r"not running"):
                    rz.cmd("after")

    assert len(spawned) == 1
    assert spawned[0].returncode is not None


def test_open_async_tcp_does_not_duplicate_first_chunk_and_closes_writer():
    """
    _cmd_tcp() must not pass loop=, must drain writes, must not duplicate the
    first received chunk, and must close/wait_closed the StreamWriter.
    """
    class FakeReader:
        def __init__(self, chunks):
            self._chunks = list(chunks)

        async def read(self, n):
            if self._chunks:
                return self._chunks.pop(0)
            return b""

    class FakeWriter:
        def __init__(self):
            self.written = bytearray()
            self.drained = False
            self.closed = False
            self.waited_closed = False

        def write(self, data):
            self.written.extend(data)

        async def drain(self):
            self.drained = True

        def close(self):
            self.closed = True

        async def wait_closed(self):
            self.waited_closed = True

    reader = FakeReader([b"first-", b"second", b""])
    writer = FakeWriter()

    async def fake_open_connection(host, port):
        assert host == "127.0.0.1"
        assert port == "9080"
        return reader, writer

    with patch.object(asyncio, "open_connection", side_effect=fake_open_connection):
        with open_async.open("tcp://127.0.0.1:9080") as rz:
            res = rz.cmd("pi 1")
            assert res == "first-second"

    assert bytes(writer.written) == b"pi 1"
    assert writer.drained
    assert writer.closed
    assert writer.waited_closed


@pytest.mark.skipif(which("rizin") is None, reason="rizin not found in PATH")
def test_real_rizin_open_async_and_cmdJ():
    """
    End-to-end test against real rizin: open_async on Python 3.14 + cmdJ('aflj')
    with hyphenated keys like 'is-lib', 'is-pure', 'is-noreturn'.
    """
    target = which("ls") or "--"
    with open_async.open(target) as rz:
        if target != "--":
            rz.cmd("af @ entry0")
            funcs = rz.cmdJ("aflj")
            assert isinstance(funcs, list) and len(funcs) >= 1
            assert hasattr(funcs[0], "name")
            assert hasattr(funcs[0], "is_pure")
        else:
            assert rz.cmd("?e ok").strip() == "ok"

