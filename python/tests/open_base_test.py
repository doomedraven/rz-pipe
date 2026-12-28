import ctypes
import json
import os
import sys
import threading
from shutil import which
from unittest.mock import patch

import pytest

from rzpipe import open_base


def test_constructor_win():
    if sys.platform.startswith("nt"):
        pytest.skip("skipping windows-only tests")
    # TODO: setup vagrant or similar to be able to add proper windows tests


def test_constructor_linux():
    """
    Tests the OpenBase constructor, the context manager and using
    OpenBase.cmd with the _cmd_native default.

    :return:
    """
    if sys.platform.startswith("win"):
        pytest.skip("skipping linux-only tests")
    with open_base.OpenBase(which('ls')) as base:
        base.cmd("s entry0; pd 20")


def test_jo2po_normalizes_hyphens_and_non_identifiers():
    """
    jo2po() must normalize hyphens, dots, keywords, leading digits/underscores,
    other non-identifier chars, and collisions (e.g. Rizin aflj 'is-lib', 'is-pure',
    'is-noreturn').
    """
    payload = json.dumps(
        [
            {
                "name": "sym.main",
                "is-lib": False,
                "is-pure": "true",
                "is-noreturn": False,
                "class": "entry",
                "from": 0x1000,
                "bin.bits": 64,
                "0day": 1,
                "_priv": 2,
                "a/b:c d": 3,
                "a-b": 10,
                "a_b": 20,
                "": 99,
            }
        ]
    )
    objs = open_base.jo2po(payload)
    assert len(objs) == 1
    fn = objs[0]
    assert fn.name == "sym.main"
    assert fn.is_lib is False
    assert fn.is_pure == "true"
    assert fn.is_noreturn is False
    assert fn.klass == "entry"
    assert fn.from_ == 0x1000
    assert fn.bin_bits == 64
    assert fn.f_0day == 1
    assert fn.f_priv == 2
    assert fn.a_b_c_d == 3
    assert fn.a_b == 10
    assert fn.a_b_1 == 20
    assert fn.f_ == 99


def test_cmd_pipe_loops_until_nul_on_short_reads():
    """
    _cmd_pipe() must continue reading across short (<4096 byte) chunks until
    the NUL terminator arrives and handle short os.write() calls.
    """
    if os.name == "nt":
        pytest.skip("POSIX os.pipe test")

    instance = open_base.OpenBase.__new__(open_base.OpenBase)
    instance.pipe = [10, 11]

    read_chunks = iter([b"part1-", b"part2-", b"part3\x00trailing"])
    written = bytearray()

    def fake_write(fd, data):
        assert fd == 11
        chunk = bytes(data[:2])
        written.extend(chunk)
        return len(chunk)

    def fake_read(fd, size):
        assert fd == 10
        return next(read_chunks, b"")

    with patch.object(os, "write", side_effect=fake_write):
        with patch.object(os, "read", side_effect=fake_read):
            result = instance._cmd_pipe("aflj\r\n")

    assert result == "part1-part2-part3"
    assert bytes(written) == b"aflj"

    # Real OS pipe test with delayed second chunk (< 4096 bytes)
    in_r, in_w = os.pipe()
    out_r, out_w = os.pipe()
    try:
        instance.pipe = [in_r, out_w]

        def responder():
            cmd = os.read(out_r, 4096)
            assert cmd == b"i"
            os.write(in_w, b"first ")
            os.write(in_w, b"second\x00")

        t = threading.Thread(target=responder)
        t.start()
        try:
            assert instance._cmd_pipe("i") == "first second"
        finally:
            t.join(timeout=5)
    finally:
        for fd in (in_r, in_w, out_r, out_w):
            os.close(fd)

    # Embedded NUL in command is rejected
    with pytest.raises(ValueError, match=r"NUL"):
        instance._cmd_pipe("i\x00bad")


def test_raise_exception_on_thread_uses_c_ulong():
    """
    raise_exception_on_thread() must pass ctypes.c_ulong(target_tid) for unsigned
    64-bit / Win64 thread IDs and reset with a pointer-sized NULL on ret > 1.
    """
    calls = []

    def fake_set_async_exc(tid, exc):
        calls.append((tid, exc))
        return 1

    high_tid = 0x80000001
    with patch.object(
        ctypes.pythonapi, "PyThreadState_SetAsyncExc", side_effect=fake_set_async_exc
    ):
        open_base.raise_exception_on_thread(high_tid)

    assert len(calls) == 1
    tid_arg, exc_arg = calls[0]
    assert isinstance(tid_arg, ctypes.c_ulong)
    assert tid_arg.value == high_tid
    assert exc_arg.value is open_base.TimerTimeout

    # ret == 0 raises ValueError
    with patch.object(ctypes.pythonapi, "PyThreadState_SetAsyncExc", return_value=0):
        with pytest.raises(ValueError, match=r"invalid thread id"):
            open_base.raise_exception_on_thread(12345)

    # ret > 1 resets state and raises SystemError
    reset_calls = []

    def fake_multi(tid, exc):
        reset_calls.append((tid, exc))
        return 2 if len(reset_calls) == 1 else 0

    with patch.object(
        ctypes.pythonapi, "PyThreadState_SetAsyncExc", side_effect=fake_multi
    ):
        with pytest.raises(SystemError):
            open_base.raise_exception_on_thread(42)

    assert len(reset_calls) == 2
    assert isinstance(reset_calls[1][0], ctypes.c_ulong)
    assert isinstance(reset_calls[1][1], ctypes.c_void_p)
    assert reset_calls[1][1].value is None
