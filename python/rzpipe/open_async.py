# -*- coding: utf-8 -*-
"""open_async.py
This script use code from rzpipe-async/open_p3.py script.

"""
import asyncio
import inspect
import os
import re
import typing
from collections.abc import Iterable
from contextlib import ContextDecorator
from urllib.parse import quote, urlparse

from .open_base import OpenBase, TimerTimeout, get_rizin_path


class open(OpenBase, ContextDecorator):
    # --------------------------------------------------------------------------
    # Context manager functions
    # --------------------------------------------------------------------------
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        await self.aclose()
        return False

    def close(self):
        self._closed = True
        try:
            self._quit_process(send_quit=True)
        finally:
            if not self._loop.is_closed() and not self._loop.is_running():
                pending = [t for t in asyncio.all_tasks(self._loop) if not t.done()]
                for t in pending:
                    t.cancel()
                if pending:
                    self._loop.run_until_complete(
                        asyncio.gather(*pending, return_exceptions=True)
                    )
            if self._loop.is_running():
                self._loop.stop()
            if not self._loop.is_closed():
                self._loop.close()

    async def aclose(self):
        self._closed = True
        self._process_closed = True
        proc = getattr(self, "process", None)
        if proc is not None:
            proc_loop = getattr(proc, "_loop", None) or getattr(
                getattr(proc, "_transport", None), "_loop", None
            )
            running_loop = asyncio.get_running_loop()
            if proc_loop is None or proc_loop is running_loop:
                await self._terminate_process_async(proc, send_quit=True)
            else:
                self._quit_process(send_quit=False)
        if not self._loop.is_running() and not self._loop.is_closed():
            self._loop.close()

    def quit(self):
        """Quit current rzpipe session and kill"""
        self._quit_process(send_quit=True)

    @staticmethod
    async def _read_until_nul(stream):
        chunks = []
        while True:
            try:
                chunk = await stream.readuntil(b"\x00")
            except asyncio.LimitOverrunError as exc:
                if exc.consumed > 0:
                    chunks.append(await stream.readexactly(exc.consumed))
                else:
                    data = await stream.read(65536)
                    if not data:
                        raise asyncio.IncompleteReadError(b"".join(chunks), None)
                    chunks.append(data)
                continue
            chunks.append(chunk[:-1])
            return b"".join(chunks)

    async def _terminate_process_async(self, proc=None, send_quit=False):
        if proc is None:
            proc = getattr(self, "process", None)
        if proc is None:
            return
        if getattr(self, "process", None) is proc:
            delattr(self, "process")
        try:
            if send_quit and proc.returncode is None and proc.stdin is not None:
                if proc.stdin.is_closing() is not True:
                    try:
                        proc.stdin.write(b"q\n")
                        await proc.stdin.drain()
                    except (OSError, RuntimeError):
                        pass
            if proc.stdin is not None:
                try:
                    if proc.stdin.is_closing() is not True:
                        proc.stdin.close()
                    wait_closed = getattr(proc.stdin, "wait_closed", None)
                    if wait_closed is not None:
                        await wait_closed()
                except (OSError, RuntimeError):
                    pass
            if proc.returncode is None:
                if send_quit:
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=1.0)
                    except asyncio.TimeoutError:
                        pass
                if proc.returncode is None:
                    try:
                        proc.terminate()
                    except ProcessLookupError:
                        pass
                    try:
                        await asyncio.wait_for(
                            proc.wait(), timeout=2.0 if send_quit else 0.5
                        )
                    except asyncio.TimeoutError:
                        try:
                            proc.kill()
                        except ProcessLookupError:
                            pass
                        await proc.wait()
            else:
                await proc.wait()
        finally:
            transport = getattr(proc, "_transport", None)
            if transport is not None:
                try:
                    transport.close()
                except Exception:
                    pass
            await asyncio.sleep(0)

    def _quit_process(self, send_quit=False):
        self._process_closed = True
        proc = getattr(self, "process", None)
        if proc is None:
            return
        loop = getattr(self, "_loop", None)
        if loop is not None and not loop.is_closed() and not loop.is_running():
            pending = [t for t in asyncio.all_tasks(loop) if not t.done()]
            for t in pending:
                t.cancel()
            if pending:
                loop.run_until_complete(
                    asyncio.gather(*pending, return_exceptions=True)
                )
            loop.run_until_complete(
                self._terminate_process_async(proc, send_quit=send_quit)
            )
            return
        if getattr(self, "process", None) is proc:
            delattr(self, "process")
        if getattr(proc, "returncode", None) is None:
            try:
                proc.terminate()
            except (ProcessLookupError, OSError):
                pass
            try:
                proc.kill()
            except (ProcessLookupError, OSError):
                pass
        transport = getattr(proc, "_transport", None)
        if transport is not None:
            try:
                transport.close()
            except Exception:
                pass
        pid = getattr(proc, "pid", None)
        if isinstance(pid, int) and pid > 0 and os.name != "nt":
            try:
                os.waitpid(pid, 0)
            except ChildProcessError:
                pass

    def __init__(self, filename="", flags=None, rz_home=None, **kwargs):
        super(open, self).__init__(filename, flags, **kwargs)

        if flags is None:
            flags = []

        self.rz_home = rz_home
        self._closed = False
        self._process_closed = False

        if os.name == "nt":
            self._loop = asyncio.ProactorEventLoop()
        else:
            self._loop = asyncio.new_event_loop()

        self._async = True

        if filename.startswith("http://"):
            self._cmd_coro = self._cmd_http
            self.uri = "/cmd"

            _tmp = urlparse(filename)
            self._host = _tmp.hostname
            self._port = _tmp.port

        elif filename.startswith("ccall://"):
            self._async = False
            self._cmd = self._cmd_native
            self.uri = filename[7:]

        elif filename.startswith("tcp://"):

            r = re.match(r"tcp://(\d+\.\d+.\d+.\d+):(\d+)/?", filename)
            if not r:
                raise ValueError("You must provide the tcp address in this format:\n"
                                 "tcp://xxx.xxx.xxx.xxx:yyyy")

            self._cmd_coro = self._cmd_tcp
            self._host = r.group(1)
            self._port = r.group(2)
        elif filename.startswith("https://"):
            raise ValueError("https protocol is not supported yet")
        elif filename:

            self._cmd_coro = self._cmd_process

            cmd = ["-q0", filename]
            cmd = cmd[:1] + flags + cmd[1:]
            self._process_start_cmd = cmd

        else:
            self._async = False

        if self._async and "_cmd" in self.__dict__:
            del self._cmd

    def _on_cmd_finished(self, future):
        """
        After a command is invoked this helper invokes the callback that is returned by the _cmd_*
        coroutine methods.

        :param future:
        :return:
        """
        result, callback = future.result()

        if callback:
            callback(result)

    def _cmd(self, cmd, **kwargs):
        if self._closed or self._process_closed or self._loop.is_closed():
            raise BrokenPipeError("ERROR: rizin process is not running")
        # Get callback, if available
        callback = kwargs.get("callback")
        future = self._loop.create_future()
        future.add_done_callback(self._on_cmd_finished)

        task = self._loop.create_task(self._cmd_coro(cmd, future, callback))

        # Create and start a new task (coroutine)
        try:
            if self._cmd_timeout_secs > 0:
                try:
                    return self._loop.run_until_complete(
                        asyncio.wait_for(task, timeout=self._cmd_timeout_secs)
                    )
                except asyncio.TimeoutError:
                    raise TimerTimeout() from None
            self._loop.run_until_complete(task)
        except BaseException:
            if not task.done():
                task.cancel()
                try:
                    self._loop.run_until_complete(task)
                except BaseException:
                    pass
            raise
        return task.result() if task else None

    async def _cmd_process(self, cmd, future, callback):
        if not hasattr(self, "process"):
            if self._process_closed:
                raise BrokenPipeError("ERROR: rizin process is not running")
            if self.rz_home is not None:
                if not os.path.isdir(self.rz_home):
                    raise Exception(
                        "`rizinhome` passed to `open` is invalid, leave it None or put a valid path to rizin folder"
                    )
                rz_path = os.path.join(self.rz_home, "rizin")
                if os.name == "nt":
                    rz_path += ".exe"
            else:
                rz_path = get_rizin_path()

            # Init the process
            self.process = await asyncio.create_subprocess_exec(
                rz_path,
                *self._process_start_cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
            )

            # Reads any startup banners and the initial \x00
            try:
                await self._read_until_nul(self.process.stdout)
            except asyncio.IncompleteReadError:
                await self._terminate_process_async(self.process, send_quit=False)
                self._process_closed = True
                raise BrokenPipeError(
                    "ERROR: rizin exited before initializing pipe"
                ) from None
            except BaseException:
                await self._terminate_process_async(self.process, send_quit=False)
                self._process_closed = True
                raise

        if "\x00" in cmd:
            raise ValueError("command must not contain NUL bytes")
        normalized_cmd = cmd.strip().replace("\r", "").replace("\n", ";")
        try:
            self.process.stdin.write((normalized_cmd + "\n").encode("utf-8"))
            await self.process.stdin.drain()
            raw = await self._read_until_nul(self.process.stdout)
        except (BrokenPipeError, ConnectionResetError, asyncio.IncompleteReadError):
            await self._terminate_process_async(self.process, send_quit=False)
            self._process_closed = True
            raise BrokenPipeError(
                "ERROR: rizin process closed stdout unexpectedly"
            ) from None

        decoded_buffer = raw.decode("utf-8", errors="ignore")
        if future is not None and not future.done():
            future.set_result((decoded_buffer, callback))
        return decoded_buffer

    async def _cmd_http(self, cmd, future, callback):
        writer = None
        try:
            quoted_cmd = quote(cmd)

            reader, writer = await asyncio.open_connection(self._host, self._port)

            message = "\n\r".join(
                [
                    "GET /cmd/%s HTTP/1.1" % quoted_cmd,
                    "Host: %s:%s" % (self._host, self._port),
                    "User-Agent: rzpipe/Python Client",
                    "Accept: */*",
                    "",
                    "",
                ]
            ).encode()

            writer.write(message)
            await writer.drain()
            res = []
            while True:
                data = await reader.read(4096)
                if not data:
                    break
                res.append(data)

            res = b"".join(res)

            # Remove http headers
            start = 0
            for x in res.splitlines():
                if not x:
                    start += 1
                    break
                start += len(x) + 1  # +1 because we must be count '\n'
            res = res[start:].decode("utf-8", errors="ignore")
            if future is not None and not future.done():
                future.set_result((res, callback))
            return res

        except Exception as e:
            if future is not None and not future.done():
                future.set_result((str(e), callback))
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

    async def _cmd_tcp(self, cmd, future, callback):
        writer = None
        try:
            reader, writer = await asyncio.open_connection(self._host, self._port)

            writer.write(cmd.encode("utf-8"))
            await writer.drain()

            res = []
            while True:
                data = await reader.read(4096)
                if not data:
                    break
                res.append(data)
            res = b"".join(res).decode("utf-8", errors="ignore")
            if future is not None and not future.done():
                future.set_result((res, callback))
            return res

        except Exception as e:
            if future is not None and not future.done():
                future.set_result((str(e), callback))
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

    def wait(self, task: typing.Union[asyncio.Task, asyncio.Future]):
        """
        Wait until the task or future is finished.

        :param task:
        :return:
        """
        if task is None:
            return None
        if (
            isinstance(task, (asyncio.Future, str, bytes))
            or inspect.isawaitable(task)
            or not isinstance(task, Iterable)
        ):
            tasks = [task]
        else:
            tasks = list(task)

        pending = []
        for item in tasks:
            if isinstance(item, asyncio.Future):
                pending.append(item)
            elif inspect.isawaitable(item):
                if self._loop.is_running():
                    pending.append(asyncio.ensure_future(item))
                else:
                    pending.append(self._loop.create_task(item))

        if not pending:
            return None

        if self._loop.is_running():
            return asyncio.wait(pending)
        if self._loop.is_closed():
            raise RuntimeError("Event loop is closed")
        return self._loop.run_until_complete(asyncio.wait(pending))
