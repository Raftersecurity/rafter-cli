"""The MCP SDK's server, with rafter's argument checks and an orderly end on stdio."""
from __future__ import annotations

import asyncio
import contextvars
import functools
import inspect
import os
import sys
import threading
from concurrent.futures import Future
from typing import Any

import anyio
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.server.stdio import stdio_server
from mcp.shared.message import SessionMessage
from mcp.types import INTERNAL_ERROR, ErrorData, JSONRPCError, JSONRPCMessage, JSONRPCRequest, JSONRPCResponse

from .mcp_arguments import InvalidArguments, check_arguments

# After the input closes, how long to wait for the next answer. Longer than any
# one tool should take: a Betterleaks scan alone may run for 60 seconds. A tool
# that never releases the interpreter lock, such as a very slow pattern, stops
# this clock too.
DRAIN_SECONDS = 180
# How long a call waits for a cancelled call to end.
CANCELLED_SECONDS = 60
# From the last answer to the end of the process, for a cancelled call that
# still runs; and after giving up, for everything else.
EXIT_SECONDS = 5
LAST_RESORT_SECONDS = 30

_arguments: contextvars.ContextVar[dict] = contextvars.ContextVar("arguments")


class RafterMCP(FastMCP):
    _turn: anyio.Lock | None = None
    _running: Future | None = None

    def tool(self, *args, **kwargs):
        """Register a tool that runs in a thread, one call at a time and in order.

        On the event loop a slow tool would stop everything else, including
        the reading of further requests and the limit on the wait for it.
        """
        register = super().tool(*args, **kwargs)

        def decorator(fn):
            @functools.wraps(fn)
            async def in_thread(**defaults):
                return await self._run(functools.partial(fn, **{**defaults, **_arguments.get({})}))

            # Older SDKs look up the names in the annotations in this module.
            in_thread.__signature__ = inspect.signature(fn, eval_str=True)
            register(in_thread)
            return fn

        return decorator

    async def _run(self, call):
        if self._turn is None:
            self._turn = anyio.Lock()
        async with self._turn:
            # A cancelled call has left the lock, but its thread goes on.
            if not await self._idle(CANCELLED_SECONDS):
                raise RuntimeError("An earlier call was cancelled and is still running. Try again later")
            ended: Future = Future()
            ended.set_running_or_notify_cancel()  # so that a cancelled wait does not end it
            outcome: list = []

            def run() -> None:
                try:
                    outcome.extend((True, call()))
                except BaseException as exc:
                    outcome.extend((False, exc))
                finally:
                    ended.set_result(None)

            self._running = ended
            # A daemon thread, because Python waits at exit for any other kind.
            threading.Thread(target=contextvars.copy_context().run, args=(run,), daemon=True).start()
            await asyncio.wrap_future(ended)
            succeeded, value = outcome
            if succeeded:
                return value
            raise value

    async def _idle(self, seconds: float) -> bool:
        if self._running is None or self._running.done():
            return True
        await asyncio.wait({asyncio.wrap_future(self._running)}, timeout=seconds)
        return self._running.done()

    async def call_tool(self, name: str, arguments: dict[str, Any]):
        schema = next((t.inputSchema for t in await self.list_tools() if t.name == name), None)
        if schema is None:
            raise ToolError(f"Unknown tool: {name}")
        try:
            checked = check_arguments(name, schema, arguments)
        except InvalidArguments as exc:
            raise ToolError(str(exc)) from None
        # The SDK decodes text that happens to be JSON, so the tool gets the
        # checked arguments directly and the SDK a stand-in for each text.
        token = _arguments.set(checked)
        try:
            return await super().call_tool(name, {k: "text" if isinstance(v, str) else v for k, v in checked.items()})
        except ToolError as exc:
            if isinstance(exc.__cause__, InvalidArguments):
                raise ToolError(str(exc.__cause__)) from None
            raise
        finally:
            _arguments.reset(token)

    async def run_stdio_async(self) -> None:
        """Serve stdio, and answer every request that was read before stopping.

        The SDK's server cancels the calls in progress as soon as its input
        ends. So it gets an input of its own here, which ends only when every
        request has its answer.
        """
        handle_message = self._mcp_server._handle_message

        async def handle_message_to_its_end(message, *rest) -> None:
            try:
                await handle_message(message, *rest)
            except asyncio.CancelledError:
                # SDKs before 1.13 let the cancel of one call end the server.
                if not getattr(message, "cancelled", False):
                    raise

        self._mcp_server._handle_message = handle_message_to_its_end

        waiting: list[str | int] = []
        answered = anyio.Event()
        status = 0

        async with stdio_server() as (client_in, client_out):
            to_server, server_in = anyio.create_memory_object_stream[SessionMessage | Exception](0)
            server_out, from_server = anyio.create_memory_object_stream[SessionMessage](0)

            async def pass_requests() -> None:
                nonlocal status
                async with client_in, to_server:
                    async for message in client_in:
                        if isinstance(message, SessionMessage) and isinstance(message.message.root, JSONRPCRequest):
                            waiting.append(message.message.root.id)
                        await to_server.send(message)
                    while waiting:
                        with anyio.move_on_after(DRAIN_SECONDS) as limit:
                            await answered.wait()
                        if limit.cancelled_caught:
                            status = 1
                            break
                    if status:
                        # Whatever still holds the process, such as a full output
                        # pipe, does not hold it longer than this. Never after
                        # success: a slow client would get a cut answer and exit 0.
                        last_resort = threading.Timer(LAST_RESORT_SECONDS, os._exit, (status,))
                        last_resort.daemon = True
                        last_resort.start()
                        await give_up()

            async def give_up() -> None:
                text = f"No answer within {DRAIN_SECONDS} seconds after the input closed"
                print(f"rafter: {text.lower()} for {len(waiting)} request(s)", file=sys.stderr, flush=True)
                for request_id in list(waiting):
                    error = JSONRPCError(jsonrpc="2.0", id=request_id, error=ErrorData(code=INTERNAL_ERROR, message=text))
                    await client_out.send(SessionMessage(JSONRPCMessage(error)))
                tasks.cancel_scope.cancel()

            async def pass_answers() -> None:
                nonlocal answered
                async with client_out, from_server:
                    async for message in from_server:
                        await client_out.send(message)
                        root = message.message.root
                        if isinstance(root, (JSONRPCResponse, JSONRPCError)) and root.id in waiting:
                            waiting.remove(root.id)
                            answered.set()
                            answered = anyio.Event()

            async with anyio.create_task_group() as tasks:
                tasks.start_soon(pass_requests)
                tasks.start_soon(pass_answers)
                await self._mcp_server.run(server_in, server_out, self._mcp_server.create_initialization_options())

        # A cancelled call may still be writing a file.
        if status or not await self._idle(EXIT_SECONDS):
            sys.stderr.flush()
            os._exit(status)
