from __future__ import annotations

import asyncio
import logging
import ssl
import sys
from collections.abc import Callable
from dataclasses import dataclass, replace
from types import SimpleNamespace
from typing import Any, ClassVar

import anyio
import httpx2
import pytest

from tests.response import Response
from tests.utils import run_lame_duck_server, run_server, start_lame_duck
from uvicorn._types import ASGIReceiveCallable, ASGISendCallable, ASGISendEvent, HTTPScope, Scope
from uvicorn.config import Config
from uvicorn.lifespan.off import LifespanOff
from uvicorn.lifespan.on import LifespanOn
from uvicorn.protocols.http.flow_control import HIGH_WATER_LIMIT
from uvicorn.protocols.utils import ClientDisconnected
from uvicorn.server import ServerState

try:
    import zttp

    from uvicorn.protocols.http.auto_zttp_impl import AutoZttpProtocol
    from uvicorn.protocols.http.zttp_h2_impl import ZttpH2Protocol
    from uvicorn.protocols.http.zttp_impl import ZttpProtocol

    skip_if_no_zttp_h2 = pytest.mark.skipif(
        not hasattr(zttp, "HTTP2"), reason="zttp with HTTP/2 support is not installed"
    )
except ModuleNotFoundError:  # pragma: no cover
    skip_if_no_zttp_h2 = pytest.mark.skipif(True, reason="zttp is not installed")

pytestmark = [pytest.mark.anyio, skip_if_no_zttp_h2]


class MockSSLObject:
    def __init__(self, alpn_protocol: str | None):
        self._alpn_protocol = alpn_protocol

    def selected_alpn_protocol(self) -> str | None:
        return self._alpn_protocol


class MockTransport:
    def __init__(
        self,
        sockname: tuple[str, int] | None = None,
        peername: tuple[str, int] | None = None,
        sslcontext: bool = False,
        alpn_protocol: str | None = None,
    ):
        self.sockname = ("127.0.0.1", 8000) if sockname is None else sockname
        self.peername = ("127.0.0.1", 8001) if peername is None else peername
        self.sslcontext = sslcontext
        self.ssl_object = MockSSLObject(alpn_protocol) if sslcontext else None
        self.closed = False
        self.buffer = b""
        self.read_paused = False
        self.protocol: asyncio.Protocol | None = None

    def get_extra_info(self, key: Any):
        return {
            "sockname": self.sockname,
            "peername": self.peername,
            "sslcontext": self.sslcontext,
            "ssl_object": self.ssl_object,
        }.get(key)

    def write(self, data: bytes):
        assert not self.closed
        self.buffer += data

    def close(self):
        assert not self.closed
        self.closed = True

    def pause_reading(self):
        self.read_paused = True

    def resume_reading(self):
        self.read_paused = False

    def is_closing(self):
        return self.closed

    def clear_buffer(self):
        self.buffer = b""

    def set_protocol(self, protocol: asyncio.Protocol):
        self.protocol = protocol

    def get_protocol(self) -> asyncio.Protocol | None:
        return self.protocol


class MockTimerHandle:
    def __init__(
        self, loop_later_list: list[MockTimerHandle], delay: float, callback: Callable[[], None], args: tuple[Any, ...]
    ):
        self.loop_later_list = loop_later_list
        self.delay = delay
        self.callback = callback
        self.args = args
        self.cancelled = False

    def cancel(self):
        if not self.cancelled:
            self.cancelled = True
            self.loop_later_list.remove(self)


class MockTask:
    def __init__(self) -> None:
        self.callbacks: list[Callable[[MockTask], None]] = []

    def add_done_callback(self, callback: Callable[[MockTask], None]) -> None:
        self.callbacks.append(callback)


class MockLoop:
    def __init__(self):
        self._tasks: list[Any] = []
        self._later: list[MockTimerHandle] = []

    def create_task(self, coroutine: Any, **kwargs: Any) -> Any:
        task = MockTask()
        self._tasks.insert(0, (coroutine, task))
        return task

    def call_later(self, delay: float, callback: Callable[[], None], *args: Any) -> MockTimerHandle:
        handle = MockTimerHandle(self._later, delay, callback, args)
        self._later.insert(0, handle)
        return handle

    async def run_one(self):
        coroutine, task = self._tasks.pop()
        try:
            return await coroutine
        finally:
            for callback in task.callbacks:
                callback(task)

    def run_later(self, with_delay: float) -> None:
        later: list[MockTimerHandle] = []
        for timer_handle in self._later:
            if with_delay >= timer_handle.delay:
                timer_handle.callback(*timer_handle.args)
            else:
                later.append(timer_handle)
        self._later = later


class MockProtocol(asyncio.Protocol):
    loop: MockLoop
    transport: MockTransport
    conn: Any
    flow: Any
    cycles: dict[int, Any]
    server_state: ServerState
    timeout_keep_alive_task: Any

    def shutdown(self) -> None: ...

    def resume_reading_if_idle(self) -> None: ...


def get_connected_protocol(
    app: Callable[..., Any],
    lifespan: LifespanOff | LifespanOn | None = None,
    loop: asyncio.AbstractEventLoop | MockLoop | None = None,
    **kwargs: Any,
) -> MockProtocol:
    loop = loop or MockLoop()
    transport = MockTransport(sslcontext=True)
    config = Config(app=app, http="zttp", http2=True, **kwargs)
    lifespan = lifespan or LifespanOff(config)
    server_state = ServerState()
    protocol = ZttpH2Protocol(config=config, server_state=server_state, app_state=lifespan.state, _loop=loop)  # type: ignore[arg-type]
    protocol.connection_made(transport)  # type: ignore[arg-type]
    return protocol  # type: ignore[return-value]


def frame(ftype: int, flags: int, stream_id: int, payload: bytes) -> bytes:
    header = len(payload).to_bytes(3, "big") + bytes([ftype, flags]) + stream_id.to_bytes(4, "big")
    return header + payload


@dataclass(frozen=True)
class H2Response:
    status: int
    headers: tuple[tuple[bytes, bytes], ...]
    body: bytes = b""
    ended: bool = False


class H2Client:
    """Drives the client half of the wire with zttp's own client connection."""

    def __init__(self) -> None:
        self.conn = zttp.Connection(zttp.CLIENT, protocol=zttp.HTTP2)

    def request(
        self,
        method: bytes = b"GET",
        target: bytes = b"/",
        headers: list[tuple[bytes, bytes]] | None = None,
        body: bytes = b"",
        end: bool = True,
    ) -> zttp.Stream:
        headers = [(b"host", b"example.org")] if headers is None else headers
        stream = self.conn.send_request(method, target, b"2", headers)
        if body:
            stream.send_data(body)
        if end:
            stream.end_message()
        return stream

    def data_to_send(self) -> bytes:
        return self.conn.data_to_send()

    def events(self, data: bytes) -> list[Any]:
        self.conn.receive_data(data)
        events = []
        while (event := self.conn.next_event()) is not zttp.NEED_DATA:
            events.append(event)
        return events

    def parse_responses(self, data: bytes) -> dict[int, H2Response]:
        responses: dict[int, H2Response] = {}
        for event in self.events(data):
            if isinstance(event, zttp.Response):
                headers = event.headers.to_list() if isinstance(event.headers, zttp.HeaderBlock) else event.headers
                responses[event.stream_id] = H2Response(status=event.status_code, headers=tuple(headers))
            elif isinstance(event, zttp.Data):
                response = responses[event.stream_id]
                responses[event.stream_id] = replace(response, body=response.body + event.data)
            elif isinstance(event, zttp.EndOfMessage):
                response = responses[event.stream_id]
                responses[event.stream_id] = replace(response, ended=True)
        return responses

    def parse_response(self, data: bytes, stream_id: int = 1) -> H2Response:
        return self.parse_responses(data)[stream_id]


async def test_get_request():
    app = Response("Hello, world", media_type="text/plain")
    protocol = get_connected_protocol(app)
    client = H2Client()

    assert protocol.transport.buffer[3] == 0x04  # server sends SETTINGS first

    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    response = client.parse_response(protocol.transport.buffer)
    assert response.status == 200
    assert (b"content-type", b"text/plain; charset=utf-8") in response.headers
    assert response.body == b"Hello, world"
    assert response.ended


@pytest.mark.parametrize("te", [None, b"trailers"])
async def test_response_trailers(te: bytes | None, caplog: pytest.LogCaptureFixture) -> None:
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable) -> None:
        assert scope["type"] == "http"
        assert "http.response.trailers" in scope["extensions"]
        await send({"type": "http.response.start", "status": 200, "trailers": True})
        await send({"type": "http.response.body", "body": b"hello"})
        await send(
            {
                "type": "http.response.trailers",
                "headers": [(b"X-Result", b"one"), (b"connection", b"close"), (b"te", b"trailers")],
                "more_trailers": True,
            }
        )
        events = client.events(protocol.transport.buffer)
        protocol.transport.clear_buffer()
        assert b"".join(event.data for event in events if isinstance(event, zttp.Data)) == b"hello"
        assert not any(isinstance(event, zttp.EndOfMessage) for event in events)
        await send({"type": "http.response.trailers", "headers": [(b"x-result", b"two")], "more_trailers": False})
        assert await receive() == {"type": "http.disconnect"}

    protocol = get_connected_protocol(app)
    client = H2Client()
    headers = [(b"host", b"example.org")]
    if te is not None:
        headers.append((b"te", te))
    client.request(headers=headers)
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()
    events = client.events(protocol.transport.buffer)
    expected = [(b"x-result", b"one"), (b"x-result", b"two")] if te else []
    assert [event.trailers for event in events if isinstance(event, zttp.EndOfMessage)] == [expected]
    assert "Exception in ASGI application" not in caplog.text


@pytest.mark.parametrize(
    ("message", "error"),
    [
        ({"type": "http.response.body", "body": b"extra"}, "Expected ASGI message 'http.response.trailers'"),
        (
            {"type": "http.response.trailers", "headers": [(b":status", b"200")], "more_trailers": False},
            "Pseudo headers are not allowed",
        ),
        (None, "ASGI callable returned without completing response"),
    ],
)
async def test_invalid_response_trailers(
    message: ASGISendEvent | None,
    error: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable) -> None:
        await send({"type": "http.response.start", "status": 200, "trailers": True})
        await send({"type": "http.response.body", "body": b""})
        if message is not None:
            await send(message)

    protocol = get_connected_protocol(app)
    client = H2Client()
    stream = client.request(headers=[(b"host", b"example.org")])
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()
    assert [
        event.stream_id for event in client.events(protocol.transport.buffer) if isinstance(event, zttp.RstStream)
    ] == [stream.stream_id]
    assert error in caplog.text
    assert not protocol.transport.is_closing()


async def test_post_request():
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        body = b""
        more_body = True
        while more_body:
            message = await receive()
            assert message["type"] == "http.request"
            body += message.get("body", b"")
            more_body = message.get("more_body", False)
        response = Response(b"Body: " + body, media_type="text/plain")
        await response(scope, receive, send)

    protocol = get_connected_protocol(app)
    client = H2Client()

    client.request(b"POST", b"/", body=b'{"hello": "world"}')
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    response = client.parse_response(protocol.transport.buffer)
    assert response.status == 200
    assert response.body == b'Body: {"hello": "world"}'


async def test_request_ended_by_headers_frame():
    messages: list[Any] = []

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        messages.append(await receive())
        await Response(b"ok")(scope, receive, send)

    protocol = get_connected_protocol(app)
    client = H2Client()

    client.request(b"POST", b"/", end=False)
    # zttp's client ends a request with an empty DATA frame, so set END_STREAM on its HEADERS frame instead.
    headers_frame = client.data_to_send().replace(b"\x01\x04\x00\x00\x00\x01", b"\x01\x05\x00\x00\x00\x01")
    protocol.data_received(headers_frame)
    with anyio.fail_after(1):
        await protocol.loop.run_one()

    assert messages == [{"type": "http.request", "body": b"", "more_body": False}]
    assert client.parse_response(protocol.transport.buffer).status == 200


async def test_request_scope():
    received_scope: Any = None

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        nonlocal received_scope
        received_scope = scope
        response = Response("OK", media_type="text/plain")
        await response(scope, receive, send)

    protocol = get_connected_protocol(app, root_path="/api")
    client = H2Client()

    client.request(b"GET", b"/path%2Fitem?a=1&b=2")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    assert received_scope is not None
    assert received_scope["type"] == "http"
    assert received_scope["http_version"] == "2"
    assert received_scope["scheme"] == "https"
    assert received_scope["method"] == "GET"
    assert received_scope["root_path"] == "/api"
    assert received_scope["path"] == "/api/path/item"
    assert received_scope["raw_path"] == b"/api/path%2Fitem"
    assert received_scope["query_string"] == b"a=1&b=2"
    assert (b"host", b"example.org") in received_scope["headers"]
    assert received_scope["extensions"] == {"http.response.early_hint": {}, "http.response.trailers": {}}


async def test_early_hints():
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        assert scope["type"] == "http"
        assert "http.response.early_hint" in scope["extensions"]
        await send(
            {
                "type": "http.response.early_hint",
                "links": [b"</style.css>; rel=preload; as=style", b"</script.js>; rel=preload; as=script"],
            }
        )
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"OK"})

    protocol = get_connected_protocol(app)
    client = H2Client()

    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    responses = [event for event in client.events(protocol.transport.buffer) if isinstance(event, zttp.Response)]
    assert [(event.status_code, list(event.headers)) for event in responses] == [
        (
            103,
            [(b"link", b"</style.css>; rel=preload; as=style"), (b"link", b"</script.js>; rel=preload; as=script")],
        ),
        (200, []),
    ]


async def test_multiplexed_requests():
    async def app(scope: Any, receive: ASGIReceiveCallable, send: ASGISendCallable):
        response = Response(b"Served " + scope["path"].encode(), media_type="text/plain")
        await response(scope, receive, send)

    protocol = get_connected_protocol(app)
    client = H2Client()

    first = client.request(b"GET", b"/first")
    second = client.request(b"GET", b"/second")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()
    await protocol.loop.run_one()

    responses = client.parse_responses(protocol.transport.buffer)
    first_response = responses[first.stream_id]
    assert first_response.status == 200
    assert first_response.body == b"Served /first"
    second_response = responses[second.stream_id]
    assert second_response.status == 200
    assert second_response.body == b"Served /second"


async def test_streaming_response():
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        for chunk in (b"1", b"2", b"3"):
            await send({"type": "http.response.body", "body": chunk, "more_body": True})
        await send({"type": "http.response.body", "body": b"", "more_body": False})

    protocol = get_connected_protocol(app)
    client = H2Client()

    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    response = client.parse_response(protocol.transport.buffer)
    assert response.status == 200
    assert response.body == b"123"
    assert response.ended


async def test_head_request_has_no_body():
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
        await send({"type": "http.response.body", "body": b"Hello, world", "more_body": False})

    protocol = get_connected_protocol(app)
    client = H2Client()

    client.request(b"HEAD", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    response = client.parse_response(protocol.transport.buffer)
    assert response.status == 200
    assert (b"content-type", b"text/plain") in response.headers
    assert response.body == b""
    assert response.ended


async def test_204_response_has_no_body():
    app = Response(b"", status_code=204)
    protocol = get_connected_protocol(app)
    client = H2Client()

    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    response = client.parse_response(protocol.transport.buffer)
    assert response.status == 204
    assert response.body == b""
    assert response.ended


async def test_app_exception_returns_500():
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        raise RuntimeError("boom")

    protocol = get_connected_protocol(app)
    client = H2Client()

    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    response = client.parse_response(protocol.transport.buffer)
    assert response.status == 500
    assert response.body == b"Internal Server Error"


async def test_app_returning_without_response_returns_500():
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        pass

    protocol = get_connected_protocol(app)
    client = H2Client()

    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    response = client.parse_response(protocol.transport.buffer)
    assert response.status == 500
    assert response.body == b"Internal Server Error"


@pytest.mark.parametrize("target", [b"/caf\xc3\xa9", b"/?q=caf\xc3\xa9"])
async def test_non_ascii_target_resets_stream(target: bytes):
    protocol = get_connected_protocol(Response("Hello, world", media_type="text/plain"))
    client = H2Client()

    client.request(b"GET", target)
    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    assert not protocol.loop._tasks
    assert not protocol.transport.is_closing()
    events = client.events(protocol.transport.buffer)
    assert any(
        isinstance(event, zttp.RstStream) and event.stream_id == 1 and event.error_code == 0x1 for event in events
    )
    assert any(
        isinstance(event, zttp.Response) and event.stream_id == 3 and event.status_code == 200 for event in events
    )
    assert any(
        isinstance(event, zttp.Data) and event.stream_id == 3 and event.data == b"Hello, world" for event in events
    )


async def test_partial_response_resets_stream():
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await send({"type": "http.response.start", "status": 200, "headers": []})

    protocol = get_connected_protocol(app)
    client = H2Client()

    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    assert not protocol.transport.is_closing()
    events = client.events(protocol.transport.buffer)
    assert any(isinstance(event, zttp.RstStream) for event in events)


async def test_partial_response_after_transport_close_is_dropped():
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        protocol.transport.close()

    protocol = get_connected_protocol(app)
    client = H2Client()

    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    assert protocol.transport.is_closing()


async def test_limit_concurrency_returns_503():
    app = Response("Hello, world", media_type="text/plain")
    protocol = get_connected_protocol(app, limit_concurrency=1)
    client = H2Client()

    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    response = client.parse_response(protocol.transport.buffer)
    assert response.status == 503
    assert response.body == b"Service Unavailable"


async def test_connection_specific_response_headers_are_stripped():
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"Connection", b"close"),
                    (b"Keep-Alive", b"timeout=5"),
                    (b"Transfer-Encoding", b"chunked"),
                    (b"TE", b"gzip"),
                    (b"te", b"trailers"),
                    (b"X-Custom", b"kept"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": b"", "more_body": False})

    protocol = get_connected_protocol(app)
    client = H2Client()

    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    response = client.parse_response(protocol.transport.buffer)
    assert response.status == 200
    names = [name for name, _ in response.headers]
    assert b"connection" not in names
    assert b"keep-alive" not in names
    assert b"transfer-encoding" not in names
    assert (b"te", b"trailers") in response.headers
    assert (b"x-custom", b"kept") in response.headers


async def test_response_shorter_than_content_length_resets_stream():
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"10")]})
        await send({"type": "http.response.body", "body": b"short", "more_body": False})

    protocol = get_connected_protocol(app)
    client = H2Client()

    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    assert not protocol.transport.is_closing()
    events = client.events(protocol.transport.buffer)
    assert any(isinstance(event, zttp.RstStream) for event in events)


async def test_response_longer_than_content_length_resets_stream():
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"2")]})
        await send({"type": "http.response.body", "body": b"too long", "more_body": False})

    protocol = get_connected_protocol(app)
    client = H2Client()

    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    assert not protocol.transport.is_closing()
    events = client.events(protocol.transport.buffer)
    assert any(isinstance(event, zttp.RstStream) for event in events)


async def test_rst_stream_disconnects_the_app():
    received_disconnect = False

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        nonlocal received_disconnect
        message = await receive()
        received_disconnect = message["type"] == "http.disconnect"

    protocol = get_connected_protocol(app)
    client = H2Client()

    stream = client.request(b"POST", b"/", end=False)
    protocol.data_received(client.data_to_send())
    # RST_STREAM with CANCEL (0x8) aborts the stream before the body arrived.
    protocol.data_received(frame(0x03, 0, stream.stream_id, (0x8).to_bytes(4, "big")))
    await protocol.loop.run_one()

    assert received_disconnect
    assert not protocol.transport.is_closing()


async def test_send_after_rst_stream_raises() -> None:
    got_disconnected = False

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        nonlocal got_disconnected
        assert await receive() == {"type": "http.disconnect"}
        try:
            await send({"type": "http.response.start", "status": 200, "headers": []})
        except ClientDisconnected:
            got_disconnected = True

    protocol = get_connected_protocol(app)
    client = H2Client()

    stream = client.request(b"POST", b"/", end=False)
    protocol.data_received(client.data_to_send())
    protocol.data_received(frame(0x03, 0, stream.stream_id, (0x8).to_bytes(4, "big")))
    await protocol.loop.run_one()

    assert got_disconnected
    assert not protocol.transport.is_closing()


async def test_uncaught_disconnect_on_send_is_not_an_error(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.ERROR, logger="uvicorn.error")

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await receive()
        await send({"type": "http.response.start", "status": 200, "headers": []})

    protocol = get_connected_protocol(app)
    client = H2Client()

    stream = client.request(b"POST", b"/", end=False)
    protocol.data_received(client.data_to_send())
    protocol.data_received(frame(0x03, 0, stream.stream_id, (0x8).to_bytes(4, "big")))
    await protocol.loop.run_one()

    assert caplog.records == []


async def test_error_after_rst_stream_does_not_send_500(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.ERROR, logger="uvicorn.error")

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await receive()
        raise RuntimeError("boom")

    protocol = get_connected_protocol(app)
    client = H2Client()

    stream = client.request(b"POST", b"/", end=False)
    protocol.data_received(client.data_to_send())
    buffer = protocol.transport.buffer
    protocol.data_received(frame(0x03, 0, stream.stream_id, (0x8).to_bytes(4, "big")))
    await protocol.loop.run_one()

    assert any("Exception in ASGI application" in record.message for record in caplog.records)
    assert protocol.transport.buffer == buffer


async def test_send_500_response_swallows_disconnect() -> None:
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        pass

    protocol = get_connected_protocol(app)
    client = H2Client()

    stream = client.request()
    protocol.data_received(client.data_to_send())
    cycle = protocol.cycles[stream.stream_id]

    cycle.flow.pause_writing()
    send_task = asyncio.create_task(cycle.send_500_response())
    await asyncio.sleep(0)
    assert not send_task.done()

    cycle.disconnected = True
    cycle.flow.resume_writing()
    await send_task

    await protocol.loop.run_one()


async def test_rst_stream_unblocks_a_send_waiting_on_a_paused_transport():
    app = Response("Hello, world", media_type="text/plain")

    protocol = get_connected_protocol(app)
    client = H2Client()

    reset = client.request()
    sibling = client.request()
    protocol.data_received(client.data_to_send())
    protocol.pause_writing()
    reset_task = asyncio.get_running_loop().create_task(protocol.loop.run_one())
    sibling_task = asyncio.get_running_loop().create_task(protocol.loop.run_one())
    await anyio.wait_all_tasks_blocked()
    assert not reset_task.done()

    buffer = protocol.transport.buffer
    protocol.data_received(frame(0x03, 0, reset.stream_id, (0x8).to_bytes(4, "big")))
    await anyio.wait_all_tasks_blocked()
    reset_task_done = reset_task.done()
    buffer_while_paused = protocol.transport.buffer

    protocol.resume_writing()
    await asyncio.gather(reset_task, sibling_task)
    assert reset_task_done
    assert buffer_while_paused == buffer
    assert client.parse_response(protocol.transport.buffer, stream_id=sibling.stream_id).status == 200


async def test_connection_lost_disconnects_the_app():
    received_disconnect = False

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        nonlocal received_disconnect
        message = await receive()
        received_disconnect = message["type"] == "http.disconnect"

    protocol = get_connected_protocol(app)
    client = H2Client()

    client.request(b"POST", b"/", end=False)
    protocol.data_received(client.data_to_send())
    protocol.connection_lost(None)
    await protocol.loop.run_one()

    assert received_disconnect


async def test_keep_alive_timeout_closes_idle_connection():
    app = Response("Hello, world", media_type="text/plain")
    protocol = get_connected_protocol(app, timeout_keep_alive=5)
    client = H2Client()

    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()
    assert not protocol.transport.is_closing()

    protocol.loop.run_later(with_delay=1)
    assert not protocol.transport.is_closing()
    protocol.loop.run_later(with_delay=5)
    assert protocol.transport.is_closing()


async def test_idle_frames_rearm_keep_alive_timer():
    app = Response("Hello, world", media_type="text/plain")
    protocol = get_connected_protocol(app, timeout_keep_alive=5)
    client = H2Client()

    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()
    armed = protocol.timeout_keep_alive_task
    assert armed is not None

    protocol.data_received(frame(0x06, 0, 0, b"\x00" * 8))  # PING
    rearmed = protocol.timeout_keep_alive_task
    assert rearmed is not None
    assert rearmed is not armed


async def test_shutdown_when_idle_closes_connection():
    app = Response("Hello, world", media_type="text/plain")
    protocol = get_connected_protocol(app)
    client = H2Client()

    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    protocol.shutdown()
    assert protocol.transport.is_closing()
    events = client.events(protocol.transport.buffer)
    assert any(isinstance(event, zttp.GoAway) for event in events)


async def test_shutdown_twice_is_a_no_op():
    app = Response("Hello, world", media_type="text/plain")
    protocol = get_connected_protocol(app)

    protocol.shutdown()
    assert protocol.transport.is_closing()
    protocol.shutdown()
    assert protocol.transport.is_closing()


async def test_shutdown_refuses_new_streams_and_closes_after_last_response():
    waiting = asyncio.Event()
    release = asyncio.Event()

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        waiting.set()
        await release.wait()
        response = Response("done", media_type="text/plain")
        await response(scope, receive, send)

    protocol = get_connected_protocol(app)
    client = H2Client()

    first = client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    task = asyncio.get_running_loop().create_task(protocol.loop.run_one())
    await waiting.wait()

    protocol.shutdown()
    assert not protocol.transport.is_closing()

    second = client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()
    response = client.parse_response(protocol.transport.buffer, stream_id=second.stream_id)
    assert response.status == 503
    assert response.body == b"Service Unavailable"

    protocol.transport.clear_buffer()
    release.set()
    await task
    response = client.parse_response(protocol.transport.buffer, stream_id=first.stream_id)
    assert response.status == 200
    assert response.body == b"done"
    assert protocol.transport.is_closing()


async def test_limit_connection_max_age():
    release = asyncio.Event()

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await release.wait()
        response = Response("done", media_type="text/plain")
        await response(scope, receive, send)

    protocol = get_connected_protocol(app, limit_connection_max_age=0)
    client = H2Client()

    first = client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    # The client has not read the GOAWAY yet when it opens this stream.
    second = client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())

    goaways = [event for event in client.events(protocol.transport.buffer) if isinstance(event, zttp.GoAway)]
    assert [(goaway.last_stream_id, goaway.error_code) for goaway in goaways] == [(2**31 - 1, 0)]
    assert not protocol.transport.is_closing()

    protocol.transport.clear_buffer()
    release.set()
    await protocol.loop.run_one()
    await protocol.loop.run_one()
    events = client.events(protocol.transport.buffer)
    assert [event.status_code for event in events if isinstance(event, zttp.Response)] == [200, 200]
    goaways = [event for event in events if isinstance(event, zttp.GoAway)]
    assert [goaway.last_stream_id for goaway in goaways] == [second.stream_id]
    assert first.stream_id != second.stream_id
    assert protocol.transport.is_closing()


async def test_limit_connection_max_age_not_reached():
    app = Response("Hello, world", media_type="text/plain")
    protocol = get_connected_protocol(app, limit_connection_max_age=3600)
    client = H2Client()

    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    events = client.events(protocol.transport.buffer)
    assert not any(isinstance(event, zttp.GoAway) for event in events)
    assert not protocol.transport.is_closing()


async def test_goaway_closes_idle_connection():
    app = Response("Hello, world", media_type="text/plain")
    protocol = get_connected_protocol(app)
    client = H2Client()

    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    protocol.data_received(frame(0x07, 0, 0, (0).to_bytes(4, "big") + (0).to_bytes(4, "big")))
    assert protocol.transport.is_closing()


async def test_invalid_frames_close_the_connection(caplog: pytest.LogCaptureFixture):
    app = Response("Hello, world", media_type="text/plain")
    protocol = get_connected_protocol(app)

    protocol.data_received(b"NOT A VALID HTTP/2 PREFACE!!!!!!")

    assert protocol.transport.is_closing()
    assert any("Invalid HTTP/2 frame received" in record.getMessage() for record in caplog.records)


async def test_resume_reading_waits_for_other_buffered_streams():
    """Ending or consuming one stream must not release transport backpressure
    while another stream's body buffer is still over the high-water mark."""
    protocol = get_connected_protocol(Response("ok", media_type="text/plain"))
    client = H2Client()

    stream = client.request(b"POST", b"/", end=False)
    protocol.data_received(client.data_to_send())

    cycle = protocol.cycles[stream.stream_id]
    cycle.body += b"x" * (HIGH_WATER_LIMIT + 1)
    protocol.flow.pause_reading()
    assert protocol.transport.read_paused

    protocol.resume_reading_if_idle()
    assert protocol.transport.read_paused

    cycle.body = bytearray()
    protocol.resume_reading_if_idle()
    assert not protocol.transport.read_paused

    protocol.data_received(frame(0x03, 0, stream.stream_id, (0x8).to_bytes(4, "big")))
    await protocol.loop.run_one()


async def test_early_response_ignores_late_request_frames():
    """If the app responds before consuming the request body, frames the
    client keeps sending on that stream must be dropped, not crash."""
    app = Response("Hello, world", media_type="text/plain")
    protocol = get_connected_protocol(app)
    client = H2Client()

    stream = client.request(b"POST", b"/", end=False)
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    response = client.parse_response(protocol.transport.buffer)
    assert response.status == 200

    protocol.data_received(frame(0x00, 0, stream.stream_id, b"late data"))
    protocol.data_received(frame(0x00, 0x01, stream.stream_id, b"the end"))
    protocol.data_received(frame(0x03, 0, stream.stream_id, (0x8).to_bytes(4, "big")))
    assert not protocol.transport.is_closing()


async def test_window_update_flushes_pending_response_data():
    """A response larger than the peer's flow-control window is parked inside
    zttp and must flush once WINDOW_UPDATE frames arrive."""
    body = b"x" * 100_000

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": body, "more_body": False})

    protocol = get_connected_protocol(app)
    client = H2Client()

    stream = client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    written = len(protocol.transport.buffer)
    increment = (100_000).to_bytes(4, "big")
    protocol.data_received(frame(0x08, 0, 0, increment))
    protocol.data_received(frame(0x08, 0, stream.stream_id, increment))
    assert len(protocol.transport.buffer) > written

    assert sent_body(protocol.transport.buffer) == (len(body), True)


def sent_body(buffer: bytes) -> tuple[int, bool]:
    """Count the DATA payload on the wire and whether END_STREAM was sent.

    zttp's client cannot read a body larger than its own 64 KiB receive window.
    """
    i, received, ended = 0, 0, False
    while i + 9 <= len(buffer):
        length = int.from_bytes(buffer[i : i + 3], "big")
        if buffer[i + 3] == 0x00:
            received += length
            ended = ended or bool(buffer[i + 4] & 0x01)
        i += 9 + length
    return received, ended


def grant_window(protocol: MockProtocol, stream_id: int, increment: int = 100_000) -> None:
    protocol.data_received(frame(0x08, 0, 0, increment.to_bytes(4, "big")))
    protocol.data_received(frame(0x08, 0, stream_id, increment.to_bytes(4, "big")))


async def response_waiting_for_window(app: Callable[..., Any], **kwargs: Any) -> tuple[MockProtocol, zttp.Stream]:
    protocol = get_connected_protocol(app, **kwargs)
    client = H2Client()
    stream = client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()
    assert not protocol.cycles
    assert protocol.conn.has_pending_send()
    return protocol, stream


async def test_shutdown_waits_for_response_waiting_for_window():
    protocol, stream = await response_waiting_for_window(Response(b"x" * 100_000))

    protocol.shutdown()
    assert not protocol.transport.is_closing()

    grant_window(protocol, stream.stream_id)
    assert sent_body(protocol.transport.buffer) == (100_000, True)
    assert protocol.transport.is_closing()


async def test_goaway_waits_for_response_waiting_for_window():
    protocol, stream = await response_waiting_for_window(Response(b"x" * 100_000))

    protocol.data_received(frame(0x07, 0, 0, (0).to_bytes(4, "big") + (0).to_bytes(4, "big")))
    assert not protocol.transport.is_closing()

    grant_window(protocol, stream.stream_id)
    assert sent_body(protocol.transport.buffer) == (100_000, True)
    assert protocol.transport.is_closing()


async def test_window_update_rearms_keep_alive_while_response_waits_for_window():
    protocol, stream = await response_waiting_for_window(Response(b"x" * 100_000), timeout_keep_alive=5)
    armed = protocol.timeout_keep_alive_task
    assert armed is not None

    grant_window(protocol, stream.stream_id, increment=1_000)
    assert protocol.conn.has_pending_send()
    assert protocol.timeout_keep_alive_task is not None
    assert protocol.timeout_keep_alive_task is not armed
    assert not protocol.transport.is_closing()


async def test_keep_alive_closes_peer_that_stops_granting_credit():
    protocol, _ = await response_waiting_for_window(Response(b"x" * 100_000), timeout_keep_alive=5)

    protocol.loop.run_later(with_delay=5)
    assert protocol.conn.has_pending_send()
    assert protocol.transport.is_closing()


async def test_keep_alive_closes_peer_that_stops_granting_credit_during_shutdown():
    protocol, stream = await response_waiting_for_window(Response(b"x" * 100_000), timeout_keep_alive=5)

    protocol.shutdown()
    grant_window(protocol, stream.stream_id, increment=1_000)
    assert protocol.conn.has_pending_send()
    assert not protocol.transport.is_closing()

    protocol.loop.run_later(with_delay=5)
    assert protocol.transport.is_closing()


async def test_shutdown_closes_after_app_error_drops_response_waiting_for_window():
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await Response(b"x" * 100_000)(scope, receive, send)
        protocol.shutdown()
        raise RuntimeError("after the response")

    protocol = get_connected_protocol(app)
    client = H2Client()
    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    assert not protocol.conn.has_pending_send()
    assert protocol.transport.is_closing()


async def test_reset_followed_by_request_in_one_read_does_not_arm_keep_alive():
    release = asyncio.Event()

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await release.wait()
        await Response("done")(scope, receive, send)

    protocol = get_connected_protocol(app, timeout_keep_alive=5)
    client = H2Client()
    first = client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    first.reset()
    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())

    assert len(protocol.cycles) == 1
    assert protocol.timeout_keep_alive_task is None
    release.set()
    await protocol.loop.run_one()
    await protocol.loop.run_one()


@pytest.mark.skipif(sys.version_info < (3, 12), reason="asyncio.eager_task_factory was added in Python 3.12")
async def test_app_finishing_eagerly_mid_read_does_not_arm_keep_alive():  # pragma: py-lt-312
    release = asyncio.Event()

    async def app(scope: HTTPScope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        if scope["path"] == "/slow":
            await release.wait()
        await Response("done")(scope, receive, send)

    loop = asyncio.get_running_loop()
    task_factory = loop.get_task_factory()
    loop.set_task_factory(asyncio.eager_task_factory)
    protocol = get_connected_protocol(app, loop=loop, timeout_keep_alive=5)
    try:
        client = H2Client()
        client.request(b"GET", b"/")
        client.request(b"GET", b"/slow")
        protocol.data_received(client.data_to_send())

        assert len(protocol.cycles) == 1
        assert protocol.timeout_keep_alive_task is None
    finally:
        loop.set_task_factory(task_factory)
        release.set()
        while protocol.cycles:
            await asyncio.sleep(0)
        protocol.connection_lost(None)


async def test_request_is_counted_when_its_app_returns():
    release = asyncio.Event()

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await release.wait()

    protocol = get_connected_protocol(app)
    client = H2Client()
    stream = client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    stream.reset()
    protocol.data_received(client.data_to_send())
    assert protocol.server_state.total_requests == 0

    release.set()
    await protocol.loop.run_one()
    assert protocol.server_state.total_requests == 1


async def test_app_returning_value_resets_stream():
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        response = Response("Hello, world", media_type="text/plain")
        await response(scope, receive, send)
        return 123

    protocol = get_connected_protocol(app)
    client = H2Client()

    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    assert not protocol.transport.is_closing()
    events = client.events(protocol.transport.buffer)
    assert any(isinstance(event, zttp.RstStream) for event in events)


async def test_send_after_rst_stream_is_dropped():
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        message = await receive()
        assert message["type"] == "http.disconnect"
        await send({"type": "http.response.start", "status": 200, "headers": []})

    protocol = get_connected_protocol(app)
    client = H2Client()

    stream = client.request(b"POST", b"/", end=False)
    protocol.data_received(client.data_to_send())
    protocol.data_received(frame(0x03, 0, stream.stream_id, (0x8).to_bytes(4, "big")))
    protocol.transport.clear_buffer()
    await protocol.loop.run_one()

    assert protocol.transport.buffer == b""
    assert not protocol.transport.is_closing()


async def test_response_body_before_start_returns_500():
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await send({"type": "http.response.body", "body": b"oops", "more_body": False})

    protocol = get_connected_protocol(app)
    client = H2Client()

    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    response = client.parse_response(protocol.transport.buffer)
    assert response.status == 500
    assert response.body == b"Internal Server Error"


async def test_unexpected_message_after_start_resets_stream():
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.start", "status": 200, "headers": []})

    protocol = get_connected_protocol(app)
    client = H2Client()

    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    assert not protocol.transport.is_closing()
    events = client.events(protocol.transport.buffer)
    assert any(isinstance(event, zttp.RstStream) for event in events)


async def test_unexpected_message_after_completion_resets_stream():
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        response = Response("Hello, world", media_type="text/plain")
        await response(scope, receive, send)
        await send({"type": "http.response.body", "body": b"extra", "more_body": False})

    protocol = get_connected_protocol(app)
    client = H2Client()

    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    assert not protocol.transport.is_closing()
    events = client.events(protocol.transport.buffer)
    assert any(isinstance(event, zttp.RstStream) for event in events)


async def test_reset_contextvars_runs_each_stream_in_a_fresh_context():
    app = Response("Hello, world", media_type="text/plain")
    protocol = get_connected_protocol(app, reset_contextvars=True)
    client = H2Client()

    client.request(b"GET", b"/")
    protocol.data_received(client.data_to_send())
    await protocol.loop.run_one()

    response = client.parse_response(protocol.transport.buffer)
    assert response.status == 200
    assert response.body == b"Hello, world"


async def test_eof_received_is_a_no_op():
    app = Response("Hello, world", media_type="text/plain")
    protocol = get_connected_protocol(app)
    assert protocol.eof_received() is None


async def test_trace_logging(caplog: pytest.LogCaptureFixture, logging_config: dict[str, Any]):
    app = Response("Hello, world", media_type="text/plain")
    protocol = get_connected_protocol(app, log_level="trace", log_config=logging_config)
    protocol.connection_lost(None)

    messages = [record.message for record in caplog.records if record.name == "uvicorn.error"]
    assert any("HTTP/2 connection made" in message for message in messages)
    assert any("HTTP/2 connection lost" in message for message in messages)


# --- Protocol negotiation ------------------------------------------------------


def get_negotiator(
    app: Callable[..., Any],
    alpn_protocol: str | None = None,
    sslcontext: bool = False,
    **kwargs: Any,
) -> tuple[AutoZttpProtocol, MockTransport, MockLoop]:
    loop = MockLoop()
    transport = MockTransport(sslcontext=sslcontext, alpn_protocol=alpn_protocol)
    config = Config(app=app, http="zttp", http2=True, **kwargs)
    lifespan = LifespanOff(config)
    server_state = ServerState()
    negotiator = AutoZttpProtocol(config=config, server_state=server_state, app_state=lifespan.state, _loop=loop)  # type: ignore[arg-type]
    negotiator.connection_made(transport)  # type: ignore[arg-type]
    return negotiator, transport, loop


async def test_alpn_h2_selects_http2():
    app = Response("Hello, world", media_type="text/plain")
    _, transport, _ = get_negotiator(app, alpn_protocol="h2", sslcontext=True)
    assert isinstance(transport.get_protocol(), ZttpH2Protocol)


async def test_alpn_http11_selects_http1():
    app = Response("Hello, world", media_type="text/plain")
    _, transport, _ = get_negotiator(app, alpn_protocol="http/1.1", sslcontext=True)
    assert isinstance(transport.get_protocol(), ZttpProtocol)


async def test_prior_knowledge_preface_selects_http2():
    app = Response("Hello, world", media_type="text/plain")
    negotiator, transport, _ = get_negotiator(app)
    client = H2Client()

    client.request(b"GET", b"/")
    negotiator.data_received(client.data_to_send())

    h2_protocol = transport.get_protocol()
    assert isinstance(h2_protocol, ZttpH2Protocol)
    await h2_protocol.loop.run_one()

    response = client.parse_response(transport.buffer)
    assert response.status == 200
    assert response.body == b"Hello, world"


async def test_prior_knowledge_preface_split_across_packets():
    app = Response("Hello, world", media_type="text/plain")
    negotiator, transport, _ = get_negotiator(app)
    client = H2Client()

    client.request(b"GET", b"/")
    wire = client.data_to_send()
    negotiator.data_received(wire[:10])
    assert transport.get_protocol() is None
    negotiator.data_received(wire[10:])

    h2_protocol = transport.get_protocol()
    assert isinstance(h2_protocol, ZttpH2Protocol)
    await h2_protocol.loop.run_one()

    response = client.parse_response(transport.buffer)
    assert response.status == 200
    assert response.body == b"Hello, world"


async def test_http1_request_selects_http1():
    app = Response("Hello, world", media_type="text/plain")
    negotiator, transport, loop = get_negotiator(app)

    negotiator.data_received(b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")
    await loop.run_one()

    assert isinstance(transport.get_protocol(), ZttpProtocol)
    assert b"HTTP/1.1 200 OK" in transport.buffer
    assert b"Hello, world" in transport.buffer


async def test_tls_without_alpn_selects_http1():
    app = Response("Hello, world", media_type="text/plain")
    _, transport, loop = get_negotiator(app, sslcontext=True)

    protocol = transport.get_protocol()
    assert isinstance(protocol, ZttpProtocol)
    protocol.data_received(b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")
    await loop.run_one()

    assert b"HTTP/1.1 200 OK" in transport.buffer


async def test_negotiator_times_out_silent_connection():
    app = Response("Hello, world", media_type="text/plain")
    negotiator, transport, loop = get_negotiator(app)

    loop.run_later(with_delay=5)
    assert transport.closed
    negotiator.connection_lost(None)


async def test_negotiator_shutdown_closes_connection():
    app = Response("Hello, world", media_type="text/plain")
    negotiator, transport, _ = get_negotiator(app)

    negotiator.shutdown()
    assert transport.closed
    negotiator.eof_received()
    negotiator.connection_lost(None)


# --- Configuration -------------------------------------------------------------


async def test_server_installs_auto_zttp_protocol(unused_tcp_port: int):
    app = Response("Hello, world", media_type="text/plain")
    config = Config(app=app, http="zttp", http2=True, loop="asyncio", limit_max_requests=1, port=unused_tcp_port)
    async with run_server(config):
        async with httpx2.AsyncClient() as client:
            response = await client.get(f"http://127.0.0.1:{unused_tcp_port}")
    assert response.status_code == 200
    assert response.text == "Hello, world"


async def test_config_http_zttp_loads_http1_protocol():
    config = Config(app=Response("ok"), http="zttp")
    config.load()
    assert config.http_protocol_class is ZttpProtocol


async def test_config_http2_loads_negotiator():
    config = Config(app=Response("ok"), http="zttp", http2=True)
    config.load()
    assert config.http_protocol_class is AutoZttpProtocol


class CustomH2Protocol(asyncio.Protocol):
    alpn_protocols: ClassVar[list[str]] = ["h2", "http/1.1"]


@pytest.mark.parametrize(
    ("http", "http2"),
    [("zttp", True), (CustomH2Protocol, False)],
    ids=["zttp", "custom"],
)
async def test_config_http_protocol_offers_alpn_protocols(
    http: str | type[asyncio.Protocol],
    http2: bool,
    tls_ca_certificate_pem_path: str,
    tls_ca_certificate_private_key_path: str,
):
    config = Config(
        app=Response("ok"),
        http=http,
        http2=http2,
        ssl_certfile=tls_ca_certificate_pem_path,
        ssl_keyfile=tls_ca_certificate_private_key_path,
    )
    config.load()
    assert config.ssl is not None

    client_context = ssl.create_default_context()
    client_context.check_hostname = False
    client_context.verify_mode = ssl.CERT_NONE
    client_context.set_alpn_protocols(["h2"])

    server_incoming = ssl.MemoryBIO()
    server_outgoing = ssl.MemoryBIO()
    client_incoming = ssl.MemoryBIO()
    client_outgoing = ssl.MemoryBIO()
    server = config.ssl.wrap_bio(server_incoming, server_outgoing, server_side=True)
    client = client_context.wrap_bio(
        client_incoming,
        client_outgoing,
        server_side=False,
        server_hostname="localhost",
    )

    client_done = False
    server_done = False
    for _ in range(10):
        if not client_done:
            try:
                client.do_handshake()
                client_done = True
            except ssl.SSLWantReadError:
                pass
        server_incoming.write(client_outgoing.read())

        if not server_done:
            try:
                server.do_handshake()
                server_done = True
            except ssl.SSLWantReadError:
                pass
        client_incoming.write(server_outgoing.read())
        if client_done and server_done:
            break

    assert client_done and server_done
    assert client.selected_alpn_protocol() == "h2"
    assert server.selected_alpn_protocol() == "h2"


async def test_server_sends_http2_trailers_over_tcp(unused_tcp_port: int) -> None:
    body = b"x" * 100_000

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable) -> None:
        await send({"type": "http.response.start", "status": 200, "trailers": True})
        await send({"type": "http.response.body", "body": body})
        await send({"type": "http.response.trailers", "headers": [(b"x-result", b"ok")], "more_trailers": False})

    config = Config(app=app, http="zttp", http2=True, loop="asyncio", lifespan="off", port=unused_tcp_port)
    client = H2Client()
    client.request(headers=[(b"host", b"example.org"), (b"te", b"trailers")])
    events: list[Any] = []
    with anyio.fail_after(5):
        async with run_server(config), await anyio.connect_tcp("127.0.0.1", unused_tcp_port) as stream:
            while not any(isinstance(event, zttp.EndOfMessage) for event in events):
                await stream.send(client.data_to_send())
                events.extend(client.events(await stream.receive()))
    assert b"".join(event.data for event in events if isinstance(event, zttp.Data)) == body
    assert [event.trailers for event in events if isinstance(event, zttp.EndOfMessage)] == [[(b"x-result", b"ok")]]


GOAWAY_ALL_STREAMS = 2**31 - 1


def _lame_duck_config(port: int) -> Config:
    app = Response("Hello, world", media_type="text/plain")
    return Config(app=app, http="zttp", http2=True, lifespan="off", port=port, timeout_lame_duck=60)


async def _read_until(
    client: H2Client, reader: asyncio.StreamReader, event_type: type[Any], events: list[Any] | None = None
) -> list[Any]:
    events = [] if events is None else events
    while not any(isinstance(event, event_type) for event in events):
        data = await reader.read(65536)
        assert data, f"connection closed before {event_type.__name__}"
        events.extend(client.events(data))
    return events


async def _get(client: H2Client, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> list[Any]:
    client.request()
    writer.write(client.data_to_send())
    return await _read_until(client, reader, zttp.EndOfMessage)


def _goaways(events: list[Any]) -> list[int]:
    return [event.last_stream_id for event in events if isinstance(event, zttp.GoAway)]


async def test_lame_duck_sends_goaway_to_idle_connections(unused_tcp_port: int, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("uvicorn.protocols.http.zttp_h2_impl.random", SimpleNamespace(uniform=lambda low, high: low))
    async with run_lame_duck_server(_lame_duck_config(unused_tcp_port)) as server:
        reader, writer = await asyncio.open_connection("127.0.0.1", unused_tcp_port)
        client = H2Client()
        events = await _get(client, reader, writer)
        assert _goaways(events) == []

        await start_lame_duck(server)

        assert _goaways(await _read_until(client, reader, zttp.GoAway, events))[0] == GOAWAY_ALL_STREAMS
    writer.close()
    await writer.wait_closed()


async def test_lame_duck_sends_goaway_on_the_next_request(unused_tcp_port: int, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr("uvicorn.protocols.http.zttp_h2_impl.random", SimpleNamespace(uniform=lambda low, high: high))
    async with run_lame_duck_server(_lame_duck_config(unused_tcp_port)) as server:
        reader, writer = await asyncio.open_connection("127.0.0.1", unused_tcp_port)
        client = H2Client()
        await _get(client, reader, writer)

        await start_lame_duck(server)

        events = await _get(client, reader, writer)
        assert _goaways(events)[0] == GOAWAY_ALL_STREAMS
        assert [event.status_code for event in events if isinstance(event, zttp.Response)] == [200]
    writer.close()
    await writer.wait_closed()


async def test_lame_duck_serves_connection_that_had_not_started_http2(unused_tcp_port: int):
    async with run_lame_duck_server(_lame_duck_config(unused_tcp_port)) as server:
        reader, writer = await asyncio.open_connection("127.0.0.1", unused_tcp_port)

        await start_lame_duck(server)

        events = await _get(H2Client(), reader, writer)
        assert _goaways(events)[0] == GOAWAY_ALL_STREAMS
        assert [event.status_code for event in events if isinstance(event, zttp.Response)] == [200]
    writer.close()
    await writer.wait_closed()
