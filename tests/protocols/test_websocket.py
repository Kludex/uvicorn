from __future__ import annotations

import asyncio
from copy import deepcopy
from typing import TYPE_CHECKING, Any, TypeAlias, TypedDict

import httpx2
import pytest
import websockets.exceptions
from websockets import __version__ as websockets_version
from websockets.asyncio.client import ClientConnection, connect
from websockets.client import ClientProtocol
from websockets.extensions.permessage_deflate import ClientPerMessageDeflateFactory
from websockets.frames import CloseCode, Frame, Opcode
from websockets.typing import Subprotocol
from websockets.uri import parse_uri

from tests.response import Response
from tests.utils import run_lame_duck_server, run_server, start_lame_duck
from uvicorn._types import (
    ASGIApplication,
    ASGIReceiveCallable,
    ASGIReceiveEvent,
    ASGISendCallable,
    Scope,
    WebSocketCloseEvent,
    WebSocketConnectEvent,
    WebSocketDisconnectEvent,
    WebSocketReceiveEvent,
    WebSocketResponseStartEvent,
)
from uvicorn.config import Config
from uvicorn.protocols.utils import ClientDisconnected
from uvicorn.protocols.websockets.websockets_sansio_impl import WebSocketsSansIOProtocol
from uvicorn.server import ServerState

try:
    from uvicorn.protocols.websockets.wsproto_impl import WSProtocol as _WSProtocol

    skip_if_no_wsproto = pytest.mark.skipif(False, reason="wsproto is installed.")
except ModuleNotFoundError:  # pragma: no cover
    skip_if_no_wsproto = pytest.mark.skipif(True, reason="wsproto is not installed.")

if TYPE_CHECKING:
    from uvicorn.protocols.http.h11_impl import H11Protocol
    from uvicorn.protocols.http.httptools_impl import HttpToolsProtocol
    from uvicorn.protocols.websockets.wsproto_impl import WSProtocol as _WSProtocol

    HTTPProtocol: TypeAlias = "type[H11Protocol | HttpToolsProtocol]"
    WSProtocol: TypeAlias = "type[_WSProtocol | WebSocketsSansIOProtocol]"

pytestmark = pytest.mark.anyio


class WebSocketResponse:
    def __init__(self, scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        self.scope = scope
        self.receive = receive
        self.send = send

    def __await__(self):
        return self.asgi().__await__()

    async def asgi(self):
        while True:
            message = await self.receive()
            message_type = message["type"].replace(".", "_")
            handler = getattr(self, message_type, None)
            if handler is not None:
                await handler(message)
            if message_type == "websocket_disconnect":
                break


async def wsresponse(url: str):
    """
    A simple websocket connection request and response helper
    """
    url = url.replace("ws:", "http:")
    headers = {
        "connection": "upgrade",
        "upgrade": "websocket",
        "Sec-WebSocket-Key": "x3JJHMbDL1EzLkh9GBhXDw==",
        "Sec-WebSocket-Version": "13",
    }
    async with httpx2.AsyncClient() as client:
        return await client.get(url, headers=headers)


async def test_invalid_upgrade(ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int):
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        pass

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, port=unused_tcp_port)
    async with run_server(config):
        async with httpx2.AsyncClient() as client:
            response = await client.get(
                f"http://127.0.0.1:{unused_tcp_port}",
                headers={
                    "upgrade": "websocket",
                    "connection": "upgrade",
                    "sec-webSocket-version": "11",
                },
            )
        if response.status_code == 426:
            # response.text == ""
            pass  # ok, wsproto 0.13
        else:
            assert response.status_code == 400
            assert response.text.lower().strip().rstrip(".") in [
                "missing sec-websocket-key header",
                "missing sec-websocket-version header",  # websockets
                "missing or empty sec-websocket-key header",  # wsproto
                "failed to open a websocket connection: missing sec-websocket-key header",
                "failed to open a websocket connection: missing or empty sec-websocket-key header",
                "failed to open a websocket connection: missing sec-websocket-key header; 'sec-websocket-key'",
            ]


@pytest.mark.parametrize(
    "header, status_line",
    [
        # header line over websockets' 8 KiB limit
        (b"Cookie: " + b"x" * 9000, b"HTTP/1.1 431 Request Header Fields Too Large\r\n"),
        # websockets doesn't support request bodies
        (b"Content-Length: 5", b"HTTP/1.1 400 Bad Request\r\n"),
    ],
)
async def test_unparseable_upgrade_closes_connection(
    http_protocol_cls: HTTPProtocol, unused_tcp_port: int, header: bytes, status_line: bytes
):
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        pass

    config = Config(app=app, ws=WebSocketsSansIOProtocol, http=http_protocol_cls, port=unused_tcp_port)
    async with run_server(config):
        reader, writer = await asyncio.open_connection("127.0.0.1", unused_tcp_port)
        writer.write(
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n" + header + b"\r\n\r\n"
        )
        response = await asyncio.wait_for(reader.read(), timeout=5)  # returns once the server closes
        writer.close()

    if websockets_version < "17.0":  # pragma: no cover
        status_line = b"HTTP/1.1 400 Bad Request\r\n"
    assert response.startswith(status_line)


async def test_accept_connection(ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int):
    class App(WebSocketResponse):
        async def websocket_connect(self, message: WebSocketConnectEvent):
            await self.send({"type": "websocket.accept"})

    async def open_connection(url: str):
        async with connect(url):
            return True

    config = Config(app=App, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        is_open = await open_connection(f"ws://127.0.0.1:{unused_tcp_port}")
        assert is_open


async def test_shutdown(ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int):
    class App(WebSocketResponse):
        async def websocket_connect(self, message: WebSocketConnectEvent):
            await self.send({"type": "websocket.accept"})

    config = Config(app=App, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config) as server:
        async with connect(f"ws://127.0.0.1:{unused_tcp_port}"):
            # Attempt shutdown while connection is still open
            await server.shutdown()


async def test_supports_permessage_deflate_extension(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    class App(WebSocketResponse):
        async def websocket_connect(self, message: WebSocketConnectEvent):
            await self.send({"type": "websocket.accept"})

    async def open_connection(url: str):
        extension_factories = [ClientPerMessageDeflateFactory()]
        async with connect(url, extensions=extension_factories) as websocket:
            return [extension.name for extension in websocket.protocol.extensions]

    config = Config(app=App, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        extension_names = await open_connection(f"ws://127.0.0.1:{unused_tcp_port}")
        assert "permessage-deflate" in extension_names


async def test_can_disable_permessage_deflate_extension(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    class App(WebSocketResponse):
        async def websocket_connect(self, message: WebSocketConnectEvent):
            await self.send({"type": "websocket.accept"})

    async def open_connection(url: str):
        # enable per-message deflate on the client, so that we can check the server
        # won't support it when it's disabled.
        extension_factories = [ClientPerMessageDeflateFactory()]
        async with connect(url, extensions=extension_factories) as websocket:
            return [extension.name for extension in websocket.protocol.extensions]

    config = Config(
        app=App,
        ws=ws_protocol_cls,
        http=http_protocol_cls,
        lifespan="off",
        ws_per_message_deflate=False,
        port=unused_tcp_port,
    )
    async with run_server(config):
        extension_names = await open_connection(f"ws://127.0.0.1:{unused_tcp_port}")
        assert "permessage-deflate" not in extension_names


async def test_close_connection(ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int):
    class App(WebSocketResponse):
        async def websocket_connect(self, message: WebSocketConnectEvent):
            await self.send({"type": "websocket.close"})

    async def open_connection(url: str):
        try:
            await connect(url)
        except websockets.exceptions.InvalidHandshake:
            return False
        return True  # pragma: no cover

    config = Config(app=App, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        is_open = await open_connection(f"ws://127.0.0.1:{unused_tcp_port}")
        assert not is_open


async def test_headers(ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int):
    class App(WebSocketResponse):
        async def websocket_connect(self, message: WebSocketConnectEvent):
            headers = self.scope.get("headers")
            headers = dict(headers)  # type: ignore
            assert headers[b"host"].startswith(b"127.0.0.1")
            assert headers[b"username"] == bytes("abraão", "utf-8")
            await self.send({"type": "websocket.accept"})

    async def open_connection(url: str):
        # websockets 17.0 documents that non-ASCII header values must be encoded
        # with ISO-8859-1. Earlier versions didn't document the behavior but we
        # can see in the code that it used UTF-8 (accidentally!) This affects
        # only the websockets.connect() call in the test, not uvicorn itself.
        username = "abraão"
        if websockets_version >= "17.0":  # pragma: no cover
            username = username.encode().decode("latin-1")
        async with connect(url, additional_headers=[("username", username)]):
            return True

    config = Config(app=App, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        is_open = await open_connection(f"ws://127.0.0.1:{unused_tcp_port}")
        assert is_open


async def test_extra_headers(ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int):
    class App(WebSocketResponse):
        async def websocket_connect(self, message: WebSocketConnectEvent):
            await self.send({"type": "websocket.accept", "headers": [(b"extra", b"header")]})

    async def open_connection(url: str):
        async with connect(url) as websocket:
            assert websocket.response is not None
            return websocket.response.headers

    config = Config(app=App, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        extra_headers = await open_connection(f"ws://127.0.0.1:{unused_tcp_port}")
        assert extra_headers.get("extra") == "header"


async def test_path_and_raw_path(ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int):
    class App(WebSocketResponse):
        async def websocket_connect(self, message: WebSocketConnectEvent):
            path = self.scope.get("path")
            raw_path = self.scope.get("raw_path")
            assert path == "/one/two"
            assert raw_path == b"/one%2Ftwo"
            await self.send({"type": "websocket.accept"})

    async def open_connection(url: str):
        async with connect(url):
            return True

    config = Config(app=App, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        is_open = await open_connection(f"ws://127.0.0.1:{unused_tcp_port}/one%2Ftwo")
        assert is_open


async def test_send_text_data_to_client(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    class App(WebSocketResponse):
        async def websocket_connect(self, message: WebSocketConnectEvent):
            await self.send({"type": "websocket.accept"})
            await self.send({"type": "websocket.send", "text": "123"})

    async def get_data(url: str):
        async with connect(url) as websocket:
            return await websocket.recv()

    config = Config(app=App, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        data = await get_data(f"ws://127.0.0.1:{unused_tcp_port}")
        assert data == "123"


async def test_send_binary_data_to_client(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    class App(WebSocketResponse):
        async def websocket_connect(self, message: WebSocketConnectEvent):
            await self.send({"type": "websocket.accept"})
            await self.send({"type": "websocket.send", "bytes": b"123"})

    async def get_data(url: str):
        async with connect(url) as websocket:
            return await websocket.recv()

    config = Config(app=App, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        data = await get_data(f"ws://127.0.0.1:{unused_tcp_port}")
        assert data == b"123"


async def test_send_and_close_connection(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    class App(WebSocketResponse):
        async def websocket_connect(self, message: WebSocketConnectEvent):
            await self.send({"type": "websocket.accept"})
            await self.send({"type": "websocket.send", "text": "123"})
            await self.send({"type": "websocket.close"})

    config = Config(app=App, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        async with connect(f"ws://127.0.0.1:{unused_tcp_port}") as websocket:
            data = await websocket.recv()
            assert data == "123"
            with pytest.raises(websockets.exceptions.ConnectionClosed):
                await websocket.recv()


async def test_send_text_data_to_server(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    class App(WebSocketResponse):
        async def websocket_connect(self, message: WebSocketConnectEvent):
            await self.send({"type": "websocket.accept"})

        async def websocket_receive(self, message: WebSocketReceiveEvent):
            _text = message.get("text")
            assert _text is not None
            await self.send({"type": "websocket.send", "text": _text})

    async def send_text(url: str):
        async with connect(url) as websocket:
            await websocket.send("abc")
            return await websocket.recv()

    config = Config(app=App, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        data = await send_text(f"ws://127.0.0.1:{unused_tcp_port}")
        assert data == "abc"


async def test_send_binary_data_to_server(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    class App(WebSocketResponse):
        async def websocket_connect(self, message: WebSocketConnectEvent):
            await self.send({"type": "websocket.accept"})

        async def websocket_receive(self, message: WebSocketReceiveEvent):
            _bytes = message.get("bytes")
            assert _bytes is not None
            await self.send({"type": "websocket.send", "bytes": _bytes})

    async def send_text(url: str):
        async with connect(url) as websocket:
            await websocket.send(b"abc")
            return await websocket.recv()

    config = Config(app=App, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        data = await send_text(f"ws://127.0.0.1:{unused_tcp_port}")
        assert data == b"abc"


async def test_send_after_protocol_close(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    class App(WebSocketResponse):
        async def websocket_connect(self, message: WebSocketConnectEvent):
            await self.send({"type": "websocket.accept"})
            await self.send({"type": "websocket.send", "text": "123"})
            await self.send({"type": "websocket.close"})
            with pytest.raises(Exception):
                await self.send({"type": "websocket.send", "text": "123"})

    config = Config(app=App, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        async with connect(f"ws://127.0.0.1:{unused_tcp_port}") as websocket:
            data = await websocket.recv()
            assert data == "123"
            with pytest.raises(websockets.exceptions.ConnectionClosed):
                await websocket.recv()


async def test_missing_handshake(ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int):
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        pass

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        with pytest.raises(websockets.exceptions.InvalidStatus) as exc_info:
            await connect(f"ws://127.0.0.1:{unused_tcp_port}")
        assert exc_info.value.response.status_code == 500


async def test_send_before_handshake(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await send({"type": "websocket.send", "text": "123"})

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        with pytest.raises(websockets.exceptions.InvalidStatus) as exc_info:
            await connect(f"ws://127.0.0.1:{unused_tcp_port}")
        assert exc_info.value.response.status_code == 500


async def test_duplicate_handshake(ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int):
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await send({"type": "websocket.accept"})
        await send({"type": "websocket.accept"})

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        async with connect(f"ws://127.0.0.1:{unused_tcp_port}") as websocket:
            with pytest.raises(websockets.exceptions.ConnectionClosed):
                _ = await websocket.recv()
        assert websocket.close_code == 1006


async def test_asgi_return_value(ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int):
    """
    The ASGI callable should return 'None'. If it doesn't, make sure that
    the connection is closed with an error condition.
    """

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await send({"type": "websocket.accept"})
        return 123

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        async with connect(f"ws://127.0.0.1:{unused_tcp_port}") as websocket:
            with pytest.raises(websockets.exceptions.ConnectionClosed):
                _ = await websocket.recv()
        assert websocket.close_code == 1006


async def test_close_transport_on_asgi_return(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    """The ASGI callable should call the `websocket.close` event.

    If it doesn't, the server should still send a close frame to the client.
    """

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        message = await receive()
        if message["type"] == "websocket.connect":
            await send({"type": "websocket.accept"})

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        async with connect(f"ws://127.0.0.1:{unused_tcp_port}") as websocket:
            with pytest.raises(websockets.exceptions.ConnectionClosed):
                await websocket.recv()
        assert websocket.close_code == 1006


@pytest.mark.parametrize("code", [None, 1000, 1001])
@pytest.mark.parametrize("reason", [None, "test", False], ids=["none_as_reason", "normal_reason", "without_reason"])
async def test_app_close(
    ws_protocol_cls: WSProtocol,
    http_protocol_cls: HTTPProtocol,
    unused_tcp_port: int,
    code: int | None,
    reason: str | None,
):
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        while True:
            message = await receive()
            if message["type"] == "websocket.connect":
                await send({"type": "websocket.accept"})
            elif message["type"] == "websocket.receive":
                reply: WebSocketCloseEvent = {"type": "websocket.close"}

                if code is not None:
                    reply["code"] = code

                if reason is not False:
                    reply["reason"] = reason

                await send(reply)
            elif message["type"] == "websocket.disconnect":
                break

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        async with connect(f"ws://127.0.0.1:{unused_tcp_port}") as websocket:
            await websocket.ping()
            await websocket.send("abc")
            with pytest.raises(websockets.exceptions.ConnectionClosed):
                await websocket.recv()
        assert websocket.close_code == (code or 1000)
        assert websocket.close_reason == (reason or "")


async def test_client_close(ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int):
    disconnect_message: WebSocketDisconnectEvent | None = None

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        nonlocal disconnect_message
        while True:
            message = await receive()
            if message["type"] == "websocket.connect":
                await send({"type": "websocket.accept"})
            elif message["type"] == "websocket.receive":
                pass
            elif message["type"] == "websocket.disconnect":
                disconnect_message = message
                break

    async def websocket_session(url: str):
        async with connect(url) as websocket:
            await websocket.ping()
            await websocket.send("abc")
            await websocket.close(code=1001, reason="custom reason")

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        await websocket_session(f"ws://127.0.0.1:{unused_tcp_port}")

    assert disconnect_message == {"type": "websocket.disconnect", "code": 1001, "reason": "custom reason"}


async def test_client_connection_lost(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    got_disconnect_event = False

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        nonlocal got_disconnect_event
        while True:
            message = await receive()
            if message["type"] == "websocket.connect":
                await send({"type": "websocket.accept"})
            elif message["type"] == "websocket.disconnect":
                break

        got_disconnect_event = True

    config = Config(
        app=app,
        ws=ws_protocol_cls,
        http=http_protocol_cls,
        lifespan="off",
        ws_ping_interval=0.0,
        port=unused_tcp_port,
    )
    async with run_server(config):
        async with connect(f"ws://127.0.0.1:{unused_tcp_port}") as websocket:
            websocket.transport.close()
            await asyncio.sleep(0.1)
            got_disconnect_event_before_shutdown = got_disconnect_event

    assert got_disconnect_event_before_shutdown is True


async def test_client_connection_lost_on_send(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    disconnect = asyncio.Event()
    got_disconnect_event = False

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        nonlocal got_disconnect_event
        message = await receive()
        if message["type"] == "websocket.connect":
            await send({"type": "websocket.accept"})
        try:
            await disconnect.wait()
            await send({"type": "websocket.send", "text": "123"})
        except OSError:
            got_disconnect_event = True

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        url = f"ws://127.0.0.1:{unused_tcp_port}"
        async with connect(url):
            await asyncio.sleep(0.1)
        disconnect.set()

    assert got_disconnect_event is True


async def test_connection_lost_before_handshake_complete(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    send_accept_task = asyncio.Event()
    disconnect_message: WebSocketDisconnectEvent = {}  # type: ignore

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        nonlocal disconnect_message
        message = await receive()
        if message["type"] == "websocket.connect":
            await send_accept_task.wait()
        disconnect_message = await receive()  # type: ignore

    async def websocket_session(uri: str):
        async with httpx2.AsyncClient() as client:
            await client.get(
                f"http://127.0.0.1:{unused_tcp_port}",
                headers={
                    "upgrade": "websocket",
                    "connection": "upgrade",
                    "sec-websocket-version": "13",
                    "sec-websocket-key": "dGhlIHNhbXBsZSBub25jZQ==",
                },
            )

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        task = asyncio.create_task(websocket_session(f"ws://127.0.0.1:{unused_tcp_port}"))
        await asyncio.sleep(0.1)
        send_accept_task.set()
        await asyncio.sleep(0.1)

    assert disconnect_message == {"type": "websocket.disconnect", "code": 1006}
    await task


async def test_send_close_on_server_shutdown(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    disconnect_message: WebSocketDisconnectEvent = {}  # type: ignore
    server_shutdown_event = asyncio.Event()

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        nonlocal disconnect_message
        while True:
            message = await receive()
            if message["type"] == "websocket.connect":
                await send({"type": "websocket.accept"})
            elif message["type"] == "websocket.disconnect":
                disconnect_message = message
                break

    websocket: ClientConnection | None = None

    async def websocket_session(uri: str):
        nonlocal websocket
        async with connect(uri) as ws_connection:
            websocket = ws_connection
            await server_shutdown_event.wait()

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        task = asyncio.create_task(websocket_session(f"ws://127.0.0.1:{unused_tcp_port}"))
        await asyncio.sleep(0.1)
        disconnect_message_before_shutdown = disconnect_message
    server_shutdown_event.set()

    assert websocket is not None
    assert websocket.close_code == 1012
    assert disconnect_message_before_shutdown == {}
    assert disconnect_message == {"type": "websocket.disconnect", "code": 1012}
    task.cancel()


@pytest.mark.parametrize("subprotocol", ["proto1", "proto2"])
async def test_subprotocols(
    ws_protocol_cls: WSProtocol,
    http_protocol_cls: HTTPProtocol,
    subprotocol: str,
    unused_tcp_port: int,
):
    advertised_subprotocols: list[str] | None = None

    class App(WebSocketResponse):
        async def websocket_connect(self, message: WebSocketConnectEvent):
            nonlocal advertised_subprotocols
            assert self.scope["type"] == "websocket"
            advertised_subprotocols = list(self.scope["subprotocols"])
            await self.send({"type": "websocket.accept", "subprotocol": subprotocol})

    async def get_subprotocol(url: str):
        async with connect(url, subprotocols=[Subprotocol("proto1"), Subprotocol("proto2")]) as websocket:
            return websocket.subprotocol

    config = Config(app=App, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        accepted_subprotocol = await get_subprotocol(f"ws://127.0.0.1:{unused_tcp_port}")
        assert accepted_subprotocol == subprotocol
        assert advertised_subprotocols == ["proto1", "proto2"]


MAX_WS_BYTES = 1024 * 1024 * 16
MAX_WS_BYTES_PLUS1 = MAX_WS_BYTES + 1


@pytest.mark.parametrize(
    "client_size_sent, server_size_max, expected_result",
    [
        (MAX_WS_BYTES, MAX_WS_BYTES, 0),
        (MAX_WS_BYTES_PLUS1, MAX_WS_BYTES, 1009),
        (10, 10, 0),
        (11, 10, 1009),
    ],
    ids=[
        "max=defaults sent=defaults",
        "max=defaults sent=defaults+1",
        "max=10 sent=10",
        "max=10 sent=11",
    ],
)
async def test_send_binary_data_to_server_bigger_than_default_on_websockets(
    http_protocol_cls: HTTPProtocol,
    client_size_sent: int,
    server_size_max: int,
    expected_result: int,
    unused_tcp_port: int,
):
    disconnect_code: int | None = None

    class App(WebSocketResponse):
        async def websocket_connect(self, message: WebSocketConnectEvent):
            await self.send({"type": "websocket.accept"})

        async def websocket_receive(self, message: WebSocketReceiveEvent):
            _bytes = message.get("bytes")
            assert _bytes is not None
            await self.send({"type": "websocket.send", "bytes": _bytes})

        async def websocket_disconnect(self, message: WebSocketDisconnectEvent):
            nonlocal disconnect_code
            disconnect_code = message["code"]

    config = Config(
        app=App,
        ws=WebSocketsSansIOProtocol,
        http=http_protocol_cls,
        lifespan="off",
        ws_max_size=server_size_max,
        port=unused_tcp_port,
    )
    async with run_server(config):
        # Compression is disabled so `ws_max_size` applies to the sizes sent on the wire.
        if expected_result == 0:
            async with connect(f"ws://127.0.0.1:{unused_tcp_port}", max_size=None, compression=None) as ws:
                await ws.send(b"\x01" * client_size_sent)
                data = await ws.recv()
                assert data == b"\x01" * client_size_sent
        else:
            # The server rejects the oversized frame from its header, before the
            # client finishes streaming it. The close frame must still reach the client,
            # and the connection must not be reset under the rest of the frame.
            ws = await connect(f"ws://127.0.0.1:{unused_tcp_port}", max_size=None, compression=None)
            with pytest.raises(websockets.exceptions.ConnectionClosed) as exc_info:
                await ws.send(b"\x01" * client_size_sent)
                await ws.recv()
            assert exc_info.value.rcvd is not None
            assert exc_info.value.rcvd.code == expected_result
            assert exc_info.value.__cause__ is None
            # Wait instead of leaving `async with connect()`, whose close() aborts the transport. The
            # client already closed it after the server's EOF, while the rest of the frame was still
            # queued, and before Python 3.14 aborting such a selector transport raises AttributeError.
            await asyncio.wait_for(ws.wait_closed(), timeout=5)

    if expected_result != 0:
        assert disconnect_code == expected_result


async def test_fragmented_message_exceeding_max_size(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    """Stream non-FIN fragments past `ws_max_size` - the server must close with 1009."""

    class App(WebSocketResponse):
        async def websocket_connect(self, message: WebSocketConnectEvent):
            await self.send({"type": "websocket.accept"})

    config = Config(
        app=App, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", ws_max_size=2048, port=unused_tcp_port
    )
    async with run_server(config):
        async with connect(f"ws://127.0.0.1:{unused_tcp_port}") as ws:
            payload = b"A" * 1024
            with pytest.raises(websockets.exceptions.ConnectionClosed) as exc_info:
                await ws.send([payload] * 64)  # 64 KiB total, well past 2 KiB budget
                await ws.recv()
    assert exc_info.value.rcvd is not None
    assert exc_info.value.rcvd.code == 1009


@pytest.mark.parametrize("opcode", [Opcode.TEXT, Opcode.BINARY])
async def test_fragmented_message_reassembly(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int, opcode: Opcode
):
    """Server reassembles a fragmented message and delivers it to the app intact."""

    received: list[str | bytes] = []

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        assert scope["type"] == "websocket"
        connect = await receive()
        assert connect["type"] == "websocket.connect"
        await send({"type": "websocket.accept"})
        message = await receive()
        assert message["type"] == "websocket.receive"
        if opcode is Opcode.TEXT:
            payload: str | bytes | None = message.get("text")
            assert isinstance(payload, str)
        else:
            payload = message.get("bytes")
            assert isinstance(payload, bytes)
        received.append(payload)
        await send({"type": "websocket.close"})

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        async with connect(f"ws://127.0.0.1:{unused_tcp_port}") as ws:
            fragment = "A" * 512 if opcode is Opcode.TEXT else b"A" * 512
            await ws.send([fragment] * 6)

    expected = "A" * 512 * 6 if opcode is Opcode.TEXT else b"A" * 512 * 6
    assert received == [expected]


async def test_server_reject_connection(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    disconnected_message: ASGIReceiveEvent = {}  # type: ignore

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        nonlocal disconnected_message
        assert scope["type"] == "websocket"

        # Pull up first recv message.
        message = await receive()
        assert message["type"] == "websocket.connect"

        # Reject the connection.
        await send({"type": "websocket.close"})
        # -- At this point websockets' recv() is unusable. --

        # This doesn't raise `TypeError`:
        # See https://github.com/Kludex/uvicorn/issues/244
        disconnected_message = await receive()

    async def websocket_session(url: str):
        with pytest.raises(websockets.exceptions.InvalidStatus) as exc_info:
            async with connect(url):
                pass  # pragma: no cover
        assert exc_info.value.response.status_code == 403

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        await websocket_session(f"ws://127.0.0.1:{unused_tcp_port}")

    assert disconnected_message == {"type": "websocket.disconnect", "code": 1006}


class EmptyDict(TypedDict): ...


async def test_server_reject_connection_with_response(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    disconnected_message: WebSocketDisconnectEvent | EmptyDict = {}

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        nonlocal disconnected_message
        assert scope["type"] == "websocket"
        assert "extensions" in scope and "websocket.http.response" in scope["extensions"]

        # Pull up first recv message.
        message = await receive()
        assert message["type"] == "websocket.connect"

        # Reject the connection with a response
        response = Response(b"goodbye", status_code=400)
        await response(scope, receive, send)
        disconnected_message = await receive()

    async def websocket_session(url: str):
        response = await wsresponse(url)
        assert response.status_code == 400
        assert response.content == b"goodbye"

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        await websocket_session(f"ws://127.0.0.1:{unused_tcp_port}")

    assert disconnected_message == {"type": "websocket.disconnect", "code": 1006}


async def test_server_reject_connection_with_custom_content_headers(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    body = b'{"detail":"Unauthorized"}'

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        assert scope["type"] == "websocket"
        await receive()
        response = Response(body, status_code=401, media_type="application/json")
        await response(scope, receive, send)

    async def websocket_session(url: str):
        with pytest.raises(websockets.exceptions.InvalidStatus) as exc_info:
            async with connect(url):
                pass  # pragma: no cover
        response = exc_info.value.response
        assert response.status_code == 401
        assert response.body == body
        assert response.headers.get_all("Content-Length") == [str(len(body))]
        assert response.headers.get_all("Content-Type") == ["application/json"]

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        await websocket_session(f"ws://127.0.0.1:{unused_tcp_port}")


async def test_server_reject_connection_with_non_utf8_body(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    body = b"\x81\xfe\x00\xff invalid utf-8 \xff"

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        assert scope["type"] == "websocket"
        await receive()
        await send(
            {
                "type": "websocket.http.response.start",
                "status": 400,
                "headers": [(b"content-type", b"application/octet-stream")],
            }
        )
        await send({"type": "websocket.http.response.body", "body": body})

    async def websocket_session(url: str):
        response = await wsresponse(url)
        assert response.status_code == 400
        assert response.content == body

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        await websocket_session(f"ws://127.0.0.1:{unused_tcp_port}")


async def test_server_reject_connection_with_multibody_response(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    disconnected_message: ASGIReceiveEvent = {}  # type: ignore

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        nonlocal disconnected_message
        assert scope["type"] == "websocket"
        assert "extensions" in scope
        assert "websocket.http.response" in scope["extensions"]

        # Pull up first recv message.
        message = await receive()
        assert message["type"] == "websocket.connect"
        await send(
            {
                "type": "websocket.http.response.start",
                "status": 400,
                "headers": [
                    (b"Content-Length", b"20"),
                    (b"Content-Type", b"text/plain"),
                ],
            }
        )
        await send({"type": "websocket.http.response.body", "body": b"x" * 10, "more_body": True})
        await send({"type": "websocket.http.response.body", "body": b"y" * 10})
        disconnected_message = await receive()

    async def websocket_session(url: str):
        response = await wsresponse(url)
        assert response.status_code == 400
        assert response.content == (b"x" * 10) + (b"y" * 10)

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        await websocket_session(f"ws://127.0.0.1:{unused_tcp_port}")

    assert disconnected_message == {"type": "websocket.disconnect", "code": 1006}


async def test_server_reject_connection_does_not_log_incomplete_handshake(
    ws_protocol_cls: WSProtocol,
    http_protocol_cls: HTTPProtocol,
    unused_tcp_port: int,
    caplog: pytest.LogCaptureFixture,
):
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        assert scope["type"] == "websocket"
        assert "websocket.http.response" in scope["extensions"]
        await receive()
        await send({"type": "websocket.http.response.start", "status": 401, "headers": []})
        await send({"type": "websocket.http.response.body", "body": b"denied"})

    async def websocket_session(url: str):
        response = await wsresponse(url)
        assert response.status_code == 401
        assert response.content == b"denied"

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    with caplog.at_level("ERROR", logger="uvicorn.error"):
        async with run_server(config):
            await websocket_session(f"ws://127.0.0.1:{unused_tcp_port}")

    assert "ASGI callable returned without completing handshake." not in caplog.text


async def test_server_reject_connection_with_invalid_status(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    # this test checks that even if there is an error in the response, the server
    # can successfully send a 500 error back to the client
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        assert scope["type"] == "websocket"
        assert "extensions" in scope and "websocket.http.response" in scope["extensions"]

        # Pull up first recv message.
        message = await receive()
        assert message["type"] == "websocket.connect"

        await send(
            {
                "type": "websocket.http.response.start",
                "status": 700,  # invalid status code
                "headers": [(b"Content-Length", b"0"), (b"Content-Type", b"text/plain")],
            }
        )

    async def websocket_session(url: str):
        response = await wsresponse(url)
        assert response.status_code == 500
        assert response.content == b"Internal Server Error"
        assert response.headers["content-length"] == "21"
        assert response.headers["connection"] == "close"

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        await websocket_session(f"ws://127.0.0.1:{unused_tcp_port}")


async def test_server_reject_connection_with_body_nolength(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    # test that the server can send a response with a body but no content-length
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        assert scope["type"] == "websocket"
        assert "extensions" in scope
        assert "websocket.http.response" in scope["extensions"]

        # Pull up first recv message.
        message = await receive()
        assert message["type"] == "websocket.connect"

        await send({"type": "websocket.http.response.start", "status": 403, "headers": []})
        await send({"type": "websocket.http.response.body", "body": b"hardbody"})

    async def websocket_session(url: str):
        response = await wsresponse(url)
        assert response.status_code == 403
        assert response.content == b"hardbody"
        if ws_protocol_cls == _WSProtocol:
            # wsproto automatically makes the message chunked
            assert response.headers["transfer-encoding"] == "chunked"
        else:
            # websockets automatically adds a content-length
            assert response.headers["content-length"] == "8"

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        await websocket_session(f"ws://127.0.0.1:{unused_tcp_port}")


async def test_server_reject_connection_with_invalid_msg(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    if ws_protocol_cls.__name__ == "WebSocketsSansIOProtocol":
        pytest.skip("WebSocketsSansIOProtocol sends both start and body messages in one message.")

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        assert scope["type"] == "websocket"
        assert "extensions" in scope and "websocket.http.response" in scope["extensions"]

        # Pull up first recv message.
        message_rcvd = await receive()
        assert message_rcvd["type"] == "websocket.connect"

        message: WebSocketResponseStartEvent = {
            "type": "websocket.http.response.start",
            "status": 404,
            "headers": [(b"Content-Length", b"0"), (b"Content-Type", b"text/plain")],
        }
        await send(message)
        # send invalid message.  This will raise an exception here
        await send(message)

    async def websocket_session(url: str):
        with pytest.raises(websockets.exceptions.InvalidStatus) as exc_info:
            async with connect(url):
                pass  # pragma: no cover
        assert exc_info.value.response.status_code == 404

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        await websocket_session(f"ws://127.0.0.1:{unused_tcp_port}")


async def test_server_reject_connection_with_missing_body(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    if ws_protocol_cls.__name__ == "WebSocketsSansIOProtocol":
        pytest.skip("WebSocketsSansIOProtocol sends both start and body messages in one message.")

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        assert scope["type"] == "websocket"
        assert "extensions" in scope and "websocket.http.response" in scope["extensions"]

        # Pull up first recv message.
        message = await receive()
        assert message["type"] == "websocket.connect"

        await send(
            {
                "type": "websocket.http.response.start",
                "status": 404,
                "headers": [(b"Content-Length", b"0"), (b"Content-Type", b"text/plain")],
            }
        )
        # no further message

    async def websocket_session(url: str):
        with pytest.raises(websockets.exceptions.InvalidStatus) as exc_info:
            async with connect(url):
                pass  # pragma: no cover
        assert exc_info.value.response.status_code == 404

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        await websocket_session(f"ws://127.0.0.1:{unused_tcp_port}")


async def test_server_multiple_websocket_http_response_start_events(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    """
    The server should raise an exception if it sends multiple
    websocket.http.response.start events.
    """
    if ws_protocol_cls.__name__ == "WebSocketsSansIOProtocol":
        pytest.skip("WebSocketsSansIOProtocol sends both start and body messages in one message.")
    exception_message: str | None = None

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        nonlocal exception_message
        assert scope["type"] == "websocket"
        assert "extensions" in scope
        assert "websocket.http.response" in scope["extensions"]

        # Pull up first recv message.
        message = await receive()
        assert message["type"] == "websocket.connect"

        start_event: WebSocketResponseStartEvent = {
            "type": "websocket.http.response.start",
            "status": 404,
            "headers": [(b"Content-Length", b"0"), (b"Content-Type", b"text/plain")],
        }
        await send(start_event)
        try:
            await send(start_event)
        except Exception as exc:
            exception_message = str(exc)

    async def websocket_session(url: str):
        with pytest.raises(websockets.exceptions.InvalidStatus) as exc_info:
            async with connect(url):
                pass  # pragma: no cover
        assert exc_info.value.response.status_code == 404

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        await websocket_session(f"ws://127.0.0.1:{unused_tcp_port}")

    assert exception_message == (
        "Expected ASGI message 'websocket.http.response.body' but got 'websocket.http.response.start'."
    )


async def test_server_can_read_messages_in_buffer_after_close(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    frames: list[bytes] = []
    disconnect_message: WebSocketDisconnectEvent | EmptyDict = {}

    class App(WebSocketResponse):
        async def websocket_connect(self, message: WebSocketConnectEvent):
            await self.send({"type": "websocket.accept"})
            # Ensure server doesn't start reading frames from read buffer until
            # after client has sent close frame, but server is still able to
            # read these frames
            await asyncio.sleep(0.2)

        async def websocket_disconnect(self, message: WebSocketDisconnectEvent):
            nonlocal disconnect_message
            disconnect_message = message

        async def websocket_receive(self, message: WebSocketReceiveEvent):
            _bytes = message.get("bytes")
            assert _bytes is not None
            frames.append(_bytes)

    config = Config(app=App, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        async with connect(f"ws://127.0.0.1:{unused_tcp_port}") as websocket:
            await websocket.send(b"abc")
            await websocket.send(b"abc")
            await websocket.send(b"abc")

    assert frames == [b"abc", b"abc", b"abc"]
    assert disconnect_message == {"type": "websocket.disconnect", "code": 1000, "reason": ""}


async def test_shutdown_waits_for_app_task_to_complete(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    app_completed = asyncio.Event()

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        message = await receive()
        assert message["type"] == "websocket.connect"
        await send({"type": "websocket.accept"})
        message = await receive()
        assert message["type"] == "websocket.disconnect"
        await asyncio.sleep(0.3)
        app_completed.set()

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        async with connect(f"ws://127.0.0.1:{unused_tcp_port}"):
            pass
        # Let the server process the client close, so only the app task is left running.
        await asyncio.sleep(0.1)
    assert app_completed.is_set()


async def test_frame_after_close_handshake_is_ignored(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    """A frame arriving after the close handshake, e.g. a pong the client sent while the
    server's close reply was in flight, must not crash the protocol (seen on Windows,
    where the proactor delivers reads pending at transport close)."""

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        while True:
            message = await receive()
            if message["type"] == "websocket.connect":
                await send({"type": "websocket.accept"})
            elif message["type"] == "websocket.disconnect":
                break

    config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config) as server:
        async with connect(f"ws://127.0.0.1:{unused_tcp_port}"):
            protocol = next(iter(server.server_state.connections))
        masked_pong = b"\x8a\x80\x00\x00\x00\x00"
        protocol.data_received(masked_pong)
        assert protocol.transport.is_closing()


async def test_default_server_headers(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    class App(WebSocketResponse):
        async def websocket_connect(self, message: WebSocketConnectEvent):
            await self.send({"type": "websocket.accept"})

    async def open_connection(url: str):
        async with connect(url) as websocket:
            assert websocket.response is not None
            return websocket.response.headers

    config = Config(app=App, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        headers = await open_connection(f"ws://127.0.0.1:{unused_tcp_port}")
        assert headers.get("server") == "uvicorn"
        assert len(headers.get_all("date")) == 1


async def test_no_server_headers(ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int):
    class App(WebSocketResponse):
        async def websocket_connect(self, message: WebSocketConnectEvent):
            await self.send({"type": "websocket.accept"})

    async def open_connection(url: str):
        async with connect(url) as websocket:
            assert websocket.response is not None
            return websocket.response.headers

    config = Config(
        app=App,
        ws=ws_protocol_cls,
        http=http_protocol_cls,
        lifespan="off",
        server_header=False,
        port=unused_tcp_port,
    )
    async with run_server(config):
        headers = await open_connection(f"ws://127.0.0.1:{unused_tcp_port}")
        assert "server" not in headers


async def test_no_date_header(ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int):
    class App(WebSocketResponse):
        async def websocket_connect(self, message: WebSocketConnectEvent):
            await self.send({"type": "websocket.accept"})

    async def open_connection(url: str):
        async with connect(url) as websocket:
            assert websocket.response is not None
            return websocket.response.headers

    config = Config(
        app=App,
        ws=ws_protocol_cls,
        http=http_protocol_cls,
        lifespan="off",
        date_header=False,
        port=unused_tcp_port,
    )
    async with run_server(config):
        headers = await open_connection(f"ws://127.0.0.1:{unused_tcp_port}")
        assert "date" not in headers


async def test_multiple_server_header(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    class App(WebSocketResponse):
        async def websocket_connect(self, message: WebSocketConnectEvent):
            await self.send(
                {
                    "type": "websocket.accept",
                    "headers": [
                        (b"Server", b"over-ridden"),
                        (b"Server", b"another-value"),
                    ],
                }
            )

    async def open_connection(url: str):
        async with connect(url) as websocket:
            assert websocket.response is not None
            return websocket.response.headers

    config = Config(app=App, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port)
    async with run_server(config):
        headers = await open_connection(f"ws://127.0.0.1:{unused_tcp_port}")
        assert headers.get_all("Server") == ["uvicorn", "over-ridden", "another-value"]


async def test_lifespan_state(ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int):
    expected_states: list[dict[str, Any]] = [
        {"a": 123, "b": [1]},
        {"a": 123, "b": [1, 2]},
    ]

    actual_states: list[dict[str, Any]] = []

    async def lifespan_app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        message = await receive()
        assert message["type"] == "lifespan.startup" and "state" in scope
        scope["state"]["a"] = 123
        scope["state"]["b"] = [1]
        await send({"type": "lifespan.startup.complete"})
        message = await receive()
        assert message["type"] == "lifespan.shutdown"
        await send({"type": "lifespan.shutdown.complete"})

    class App(WebSocketResponse):
        async def websocket_connect(self, message: WebSocketConnectEvent):
            assert "state" in self.scope
            actual_states.append(deepcopy(self.scope["state"]))
            self.scope["state"]["a"] = 456
            self.scope["state"]["b"].append(2)
            await self.send({"type": "websocket.accept"})

    async def open_connection(url: str):
        async with connect(url):
            return True

    async def app_wrapper(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        if scope["type"] == "lifespan":
            return await lifespan_app(scope, receive, send)
        return await App(scope, receive, send)

    config = Config(app=app_wrapper, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="on", port=unused_tcp_port)
    async with run_server(config):
        is_open = await open_connection(f"ws://127.0.0.1:{unused_tcp_port}")
        assert is_open
        is_open = await open_connection(f"ws://127.0.0.1:{unused_tcp_port}")
        assert is_open

    assert expected_states == actual_states


async def test_server_keepalive_ping_pong(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        while True:
            message = await receive()
            if message["type"] == "websocket.connect":
                await send({"type": "websocket.accept"})
            elif message["type"] == "websocket.disconnect":
                break

    config = Config(
        app=app,
        ws=ws_protocol_cls,
        http=http_protocol_cls,
        lifespan="off",
        ws_ping_interval=0.1,
        ws_ping_timeout=5.0,
        port=unused_tcp_port,
    )
    async with run_server(config) as server:
        # The websockets client auto-responds to ping frames, keeping the connection alive.
        async with connect(f"ws://127.0.0.1:{unused_tcp_port}", ping_interval=None):
            protocol = list(server.server_state.connections)[0]
            assert isinstance(protocol, (_WSProtocol, WebSocketsSansIOProtocol))

            # Wait until the server sends at least one keepalive ping, then
            # sleep past the timeout window and ensure the connection stays open.
            # This verifies that the client answered the ping without depending
            # on clock granularity for the measured RTT.
            async def ping_sent() -> None:
                while protocol.ping_sent_at == 0.0:
                    await asyncio.sleep(0.05)

            await asyncio.wait_for(ping_sent(), timeout=5.0)
            await asyncio.sleep(0.2)
            assert not protocol.transport.is_closing()


async def test_server_keepalive_ping_timeout(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        while True:
            message = await receive()
            if message["type"] == "websocket.connect":
                await send({"type": "websocket.accept"})
            elif message["type"] == "websocket.disconnect":
                break

    config = Config(
        app=app,
        ws=ws_protocol_cls,
        http=http_protocol_cls,
        lifespan="off",
        ws_ping_interval=0.1,
        ws_ping_timeout=0.1,
        log_level="trace",
        port=unused_tcp_port,
    )
    async with run_server(config):
        async with connect(f"ws://127.0.0.1:{unused_tcp_port}", ping_interval=None) as websocket:
            # Swallow outgoing pong frames so the server's ping never gets ack'd.
            websocket.transport.write = lambda data: None  # type: ignore[method-assign]
            with pytest.raises(websockets.exceptions.ConnectionClosedError) as exc_info:
                await asyncio.wait_for(websocket.recv(), timeout=1)
            assert exc_info.value.rcvd is not None
            assert exc_info.value.rcvd.code == 1011
            assert exc_info.value.rcvd.reason == "keepalive ping timeout"


class MockWriteTransport:
    """Minimal transport for driving a websocket protocol's write path in-process."""

    wrote_after_eof = False

    def __init__(self) -> None:
        self.buffer = b""
        self.closed = False
        self.aborted = False
        self.eof_supported = True
        self.eof_fails = False
        self.eof_written = False
        self.reading_paused = False

    def get_extra_info(self, name: str, default: Any = None) -> Any:
        return {"sockname": ("127.0.0.1", 8000), "peername": ("127.0.0.1", 8001)}.get(name, default)

    def write(self, data: bytes) -> None:
        self.wrote_after_eof = self.wrote_after_eof or self.eof_written
        self.buffer += data

    def close(self) -> None:
        self.closed = True

    def abort(self) -> None:
        self.closed = True
        self.aborted = True

    def can_write_eof(self) -> bool:
        return self.eof_supported

    def write_eof(self) -> None:
        if self.eof_fails:
            raise OSError("socket.shutdown() failed")
        self.eof_written = True

    def is_closing(self) -> bool:
        return self.closed

    def pause_reading(self) -> None:
        self.reading_paused = True

    def resume_reading(self) -> None:
        self.reading_paused = False


class MockWebSocketConnection:
    """An in-process WebSocket connection: a sans-io client wired to a server protocol.

    Tests act as the client and observe the server, without real sockets. Each client
    action is delivered to the server as its own transport read; pass `flush=False` and
    call `flush()` to coalesce several frames into a single read.
    """

    def __init__(
        self,
        app: ASGIApplication,
        ws_protocol_cls: WSProtocol,
        http_protocol_cls: HTTPProtocol,
        close_timeout: float = 10.0,
    ) -> None:
        config = Config(app=app, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off")
        config.load()
        self._server_state = ServerState()
        self._protocol = ws_protocol_cls(config=config, server_state=self._server_state, app_state={})
        self._protocol.close_timeout = close_timeout
        self._transport = MockWriteTransport()
        self._client = ClientProtocol(parse_uri("ws://127.0.0.1/"))
        self._bytes_read = 0  # how much of the server output the client has read
        self._outbox = b""  # client frames not yet delivered to the server
        self._connection_lost = False

    async def __aenter__(self) -> MockWebSocketConnection:
        self._protocol.connection_made(self._transport)  # type: ignore[arg-type]
        self._client.send_request(self._client.connect())
        self._protocol.data_received(b"".join(self._client.data_to_send()))
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        self.connection_lost()

    async def app_finished(self) -> None:
        """Wait for the ASGI application task to complete."""
        await asyncio.gather(*self._server_state.tasks)

    # Client actions.

    def send_text(self, text: str, flush: bool = True) -> None:
        self._read_response()
        self._client.send_text(text.encode())
        self._stage(flush)

    def send_text_bytes(self, data: bytes, flush: bool = True) -> None:
        """Send a text frame with this exact payload, which need not be valid UTF-8."""
        self._read_response()
        self._client.send_text(data)
        self._stage(flush)

    def send_ping(self, flush: bool = True) -> None:
        self._read_response()
        self._client.send_ping(b"")
        self._stage(flush)

    def send_close(self, flush: bool = True) -> None:
        self._read_response()
        self._client.send_close(CloseCode.NORMAL_CLOSURE)
        self._stage(flush)

    def reply_to_server_close(self, flush: bool = True) -> None:
        """Read the server frames; the client echoes the close frame, per RFC 6455 5.5.1."""
        self._read_server_output()
        self._stage(flush)

    def receive_text(self) -> list[str]:
        """Read the server frames, returning the text messages they carried."""
        events = self._read_server_output()
        return [
            bytes(event.data).decode() for event in events if isinstance(event, Frame) and event.opcode == Opcode.TEXT
        ]

    def flush(self) -> None:
        """Deliver the pending client frames to the server as a single read."""
        data, self._outbox = self._outbox, b""
        self._protocol.data_received(data)

    # Transport events and server operations.

    def disable_half_close(self) -> None:
        """Make the transport unable to write EOF, as with TLS."""
        self._transport.eof_supported = False

    def fail_half_close(self) -> None:
        """Make writing EOF raise, as when the socket is already unusable."""
        self._transport.eof_fails = True

    def pause_writing(self) -> None:
        self._protocol.pause_writing()

    def resume_writing(self) -> None:
        self._protocol.resume_writing()

    def connection_lost(self) -> None:
        if not self._connection_lost:
            self._connection_lost = True
            self._protocol.connection_lost(None)

    def shutdown(self) -> None:
        self._protocol.shutdown()

    # Server-side observations.

    @property
    def transport_closed(self) -> bool:
        return self._transport.closed

    @property
    def transport_aborted(self) -> bool:
        return self._transport.aborted

    @property
    def eof_written(self) -> bool:
        return self._transport.eof_written

    @property
    def reading_paused(self) -> bool:
        return self._transport.reading_paused

    @property
    def awaiting_close_reply(self) -> bool:
        return self._protocol.close_timer is not None

    @property
    def wrote_after_eof(self) -> bool:
        return self._transport.wrote_after_eof

    @property
    def parsed_events_pending(self) -> bool:
        return bool(self._protocol.conn.events)

    # Internals.

    def _stage(self, flush: bool) -> None:
        self._outbox += b"".join(self._client.data_to_send())
        if flush:
            self.flush()

    def _read_response(self) -> None:
        if self._bytes_read == 0:
            self._bytes_read = self._transport.buffer.index(b"\r\n\r\n") + 4
            self._client.receive_data(self._transport.buffer[: self._bytes_read])

    def _read_server_output(self) -> list[Any]:
        self._read_response()
        data = self._transport.buffer[self._bytes_read :]
        self._bytes_read = len(self._transport.buffer)
        self._client.receive_data(data)
        return self._client.events_received()


async def accept_then_close_app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable) -> None:
    """Accept the connection and immediately start the closing handshake."""
    await receive()  # websocket.connect
    await send({"type": "websocket.accept"})
    await send({"type": "websocket.close", "code": 1000})


async def test_send_respects_write_backpressure(ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol):
    """Test that `send()` blocks while the transport's write buffer is full.

    Without backpressure, a server-initiated close can outrun in-flight data.
    See https://github.com/Kludex/uvicorn/issues/3047.
    """
    accepted = asyncio.Event()
    send_requested = asyncio.Event()
    send_completed = asyncio.Event()

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await receive()  # websocket.connect
        await send({"type": "websocket.accept"})
        accepted.set()
        await send_requested.wait()
        await send({"type": "websocket.send", "text": "x"})
        send_completed.set()

    async with MockWebSocketConnection(app, ws_protocol_cls, http_protocol_cls) as connection:
        await accepted.wait()

        connection.pause_writing()
        send_requested.set()
        # Yield repeatedly so the app task can progress through send() and (wrongly) complete it if unblocked.
        for _ in range(10):
            await asyncio.sleep(0)
        assert not send_completed.is_set()
        assert connection.receive_text() == []

        connection.resume_writing()
        await send_completed.wait()
        assert connection.receive_text() == ["x"]


async def test_close_waits_for_the_peer_close_frame(ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol):
    """Test that a server close leaves the transport open until the peer echoes it.

    Closing it right away makes the peer's reply (RFC 6455 5.5.1) land on a closed socket,
    which the kernel answers with a TCP RST that discards data the peer has not read yet.
    See https://github.com/Kludex/uvicorn/issues/3047.
    """
    async with MockWebSocketConnection(accept_then_close_app, ws_protocol_cls, http_protocol_cls) as connection:
        await connection.app_finished()
        assert not connection.transport_closed

        connection.reply_to_server_close()
        assert connection.transport_closed
        assert not connection.awaiting_close_reply


async def test_close_resumes_reads_paused_on_an_unconsumed_message(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol
):
    """Test that closing resumes paused reads, so the peer close frame can be received."""
    accepted = asyncio.Event()
    message_queued = asyncio.Event()
    close_sent = asyncio.Event()

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await receive()  # websocket.connect
        await send({"type": "websocket.accept"})
        accepted.set()
        await message_queued.wait()
        # Close without consuming the queued message, leaving reads paused.
        await send({"type": "websocket.close", "code": 1000})
        close_sent.set()

    async with MockWebSocketConnection(app, ws_protocol_cls, http_protocol_cls) as connection:
        await accepted.wait()

        connection.send_text("x")
        assert connection.reading_paused
        message_queued.set()
        await connection.app_finished()
        assert not connection.reading_paused
        assert not connection.transport_closed

        connection.reply_to_server_close()
        assert connection.transport_closed


async def test_data_frame_while_closing_does_not_pause_reads(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol
):
    """Test that a data frame crossing the server close cannot block the peer close frame."""
    async with MockWebSocketConnection(accept_then_close_app, ws_protocol_cls, http_protocol_cls) as connection:
        await connection.app_finished()

        connection.send_text("x")
        assert not connection.reading_paused
        assert not connection.transport_closed

        connection.reply_to_server_close()
        assert connection.transport_closed


async def test_data_frame_and_peer_close_frame_in_one_read(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol
):
    """Test that a peer close frame is processed even when preceded by data in the same read."""
    async with MockWebSocketConnection(accept_then_close_app, ws_protocol_cls, http_protocol_cls) as connection:
        await connection.app_finished()

        connection.send_text("x", flush=False)
        connection.reply_to_server_close(flush=False)
        connection.flush()
        assert connection.transport_closed
        assert not connection.awaiting_close_reply


async def test_ping_while_closing(ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol):
    """Test that a ping crossing the server close cannot break the closing handshake."""
    async with MockWebSocketConnection(accept_then_close_app, ws_protocol_cls, http_protocol_cls) as connection:
        await connection.app_finished()

        connection.send_ping()
        assert not connection.reading_paused
        assert not connection.transport_closed

        connection.reply_to_server_close()
        assert connection.transport_closed


async def test_close_gives_up_when_the_peer_never_replies(ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol):
    """Test that a peer that never echoes the close frame cannot keep the connection.

    RFC 6455 7.1.1 lets the server close the connection once the reply is late.
    """
    async with MockWebSocketConnection(
        accept_then_close_app, ws_protocol_cls, http_protocol_cls, close_timeout=0
    ) as connection:
        await connection.app_finished()
        # The zero-delay close timer fires on the next event-loop iteration.
        await asyncio.sleep(0)
        assert connection.transport_closed

    assert not connection.awaiting_close_reply


async def test_oversized_frame_aborts_when_the_peer_never_closes_on_websockets_sansio(
    http_protocol_cls: HTTPProtocol,
):
    """Test that a peer that never closes after an oversized frame cannot keep the connection.

    The server half-closes and waits for the peer's EOF, then aborts at the deadline: close()
    would wait for buffered output that a peer that stopped reading never drains.
    """
    accepted = asyncio.Event()

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await receive()  # websocket.connect
        await send({"type": "websocket.accept"})
        accepted.set()
        await receive()  # websocket.disconnect

    async with MockWebSocketConnection(app, WebSocketsSansIOProtocol, http_protocol_cls, close_timeout=0) as connection:
        await accepted.wait()

        connection.send_text("x" * (MAX_WS_BYTES + 1))
        assert connection.eof_written
        assert not connection.transport_closed

        # Let the zero-delay close timer fire.
        await asyncio.sleep(0.01)
        assert connection.transport_aborted


async def test_oversized_frame_after_app_close_aborts_at_the_close_deadline_on_websockets_sansio(
    http_protocol_cls: HTTPProtocol,
):
    """Test that a parser error during an app-initiated close keeps that close's deadline but aborts.

    close() would wait for buffered output that a peer that stopped reading never drains.
    """
    async with MockWebSocketConnection(
        accept_then_close_app, WebSocketsSansIOProtocol, http_protocol_cls, close_timeout=0.05
    ) as connection:
        await connection.app_finished()
        assert connection.awaiting_close_reply

        connection.send_text("x" * (MAX_WS_BYTES + 1))
        assert not connection.transport_closed

        await asyncio.sleep(0.1)
        assert connection.transport_aborted


async def test_oversized_frame_closes_at_once_without_half_close_on_websockets_sansio(
    http_protocol_cls: HTTPProtocol,
):
    """Test that the server closes at once when it cannot half-close, e.g. over TLS.

    The client waits for the server to close the connection, so waiting for its EOF would only
    delay the close until the deadline.
    """
    accepted = asyncio.Event()

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await receive()  # websocket.connect
        await send({"type": "websocket.accept"})
        accepted.set()
        await receive()  # websocket.disconnect

    async with MockWebSocketConnection(app, WebSocketsSansIOProtocol, http_protocol_cls) as connection:
        await accepted.wait()
        connection.disable_half_close()

        connection.send_text("x" * (MAX_WS_BYTES + 1))
        assert connection.transport_closed
        assert not connection.eof_written
        assert not connection.awaiting_close_reply


async def test_shutdown_keeps_the_abort_deadline_after_an_oversized_frame_on_websockets_sansio(
    http_protocol_cls: HTTPProtocol,
):
    """Test that server shutdown during a parser-error close keeps the abort deadline.

    close() may wait forever for output a stalled client never reads.
    """
    accepted = asyncio.Event()

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await receive()  # websocket.connect
        await send({"type": "websocket.accept"})
        accepted.set()
        await receive()  # websocket.disconnect

    async with MockWebSocketConnection(
        app, WebSocketsSansIOProtocol, http_protocol_cls, close_timeout=0.05
    ) as connection:
        await accepted.wait()

        connection.send_text("x" * (MAX_WS_BYTES + 1))
        connection.shutdown()
        assert connection.transport_closed
        assert connection.awaiting_close_reply

        await asyncio.sleep(0.1)
        assert connection.transport_aborted


async def test_oversized_frame_unblocks_paused_send_on_websockets_sansio(http_protocol_cls: HTTPProtocol):
    """Test that a parser error releases a send blocked on backpressure with ClientDisconnected."""
    accepted = asyncio.Event()
    send_requested = asyncio.Event()
    app_finished = asyncio.Event()
    send_failed = asyncio.Event()

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await receive()  # websocket.connect
        await send({"type": "websocket.accept"})
        accepted.set()
        await send_requested.wait()
        try:
            await send({"type": "websocket.send", "text": "x"})
        except ClientDisconnected:
            send_failed.set()
        finally:
            app_finished.set()

    async with MockWebSocketConnection(app, WebSocketsSansIOProtocol, http_protocol_cls) as connection:
        await accepted.wait()

        connection.pause_writing()
        send_requested.set()
        # Yield repeatedly so the app task reaches the blocking wait inside send().
        for _ in range(10):
            await asyncio.sleep(0)
        assert not app_finished.is_set()

        connection.send_text("x" * (MAX_WS_BYTES + 1))
        await asyncio.wait_for(app_finished.wait(), timeout=1)
        assert send_failed.is_set()
        assert not connection.transport_closed


async def test_send_after_an_oversized_frame_under_backpressure_on_websockets_sansio(http_protocol_cls: HTTPProtocol):
    """Test that a send after the server rejected an oversized frame raises ClientDisconnected, even
    when writing the close frame paused writing."""
    accepted = asyncio.Event()
    send_requested = asyncio.Event()
    app_finished = asyncio.Event()
    send_failed = asyncio.Event()

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await receive()  # websocket.connect
        await send({"type": "websocket.accept"})
        accepted.set()
        await send_requested.wait()
        try:
            await send({"type": "websocket.send", "text": "x"})
        except ClientDisconnected:
            send_failed.set()
        finally:
            app_finished.set()

    async with MockWebSocketConnection(app, WebSocketsSansIOProtocol, http_protocol_cls) as connection:
        await accepted.wait()

        connection.send_text("x" * (MAX_WS_BYTES + 1))
        # As if writing the close frame filled the transport's buffer.
        connection.pause_writing()
        send_requested.set()
        await asyncio.wait_for(app_finished.wait(), timeout=1)
        assert send_failed.is_set()


async def test_oversized_frame_closes_when_half_close_fails_on_websockets_sansio(http_protocol_cls: HTTPProtocol):
    """Test that the server closes when writing EOF fails, instead of waiting on a transport that
    can no longer half-close."""
    accepted = asyncio.Event()

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await receive()  # websocket.connect
        await send({"type": "websocket.accept"})
        accepted.set()
        await receive()  # websocket.disconnect

    async with MockWebSocketConnection(app, WebSocketsSansIOProtocol, http_protocol_cls) as connection:
        await accepted.wait()
        connection.fail_half_close()

        connection.send_text("x" * (MAX_WS_BYTES + 1))
        assert connection.transport_closed
        assert not connection.awaiting_close_reply


async def test_shutdown_keeps_the_abort_deadline_after_app_close_and_oversized_frame_on_websockets_sansio(
    http_protocol_cls: HTTPProtocol,
):
    """Test that a parser error after the app's websocket.close still keeps the abort deadline
    through server shutdown."""
    async with MockWebSocketConnection(
        accept_then_close_app, WebSocketsSansIOProtocol, http_protocol_cls, close_timeout=0.05
    ) as connection:
        await connection.app_finished()

        connection.send_text("x" * (MAX_WS_BYTES + 1))
        connection.shutdown()
        assert connection.transport_closed
        assert connection.awaiting_close_reply

        await asyncio.sleep(0.1)
        assert connection.transport_aborted


async def test_invalid_utf8_half_closes_and_stops_the_batch_on_websockets_sansio(http_protocol_cls: HTTPProtocol):
    """Test that invalid UTF-8 fails the connection like a parser error: close frame then EOF, and
    nothing from the rest of the read (here a ping) is answered after the EOF."""
    accepted = asyncio.Event()
    disconnect_code: int | None = None

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        nonlocal disconnect_code
        await receive()  # websocket.connect
        await send({"type": "websocket.accept"})
        accepted.set()
        message = await receive()
        assert message["type"] == "websocket.disconnect"
        disconnect_code = message["code"]

    async with MockWebSocketConnection(app, WebSocketsSansIOProtocol, http_protocol_cls) as connection:
        await accepted.wait()

        connection.send_text_bytes(b"\xff", flush=False)
        connection.send_ping(flush=False)
        connection.flush()
        assert connection.eof_written
        assert not connection.wrote_after_eof
        await connection.app_finished()

    assert disconnect_code == 1007


async def test_oversized_frame_drops_frames_parsed_before_it_on_websockets_sansio(http_protocol_cls: HTTPProtocol):
    """Test that frames parsed before the oversized one in the same read are dropped, not delivered
    and not held while the server waits for the client's EOF."""
    accepted = asyncio.Event()
    received: list[ASGIReceiveEvent] = []

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await receive()  # websocket.connect
        await send({"type": "websocket.accept"})
        accepted.set()
        received.append(await receive())

    async with MockWebSocketConnection(app, WebSocketsSansIOProtocol, http_protocol_cls) as connection:
        await accepted.wait()

        connection.send_text("before", flush=False)
        connection.send_text("x" * (MAX_WS_BYTES + 1), flush=False)
        connection.flush()
        assert connection.eof_written
        assert not connection.parsed_events_pending
        await connection.app_finished()

    assert [message["type"] for message in received] == ["websocket.disconnect"]


async def test_invalid_utf8_after_queued_message_resumes_reading_on_websockets_sansio(
    http_protocol_cls: HTTPProtocol,
):
    """Test that a failure after a queued message in the same read resumes reading, so the client's
    EOF can still be read when the app does not drain its queue."""
    accepted = asyncio.Event()
    app_done = asyncio.Event()

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await receive()  # websocket.connect
        await send({"type": "websocket.accept"})
        accepted.set()
        await app_done.wait()

    async with MockWebSocketConnection(app, WebSocketsSansIOProtocol, http_protocol_cls) as connection:
        await accepted.wait()

        connection.send_text("queued", flush=False)
        connection.send_text_bytes(b"\xff", flush=False)
        connection.flush()
        assert connection.eof_written
        assert not connection.reading_paused
        app_done.set()


async def test_connection_lost_cancels_the_pending_close_timer(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol
):
    """Test that losing the connection stops waiting for the peer close frame."""
    async with MockWebSocketConnection(accept_then_close_app, ws_protocol_cls, http_protocol_cls) as connection:
        await connection.app_finished()
        assert connection.awaiting_close_reply

    assert not connection.awaiting_close_reply


async def test_shutdown_while_the_close_reply_is_pending(ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol):
    """Test that server shutdown does not send a second close frame during the handshake."""
    async with MockWebSocketConnection(accept_then_close_app, ws_protocol_cls, http_protocol_cls) as connection:
        await connection.app_finished()
        assert not connection.transport_closed

        connection.shutdown()
        assert connection.transport_closed
        assert not connection.awaiting_close_reply


async def test_shutdown_during_denial_response(ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol):
    body_started = asyncio.Event()
    disconnect_message: ASGIReceiveEvent | None = None

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        nonlocal disconnect_message
        await receive()
        await send({"type": "websocket.http.response.start", "status": 401, "headers": []})
        await send({"type": "websocket.http.response.body", "body": b"den", "more_body": True})
        body_started.set()
        disconnect_message = await receive()

    async with MockWebSocketConnection(app, ws_protocol_cls, http_protocol_cls) as connection:
        await body_started.wait()
        assert not connection.transport_closed
        connection.shutdown()
        assert connection.transport_closed
    await connection.app_finished()
    assert disconnect_message == {"type": "websocket.disconnect", "code": 1006}


async def test_send_after_peer_close_raises_client_disconnected(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol
):
    """Test that protocol-specific close errors are converted to OSError."""
    accepted = asyncio.Event()
    send_failed = asyncio.Event()

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await receive()  # websocket.connect
        await send({"type": "websocket.accept"})
        accepted.set()
        message = await receive()
        assert message["type"] == "websocket.disconnect"
        try:
            await send({"type": "websocket.send", "text": "x"})
        except OSError:
            send_failed.set()

    async with MockWebSocketConnection(app, ws_protocol_cls, http_protocol_cls) as connection:
        await accepted.wait()

        # The peer closes the WebSocket before the transport invokes connection_lost().
        connection.send_close()
        await asyncio.wait_for(send_failed.wait(), timeout=1)


async def test_connection_lost_unblocks_paused_send(ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol):
    """Test that connection loss releases a send blocked on backpressure."""
    accepted = asyncio.Event()
    send_requested = asyncio.Event()
    app_finished = asyncio.Event()
    send_failed = asyncio.Event()

    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        await receive()  # websocket.connect
        await send({"type": "websocket.accept"})
        accepted.set()
        await send_requested.wait()
        try:
            await send({"type": "websocket.send", "text": "x"})
        except OSError:
            send_failed.set()
        finally:
            app_finished.set()

    async with MockWebSocketConnection(app, ws_protocol_cls, http_protocol_cls) as connection:
        await accepted.wait()

        connection.pause_writing()
        send_requested.set()
        # Yield repeatedly so the app task reaches the blocking wait inside send().
        for _ in range(10):
            await asyncio.sleep(0)
        assert not app_finished.is_set()

        connection.connection_lost()
        await asyncio.wait_for(app_finished.wait(), timeout=1)
        assert send_failed.is_set()


async def test_server_keepalive_disabled(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    async def app(scope: Scope, receive: ASGIReceiveCallable, send: ASGISendCallable):
        while True:
            message = await receive()
            if message["type"] == "websocket.connect":
                await send({"type": "websocket.accept"})
            elif message["type"] == "websocket.disconnect":
                break

    config = Config(
        app=app,
        ws=ws_protocol_cls,
        http=http_protocol_cls,
        lifespan="off",
        ws_ping_interval=None,
        port=unused_tcp_port,
    )
    async with run_server(config) as server:
        async with connect(f"ws://127.0.0.1:{unused_tcp_port}", ping_interval=None):
            protocol = list(server.server_state.connections)[0]
            assert isinstance(protocol, (_WSProtocol, WebSocketsSansIOProtocol))
            assert protocol.ping_timer is None


async def test_lame_duck_keeps_websocket_open(
    ws_protocol_cls: WSProtocol, http_protocol_cls: HTTPProtocol, unused_tcp_port: int
):
    class App(WebSocketResponse):
        async def websocket_connect(self, message: WebSocketConnectEvent):
            await self.send({"type": "websocket.accept"})

        async def websocket_receive(self, message: WebSocketReceiveEvent):
            _text = message.get("text")
            assert _text is not None
            await self.send({"type": "websocket.send", "text": _text})

    config = Config(
        app=App, ws=ws_protocol_cls, http=http_protocol_cls, lifespan="off", port=unused_tcp_port, timeout_lame_duck=60
    )
    async with run_lame_duck_server(config) as server, connect(f"ws://127.0.0.1:{unused_tcp_port}") as websocket:
        await start_lame_duck(server)

        await websocket.send("still here")
        assert await websocket.recv() == "still here"
