import asyncio
import contextlib
import importlib
import importlib.util
import sys
import types

import pytest

from uvicorn.config import Config
from uvicorn.loops.auto import auto_loop_factory
from uvicorn.protocols.http import auto as http_auto
from uvicorn.protocols.http.auto import AutoHTTPProtocol
from uvicorn.protocols.websockets.auto import AutoWebSocketsProtocol
from uvicorn.server import ServerState

try:
    importlib.import_module("zuvloop")
    expected_loop = "zuvloop"  # pragma: no cover
except ImportError:
    try:
        importlib.import_module("uvloop")
        expected_loop = "uvloop"  # pragma: py-win32
    except ImportError:  # pragma: py-not-win32
        expected_loop = "asyncio"

try:
    importlib.import_module("zttp")
    expected_http = "ZttpProtocol"
except ImportError:  # pragma: no cover
    try:
        importlib.import_module("httptools")
        expected_http = "HttpToolsProtocol"
    except ImportError:
        expected_http = "H11Protocol"

try:
    importlib.import_module("websockets")
    expected_websockets = "WebSocketsSansIOProtocol"
except ImportError:  # pragma: no cover
    expected_websockets = "WSProtocol"


async def app(scope, receive, send):
    pass  # pragma: no cover


def test_loop_auto():
    loop_factory = auto_loop_factory(use_subprocess=True)
    with contextlib.closing(loop_factory()) as loop:
        assert isinstance(loop, asyncio.AbstractEventLoop)
        assert type(loop).__module__.startswith(expected_loop)


def test_loop_auto_prefers_zuvloop(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_loop_factory = asyncio.new_event_loop
    fake_zuvloop = types.ModuleType("zuvloop")
    setattr(fake_zuvloop, "new_event_loop", fake_loop_factory)
    monkeypatch.setitem(sys.modules, "zuvloop", fake_zuvloop)
    monkeypatch.delitem(sys.modules, "uvicorn.loops.zuvloop", raising=False)
    try:
        assert auto_loop_factory(use_subprocess=True) is fake_loop_factory
    finally:
        sys.modules.pop("uvicorn.loops.zuvloop", None)


@pytest.mark.parametrize(
    ("blocked", "expected"),
    [
        pytest.param(
            ["zuvloop"],
            "uvloop",
            marks=pytest.mark.skipif(not importlib.util.find_spec("uvloop"), reason="uvloop not installed."),
        ),
        (["zuvloop", "uvloop"], "asyncio"),
    ],
)
def test_loop_auto_fallback(monkeypatch: pytest.MonkeyPatch, blocked: list[str], expected: str) -> None:
    for name in blocked:
        monkeypatch.setitem(sys.modules, name, None)
    loop_factory = auto_loop_factory(use_subprocess=True)
    with contextlib.closing(loop_factory()) as loop:
        assert isinstance(loop, asyncio.AbstractEventLoop)
        assert type(loop).__module__.startswith(expected)


@pytest.mark.anyio
async def test_http_auto():
    config = Config(app=app)
    server_state = ServerState()
    protocol = AutoHTTPProtocol(config=config, server_state=server_state, app_state={})
    assert type(protocol).__name__ == expected_http


@pytest.mark.parametrize(
    ("blocked", "expected"),
    [
        pytest.param(
            [],
            "ZttpProtocol",
            marks=pytest.mark.skipif(not importlib.util.find_spec("zttp"), reason="zttp not installed."),
        ),
        pytest.param(
            ["zttp"],
            "HttpToolsProtocol",
            marks=pytest.mark.skipif(not importlib.util.find_spec("httptools"), reason="httptools not installed."),
        ),
        (["zttp", "httptools"], "H11Protocol"),
    ],
)
def test_http_auto_priority(monkeypatch: pytest.MonkeyPatch, blocked: list[str], expected: str) -> None:
    for name in blocked:
        monkeypatch.setitem(sys.modules, name, None)
    try:
        importlib.reload(http_auto)
        assert http_auto.AutoHTTPProtocol.__name__ == expected
    finally:
        monkeypatch.undo()
        importlib.reload(http_auto)


@pytest.mark.anyio
async def test_websocket_auto():
    config = Config(app=app)
    server_state = ServerState()

    assert AutoWebSocketsProtocol is not None
    protocol = AutoWebSocketsProtocol(config=config, server_state=server_state, app_state={})
    assert type(protocol).__name__ == expected_websockets
