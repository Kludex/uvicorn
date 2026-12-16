from __future__ import annotations

import asyncio

AutoHTTPProtocol: type[asyncio.Protocol]
try:
    import zttp  # noqa
except ImportError:
    try:
        import httptools  # noqa
    except ImportError:
        from uvicorn.protocols.http.h11_impl import H11Protocol

        AutoHTTPProtocol = H11Protocol
    else:
        from uvicorn.protocols.http.httptools_impl import HttpToolsProtocol

        AutoHTTPProtocol = HttpToolsProtocol
else:
    from uvicorn.protocols.http.zttp_impl import ZttpProtocol

    AutoHTTPProtocol = ZttpProtocol
