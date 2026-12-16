# Event Loop

Uvicorn provides three event loop implementations that you can choose from using the [`--loop`](../settings.md#implementation) option:

```bash
uvicorn main:app --loop <auto|asyncio|uvloop|zuvloop>
```

By default, Uvicorn uses `--loop auto`, which automatically selects:

1. **zuvloop** - If [zuvloop](https://zuvloop.marcelotryle.com/) is installed, Uvicorn will use it
2. **uvloop** - If zuvloop is not available and [uvloop](https://github.com/MagicStack/uvloop) is installed, Uvicorn will use it
3. **asyncio** - If neither is available, Uvicorn falls back to Python's built-in asyncio event loop

Since `uvloop` is not compatible with Windows or PyPy, it is not available on these platforms.

On Windows, the asyncio implementation uses the standard [`ProactorEventLoop`][asyncio.ProactorEventLoop] in single-process mode.
When running with `--reload` or multiple workers, it uses [`SelectorEventLoop`][asyncio.SelectorEventLoop] instead.

??? info "Why can `ProactorEventLoop` fail with multiple processes on Windows?"
    If you want to know more about it, you can read the issue [#cpython/122240](https://github.com/python/cpython/issues/122240).

!!! warning "psycopg async does not work with `ProactorEventLoop`"
    On Windows, psycopg's async mode requires [`SelectorEventLoop`][asyncio.SelectorEventLoop].
    In single-process mode, select it with the [custom event loop](#custom-event-loop) syntax:

    ```bash
    uvicorn main:app --loop asyncio:SelectorEventLoop
    ```

## zuvloop

[`zuvloop`](https://zuvloop.marcelotryle.com/) is an `asyncio` event loop powered by libuv and written in Zig.
It requires CPython 3.14 or newer.

Install `zuvloop` separately:

=== "pip"
    ```bash
    pip install zuvloop
    ```
=== "uv"
    ```bash
    uv add zuvloop
    ```

When `zuvloop` is installed, `--loop auto` selects it automatically. You can also select it explicitly:

```bash
uvicorn main:app --loop zuvloop
```

Uvicorn does not include `zuvloop` in the `standard` extra.

## Custom Event Loop

You can use custom event loop implementations by specifying a module path and function name using the colon notation:

```bash
uvicorn main:app --loop <module>:<function>
```

The function should return a callable that creates a new event loop instance.

### rloop

[rloop](https://github.com/gi0baro/rloop) is an experimental AsyncIO event loop implemented in Rust on top of the [mio](https://github.com/tokio-rs/mio) crate. It aims to provide high performance through Rust's systems programming capabilities.

You can install it with:

=== "pip"
    ```bash
    pip install rloop
    ```
=== "uv"
    ```bash
    uv add rloop
    ```

You can run `uvicorn` with `rloop` with the following command:

```bash
uvicorn main:app --loop rloop:new_event_loop
```

!!! warning "Experimental"
    rloop is currently **experimental** and **not suited for production usage**. It is only available on **Unix systems**.

### Winloop

[Winloop](https://github.com/Vizonex/Winloop) is an alternative library that brings uvloop-like performance to Windows. Since uvloop is based on libuv and doesn't support Windows, Winloop provides a Windows-compatible implementation with significant performance improvements over the standard Windows event loop policies.

You can install it with:

=== "pip"
    ```bash
    pip install winloop
    ```
=== "uv"
    ```bash
    uv add winloop
    ```

You can run `uvicorn` with `Winloop` with the following command:

```bash
uvicorn main:app --loop winloop:new_event_loop
```
