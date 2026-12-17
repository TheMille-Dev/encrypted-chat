"""Bounded TCP relay. No client cryptographic state."""

import argparse
import asyncio
import signal
import time
from contextlib import asynccontextmanager

from .protocol import MAX_USERS, name, read, send, split
from .transport import (
    CONNECT_TIMEOUT,
    DEFAULT_HOST,
    DEFAULT_PORT,
    address,
    close_stream,
    port_number,
    server_context,
)

DEFAULT_IDLE_TIMEOUT = 30 * 60
MAX_CONNECTIONS = MAX_USERS * 2


class Relay:
    def __init__(self, idle_timeout=DEFAULT_IDLE_TIMEOUT):
        if not 0 < idle_timeout <= 86400:
            raise ValueError("Idle timeout must be positive and no longer than 24 hours.")
        self.idle_timeout = idle_timeout
        self.users = {}
        self.handlers = set()
        self.stopping = False

    def deliver(self, user, frame):
        try:
            send(self.users[user], frame)
        except OSError:
            self.users[user].close()

    async def shutdown(self):
        self.stopping = True
        handlers = tuple(self.handlers)
        for task in handlers:
            task.cancel()
        await asyncio.gather(*handlers, return_exceptions=True)

    async def handle(self, reader, writer):
        if self.stopping or len(self.handlers) >= MAX_CONNECTIONS:
            writer.transport.abort()
            return
        task = asyncio.current_task()
        self.handlers.add(task)
        user = None
        try:
            raw = await asyncio.wait_for(read(reader), CONNECT_TIMEOUT)
            user = name(raw.decode("ascii"))
            if user in self.users or len(self.users) >= MAX_USERS:
                send(writer, b"!")
                return
            send(writer, b"=")
            for other in self.users:
                send(writer, b"+" + other.encode())
                self.deliver(other, b"+" + raw)
            self.users[user] = writer
            tokens = 128
            last = time.monotonic()
            while not self.stopping:
                frame = await asyncio.wait_for(read(reader), self.idle_timeout)
                now = time.monotonic()
                tokens = min(128, tokens + (now - last) * 64) - 1
                last = now
                if tokens < 0:
                    return
                target, payload = split(frame)
                if target == user or not payload:
                    return
                if target in self.users:
                    self.deliver(target, b">" + raw + b":" + payload)
        except (OSError, EOFError, ValueError, asyncio.TimeoutError):
            pass
        finally:
            if self.users.get(user) is writer:
                del self.users[user]
                if not self.stopping:
                    for other in self.users:
                        self.deliver(other, b"-" + user.encode())
            try:
                await close_stream(writer)
            finally:
                self.handlers.discard(task)


@asynccontextmanager
async def listening(
    host, port, *, certfile=None, keyfile=None, client_ca=None, idle_timeout=DEFAULT_IDLE_TIMEOUT
):
    """Keep the listener and all accepted application connections in one scope."""
    host = address(host)
    context = server_context(host, certfile=certfile, keyfile=keyfile, client_ca=client_ca)
    relay = Relay(idle_timeout)
    server = await asyncio.start_server(
        relay.handle,
        host,
        port,
        ssl=context,
        ssl_handshake_timeout=CONNECT_TIMEOUT if context else None,
    )
    try:
        yield server
    finally:
        server.close()
        await relay.shutdown()
        await server.wait_closed()


async def serve(host, port, **options):
    async with listening(host, port, **options) as server:
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        signals = []
        try:
            for sig in (signal.SIGINT, signal.SIGTERM):
                try:
                    loop.add_signal_handler(sig, stop.set)
                except NotImplementedError:  # Windows: asyncio.run handles Ctrl+C.
                    break
                signals.append(sig)
            mode = "TLS 1.3" if options.get("certfile") else "local demo"
            if options.get("client_ca"):
                mode = "mutual TLS 1.3"
            for sock in server.sockets:
                ip, bound_port = sock.getsockname()[:2]
                label = f"[{ip}]" if ":" in ip else ip
                print(f"Listening on {label}:{bound_port} ({mode})", flush=True)
            await stop.wait()
        finally:
            for sig in signals:
                loop.remove_signal_handler(sig)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default=DEFAULT_HOST, help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=port_number, default=DEFAULT_PORT)
    parser.add_argument("--certfile", help="TLS certificate chain in PEM format")
    parser.add_argument("--keyfile", help="TLS private key in a protected PEM file")
    parser.add_argument(
        "--client-ca", help="Require a client certificate signed by this private CA (PEM)"
    )
    parser.add_argument(
        "--idle-timeout",
        type=int,
        default=DEFAULT_IDLE_TIMEOUT,
        help="Seconds without an incoming frame before disconnect (1-86400; default: 1800)",
    )
    try:
        asyncio.run(serve(**vars(parser.parse_args())))
    except KeyboardInterrupt:
        pass
    except (ValueError, OSError) as exc:
        parser.error(f"Cannot start relay: {exc}")


if __name__ == "__main__":
    main()
