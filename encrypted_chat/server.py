"""Bounded TCP relay. No client cryptographic state."""

import argparse
import asyncio
import time

from .protocol import MAX_USERS, name, read, send, split


class Relay:
    def __init__(self):
        self.users = {}
        self.connections = 0

    def deliver(self, user, frame):
        try:
            send(self.users[user], frame)
        except ConnectionError:
            self.users[user].close()

    async def handle(self, reader, writer):
        self.connections += 1
        user = None
        try:
            if self.connections > MAX_USERS * 2:
                return
            raw = await asyncio.wait_for(read(reader), 10)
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
            while True:
                frame = await read(reader)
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
            self.connections -= 1
            if self.users.get(user) is writer:
                del self.users[user]
                for other in self.users:
                    self.deliver(other, b"-" + user.encode())
            writer.close()


async def serve(host, port):
    async with await asyncio.start_server(Relay().handle, host, port) as server:
        print(f"Listening on {host}:{port}", flush=True)
        await server.serve_forever()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    try:
        asyncio.run(serve(**vars(parser.parse_args())))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
