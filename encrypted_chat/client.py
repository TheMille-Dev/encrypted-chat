"""Terminal chat with explicit, per-session contact verification."""

import argparse
import asyncio

from cryptography.exceptions import InvalidTag
from noise.exceptions import NoiseHandshakeError, NoiseInvalidMessage, NoiseValueError
from textual.app import App
from textual.widgets import Input, RichLog

from .protocol import MAX_USERS, name, read, send, split
from .session import Session


class Client:
    def __init__(self, username, display):
        self.user = name(username)
        self.display = display
        self.peers = {}
        self.writer = None

    async def connect(self, host, port):
        self.reader, self.writer = await asyncio.open_connection(host, port)
        send(self.writer, self.user.encode())
        if await read(self.reader) != b"=":
            raise ValueError("Name unavailable or relay full")

    def close(self):
        self.peers.clear()
        if self.writer:
            self.writer.close()

    def status(self, peer):
        session = self.peers[peer]
        if session is None:
            return f"{peer} | session rejected"
        if session.ready:
            return f"{peer} | verified"
        if session.local_ok:
            return f"{peer} | waiting for peer verification | give them\n{session.code}"
        if session.code:
            return f"{peer} | give them\n{session.code}"
        return f"{peer} | connecting"

    async def receive(self):
        frame = await read(self.reader)
        kind, data = frame[:1], frame[1:]
        if kind == b">":
            peer, packet = split(data)
            session = self.peers.get(peer)
            if session is None:
                return
            try:
                result = session.receive(packet)
            except OSError:
                raise
            except (
                InvalidTag,
                ValueError,
                NoiseInvalidMessage,
                NoiseHandshakeError,
                NoiseValueError,
            ):
                # A failed Noise state must never be reused.
                self.peers[peer] = None
                self.display(f"{peer} | session rejected. Reconnect and verify again.")
                return
            if result:
                mode, text = result
                self.display(f"[{mode}] {peer}: {text}")
            elif session.code:
                self.display(self.status(peer))
            return
        peer = name(data.decode("ascii"))
        if (
            kind == b"+"
            and peer != self.user
            and peer not in self.peers
            and len(self.peers) < MAX_USERS - 1
        ):

            def route(packet):
                send(self.writer, peer.encode() + b":" + packet)

            self.peers[peer] = Session(self.user, peer, route)
            self.display(f"{peer} joined (unverified)")
        elif kind == b"-" and peer in self.peers:
            del self.peers[peer]
            self.display(f"{peer} left")
        else:
            raise ValueError("Invalid relay event")

    def submit(self, line):
        if line == "/list":
            self.display(f"Online contacts: {len(self.peers)}")
            for peer in self.peers:
                self.display(self.status(peer))
            return
        if line == "/help":
            self.display("/list  /verify NAME CODE  /msg NAME TEXT  /history  /clear  /quit")
            self.display(
                "Exchange distinct codes over a trusted channel. Enter THEIR code. Plain text goes to ALL verified contacts."
            )
            return
        if line.startswith(("/verify ", "/msg ")):
            cmd, peer, value = line.split(" ", 2)
            session = self.peers.get(peer)
            if not session:
                raise ValueError("No active session with that contact.")
            if cmd == "/verify":
                session.verify(value)
                self.display(self.status(peer))
                return
            session.message(value, True)
            self.display(f"[private to {peer}] me: {value}")
        elif line.startswith("/"):
            raise ValueError("Unknown command. Type /help.")
        else:
            targets = [p for p, s in self.peers.items() if s and s.ready]
            if not targets:
                raise ValueError("No verified contacts. Type /help.")
            for peer in targets:
                self.peers[peer].message(line, False)
            self.display(f"[room to {', '.join(targets)}] me: {line}")


class Chat(App):
    CSS = "RichLog { height: 1fr; } Input { dock: bottom; }"

    def __init__(self, username, host, port):
        super().__init__()
        self.address = host, port
        self.history = []
        self.chat = Client(username, self.show_line)

    def compose(self):
        yield RichLog(max_lines=200, wrap=True, min_width=1, markup=False, highlight=False)
        yield Input(placeholder="Connecting...", disabled=True)

    def show_line(self, text):
        self.query_one(RichLog).write(text)
        if text.startswith(("[room", "[private")):
            self.history = self.history[-99:] + [text]

    def on_mount(self):
        self.run_worker(self.listen())

    async def listen(self):
        field = self.query_one(Input)
        try:
            await asyncio.wait_for(self.chat.connect(*self.address), 10)
            field.disabled = False
            field.placeholder = f"{self.chat.user} | Message verified contacts or type /help"
            field.focus()
            self.chat.submit("/help")
            while True:
                await self.chat.receive()
        except (ValueError, EOFError, OSError, asyncio.TimeoutError):
            self.show_line("Disconnected. Check address and username. Press Ctrl+Q to exit.")
        finally:
            field.disabled = True
            self.chat.close()

    def on_input_submitted(self, event: Input.Submitted):
        line = event.value.strip()
        event.input.value = ""
        if line == "/quit":
            self.exit()
        elif line == "/clear":
            self.history.clear()
            self.query_one(RichLog).clear()
        elif line == "/history":
            for entry in self.history:
                self.query_one(RichLog).write(entry)
        elif line:
            try:
                self.chat.submit(line)
            except ValueError as exc:
                self.show_line(str(exc))
            except OSError:
                self.chat.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("username", type=name)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    Chat(**vars(parser.parse_args())).run()


if __name__ == "__main__":
    main()
