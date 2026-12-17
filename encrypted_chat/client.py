"""Terminal chat with explicit, per-session contact verification."""

import argparse
import asyncio
import ssl

from cryptography.exceptions import InvalidTag
from noise.exceptions import NoiseHandshakeError, NoiseInvalidMessage, NoiseValueError
from textual.app import App
from textual.widgets import Input, RichLog

from .protocol import MAX_USERS, name, read, send, split
from .session import Session
from .transport import (
    CONNECT_TIMEOUT,
    DEFAULT_HOST,
    DEFAULT_PORT,
    address,
    client_context,
    close_stream,
    port_number,
)


class RegistrationRejected(ValueError):
    """The relay could not reserve the requested username."""


class Client:
    def __init__(self, username, display):
        self.user = name(username)
        self.display = display
        self.peers = {}
        self.reader = None
        self.writer = None
        self._registration = None

    async def connect(self, host, port, **tls_options):
        if self.writer is not None or self._registration is not None:
            raise ValueError("Close the current connection before reconnecting.")
        endpoint = address(host)
        context = client_context(host, **tls_options)

        async def register():
            reader, writer = await asyncio.open_connection(
                endpoint,
                port,
                ssl=context,
                server_hostname=host if context else None,
            )
            try:
                send(writer, self.user.encode())
                await writer.drain()
                if await read(reader) != b"=":
                    raise RegistrationRejected("Name unavailable or relay full.")
            except BaseException:
                await close_stream(writer)
                raise
            self.reader, self.writer = reader, writer

        self._registration = asyncio.create_task(register())
        try:
            await asyncio.wait_for(self._registration, CONNECT_TIMEOUT)
        finally:
            self._registration = None

    def _detach(self):
        if self._registration is not None:
            self._registration.cancel()
        self.peers.clear()
        writer = self.writer
        self.reader = self.writer = None
        return writer

    def close(self):
        writer = self._detach()
        if writer is not None:
            writer.close()

    async def aclose(self):
        registration = self._registration
        writer = self._detach()
        if writer is not None:
            await close_stream(writer)
        if registration is not None:
            await asyncio.gather(registration, return_exceptions=True)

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
        reader = self.reader
        if reader is None:
            raise ConnectionError("Not connected")
        frame = await read(reader)
        if reader is not self.reader:
            raise ConnectionError("Connection superseded")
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
        if line.lstrip().startswith("/"):
            parts = line.split(maxsplit=2)
            cmd = parts[0]
            if cmd not in ("/verify", "/msg"):
                raise ValueError("Unknown command. Type /help.")
            if len(parts) != 3:
                usage = "/verify NAME CODE" if cmd == "/verify" else "/msg NAME TEXT"
                raise ValueError(f"Usage: {usage}")
            _, peer, value = parts
            session = self.peers.get(peer)
            if not session:
                raise ValueError("No active session with that contact.")
            if cmd == "/verify":
                session.verify(value)
                self.display(self.status(peer))
                return
            session.message(value, True)
            self.display(f"[private to {peer}] me: {value}")
        else:
            targets = [p for p, s in self.peers.items() if s and s.ready]
            if not targets:
                raise ValueError("No verified contacts. Type /help.")
            for peer in targets:
                self.peers[peer].message(line, False)
            self.display(f"[room to {', '.join(targets)}] me: {line}")


class Chat(App):
    CSS = "RichLog { height: 1fr; } Input { dock: bottom; }"

    def __init__(self, username, host, port, **tls_options):
        super().__init__()
        self.address = host, port
        self.tls_options = tls_options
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
            await self.chat.connect(*self.address, **self.tls_options)
            field.disabled = False
            field.placeholder = f"{self.chat.user} | All verified contacts | /msg NAME TEXT for one"
            field.focus()
            if self.chat.writer.get_extra_info("ssl_object"):
                self.show_line("Relay certificate verified over TLS. Verify contacts separately.")
            else:
                self.show_line("Local demo: no TLS to the relay. Verify contacts separately.")
            self.chat.submit("/help")
            while True:
                await self.chat.receive()
        except ssl.SSLCertVerificationError:
            self.show_line("Relay certificate not trusted. Check hostname and CA. Ctrl+Q to exit.")
        except ssl.SSLError:
            self.show_line("TLS failed. Check relay, CA and client certificate. Ctrl+Q to exit.")
        except (FileNotFoundError, PermissionError):
            self.show_line("Check network and TLS file permissions. Ctrl+Q to exit.")
        except RegistrationRejected:
            self.show_line("Username unavailable or relay full. Ctrl+Q to exit.")
        except asyncio.TimeoutError:
            self.show_line("Connection timed out. Check relay address. Ctrl+Q to exit.")
        except (ValueError, EOFError, OSError):
            self.show_line(
                "Disconnected. Check relay address and any required client certificate. Ctrl+Q to exit."
            )
        finally:
            field.disabled = True
            await self.chat.aclose()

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
    parser.add_argument(
        "--host", default=DEFAULT_HOST, help="Relay hostname or IP (default: 127.0.0.1)"
    )
    parser.add_argument("--port", type=port_number, default=DEFAULT_PORT)
    parser.add_argument("--tls", action="store_true", help="Require TLS even on loopback")
    parser.add_argument("--cafile", help="Trust a private CA bundle in PEM format; implies --tls")
    parser.add_argument("--client-cert", help="Client certificate chain for mutual TLS (PEM)")
    parser.add_argument("--client-key", help="Private key for --client-cert (PEM)")
    args = parser.parse_args()
    if (args.client_cert is None) != (args.client_key is None):
        parser.error("Provide --client-cert and --client-key together.")
    Chat(**vars(args)).run()


if __name__ == "__main__":
    main()
