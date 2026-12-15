"""One independent Noise XX channel per pair of online names."""

import hashlib
import secrets

from noise.connection import Keypair, NoiseConnection


class Session:
    def __init__(self, me, peer, emit):
        self.emit = emit
        self.local_ok = self.remote_ok = False
        self.me, self.peer = me, peer
        self.code = self.expected = None
        self.channel = channel = NoiseConnection.from_name(b"Noise_XX_25519_AESGCM_SHA256")
        labels = ":".join(sorted((me, peer)))
        channel.set_prologue(f"encrypted-chat/2:{labels}".encode())
        channel.set_keypair_from_private_bytes(Keypair.STATIC, secrets.token_bytes(32))
        if me < peer:
            channel.set_as_initiator()
        else:
            channel.set_as_responder()
        channel.start_handshake()
        if me < peer:
            emit(bytes(channel.write_message()))

    @property
    def ready(self):
        return self.local_ok and self.remote_ok

    def _seal(self, data):
        packet = self.channel.encrypt(data)
        self.channel.rekey_outbound_cipher()
        self.emit(packet)

    def verify(self, code):
        if not self.code or not code.isascii() or not secrets.compare_digest(self.expected, code):
            raise ValueError("Code mismatch. Stop and check with your contact.")
        if not self.local_ok:
            self._seal(b"V")
            self.local_ok = True

    def message(self, text, private):
        if not self.ready:
            raise ValueError("Both sides must verify first.")
        if not text or not text.isprintable() or len(text.encode()) > 4096:
            raise ValueError("Use printable text up to 4096 UTF-8 bytes.")
        self._seal((b"P" if private else b"G") + text.encode())

    def receive(self, data):
        channel = self.channel
        if not channel.handshake_finished:
            if channel.read_message(data):
                raise ValueError("Unexpected handshake payload")
            if not channel.handshake_finished:
                self.emit(bytes(channel.write_message()))
            if channel.handshake_finished:
                binding = channel.get_handshake_hash()
                self.code = hashlib.sha256(binding + self.me.encode()).hexdigest()
                self.expected = hashlib.sha256(binding + self.peer.encode()).hexdigest()
            return
        plain = channel.decrypt(data)
        channel.rekey_inbound_cipher()
        if plain == b"V" and not self.remote_ok:
            self.remote_ok = True
            return
        if not self.ready or plain[:1] not in (b"P", b"G") or len(plain) > 4097:
            raise ValueError("Unexpected message")
        text = plain[1:].decode()
        if not text or not text.isprintable():
            raise ValueError("Invalid text")
        return ("private" if plain.startswith(b"P") else "room", text)
