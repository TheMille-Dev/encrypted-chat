"""Length-prefixed frames. Only routing labels are visible to the relay."""

import re

MAX_FRAME = 8192
MAX_USERS = 32
MAX_QUEUED_BYTES = 256 * 1024


def name(value):
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,19}", value):
        raise ValueError("Use 1-20 lowercase ASCII letters, digits or _, starting with a letter.")
    return value


async def read(reader):
    size = int.from_bytes(await reader.readexactly(2), "big")
    if not 0 < size <= MAX_FRAME:
        raise ValueError("Invalid frame size")
    return await reader.readexactly(size)


def send(writer, data):
    if not 0 < len(data) <= MAX_FRAME:
        raise ValueError("Invalid frame size")
    if (
        writer.is_closing()
        or writer.transport.get_write_buffer_size() + 2 + len(data) > MAX_QUEUED_BYTES
    ):
        writer.close()
        raise ConnectionError("Connection unavailable")
    writer.write(len(data).to_bytes(2, "big") + data)


def split(data):
    label, payload = data.split(b":", 1)
    return name(label.decode("ascii")), payload
