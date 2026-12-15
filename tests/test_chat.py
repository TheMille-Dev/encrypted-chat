import asyncio

import pytest
from noise.exceptions import NoiseInvalidMessage
from textual.widgets import Input

from encrypted_chat.client import Chat, Client
from encrypted_chat.protocol import MAX_FRAME, name, read
from encrypted_chat.server import Relay
from encrypted_chat.session import Session


def pair():
    packets = []
    a = Session("alice", "bob", packets.append)
    b = Session("bob", "alice", packets.append)
    for endpoint in (b, a, b):
        endpoint.receive(packets.pop())
    assert a.code != b.code and len(a.code) == 64
    return a, b, packets


def test_verification():
    a, b, q = pair()
    with pytest.raises(ValueError):
        a.verify(a.code)
    with pytest.raises(ValueError):
        a.verify(pair()[1].code)
    a.verify(b.code)
    b.receive(q.pop())
    for endpoint in (a, b):
        with pytest.raises(ValueError):
            endpoint.message("too early", True)
    b.verify(a.code)
    a.receive(q.pop())
    assert a.ready and b.ready


@pytest.mark.parametrize("change", ["replay", "tamper", "reorder"])
def test_authentication(change):
    a, b, q = pair()
    a.verify(b.code)
    b.verify(a.code)
    b.receive(q.pop(0))
    a.receive(q.pop())
    a.message("first", True)
    packet = q.pop()
    if change == "replay":
        assert b.receive(packet) == ("private", "first")
    elif change == "tamper":
        packet = packet[:-1] + bytes([packet[-1] ^ 1])
    else:
        a.message("second", True)
        packet = q.pop()
    with pytest.raises(NoiseInvalidMessage):
        b.receive(packet)


@pytest.mark.parametrize("bad", ["", "x:y", "a\n", "a" * 21, "ä"])
def test_names(bad):
    with pytest.raises(ValueError):
        name(bad)


@pytest.mark.parametrize("size", [0, MAX_FRAME + 1])
async def test_bad_length(size):
    reader = asyncio.StreamReader()
    reader.feed_data(size.to_bytes(2, "big"))
    with pytest.raises(ValueError):
        await asyncio.wait_for(read(reader), 1)


@pytest.fixture
async def relay():
    server = await asyncio.start_server(Relay().handle, "127.0.0.1", 0)
    async with server:
        yield server.sockets[0].getsockname()


async def until(condition):
    async def poll():
        while not condition():
            await asyncio.sleep(0.01)

    await asyncio.wait_for(poll(), 5)


async def test_three_clients(relay, monkeypatch):
    frames = []
    original = Relay.deliver

    def capture(self, user, frame):
        frames.append((user, frame))
        original(self, user, frame)

    monkeypatch.setattr(Relay, "deliver", capture)
    logs = [[], [], []]
    clients = [Client(user, log.append) for user, log in zip(("alice", "bob", "eve"), logs)]
    a, b, e = clients

    async def listen(client):
        while True:
            await client.receive()

    tasks = []
    try:
        for c in clients:
            await c.connect(*relay)
            tasks.append(asyncio.create_task(listen(c)))
        await until(
            lambda: all(
                len(c.peers) == 2 and all(s.code for s in c.peers.values()) for c in clients
            )
        )
        duplicate = Client("alice", print)
        with pytest.raises(ValueError):
            await duplicate.connect(*relay)
        duplicate.close()
        for other in (b, e):
            a.submit(f"/verify {other.user} {other.peers['alice'].code}")
            other.submit(f"/verify alice {a.peers[other.user].code}")
            await until(
                lambda other=other: a.peers[other.user].ready and other.peers["alice"].ready
            )
        frames.clear()
        for i in range(10):
            a.submit(f"/msg bob secret-text-{i}")
            b.submit(f"/msg alice reply-{i}")
        await until(
            lambda: logs[1][-1].endswith("secret-text-9") and logs[0][-1].endswith("reply-9")
        )
        assert len(frames) == 20
        assert all(u != "eve" and b"secret-text" not in f and b"reply-" not in f for u, f in frames)
        a.submit("Grüße 🌍")
        await until(lambda: all(log[-1] == "[room] alice: Grüße 🌍" for log in logs[1:]))
        assert frames[-1][1] != frames[-2][1]
        old = a.peers["bob"].code
        b.close()
        await until(lambda: "bob" not in a.peers)
        await b.connect(*relay)
        tasks.append(asyncio.create_task(listen(b)))
        await until(lambda: "bob" in a.peers and a.peers["bob"].code)
        assert a.peers["bob"].code != old
        with pytest.raises(ValueError):
            a.submit("/msg bob stale")
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        for c in clients:
            c.close()


async def test_terminal(relay):
    alice, bob = (Chat(user, *relay) for user in ("alice", "bob"))
    async with alice.run_test() as pa, bob.run_test() as pb:
        await until(
            lambda: (
                "bob" in alice.chat.peers
                and alice.chat.peers["bob"].code
                and bob.chat.peers["alice"].code
            )
        )
        for app, pilot, peer in ((alice, pa, "bob"), (bob, pb, "alice")):
            app.query_one(
                Input
            ).value = (
                f"/verify {peer} {(bob if app is alice else alice).chat.peers[app.chat.user].code}"
            )
            await pilot.press("enter")
        await until(lambda: alice.chat.peers["bob"].ready)
        alice.query_one(Input).value = "/msg bob hello"
        await pa.press("enter")
        await until(lambda: bob.history)
        assert bob.history == ["[private] alice: hello"]


@pytest.mark.parametrize("text", ["", "a" * 4097, "\x1b[31m", "hello\nworld"])
def test_invalid_text(text):
    a, b, q = pair()
    a.verify(b.code)
    b.verify(a.code)
    b.receive(q.pop(0))
    a.receive(q.pop())
    with pytest.raises(ValueError):
        a.message(text, True)
    assert not q
