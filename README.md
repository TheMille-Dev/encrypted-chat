# Encrypted Chat

A terminal chat for small groups. Each pair of contacts establishes a separate
[Noise XX](https://noiseprotocol.org/noise.html) session through a TCP relay.
You decide who receives messages by verifying contacts individually.

**Experimental · v2 alpha · Python 3.10+**
No independent audit. Use test data while evaluating it. The v2 protocol is
incompatible with the original client and server.

## Try it locally

Install into a virtual environment. On Windows PowerShell, activate with
`.\.venv\Scripts\Activate.ps1` instead of the source command below.

```sh
git clone https://github.com/TheMille-Dev/encrypted-chat.git
cd encrypted-chat
python -m venv .venv
source .venv/bin/activate
python -m pip install .
```

Open three terminals with that environment active. Run one command per terminal.

| Terminal | Command |
| --- | --- |
| Relay | `encrypted-chat-server` |
| Alice | `encrypted-chat-client alice` |
| Bob | `encrypted-chat-client bob` |

The default address is `127.0.0.1:8443`. Both commands accept `--host` and
`--port`. Keep the relay on loopback for this demo.

### Verify before sending

1. Alice sees a code next to Bob's name. Bob sees a **different** code next to Alice's name.
   Use `/list` to redisplay pending codes.
2. Exchange the full 64-character codes in person or through a separate authenticated
   channel. Check which person and username each code belongs to.
3. Alice types `/verify bob BOBS_CODE`. Bob types `/verify alice ALICES_CODE`.
   Replace the placeholders with the other person's code. Stop on a mismatch.
4. Once both show **verified**, try `/msg bob Hello from Alice` and reply.
   Reconnecting requires fresh verification.

**Plain text goes to every currently verified contact.** The sender sees the
recipient list. Each recipient gets an independent copy. Participants can
have different contact lists. Use `/msg NAME TEXT` for one person.

| Command | Effect |
| --- | --- |
| `/list` | Show online names and verification status |
| `/history` | Redisplay up to 100 local chat lines from this run |
| `/clear` | Clear the visible log and local history list |
| `/help` | Show commands |
| `/quit` | Exit the client |

## Security model

The relay routes frames by username. Clients perform the handshake, verify
the session and encrypt messages. The relay sees names, addresses, timing,
sizes and routing. It can block delivery or lie about presence. There are no
accounts, offline delivery or delivery receipts.

Read [Security and limitations](SECURITY.md) before running outside localhost.
The original README's Proton Mail comparison and audit claims were unsupported.

## Development

```sh
python -m pip install -e ".[dev]"
python -m pytest -q
ruff check .
ruff format --check .
python -m build
```

The tests use ephemeral loopback ports. They exercise Noise sessions, three
clients on a real TCP relay and two headless Textual interfaces.

[MIT license](LICENSE)
