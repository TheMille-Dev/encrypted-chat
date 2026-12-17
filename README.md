# Encrypted Chat

A terminal chat for small groups. Each pair of contacts establishes a separate
[Noise XX](https://noiseprotocol.org/noise.html) session through a TCP relay.
You decide who receives messages by verifying contacts individually.

**Experimental · v2 alpha · Python 3.10+ with TLS 1.3 support**
No independent audit. Use test data while evaluating it. The v2 protocol is
incompatible with the original client and server.

## Try it locally

Use a maintained Python release in a virtual environment. On Windows PowerShell, activate with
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
`localhost` maps to `127.0.0.1`; use `::1` explicitly for IPv6 loopback.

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

## Running on a private network

Only the loopback demo can run without TLS. Outside loopback **both ends
require TLS 1.3**. Upgrade both ends together; there is no fallback to
unencrypted TCP. Keep the relay on a trusted network behind access controls.
By default it does not require client certificates. There are no user accounts.

For example, suppose `chat.example.net` resolves to the relay's private
address, `192.0.2.10`. Replace these examples with your own host and address.
Install a PEM certificate chain valid for that hostname and a matching
unencrypted PEM key readable only by the relay account. Keep both outside
the checkout. Never give the private key to clients.

```sh
encrypted-chat-server --host 192.0.2.10 --certfile /etc/chat/chain.pem --keyfile /etc/chat/key.pem
encrypted-chat-client alice --host chat.example.net
```

Clients verify the hostname and use the system trust store. With a private
CA, add `--cafile /path/to/ca.pem` to the client command. Obtain the public
CA certificate through a trusted channel. On loopback, pass `--tls` or
`--cafile` to the client when the relay has a certificate. Do not ignore a
certificate error. **TLS verifies the relay, not the other people in the chat.**
Always exchange and verify the contact codes as described above.

The relay disconnects a client that sends no complete frame for 30 minutes,
even if that client is receiving messages. Change this with `--idle-timeout`
(1–86400 seconds). Stop the relay with Ctrl+C or, on Unix, SIGTERM.
Restarting it disconnects everyone; reconnect and compare fresh codes.

### Restricting access to a group

For a closed group, enable **mutual TLS**. Use a private certificate authority
(CA) dedicated to the group and issue a separate, short-lived TLS client
certificate for each device. Keep the CA signing key off the relay. Give the
relay only the public CA certificate. Keep each device's unencrypted PEM key
private and readable only by its owner.

```sh
encrypted-chat-server --host 192.0.2.10 --certfile /etc/chat/chain.pem --keyfile /etc/chat/key.pem --client-ca /etc/chat/group-ca.pem
encrypted-chat-client alice --host chat.example.net --client-cert device.pem --client-key device-key.pem
```

`--client-ca` on the relay controls **which devices may join**. The client
still checks the relay certificate, using `--cafile` if needed. These are
separate trust decisions. Client certificates do not reserve usernames or
replace contact verification. See [the operating limits](SECURITY.md) before
relying on this for access control.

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

Tests use ephemeral loopback ports and generate temporary TLS keys. They cover
Noise sessions, certificate checks, connection cleanup, three clients on a real
relay and two headless Textual interfaces. [CI](https://github.com/TheMille-Dev/encrypted-chat/actions)
builds the source distribution and wheel and tests the installed package on
Linux and Windows.

[MIT license](LICENSE)
