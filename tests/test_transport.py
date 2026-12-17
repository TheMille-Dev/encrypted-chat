"""Local-only coverage of the relay's transport and resource lifecycle."""

import asyncio
import ssl
import sys
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from encrypted_chat.client import Client, RegistrationRejected
from encrypted_chat.protocol import read
from encrypted_chat.server import listening, main
from encrypted_chat.transport import (
    DEFAULT_HOST,
    address,
    client_context,
    close_stream,
    server_context,
)


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    """Make a short-lived, explicitly trusted localhost certificate, never a fixture key."""
    directory = tmp_path_factory.mktemp("tls")
    key_path, cert_path = directory / "key.pem", directory / "cert.pem"
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "localhost"])
def test_local_demo_does_not_require_a_certificate(host):
    assert client_context(host) is None
    assert server_context(host) is None
    assert address("localhost") == DEFAULT_HOST
    assert client_context(host, tls=True).check_hostname


@pytest.mark.parametrize("host", ["chat.example.org", "192.0.2.1", "0.0.0.0", "::"])
def test_remote_tls_is_mandatory(host):
    with pytest.raises(ValueError, match="--certfile"):
        server_context(host)
    context = client_context(host)
    assert context.minimum_version == ssl.TLSVersion.TLSv1_3
    assert context.check_hostname
    assert context.verify_mode == ssl.CERT_REQUIRED


@pytest.mark.parametrize(
    "args",
    [
        ["--port", "65536"],
        ["--port", "0"],
        ["--keyfile", "missing.pem"],
        ["--certfile", "missing.pem"],
        ["--idle-timeout", "0"],
        ["--idle-timeout", "86401"],
    ],
)
def test_cli_rejects_bad_settings(args, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["encrypted-chat-server", *args])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 2
    assert "error:" in capsys.readouterr().err


async def test_tls_registration_requires_trust_and_matching_hostname(certificate):
    cert, key = certificate
    client = Client("alice", print)
    async with listening(DEFAULT_HOST, 0, certfile=cert, keyfile=key) as server:
        port = server.sockets[0].getsockname()[1]
        with pytest.raises(ssl.SSLCertVerificationError):
            await client.connect("localhost", port, tls=True)
        # A trusted certificate for localhost is not valid for an IP address.
        with pytest.raises(ssl.SSLCertVerificationError):
            await client.connect(DEFAULT_HOST, port, cafile=cert)
        assert client.writer is None
        await client.connect("localhost", port, cafile=cert)
        try:
            assert client.writer.get_extra_info("ssl_object").version() == "TLSv1.3"
            duplicate = Client("alice", print)
            with pytest.raises(RegistrationRejected):
                await duplicate.connect("localhost", port, cafile=cert)
            assert duplicate.writer is None
        finally:
            await client.aclose()


async def test_shutdown_closes_registered_and_pending_connections():
    client = Client("alice", print)
    async with listening(DEFAULT_HOST, 0) as server:
        addr = server.sockets[0].getsockname()
        pending, writer = await asyncio.open_connection(*addr)
        await client.connect(*addr)
    try:
        assert await asyncio.wait_for(pending.read(), 3) == b""
        with pytest.raises(EOFError):
            await asyncio.wait_for(client.receive(), 3)
    finally:
        await close_stream(writer)
        await client.aclose()


async def test_idle_registration_is_released():
    client = Client("alice", print)
    async with listening(DEFAULT_HOST, 0, idle_timeout=0.2) as server:
        addr = server.sockets[0].getsockname()
        await client.connect(*addr)
        try:
            with pytest.raises(EOFError):
                await asyncio.wait_for(client.receive(), 3)
        finally:
            await client.aclose()
        await client.connect(*addr)
        await client.aclose()


@pytest.mark.parametrize("how", ["cancel", "close"])
async def test_interrupted_login_closes_unregistered_stream(how):
    pending = asyncio.Queue()
    server = await asyncio.start_server(lambda r, w: pending.put_nowait((r, w)), DEFAULT_HOST, 0)
    async with server:
        client = Client("alice", print)
        login = asyncio.create_task(client.connect(*server.sockets[0].getsockname()))
        reader, writer = await asyncio.wait_for(pending.get(), 3)
        try:
            assert await asyncio.wait_for(read(reader), 3) == b"alice"
            with pytest.raises(ValueError, match="Close the current connection"):
                await client.connect(*server.sockets[0].getsockname())
            if how == "close":
                await client.aclose()
            else:
                login.cancel()
            with pytest.raises(asyncio.CancelledError):
                await login
            assert client.writer is None
            assert await asyncio.wait_for(reader.read(), 3) == b""
        finally:
            await close_stream(writer)


@pytest.mark.parametrize("command", ["/msg", "/msg bob", "/verify", "/verify bob"])
def test_incomplete_commands_provide_usage(command):
    with pytest.raises(ValueError, match="Usage: " + command.split()[0]):
        Client("alice", print).submit(command)
