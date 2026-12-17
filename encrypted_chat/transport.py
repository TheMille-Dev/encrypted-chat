"""TLS policy and stream lifecycle shared by the client and relay."""

import argparse
import asyncio
import ipaddress
import ssl

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8443
CONNECT_TIMEOUT = 10
CLOSE_TIMEOUT = 2


def port_number(value):
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return port


def address(host):
    # Never decide to use plaintext based on a network name lookup. Map the
    # convenience name locally; retain the requested name for TLS verification.
    if not host or any(c.isspace() for c in host):
        raise ValueError("Provide a hostname or IP address without whitespace.")
    return DEFAULT_HOST if host.lower() == "localhost" else host


def _loopback(host):
    try:
        return ipaddress.ip_address(address(host)).is_loopback
    except ValueError:
        return False


def client_context(host, *, tls=False, cafile=None):
    if not tls and cafile is None and _loopback(host):
        return None
    context = ssl.create_default_context(cafile=cafile)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    return context


def server_context(host, *, certfile=None, keyfile=None):
    if certfile is None and keyfile is None and _loopback(host):
        return None
    if not certfile or not keyfile:
        raise ValueError("TLS requires both --certfile and --keyfile outside the loopback demo.")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    # Do not let a background service block on OpenSSL's interactive prompt.
    context.load_cert_chain(certfile, keyfile, password=lambda: b"")
    return context


async def close_stream(writer):
    """Give queued data a short chance to flush, including TLS close_notify."""
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), CLOSE_TIMEOUT)
    except (OSError, asyncio.TimeoutError):
        writer.transport.abort()
    except asyncio.CancelledError:
        writer.transport.abort()
        raise
