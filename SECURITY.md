# Security and limitations

This is an experimental learning project. Avoid using it for sensitive conversations.
The initial version at 9bdebc9 had a broken handshake and incompatible message keys.
Replace both endpoints and the relay together. Treat old private key files as
unencrypted. Version 2 does not load them.

## What verification means

- Each pair uses Noise_XX_25519_AESGCM_SHA256. The lexicographically first
  username initiates. Both bind the protocol version and ordered names in
  the prologue. Each session generates new key material in memory.
- After the three handshake frames, each side displays SHA-256 of the Noise
  handshake hash followed by its own ASCII username. The other side checks
  this value using the peer's name. The codes are channel bindings, not passwords.
  An authenticated external exchange is essential. Never accept codes from
  the relay or an unverified contact.
- After local verification the client sends an encrypted confirmation.
  Both local verification and the peer's confirmation are required for chat.
  A malicious peer can lie about checking. Verification does not persist.
- Each transport record uses Noise's directional keys and counters, followed
  by a directional Noise rekey. Invalid records discard that pair's session.
  This assumes ordered delivery. Reconnect and verify again after a failure.

## Boundaries

- No Double Ratchet or automatic recovery from endpoint compromise. Symmetric
  rekeying alone cannot restore secrecy after key exposure. No guarantees of
  secure erasure in Python. Local history, terminal buffers, swap, crash dumps
  and recipients may retain plaintext.
- TLS 1.3 is required outside loopback. Clients verify the relay's certificate
  and hostname. The loopback demo uses plain TCP around the Noise messages
  unless configured for TLS. TLS does not authenticate participants or hide
  metadata from the relay. There is no anonymity or traffic padding. The
  relay can observe metadata, send presence events, disconnect users, delay
  or drop messages and deny service. Names can be claimed by anyone.
- Room delivery is pairwise fan-out. There is no shared membership consensus,
  atomic broadcast or proof of receipt. A local sent line means queued locally.
- The relay admits 32 registered contacts and 64 application handlers, with
  a 10-second TLS handshake deadline and a separate 10-second registration
  deadline. The handler limit applies **after** TLS; it does not cap pending
  handshakes or kernel buffers. The client allows 10 seconds for connection
  and registration together. Idle registrations expire after 30 minutes by
  default. New frames are limited to 8 KiB and queued writes are checked
  against a 256 KiB transport threshold. These are not total memory limits.
- No independent cryptographic review. Tests cover selected behaviors only.

## Operating a relay

Run as an unprivileged user on a restricted network. Limit inbound traffic
to your intended group at the firewall or VPN. Do not expose the relay as a
hardened public service. Keep the private key outside source control, restrict
file access and rotate the certificate before expiry. Restart the service to
load updated files. Keep TLS key logging disabled and avoid recording terminal
contents. There is no certificate pinning.

With `--client-ca` the relay requires a valid TLS client certificate chaining
to the configured CA before registration. Without it, anyone who can reach
the relay can register an available name. Use a dedicated group CA, not the
system trust bundle. This is a gate for devices, not a binding between a
certificate and a username. Other admitted devices can still claim any free
name. The relay can see the client's certificate. It can correlate sessions.

The application does not check revocation lists or OCSP, and certificate expiry
does not close an existing connection. Keep certificate lifetimes short. If a
device key is lost, restrict access at the network layer, replace the trusted
group CA and reissue certificates to the remaining devices before restarting
the relay. Restarting also terminates active sessions.

## Reporting

Use GitHub private vulnerability reporting if available. Otherwise open an
issue asking for a private contact channel. Keep secrets, transcripts and
sensitive details out of public issues.
