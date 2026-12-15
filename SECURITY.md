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
- No TLS wrapper, anonymity, traffic padding or protection from traffic analysis.
  The relay can observe metadata, inject presence events, disconnect users,
  delay or drop messages and deny service. Names can be claimed by anyone.
- Room delivery is pairwise fan-out. There is no shared membership consensus,
  atomic broadcast or proof of receipt. A local sent line means queued locally.
- The relay limits concurrent connections, frame sizes, registration time,
  queued output and per-connection frame rates. These are basic resource
  bounds. Do not expose it as a hardened public service.
- No independent cryptographic review. Tests cover selected behaviors only.

## Reporting

Use GitHub private vulnerability reporting if available. Otherwise open an
issue asking for a private contact channel. Keep secrets, transcripts and
sensitive details out of public issues.
