# Sara relay v1 · development snapshot

Local tests only. Run `cargo test --locked --workspace` or start with
`cargo run --locked -p sara-relay-server`. The listener binds 127.0.0.1:8765.
Do not expose it publicly. No production pairing, TLS, admission control,
service packaging or AI execution is included. No mobile source is required.

## Rendezvous

Both endpoints initiate a WebSocket to the relay. Use binary messages.
Within 5 seconds of opening TCP, send version 0x01, role (PC 0x01 or
phone 0x02), then exactly 32 random rendezvous bytes shared out of band.
These bytes are visible to the relay and confer no device trust. Use a fresh
ticket for each attempt. The PC registers first and receives a one-byte
0x01 receipt. A second waiter cannot replace it. Until matched, the PC
must remain silent. The wait ends after 30 seconds or disconnection.

A phone consumes a matching registration. Both peers receive one byte 0x02.
After that all binary messages are forwarded verbatim in order. Ping and
Pong terminate at the relay. A disconnect, protocol error, 90 seconds of
inactivity or 5 second write timeout ends the pair. Limits are 64 KiB per
message and 128 session tasks (a matched pair uses one). No offline queue,
database or payload logging. The process can observe IPs, timing and lengths.

## Endpoint channel

Only the endpoint library uses Snow. Both public keys must already have
been independently verified and pinned. The phone initiates
`Noise_KK_25519_ChaChaPoly_BLAKE2s` with prologue ASCII `sara-relay/v1/`
followed by the raw ticket. Each of the two handshake messages carries
an empty payload in one binary message. Never execute handshake data.
After both messages, use ordered Noise transport, one record per binary
message (up to 65519 plaintext bytes). Drop the connection and channel
on any error. Require a fresh handshake on reconnect. The PC must recheck
device registration and permissions before every action.

The test generates temporary keys for both endpoints in memory. It does
not demonstrate device enrollment, revocation, identity storage or a
security audit. Production also requires WSS, resource controls, a reviewed
pairing flow and privacy review before any real traffic.
