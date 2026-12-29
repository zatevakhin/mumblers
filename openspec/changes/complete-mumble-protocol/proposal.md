# A functioning Mumble client and server for Rust

## Why

An application needs to know who is speaking, where its messages go and whether a call survives network trouble. Local packet round trips cannot establish those guarantees for either a Rust client joining Murmur or friends using standard Mumble clients on a Rust server.

## What Changes

- Establish one initial contract for both roles, including behavior already working. Keep the two pinned implementation and assertion audits in the design, not in the requirements.
- Prove sustained decoded two-way Opus against stock v1.5.939 client and server independently, including loss, fallback and recovery without changing sessions or audiences.
- Deliver configured operation first: an owner sets a password, channels and permissions; ordinary users connect, talk, move, exchange text and reconnect after a restart. Apply the same guarantees to embedding and `mumblersd`.
- Keep registered accounts, durable moderation and full live administration in the complete target as a later milestone, not prerequisites for a configured server.
- **BREAKING**: ambiguous name-based actions fail rather than picking a match. Readiness, submission, confirmation and shutdown completion have distinct observable meanings. Unsupported peers are reported, not silently treated as compatible.

## Non-goals

No pre-1.5 wire formats, legacy relay, CELT/Speex codecs, device manager, desktop UI, agent integration or publication. No migration layer for prototype APIs, automatic reconnect policy or infrastructure for hypothetical peers.

## Capabilities

### New Capabilities

- `voice`: Opus negotiation, protected media, path recovery, routing and optional PCM playout.
- `session`: Modern discovery, TLS, framing, admission, liveness and session lifetime.
- `shared-state`: Synchronized channels, users, permissions, events and command outcomes.
- `communication`: Text, content, listener-visible data, application actions and plugin messages.
- `server-operation`: Configuration, startup, resource limits, shutdown and restart for both hosts.
- `management`: Registered identities, live channel and permission changes, moderation and diagnostics.

### Modified Capabilities

None. This is the initial specification.

## Impact

Future work affects `ConnectionConfig`, `MumbleConnection`, `MumbleEvent`, `MumbleError`, channel and state queries, `VoicePacket`, optional audio APIs, typed messages, `ServerConfig`, `MumbleServer`, `ShutdownHandle` and `mumblersd`. Peers observe TLS control frames, modern protobuf media via UDP or TCP type 1, and authoritative state and refusal messages. Acceptance needs isolated stock v1.5.939 binaries, controlled media paths and decoded audio capture in addition to local Rust fixtures. This change contains planning artifacts only.
