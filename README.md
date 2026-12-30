# mumblers

Experimental Rust client/server library for Mumble, aiming to mirror the feature set of [`pymumble`](https://codeberg.org/pymumble/pymumble) / [`umurmur`](https://github.com/umurmur/umurmur).

## Status

Work in progress. Expect frequent API changes and incomplete coverage of the Mumble protocol.

## Library Usage

### Minimal client
```rust
use mumblers::{ConnectionConfig, MumbleConnection};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = ConnectionConfig::builder("mumble.example")
        .username("rust-bot")
        .build();

    let mut connection = MumbleConnection::new(config);
    connection.connect().await?;

    let state = connection.state().await;
    println!("session id = {:?}", state.session_id);
    Ok(())
}
```

### Channel selection

Use the server ID, a unique bare name, or a root-relative path such as
`Games/Lobby`. Name-based join, move and text helpers reject ambiguous or
missing selections locally. Use `find_by_tree` for explicit path components.

### Observing a join

`join_channel` returns local submission status. For an observed outcome, call
`let pending = connection.submit_join(id).await?;` then `pending.wait(limit).await`.
`JoinOutcome::Observed` means the state already matched or the server reported
membership, not that this request caused a move. `Refused` preserves the full
attributable `PermissionDenied`. Competing requests with ambiguous denials,
timeout and disconnect yield `Indeterminate`. Waiting does not cancel the
request. Later events still apply. Text and audio submission never promises
remote delivery.

### Ending a session

`close().await` waits for local transport and playout shutdown. A self removal
carries the original `UserRemove` and then a terminal `Disconnected` reason.
Retry explicitly with `reconnect().await`; obtain new subscriptions and playback
handles afterwards, even when the new server reuses the same session number.
Voice route changes never reconnect a control session.

### Snapshots and events

`connect()` requires a synchronized root, self and membership channel.
`snapshot_and_subscribe().await` returns a detached roster and a live receiver.
Apply changes by ID; overlapping events are possible. On `RecvError::Lagged`,
replace both with a fresh pair. This recovers current state, including
`is_connected`, not missed text or voice.

### Content and traffic limits

`ServerConfig` updates merge only present fields. `SuggestConfig` is advice.
Managed text and profile submissions check known policy; control envelopes
remain subject to the separate frame limit. Defaults are 5000 UTF-8 bytes,
131072 decoded bytes per image and 200 authenticated UDP packets per second.
`max_bandwidth` is a per-user rolling bit budget shared across both voice routes.

### Directed text

Use `send_message` with `MumbleMessage::TextMessage` to combine session, channel
and subtree selectors. Recipients are the union of allowed targets, including
eligible listeners, without duplicates or sender echo. An empty room is not
an error. A scoped denial can accompany delivery to other permitted targets.

### Control frames

Both endpoints limit payloads to `0x7fffff` bytes, excluding the six-byte header.
`MessageEnvelope::to_bytes` returns an error above this limit. After sync,
`MumbleEvent::Unknown` preserves future type numbers and payload bytes.

### TLS

Clients verify the server chain and hostname by default using OS trust roots on native
builds and Web PKI roots on `wasm32`. The endpoint determines where TCP connects;
`.tls_server_name("voice.test")` overrides only the TLS verification name and SNI.

For a private authority, pass `.trust_roots(vec![root])` on the builder. This **replaces**
the default roots for that connection; an empty or malformed list fails configuration.
Use `.client_identity(chain, key)` for servers requesting a client certificate. The chain
is leaf first. These APIs take owned `CertificateDer<'static>` certificates and a
`PrivateKeyDer<'static>` from `tokio_rustls::rustls::pki_types`. Neither option requires
UDP. Both reject the development-only `.accept_invalid_certs(true)` setting, which
disables certificate and hostname checks.

`.connect_timeout(Duration::from_secs(10))` sets the default ten-second budget for the
whole attempt through `ServerSync`, including resolution, TCP, TLS and authentication.
Partial progress does not restart the clock. Expiry returns `MumbleError::Timeout`;
certificate validation errors return `MumbleError::Tls`. Reconnection is caller-controlled.

### Voice: raw packets and PCM

Subscribe with `connection.subscribe_events()` before sending. Use `send_audio`
with an Opus-bearing `VoicePacket` (`AudioHeader::Target(0)` for room speech).
`MumbleEvent::UdpAudio` reports raw packets on either UDP or the TLS tunnel;
these are arrival observations, not ordered playout. Inspect `sender_session`
and `AudioHeader::Context` on receipt. Enable UDP with `.enable_udp(true)`;
current probe echoes select UDP and a lost path falls back to TLS. Submission
is not delivery. Handle `Disconnected` and choose when to reconnect.

With `--features audio`, feed `AudioEncoder::new(0)` mono 48 kHz `i16` PCM,
`frame_size()` samples every 20 ms. Send each `encode_frame` result; use
`finish_frame` instead for the final frame. Consume `MumbleEvent::AudioChunk`
per session for ordered PCM, timing, position, gain and terminal status. Handle
broadcast lag explicitly. No physical audio device is required.

### Independent voice fixture

`cargo test --locked --features audio --test interop_voice` runs Rust controls,
not stock acceptance. The independent profile requires Linux with unprivileged
network namespaces, `unshare`, `ip`, Python 3.11+ with SQLite, OpenSSL, Opus,
PulseAudio (`pacat`, `pactl`, pipe source and null sink), and unmodified Mumble
and Murmur **1.5.939**. It uses private loopback, disposable TLS identities,
virtual generated sources and separate playback monitors. Allow several GiB
under `/tmp`. From the repository root:

```sh
export VOICE_EVIDENCE=$(mktemp -d)
nix develop -c nix shell nixpkgs#murmur nixpkgs#mumble nixpkgs#pulseaudio -c python3 tests/voice_stock.py --long
```

Use a new empty directory per run. `--exercise` is only a ten-second smoke
check. `--long` starts both 30-minute paths after the clean controls. Inspect
`build.txt`, per-path `events.log`, SHA-256 manifests and s16le mono 48 kHz
recordings even on failure. Scheduled inputs concatenate five-second blocks;
Alice's pauses are identified in the submission timeline. Check the recovery
deadlines, route observations, control replies, isolation and marker scores
against the V8 design before claiming acceptance. Missing evidence, a skipped
profile or a passing smoke test is not a pass.

### Server configuration

`mumblersd config --init` creates a loopback-only TOML configuration and TLS
identity (0600 on Unix). Use `--force` only to replace both. `mumblersd config`
shows the effective configuration with the password and key path redacted.
`ServerConfig::from_toml_str` and the daemon apply defaults, TOML, then explicit
`MUMBLE_` overrides (uppercase field names, e.g. `MUMBLE_BIND_PORT`). Invalid
settings are errors. Supply TLS directly to the library; daemon certificate and
key paths are relative to the selected file. Use `Root` or `/` for the root and
absolute paths like `/Games/Lobby` for ambiguous channel names.

`serve()` returns only after both sockets bind. Inspect `local_addr()` for TCP and
`udp_addr()` for UDP. Both default to port 64738. Zero UDP follows the actual TCP
port, including when both are zero. Stock clients expect one shared port.

Pending connections are limited to `max_pending = 64` globally and
`max_pending_per_ip = 8` per IP. `handshake_timeout_secs = 30` covers TLS
and login together. Excess sockets close without admission. These limits are
independent of authenticated `max_users` and `idle_timeout_secs`.

Usernames retain their UTF-8 spelling; uniqueness folds ASCII case only. Empty
usernames request a unique guest name if `allow_anonymous` is enabled. Guests,
bots and regular clients share password and capacity rules. The client returns
`MumbleError::Rejected { code, reason }` with the original optional numeric
code, including future codes. No name or capacity is held after failed login.

### Channel permissions

Self-deaf implies self-mute. Administrative mute, deaf, suppression and priority
require `MODERATE` (16); moving another participant requires `MOVE` (32)
in both rooms. Self changes cannot remove administrative restrictions.
`recording_allowed` controls recording starts; peers see status and a notice.

Configure `groups` as a map from group names to arrays of secret access tokens.
`[[permissions]]` entries specify an exact `channel` path, optional `group`, and
numeric `allow` and `deny` masks. Matching rules run in order, starting from
`0xd0e` (Traverse, Enter, Speak, Whisper, Text and Listen). Deny Enter (`4`) to
everyone first, then allow it for a group to restrict a room. `noenter` and
`silent` take precedence. Usernames, bot type and client-supplied permission
masks do not confer rights. Unsupported permission bits fail configuration.

Use `query_permissions(id)` for the current channel mask. `replace_tokens`
replaces session grants, including clearing them with an empty list. A flush
invalidates cached masks and refetches root, membership and queried rooms.
`UserState.temporary_access_tokens` apply to that move only.

### Shutdown

`shutdown()` requests stop. `wait().await` observes runtime failure or completion;
`stop().await` does both and is repeatable. Completion releases both bound ports
and terminates pending logins and active sessions. `mumblersd` waits for the same
completion on Ctrl-C or Unix SIGTERM and exits unsuccessfully on runtime failure.

### Minimal Server

```rust
use mumblers::server::{MumbleServer, ServerConfig};
use rcgen::generate_simple_self_signed;
use std::sync::Arc;
use tokio_rustls::rustls;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let cfg = ServerConfig::default();
    let cert = generate_simple_self_signed(vec!["localhost".to_string()])?;
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.serialize_private_key_der().into());
    let cert_der = rustls::pki_types::CertificateDer::from(cert.serialize_der()?);
    let tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key)?;
    let server = MumbleServer::new(cfg, Arc::new(tls));
    let shutdown = server.serve().await?;
    tokio::signal::ctrl_c().await?;
    shutdown.stop().await?;
    Ok(())
}
```



## Server (mumblersd)

Generate a default config and self-signed certs:

```bash
mumblersd config --init
```

Inspect the effective config (redacted):

```bash
mumblersd config
```

Start the server:

```bash
mumblersd serve --config mumblers.toml
```

### Private server and crate walkthrough

Start in a new owner-only directory with `umask 077` and run `mumblersd config
--init` once. The generated identity is for `localhost`. For other names use a
matching certificate and key. Keep the key and TOML private; give friends only
the public trust material over a trusted channel. For example, replace the TOML
contents (not the identity files) with the following, changing the placeholder
password before starting:

```toml
bind_host = "127.0.0.1"
bind_port = 64738
udp_bind_port = 0
certificate = "certs/mumblers.crt"
private_key = "certs/mumblers.key"
# Set password privately at deployment time, not in source control.
allow_anonymous = true
default_channel = "Root"

[[channels]]
name = "Lobby"

[[channels]]
name = "Staff"

[[permissions]]
channel = "/Staff"
deny = 4
```

Run `mumblersd serve --config mumblers.toml`. Loopback is local only; for a
private network select a reachable interface and the corresponding TLS name.
In Mumble, verify the certificate, supply a name and the shared password, then
join Lobby. Staff denies Enter, not other permissions. Guest naming does not
bypass the password, and knowing it does not grant management rights.

For the crate, extend the minimal client builder with `.port(64738)`,
`.password(secret)` and `.trust_roots(vec![root])` as described under TLS.
For loopback use `127.0.0.1` with `.tls_server_name("localhost")`. After
`connect`, look up Lobby and Staff in the snapshot, release the channel lock,
then submit and await each move separately. Expect `Observed` then `Refused`
with Enter (4); membership stays in Lobby. Use `send_private_message` with a
current session ID and check the recipient's `TextMessage` event. Close and
reconnect explicitly, rebuilding the roster. See `tests/interop_session.rs`.

To update, stop the daemon and wait for success. Replace only the executable,
then start it with the same private file, keys and overrides. Do not initialize
again. Verify the same certificate, password and room rules with a fresh login.
The configured server requires no account database and keeps no live sessions.

### Independent session fixture

On Linux use Python 3.11+ with SQLite, OpenSSL, unprivileged user/network
namespaces (`unshare`, `ip`), Opus, Xvfb, xdotool, xclip and unmodified English
Mumble and Murmur **1.5.939**. With matching packages available:

```sh
nix develop -c nix shell nixpkgs#mumble nixpkgs#murmur nixpkgs#openssl nixpkgs#xorg.xorgserver nixpkgs#xdotool nixpkgs#xclip -c python3 -B tests/session_stock.py
```

The runner uses private loopback, disposable credentials and an authenticated
virtual display. It provisions only a new stock Murmur database and desktop
profile. It checks the Rust client against Murmur and drives the real desktop
against `mumblersd`, checking UI output and a separate observer. The update
check swaps distinct default and audio-enabled builds of the same source, not
historical releases. Passing ordinary Cargo tests alone is not stock evidence.
The desktop check depends on the default English layout and shortcuts.

## Running via Nix

Local checkout (default app):

```bash
nix run . -- config --init
nix run . -- serve --config mumblers.toml
```

Remote (replace owner/repo):

```bash
nix run github:zatevakhin/mumblers -- config --init
nix run github:zatevakhin/mumblers -- serve --config mumblers.toml
```

## NixOS Service

This repo exposes a NixOS module at `nixosModules.mumblersd`.

Example flake-based NixOS config:

```nix
{
  inputs.mumblers.url = "github:zatevakhin/mumblers";

  outputs = { self, nixpkgs, mumblers, ... }:
  let
    system = "x86_64-linux";
  in {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      inherit system;
      modules = [
        mumblers.nixosModules.mumblersd
        ({ pkgs, ... }: {
          services.mumblersd.enable = true;
          services.mumblersd.openFirewall = true;

          # Fully declarative config (written to the service StateDirectory).
          services.mumblersd.settings = {
            bind_host = "0.0.0.0";
            bind_port = 64738;
            udp_bind_port = 64738;
            server_name = "mumblers";
            allow_anonymous = true;
          };
        })
      ];
    };
  };
}
```

## Examples

The `connect` example is a local self-signed development stub with a fixed loopback host and no
command-line arguments:

```bash
cargo run --example connect
```

For a normal server, use the secure-by-default client configuration shown above. Audio features
are behind the `audio` feature flag. These record and playback demos also disable
certificate verification; use them only on disposable local fixtures:

```bash
cargo run --features audio --example record -- --host 127.0.0.1 --timeout 10

cargo run --features audio --example playback -- --host 127.0.0.1 --file audio.wav
```

## Releases

The manual release process is documented in [RELEASE.md](RELEASE.md).

## License

MIT License - see [LICENSE](LICENSE) file for details.
