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

### TLS

Client connections verify TLS certificates and hostnames by default: native builds use OS trust
roots and `wasm32` builds use Web PKI roots. For an explicitly trusted development server with a
self-signed certificate only, opt in with
`.accept_invalid_certs(true)`. This disables certificate and hostname verification and must not
be used for public or untrusted servers.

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
    shutdown.shutdown();
    Ok(())
}
```



## Server (mumblersd)

Generate a default config and self-signed certs:

```bash
mumblersd config --init
```

Inspect the config (path + contents):

```bash
mumblersd config
```

Start the server:

```bash
mumblersd serve --config mumblers.toml
```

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
are behind the `audio` feature flag:

```bash
cargo run --features audio --example record -- --host 127.0.0.1 --timeout 10

cargo run --features audio --example playback -- --host 127.0.0.1 --file audio.wav
```

## Releases

The manual release process is documented in [RELEASE.md](RELEASE.md).

## License

MIT License - see [LICENSE](LICENSE) file for details.
