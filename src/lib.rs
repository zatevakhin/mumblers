//! High-level client primitives for interacting with a Mumble server.
//!
//! The crate is under active development; expect rapid iteration while we build out
//! feature parity with the reference Python implementation. TLS certificate verification is
//! enabled by default, using native roots on native targets and Web PKI roots on `wasm32`.
//! Use `accept_invalid_certs(true)` only for an explicitly trusted development or self-signed
//! server.
//!
//! ## Example
//!
//! ```no_run
//! use mumblers::{ConnectionConfig, MumbleConnection};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let config = ConnectionConfig::builder("mumble.example")
//!         .username("rust-bot")
//!         .build();
//!
//!     let mut connection = MumbleConnection::new(config);
//!     connection.connect().await?;
//!     let state = connection.state().await;
//!     Ok(())
//! }
//! ```

pub mod audio;
pub mod channels;
pub mod connection;
pub mod crypto;
pub mod error;
pub mod messages;
pub mod proto;
pub mod server;
pub mod state;
mod udp;

#[cfg(feature = "audio")]
pub use audio::{
    AudioDecodeError, AudioEncodeError, AudioEncoder, AudioPlaybackManager, ReceivedAudioQueue,
    SoundChunk,
};
pub use audio::{AudioHeader, VoicePacket};
pub use channels::{Channel, Channels, SharedChannels};
pub use connection::{
    ClientType, ConnectionConfig, ConnectionConfigBuilder, JoinOutcome, MumbleConnection,
    MumbleEvent, PendingJoin,
};
pub use crypto::ocb2::{
    CryptStateOcb2, DecryptError as OcbDecryptError, EncryptError as OcbEncryptError,
};
pub use error::MumbleError;
pub use state::ClientUserInfo;
