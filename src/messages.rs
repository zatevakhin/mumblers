use prost::{EncodeError, Message};
use std::io;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::proto::mumble::{
    Authenticate, ChannelRemove, ChannelState, CodecVersion, CryptSetup, PermissionDenied, Ping,
    Reject, ServerConfig, ServerSync, TextMessage, UserRemove, UserState, Version, VoiceTarget,
};

/// Newer protocol documentation only. Not negotiated by stock 1.5.939.
pub const NO_NEW_CONNECTIONS: i32 = 9;

/// Opt-in UserRemove fields from the newer documentation. Keep these out of
/// the stock schema, including the combined ban bit, on selective requests.
#[derive(Clone, PartialEq, Message)]
pub struct BanSelectors {
    #[prost(bool, optional, tag = "5")]
    pub ban_certificate: Option<bool>,
    #[prost(bool, optional, tag = "6")]
    pub ban_ip: Option<bool>,
}
impl BanSelectors {
    /// Use only with a server known to support the newer docs profile.
    pub fn request(
        &self,
        session: u32,
        reason: Option<String>,
    ) -> Result<MumbleMessage, &'static str> {
        if self.ban_certificate != Some(true) && self.ban_ip != Some(true) {
            return Err("no ban selector");
        }
        let mut payload = UserRemove {
            session,
            reason,
            ..Default::default()
        }
        .encode_to_vec();
        payload.extend(self.encode_to_vec());
        Ok(MumbleMessage::Unknown(MessageEnvelope::new(
            TcpMessageKind::UserRemove,
            payload,
        )))
    }
}

/// Protocol revision tuple (major, minor, patch) advertised to the server.
pub const PROTOCOL_VERSION: (u32, u32, u32) = (1, 5, 939);

pub(crate) fn local_version() -> Version {
    use std::env;

    let major = PROTOCOL_VERSION.0 as u64;
    let minor = PROTOCOL_VERSION.1 as u64;
    let patch = PROTOCOL_VERSION.2 as u64;

    let version_v1_patch = PROTOCOL_VERSION.2.min(255);
    let version_v1 = (PROTOCOL_VERSION.0 << 16) | (PROTOCOL_VERSION.1 << 8) | version_v1_patch;
    let version_v2 = (major << 48) | (minor << 32) | (patch << 16);

    Version {
        version_v1: Some(version_v1),
        version_v2: Some(version_v2),
        release: Some(format!("mumblers {}", env!("CARGO_PKG_VERSION"))),
        os: Some(format!("{} {}", env::consts::OS, env::consts::ARCH)),
        os_version: None,
    }
}

pub(crate) fn modern(version: &Version) -> bool {
    match version.version_v2 {
        Some(v) => v >= 0x0001_0005_0000_0000,
        None => version.version_v1.is_some_and(|v| v >= 0x0001_0500),
    }
}

/// Size of the Mumble TCP framing header in bytes.
pub const TCP_PREAMBLE_SIZE: usize = 6;
/// Maximum Mumble control payload, excluding the six-byte header.
pub const MAX_TCP_FRAME_SIZE: usize = 0x7f_ffff;

/// Stateful TCP frame decoder (umurmur-style).
///
/// This decoder retains partial reads across `.read_next()` calls, preventing framing
/// desynchronization when frames arrive fragmented.
#[derive(Debug)]
pub struct TcpFrameDecoder {
    rxbuf: Vec<u8>,
    rxcount: usize,
    msgsize: Option<usize>,
}

impl Default for TcpFrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl TcpFrameDecoder {
    pub fn new() -> Self {
        Self {
            rxbuf: vec![0; TCP_PREAMBLE_SIZE],
            rxcount: 0,
            msgsize: None,
        }
    }

    pub async fn read_next<R>(&mut self, reader: &mut R) -> Result<MessageEnvelope, io::Error>
    where
        R: AsyncRead + Unpin,
    {
        loop {
            let target = match self.msgsize {
                None => TCP_PREAMBLE_SIZE,
                Some(len) => TCP_PREAMBLE_SIZE + len,
            };

            if self.rxcount < target {
                let n = reader.read(&mut self.rxbuf[self.rxcount..target]).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF while reading Mumble frame",
                    ));
                }
                self.rxcount += n;
            }

            if self.msgsize.is_none() && self.rxcount >= TCP_PREAMBLE_SIZE {
                let length = payload_length(&self.rxbuf)?;
                self.rxbuf.resize(TCP_PREAMBLE_SIZE + length, 0);
                self.msgsize = Some(length);
            }

            if let Some(len) = self.msgsize {
                if self.rxcount >= TCP_PREAMBLE_SIZE + len {
                    let msg_type = u16::from_be_bytes([self.rxbuf[0], self.rxbuf[1]]);
                    let payload = self.rxbuf[TCP_PREAMBLE_SIZE..TCP_PREAMBLE_SIZE + len].to_vec();
                    self.rxcount = 0;
                    self.msgsize = None;
                    return Ok(MessageEnvelope::new(
                        TcpMessageKind::from_id(msg_type),
                        payload,
                    ));
                }
            }
        }
    }
}

/// High-level message identifier for TCP traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpMessageKind {
    /// Server's initial Version message.
    Version,
    /// UDP voice packets tunneled over TCP.
    UdpTunnel,
    /// Authentication payload containing username, password, and tokens.
    Authenticate,
    /// Server rejected the connection attempt.
    Reject,
    /// Server synchronization payload delivered post-authentication.
    ServerSync,
    /// Ping/Pong keepalive message.
    Ping,
    /// Cryptographic setup for establishing the UDP tunnel.
    CryptSetup,
    /// Channel removal notification.
    ChannelRemove,
    /// Channel state update.
    ChannelState,
    /// User removal notification.
    UserRemove,
    /// User state update.
    UserState,
    /// Text message.
    TextMessage,
    /// Permission denied response.
    PermissionDenied,
    /// Codec version negotiation.
    CodecVersion,
    /// Voice target registration for whisper/shout.
    VoiceTarget,
    PermissionQuery,
    /// Server configuration limits sent after ServerSync.
    ServerConfig,
    RequestBlob,
    ContextActionModify,
    ContextAction,
    QueryUsers,
    Acl,
    BanList,
    UserStats,
    UserList,
    SuggestConfig,
    PluginDataTransmission,
    /// Any message that does not yet have an explicit mapping.
    Unknown(u16),
}

impl TcpMessageKind {
    /// Construct a message kind from its wire identifier.
    pub fn from_id(value: u16) -> Self {
        match value {
            0 => TcpMessageKind::Version,
            1 => TcpMessageKind::UdpTunnel,
            2 => TcpMessageKind::Authenticate,
            3 => TcpMessageKind::Ping,
            4 => TcpMessageKind::Reject,
            5 => TcpMessageKind::ServerSync,
            6 => TcpMessageKind::ChannelRemove,
            7 => TcpMessageKind::ChannelState,
            8 => TcpMessageKind::UserRemove,
            9 => TcpMessageKind::UserState,
            11 => TcpMessageKind::TextMessage,
            12 => TcpMessageKind::PermissionDenied,
            21 => TcpMessageKind::CodecVersion,
            15 => TcpMessageKind::CryptSetup,
            19 => TcpMessageKind::VoiceTarget,
            20 => TcpMessageKind::PermissionQuery,
            24 => TcpMessageKind::ServerConfig,
            23 => TcpMessageKind::RequestBlob,
            16 => TcpMessageKind::ContextActionModify,
            17 => TcpMessageKind::ContextAction,
            14 => TcpMessageKind::QueryUsers,
            13 => TcpMessageKind::Acl,
            10 => TcpMessageKind::BanList,
            22 => TcpMessageKind::UserStats,
            18 => TcpMessageKind::UserList,
            25 => TcpMessageKind::SuggestConfig,
            26 => TcpMessageKind::PluginDataTransmission,
            other => TcpMessageKind::Unknown(other),
        }
    }

    /// Return the numeric identifier associated with this message kind.
    pub fn as_id(self) -> u16 {
        match self {
            TcpMessageKind::Version => 0,
            TcpMessageKind::UdpTunnel => 1,
            TcpMessageKind::Authenticate => 2,
            TcpMessageKind::Ping => 3,
            TcpMessageKind::Reject => 4,
            TcpMessageKind::ServerSync => 5,
            TcpMessageKind::ChannelRemove => 6,
            TcpMessageKind::ChannelState => 7,
            TcpMessageKind::UserRemove => 8,
            TcpMessageKind::UserState => 9,
            TcpMessageKind::TextMessage => 11,
            TcpMessageKind::PermissionDenied => 12,
            TcpMessageKind::CodecVersion => 21,
            TcpMessageKind::CryptSetup => 15,
            TcpMessageKind::VoiceTarget => 19,
            TcpMessageKind::PermissionQuery => 20,
            TcpMessageKind::ServerConfig => 24,
            TcpMessageKind::RequestBlob => 23,
            TcpMessageKind::ContextActionModify => 16,
            TcpMessageKind::ContextAction => 17,
            TcpMessageKind::QueryUsers => 14,
            TcpMessageKind::Acl => 13,
            TcpMessageKind::BanList => 10,
            TcpMessageKind::UserStats => 22,
            TcpMessageKind::UserList => 18,
            TcpMessageKind::SuggestConfig => 25,
            TcpMessageKind::PluginDataTransmission => 26,
            TcpMessageKind::Unknown(value) => value,
        }
    }
}

/// Placeholder for the eventual strongly typed message abstraction.
#[derive(Debug, Clone)]
pub struct MessageEnvelope {
    /// Message identifier.
    pub kind: TcpMessageKind,
    /// Serialized protobuf payload.
    pub payload: Vec<u8>,
}

impl MessageEnvelope {
    /// Build an envelope from raw parts.
    pub fn new(kind: TcpMessageKind, payload: Vec<u8>) -> Self {
        Self { kind, payload }
    }

    /// Build an envelope from a protobuf message.
    pub fn try_from_message<M: Message>(
        kind: TcpMessageKind,
        message: &M,
    ) -> Result<Self, EncodeError> {
        let mut payload = Vec::new();
        message.encode(&mut payload)?;
        Ok(Self { kind, payload })
    }

    /// Attempt to decode the payload as a Version message.
    pub fn decode_version(&self) -> Option<Version> {
        if self.kind != TcpMessageKind::Version {
            return None;
        }
        Version::decode(self.payload.as_slice()).ok()
    }

    /// Serialize the message envelope to the provided async writer.
    pub async fn write_to<W>(&self, writer: &mut W) -> Result<(), std::io::Error>
    where
        W: AsyncWrite + Unpin,
    {
        let id = self.kind.as_id();
        self.validate_size()?;
        let length = self.payload.len() as u32;

        let mut header = [0u8; TCP_PREAMBLE_SIZE];
        header[..2].copy_from_slice(&id.to_be_bytes());
        header[2..].copy_from_slice(&length.to_be_bytes());

        writer.write_all(&header).await?;
        writer.write_all(&self.payload).await?;

        Ok(())
    }

    pub(crate) fn validate_size(&self) -> io::Result<()> {
        if self.payload.len() > MAX_TCP_FRAME_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "control payload exceeds 0x7fffff bytes",
            ));
        }
        Ok(())
    }

    /// Serialize a bounded envelope into a contiguous byte buffer.
    pub fn to_bytes(&self) -> io::Result<Vec<u8>> {
        self.validate_size()?;
        let mut bytes = Vec::with_capacity(TCP_PREAMBLE_SIZE + self.payload.len());
        bytes.extend_from_slice(&self.kind.as_id().to_be_bytes());
        bytes.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&self.payload);
        Ok(bytes)
    }
}

fn payload_length(header: &[u8]) -> io::Result<usize> {
    let length = u32::from_be_bytes([header[2], header[3], header[4], header[5]]) as usize;
    if length > MAX_TCP_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame too large: {length} bytes"),
        ));
    }
    Ok(length)
}

/// Read a single message from the wire using the standard Mumble framing.
pub async fn read_envelope<R>(reader: &mut R) -> Result<MessageEnvelope, std::io::Error>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; TCP_PREAMBLE_SIZE];
    reader.read_exact(&mut header).await?;

    let msg_type = u16::from_be_bytes([header[0], header[1]]);
    let length = payload_length(&header)?;
    let mut payload = vec![0u8; length];
    reader.read_exact(&mut payload).await?;

    Ok(MessageEnvelope::new(
        TcpMessageKind::from_id(msg_type),
        payload,
    ))
}

/// Fully typed representation of a TCP control message.
#[derive(Debug, Clone)]
pub enum MumbleMessage {
    Version(Version),
    /// Raw UDP datagram bytes tunneled over the TCP connection.
    ///
    /// In practice, this is the same ciphertext datagram the client would send over UDP:
    /// `ivbyte || tag(3) || encrypted_payload(...)`.
    UdpTunnel(Vec<u8>),
    Authenticate(Authenticate),
    Reject(Reject),
    ServerSync(ServerSync),
    Ping(Ping),
    CryptSetup(CryptSetup),
    ChannelRemove(ChannelRemove),
    ChannelState(ChannelState),
    UserRemove(UserRemove),
    UserState(UserState),
    TextMessage(TextMessage),
    PermissionDenied(crate::proto::mumble::PermissionDenied),
    CodecVersion(CodecVersion),
    VoiceTarget(VoiceTarget),
    PermissionQuery(crate::proto::mumble::PermissionQuery),
    ServerConfig(ServerConfig),
    RequestBlob(crate::proto::mumble::RequestBlob),
    ContextActionModify(crate::proto::mumble::ContextActionModify),
    ContextAction(crate::proto::mumble::ContextAction),
    QueryUsers(crate::proto::mumble::QueryUsers),
    Acl(crate::proto::mumble::Acl),
    BanList(crate::proto::mumble::BanList),
    UserStats(crate::proto::mumble::UserStats),
    UserList(crate::proto::mumble::UserList),
    SuggestConfig(crate::proto::mumble::SuggestConfig),
    PluginDataTransmission(crate::proto::mumble::PluginDataTransmission),
    /// Message type not yet modeled by this enum.
    Unknown(MessageEnvelope),
}

impl MumbleMessage {
    /// Return the message identifier corresponding to this variant.
    pub fn kind(&self) -> TcpMessageKind {
        match self {
            MumbleMessage::Version(_) => TcpMessageKind::Version,
            MumbleMessage::UdpTunnel(_) => TcpMessageKind::UdpTunnel,
            MumbleMessage::Authenticate(_) => TcpMessageKind::Authenticate,
            MumbleMessage::Reject(_) => TcpMessageKind::Reject,
            MumbleMessage::ServerSync(_) => TcpMessageKind::ServerSync,
            MumbleMessage::Ping(_) => TcpMessageKind::Ping,
            MumbleMessage::ChannelRemove(_) => TcpMessageKind::ChannelRemove,
            MumbleMessage::ChannelState(_) => TcpMessageKind::ChannelState,
            MumbleMessage::UserRemove(_) => TcpMessageKind::UserRemove,
            MumbleMessage::UserState(_) => TcpMessageKind::UserState,
            MumbleMessage::TextMessage(_) => TcpMessageKind::TextMessage,
            MumbleMessage::PermissionDenied(_) => TcpMessageKind::PermissionDenied,
            MumbleMessage::CryptSetup(_) => TcpMessageKind::CryptSetup,
            MumbleMessage::CodecVersion(_) => TcpMessageKind::CodecVersion,
            MumbleMessage::PermissionQuery(_) => TcpMessageKind::PermissionQuery,
            MumbleMessage::VoiceTarget(_) => TcpMessageKind::VoiceTarget,
            MumbleMessage::RequestBlob(_) => TcpMessageKind::RequestBlob,
            MumbleMessage::ContextActionModify(_) => TcpMessageKind::ContextActionModify,
            MumbleMessage::ContextAction(_) => TcpMessageKind::ContextAction,
            MumbleMessage::QueryUsers(_) => TcpMessageKind::QueryUsers,
            MumbleMessage::Acl(_) => TcpMessageKind::Acl,
            MumbleMessage::BanList(_) => TcpMessageKind::BanList,
            MumbleMessage::UserStats(_) => TcpMessageKind::UserStats,
            MumbleMessage::UserList(_) => TcpMessageKind::UserList,
            MumbleMessage::SuggestConfig(_) => TcpMessageKind::SuggestConfig,
            MumbleMessage::PluginDataTransmission(_) => TcpMessageKind::PluginDataTransmission,
            MumbleMessage::ServerConfig(_) => TcpMessageKind::ServerConfig,
            MumbleMessage::Unknown(envelope) => envelope.kind,
        }
    }

    /// Convert the message into a framed envelope ready to send on the wire.
    pub fn encode(&self) -> Result<MessageEnvelope, EncodeError> {
        match self {
            MumbleMessage::Version(msg) => MessageEnvelope::try_from_message(self.kind(), msg),
            // UDPTunnel is sent as a raw payload in practice.
            MumbleMessage::UdpTunnel(bytes) => Ok(MessageEnvelope::new(self.kind(), bytes.clone())),
            MumbleMessage::Authenticate(msg) => MessageEnvelope::try_from_message(self.kind(), msg),
            MumbleMessage::Reject(msg) => MessageEnvelope::try_from_message(self.kind(), msg),
            MumbleMessage::ServerSync(msg) => MessageEnvelope::try_from_message(self.kind(), msg),
            MumbleMessage::Ping(msg) => MessageEnvelope::try_from_message(self.kind(), msg),
            MumbleMessage::CryptSetup(msg) => MessageEnvelope::try_from_message(self.kind(), msg),
            MumbleMessage::ChannelRemove(msg) => {
                MessageEnvelope::try_from_message(self.kind(), msg)
            }
            MumbleMessage::ChannelState(msg) => MessageEnvelope::try_from_message(self.kind(), msg),
            MumbleMessage::UserRemove(msg) => MessageEnvelope::try_from_message(self.kind(), msg),
            MumbleMessage::UserState(msg) => MessageEnvelope::try_from_message(self.kind(), msg),
            MumbleMessage::TextMessage(msg) => MessageEnvelope::try_from_message(self.kind(), msg),
            MumbleMessage::PermissionDenied(msg) => {
                MessageEnvelope::try_from_message(self.kind(), msg)
            }
            MumbleMessage::CodecVersion(msg) => MessageEnvelope::try_from_message(self.kind(), msg),
            MumbleMessage::PermissionQuery(msg) => {
                MessageEnvelope::try_from_message(self.kind(), msg)
            }
            MumbleMessage::VoiceTarget(msg) => MessageEnvelope::try_from_message(self.kind(), msg),
            MumbleMessage::RequestBlob(msg) => MessageEnvelope::try_from_message(self.kind(), msg),
            MumbleMessage::ContextActionModify(msg) => {
                MessageEnvelope::try_from_message(self.kind(), msg)
            }
            MumbleMessage::ContextAction(msg) => {
                MessageEnvelope::try_from_message(self.kind(), msg)
            }
            MumbleMessage::QueryUsers(msg) => MessageEnvelope::try_from_message(self.kind(), msg),
            MumbleMessage::Acl(msg) => MessageEnvelope::try_from_message(self.kind(), msg),
            MumbleMessage::BanList(msg) => MessageEnvelope::try_from_message(self.kind(), msg),
            MumbleMessage::UserStats(msg) => MessageEnvelope::try_from_message(self.kind(), msg),
            MumbleMessage::UserList(msg) => MessageEnvelope::try_from_message(self.kind(), msg),
            MumbleMessage::SuggestConfig(msg) => {
                MessageEnvelope::try_from_message(self.kind(), msg)
            }
            MumbleMessage::PluginDataTransmission(msg) => {
                MessageEnvelope::try_from_message(self.kind(), msg)
            }
            MumbleMessage::ServerConfig(msg) => MessageEnvelope::try_from_message(self.kind(), msg),
            MumbleMessage::Unknown(envelope) => Ok(envelope.clone()),
        }
    }
}

/// Errors that can occur while decoding a `MessageEnvelope` into a `MumbleMessage`.
#[derive(Debug, Error)]
pub enum MessageDecodeError {
    /// Protobuf decoding failed for the given message type.
    #[error("failed to decode {kind:?}: {source}")]
    Decode {
        /// Message identifier that failed to decode.
        kind: TcpMessageKind,
        /// Underlying protobuf decode error.
        #[source]
        source: prost::DecodeError,
    },
}

impl TryFrom<MessageEnvelope> for MumbleMessage {
    type Error = MessageDecodeError;

    fn try_from(envelope: MessageEnvelope) -> Result<Self, Self::Error> {
        let result = match envelope.kind {
            TcpMessageKind::Version => Version::decode(envelope.payload.as_slice())
                .map(MumbleMessage::Version)
                .map_err(|source| MessageDecodeError::Decode {
                    kind: TcpMessageKind::Version,
                    source,
                })?,
            TcpMessageKind::UdpTunnel => MumbleMessage::UdpTunnel(envelope.payload),
            TcpMessageKind::Authenticate => Authenticate::decode(envelope.payload.as_slice())
                .map(MumbleMessage::Authenticate)
                .map_err(|source| MessageDecodeError::Decode {
                    kind: TcpMessageKind::Authenticate,
                    source,
                })?,
            TcpMessageKind::Reject => Reject::decode(envelope.payload.as_slice())
                .map(MumbleMessage::Reject)
                .map_err(|source| MessageDecodeError::Decode {
                    kind: TcpMessageKind::Reject,
                    source,
                })?,
            TcpMessageKind::ServerSync => ServerSync::decode(envelope.payload.as_slice())
                .map(MumbleMessage::ServerSync)
                .map_err(|source| MessageDecodeError::Decode {
                    kind: TcpMessageKind::ServerSync,
                    source,
                })?,
            TcpMessageKind::Ping => Ping::decode(envelope.payload.as_slice())
                .map(MumbleMessage::Ping)
                .map_err(|source| MessageDecodeError::Decode {
                    kind: TcpMessageKind::Ping,
                    source,
                })?,
            TcpMessageKind::CryptSetup => CryptSetup::decode(envelope.payload.as_slice())
                .map(MumbleMessage::CryptSetup)
                .map_err(|source| MessageDecodeError::Decode {
                    kind: TcpMessageKind::CryptSetup,
                    source,
                })?,
            TcpMessageKind::CodecVersion => CodecVersion::decode(envelope.payload.as_slice())
                .map(MumbleMessage::CodecVersion)
                .map_err(|source| MessageDecodeError::Decode {
                    kind: TcpMessageKind::CodecVersion,
                    source,
                })?,
            TcpMessageKind::ChannelRemove => ChannelRemove::decode(envelope.payload.as_slice())
                .map(MumbleMessage::ChannelRemove)
                .map_err(|source| MessageDecodeError::Decode {
                    kind: TcpMessageKind::ChannelRemove,
                    source,
                })?,
            TcpMessageKind::ChannelState => ChannelState::decode(envelope.payload.as_slice())
                .map(MumbleMessage::ChannelState)
                .map_err(|source| MessageDecodeError::Decode {
                    kind: TcpMessageKind::ChannelState,
                    source,
                })?,
            TcpMessageKind::UserRemove => UserRemove::decode(envelope.payload.as_slice())
                .map(MumbleMessage::UserRemove)
                .map_err(|source| MessageDecodeError::Decode {
                    kind: TcpMessageKind::UserRemove,
                    source,
                })?,
            TcpMessageKind::UserState => UserState::decode(envelope.payload.as_slice())
                .map(MumbleMessage::UserState)
                .map_err(|source| MessageDecodeError::Decode {
                    kind: TcpMessageKind::UserState,
                    source,
                })?,
            TcpMessageKind::TextMessage => TextMessage::decode(envelope.payload.as_slice())
                .map(MumbleMessage::TextMessage)
                .map_err(|source| MessageDecodeError::Decode {
                    kind: TcpMessageKind::TextMessage,
                    source,
                })?,
            TcpMessageKind::PermissionDenied => {
                PermissionDenied::decode(envelope.payload.as_slice())
                    .map(MumbleMessage::PermissionDenied)
                    .map_err(|source| MessageDecodeError::Decode {
                        kind: TcpMessageKind::PermissionDenied,
                        source,
                    })?
            }
            TcpMessageKind::PermissionQuery => {
                crate::proto::mumble::PermissionQuery::decode(envelope.payload.as_slice())
                    .map(MumbleMessage::PermissionQuery)
                    .map_err(|source| MessageDecodeError::Decode {
                        kind: TcpMessageKind::PermissionQuery,
                        source,
                    })?
            }
            TcpMessageKind::VoiceTarget => VoiceTarget::decode(envelope.payload.as_slice())
                .map(MumbleMessage::VoiceTarget)
                .map_err(|source| MessageDecodeError::Decode {
                    kind: TcpMessageKind::VoiceTarget,
                    source,
                })?,
            TcpMessageKind::RequestBlob => {
                crate::proto::mumble::RequestBlob::decode(envelope.payload.as_slice())
                    .map(MumbleMessage::RequestBlob)
                    .map_err(|source| MessageDecodeError::Decode {
                        kind: TcpMessageKind::RequestBlob,
                        source,
                    })?
            }
            TcpMessageKind::ContextActionModify => {
                crate::proto::mumble::ContextActionModify::decode(envelope.payload.as_slice())
                    .map(MumbleMessage::ContextActionModify)
                    .map_err(|source| MessageDecodeError::Decode {
                        kind: TcpMessageKind::ContextActionModify,
                        source,
                    })?
            }
            TcpMessageKind::ContextAction => {
                crate::proto::mumble::ContextAction::decode(envelope.payload.as_slice())
                    .map(MumbleMessage::ContextAction)
                    .map_err(|source| MessageDecodeError::Decode {
                        kind: TcpMessageKind::ContextAction,
                        source,
                    })?
            }
            TcpMessageKind::QueryUsers => {
                crate::proto::mumble::QueryUsers::decode(envelope.payload.as_slice())
                    .map(MumbleMessage::QueryUsers)
                    .map_err(|source| MessageDecodeError::Decode {
                        kind: TcpMessageKind::QueryUsers,
                        source,
                    })?
            }
            TcpMessageKind::Acl => crate::proto::mumble::Acl::decode(envelope.payload.as_slice())
                .map(MumbleMessage::Acl)
                .map_err(|source| MessageDecodeError::Decode {
                    kind: TcpMessageKind::Acl,
                    source,
                })?,
            TcpMessageKind::BanList => {
                crate::proto::mumble::BanList::decode(envelope.payload.as_slice())
                    .map(MumbleMessage::BanList)
                    .map_err(|source| MessageDecodeError::Decode {
                        kind: TcpMessageKind::BanList,
                        source,
                    })?
            }
            TcpMessageKind::UserStats => {
                crate::proto::mumble::UserStats::decode(envelope.payload.as_slice())
                    .map(MumbleMessage::UserStats)
                    .map_err(|source| MessageDecodeError::Decode {
                        kind: TcpMessageKind::UserStats,
                        source,
                    })?
            }
            TcpMessageKind::UserList => {
                crate::proto::mumble::UserList::decode(envelope.payload.as_slice())
                    .map(MumbleMessage::UserList)
                    .map_err(|source| MessageDecodeError::Decode {
                        kind: TcpMessageKind::UserList,
                        source,
                    })?
            }
            TcpMessageKind::SuggestConfig => {
                crate::proto::mumble::SuggestConfig::decode(envelope.payload.as_slice())
                    .map(MumbleMessage::SuggestConfig)
                    .map_err(|source| MessageDecodeError::Decode {
                        kind: TcpMessageKind::SuggestConfig,
                        source,
                    })?
            }
            TcpMessageKind::PluginDataTransmission => {
                crate::proto::mumble::PluginDataTransmission::decode(envelope.payload.as_slice())
                    .map(MumbleMessage::PluginDataTransmission)
                    .map_err(|source| MessageDecodeError::Decode {
                        kind: TcpMessageKind::PluginDataTransmission,
                        source,
                    })?
            }
            TcpMessageKind::ServerConfig => ServerConfig::decode(envelope.payload.as_slice())
                .map(MumbleMessage::ServerConfig)
                .map_err(|source| MessageDecodeError::Decode {
                    kind: TcpMessageKind::ServerConfig,
                    source,
                })?,
            TcpMessageKind::Unknown(_) => MumbleMessage::Unknown(envelope),
        };
        Ok(result)
    }
}

/// Encode and write a typed message to the provided writer.
pub async fn write_message<W>(writer: &mut W, message: &MumbleMessage) -> Result<(), std::io::Error>
where
    W: AsyncWrite + Unpin,
{
    let envelope = message
        .encode()
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    envelope.write_to(writer).await
}

impl crate::proto::mumble::PluginDataTransmission {
    pub(crate) fn valid_content(&self) -> bool {
        self.data_id
            .as_ref()
            .is_some_and(|id| !id.is_empty() && id.len() <= 100)
            && self
                .data
                .as_ref()
                .is_some_and(|bytes| !bytes.is_empty() && bytes.len() <= 1024)
    }
    pub(crate) fn valid_request(&self) -> bool {
        self.valid_content() && (1..=64).contains(&self.receiver_sessions.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncWriteExt};

    #[test]
    fn extension_presence() {
        use crate::proto::mumble::{user_stats::RollingStats, UserStats};
        for code in [NO_NEW_CONNECTIONS, 12345] {
            let msg = MumbleMessage::Reject(Reject {
                r#type: Some(code),
                reason: None,
            });
            assert!(
                matches!(MumbleMessage::try_from(msg.encode().unwrap()).unwrap(),MumbleMessage::Reject(r) if r.r#type==Some(code))
            );
        }
        let baseline = UserRemove {
            session: 7,
            ban: Some(true),
            ..Default::default()
        }
        .encode_to_vec();
        assert_eq!(
            BanSelectors::decode(&baseline[..]).unwrap(),
            BanSelectors::default()
        );
        let selectors = BanSelectors {
            ban_ip: Some(false),
            ban_certificate: Some(true),
        };
        let request = selectors.request(7, None).unwrap().encode().unwrap();
        assert_eq!(UserRemove::decode(&request.payload[..]).unwrap().ban, None);
        assert_eq!(
            BanSelectors::decode(&request.payload[..]).unwrap(),
            selectors
        );
        for rolling_stats in [
            None,
            Some(RollingStats {
                time_window: Some(30),
                from_client: Some(Default::default()),
                ..Default::default()
            }),
        ] {
            let msg = MumbleMessage::UserStats(UserStats {
                rolling_stats,
                ..Default::default()
            });
            assert!(
                matches!(MumbleMessage::try_from(msg.encode().unwrap()).unwrap(),MumbleMessage::UserStats(stats) if stats.rolling_stats==rolling_stats)
            );
        }
    }

    #[tokio::test]
    async fn both_decoders_and_writer_enforce_payload_boundary() {
        let kind = TcpMessageKind::Unknown(65535);
        let mut frame = MessageEnvelope::new(kind, vec![42; 0x7fffff]);
        let mut bytes = Vec::new();
        frame.write_to(&mut bytes).await.unwrap();
        assert_eq!(
            read_envelope(&mut bytes.as_slice())
                .await
                .unwrap()
                .payload
                .len(),
            0x7fffff
        );
        assert_eq!(
            TcpFrameDecoder::new()
                .read_next(&mut bytes.as_slice())
                .await
                .unwrap()
                .payload,
            frame.payload
        );
        frame.payload.push(1);
        bytes.clear();
        assert!(frame.write_to(&mut bytes).await.is_err());
        assert!(bytes.is_empty());
        for (wire, kind) in [
            (&[0, 1, 0, 128, 0, 0][..], io::ErrorKind::InvalidData),
            (&[0, 1, 0][..], io::ErrorKind::UnexpectedEof),
            (&[0, 1, 0, 0, 0, 2, 1][..], io::ErrorKind::UnexpectedEof),
        ] {
            assert_eq!(
                read_envelope(&mut &wire[..]).await.unwrap_err().kind(),
                kind
            );
            assert_eq!(
                TcpFrameDecoder::new()
                    .read_next(&mut &wire[..])
                    .await
                    .unwrap_err()
                    .kind(),
                kind
            );
        }
    }

    fn golden_version_message() -> Version {
        Version {
            version_v1: Some(1),
            release: Some("rs".into()),
            ..Default::default()
        }
    }

    #[test]
    fn decode_version_payload() {
        let version = Version {
            version_v1: Some(0x0105_00ff),
            release: Some("mumble-rs".into()),
            ..Default::default()
        };

        let envelope = MessageEnvelope::try_from_message(TcpMessageKind::Version, &version)
            .expect("encoding should succeed");
        let decoded = envelope.decode_version().expect("should parse version");

        assert_eq!(decoded.release.as_deref(), Some("mumble-rs"));
    }

    #[tokio::test]
    async fn write_and_read_roundtrip() {
        let (mut tx, mut rx) = duplex(64);

        let version = Version {
            version_v1: Some(0x0105_0001),
            ..Default::default()
        };

        let envelope = MessageEnvelope::try_from_message(TcpMessageKind::Version, &version)
            .expect("encoding should succeed");
        let expected_payload = envelope.payload.clone();
        envelope.write_to(&mut tx).await.unwrap();

        let received = super::read_envelope(&mut rx).await.unwrap();
        assert_eq!(received.kind, TcpMessageKind::Version);
        assert_eq!(received.payload, expected_payload);
    }

    #[test]
    fn envelope_to_bytes_produces_expected_header() {
        let version = golden_version_message();
        let envelope =
            MessageEnvelope::try_from_message(TcpMessageKind::Version, &version).unwrap();
        let bytes = envelope.to_bytes().unwrap();

        assert_eq!(
            bytes,
            vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x08, 0x01, 0x12, 0x02, 0x72, 0x73]
        );
    }

    #[test]
    fn message_try_from_envelope_handles_unknown() {
        let envelope = MessageEnvelope::new(TcpMessageKind::Unknown(42), vec![1, 2, 3]);
        let message = MumbleMessage::try_from(envelope.clone()).unwrap();
        match message {
            MumbleMessage::Unknown(inner) => {
                assert_eq!(inner.kind, TcpMessageKind::Unknown(42));
                assert_eq!(inner.payload, vec![1, 2, 3]);
            }
            other => panic!("unexpected variant {other:?}"),
        }
    }

    #[test]
    fn message_roundtrip_encoding() {
        let version = golden_version_message();
        let message = MumbleMessage::Version(version.clone());
        let envelope = message.encode().unwrap();
        let decoded = MumbleMessage::try_from(envelope).unwrap();
        match decoded {
            MumbleMessage::Version(decoded_version) => assert_eq!(decoded_version, version),
            _ => panic!("expected Version message"),
        }
    }

    #[tokio::test]
    async fn read_envelope_rejects_oversize() {
        let (mut tx, mut rx) = duplex(64);
        let kind = TcpMessageKind::Version.as_id();
        let length = (MAX_TCP_FRAME_SIZE + 1) as u32;
        let mut header = [0u8; TCP_PREAMBLE_SIZE];
        header[..2].copy_from_slice(&kind.to_be_bytes());
        header[2..].copy_from_slice(&length.to_be_bytes());
        tx.write_all(&header).await.unwrap();

        let err = super::read_envelope(&mut rx).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn voice_target_kind_roundtrips_as_id_19() {
        let kind = TcpMessageKind::VoiceTarget;
        assert_eq!(kind.as_id(), 19);
        assert_eq!(TcpMessageKind::from_id(19), TcpMessageKind::VoiceTarget);
    }

    #[test]
    fn voice_target_message_roundtrip() {
        use crate::proto::mumble::voice_target::Target;
        use crate::proto::mumble::VoiceTarget;

        let vt = VoiceTarget {
            id: Some(5),
            targets: vec![
                Target {
                    session: vec![10, 20],
                    channel_id: None,
                    group: None,
                    links: None,
                    children: None,
                },
                Target {
                    session: vec![],
                    channel_id: Some(3),
                    group: None,
                    links: Some(true),
                    children: Some(true),
                },
            ],
        };

        let message = MumbleMessage::VoiceTarget(vt.clone());
        assert_eq!(message.kind(), TcpMessageKind::VoiceTarget);

        let envelope = message.encode().unwrap();
        assert_eq!(envelope.kind, TcpMessageKind::VoiceTarget);

        let decoded = MumbleMessage::try_from(envelope).unwrap();
        match decoded {
            MumbleMessage::VoiceTarget(decoded_vt) => {
                assert_eq!(decoded_vt.id, Some(5));
                assert_eq!(decoded_vt.targets.len(), 2);
                assert_eq!(decoded_vt.targets[0].session, vec![10, 20]);
                assert_eq!(decoded_vt.targets[1].channel_id, Some(3));
                assert_eq!(decoded_vt.targets[1].links, Some(true));
                assert_eq!(decoded_vt.targets[1].children, Some(true));
            }
            other => panic!("expected VoiceTarget, got {other:?}"),
        }
    }

    #[test]
    fn server_config_kind_roundtrips_as_id_24() {
        let kind = TcpMessageKind::ServerConfig;
        assert_eq!(kind.as_id(), 24);
        assert_eq!(TcpMessageKind::from_id(24), TcpMessageKind::ServerConfig);
    }

    #[test]
    fn server_config_message_roundtrip() {
        use crate::proto::mumble::ServerConfig;

        let sc = ServerConfig {
            max_bandwidth: Some(72000),
            welcome_text: Some("Welcome".into()),
            allow_html: Some(true),
            message_length: Some(5000),
            image_message_length: Some(131072),
            max_users: Some(100),
            recording_allowed: Some(false),
        };

        let message = MumbleMessage::ServerConfig(sc.clone());
        assert_eq!(message.kind(), TcpMessageKind::ServerConfig);

        let envelope = message.encode().unwrap();
        assert_eq!(envelope.kind, TcpMessageKind::ServerConfig);

        let decoded = MumbleMessage::try_from(envelope).unwrap();
        match decoded {
            MumbleMessage::ServerConfig(decoded_sc) => {
                assert_eq!(decoded_sc.max_bandwidth, Some(72000));
                assert_eq!(decoded_sc.welcome_text, Some("Welcome".into()));
                assert_eq!(decoded_sc.allow_html, Some(true));
                assert_eq!(decoded_sc.message_length, Some(5000));
                assert_eq!(decoded_sc.image_message_length, Some(131072));
                assert_eq!(decoded_sc.max_users, Some(100));
                assert_eq!(decoded_sc.recording_allowed, Some(false));
            }
            other => panic!("expected ServerConfig, got {other:?}"),
        }
    }
}
