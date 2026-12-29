use std::convert::TryFrom;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use std::time::{Duration, SystemTime};

use prost::Message;

use tokio::io::AsyncWrite;
use tokio::net::TcpStream;
use tokio::sync::{broadcast, mpsc, watch, Mutex};
use tokio::task::JoinHandle;
use tokio::time::{interval, timeout};
use tokio_rustls::rustls::{
    self,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
    DigitallySignedStruct, SignatureScheme,
};
use tokio_rustls::{client::TlsStream, TlsConnector};

#[cfg(feature = "audio")]
use crate::audio::AudioPlaybackManager;
use crate::audio::VoicePacket;
use crate::error::MumbleError;
use crate::messages::{
    read_envelope, MessageDecodeError, MessageEnvelope, MumbleMessage, TcpFrameDecoder,
    TcpMessageKind,
};
use crate::proto::mumble::{
    Authenticate, ChannelRemove, ChannelState, CodecVersion, CryptSetup, PermissionDenied,
    TextMessage, UserRemove, UserState, Version,
};
use crate::state::VoiceRoute;
use crate::state::{ClientState, UdpState};
use crate::udp::UdpTunnel;

/// A state observation, never a delivery receipt or proof of causation.
#[derive(Debug, Clone, PartialEq)]
pub enum JoinOutcome {
    Observed,
    Refused(PermissionDenied),
    Indeterminate,
}

/// A locally accepted join. Dropping this handle does not cancel the request.
pub struct PendingJoin(tokio::sync::oneshot::Receiver<JoinOutcome>);
impl PendingJoin {
    /// Wait at most `limit` for an authoritative observation. A deadline,
    /// ambiguous refusal or loss of the control session is indeterminate.
    pub async fn wait(self, limit: Duration) -> JoinOutcome {
        timeout(limit, self.0)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(JoinOutcome::Indeterminate)
    }
}

type Observer = tokio::sync::oneshot::Sender<JoinOutcome>;
#[derive(Default)]
struct Joins {
    // Count even unobserved/expired submissions: a delayed refusal has no ID.
    rooms: std::collections::HashMap<u32, RoomWaiters>,
    moves: std::collections::HashSet<(u32, u32)>,
}
#[derive(Default)]
struct RoomWaiters {
    submitted: usize,
    observers: Vec<Observer>,
}
impl Joins {
    fn sent(&mut self, room: u32, observer: Option<Observer>) {
        let pending = self.rooms.entry(room).or_default();
        pending.submitted = pending.submitted.saturating_add(1);
        pending.observers.retain(|tx| !tx.is_closed());
        if let Some(tx) = observer {
            pending.observers.push(tx);
        }
    }
    fn observed(&mut self, room: u32) {
        if let Some(pending) = self.rooms.remove(&room) {
            for tx in pending.observers {
                let _ = tx.send(JoinOutcome::Observed);
            }
        }
    }
    fn denied(&mut self, session: u32, d: PermissionDenied) {
        use crate::proto::mumble::permission_denied::DenyType;
        let Some(room) = d.channel_id else { return };
        if let Some(subject) = d.session.filter(|id| *id != session) {
            self.moves.remove(&(subject, room));
            return;
        }
        // Some peers identify the caller rather than the subject. Until the
        // competing move resolves, only a roster observation is conclusive.
        if d.session != Some(session)
            || self.moves.iter().any(|&(_, dest)| dest == room)
            || !(d.permission == Some(4) || d.r#type == Some(DenyType::ChannelFull as i32))
        {
            return;
        }
        let Some(pending) = self.rooms.get_mut(&room) else {
            return;
        };
        if pending.submitted == 1 {
            if let Some(tx) = pending.observers.pop() {
                let _ = tx.send(JoinOutcome::Refused(d));
            }
            self.rooms.remove(&room);
        } else {
            // No protocol request ID: do not choose a winner among competing joins.
            pending.observers.clear();
            pending.submitted -= 1;
        }
    }
}

enum ConnectionCommand {
    Ping,
    Audio(VoicePacket),
    Message(MessageEnvelope, Option<Observer>),
}

#[derive(Clone, Debug)]
enum CryptUpdate {
    Full(UdpState),
    Request,
    Resync([u8; 16]),
}

#[derive(Clone, Copy)]
struct UdpOptions {
    target: Option<SocketAddr>,
    enable: bool,
}

/// Events emitted by the connection when new control messages arrive.
#[derive(Debug, Clone)]
pub enum MumbleEvent {
    Version(Version),
    ServerSync(crate::proto::mumble::ServerSync),
    Ping {
        message: crate::proto::mumble::Ping,
        round_trip_ms: Option<f64>,
    },
    /// Outbound path changed after a current echo or missed probes.
    VoiceRouteChanged(VoiceRoute),
    /// A current authenticated echo, not a speech acknowledgment.
    UdpPing(crate::proto::mumble_udp::Ping),
    /// Attributed voice received via either TLS or UDP.
    UdpAudio(crate::audio::VoicePacket),
    #[cfg(feature = "audio")]
    /// Jitter-buffered PCM chunk ready for playback.
    AudioChunk {
        session_id: u32,
        chunk: crate::audio::SoundChunk,
    },
    /// Codec negotiation message indicating server preferences.
    CodecVersion(CodecVersion),
    /// Server setup or directional recovery. Failed authenticated reception must
    /// be stale for five seconds; empty requests are rate limited to one per five seconds.
    CryptSetup(CryptSetup),
    ChannelState(ChannelState),
    ChannelRemove(ChannelRemove),
    UserState(UserState),
    UserRemove(UserRemove),
    TextMessage(TextMessage),
    PermissionDenied(PermissionDenied),
    PermissionQuery(crate::proto::mumble::PermissionQuery),
    ServerConfig(crate::proto::mumble::ServerConfig),
    ContextActionModify(crate::proto::mumble::ContextActionModify),
    PluginDataTransmission(crate::proto::mumble::PluginDataTransmission),
    QueryUsers(crate::proto::mumble::QueryUsers),
    Acl(crate::proto::mumble::Acl),
    BanList(crate::proto::mumble::BanList),
    UserStats(crate::proto::mumble::UserStats),
    UserList(crate::proto::mumble::UserList),
    SuggestConfig(crate::proto::mumble::SuggestConfig),
    /// Connection was lost or timed out.
    Disconnected {
        reason: String,
    },
    /// Connection was re-established after a disconnect.
    Reconnected,
    Other(MumbleMessage),
    Unknown(MessageEnvelope),
}

mod config;
pub use config::*;

/// Represents an async connection to a Mumble server.
pub struct MumbleConnection {
    config: ConnectionConfig,
    server_version: Option<Version>,
    shared_state: Arc<Mutex<ClientState>>,
    command_tx: Option<mpsc::Sender<ConnectionCommand>>,
    shutdown_tx: Option<watch::Sender<bool>>,
    connection_task: Option<JoinHandle<()>>,
    event_tx: broadcast::Sender<MumbleEvent>,
    udp_ready: Arc<tokio::sync::Notify>,
    #[cfg(feature = "audio")]
    audio_playback: Option<Arc<AudioPlaybackManager>>,
    attempted: bool,
    udp_target: Option<SocketAddr>,
}

impl MumbleConnection {
    /// Create a connection handle with the provided configuration.
    pub fn new(config: ConnectionConfig) -> Self {
        let state = ClientState::default();
        let (event_tx, _event_rx) = broadcast::channel(256);
        #[cfg(feature = "audio")]
        let playback = Some(Arc::new(AudioPlaybackManager::new()));
        Self {
            config,
            server_version: None,
            shared_state: Arc::new(Mutex::new(state)),
            command_tx: None,
            shutdown_tx: None,
            connection_task: None,
            event_tx,
            udp_ready: Arc::new(tokio::sync::Notify::new()),
            #[cfg(feature = "audio")]
            audio_playback: playback,
            attempted: false,
            udp_target: None,
        }
    }

    /// Verify TLS and complete login through ServerSync within one connection budget.
    pub async fn connect(&mut self) -> Result<(), MumbleError> {
        if self.config.ping_interval.is_zero()
            || self.config.pong_timeout <= self.config.ping_interval
        {
            return Err(MumbleError::InvalidConfig(
                "Ping interval must be positive and shorter than pong timeout".into(),
            ));
        }
        if self.config.reconnect {
            return Err(MumbleError::Unimplemented("automatic reconnect"));
        }

        if self.attempted {
            self.close().await?;
            self.shared_state = Arc::new(Mutex::new(ClientState::default()));
            self.event_tx = broadcast::channel(256).0;
            self.udp_ready = Arc::new(tokio::sync::Notify::new());
            #[cfg(feature = "audio")]
            {
                self.audio_playback = Some(Arc::new(AudioPlaybackManager::new()));
            }
        }
        self.attempted = true;
        let deadline = tokio::time::Instant::now()
            .checked_add(self.config.connect_timeout)
            .ok_or_else(|| MumbleError::InvalidConfig("connection timeout out of range".into()))?;
        let attempt = tokio::time::timeout_at(deadline, self.synchronize(deadline))
            .await
            .unwrap_or_else(|_| Err(startup_timeout()));
        match attempt {
            Ok(stream) => self.spawn_connection_task(stream).await,
            Err(error) => {
                self.server_version = None;
                self.udp_target = None;
                *self.shared_state.lock().await = ClientState::default();
                Err(error)
            }
        }
    }

    async fn synchronize(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Result<TlsStream<TcpStream>, MumbleError> {
        let server_name_str = self
            .config
            .tls_server_name
            .as_deref()
            .unwrap_or(&self.config.host);

        let server_name = ServerName::try_from(server_name_str.to_string())
            .map_err(|_| MumbleError::InvalidConfig("invalid TLS server name".into()))?;

        // Platform root discovery may block. Do not hold an open socket while it runs.
        let tls = ConnectionConfig {
            trust_roots: self.config.trust_roots.clone(),
            client_identity: self.config.client_identity.clone(),
            accept_invalid_certs: self.config.accept_invalid_certs,
            ..Default::default()
        };
        let connector = tokio::task::spawn_blocking(move || create_tls_connector(&tls))
            .await
            .map_err(|_| MumbleError::InvalidConfig("TLS setup failed".into()))??;
        let tcp_stream = TcpStream::connect((self.config.host.as_str(), self.config.port)).await?;
        tcp_stream.set_nodelay(true)?;
        self.udp_target = Some(tcp_stream.peer_addr()?);
        let mut tls_stream = connector
            .connect(server_name, tcp_stream)
            .await
            .map_err(startup_io)?;

        self.server_version = None;
        let mut root_seen = false;
        send_version(&mut tls_stream).await?;
        send_authenticate(&mut tls_stream, &self.config).await?;

        loop {
            // Ready reads may not yield to Tokio's timer when frames arrive continuously.
            if tokio::time::Instant::now() >= deadline {
                return Err(startup_timeout());
            }
            let envelope = read_envelope(&mut tls_stream).await.map_err(startup_io)?;
            let message = match MumbleMessage::try_from(envelope) {
                Ok(message) => message,
                Err(MessageDecodeError::Decode { kind, source }) => {
                    return Err(MumbleError::Protocol(format!(
                        "failed to decode {kind:?}: {source}"
                    )))
                }
            };

            match message {
                MumbleMessage::Version(version) => {
                    let _ = self.event_tx.send(MumbleEvent::Version(version.clone()));
                    if !crate::messages::modern(&version) {
                        return Err(MumbleError::Protocol(
                            "unsupported Mumble profile: need 1.5+".into(),
                        ));
                    }
                    self.server_version = Some(version);
                }
                MumbleMessage::ServerSync(sync) => {
                    let mut state = self.shared_state.lock().await;
                    if tokio::time::Instant::now() >= deadline {
                        return Err(startup_timeout());
                    }
                    let self_room = sync.session.and_then(|id| state.user_channel(id));
                    if !root_seen
                        || state
                            .channels
                            .lock()
                            .await
                            .get(self_room.ok_or_else(|| {
                                MumbleError::Protocol("ServerSync missing self".into())
                            })?)
                            .is_none()
                    {
                        return Err(MumbleError::Protocol(
                            "ServerSync missing root or membership channel".into(),
                        ));
                    }
                    state.modern = self.server_version.is_some();
                    state.is_connected = true;
                    state.session_id = sync.session;
                    state.max_bandwidth = sync.max_bandwidth;
                    state.welcome_text = sync.welcome_text.clone();
                    state.permissions = sync.permissions;
                    drop(state);
                    let _ = self.event_tx.send(MumbleEvent::ServerSync(sync.clone()));
                    break;
                }
                MumbleMessage::CryptSetup(setup) => {
                    let mut state = self.shared_state.lock().await;
                    update_udp_state_with_cryptsetup(&mut state, &setup);
                    let _ = self.event_tx.send(MumbleEvent::CryptSetup(setup));
                }
                MumbleMessage::CodecVersion(codec) => {
                    {
                        let mut state = self.shared_state.lock().await;
                        state.codec_version = Some(codec);
                    }
                    let _ = self.event_tx.send(MumbleEvent::CodecVersion(codec));
                }
                MumbleMessage::Reject(reject) => {
                    return Err(MumbleError::Rejected {
                        code: reject.r#type,
                        reason: reject.reason.unwrap_or_default(),
                    });
                }
                MumbleMessage::ChannelState(message) => {
                    root_seen |= message.channel_id == Some(0) && message.parent.is_none();
                    apply_channel_state_update(&self.shared_state, &message).await;
                    let _ = self.event_tx.send(MumbleEvent::ChannelState(message));
                }
                MumbleMessage::ChannelRemove(message) => {
                    apply_channel_remove_update(&self.shared_state, &message).await;
                    let _ = self.event_tx.send(MumbleEvent::ChannelRemove(message));
                }
                MumbleMessage::UserState(message) => {
                    {
                        let mut state = self.shared_state.lock().await;
                        apply_user_state_update(&mut state, &message);
                    }
                    let _ = self.event_tx.send(MumbleEvent::UserState(message));
                }
                MumbleMessage::UserRemove(message) => {
                    {
                        let mut state = self.shared_state.lock().await;
                        apply_user_remove_update(&mut state, &message);
                    }
                    let _ = self.event_tx.send(MumbleEvent::UserRemove(message));
                }
                MumbleMessage::TextMessage(message) => {
                    let _ = self.event_tx.send(MumbleEvent::TextMessage(message));
                }
                MumbleMessage::PermissionQuery(query) => {
                    let mut state = self.shared_state.lock().await;
                    if query.flush == Some(true) {
                        state.channel_permissions.clear();
                    }
                    if let (Some(id), Some(mask)) = (query.channel_id, query.permissions) {
                        state.channel_permissions.insert(id, mask);
                    }
                    let _ = self.event_tx.send(MumbleEvent::PermissionQuery(query));
                }
                MumbleMessage::PermissionDenied(message) => {
                    let _ = self.event_tx.send(MumbleEvent::PermissionDenied(message));
                }
                MumbleMessage::ServerConfig(sc) => {
                    let mut state = self.shared_state.lock().await;
                    state.merge_policy(&sc);
                    let _ = self.event_tx.send(MumbleEvent::ServerConfig(sc));
                }
                MumbleMessage::ContextActionModify(change) => {
                    apply_action(&self.shared_state, &self.event_tx, change).await
                }
                MumbleMessage::SuggestConfig(advice) => {
                    self.shared_state.lock().await.suggestions = Some(advice);
                    let _ = self.event_tx.send(MumbleEvent::SuggestConfig(advice));
                }
                MumbleMessage::Authenticate(_)
                | MumbleMessage::Ping(_)
                | MumbleMessage::UdpTunnel(_)
                | MumbleMessage::PluginDataTransmission(_)
                | MumbleMessage::ContextAction(_)
                | MumbleMessage::QueryUsers(_)
                | MumbleMessage::Acl(_)
                | MumbleMessage::BanList(_)
                | MumbleMessage::UserStats(_)
                | MumbleMessage::UserList(_)
                | MumbleMessage::RequestBlob(_)
                | MumbleMessage::VoiceTarget(_)
                | MumbleMessage::Unknown(_) => {
                    // Ignore other handshake-time messages for now.
                }
            }
        }

        Ok(tls_stream)
    }

    /// Finish the current session and wait until transport and media tasks stop.
    pub async fn close(&mut self) -> Result<(), MumbleError> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        self.command_tx = None;
        if let Some(handle) = self.connection_task.as_mut() {
            handle
                .await
                .map_err(|_| MumbleError::ConnectionLost("control task failed"))?;
        }
        self.connection_task = None;
        self.server_version = None;
        self.udp_target = None;
        Ok(())
    }

    /// Finish the old session and attempt a new login. Subscribe again after retry.
    pub async fn reconnect(&mut self) -> Result<(), MumbleError> {
        self.close().await?;
        self.connect().await
    }

    /// Return the connection configuration.
    pub fn config(&self) -> &ConnectionConfig {
        &self.config
    }

    /// Send a message to the server.
    pub async fn send_message(
        &self,
        message: crate::messages::MumbleMessage,
    ) -> Result<(), MumbleError> {
        self.ensure_connected().await?;
        if matches!(&message,MumbleMessage::PluginDataTransmission(p) if !p.valid_request()) {
            return Err(MumbleError::Protocol(
                "invalid plugin data or audience".into(),
            ));
        }
        if let Some(policy) = &self.shared_state.lock().await.server_config {
            match &message {
                MumbleMessage::TextMessage(tm) => policy.check_text(&tm.message),
                MumbleMessage::UserState(us) => policy.check_user(us),
                MumbleMessage::ChannelState(ch) => ch
                    .description
                    .as_deref()
                    .map_or(Ok(()), |text| policy.check_blob(text)),
                _ => Ok(()),
            }
            .map_err(|reason| MumbleError::Protocol(reason.into()))?;
        }
        match message.kind().as_id() {
            21 => return Err(MumbleError::Protocol("CodecVersion is server-only".into())),
            1 if !self.shared_state.lock().await.opus_available() => {
                return Err(MumbleError::Protocol("modern Opus not negotiated".into()))
            }
            _ => {}
        }
        if let Some(tx) = &self.command_tx {
            let envelope = message
                .encode()
                .map_err(|e| MumbleError::Protocol(e.to_string()))?;
            envelope
                .validate_size()
                .map_err(|e| MumbleError::Protocol(e.to_string()))?;
            tx.send(ConnectionCommand::Message(envelope, None))
                .await
                .map_err(|_| MumbleError::ConnectionLost("failed to send command"))?;
            Ok(())
        } else {
            Err(MumbleError::ConnectionLost("not connected"))
        }
    }

    /// Request the effective mask; observe the PermissionQuery event for the result.
    pub async fn query_permissions(&self, id: u32) -> Result<(), MumbleError> {
        self.require_channel(id).await?;
        self.send_message(permission_request(id)).await
    }

    /// Replace all persistent access tokens; an empty list clears them.
    pub async fn replace_tokens(&self, tokens: Vec<String>) -> Result<(), MumbleError> {
        self.send_message(MumbleMessage::Authenticate(Authenticate {
            tokens,
            ..Default::default()
        }))
        .await
    }

    /// Request current profile or channel objects. Inspect the snapshot after the reply.
    pub async fn request_blobs(
        &self,
        request: crate::proto::mumble::RequestBlob,
    ) -> Result<(), MumbleError> {
        self.send_message(MumbleMessage::RequestBlob(request)).await
    }

    /// Replace a session-local whisper target (1..=30); an empty vector clears it.
    /// Success means queued, not acknowledged by the server.
    pub async fn set_voice_target(
        &self,
        id: u32,
        targets: Vec<crate::proto::mumble::voice_target::Target>,
    ) -> Result<(), MumbleError> {
        if !(1..=30).contains(&id) {
            return Err(MumbleError::Channel(
                "voice target must be 1 through 30".into(),
            ));
        }
        self.send_message(MumbleMessage::VoiceTarget(
            crate::proto::mumble::VoiceTarget {
                id: Some(id),
                targets,
            },
        ))
        .await
    }

    /// Subscribe without moving, update a gain, or unsubscribe with `None`.
    /// A zero adjustment resets the gain. Observe UserState or PermissionDenied.
    pub async fn set_listener(&self, channel: u32, gain: Option<f32>) -> Result<(), MumbleError> {
        self.require_channel(channel).await?;
        let mut delta = UserState::default();
        if let Some(value) = gain {
            if !value.is_finite() || value < 0. {
                return Err(MumbleError::Channel("invalid listener gain".into()));
            }
            delta.listening_channel_add.push(channel);
            delta.listening_volume_adjustment.push(
                crate::proto::mumble::user_state::VolumeAdjustment {
                    listening_channel: Some(channel),
                    volume_adjustment: Some(value),
                },
            );
        } else {
            delta.listening_channel_remove.push(channel);
        }
        self.send_message(MumbleMessage::UserState(delta)).await
    }

    /// Submit a join without waiting for a remote decision.
    pub async fn join_channel(&self, channel_id: u32) -> Result<(), MumbleError> {
        let id = self
            .shared_state
            .lock()
            .await
            .session_id
            .ok_or(MumbleError::Channel("not authenticated".into()))?;
        self.move_user_to_channel(id, channel_id).await
    }

    /// Return a local submission error or an observation handle. No command
    /// is queued when the current membership already satisfies the request.
    pub async fn submit_join(&self, channel_id: u32) -> Result<PendingJoin, MumbleError> {
        self.ensure_connected().await?;
        self.require_channel(channel_id).await?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let state = self.shared_state.lock().await;
        let session = state
            .session_id
            .ok_or(MumbleError::ConnectionLost("missing self"))?;
        if state.user_channel(session) == Some(channel_id) {
            let _ = tx.send(JoinOutcome::Observed);
            return Ok(PendingJoin(rx));
        }
        drop(state);
        let request = MumbleMessage::UserState(UserState {
            session: Some(session),
            channel_id: Some(channel_id),
            ..Default::default()
        });
        let envelope = request
            .encode()
            .map_err(|e| MumbleError::Protocol(e.to_string()))?;
        self.command_tx
            .as_ref()
            .ok_or(MumbleError::ConnectionLost("not connected"))?
            .send(ConnectionCommand::Message(envelope, Some(tx)))
            .await
            .map_err(|_| MumbleError::ConnectionLost("connection task stopped"))?;
        Ok(PendingJoin(rx))
    }

    async fn resolve_channel(state: &ClientState, name: &str) -> Result<u32, MumbleError> {
        state
            .channels
            .lock()
            .await
            .find_by_name(name)
            .map(|channel| channel.channel_id)
            .ok_or_else(|| MumbleError::Channel(format!("channel '{name}' missing or ambiguous")))
    }

    async fn require_channel(&self, id: u32) -> Result<(), MumbleError> {
        if self
            .shared_state
            .lock()
            .await
            .channels
            .lock()
            .await
            .get(id)
            .is_none()
        {
            return Err(MumbleError::Channel(format!("unknown channel {id}")));
        }
        Ok(())
    }

    /// Send a text message to a channel.
    pub async fn send_channel_message(
        &self,
        channel_id: u32,
        message: String,
    ) -> Result<(), MumbleError> {
        self.require_channel(channel_id).await?;
        let state = self.shared_state.lock().await;
        let text_message = state
            .channels
            .lock()
            .await
            .send_channel_message(channel_id, message);
        drop(state);
        self.send_message(crate::messages::MumbleMessage::TextMessage(text_message))
            .await
    }

    /// Send a private text message to a user.
    pub async fn send_private_message(
        &self,
        session_id: u32,
        message: String,
    ) -> Result<(), MumbleError> {
        let text_message = TextMessage {
            session: vec![session_id],
            message,
            ..Default::default()
        };
        self.send_message(crate::messages::MumbleMessage::TextMessage(text_message))
            .await
    }

    /// Mute a user by sending a UserState message.
    pub async fn mute_user(&self, session_id: u32) -> Result<(), MumbleError> {
        let user_state = UserState {
            session: Some(session_id),
            mute: Some(true),
            ..Default::default()
        };
        self.send_message(crate::messages::MumbleMessage::UserState(user_state))
            .await
    }

    /// Unmute a user by sending a UserState message.
    pub async fn unmute_user(&self, session_id: u32) -> Result<(), MumbleError> {
        let user_state = UserState {
            session: Some(session_id),
            mute: Some(false),
            ..Default::default()
        };
        self.send_message(crate::messages::MumbleMessage::UserState(user_state))
            .await
    }

    /// Deafen a user by sending a UserState message.
    pub async fn deafen_user(&self, session_id: u32) -> Result<(), MumbleError> {
        let user_state = UserState {
            session: Some(session_id),
            deaf: Some(true),
            ..Default::default()
        };
        self.send_message(crate::messages::MumbleMessage::UserState(user_state))
            .await
    }

    /// Undeafen a user by sending a UserState message.
    pub async fn undeafen_user(&self, session_id: u32) -> Result<(), MumbleError> {
        let user_state = UserState {
            session: Some(session_id),
            deaf: Some(false),
            ..Default::default()
        };
        self.send_message(crate::messages::MumbleMessage::UserState(user_state))
            .await
    }

    /// Move a user to a different channel by sending a UserState message.
    pub async fn move_user_to_channel(
        &self,
        session_id: u32,
        channel_id: u32,
    ) -> Result<(), MumbleError> {
        self.require_channel(channel_id).await?;
        let user_state = UserState {
            session: Some(session_id),
            channel_id: Some(channel_id),
            ..Default::default()
        };
        self.send_message(crate::messages::MumbleMessage::UserState(user_state))
            .await
    }

    /// Version message received from the server during connection setup.
    pub fn server_version(&self) -> Option<&Version> {
        self.server_version.as_ref()
    }

    /// Subscribe to the stream of Mumble events.
    pub fn subscribe_events(&self) -> broadcast::Receiver<MumbleEvent> {
        self.event_tx.subscribe()
    }

    /// Current snapshot of the server-provided state.
    pub async fn state(&self) -> ClientState {
        let guard = self.shared_state.lock().await;
        let mut snapshot = guard.clone();
        let channels = guard.channels.lock().await.clone();
        snapshot.channels = Arc::new(Mutex::new(channels));
        snapshot
    }

    /// Subscribe before copying state. Events may overlap the snapshot; after
    /// `RecvError::Lagged` repeat this call, without replaying prior commands.
    pub async fn snapshot_and_subscribe(&self) -> (ClientState, broadcast::Receiver<MumbleEvent>) {
        let receiver = self.subscribe_events();
        (self.state().await, receiver)
    }

    /// Last codec negotiation preferences announced by the server, if any.
    pub async fn codec_version(&self) -> Option<crate::proto::mumble::CodecVersion> {
        self.shared_state.lock().await.codec_version
    }

    /// Access the shared playback manager that buffers incoming voice audio.
    #[cfg(feature = "audio")]
    pub fn audio_playback(&self) -> Option<Arc<AudioPlaybackManager>> {
        self.audio_playback.clone()
    }

    /// Return the most recently received UDP handshake parameters, if any.
    pub async fn udp_state(&self) -> Option<UdpState> {
        self.shared_state.lock().await.udp.clone()
    }

    /// Wait for a protected echo of the latest one-second UDP probe.
    /// Local startup, tunneled replies and received speech are not proof.
    /// Three missed probes invalidate reachability without stopping probes.
    pub async fn wait_for_udp_ready(&self, timeout: Option<Duration>) -> Result<(), MumbleError> {
        if !self.config.enable_udp {
            return Err(MumbleError::InvalidConfig(
                "UDP support disabled in connection config".into(),
            ));
        }

        let notify = self.udp_ready.clone();
        let wait = async {
            loop {
                let notified = notify.notified();
                tokio::pin!(notified);

                let state = self.shared_state.lock().await;
                if !state.is_connected {
                    return Err(MumbleError::ConnectionLost("not connected"));
                }
                if state.udp_ready {
                    return Ok(());
                }
                drop(state);

                notified.await;
            }
        };

        match timeout {
            Some(limit) => tokio::time::timeout(limit, wait)
                .await
                .map_err(|_| MumbleError::Timeout("timed out waiting for UDP tunnel".into()))?,
            None => wait.await,
        }
    }

    /// Send a ping message immediately and update latency statistics.
    pub async fn send_ping(&mut self) -> Result<(), MumbleError> {
        self.ensure_connected().await?;
        if let Some(tx) = &self.command_tx {
            tx.send(ConnectionCommand::Ping)
                .await
                .map_err(|_| MumbleError::ConnectionLost("connection task stopped"))?
        } else {
            return Err(MumbleError::ConnectionLost("not connected"));
        }
        Ok(())
    }

    /// Queue a current Opus frame, not a delivery acknowledgment. TLS type 1
    /// is used until a matching UDP echo and after three consecutive missed
    /// one-second probes (within four seconds). A fresh echo restores UDP.
    /// Reconnection remains caller-controlled.
    pub async fn send_audio(&self, mut packet: VoicePacket) -> Result<(), MumbleError> {
        self.ensure_connected().await?;
        if !self.shared_state.lock().await.opus_available() {
            return Err(MumbleError::Protocol("modern Opus not negotiated".into()));
        }
        packet.sender_session = None;
        packet.volume_adjustment = None;
        if !matches!(packet.header, crate::audio::AudioHeader::Target(0..=31))
            || packet.opus_data.len() > crate::audio::MAX_AUDIO_PROTO
        {
            return Err(MumbleError::Protocol("invalid Audio target or size".into()));
        }
        let proto = packet.clone().into_proto();
        if self
            .shared_state
            .lock()
            .await
            .max_bandwidth
            .is_some_and(|bps| (proto.encoded_len() + 5) * 8 > bps as usize)
        {
            return Err(MumbleError::Protocol("frame exceeds voice budget".into()));
        }
        if !crate::audio::valid_audio(&proto, proto.encoded_len()) {
            return Err(MumbleError::Protocol("invalid Audio payload".into()));
        }
        if let Some(tx) = &self.command_tx {
            timeout(
                Duration::from_millis(100),
                tx.send(ConnectionCommand::Audio(packet)),
            )
            .await
            .map_err(|_| MumbleError::Timeout("voice submission queue full".into()))?
            .map_err(|_| MumbleError::ConnectionLost("connection task stopped"))?;
        } else {
            return Err(MumbleError::ConnectionLost("not connected"));
        }
        Ok(())
    }

    /// Handle an inbound ping response from the server.
    pub async fn handle_pong(&self, ping: crate::proto::mumble::Ping) {
        let round_trip = apply_latency_metrics(&mut *self.shared_state.lock().await, &ping);
        let _ = self.event_tx.send(MumbleEvent::Ping {
            message: ping,
            round_trip_ms: round_trip,
        });
    }

    /// Join a channel by name by resolving the name to an ID.
    pub async fn join_channel_by_name(&self, channel_name: &str) -> Result<(), MumbleError> {
        let state = self.shared_state.lock().await;
        let channel_id = Self::resolve_channel(&state, channel_name).await?;
        drop(state);
        self.join_channel(channel_id).await
    }

    /// Move a user to a channel by names by resolving the names to IDs.
    pub async fn move_user_to_channel_by_names(
        &self,
        user_name: &str,
        channel_name: &str,
    ) -> Result<(), MumbleError> {
        let state = self.shared_state.lock().await;
        let session_id = state
            .get_user_session(user_name)
            .ok_or(MumbleError::Channel(format!(
                "user '{}' missing or ambiguous",
                user_name
            )))?;
        let channel_id = Self::resolve_channel(&state, channel_name).await?;
        drop(state);
        self.move_user_to_channel(session_id, channel_id).await
    }

    /// Send a text message to a channel by name.
    pub async fn send_channel_message_by_name(
        &self,
        channel_name: &str,
        message: String,
    ) -> Result<(), MumbleError> {
        let state = self.shared_state.lock().await;
        let channel_id = Self::resolve_channel(&state, channel_name).await?;
        drop(state);
        self.send_channel_message(channel_id, message).await
    }

    /// Send a private text message to a user by name.
    pub async fn send_private_message_by_name(
        &self,
        user_name: &str,
        message: String,
    ) -> Result<(), MumbleError> {
        let state = self.shared_state.lock().await;
        let session_id = state
            .get_user_session(user_name)
            .ok_or(MumbleError::Channel(format!(
                "user '{}' missing or ambiguous",
                user_name
            )))?;
        drop(state);
        self.send_private_message(session_id, message).await
    }

    /// Mute a user by name.
    pub async fn mute_user_by_name(&self, user_name: &str) -> Result<(), MumbleError> {
        let state = self.shared_state.lock().await;
        let session_id = state
            .get_user_session(user_name)
            .ok_or(MumbleError::Channel(format!(
                "user '{}' missing or ambiguous",
                user_name
            )))?;
        drop(state);
        self.mute_user(session_id).await
    }

    /// Unmute a user by name.
    pub async fn unmute_user_by_name(&self, user_name: &str) -> Result<(), MumbleError> {
        let state = self.shared_state.lock().await;
        let session_id = state
            .get_user_session(user_name)
            .ok_or(MumbleError::Channel(format!(
                "user '{}' missing or ambiguous",
                user_name
            )))?;
        drop(state);
        self.unmute_user(session_id).await
    }

    /// Deafen a user by name.
    pub async fn deafen_user_by_name(&self, user_name: &str) -> Result<(), MumbleError> {
        let state = self.shared_state.lock().await;
        let session_id = state
            .get_user_session(user_name)
            .ok_or(MumbleError::Channel(format!(
                "user '{}' missing or ambiguous",
                user_name
            )))?;
        drop(state);
        self.deafen_user(session_id).await
    }

    /// Undeafen a user by name.
    pub async fn undeafen_user_by_name(&self, user_name: &str) -> Result<(), MumbleError> {
        let state = self.shared_state.lock().await;
        let session_id = state
            .get_user_session(user_name)
            .ok_or(MumbleError::Channel(format!(
                "user '{}' missing or ambiguous",
                user_name
            )))?;
        drop(state);
        self.undeafen_user(session_id).await
    }

    async fn spawn_connection_task(
        &mut self,
        stream: TlsStream<TcpStream>,
    ) -> Result<(), MumbleError> {
        let interval_duration = self.config.ping_interval;
        let pong_timeout = self.config.pong_timeout;
        const UDP_RESYNC_INTERVAL: Duration = Duration::from_secs(5);

        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(handle) = self.connection_task.take() {
            handle.abort();
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (cmd_tx, cmd_rx) = mpsc::channel(16);
        let (resync_tx, resync_rx) = mpsc::channel(4);

        let shared_state = Arc::clone(&self.shared_state);
        let event_tx = self.event_tx.clone();
        let udp_ready = Arc::clone(&self.udp_ready);
        let udp_options = UdpOptions {
            target: self.udp_target,
            enable: self.config.enable_udp,
        };

        #[cfg(feature = "audio")]
        let playback = self.audio_playback.clone();
        #[cfg(feature = "audio")]
        if let Some(manager) = &playback {
            manager.clear().await;
        }

        let handle = tokio::spawn(async move {
            connection_loop(
                stream,
                shared_state,
                event_tx,
                udp_options,
                interval_duration,
                pong_timeout,
                shutdown_rx,
                cmd_rx,
                resync_rx,
                resync_tx,
                UDP_RESYNC_INTERVAL,
                udp_ready,
                #[cfg(feature = "audio")]
                playback,
            )
            .await;
        });

        self.shutdown_tx = Some(shutdown_tx);
        self.command_tx = Some(cmd_tx);
        self.connection_task = Some(handle);
        Ok(())
    }

    async fn ensure_connected(&self) -> Result<(), MumbleError> {
        if self.shared_state.lock().await.is_connected {
            Ok(())
        } else {
            Err(MumbleError::ConnectionLost("not connected"))
        }
    }
}

impl Drop for MumbleConnection {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
    }
}

fn current_millis() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn apply_latency_metrics(
    state: &mut ClientState,
    ping: &crate::proto::mumble::Ping,
) -> Option<f64> {
    let token = ping.timestamp?;
    let index = state
        .pending_pings
        .iter()
        .position(|(id, _)| *id == token)?;
    let (_, sent) = state.pending_pings.remove(index)?;
    let ms = sent.elapsed().as_secs_f64() * 1000.;
    let mut stats = crate::state::Latency {
        samples: state.ping_received,
        mean_ms: state.ping_average_ms,
        variance_ms2: state.ping_variance_ms2,
    };
    stats.observe(ms);
    state.ping_received = stats.samples;
    state.ping_average_ms = stats.mean_ms;
    state.ping_variance_ms2 = stats.variance_ms2;
    state.local_ping.tcp_ping_avg = Some(stats.mean_ms as f32);
    state.local_ping.tcp_ping_var = Some(stats.variance_ms2 as f32);
    state.last_ping_received_ms = Some(current_millis() as u128);
    state.peer_ping = Some(*ping);
    Some(ms)
}

enum ConnectionLoopExit {
    Local,
    Abnormal(&'static str),
}

impl ConnectionLoopExit {
    fn abnormal(reason: &'static str) -> Self {
        Self::Abnormal(reason)
    }
}

fn permission_request(id: u32) -> MumbleMessage {
    MumbleMessage::PermissionQuery(crate::proto::mumble::PermissionQuery {
        channel_id: Some(id),
        ..Default::default()
    })
}

#[allow(clippy::too_many_arguments)]
async fn connection_loop(
    stream: TlsStream<TcpStream>,
    state: Arc<Mutex<ClientState>>,
    event_tx: broadcast::Sender<MumbleEvent>,
    udp_options: UdpOptions,
    interval_duration: Duration,
    pong_timeout: Duration,
    mut shutdown: watch::Receiver<bool>,
    mut cmd_rx: mpsc::Receiver<ConnectionCommand>,
    mut resync_rx: mpsc::Receiver<()>,
    resync_tx: mpsc::Sender<()>,
    udp_resync_interval: Duration,
    udp_ready: Arc<tokio::sync::Notify>,
    #[cfg(feature = "audio")] playback: Option<Arc<AudioPlaybackManager>>,
) {
    let (mut reader, mut writer) = tokio::io::split(stream);

    let mut reader_shutdown = shutdown.clone();

    let (inbound_tx, mut inbound_rx) = mpsc::channel::<Result<MessageEnvelope, io::Error>>(64);
    let reader_task = tokio::spawn(async move {
        let mut decoder = TcpFrameDecoder::new();
        loop {
            tokio::select! {
                changed = reader_shutdown.changed() => {
                    if changed.is_ok() && *reader_shutdown.borrow() {
                        break;
                    }
                }
                res = decoder.read_next(&mut reader) => {
                    let is_err = res.is_err();
                    if inbound_tx.send(res).await.is_err() {
                        break;
                    }
                    if is_err {
                        break;
                    }
                }
            }
        }
    });

    let mut udp_tunnel: Option<UdpTunnel> = None;

    if udp_options.enable {
        if udp_options.target.is_none() {
            tracing::warn!("UDP enabled but no resolved target address; skipping tunnel startup");
        }
        let initial_params = {
            let guard = state.lock().await;
            guard.udp.clone()
        };
        if let (Some(params), Some(target)) = (initial_params, udp_options.target) {
            match UdpTunnel::start(
                udp_ready.clone(),
                state.clone(),
                target,
                Arc::new(params),
                event_tx.clone(),
                #[cfg(feature = "audio")]
                playback.clone(),
                resync_tx.clone(),
                udp_resync_interval,
            )
            .await
            {
                Ok(tunnel) => {
                    tracing::info!("UDP tunnel established");
                    udp_tunnel = Some(tunnel);
                    let mut guard = state.lock().await;
                    guard.udp_local = true;
                    drop(guard);
                    udp_ready.notify_waiters();
                }
                Err(err) => tracing::warn!("failed to start UDP tunnel: {err}"),
            }
        }
    }

    let mut ticker = interval(interval_duration);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let deadline = tokio::time::sleep(pong_timeout);
    tokio::pin!(deadline);
    #[cfg(feature = "audio")]
    let mut flush = interval(Duration::from_millis(10));
    let playout = async {
        #[cfg(feature = "audio")]
        if let Some(manager) = &playback {
            loop {
                flush.tick().await;
                for (session_id, chunk) in manager.drain_ready(Instant::now()).await {
                    let _ = event_tx.send(MumbleEvent::AudioChunk { session_id, chunk });
                }
            }
        }
        std::future::pending::<()>().await;
    };
    tokio::pin!(playout);
    let mut joins = Joins::default();
    let self_id = state.lock().await.session_id;
    // Race each iteration, including any in-flight write, against the same
    // shutdown and pong deadline. Cancellation always drops the entire stream.
    let exit_reason = loop {
        let step = async {
            Some(loop {
                tokio::select! {
                    _ = &mut playout => unreachable!(),

                    _ = ticker.tick() => {
                        if send_ping_internal(&mut writer, &state).await.is_err() {
                            break ConnectionLoopExit::abnormal("failed to send ping");
                        }
                    }
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(ConnectionCommand::Ping) => {
                                if send_ping_internal(&mut writer, &state).await.is_err() {
                                    break ConnectionLoopExit::abnormal("failed to send ping");
                                }
                            }
                            Some(ConnectionCommand::Audio(packet)) => {
                                let route=state.lock().await.voice_route();
                                match (route,udp_tunnel.as_ref()) {
                                    (None,_) => continue,
                                    (Some(VoiceRoute::Udp),Some(tunnel)) => {
                                        if tunnel.send_audio(packet).await.is_err() {
                                            break ConnectionLoopExit::abnormal("UDP task stopped");
                                        }
                                    }
                                    _ => {
                                        let mut raw=vec![0];
                                        raw.extend(packet.into_proto().encode_to_vec());
                                        let msg=MumbleMessage::UdpTunnel(raw);
                                        if !matches!(timeout(Duration::from_secs(2),crate::messages::write_message(&mut writer,&msg)).await,Ok(Ok(()))) {
                                            break ConnectionLoopExit::abnormal("voice tunnel write failed");
                                        }
                                    }
                                }
                            }
                             Some(ConnectionCommand::Message(message,observer)) => {
                                  if message.kind==TcpMessageKind::UserState {
                                      if let Ok(request)=UserState::decode(message.payload.as_slice()) {
                                          if request.session.is_none() || request.session==self_id {
                                              if let Some(room)=request.channel_id {joins.sent(room,observer);}
                                          } else if let (Some(subject),Some(room))=(request.session,request.channel_id){
                                              joins.moves.insert((subject,room));
                                          }
                                      }
                                  }
                                  if message.kind.as_id() == 1 && !state.lock().await.opus_available() {continue;}
                                  if let Err(err) = message.write_to(&mut writer).await {
                                       tracing::warn!("failed to send message: {err}");
                                       break ConnectionLoopExit::abnormal("failed to send message");
                                  }
                              }
                            None => break ConnectionLoopExit::Local,
                        }
                    }
                    resync = resync_rx.recv() => {
                        if resync.is_some() {
                            if let Err(err) = send_cryptsetup_request(&mut writer).await {
                                tracing::warn!("failed to request UDP resync: {err}");
                                break ConnectionLoopExit::abnormal("failed to request UDP resync");
                            }
                        }
                    }
                    inbound = inbound_rx.recv() => {
                        match inbound {
                            Some(Ok(envelope)) => {
                                let conn_session={
                                    let mut guard=state.lock().await;
                                    guard.local_ping.tcp_packets=Some(guard.local_ping.tcp_packets.unwrap_or(0).saturating_add(1));
                                    guard.session_id
                                };
                                if envelope.kind==TcpMessageKind::UserRemove {
                                    if let Ok(removal)=UserRemove::decode(envelope.payload.as_slice()) {
                                        if Some(removal.session)==self_id {
                                            let cause=if removal.ban==Some(true){"banned"}else if removal.actor.is_some(){"kicked"}else{"removed"};
                                            let _=event_tx.send(MumbleEvent::UserRemove(removal));
                                            break ConnectionLoopExit::abnormal(cause);
                                        }
                                    }
                                }
                                if envelope.kind==TcpMessageKind::PermissionQuery {
                                    if let Ok(query)=crate::proto::mumble::PermissionQuery::decode(envelope.payload.as_slice()) {
                                        let mut guard=state.lock().await;
                                        let mut refresh=std::collections::BTreeSet::new();
                                        if query.flush==Some(true){
                                            refresh.extend(guard.channel_permissions.keys().copied());refresh.insert(0);
                                            if let Some(room)=guard.session_id.and_then(|id|guard.user_channel(id)){refresh.insert(room);}
                                            guard.channel_permissions.clear();guard.permissions=None;
                                        }
                                        if let (Some(id),Some(mask))=(query.channel_id,query.permissions){
                                            guard.channel_permissions.insert(id,mask);refresh.remove(&id);
                                            if id==0{guard.permissions=Some(mask.into());}
                                        }
                                        let _=event_tx.send(MumbleEvent::PermissionQuery(query));
                                        drop(guard);
                                        for id in refresh {if crate::messages::write_message(&mut writer,&permission_request(id)).await.is_err(){break;}}
                                        continue;
                                    }
                                }
                                if envelope.kind==TcpMessageKind::Ping {
                                    if let Ok(ping)=crate::proto::mumble::Ping::decode(envelope.payload.as_slice()) {
                                        let round_trip_ms=apply_latency_metrics(&mut *state.lock().await,&ping);
                                        let _=event_tx.send(MumbleEvent::Ping{message:ping,round_trip_ms});
                                        if round_trip_ms.is_some(){return None;}
                                        continue;
                                    }
                                }
                                tracing::info!(
                                    conn_session,
                                    kind = ?envelope.kind,
                                    "client: envelope received"
                                );
                                if let Some(update) = handle_inbound_message(
                                    envelope,
                                    &mut joins,
                                    &state,
                                    &event_tx,
                                    #[cfg(feature = "audio")] playback.as_ref(),
                                    &udp_ready,
                                )
                                .await
                                {
                                    if let Err(reason) = handle_crypt_update(
                                         update,
                                         &state,
                                         &event_tx,
                                        &udp_options,
                                        &mut udp_tunnel,
                                        &udp_ready,
                                        &mut writer,
                                        &resync_tx,
                                        udp_resync_interval,
                                         #[cfg(feature = "audio")]
                                         playback.clone(),
                                     )
                                     .await
                                     {
                                         break ConnectionLoopExit::abnormal(reason);
                                     }
                                 }
                             }
                            Some(Err(err)) => {
                                let conn_session = {
                                    let guard = state.lock().await;
                                    guard.session_id
                                };
                                tracing::warn!(
                                    conn_session,
                                    error = ?err,
                                    "client: read_envelope failed, terminating connection loop"
                                );
                                break ConnectionLoopExit::abnormal("tcp read failed");
                            }
                            None => break ConnectionLoopExit::abnormal("tcp reader stopped"),
                        }
                    }
                }
            })
        };
        tokio::select! {
            biased;
            _=shutdown.changed()=>break ConnectionLoopExit::Local,
            _=&mut deadline=>break ConnectionLoopExit::abnormal("ping timeout"),
            result=step=>match result {
                Some(reason)=>break reason,
                None=>deadline.as_mut().reset(tokio::time::Instant::now()+pong_timeout),
            }
        }
    };

    drop(joins);
    drop(cmd_rx);
    reader_task.abort();
    let _ = reader_task.await;
    drop(writer);
    if let Some(tunnel) = udp_tunnel {
        tunnel.stop().await;
    }
    #[cfg(feature = "audio")]
    if let Some(manager) = &playback {
        manager.clear().await;
    }
    let reason = match exit_reason {
        ConnectionLoopExit::Local => "local close",
        ConnectionLoopExit::Abnormal(r) => r,
    };
    {
        let mut guard = state.lock().await;
        // Keep aggregate diagnostics but discard session identity, media and roster.
        let received = guard.ping_received;
        *guard = ClientState {
            ping_received: received,
            ..Default::default()
        };
    }
    udp_ready.notify_waiters();
    let _ = event_tx.send(MumbleEvent::Disconnected {
        reason: reason.into(),
    });
}

async fn send_ping_internal<W>(writer: &mut W, state: &Arc<Mutex<ClientState>>) -> Result<(), ()>
where
    W: AsyncWrite + Unpin,
{
    let mut guard = state.lock().await;
    let token = rand::random::<u64>();
    let ping = crate::proto::mumble::Ping {
        timestamp: Some(token),
        ..guard.local_ping
    };
    if guard.pending_pings.len() >= 64 {
        guard.pending_pings.pop_front();
    }
    guard.pending_pings.push_back((token, Instant::now()));
    guard.ping_sent = guard.ping_sent.saturating_add(1);
    drop(guard);

    let message = MumbleMessage::Ping(ping);
    crate::messages::write_message(writer, &message)
        .await
        .map_err(|err| {
            tracing::warn!("failed to send ping: {err}");
        })
}

async fn handle_inbound_message(
    envelope: MessageEnvelope,
    joins: &mut Joins,
    state: &Arc<Mutex<ClientState>>,
    event_tx: &broadcast::Sender<MumbleEvent>,
    #[cfg(feature = "audio")] playback: Option<&Arc<AudioPlaybackManager>>,
    udp_ready: &tokio::sync::Notify,
) -> Option<CryptUpdate> {
    match MumbleMessage::try_from(envelope.clone()) {
        Ok(MumbleMessage::CryptSetup(setup)) => {
            let action = {
                let mut guard = state.lock().await;
                update_udp_state_with_cryptsetup(&mut guard, &setup)
            };
            if action.is_some() {
                udp_ready.notify_waiters();
            }
            let _ = event_tx.send(MumbleEvent::CryptSetup(setup));
            action
        }
        Ok(MumbleMessage::CodecVersion(message)) => {
            {
                let mut guard = state.lock().await;
                guard.codec_version = Some(message);
            }
            let _ = event_tx.send(MumbleEvent::CodecVersion(message));
            None
        }
        Ok(MumbleMessage::ServerSync(sync)) => {
            {
                let mut guard = state.lock().await;
                if guard.session_id != sync.session {
                    return None;
                }
                guard.is_connected = true;
                guard.max_bandwidth = sync.max_bandwidth;
                guard.welcome_text = sync.welcome_text.clone();
                guard.permissions = sync.permissions;
            }
            let _ = event_tx.send(MumbleEvent::ServerSync(sync));
            None
        }
        Ok(MumbleMessage::Version(version)) => {
            let _ = event_tx.send(MumbleEvent::Version(version));
            None
        }
        Ok(MumbleMessage::ChannelState(message)) => {
            apply_channel_state_update(state, &message).await;
            let _ = event_tx.send(MumbleEvent::ChannelState(message));
            None
        }
        Ok(MumbleMessage::ChannelRemove(message)) => {
            apply_channel_remove_update(state, &message).await;
            let _ = event_tx.send(MumbleEvent::ChannelRemove(message));
            None
        }
        Ok(MumbleMessage::UserState(message)) => {
            {
                let mut guard = state.lock().await;
                let conn_session = guard.session_id;
                tracing::info!(
                    conn_session,
                    session = ?message.session,
                    channel = ?message.channel_id,
                    actor = ?message.actor,
                    "client: received user state"
                );
                apply_user_state_update(&mut guard, &message);
                if let (Some(id), Some(room)) = (message.session, message.channel_id) {
                    joins.moves.remove(&(id, room));
                }
                if message.session.is_some() && message.session == conn_session {
                    if let Some(room) = message.channel_id {
                        joins.observed(room);
                    }
                }
                if let Some(session) = message.session {
                    if message.channel_id.is_some() {
                        let current = guard.users.get(&session).map(|u| u.channel_id);
                        tracing::info!(
                            conn_session,
                            session,
                            new_value = ?current,
                            "client: user channel updated"
                        );
                    }
                }
            }
            let conn_session = {
                let guard = state.lock().await;
                guard.session_id
            };
            let delivered = match event_tx.send(MumbleEvent::UserState(message.clone())) {
                Ok(count) => {
                    tracing::info!(
                        conn_session,
                        delivered = count,
                        "client: dispatched user state event"
                    );
                    count
                }
                Err(err) => {
                    tracing::warn!(
                        conn_session,
                        error = ?err,
                        "client: failed to dispatch user state event"
                    );
                    0
                }
            };
            if delivered == 0 {
                tracing::debug!(
                    conn_session,
                    "client: user state event had no active subscribers"
                );
            }
            None
        }
        Ok(MumbleMessage::UserRemove(message)) => {
            {
                let mut guard = state.lock().await;
                joins
                    .moves
                    .retain(|(subject, _)| *subject != message.session);
                apply_user_remove_update(&mut guard, &message);
            }
            #[cfg(feature = "audio")]
            if let Some(manager) = playback {
                manager.remove(message.session).await;
            }
            let _ = event_tx.send(MumbleEvent::UserRemove(message));
            None
        }
        Ok(MumbleMessage::TextMessage(message)) => {
            let _ = event_tx.send(MumbleEvent::TextMessage(message));
            None
        }
        Ok(MumbleMessage::PermissionDenied(message)) => {
            let _ = event_tx.send(MumbleEvent::PermissionDenied(message.clone()));
            if let Some(session) = state.lock().await.session_id {
                joins.denied(session, message);
            }
            None
        }
        Ok(MumbleMessage::UdpTunnel(payload)) => {
            if !state.lock().await.opus_available() {
                return None;
            }
            if let Err(err) = crate::udp::handle_plain_packet(
                &payload,
                VoiceRoute::Tcp,
                state,
                event_tx,
                #[cfg(feature = "audio")]
                playback,
            )
            .await
            {
                tracing::warn!("failed to handle tunneled udp payload: {err}");
            }
            None
        }
        Ok(MumbleMessage::ContextActionModify(change)) => {
            apply_action(state, event_tx, change).await;
            None
        }
        Ok(MumbleMessage::PluginDataTransmission(data)) => {
            if data.valid_content()
                && data.sender_session.is_some()
                && data.receiver_sessions.is_empty()
            {
                let _ = event_tx.send(MumbleEvent::PluginDataTransmission(data));
            }
            None
        }
        Ok(MumbleMessage::QueryUsers(reply)) => {
            let _ = event_tx.send(MumbleEvent::QueryUsers(reply));
            None
        }
        Ok(MumbleMessage::Acl(reply)) => {
            let _ = event_tx.send(MumbleEvent::Acl(reply));
            None
        }
        Ok(MumbleMessage::BanList(reply)) => {
            let _ = event_tx.send(MumbleEvent::BanList(reply));
            None
        }
        Ok(MumbleMessage::UserStats(reply)) => {
            let _ = event_tx.send(MumbleEvent::UserStats(reply));
            None
        }
        Ok(MumbleMessage::UserList(reply)) => {
            let _ = event_tx.send(MumbleEvent::UserList(reply));
            None
        }
        Ok(MumbleMessage::SuggestConfig(advice)) => {
            state.lock().await.suggestions = Some(advice);
            let _ = event_tx.send(MumbleEvent::SuggestConfig(advice));
            None
        }
        Ok(MumbleMessage::ServerConfig(sc)) => {
            {
                let mut guard = state.lock().await;
                guard.merge_policy(&sc);
            }
            let _ = event_tx.send(MumbleEvent::ServerConfig(sc));
            None
        }
        Ok(MumbleMessage::Unknown(raw)) => {
            let _ = event_tx.send(MumbleEvent::Unknown(raw));
            None
        }
        Ok(other) => {
            let _ = event_tx.send(MumbleEvent::Other(other));
            None
        }
        Err(err) => {
            tracing::warn!("failed to decode inbound message: {err}");
            let _ = event_tx.send(MumbleEvent::Unknown(envelope));
            None
        }
    }
}

fn update_udp_state_with_cryptsetup(
    state: &mut ClientState,
    setup: &CryptSetup,
) -> Option<CryptUpdate> {
    let key = setup.key.as_deref();
    let client = setup.client_nonce.as_deref();
    let server = setup.server_nonce.as_deref();

    match (key, client, server) {
        (Some(key), Some(client), Some(server)) => {
            let params = UdpState {
                key: key.try_into().ok()?,
                client_nonce: client.try_into().ok()?,
                server_nonce: server.try_into().ok()?,
            };
            // Never rewind an active key, including after a directional resync.
            if state.udp.as_ref().is_some_and(|p| p.key == params.key) {
                return None;
            }
            state.udp = Some(params.clone());
            state.udp_ready = false;
            Some(CryptUpdate::Full(params))
        }
        (None, None, Some(server)) => {
            let nonce = server.try_into().ok()?;
            let params = state.udp.as_mut()?;
            if params.server_nonce == nonce {
                return None;
            }
            params.server_nonce = nonce;
            state.local_ping.resync = Some(state.local_ping.resync.unwrap_or(0).saturating_add(1));
            Some(CryptUpdate::Resync(nonce))
        }
        (None, None, None) => Some(CryptUpdate::Request),
        _ => None,
    }
}

async fn apply_action(
    state: &Arc<Mutex<ClientState>>,
    events: &tokio::sync::broadcast::Sender<MumbleEvent>,
    change: crate::proto::mumble::ContextActionModify,
) {
    let mut state = state.lock().await;
    match change.operation.unwrap_or(0) {
        0 if !change.action.is_empty() => {
            state.actions.insert(change.action.clone(), change.clone());
        }
        1 => {
            state.actions.remove(&change.action);
        }
        _ => return,
    }
    let _ = events.send(MumbleEvent::ContextActionModify(change));
}

async fn apply_channel_state_update(state: &Arc<Mutex<ClientState>>, message: &ChannelState) {
    let channels = {
        let guard = state.lock().await;
        guard.channels.clone()
    };
    channels.lock().await.update(message);
}

async fn apply_channel_remove_update(state: &Arc<Mutex<ClientState>>, message: &ChannelRemove) {
    state.lock().await.remove_channel(message.channel_id).await;
}

fn apply_user_state_update(state: &mut ClientState, message: &UserState) {
    if let Some(session) = message.session {
        let info = state.users.entry(session).or_default();
        info.apply_update(message);
        tracing::debug!(
            session,
            name = ?info.name,
            channel_id = info.channel_id,
            self_mute = info.self_mute,
            self_deaf = info.self_deaf,
            "UserState: applied update"
        );
    } else {
        tracing::debug!("UserState without session; ignoring");
    }
}

fn apply_user_remove_update(state: &mut ClientState, message: &UserRemove) {
    let session = message.session;
    state.users.remove(&session);
}

async fn send_cryptsetup_request<W>(writer: &mut W) -> Result<(), MumbleError>
where
    W: AsyncWrite + Unpin,
{
    let setup = CryptSetup::default();
    send_message(writer, TcpMessageKind::CryptSetup, &setup).await
}

#[allow(clippy::too_many_arguments)]
async fn handle_crypt_update(
    update: CryptUpdate,
    state: &Arc<Mutex<ClientState>>,
    event_tx: &broadcast::Sender<MumbleEvent>,
    udp_options: &UdpOptions,
    udp_tunnel: &mut Option<UdpTunnel>,
    udp_ready: &Arc<tokio::sync::Notify>,
    writer: &mut (impl AsyncWrite + Unpin),
    resync_tx: &mpsc::Sender<()>,
    udp_resync_interval: Duration,
    #[cfg(feature = "audio")] playback: Option<Arc<AudioPlaybackManager>>,
) -> Result<(), &'static str> {
    match update {
        CryptUpdate::Full(params) => {
            let arc_params = Arc::new(params.clone());

            if !udp_options.enable {
                return Ok(());
            }

            if let Some(tunnel) = udp_tunnel.as_ref() {
                if let Err(err) = tunnel.update_key(Arc::clone(&arc_params)).await {
                    tracing::warn!("failed to update UDP key: {err}");
                }
            } else if let Some(target) = udp_options.target {
                match UdpTunnel::start(
                    udp_ready.clone(),
                    state.clone(),
                    target,
                    Arc::clone(&arc_params),
                    event_tx.clone(),
                    #[cfg(feature = "audio")]
                    playback.clone(),
                    resync_tx.clone(),
                    udp_resync_interval,
                )
                .await
                {
                    Ok(tunnel) => {
                        tracing::info!("UDP tunnel established");
                        *udp_tunnel = Some(tunnel);
                        let mut guard = state.lock().await;
                        guard.udp_local = true;
                        drop(guard);
                        udp_ready.notify_waiters();
                    }
                    Err(err) => tracing::warn!("failed to start UDP tunnel: {err}"),
                }
            } else {
                tracing::warn!(
                    "UDP parameters received but no resolved target address; cannot start tunnel"
                );
            }
        }
        CryptUpdate::Resync(nonce) => {
            if let Some(tunnel) = udp_tunnel.as_ref() {
                tunnel
                    .resync(nonce)
                    .await
                    .map_err(|_| "UDP resync failed")?;
            }
        }
        CryptUpdate::Request => {
            let nonce = match udp_tunnel.as_ref() {
                Some(tunnel) => Some(
                    tunnel
                        .sending_nonce()
                        .await
                        .map_err(|_| "UDP task stopped")?,
                ),
                None => state.lock().await.udp.as_ref().map(|p| p.client_nonce),
            };
            if let Some(nonce) = nonce {
                let reply = CryptSetup {
                    client_nonce: Some(nonce.to_vec()),
                    ..Default::default()
                };
                send_message(writer, TcpMessageKind::CryptSetup, &reply)
                    .await
                    .map_err(|_| "failed to reply to UDP resync")?;
            }
        }
    }
    Ok(())
}

fn startup_timeout() -> MumbleError {
    MumbleError::Timeout("connection deadline exceeded before ServerSync".into())
}

// tokio-rustls wraps certificate failures and TLS alerts in io::Error.
fn startup_io(err: io::Error) -> MumbleError {
    match err
        .get_ref()
        .and_then(|e| e.downcast_ref::<rustls::Error>())
    {
        Some(tls) => MumbleError::Tls(tls.clone()),
        None => MumbleError::Network(err),
    }
}

fn create_tls_connector(cfg: &ConnectionConfig) -> Result<TlsConnector, MumbleError> {
    let builder = rustls::ClientConfig::builder();
    let builder = if cfg.accept_invalid_certs {
        if cfg.client_identity.is_some() || cfg.trust_roots.is_some() {
            return Err(MumbleError::InvalidConfig(
                "custom trust and client identity require TLS verification".into(),
            ));
        }
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
    } else {
        let roots = match &cfg.trust_roots {
            None => load_root_certificates()?,
            Some(roots) => {
                if roots.is_empty() {
                    return Err(MumbleError::InvalidConfig("empty TLS trust store".into()));
                }
                let mut store = rustls::RootCertStore::empty();
                for root in roots {
                    store
                        .add(root.clone())
                        .map_err(|_| MumbleError::InvalidConfig("invalid TLS trust root".into()))?;
                }
                store
            }
        };
        builder.with_root_certificates(roots)
    };
    let mut config = match &cfg.client_identity {
        None => builder.with_no_client_auth(),
        Some((chain, key)) => {
            if chain.is_empty() {
                return Err(MumbleError::InvalidConfig(
                    "empty TLS identity chain".into(),
                ));
            }
            builder
                .with_client_auth_cert(chain.clone(), key.clone_key())
                .map_err(|_| MumbleError::InvalidConfig("invalid TLS client identity".into()))?
        }
    };
    config.alpn_protocols.push(b"mumble".to_vec());
    Ok(TlsConnector::from(Arc::new(config)))
}

#[cfg(not(target_arch = "wasm32"))]
fn load_root_certificates() -> Result<rustls::RootCertStore, MumbleError> {
    let roots = rustls_native_certs::load_native_certs();
    if !roots.errors.is_empty() {
        return Err(MumbleError::InvalidConfig(
            "failed to load native TLS root certificates".into(),
        ));
    }
    root_store_from_certificates(roots.certs)
}

#[cfg(not(target_arch = "wasm32"))]
fn root_store_from_certificates(
    certificates: Vec<CertificateDer<'static>>,
) -> Result<rustls::RootCertStore, MumbleError> {
    let mut roots = rustls::RootCertStore::empty();
    let (usable, ignored) = roots.add_parsable_certificates(certificates);

    if ignored > 0 {
        tracing::warn!(ignored, "ignored malformed native TLS root certificates");
    }
    if usable == 0 {
        return Err(MumbleError::InvalidConfig(
            "no usable native TLS root certificates were loaded".into(),
        ));
    }

    Ok(roots)
}

#[cfg(target_arch = "wasm32")]
fn load_root_certificates() -> Result<rustls::RootCertStore, MumbleError> {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };

    if roots.is_empty() {
        return Err(MumbleError::InvalidConfig(
            "no web PKI TLS root certificates are available".into(),
        ));
    }

    Ok(roots)
}

#[derive(Debug, Default)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme::ED448,
        ]
    }
}

async fn send_version(stream: &mut TlsStream<TcpStream>) -> Result<(), MumbleError> {
    let version = crate::messages::local_version();
    send_message(stream, TcpMessageKind::Version, &version).await
}

async fn send_authenticate(
    stream: &mut TlsStream<TcpStream>,
    config: &ConnectionConfig,
) -> Result<(), MumbleError> {
    let message = build_authenticate_message(config);
    send_message(stream, TcpMessageKind::Authenticate, &message).await
}

async fn send_message<W, M>(
    writer: &mut W,
    kind: TcpMessageKind,
    message: &M,
) -> Result<(), MumbleError>
where
    W: AsyncWrite + Unpin,
    M: prost::Message,
{
    let envelope = MessageEnvelope::try_from_message(kind, message)
        .map_err(|e| MumbleError::Protocol(format!("encode {kind:?} failed: {e}")))?;
    envelope.write_to(writer).await.map_err(startup_io)
}

fn build_authenticate_message(config: &ConnectionConfig) -> Authenticate {
    Authenticate {
        username: Some(config.username.clone()),
        password: config.password.clone(),
        tokens: config.tokens.clone(),
        celt_versions: Vec::new(),
        opus: Some(true),
        client_type: Some(i32::from(config.client_type)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_metrics_update_average() {
        let mut state = ClientState {
            ping_received: 1,
            ..Default::default()
        };
        let ping = crate::proto::mumble::Ping {
            timestamp: Some(current_millis().saturating_sub(5)),
            ..Default::default()
        };
        state.pending_pings.push_back((
            ping.timestamp.unwrap(),
            Instant::now() - Duration::from_millis(5),
        ));
        apply_latency_metrics(&mut state, &ping);
        assert!(state.last_ping_received_ms.is_some());
        assert!(state.ping_average_ms >= 0.0);
    }

    #[cfg(not(target_arch = "wasm32"))]
    struct TestTlsMaterial {
        root: CertificateDer<'static>,
        server_chain: Vec<CertificateDer<'static>>,
        server_key: rustls::pki_types::PrivateKeyDer<'static>,
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn ca_signed_localhost_server() -> TestTlsMaterial {
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new());
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let ca = rcgen::Certificate::from_params(ca_params).expect("generate test CA");
        let root = CertificateDer::from(ca.serialize_der().expect("serialize test CA"));

        let mut leaf_params = rcgen::CertificateParams::new(vec!["localhost".into()]);
        leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = rcgen::Certificate::from_params(leaf_params).expect("generate test leaf");
        let leaf_der = CertificateDer::from(
            leaf.serialize_der_with_signer(&ca)
                .expect("sign test leaf with CA"),
        );
        let server_key =
            rustls::pki_types::PrivateKeyDer::Pkcs8(leaf.serialize_private_key_der().into());

        TestTlsMaterial {
            root,
            server_chain: vec![leaf_der],
            server_key,
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn self_signed_localhost_server() -> (
        Vec<CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ) {
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()])
            .expect("generate self-signed test certificate");
        let certificate_der = CertificateDer::from(
            certificate
                .serialize_der()
                .expect("serialize self-signed test certificate"),
        );
        let key =
            rustls::pki_types::PrivateKeyDer::Pkcs8(certificate.serialize_private_key_der().into());

        (vec![certificate_der], key)
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn start_test_tls_server(
        server_chain: Vec<CertificateDer<'static>>,
        server_key: rustls::pki_types::PrivateKeyDer<'static>,
    ) -> (SocketAddr, JoinHandle<Result<(), io::Error>>) {
        let server = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(server_chain, server_key)
            .expect("build test TLS server");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test TLS server");
        let address = listener.local_addr().expect("test TLS server address");
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await?;
            tokio_rustls::TlsAcceptor::from(Arc::new(server))
                .accept(stream)
                .await
                .map(|_| ())
        });

        (address, task)
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn root_store_accepts_a_test_ca() {
        let material = ca_signed_localhost_server();
        let roots = root_store_from_certificates(vec![material.root]).expect("usable test CA");

        assert!(!roots.is_empty());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn empty_native_root_store_is_rejected() {
        let error = root_store_from_certificates(Vec::new()).expect_err("empty roots rejected");
        assert!(matches!(error, MumbleError::InvalidConfig(_)));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn secure_tls_connector_loads_roots_or_returns_an_explicit_error() {
        match create_tls_connector(&ConnectionConfig::default()) {
            Ok(_) => {}
            Err(MumbleError::InvalidConfig(message)) => {
                assert!(message.contains("TLS root certificates"));
            }
            Err(error) => panic!("unexpected secure TLS setup error: {error}"),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn secure_tls_accepts_ca_signed_localhost_certificate() {
        let material = ca_signed_localhost_server();
        let connector = create_tls_connector(
            &ConnectionConfig::builder("localhost")
                .trust_roots(vec![material.root])
                .build(),
        )
        .unwrap();
        let (address, server_task) =
            start_test_tls_server(material.server_chain, material.server_key).await;
        let server_name = ServerName::try_from("localhost".to_string()).expect("valid test name");

        connector
            .connect(
                server_name,
                TcpStream::connect(address).await.expect("connect TCP"),
            )
            .await
            .expect("accept CA-signed localhost certificate");
        server_task
            .await
            .expect("test TLS server task")
            .expect("server accepts verified client");
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn secure_tls_rejects_untrusted_self_signed_certificate() {
        let trusted_material = ca_signed_localhost_server();
        let connector = create_tls_connector(
            &ConnectionConfig::builder("localhost")
                .trust_roots(vec![trusted_material.root])
                .build(),
        )
        .unwrap();
        let (server_chain, server_key) = self_signed_localhost_server();
        let (address, server_task) = start_test_tls_server(server_chain, server_key).await;
        let server_name = ServerName::try_from("localhost".to_string()).expect("valid test name");
        let error = match connector
            .connect(
                server_name,
                TcpStream::connect(address).await.expect("connect TCP"),
            )
            .await
        {
            Ok(_) => panic!("self-signed certificate unexpectedly accepted"),
            Err(error) => error,
        };

        assert!(
            matches!(
                error
                    .get_ref()
                    .and_then(|source| source.downcast_ref::<rustls::Error>()),
                Some(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::UnknownIssuer
                        | rustls::CertificateError::BadSignature
                ))
            ),
            "expected an untrusted-certificate error, got {error:?}"
        );
        let _ = server_task.await.expect("test TLS server task");
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn secure_tls_rejects_hostname_mismatch_for_ca_signed_certificate() {
        let material = ca_signed_localhost_server();
        let connector = create_tls_connector(
            &ConnectionConfig::builder("localhost")
                .trust_roots(vec![material.root])
                .build(),
        )
        .unwrap();
        let (address, server_task) =
            start_test_tls_server(material.server_chain, material.server_key).await;
        let server_name =
            ServerName::try_from("not-localhost".to_string()).expect("valid test name");
        let error = match connector
            .connect(
                server_name,
                TcpStream::connect(address).await.expect("connect TCP"),
            )
            .await
        {
            Ok(_) => panic!("hostname mismatch unexpectedly accepted"),
            Err(error) => error,
        };

        assert!(matches!(
            error
                .get_ref()
                .and_then(|source| source.downcast_ref::<rustls::Error>()),
            Some(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForNameContext { .. }
            ))
        ));
        let _ = server_task.await.expect("test TLS server task");
    }

    #[test]
    fn invalid_trust_or_identity_never_falls_back() {
        let builder = ConnectionConfig::builder("localhost");
        let invalid = CertificateDer::from(vec![1, 2, 3]);
        for cfg in [
            builder.clone().trust_roots(vec![]).build(),
            builder.clone().trust_roots(vec![invalid.clone()]).build(),
            builder
                .clone()
                .trust_roots(vec![invalid.clone()])
                .accept_invalid_certs(true)
                .build(),
            builder
                .client_identity(
                    vec![invalid],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(vec![1].into()),
                )
                .accept_invalid_certs(true)
                .build(),
        ] {
            assert!(matches!(
                create_tls_connector(&cfg),
                Err(MumbleError::InvalidConfig(_))
            ));
        }
    }

    #[test]
    fn insecure_tls_connector_can_be_constructed_after_explicit_opt_in() {
        create_tls_connector(
            &ConnectionConfig::builder("localhost")
                .accept_invalid_certs(true)
                .build(),
        )
        .expect("insecure TLS connector");
    }

    #[test]
    fn authenticate_message_contains_credentials() {
        let password = format!("{:x}", rand::random::<u128>());
        let first = format!("{:x}", rand::random::<u128>());
        let second = format!("{:x}", rand::random::<u128>());
        let config = ConnectionConfig::builder("example")
            .username("alice")
            .password(password.as_str())
            .tokens(vec![first.clone(), second.clone()])
            .client_type(ClientType::Bot)
            .build();

        let message = build_authenticate_message(&config);
        assert_eq!(message.username.as_deref(), Some("alice"));
        assert_eq!(message.password.as_deref(), Some(password.as_str()));
        assert_eq!(message.tokens, vec![first, second]);
        assert_eq!(message.client_type, Some(i32::from(ClientType::Bot)));
        assert_eq!(message.opus, Some(true));
    }

    #[tokio::test]
    async fn handle_pong_emits_event() {
        let connection = MumbleConnection::new(ConnectionConfig::new("localhost"));
        let mut receiver = connection.subscribe_events();
        let ping = crate::proto::mumble::Ping {
            timestamp: Some(super::current_millis()),
            ..Default::default()
        };

        connection.handle_pong(ping).await;

        match receiver.recv().await.expect("event available") {
            MumbleEvent::Ping { message, .. } => assert_eq!(message, ping),
            other => panic!("unexpected event: {:?}", other),
        }
    }

    #[tokio::test]
    async fn cryptsetup_updates_state_and_emits_event() {
        let state = Arc::new(Mutex::new(ClientState::default()));
        let (event_tx, mut event_rx) = broadcast::channel(4);

        let key = rand::random::<[u8; 16]>();
        let crypt = CryptSetup {
            key: Some(key.to_vec()),
            client_nonce: Some(vec![2; 16]),
            server_nonce: Some(vec![3; 16]),
        };
        let envelope =
            MessageEnvelope::try_from_message(TcpMessageKind::CryptSetup, &crypt).unwrap();

        let udp_notify = tokio::sync::Notify::new();
        let update = handle_inbound_message(
            envelope,
            &mut Joins::default(),
            &state,
            &event_tx,
            #[cfg(feature = "audio")]
            None,
            &udp_notify,
        )
        .await;
        match update {
            Some(CryptUpdate::Full(params)) => {
                assert_eq!(params.key, key);
                assert_eq!(params.client_nonce, [2; 16]);
                assert_eq!(params.server_nonce, [3; 16]);
            }
            other => panic!("unexpected crypt update: {:?}", other),
        }

        let guard = state.lock().await;
        let udp = guard.udp.as_ref().expect("udp state");
        assert_eq!(udp.key, key);
        assert_eq!(udp.client_nonce, [2; 16]);
        assert_eq!(udp.server_nonce, [3; 16]);
        drop(guard);

        match event_rx.recv().await.expect("event message") {
            MumbleEvent::CryptSetup(event) => {
                assert_eq!(event.key.unwrap(), key.to_vec());
            }
            other => panic!("unexpected event: {:?}", other),
        }
    }
}
