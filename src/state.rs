use std::collections::HashMap;

use crate::channels::SharedChannels;
use crate::proto::mumble::{CodecVersion, UserState};

/// Client-side representation of a remote user's state.
#[derive(Clone, Debug, Default)]
pub struct ClientUserInfo {
    pub name: Option<String>,
    pub channel_id: u32,
    pub listening_channels: std::collections::HashSet<u32>,
    pub self_mute: bool,
    pub self_deaf: bool,
    pub mute: bool,
    pub deaf: bool,
    pub suppress: bool,
    pub priority_speaker: bool,
    pub recording: bool,
    pub user_id: Option<u32>,
    pub comment: Option<String>,
    pub hash: Option<String>,
}

impl ClientUserInfo {
    /// Apply incremental fields from a `UserState` protobuf message.
    pub fn apply_update(&mut self, us: &UserState) {
        self.listening_channels.extend(&us.listening_channel_add);
        for id in &us.listening_channel_remove {
            self.listening_channels.remove(id);
        }
        if let Some(name) = &us.name {
            self.name = Some(name.clone());
        }
        if let Some(channel_id) = us.channel_id {
            self.channel_id = channel_id;
        }
        if let Some(v) = us.self_mute {
            self.self_mute = v;
        }
        if let Some(v) = us.self_deaf {
            self.self_deaf = v;
        }
        if let Some(v) = us.mute {
            self.mute = v;
        }
        if let Some(v) = us.deaf {
            self.deaf = v;
        }
        if let Some(v) = us.suppress {
            self.suppress = v;
        }
        if let Some(v) = us.priority_speaker {
            self.priority_speaker = v;
        }
        if let Some(v) = us.recording {
            self.recording = v;
        }
        if us.user_id.is_some() {
            self.user_id = us.user_id;
        }
        if us.comment.is_some() {
            self.comment = us.comment.clone();
        }
        if us.hash.is_some() {
            self.hash = us.hash.clone();
        }
    }
}

/// Transport selected for outbound or observed on inbound voice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoiceRoute {
    Udp,
    Tcp,
}

/// Running moments of matching probe round trips. Variance is population variance.
#[derive(Clone, Debug, Default)]
pub struct Latency {
    pub samples: u64,
    pub mean_ms: f64,
    pub variance_ms2: f64,
}
impl Latency {
    pub(crate) fn observe(&mut self, ms: f64) {
        let count = self.samples as f64;
        self.samples = self.samples.saturating_add(1);
        let delta = ms - self.mean_ms;
        self.mean_ms += delta / self.samples as f64;
        self.variance_ms2 =
            (self.variance_ms2 * count + delta * (ms - self.mean_ms)) / self.samples as f64;
    }
}

/// Client-side state captured after connecting.
#[derive(Clone, Debug)]
pub struct ClientState {
    /// True if the client completed the authentication handshake.
    pub is_connected: bool,
    /// Total number of pings sent.
    pub ping_sent: u64,
    /// Total number of pings received from the server.
    pub ping_received: u64,
    /// Average round-trip time in milliseconds.
    pub ping_average_ms: f64,
    pub ping_variance_ms2: f64,
    pub udp_ping: Latency,
    /// Last authenticated, matched peer report, never merged into local counters.
    pub peer_ping: Option<crate::proto::mumble::Ping>,
    /// The local counters reported in the next control Ping.
    pub local_ping: crate::proto::mumble::Ping,
    pub(crate) pending_pings: std::collections::VecDeque<(u64, std::time::Instant)>,
    /// Timestamp (ms since UNIX epoch) when the last ping was received.
    pub last_ping_received_ms: Option<u128>,
    /// Session identifier assigned by the server.
    pub session_id: Option<u32>,
    /// Cache of user info keyed by session id.
    pub users: HashMap<u32, ClientUserInfo>,
    /// Server's max bandwidth allocation for this client.
    pub max_bandwidth: Option<u32>,
    /// Aggregated permissions for the root channel.
    pub permissions: Option<u64>,
    pub channel_permissions: HashMap<u32, u32>,
    /// Welcome text presented by the server.
    pub welcome_text: Option<String>,
    /// Server-provided codec negotiation preferences.
    pub codec_version: Option<CodecVersion>,
    pub(crate) modern: bool,
    /// Server configuration limits received via ServerConfig message.
    pub server_config: Option<crate::proto::mumble::ServerConfig>,
    pub suggestions: Option<crate::proto::mumble::SuggestConfig>,
    /// Cryptographic parameters provided via CryptSetup for the UDP tunnel.
    pub udp: Option<UdpState>,
    /// Local socket/task exists, independent of peer reachability.
    pub udp_local: bool,
    /// A current authenticated Ping was echoed; not proof of voice delivery.
    pub udp_ready: bool,
    /// Transport of the most recently received Audio, never a Ping.
    pub received_voice_route: Option<VoiceRoute>,
    /// Channel hierarchy and management.
    pub channels: SharedChannels,
}

impl ClientState {
    pub fn merge_policy(&mut self, delta: &crate::proto::mumble::ServerConfig) {
        let current = self.server_config.get_or_insert_default();
        self.max_bandwidth = delta.max_bandwidth.or(self.max_bandwidth);
        if delta.welcome_text.is_some() {
            self.welcome_text.clone_from(&delta.welcome_text);
        }
        current.max_bandwidth = self.max_bandwidth;
        current.welcome_text.clone_from(&self.welcome_text);
        current.message_length = delta.message_length.or(current.message_length);
        current.image_message_length = delta.image_message_length.or(current.image_message_length);
        current.allow_html = delta.allow_html.or(current.allow_html);
        current.max_users = delta.max_users.or(current.max_users);
        current.recording_allowed = delta.recording_allowed.or(current.recording_allowed);
    }

    /// Preferred path for the next voice frame, or None without agreement.
    pub fn voice_route(&self) -> Option<VoiceRoute> {
        (self.is_connected && self.opus_available()).then_some(if self.udp_ready {
            VoiceRoute::Udp
        } else {
            VoiceRoute::Tcp
        })
    }

    /// Voice requires both a modern wire profile and an active Opus selection.
    /// A later non-Opus CodecVersion suspends voice, not the control session.
    pub fn opus_available(&self) -> bool {
        self.modern && self.codec_version.and_then(|c| c.opus) == Some(true)
    }

    pub fn get_users_in_channel(&self, channel_id: u32) -> Vec<u32> {
        self.users
            .iter()
            .filter_map(|(session, info)| {
                if info.channel_id == channel_id {
                    Some(*session)
                } else {
                    None
                }
            })
            .collect()
    }

    pub fn get_user_session(&self, name: &str) -> Option<u32> {
        let mut matches = self.users.iter().filter_map(|(session, info)| {
            if info.name.as_deref() == Some(name) {
                Some(*session)
            } else {
                None
            }
        });
        let found = matches.next()?;
        matches.next().is_none().then_some(found)
    }

    pub async fn remove_channel(&mut self, id: u32) -> bool {
        let mut rooms = self.channels.lock().await;
        if rooms.remove(id).is_none() {
            return false;
        }
        self.channel_permissions
            .retain(|channel, _| rooms.get(*channel).is_some());
        for user in self.users.values_mut() {
            if rooms.get(user.channel_id).is_none() {
                user.channel_id = 0;
            }
            user.listening_channels
                .retain(|id| rooms.get(*id).is_some());
        }
        true
    }

    /// Get the channel ID for a given user session.
    pub fn user_channel(&self, session: u32) -> Option<u32> {
        self.users.get(&session).map(|info| info.channel_id)
    }
}

impl Default for ClientState {
    fn default() -> Self {
        Self {
            is_connected: false,
            ping_sent: 0,
            ping_received: 0,
            ping_average_ms: 0.0,
            ping_variance_ms2: 0.,
            udp_ping: Latency::default(),
            peer_ping: None,
            pending_pings: Default::default(),
            local_ping: crate::proto::mumble::Ping {
                good: Some(0),
                late: Some(0),
                lost: Some(0),
                resync: Some(0),
                udp_packets: Some(0),
                tcp_packets: Some(0),
                ..Default::default()
            },
            last_ping_received_ms: None,
            session_id: None,
            users: HashMap::new(),
            max_bandwidth: None,
            permissions: None,
            channel_permissions: HashMap::new(),
            welcome_text: None,
            codec_version: None,
            modern: false,
            server_config: None,
            suggestions: None,
            udp: None,
            udp_local: false,
            udp_ready: false,
            received_voice_route: None,
            channels: crate::channels::new_shared_channels(),
        }
    }
}

/// Parameters required to initialise the UDP voice tunnel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpState {
    /// Symmetric AES key.
    pub key: [u8; 16],
    /// Client nonce provided by the server.
    pub client_nonce: [u8; 16],
    /// Server nonce provided by the server.
    pub server_nonce: [u8; 16],
}

impl crate::proto::mumble::ServerConfig {
    pub(crate) fn check_text(&self, body: &str) -> Result<(), &'static str> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        if self.allow_html == Some(false)
            && body.split('<').skip(1).any(|s| {
                s.starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '/' | '!' | '?'))
                    && s.contains('>')
            })
        {
            return Err("HTML disabled");
        }
        // Account for inline image data by decoded bytes, not base64 size.
        let mut length = body.len();
        let mut rest = body;
        while let Some((_, tail)) = rest.split_once("data:image/") {
            let Some((_, data)) = tail.split_once(";base64,") else {
                break;
            };
            let end = data.find(['\"', '\'', '>', ' ']).unwrap_or(data.len());
            let bytes = STANDARD
                .decode(&data[..end])
                .map_err(|_| "invalid inline image")?;
            if self
                .image_message_length
                .is_some_and(|max| bytes.len() > max as usize)
            {
                return Err("image too large");
            }
            length -= end;
            rest = &data[end..];
        }
        if self.message_length.is_some_and(|max| length > max as usize) {
            return Err("text too long");
        }
        Ok(())
    }
    pub(crate) fn check_user(&self, user: &UserState) -> Result<(), &'static str> {
        if self.recording_allowed == Some(false) && user.recording == Some(true) {
            return Err("recording disabled");
        }
        if let Some(text) = &user.comment {
            self.check_text(text)?;
        }
        if let (Some(limit), Some(texture)) = (self.image_message_length, &user.texture) {
            if texture.len() > limit as usize {
                return Err("texture too large");
            }
        }
        Ok(())
    }
}
