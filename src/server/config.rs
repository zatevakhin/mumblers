#[derive(Debug, Clone)]
#[cfg_attr(feature = "config", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "config", serde(deny_unknown_fields))]
pub struct ChannelConfig {
    pub name: String,
    #[cfg_attr(feature = "config", serde(default))]
    pub parent: Option<String>,
    #[cfg_attr(feature = "config", serde(default))]
    pub description: Option<String>,
    #[cfg_attr(feature = "config", serde(default))]
    pub position: Option<i32>,
    #[cfg_attr(feature = "config", serde(default))]
    pub max_users: Option<u32>,
    #[cfg_attr(feature = "config", serde(default))]
    pub noenter: Option<bool>,
    #[cfg_attr(feature = "config", serde(default))]
    pub silent: Option<bool>,
}

pub const MODERATE: u32 = 16;
pub const MOVE: u32 = 32;
pub const ENTER: u32 = 0x04;
pub const SPEAK: u32 = 0x08;
pub const TEXT: u32 = 0x200;
pub const LISTEN: u32 = 0x800;
pub const WHISPER: u32 = 0x100;
pub const DEFAULT_RIGHTS: u32 = 2 | ENTER | SPEAK | TEXT | LISTEN | WHISPER;

#[derive(Clone, Debug, Default)]
#[cfg_attr(
    feature = "config",
    derive(serde::Deserialize, serde::Serialize),
    serde(default, deny_unknown_fields)
)]
pub struct PermissionRule {
    pub channel: String,
    pub group: Option<String>,
    pub allow: u32,
    pub deny: u32,
}

#[derive(Clone)]
#[cfg_attr(
    feature = "config",
    derive(serde::Deserialize, serde::Serialize),
    serde(default, deny_unknown_fields)
)]
pub struct ServerConfig {
    /// Existing private account directory. Omit for configured-only operation.
    pub managed_directory: Option<std::path::PathBuf>,
    /// Client trust bundle used by mumblersd to request verified certificates.
    pub client_ca: Option<std::path::PathBuf>,
    pub docs_extensions: bool,
    pub paused_admission: bool,
    pub registered_only: bool,
    /// Group to accepted access tokens. Never selected by display name.
    pub groups: std::collections::BTreeMap<String, Vec<String>>,
    pub permissions: Vec<PermissionRule>,
    /// Pairs of unambiguous channel paths, advertised after the hierarchy.
    pub links: Vec<[String; 2]>,
    /// Total time for TLS and login, from TCP accept.
    pub handshake_timeout_secs: u32,
    pub connection_budget: u32,
    pub tracked_sources: u32,
    pub attempts_per_second: u32,
    pub attempts_per_ip: u32,
    pub auth_failures: u32,
    pub auto_ban_secs: u32,
    pub discovery_loopback_only: bool,
    pub discovery_per_second: u32,
    pub control_per_second: u32,
    pub admin_per_second: u32,
    pub max_pending: u32,
    pub max_pending_per_ip: u32,
    /// Authenticated control inactivity limit in seconds.
    #[cfg_attr(feature = "config", serde(default = "default_idle_timeout"))]
    pub idle_timeout_secs: u32,
    pub bind_host: String,
    pub bind_port: u16,
    pub udp_bind_port: u16,
    pub certificate: Option<String>,
    pub private_key: Option<String>,
    pub server_name: Option<String>,
    pub welcome_text: Option<String>,
    pub max_bandwidth: Option<u32>,
    /// Answer modern extended UDP queries before login.
    pub discovery: bool,
    pub max_listeners_per_channel: Option<u32>,
    pub max_listened_channels_per_user: Option<u32>,
    pub allow_anonymous: Option<bool>,
    #[cfg_attr(feature = "config", serde(default = "default_channel_name"))]
    pub default_channel: String,
    #[cfg_attr(feature = "config", serde(default))]
    pub channels: Vec<ChannelConfig>,
    #[cfg_attr(feature = "config", serde(default = "default_codec_alpha"))]
    pub codec_alpha: i32,
    #[cfg_attr(feature = "config", serde(default = "default_codec_beta"))]
    pub codec_beta: i32,
    #[cfg_attr(feature = "config", serde(default = "default_codec_prefer_alpha"))]
    pub codec_prefer_alpha: bool,
    #[cfg_attr(feature = "config", serde(default = "default_enable_opus"))]
    pub enable_opus: bool,
    pub recording_allowed: bool,
    pub allow_html: bool,
    pub message_length: u32,
    pub image_message_length: u32,
    pub udp_packets_per_second: u32,
    pub suggest_version_v1: Option<u32>,
    pub suggest_version_v2: Option<u64>,
    pub suggest_positional: Option<bool>,
    pub suggest_push_to_talk: Option<bool>,
    #[cfg_attr(feature = "config", serde(default))]
    pub max_users: Option<u32>,
    #[cfg_attr(feature = "config", serde(default))]
    pub password: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            managed_directory: None,
            client_ca: None,
            docs_extensions: false,
            paused_admission: false,
            registered_only: false,
            groups: Default::default(),
            permissions: Vec::new(),
            links: Vec::new(),
            handshake_timeout_secs: 30,
            connection_budget: 512,
            tracked_sources: 4096,
            attempts_per_second: 128,
            attempts_per_ip: 32,
            auth_failures: 8,
            auto_ban_secs: 60,
            discovery_loopback_only: true,
            discovery_per_second: 16,
            control_per_second: 256,
            admin_per_second: 64,
            max_pending: 64,
            max_pending_per_ip: 8,
            idle_timeout_secs: default_idle_timeout(),
            bind_host: "127.0.0.1".to_string(),
            bind_port: 64738,
            udp_bind_port: 64738,
            certificate: None,
            private_key: None,
            server_name: Some("mumblers".to_string()),
            welcome_text: Some("Welcome".to_string()),
            max_bandwidth: Some(72000),
            discovery: true,
            max_listeners_per_channel: None,
            max_listened_channels_per_user: None,
            allow_anonymous: Some(true),
            default_channel: default_channel_name(),
            channels: Vec::new(),
            codec_alpha: default_codec_alpha(),
            codec_beta: default_codec_beta(),
            codec_prefer_alpha: default_codec_prefer_alpha(),
            enable_opus: default_enable_opus(),
            recording_allowed: true,
            allow_html: true,
            message_length: 5000,
            image_message_length: 131072,
            udp_packets_per_second: 200,
            suggest_version_v1: None,
            suggest_version_v2: None,
            suggest_positional: None,
            suggest_push_to_talk: None,
            max_users: None,
            password: None,
        }
    }
}

fn default_channel_name() -> String {
    "Root".to_string()
}

fn default_codec_alpha() -> i32 {
    0x8000_000bu32 as i32
}

fn default_codec_beta() -> i32 {
    0x8000_000bu32 as i32
}

fn default_codec_prefer_alpha() -> bool {
    true
}

fn default_idle_timeout() -> u32 {
    30
}

fn default_enable_opus() -> bool {
    true
}

impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConfig")
            .field("bind_host", &self.bind_host)
            .field("bind_port", &self.bind_port)
            .field("udp_bind_port", &self.udp_bind_port)
            .field("password_configured", &self.password.is_some())
            .finish_non_exhaustive()
    }
}

impl ServerConfig {
    pub(crate) fn policy(&self) -> crate::proto::mumble::ServerConfig {
        crate::proto::mumble::ServerConfig {
            max_bandwidth: self.max_bandwidth,
            welcome_text: self.welcome_text.clone(),
            allow_html: Some(self.allow_html),
            message_length: Some(self.message_length),
            image_message_length: Some(self.image_message_length),
            max_users: self.max_users,
            recording_allowed: Some(self.recording_allowed),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.control_per_second < 2 {
            return Err(
                "control_per_second must allow Version and Authenticate (minimum 2)".into(),
            );
        }
        if !(1..=4096).contains(&self.connection_budget)
            || !(1..=65536).contains(&self.tracked_sources)
            || [
                self.attempts_per_second,
                self.attempts_per_ip,
                self.auth_failures,
                self.auto_ban_secs,
                self.control_per_second,
                self.admin_per_second,
            ]
            .contains(&0)
        {
            return Err("invalid admission or control budget".into());
        }
        if self.registered_only && self.managed_directory.is_none() {
            return Err("registered_only requires managed_directory".into());
        }
        if self.paused_admission && !self.docs_extensions {
            return Err("paused_admission requires docs_extensions".into());
        }
        self.bind_host
            .parse::<std::net::IpAddr>()
            .map_err(|_| "bind_host must be an IP address")?;
        for text in self
            .channels
            .iter()
            .filter_map(|ch| ch.description.as_deref())
        {
            self.policy().check_blob(text)?;
        }
        if self.password.as_ref().is_some_and(String::is_empty) {
            return Err("configured password cannot be empty".into());
        }
        if self
            .server_name
            .as_ref()
            .is_some_and(|s| s.trim().is_empty())
        {
            return Err("server_name cannot be empty".into());
        }
        if self.handshake_timeout_secs == 0 || self.max_pending == 0 || self.max_pending_per_ip == 0
        {
            return Err(
                "handshake_timeout_secs, max_pending and max_pending_per_ip must be positive"
                    .into(),
            );
        }
        if self.idle_timeout_secs == 0 {
            return Err("idle_timeout_secs must be positive".into());
        }
        if self.certificate.is_some() != self.private_key.is_some()
            || [&self.certificate, &self.private_key]
                .iter()
                .any(|v| v.as_ref().is_some_and(|s| s.trim().is_empty()))
        {
            return Err("certificate and private_key paths must be supplied together".into());
        }
        let (_, names, _, _) = super::state::build_channels(self)?;
        if self
            .groups
            .iter()
            .any(|(name, tokens)| name.trim().is_empty() || tokens.iter().any(String::is_empty))
        {
            return Err("empty group name or access token".into());
        }
        for [a, b] in &self.links {
            if !names.contains_key(a) || !names.contains_key(b) || names[a] == names[b] {
                return Err("invalid channel link endpoints".into());
            }
        }
        for rule in &self.permissions {
            if !names.contains_key(&rule.channel)
                || rule
                    .group
                    .as_ref()
                    .is_some_and(|group| !self.groups.contains_key(group))
            {
                return Err("unknown or ambiguous permission channel or group".into());
            }
            if (rule.allow | rule.deny) & !(DEFAULT_RIGHTS | MODERATE | MOVE | 1) != 0
                || rule.allow & rule.deny != 0
            {
                return Err("unsupported or conflicting permission bits".into());
            }
        }
        Ok(())
    }

    /// Apply supported environment overrides after file defaults. Never include TOML contents in errors.
    #[cfg(feature = "config")]
    pub fn from_toml_str(s: &str) -> Result<Self, String> {
        let mut cfg: Self = toml::from_str(s).map_err(|e: toml::de::Error| {
            format!(
                "invalid server TOML at byte {} (check field names and types)",
                e.span().map_or(0, |r| r.start)
            )
        })?;
        fn env(name: &str) -> Result<Option<String>, String> {
            match std::env::var(name) {
                Ok(v) => Ok(Some(v)),
                Err(std::env::VarError::NotPresent) => Ok(None),
                Err(_) => Err(format!("invalid Unicode in {name}")),
            }
        }
        macro_rules! field {
            ($name:literal,$key:ident,$convert:expr) => {
                if let Some(value) = env($name)? {
                    cfg.$key =
                        ($convert)(&value).ok_or_else(|| format!("invalid override: {}", $name))?;
                }
            };
        }
        fn codec(v: &str) -> Option<i32> {
            if let Some(hex) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
                u32::from_str_radix(hex, 16).ok().map(|n| n as i32)
            } else {
                v.parse().ok()
            }
        }
        if let Some(host) = env("MUMBLE_BIND_HOST")? {
            cfg.bind_host = host;
        }
        field!(
            "MUMBLE_HANDSHAKE_TIMEOUT_SECS",
            handshake_timeout_secs,
            |s: &str| s.parse().ok()
        );
        field!("MUMBLE_MAX_PENDING", max_pending, |s: &str| s.parse().ok());
        field!(
            "MUMBLE_MAX_PENDING_PER_IP",
            max_pending_per_ip,
            |s: &str| s.parse().ok()
        );
        field!("MUMBLE_IDLE_TIMEOUT_SECS", idle_timeout_secs, |s: &str| s
            .parse()
            .ok());
        field!("MUMBLE_ALLOW_HTML", allow_html, |s: &str| s.parse().ok());
        field!("MUMBLE_MESSAGE_LENGTH", message_length, |s: &str| s
            .parse()
            .ok());
        field!(
            "MUMBLE_IMAGE_MESSAGE_LENGTH",
            image_message_length,
            |s: &str| s.parse().ok()
        );
        field!("MUMBLE_RECORDING_ALLOWED", recording_allowed, |s: &str| s
            .parse()
            .ok());
        field!(
            "MUMBLE_UDP_PACKETS_PER_SECOND",
            udp_packets_per_second,
            |s: &str| s.parse().ok()
        );
        field!(
            "MUMBLE_MAX_LISTENERS_PER_CHANNEL",
            max_listeners_per_channel,
            |s: &str| s.parse().ok().map(Some)
        );
        field!(
            "MUMBLE_MAX_LISTENED_CHANNELS_PER_USER",
            max_listened_channels_per_user,
            |s: &str| s.parse().ok().map(Some)
        );
        field!("MUMBLE_DISCOVERY", discovery, |s: &str| s.parse().ok());
        field!("MUMBLE_BIND_PORT", bind_port, |s: &str| s.parse().ok());
        field!("MUMBLE_UDP_BIND_PORT", udp_bind_port, |s: &str| s
            .parse()
            .ok());
        field!("MUMBLE_MAX_USERS", max_users, |s: &str| s
            .parse()
            .ok()
            .map(Some));
        field!("MUMBLE_MAX_BANDWIDTH", max_bandwidth, |s: &str| s
            .parse()
            .ok()
            .map(Some));
        field!("MUMBLE_ALLOW_ANONYMOUS", allow_anonymous, |s: &str| s
            .parse()
            .ok()
            .map(Some));
        field!("MUMBLE_ENABLE_OPUS", enable_opus, |s: &str| s.parse().ok());
        field!(
            "MUMBLE_CODEC_PREFER_ALPHA",
            codec_prefer_alpha,
            |s: &str| s.parse().ok()
        );
        field!("MUMBLE_CODEC_ALPHA", codec_alpha, codec);
        field!("MUMBLE_CODEC_BETA", codec_beta, codec);
        if let Some(channel) = env("MUMBLE_DEFAULT_CHANNEL")? {
            cfg.default_channel = channel;
        }
        for (name, field) in [
            ("MUMBLE_CERTIFICATE", &mut cfg.certificate),
            ("MUMBLE_PRIVATE_KEY", &mut cfg.private_key),
            ("MUMBLE_SERVER_NAME", &mut cfg.server_name),
            ("MUMBLE_WELCOME_TEXT", &mut cfg.welcome_text),
            ("MUMBLE_PASSWORD", &mut cfg.password),
        ] {
            if let Some(value) = env(name)? {
                *field = Some(value);
            }
        }
        cfg.validate()?;
        Ok(cfg)
    }
}
