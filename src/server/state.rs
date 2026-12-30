mod acl;
pub(super) mod diagnostics;
mod live;
pub(super) mod moderation;
#[cfg(feature = "managed")]
mod persistence;
use super::config::{DEFAULT_RIGHTS, ENTER, LISTEN, SPEAK};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{mpsc, RwLock};

use super::config::{ChannelConfig, ServerConfig};
use crate::crypto::ocb2::CryptStateOcb2;
use crate::messages::MumbleMessage;
use crate::proto::mumble::voice_target::Target as VoiceTargetEntry;

pub type SessionId = u32;

type ChannelBuild = (
    HashMap<u32, ChannelInfo>,
    HashMap<String, u32>,
    HashMap<u32, HashSet<SessionId>>,
    u32,
);

use crate::state::VoiceRoute;

#[derive(Debug, Clone)]
pub struct ChannelInfo {
    pub id: u32,
    pub name: String,
    pub parent: Option<u32>,
    pub description: Option<String>,
    pub position: Option<i32>,
    pub max_users: Option<u32>,
    pub no_enter: bool,
    pub silent: bool,
}

#[derive(Debug, Clone)]
pub struct UserInfo {
    pub session: SessionId,
    pub name: Option<String>,
    pub channel_id: u32,
    pub self_mute: bool,
    pub self_deaf: bool,
    pub mute: bool,
    pub deaf: bool,
    pub suppress: bool,
    pub priority_speaker: bool,
    pub recording: bool,
    pub user_id: Option<u32>,
    pub comment: Option<String>,
    pub texture: Option<Vec<u8>>,
    pub hash: Option<String>,
}

impl UserInfo {
    /// Create a new `UserInfo` with all flags defaulted to false/None.
    pub fn new(session: SessionId, channel_id: u32) -> Self {
        Self {
            session,
            name: None,
            channel_id,
            self_mute: false,
            self_deaf: false,
            mute: false,
            deaf: false,
            suppress: false,
            priority_speaker: false,
            recording: false,
            user_id: None,
            comment: None,
            texture: None,
            hash: None,
        }
    }

    /// Convert to a protobuf `UserState` with all tracked fields populated.
    pub fn to_user_state(&self) -> crate::proto::mumble::UserState {
        let (comment, comment_hash) = crate::state::advertised(&self.comment);
        let (texture, texture_hash) = crate::state::advertised(&self.texture);
        crate::proto::mumble::UserState {
            session: Some(self.session),
            name: self.name.clone(),
            channel_id: Some(self.channel_id),
            self_mute: Some(self.self_mute),
            self_deaf: Some(self.self_deaf),
            mute: Some(self.mute),
            deaf: Some(self.deaf),
            suppress: Some(self.suppress),
            priority_speaker: Some(self.priority_speaker),
            recording: Some(self.recording),
            user_id: self.user_id,
            comment,
            comment_hash,
            texture,
            texture_hash,
            hash: self.hash.clone(),
            ..Default::default()
        }
    }

    /// Apply fields from an incoming `UserState` protobuf.
    ///
    /// Only fields that are `Some` in the incoming message are updated;
    /// unset fields are left unchanged.
    pub fn apply_update(&mut self, us: &crate::proto::mumble::UserState) {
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
        if us.self_deaf == Some(true) {
            self.self_mute = true;
        } else if us.self_mute == Some(false) {
            self.self_deaf = false;
        }
        if us.deaf == Some(true) {
            self.mute = true;
        } else if us.mute == Some(false) {
            self.deaf = false;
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
        if us.texture.is_some() {
            self.texture.clone_from(&us.texture);
        }
        if us.comment.is_some() {
            self.comment = us.comment.clone();
        }
        if us.hash.is_some() {
            self.hash = us.hash.clone();
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct UdpCrypt {
    pub key: [u8; 16],
    pub server_nonce: [u8; 16],
    pub client_nonce: [u8; 16],
}

#[derive(Debug, Default)]
pub(super) struct UdpCryptUpdate {
    pub key: Option<[u8; 16]>,
    pub server_nonce: Option<[u8; 16]>,
    pub client_nonce: Option<[u8; 16]>,
}

#[derive(Debug, Clone, Default)]
pub struct VoiceStats {
    pub peer_ping: Option<crate::proto::mumble::Ping>,
    pub resyncs: u32,
    pub packets: u64,
    pub last_frame: Option<u64>,
    pub last_update: Option<Instant>,
    pub good: u32,
    pub late: u32,
    pub lost: i32,
}

#[derive(Debug, Clone, Copy)]
pub struct VoiceMetrics {
    pub good: u32,
    pub late: u32,
    pub lost: i32,
}

#[derive(Debug)]
pub enum ChannelError {
    UnknownUser(SessionId),
    UnknownChannel(u32),
    NoEnter(String),
    Full(String),
}

// A reservation is held only by its handshake. Abandoned attempts cannot
// keep a name or slot alive and are never visible in the roster.
struct Reservation {
    name: String,
    channel: u32,
}
pub(super) struct Admission {
    pub user: UserInfo,
    _reservation: Arc<Reservation>,
    pub groups: HashSet<String>,
}

#[derive(Debug, Default)]
struct Traffic {
    plugin: std::collections::VecDeque<Instant>,
    udp: std::collections::VecDeque<Instant>,
    voice: std::collections::VecDeque<(Instant, u32)>,
    bits: u32,
}

#[derive(Debug, Default)]
struct InnerState {
    next_session: SessionId,
    store: Option<super::managed::Store>,
    certificates: HashMap<u32, Vec<u8>>,
    fingerprints: HashMap<u32, String>,
    bots: HashSet<SessionId>,
    users: HashMap<SessionId, UserInfo>,
    user_names: HashMap<String, SessionId>,
    pending: Vec<std::sync::Weak<Reservation>>,
    conns: HashMap<SessionId, mpsc::Sender<MumbleMessage>>,
    stalled: HashMap<SessionId, tokio::sync::oneshot::Sender<bool>>,
    crypt: HashMap<SessionId, UdpCrypt>,
    groups: HashMap<SessionId, HashSet<String>>,
    listeners: HashMap<SessionId, HashMap<u32, f32>>,
    plugin_contexts: HashMap<SessionId, Vec<u8>>,
    peers: HashMap<SessionId, IpAddr>,
    udp_pair: HashMap<SessionId, SocketAddr>,
    udp_pair_by_addr: HashMap<SocketAddr, SessionId>,
    crypt_states: HashMap<SessionId, Arc<tokio::sync::Mutex<CryptStateOcb2>>>,
    voice_route: HashMap<SessionId, VoiceRoute>,
    connections: HashMap<u32, diagnostics::ConnectionInfo>,
    voice_stats: HashMap<SessionId, VoiceStats>,
    traffic: HashMap<SessionId, Traffic>,
    last_resync_request: HashMap<SessionId, Instant>,
    /// Per-session voice target storage: session -> (target_id -> targets).
    voice_targets: HashMap<SessionId, HashMap<u32, Vec<VoiceTargetEntry>>>,
    channels: HashMap<u32, ChannelInfo>,
    policy: crate::proto::mumble::ServerConfig,
    temporary: HashSet<u32>,
    next_room: u32,
    links: Vec<[u32; 2]>,
    rules: Vec<(u32, super::PermissionRule)>,
    acls: HashMap<u32, crate::proto::mumble::Acl>,
    channel_name_idx: HashMap<String, u32>,
    channel_members: HashMap<u32, HashSet<SessionId>>,
    default_channel: u32,
}

#[derive(Debug)]
pub(super) struct Action {
    pub info: crate::proto::mumble::ContextActionModify,
    pub required: u32,
    pub tx: mpsc::Sender<super::Invocation>,
}

#[derive(Debug, Clone)]
pub struct ServerState {
    pub(super) admission: Arc<std::sync::Mutex<super::limits::AdmissionLimits>>,
    pub(super) discovery: Arc<std::sync::Mutex<super::limits::Discovery>>,
    pub(super) actions: Arc<RwLock<HashMap<String, Action>>>,
    inner: Arc<RwLock<InnerState>>,
    pub(super) roster: Arc<tokio::sync::Mutex<()>>,
    pub cfg: ServerConfig,
    pub udp: Arc<tokio::sync::Mutex<Option<Arc<tokio::net::UdpSocket>>>>,
}

impl InnerState {
    fn detach(&mut self, session: u32) {
        if let Some(info) = self.users.remove(&session) {
            if let Some(name) = info.name {
                self.user_names.remove(&name.to_ascii_lowercase());
            }
            if let Some(members) = self.channel_members.get_mut(&info.channel_id) {
                members.remove(&session);
            }
        }
        self.listeners.remove(&session);
        self.conns.remove(&session);
        self.stalled.remove(&session);
        self.crypt.remove(&session);
        self.groups.remove(&session);
        self.plugin_contexts.remove(&session);
        self.bots.remove(&session);
        self.certificates.remove(&session);
        self.peers.remove(&session);
        self.fingerprints.remove(&session);
        if let Some(addr) = self.udp_pair.remove(&session) {
            self.udp_pair_by_addr.remove(&addr);
        }
        self.crypt_states.remove(&session);
        self.voice_route.remove(&session);
        self.connections.remove(&session);
        self.voice_stats.remove(&session);
        self.traffic.remove(&session);
        self.last_resync_request.remove(&session);
        self.voice_targets.remove(&session);
    }
}

impl ServerState {
    pub fn new(cfg: ServerConfig) -> Result<Self, String> {
        let (channels, name_idx, members, default_channel) = build_channels(&cfg)?;
        if cfg
            .links
            .iter()
            .flatten()
            .chain(cfg.permissions.iter().map(|r| &r.channel))
            .any(|name| !name_idx.contains_key(name))
        {
            return Err("unknown channel reference".into());
        }
        let mut initial = InnerState {
            next_session: 1,
            store: None,
            certificates: HashMap::new(),
            fingerprints: HashMap::new(),
            bots: HashSet::new(),
            users: HashMap::new(),
            user_names: HashMap::new(),
            pending: Vec::new(),
            conns: HashMap::new(),
            stalled: HashMap::new(),
            crypt: HashMap::new(),
            groups: HashMap::new(),
            listeners: HashMap::new(),
            plugin_contexts: HashMap::new(),
            peers: HashMap::new(),
            udp_pair: HashMap::new(),
            udp_pair_by_addr: HashMap::new(),
            crypt_states: HashMap::new(),
            voice_route: HashMap::new(),
            connections: HashMap::new(),
            voice_stats: HashMap::new(),
            traffic: HashMap::new(),
            last_resync_request: HashMap::new(),
            voice_targets: HashMap::new(),
            channels,
            policy: cfg.policy(),
            temporary: HashSet::new(),
            next_room: cfg.channels.len() as u32 + 1,
            links: cfg
                .links
                .iter()
                .map(|[a, b]| {
                    let mut edge = [name_idx[a], name_idx[b]];
                    edge.sort();
                    edge
                })
                .collect(),
            acls: HashMap::new(),
            rules: cfg
                .permissions
                .iter()
                .map(|r| (name_idx[&r.channel], r.clone()))
                .collect(),
            channel_name_idx: name_idx,
            channel_members: members,
            default_channel,
        };
        if let Some(dir) = &cfg.managed_directory {
            #[cfg(feature = "managed")]
            let store = super::managed::Store::open(dir, |data| initial.seed_or_restore(data));
            #[cfg(not(feature = "managed"))]
            let store = super::managed::Store::open(dir);
            initial.store = Some(store.map_err(|e| format!("managed directory unavailable: {e}"))?);
        }
        Ok(Self {
            roster: Default::default(),
            admission: Default::default(),
            discovery: Default::default(),
            actions: Default::default(),
            inner: Arc::new(RwLock::new(initial)),
            cfg,
            udp: Arc::new(tokio::sync::Mutex::new(None)),
        })
    }

    pub async fn alloc_session(&self) -> SessionId {
        let mut g = self.inner.write().await;
        let id = g.next_session;
        g.next_session += 1;
        id
    }

    pub(super) async fn invoke(&self, caller: u32, request: crate::proto::mumble::ContextAction) {
        let actions = self.actions.read().await;
        let Some(action) = actions.get(&request.action) else {
            return;
        };
        let g = self.inner.read().await;
        let (context, room) = match (request.session, request.channel_id) {
            (None, None) => (1, 0),
            (None, Some(id)) => (2, id),
            (Some(id), None) => {
                let Some(user) = g.users.get(&id) else { return };
                (4, user.channel_id)
            }
            _ => return,
        };
        let mask = self.session_mask(&g, room, caller);
        if action.info.context.unwrap_or_default() & context != 0
            && mask & 2 != 0
            && mask & action.required == action.required
        {
            let tx = action.tx.clone();
            drop(g);
            drop(actions);
            let _ = tx.send(super::Invocation { caller, request }).await;
        }
    }

    pub async fn default_channel_id(&self) -> u32 {
        let g = self.inner.read().await;
        g.default_channel
    }

    pub(super) async fn set_description(&self, id: u32, text: String) {
        if let Some(room) = self.inner.write().await.channels.get_mut(&id) {
            room.description = Some(text);
        }
    }
    pub async fn channel_info(&self, channel_id: u32) -> Option<ChannelInfo> {
        let g = self.inner.read().await;
        g.channels.get(&channel_id).cloned()
    }

    pub async fn channel_id_by_name(&self, name: &str) -> Option<u32> {
        let g = self.inner.read().await;
        g.channel_name_idx.get(name).copied()
    }

    pub async fn channels_snapshot(&self) -> Vec<ChannelInfo> {
        let g = self.inner.read().await;
        let mut chans: Vec<_> = g.channels.values().cloned().collect();
        chans.sort_by_key(|c| {
            let mut depth = 0;
            let mut current = c;
            while let Some(parent) = current.parent {
                depth += 1;
                current = &g.channels[&parent];
            }
            (depth, c.id)
        });
        chans
    }

    fn resolve_groups(&self, tokens: &[String]) -> HashSet<String> {
        self.cfg
            .groups
            .iter()
            .filter(|(_, valid)| valid.iter().any(|t| !t.is_empty() && tokens.contains(t)))
            .map(|(name, _)| name.clone())
            .collect()
    }

    fn session_mask(&self, g: &InnerState, channel: u32, session: u32) -> u32 {
        self.mask(
            g,
            channel,
            g.groups.get(&session),
            g.users.get(&session).and_then(|u| u.user_id),
        )
    }
    fn mask(
        &self,
        g: &InnerState,
        channel: u32,
        groups: Option<&HashSet<String>>,
        user: Option<u32>,
    ) -> u32 {
        let Some(room) = g.channels.get(&channel) else {
            return 0;
        };
        let mut mask = DEFAULT_RIGHTS;
        for (id, rule) in &g.rules {
            if *id == channel
                && rule
                    .group
                    .as_ref()
                    .is_none_or(|name| groups.is_some_and(|set| set.contains(name)))
            {
                mask = (mask | rule.allow) & !rule.deny;
            }
        }
        mask = if user == Some(0) {
            DEFAULT_RIGHTS | 1 | super::MOVE | super::MODERATE | 0xf0000
        } else {
            g.acl_mask(channel, user, mask)
        };
        if room.no_enter {
            mask &= !ENTER;
        }
        if room.silent {
            mask &= !(SPEAK | LISTEN | super::WHISPER);
        }
        if mask & 2 == 0 {
            return 0;
        }
        mask
    }

    pub(super) async fn rights(&self, channel: u32, groups: Option<&HashSet<String>>) -> u32 {
        self.mask(&*self.inner.read().await, channel, groups, None)
    }
    pub(super) async fn login_rights(&self, id: u32, a: &Admission) -> u32 {
        self.mask(
            &*self.inner.read().await,
            id,
            Some(&a.groups),
            a.user.user_id,
        )
    }
    pub async fn permissions(&self, session: u32, channel: u32) -> Option<u32> {
        let g = self.inner.read().await;
        g.users.get(&session)?;
        g.channels.get(&channel)?;
        Some(self.session_mask(&g, channel, session))
    }
    pub(super) async fn replace_tokens(&self, session: u32, tokens: &[String]) -> HashSet<String> {
        let groups = self.resolve_groups(tokens);
        let mut g = self.inner.write().await;
        g.groups.insert(session, groups.clone());
        let mut removed = Vec::new();
        if let Some(mut rooms) = g.listeners.remove(&session) {
            rooms.retain(|&room, _| {
                let keep = self.session_mask(&g, room, session) & LISTEN != 0;
                if !keep {
                    removed.push(room);
                }
                keep
            });
            if !rooms.is_empty() {
                g.listeners.insert(session, rooms);
            }
        }
        drop(g);
        if !removed.is_empty() {
            let msg = MumbleMessage::UserState(crate::proto::mumble::UserState {
                session: Some(session),
                listening_channel_remove: removed,
                ..Default::default()
            });
            self.send_to(session, msg.clone()).await;
            self.broadcast_except(session, msg).await;
        }
        groups
    }

    pub(super) async fn authenticate(
        &self,
        auth: &crate::proto::mumble::Authenticate,
        cert: &[u8],
    ) -> Result<Option<super::managed::Account>, crate::proto::mumble::reject::RejectType> {
        let account = self.inner.read().await.store.as_ref().and_then(|store| {
            store
                .data
                .find(auth.username.as_deref().unwrap_or_default().trim())
                .cloned()
        });
        if let Some(a) = &account {
            a.verify(auth.password.as_deref(), cert).await?;
        } else if self.cfg.registered_only {
            return Err(crate::proto::mumble::reject::RejectType::None);
        } else if self.cfg.password.is_some()
            && self.cfg.password.as_deref() != auth.password.as_deref()
        {
            return Err(crate::proto::mumble::reject::RejectType::WrongServerPw);
        }
        Ok(account)
    }

    #[cfg(test)]
    pub(super) async fn reserve(
        &self,
        requested: &str,
        tokens: &[String],
    ) -> Result<Admission, (crate::proto::mumble::reject::RejectType, &'static str)> {
        self.reserve_account(requested, tokens, None).await
    }
    pub(super) async fn reserve_account(
        &self,
        requested: &str,
        tokens: &[String],
        account: Option<&super::managed::Account>,
    ) -> Result<Admission, (crate::proto::mumble::reject::RejectType, &'static str)> {
        use crate::proto::mumble::reject::RejectType::{
            InvalidUsername, ServerFull, UsernameInUse,
        };
        let groups = self.resolve_groups(tokens);
        let requested = requested.trim();
        if requested.chars().any(char::is_control)
            || (requested.is_empty() && !self.cfg.allow_anonymous.unwrap_or(true))
        {
            return Err((InvalidUsername, "Invalid username"));
        }
        let mut g = self.inner.write().await;
        g.pending.retain(|entry| entry.strong_count() > 0);
        let pending: Vec<_> = g
            .pending
            .iter()
            .filter_map(std::sync::Weak::upgrade)
            .collect();
        let taken = |name: &str| {
            let key = name.to_ascii_lowercase();
            g.user_names.contains_key(&key) || pending.iter().any(|r| r.name == key)
        };
        if !requested.is_empty() && taken(requested) {
            return Err((UsernameInUse, "Username already in use"));
        }
        let full = (ServerFull, "Server is full");
        if g.policy
            .max_users
            .is_some_and(|max| g.users.len() + pending.len() >= max as usize)
        {
            return Err(full);
        }
        let channel = account
            .and_then(|a| a.last_channel)
            .into_iter()
            .chain([g.default_channel, 0])
            .filter(|id| g.channels.contains_key(id))
            .find(|id| {
                let room = &g.channels[id];
                self.mask(&g, *id, Some(&groups), account.map(|a| a.id)) & ENTER != 0
                    && room.max_users.is_none_or(|max| {
                        g.channel_members[id].len()
                            + pending.iter().filter(|r| r.channel == *id).count()
                            < max as usize
                    })
            })
            .ok_or(full)?;
        let session = g.next_session;
        let name = if requested.is_empty() {
            let mut n = session;
            while taken(&format!("Guest{n}"))
                || g.store
                    .as_ref()
                    .is_some_and(|s| s.data.find(&format!("Guest{n}")).is_some())
            {
                n = n.checked_add(1).ok_or(full)?;
            }
            format!("Guest{n}")
        } else {
            requested.to_owned()
        };
        g.next_session = session.checked_add(1).ok_or(full)?;
        let reservation = Arc::new(Reservation {
            name: name.to_ascii_lowercase(),
            channel,
        });
        g.pending.push(Arc::downgrade(&reservation));
        let mut user = UserInfo::new(session, channel);
        user.name = Some(name);
        if let Some(a) = account {
            user.name = Some(a.name.clone());
            user.user_id = Some(a.id);
            user.comment = a.comment.clone();
            user.texture = a.texture.clone();
        }
        Ok(Admission {
            user,
            _reservation: reservation,
            groups,
        })
    }

    // Callers serialize management edits with the roster cut; release the data
    // lock during I/O so voice, text, pings and reads see the prior snapshot.
    async fn persist<'a>(
        &'a self,
        g: tokio::sync::RwLockWriteGuard<'a, InnerState>,
        next: super::managed::Directory,
    ) -> Option<tokio::sync::RwLockWriteGuard<'a, InnerState>> {
        let (reply, rx) = tokio::sync::oneshot::channel();
        let writer = g.store.as_ref()?.writer.clone();
        drop(g);
        writer.send((next, reply)).ok()?;
        let committed = rx.await.ok()?.ok()?;
        let mut g = self.inner.write().await;
        g.store.as_mut()?.data = committed;
        Some(g)
    }
    pub(super) async fn close_storage(&self) -> Result<(), String> {
        if self.cfg.managed_directory.is_none() {
            return Ok(());
        }
        let _cut = self.roster.lock().await;
        let store = self.inner.write().await.store.take();
        if let Some(store) = store {
            drop(store.writer);
            store.closed.await.map_err(|_| "storage worker stopped")?;
        }
        Ok(())
    }

    pub(super) async fn confirm_login(
        &self,
        admission: &Admission,
        account: Option<&super::managed::Account>,
        cut: tokio::sync::OwnedMutexGuard<()>,
    ) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        let g = self.inner.read().await;
        let Some(store) = g.store.as_ref() else {
            return Some(cut);
        };
        let user = &admission.user;
        if store.data.find(user.name.as_deref()?) != account {
            return None;
        }
        let mut next = store.data.clone();
        if let Some(a) = user.user_id.and_then(|id| next.by_id(id)) {
            a.last_channel = Some(user.channel_id);
            a.seen = Some(super::managed::now());
        }
        drop(g);
        // A handshake deadline may cancel the waiter, never the publication.
        // The task owns the serialization guard but cannot admit a session.
        let state = self.clone();
        tokio::spawn(async move {
            let g = state.inner.write().await;
            drop(state.persist(g, next).await?);
            Some(cut)
        })
        .await
        .ok()?
    }

    pub(super) async fn save_profile(
        &self,
        user: &UserInfo,
        change: &crate::proto::mumble::UserState,
    ) -> bool {
        let Some(id) = user.user_id else { return true };
        if change.comment.is_none() && change.texture.is_none() {
            return true;
        }
        let mut g = self.inner.write().await;
        let Some(store) = g.store.as_mut() else {
            return false;
        };
        let mut next = store.data.clone();
        let Some(a) = next.by_id(id) else {
            return false;
        };
        if change.comment.is_some() {
            a.comment.clone_from(&change.comment);
        }
        if change.texture.is_some() {
            a.texture.clone_from(&change.texture);
        }
        self.persist(g, next).await.is_some()
    }
    pub(super) async fn directory(&self, caller: u32, request: MumbleMessage) -> Option<()> {
        use crate::proto::mumble::{user_list::User, QueryUsers, UserState};
        let mut g = self.inner.write().await;
        if g.users.get(&caller)?.user_id != Some(0) {
            return None;
        }
        let data = &g.store.as_ref()?.data;
        let mut changes = Vec::new();
        let mut revoked = Vec::new();
        let response = match request {
            MumbleMessage::QueryUsers(query) => {
                let mut out = QueryUsers::default();
                for a in query
                    .ids
                    .iter()
                    .filter_map(|id| data.accounts.iter().find(|a| a.id == *id).map(Arc::as_ref))
                    .chain(query.names.iter().filter_map(|name| data.find(name)))
                {
                    out.ids.push(a.id);
                    out.names.push(a.name.clone());
                }
                Some(MumbleMessage::QueryUsers(out))
            }
            MumbleMessage::UserList(mut list) if list.users.is_empty() => {
                list.users = data
                    .accounts
                    .iter()
                    .map(|a| User {
                        user_id: a.id,
                        name: Some(a.name.clone()),
                        last_channel: a.last_channel,
                        last_seen: a.seen.clone(),
                    })
                    .collect();
                Some(MumbleMessage::UserList(list))
            }
            MumbleMessage::UserList(list) => {
                // Validate the entire batch before publishing either disk or roster state.
                let mut next = data.clone();
                let mut touched = HashSet::new();
                for edit in list.users {
                    let id = edit.user_id;
                    if id == 0 || !touched.insert(id) {
                        return None;
                    }
                    let index = next.accounts.iter().position(|a| a.id == id)?;
                    let active = g.users.values().find(|u| u.user_id == Some(id));
                    if let Some(name) = &edit.name {
                        if name.trim() != name
                            || name.is_empty()
                            || name.chars().any(char::is_control)
                            || next.find(name).is_some_and(|a| a.id != id)
                            || g.user_names
                                .get(&name.to_ascii_lowercase())
                                .is_some_and(|s| Some(*s) != active.map(|u| u.session))
                            || g.pending
                                .iter()
                                .filter_map(std::sync::Weak::upgrade)
                                .any(|p| p.name.eq_ignore_ascii_case(name))
                        {
                            return None;
                        }
                        Arc::make_mut(&mut next.accounts[index]).name = name.clone();
                    } else {
                        next.accounts.remove(index);
                    }
                    if let Some(u) = active {
                        changes.push(UserState {
                            actor: Some(caller),
                            session: Some(u.session),
                            user_id: Some(if edit.name.is_some() { id } else { u32::MAX }),
                            name: edit.name,
                            ..Default::default()
                        });
                    }
                }
                g = self.persist(g, next).await?;
                for change in &changes {
                    let session = change.session?;
                    let user = g.users.get_mut(&session)?;
                    if let Some(new) = &change.name {
                        let old = user.name.replace(new.clone())?;
                        g.user_names.remove(&old.to_ascii_lowercase());
                        g.user_names.insert(new.to_ascii_lowercase(), session);
                    } else {
                        // Remove every route under the same lock as publication.
                        let stop = g.stalled.remove(&session);
                        let tx = g.conns.get(&session).cloned();
                        g.detach(session);
                        revoked.push((session, stop, tx));
                    }
                }
                None
            }
            _ => return None,
        };
        drop(g);
        if let Some(msg) = response {
            self.send_to(caller, msg).await;
        }
        let invalidate = !changes.is_empty();
        for (session, stop, tx) in revoked {
            let notice = MumbleMessage::UserRemove(crate::proto::mumble::UserRemove {
                session,
                actor: Some(caller),
                reason: Some("Registration revoked".into()),
                ban: Some(false),
            });
            if let Some(tx) = tx {
                let _ = tx.try_send(notice.clone());
            }
            if let Some(stop) = stop {
                let _ = stop.send(true);
            }
            self.broadcast_except(session, notice).await;
        }
        for change in changes.into_iter().filter(|change| change.name.is_some()) {
            self.broadcast_except(0, MumbleMessage::UserState(change))
                .await;
        }
        if invalidate {
            self.expire_rooms().await;
            self.invalidate().await;
        }
        Some(())
    }

    pub(super) async fn register(&self, caller: u32, id: u32) -> Option<u32> {
        let mut g = self.inner.write().await;
        if g.users.get(&caller)?.user_id != Some(0) {
            return None;
        }
        let user = g.users.get(&id)?;
        if user.user_id.is_some() {
            return None;
        }
        let cert = g.certificates.get(&id)?.clone();
        let mut next = g.store.as_ref()?.data.clone();
        if next.accounts.iter().any(|a| a.cert == cert) {
            return None;
        }
        let assigned = next.next_id;
        next.next_id = assigned.checked_add(1)?;
        let mut account = super::managed::Account::member(assigned, user.name.clone()?, cert);
        account.last_channel = (!g.temporary.contains(&user.channel_id)).then_some(user.channel_id);
        account.seen = Some(super::managed::now());
        account.comment = user.comment.clone();
        account.texture = user.texture.clone();
        next.accounts.push(Arc::new(account));
        g = self.persist(g, next).await?;
        g.users.get_mut(&id)?.user_id = Some(assigned);
        Some(assigned)
    }

    pub(super) async fn admit(
        &self,
        admission: Admission,
        peer: IpAddr,
        crypt: UdpCrypt,
        info: diagnostics::ConnectionInfo,
        fingerprint: Option<String>,
        cert: Vec<u8>,
    ) {
        let mut g = self.inner.write().await;
        let session = admission.user.session;
        if !cert.is_empty() {
            g.certificates.insert(session, cert);
        }
        if info.bot {
            g.bots.insert(session);
        }
        g.connections.insert(session, info);
        g.groups.insert(session, admission.groups);
        if let Some(fp) = fingerprint {
            g.fingerprints.insert(session, fp);
        }
        g.peers.insert(session, peer.to_canonical());
        let mut live = CryptStateOcb2::new();
        live.set_key(&crypt.key, &crypt.server_nonce, &crypt.client_nonce);
        g.crypt_states
            .insert(session, Arc::new(tokio::sync::Mutex::new(live)));
        g.crypt.insert(session, crypt);
        g.voice_stats.entry(session).or_default();
        Self::insert_user(&mut g, admission.user);
        drop(admission._reservation);
    }

    pub async fn username_in_use(&self, name: &str) -> bool {
        let g = self.inner.read().await;
        g.user_names.contains_key(&name.to_ascii_lowercase())
    }

    pub async fn user_info(&self, session: SessionId) -> Option<UserInfo> {
        let g = self.inner.read().await;
        g.users.get(&session).cloned()
    }

    pub async fn add_user(&self, user: UserInfo) {
        let mut g = self.inner.write().await;
        Self::insert_user(&mut g, user);
    }

    fn insert_user(g: &mut InnerState, user: UserInfo) {
        if let Some(name) = user.name.as_ref() {
            g.user_names.insert(name.to_ascii_lowercase(), user.session);
        }
        g.channel_members
            .entry(user.channel_id)
            .or_default()
            .insert(user.session);
        g.users.insert(user.session, user);
    }

    pub async fn update_username(&self, session: SessionId, name: Option<String>) {
        let mut g = self.inner.write().await;
        let (old_name, new_name) = if let Some(info) = g.users.get_mut(&session) {
            let previous = info.name.clone();
            info.name = name.clone();
            (previous, info.name.clone())
        } else {
            return;
        };
        if let Some(old) = old_name {
            g.user_names.remove(&old.to_ascii_lowercase());
        }
        if let Some(new_name) = new_name {
            g.user_names.insert(new_name.to_ascii_lowercase(), session);
        }
    }

    pub async fn remove_user(&self, session: SessionId) {
        let mut g = self.inner.write().await;
        g.detach(session);
        drop(g);
        self.expire_rooms().await;
    }

    pub async fn user_count(&self) -> usize {
        let g = self.inner.read().await;
        g.users.len()
    }

    pub(super) async fn non_bot_count(&self) -> u32 {
        let g = self.inner.read().await;
        (g.users.len() - g.bots.len()) as u32
    }

    pub(super) async fn roster_states(&self) -> Vec<crate::proto::mumble::UserState> {
        let g = self.inner.read().await;
        g.users
            .values()
            .map(|u| {
                let mut state = u.to_user_state();
                if let Some(rooms) = g.listeners.get(&u.session) {
                    state.listening_channel_add.extend(rooms.keys());
                }
                state
            })
            .collect()
    }

    // Called under the roster lock through application of the entire UserState.
    pub(super) async fn check_listeners(
        &self,
        id: u32,
        delta: &crate::proto::mumble::UserState,
    ) -> Result<(), crate::proto::mumble::PermissionDenied> {
        use crate::proto::mumble::{permission_denied::DenyType, PermissionDenied};
        let g = self.inner.read().await;
        let denied = |room, kind: DenyType| PermissionDenied {
            session: Some(id),
            channel_id: room,
            permission: Some(LISTEN),
            r#type: Some(kind as i32),
            ..Default::default()
        };
        let mut rooms: HashSet<_> = g
            .listeners
            .get(&id)
            .into_iter()
            .flat_map(|m| m.keys().copied())
            .collect();
        for room in &delta.listening_channel_remove {
            rooms.remove(room);
        }
        for &room in &delta.listening_channel_add {
            if self.session_mask(&g, room, id) & LISTEN == 0
                || delta.listening_channel_remove.contains(&room)
            {
                return Err(denied(Some(room), DenyType::Permission));
            }
            if !rooms.insert(room) {
                continue;
            }
            if self
                .cfg
                .max_listened_channels_per_user
                .is_some_and(|n| rooms.len() > n as usize)
            {
                return Err(denied(Some(room), DenyType::UserListenerLimit));
            }
            if self.cfg.max_listeners_per_channel.is_some_and(|n| {
                g.listeners
                    .values()
                    .filter(|m| m.contains_key(&room))
                    .count()
                    >= n as usize
            }) {
                return Err(denied(Some(room), DenyType::ChannelListenerLimit));
            }
        }
        for a in &delta.listening_volume_adjustment {
            if !a.listening_channel.is_some_and(|id| rooms.contains(&id))
                || !a
                    .volume_adjustment
                    .is_some_and(|v| v.is_finite() && v >= 0.)
            {
                return Err(denied(a.listening_channel, DenyType::Permission));
            }
        }
        Ok(())
    }

    pub async fn list_users(&self) -> Vec<UserInfo> {
        let g = self.inner.read().await;
        g.users.values().cloned().collect()
    }

    pub async fn register_conn(&self, session: SessionId, tx: mpsc::Sender<MumbleMessage>) {
        let mut g = self.inner.write().await;
        g.conns.insert(session, tx);
    }

    pub(super) async fn register_writer(
        &self,
        session: u32,
        tx: mpsc::Sender<MumbleMessage>,
    ) -> tokio::sync::oneshot::Receiver<bool> {
        let (stop, rx) = tokio::sync::oneshot::channel();
        let mut g = self.inner.write().await;
        g.stalled.insert(session, stop);
        g.conns.insert(session, tx);
        rx
    }

    pub async fn broadcast_except(&self, except: SessionId, msg: MumbleMessage) -> usize {
        let ids: Vec<_> = self
            .inner
            .read()
            .await
            .conns
            .keys()
            .copied()
            .filter(|id| *id != except)
            .collect();
        self.deliver(ids, msg).await
    }

    pub async fn broadcast_channel(
        &self,
        channel_id: u32,
        except: Option<SessionId>,
        msg: MumbleMessage,
    ) -> usize {
        let ids = self.channel_members(channel_id).await;
        self.deliver(ids.into_iter().filter(|id| Some(*id) != except), msg)
            .await
    }

    async fn deliver(&self, ids: impl IntoIterator<Item = u32>, msg: MumbleMessage) -> usize {
        let mut delivered = 0;
        for id in ids {
            delivered += usize::from(self.send_to(id, msg.clone()).await);
        }
        delivered
    }

    pub async fn send_to(&self, session: SessionId, msg: MumbleMessage) -> bool {
        let mut g = self.inner.write().await;
        let Some(tx) = g.conns.get(&session) else {
            return false;
        };
        match tx.try_send(msg) {
            Ok(()) => true,
            // Media is transient. A lost reliable update instead ends the session
            // so the client cannot continue on a stale roster.
            Err(mpsc::error::TrySendError::Full(MumbleMessage::UdpTunnel(_))) => false,
            Err(_) => {
                g.conns.remove(&session);
                if let Some(stop) = g.stalled.remove(&session) {
                    let _ = stop.send(false);
                }
                false
            }
        }
    }

    pub async fn unregister_conn(&self, session: SessionId) {
        let mut g = self.inner.write().await;
        g.listeners.remove(&session);
        g.conns.remove(&session);
    }

    pub async fn move_user_to_channel(
        &self,
        session: SessionId,
        channel_id: u32,
    ) -> Result<UserInfo, ChannelError> {
        let _cut = self.roster.lock().await;
        self.move_with_tokens(session, channel_id, &[]).await
    }
    pub(super) async fn move_with_tokens(
        &self,
        session: u32,
        channel_id: u32,
        tokens: &[String],
    ) -> Result<UserInfo, ChannelError> {
        let mut g = self.inner.write().await;
        let current_channel = match g.users.get(&session) {
            Some(user) => {
                if user.channel_id == channel_id {
                    return Ok(user.clone());
                }
                user.channel_id
            }
            None => return Err(ChannelError::UnknownUser(session)),
        };

        let channel = g
            .channels
            .get(&channel_id)
            .cloned()
            .ok_or(ChannelError::UnknownChannel(channel_id))?;

        let mut groups = self.resolve_groups(tokens);
        if let Some(persistent) = g.groups.get(&session) {
            groups.extend(persistent.iter().cloned());
        }
        if self.mask(&g, channel_id, Some(&groups), g.users[&session].user_id) & ENTER == 0 {
            return Err(ChannelError::NoEnter(channel.name));
        }

        if let Some(limit) = channel.max_users {
            let count = g
                .channel_members
                .get(&channel_id)
                .map(|set| set.len())
                .unwrap_or(0);
            let reserved = g
                .pending
                .iter()
                .filter_map(std::sync::Weak::upgrade)
                .filter(|r| r.channel == channel_id)
                .count();
            if count + reserved >= limit as usize {
                return Err(ChannelError::Full(channel.name));
            }
        }

        if let Some(id) = g.users[&session]
            .user_id
            .filter(|_| !g.temporary.contains(&channel_id))
        {
            if let Some(store) = g.store.as_mut() {
                let mut next = store.data.clone();
                if let Some(a) = next.by_id(id) {
                    a.last_channel = Some(channel_id);
                    g = self
                        .persist(g, next)
                        .await
                        .ok_or(())
                        .map_err(|_| ChannelError::NoEnter(channel.name.clone()))?;
                }
            }
        }
        let updated = {
            let user = g
                .users
                .get_mut(&session)
                .ok_or(ChannelError::UnknownUser(session))?;
            user.channel_id = channel_id;
            user.clone()
        };

        if let Some(members) = g.channel_members.get_mut(&current_channel) {
            members.remove(&session);
        }
        g.channel_members
            .entry(channel_id)
            .or_default()
            .insert(session);

        Ok(updated)
    }

    pub async fn set_crypt(&self, session: SessionId, c: UdpCrypt) {
        let mut g = self.inner.write().await;
        let entry = g
            .crypt_states
            .entry(session)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(CryptStateOcb2::new())))
            .clone();
        let mut guard = entry.lock().await;
        guard.set_key(&c.key, &c.server_nonce, &c.client_nonce);
        g.crypt.insert(session, c);
        g.voice_stats.entry(session).or_default();
    }

    pub(super) async fn update_crypt(
        &self,
        session: SessionId,
        update: UdpCryptUpdate,
    ) -> Option<UdpCrypt> {
        let mut g = self.inner.write().await;
        let current = g.crypt.get(&session).copied()?;
        let entry = g.crypt_states.get(&session)?.clone();

        let mut next = current;
        if let Some(key) = update.key {
            next.key = key;
        }
        if let Some(server_nonce) = update.server_nonce {
            next.server_nonce = server_nonce;
        }
        if let Some(client_nonce) = update.client_nonce {
            next.client_nonce = client_nonce;
        }

        let key_changed = update.key.is_some() && next.key != current.key;
        let server_nonce_changed = update.server_nonce.is_some()
            && (update.key.is_none() || next.server_nonce != current.server_nonce);
        let client_nonce_changed = update.client_nonce.is_some()
            && (update.key.is_none() || next.client_nonce != current.client_nonce);

        let mut guard = entry.lock().await;
        if key_changed {
            guard.set_key(&next.key, &next.server_nonce, &next.client_nonce);
        } else {
            if server_nonce_changed {
                guard.set_encrypt_iv(&next.server_nonce);
            }
            if client_nonce_changed {
                guard.set_decrypt_iv(&next.client_nonce);
                let stats = g.voice_stats.entry(session).or_default();
                stats.resyncs = stats.resyncs.saturating_add(1);
            }
        }
        g.crypt.insert(session, next);
        Some(next)
    }

    pub async fn get_crypt(&self, session: SessionId) -> Option<UdpCrypt> {
        let g = self.inner.read().await;
        g.crypt.get(&session).copied()
    }

    pub async fn ensure_udp_bound(&self, bind_host: &str, port: u16) -> std::io::Result<bool> {
        let mut guard = self.udp.lock().await;
        if guard.is_some() {
            return Ok(false);
        }
        let addr = SocketAddr::new(
            bind_host.parse().unwrap_or(IpAddr::from([127, 0, 0, 1])),
            port,
        );
        let sock = tokio::net::UdpSocket::bind(addr).await?;
        tracing::info!(%addr, "udp bound");
        *guard = Some(Arc::new(sock));
        Ok(true)
    }

    pub async fn set_peer(&self, session: SessionId, peer: IpAddr) {
        self.inner
            .write()
            .await
            .peers
            .insert(session, peer.to_canonical());
    }

    pub async fn candidates(&self, peer: IpAddr) -> Vec<SessionId> {
        let g = self.inner.read().await;
        g.peers
            .iter()
            .filter_map(|(&id, &ip)| (ip == peer.to_canonical()).then_some(id))
            .collect()
    }

    pub async fn set_udp_pair(&self, session: SessionId, addr: SocketAddr) {
        let mut g = self.inner.write().await;
        if !g.users.contains_key(&session) {
            return;
        }
        if let Some(prev) = g.udp_pair.insert(session, addr) {
            g.udp_pair_by_addr.remove(&prev);
        }
        g.udp_pair_by_addr.insert(addr, session);
    }

    pub async fn get_udp_pair(&self, session: SessionId) -> Option<SocketAddr> {
        let g = self.inner.read().await;
        g.udp_pair.get(&session).copied()
    }

    pub async fn session_by_udp_addr(&self, addr: &SocketAddr) -> Option<SessionId> {
        let g = self.inner.read().await;
        g.udp_pair_by_addr.get(addr).copied()
    }

    pub async fn udp_socket(&self) -> Option<Arc<tokio::net::UdpSocket>> {
        let guard = self.udp.lock().await;
        guard.clone()
    }

    pub async fn crypt_state(
        &self,
        session: SessionId,
    ) -> Option<Arc<tokio::sync::Mutex<CryptStateOcb2>>> {
        let g = self.inner.read().await;
        g.crypt_states.get(&session).cloned()
    }

    /// Ping pairing establishes an address, not the recipient's media preference.
    pub async fn voice_udp_endpoint(&self, session: SessionId) -> Option<SocketAddr> {
        let g = self.inner.read().await;
        if g.voice_route.get(&session) == Some(&VoiceRoute::Udp) {
            g.udp_pair.get(&session).copied()
        } else {
            None
        }
    }

    pub async fn set_voice_route(&self, session: SessionId, mode: VoiceRoute) {
        let mut g = self.inner.write().await;
        if !g.users.contains_key(&session) {
            return;
        }
        g.voice_route.insert(session, mode);
    }

    pub async fn channel_members(&self, channel_id: u32) -> Vec<SessionId> {
        let g = self.inner.read().await;
        g.channel_members
            .get(&channel_id)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Apply a `UserState` update to the stored user and return the updated info.
    ///
    /// Returns `None` if the session is unknown.
    pub async fn update_user_state(
        &self,
        session: SessionId,
        us: &crate::proto::mumble::UserState,
    ) -> Option<UserInfo> {
        let mut g = self.inner.write().await;
        if let Some(context) = &us.plugin_context {
            if context.is_empty() {
                g.plugin_contexts.remove(&session);
            } else {
                g.plugin_contexts.insert(session, context.clone());
            }
        }
        let listeners = g.listeners.entry(session).or_default();
        for &room in &us.listening_channel_add {
            listeners.entry(room).or_default();
        }
        for a in &us.listening_volume_adjustment {
            if let (Some(room), Some(value)) = (a.listening_channel, a.volume_adjustment) {
                if let Some(gain) = listeners.get_mut(&room) {
                    *gain = value;
                }
            }
        }
        for room in &us.listening_channel_remove {
            listeners.remove(room);
        }
        if listeners.is_empty() {
            g.listeners.remove(&session);
        }
        let info = g.users.get_mut(&session)?;
        info.apply_update(us);
        Some(info.clone())
    }

    pub(super) async fn plugin(
        &self,
        from: u32,
        mut msg: crate::proto::mumble::PluginDataTransmission,
    ) {
        if !msg.valid_request() {
            return;
        }
        let mut g = self.inner.write().await;
        let window = &mut g.traffic.entry(from).or_default().plugin;
        while window.front().is_some_and(|t| t.elapsed().as_secs() >= 1) {
            window.pop_front();
        }
        if window.len() >= 4 {
            return;
        }
        window.push_back(Instant::now());
        let recipients = std::mem::take(&mut msg.receiver_sessions)
            .into_iter()
            .collect::<HashSet<_>>();
        drop(g);
        msg.sender_session = Some(from);
        self.deliver(recipients, MumbleMessage::PluginDataTransmission(msg))
            .await;
    }
    pub(super) async fn allow_datagram(&self, session: u32) -> bool {
        let mut g = self.inner.write().await;
        if !g.users.contains_key(&session) {
            return false;
        }
        let window = &mut g.traffic.entry(session).or_default().udp;
        while window.front().is_some_and(|t| t.elapsed().as_secs() >= 1) {
            window.pop_front();
        }
        if window.len() >= self.cfg.udp_packets_per_second as usize {
            return false;
        }
        window.push_back(Instant::now());
        true
    }
    pub(super) async fn allow_voice(&self, session: u32, bytes: usize) -> bool {
        let Some(limit) = self.cfg.max_bandwidth else {
            return true;
        };
        let mut g = self.inner.write().await;
        if !g.users.contains_key(&session) {
            return false;
        }
        let window = g.traffic.entry(session).or_default();
        while window
            .voice
            .front()
            .is_some_and(|(t, _)| t.elapsed().as_secs() >= 1)
        {
            if let Some((_, bits)) = window.voice.pop_front() {
                window.bits -= bits;
            }
        }
        let bits = (bytes * 8) as u32;
        if bits > limit - window.bits {
            return false;
        }
        window.voice.push_back((Instant::now(), bits));
        window.bits += bits;
        true
    }

    pub async fn may_speak(&self, session: SessionId) -> bool {
        let g = self.inner.read().await;
        let Some(user) = g.users.get(&session) else {
            return false;
        };
        self.session_mask(&g, user.channel_id, session) & SPEAK != 0
            && !user.mute
            && !user.self_mute
            && !user.deaf
            && !user.self_deaf
            && !user.suppress
            && g.channels
                .get(&user.channel_id)
                .is_some_and(|room| !room.silent)
    }

    pub async fn may_hear(&self, session: SessionId) -> bool {
        self.may_receive(session, false).await
    }

    pub(super) async fn may_receive(&self, session: SessionId, subscription: bool) -> bool {
        let g = self.inner.read().await;
        g.users.get(&session).is_some_and(|u| {
            // Subscription routes already checked LISTEN in the subscribed room.
            (subscription || self.session_mask(&g, u.channel_id, session) & LISTEN != 0)
                && !u.deaf
                && !u.self_deaf
                && g.channels
                    .get(&u.channel_id)
                    .is_some_and(|room| !room.silent)
        })
    }

    pub(super) async fn text(&self, from: u32, mut msg: crate::proto::mumble::TextMessage) {
        use crate::proto::mumble::{permission_denied::DenyType, PermissionDenied};
        let g = self.inner.read().await;
        let Some(sender) = g.users.get(&from) else {
            return;
        };
        let allowed = |id| self.session_mask(&g, id, from) & super::TEXT != 0;
        let mut denied = HashSet::new();
        let mut recipients = HashSet::new();
        let mut rooms = HashSet::new();
        msg.actor = Some(from);
        if msg.session.is_empty() && msg.channel_id.is_empty() && msg.tree_id.is_empty() {
            msg.channel_id.push(sender.channel_id);
        }
        msg.session.retain(|id| {
            let Some(user) = g.users.get(id) else {
                denied.insert(None);
                return false;
            };
            if !allowed(user.channel_id) {
                denied.insert(Some(user.channel_id));
                return false;
            }
            recipients.insert(*id)
        });
        for selectors in [&mut msg.channel_id, &mut msg.tree_id] {
            let mut seen = HashSet::new();
            selectors.retain(|id| {
                if !allowed(*id) {
                    denied.insert(Some(*id));
                    return false;
                }
                seen.insert(*id)
            });
        }
        rooms.extend(msg.channel_id.iter().copied());
        let mut trees = msg.tree_id.clone();
        let mut visited = HashSet::new();
        while let Some(room) = trees.pop() {
            if !visited.insert(room) {
                continue;
            }
            if !allowed(room) {
                denied.insert(Some(room));
                continue;
            }
            rooms.insert(room);
            trees.extend(
                g.channels
                    .values()
                    .filter(|ch| ch.parent == Some(room))
                    .map(|ch| ch.id),
            );
        }
        for (&id, user) in &g.users {
            if rooms.contains(&user.channel_id)
                || g.listeners.get(&id).is_some_and(|set| {
                    set.keys()
                        .filter(|room| rooms.contains(room))
                        .any(|&room| self.session_mask(&g, room, id) & LISTEN != 0)
                })
            {
                recipients.insert(id);
            }
        }
        recipients.remove(&from);
        drop(g);
        self.deliver(recipients, MumbleMessage::TextMessage(msg))
            .await;
        for channel_id in denied {
            self.send_to(
                from,
                MumbleMessage::PermissionDenied(PermissionDenied {
                    session: Some(from),
                    channel_id,
                    permission: Some(super::TEXT),
                    r#type: Some(DenyType::Permission as i32),
                    reason: Some("Text destination unavailable".into()),
                    ..Default::default()
                }),
            )
            .await;
        }
    }

    pub async fn same_context(&self, sender: SessionId, receiver: SessionId) -> bool {
        let g = self.inner.read().await;
        g.plugin_contexts.get(&sender) == g.plugin_contexts.get(&receiver)
    }

    /// Store voice target entries for a given session and target ID (1-30).
    pub async fn set_voice_targets(
        &self,
        session: SessionId,
        target_id: u32,
        targets: Vec<VoiceTargetEntry>,
    ) {
        let mut g = self.inner.write().await;
        if !(1..=30).contains(&target_id) {
            return;
        }
        if targets.is_empty() {
            if let Some(table) = g.voice_targets.get_mut(&session) {
                table.remove(&target_id);
            }
            return;
        }
        g.voice_targets
            .entry(session)
            .or_default()
            .insert(target_id, targets);
    }

    /// Retrieve the raw voice target entries for a given session and target ID.
    pub async fn get_voice_targets(
        &self,
        session: SessionId,
        target_id: u32,
    ) -> Option<Vec<VoiceTargetEntry>> {
        let g = self.inner.read().await;
        g.voice_targets
            .get(&session)
            .and_then(|m| m.get(&target_id))
            .cloned()
    }

    /// Resolve a voice target into the set of recipient session IDs.
    ///
    /// Collects sessions from direct session targets and channel-based targets.
    /// The sender is always excluded from the result.
    pub async fn resolve_voice_target(
        &self,
        sender: SessionId,
        target_id: u32,
    ) -> HashSet<SessionId> {
        if !(1..=30).contains(&target_id) {
            return HashSet::new();
        }
        self.voice_routes(sender, target_id)
            .await
            .into_keys()
            .collect()
    }

    // Resolve against one snapshot: a replacement must not change context halfway
    // through a frame. The value is (wire context, linear gain adjustment).
    pub(super) async fn voice_routes(&self, sender: u32, target: u32) -> HashMap<u32, (u32, f32)> {
        let g = self.inner.read().await;
        let mut routes = HashMap::new();
        let normal;
        let entries = if target == 0 {
            let Some(user) = g.users.get(&sender) else {
                return routes;
            };
            normal = [VoiceTargetEntry {
                channel_id: Some(user.channel_id),
                links: Some(true),
                ..Default::default()
            }];
            &normal[..]
        } else if let Some(entries) = g
            .voice_targets
            .get(&sender)
            .and_then(|table| table.get(&target))
        {
            entries.as_slice()
        } else {
            return routes;
        };
        let right = if target == 0 { SPEAK } else { super::WHISPER };
        let allowed = |room| self.session_mask(&g, room, sender) & right != 0;
        for entry in entries {
            for id in &entry.session {
                if g.users.get(id).is_some_and(|user| allowed(user.channel_id)) {
                    routes.insert(*id, (2, 0.));
                }
            }
            let Some(start) = entry.channel_id else {
                continue;
            };
            let mut rooms = vec![start];
            let mut seen = HashSet::new();
            let selected = |id: &u32| {
                entry.group.as_deref().is_none_or(|name| {
                    name.is_empty()
                        || name == "all"
                        || g.groups.get(id).is_some_and(|groups| groups.contains(name))
                })
            };
            while let Some(room) = rooms.pop() {
                let rights = self.session_mask(&g, room, sender);
                if !seen.insert(room) || rights & 2 == 0 {
                    continue;
                }
                // Traversal and delivery are separate. A denied room cannot
                // forward a link, but its descendants have their own rights.
                if entry.children.unwrap_or(false) {
                    rooms.extend(
                        g.channels
                            .values()
                            .filter(|ch| ch.parent == Some(room))
                            .map(|ch| ch.id),
                    );
                }
                if rights & right == 0 {
                    continue;
                }
                if entry.links.unwrap_or(false) {
                    for &[left, right] in &g.links {
                        if left == room {
                            rooms.push(right);
                        } else if right == room {
                            rooms.push(left);
                        }
                    }
                }
                if let Some(members) = g.channel_members.get(&room) {
                    for &id in members {
                        if selected(&id) && !matches!(routes.get(&id), Some((2, _))) {
                            routes.insert(id, (u32::from(target != 0), 0.));
                        }
                    }
                }
                for (&id, subscriptions) in &g.listeners {
                    if let Some(&gain) = subscriptions.get(&room) {
                        if selected(&id) && self.session_mask(&g, room, id) & LISTEN != 0 {
                            routes.entry(id).or_insert((3, gain));
                        }
                    }
                }
            }
        }
        routes.remove(&sender);
        routes
    }

    pub async fn note_ping(&self, session: SessionId, peer: crate::proto::mumble::Ping) -> u32 {
        let mut g = self.inner.write().await;
        if !g.users.contains_key(&session) {
            return 0;
        }
        let stats = g.voice_stats.entry(session).or_default();
        stats.peer_ping = Some(peer);
        stats.resyncs
    }

    pub async fn record_voice_packet(
        &self,
        session: SessionId,
        frame_number: Option<u64>,
        metrics: VoiceMetrics,
    ) {
        let mut g = self.inner.write().await;
        if !g.users.contains_key(&session) {
            return;
        }
        let stats = g.voice_stats.entry(session).or_default();
        stats.packets = stats.packets.saturating_add(1);
        if let Some(frame) = frame_number {
            stats.last_frame = Some(frame);
        }
        stats.last_update = Some(Instant::now());
        stats.good = metrics.good;
        stats.late = metrics.late;
        stats.lost = metrics.lost;
    }

    pub async fn mark_resync_request(
        &self,
        session: SessionId,
        now: Instant,
        interval: std::time::Duration,
    ) -> bool {
        let mut g = self.inner.write().await;
        if !g.users.contains_key(&session) {
            return false;
        }
        match g.last_resync_request.get(&session) {
            Some(prev) if now.duration_since(*prev) < interval => false,
            _ => {
                g.last_resync_request.insert(session, now);
                true
            }
        }
    }
}

pub(super) fn build_channels(cfg: &ServerConfig) -> Result<ChannelBuild, String> {
    let mut channels = HashMap::new();
    let mut name_idx = HashMap::new();
    let mut members: HashMap<u32, HashSet<SessionId>> = HashMap::new();

    let root = ChannelInfo {
        id: 0,
        name: cfg.server_name.clone().unwrap_or_else(|| "Root".into()),
        parent: None,
        description: None,
        position: Some(0),
        max_users: None,
        no_enter: false,
        silent: false,
    };
    name_idx.insert("Root".to_string(), root.id);
    name_idx.insert("/".to_string(), root.id);
    let mut paths = HashMap::from([(0, String::new())]);
    let mut counts = HashMap::new();
    for def in &cfg.channels {
        if def.name.trim().is_empty() || def.name.contains('/') || def.name == "Root" {
            return Err("invalid channel name: use a nonempty component other than Root".into());
        }
        *counts.entry(&def.name).or_insert(0usize) += 1;
    }
    members.insert(root.id, HashSet::new());
    channels.insert(root.id, root);

    let mut next_id: u32 = 1;
    let mut pending: Vec<&ChannelConfig> = cfg.channels.iter().collect();
    while !pending.is_empty() {
        let mut progressed = false;
        let mut idx = 0;
        while idx < pending.len() {
            let def = pending[idx];
            let parent_name = def.parent.as_deref().unwrap_or("Root");
            if let Some(&parent_id) = name_idx.get(parent_name) {
                let path = format!("{}/{}", paths[&parent_id], def.name);
                if name_idx.insert(path.clone(), next_id).is_some() {
                    return Err(format!("duplicate sibling channel {path}"));
                }
                paths.insert(next_id, path);
                let info = ChannelInfo {
                    id: next_id,
                    name: def.name.clone(),
                    parent: Some(parent_id),
                    description: def.description.clone(),
                    position: def.position,
                    max_users: def.max_users,
                    no_enter: def.noenter.unwrap_or(false),
                    silent: def.silent.unwrap_or(false),
                };
                if counts[&def.name] == 1 {
                    name_idx.insert(info.name.clone(), info.id);
                }
                members.insert(info.id, HashSet::new());
                channels.insert(info.id, info);
                next_id += 1;
                pending.remove(idx);
                progressed = true;
            } else {
                idx += 1;
            }
        }
        if !progressed {
            let unresolved: Vec<String> = pending.iter().map(|c| c.name.clone()).collect();
            return Err(format!(
                "missing, ambiguous or cyclic channel parent for {unresolved:?}"
            ));
        }
    }
    let default_channel = *name_idx
        .get(&cfg.default_channel)
        .ok_or("missing or ambiguous default_channel")?;
    Ok((channels, name_idx, members, default_channel))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::mumble::voice_target::Target;
    use crate::server::config::ServerConfig;

    #[cfg(feature = "managed")]
    #[tokio::test]
    async fn cancelled_login_publishes_before_next_edit() {
        use crate::proto::mumble::Authenticate;
        let root = std::env::temp_dir().join(format!("cancel-{}", rand::random::<u128>()));
        let secret = format!("{:x}", rand::random::<u128>());
        crate::server::bootstrap(&root, "Owner", &secret, false).unwrap();
        let cfg = ServerConfig {
            managed_directory: Some(root.clone()),
            ..Default::default()
        };
        let state = ServerState::new(cfg.clone()).unwrap();
        let auth = Authenticate {
            username: Some("Owner".into()),
            password: Some(secret),
            ..Default::default()
        };
        let account = state.authenticate(&auth, &[]).await.unwrap();
        let admission = state
            .reserve_account("Owner", &[], account.as_ref())
            .await
            .unwrap();
        // Intercept the request at the worker boundary. No sleep or I/O timing assumptions.
        let (delay, jobs) = std::sync::mpsc::channel();
        let writer = std::mem::replace(
            &mut state.inner.write().await.store.as_mut().unwrap().writer,
            delay,
        );
        let login = state.clone();
        let waiter = tokio::spawn(async move {
            let cut = login.roster.clone().lock_owned().await;
            let _ = login.confirm_login(&admission, account.as_ref(), cut).await;
        });
        let job = tokio::task::spawn_blocking(move || {
            jobs.recv_timeout(std::time::Duration::from_secs(5))
                .unwrap()
        })
        .await
        .unwrap();
        waiter.abort();
        let _ = waiter.await;
        state.inner.write().await.store.as_mut().unwrap().writer = writer.clone();
        writer.send(job).unwrap();
        drop(writer);
        let guard = state.roster.lock().await;
        assert_eq!(state.user_count().await, 0);
        let published = state.authenticate(&auth, &[]).await.unwrap().unwrap();
        assert!(published.seen.is_some(), "committed login not published");
        drop(guard);
        let ordinary = state.reserve_account("Guest", &[], None).await.unwrap();
        let cut = state.roster.clone().lock_owned().await;
        let cut = state.confirm_login(&ordinary, None, cut).await.unwrap();
        assert!(
            state
                .save_profile(
                    &UserInfo {
                        user_id: Some(0),
                        ..UserInfo::new(1, 0)
                    },
                    &crate::proto::mumble::UserState {
                        comment: Some("after".into()),
                        ..Default::default()
                    }
                )
                .await
        );
        drop(cut);
        let live = state.authenticate(&auth, &[]).await.unwrap().unwrap();
        assert_eq!(live.comment.as_deref(), Some("after"));
        assert_eq!(live.seen, published.seen);
        state.close_storage().await.unwrap();
        let restart = ServerState::new(cfg).unwrap();
        assert!(restart.authenticate(&auth, &[]).await.unwrap().as_ref() == Some(&live));
        restart.close_storage().await.unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn ruling_slow_queue() {
        let s = test_state();
        let (tx, mut rx) = mpsc::channel(1);
        let (fast, mut ready) = mpsc::channel(1);
        s.register_conn(1, tx).await;
        s.register_conn(2, fast).await;
        assert!(s.send_to(1, MumbleMessage::UdpTunnel(vec![1])).await);
        let control = MumbleMessage::UserState(Default::default());
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            assert!(!s.send_to(1, MumbleMessage::UdpTunnel(vec![2])).await);
            assert_eq!(s.broadcast_except(0, control).await, 1);
            assert!(matches!(
                ready.recv().await,
                Some(MumbleMessage::UserState(_))
            ));
            assert!(rx.recv().await.is_some());
            assert!(rx.recv().await.is_none());
        })
        .await
        .expect("full writer blocked unrelated traffic");
    }

    #[tokio::test]
    async fn ruling_late_media() {
        let state = test_state();
        let id = state.alloc_session().await;
        state.add_user(UserInfo::new(id, 0)).await;
        let addr = "127.0.0.1:12345".parse().unwrap();
        state.set_udp_pair(id, addr).await;
        assert!(state.allow_datagram(id).await);
        state.remove_user(id).await;
        state.set_voice_route(id, VoiceRoute::Udp).await;
        state.set_udp_pair(id, addr).await;
        state
            .record_voice_packet(
                id,
                Some(3),
                VoiceMetrics {
                    good: 1,
                    late: 0,
                    lost: 0,
                },
            )
            .await;
        state.note_ping(id, Default::default()).await;
        let admitted = state.allow_datagram(id).await;
        state.allow_voice(id, 10).await;
        let resync = state
            .mark_resync_request(id, Instant::now(), std::time::Duration::from_secs(1))
            .await;
        let g = state.inner.read().await;
        assert!(
            g.voice_route.is_empty()
                && g.udp_pair.is_empty()
                && g.udp_pair_by_addr.is_empty()
                && g.voice_stats.is_empty()
                && g.traffic.is_empty()
                && g.last_resync_request.is_empty()
                && !admitted
                && !resync,
            "late media recreated state"
        );
    }

    fn test_state() -> ServerState {
        ServerState::new(ServerConfig::default()).unwrap()
    }

    fn test_crypt() -> UdpCrypt {
        UdpCrypt {
            key: rand::random(),
            server_nonce: [2; 16],
            client_nonce: [3; 16],
        }
    }

    async fn advance_crypt_directions(
        state: &ServerState,
        session: SessionId,
        crypt: UdpCrypt,
    ) -> (Vec<u8>, [u8; 16], [u8; 16]) {
        let mut client = CryptStateOcb2::new();
        client.set_key(&crypt.key, &crypt.client_nonce, &crypt.server_nonce);
        let _ = client.encrypt(b"first inbound packet").unwrap();
        let second_inbound = client.encrypt(b"second inbound packet").unwrap();

        let entry = state.crypt_state(session).await.unwrap();
        let mut live = entry.lock().await;
        live.encrypt(b"outbound packet").unwrap();
        live.decrypt(&second_inbound).unwrap();
        let encrypt_iv = live.encrypt_iv();
        let decrypt_iv = live.decrypt_iv();
        assert_ne!(encrypt_iv, crypt.server_nonce);
        assert_ne!(decrypt_iv, crypt.client_nonce);
        (second_inbound, encrypt_iv, decrypt_iv)
    }

    #[tokio::test]
    async fn abandoned_admission_releases_name_and_capacity() {
        let state = ServerState::new(ServerConfig {
            max_users: Some(1),
            ..Default::default()
        })
        .unwrap();
        let held = state.reserve("Alice", &[]).await.unwrap();
        assert_eq!(state.user_count().await, 0);
        assert!(state.reserve("ALICE", &[]).await.is_err());
        assert!(state.reserve("Bob", &[]).await.is_err());
        drop(held);
        assert!(state.reserve("alice", &[]).await.is_ok());
        assert!(state.reserve("Bob", &[]).await.is_ok());
    }

    #[tokio::test]
    async fn identical_full_crypt_echo_preserves_advanced_ivs() {
        let state = test_state();
        let session = state.alloc_session().await;
        let crypt = test_crypt();
        state.set_crypt(session, crypt).await;
        let (_, encrypt_iv, decrypt_iv) = advance_crypt_directions(&state, session, crypt).await;

        let updated = state
            .update_crypt(
                session,
                UdpCryptUpdate {
                    key: Some(crypt.key),
                    client_nonce: Some(crypt.client_nonce),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        assert_eq!(updated.key, crypt.key);
        assert_eq!(updated.client_nonce, crypt.client_nonce);
        let entry = state.crypt_state(session).await.unwrap();
        let live = entry.lock().await;
        assert_eq!(live.encrypt_iv(), encrypt_iv);
        assert_eq!(live.decrypt_iv(), decrypt_iv);
    }

    #[tokio::test]
    async fn client_nonce_resync_resets_only_decrypt_direction() {
        let state = test_state();
        let session = state.alloc_session().await;
        let crypt = test_crypt();
        state.set_crypt(session, crypt).await;
        let (second_inbound, encrypt_iv, _) =
            advance_crypt_directions(&state, session, crypt).await;

        state
            .update_crypt(
                session,
                UdpCryptUpdate {
                    client_nonce: Some(crypt.client_nonce),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let entry = state.crypt_state(session).await.unwrap();
        let mut live = entry.lock().await;
        assert_eq!(live.encrypt_iv(), encrypt_iv);
        assert_eq!(live.decrypt_iv(), crypt.client_nonce);
        assert_eq!(
            live.decrypt(&second_inbound).unwrap(),
            b"second inbound packet"
        );
    }

    #[tokio::test]
    async fn server_nonce_resync_resets_only_encrypt_direction() {
        let state = test_state();
        let session = state.alloc_session().await;
        let crypt = test_crypt();
        state.set_crypt(session, crypt).await;
        let (_, _, decrypt_iv) = advance_crypt_directions(&state, session, crypt).await;

        state
            .update_crypt(
                session,
                UdpCryptUpdate {
                    server_nonce: Some(crypt.server_nonce),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let entry = state.crypt_state(session).await.unwrap();
        let live = entry.lock().await;
        assert_eq!(live.encrypt_iv(), crypt.server_nonce);
        assert_eq!(live.decrypt_iv(), decrypt_iv);
    }

    #[tokio::test]
    async fn changed_key_resets_both_directions_with_updated_nonces() {
        let state = test_state();
        let session = state.alloc_session().await;
        let crypt = test_crypt();
        state.set_crypt(session, crypt).await;
        advance_crypt_directions(&state, session, crypt).await;

        let replacement = UdpCrypt {
            key: rand::random(),
            server_nonce: [5; 16],
            client_nonce: [6; 16],
        };
        let updated = state
            .update_crypt(
                session,
                UdpCryptUpdate {
                    key: Some(replacement.key),
                    server_nonce: Some(replacement.server_nonce),
                    client_nonce: Some(replacement.client_nonce),
                },
            )
            .await
            .unwrap();

        assert_eq!(updated.key, replacement.key);
        assert_eq!(updated.server_nonce, replacement.server_nonce);
        assert_eq!(updated.client_nonce, replacement.client_nonce);
        assert_eq!(state.get_crypt(session).await.unwrap().key, replacement.key);
        let entry = state.crypt_state(session).await.unwrap();
        let live = entry.lock().await;
        assert_eq!(live.raw_key(), replacement.key);
        assert_eq!(live.encrypt_iv(), replacement.server_nonce);
        assert_eq!(live.decrypt_iv(), replacement.client_nonce);
    }

    #[tokio::test]
    async fn set_and_get_voice_target() {
        let state = test_state();
        let session: SessionId = 1;

        // Register a voice target with two session whispers
        let targets = vec![Target {
            session: vec![10, 20],
            channel_id: None,
            group: None,
            links: None,
            children: None,
        }];
        state.set_voice_targets(session, 5, targets.clone()).await;

        let retrieved = state.get_voice_targets(session, 5).await;
        assert!(retrieved.is_some(), "should retrieve stored targets");
        let retrieved = retrieved.unwrap();
        assert_eq!(retrieved.len(), 1);
        assert_eq!(retrieved[0].session, vec![10, 20]);
    }

    #[tokio::test]
    async fn get_voice_target_missing_returns_none() {
        let state = test_state();
        assert!(state.get_voice_targets(1, 5).await.is_none());
    }

    #[tokio::test]
    async fn overwrite_voice_target() {
        let state = test_state();
        let session: SessionId = 1;

        let targets_a = vec![Target {
            session: vec![10],
            channel_id: None,
            group: None,
            links: None,
            children: None,
        }];
        state.set_voice_targets(session, 3, targets_a).await;

        let targets_b = vec![Target {
            session: vec![30, 40],
            channel_id: None,
            group: None,
            links: None,
            children: None,
        }];
        state.set_voice_targets(session, 3, targets_b).await;

        let retrieved = state.get_voice_targets(session, 3).await.unwrap();
        assert_eq!(retrieved.len(), 1);
        assert_eq!(retrieved[0].session, vec![30, 40]);
    }

    #[tokio::test]
    async fn clear_voice_targets_on_user_remove() {
        let state = test_state();
        let session = state.alloc_session().await;
        let mut user = UserInfo::new(session, 0);
        user.name = Some("alice".into());
        state.add_user(user).await;

        let targets = vec![Target {
            session: vec![10],
            channel_id: None,
            group: None,
            links: None,
            children: None,
        }];
        state.set_voice_targets(session, 5, targets).await;
        assert!(state.get_voice_targets(session, 5).await.is_some());

        state.remove_user(session).await;
        assert!(state.get_voice_targets(session, 5).await.is_none());
    }

    #[tokio::test]
    async fn resolve_voice_target_sessions() {
        let state = test_state();
        let session: SessionId = 1;

        for id in [10, 20, 30] {
            state.add_user(UserInfo::new(id, 0)).await;
        }
        // Target with specific session IDs
        let targets = vec![Target {
            session: vec![10, 20, 30],
            channel_id: None,
            group: None,
            links: None,
            children: None,
        }];
        state.set_voice_targets(session, 5, targets).await;

        let recipients = state.resolve_voice_target(session, 5).await;
        assert_eq!(recipients.len(), 3);
        assert!(recipients.contains(&10));
        assert!(recipients.contains(&20));
        assert!(recipients.contains(&30));
    }

    #[tokio::test]
    async fn resolve_voice_target_channel() {
        let state = test_state();
        let sender: SessionId = 1;

        // Put users 10 and 20 into channel 0 (Root)
        for s in [10u32, 20] {
            let mut u = UserInfo::new(s, 0);
            u.name = Some(format!("user{s}"));
            state.add_user(u).await;
        }

        // Target channel 0
        let targets = vec![Target {
            session: vec![],
            channel_id: Some(0),
            group: None,
            links: None,
            children: None,
        }];
        state.set_voice_targets(sender, 2, targets).await;

        let recipients = state.resolve_voice_target(sender, 2).await;
        assert!(recipients.contains(&10));
        assert!(recipients.contains(&20));
        // Sender should not be in the result
        assert!(!recipients.contains(&sender));
    }

    #[tokio::test]
    async fn resolve_voice_target_missing_returns_empty() {
        let state = test_state();
        let recipients = state.resolve_voice_target(1, 99).await;
        assert!(recipients.is_empty());
    }

    #[tokio::test]
    async fn user_info_has_full_state_fields() {
        let user = UserInfo {
            session: 1,
            name: Some("alice".into()),
            channel_id: 0,
            self_mute: true,
            self_deaf: false,
            mute: false,
            deaf: false,
            suppress: false,
            priority_speaker: false,
            recording: true,
            user_id: Some(42),
            comment: Some("hello".into()),
            texture: None,
            hash: Some("abc123".into()),
        };
        assert!(user.self_mute);
        assert!(!user.self_deaf);
        assert!(user.recording);
        assert_eq!(user.user_id, Some(42));
        assert_eq!(user.comment.as_deref(), Some("hello"));
        assert_eq!(user.hash.as_deref(), Some("abc123"));
    }

    #[tokio::test]
    async fn user_info_defaults_to_false_flags() {
        let user = UserInfo::new(1, 0);
        assert_eq!(user.session, 1);
        assert_eq!(user.channel_id, 0);
        assert_eq!(user.name, None);
        assert!(!user.self_mute);
        assert!(!user.self_deaf);
        assert!(!user.mute);
        assert!(!user.deaf);
        assert!(!user.suppress);
        assert!(!user.priority_speaker);
        assert!(!user.recording);
        assert_eq!(user.user_id, None);
        assert_eq!(user.comment, None);
        assert_eq!(user.hash, None);
    }

    #[tokio::test]
    async fn update_user_state_self_mute() {
        let state = test_state();
        let session = state.alloc_session().await;
        let mut user = UserInfo::new(session, 0);
        user.name = Some("alice".into());
        state.add_user(user).await;

        let us = crate::proto::mumble::UserState {
            session: Some(session),
            self_mute: Some(true),
            self_deaf: Some(true),
            ..Default::default()
        };
        let updated = state.update_user_state(session, &us).await;
        assert!(updated.is_some());
        let info = updated.unwrap();
        assert!(info.self_mute);
        assert!(info.self_deaf);

        // Verify it persists
        let info2 = state.user_info(session).await.unwrap();
        assert!(info2.self_mute);
        assert!(info2.self_deaf);
    }

    #[tokio::test]
    async fn update_user_state_does_not_clear_unset_fields() {
        let state = test_state();
        let session = state.alloc_session().await;
        let mut user = UserInfo::new(session, 0);
        user.name = Some("bob".into());
        user.self_mute = true;
        user.comment = Some("old comment".into());
        state.add_user(user).await;

        // Send an update that only sets recording, leaves self_mute unset
        let us = crate::proto::mumble::UserState {
            session: Some(session),
            recording: Some(true),
            ..Default::default()
        };
        let updated = state.update_user_state(session, &us).await.unwrap();
        assert!(updated.recording);
        // self_mute and comment should be preserved
        assert!(updated.self_mute);
        assert_eq!(updated.comment.as_deref(), Some("old comment"));
    }

    #[tokio::test]
    async fn update_user_state_unknown_session_returns_none() {
        let state = test_state();
        let us = crate::proto::mumble::UserState {
            session: Some(999),
            self_mute: Some(true),
            ..Default::default()
        };
        assert!(state.update_user_state(999, &us).await.is_none());
    }

    #[tokio::test]
    async fn user_info_to_proto_roundtrip() {
        let mut user = UserInfo::new(5, 2);
        user.name = Some("carol".into());
        user.self_mute = true;
        user.recording = true;
        user.priority_speaker = true;
        user.comment = Some("test".into());
        user.hash = Some("deadbeef".into());
        user.user_id = Some(100);

        let proto = user.to_user_state();
        assert_eq!(proto.session, Some(5));
        assert_eq!(proto.channel_id, Some(2));
        assert_eq!(proto.name, Some("carol".into()));
        assert_eq!(proto.self_mute, Some(true));
        assert_eq!(proto.self_deaf, Some(false));
        assert_eq!(proto.mute, Some(false));
        assert_eq!(proto.deaf, Some(false));
        assert_eq!(proto.recording, Some(true));
        assert_eq!(proto.priority_speaker, Some(true));
        assert_eq!(proto.comment, Some("test".into()));
        assert_eq!(proto.hash, Some("deadbeef".into()));
        assert_eq!(proto.user_id, Some(100));
    }

    #[test]
    fn server_config_max_users_defaults_to_none() {
        let cfg = ServerConfig::default();
        assert_eq!(cfg.max_users, None);
    }

    #[test]
    fn server_config_max_users_from_toml() {
        let toml = r#"
            bind_host = "127.0.0.1"
            bind_port = 64738
            udp_bind_port = 64738
            max_users = 10
        "#;
        let cfg = ServerConfig::from_toml_str(toml).unwrap();
        assert_eq!(cfg.max_users, Some(10));
    }

    #[tokio::test]
    async fn user_count_tracks_connected_users() {
        let state = test_state();
        assert_eq!(state.user_count().await, 0);

        let s1 = state.alloc_session().await;
        let mut u1 = UserInfo::new(s1, 0);
        u1.name = Some("alice".into());
        state.add_user(u1).await;
        assert_eq!(state.user_count().await, 1);

        let s2 = state.alloc_session().await;
        let mut u2 = UserInfo::new(s2, 0);
        u2.name = Some("bob".into());
        state.add_user(u2).await;
        assert_eq!(state.user_count().await, 2);

        state.remove_user(s1).await;
        assert_eq!(state.user_count().await, 1);
    }
}
