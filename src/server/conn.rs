use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::rustls::ServerConfig as TlsServerConfig;
use tokio_rustls::TlsAcceptor;

use super::state::{ChannelError, ChannelInfo, ServerState, UdpCryptUpdate, VoiceMetrics};
use crate::messages::{read_envelope, write_message, MumbleMessage, PROTOCOL_VERSION};
use crate::proto::mumble::permission_denied::DenyType as PermissionDenyType;
use crate::proto::mumble::reject::RejectType;
use crate::proto::mumble::{
    Authenticate, ChannelState, CodecVersion, CryptSetup, PermissionDenied, Ping, Reject,
    ServerSync, TextMessage, UserRemove,
};
use crate::proto::mumble_udp as udp_proto;
use crate::state::VoiceRoute;
use prost::Message;
use rand::RngCore;

const CONN_QUEUE_CAPACITY: usize = 256;
pub(super) const UDP_MSG_TYPE_AUDIO: u8 = 0;
const UDP_MSG_TYPE_PING: u8 = 1;
const UDP_RESYNC_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug)]
struct HandshakeRejected;

impl std::fmt::Display for HandshakeRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("handshake rejected")
    }
}

impl std::error::Error for HandshakeRejected {}

fn audit(operation: &'static str, accepted: bool) {
    tracing::info!(target:"mumblers::audit",operation,accepted,"control decision");
}

pub(super) async fn handle_connection(
    sock: TcpStream,
    peer: SocketAddr,
    tls_cfg: Arc<TlsServerConfig>,
    _state: ServerState,
    permit: super::Permit,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let handshake = async {
        let acceptor = TlsAcceptor::from(tls_cfg);
        let Ok(mut tls) = acceptor.accept(sock).await else {
            audit("tls", false);
            return Ok(None);
        };

        let version = crate::messages::local_version();
        let mut handshake_control = super::limits::Control::default();
        let mut modern = false;
        let mut client_version = None;
        write_message(&mut tls, &MumbleMessage::Version(version)).await?;

        let session = loop {
            let env = read_envelope(&mut tls).await?;
            if !handshake_control.allow(&_state.cfg, env.kind, std::time::Instant::now())
                || env.kind == crate::messages::TcpMessageKind::UdpTunnel
            {
                return Ok(None);
            }
            let parsed = MumbleMessage::try_from(env);
            if let Ok(ref msg) = parsed {
                tracing::debug!(%peer, kind = message_name(msg), "server: handshake message received");
            }
            match parsed {
                Ok(MumbleMessage::Version(v)) => {
                    modern = crate::messages::modern(&v);
                    client_version = Some(v);
                    if !modern {
                        send_reject(&mut tls, RejectType::WrongVersion, "Mumble 1.5+ required")
                            .await?;
                        return Ok(None);
                    }
                }
                Ok(MumbleMessage::Authenticate(auth)) => {
                    if !modern || !auth.opus.unwrap_or(false) || !_state.cfg.enable_opus {
                        send_reject(&mut tls, RejectType::WrongVersion, "modern Opus required")
                            .await?;
                        return Ok(None);
                    }
                    if _state.cfg.paused_admission {
                        write_message(
                            &mut tls,
                            &MumbleMessage::Reject(Reject {
                                r#type: Some(crate::messages::NO_NEW_CONNECTIONS),
                                reason: Some("Admission paused".into()),
                            }),
                        )
                        .await?;
                        return Ok(None);
                    }
                    match handle_authenticated(
                        &mut tls,
                        _state.clone(),
                        auth,
                        client_version.take(),
                    )
                    .await
                    {
                        Ok(session) => break session,
                        Err(err) => match err.downcast::<HandshakeRejected>() {
                            Ok(_) => return Ok(None),
                            Err(e) => return Err(e),
                        },
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::debug!(%peer, error=?err, "server: failed to decode handshake message");
                    continue;
                }
            }
        };

        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(Some((tls, session)))
    };
    let admitted = tokio::time::timeout_at(permit.deadline, handshake).await??;
    drop(permit);
    let Some((tls, (session, roster))) = admitted else {
        return Ok(());
    };
    audit("authentication", true);
    if let Some(newcomer) = _state.user_info(session).await {
        _state
            .broadcast_except(session, MumbleMessage::UserState(newcomer.to_user_state()))
            .await;
    }
    let (reader, writer) = tokio::io::split(tls);
    let (tx, rx) = mpsc::channel(CONN_QUEUE_CAPACITY);
    let stalled = _state.register_writer(session, tx.clone()).await;
    drop(roster);
    let output = write_session(writer, rx, session);
    tokio::pin!(output);
    // Both halves belong to this session future. No detached writer can
    // outlive cancellation or keep the server state and UDP socket alive.
    tokio::select! {
        result=read_session(reader,tx,&_state,session)=>{
            let _=tokio::time::timeout(Duration::from_secs(1),output).await;
            result
        }
        kicked=async {tokio::select!{ _=&mut output=>false, Ok(kicked)=stalled=>kicked }}=>{
            if kicked {let _=tokio::time::timeout(Duration::from_secs(1),output).await;return Ok(());}

            let _roster=_state.roster.lock().await;
            _state.remove_user(session).await;
            _state.broadcast_except(session,MumbleMessage::UserRemove(UserRemove{session,..Default::default()})).await;
            Ok(())
        }
    }
}

async fn read_session(
    mut reader: tokio::io::ReadHalf<tokio_rustls::server::TlsStream<TcpStream>>,
    writer_tx: mpsc::Sender<MumbleMessage>,
    _state: &ServerState,
    session: u32,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut send_failure: Option<Box<dyn std::error::Error + Send + Sync>> = None;
    let idle_timeout = Duration::from_secs(u64::from(_state.cfg.idle_timeout_secs));
    let mut received = 0u32;
    let mut control = super::limits::Control::default();

    loop {
        let env = match tokio::time::timeout(idle_timeout, read_envelope(&mut reader)).await {
            Ok(Ok(env)) => env,
            Ok(Err(err)) => {
                tracing::warn!(
                    session,
                    error = ?err,
                    "server: read_envelope failed, closing connection"
                );
                let _roster = _state.roster.lock().await;
                let remove = UserRemove {
                    session,
                    ..Default::default()
                };
                let _ = _state
                    .broadcast_except(session, MumbleMessage::UserRemove(remove))
                    .await;
                _state.remove_user(session).await;

                return Err(Box::new(err));
            }
            Err(_) => {
                tracing::warn!(session, "server: client idle timeout, disconnecting");
                let _roster = _state.roster.lock().await;
                let remove = UserRemove {
                    session,
                    reason: Some("Idle timeout".to_string()),
                    ..Default::default()
                };
                let _ = _state
                    .broadcast_except(session, MumbleMessage::UserRemove(remove.clone()))
                    .await;
                let _ = writer_tx.try_send(MumbleMessage::UserRemove(remove));
                _state.remove_user(session).await;

                return Ok(());
            }
        };

        if !control.frame(
            &_state.cfg,
            env.kind,
            &env.payload,
            std::time::Instant::now(),
        ) {
            _state
                .send_to(
                    session,
                    MumbleMessage::PermissionDenied(PermissionDenied {
                        session: Some(session),
                        reason: Some("Control rate exceeded".into()),
                        ..Default::default()
                    }),
                )
                .await;
            continue;
        }
        received = received.saturating_add(1);
        if _state.cfg.managed_directory.is_some() {
            _state
                .received(
                    session,
                    received,
                    env.kind != crate::messages::TcpMessageKind::Ping,
                )
                .await;
        }
        // Decode extension presence before the baseline decoder discards it.
        let selectors = if env.kind == crate::messages::TcpMessageKind::UserRemove {
            match crate::messages::BanSelectors::decode(&env.payload[..]) {
                Ok(s) if s != Default::default() => Some(s),
                Ok(_) => None,
                Err(_) => continue,
            }
        } else {
            None
        };
        let parsed = MumbleMessage::try_from(env);
        if let Ok(ref msg) = parsed {
            tracing::debug!(
                session,
                kind = message_name(msg),
                "server: received message"
            );
        }
        match parsed {
            Ok(MumbleMessage::Ping(p)) => {
                let resync = _state.note_ping(session, p).await;
                let Some(crypt) = _state.crypt_state(session).await else {
                    break;
                };
                let reply = {
                    let metrics = crypt.lock().await;
                    Ping {
                        timestamp: p.timestamp,
                        good: Some(metrics.ui_good),
                        late: Some(metrics.ui_late),
                        lost: Some(metrics.ui_lost.max(0) as u32),
                        resync: Some(resync),
                        udp_packets: Some(metrics.ui_good),
                        tcp_packets: Some(received),
                        ..Default::default()
                    }
                };
                tracing::debug!(session, "server: replying to ping");
                if let Err(err) = writer_tx.send(MumbleMessage::Ping(reply)).await {
                    tracing::warn!(session, error = ?err, "server: failed to queue ping reply");
                    send_failure = Some(Box::new(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        err.to_string(),
                    )));
                }
            }
            Ok(MumbleMessage::CryptSetup(req)) => {
                // Only the server issues full setup. A client may supply its
                // sending nonce, never the key or the reverse direction.
                if req.key.is_some() || req.server_nonce.is_some() {
                    continue;
                }
                if let Some(bytes) = req.client_nonce {
                    if let Ok(nonce) = bytes.try_into() {
                        if _state
                            .get_crypt(session)
                            .await
                            .is_some_and(|c| c.client_nonce != nonce)
                        {
                            _state
                                .update_crypt(
                                    session,
                                    UdpCryptUpdate {
                                        client_nonce: Some(nonce),
                                        ..Default::default()
                                    },
                                )
                                .await;
                        }
                    }
                } else if let Some(crypt) = _state.crypt_state(session).await {
                    let resp = CryptSetup {
                        server_nonce: Some(crypt.lock().await.encrypt_iv().to_vec()),
                        ..Default::default()
                    };
                    if let Err(err) = writer_tx.send(MumbleMessage::CryptSetup(resp)).await {
                        tracing::warn!(
                            session,
                            error = ?err,
                            "server: failed to queue crypt setup reply"
                        );
                        send_failure = Some(Box::new(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            err.to_string(),
                        )));
                    }
                }
            }
            Ok(MumbleMessage::Authenticate(auth)) => {
                {
                    let _roster = _state.roster.lock().await;
                    _state.replace_tokens(session, &auth.tokens).await;
                };
                _state
                    .send_to(
                        session,
                        MumbleMessage::PermissionQuery(crate::proto::mumble::PermissionQuery {
                            flush: Some(true),
                            ..Default::default()
                        }),
                    )
                    .await;
                for info in _state.channels_snapshot().await {
                    let chan = make_channel_state(
                        &info,
                        _state
                            .permissions(session, info.id)
                            .await
                            .unwrap_or_default(),
                        _state.rights(info.id, None).await,
                    );
                    _state
                        .send_to(session, MumbleMessage::ChannelState(chan))
                        .await;
                }
            }
            Ok(MumbleMessage::PermissionQuery(query)) => {
                if let Some(id) = query.channel_id {
                    if let Some(mask) = _state.permissions(session, id).await {
                        _state
                            .send_to(
                                session,
                                MumbleMessage::PermissionQuery(
                                    crate::proto::mumble::PermissionQuery {
                                        channel_id: Some(id),
                                        permissions: Some(mask),
                                        flush: None,
                                    },
                                ),
                            )
                            .await;
                    }
                }
            }
            Ok(MumbleMessage::ContextAction(request)) => _state.invoke(session, request).await,
            Ok(MumbleMessage::PluginDataTransmission(data)) => _state.plugin(session, data).await,
            Ok(MumbleMessage::RequestBlob(request)) => {
                use std::collections::HashSet;
                let comments: HashSet<_> = request.session_comment.into_iter().collect();
                let textures: HashSet<_> = request.session_texture.into_iter().collect();
                for &id in comments.union(&textures) {
                    let Some(user) = _state.user_info(id).await else {
                        continue;
                    };
                    if _state
                        .permissions(session, user.channel_id)
                        .await
                        .unwrap_or_default()
                        & 2
                        == 0
                    {
                        continue;
                    }
                    let reply = crate::proto::mumble::UserState {
                        session: Some(id),
                        comment: comments
                            .contains(&id)
                            .then_some(user.comment)
                            .flatten()
                            .filter(|v| v.len() >= 128),
                        texture: textures
                            .contains(&id)
                            .then_some(user.texture)
                            .flatten()
                            .filter(|v| v.len() >= 128),
                        ..Default::default()
                    };
                    if reply.comment.is_some() || reply.texture.is_some() {
                        _state
                            .send_to(session, MumbleMessage::UserState(reply))
                            .await;
                    }
                }
                for id in request
                    .channel_description
                    .into_iter()
                    .collect::<HashSet<_>>()
                {
                    if _state.permissions(session, id).await.unwrap_or_default() & 2 == 0 {
                        continue;
                    }
                    if let Some(text) = _state
                        .channel_info(id)
                        .await
                        .and_then(|ch| ch.description)
                        .filter(|v| v.len() >= 128)
                    {
                        _state
                            .send_to(
                                session,
                                MumbleMessage::ChannelState(ChannelState {
                                    channel_id: Some(id),
                                    description: Some(text),
                                    ..Default::default()
                                }),
                            )
                            .await;
                    }
                }
            }
            Ok(
                msg @ (MumbleMessage::ChannelState(_)
                | MumbleMessage::ChannelRemove(_)
                | MumbleMessage::ServerConfig(_)),
            ) if _state.cfg.managed_directory.is_some() => {
                let _cut = _state.roster.lock().await;
                let channel = match &msg {
                    MumbleMessage::ChannelState(c) => c.channel_id.or(c.parent),
                    MumbleMessage::ChannelRemove(c) => Some(c.channel_id),
                    _ => Some(0),
                };
                let result = if _state.owner(session).await {
                    match msg {
                        MumbleMessage::ChannelState(change) => {
                            _state.change_room(session, change).await
                        }
                        MumbleMessage::ChannelRemove(r) => _state.delete_room(r.channel_id).await,
                        MumbleMessage::ServerConfig(delta) => _state.change_policy(delta).await,
                        _ => None,
                    }
                } else {
                    None
                };
                audit("policy", result.is_some());
                if result.is_none() {
                    _state
                        .send_to(
                            session,
                            MumbleMessage::PermissionDenied(PermissionDenied {
                                session: Some(session),
                                channel_id: channel,
                                permission: Some(1),
                                r#type: Some(PermissionDenyType::Permission as i32),
                                ..Default::default()
                            }),
                        )
                        .await;
                }
            }
            Ok(MumbleMessage::ChannelState(mut change)) => {
                let _roster = _state.roster.lock().await;
                let (Some(id), Some(text)) = (change.channel_id.take(), change.description.take())
                else {
                    continue;
                };
                if change != ChannelState::default()
                    || _state.permissions(session, id).await.unwrap_or_default() & 1 == 0
                    || _state.policy().await.check_blob(&text).is_err()
                {
                    _state
                        .send_to(
                            session,
                            MumbleMessage::PermissionDenied(PermissionDenied {
                                session: Some(session),
                                channel_id: Some(id),
                                permission: Some(1),
                                r#type: Some(PermissionDenyType::Permission as i32),
                                ..Default::default()
                            }),
                        )
                        .await;
                    continue;
                }
                let (description, description_hash) = crate::state::advertised(&Some(text.clone()));
                _state.set_description(id, text).await;
                let msg = MumbleMessage::ChannelState(ChannelState {
                    channel_id: Some(id),
                    description,
                    description_hash,
                    ..Default::default()
                });
                _state.send_to(session, msg.clone()).await;
                _state.broadcast_except(session, msg).await;
            }
            Ok(msg @ (MumbleMessage::UserRemove(_) | MumbleMessage::BanList(_))) => {
                use super::state::moderation::{BAN, KICK};
                let _cut = _state.roster.lock().await;
                let (right, result) = match msg {
                    MumbleMessage::UserRemove(r) => (
                        if selectors.is_some() || r.ban.unwrap_or(false) {
                            BAN
                        } else {
                            KICK
                        },
                        _state.moderate(session, r, selectors).await,
                    ),
                    MumbleMessage::BanList(list) => (BAN, _state.ban_list(session, list).await),
                    _ => unreachable!(),
                };
                audit("moderation", result.is_some());
                if result.is_none() {
                    _state
                        .send_to(
                            session,
                            MumbleMessage::PermissionDenied(PermissionDenied {
                                session: Some(session),
                                channel_id: Some(0),
                                permission: Some(right),
                                r#type: Some(PermissionDenyType::Permission as i32),
                                ..Default::default()
                            }),
                        )
                        .await;
                }
            }
            Ok(MumbleMessage::UserStats(request)) => {
                let response = match _state.stats(session, request).await {
                    Some(reply) => MumbleMessage::UserStats(reply),
                    None => MumbleMessage::PermissionDenied(PermissionDenied {
                        session: Some(session),
                        permission: Some(super::MODERATE),
                        r#type: Some(PermissionDenyType::Permission as i32),
                        ..Default::default()
                    }),
                };
                _state.send_to(session, response).await;
            }
            Ok(MumbleMessage::Acl(msg)) => {
                let _cut = _state.roster.lock().await;
                let channel = msg.channel_id;
                let accepted = _state.acl(session, msg).await.is_some();
                audit("acl", accepted);
                if !accepted {
                    _state
                        .send_to(
                            session,
                            MumbleMessage::PermissionDenied(PermissionDenied {
                                session: Some(session),
                                channel_id: Some(channel),
                                permission: Some(1),
                                r#type: Some(PermissionDenyType::Permission as i32),
                                ..Default::default()
                            }),
                        )
                        .await;
                }
            }
            Ok(msg @ (MumbleMessage::QueryUsers(_) | MumbleMessage::UserList(_))) => {
                let _roster = _state.roster.lock().await;
                let accepted = _state.directory(session, msg).await.is_some();
                audit("directory", accepted);
                if !accepted {
                    _state
                        .send_to(
                            session,
                            MumbleMessage::PermissionDenied(PermissionDenied {
                                session: Some(session),
                                channel_id: Some(0),
                                permission: Some(0x80000),
                                r#type: Some(PermissionDenyType::Permission as i32),
                                ..Default::default()
                            }),
                        )
                        .await;
                }
            }
            Ok(MumbleMessage::UserState(incoming)) => {
                tracing::debug!(
                    session,
                    target_session = ?incoming.session,
                    target_channel = ?incoming.channel_id,
                    "server: UserState command received"
                );
                let target_session = incoming.session.unwrap_or(session);
                let _roster = _state.roster.lock().await;
                if incoming.user_id == Some(0)
                    && incoming
                        == (crate::proto::mumble::UserState {
                            session: incoming.session,
                            user_id: Some(0),
                            ..Default::default()
                        })
                {
                    let result = _state.register(session, target_session).await;
                    audit("registration", result.is_some());
                    if let Some(id) = result {
                        _state
                            .broadcast_except(
                                0,
                                MumbleMessage::UserState(crate::proto::mumble::UserState {
                                    session: Some(target_session),
                                    actor: Some(session),
                                    user_id: Some(id),
                                    ..Default::default()
                                }),
                            )
                            .await;
                        _state.invalidate().await;
                        continue;
                    }
                }
                let Some(subject) = _state.user_info(target_session).await else {
                    continue;
                };
                let rights = _state
                    .permissions(session, subject.channel_id)
                    .await
                    .unwrap_or_default();
                let remote = target_session != session;
                let admin = incoming.mute.is_some()
                    || incoming.deaf.is_some()
                    || incoming.suppress.is_some()
                    || incoming.priority_speaker.is_some();
                let personal = incoming.self_mute.is_some()
                    || incoming.self_deaf.is_some()
                    || incoming.plugin_context.is_some()
                    || incoming.plugin_identity.is_some()
                    || incoming.comment.is_some()
                    || incoming.texture.is_some()
                    || incoming.recording.is_some()
                    || !incoming.listening_channel_add.is_empty()
                    || !incoming.listening_channel_remove.is_empty()
                    || !incoming.listening_volume_adjustment.is_empty();
                let protected = incoming.name.is_some()
                    || incoming.user_id.is_some()
                    || incoming.hash.is_some()
                    || incoming.comment_hash.is_some()
                    || incoming.texture_hash.is_some();
                let move_denied = if let Some(dest) = incoming.channel_id {
                    remote
                        && (rights & super::MOVE == 0
                            || _state.permissions(session, dest).await.unwrap_or(0) & super::MOVE
                                == 0)
                } else {
                    false
                };
                if subject.user_id.is_some()
                    && incoming.channel_id.is_some()
                    && (incoming.comment.is_some() || incoming.texture.is_some())
                    || _state.policy().await.check_user(&incoming).is_err()
                    || protected
                    || (admin && rights & super::MODERATE == 0)
                    || move_denied
                    || (remote
                        && (personal
                            || !incoming.temporary_access_tokens.is_empty()
                            || (!admin && incoming.channel_id.is_none())))
                    || (incoming.recording == Some(true) && !_state.cfg.recording_allowed)
                {
                    let pd = PermissionDenied {
                        r#type: Some(PermissionDenyType::Permission as i32),
                        reason: Some("User state change not permitted".to_string()),
                        channel_id: Some(subject.channel_id),
                        permission: if move_denied {
                            Some(super::MOVE)
                        } else {
                            admin.then_some(super::MODERATE)
                        },
                        session: Some(session),
                        ..Default::default()
                    };
                    if let Err(err) = writer_tx.try_send(MumbleMessage::PermissionDenied(pd)) {
                        tracing::warn!(
                            session,
                            error = ?err,
                            "server: failed to queue permission denied"
                        );
                        send_failure = Some(Box::new(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            err.to_string(),
                        )));
                    }
                    if send_failure.is_some() {
                        break;
                    }
                    continue;
                }

                if let Err(denial) = _state.check_listeners(session, &incoming).await {
                    _state
                        .send_to(session, MumbleMessage::PermissionDenied(denial))
                        .await;
                    continue;
                }
                if !_state.save_profile(&subject, &incoming).await {
                    _state
                        .send_to(
                            session,
                            MumbleMessage::PermissionDenied(PermissionDenied {
                                session: Some(session),
                                reason: Some("Profile unavailable".into()),
                                ..Default::default()
                            }),
                        )
                        .await;
                    continue;
                }
                // Handle channel move if requested
                let mut channel_denied = false;
                if let Some(dest_channel) = incoming.channel_id {
                    match _state
                        .move_with_tokens(
                            target_session,
                            dest_channel,
                            &incoming.temporary_access_tokens,
                        )
                        .await
                    {
                        Ok(info) => {
                            tracing::info!(
                                session,
                                channel = info.channel_id,
                                "server: user moved channel"
                            );
                        }
                        Err(err) => {
                            channel_denied = true;
                            let (deny_type, reason) = match err {
                                ChannelError::NoEnter(name) => (
                                    PermissionDenyType::Permission,
                                    format!("Channel '{}' denies entry", name),
                                ),
                                ChannelError::Full(name) => (
                                    PermissionDenyType::ChannelFull,
                                    format!("Channel '{}' is full", name),
                                ),
                                ChannelError::UnknownChannel(_) => (
                                    PermissionDenyType::Permission,
                                    "Unknown channel".to_string(),
                                ),
                                ChannelError::UnknownUser(_) => (
                                    PermissionDenyType::Permission,
                                    "Unknown session".to_string(),
                                ),
                            };
                            let pd = PermissionDenied {
                                session: Some(target_session),
                                channel_id: Some(dest_channel),
                                permission: (deny_type == PermissionDenyType::Permission)
                                    .then_some(super::ENTER),
                                r#type: Some(deny_type as i32),
                                reason: Some(reason),
                                ..Default::default()
                            };
                            if let Err(err) =
                                writer_tx.try_send(MumbleMessage::PermissionDenied(pd))
                            {
                                tracing::warn!(
                                    session,
                                    error = ?err,
                                    "server: failed to queue permission denial"
                                );
                                send_failure = Some(Box::new(io::Error::new(
                                    io::ErrorKind::BrokenPipe,
                                    err.to_string(),
                                )));
                            }
                        }
                    }
                }

                // A denied move rejects the entire delta.
                if !channel_denied {
                    if let Some(updated) = _state.update_user_state(target_session, &incoming).await
                    {
                        // A present false value can announce a moderation action. Include
                        // only submitted flags and changes implied by mute/deaf coupling.
                        let mut update = updated.to_user_state();
                        update.channel_id = incoming.channel_id;
                        if incoming.mute.is_none() && subject.mute == updated.mute {
                            update.mute = None;
                        }
                        if incoming.deaf.is_none() && subject.deaf == updated.deaf {
                            update.deaf = None;
                        }
                        if incoming.self_mute.is_none() && subject.self_mute == updated.self_mute {
                            update.self_mute = None;
                        }
                        if incoming.self_deaf.is_none() && subject.self_deaf == updated.self_deaf {
                            update.self_deaf = None;
                        }
                        update.suppress = incoming.suppress;
                        update.priority_speaker = incoming.priority_speaker;
                        update.recording = incoming.recording;
                        update.actor = Some(session);
                        update.listening_channel_add = incoming.listening_channel_add;
                        update.listening_channel_remove = incoming.listening_channel_remove;
                        // Listener membership is public; gain belongs only to its owner.
                        let msg = MumbleMessage::UserState(update.clone());
                        update.listening_volume_adjustment = incoming.listening_volume_adjustment;
                        _state
                            .send_to(session, MumbleMessage::UserState(update))
                            .await;
                        _state.broadcast_except(session, msg).await;
                        if incoming.channel_id.is_some() {
                            _state.expire_rooms().await;
                        }
                        if subject.recording != updated.recording {
                            let action = if updated.recording {
                                "started"
                            } else {
                                "stopped"
                            };
                            let notice = MumbleMessage::TextMessage(TextMessage {
                                message: format!(
                                    "{} {action} recording",
                                    subject.name.as_deref().unwrap_or("User")
                                ),
                                ..Default::default()
                            });
                            _state.broadcast_except(0, notice).await;
                        }
                        tracing::info!(
                            session,
                            self_mute = ?incoming.self_mute,
                            self_deaf = ?incoming.self_deaf,
                            "server: user state updated and broadcast"
                        );
                    }
                }
            }
            Ok(MumbleMessage::TextMessage(tm)) => {
                if let Err(reason) = _state.policy().await.check_text(&tm.message) {
                    let code = if reason == "text too long" {
                        PermissionDenyType::TextTooLong
                    } else {
                        PermissionDenyType::Text
                    };
                    _state
                        .send_to(
                            session,
                            MumbleMessage::PermissionDenied(PermissionDenied {
                                session: Some(session),
                                reason: Some(reason.into()),
                                r#type: Some(code as i32),
                                ..Default::default()
                            }),
                        )
                        .await;
                    continue;
                }
                _state.text(session, tm).await;
            }
            Ok(MumbleMessage::UdpTunnel(tunnel)) => {
                if let Err(err) = handle_tunnel_datagram(_state.clone(), session, &tunnel).await {
                    tracing::debug!(session, error = %err, "server: tunneled UDP handling failed");
                }
            }
            Ok(MumbleMessage::VoiceTarget(vt)) => {
                if let Some(target_id) = vt.id {
                    if (1..=30).contains(&target_id) {
                        tracing::debug!(
                            session,
                            target_id,
                            n_targets = vt.targets.len(),
                            "server: voice target registered"
                        );
                        _state
                            .set_voice_targets(session, target_id, vt.targets)
                            .await;
                    } else {
                        tracing::debug!(session, target_id, "server: voice target id out of range");
                    }
                }
            }
            Ok(_) => {}
            Err(err) => {
                tracing::debug!(session, error=?err, "server: failed to decode message");
                continue;
            }
        }

        if send_failure.is_some() {
            break;
        }
    }

    if let Some(err) = send_failure {
        let _roster = _state.roster.lock().await;
        let remove = UserRemove {
            session,
            ..Default::default()
        };
        let _ = _state
            .broadcast_except(session, MumbleMessage::UserRemove(remove))
            .await;
        _state.remove_user(session).await;

        return Err(err);
    }

    Ok(())
}

async fn handle_authenticated(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    state: ServerState,
    auth: Authenticate,
    version: Option<crate::proto::mumble::Version>,
) -> Result<
    (super::state::SessionId, tokio::sync::OwnedMutexGuard<()>),
    Box<dyn std::error::Error + Send + Sync>,
> {
    let cert = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .map(|leaf| {
            ring::digest::digest(&ring::digest::SHA256, leaf.as_ref())
                .as_ref()
                .to_vec()
        })
        .unwrap_or_default();
    let account = match state.authenticate(&auth, &cert).await {
        Ok(a) => a,
        Err(code) => {
            if matches!(
                code,
                RejectType::WrongUserPw | RejectType::WrongServerPw | RejectType::NoCertificate
            ) {
                state.admission.lock().unwrap().failure(
                    &state.cfg,
                    tls.get_ref().0.peer_addr()?.ip(),
                    std::time::Instant::now(),
                );
            }
            audit("authentication", false);
            let reason = if code == RejectType::None && state.cfg.registered_only {
                "Registration required; contact the server administrator."
            } else {
                "Authentication refused"
            };
            send_reject(tls, code, reason).await?;
            return Err(Box::new(HandshakeRejected));
        }
    };
    let mut managed_cut = if state.cfg.managed_directory.is_some() {
        Some(state.roster.clone().lock_owned().await)
    } else {
        None
    };
    let peer = tls.get_ref().0.peer_addr()?.ip();
    let fingerprint = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .map(|leaf| {
            crate::state::blob_hash(leaf.as_ref())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        });
    if state.banned(peer, fingerprint.as_deref()).await {
        send_reject(tls, RejectType::None, "Banned").await?;
        return Err(Box::new(HandshakeRejected));
    }
    let mut admission = match state
        .reserve_account(
            auth.username.as_deref().unwrap_or_default(),
            &auth.tokens,
            account.as_ref(),
        )
        .await
    {
        Ok(admission) => admission,
        Err((code, reason)) => {
            send_reject(tls, code, reason).await?;
            return Err(Box::new(HandshakeRejected));
        }
    };
    // Stock registration uses the public leaf fingerprint, not the account verifier.
    if state.cfg.managed_directory.is_some() {
        admission.user.hash.clone_from(&fingerprint);
    }
    let session = admission.user.session;
    let cs = super::state::UdpCrypt {
        key: rand_nonce(),
        server_nonce: rand_nonce(),
        client_nonce: rand_nonce(),
    };
    let crypt = CryptSetup {
        key: Some(cs.key.to_vec()),
        server_nonce: Some(cs.server_nonce.to_vec()),
        client_nonce: Some(cs.client_nonce.to_vec()),
    };
    write_message(tls, &MumbleMessage::CryptSetup(crypt)).await?;

    let mut snapshot = state.channels_snapshot().await;
    for info in &snapshot {
        let mut chan = make_channel_state(
            info,
            state.login_rights(info.id, &admission).await,
            state.rights(info.id, None).await,
        );
        chan.temporary = Some(state.temporary(info.id).await);
        write_message(tls, &MumbleMessage::ChannelState(chan)).await?;
    }

    for [a, b] in state.links().await {
        for (from, to) in [(a, b), (b, a)] {
            write_message(
                tls,
                &MumbleMessage::ChannelState(ChannelState {
                    channel_id: Some(from),
                    links_add: vec![to],
                    ..Default::default()
                }),
            )
            .await?;
        }
    }

    // Serialize the roster cut through writer registration. Initial TLS and
    // channel transfer are outside the cut; startup still has one deadline.
    // Only descriptions can change during transfer. Repair a stale cut outside
    // the roster lock, then recheck under the original handshake deadline.
    let roster = loop {
        let guard = match managed_cut.take() {
            Some(g) => g,
            None => state.roster.clone().lock_owned().await,
        };
        let current = state.channels_snapshot().await;
        let changes: Vec<_> = snapshot
            .iter()
            .zip(&current)
            .filter(|(old, new)| old.description != new.description)
            .map(|(_, room)| room)
            .collect();
        if changes.is_empty() {
            break guard;
        }
        drop(guard);
        for room in changes {
            let (description, description_hash) = crate::state::advertised(&room.description);
            write_message(
                tls,
                &MumbleMessage::ChannelState(ChannelState {
                    channel_id: Some(room.id),
                    description,
                    description_hash,
                    ..Default::default()
                }),
            )
            .await?;
        }
        snapshot = current;
    };
    let Some(roster) = state
        .confirm_login(&admission, account.as_ref(), roster)
        .await
    else {
        audit("account_store", false);
        send_reject(
            tls,
            RejectType::AuthenticatorFail,
            "Account service unavailable",
        )
        .await?;
        return Err(Box::new(HandshakeRejected));
    };
    for user in state.roster_states().await {
        write_message(tls, &MumbleMessage::UserState(user)).await?;
    }
    let self_state = admission.user.to_user_state();
    write_message(tls, &MumbleMessage::UserState(self_state)).await?;

    let codec = CodecVersion {
        alpha: state.cfg.codec_alpha,
        beta: state.cfg.codec_beta,
        prefer_alpha: state.cfg.codec_prefer_alpha,
        opus: Some(true),
    };
    write_message(tls, &MumbleMessage::CodecVersion(codec)).await?;

    let sync = ServerSync {
        session: Some(session),
        welcome_text: state.cfg.welcome_text.clone(),
        max_bandwidth: state.cfg.max_bandwidth,
        permissions: Some(u64::from(state.login_rights(0, &admission).await)),
    };
    write_message(tls, &MumbleMessage::ServerSync(sync)).await?;

    write_message(tls, &MumbleMessage::ServerConfig(state.policy().await)).await?;
    for action in state.actions.read().await.values() {
        write_message(
            tls,
            &MumbleMessage::ContextActionModify(action.info.clone()),
        )
        .await?;
    }
    let advice = crate::proto::mumble::SuggestConfig {
        version_v1: state.cfg.suggest_version_v1,
        version_v2: state.cfg.suggest_version_v2,
        positional: state.cfg.suggest_positional,
        push_to_talk: state.cfg.suggest_push_to_talk,
    };
    if advice != Default::default() {
        write_message(tls, &MumbleMessage::SuggestConfig(advice)).await?;
    }

    state
        .admit(
            admission,
            peer,
            cs,
            super::state::diagnostics::ConnectionInfo {
                version,
                certificates: tls
                    .get_ref()
                    .1
                    .peer_certificates()
                    .unwrap_or_default()
                    .iter()
                    .map(|cert| cert.to_vec())
                    .collect(),
                celt: auth.celt_versions,
                bot: auth.client_type == Some(i32::from(crate::ClientType::Bot)),
                connected: Instant::now(),
                active: Instant::now(),
                received: 0,
            },
            fingerprint,
            cert,
        )
        .await;
    Ok((session, roster))
}

async fn send_reject(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    rtype: RejectType,
    reason: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let reject = Reject {
        r#type: Some(rtype as i32),
        reason: Some(reason.to_string()),
    };
    write_message(tls, &MumbleMessage::Reject(reject)).await?;
    Ok(())
}

pub(super) fn make_channel_state(info: &ChannelInfo, mask: u32, base: u32) -> ChannelState {
    let (description, description_hash) = crate::state::advertised(&info.description);
    ChannelState {
        channel_id: Some(info.id),
        parent: info.parent,
        name: Some(info.name.clone()),
        description,
        description_hash,
        position: info.position,
        max_users: info.max_users,
        is_enter_restricted: Some(base & super::ENTER == 0 || mask & super::ENTER == 0),
        can_enter: Some(mask & super::ENTER != 0),
        ..Default::default()
    }
}

async fn write_session(
    mut writer: tokio::io::WriteHalf<tokio_rustls::server::TlsStream<TcpStream>>,
    mut rx: mpsc::Receiver<MumbleMessage>,
    session: u32,
) {
    while let Some(msg) = rx.recv().await {
        match &msg {
            MumbleMessage::UserState(us) => {
                tracing::debug!(
                    session,
                    target_session = ?us.session,
                    channel = ?us.channel_id,
                    actor = ?us.actor,
                    "server: sending user state"
                );
            }
            MumbleMessage::TextMessage(_) => {
                tracing::debug!(session, kind=%message_name(&msg), "server: sending message");
            }
            _ => {
                tracing::debug!(session, kind=%message_name(&msg), "server: sending message");
            }
        }
        if let Err(err) = write_message(&mut writer, &msg).await {
            tracing::warn!(
                session,
                error=?err,
                kind=%message_name(&msg),
                "server: write failed"
            );
            break;
        }
        if let Err(err) = writer.flush().await {
            tracing::warn!(
                session,
                error=?err,
                kind=%message_name(&msg),
                "server: flush failed"
            );
            break;
        }
        tracing::debug!(session, kind = %message_name(&msg), "server: message flushed to wire");
    }
    let _ = writer.shutdown().await;
}

fn message_name(msg: &MumbleMessage) -> &'static str {
    match msg {
        MumbleMessage::Version(_) => "Version",
        MumbleMessage::UdpTunnel(_) => "UdpTunnel",
        MumbleMessage::Authenticate(_) => "Authenticate",
        MumbleMessage::Reject(_) => "Reject",
        MumbleMessage::ServerSync(_) => "ServerSync",
        MumbleMessage::Ping(_) => "Ping",
        MumbleMessage::CryptSetup(_) => "CryptSetup",
        MumbleMessage::ChannelRemove(_) => "ChannelRemove",
        MumbleMessage::ChannelState(_) => "ChannelState",
        MumbleMessage::UserRemove(_) => "UserRemove",
        MumbleMessage::UserState(_) => "UserState",
        MumbleMessage::TextMessage(_) => "TextMessage",
        MumbleMessage::PermissionDenied(_) => "PermissionDenied",
        MumbleMessage::CodecVersion(_) => "CodecVersion",
        MumbleMessage::PermissionQuery(_) => "PermissionQuery",
        MumbleMessage::VoiceTarget(_) => "VoiceTarget",
        MumbleMessage::RequestBlob(_) => "RequestBlob",
        MumbleMessage::ContextActionModify(_) => "ContextActionModify",
        MumbleMessage::ContextAction(_) => "ContextAction",
        MumbleMessage::PluginDataTransmission(_) => "PluginDataTransmission",
        MumbleMessage::Acl(_) => "Acl",
        MumbleMessage::BanList(_) => "BanList",
        MumbleMessage::UserStats(_) => "UserStats",
        MumbleMessage::UserList(_) => "UserList",
        MumbleMessage::QueryUsers(_) => "QueryUsers",
        MumbleMessage::SuggestConfig(_) => "SuggestConfig",
        MumbleMessage::ServerConfig(_) => "ServerConfig",
        MumbleMessage::Unknown(_) => "Unknown",
    }
}

async fn send_voice_payload(
    state: &ServerState,
    udp_socket: Option<&Arc<tokio::net::UdpSocket>>,
    recipient: super::state::SessionId,
    payload: &[u8],
    subscription: bool,
) -> Result<(), String> {
    if !state.may_receive(recipient, subscription).await {
        return Ok(());
    }
    if payload.len() > crate::audio::MAX_AUDIO_PROTO + 1 {
        return Err("attributed Audio exceeds packet ceiling".into());
    }
    if let (Some(sock), Some(addr)) = (udp_socket, state.voice_udp_endpoint(recipient).await) {
        send_udp_plain(sock, state, recipient, addr, payload)
            .await
            .map_err(|err| err.to_string())
    } else {
        send_tcp_tunnel(state, recipient, payload)
            .await
            .map_err(|err| err.to_string())
    }
}

fn rand_nonce() -> [u8; 16] {
    let mut n = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut n);
    n
}

pub(super) async fn receive_udp(state: ServerState) -> io::Result<()> {
    let socket = state
        .udp_socket()
        .await
        .ok_or_else(|| io::Error::other("UDP not bound"))?;
    let mut buf = [0; 1500];
    loop {
        let (size, addr) = socket.recv_from(&mut buf).await?;
        if size != 0 {
            if let Err(err) =
                handle_udp_datagram(&state, socket.clone(), buf[..size].to_vec(), addr).await
            {
                tracing::debug!(error=?err,"server: invalid datagram");
            }
        }
    }
}

async fn handle_udp_datagram(
    state: &ServerState,
    socket: Arc<tokio::net::UdpSocket>,
    data: Vec<u8>,
    addr: SocketAddr,
) -> Result<(), String> {
    let first_byte = data.first().copied().unwrap_or(0);
    tracing::debug!(%addr, size = data.len(), first_byte, "server: udp datagram received");
    // A first or rebound protected packet can also start with type 1.
    if let Some((session, plain, metrics)) = decrypt_datagram(state, &data, addr).await {
        return process_udp_plain(state, &socket, session, plain, addr, metrics).await;
    }
    try_handle_unencrypted_ping(state, &socket, &data, addr).await?;
    Ok(())
}

async fn try_handle_unencrypted_ping(
    state: &ServerState,
    socket: &Arc<tokio::net::UdpSocket>,
    data: &[u8],
    addr: SocketAddr,
) -> Result<bool, String> {
    if !state.cfg.discovery
        || data.first() != Some(&UDP_MSG_TYPE_PING)
        || state.session_by_udp_addr(&addr).await.is_some()
    {
        return Ok(false);
    }
    let Ok(request) = udp_proto::Ping::decode(&data[1..]) else {
        return Ok(false);
    };
    if !request.request_extended_information
        || !state
            .discovery
            .lock()
            .unwrap()
            .allow(&state.cfg, addr.ip(), std::time::Instant::now())
    {
        return Ok(false);
    }
    let reply = udp_proto::Ping {
        timestamp: request.timestamp,
        server_version_v2: protocol_version_v2(),
        user_count: state.non_bot_count().await,
        max_user_count: state.policy().await.max_users.unwrap_or(0),
        max_bandwidth_per_user: state.cfg.max_bandwidth.unwrap_or(0),
        ..Default::default()
    };
    let mut out = vec![UDP_MSG_TYPE_PING];
    reply.encode(&mut out).map_err(|e| e.to_string())?;
    socket
        .send_to(&out, addr)
        .await
        .map_err(|e| e.to_string())?;
    Ok(true)
}

fn protocol_version_v2() -> u64 {
    let (major, minor, patch) = PROTOCOL_VERSION;
    ((major as u64) << 48) | ((minor as u64) << 32) | ((patch as u64) << 16)
}

async fn decrypt_datagram(
    state: &ServerState,
    data: &[u8],
    addr: SocketAddr,
) -> Option<(super::state::SessionId, Vec<u8>, VoiceMetrics)> {
    if let Some(session) = state.session_by_udp_addr(&addr).await {
        if let Some(crypt_arc) = state.crypt_state(session).await {
            let (result, last_good, metrics) = {
                let mut guard = crypt_arc.lock().await;
                let result = guard.decrypt(data);
                let metrics = VoiceMetrics {
                    good: guard.ui_good,
                    late: guard.ui_late,
                    lost: guard.ui_lost,
                };
                (result, guard.t_last_good, metrics)
            };
            match result {
                Ok(plain) => {
                    return Some((session, plain, metrics));
                }
                Err(err) => {
                    tracing::debug!(session, error=?err, %addr, "server: udp decrypt failed");
                    maybe_request_resync(state, session, last_good).await;
                    return None;
                }
            }
        }
    }

    // A changed source port must authenticate against the live session,
    // not a copy reinitialized from the original setup.
    for session in state.candidates(addr.ip()).await {
        let Some(crypt) = state.crypt_state(session).await else {
            continue;
        };
        let mut guard = crypt.lock().await;
        if let Ok(plain) = guard.decrypt(data) {
            let metrics = VoiceMetrics {
                good: guard.ui_good,
                late: guard.ui_late,
                lost: guard.ui_lost,
            };
            drop(guard);
            state.set_udp_pair(session, addr).await;
            return Some((session, plain, metrics));
        }
    }
    None
}

async fn maybe_request_resync(
    state: &ServerState,
    session: super::state::SessionId,
    last_good: Option<Instant>,
) {
    let now = Instant::now();
    let stale = last_good
        .map(|good| now.duration_since(good) > UDP_RESYNC_INTERVAL)
        .unwrap_or(true);
    if !stale {
        return;
    }
    if !state
        .mark_resync_request(session, now, UDP_RESYNC_INTERVAL)
        .await
    {
        return;
    }
    if state.get_crypt(session).await.is_some() {
        let setup = CryptSetup::default();
        let sent = state
            .send_to(session, MumbleMessage::CryptSetup(setup))
            .await;
        if !sent {
            tracing::debug!(session, "server: failed to send UDP resync");
        } else {
            tracing::info!(session, "server: requested UDP resync");
        }
    }
}

#[cfg(test)]
mod udp_resync_tests {
    use super::*;
    use crate::server::state::UdpCrypt;
    use crate::server::ServerConfig;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn udp_decrypt_failure_requests_resync() {
        let cfg = ServerConfig::default();
        let state = ServerState::new(cfg).unwrap();
        let session = state.alloc_session().await;
        state
            .add_user(super::super::state::UserInfo::new(session, 0))
            .await;
        let (tx, mut rx) = mpsc::channel(1);
        state.register_conn(session, tx).await;

        let crypt = UdpCrypt {
            key: rand::random(),
            server_nonce: [2u8; 16],
            client_nonce: [3u8; 16],
        };
        state.set_crypt(session, crypt).await;
        let addr: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        state.set_udp_pair(session, addr).await;

        if let Some(arc) = state.crypt_state(session).await {
            let mut guard = arc.lock().await;
            guard.t_last_good = Some(Instant::now() - UDP_RESYNC_INTERVAL - Duration::from_secs(1));
        }

        let data = vec![0u8; 8];
        let _ = decrypt_datagram(&state, &data, addr).await;

        match rx.recv().await.expect("resync message") {
            MumbleMessage::CryptSetup(setup) => {
                assert!(setup.server_nonce.is_none());
                assert!(setup.key.is_none());
                assert!(setup.client_nonce.is_none());
            }
            other => panic!("unexpected message: {:?}", other),
        }
    }
}

#[cfg(test)]
mod udp_probe_tests {
    use super::*;
    use tokio::net::UdpSocket;
    use tokio::time::{timeout, Duration};

    fn default_state() -> ServerState {
        let cfg = crate::server::ServerConfig::default();
        ServerState::new(cfg).unwrap()
    }

    async fn assert_no_udp_reply(sock: &UdpSocket) {
        let mut buf = [0u8; 2048];
        let res = timeout(Duration::from_millis(75), sock.recv_from(&mut buf)).await;
        assert!(res.is_err(), "expected no UDP reply, but received one");
    }

    #[tokio::test]
    async fn does_not_treat_len_gt_12_zero_prefix_as_probe() {
        let state = default_state();
        let server_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // Looks like an encrypted packet whose IV byte wrapped to 0.
        let mut data = vec![0u8; 112];
        data[0] = 0;
        data[1] = 0xaa;
        data[2] = 0xbb;

        let handled = try_handle_unencrypted_ping(
            &state,
            &server_sock,
            &data,
            client_sock.local_addr().unwrap(),
        )
        .await
        .unwrap();
        assert!(!handled);
        assert_no_udp_reply(&client_sock).await;
    }

    #[tokio::test]
    async fn does_not_treat_paired_zero_prefix_packet_as_probe() {
        let state = default_state();
        let server_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = client_sock.local_addr().unwrap();
        state
            .add_user(super::super::state::UserInfo::new(1, 0))
            .await;
        state.set_udp_pair(1, addr).await;
        assert_eq!(state.get_udp_pair(1).await, Some(addr));

        let handled = try_handle_unencrypted_ping(&state, &server_sock, &[0; 12], addr)
            .await
            .unwrap();

        assert!(!handled);
        assert_no_udp_reply(&client_sock).await;
    }

    #[tokio::test]
    async fn protobuf_ping_is_answered_and_invalid_ping_is_ignored() {
        let state = default_state();
        let server_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = client_sock.local_addr().unwrap();

        let ping = udp_proto::Ping {
            timestamp: 12345,
            request_extended_information: true,
            ..Default::default()
        };
        let mut payload = ping.encode_to_vec();
        payload.insert(0, UDP_MSG_TYPE_PING);

        let handled = try_handle_unencrypted_ping(&state, &server_sock, &payload, addr)
            .await
            .unwrap();
        assert!(handled);

        let mut buf = [0u8; 2048];
        let (n, _from) = timeout(Duration::from_millis(200), client_sock.recv_from(&mut buf))
            .await
            .expect("expected protobuf ping reply")
            .unwrap();
        assert!(n > 1);
        assert_eq!(buf[0], UDP_MSG_TYPE_PING);
        let reply = udp_proto::Ping::decode(&buf[1..n]).expect("reply ping decodes");
        assert_eq!(reply.timestamp, 12345);

        // Now send an invalid protobuf ping. It should not be handled and should not be answered.
        let invalid = vec![UDP_MSG_TYPE_PING, 0xff, 0xff, 0xff];
        let handled = try_handle_unencrypted_ping(&state, &server_sock, &invalid, addr)
            .await
            .unwrap();
        assert!(!handled);
        assert_no_udp_reply(&client_sock).await;
    }
}

async fn process_udp_plain(
    state: &ServerState,
    socket: &Arc<tokio::net::UdpSocket>,
    session: super::state::SessionId,
    plain: Vec<u8>,
    addr: SocketAddr,
    metrics: VoiceMetrics,
) -> Result<(), String> {
    if !state.allow_datagram(session).await || plain.is_empty() {
        return Ok(());
    }
    match plain[0] {
        UDP_MSG_TYPE_PING => handle_udp_ping(state, socket, session, &plain[1..], addr).await,
        UDP_MSG_TYPE_AUDIO => {
            handle_udp_audio(
                state,
                Some(socket),
                session,
                &plain[1..],
                metrics,
                VoiceRoute::Udp,
            )
            .await
        }
        other => {
            tracing::debug!(session, ty = other, "server: unknown UDP message type");
            Ok(())
        }
    }
}

async fn handle_tunnel_datagram(
    state: ServerState,
    session: super::state::SessionId,
    datagram: &[u8],
) -> Result<(), String> {
    if datagram.is_empty() {
        return Ok(());
    }

    if datagram[0] == UDP_MSG_TYPE_AUDIO {
        let udp_socket = state.udp_socket().await;
        return handle_udp_audio(
            &state,
            udp_socket.as_ref(),
            session,
            &datagram[1..],
            VoiceMetrics {
                good: 0,
                late: 0,
                lost: 0,
            },
            VoiceRoute::Tcp,
        )
        .await;
    } else if datagram[0] == UDP_MSG_TYPE_PING {
        if let Ok(mut ping) = udp_proto::Ping::decode(&datagram[1..]) {
            tracing::debug!(session, ts=?ping.timestamp, "server: tunneled udp ping received");
            if ping.request_extended_information {
                let users = state.list_users().await;
                ping.user_count = users.len() as u32;
                ping.max_user_count = users.len() as u32;
                if let Some(bw) = state.cfg.max_bandwidth {
                    ping.max_bandwidth_per_user = bw;
                }
            }
            let mut out = ping.encode_to_vec();
            out.insert(0, UDP_MSG_TYPE_PING);
            return send_tcp_tunnel(&state, session, &out)
                .await
                .map_err(|err| err.to_string());
        }
    }

    Err("invalid raw tunnel payload".into())
}

async fn handle_udp_ping(
    state: &ServerState,
    socket: &Arc<tokio::net::UdpSocket>,
    session: super::state::SessionId,
    payload: &[u8],
    addr: SocketAddr,
) -> Result<(), String> {
    match udp_proto::Ping::decode(payload) {
        Ok(request) => {
            let ping = udp_proto::Ping {
                timestamp: request.timestamp,
                ..Default::default()
            };
            let mut out = ping.encode_to_vec();
            out.insert(0, UDP_MSG_TYPE_PING);
            send_udp_plain(socket, state, session, addr, &out)
                .await
                .map_err(|err| err.to_string())
        }
        Err(err) => {
            tracing::debug!(session, error=?err, "server: failed to decode udp ping");
            Err(err.to_string())
        }
    }
}

async fn handle_udp_audio(
    state: &ServerState,
    udp_socket: Option<&Arc<tokio::net::UdpSocket>>,
    session: super::state::SessionId,
    payload: &[u8],
    metrics: VoiceMetrics,
    route: VoiceRoute,
) -> Result<(), String> {
    let mut audio =
        udp_proto::Audio::decode(payload).map_err(|err| format!("decode audio failed: {err}"))?;
    let target = match audio.header {
        Some(udp_proto::audio::Header::Target(t @ 0..=31)) => t,
        None => 0,
        _ => return Err("invalid client Audio direction".into()),
    };
    if !crate::audio::valid_audio(&audio, payload.len()) {
        return Err("invalid client Audio".into());
    }
    if (1..=30).contains(&target) {
        let Some(user) = state.user_info(session).await else {
            return Ok(());
        };
        if state
            .permissions(session, user.channel_id)
            .await
            .unwrap_or(0)
            & super::WHISPER
            == 0
        {
            return Ok(());
        }
    }
    if !state.may_speak(session).await || !state.allow_voice(session, payload.len() + 5).await {
        return Ok(());
    }
    audio.volume_adjustment = 0.;
    state.set_voice_route(session, route).await;
    audio.sender_session = session;
    let frame_number = if audio.frame_number == 0 {
        None
    } else {
        Some(audio.frame_number)
    };

    match target {
        31 => {
            audio.header = Some(udp_proto::audio::Header::Context(0));
            let mut payload = vec![UDP_MSG_TYPE_AUDIO];
            audio.encode(&mut payload).map_err(|err| err.to_string())?;
            send_voice_payload(state, udp_socket, session, &payload, false).await?;
        }
        target => {
            for (id, (context, gain)) in state.voice_routes(session, target).await {
                audio.volume_adjustment = gain;
                forward_audio(state, udp_socket, id, &audio, context).await;
            }
        }
    }
    state
        .record_voice_packet(session, frame_number, metrics)
        .await;
    Ok(())
}

async fn forward_audio(
    state: &ServerState,
    udp_socket: Option<&Arc<tokio::net::UdpSocket>>,
    target: super::state::SessionId,
    audio: &udp_proto::Audio,
    context: u32,
) {
    let session = audio.sender_session;
    let mut packet = audio.clone();
    if !packet.positional_data.is_empty() && !state.same_context(session, target).await {
        packet.positional_data.clear();
    }
    packet.header = Some(udp_proto::audio::Header::Context(context));
    let mut payload = packet.encode_to_vec();
    payload.insert(0, UDP_MSG_TYPE_AUDIO);
    if let Err(err) = send_voice_payload(state, udp_socket, target, &payload, context == 3).await {
        tracing::debug!(session, target, context, error=%err, "server: failed to forward audio");
    }
}

async fn send_udp_plain(
    socket: &Arc<tokio::net::UdpSocket>,
    state: &ServerState,
    session: super::state::SessionId,
    addr: SocketAddr,
    payload: &[u8],
) -> Result<(), std::io::Error> {
    let encrypted = encrypt_udp_plain(state, session, payload).await?;
    socket.send_to(&encrypted, addr).await?;
    Ok(())
}

async fn send_tcp_tunnel(
    state: &ServerState,
    recipient: super::state::SessionId,
    payload: &[u8],
) -> Result<(), std::io::Error> {
    let bytes = payload.to_vec();
    // Send raw bytes as TCP message type 1.
    let ok = state
        .send_to(recipient, MumbleMessage::UdpTunnel(bytes))
        .await;
    if ok {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "failed to queue tcp tunnel payload",
        ))
    }
}

async fn encrypt_udp_plain(
    state: &ServerState,
    session: super::state::SessionId,
    payload: &[u8],
) -> Result<Vec<u8>, std::io::Error> {
    let crypt_arc = match state.crypt_state(session).await {
        Some(arc) => arc,
        None => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "missing crypt state",
            ));
        }
    };
    let encrypted = {
        let mut guard = crypt_arc.lock().await;
        guard
            .encrypt(payload)
            .map_err(|err| std::io::Error::other(format!("encrypt failed: {err}")))?
    };
    Ok(encrypted)
}
