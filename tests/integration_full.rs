use mumblers::proto::mumble::permission_denied::DenyType as PermissionDenyType;
mod common;

use common::{make_tls, wait_for_event};
use mumblers::{
    server::{ChannelConfig, MumbleServer, ServerConfig},
    ConnectionConfig, MumbleConnection, MumbleEvent,
};
use tokio::time::Duration;

async fn start_server() -> (u16, tokio::task::JoinHandle<()>) {
    let mut cfg = ServerConfig {
        default_channel: "Lobby".to_string(),
        channels: vec![
            ChannelConfig {
                name: "Lobby".to_string(),
                parent: Some("Root".to_string()),
                description: None,
                position: Some(1),
                max_users: None,
                noenter: None,
                silent: None,
            },
            ChannelConfig {
                name: "Games".to_string(),
                parent: Some("Lobby".to_string()),
                description: None,
                position: Some(2),
                max_users: None,
                noenter: None,
                silent: None,
            },
            ChannelConfig {
                name: "AFK".to_string(),
                parent: Some("Root".to_string()),
                description: None,
                position: Some(3),
                max_users: Some(1),
                noenter: Some(true),
                silent: None,
            },
        ],
        ..Default::default()
    };
    cfg.bind_port = 0;
    cfg.udp_bind_port = 0;
    let tls = make_tls();
    let server = MumbleServer::new(cfg, tls);
    let shutdown = server.serve().await.expect("server serve");
    let port = shutdown.local_addr().port();
    let handle = tokio::spawn(async move {
        let _shutdown = shutdown;
        std::future::pending::<()>().await;
    });
    (port, handle)
}

#[tokio::test]
async fn full_stack_text_and_udp() {
    tracing_subscriber::fmt()
        .with_env_filter("info")
        .try_init()
        .ok();

    let (port, _handle) = start_server().await;

    let cfg_a = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("alice")
        .accept_invalid_certs(true)
        .enable_udp(true)
        .build();
    let mut a = MumbleConnection::new(cfg_a);
    let mut a_events = a.subscribe_events();

    let cfg_b = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("bob")
        .accept_invalid_certs(true)
        .enable_udp(true)
        .build();
    let mut b = MumbleConnection::new(cfg_b);
    let mut b_events = b.subscribe_events();

    a.connect().await.expect("alice connect");
    b.connect().await.expect("bob connect");

    let a_session = a.state().await.session_id.expect("alice session");
    let b_session = b.state().await.session_id.expect("bob session");
    assert!(
        wait_for_event(&mut a_events, Duration::from_secs(5), |ev| {
            matches!(ev, MumbleEvent::ServerSync(sync) if sync.session == Some(a_session))
        })
        .await
        .is_some(),
        "alice should receive ServerSync"
    );
    assert!(
        wait_for_event(&mut b_events, Duration::from_secs(5), |ev| {
            matches!(ev, MumbleEvent::ServerSync(sync) if sync.session == Some(b_session))
        })
        .await
        .is_some(),
        "bob should receive ServerSync"
    );
    a.wait_for_udp_ready(Some(Duration::from_secs(5)))
        .await
        .expect("alice udp ready");
    b.wait_for_udp_ready(Some(Duration::from_secs(5)))
        .await
        .expect("bob udp ready");

    let games_channel_id = {
        let state = a.state().await;
        let channels = state.channels.lock().await;
        channels
            .find_by_name("Games")
            .expect("games channel")
            .channel_id
    };
    let afk_channel_id = {
        let state = a.state().await;
        let channels = state.channels.lock().await;
        channels
            .find_by_name("AFK")
            .expect("afk channel")
            .channel_id
    };

    while a_events.try_recv().is_ok() {}
    while b_events.try_recv().is_ok() {}
    a.join_channel_by_name("Games")
        .await
        .expect("alice join games");
    assert!(
        wait_for_event(&mut a_events, Duration::from_secs(5), |ev| matches!(
            ev,
            MumbleEvent::UserState(user)
                if user.session == Some(a_session)
                    && user.channel_id == Some(games_channel_id)
                    && user.recording.is_none()
                    && user.priority_speaker.is_none()
                    && user.mute.is_none()
                    && user.deaf.is_none()
                    && user.suppress.is_none()
        ))
        .await
        .is_some(),
        "alice should see her move without unrelated moderation changes"
    );
    assert!(
        wait_for_event(&mut b_events, Duration::from_secs(5), |ev| matches!(
            ev,
            MumbleEvent::UserState(user)
                if user.session == Some(a_session)
                    && user.channel_id == Some(games_channel_id)
        ))
        .await
        .is_some(),
        "bob should observe alice moving to games"
    );
    assert_eq!(
        a.state().await.user_channel(a_session),
        Some(games_channel_id),
        "alice should record her own move to games"
    );
    assert_eq!(
        b.state().await.user_channel(a_session),
        Some(games_channel_id),
        "bob should record alice moving to games"
    );

    while b_events.try_recv().is_ok() {}
    while a_events.try_recv().is_ok() {}
    b.join_channel_by_name("Games")
        .await
        .expect("bob join games");
    assert!(
        wait_for_event(&mut b_events, Duration::from_secs(5), |ev| matches!(
            ev,
            MumbleEvent::UserState(user)
                if user.session == Some(b_session)
                    && user.channel_id == Some(games_channel_id)
        ))
        .await
        .is_some(),
        "bob should see his own channel update"
    );
    assert!(
        wait_for_event(&mut a_events, Duration::from_secs(5), |ev| matches!(
            ev,
            MumbleEvent::UserState(user)
                if user.session == Some(b_session)
                    && user.channel_id == Some(games_channel_id)
        ))
        .await
        .is_some(),
        "alice should observe bob moving to games"
    );
    assert_eq!(
        b.state().await.user_channel(b_session),
        Some(games_channel_id),
        "bob should record his own move to games"
    );
    assert_eq!(
        a.state().await.user_channel(b_session),
        Some(games_channel_id),
        "alice should record bob moving to games"
    );

    while a_events.try_recv().is_ok() {}
    a.join_channel_by_name("AFK")
        .await
        .expect("alice attempt afk");
    assert!(
        wait_for_event(&mut a_events, Duration::from_secs(5), |ev| {
            matches!(ev, MumbleEvent::PermissionDenied(pd) if pd.r#type == Some(PermissionDenyType::Permission as i32) && pd.channel_id == Some(afk_channel_id))
        })
        .await
        .is_some(),
        "alice should receive PermissionDenied for AFK"
    );
    assert_eq!(
        a.state().await.user_channel(a_session),
        Some(games_channel_id),
        "alice should remain in games"
    );

    while b_events.try_recv().is_ok() {}
    a.send_channel_message_by_name("Games", "hello from alice".to_string())
        .await
        .expect("alice text");
    assert!(
        wait_for_event(&mut b_events, Duration::from_secs(5), |ev| matches!(
            ev,
            MumbleEvent::TextMessage(msg)
                if msg.actor == Some(a_session)
                    && msg.session.is_empty()
                    && msg.channel_id == [games_channel_id]
                    && msg.tree_id.is_empty()
                    && msg.message == "hello from alice"
        ))
        .await
        .is_some(),
        "bob should receive channel text"
    );

    while b_events.try_recv().is_ok() {}
    a.send_private_message(b_session, "whisper from alice".to_string())
        .await
        .expect("alice whisper");
    assert!(
        wait_for_event(&mut b_events, Duration::from_secs(5), |ev| matches!(
            ev,
            MumbleEvent::TextMessage(msg)
                if msg.actor == Some(a_session)
                    && msg.session == [b_session]
                    && msg.channel_id.is_empty()
                    && msg.tree_id.is_empty()
                    && msg.message == "whisper from alice"
        ))
        .await
        .is_some(),
        "bob should receive private text"
    );
}
#[cfg(feature = "config")]
#[tokio::test]
async fn token_scope_refresh_and_channel_capacity() {
    use mumblers::{messages::MumbleMessage as Msg, proto::mumble::UserState};
    let access_token = format!("{:x}", rand::random::<u128>());
    let cfg = ServerConfig::from_toml_str(&format!(
        r#"
[groups]
staff=["{access_token}"]
[[channels]]
name="Staff"
max_users=1
[[permissions]]
channel="Staff"
deny=4
[[permissions]]
channel="Staff"
group="staff"
allow=4
"#
    ))
    .unwrap();
    let (port, _) = common::start_server_with_config(cfg).await;
    let a = common::voice_peer(port, "visitor").await;
    let id = a.state().await.session_id;
    let mut rx = a.subscribe_events();
    let wait = Duration::from_secs(2);
    a.join_channel(1).await.unwrap();
    wait_for_event(&mut rx,wait,|e|matches!(e,MumbleEvent::PermissionDenied(d) if d.channel_id==Some(1)&&d.permission==Some(4)&&d.session==id)).await.unwrap();
    assert_eq!(a.state().await.user_channel(id.unwrap()), Some(0));
    let temporary = || {
        Msg::UserState(UserState {
            channel_id: Some(1),
            temporary_access_tokens: vec![access_token.clone()],
            ..Default::default()
        })
    };
    a.send_message(temporary()).await.unwrap();
    wait_for_event(
        &mut rx,
        wait,
        |e| matches!(e,MumbleEvent::UserState(u) if u.channel_id==Some(1)),
    )
    .await
    .unwrap();
    let b = common::voice_peer(port, "second").await;
    let mut denied = b.subscribe_events();
    b.send_message(temporary()).await.unwrap();
    wait_for_event(&mut denied,wait,|e|matches!(e,MumbleEvent::PermissionDenied(d) if d.r#type==Some(PermissionDenyType::ChannelFull as i32))).await.unwrap();
    a.join_channel(0).await.unwrap();
    wait_for_event(
        &mut rx,
        wait,
        |e| matches!(e,MumbleEvent::UserState(u) if u.session==id&&u.channel_id==Some(0)),
    )
    .await
    .unwrap();
    a.join_channel(1).await.unwrap();
    wait_for_event(&mut rx, wait, |e| {
        matches!(e, MumbleEvent::PermissionDenied(_))
    })
    .await
    .unwrap();
    a.query_permissions(1).await.unwrap();
    wait_for_event(&mut rx,wait,|e|matches!(e,MumbleEvent::PermissionQuery(q) if q.channel_id==Some(1)&& q.permissions==Some(0xb0a))).await.unwrap();
    assert_eq!(a.state().await.permissions, Some(0xb0e));
    for tokens in [vec![access_token], vec![]] {
        let allowed = !tokens.is_empty();
        a.replace_tokens(tokens).await.unwrap();
        wait_for_event(
            &mut rx,
            wait,
            |e| matches!(e,MumbleEvent::PermissionQuery(q) if q.flush==Some(true)),
        )
        .await
        .unwrap();
        wait_for_event(&mut rx,wait,|e|matches!(e,MumbleEvent::ChannelState(c) if c.channel_id==Some(1)&&c.can_enter==Some(allowed))).await.unwrap();
        let expected = if allowed { 0xb0e } else { 0xb0a };
        wait_for_event(&mut rx,wait,|e|matches!(e,MumbleEvent::PermissionQuery(q) if q.channel_id==Some(1)&&q.permissions==Some(expected))).await.unwrap();
        assert_eq!(a.state().await.channel_permissions[&1], expected);
        assert_eq!(a.state().await.permissions, Some(0xb0e));
    }
}
#[tokio::test]
async fn content_policy_boundaries() {
    use mumblers::messages::MumbleMessage as Msg;
    let (port, _) = common::start_server().await;
    let a = common::voice_peer(port, "A").await;
    let b = common::voice_peer(port, "B").await;
    let mut rx = b.subscribe_events();
    let mut denied = a.subscribe_events();
    let wait = Duration::from_secs(2);
    let body = "\u{00e9}".repeat(2500);
    a.send_channel_message(0, body.clone()).await.unwrap();
    wait_for_event(
        &mut rx,
        wait,
        |e| matches!(e,MumbleEvent::TextMessage(m) if m.message==body),
    )
    .await
    .unwrap();
    let long = format!("{body}!");
    assert!(a.send_channel_message(0, long.clone()).await.is_err());
    let env = Msg::TextMessage(mumblers::proto::mumble::TextMessage {
        message: long,
        channel_id: vec![0],
        ..Default::default()
    })
    .encode()
    .unwrap();
    a.send_message(Msg::Unknown(env)).await.unwrap();
    wait_for_event(&mut denied,wait,|e|matches!(e,MumbleEvent::PermissionDenied(d) if d.r#type==Some(PermissionDenyType::TextTooLong as i32))).await.unwrap();
    assert!(
        wait_for_event(&mut rx, Duration::from_millis(100), |e| matches!(
            e,
            MumbleEvent::TextMessage(_)
        ))
        .await
        .is_none()
    );
}
#[tokio::test]
async fn policy_and_advice() {
    use mumblers::proto::mumble::{ServerConfig as Policy, SuggestConfig};
    let (port, _) = common::start_server_with_config(ServerConfig {
        max_users: Some(7),
        max_bandwidth: Some(40000),
        welcome_text: Some("hello".into()),
        allow_html: false,
        recording_allowed: false,
        suggest_positional: Some(false),
        suggest_push_to_talk: Some(true),
        suggest_version_v1: Some(1),
        suggest_version_v2: Some(2),
        ..Default::default()
    })
    .await;
    let mut a = MumbleConnection::new(
        ConnectionConfig::builder("127.0.0.1")
            .port(port)
            .username("member")
            .accept_invalid_certs(true)
            .build(),
    );
    let mut events = a.subscribe_events();
    a.connect().await.unwrap();
    wait_for_event(&mut events, Duration::from_secs(1), |e| {
        matches!(e, MumbleEvent::SuggestConfig(_))
    })
    .await
    .unwrap();
    let mut s = a.state().await;
    assert_eq!(
        s.suggestions,
        Some(SuggestConfig {
            positional: Some(false),
            push_to_talk: Some(true),
            version_v1: Some(1),
            version_v2: Some(2)
        })
    );
    assert!(a
        .send_channel_message(0, "<b>Hello</b>".into())
        .await
        .is_err());
    assert_eq!(
        s.server_config.as_ref().unwrap(),
        &Policy {
            max_bandwidth: Some(40000),
            max_users: Some(7),
            message_length: Some(5000),
            image_message_length: Some(131072),
            allow_html: Some(false),
            recording_allowed: Some(false),
            welcome_text: Some("hello".into())
        }
    );
    s.merge_policy(&Policy {
        max_bandwidth: Some(0),
        message_length: Some(0),
        ..Default::default()
    });
    assert_eq!(s.max_bandwidth, Some(0));
    let policy = s.server_config.unwrap();
    assert_eq!(policy.message_length, Some(0));
    assert_eq!(policy.allow_html, Some(false));
    assert_eq!(policy.max_users, Some(7));
}
#[tokio::test]
async fn inline_object_boundary() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let (port, _) = common::start_server().await;
    let a = common::voice_peer(port, "A").await;
    let b = common::voice_peer(port, "B").await;
    let mut events = b.subscribe_events();
    let literal = "Example data:image/png;base64,not-a-picture!";
    a.send_channel_message(0, literal.into())
        .await
        .expect("literal text was treated as an image");
    wait_for_event(
        &mut events,
        Duration::from_secs(2),
        |e| matches!(e,MumbleEvent::TextMessage(m) if m.message==literal),
    )
    .await
    .unwrap();
    assert!(a
        .send_channel_message(0, format!("data:image/png;base64,{}", "A".repeat(5000)))
        .await
        .is_err());
    for n in [131072, 131073] {
        let html = format!(
            "<img src=\"data:image/png;base64,{}\">",
            STANDARD.encode(vec![1; n])
        );
        let result = a.send_channel_message(0, html.clone()).await;
        assert_eq!(result.is_ok(), n == 131072);
        if result.is_ok() {
            wait_for_event(
                &mut events,
                Duration::from_secs(2),
                |e| matches!(e,MumbleEvent::TextMessage(m) if m.message==html),
            )
            .await
            .unwrap();
        }
        let blob =
            mumblers::messages::MumbleMessage::UserState(mumblers::proto::mumble::UserState {
                texture: Some(vec![0; n]),
                ..Default::default()
            });
        assert_eq!(a.send_message(blob).await.is_ok(), n == 131072);
    }
}
