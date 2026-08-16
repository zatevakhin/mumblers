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
    let port = 20000 + (rand::random::<u16>() % 30000);
    cfg.bind_port = port;
    cfg.udp_bind_port = 40000 + (rand::random::<u16>() % 20000);
    let tls = make_tls();
    let server = MumbleServer::new(cfg, tls);
    let shutdown = server.serve().await.expect("server serve");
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
        ))
        .await
        .is_some(),
        "alice should see her own channel update"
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
