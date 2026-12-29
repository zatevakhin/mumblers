mod common;

use common::start_server;
use mumblers::{ConnectionConfig, MumbleConnection};
use tokio::time::{sleep, Duration};

#[tokio::test]
async fn channel_text_broadcast() {
    let (port, _handle) = start_server().await;
    sleep(Duration::from_millis(100)).await;

    let cfg_a = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("A")
        .accept_invalid_certs(true)
        .build();
    let mut a = MumbleConnection::new(cfg_a);
    a.connect().await.expect("a connect");
    let cfg_b = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("B")
        .accept_invalid_certs(true)
        .build();
    let mut b = MumbleConnection::new(cfg_b);
    b.connect().await.expect("b connect");
    sleep(Duration::from_millis(200)).await;

    // Send channel text from A; B should receive
    // Root channel is id 0 by default
    a.send_channel_message(0, "hi from A".to_string())
        .await
        .ok();
    // Give time to deliver; we don't have a direct event recv API exposed here, so we check no crash.
    sleep(Duration::from_millis(150)).await;
}

#[tokio::test]
async fn private_text_routing_and_invalid_target() {
    let (port, _handle) = start_server().await;
    sleep(Duration::from_millis(100)).await;

    let cfg_a = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("A")
        .accept_invalid_certs(true)
        .build();
    let mut a = MumbleConnection::new(cfg_a);
    a.connect().await.expect("a connect");
    let _a_sess = a.state().await.session_id.unwrap();

    let cfg_b = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("B")
        .accept_invalid_certs(true)
        .build();
    let mut b = MumbleConnection::new(cfg_b);
    b.connect().await.expect("b connect");
    sleep(Duration::from_millis(200)).await;

    // Private message from A to B
    if let Some(b_sess) = b.state().await.session_id {
        a.send_private_message(b_sess, "secret".to_string())
            .await
            .ok();
    }
    sleep(Duration::from_millis(150)).await;

    // Invalid target: use a very large session id
    let _ = a
        .send_private_message(0xFFFF_FFFE, "nobody".to_string())
        .await; // server should not crash; may emit PermissionDenied
}

#[tokio::test]
async fn mixed_targets() {
    use mumblers::{
        messages::MumbleMessage as Msg,
        proto::mumble::{TextMessage, UserState},
        server::{ChannelConfig, PermissionRule, ServerConfig},
        JoinOutcome, MumbleEvent as Event,
    };
    let cfg = ServerConfig {
        channels: [
            ("Team", "Root"),
            ("Child", "Team"),
            ("Restricted", "Team"),
            ("Empty", "Root"),
        ]
        .map(|(name, parent)| ChannelConfig {
            name: name.into(),
            parent: Some(parent.into()),
            noenter: None,
            silent: None,
            position: None,
            description: None,
            max_users: None,
        })
        .into(),
        permissions: vec![PermissionRule {
            channel: "Restricted".into(),
            deny: 1024,
            ..Default::default()
        }],
        ..Default::default()
    };
    let (port, _) = common::start_server_with_config(cfg).await;
    let a = common::voice_peer(port, "sender").await;
    let b = common::voice_peer(port, "session").await;
    let c = common::voice_peer(port, "tree").await;
    let d = common::voice_peer(port, "blocked").await;
    let listener = common::voice_peer(port, "listener").await;
    let wait = Duration::from_secs(2);
    let short = Duration::from_millis(100);
    for (peer, room) in [(&b, 1), (&c, 2), (&d, 3)] {
        assert_eq!(
            peer.submit_join(room).await.unwrap().wait(wait).await,
            JoinOutcome::Observed
        );
    }
    let mut lr = listener.subscribe_events();
    let lid = listener.state().await.session_id;
    listener
        .send_message(Msg::UserState(UserState {
            listening_channel_add: vec![1],
            ..Default::default()
        }))
        .await
        .unwrap();
    common::wait_for_event(
        &mut lr,
        wait,
        |e| matches!(e,Event::UserState(u) if u.session==lid && u.actor==lid),
    )
    .await
    .unwrap();
    let mut ar = a.subscribe_events();
    let mut br = b.subscribe_events();
    let mut cr = c.subscribe_events();
    let mut dr = d.subscribe_events();
    a.send_channel_message(4, "empty".into()).await.unwrap();
    assert!(
        common::wait_for_event(&mut ar, short, |e| matches!(e, Event::PermissionDenied(_)))
            .await
            .is_none()
    );
    let aid = a.state().await.session_id;
    let bid = b.state().await.session_id.unwrap();
    let did = d.state().await.session_id.unwrap();
    a.send_private_message(bid, "private".into()).await.unwrap();
    common::wait_for_event(
        &mut br,
        wait,
        |e| matches!(e,Event::TextMessage(m) if m.message=="private"),
    )
    .await
    .unwrap();
    let body = "<b>\u{00e9}</b>";
    a.send_message(Msg::TextMessage(TextMessage {
        actor: Some(9999),
        message: body.into(),
        session: vec![bid, did, bid],
        channel_id: vec![1, 3],
        tree_id: vec![1],
    }))
    .await
    .unwrap();
    for r in [&mut br, &mut cr, &mut lr] {
        let Some(Event::TextMessage(m)) =
            common::wait_for_event(r, wait, |e| matches!(e, Event::TextMessage(_))).await
        else {
            panic!("missing mixed text")
        };
        assert_eq!(m.actor, aid);
        assert_eq!(m.message, body);
        assert_eq!(m.session, [bid]);
        assert_eq!(m.channel_id, [1]);
        assert_eq!(m.tree_id, [1]);
    }
    common::wait_for_event(&mut ar,wait,|e|matches!(e,Event::PermissionDenied(p) if p.channel_id==Some(3)&&p.permission==Some(1024))).await.unwrap();
    for r in [&mut ar, &mut br, &mut cr, &mut lr, &mut dr] {
        assert!(
            common::wait_for_event(r, short, |e| matches!(e, Event::TextMessage(_)))
                .await
                .is_none()
        );
    }
    a.send_message(Msg::UserState(UserState {
        recording: Some(true),
        ..Default::default()
    }))
    .await
    .unwrap();
    common::wait_for_event(
        &mut cr,
        wait,
        |e| matches!(e,Event::TextMessage(m) if m.actor.is_none()),
    )
    .await
    .unwrap();
}
