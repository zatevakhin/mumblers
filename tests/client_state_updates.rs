mod common;

use common::{start_server, start_server_with_config, wait_for_event};
use mumblers::server::ServerConfig;
use mumblers::{ConnectionConfig, MumbleConnection, MumbleEvent};
use tokio::time::{sleep, Duration};

#[tokio::test]
async fn client_state_tracks_user_join_and_remove() {
    tracing_subscriber::fmt()
        .with_env_filter("info")
        .try_init()
        .ok();

    let (port, handle) = start_server().await;
    sleep(Duration::from_millis(200)).await;

    let cfg_a = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("alice")
        .accept_invalid_certs(true)
        .build();
    let mut alice = MumbleConnection::new(cfg_a);
    let mut alice_events = alice.subscribe_events();
    alice.connect().await.expect("alice connect");
    let alice_session = alice.state().await.session_id.expect("alice session");
    assert!(
        wait_for_event(&mut alice_events, Duration::from_secs(5), |ev| {
            matches!(ev, MumbleEvent::ServerSync(sync) if sync.session == Some(alice_session))
        })
        .await
        .is_some(),
        "alice should receive ServerSync"
    );

    let cfg_b = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("bob")
        .accept_invalid_certs(true)
        .build();
    let mut bob = MumbleConnection::new(cfg_b);
    let mut bob_events = bob.subscribe_events();
    bob.connect().await.expect("bob connect");
    let bob_session = bob.state().await.session_id.expect("bob session");
    assert!(
        wait_for_event(&mut bob_events, Duration::from_secs(5), |ev| {
            matches!(ev, MumbleEvent::ServerSync(sync) if sync.session == Some(bob_session))
        })
        .await
        .is_some(),
        "bob should receive ServerSync"
    );

    assert!(
        wait_for_event(&mut alice_events, Duration::from_secs(5), |ev| {
            matches!(ev, MumbleEvent::UserState(user) if user.session == Some(bob_session))
        })
        .await
        .is_some(),
        "alice should observe bob join"
    );

    let state = alice.state().await;
    let bob_info = state.users.get(&bob_session).expect("bob in state");
    assert_eq!(bob_info.name.as_deref(), Some("bob"));
    assert_eq!(bob_info.channel_id, 0);

    drop(bob);
    assert!(
        wait_for_event(&mut alice_events, Duration::from_secs(5), |ev| {
            matches!(ev, MumbleEvent::UserRemove(remove) if remove.session == bob_session)
        })
        .await
        .is_some(),
        "alice should observe bob removal"
    );

    let state = alice.state().await;
    assert!(!state.users.contains_key(&bob_session));

    handle.abort();
}

#[tokio::test]
async fn self_mute_propagates_to_other_client() {
    tracing_subscriber::fmt()
        .with_env_filter("info")
        .try_init()
        .ok();

    let (port, _handle) = start_server().await;
    sleep(Duration::from_millis(200)).await;

    let cfg_a = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("alice")
        .accept_invalid_certs(true)
        .build();
    let mut alice = MumbleConnection::new(cfg_a);
    let mut alice_events = alice.subscribe_events();
    alice.connect().await.expect("alice connect");
    let alice_session = alice.state().await.session_id.expect("alice session");
    assert!(
        wait_for_event(&mut alice_events, Duration::from_secs(5), |ev| {
            matches!(ev, MumbleEvent::ServerSync(sync) if sync.session == Some(alice_session))
        })
        .await
        .is_some(),
        "alice should receive ServerSync"
    );

    let cfg_b = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("bob")
        .accept_invalid_certs(true)
        .build();
    let mut bob = MumbleConnection::new(cfg_b);
    let mut bob_events = bob.subscribe_events();
    bob.connect().await.expect("bob connect");
    let bob_session = bob.state().await.session_id.expect("bob session");
    assert!(
        wait_for_event(&mut bob_events, Duration::from_secs(5), |ev| {
            matches!(ev, MumbleEvent::ServerSync(sync) if sync.session == Some(bob_session))
        })
        .await
        .is_some(),
        "bob should receive ServerSync"
    );
    // Wait for alice to see bob join
    assert!(
        wait_for_event(&mut alice_events, Duration::from_secs(5), |ev| {
            matches!(ev, MumbleEvent::UserState(user) if user.session == Some(bob_session))
        })
        .await
        .is_some(),
        "alice should observe bob join"
    );

    // Bob self-mutes
    use mumblers::proto::mumble::UserState;
    let self_mute_msg = UserState {
        session: Some(bob_session),
        self_mute: Some(true),
        self_deaf: Some(true),
        ..Default::default()
    };
    bob.send_message(mumblers::messages::MumbleMessage::UserState(self_mute_msg))
        .await
        .expect("bob sends self-mute");

    // Alice should receive a UserState update with self_mute=true
    let got_update = wait_for_event(&mut alice_events, Duration::from_secs(5), |ev| {
        if let MumbleEvent::UserState(us) = ev {
            us.session == Some(bob_session)
                && us.self_mute == Some(true)
                && us.self_deaf == Some(true)
        } else {
            false
        }
    })
    .await
    .is_some();
    assert!(
        got_update,
        "alice should see bob's self-mute/self-deaf state update"
    );

    // Client state should also reflect the update
    let state = alice.state().await;
    let bob_info = state
        .users
        .get(&bob_session)
        .expect("bob should be in alice's state");
    assert!(
        bob_info.self_mute,
        "bob should be self-muted in alice's state"
    );
    assert!(
        bob_info.self_deaf,
        "bob should be self-deafened in alice's state"
    );
}

#[tokio::test]
async fn server_rejects_when_max_users_reached() {
    tracing_subscriber::fmt()
        .with_env_filter("info")
        .try_init()
        .ok();

    let cfg = ServerConfig {
        max_users: Some(1),
        ..Default::default()
    };
    let (port, _handle) = start_server_with_config(cfg).await;
    sleep(Duration::from_millis(200)).await;

    // First connection should succeed
    let cfg_a = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("alice")
        .accept_invalid_certs(true)
        .build();
    let mut alice = MumbleConnection::new(cfg_a);
    let mut alice_events = alice.subscribe_events();
    alice.connect().await.expect("alice should connect");
    let alice_session = alice.state().await.session_id.expect("alice session");
    assert!(
        wait_for_event(&mut alice_events, Duration::from_secs(5), |ev| {
            matches!(ev, MumbleEvent::ServerSync(sync) if sync.session == Some(alice_session))
        })
        .await
        .is_some(),
        "alice should receive ServerSync"
    );

    // Second connection should be rejected with ServerFull
    let cfg_b = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("bob")
        .accept_invalid_certs(true)
        .build();
    let mut bob = MumbleConnection::new(cfg_b);
    let result = bob.connect().await;
    assert!(
        result.is_err(),
        "bob should fail to connect when server is full"
    );
}

#[tokio::test]
async fn server_rejects_duplicate_username() {
    common::init_tracing();

    let (port, _handle) = start_server().await;
    sleep(Duration::from_millis(200)).await;

    let cfg_a = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("same_name")
        .accept_invalid_certs(true)
        .build();
    let mut alice = MumbleConnection::new(cfg_a);
    let mut alice_events = alice.subscribe_events();
    alice.connect().await.expect("first client should connect");
    let alice_session = alice.state().await.session_id.expect("alice session");
    assert!(
        wait_for_event(&mut alice_events, Duration::from_secs(5), |ev| {
            matches!(ev, MumbleEvent::ServerSync(sync) if sync.session == Some(alice_session))
        })
        .await
        .is_some(),
        "first client should receive ServerSync"
    );

    // Second client with the same username should be rejected
    let cfg_b = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("same_name")
        .accept_invalid_certs(true)
        .build();
    let mut bob = MumbleConnection::new(cfg_b);
    let result = bob.connect().await;
    assert!(
        result.is_err(),
        "second client with duplicate username should be rejected"
    );
}

#[tokio::test]
async fn server_rejects_empty_username_when_anonymous_disabled() {
    common::init_tracing();

    let cfg = ServerConfig {
        allow_anonymous: Some(false),
        ..Default::default()
    };
    let (port, _handle) = start_server_with_config(cfg).await;
    sleep(Duration::from_millis(200)).await;

    let cfg_a = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("")
        .accept_invalid_certs(true)
        .build();
    let mut client = MumbleConnection::new(cfg_a);
    let result = client.connect().await;
    assert!(
        result.is_err(),
        "empty username should be rejected when allow_anonymous=false"
    );
}

#[tokio::test]
async fn server_assigns_guest_on_empty_username() {
    let (port, _) = start_server().await;
    let c = common::voice_peer(port, "").await;
    let state = c.state().await;
    assert!(state.users[&state.session_id.unwrap()]
        .name
        .as_deref()
        .unwrap()
        .starts_with("Guest"));
}

#[tokio::test]
async fn server_rejects_wrong_password() {
    let password = format!("{:x}", rand::random::<u128>());
    let rejected = format!("{:x}", rand::random::<u128>());
    common::init_tracing();

    let cfg = ServerConfig {
        password: Some(password),
        ..Default::default()
    };
    let (port, _handle) = start_server_with_config(cfg).await;
    sleep(Duration::from_millis(200)).await;

    // Wrong password should be rejected
    let cfg_a = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("alice")
        .password(rejected)
        .accept_invalid_certs(true)
        .build();
    let mut client = MumbleConnection::new(cfg_a);
    let result = client.connect().await;
    assert!(result.is_err(), "wrong password should be rejected");
}

#[tokio::test]
async fn server_accepts_correct_password() {
    let password = format!("{:x}", rand::random::<u128>());
    common::init_tracing();

    let cfg = ServerConfig {
        password: Some(password.clone()),
        ..Default::default()
    };
    let (port, _handle) = start_server_with_config(cfg).await;
    sleep(Duration::from_millis(200)).await;

    let cfg_a = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("alice")
        .password(password)
        .accept_invalid_certs(true)
        .build();
    let mut client = MumbleConnection::new(cfg_a);
    let mut events = client.subscribe_events();
    client
        .connect()
        .await
        .expect("correct password should be accepted");
    let session = client.state().await.session_id.expect("session");
    assert!(
        wait_for_event(&mut events, Duration::from_secs(5), |ev| {
            matches!(ev, MumbleEvent::ServerSync(sync) if sync.session == Some(session))
        })
        .await
        .is_some(),
        "should receive ServerSync with correct password"
    );
}

#[tokio::test]
async fn one_concurrent_winner_and_no_ghost() {
    for collision in [true, false] {
        let (port, _) = start_server_with_config(ServerConfig {
            max_users: Some(if collision { 3 } else { 2 }),
            ..Default::default()
        })
        .await;
        let mut observer = common::voice_peer(port, "observer").await;
        let mut events = observer.subscribe_events();
        let make = |name: &str, kind| {
            MumbleConnection::new(
                ConnectionConfig::builder("127.0.0.1")
                    .port(port)
                    .username(name)
                    .client_type(kind)
                    .accept_invalid_certs(true)
                    .build(),
            )
        };
        let mut a = make("\u{6771}Alice", mumblers::ClientType::Regular);
        let mut b = make(
            if collision {
                "\u{6771}aLICE"
            } else {
                "\u{6771}Bob"
            },
            mumblers::ClientType::Bot,
        );
        let (one, two) = tokio::join!(a.connect(), b.connect());
        assert_ne!(one.is_ok(), two.is_ok());
        let rejected = one.as_ref().err().or_else(|| two.as_ref().err()).unwrap();
        assert!(
            matches!(rejected,mumblers::MumbleError::Rejected{code:Some(code),reason} if *code==if collision{5}else{6} && !reason.is_empty())
        );
        let (winner, mut loser) = if one.is_ok() { (a, b) } else { (b, a) };
        let id = winner.state().await.session_id.unwrap();
        wait_for_event(
            &mut events,
            Duration::from_secs(2),
            |e| matches!(e,MumbleEvent::UserState(s) if s.session==Some(id)),
        )
        .await
        .unwrap();
        assert_eq!(observer.state().await.users.len(), 2);
        assert!(observer.state().await.users[&id]
            .name
            .as_ref()
            .unwrap()
            .starts_with('\u{6771}'));
        assert!(loser.state().await.users.is_empty());
        drop(winner);
        wait_for_event(
            &mut events,
            Duration::from_secs(2),
            |e| matches!(e,MumbleEvent::UserRemove(r) if r.session==id),
        )
        .await
        .unwrap();
        assert_eq!(observer.state().await.users.len(), 1);
        loser.connect().await.unwrap();
        observer.send_ping().await.unwrap();
    }
}

#[test]
fn partial_channels_reject_cycles_and_prune_removed_links() {
    use mumblers::{channels::Channels, proto::mumble::ChannelState};
    let mut rooms = Channels::new();
    rooms.update(&ChannelState {
        name: Some("invalid".into()),
        ..Default::default()
    });
    assert_eq!(rooms.get(0).unwrap().name, None);
    for (id, parent) in [(1, 0), (2, 1), (3, 0), (4, 0)] {
        rooms.update(&ChannelState {
            channel_id: Some(id),
            parent: Some(parent),
            name: Some(format!("c{id}")),
            ..Default::default()
        });
    }
    rooms.update(&ChannelState {
        channel_id: Some(1),
        links: vec![3, 4, 3],
        temporary: Some(true),
        is_enter_restricted: Some(true),
        can_enter: Some(false),
        description_hash: Some(vec![7]),
        ..Default::default()
    });
    rooms.update(&ChannelState {
        channel_id: Some(1),
        position: Some(-1),
        max_users: Some(0),
        description: Some(String::new()),
        ..Default::default()
    });
    assert_eq!(rooms.get(1).unwrap().links, [3, 4]);
    rooms.update(&ChannelState {
        channel_id: Some(1),
        links_remove: vec![3],
        links_add: vec![4, 4],
        ..Default::default()
    });
    rooms.update(&ChannelState {
        channel_id: Some(1),
        parent: Some(2),
        ..Default::default()
    });
    let c = rooms.get(1).unwrap();
    assert_eq!(c.temporary, Some(true));
    assert_eq!(c.is_enter_restricted, Some(true));
    assert_eq!(c.can_enter, Some(false));
    assert_eq!(c.description_hash.as_deref(), Some(&[7][..]));
    assert_eq!(c.parent, Some(0));
    assert_eq!(c.links, [4]);
    assert_eq!(c.position, Some(-1));
    assert_eq!(c.max_users, Some(0));
    assert_eq!(c.description.as_deref(), Some(""));
    rooms.remove(0);
    assert!(rooms.get(0).is_some());
    rooms.remove(1);
    assert!(rooms.get(2).is_none());
    assert!(rooms.get(4).unwrap().links.is_empty());
}

#[tokio::test]
async fn removal_prunes_membership_and_listeners() {
    use mumblers::{proto::mumble::ChannelState, state::ClientState};
    let mut s = ClientState::default();
    for id in 1..=2 {
        s.channels.lock().await.update(&ChannelState {
            channel_id: Some(id),
            parent: Some(id - 1),
            ..Default::default()
        });
    }
    let user = s.users.entry(5).or_default();
    user.channel_id = 2;
    user.listening_channels.extend([0, 1, 2]);
    assert!(s.remove_channel(1).await);
    assert_eq!(s.user_channel(5), Some(0));
    assert_eq!(
        s.users[&5]
            .listening_channels
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        [0]
    );
}
#[tokio::test]
async fn moderation_and_recording() {
    let access_token = format!("{:x}", rand::random::<u128>());
    use mumblers::{
        messages::MumbleMessage as Msg, proto::mumble::UserState, server::PermissionRule,
    };
    let cfg = ServerConfig {
        groups: [("mods".into(), vec![access_token.clone()])].into(),
        permissions: vec![PermissionRule {
            channel: "Root".into(),
            group: Some("mods".into()),
            allow: 0x30,
            deny: 0,
        }],
        ..Default::default()
    };
    let (port, _) = start_server_with_config(cfg).await;
    let a = common::voice_peer(port, "member").await;
    let b = common::voice_peer(port, "moderator").await;
    let id = a.state().await.session_id;
    let admin = b.state().await.session_id;
    let mut events = b.subscribe_events();
    let mut own = a.subscribe_events();
    let wait = Duration::from_secs(1);
    for bad in [
        UserState {
            session: id,
            user_id: Some(42),
            hash: Some("fake".into()),
            ..Default::default()
        },
        UserState {
            session: id,
            priority_speaker: Some(true),
            ..Default::default()
        },
        UserState {
            session: admin,
            channel_id: Some(0),
            ..Default::default()
        },
    ] {
        a.send_message(Msg::UserState(bad)).await.unwrap();
        wait_for_event(&mut own, wait, |e| {
            matches!(e, MumbleEvent::PermissionDenied(_))
        })
        .await
        .expect("protected fields");
    }
    b.replace_tokens(vec![access_token]).await.unwrap();
    b.send_message(Msg::UserState(UserState {
        session: id,
        actor: id,
        deaf: Some(true),
        priority_speaker: Some(true),
        ..Default::default()
    }))
    .await
    .unwrap();
    wait_for_event(&mut own,wait,|e|matches!(e,MumbleEvent::UserState(u) if u.session==id && u.actor==admin && u.deaf==Some(true) && u.mute==Some(true) && u.priority_speaker==Some(true) && u.hash.is_none() && u.user_id.is_none())).await.expect("moderated");
    for value in [true, false] {
        a.send_message(Msg::UserState(UserState {
            session: id,
            self_deaf: value.then_some(true),
            self_mute: (!value).then_some(false),
            recording: Some(value),
            ..Default::default()
        }))
        .await
        .unwrap();
        wait_for_event(&mut events,wait,|e|matches!(e,MumbleEvent::UserState(u) if u.session==id && u.actor==id && u.mute==Some(true) && u.deaf==Some(true) && u.self_mute==Some(value) && u.self_deaf==Some(value) && u.recording==Some(value))).await.unwrap();
        wait_for_event(&mut events,wait,|e|matches!(e,MumbleEvent::TextMessage(m) if m.actor.is_none() && m.message.contains("member"))).await.unwrap();
    }
    b.unmute_user(id.unwrap()).await.unwrap();
    wait_for_event(&mut events,wait,|e|matches!(e,MumbleEvent::UserState(u) if u.session==id&&u.actor==admin&&u.deaf==Some(false))).await.unwrap();
    drop(a);
    wait_for_event(
        &mut events,
        wait,
        |e| matches!(e,MumbleEvent::UserRemove(r) if Some(r.session)==id),
    )
    .await
    .unwrap();
    assert_eq!(b.state().await.users.len(), 1);
}
#[tokio::test]
async fn recording_forbidden() {
    let (port, _) = start_server_with_config(ServerConfig {
        recording_allowed: false,
        ..Default::default()
    })
    .await;
    let a = common::voice_peer(port, "visitor").await;
    let mut events = a.subscribe_events();
    let id = a.state().await.session_id.unwrap();
    let request =
        mumblers::messages::MumbleMessage::UserState(mumblers::proto::mumble::UserState {
            session: Some(id),
            recording: Some(true),
            ..Default::default()
        });
    assert!(a.send_message(request.clone()).await.is_err());
    a.send_message(mumblers::messages::MumbleMessage::Unknown(
        request.encode().unwrap(),
    ))
    .await
    .unwrap();
    wait_for_event(&mut events, Duration::from_secs(2), |e| {
        matches!(e, MumbleEvent::PermissionDenied(_))
    })
    .await
    .unwrap();
    let s = a.state().await;
    assert!(!s.users[&id].recording);
    assert_eq!(s.server_config.unwrap().recording_allowed, Some(false));
}
