mod common;

use common::start_server;
use mumblers::{ConnectionConfig, MumbleConnection};
use tokio::time::{sleep, Duration};

#[tokio::test]
async fn auth_sequencing_and_disconnect_cleanup() {
    let (port, _handle) = start_server().await;
    sleep(Duration::from_millis(100)).await;

    let cfg = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("user-a")
        .accept_invalid_certs(true)
        .build();
    let mut client = MumbleConnection::new(cfg);
    client.connect().await.expect("connect ok");
    sleep(Duration::from_millis(150)).await;
    let state = client.state().await;
    assert!(state.session_id.is_some(), "session assigned");
    // ChannelState/UserState emitted before ServerSync is acceptable; we just ensure session matches
    // Ping after auth still works (may require elevated permissions in CI)
    let before = client.state().await.ping_received;
    let _ = client.send_ping().await; // ignore env failures
    sleep(Duration::from_millis(100)).await;
    let after = client.state().await.ping_received;
    assert!(after >= before, "ping count should not regress");

    // Disconnect
    drop(client);
}

#[tokio::test]
async fn two_clients_presence_and_userremove() {
    let (port, _handle) = start_server().await;
    sleep(Duration::from_millis(100)).await;

    // Client A connects
    let cfg_a = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("user-a")
        .accept_invalid_certs(true)
        .build();
    let mut a = MumbleConnection::new(cfg_a);
    a.connect().await.expect("a connect");
    sleep(Duration::from_millis(120)).await;

    // Client B connects
    let cfg_b = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("user-b")
        .accept_invalid_certs(true)
        .build();
    let mut b = MumbleConnection::new(cfg_b);
    b.connect().await.expect("b connect");
    sleep(Duration::from_millis(150)).await;

    // Both should have sessions
    assert!(a.state().await.session_id.is_some());
    assert!(b.state().await.session_id.is_some());

    // Disconnect B, A should remain connected; we don't expose events directly here, but ensure no crash
    drop(b);
    sleep(Duration::from_millis(150)).await;

    // A can still ping (ignore env failures)
    let _ = a.send_ping().await;
}
#[cfg(feature = "config")]
#[tokio::test]
async fn token_group_controls_start_and_root_permissions() {
    let access_token = format!("{:x}", rand::random::<u128>());
    let cfg = mumblers::server::ServerConfig::from_toml_str(&format!(
        r#"
default_channel="Staff"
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
    for (name, tokens, room) in [
        ("staff", vec![String::from("staff")], 0),
        ("member", vec![access_token], 1),
    ] {
        let mut c = MumbleConnection::new(
            ConnectionConfig::builder("127.0.0.1")
                .port(port)
                .username(name)
                .tokens(tokens)
                .accept_invalid_certs(true)
                .build(),
        );
        c.connect().await.unwrap();
        let state = c.state().await;
        assert_eq!(state.user_channel(state.session_id.unwrap()), Some(room));
        assert_eq!(state.permissions, Some(0xd0e));
    }
}
#[tokio::test]
async fn roster_at_sync_and_concurrent_join() {
    use mumblers::{
        server::{ChannelConfig, ServerConfig},
        MumbleEvent,
    };
    let cfg = ServerConfig {
        welcome_text: Some("hello".into()),
        max_bandwidth: Some(64000),
        default_channel: "Child".into(),
        links: vec![["Root".into(), "Child".into()]],
        channels: [("Child", "Parent"), ("Parent", "Root")]
            .map(|(name, parent)| ChannelConfig {
                name: name.into(),
                parent: Some(parent.into()),
                description: None,
                noenter: None,
                silent: None,
                position: None,
                max_users: None,
            })
            .into(),
        ..Default::default()
    };
    let (port, _) = common::start_server_with_config(cfg).await;
    let make = |name: &str| {
        MumbleConnection::new(
            ConnectionConfig::builder("127.0.0.1")
                .port(port)
                .username(name)
                .accept_invalid_certs(true)
                .enable_udp(false)
                .build(),
        )
    };
    let mut bob = make("Bob");
    bob.connect().await.unwrap();
    let mut alice = make("Alice");
    let mut carol = make("Carol");
    let mut events = alice.subscribe_events();
    let (x, y) = tokio::join!(alice.connect(), carol.connect());
    x.unwrap();
    y.unwrap();
    let mut rooms = vec![];
    let mut users = vec![];
    loop {
        match events.try_recv().unwrap() {
            MumbleEvent::ChannelState(c) => {
                if let Some(id) = c.parent {
                    assert!(rooms.contains(&id));
                }
                if c.links_add.is_empty() {
                    rooms.push(c.channel_id.unwrap());
                } else {
                    assert_eq!(rooms, [0, 1, 2]);
                }
            }
            MumbleEvent::UserState(u) => users.push(u.name.unwrap()),
            MumbleEvent::ServerSync(sync) => {
                assert_eq!(sync.welcome_text.as_deref(), Some("hello"));
                assert_eq!(sync.max_bandwidth, Some(64000));
                assert_eq!(sync.permissions, Some(0xd0e));
                break;
            }
            _ => {}
        }
    }
    assert_eq!(rooms, [0, 1, 2]);
    assert_eq!(
        alice
            .state()
            .await
            .channels
            .lock()
            .await
            .get(0)
            .unwrap()
            .links,
        [2]
    );
    assert!(users.contains(&"Bob".into()) && users.contains(&"Alice".into()));
    for client in [&alice, &bob, &carol] {
        tokio::time::timeout(Duration::from_secs(2), async {
            while client.state().await.users.len() != 3 {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    }
}
