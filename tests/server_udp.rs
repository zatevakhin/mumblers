mod common;

use common::start_server;

#[tokio::test]
async fn modern_discovery() {
    let (port, _server) = common::start_server_with_config(mumblers::server::ServerConfig {
        max_users: Some(7),
        max_bandwidth: Some(96000),
        ..Default::default()
    })
    .await;
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.connect(("127.0.0.1", port)).await.unwrap();
    let mut buf = [0; 512];
    for packet in [vec![1, 8, 7], vec![1, 255], vec![0; 12]] {
        sock.send(&packet).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), sock.recv(&mut buf))
                .await
                .is_err(),
            "unexpected reply to {packet:?}"
        );
    }
    let mut peers = vec![];
    for (name, kind) in [
        ("bot", mumblers::ClientType::Bot),
        ("human", mumblers::ClientType::Regular),
    ] {
        let mut c = MumbleConnection::new(
            ConnectionConfig::builder("127.0.0.1")
                .port(port)
                .username(name)
                .client_type(kind)
                .accept_invalid_certs(true)
                .build(),
        );
        c.connect().await.unwrap();
        peers.push(c);
    }
    sock.send(&[1, 8, 7, 16, 1]).await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(buf[0], 1);
    let p = Ping::decode(&buf[1..n]).unwrap();
    assert_eq!(
        (
            p.timestamp,
            p.user_count,
            p.max_user_count,
            p.max_bandwidth_per_user
        ),
        (7, 1, 7, 96000)
    );
    assert_ne!(p.server_version_v2, 0);
    assert_eq!(peers[1].state().await.users.len(), 2);
}
use mumblers::{ConnectionConfig, MumbleConnection};
use tokio::time::{sleep, Duration};

#[tokio::test]
async fn cryptsetup_after_auth_and_resync() {
    let (port, _handle) = start_server().await;
    sleep(Duration::from_millis(100)).await;

    let cfg = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("u1")
        .accept_invalid_certs(true)
        .enable_udp(false)
        .build();
    let mut c = MumbleConnection::new(cfg);
    c.connect().await.expect("connect");

    // Wait for events, ensure CryptSetup arrived
    sleep(Duration::from_millis(200)).await;
    let state = c.state().await;
    let udp = state.udp.clone().expect("cryptsetup delivered");
    assert_eq!(udp.key.len(), 16);
    assert_eq!(udp.client_nonce.len(), 16);
    assert_eq!(udp.server_nonce.len(), 16);

    // Trigger resync by sending a CryptSetup with a new client_nonce directly over TCP
    use mumblers::messages::MumbleMessage;
    use mumblers::proto::mumble::CryptSetup;

    // We don't have direct writer access; reuse the connection's internal send_message
    let new_client_nonce = vec![0xAB; 16];
    let cs = CryptSetup {
        client_nonce: Some(new_client_nonce.clone()),
        ..Default::default()
    };
    c.send_message(MumbleMessage::CryptSetup(cs))
        .await
        .expect("send resync");

    // Allow time for server to respond with new server_nonce and for client to process it
    sleep(Duration::from_millis(200)).await;
    let state2 = c.state().await;
    let udp2 = state2.udp.clone().expect("cryptsetup after resync");
    assert_eq!(udp2.key.len(), 16);
    assert_eq!(udp2.client_nonce.len(), 16);
    assert_eq!(udp2.server_nonce.len(), 16);
}

#[tokio::test]
async fn udp_pair_and_ping_echo() {
    let (port, _handle) = start_server().await;
    sleep(Duration::from_millis(100)).await;

    let cfg = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("u1")
        .accept_invalid_certs(true)
        .build();
    let mut c = MumbleConnection::new(cfg);
    c.connect().await.expect("connect");

    // Wait to allow UDP to bootstrap and pings to flow
    sleep(Duration::from_millis(500)).await;

    // We expect at least one UdpPing event or, minimally, no crash; check that UDP state exists
    let state = c.state().await;
    assert!(state.udp.is_some(), "udp crypt should be set");
}

use mumblers::{
    crypto::ocb2::CryptStateOcb2,
    messages::MumbleMessage,
    proto::{mumble::CryptSetup, mumble_udp::Ping},
    MumbleEvent,
};
use prost::Message;
use tokio::net::UdpSocket;
async fn echo(sock: &UdpSocket, crypt: &mut CryptStateOcb2, timestamp: u64) {
    let mut ping = vec![1];
    Ping {
        timestamp,
        request_extended_information: true,
        server_version_v2: 99,
        ..Default::default()
    }
    .encode(&mut ping)
    .unwrap();
    sock.send(&crypt.encrypt(&ping).unwrap()).await.unwrap();
    let mut buf = [0; 1024];
    let len = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let plain = crypt.decrypt(&buf[..len]).unwrap();
    assert_eq!(plain[0], 1);
    assert_eq!(
        Ping::decode(&plain[1..]).unwrap(),
        Ping {
            timestamp,
            ..Default::default()
        }
    );
}
#[tokio::test]
async fn server_live_nonce_and_directional_recovery() {
    let (port, _server) = start_server().await;
    let mut c = MumbleConnection::new(
        ConnectionConfig::builder("127.0.0.1")
            .port(port)
            .accept_invalid_certs(true)
            .enable_udp(false)
            .build(),
    );
    c.connect().await.unwrap();
    let params = c.state().await.udp.unwrap();
    let mut crypt = CryptStateOcb2::new();
    crypt.set_key(&params.key, &params.client_nonce, &params.server_nonce);
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.connect(("127.0.0.1", port)).await.unwrap();
    echo(&sock, &mut crypt, 12345).await;
    let mut events = c.subscribe_events();
    c.send_message(MumbleMessage::CryptSetup(CryptSetup::default()))
        .await
        .unwrap();
    let MumbleEvent::CryptSetup(reply) =
        common::wait_for_event(&mut events, Duration::from_secs(2), |e| {
            matches!(e, MumbleEvent::CryptSetup(_))
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    assert!(reply.key.is_none() && reply.client_nonce.is_none());
    assert!(reply.server_nonce.as_deref() == Some(&crypt.decrypt_iv()[..]));
    let new = [21; 16];
    crypt.set_encrypt_iv(&new);
    for msg in [
        CryptSetup {
            key: Some(rand::random::<[u8; 16]>().to_vec()),
            client_nonce: Some(vec![8; 16]),
            server_nonce: Some(vec![6; 16]),
        },
        CryptSetup {
            client_nonce: Some(new.to_vec()),
            ..Default::default()
        },
    ] {
        c.send_message(MumbleMessage::CryptSetup(msg))
            .await
            .unwrap();
    }
    // A periodic heartbeat may already be in flight; wait for our own barrier.
    c.send_message(MumbleMessage::Ping(mumblers::proto::mumble::Ping {
        timestamp: Some(777),
        ..Default::default()
    }))
    .await
    .unwrap();
    common::wait_for_event(
        &mut events,
        Duration::from_secs(2),
        |e| matches!(e, MumbleEvent::Ping { message, .. } if message.timestamp == Some(777)),
    )
    .await
    .unwrap();
    echo(&sock, &mut crypt, 67890).await;
}
#[tokio::test]
async fn authenticated_port_change_preserves_live_state() {
    for host in ["127.0.0.1", "::1"] {
        let (port, _server) = common::start_server_with_config(mumblers::server::ServerConfig {
            bind_host: host.into(),
            ..Default::default()
        })
        .await;
        let mut c = MumbleConnection::new(
            ConnectionConfig::builder(host)
                .port(port)
                .accept_invalid_certs(true)
                .enable_udp(false)
                .build(),
        );
        c.connect().await.unwrap();
        let params = c.state().await.udp.unwrap();
        let mut crypt = CryptStateOcb2::new();
        crypt.set_key(&params.key, &params.client_nonce, &params.server_nonce);
        let a = UdpSocket::bind((host, 0)).await.unwrap();
        let b = UdpSocket::bind((host, 0)).await.unwrap();
        for (i, sock) in [&a, &b, &a].into_iter().enumerate() {
            sock.connect((host, port)).await.unwrap();
            echo(sock, &mut crypt, u64::MAX - i as u64).await;
        }
    }
}
#[tokio::test]
async fn per_user_udp_quota() {
    let (port, _) = start_server().await;
    let mut a = MumbleConnection::new(
        ConnectionConfig::builder("127.0.0.1")
            .port(port)
            .username("quota")
            .accept_invalid_certs(true)
            .enable_udp(false)
            .build(),
    );
    a.connect().await.unwrap();
    let params = a.state().await.udp.unwrap();
    let mut crypt = CryptStateOcb2::new();
    crypt.set_key(&params.key, &params.client_nonce, &params.server_nonce);
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.connect(("127.0.0.1", port)).await.unwrap();
    for n in 1..=200 {
        echo(&sock, &mut crypt, n).await;
    }
    let mut ping = vec![1];
    Ping {
        timestamp: 201,
        ..Default::default()
    }
    .encode(&mut ping)
    .unwrap();
    sock.send(&crypt.encrypt(&ping).unwrap()).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), sock.recv(&mut [0; 1024]))
            .await
            .is_err()
    );
    let _other = common::voice_peer(port, "unrelated").await;
    let mut events = a.subscribe_events();
    a.send_ping().await.unwrap();
    common::wait_for_event(&mut events, Duration::from_secs(1), |e| {
        matches!(
            e,
            MumbleEvent::Ping {
                round_trip_ms: Some(_),
                ..
            }
        )
    })
    .await
    .unwrap();
    sleep(Duration::from_secs(1)).await;
    echo(&sock, &mut crypt, 202).await;
}
#[tokio::test]
async fn shared_voice_budget_across_routes() {
    use mumblers::{AudioHeader, VoicePacket};
    let (port, _) = common::start_server_with_config(mumblers::server::ServerConfig {
        max_bandwidth: Some(1200),
        ..Default::default()
    })
    .await;
    let a = common::voice_peer(port, "Alice").await;
    let b = common::voice_peer(port, "Bob").await;
    let c = common::voice_peer(port, "Carol").await;
    let mut events = c.subscribe_events();
    let p = VoicePacket {
        header: AudioHeader::Target(0),
        frame_number: 0,
        opus_data: vec![0; 100],
        sender_session: None,
        positional_data: None,
        volume_adjustment: None,
        is_terminator: false,
    };
    for (i, sender, tunnel, allowed) in [
        (0, &a, false, true),
        (1, &a, true, false),
        (2, &b, true, true),
        (3, &b, false, false),
        (4, &a, true, true),
    ] {
        if i == 4 {
            sleep(Duration::from_secs(1)).await;
        }
        let mut voice = p.clone();
        voice.frame_number = i;
        if tunnel {
            let mut raw = vec![0];
            voice.into_proto().encode(&mut raw).unwrap();
            sender
                .send_message(MumbleMessage::UdpTunnel(raw))
                .await
                .unwrap();
        } else {
            sender.send_audio(voice).await.unwrap();
        }
        assert_eq!(
            common::wait_for_event(
                &mut events,
                Duration::from_millis(200),
                |e| matches!(e,MumbleEvent::UdpAudio(q) if q.frame_number==i)
            )
            .await
            .is_some(),
            allowed
        );
    }
}
