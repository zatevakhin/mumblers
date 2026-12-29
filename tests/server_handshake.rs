mod common;

use common::start_server;
use mumblers::{ConnectionConfig, MumbleConnection};
use tokio::time::{sleep, Duration};

#[tokio::test]
async fn server_handshake_smoke() {
    let _ = tracing_subscriber::fmt().with_env_filter("info").try_init();

    let (port, _handle) = start_server().await;
    sleep(Duration::from_millis(100)).await;

    // Connect client
    let ccfg = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("test-bot")
        .accept_invalid_certs(true)
        .build();
    let mut client = MumbleConnection::new(ccfg);
    let mut events = client.subscribe_events();
    client.connect().await.unwrap();
    let version = client.server_version().unwrap();
    assert_eq!(version.version_v1, Some(0x0001_05ff));
    assert_eq!(version.version_v2, Some(0x0001_0005_03ab_0000));
    assert!(version
        .release
        .as_ref()
        .unwrap()
        .contains(env!("CARGO_PKG_VERSION")));
    let mut selected = false;
    loop {
        match events.try_recv().unwrap() {
            mumblers::MumbleEvent::CodecVersion(codec) => {
                assert_eq!(Some(codec), client.codec_version().await);
                assert_eq!(codec.opus, Some(true));
                selected = true;
            }
            mumblers::MumbleEvent::ServerSync(_) => break,
            _ => {}
        }
    }
    assert!(selected);
    // Send a ping and expect pong handled by client (ping_received should increase)
    let before = client.state().await.ping_received;
    client.send_ping().await.unwrap();
    sleep(Duration::from_millis(100)).await;
    let after = client.state().await.ping_received;
    assert!(after > before, "expected ping_received to increase");
    let state = client.state().await;
    assert!(
        state.session_id.is_some(),
        "session should be assigned by server"
    );
}

#[tokio::test]
async fn rejects_incompatible_peers_before_admission() {
    use mumblers::messages::{read_envelope, write_message, MumbleMessage};
    use mumblers::proto::mumble::{reject::RejectType, Authenticate, Version};
    use tokio_rustls::{rustls, TlsConnector};
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let der = rustls::pki_types::CertificateDer::from(cert.serialize_der().unwrap());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![der],
            rustls::pki_types::PrivateKeyDer::Pkcs8(cert.serialize_private_key_der().into()),
        )
        .unwrap();
    let server = mumblers::server::MumbleServer::new(
        mumblers::server::ServerConfig {
            bind_port: 0,
            udp_bind_port: 0,
            ..Default::default()
        },
        tls.into(),
    )
    .serve()
    .await
    .unwrap();
    let connector = TlsConnector::from(std::sync::Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    {
        let sock = tokio::net::TcpStream::connect(server.local_addr())
            .await
            .unwrap();
        let mut io = connector
            .connect("localhost".try_into().unwrap(), sock)
            .await
            .unwrap();
        read_envelope(&mut io).await.unwrap();
        write_message(&mut io, &MumbleMessage::Ping(Default::default()))
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(120), read_envelope(&mut io))
                .await
                .is_err(),
            "pre-auth Ping answered"
        );
    }
    for (minor, opus) in [(4, true), (5, false)] {
        let sock = tokio::net::TcpStream::connect(server.local_addr())
            .await
            .unwrap();
        let mut io = connector
            .connect("localhost".try_into().unwrap(), sock)
            .await
            .unwrap();
        assert!(matches!(
            MumbleMessage::try_from(read_envelope(&mut io).await.unwrap()).unwrap(),
            MumbleMessage::Version(_)
        ));
        write_message(
            &mut io,
            &MumbleMessage::Version(Version {
                version_v1: Some(0x105ff),
                version_v2: Some((1u64 << 48) | (minor << 32)),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        if minor == 5 {
            write_message(
                &mut io,
                &MumbleMessage::Authenticate(Authenticate {
                    username: Some("unsupported".into()),
                    opus: Some(opus),
                    ..Default::default()
                }),
            )
            .await
            .unwrap();
        }
        let reply = tokio::time::timeout(Duration::from_secs(2), read_envelope(&mut io))
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(MumbleMessage::try_from(reply).unwrap(), MumbleMessage::Reject(r) if r.r#type==Some(RejectType::WrongVersion as i32))
        );
    }
}
#[tokio::test]
async fn echo_zero_and_directional_counters() {
    use mumblers::{messages::MumbleMessage, proto::mumble::Ping, MumbleEvent};
    let (port, _) = start_server().await;
    let c = common::voice_peer(port, "ping").await;
    let mut events = c.subscribe_events();
    c.send_message(MumbleMessage::Ping(Ping {
        timestamp: Some(0),
        good: Some(333),
        tcp_packets: Some(987),
        ..Default::default()
    }))
    .await
    .unwrap();
    let Some(MumbleEvent::Ping { message, .. }) = common::wait_for_event(
        &mut events,
        Duration::from_secs(2),
        |e| matches!(e,MumbleEvent::Ping{message,..} if message.timestamp==Some(0)),
    )
    .await
    else {
        panic!("missing zero echo")
    };
    assert!(message.good.is_some_and(|n| n > 0 && n != 333));
    assert_eq!(message.udp_packets, message.good);
    assert!(message.tcp_packets.is_some_and(|n| n > 0 && n != 987));
}

#[tokio::test]
async fn idle_deadline_only_ends_inactive_session() {
    let (port, _) = common::start_server_with_config(mumblers::server::ServerConfig {
        idle_timeout_secs: 1,
        ..Default::default()
    })
    .await;
    let mut cfg = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("active")
        .accept_invalid_certs(true)
        .build();
    cfg.ping_interval = Duration::from_millis(100);
    let mut active = MumbleConnection::new(cfg);
    active.connect().await.unwrap();
    let mut events = active.subscribe_events();
    let mut idle = MumbleConnection::new(
        ConnectionConfig::builder("127.0.0.1")
            .port(port)
            .username("idle")
            .accept_invalid_certs(true)
            .build(),
    );
    idle.connect().await.unwrap();
    let id = idle.state().await.session_id.unwrap();
    common::wait_for_event(&mut events,Duration::from_secs(3),|e|matches!(e,mumblers::MumbleEvent::UserRemove(r) if r.session==id && r.reason.as_deref()==Some("Idle timeout"))).await.expect("idle removal with cause");
    common::wait_for_event(&mut events, Duration::from_secs(1), |e| {
        matches!(
            e,
            mumblers::MumbleEvent::Ping {
                round_trip_ms: Some(_),
                ..
            }
        )
    })
    .await
    .unwrap();
    assert!(active.state().await.is_connected);
}
