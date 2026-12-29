use std::sync::Arc;

use mumblers::connection::MumbleEvent;
use mumblers::messages::{MessageEnvelope, MumbleMessage, TcpMessageKind};
use mumblers::proto::mumble::{Ping, ServerSync, TextMessage, Version};
use mumblers::{ConnectionConfig, MumbleConnection};
use rcgen::generate_simple_self_signed;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::rustls::{self, ServerConfig as TlsServerConfig};
use tokio_rustls::TlsAcceptor;

#[tokio::test]
async fn tcp_reader_does_not_desync_on_partial_preamble() {
    let cert = generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.serialize_private_key_der().into());
    let cert_chain = vec![rustls::pki_types::CertificateDer::from(
        cert.serialize_der().unwrap(),
    )];

    let mut tls_config = TlsServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .unwrap();
    tls_config.alpn_protocols = vec![b"mumble".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_config));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let (sent_partial_tx, sent_partial_rx) = oneshot::channel::<()>();
    let (send_rest_tx, send_rest_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(sock).await.unwrap();

        // Client sends Version, Authenticate.
        for _ in 0..2 {
            let _ = mumblers::messages::read_envelope(&mut tls).await.unwrap();
        }

        let future = MessageEnvelope::new(TcpMessageKind::Unknown(61000), vec![0, 255, 42]);
        future.write_to(&mut tls).await.unwrap();
        // Complete handshake.
        let version = Version {
            version_v1: Some(0x105ff),
            ..Default::default()
        };
        let env = MessageEnvelope::try_from_message(TcpMessageKind::Version, &version).unwrap();
        env.write_to(&mut tls).await.unwrap();

        for m in common::minimal_roster(1) {
            mumblers::messages::write_message(&mut tls, &m)
                .await
                .unwrap();
        }
        let sync = ServerSync {
            session: Some(1),
            ..Default::default()
        };
        let env = MessageEnvelope::try_from_message(TcpMessageKind::ServerSync, &sync).unwrap();
        env.write_to(&mut tls).await.unwrap();

        future.write_to(&mut tls).await.unwrap();
        // Send a post-handshake message with a deliberately fragmented preamble.
        let msg = TextMessage {
            actor: Some(1),
            message: "x".repeat(128 * 1024),
            ..Default::default()
        };
        let env = MessageEnvelope::try_from_message(TcpMessageKind::TextMessage, &msg).unwrap();
        let bytes = env.to_bytes().unwrap();

        // First half: partial preamble.
        tls.write_all(&bytes[..3]).await.unwrap();
        let _ = sent_partial_tx.send(());

        // Wait until client nudges the connection loop (cmd branch).
        let _ = send_rest_rx.await;

        // Second half: remainder of preamble + payload.
        for part in bytes[3..].chunks(8191) {
            tls.write_all(part).await.unwrap();
        }

        tls.flush().await.unwrap();
        // Drain client writes until the receiver finishes.
        while mumblers::messages::read_envelope(&mut tls).await.is_ok() {}
    });

    let cfg = ConnectionConfig::builder("127.0.0.1")
        .port(addr.port())
        .username("u1")
        .accept_invalid_certs(true)
        .enable_udp(false)
        .build();
    let mut connection = MumbleConnection::new(cfg);
    let mut events = connection.subscribe_events();

    connection.connect().await.unwrap();

    // Ensure the server has written the partial preamble.
    let _ = sent_partial_rx.await;

    // Let the connection task start its read.
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }

    // Nudge the connection loop so cmd processing interleaves with reads.
    connection
        .send_message(MumbleMessage::Ping(Ping::default()))
        .await
        .unwrap();

    let _ = send_rest_tx.send(());

    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let mut synced = false;
        let mut future = false;
        loop {
            match events.recv().await.unwrap() {
                MumbleEvent::ServerSync(_) => synced = true,
                MumbleEvent::Unknown(raw) => {
                    assert!(synced && !future);
                    assert_eq!(raw.kind.as_id(), 61000);
                    assert_eq!(raw.payload, [0, 255, 42]);
                    future = true;
                }
                MumbleEvent::TextMessage(text) => {
                    assert!(future);
                    assert_eq!(text.message.len(), 128 * 1024);
                    break;
                }
                MumbleEvent::Disconnected { .. } => panic!("stream lost"),
                _ => {}
            }
        }
    })
    .await
    .unwrap();
}

mod common;
#[tokio::test]
async fn server_consumes_large_future_and_ignores_notices() {
    let (port, _) = common::start_server().await;
    let mut c = MumbleConnection::new(
        ConnectionConfig::builder("127.0.0.1")
            .port(port)
            .accept_invalid_certs(true)
            .build(),
    );
    c.connect().await.unwrap();
    let id = c.state().await.session_id;
    let mut rx = c.subscribe_events();
    let raw = |kind, size| {
        MumbleMessage::Unknown(MessageEnvelope::new(
            TcpMessageKind::from_id(kind),
            vec![0; size],
        ))
    };
    assert!(c.send_message(raw(61000, 0x800000)).await.is_err());
    c.send_message(raw(61000, 128 * 1024 + 64)).await.unwrap();
    for kind in [4, 5, 12, 16, 24, 25] {
        c.send_message(raw(kind, 0)).await.unwrap();
    }
    c.send_message(MumbleMessage::Ping(Ping {
        timestamp: Some(321),
        ..Default::default()
    }))
    .await
    .unwrap();
    common::wait_for_event(
        &mut rx,
        std::time::Duration::from_secs(2),
        |e| matches!(e,MumbleEvent::Ping{message,..} if message.timestamp==Some(321)),
    )
    .await
    .unwrap();
    assert_eq!(id, c.state().await.session_id);
}
