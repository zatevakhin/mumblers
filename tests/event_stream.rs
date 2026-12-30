use std::sync::Arc;
use std::time::Duration;

use mumblers::audio::{AudioHeader, VoicePacket};
use mumblers::connection::MumbleEvent;
use mumblers::error::MumbleError;
use mumblers::messages::{MessageEnvelope, MumbleMessage, TcpMessageKind};
use mumblers::proto::mumble::{ChannelState, ServerSync, TextMessage, UserState, Version};
use mumblers::{ConnectionConfig, MumbleConnection};
use rcgen::generate_simple_self_signed;
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio_rustls::rustls::{self, ServerConfig as TlsServerConfig};
use tokio_rustls::TlsAcceptor;

struct MockMumbleServer {
    addr: String,
    shutdown_tx: broadcast::Sender<bool>,
}

impl MockMumbleServer {
    async fn new() -> Self {
        let (shutdown_tx, _) = broadcast::channel(1);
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
        let addr = listener.local_addr().unwrap().to_string();

        let mut shutdown_rx = shutdown_tx.subscribe();

        tokio::spawn(async move {
            tokio::select! {
                _ = shutdown_rx.recv() => {},
                res = listener.accept() => {
                    if let Ok((stream, _)) = res {
                        let acceptor = acceptor.clone();
                        tokio::spawn(async move {
                            let stream = acceptor.accept(stream).await.unwrap();
                            let (mut reader, mut writer) = tokio::io::split(stream);

                            // Read version
                            let envelope =
                                mumblers::messages::read_envelope(&mut reader).await.unwrap();
                            let _version =
                                MumbleMessage::try_from(envelope).unwrap();

                            // Read auth
                            let envelope =
                                mumblers::messages::read_envelope(&mut reader).await.unwrap();
                            let _auth =
                                MumbleMessage::try_from(envelope).unwrap();

                            // Write version
                            let version = Version {
                                version_v1: Some(0x105ff),
                                ..Default::default()
                            };
                            let envelope = MessageEnvelope::try_from_message(
                                TcpMessageKind::Version,
                                &version,
                            )
                            .unwrap();
                            envelope.write_to(&mut writer).await.unwrap();

                             // Send simulated channel state
                             let channel_state = ChannelState {
                                 channel_id: Some(0),
                                 name: Some("Root".to_string()),
                                 ..Default::default()
                             };
                             let envelope = MessageEnvelope::try_from_message(
                                 TcpMessageKind::ChannelState,
                                 &channel_state,
                             )
                             .unwrap();
                             envelope.write_to(&mut writer).await.unwrap();

                             // Send simulated user state
                             let user_state = UserState {
                                 session: Some(1),
                                 name: Some("TestUser".to_string()),
                                 channel_id: Some(0),
                                 ..Default::default()
                             };
                             let envelope = MessageEnvelope::try_from_message(
                                 TcpMessageKind::UserState,
                                 &user_state,
                             )
                             .unwrap();
                             envelope.write_to(&mut writer).await.unwrap();

                             // Write server sync
                             let server_sync = ServerSync {
                                 session: Some(1),
                                 ..Default::default()
                             };
                             let envelope = MessageEnvelope::try_from_message(
                                 TcpMessageKind::ServerSync,
                                 &server_sync,
                             )
                             .unwrap();
                             envelope.write_to(&mut writer).await.unwrap();

                              // Send simulated text message
                              let text_message = TextMessage {
                                  actor: Some(1),
                                  message: "Hello from simulated server!".to_string(),
                                  ..Default::default()
                              };
                              let envelope = MessageEnvelope::try_from_message(
                                  TcpMessageKind::TextMessage,
                                  &text_message,
                              )
                              .unwrap();
                              envelope.write_to(&mut writer).await.unwrap();

                              // Send simulated channel remove
                              let channel_remove = mumblers::proto::mumble::ChannelRemove {
                                  channel_id: 999, // Non-existent channel
                              };
                              let envelope = MessageEnvelope::try_from_message(
                                  TcpMessageKind::ChannelRemove,
                                  &channel_remove,
                              )
                              .unwrap();
                              envelope.write_to(&mut writer).await.unwrap();

                              // Send simulated user state for move
                              let user_state_move = UserState {
                                  session: Some(1),
                                  channel_id: Some(1), // Move to channel 1
                                  ..Default::default()
                              };
                              let envelope = MessageEnvelope::try_from_message(
                                  TcpMessageKind::UserState,
                                  &user_state_move,
                              )
                              .unwrap();
                              envelope.write_to(&mut writer).await.unwrap();

                               // Send simulated permission denied
                               let permission_denied = mumblers::proto::mumble::PermissionDenied {
                                   permission: Some(1),
                                   channel_id: Some(1),
                                   ..Default::default()
                               };
                               let envelope = MessageEnvelope::try_from_message(
                                   TcpMessageKind::PermissionDenied,
                                   &permission_denied,
                               )
                               .unwrap();
                               envelope.write_to(&mut writer).await.unwrap();

                               // Handle incoming messages to keep connection alive
                               loop {
                                   let result = mumblers::messages::read_envelope(&mut reader).await;
                                   match result {
                                       Ok(_) => {
                                           // Ignore incoming messages for mock server
                                       }
                                       Err(_) => {
                                           // Connection closed or error, exit loop
                                           break;
                                       }
                                   }
                               }
                         });
                    }
                }
            }
        });

        Self { addr, shutdown_tx }
    }

    fn addr(&self) -> &str {
        &self.addr
    }
}

async fn start_server_that_closes_after_handshake() -> MockMumbleServer {
    let (shutdown_tx, _) = broadcast::channel(1);
    let cert = generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.serialize_private_key_der().into());
    let cert_chain = vec![rustls::pki_types::CertificateDer::from(
        cert.serialize_der().unwrap(),
    )];

    let tls_config = TlsServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls_config));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let mut shutdown_rx = shutdown_tx.subscribe();

    tokio::spawn(async move {
        tokio::select! {
            _ = shutdown_rx.recv() => {},
            res = listener.accept() => {
                if let Ok((stream, _)) = res {
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let stream = acceptor.accept(stream).await.unwrap();
                        let (mut reader, mut writer) = tokio::io::split(stream);

                        let _ = mumblers::messages::read_envelope(&mut reader).await.unwrap();
                        let _ = mumblers::messages::read_envelope(&mut reader).await.unwrap();

                        let version = Version {
                            version_v1: Some(0x105ff),
                            ..Default::default()
                        };
                        MessageEnvelope::try_from_message(TcpMessageKind::Version, &version)
                            .unwrap()
                            .write_to(&mut writer)
                            .await
                            .unwrap();

                        for m in common::minimal_roster(1){mumblers::messages::write_message(&mut writer,&m).await.unwrap();}
                        let server_sync = ServerSync {
                            session: Some(1),
                            ..Default::default()
                        };
                        MessageEnvelope::try_from_message(TcpMessageKind::ServerSync, &server_sync)
                            .unwrap()
                            .write_to(&mut writer)
                            .await
                            .unwrap();

                        let _ = mumblers::messages::read_envelope(&mut reader).await;
                    });
                }
            }
        }
    });

    MockMumbleServer { addr, shutdown_tx }
}

fn assert_connection_lost(result: Result<(), MumbleError>) {
    assert!(
        matches!(result, Err(MumbleError::ConnectionLost(_))),
        "expected ConnectionLost, got {result:?}"
    );
}

fn sample_voice_packet() -> VoicePacket {
    VoicePacket {
        header: AudioHeader::Target(0),
        sender_session: None,
        frame_number: 0,
        opus_data: vec![0; 4],
        positional_data: None,
        volume_adjustment: None,
        is_terminator: false,
    }
}

impl Drop for MockMumbleServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

#[tokio::test]
async fn secure_tls_rejects_self_signed_certificate() {
    let server = MockMumbleServer::new().await;
    let host_port: Vec<&str> = server.addr().split(':').collect();
    let port = host_port[1].parse().unwrap();

    let mut connection =
        MumbleConnection::new(ConnectionConfig::builder("localhost").port(port).build());
    assert!(connection.connect().await.is_err());
}

#[tokio::test]
async fn explicit_insecure_tls_accepts_self_signed_certificate() {
    let server = MockMumbleServer::new().await;
    let host_port: Vec<&str> = server.addr().split(':').collect();
    let port = host_port[1].parse().unwrap();

    let config = ConnectionConfig::builder("localhost")
        .port(port)
        .accept_invalid_certs(true)
        .build();
    let mut connection = MumbleConnection::new(config);

    connection.connect().await.unwrap();
}

#[tokio::test]
async fn test_event_stream_version() {
    let server = MockMumbleServer::new().await;
    let host_port: Vec<&str> = server.addr().split(':').collect();
    let host = host_port[0];
    let port = host_port[1].parse().unwrap();

    let mut config = ConnectionConfig::builder(host).port(port).build();
    config.accept_invalid_certs = true;

    let mut connection = MumbleConnection::new(config);
    let mut events = connection.subscribe_events();

    connection.connect().await.unwrap();

    let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
        .await
        .unwrap()
        .unwrap();

    let MumbleEvent::Version(v) = event else {
        panic!("missing version")
    };
    assert_eq!(connection.server_version(), Some(&v));
    let codec = mumblers::proto::mumble::CodecVersion::default();
    assert!(connection
        .send_message(MumbleMessage::CodecVersion(codec))
        .await
        .is_err());
}

#[tokio::test]
async fn opus_selection_changes() {
    use mumblers::messages::{read_envelope, write_message};
    use mumblers::proto::mumble::CodecVersion;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut client = MumbleConnection::new(
        ConnectionConfig::builder("127.0.0.1")
            .port(port)
            .enable_udp(false)
            .accept_invalid_certs(true)
            .build(),
    );
    let mut events = client.subscribe_events();
    let peer = tokio::spawn(async move {
        let cert = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let tls = TlsServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.serialize_der().unwrap().into()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(cert.serialize_private_key_der().into()),
            )
            .unwrap();
        let mut io = TlsAcceptor::from(Arc::new(tls))
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        let MumbleMessage::Version(v) =
            MumbleMessage::try_from(read_envelope(&mut io).await.unwrap()).unwrap()
        else {
            panic!()
        };
        let MumbleMessage::Authenticate(auth) =
            MumbleMessage::try_from(read_envelope(&mut io).await.unwrap()).unwrap()
        else {
            panic!()
        };
        assert_eq!(auth.opus, Some(true));
        write_message(
            &mut io,
            &MumbleMessage::Version(Version {
                version_v1: Some(1),
                version_v2: Some(0x0001_0005_03ab_0000),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        {
            let opus = true;
            write_message(
                &mut io,
                &MumbleMessage::CodecVersion(CodecVersion {
                    opus: Some(opus),
                    ..Default::default()
                }),
            )
            .await
            .unwrap();
        }
        for m in common::minimal_roster(1) {
            write_message(&mut io, &m).await.unwrap();
        }
        write_message(
            &mut io,
            &MumbleMessage::ServerSync(ServerSync {
                session: Some(1),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        for opus in [false, true] {
            assert!(matches!(
                MumbleMessage::try_from(read_envelope(&mut io).await.unwrap()).unwrap(),
                MumbleMessage::Ping(_)
            ));
            write_message(
                &mut io,
                &MumbleMessage::CodecVersion(CodecVersion {
                    opus: Some(opus),
                    ..Default::default()
                }),
            )
            .await
            .unwrap();
        }
        assert_eq!(v.version_v1, Some(0x105ff));
        assert_eq!(v.version_v2, Some(0x0001_0005_03ab_0000));
        io
    });
    client.connect().await.unwrap();
    assert_eq!(client.codec_version().await.unwrap().opus, Some(true));
    while !matches!(events.recv().await.unwrap(), MumbleEvent::ServerSync(_)) {}
    for opus in [false, true] {
        client.send_ping().await.unwrap();
        loop {
            if let MumbleEvent::CodecVersion(c) =
                tokio::time::timeout(Duration::from_secs(2), events.recv())
                    .await
                    .unwrap()
                    .unwrap()
            {
                assert_eq!(c.opus, Some(opus));
                assert_eq!(client.codec_version().await, Some(c));
                if !opus {
                    assert!(matches!(
                        client.send_audio(sample_voice_packet()).await,
                        Err(MumbleError::Protocol(_))
                    ));
                }
                break;
            }
        }
    }
    peer.await.unwrap();
}

#[tokio::test]
async fn test_event_stream_channel_user_text() {
    let server = MockMumbleServer::new().await;
    let host_port: Vec<&str> = server.addr().split(':').collect();
    let host = host_port[0];
    let port = host_port[1].parse().unwrap();

    let mut config = ConnectionConfig::builder(host).port(port).build();
    config.accept_invalid_certs = true;

    let mut connection = MumbleConnection::new(config);
    let mut events = connection.subscribe_events();

    connection.connect().await.unwrap();

    // Receive Version event
    let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(event, MumbleEvent::Version(_)));

    // Receive ChannelState event
    let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
        .await
        .unwrap()
        .unwrap();
    if let MumbleEvent::ChannelState(channel_state) = event {
        assert_eq!(channel_state.channel_id, Some(0));
        assert_eq!(channel_state.name, Some("Root".to_string()));
    } else {
        panic!("Expected MumbleEvent::ChannelState, got {:?}", event);
    }

    // Receive UserState event
    let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
        .await
        .unwrap()
        .unwrap();
    if let MumbleEvent::UserState(user_state) = event {
        assert_eq!(user_state.session, Some(1));
        assert_eq!(user_state.name, Some("TestUser".to_string()));
        assert_eq!(user_state.channel_id, Some(0));
    } else {
        panic!("Expected MumbleEvent::UserState, got {:?}", event);
    }

    // Receive ServerSync event
    let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(event, MumbleEvent::ServerSync(_)));

    // Receive TextMessage event
    let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
        .await
        .unwrap()
        .unwrap();
    if let MumbleEvent::TextMessage(text_message) = event {
        assert_eq!(text_message.actor, Some(1));
        assert_eq!(
            text_message.message,
            "Hello from simulated server!".to_string()
        );
    } else {
        panic!("Expected MumbleEvent::TextMessage, got {:?}", event);
    }

    // Receive ChannelRemove event
    let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
        .await
        .unwrap()
        .unwrap();
    if let MumbleEvent::ChannelRemove(channel_remove) = event {
        assert_eq!(channel_remove.channel_id, 999);
    } else {
        panic!("Expected MumbleEvent::ChannelRemove, got {:?}", event);
    }

    // Receive UserState event for move
    let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
        .await
        .unwrap()
        .unwrap();
    if let MumbleEvent::UserState(user_state) = event {
        assert_eq!(user_state.session, Some(1));
        assert_eq!(user_state.channel_id, Some(1));
    } else {
        panic!("Expected MumbleEvent::UserState, got {:?}", event);
    }

    // Receive PermissionDenied event
    let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
        .await
        .unwrap()
        .unwrap();
    if let MumbleEvent::PermissionDenied(permission_denied) = event {
        assert_eq!(permission_denied.permission, Some(1));
        assert_eq!(permission_denied.channel_id, Some(1));
    } else {
        panic!("Expected MumbleEvent::PermissionDenied, got {:?}", event);
    }

    // Verify channel manager state
    let state = connection.state().await;
    let channels = state.channels.lock().await;
    assert!(channels.get(0).is_some()); // Root channel
    assert!(channels.get(999).is_none()); // Removed channel

    // Verify user channels
    assert_eq!(state.user_channel(1), Some(1)); // User moved to channel 1
}

#[tokio::test]
async fn test_send_private_message() {
    let server = MockMumbleServer::new().await;
    let host_port: Vec<&str> = server.addr().split(':').collect();
    let host = host_port[0];
    let port = host_port[1].parse().unwrap();

    let mut config = ConnectionConfig::builder(host).port(port).build();
    config.accept_invalid_certs = true;

    let mut connection = MumbleConnection::new(config);

    connection.connect().await.unwrap();

    // Wait for initial events to ensure connection is ready
    let mut events = connection.subscribe_events();
    let mut event_count = 0;
    while event_count < 3 {
        if let Ok(event) = tokio::time::timeout(Duration::from_secs(1), events.recv()).await {
            if event.is_ok() {
                event_count += 1;
            }
        } else {
            break;
        }
    }

    // Send private message - just test that it doesn't error
    connection
        .send_private_message(1, "Private hello".to_string())
        .await
        .unwrap();
}

#[tokio::test]
async fn test_move_user_to_channel() {
    let server = MockMumbleServer::new().await;
    let host_port: Vec<&str> = server.addr().split(':').collect();
    let host = host_port[0];
    let port = host_port[1].parse().unwrap();

    let mut config = ConnectionConfig::builder(host).port(port).build();
    config.accept_invalid_certs = true;

    let mut connection = MumbleConnection::new(config);

    connection.connect().await.unwrap();

    // Wait for initial events to ensure connection is ready
    let mut events = connection.subscribe_events();
    let mut event_count = 0;
    while event_count < 3 {
        if let Ok(event) = tokio::time::timeout(Duration::from_secs(1), events.recv()).await {
            if event.is_ok() {
                event_count += 1;
            }
        } else {
            break;
        }
    }

    assert!(connection.move_user_to_channel(1, 2).await.is_err());
    connection.move_user_to_channel(1, 0).await.unwrap();
}

#[tokio::test]
async fn test_mute_deaf_operations() {
    let server = MockMumbleServer::new().await;
    let host_port: Vec<&str> = server.addr().split(':').collect();
    let host = host_port[0];
    let port = host_port[1].parse().unwrap();

    let mut config = ConnectionConfig::builder(host).port(port).build();
    config.accept_invalid_certs = true;

    let mut connection = MumbleConnection::new(config);

    connection.connect().await.unwrap();

    // Wait for initial events to ensure connection is ready
    let mut events = connection.subscribe_events();
    let mut event_count = 0;
    while event_count < 3 {
        if let Ok(event) = tokio::time::timeout(Duration::from_secs(1), events.recv()).await {
            if event.is_ok() {
                event_count += 1;
            }
        } else {
            break;
        }
    }

    // Mute user - just test that it doesn't error
    connection.mute_user(1).await.unwrap();

    // Unmute user
    connection.unmute_user(1).await.unwrap();

    // Deafen user
    connection.deafen_user(1).await.unwrap();

    // Undeafen user
    connection.undeafen_user(1).await.unwrap();
}

#[tokio::test]
async fn test_server_close_emits_disconnected_and_clears_state() {
    let server = start_server_that_closes_after_handshake().await;
    let host_port: Vec<&str> = server.addr().split(':').collect();
    let host = host_port[0];
    let port = host_port[1].parse().unwrap();

    let config = ConnectionConfig::builder(host)
        .port(port)
        .accept_invalid_certs(true)
        .enable_udp(true)
        .build();

    let mut connection = MumbleConnection::new(config);
    let mut events = connection.subscribe_events();

    connection.connect().await.unwrap();

    let disconnected = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if let MumbleEvent::Disconnected { reason } = events.recv().await.unwrap() {
                break reason;
            }
        }
    })
    .await
    .expect("disconnected event");

    assert!(!disconnected.is_empty());
    assert!(connection.state().await.users.is_empty());
    assert!(connection.state().await.session_id.is_none());
    let state = connection.state().await;
    assert!(!state.is_connected);
    assert!(state.udp.is_none());
    assert!(state.last_ping_received_ms.is_none());
}

#[tokio::test]
async fn test_send_audio_requires_opus_selection() {
    let server = MockMumbleServer::new().await;
    let host_port: Vec<&str> = server.addr().split(':').collect();
    let host = host_port[0];
    let port = host_port[1].parse().unwrap();

    let config = ConnectionConfig::builder(host)
        .port(port)
        .accept_invalid_certs(true)
        .enable_udp(true)
        .build();

    let mut connection = MumbleConnection::new(config);
    connection.connect().await.unwrap();

    assert!(matches!(
        connection.send_audio(sample_voice_packet()).await,
        Err(MumbleError::Protocol(_))
    ));
}

#[tokio::test]
async fn test_send_apis_fail_after_disconnect_cleanup() {
    let server = start_server_that_closes_after_handshake().await;
    let host_port: Vec<&str> = server.addr().split(':').collect();
    let host = host_port[0];
    let port = host_port[1].parse().unwrap();

    let config = ConnectionConfig::builder(host)
        .port(port)
        .accept_invalid_certs(true)
        .enable_udp(true)
        .build();

    let mut connection = MumbleConnection::new(config);
    let mut events = connection.subscribe_events();

    connection.connect().await.unwrap();

    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if matches!(
                events.recv().await.unwrap(),
                MumbleEvent::Disconnected { .. }
            ) {
                break;
            }
        }
    })
    .await
    .expect("disconnected event");

    assert_connection_lost(
        connection
            .send_message(MumbleMessage::TextMessage(TextMessage::default()))
            .await,
    );
    assert_connection_lost(connection.send_ping().await);
    assert_connection_lost(connection.send_audio(sample_voice_packet()).await);
}

#[tokio::test]
async fn test_wait_for_udp_ready_returns_connection_lost_after_disconnect() {
    let server = start_server_that_closes_after_handshake().await;
    let host_port: Vec<&str> = server.addr().split(':').collect();
    let host = host_port[0];
    let port = host_port[1].parse().unwrap();

    let config = ConnectionConfig::builder(host)
        .port(port)
        .accept_invalid_certs(true)
        .enable_udp(true)
        .build();

    let mut connection = MumbleConnection::new(config);
    let mut events = connection.subscribe_events();
    connection.connect().await.unwrap();

    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if matches!(
                events.recv().await.unwrap(),
                MumbleEvent::Disconnected { .. }
            ) {
                break;
            }
        }
    })
    .await
    .expect("disconnected event");

    let result = tokio::time::timeout(Duration::from_secs(1), connection.wait_for_udp_ready(None))
        .await
        .expect("wait_for_udp_ready should not hang");

    assert_connection_lost(result);
}

#[tokio::test]
async fn test_reconnect_config_is_explicitly_unsupported() {
    let config = ConnectionConfig::builder("127.0.0.1")
        .reconnect(true)
        .build();
    let mut connection = MumbleConnection::new(config);

    assert!(matches!(
        connection.connect().await,
        Err(MumbleError::Unimplemented("automatic reconnect"))
    ));
}

mod common;
#[tokio::test]
async fn ruling_blocked_close() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut c = MumbleConnection::new(
        ConnectionConfig::builder("127.0.0.1")
            .port(listener.local_addr().unwrap().port())
            .accept_invalid_certs(true)
            .build(),
    );

    let task = tokio::spawn(async move {
        let mut tls = TlsAcceptor::from(common::make_tls())
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        for _ in 0..2 {
            mumblers::messages::read_envelope(&mut tls).await.unwrap();
        }
        for msg in [
            MumbleMessage::Version(Version {
                version_v1: Some(0x105ff),
                ..Default::default()
            }),
            MumbleMessage::ChannelState(ChannelState {
                channel_id: Some(0),
                name: Some("Root".into()),
                ..Default::default()
            }),
            MumbleMessage::UserState(UserState {
                session: Some(1),
                channel_id: Some(0),
                name: Some("tester".into()),
                ..Default::default()
            }),
            MumbleMessage::ServerSync(ServerSync {
                session: Some(1),
                ..Default::default()
            }),
        ] {
            msg.encode().unwrap().write_to(&mut tls).await.unwrap();
        }
        std::future::pending::<()>().await;
    });
    c.connect().await.unwrap();
    let large = MumbleMessage::Unknown(MessageEnvelope::new(
        TcpMessageKind::Unknown(500),
        vec![1; 256 * 1024],
    ));
    let fill = async {
        loop {
            c.send_message(large.clone()).await.unwrap();
        }
    };
    assert!(tokio::time::timeout(Duration::from_millis(500), fill)
        .await
        .is_err());
    let closed = tokio::time::timeout(Duration::from_secs(2), c.close()).await;
    task.abort();
    let _ = task.await;
    closed.expect("blocked write held close").unwrap();
    assert!(!c.state().await.is_connected);
}

#[tokio::test]
async fn action_wire_event() {
    use mumblers::proto::mumble::ContextActionModify;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut c = MumbleConnection::new(
        ConnectionConfig::builder("127.0.0.1")
            .port(listener.local_addr().unwrap().port())
            .accept_invalid_certs(true)
            .build(),
    );
    let mut events = c.subscribe_events();
    let task = tokio::spawn(async move {
        let mut tls = TlsAcceptor::from(common::make_tls())
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        for _ in 0..2 {
            mumblers::messages::read_envelope(&mut tls).await.unwrap();
        }
        for msg in [
            MumbleMessage::Version(Version {
                version_v1: Some(0x105ff),
                ..Default::default()
            }),
            MumbleMessage::ChannelState(ChannelState {
                channel_id: Some(0),
                name: Some("Root".into()),
                ..Default::default()
            }),
            MumbleMessage::UserState(UserState {
                session: Some(1),
                channel_id: Some(0),
                name: Some("tester".into()),
                ..Default::default()
            }),
            MumbleMessage::ServerSync(ServerSync {
                session: Some(1),
                ..Default::default()
            }),
        ] {
            msg.encode().unwrap().write_to(&mut tls).await.unwrap();
        }
        MessageEnvelope::try_from_message(
            TcpMessageKind::Unknown(16),
            &ContextActionModify {
                action: "wave".into(),
                text: Some("Wave".into()),
                context: Some(4),
                operation: None,
            },
        )
        .unwrap()
        .write_to(&mut tls)
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
    });
    c.connect().await.unwrap();
    let event=common::wait_for_event(&mut events,Duration::from_secs(1),|e|matches!(e,MumbleEvent::ContextActionModify(m) if m.action=="wave" && m.operation.is_none())).await;
    assert!(event.is_some(), "missing action event");
    task.await.unwrap();
}
#[tokio::test]
async fn scoped_actions_and_advice() {
    let access_token = format!("{:x}", rand::random::<u128>());
    use mumblers::{
        proto::mumble::{ContextAction, ContextActionModify},
        server::{MumbleServer, PermissionRule, ServerConfig, MODERATE},
    };
    let cfg = ServerConfig {
        bind_port: 0,
        udp_bind_port: 0,
        suggest_version_v1: Some(0x105ff),
        suggest_version_v2: Some(0x1000503ab0000),
        suggest_positional: Some(false),
        groups: [("allowed".into(), vec![access_token.clone()])].into(),
        permissions: vec![PermissionRule {
            channel: "Root".into(),
            group: Some("allowed".into()),
            allow: MODERATE,
            ..Default::default()
        }],
        ..Default::default()
    };
    let server = MumbleServer::new(cfg, common::make_tls())
        .serve()
        .await
        .unwrap();
    let port = server.local_addr().port();
    let a = common::voice_peer(port, "caller").await;
    let b = common::voice_peer(port, "subject").await;
    let caller = a.state().await.session_id.unwrap();
    let target = b.state().await.session_id;
    let advice = a.state().await.suggestions.unwrap();
    assert_eq!(
        (advice.version_v1, advice.version_v2),
        (Some(0x105ff), Some(0x1000503ab0000))
    );
    assert_eq!(
        (advice.positional, advice.push_to_talk),
        (Some(false), None)
    );
    assert_eq!(a.state().await.user_channel(caller), Some(0));
    let mut events = a.subscribe_events();
    let wait = Duration::from_secs(2);
    let mut calls = server
        .add_action(
            ContextActionModify {
                action: "wave".into(),
                text: Some("Wave".into()),
                context: Some(4),
                operation: Some(0),
            },
            MODERATE,
        )
        .await
        .unwrap();
    common::wait_for_event(&mut events,wait,|e|matches!(e,MumbleEvent::ContextActionModify(m) if m.action=="wave" && m.text.as_deref()==Some("Wave") && m.context==Some(4))).await.unwrap();
    assert!(a.state().await.actions.contains_key("wave"));
    let request = |name: &str, session, channel_id| {
        MumbleMessage::ContextAction(ContextAction {
            action: name.into(),
            session,
            channel_id,
        })
    };
    a.send_message(request("wave", target, None)).await.unwrap();
    a.replace_tokens(vec![access_token]).await.unwrap();
    for m in [
        request("other", target, None),
        request("wave", None, Some(0)),
        request("wave", None, None),
        request("wave", Some(99999), None),
        request("wave", target, Some(0)),
    ] {
        a.send_message(m).await.unwrap();
    }
    a.send_message(request("wave", target, None)).await.unwrap();
    let invocation = tokio::time::timeout(wait, calls.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(invocation.caller, caller);
    assert_eq!(invocation.request.session, target);
    assert_eq!(invocation.request.action, "wave");
    a.send_private_message(target.unwrap(), "barrier".into())
        .await
        .unwrap();
    let mut other = b.subscribe_events();
    a.send_private_message(target.unwrap(), "before remove".into())
        .await
        .unwrap();
    common::wait_for_event(
        &mut other,
        wait,
        |e| matches!(e,MumbleEvent::TextMessage(m) if m.message=="before remove"),
    )
    .await
    .unwrap();
    assert!(calls.try_recv().is_err());
    assert!(server.remove_action("wave").await);
    common::wait_for_event(
        &mut events,
        wait,
        |e| matches!(e,MumbleEvent::ContextActionModify(m) if m.operation==Some(1)),
    )
    .await
    .unwrap();
    assert!(!a.state().await.actions.contains_key("wave"));
    a.send_message(request("wave", target, None)).await.unwrap();
    a.send_private_message(target.unwrap(), "after remove".into())
        .await
        .unwrap();
    common::wait_for_event(
        &mut other,
        wait,
        |e| matches!(e,MumbleEvent::TextMessage(m) if m.message=="after remove"),
    )
    .await
    .unwrap();
    assert!(calls.recv().await.is_none());
    server.stop().await.unwrap();
}
#[tokio::test]
async fn incomplete_roster_never_connects() {
    for skip in 0..3 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut c = MumbleConnection::new(
            ConnectionConfig::builder("127.0.0.1")
                .port(listener.local_addr().unwrap().port())
                .accept_invalid_certs(true)
                .build(),
        );
        let mut events = c.subscribe_events();
        let peer = tokio::spawn(async move {
            let mut io = TlsAcceptor::from(common::make_tls())
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            for _ in 0..2 {
                mumblers::messages::read_envelope(&mut io).await.unwrap();
            }
            for (i, m) in [
                MumbleMessage::ChannelState(ChannelState {
                    channel_id: Some(0),
                    name: Some("Root".into()),
                    ..Default::default()
                }),
                MumbleMessage::UserState(UserState {
                    session: Some(1),
                    channel_id: Some(1),
                    ..Default::default()
                }),
                MumbleMessage::ChannelState(ChannelState {
                    channel_id: Some(1),
                    parent: Some(0),
                    ..Default::default()
                }),
                MumbleMessage::ServerSync(ServerSync {
                    session: Some(1),
                    ..Default::default()
                }),
            ]
            .into_iter()
            .enumerate()
            {
                if i != skip {
                    mumblers::messages::write_message(&mut io, &m)
                        .await
                        .unwrap();
                }
            }
        });
        assert!(matches!(c.connect().await, Err(MumbleError::Protocol(_))));
        assert!(!c.state().await.is_connected);
        while let Ok(ev) = events.try_recv() {
            assert!(!matches!(ev, MumbleEvent::ServerSync(_)));
        }
        peer.await.unwrap();
    }
}

#[tokio::test]
async fn lag_resume_has_a_detached_roster_and_live_tail() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut c = MumbleConnection::new(
        ConnectionConfig::builder("127.0.0.1")
            .port(listener.local_addr().unwrap().port())
            .accept_invalid_certs(true)
            .build(),
    );
    let (start, started) = tokio::sync::oneshot::channel();
    let (finish, finished) = tokio::sync::oneshot::channel();
    let peer = tokio::spawn(async move {
        use mumblers::messages::{read_envelope, write_message};
        let mut io = TlsAcceptor::from(common::make_tls())
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        for _ in 0..2 {
            read_envelope(&mut io).await.unwrap();
        }
        for msg in common::minimal_roster(1).into_iter().chain([
            MumbleMessage::ChannelState(ChannelState {
                channel_id: Some(1),
                parent: Some(0),
                name: Some("before".into()),
                ..Default::default()
            }),
            MumbleMessage::UserState(UserState {
                session: Some(2),
                name: Some("Bob".into()),
                ..Default::default()
            }),
            MumbleMessage::ServerSync(ServerSync {
                session: Some(1),
                ..Default::default()
            }),
        ]) {
            write_message(&mut io, &msg).await.unwrap();
        }
        started.await.unwrap();
        for msg in [
            MumbleMessage::UserState(UserState {
                session: Some(2),
                channel_id: Some(1),
                ..Default::default()
            }),
            MumbleMessage::ChannelState(ChannelState {
                channel_id: Some(1),
                name: Some("after".into()),
                ..Default::default()
            }),
            MumbleMessage::UserRemove(mumblers::proto::mumble::UserRemove {
                session: 2,
                ..Default::default()
            }),
        ] {
            write_message(&mut io, &msg).await.unwrap();
        }
        for i in 0..300 {
            write_message(
                &mut io,
                &MumbleMessage::TextMessage(TextMessage {
                    message: i.to_string(),
                    ..Default::default()
                }),
            )
            .await
            .unwrap();
            if i % 32 == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        finished.await.unwrap();
        write_message(
            &mut io,
            &MumbleMessage::UserState(UserState {
                session: Some(1),
                channel_id: Some(1),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        use tokio::io::AsyncWriteExt;
        io.shutdown().await.unwrap();
    });
    c.connect().await.unwrap();
    let (before, mut slow) = c.snapshot_and_subscribe().await;
    let mut fast = c.subscribe_events();
    start.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut removed = false;
        loop {
            match fast.recv().await.unwrap() {
                MumbleEvent::UserRemove(r) => removed = r.session == 2,
                MumbleEvent::TextMessage(t) if t.message == "299" => break,
                _ => {}
            }
        }
        assert!(removed);
    })
    .await
    .unwrap();
    assert!(matches!(
        slow.recv().await,
        Err(broadcast::error::RecvError::Lagged(_))
    ));
    let (now, mut tail) = c.snapshot_and_subscribe().await;
    assert!(!now.users.contains_key(&2));
    assert!(before.users.contains_key(&2));
    assert!(before
        .channels
        .lock()
        .await
        .find_by_name("before")
        .is_some());
    assert!(now.channels.lock().await.find_by_name("after").is_some());
    finish.send(()).unwrap();
    common::wait_for_event(
        &mut tail,
        Duration::from_secs(1),
        |e| matches!(e,MumbleEvent::UserState(u) if u.channel_id==Some(1)),
    )
    .await
    .unwrap();
    common::wait_for_event(&mut tail, Duration::from_secs(1), |e| {
        matches!(e, MumbleEvent::Disconnected { .. })
    })
    .await
    .unwrap();
    assert!(!c.state().await.is_connected);
    peer.await.unwrap();
}

#[tokio::test]
async fn submission_is_not_an_acknowledgement() {
    use mumblers::{
        messages::{read_envelope, write_message},
        proto::mumble::PermissionDenied,
        JoinOutcome,
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut c = MumbleConnection::new(
        ConnectionConfig::builder("127.0.0.1")
            .port(listener.local_addr().unwrap().port())
            .accept_invalid_certs(true)
            .build(),
    );
    let denial = PermissionDenied {
        session: Some(1),
        channel_id: Some(1),
        permission: Some(4),
        reason: Some("closed".into()),
        name: Some("room".into()),
        r#type: Some(812),
    };
    let expected = denial.clone();
    let (resume, paused) = tokio::sync::oneshot::channel();
    let peer = tokio::spawn(async move {
        let mut io = TlsAcceptor::from(common::make_tls())
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        for _ in 0..2 {
            read_envelope(&mut io).await.unwrap();
        }
        for msg in common::minimal_roster(1).into_iter().chain([
            MumbleMessage::ChannelState(ChannelState {
                channel_id: Some(1),
                parent: Some(0),
                ..Default::default()
            }),
            MumbleMessage::ServerSync(ServerSync {
                session: Some(1),
                ..Default::default()
            }),
        ]) {
            write_message(&mut io, &msg).await.unwrap();
        }
        let mut pause = Some(paused);
        for n in 0..5 {
            loop {
                if let MumbleMessage::UserState(u) =
                    MumbleMessage::try_from(read_envelope(&mut io).await.unwrap()).unwrap()
                {
                    assert_eq!(u.channel_id, Some(if n == 4 { 0 } else { 1 }));
                    break;
                }
            }
            match n {
                0 | 2 => write_message(&mut io, &MumbleMessage::PermissionDenied(denial.clone()))
                    .await
                    .unwrap(),
                3 => {
                    pause.take().unwrap().await.unwrap();
                    write_message(
                        &mut io,
                        &MumbleMessage::UserState(UserState {
                            session: Some(1),
                            channel_id: Some(1),
                            ..Default::default()
                        }),
                    )
                    .await
                    .unwrap();
                }
                _ => {}
            }
        }
    });
    c.connect().await.unwrap();
    let mut events = c.subscribe_events();
    let wait = Duration::from_secs(2);
    assert!(c.submit_join(999).await.is_err());
    assert_eq!(
        c.submit_join(0).await.unwrap().wait(wait).await,
        JoinOutcome::Observed
    );
    assert_eq!(
        c.submit_join(1).await.unwrap().wait(wait).await,
        JoinOutcome::Refused(expected.clone())
    );
    common::wait_for_event(
        &mut events,
        wait,
        |e| matches!(e,MumbleEvent::PermissionDenied(p) if p==&expected),
    )
    .await
    .unwrap();
    let a = c.submit_join(1).await.unwrap();
    let b = c.submit_join(1).await.unwrap();
    assert_eq!(a.wait(wait).await, JoinOutcome::Indeterminate);
    assert_eq!(b.wait(wait).await, JoinOutcome::Indeterminate);
    let pending = c.submit_join(1).await.unwrap();
    assert_eq!(c.state().await.user_channel(1), Some(0));
    assert_eq!(
        pending.wait(Duration::from_millis(60)).await,
        JoinOutcome::Indeterminate
    );
    resume.send(()).unwrap();
    common::wait_for_event(
        &mut events,
        wait,
        |e| matches!(e,MumbleEvent::UserState(u) if u.channel_id==Some(1)),
    )
    .await
    .unwrap();
    assert_eq!(c.state().await.user_channel(1), Some(1));
    assert_eq!(
        c.submit_join(0).await.unwrap().wait(wait).await,
        JoinOutcome::Indeterminate
    );
    peer.await.unwrap();
}

async fn ruling_sync_case(overlap: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut c = MumbleConnection::new(
        ConnectionConfig::builder("127.0.0.1")
            .port(listener.local_addr().unwrap().port())
            .accept_invalid_certs(true)
            .build(),
    );
    let mut events = c.subscribe_events();
    let server = tokio::spawn(async move {
        let mut io = TlsAcceptor::from(common::make_tls())
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        for _ in 0..2 {
            mumblers::messages::read_envelope(&mut io).await.unwrap();
        }
        let sync = |id| {
            MumbleMessage::ServerSync(ServerSync {
                session: Some(id),
                ..Default::default()
            })
        };
        for msg in [MumbleMessage::Version(Version {
            version_v1: Some(0x105ff),
            ..Default::default()
        })]
        .into_iter()
        .chain(common::minimal_roster(7))
        .chain([
            MumbleMessage::ChannelState(ChannelState {
                channel_id: Some(1),
                parent: Some(0),
                name: Some("other".into()),
                ..Default::default()
            }),
            sync(7),
            sync(if overlap { 7 } else { 9 }),
            MumbleMessage::TextMessage(TextMessage {
                message: "barrier".into(),
                ..Default::default()
            }),
        ]) {
            msg.encode().unwrap().write_to(&mut io).await.unwrap();
        }
        if overlap {
            for _ in 0..2 {
                while mumblers::messages::read_envelope(&mut io)
                    .await
                    .unwrap()
                    .kind
                    != TcpMessageKind::UserState
                {}
            }
            for msg in [
                MumbleMessage::PermissionDenied(mumblers::proto::mumble::PermissionDenied {
                    session: Some(7),
                    channel_id: Some(1),
                    permission: Some(4),
                    ..Default::default()
                }),
                MumbleMessage::UserState(UserState {
                    session: Some(7),
                    channel_id: Some(1),
                    ..Default::default()
                }),
            ] {
                msg.encode().unwrap().write_to(&mut io).await.unwrap();
            }
        }
        while mumblers::messages::read_envelope(&mut io).await.is_ok() {}
    });
    c.connect().await.unwrap();
    common::wait_for_event(&mut events, Duration::from_secs(2), |e| {
        matches!(e, MumbleEvent::TextMessage(_))
    })
    .await
    .unwrap();
    assert_eq!(c.state().await.session_id, Some(7));
    if overlap {
        let pending = c.submit_join(1).await.unwrap();
        c.move_user_to_channel(99, 1).await.unwrap();
        assert_eq!(
            pending.wait(Duration::from_secs(2)).await,
            mumblers::JoinOutcome::Observed
        );
    }
    c.close().await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn ruling_late_sync() {
    ruling_sync_case(false).await;
}
#[tokio::test]
async fn ruling_ambiguous_move() {
    ruling_sync_case(true).await;
}

#[tokio::test]
async fn ruling_moderator_denial() {
    use mumblers::server::{ChannelConfig, PermissionRule, ServerConfig, MOVE};
    let cfg = ServerConfig {
        channels: vec![ChannelConfig {
            name: "Full".into(),
            parent: None,
            position: None,
            noenter: Some(true),
            max_users: None,
            silent: None,
            description: None,
        }],
        permissions: ["Root", "Full"]
            .map(|channel| PermissionRule {
                channel: channel.into(),
                allow: MOVE,
                ..Default::default()
            })
            .into(),
        ..Default::default()
    };
    let (port, _) = common::start_server_with_config(cfg).await;
    let a = common::voice_peer(port, "operator").await;
    let b = common::voice_peer(port, "subject").await;
    let id = b.state().await.session_id.unwrap();
    let mut events = a.subscribe_events();
    a.move_user_to_channel(id, 1).await.unwrap();
    let denial = common::wait_for_event(&mut events, Duration::from_secs(2), |e| {
        matches!(e, MumbleEvent::PermissionDenied(_))
    })
    .await
    .unwrap();
    assert!(
        matches!(&denial,MumbleEvent::PermissionDenied(d) if d.session==Some(id)&&d.permission==Some(4)),
        "{denial:?}"
    );
}

#[tokio::test]
async fn observed_join_and_server_refusal() {
    use mumblers::{
        server::{ChannelConfig, ServerConfig},
        JoinOutcome,
    };
    let cfg = ServerConfig {
        channels: ["Open", "Blocked"]
            .map(|name| ChannelConfig {
                name: name.into(),
                parent: None,
                noenter: Some(name == "Blocked"),
                max_users: None,
                silent: None,
                position: None,
                description: None,
            })
            .into(),
        ..Default::default()
    };
    let (port, _) = common::start_server_with_config(cfg).await;
    let alice = common::voice_peer(port, "Alice").await;
    let limit = Duration::from_secs(2);
    assert_eq!(
        alice.submit_join(1).await.unwrap().wait(limit).await,
        JoinOutcome::Observed
    );
    assert!(
        matches!(alice.submit_join(2).await.unwrap().wait(limit).await,JoinOutcome::Refused(d) if d.channel_id==Some(2)&&d.permission==Some(4))
    );
    let state = alice.state().await;
    assert_eq!(state.user_channel(state.session_id.unwrap()), Some(1));
    let mut events = alice.subscribe_events();
    alice
        .send_private_message(u32::MAX, "unknown recipient".into())
        .await
        .expect("local submission only");
    common::wait_for_event(&mut events, limit, |e| {
        matches!(e, MumbleEvent::PermissionDenied(_))
    })
    .await
    .expect("denial remains independent of submission");
}
#[tokio::test]
async fn reused_session_after_self_removal() {
    use mumblers::{
        messages::{read_envelope, write_message},
        proto::mumble::UserRemove,
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut c = MumbleConnection::new(
        ConnectionConfig::builder("127.0.0.1")
            .port(listener.local_addr().unwrap().port())
            .accept_invalid_certs(true)
            .build(),
    );
    let peer = tokio::spawn(async move {
        for i in 0..3 {
            let mut io = TlsAcceptor::from(common::make_tls())
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            for _ in 0..2 {
                read_envelope(&mut io).await.unwrap();
            }
            write_message(
                &mut io,
                &MumbleMessage::Version(Version {
                    release: Some(format!("fixture{i}")),
                    version_v1: Some(0x105ff),
                    ..Default::default()
                }),
            )
            .await
            .unwrap();
            for m in common::minimal_roster(7) {
                write_message(&mut io, &m).await.unwrap();
            }
            if i == 0 {
                write_message(
                    &mut io,
                    &MumbleMessage::UserState(UserState {
                        session: Some(99),
                        name: Some("old".into()),
                        ..Default::default()
                    }),
                )
                .await
                .unwrap();
            }
            write_message(
                &mut io,
                &MumbleMessage::ServerSync(ServerSync {
                    session: Some(7),
                    ..Default::default()
                }),
            )
            .await
            .unwrap();
            if i < 2 {
                write_message(
                    &mut io,
                    &MumbleMessage::UserRemove(UserRemove {
                        session: 7,
                        actor: Some(99),
                        ban: Some(i == 1),
                        reason: Some("removed".into()),
                    }),
                )
                .await
                .unwrap();
            }
            while read_envelope(&mut io).await.is_ok() {}
        }
    });
    let mut events = c.subscribe_events();
    #[cfg(feature = "audio")]
    let old = c.audio_playback().unwrap();
    c.connect().await.unwrap();
    for i in 0..2 {
        tokio::time::timeout(Duration::from_secs(2), async {
            while c.state().await.is_connected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("self removal did not end session");
        assert!(c.state().await.users.is_empty());
        assert!(c.send_ping().await.is_err());
        let limit = Duration::from_secs(2);
        common::wait_for_event(&mut events,limit,|e|matches!(e,MumbleEvent::UserRemove(r) if r.actor==Some(99)&&r.session==7&&r.ban==Some(i==1)&&r.reason.as_deref()==Some("removed"))).await.unwrap();
        common::wait_for_event(&mut events,limit,|e|matches!(e,MumbleEvent::Disconnected{reason} if reason==if i==0{"kicked"}else{"banned"})).await.unwrap();
        c.reconnect().await.unwrap();
        assert!(matches!(
            events.recv().await,
            Err(broadcast::error::RecvError::Closed)
        ));
        events = c.subscribe_events();
        #[cfg(feature = "audio")]
        assert!(!Arc::ptr_eq(&old, &c.audio_playback().unwrap()));
        assert_eq!(
            c.server_version().unwrap().release.as_deref(),
            Some(if i == 0 { "fixture1" } else { "fixture2" })
        );
    }
    assert_eq!(c.state().await.users.len(), 1);
    c.close().await.unwrap();
    assert!(
        matches!(events.recv().await.unwrap(),MumbleEvent::Disconnected{reason} if reason=="local close")
    );
    c.close().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), peer)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn local_close_is_final_before_failed_retry() {
    let server = mumblers::server::MumbleServer::new(
        mumblers::server::ServerConfig {
            bind_port: 0,
            udp_bind_port: 0,
            ..Default::default()
        },
        common::make_tls(),
    )
    .serve()
    .await
    .unwrap();
    let port = server.local_addr().port();
    let mut a = common::voice_peer(port, "Alice").await;
    let b = common::voice_peer(port, "Bob").await;
    let mut events = b.subscribe_events();
    let id = a.state().await.session_id.unwrap();
    a.close().await.unwrap();
    assert!(a.state().await.users.is_empty());
    assert!(a.server_version().is_none());
    common::wait_for_event(
        &mut events,
        Duration::from_secs(2),
        |e| matches!(e,MumbleEvent::UserRemove(r) if r.session==id),
    )
    .await
    .unwrap();
    server.shutdown();
    common::wait_for_event(&mut events, Duration::from_secs(2), |e| {
        matches!(e, MumbleEvent::Disconnected { .. })
    })
    .await
    .unwrap();
    assert!(a.reconnect().await.is_err());
    assert!(a.state().await.session_id.is_none());
    assert!(a.server_version().is_none());
}
