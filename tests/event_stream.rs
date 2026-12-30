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

    // Receive ServerSync event
    let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(event, MumbleEvent::ServerSync(_)));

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

    // Move user to channel 2 - just test that it doesn't error
    connection.move_user_to_channel(1, 2).await.unwrap();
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
