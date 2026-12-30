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
    let (der, key) = test_cert("localhost");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![der], key)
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

#[tokio::test]
async fn deadline_includes_stalled_tls_and_releases_socket() {
    use tokio::io::AsyncReadExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cfg = ConnectionConfig::builder("127.0.0.1")
        .port(listener.local_addr().unwrap().port())
        .connect_timeout(Duration::from_millis(300))
        .build();
    let peer = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0; 1024];
        assert!(socket.read(&mut buf).await.unwrap() > 0);
        while socket.read(&mut buf).await.unwrap() != 0 {}
    });
    let mut client = MumbleConnection::new(cfg);
    let result = tokio::time::timeout(Duration::from_secs(2), client.connect())
        .await
        .expect("TLS exceeded connection deadline");
    assert!(matches!(result, Err(mumblers::MumbleError::Timeout(_))));
    assert!(!client.state().await.is_connected);
    tokio::time::timeout(Duration::from_secs(1), peer)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn default_trust_rejects_ephemeral_authority() {
    let (port, _server) = start_server().await;
    let cfg = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .tls_server_name("localhost")
        .build();
    let mut client = MumbleConnection::new(cfg);
    assert!(matches!(
        client.connect().await,
        Err(mumblers::MumbleError::Tls(_))
    ));
    assert!(!client.state().await.is_connected);
}

use tokio_rustls::rustls::{
    self,
    pki_types::{CertificateDer, PrivateKeyDer},
};

fn test_cert(name: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let cert = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
    (
        cert.serialize_der().unwrap().into(),
        PrivateKeyDer::Pkcs8(cert.serialize_private_key_der().into()),
    )
}

#[tokio::test]
async fn verified_control_only_client_certificate_policy() {
    use mumblers::server::{MumbleServer, ServerConfig};
    for required in [false, true] {
        let (server_cert, key) = test_cert("localhost");
        let (client_cert, client_key) = test_cert("client.test");
        let mut roots = rustls::RootCertStore::empty();
        roots.add(client_cert.clone()).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder(roots.into());
        let policy = if required {
            verifier
        } else {
            verifier.allow_unauthenticated()
        };
        let tls = rustls::ServerConfig::builder()
            .with_client_cert_verifier(policy.build().unwrap())
            .with_single_cert(vec![server_cert.clone()], key)
            .unwrap();
        let handle = MumbleServer::new(
            ServerConfig {
                bind_port: 0,
                udp_bind_port: 0,
                ..Default::default()
            },
            tls.into(),
        )
        .serve()
        .await
        .unwrap();
        let cfg = ConnectionConfig::builder("127.0.0.1")
            .port(handle.local_addr().port())
            .tls_server_name("localhost")
            .trust_roots(vec![server_cert])
            .enable_udp(false);
        let mut wrong = MumbleConnection::new(cfg.clone().tls_server_name("wrong.test").build());
        assert!(matches!(
            wrong.connect().await,
            Err(mumblers::MumbleError::Tls(
                rustls::Error::InvalidCertificate(
                    rustls::CertificateError::NotValidForNameContext { .. }
                )
            ))
        ));
        let mut anonymous = MumbleConnection::new(cfg.clone().username("anonymous").build());
        if required {
            assert!(matches!(
                anonymous.connect().await,
                Err(mumblers::MumbleError::Tls(_))
            ));
            assert!(!anonymous.state().await.is_connected);
        } else {
            anonymous.connect().await.unwrap();
            assert!(anonymous.state().await.is_connected);
        }
        let mut identified = MumbleConnection::new(
            cfg.username("identified")
                .client_identity(vec![client_cert], client_key)
                .build(),
        );
        identified.connect().await.unwrap();
        assert!(identified.state().await.session_id.is_some());
    }
}

#[tokio::test]
async fn incomplete_sync_cannot_extend_deadline() {
    use mumblers::{
        messages::{read_envelope, write_message, MumbleMessage},
        proto::mumble::Version,
    };
    for progress in [false, true] {
        let (cert, key) = test_cert("localhost");
        let tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut c = MumbleConnection::new(
            ConnectionConfig::builder("127.0.0.1")
                .port(listener.local_addr().unwrap().port())
                .tls_server_name("localhost")
                .trust_roots(vec![cert])
                .connect_timeout(Duration::from_millis(400))
                .build(),
        );
        let peer = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut io = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(tls))
                .accept(socket)
                .await
                .unwrap();
            for _ in 0..2 {
                read_envelope(&mut io).await.unwrap();
            }
            let v = MumbleMessage::Version(Version {
                version_v1: Some(0x105ff),
                ..Default::default()
            });
            write_message(&mut io, &v).await.unwrap();
            if progress {
                for _ in 0..20 {
                    sleep(Duration::from_millis(50)).await;
                    if write_message(&mut io, &v).await.is_err() {
                        return;
                    }
                }
            }
            assert!(read_envelope(&mut io).await.is_err());
        });
        let mut events = c.subscribe_events();
        let result = tokio::time::timeout(Duration::from_millis(850), c.connect())
            .await
            .expect("per-frame deadlines extended attempt");
        assert!(matches!(result, Err(mumblers::MumbleError::Timeout(_))));
        assert!(matches!(
            events.try_recv(),
            Ok(mumblers::MumbleEvent::Version(_))
        ));
        assert!(c.server_version().is_none());
        assert!(!c.state().await.is_connected);
        tokio::time::timeout(Duration::from_secs(1), peer)
            .await
            .unwrap()
            .unwrap();
    }
}

struct AdmissionFixture {
    handle: mumblers::server::ShutdownHandle,
    root: CertificateDer<'static>,
}
impl AdmissionFixture {
    async fn start(mut cfg: mumblers::server::ServerConfig) -> Self {
        let (root, key) = test_cert("localhost");
        let tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![root.clone()], key)
            .unwrap();
        cfg.bind_port = 0;
        cfg.udp_bind_port = 0;
        let handle = mumblers::server::MumbleServer::new(cfg, tls.into())
            .serve()
            .await
            .unwrap();
        Self { handle, root }
    }
    fn client(&self, name: &str) -> MumbleConnection {
        MumbleConnection::new(
            ConnectionConfig::builder("127.0.0.1")
                .port(self.handle.local_addr().port())
                .tls_server_name("localhost")
                .trust_roots(vec![self.root.clone()])
                .username(name)
                .build(),
        )
    }
    async fn tcp(&self, ip: u8) -> tokio::net::TcpStream {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(([127, 0, 0, ip], 0).into()).unwrap();
        socket.connect(self.handle.local_addr()).await.unwrap()
    }
    async fn pending(&self, ip: u8) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.root.clone()).unwrap();
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ));
        let mut io = connector
            .connect("localhost".try_into().unwrap(), self.tcp(ip).await)
            .await
            .unwrap();
        let version = mumblers::messages::read_envelope(&mut io).await.unwrap();
        assert_eq!(version.kind.as_id(), 0);
        io
    }
}
async fn closed(mut io: impl tokio::io::AsyncRead + Unpin) {
    use tokio::io::AsyncReadExt;
    let mut buf = [0];
    let result = tokio::time::timeout(Duration::from_secs(2), io.read(&mut buf))
        .await
        .expect("connection still occupying slot");
    assert!(matches!(result, Ok(0) | Err(_)));
}
#[tokio::test]
async fn pending_boundaries_and_active_service() {
    let fixture = AdmissionFixture::start(Default::default()).await;
    let mut active = fixture.client("active");
    active.connect().await.unwrap();
    let mut events = active.subscribe_events();
    let mut pending = Vec::new();
    for ip in 1..=8 {
        for _ in 0..8 {
            pending.push(fixture.pending(ip).await);
        }
        if ip == 1 {
            closed(fixture.tcp(ip).await).await;
        }
    }
    closed(fixture.tcp(9).await).await;
    active.send_ping().await.unwrap();
    common::wait_for_event(&mut events, Duration::from_secs(2), |e| {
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
    drop(pending);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if fixture.client("later").connect().await.is_ok() {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn handshake_slots_expire_and_release() {
    let cfg = mumblers::server::ServerConfig::default();
    assert_eq!(
        (
            cfg.handshake_timeout_secs,
            cfg.max_pending,
            cfg.max_pending_per_ip
        ),
        (30, 64, 8)
    );
    let fixture = AdmissionFixture::start(mumblers::server::ServerConfig {
        handshake_timeout_secs: 1,
        max_pending: 1,
        max_pending_per_ip: 1,
        ..cfg
    })
    .await;
    closed(fixture.tcp(1).await).await;
    let tls = fixture.pending(1).await;
    closed(fixture.tcp(2).await).await;
    closed(tls).await;
    let mut active = fixture.client("active");
    active.connect().await.unwrap();
    assert!(matches!(
        fixture.client("active").connect().await,
        Err(mumblers::MumbleError::Rejected { code: Some(5), .. })
    ));
    fixture.client("other").connect().await.unwrap();
}

#[tokio::test]
async fn wire_guest_and_refusals_close_before_sync() {
    use mumblers::{
        messages::{read_envelope, write_message, MumbleMessage as Msg},
        proto::mumble::{reject::RejectType as Code, Authenticate, Version},
    };
    for allow in [true, false] {
        let accepted = format!("{:x}", rand::random::<u128>());
        let rejected = format!("{:x}", rand::random::<u128>());
        let fixture = AdmissionFixture::start(mumblers::server::ServerConfig {
            password: Some(accepted.clone()),
            allow_anonymous: Some(allow),
            max_users: Some(2),
            ..Default::default()
        })
        .await;
        let mut admitted = Vec::new();
        for (name, password, kind, refusal) in [
            (Some("first"), None, 0, Some(Code::WrongServerPw)),
            (
                Some("first"),
                Some(rejected.as_str()),
                1,
                Some(Code::WrongServerPw),
            ),
            (Some("Guest2"), Some(accepted.as_str()), 0, None),
            (
                Some("gUEST2"),
                Some(accepted.as_str()),
                1,
                Some(Code::UsernameInUse),
            ),
            (
                None,
                Some(accepted.as_str()),
                1,
                if allow {
                    None
                } else {
                    Some(Code::InvalidUsername)
                },
            ),
            (
                Some("last"),
                Some(accepted.as_str()),
                99,
                allow.then_some(Code::ServerFull),
            ),
        ] {
            let mut io = fixture.pending(1).await;
            write_message(
                &mut io,
                &Msg::Version(Version {
                    version_v1: Some(0x105ff),
                    ..Default::default()
                }),
            )
            .await
            .unwrap();
            write_message(
                &mut io,
                &Msg::Authenticate(Authenticate {
                    username: name.map(str::to_string),
                    password: password.map(str::to_string),
                    client_type: Some(kind),
                    opus: Some(true),
                    ..Default::default()
                }),
            )
            .await
            .unwrap();
            if let Some(reason) = refusal {
                let reply = Msg::try_from(read_envelope(&mut io).await.unwrap()).unwrap();
                assert!(
                    matches!(reply,Msg::Reject(r) if r.r#type==Some(reason as i32) && r.reason.is_some()),
                    "missing typed {reason:?}"
                );
                closed(io).await;
                continue;
            }
            let mut own = None;
            loop {
                match Msg::try_from(read_envelope(&mut io).await.unwrap()).unwrap() {
                    Msg::UserState(u) => own = u.name,
                    Msg::ServerSync(_) => break,
                    Msg::Reject(_) => panic!("unexpected refusal"),
                    _ => {}
                }
            }
            if name.is_none() {
                let allocated = own.unwrap();
                assert!(
                    allocated.starts_with("Guest") && !allocated.eq_ignore_ascii_case("Guest2")
                );
            }
            admitted.push(io);
        }
    }
}

#[tokio::test]
async fn preserves_future_rejection_code_and_reason() {
    use mumblers::messages::{read_envelope, write_message, MumbleMessage};
    let (cert, key) = test_cert("localhost");
    let tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = MumbleConnection::new(
        ConnectionConfig::builder("127.0.0.1")
            .port(listener.local_addr().unwrap().port())
            .tls_server_name("localhost")
            .trust_roots(vec![cert])
            .build(),
    );
    let peer = tokio::spawn(async move {
        let mut io = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(tls))
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        read_envelope(&mut io).await.unwrap();
        let MumbleMessage::Authenticate(auth) =
            MumbleMessage::try_from(read_envelope(&mut io).await.unwrap()).unwrap()
        else {
            panic!("expected Authenticate")
        };
        assert!(auth.password.is_none());
        write_message(
            &mut io,
            &MumbleMessage::Reject(mumblers::proto::mumble::Reject {
                r#type: Some(321),
                reason: Some("try later".into()),
            }),
        )
        .await
        .unwrap();
    });
    assert!(
        matches!(client.connect().await,Err(mumblers::MumbleError::Rejected{code:Some(321),reason}) if reason=="try later")
    );
    peer.await.unwrap();
}
