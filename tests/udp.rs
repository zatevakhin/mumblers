use mumblers::connection::MumbleEvent;
use mumblers::proto::mumble_udp::{Audio, Ping};
use prost::Message;

#[test]
fn test_udp_ping_encoding_decoding() {
    let original_ping = Ping {
        timestamp: 1234567890,
        ..Default::default()
    };

    let mut payload = original_ping.encode_to_vec();
    let mut data = vec![1u8]; // MSG_TYPE_PING
    data.append(&mut payload);

    let decoded_ping = Ping::decode(&data[1..]).unwrap();
    assert_eq!(original_ping.timestamp, decoded_ping.timestamp);
}

#[tokio::test]
async fn discovery_correlates_endpoint_type_and_timestamp() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = peer.local_addr().unwrap();
    let responder = async {
        let mut buf = [0; 128];
        let (n, from) = peer.recv_from(&mut buf).await.unwrap();
        assert_eq!(buf[0], 1);
        let q = Ping::decode(&buf[1..n]).unwrap();
        assert!(q.request_extended_information);
        assert_eq!(q.timestamp, 0);
        let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for (src, tag, timestamp, user_count) in [
            (&other, 1, 0, 9),
            (&peer, 0, 0, 8),
            (&peer, 1, 1, 7),
            (&peer, 1, 0, 6),
        ] {
            let mut out = vec![tag];
            Ping {
                timestamp,
                user_count,
                server_version_v2: 1 << 48,
                ..Default::default()
            }
            .encode(&mut out)
            .unwrap();
            src.send_to(&out, from).await.unwrap();
        }
    };
    let (result, ()) = tokio::join!(mumblers::discover(addr, 0, WAIT), responder);
    assert_eq!(result.unwrap().user_count, 6);
    let (port, _server) = common::start_server_with_config(mumblers::server::ServerConfig {
        discovery: false,
        ..Default::default()
    })
    .await;
    assert_eq!(
        mumblers::discover(([127, 0, 0, 1], port).into(), 7, Duration::from_millis(150))
            .await
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::TimedOut
    );
}

#[test]
fn test_udp_audio_encoding_decoding() {
    let original_audio = Audio {
        sender_session: 1,
        frame_number: 100,
        opus_data: vec![0xFF; 100],
        ..Default::default()
    };

    let mut payload = original_audio.encode_to_vec();
    let mut data = vec![0u8]; // MSG_TYPE_AUDIO
    data.append(&mut payload);

    let decoded_audio = Audio::decode(&data[1..]).unwrap();
    assert_eq!(original_audio.sender_session, decoded_audio.sender_session);
    assert_eq!(original_audio.frame_number, decoded_audio.frame_number);
    assert_eq!(original_audio.opus_data, decoded_audio.opus_data);
}

#[test]
fn test_udp_invalid_type() {
    let data = [99u8, 0x01, 0x02]; // Unknown type
    let result = Ping::decode(&data[1..]);
    assert!(result.is_err());
}

#[tokio::test]
async fn test_udp_loopback_integration() {
    use tokio::net::UdpSocket;
    use tokio::sync::broadcast;

    let (_event_tx, _event_rx) = broadcast::channel::<MumbleEvent>(10);

    // Bind two sockets for loopback
    let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_socket.local_addr().unwrap();

    // Spawn server task to echo packets
    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((len, addr)) = server_socket.recv_from(&mut buf).await {
            if server_socket.send_to(&buf[..len], addr).await.is_err() {
                break;
            }
        }
    });

    // Send a test packet
    let test_data = b"hello udp";
    client_socket.send_to(test_data, server_addr).await.unwrap();

    // Receive echoed packet
    let mut buf = [0u8; 2048];
    let (len, _) = client_socket.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..len], test_data);

    server_task.abort();
}

mod common;
use mumblers::{
    crypto::ocb2::CryptStateOcb2,
    messages::{read_envelope, write_message, MumbleMessage},
    proto::mumble::{CodecVersion, CryptSetup, ServerSync, Version},
    ConnectionConfig, MumbleConnection,
};
use tokio::{
    net::{TcpListener, UdpSocket},
    time::{timeout, Duration},
};
type Peer = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
const WAIT: Duration = Duration::from_secs(3);
async fn fixture(host: &str) -> (MumbleConnection, Peer, UdpSocket, CryptSetup) {
    let listener = TcpListener::bind((host, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let socket = UdpSocket::bind(addr).await.unwrap();
    let mut client = MumbleConnection::new(
        ConnectionConfig::builder(host)
            .port(addr.port())
            .enable_udp(true)
            .accept_invalid_certs(true)
            .build(),
    );
    let setup = CryptSetup {
        key: Some(rand::random::<[u8; 16]>().to_vec()),
        client_nonce: Some(vec![22; 16]),
        server_nonce: Some(vec![33; 16]),
    };
    let serve = async {
        let mut io = tokio_rustls::TlsAcceptor::from(common::make_tls())
            .accept(listener.accept().await.unwrap().0)
            .await
            .unwrap();
        for _ in 0..2 {
            read_envelope(&mut io).await.unwrap();
        }
        for msg in [
            MumbleMessage::Version(Version {
                version_v1: Some(0x105ff),
                ..Default::default()
            }),
            MumbleMessage::CodecVersion(CodecVersion {
                opus: Some(true),
                ..Default::default()
            }),
            MumbleMessage::CryptSetup(setup.clone()),
            common::minimal_roster(7)[0].clone(),
            common::minimal_roster(7)[1].clone(),
            MumbleMessage::ServerSync(ServerSync {
                session: Some(7),
                ..Default::default()
            }),
        ] {
            write_message(&mut io, &msg).await.unwrap();
        }
        io
    };
    let (result, io) = tokio::join!(client.connect(), serve);
    result.unwrap();
    (client, io, socket, setup)
}
async fn setup_reply(io: &mut Peer) -> CryptSetup {
    timeout(WAIT, async {
        loop {
            if let MumbleMessage::CryptSetup(setup) =
                MumbleMessage::try_from(read_envelope(io).await.unwrap()).unwrap()
            {
                return setup;
            }
        }
    })
    .await
    .unwrap()
}
async fn probe(socket: &UdpSocket, crypt: &mut CryptStateOcb2) -> (Vec<u8>, std::net::SocketAddr) {
    let mut buf = [0; 1024];
    let (n, from) = timeout(WAIT, socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let plain = crypt.decrypt(&buf[..n]).unwrap();
    assert_eq!(plain[0], 1);
    (plain, from)
}
#[tokio::test]
async fn client_setup_lifecycle() {
    let (client, mut io, socket, setup) = fixture("127.0.0.1").await;
    let mut crypt = CryptStateOcb2::new();
    let key: [u8; 16] = setup.key.as_deref().unwrap().try_into().unwrap();
    crypt.set_key(&key, &[33; 16], &[22; 16]);
    let (_, from) = probe(&socket, &mut crypt).await;
    assert!(
        timeout(Duration::from_millis(100), setup_reply(&mut io))
            .await
            .is_err(),
        "unsolicited setup"
    );
    // Drain every outbound probe while waiting out the five-second stale interval.
    let until = tokio::time::Instant::now() + Duration::from_millis(5250);
    let mut buf = [0; 1024];
    while let Ok(Ok((n, _))) = tokio::time::timeout_at(until, socket.recv_from(&mut buf)).await {
        crypt.decrypt(&buf[..n]).unwrap();
    }
    for _ in 0..3 {
        socket.send_to(&[0; 8], from).await.unwrap();
    }
    assert_eq!(setup_reply(&mut io).await, CryptSetup::default());
    assert!(timeout(Duration::from_millis(100), setup_reply(&mut io))
        .await
        .is_err());
    for update in [
        setup.clone(),
        CryptSetup {
            key: Some(vec![1]),
            server_nonce: Some(vec![8; 16]),
            ..setup.clone()
        },
        CryptSetup {
            server_nonce: Some(vec![44; 16]),
            ..Default::default()
        },
        CryptSetup::default(),
    ] {
        write_message(&mut io, &MumbleMessage::CryptSetup(update))
            .await
            .unwrap();
    }
    let reply = setup_reply(&mut io).await;
    assert!(reply.key.is_none() && reply.server_nonce.is_none());
    assert!(reply.client_nonce.as_deref() == Some(&crypt.decrypt_iv()[..]));
    assert!(client.state().await.udp.unwrap().server_nonce == [44; 16]);
    let next_key = rand::random::<[u8; 16]>();
    let replacement = CryptSetup {
        key: Some(next_key.to_vec()),
        ..setup
    };
    write_message(&mut io, &MumbleMessage::CryptSetup(replacement))
        .await
        .unwrap();
    crypt.set_key(&next_key, &[33; 16], &[22; 16]);
    let (ping, from) = probe(&socket, &mut crypt).await;
    let mut events = client.subscribe_events();
    socket
        .send_to(&crypt.encrypt(&ping).unwrap(), from)
        .await
        .unwrap();
    common::wait_for_event(&mut events, WAIT, |e| matches!(e, MumbleEvent::UdpPing(_)))
        .await
        .unwrap();
}
#[tokio::test]
async fn only_current_authenticated_echo_establishes_readiness() {
    for host in ["127.0.0.1", "::1"] {
        let (client, mut io, socket, setup) = fixture(host).await;
        let mut crypt = CryptStateOcb2::new();
        let key: [u8; 16] = setup.key.as_deref().unwrap().try_into().unwrap();
        crypt.set_key(&key, &[33; 16], &[22; 16]);
        let (old, from) = probe(&socket, &mut crypt).await;
        assert!(matches!(
            client
                .wait_for_udp_ready(Some(Duration::from_millis(100)))
                .await,
            Err(mumblers::MumbleError::Timeout(_))
        ));
        assert!(client.state().await.udp_local);
        let (fresh, _) = probe(&socket, &mut crypt).await;
        write_message(&mut io, &MumbleMessage::UdpTunnel(fresh.clone()))
            .await
            .unwrap();
        socket
            .send_to(&crypt.encrypt(&old).unwrap(), from)
            .await
            .unwrap();
        assert!(client
            .wait_for_udp_ready(Some(Duration::from_millis(100)))
            .await
            .is_err());
        socket
            .send_to(&crypt.encrypt(&fresh).unwrap(), from)
            .await
            .unwrap();
        client.wait_for_udp_ready(Some(WAIT)).await.unwrap();
        let state = client.state().await;
        assert_eq!(state.received_voice_route, None);
        assert_eq!(state.voice_route(), Some(mumblers::state::VoiceRoute::Udp));
    }
}
