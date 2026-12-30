use mumblers::audio::{AudioHeader, VoicePacket};
mod common;

use common::{init_tracing, start_server_with_config, voice_peer, wait_for_event};
use mumblers::messages::MumbleMessage;
use mumblers::proto::mumble::ServerSync;
use mumblers::proto::mumble_udp;
use mumblers::server::{ChannelConfig, ServerConfig};
use mumblers::{ConnectionConfig, MumbleConnection, MumbleEvent};
use prost::Message;
use std::collections::HashSet;
use tokio::time::{sleep, Duration};

async fn start_server() -> (u16, tokio::task::JoinHandle<()>) {
    let cfg = ServerConfig {
        default_channel: "Lobby".to_string(),
        channels: vec![ChannelConfig {
            name: "Lobby".to_string(),
            parent: Some("Root".to_string()),
            description: None,
            position: Some(1),
            max_users: None,
            noenter: None,
            silent: None,
        }],
        ..Default::default()
    };
    start_server_with_config(cfg).await
}

async fn connect_pair() -> (MumbleConnection, MumbleConnection, u32, u32) {
    let (port, _handle) = start_server().await;
    sleep(Duration::from_millis(200)).await;

    let cfg_a = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("alice")
        .accept_invalid_certs(true)
        .enable_udp(true)
        .build();
    let mut alice = MumbleConnection::new(cfg_a);
    let mut alice_events = alice.subscribe_events();

    let cfg_b = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("bob")
        .accept_invalid_certs(true)
        .enable_udp(true)
        .build();
    let mut bob = MumbleConnection::new(cfg_b);
    let mut bob_events = bob.subscribe_events();

    alice.connect().await.expect("alice should connect");
    bob.connect().await.expect("bob should connect");

    // Allow handshake to settle
    sleep(Duration::from_millis(500)).await;

    // Wait for ServerSync on both clients
    let alice_session = alice.state().await.session_id.expect("alice session");
    let bob_session = bob.state().await.session_id.expect("bob session");

    assert!(
        wait_for_event(&mut alice_events, Duration::from_secs(5), |ev| matches!(
            ev,
            MumbleEvent::ServerSync(ServerSync {
                session: Some(id),
                ..
            }) if *id == alice_session
        ))
        .await
        .is_some(),
        "alice should receive ServerSync"
    );
    assert!(
        wait_for_event(&mut bob_events, Duration::from_secs(5), |ev| matches!(
            ev,
            MumbleEvent::ServerSync(ServerSync {
                session: Some(id),
                ..
            }) if *id == bob_session
        ))
        .await
        .is_some(),
        "bob should receive ServerSync"
    );

    alice
        .wait_for_udp_ready(Some(Duration::from_secs(5)))
        .await
        .expect("alice udp ready");
    bob.wait_for_udp_ready(Some(Duration::from_secs(5)))
        .await
        .expect("bob udp ready");

    // Drain remaining events
    // Prime UDP pairing for both clients so routing succeeds immediately.
    (alice, bob, alice_session, bob_session)
}

async fn connect_pair_custom(
    enable_udp_a: bool,
    enable_udp_b: bool,
) -> (MumbleConnection, MumbleConnection, u32, u32) {
    let (port, _handle) = start_server().await;
    sleep(Duration::from_millis(200)).await;

    let cfg_a = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("alice")
        .accept_invalid_certs(true)
        .enable_udp(enable_udp_a)
        .build();
    let mut alice = MumbleConnection::new(cfg_a);
    let mut alice_events = alice.subscribe_events();

    let cfg_b = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("bob")
        .accept_invalid_certs(true)
        .enable_udp(enable_udp_b)
        .build();
    let mut bob = MumbleConnection::new(cfg_b);
    let mut bob_events = bob.subscribe_events();

    alice.connect().await.expect("alice should connect");
    bob.connect().await.expect("bob should connect");

    sleep(Duration::from_millis(500)).await;

    let alice_session = alice.state().await.session_id.expect("alice session");
    let bob_session = bob.state().await.session_id.expect("bob session");

    assert!(
        wait_for_event(&mut alice_events, Duration::from_secs(5), |ev| matches!(
            ev,
            MumbleEvent::ServerSync(ServerSync { session: Some(id), .. }) if *id == alice_session
        ))
        .await
        .is_some(),
        "alice should receive ServerSync"
    );
    assert!(
        wait_for_event(&mut bob_events, Duration::from_secs(5), |ev| matches!(
            ev,
            MumbleEvent::ServerSync(ServerSync { session: Some(id), .. }) if *id == bob_session
        ))
        .await
        .is_some(),
        "bob should receive ServerSync"
    );

    if enable_udp_a {
        alice
            .wait_for_udp_ready(Some(Duration::from_secs(5)))
            .await
            .expect("alice udp ready");
    }
    if enable_udp_b {
        bob.wait_for_udp_ready(Some(Duration::from_secs(5)))
            .await
            .expect("bob udp ready");
    }

    (alice, bob, alice_session, bob_session)
}

async fn connect_single() -> (MumbleConnection, u32) {
    let (port, _handle) = start_server().await;
    sleep(Duration::from_millis(200)).await;

    let cfg = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("alice")
        .accept_invalid_certs(true)
        .enable_udp(true)
        .build();
    let mut alice = MumbleConnection::new(cfg);
    let mut alice_events = alice.subscribe_events();

    alice.connect().await.expect("alice should connect");
    sleep(Duration::from_millis(500)).await;

    let alice_session = alice.state().await.session_id.expect("alice session");
    assert!(
        wait_for_event(&mut alice_events, Duration::from_secs(5), |ev| matches!(
            ev,
            MumbleEvent::ServerSync(ServerSync {
                session: Some(id),
                ..
            }) if *id == alice_session
        ))
        .await
        .is_some(),
        "alice should receive ServerSync"
    );

    alice
        .wait_for_udp_ready(Some(Duration::from_secs(5)))
        .await
        .expect("alice udp ready");

    // Give the connection loop a moment to start the UDP tunnel.
    sleep(Duration::from_millis(200)).await;

    (alice, alice_session)
}

#[tokio::test]
async fn voice_roundtrip() {
    init_tracing();

    let (alice, bob, alice_session, _) = connect_pair().await;

    let mut bob_rx = bob.subscribe_events();
    while bob_rx.try_recv().is_ok() {}

    // Prime Bob's UDP pairing by sending a silent frame.
    let primer = VoicePacket {
        header: AudioHeader::Target(0),
        sender_session: None,
        frame_number: 0,
        opus_data: vec![0],
        positional_data: None,
        volume_adjustment: None,
        is_terminator: false,
    };
    bob.send_audio(primer)
        .await
        .expect("bob sends priming audio");
    sleep(Duration::from_millis(50)).await;
    while bob_rx.try_recv().is_ok() {}

    let packet = VoicePacket {
        header: AudioHeader::Target(0),
        sender_session: None,
        frame_number: 1,
        opus_data: vec![1, 2, 3, 4],
        positional_data: None,
        volume_adjustment: None,
        is_terminator: false,
    };

    alice
        .send_audio(packet.clone())
        .await
        .expect("alice sends audio");

    let audio_ev = wait_for_event(&mut bob_rx, Duration::from_secs(5), |ev| {
        matches!(ev, MumbleEvent::UdpAudio(_))
    })
    .await
    .expect("bob should observe udp audio");

    match audio_ev {
        MumbleEvent::UdpAudio(recv) => {
            assert_eq!(
                recv.sender_session,
                Some(alice_session),
                "audio should identify alice as sender"
            );
            assert_eq!(recv.frame_number, packet.frame_number);
            assert_eq!(recv.header, AudioHeader::Context(0));
            assert_eq!(recv.opus_data, packet.opus_data);
        }
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn voice_continues_after_many_zero_heavy_frames() {
    init_tracing();

    let (alice, bob, alice_session, _) = connect_pair().await;

    let mut bob_rx = bob.subscribe_events();
    while bob_rx.try_recv().is_ok() {}

    // Bob only needs to send once so the server knows his UDP endpoint.
    bob.send_audio(VoicePacket {
        header: AudioHeader::Target(0),
        sender_session: None,
        frame_number: 0,
        opus_data: vec![0],
        positional_data: None,
        volume_adjustment: None,
        is_terminator: false,
    })
    .await
    .expect("bob sends priming audio");
    sleep(Duration::from_millis(50)).await;
    while bob_rx.try_recv().is_ok() {}

    // These packets serialize with a full zero block immediately before the
    // trailing OCB block. They used to trigger local encryption drops that
    // moved the server out of decrypt range over time.
    let zero_heavy_payload = vec![0; 26];
    for frame in 1..=140u64 {
        alice
            .send_audio(VoicePacket {
                header: AudioHeader::Target(0),
                sender_session: None,
                frame_number: frame,
                opus_data: zero_heavy_payload.clone(),
                positional_data: None,
                volume_adjustment: None,
                is_terminator: false,
            })
            .await
            .expect("alice queues zero-heavy audio");
    }

    let packet = VoicePacket {
        header: AudioHeader::Target(0),
        sender_session: None,
        frame_number: 141,
        opus_data: vec![1, 2, 3, 4],
        positional_data: None,
        volume_adjustment: None,
        is_terminator: false,
    };
    alice
        .send_audio(packet.clone())
        .await
        .expect("alice sends recovery audio");

    let audio_ev = wait_for_event(&mut bob_rx, Duration::from_secs(5), |ev| {
        matches!(ev, MumbleEvent::UdpAudio(pkt) if pkt.sender_session == Some(alice_session) && pkt.frame_number == packet.frame_number)
    })
    .await
    .expect("bob should still observe audio after many zero-heavy frames");

    match audio_ev {
        MumbleEvent::UdpAudio(recv) => {
            assert_eq!(recv.sender_session, Some(alice_session));
            assert_eq!(recv.frame_number, packet.frame_number);
            assert_eq!(recv.header, AudioHeader::Context(0));
            assert_eq!(recv.opus_data, packet.opus_data);
        }
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn voice_out_of_order_delivery() {
    init_tracing();

    let (alice, bob, alice_session, _) = connect_pair().await;

    let mut bob_rx = bob.subscribe_events();
    while bob_rx.try_recv().is_ok() {}

    let primer = VoicePacket {
        header: AudioHeader::Target(0),
        sender_session: None,
        frame_number: 0,
        opus_data: vec![0],
        positional_data: None,
        volume_adjustment: None,
        is_terminator: false,
    };
    bob.send_audio(primer)
        .await
        .expect("bob sends priming audio");
    sleep(Duration::from_millis(50)).await;
    while bob_rx.try_recv().is_ok() {}

    let frames = [(1u64, vec![1u8]), (3u64, vec![3u8]), (2u64, vec![2u8])];

    for (frame, data) in frames.iter().cloned() {
        let packet = VoicePacket {
            header: AudioHeader::Target(0),
            sender_session: None,
            frame_number: frame,
            opus_data: data,
            positional_data: None,
            volume_adjustment: None,
            is_terminator: false,
        };
        alice
            .send_audio(packet)
            .await
            .expect("alice sends audio frame");
        // Small delay to avoid flooding
        sleep(Duration::from_millis(20)).await;
    }

    let mut received_frames = HashSet::new();
    let mut attempts = 0;
    while received_frames.len() < frames.len() && attempts < 10 {
        attempts += 1;
        if let Some(ev) = wait_for_event(&mut bob_rx, Duration::from_secs(2), |ev| {
            matches!(ev, MumbleEvent::UdpAudio(_))
        })
        .await
        {
            if let MumbleEvent::UdpAudio(pkt) = ev {
                assert_eq!(
                    pkt.sender_session,
                    Some(alice_session),
                    "udp audio should come from alice"
                );
                received_frames.insert(pkt.frame_number);
            }
        } else {
            break;
        }
    }

    assert_eq!(
        received_frames.len(),
        frames.len(),
        "bob should eventually observe all voice frames despite reordering"
    );
}

#[tokio::test]
async fn voice_udp_loopback() {
    init_tracing();

    let (alice, alice_session) = connect_single().await;

    let mut alice_rx = alice.subscribe_events();
    while alice_rx.try_recv().is_ok() {}

    // Use server loopback target (0x1f) so a single client can verify send+receive.
    let packet = VoicePacket {
        header: AudioHeader::Target(0x1f),
        sender_session: None,
        frame_number: 42,
        opus_data: vec![9, 8, 7, 6],
        positional_data: None,
        volume_adjustment: None,
        is_terminator: false,
    };

    let mut received: Option<VoicePacket> = None;
    for _ in 0..5 {
        alice
            .send_audio(packet.clone())
            .await
            .expect("alice sends loopback audio");

        if let Some(MumbleEvent::UdpAudio(pkt)) =
            wait_for_event(&mut alice_rx, Duration::from_secs(2), |ev| {
                matches!(ev, MumbleEvent::UdpAudio(_))
            })
            .await
        {
            received = Some(pkt);
            break;
        }

        sleep(Duration::from_millis(50)).await;
    }

    let recv = received.expect("should receive loopback udp audio");
    assert_eq!(recv.sender_session, Some(alice_session));
    assert_eq!(recv.frame_number, packet.frame_number);
    assert_eq!(recv.header, AudioHeader::Context(0));
    assert_eq!(recv.opus_data, packet.opus_data);
}

#[tokio::test]
async fn voice_tcp_tunnel_is_routed() {
    init_tracing();

    let (alice, bob, alice_session, _) = connect_pair_custom(true, false).await;

    let mut bob_rx = bob.subscribe_events();
    while bob_rx.try_recv().is_ok() {}

    let packet = VoicePacket {
        header: AudioHeader::Target(0),
        sender_session: None,
        frame_number: 7,
        opus_data: vec![10, 20, 30],
        positional_data: None,
        volume_adjustment: None,
        is_terminator: false,
    };

    let mut audio: mumble_udp::Audio = packet.clone().into_proto();
    audio.sender_session = 0;
    let mut payload = audio.encode_to_vec();
    payload.insert(0, 0u8); // MSG_TYPE_AUDIO

    // Most real clients tunnel plaintext MumbleUDP frames.
    alice
        .send_message(MumbleMessage::UdpTunnel(payload))
        .await
        .expect("alice sends tcp tunneled voice");

    let audio_ev = wait_for_event(&mut bob_rx, Duration::from_secs(5), |ev| {
        matches!(ev, MumbleEvent::UdpAudio(_))
    })
    .await
    .expect("bob should receive tunneled audio");

    match audio_ev {
        MumbleEvent::UdpAudio(recv) => {
            assert_eq!(recv.sender_session, Some(alice_session));
            assert_eq!(recv.frame_number, packet.frame_number);
            assert_eq!(recv.header, AudioHeader::Context(0));
            assert_eq!(recv.opus_data, packet.opus_data);
        }
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn voice_udp_sender_reaches_tcp_only_receiver() {
    init_tracing();

    let (alice, bob, alice_session, _) = connect_pair_custom(true, false).await;

    let mut bob_rx = bob.subscribe_events();
    while bob_rx.try_recv().is_ok() {}

    // Bob never sends UDP, so the server should tunnel deliveries to him.
    let packet = VoicePacket {
        header: AudioHeader::Target(0),
        sender_session: None,
        frame_number: 9,
        opus_data: vec![1, 1, 2, 3],
        positional_data: None,
        volume_adjustment: None,
        is_terminator: false,
    };

    // Retry in case Alice's UDP tunnel isn't fully established yet.
    for _ in 0..5 {
        alice
            .send_audio(packet.clone())
            .await
            .expect("alice sends udp");
        if let Some(MumbleEvent::UdpAudio(recv)) =
            wait_for_event(&mut bob_rx, Duration::from_secs(1), |ev| {
                matches!(ev, MumbleEvent::UdpAudio(_))
            })
            .await
        {
            assert_eq!(recv.sender_session, Some(alice_session));
            assert_eq!(recv.frame_number, packet.frame_number);
            assert_eq!(recv.header, AudioHeader::Context(0));
            assert_eq!(recv.opus_data, packet.opus_data);
            return;
        }
        sleep(Duration::from_millis(50)).await;
    }

    panic!("bob should receive tunneled audio from udp sender");
}

/// Helper to connect three clients (alice, bob, carol) all in the same default channel.
async fn connect_trio() -> (
    MumbleConnection,
    MumbleConnection,
    MumbleConnection,
    u32,
    u32,
    u32,
) {
    let (port, _handle) = start_server().await;
    sleep(Duration::from_millis(200)).await;

    let mut clients = Vec::new();
    let mut sessions = Vec::new();
    for name in &["alice", "bob", "carol"] {
        let cfg = ConnectionConfig::builder("127.0.0.1")
            .port(port)
            .username(*name)
            .accept_invalid_certs(true)
            .enable_udp(true)
            .build();
        let mut conn = MumbleConnection::new(cfg);
        let mut events = conn.subscribe_events();
        conn.connect()
            .await
            .unwrap_or_else(|e| panic!("{name} connect: {e}"));
        sleep(Duration::from_millis(300)).await;
        let session = conn
            .state()
            .await
            .session_id
            .unwrap_or_else(|| panic!("{name} session"));
        assert!(
            wait_for_event(&mut events, Duration::from_secs(5), |ev| matches!(
                ev,
                MumbleEvent::ServerSync(ServerSync { session: Some(id), .. }) if *id == session
            ))
            .await
            .is_some(),
            "{name} should receive ServerSync"
        );
        conn.wait_for_udp_ready(Some(Duration::from_secs(5)))
            .await
            .unwrap_or_else(|e| panic!("{name} udp ready: {e}"));
        clients.push(conn);
        sessions.push(session);
    }

    let mut drain = clients.drain(..);
    let alice = drain.next().unwrap();
    let bob = drain.next().unwrap();
    let carol = drain.next().unwrap();
    (alice, bob, carol, sessions[0], sessions[1], sessions[2])
}

#[tokio::test]
async fn voice_whisper_to_specific_user() {
    init_tracing();

    let (alice, bob, carol, alice_session, bob_session, _carol_session) = connect_trio().await;

    // Alice registers voice target 5 to whisper only to Bob.
    use mumblers::proto::mumble::{voice_target::Target, VoiceTarget};
    let vt = VoiceTarget {
        id: Some(5),
        targets: vec![Target {
            session: vec![bob_session],
            channel_id: None,
            group: None,
            links: None,
            children: None,
        }],
    };
    alice
        .send_message(MumbleMessage::VoiceTarget(vt))
        .await
        .expect("alice registers voice target");
    sleep(Duration::from_millis(100)).await;

    let mut bob_rx = bob.subscribe_events();
    let mut carol_rx = carol.subscribe_events();
    while bob_rx.try_recv().is_ok() {}
    while carol_rx.try_recv().is_ok() {}

    // Alice sends audio with target=5 (whisper to Bob only)
    let packet = VoicePacket {
        header: AudioHeader::Target(5),
        sender_session: None,
        frame_number: 100,
        opus_data: vec![42, 43, 44],
        positional_data: None,
        volume_adjustment: None,
        is_terminator: false,
    };

    for _ in 0..5 {
        alice
            .send_audio(packet.clone())
            .await
            .expect("alice sends whisper");
        sleep(Duration::from_millis(30)).await;
    }

    // Bob should receive the whispered audio
    let bob_audio = wait_for_event(&mut bob_rx, Duration::from_secs(3), |ev| {
        matches!(ev, MumbleEvent::UdpAudio(_))
    })
    .await;
    assert!(
        bob_audio.is_some(),
        "bob should receive whispered audio from alice"
    );
    if let Some(MumbleEvent::UdpAudio(recv)) = bob_audio {
        assert_eq!(recv.sender_session, Some(alice_session));
        assert_eq!(recv.opus_data, vec![42, 43, 44]);
    }

    // Carol should NOT receive the whispered audio
    let carol_audio = wait_for_event(&mut carol_rx, Duration::from_secs(1), |ev| {
        matches!(ev, MumbleEvent::UdpAudio(_))
    })
    .await;
    assert!(
        carol_audio.is_none(),
        "carol should NOT receive whispered audio meant for bob"
    );
}

#[tokio::test]
async fn voice_whisper_to_channel() {
    init_tracing();

    let (port, _handle) = start_server().await;
    sleep(Duration::from_millis(200)).await;

    // Connect alice and bob to default channel (Lobby), carol stays in Root
    let cfg_a = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("alice")
        .accept_invalid_certs(true)
        .enable_udp(true)
        .build();
    let mut alice = MumbleConnection::new(cfg_a);
    let mut alice_events = alice.subscribe_events();
    alice.connect().await.expect("alice connect");
    sleep(Duration::from_millis(300)).await;
    let alice_session = alice.state().await.session_id.expect("alice session");
    assert!(
        wait_for_event(&mut alice_events, Duration::from_secs(5), |ev| matches!(
            ev,
            MumbleEvent::ServerSync(ServerSync { session: Some(id), .. }) if *id == alice_session
        ))
        .await
        .is_some()
    );
    alice
        .wait_for_udp_ready(Some(Duration::from_secs(5)))
        .await
        .expect("alice udp ready");

    let cfg_b = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("bob")
        .accept_invalid_certs(true)
        .enable_udp(true)
        .build();
    let mut bob = MumbleConnection::new(cfg_b);
    let mut bob_events = bob.subscribe_events();
    bob.connect().await.expect("bob connect");
    sleep(Duration::from_millis(300)).await;
    let bob_session = bob.state().await.session_id.expect("bob session");
    assert!(
        wait_for_event(&mut bob_events, Duration::from_secs(5), |ev| matches!(
            ev,
            MumbleEvent::ServerSync(ServerSync { session: Some(id), .. }) if *id == bob_session
        ))
        .await
        .is_some()
    );
    bob.wait_for_udp_ready(Some(Duration::from_secs(5)))
        .await
        .expect("bob udp ready");

    // Move bob to Root channel (channel_id=0)
    bob.move_user_to_channel(bob_session, 0)
        .await
        .expect("bob move to root");
    sleep(Duration::from_millis(200)).await;

    // Alice registers voice target 3 to whisper to Root channel (channel_id=0)
    use mumblers::proto::mumble::{voice_target::Target, VoiceTarget};
    let vt = VoiceTarget {
        id: Some(3),
        targets: vec![Target {
            session: vec![],
            channel_id: Some(0), // Root channel
            group: None,
            links: None,
            children: None,
        }],
    };
    alice
        .send_message(MumbleMessage::VoiceTarget(vt))
        .await
        .expect("alice registers channel voice target");
    sleep(Duration::from_millis(100)).await;

    let mut bob_rx = bob.subscribe_events();
    while bob_rx.try_recv().is_ok() {}

    // Alice sends audio with target=3 (whisper to Root channel)
    let packet = VoicePacket {
        header: AudioHeader::Target(3),
        sender_session: None,
        frame_number: 200,
        opus_data: vec![55, 66, 77],
        positional_data: None,
        volume_adjustment: None,
        is_terminator: false,
    };

    for _ in 0..5 {
        alice
            .send_audio(packet.clone())
            .await
            .expect("alice sends channel whisper");
        sleep(Duration::from_millis(30)).await;
    }

    // Bob (in Root) should receive the whispered audio
    let bob_audio = wait_for_event(&mut bob_rx, Duration::from_secs(3), |ev| {
        matches!(ev, MumbleEvent::UdpAudio(_))
    })
    .await;
    assert!(
        bob_audio.is_some(),
        "bob (in Root channel) should receive channel-whispered audio from alice"
    );
    if let Some(MumbleEvent::UdpAudio(recv)) = bob_audio {
        assert_eq!(recv.sender_session, Some(alice_session));
        assert_eq!(recv.opus_data, vec![55, 66, 77]);
    }
}

#[path = "voice/link.rs"]
mod link;
use mumblers::state::VoiceRoute;

async fn whisper_routes(udp: bool) {
    let access_token = format!("{:x}", rand::random::<u128>());
    let team_token = format!("{:x}", rand::random::<u128>());
    use mumblers::proto::mumble::{voice_target::Target, VoiceTarget};
    use mumblers::server::{PermissionRule, WHISPER};
    let channels = [
        ("Games", None),
        ("Child", Some("Games")),
        ("Deep", Some("Child")),
        ("Link", None),
        ("Blocked", None),
        ("Elsewhere", None),
    ]
    .map(|(name, parent)| ChannelConfig {
        name: name.into(),
        parent: parent.map(String::from),
        description: None,
        position: None,
        max_users: None,
        noenter: None,
        silent: None,
    });
    let (port, _server) = start_server_with_config(ServerConfig {
        channels: channels.into(),
        links: vec![["/Games".into(), "/Link".into()]],
        groups: [
            ("team".into(), vec![team_token.clone()]),
            ("restricted".into(), vec![access_token.clone()]),
        ]
        .into(),
        permissions: vec![
            PermissionRule {
                channel: "/Games/Child".into(),
                group: Some("restricted".into()),
                deny: 2,
                ..Default::default()
            },
            PermissionRule {
                channel: "/Games/Child".into(),
                deny: WHISPER,
                ..Default::default()
            },
            PermissionRule {
                channel: "/Blocked".into(),
                deny: WHISPER,
                ..Default::default()
            },
        ],
        ..Default::default()
    })
    .await;
    let wait = Duration::from_secs(2);
    let mut peers = vec![];
    let mut ids = vec![];
    for (name, room, team) in [
        ("sender", 0, false),
        ("direct", 1, true),
        ("deep", 3, true),
        ("linked", 4, true),
        ("outsider", 1, false),
        ("listener", 6, true),
        ("blocked", 5, true),
        ("neighbor", 0, false),
    ] {
        let mut peer = MumbleConnection::new(
            ConnectionConfig::builder("127.0.0.1")
                .port(port)
                .username(name)
                .tokens(if team {
                    vec![team_token.clone()]
                } else {
                    vec![]
                })
                .enable_udp(udp)
                .accept_invalid_certs(true)
                .build(),
        );
        peer.connect().await.unwrap();
        if udp {
            peer.wait_for_udp_ready(Some(wait)).await.unwrap();
        }
        if room != 0 {
            assert!(matches!(
                peer.submit_join(room).await.unwrap().wait(wait).await,
                mumblers::JoinOutcome::Observed
            ));
        }
        ids.push(peer.state().await.session_id.unwrap());
        peers.push(peer);
    }
    for i in [1, 2, 5] {
        update(
            &peers[i],
            mumblers::proto::mumble::UserState {
                listening_channel_add: vec![1],
                ..Default::default()
            },
        )
        .await;
    }
    let direct = |i: usize| Target {
        session: vec![ids[i]],
        ..Default::default()
    };
    let group = Target {
        channel_id: Some(1),
        group: Some("team".into()),
        children: Some(true),
        links: Some(true),
        ..Default::default()
    };
    let mut streams: Vec<_> = peers
        .iter()
        .map(MumbleConnection::subscribe_events)
        .collect();
    let mut send = async |sender: &MumbleConnection,
                          n: u64,
                          target: u32,
                          expected: &[(usize, u32)]| {
        // Barrier after the registration, before UDP can overtake it.
        update(sender, Default::default()).await;
        let state = sender.state().await;
        assert_eq!(
            state.voice_route(),
            Some(if udp {
                VoiceRoute::Udp
            } else {
                VoiceRoute::Tcp
            })
        );
        let mut packet = frame(n);
        packet.header = AudioHeader::Target(target);
        sender.send_audio(packet).await.unwrap();
        for &(i, context) in expected {
            let event = wait_for_event(&mut streams[i], wait, |e| {
                matches!(e, MumbleEvent::UdpAudio(_))
            })
            .await;
            assert!(
                matches!(&event,Some(MumbleEvent::UdpAudio(p)) if p.sender_session==state.session_id && p.frame_number==n && matches!(p.header,AudioHeader::Context(c) if c==context)),
                "frame {n}, recipient {i}, expected context {context}: {event:?}"
            );
        }
        sleep(Duration::from_millis(150)).await;
        for (i, events) in streams.iter_mut().enumerate() {
            while let Ok(event) = events.try_recv() {
                assert!(
                    !matches!(event, MumbleEvent::UdpAudio(_)),
                    "frame {n}, duplicate or unintended delivery to {i}: {event:?}"
                );
            }
        }
    };
    let sender = &peers[0];
    sender
        .send_message(MumbleMessage::VoiceTarget(VoiceTarget {
            id: Some(30),
            targets: vec![group.clone(), direct(1), direct(1), direct(6), group],
        }))
        .await
        .unwrap();
    send(sender, 1, 30, &[(1, 2), (2, 1), (3, 1), (5, 3)]).await;
    // A traversal denial stops descent; Deep still has an independent
    // subscription to Games, but must not receive the channel whisper.
    sender.replace_tokens(vec![access_token]).await.unwrap();
    send(sender, 12, 30, &[(1, 2), (2, 3), (3, 1), (5, 3)]).await;
    sender.replace_tokens(vec![]).await.unwrap();
    peers[3].replace_tokens(vec![]).await.unwrap();
    update(&peers[3], Default::default()).await;
    send(sender, 10, 30, &[(1, 2), (2, 1), (5, 3)]).await;
    send(&peers[1], 11, 0, &[(2, 3), (3, 0), (4, 0), (5, 3)]).await;
    send(sender, 2, 29, &[]).await;
    for id in [0, 31, 32] {
        assert!(sender.set_voice_target(id, vec![direct(1)]).await.is_err());
        sender
            .send_message(MumbleMessage::VoiceTarget(VoiceTarget {
                id: Some(id),
                targets: vec![direct(1)],
            }))
            .await
            .unwrap();
    }
    send(sender, 3, 0, &[(7, 0)]).await;
    send(sender, 4, 31, &[(0, 0)]).await;
    sender.set_voice_target(30, vec![direct(4)]).await.unwrap();
    send(sender, 5, 30, &[(4, 2)]).await;
    sender.set_voice_target(30, vec![]).await.unwrap();
    send(sender, 6, 30, &[]).await;
    sender
        .send_message(MumbleMessage::VoiceTarget(VoiceTarget {
            id: Some(1),
            targets: vec![direct(1)],
        }))
        .await
        .unwrap();
    send(sender, 7, 1, &[(1, 2)]).await;
    let mut departures = peers[1].subscribe_events();
    peers[0].close().await.unwrap();
    wait_for_event(
        &mut departures,
        wait,
        |e| matches!(e,MumbleEvent::UserRemove(r) if r.session==ids[0]),
    )
    .await
    .unwrap();
    peers[0].reconnect().await.unwrap();
    if udp {
        peers[0].wait_for_udp_ready(Some(wait)).await.unwrap();
    }
    send(&peers[0], 8, 1, &[]).await;
    send(&peers[0], 9, 0, &[(7, 0)]).await;
}

#[tokio::test]
async fn whisper_routes_udp() {
    whisper_routes(true).await;
}
#[tokio::test]
async fn whisper_routes_tcp() {
    whisper_routes(false).await;
}

fn frame(number: u64) -> VoicePacket {
    VoicePacket {
        header: AudioHeader::Target(0),
        sender_session: None,
        frame_number: number,
        opus_data: vec![0xf8, 0xff, 0xfe],
        positional_data: None,
        volume_adjustment: None,
        is_terminator: false,
    }
}

async fn deliver(sender: &MumbleConnection, receiver: &MumbleConnection, n: u64) {
    let id = sender.state().await.session_id;
    let mut rx = receiver.subscribe_events();
    sender.send_audio(frame(n)).await.unwrap();
    let Some(MumbleEvent::UdpAudio(p)) = wait_for_event(&mut rx, Duration::from_secs(2), |e| {
        matches!(e, MumbleEvent::UdpAudio(_))
    })
    .await
    else {
        panic!("missing frame {n}")
    };
    assert_eq!(p.sender_session, id);
    assert_eq!(p.frame_number, n);
    assert_eq!(p.opus_data, frame(n).opus_data);
}

#[tokio::test]
async fn ordinary_voice_without_udp() {
    let (a, b, _, _) = connect_pair_custom(false, false).await;
    deliver(&a, &b, 10).await;
    deliver(&b, &a, 11).await;
    assert_eq!(b.state().await.received_voice_route, Some(VoiceRoute::Tcp));
}

async fn outage(offset: u64) {
    let (port, _server) = start_server().await;
    let bridge = link::Link::start(port).await;
    let a = voice_peer(bridge.port, "alice").await;
    let b = voice_peer(port, "bob").await;
    let original = a.state().await.session_id;
    deliver(&a, &b, 1).await;
    let mut routes = a.subscribe_events();
    let initial = bridge.counts();
    // Enter the last six seconds of the real profile's loss window.
    bridge.arm(tokio::time::Instant::now() - Duration::from_secs(offset));
    let mut seen = false;
    let mut sent = 2;
    for _ in 0..55 {
        a.send_audio(frame(sent)).await.unwrap();
        sent += 1;
        sleep(Duration::from_millis(100)).await;
        if a.state().await.voice_route() == Some(VoiceRoute::Tcp) {
            seen = true;
            break;
        }
    }
    assert!(seen, "no fallback");
    wait_for_event(&mut routes, Duration::from_secs(1), |e| {
        matches!(e, MumbleEvent::VoiceRouteChanged(VoiceRoute::Tcp))
    })
    .await
    .expect("fallback event");
    deliver(&a, &b, sent).await;
    deliver(&b, &a, 70).await;
    assert_eq!(a.state().await.received_voice_route, Some(VoiceRoute::Tcp));
    assert_eq!(bridge.counts()[0], initial[0]);
    a.wait_for_udp_ready(Some(Duration::from_secs(5)))
        .await
        .unwrap();
    wait_for_event(&mut routes, Duration::from_secs(1), |e| {
        matches!(e, MumbleEvent::VoiceRouteChanged(VoiceRoute::Udp))
    })
    .await
    .expect("return event");
    deliver(&a, &b, sent + 1).await;
    deliver(&b, &a, 71).await;
    assert_eq!(a.state().await.received_voice_route, Some(VoiceRoute::Udp));
    assert_eq!(a.state().await.session_id, original);
    assert!(bridge.counts()[0] >= initial[0] + 2);
    bridge.check();
}
#[tokio::test]
async fn ordinary_voice_recovers_from_one_way_loss() {
    outage(1239).await;
}
#[tokio::test]
async fn ordinary_voice_recovers_from_two_way_loss() {
    outage(639).await;
}

#[tokio::test]
async fn return_route_follows_audio_not_probes() {
    let (port, _server) = start_server().await;
    let a = voice_peer(port, "alice").await;
    let b = voice_peer(port, "bob").await;
    let c = voice_peer(port, "carol").await;
    deliver(&c, &b, 10).await;
    // Alice has paired but has never sent Audio.
    deliver(&b, &a, 11).await;
    assert_eq!(a.state().await.received_voice_route, Some(VoiceRoute::Tcp));
    deliver(&a, &b, 12).await;
    deliver(&b, &a, 13).await;
    assert_eq!(a.state().await.received_voice_route, Some(VoiceRoute::Udp));
    let mut events = b.subscribe_events();
    let mut raw = vec![0];
    frame(14).into_proto().encode(&mut raw).unwrap();
    a.send_message(MumbleMessage::UdpTunnel(raw)).await.unwrap();
    wait_for_event(
        &mut events,
        Duration::from_secs(2),
        |e| matches!(e,MumbleEvent::UdpAudio(p) if p.frame_number==14),
    )
    .await
    .unwrap();
    let mut probes = a.subscribe_events();
    wait_for_event(&mut probes, Duration::from_secs(2), |e| {
        matches!(e, MumbleEvent::UdpPing(_))
    })
    .await
    .unwrap();
    let mut other = c.subscribe_events();
    deliver(&b, &a, 15).await;
    assert_eq!(a.state().await.received_voice_route, Some(VoiceRoute::Tcp));
    wait_for_event(
        &mut other,
        Duration::from_secs(2),
        |e| matches!(e,MumbleEvent::UdpAudio(p) if p.frame_number==15),
    )
    .await
    .unwrap();
    assert_eq!(c.state().await.received_voice_route, Some(VoiceRoute::Udp));
    deliver(&a, &b, 16).await;
    deliver(&b, &a, 17).await;
    assert_eq!(a.state().await.received_voice_route, Some(VoiceRoute::Udp));
}

#[tokio::test]
async fn modern_packet_contract() {
    let (a, b, id, _) = connect_pair_custom(false, false).await;
    for bad in [
        VoicePacket {
            header: AudioHeader::Context(0),
            ..frame(1)
        },
        VoicePacket {
            opus_data: vec![],
            ..frame(2)
        },
        VoicePacket {
            opus_data: vec![0; 1024],
            ..frame(3)
        },
    ] {
        assert!(a.send_audio(bad).await.is_err());
    }
    let mut rx = b.subscribe_events();
    let mut own = a.subscribe_events();
    let mut audio = frame(0).into_proto();
    audio.header = None;
    audio.sender_session = 900;
    audio.volume_adjustment = 1.5;
    for xyz in [vec![1., 2.], vec![]] {
        audio.positional_data = xyz;
        let mut raw = vec![0];
        audio.encode(&mut raw).unwrap();
        a.send_message(MumbleMessage::UdpTunnel(raw)).await.unwrap();
    }
    let Some(MumbleEvent::UdpAudio(p)) = wait_for_event(&mut rx, Duration::from_secs(1), |e| {
        matches!(e, MumbleEvent::UdpAudio(_))
    })
    .await
    else {
        panic!("missing default")
    };
    assert_eq!(
        p,
        VoicePacket {
            sender_session: Some(id),
            header: AudioHeader::Context(0),
            ..frame(0)
        }
    );
    a.send_audio(VoicePacket {
        header: AudioHeader::Target(31),
        ..frame(10)
    })
    .await
    .unwrap();
    assert!(
        matches!(wait_for_event(&mut own,Duration::from_secs(1),|e|matches!(e,MumbleEvent::UdpAudio(_))).await,Some(MumbleEvent::UdpAudio(p)) if p.frame_number==10 && p.sender_session==Some(id))
    );
    assert!(
        wait_for_event(&mut rx, Duration::from_millis(150), |e| matches!(
            e,
            MumbleEvent::UdpAudio(_)
        ))
        .await
        .is_none()
    );
}

#[cfg(feature = "audio")]
#[tokio::test]
async fn terminal_and_restart_on_both_paths() {
    use mumblers::audio::AudioEncoder;
    for udp in [false, true] {
        let (a, b, id, _) = connect_pair_custom(udp, udp).await;
        // Establish Bob's return path before Alice talks.
        deliver(&b, &a, 11).await;
        let mut rx = b.subscribe_events();
        let mut enc = AudioEncoder::new(0).unwrap();
        enc.set_positional(Some([1., 2., 3.]));
        let pcm: Vec<_> = (0..960).map(|i| ((i % 73 - 36) * 300) as i16).collect();
        for (i, p) in [
            enc.encode_frame(&pcm).unwrap(),
            enc.finish_frame(&pcm).unwrap(),
            enc.encode_frame(&pcm).unwrap(),
        ]
        .into_iter()
        .enumerate()
        {
            a.send_audio(p.clone()).await.unwrap();
            let mut raw = false;
            loop {
                match tokio::time::timeout(Duration::from_secs(2), rx.recv())
                    .await
                    .unwrap()
                    .unwrap()
                {
                    MumbleEvent::UdpAudio(q) => {
                        assert_eq!(q.opus_data, p.opus_data);
                        assert_eq!(q.is_terminator, i == 1);
                        assert_eq!(q.sender_session, Some(id));
                        raw = true;
                    }
                    MumbleEvent::AudioChunk { session_id, chunk } => {
                        assert!(raw);
                        assert_eq!(session_id, id);
                        assert_eq!(chunk.header, AudioHeader::Context(0));
                        assert_eq!(chunk.sender_session, Some(id));
                        assert_eq!(chunk.positional_data, Some([1., 2., 3.]));
                        assert_eq!(chunk.volume_adjustment, None);
                        assert_eq!(chunk.frame_number, [0, 2, 0][i]);
                        assert_eq!(chunk.is_terminator, i == 1);
                        assert!(chunk.pcm.iter().any(|&v| v != 0));
                        break;
                    }
                    _ => {}
                }
            }
        }
        assert_eq!(
            b.state().await.received_voice_route,
            Some(if udp {
                VoiceRoute::Udp
            } else {
                VoiceRoute::Tcp
            })
        );
    }
}

async fn update(peer: &MumbleConnection, mut change: mumblers::proto::mumble::UserState) {
    let mut events = peer.subscribe_events();
    let session = peer.state().await.session_id;
    change.session = session;
    peer.send_message(MumbleMessage::UserState(change))
        .await
        .unwrap();
    wait_for_event(
        &mut events,
        Duration::from_secs(2),
        |e| matches!(e,MumbleEvent::UserState(s) if s.session==session && s.actor==session),
    )
    .await
    .unwrap();
}
async fn blocked(sender: &MumbleConnection, listener: &MumbleConnection, n: u64) {
    let mut rx = listener.subscribe_events();
    sender.send_audio(frame(n)).await.unwrap();
    assert!(
        wait_for_event(&mut rx, Duration::from_millis(150), |e| matches!(
            e,
            MumbleEvent::UdpAudio(_)
        ))
        .await
        .is_none(),
        "unauthorized {n}"
    );
}
#[tokio::test]
async fn normal_audience_changes() {
    use mumblers::proto::mumble::UserState;
    for udp in [false, true] {
        // This scenario explicitly exercises administrative mute and deaf.
        let (port, _) = start_server_with_config(ServerConfig {
            default_channel: "Lobby".into(),
            channels: vec![ChannelConfig {
                name: "Lobby".into(),
                parent: None,
                position: None,
                description: None,
                noenter: None,
                silent: None,
                max_users: None,
            }],
            permissions: vec![mumblers::server::PermissionRule {
                channel: "Lobby".into(),
                allow: 16,
                ..Default::default()
            }],
            ..Default::default()
        })
        .await;
        let mut a = MumbleConnection::new(
            ConnectionConfig::builder("127.0.0.1")
                .port(port)
                .username("alice")
                .enable_udp(udp)
                .accept_invalid_certs(true)
                .build(),
        );
        let mut b = MumbleConnection::new(
            ConnectionConfig::builder("127.0.0.1")
                .port(port)
                .username("bob")
                .enable_udp(udp)
                .accept_invalid_certs(true)
                .build(),
        );
        a.connect().await.unwrap();
        b.connect().await.unwrap();
        if udp {
            a.wait_for_udp_ready(Some(Duration::from_secs(2)))
                .await
                .unwrap();
            b.wait_for_udp_ready(Some(Duration::from_secs(2)))
                .await
                .unwrap();
        }
        deliver(&b, &a, 1).await;
        deliver(&a, &b, 2).await;
        for (i, change) in [
            UserState {
                self_mute: Some(true),
                ..Default::default()
            },
            UserState {
                mute: Some(true),
                ..Default::default()
            },
            UserState {
                suppress: Some(true),
                ..Default::default()
            },
        ]
        .into_iter()
        .enumerate()
        {
            update(&a, change).await;
            blocked(&a, &b, 3 + i as u64).await;
            update(
                &a,
                UserState {
                    mute: Some(false),
                    self_mute: Some(false),
                    suppress: Some(false),
                    ..Default::default()
                },
            )
            .await;
            deliver(&a, &b, 10 + i as u64).await;
        }
        for change in [
            UserState {
                self_deaf: Some(true),
                ..Default::default()
            },
            UserState {
                deaf: Some(true),
                ..Default::default()
            },
        ] {
            update(&b, change).await;
            blocked(&a, &b, 20).await;
            update(
                &b,
                UserState {
                    deaf: Some(false),
                    self_deaf: Some(false),
                    ..Default::default()
                },
            )
            .await;
            deliver(&a, &b, 21).await;
        }
        update(
            &a,
            UserState {
                channel_id: Some(0),
                ..Default::default()
            },
        )
        .await;
        blocked(&a, &b, 30).await;
        update(
            &b,
            UserState {
                channel_id: Some(0),
                ..Default::default()
            },
        )
        .await;
        deliver(&a, &b, 31).await;
    }
}

#[tokio::test]
async fn silent_room_blocks_even_loopback() {
    let (port, _) = start_server_with_config(ServerConfig {
        channels: vec![ChannelConfig {
            name: "Silent".into(),
            parent: Some("Root".into()),
            silent: Some(true),
            description: None,
            noenter: None,
            max_users: None,
            position: None,
        }],
        ..Default::default()
    })
    .await;
    for udp in [false, true] {
        let mut peers = Vec::new();
        for name in ["source", "listener"] {
            let mut peer = MumbleConnection::new(
                ConnectionConfig::builder("127.0.0.1")
                    .port(port)
                    .username(format!("{name}{udp}"))
                    .accept_invalid_certs(true)
                    .enable_udp(udp)
                    .build(),
            );
            peer.connect().await.unwrap();
            if udp {
                peer.wait_for_udp_ready(Some(Duration::from_secs(2)))
                    .await
                    .unwrap();
            }
            peers.push(peer);
        }
        let (a, b) = (&peers[0], &peers[1]);
        deliver(b, a, 1).await;
        deliver(a, b, 2).await;
        for peer in [a, b] {
            update(
                peer,
                mumblers::proto::mumble::UserState {
                    channel_id: Some(1),
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(
                peer.state()
                    .await
                    .user_channel(peer.state().await.session_id.unwrap()),
                Some(1)
            );
        }
        blocked(a, b, 3).await;
        let mut own = a.subscribe_events();
        a.send_audio(VoicePacket {
            header: AudioHeader::Target(31),
            ..frame(4)
        })
        .await
        .unwrap();
        assert!(
            wait_for_event(&mut own, Duration::from_millis(150), |e| matches!(
                e,
                MumbleEvent::UdpAudio(_)
            ))
            .await
            .is_none()
        );
    }
}
