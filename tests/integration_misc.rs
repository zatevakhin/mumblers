mod common;

#[tokio::test]
async fn plugin_delivery() {
    use mumblers::{
        messages::{MessageEnvelope, TcpMessageKind},
        proto::mumble::PluginDataTransmission as Plugin,
    };
    let (port, _server) = start_server().await;
    let (a, aid, mut sender) = connect_client(port, "sender", false).await;
    let (b, bid, mut rx) = connect_client(port, "recipient", false).await;
    let (_c, cid, mut other) = connect_client(port, "bystander", false).await;
    let (mut d, did, _) = connect_client(port, "departed", false).await;
    let wait = Duration::from_secs(2);
    d.close().await.unwrap();
    wait_for_event(
        &mut sender,
        wait,
        |e| matches!(e,MumbleEvent::UserRemove(r) if r.session==did),
    )
    .await
    .unwrap();
    let packet = Plugin {
        sender_session: Some(cid),
        receiver_sessions: vec![bid, did, bid],
        data: Some(vec![0, 255, 42]),
        data_id: Some("example".into()),
    };
    let raw = |p: &Plugin| {
        MumbleMessage::Unknown(
            MessageEnvelope::try_from_message(TcpMessageKind::Unknown(26), p).unwrap(),
        )
    };
    a.send_message(raw(&packet)).await.unwrap();
    let plugin = |e: &MumbleEvent| matches!(e, MumbleEvent::PluginDataTransmission(_));
    let Some(MumbleEvent::PluginDataTransmission(delivery)) =
        wait_for_event(&mut rx, wait, plugin).await
    else {
        panic!("missing plugin delivery")
    };
    assert_eq!(delivery.sender_session, Some(aid));
    assert_eq!(delivery.data_id, packet.data_id);
    assert_eq!(delivery.data, packet.data);
    assert!(delivery.receiver_sessions.is_empty());
    for invalid in [
        Plugin {
            data_id: None,
            ..packet.clone()
        },
        Plugin {
            data: None,
            ..packet.clone()
        },
        Plugin {
            data: Some(vec![0; 1025]),
            ..packet.clone()
        },
        Plugin {
            data_id: Some("x".repeat(101)),
            ..packet.clone()
        },
        Plugin {
            receiver_sessions: vec![],
            ..packet.clone()
        },
        Plugin {
            receiver_sessions: vec![bid; 65],
            ..packet.clone()
        },
    ] {
        assert!(a
            .send_message(MumbleMessage::PluginDataTransmission(invalid.clone()))
            .await
            .is_err());
        a.send_message(raw(&invalid)).await.unwrap();
    }
    for n in 1..=4 {
        a.send_message(MumbleMessage::PluginDataTransmission(Plugin {
            sender_session: None,
            data: Some(vec![n; 1024]),
            data_id: Some("i".repeat(100)),
            ..packet.clone()
        }))
        .await
        .unwrap();
    }
    a.send_private_message(bid, "still here".into())
        .await
        .unwrap();
    for n in 1..=3 {
        let Some(MumbleEvent::PluginDataTransmission(delivery)) =
            wait_for_event(&mut rx, wait, plugin).await
        else {
            panic!("rate window")
        };
        assert_eq!(delivery.data, Some(vec![n; 1024]));
    }
    let next = wait_for_event(&mut rx, wait, |e| {
        plugin(e) || matches!(e, MumbleEvent::TextMessage(_))
    })
    .await;
    assert!(
        matches!(next,Some(MumbleEvent::TextMessage(m)) if m.actor==Some(aid)&&m.message=="still here")
    );
    b.send_message(MumbleMessage::PluginDataTransmission(Plugin {
        receiver_sessions: vec![aid, cid, aid],
        ..packet
    }))
    .await
    .unwrap();
    for events in [&mut sender, &mut other] {
        assert!(
            matches!(wait_for_event(events,wait,plugin).await,Some(MumbleEvent::PluginDataTransmission(p)) if p.sender_session==Some(bid) && p.receiver_sessions.is_empty())
        );
    }
    for events in [&mut sender, &mut rx, &mut other] {
        assert!(wait_for_event(events, Duration::from_millis(100), plugin)
            .await
            .is_none());
    }
}

use common::{init_tracing, start_server, start_server_with_config, wait_for_event};
use mumblers::audio::{AudioHeader, VoicePacket};
use mumblers::messages::MumbleMessage;
use mumblers::proto::mumble::ServerSync;
use mumblers::server::{ChannelConfig, ServerConfig};
use mumblers::{ConnectionConfig, MumbleConnection, MumbleEvent};
use tokio::time::{sleep, Duration};

async fn connect_client(
    port: u16,
    name: &str,
    enable_udp: bool,
) -> (
    MumbleConnection,
    u32,
    tokio::sync::broadcast::Receiver<MumbleEvent>,
) {
    let cfg = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username(name)
        .accept_invalid_certs(true)
        .enable_udp(enable_udp)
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
        wait_for_event(&mut events, Duration::from_secs(5), |ev| {
            matches!(ev, MumbleEvent::ServerSync(ServerSync { session: Some(id), .. }) if *id == session)
        })
        .await
        .is_some(),
        "{name} should receive ServerSync"
    );
    if enable_udp {
        conn.wait_for_udp_ready(Some(Duration::from_secs(5)))
            .await
            .unwrap_or_else(|e| panic!("{name} udp ready: {e}"));
    }
    (conn, session, events)
}

#[tokio::test]
async fn listener_subscription() {
    let access_token = format!("{:x}", rand::random::<u128>());
    use mumblers::server::{PermissionRule, LISTEN};
    let (port, _server) = start_server_with_config(ServerConfig {
        max_listeners_per_channel: Some(1),
        max_listened_channels_per_user: Some(1),
        groups: [("revoked".into(), vec![access_token.clone()])].into(),
        permissions: vec![
            PermissionRule {
                channel: "Root".into(),
                deny: LISTEN,
                ..Default::default()
            },
            PermissionRule {
                channel: "/Games".into(),
                group: Some("revoked".into()),
                deny: LISTEN,
                ..Default::default()
            },
        ],
        channels: ["Games", "Music"]
            .map(|name| ChannelConfig {
                name: name.into(),
                parent: None,
                description: None,
                position: None,
                max_users: None,
                noenter: None,
                silent: None,
            })
            .into(),
        ..Default::default()
    })
    .await;
    let (a, aid, _) = connect_client(port, "speaker", true).await;
    let (b, bid, mut rx) = connect_client(port, "listener", true).await;
    let wait = Duration::from_secs(2);
    assert!(matches!(
        a.submit_join(1).await.unwrap().wait(wait).await,
        mumblers::JoinOutcome::Observed
    ));
    b.set_listener(1, Some(0.5)).await.unwrap();
    wait_for_event(&mut rx,wait,|e|matches!(e,MumbleEvent::UserState(u) if u.session==Some(bid)&&u.listening_channel_add==[1])).await.unwrap();
    let (c, _, mut other) = connect_client(port, "late", false).await;
    assert!(c.state().await.users[&bid].listening_channels.contains(&1));
    assert!(c.state().await.users[&bid].listening_gains.is_empty());
    assert_eq!(b.state().await.users[&bid].listening_gains[&1], 0.5);
    for (peer, room, code) in [(&b, 2, 13), (&c, 1, 12)] {
        let mut events = peer.subscribe_events();
        peer.set_listener(room, Some(1.)).await.unwrap();
        wait_for_event(&mut events,wait,|e|matches!(e,MumbleEvent::PermissionDenied(d) if d.channel_id==Some(room)&&d.r#type==Some(code))).await.unwrap();
        let state = peer.state().await;
        assert!(!state.users[&state.session_id.unwrap()]
            .listening_channels
            .contains(&room));
    }
    a.send_channel_message(1, "games".into()).await.unwrap();
    wait_for_event(
        &mut rx,
        wait,
        |e| matches!(e,MumbleEvent::TextMessage(m) if m.actor==Some(aid)&&m.message=="games"),
    )
    .await
    .unwrap();
    let frame = |n| VoicePacket {
        header: AudioHeader::Target(0),
        sender_session: None,
        frame_number: n,
        opus_data: vec![0xf8, 255, 254],
        positional_data: None,
        volume_adjustment: None,
        is_terminator: false,
    };
    a.send_audio(frame(1)).await.unwrap();
    wait_for_event(&mut rx,wait,|e|matches!(e,MumbleEvent::UdpAudio(p) if p.sender_session==Some(aid)&&matches!(p.header,AudioHeader::Context(3))&&p.volume_adjustment==Some(0.5))).await.unwrap();
    assert_eq!(b.state().await.user_channel(bid), Some(0));
    let delivery =
        |e: &MumbleEvent| matches!(e, MumbleEvent::UdpAudio(_) | MumbleEvent::TextMessage(_));
    assert!(
        wait_for_event(&mut other, Duration::from_millis(150), delivery)
            .await
            .is_none()
    );
    for revoke in [false, true] {
        if revoke {
            b.set_listener(1, Some(0.25)).await.unwrap();
            wait_for_event(&mut rx,wait,|e|matches!(e,MumbleEvent::UserState(u) if u.session==Some(bid)&&u.listening_channel_add==[1])).await.unwrap();
            b.replace_tokens(vec![access_token.clone()]).await.unwrap();
        } else {
            b.set_listener(1, None).await.unwrap();
        }
        for stream in [&mut rx, &mut other] {
            wait_for_event(stream,wait,|e|matches!(e,MumbleEvent::UserState(u) if u.session==Some(bid)&&u.listening_channel_remove==[1])).await.unwrap();
        }
        assert!(b.state().await.users[&bid].listening_gains.is_empty());
        a.send_audio(frame(2 + u64::from(revoke))).await.unwrap();
        a.send_channel_message(1, "after".into()).await.unwrap();
        assert!(
            wait_for_event(&mut rx, Duration::from_millis(200), delivery)
                .await
                .is_none()
        );
    }
    b.set_listener(1, Some(1.)).await.unwrap();
    wait_for_event(&mut rx,wait,|e|matches!(e,MumbleEvent::PermissionDenied(d) if d.permission==Some(LISTEN)&&d.channel_id==Some(1))).await.unwrap();
    assert_eq!(b.state().await.user_channel(bid), Some(0));
    c.set_listener(1, Some(1.)).await.unwrap();
    wait_for_event(
        &mut other,
        wait,
        |e| matches!(e,MumbleEvent::UserState(u) if u.listening_channel_add==[1]),
    )
    .await
    .unwrap();
    a.send_audio(frame(4)).await.unwrap();
    wait_for_event(
        &mut other,
        wait,
        |e| matches!(e,MumbleEvent::UdpAudio(p) if matches!(p.header,AudioHeader::Context(3))),
    )
    .await
    .unwrap();
}

// --- Test: silent channel drops audio ---

#[tokio::test]
async fn silent_channel_drops_audio() {
    init_tracing();

    let cfg = ServerConfig {
        default_channel: "Silent".to_string(),
        channels: vec![ChannelConfig {
            name: "Silent".to_string(),
            parent: Some("Root".to_string()),
            description: None,
            position: Some(1),
            max_users: None,
            noenter: None,
            silent: Some(true),
        }],
        ..Default::default()
    };
    let (port, _handle) = start_server_with_config(cfg).await;
    sleep(Duration::from_millis(200)).await;

    let (alice, _alice_session, _) = connect_client(port, "alice", true).await;
    let (bob, _bob_session, _) = connect_client(port, "bob", true).await;

    let mut bob_rx = bob.subscribe_events();
    while bob_rx.try_recv().is_ok() {}

    // Alice sends audio -- should be dropped by the silent channel
    let packet = VoicePacket {
        header: AudioHeader::Target(0),
        sender_session: None,
        frame_number: 1,
        opus_data: vec![1, 2, 3],
        positional_data: None,
        volume_adjustment: None,
        is_terminator: false,
    };
    for _ in 0..5 {
        alice
            .send_audio(packet.clone())
            .await
            .expect("alice send audio");
        sleep(Duration::from_millis(30)).await;
    }

    let got = wait_for_event(&mut bob_rx, Duration::from_secs(1), |ev| {
        matches!(ev, MumbleEvent::UdpAudio(_))
    })
    .await;
    assert!(
        got.is_none(),
        "bob should NOT receive audio in a silent channel"
    );
}

// --- Test: multiple simultaneous talkers ---

#[tokio::test]
async fn multiple_simultaneous_talkers() {
    init_tracing();

    let (port, _handle) = start_server().await;
    sleep(Duration::from_millis(200)).await;

    let (alice, alice_session, _) = connect_client(port, "alice", true).await;
    let (bob, bob_session, _) = connect_client(port, "bob", true).await;
    let (carol, _carol_session, _) = connect_client(port, "carol", true).await;

    let mut carol_rx = carol.subscribe_events();
    while carol_rx.try_recv().is_ok() {}

    // Both alice and bob send audio
    for i in 0..5u64 {
        let pkt_a = VoicePacket {
            header: AudioHeader::Target(0),
            sender_session: None,
            frame_number: 100 + i,
            opus_data: vec![0xAA],
            positional_data: None,
            volume_adjustment: None,
            is_terminator: false,
        };
        let pkt_b = VoicePacket {
            header: AudioHeader::Target(0),
            sender_session: None,
            frame_number: 200 + i,
            opus_data: vec![0xBB],
            positional_data: None,
            volume_adjustment: None,
            is_terminator: false,
        };
        alice.send_audio(pkt_a).await.expect("alice send");
        bob.send_audio(pkt_b).await.expect("bob send");
        sleep(Duration::from_millis(30)).await;
    }

    // Carol should receive audio from both senders
    let mut saw_alice = false;
    let mut saw_bob = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if saw_alice && saw_bob {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        match tokio::time::timeout(Duration::from_millis(500), carol_rx.recv()).await {
            Ok(Ok(MumbleEvent::UdpAudio(pkt))) => {
                if pkt.sender_session == Some(alice_session) {
                    saw_alice = true;
                }
                if pkt.sender_session == Some(bob_session) {
                    saw_bob = true;
                }
            }
            _ => continue,
        }
    }
    assert!(saw_alice, "carol should receive audio from alice");
    assert!(saw_bob, "carol should receive audio from bob");
}

// --- Test: positional audio roundtrip ---

#[tokio::test]
async fn positional_audio_roundtrip() {
    init_tracing();

    let (port, _handle) = start_server().await;
    sleep(Duration::from_millis(200)).await;

    let (alice, alice_session, _) = connect_client(port, "alice", true).await;
    let (_bob, _bob_session, _) = connect_client(port, "bob", true).await;

    let mut bob_rx = _bob.subscribe_events();
    while bob_rx.try_recv().is_ok() {}

    let positions = [1.0f32, 2.0, 3.0];
    let packet = VoicePacket {
        header: AudioHeader::Target(0),
        sender_session: None,
        frame_number: 42,
        opus_data: vec![10, 20, 30],
        positional_data: Some(positions),
        volume_adjustment: None,
        is_terminator: false,
    };
    for _ in 0..5 {
        alice
            .send_audio(packet.clone())
            .await
            .expect("alice send positional");
        sleep(Duration::from_millis(30)).await;
    }

    let got = wait_for_event(&mut bob_rx, Duration::from_secs(3), |ev| {
        if let MumbleEvent::UdpAudio(pkt) = ev {
            pkt.sender_session == Some(alice_session) && pkt.positional_data.is_some()
        } else {
            false
        }
    })
    .await;
    assert!(got.is_some(), "bob should receive positional audio");
    if let Some(MumbleEvent::UdpAudio(pkt)) = got {
        let pos = pkt.positional_data.expect("positional data");
        assert_eq!(pos, positions, "positional coordinates should be preserved");
    }
}

// --- Test: text message to non-member channel ---

#[tokio::test]
async fn text_message_to_channel_user_is_not_in() {
    init_tracing();

    let cfg = ServerConfig {
        permissions: vec![mumblers::server::PermissionRule {
            channel: "Other".into(),
            deny: mumblers::server::TEXT,
            ..Default::default()
        }],
        default_channel: "Lobby".to_string(),
        channels: vec![
            ChannelConfig {
                name: "Lobby".to_string(),
                parent: Some("Root".to_string()),
                description: None,
                position: Some(1),
                max_users: None,
                noenter: None,
                silent: None,
            },
            ChannelConfig {
                name: "Other".to_string(),
                parent: Some("Root".to_string()),
                description: None,
                position: Some(2),
                max_users: None,
                noenter: None,
                silent: None,
            },
        ],
        ..Default::default()
    };
    let (port, _handle) = start_server_with_config(cfg).await;
    sleep(Duration::from_millis(200)).await;

    let (alice, _, _) = connect_client(port, "alice", false).await;
    let (bob, bob_session, _) = connect_client(port, "bob", false).await;

    // Move bob to "Other" channel
    let state = bob.state().await;
    let other_id = state
        .channels
        .lock()
        .await
        .find_by_name("Other")
        .map(|ch| ch.channel_id)
        .expect("Other channel should exist");
    bob.move_user_to_channel(bob_session, other_id)
        .await
        .expect("bob move to Other");
    sleep(Duration::from_millis(200)).await;

    let mut alice_rx = alice.subscribe_events();
    while alice_rx.try_recv().is_ok() {}

    let mut bob_rx = bob.subscribe_events();
    // Alice sends text to "Other" channel (she's not in it)
    let text = mumblers::proto::mumble::TextMessage {
        channel_id: vec![other_id],
        message: "hello from outside".to_string(),
        ..Default::default()
    };
    alice
        .send_message(MumbleMessage::TextMessage(text))
        .await
        .expect("alice send text to Other");

    // Destination policy, not sender membership, controls cross-channel text.
    let denied = wait_for_event(
        &mut alice_rx,
        Duration::from_secs(3),
        |ev| matches!(ev, MumbleEvent::PermissionDenied(pd) if pd.channel_id == Some(other_id)),
    )
    .await;
    assert!(
        denied.is_some(),
        "alice should receive PermissionDenied for cross-channel text"
    );
    assert!(
        wait_for_event(&mut bob_rx, Duration::from_millis(150), |e| matches!(
            e,
            MumbleEvent::TextMessage(_)
        ))
        .await
        .is_none()
    );
}

// --- Test: corrupt/malformed protobuf payloads ---

#[tokio::test]
async fn corrupt_payloads_dont_crash_server() {
    init_tracing();

    let (port, _handle) = start_server().await;
    sleep(Duration::from_millis(200)).await;

    // Connect alice normally
    let (alice, _alice_session, _) = connect_client(port, "alice", false).await;

    // Send garbage data as a UserState message (type 9)
    // This should not crash the server
    let garbage = mumblers::messages::MessageEnvelope {
        kind: mumblers::messages::TcpMessageKind::UserState,
        payload: vec![0xFF, 0xFF, 0xFF, 0x00, 0x01, 0x02],
    };
    let _ = alice.send_message(MumbleMessage::Unknown(garbage)).await;
    sleep(Duration::from_millis(200)).await;

    // Connect bob after the garbage -- server should still be alive
    let cfg_b = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username("bob")
        .accept_invalid_certs(true)
        .build();
    let mut bob = MumbleConnection::new(cfg_b);
    let mut bob_events = bob.subscribe_events();
    bob.connect()
        .await
        .expect("bob should connect after garbage");
    let bob_session = bob.state().await.session_id.expect("bob session");
    assert!(
        wait_for_event(&mut bob_events, Duration::from_secs(5), |ev| {
            matches!(ev, MumbleEvent::ServerSync(sync) if sync.session == Some(bob_session))
        })
        .await
        .is_some(),
        "bob should receive ServerSync (server survived garbage)"
    );
}

// --- Test: rapid connect/disconnect cycles ---

#[tokio::test]
async fn rapid_connect_disconnect_cycles() {
    init_tracing();

    let (port, _handle) = start_server().await;
    sleep(Duration::from_millis(200)).await;

    // Connect and immediately disconnect 10 clients
    for i in 0..10 {
        let cfg = ConnectionConfig::builder("127.0.0.1")
            .port(port)
            .username(format!("rapid{i}"))
            .accept_invalid_certs(true)
            .build();
        let mut client = MumbleConnection::new(cfg);
        let _ = client.connect().await;
        drop(client);
    }

    sleep(Duration::from_millis(300)).await;

    // Now connect a real client and verify the server is healthy
    let (observer, _obs_session, _obs_events) = connect_client(port, "observer", false).await;

    // The observer should see only itself (all rapid clients disconnected)
    let state = observer.state().await;
    assert_eq!(
        state.users.len(),
        1,
        "only the observer should be connected"
    );
}

#[tokio::test]
async fn private_position_and_gain() {
    let (port, _) = start_server().await;
    let (a, id, _) = connect_client(port, "speaker", true).await;
    let (b, _, _) = connect_client(port, "matching", false).await;
    let (c, _, _) = connect_client(port, "other", true).await;
    let mut monitor = c.subscribe_events();
    for (peer, context) in [(&a, 1), (&b, 1), (&c, 2)] {
        let mut events = peer.subscribe_events();
        let session = peer.state().await.session_id;
        peer.send_message(MumbleMessage::UserState(
            mumblers::proto::mumble::UserState {
                session,
                plugin_context: Some(vec![context]),
                plugin_identity: Some("private".into()),
                ..Default::default()
            },
        ))
        .await
        .unwrap();
        wait_for_event(
            &mut events,
            Duration::from_secs(1),
            |e| matches!(e,MumbleEvent::UserState(s) if s.session==session && s.actor==session),
        )
        .await
        .unwrap();
    }
    while let Ok(event) = monitor.try_recv() {
        if let MumbleEvent::UserState(s) = event {
            assert!(s.plugin_identity.is_none() && s.plugin_context.is_none());
        }
    }
    let mut yes = b.subscribe_events();
    let mut no = c.subscribe_events();
    a.send_audio(VoicePacket {
        header: AudioHeader::Target(0),
        sender_session: Some(9999),
        frame_number: 0,
        opus_data: vec![0xf8, 255, 254],
        positional_data: Some([1., 2., 3.]),
        volume_adjustment: Some(2.),
        is_terminator: false,
    })
    .await
    .unwrap();
    for (rx, xyz) in [(&mut yes, Some([1., 2., 3.])), (&mut no, None)] {
        let Some(MumbleEvent::UdpAudio(p)) = wait_for_event(rx, Duration::from_secs(1), |e| {
            matches!(e, MumbleEvent::UdpAudio(_))
        })
        .await
        else {
            panic!()
        };
        assert_eq!(p.sender_session, Some(id));
        assert_eq!(p.positional_data, xyz);
        assert_eq!(p.volume_adjustment, None);
    }
}

#[cfg(feature = "audio")]
#[tokio::test]
async fn simultaneous_pcm_survives_jitter_loss_and_disable() {
    use mumblers::audio::AudioEncoder;
    for udp in [false, true] {
        let (port, _) = start_server().await;
        let (a, aid, _) = connect_client(port, "speaker-a", udp).await;
        let (b, bid, _) = connect_client(port, "speaker-b", !udp).await;
        let (listener, _, _) = connect_client(port, "listener", udp).await;
        let mut rx = listener.subscribe_events();
        let make = |period| {
            let mut enc = AudioEncoder::new(0).unwrap();
            (0..6)
                .map(|k| {
                    enc.encode_frame(
                        &(0..960)
                            .map(|i| (((i + 960 * k) % period - 20) * 300) as i16)
                            .collect::<Vec<_>>(),
                    )
                    .unwrap()
                })
                .collect::<Vec<_>>()
        };
        let left = make(41);
        let right = make(79);
        if udp {
            let mut ack = a.subscribe_events();
            listener.send_audio(left[0].clone()).await.unwrap();
            wait_for_event(&mut ack, Duration::from_secs(2), |e| {
                matches!(e, MumbleEvent::UdpAudio(_))
            })
            .await
            .unwrap();
        }
        for i in [1, 0, 1, 3, 4] {
            a.send_audio(left[i].clone()).await.unwrap();
            b.send_audio(right[i].clone()).await.unwrap();
        }
        let mut decoded = std::collections::HashMap::<u32, Vec<_>>::new();
        tokio::time::timeout(Duration::from_secs(2), async {
            while decoded.values().map(Vec::len).sum::<usize>() < 8 {
                if let MumbleEvent::AudioChunk { session_id, chunk } = rx.recv().await.unwrap() {
                    decoded.entry(session_id).or_default().push(chunk);
                }
            }
        })
        .await
        .unwrap();
        for (id, packets) in [(aid, &left), (bid, &right)] {
            let chunks = &decoded[&id];
            assert_eq!(
                chunks.iter().map(|p| p.frame_number).collect::<Vec<_>>(),
                [0, 2, 6, 8]
            );
            let mut decoder = opus::Decoder::new(48000, opus::Channels::Mono).unwrap();
            for (p, i) in chunks.iter().zip([0, 1, 3, 4]) {
                let mut pcm = [0; 960];
                decoder
                    .decode(&packets[i].opus_data, &mut pcm, false)
                    .unwrap();
                assert!(p.pcm == pcm, "decoder not in sequence");
                assert_eq!(p.sender_session, Some(id));
                assert!(p.arrival_time.elapsed() < Duration::from_millis(500));
            }
        }
        let manager = listener.audio_playback().unwrap();
        manager.set_receive_sound(aid, false).await;
        a.send_audio(left[5].clone()).await.unwrap();
        b.send_audio(right[5].clone()).await.unwrap();
        wait_for_event(&mut rx, Duration::from_secs(1), |e| {
            if let MumbleEvent::AudioChunk { session_id, .. } = e {
                assert_eq!(*session_id, bid);
                true
            } else {
                false
            }
        })
        .await
        .unwrap();
        manager.set_receive_sound(aid, true).await;
        assert!(
            wait_for_event(&mut rx, Duration::from_millis(150), |e| matches!(
                e,
                MumbleEvent::AudioChunk { .. }
            ))
            .await
            .is_none()
        );
    }
}

#[cfg(feature = "audio")]
#[tokio::test]
async fn departure_discards_pending_pcm() {
    let (port, _) = start_server().await;
    let (a, id, _) = connect_client(port, "departing", false).await;
    let (b, _, _) = connect_client(port, "receiving", false).await;
    let mut events = b.subscribe_events();
    let manager = b.audio_playback().unwrap();
    let mut enc = mumblers::audio::AudioEncoder::new(0).unwrap();
    let mut p = enc.encode_frame(&[345; 960]).unwrap();
    p.sender_session = Some(id);
    manager.ingest(&p).await.unwrap();
    drop(a);
    wait_for_event(
        &mut events,
        Duration::from_secs(2),
        |e| matches!(e,MumbleEvent::UserRemove(r) if r.session==id),
    )
    .await
    .unwrap();
    assert!(manager.drain_all().await.is_empty());
    assert!(
        wait_for_event(&mut events, Duration::from_millis(150), |e| matches!(
            e,
            MumbleEvent::AudioChunk { .. }
        ))
        .await
        .is_none()
    );
}
#[tokio::test]
async fn moderator_controls_delivery() {
    let access_token = format!("{:x}", rand::random::<u128>());
    use mumblers::{proto::mumble::UserState, server::PermissionRule};
    let cfg = ServerConfig {
        groups: [("mods".into(), vec![access_token.clone()])].into(),
        permissions: vec![PermissionRule {
            channel: "Root".into(),
            group: Some("mods".into()),
            allow: 16,
            deny: 0,
        }],
        ..Default::default()
    };
    let (port, _) = start_server_with_config(cfg).await;
    let (mod_peer, _, mut events) = connect_client(port, "Mod", false).await;
    let (speaker, id, _) = connect_client(port, "Member", true).await;
    mod_peer.replace_tokens(vec![access_token]).await.unwrap();
    for (i, suppressed) in [false, true, false].into_iter().enumerate() {
        mod_peer
            .send_message(MumbleMessage::UserState(UserState {
                session: Some(id),
                suppress: Some(suppressed),
                ..Default::default()
            }))
            .await
            .unwrap();
        wait_for_event(&mut events,Duration::from_secs(2),|e|matches!(e,MumbleEvent::UserState(u) if u.session==Some(id)&&u.suppress==Some(suppressed)&&u.actor.is_some())).await.unwrap();
        speaker
            .send_audio(VoicePacket {
                header: AudioHeader::Target(0),
                frame_number: i as u64,
                opus_data: vec![248, 255, 254],
                sender_session: None,
                volume_adjustment: None,
                positional_data: None,
                is_terminator: false,
            })
            .await
            .unwrap();
        assert_eq!(
            wait_for_event(
                &mut events,
                Duration::from_millis(300),
                |e| matches!(e,MumbleEvent::UdpAudio(p) if p.sender_session==Some(id))
            )
            .await
            .is_some(),
            !suppressed
        );
    }
}
