//! V8 decoded voice controls. Run with `cargo test --locked --features audio --test interop_voice`.
#![cfg(feature = "audio")]

mod common;
#[path = "voice/link.rs"]
mod link;
#[path = "voice/profile.rs"]
mod profile;
#[path = "voice/recovery.rs"]
mod recovery;
#[path = "voice/writer.rs"]
mod writer;

use common::voice_peer as connect;
use mumblers::audio::{AudioEncoder, AudioHeader};
use mumblers::server::{ChannelConfig, ServerConfig};
use mumblers::{MumbleConnection, MumbleEvent};
use tokio::sync::broadcast;
use tokio::time::{sleep, sleep_until, timeout, Duration, Instant};

const RATE: usize = 48_000;
const MARK: usize = RATE / 4;
const FRAME: usize = RATE / 50;
const SEED: u32 = 45942;

// A fresh excitation per syllable, shaped by a pitch pulse, vocal tract low-pass
// and attack/release. Integer arithmetic keeps the s16le fixture reproducible.
fn speech(speaker: u32, count: usize) -> Vec<i16> {
    markers(speaker, 0, count)
}

fn write_pcm(path: &str, samples: &[i16]) {
    let bytes: Vec<_> = samples.iter().flat_map(|x| x.to_le_bytes()).collect();
    std::fs::write(path, bytes).unwrap();
}

fn markers(speaker: u32, first: usize, count: usize) -> Vec<i16> {
    let mut pcm = Vec::with_capacity(count * MARK);
    for index in first..first + count {
        let mut rng = SEED ^ (speaker << 24) ^ u32::try_from(index).unwrap();
        let (mut a, mut b) = (0, 0);
        let pitch = 240 + (rng as usize % 151);
        for i in 0..MARK {
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            let noise = (rng >> 16) as i32 - 32768;
            let excitation = if i % pitch < 60 { noise } else { noise / 2 };
            a += (excitation - a) / 4;
            b += (a - b) / 4;
            let envelope = i.min(MARK - i).min(960) as i32;
            pcm.push((b * envelope / 960) as i16);
        }
    }
    pcm
}

fn correlation(reference: &[i16], output: &[i16], stride: usize) -> f64 {
    let (mut xy, mut xx, mut yy) = (0i64, 0i64, 0i64);
    for i in (0..reference.len()).step_by(stride) {
        let (x, y) = (i64::from(reference[i]), i64::from(output[i]));
        xy += x * y;
        xx += x * x;
        yy += y * y;
    }
    xy as f64 / (xx as f64 * yy as f64).sqrt().max(1.0)
}

// Search at lower resolution, then verify every sample at the best lag.
fn locate(marker: &[i16], output: &[i16]) -> Option<(usize, f64)> {
    let end = output.len().checked_sub(MARK)?.min(RATE / 2);
    let mut best: Option<(usize, f64)> = None;
    for lag in (0..=end).step_by(4) {
        if correlation(marker, &output[lag..], 64) < 0.4 {
            continue;
        }
        let peak = (lag.saturating_sub(4)..=(lag + 4).min(end))
            .map(|offset| (offset, correlation(marker, &output[offset..], 1)))
            .max_by(|a, b| a.1.total_cmp(&b.1))
            .unwrap();
        if peak.1 < 0.6 {
            continue;
        }
        if let Some((previous, r)) = best {
            // Neighbouring sample offsets can belong to the same peak.
            assert!(previous.abs_diff(peak.0) < FRAME, "replayed marker");
            if r >= peak.1 {
                continue;
            }
        }
        best = Some(peak);
    }
    best
}

fn score(label: &str, input: &[i16], output: &[i16]) -> usize {
    let path = std::env::var("VOICE_PATH").unwrap_or_else(|_| "Rust".into());
    let mut hits = 0;
    let mut last = None;
    for (index, marker) in input.as_chunks::<MARK>().0.iter().enumerate() {
        let start = index * MARK;
        if let Some((lag, r)) = locate(marker, output.get(start..).unwrap_or_default()) {
            assert!(last.is_none_or(|t| start + lag > t), "backwards {label}");
            last = Some(start + lag);
            hits += 1;
            eprintln!("{path} {label} marker={index} lag_samples={lag} correlation={r:.3}");
        }
    }
    eprintln!("{path} {label}: {hits}/{}", input.len() / MARK);
    hits
}

#[test]
#[should_panic(expected = "replayed marker")]
fn rejects_a_second_copy_within_the_latency_budget() {
    let marker = speech(1, 1);
    locate(&marker, &marker.repeat(2));
}

#[test]
fn rejects_wrong_marker_silence_and_excess_delay() {
    let pcm = speech(1, 2);
    let marker = &pcm[..MARK];
    assert!(locate(marker, &pcm[MARK..]).is_none());
    assert!(locate(marker, &speech(2, 3)).is_none());
    let mut delayed = vec![0; RATE / 2];
    assert!(locate(marker, &delayed).is_none());
    delayed.extend(marker);
    assert_eq!(locate(marker, &delayed).unwrap().0, RATE / 2);
    delayed.splice(..0, [0; 96]);
    assert!(locate(marker, &delayed).is_none());
}

async fn send(client: &MumbleConnection, input: &[i16], start: Instant) {
    let mut encoder = AudioEncoder::new(0).unwrap();
    // Drain the encoder's lookahead so the final marker is fully observable.
    for (i, frame) in input
        .as_chunks::<FRAME>()
        .0
        .iter()
        .chain([&[0; FRAME]])
        .enumerate()
    {
        sleep_until(start + Duration::from_millis(i as u64 * 20)).await;
        client
            .send_audio(encoder.encode_frame(frame).unwrap())
            .await
            .unwrap();
    }
}

#[derive(Default)]
struct Sink {
    playback: Vec<i16>,
    decoded: Vec<i16>,
}

// A virtual sink queues one output frame ahead. Use the decoder's playout
// clock, not the jittery time the event consumer woke. A late chunk cannot
// be placed in the past, and missing samples stay silent.
fn record_pcm(pcm: &mut Vec<i16>, due: Duration, observed: Duration, samples: &[i16]) {
    let at = (due + Duration::from_millis(20)).max(observed);
    let offset = (at.as_secs_f64() * RATE as f64).round() as usize;
    if offset > pcm.len() {
        pcm.resize(offset, 0);
    }
    pcm.extend_from_slice(samples);
}

#[test]
fn late_output_is_not_backdated() {
    let mut pcm = Vec::new();
    record_pcm(
        &mut pcm,
        Duration::ZERO,
        Duration::from_secs(1),
        &[3; FRAME],
    );
    assert_eq!(pcm.len(), RATE + FRAME);
    assert!(pcm[..RATE].iter().all(|&x| x == 0));
}

#[test]
fn lost_slots_remain_silent_despite_dispatch_jitter() {
    let mut actual = Vec::new();
    let mut expected = vec![0; FRAME];
    // Distinct samples, unrelated to the correlation fixture. Each fifth
    // frame is absent; the wakeup delay varies on either side of the gap.
    for i in 0..51 {
        if i % 5 == 4 {
            expected.extend([0; FRAME]);
            continue;
        }
        let chunk = [i as i16 + 1; FRAME];
        let due = Duration::from_millis(i * 20);
        let observed = due + Duration::from_micros(if i % 2 == 0 { 1500 } else { 5500 });
        record_pcm(&mut actual, due, observed, &chunk);
        expected.extend_from_slice(&chunk);
    }
    let lead = actual.iter().position(|&x| x != 0).unwrap();
    assert_eq!(
        actual[lead..].iter().filter(|&&v| v == 0).count(),
        10 * FRAME
    );
    assert!(actual[lead..] == expected[FRAME..]);
}

async fn capture(
    mut events: broadcast::Receiver<MumbleEvent>,
    speaker: Option<u32>,
    start: Instant,
    seconds: usize,
) -> Sink {
    let deadline = start + Duration::from_millis(seconds as u64 * 1000 + 500);
    let mut sink = Sink::default();
    let mut decoder = opus::Decoder::new(48000, opus::Channels::Mono).unwrap();
    let mut previous = None;
    while let Ok(event) = tokio::time::timeout_at(deadline, events.recv()).await {
        match event.unwrap() {
            MumbleEvent::UdpAudio(packet) => {
                assert!(speaker.is_some(), "cross-room packet");
                assert_eq!(packet.sender_session, speaker);
                assert_eq!(packet.header, AudioHeader::Context(0));
                assert!(!packet.opus_data.is_empty());
                assert!(
                    previous.is_none_or(|n| n < packet.frame_number),
                    "repeated or backwards clean input"
                );
                previous = Some(packet.frame_number);
                let mut pcm = [0; 5760];
                let size = decoder.decode(&packet.opus_data, &mut pcm, false).unwrap();
                // Independent clean decoder has no scheduled playout clock.
                let offset = (start.elapsed().as_secs_f64() * RATE as f64) as usize;
                if sink.decoded.is_empty() || offset > sink.decoded.len() + FRAME {
                    sink.decoded.resize(offset, 0);
                }
                sink.decoded.extend_from_slice(&pcm[..size]);
            }
            MumbleEvent::AudioChunk { session_id, chunk } => {
                assert_eq!(Some(session_id), speaker);
                assert_eq!(chunk.sender_session, speaker);
                assert_eq!(chunk.header, AudioHeader::Context(0));
                record_pcm(
                    &mut sink.playback,
                    chunk
                        .target_playback_time
                        .saturating_duration_since(start.into_std()),
                    start.elapsed(),
                    &chunk.pcm,
                );
            }
            MumbleEvent::Disconnected { .. } => panic!("lost control"),
            _ => {}
        }
    }
    sink
}

async fn isolate(alice: &MumbleConnection, carol: &MumbleConnection) {
    let id = alice.state().await.session_id.unwrap();
    let monitor = carol.state().await.session_id.unwrap();
    let preflight = speech(3, 4);
    let start = Instant::now();
    let (_, heard) = tokio::join!(
        send(alice, &preflight, start),
        capture(carol.subscribe_events(), Some(id), start, 1)
    );
    if let Some(dir) = std::env::var_os("VOICE_EVIDENCE") {
        let dir = std::path::Path::new(&dir);
        write_pcm(
            dir.join("Carol-preflight.pcm").to_str().unwrap(),
            &preflight,
        );
        write_pcm(
            dir.join("Carol-output.pcm").to_str().unwrap(),
            &heard.playback,
        );
        eprintln!("Carol session={monitor} preflight source={id}");
    }
    assert!(
        score("Carol preflight", &preflight, &heard.playback) == 4,
        "inactive control sink"
    );
    carol.join_channel_by_name("Isolated").await.unwrap();
    timeout(Duration::from_secs(3), async {
        loop {
            let state = alice.state().await;
            if state
                .user_channel(monitor)
                .is_some_and(|room| room != 0 && Some(room) != state.user_channel(id))
            {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("Carol move not observed");
}

fn rooms() -> ServerConfig {
    ServerConfig {
        bind_port: 0,
        udp_bind_port: 0,
        channels: ["Isolated", "Mixed"]
            .map(|name| ChannelConfig {
                name: name.into(),
                parent: Some("Root".into()),
                description: None,
                position: None,
                max_users: None,
                noenter: None,
                silent: None,
            })
            .into(),
        ..Default::default()
    }
}

async fn stock_facing_server() -> mumblers::server::ShutdownHandle {
    use tokio_rustls::rustls;
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let der = cert.serialize_der().unwrap();
    std::fs::write("server.crt", &der).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.serialize_private_key_der().into());
    let tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![der.into()], key)
        .unwrap();
    mumblers::server::MumbleServer::new(rooms(), tls.into())
        .serve()
        .await
        .unwrap()
}

async fn connect_receiver(port: u16) -> MumbleConnection {
    let bob = connect(port, "Bob").await;
    // Ping pairs the address, but only media selects the server's return route.
    // Alice already sent the isolation preflight. Give Bob a private loopback
    // frame so his first room packet cannot switch the downlink mid-capture.
    let id = bob.state().await.session_id.unwrap();
    let mut events = bob.subscribe_events();
    let probe = AudioEncoder::new(31)
        .unwrap()
        .finish_frame(&[0; FRAME])
        .unwrap();
    bob.send_audio(probe).await.unwrap();
    // Wait through playout so the probe cannot enter the measured subscription.
    common::wait_for_event(&mut events, Duration::from_secs(2), |e| {
        matches!(e, MumbleEvent::AudioChunk { session_id, chunk }
            if *session_id == id && chunk.is_terminator)
    })
    .await
    .expect("missing receiver loopback");
    assert_eq!(
        bob.state().await.received_voice_route,
        Some(mumblers::state::VoiceRoute::Udp)
    );
    bob
}

#[tokio::test]
async fn clean_receiver_uses_udp_from_first_room_frame() {
    let (port, server) = common::start_server_with_config(rooms()).await;
    let sender = connect(port, "Alice").await;
    let receiver = connect_receiver(port).await;
    let mut events = receiver.subscribe_events();
    let mut encoder = AudioEncoder::new(0).unwrap();
    // Force the sender to go first, before any room speech from the receiver.
    for number in [0, 2, 4] {
        let mut frame = encoder.encode_frame(&[0; FRAME]).unwrap();
        frame.frame_number = number;
        sender.send_audio(frame).await.unwrap();
        let event = common::wait_for_event(&mut events, Duration::from_secs(2), |e| {
            matches!(e, MumbleEvent::UdpAudio(_))
        })
        .await
        .unwrap();
        assert!(matches!(event, MumbleEvent::UdpAudio(p) if p.frame_number == number));
        assert_eq!(
            receiver.state().await.received_voice_route,
            Some(mumblers::state::VoiceRoute::Udp)
        );
    }
    server.abort();
}

async fn clean(port: u16) {
    let alice = connect(port, "Alice").await;
    let carol = connect(port, "Carol").await;
    isolate(&alice, &carol).await;
    let bob = connect_receiver(port).await;
    let a = alice.state().await.session_id;
    let b = bob.state().await.session_id;
    let left = speech(1, 8);
    let right = speech(2, 8);
    let start = Instant::now();
    let (_, _, at_a, at_b, at_c) = tokio::join!(
        send(&alice, &left, start),
        send(&bob, &right, start),
        capture(alice.subscribe_events(), b, start, 2),
        capture(bob.subscribe_events(), a, start, 2),
        capture(carol.subscribe_events(), None, start, 2)
    );
    assert!(at_c.playback.is_empty() && at_c.decoded.is_empty());
    let ab = score("Alice->Bob", &left, &at_b.playback);
    let ba = score("Bob->Alice", &right, &at_a.playback);
    assert_eq!(score("wrong speaker", &left, &at_a.playback), 0);
    assert_eq!(score("wrong speaker", &right, &at_b.playback), 0);
    assert_eq!((ab, ba), (8, 8));
}

#[tokio::test]
async fn rust_only_clean_control() {
    let (port, server) = common::start_server_with_config(rooms()).await;
    timeout(Duration::from_secs(15), clean(port)).await.unwrap();
    server.abort();
}

#[tokio::test]
#[ignore = "requires isolated tests/voice_stock.py runner"]
async fn stock_desktop_clean() {
    stock_run(0..0).await;
}

#[tokio::test]
#[ignore = "requires isolated tests/voice_stock.py --exercise"]
async fn stock_schedule_smoke() {
    stock_run(0..10).await;
}

#[tokio::test]
#[ignore = "requires isolated tests/voice_stock.py --handover"]
async fn stock_handover_preflight() {
    stock_run(595..670).await;
}

#[tokio::test]
#[ignore = "requires isolated tests/voice_stock.py --long; not post-fix acceptance"]
async fn long_two_way_audio_recovers() {
    stock_run(0..link::SECONDS).await;
}

#[tokio::test]
#[ignore = "requires isolated tests/voice_stock.py --loss"]
async fn stock_loss_window() {
    stock_run(295..320).await;
}

async fn stock_run(schedule: std::ops::Range<u64>) {
    use std::{fs, path::Path};
    let path = std::env::var("VOICE_PATH").expect("use tests/voice_stock.py");
    let server = match path.as_str() {
        "A" => None,
        "B" => Some(stock_facing_server().await),
        _ => panic!("expected A or B"),
    };
    let port = match &server {
        Some(handle) => handle.local_addr().port(),
        None => std::env::var("VOICE_MURMUR_PORT").unwrap().parse().unwrap(),
    };
    let recovery = recovery::Recovery::default();
    let observer = recovery.clone();
    let link = link::Link::observed(
        port,
        Some(std::sync::Arc::new(move |t, up, tcp, size| {
            observer.traffic(t, up, tcp, size)
        })),
    )
    .await;
    let alice = connect(link.port, "Alice").await;
    let carol = connect(port, "Carol").await;
    isolate(&alice, &carol).await;
    let left = speech(1, 20);
    let right = speech(2, 20);
    // Let stock clients settle their audio devices before opening Alice's
    // playout queue. No session changes after the test starts.
    alice.join_channel_by_name("Isolated").await.unwrap();
    let tcp = speech(4, 20);
    let udp = speech(5, 20);
    for (name, samples) in [
        ("Alice.raw", &left),
        ("Bob.raw", &right),
        ("Tcp.raw", &tcp),
        ("Udp.raw", &udp),
    ] {
        write_pcm(name, samples);
    }
    for (name, speaker) in [("Bob", 6), ("Tcp", 7), ("Udp", 8)] {
        write_pcm(&format!("{name}.warm"), &speech(speaker, 4));
    }
    let names = if path == "B" {
        &["Bob", "Tcp", "Udp"][..]
    } else {
        &["Bob"][..]
    };
    let mut peers = Vec::new();
    let mut ports = String::new();
    for &name in names {
        let peer = link::Link::start(port).await;
        ports.push_str(&format!("{name} {}\n", peer.port));
        peers.push((name, peer));
    }
    fs::write("ready.tmp", ports).unwrap();
    fs::rename("ready.tmp", "ready").unwrap();
    let b = timeout(Duration::from_secs(12), async {
        loop {
            if let Some(id) = alice.state().await.get_user_session("Bob") {
                break id;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("stock Bob missing");
    timeout(Duration::from_secs(18), async {
        while !Path::new("settled").exists() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    alice.join_channel(0).await.unwrap();
    timeout(Duration::from_secs(2), async {
        loop {
            let state = alice.state().await;
            if state.user_channel(state.session_id.unwrap()) == Some(0) {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("Alice move not observed");
    let state = alice.state().await;
    assert_eq!(state.user_channel(b), Some(0));
    if path == "B" {
        let room = state
            .channels
            .lock()
            .await
            .find_by_name("Mixed")
            .unwrap()
            .channel_id;
        for name in ["Tcp", "Udp"] {
            let id = state.get_user_session(name).expect("stock mixed peer");
            assert_eq!(state.user_channel(id), Some(room), "{name} in wrong room");
            eprintln!("{name} session={id} room={room}");
        }
    }
    eprintln!(
        "sessions Alice={:?} Bob={b} room={:?} muted={} suppressed={}",
        state.session_id,
        state.user_channel(b),
        state.users[&b].self_mute,
        state.users[&b].suppress
    );
    let start = Instant::now();
    let routes: Vec<_> = peers
        .iter()
        .map(|(name, peer)| (*name, peer, peer.counts()))
        .chain([("Alice", &link, link.counts())])
        .collect();
    if schedule.is_empty() {
        link.arm(start);
    }
    fs::write("go", []).unwrap();
    let (_, at_a, at_c) = tokio::join!(
        send(&alice, &left, start),
        capture(alice.subscribe_events(), Some(b), start, 5),
        capture(carol.subscribe_events(), None, start, 5)
    );
    assert!(at_c.playback.is_empty() && at_c.decoded.is_empty());
    timeout(Duration::from_secs(5), async {
        while !Path::new("done").exists() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    for (name, peer, before) in routes {
        peer.check();
        let after = peer.counts();
        let delta = [after[0] - before[0], after[1] - before[1]];
        eprintln!("path {path} {name} clean UDP [up,down]={delta:?}");
        if name == "Tcp" {
            assert_eq!(delta, [0, 0]);
        } else {
            assert!(
                delta.iter().all(|n| *n >= 100),
                "no sustained UDP for {name}"
            );
        }
    }
    let output = |name: &str| {
        fs::read(format!("{name}/output.raw"))
            .unwrap()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| i16::from_le_bytes(*p))
            .collect::<Vec<_>>()
    };
    if let Some(dir) = std::env::var_os("VOICE_EVIDENCE") {
        let dir = Path::new(&dir);
        write_pcm(
            dir.join("Alice-clean.pcm").to_str().unwrap(),
            &at_a.playback,
        );
        write_pcm(
            dir.join("Alice-independent.pcm").to_str().unwrap(),
            &at_a.decoded,
        );
    }
    let at_b = output("Bob");
    let mut mixed_ok = true;
    if path == "B" {
        let at_tcp = output("Tcp");
        let at_udp = output("Udp");
        let tu = score("stock TCP->UDP", &tcp, &at_udp);
        let ut = score("stock UDP->TCP", &udp, &at_tcp);
        for forbidden in [&left, &right] {
            assert_eq!(score("cross-room", forbidden, &at_tcp), 0);
            assert_eq!(score("cross-room", forbidden, &at_udp), 0);
        }
        for forbidden in [&tcp, &udp] {
            assert_eq!(score("cross-room", forbidden, &at_b), 0);
        }
        mixed_ok = tu >= 19 && ut >= 19;
    }
    let playback = score("stock Bob->AudioChunk", &right, &at_a.playback);
    let ab = score("Alice->stock Bob", &left, &at_b);
    let ba = score("stock Bob->Alice (independent Opus)", &right, &at_a.decoded);
    assert_eq!(score("wrong speaker", &left, &at_a.decoded), 0);
    assert_eq!(score("wrong speaker", &right, &at_b), 0);
    assert!(
        ab >= 19 && ba >= 19 && playback >= 19,
        "main room below 95%: {ab}, {ba}, {playback}"
    );
    assert!(mixed_ok, "mixed room below 95%");
    link.check();
    if !schedule.is_empty() {
        let check_recovery = schedule.contains(&600);
        let full = schedule == (0..link::SECONDS);
        profile::drive(
            &alice,
            &carol,
            b,
            path == "B",
            (&link, &recovery),
            schedule,
            &peers,
        )
        .await;
        if check_recovery {
            assert!(
                if full {
                    recovery.passed()
                } else {
                    recovery.first_handover()
                },
                "missing route recovery or control evidence"
            );
        }
    }
}
