//! Real-time schedule. The clean gate and profile share connections. This
//! drives the impairments, not the complete post-fix V8 acceptance oracle.
use super::writer::{Pcm, Recorder};
use super::{
    link::{speech as action, Link, Speech},
    recovery::{budget, Budget, Recovery},
    *,
};
use mumblers::messages::MumbleMessage;
use prost::Message;
use std::{fs, path::Path};

// Generate in five-second blocks, one block ahead of the live sources. The
// quarter-second index never resets across blocks or a transport change.
fn prepare(block: usize, mixed: bool, base: usize) -> Vec<i16> {
    for (name, speaker) in [("Bob", 2), ("Tcp", 4), ("Udp", 5)] {
        if !mixed && speaker != 2 {
            continue;
        }
        let input = markers(speaker, 20 * (base + block + 1), 20);
        write_pcm(&format!("{name}-{block}.pcm"), &input);
    }
    let alice = markers(1, 20 * (base + block + 1), 20);
    write_pcm(&format!("Alice-{block}.pcm"), &alice);
    alice
}

async fn transmit(
    client: &MumbleConnection,
    controlled: bool,
    blocks: usize,
    base: usize,
    start: Instant,
    mut input: Vec<i16>,
    recovery: &Recovery,
) {
    let mut encoder = AudioEncoder::new(0).unwrap();
    let mut previous = Speech::Normal;
    for block in 0..blocks {
        let next = tokio::task::spawn_blocking(move || {
            if block + 1 < blocks {
                prepare(block + 1, controlled, base)
            } else {
                Vec::new()
            }
        });
        for (i, frame) in input.as_chunks::<FRAME>().0.iter().enumerate() {
            let ms = (block * 5000 + i * 20) as u64;
            let deadline = start + Duration::from_millis(ms);
            let polled = start.elapsed().as_micros();
            sleep_until(deadline).await;
            let ready = start.elapsed().as_micros();
            assert!(
                deadline.elapsed() < Duration::from_millis(100),
                "Alice source stalled at {ms} polled_us={polled} ready_us={ready}"
            );
            let mode = action(ms + base as u64 * 5000, controlled);
            if mode != previous {
                eprintln!("Alice t={ms}ms {mode:?}");
            }
            previous = mode;
            if previous == Speech::Pause {
                continue;
            }
            if previous == Speech::Restart {
                encoder.reset_sequence();
            }
            let mut packet = encoder.encode_frame(frame).unwrap();
            packet.is_terminator = previous == Speech::Terminal;
            let route = if previous == Speech::Tunnel {
                Some(mumblers::state::VoiceRoute::Tcp)
            } else {
                client.state().await.voice_route()
            };
            eprintln!(
                "submit us={} due_ms={ms} polled_us={polled} ready_us={ready} frame={} route={route:?} terminal={}",
                start.elapsed().as_micros(),
                packet.frame_number,
                packet.is_terminator
            );
            recovery.audio(
                start.elapsed() + Duration::from_secs((base * 5) as u64),
                true,
                route,
            );
            if previous == Speech::Tunnel {
                // Only controlled Alice on B may explicitly choose the raw TLS route.
                let mut payload = vec![0];
                packet.into_proto().encode(&mut payload).unwrap();
                client
                    .send_message(MumbleMessage::UdpTunnel(payload))
                    .await
                    .unwrap();
            } else {
                client.send_audio(packet).await.unwrap();
            }
        }
        input = next.await.unwrap();
    }
}

// Use the original clock even after a gap; never concatenate output across
// an outage. A block includes the following 500 ms of allowable latency.
fn stock_window(name: &str, block: usize) -> Vec<i16> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = fs::File::open(format!("{name}/scheduled.raw")).unwrap();
    file.seek(SeekFrom::Start((block * 5 * RATE * 2) as u64))
        .unwrap();
    let mut bytes = Vec::new();
    file.take((11 * RATE) as u64)
        .read_to_end(&mut bytes)
        .unwrap();
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| i16::from_le_bytes(*p))
        .collect()
}

fn measure(
    block: usize,
    mixed: bool,
    playback: Vec<i16>,
    base: usize,
    recovery: &Recovery,
) -> bool {
    let second = (base + block) * 5;
    let first = 20 * (base + block + 1);
    let mut passed = true;
    let mut check = |label: &str, speaker, output: &[i16]| {
        let input = markers(speaker, first, 20);
        let label = format!("scheduled {label} t={second}");
        let mut matched = [false; 20];
        let mut last = None;
        for (index, marker) in input.as_chunks::<MARK>().0.iter().enumerate() {
            let offset = index * MARK;
            if let Some((lag, r)) = locate(marker, output.get(offset..).unwrap_or_default()) {
                if last.is_some_and(|t| t >= offset + lag) {
                    eprintln!("FAIL {label} backwards at {index}");
                    passed = false;
                }
                last = Some(offset + lag);
                matched[index] = true;
                recovery.marker(speaker, second * RATE + offset, lag);
                eprintln!("{label} marker={index} lag_samples={lag} correlation={r:.6}");
            }
        }
        let resume = match (speaker, second) {
            (1, 1440) => Some(8),
            (1, 1560) => {
                if matched.iter().any(|&v| v) {
                    eprintln!("FAIL {label} paused speech");
                    passed = false;
                }
                return;
            }
            (1, 1565) => Some(4),
            _ => None,
        };
        let skip = if let Some(index) = resume {
            if !matched[index..index + 4].iter().any(|&v| v) || matched[..index].iter().any(|&v| v)
            {
                eprintln!("FAIL {label} resume");
                passed = false;
            }
            index + 4
        } else {
            0
        };
        let hits = matched[skip..].iter().filter(|&&v| v).count();
        let count = 20 - skip;
        let fraction = match budget(second, speaker) {
            Budget::Recovery(route, deadline) => {
                eprintln!("{label}: {hits}/{count} awaiting {route:?} deadline={deadline}");
                return;
            }
            Budget::Percent(n) => n,
        };
        eprintln!("{label}: {hits}/{count} required={fraction}%");
        if hits * 100 < fraction * count {
            eprintln!("FAIL {label}: {hits}/{count} required={fraction}%");
            passed = false;
        }
    };
    check("Bob->Alice", 2, &playback);
    let bob = stock_window("Bob", block);
    check("Alice->Bob", 1, &bob);
    if mixed {
        let udp = stock_window("Udp", block);
        let tcp = stock_window("Tcp", block);
        check("TCP->UDP", 4, &udp);
        check("UDP->TCP", 5, &tcp);
    }
    passed
}

async fn listen(
    alice: &MumbleConnection,
    bob: u32,
    start: Instant,
    seconds: u64,
    mixed: bool,
    base: usize,
    recovery: &Recovery,
) {
    let mut events = alice.subscribe_events();
    let epoch = start - Duration::from_secs((base * 5) as u64);
    let mut passed = true;
    let mut recorder = std::env::var_os("VOICE_EVIDENCE").map(|dir| {
        let paths = ["Alice-chunks.pcm", "Alice-scheduled.pcm"];
        Recorder::start(
            paths.map(|name| fs::File::create(Path::new(&dir).join(name)).unwrap()),
            128,
        )
    });
    let mut last = start;
    let mut output = Vec::new();
    let mut jobs = tokio::task::JoinSet::new();
    for block in 0..(seconds / 5) as usize {
        let origin = start + Duration::from_secs((block * 5) as u64);
        let deadline = origin + Duration::from_millis(5500);
        while let Ok(event) = tokio::time::timeout_at(deadline, events.recv()).await {
            let now = epoch.elapsed().as_secs();
            match event.unwrap() {
                MumbleEvent::AudioChunk { session_id, chunk } => {
                    assert_eq!(session_id, bob);
                    assert_eq!(chunk.header, AudioHeader::Context(0));
                    let transition = matches!(budget(now as usize, 2), Budget::Recovery(..));
                    if !transition && last.elapsed() > Duration::from_secs(1) {
                        eprintln!("FAIL decoded outage t={now}");
                        passed = false;
                    }
                    last = Instant::now();
                    let due = chunk
                        .target_playback_time
                        .saturating_duration_since(origin.into_std());
                    record_pcm(&mut output, due, origin.elapsed(), &chunk.pcm);
                    eprintln!(
                        "pcm us={} speaker={session_id} frame={} samples={} offset={} due_us={}",
                        start.elapsed().as_micros(),
                        chunk.frame_number,
                        chunk.pcm.len(),
                        block * 5 * RATE + output.len() - chunk.pcm.len(),
                        block as u128 * 5_000_000 + due.as_micros()
                    );
                    if let Some(writer) = &mut recorder {
                        writer
                            .submit(Pcm::Chunk(chunk.pcm))
                            .expect("retain raw chunks");
                    }
                }
                MumbleEvent::UdpAudio(packet) => {
                    assert_eq!(packet.sender_session, Some(bob));
                    let route = alice.state().await.received_voice_route;
                    recovery.audio(epoch.elapsed(), false, route);
                    eprintln!(
                        "receive us={} speaker={bob} frame={} route={:?}",
                        start.elapsed().as_micros(),
                        packet.frame_number,
                        route
                    );
                }
                MumbleEvent::VoiceRouteChanged(route) => {
                    eprintln!("change us={} route={route:?}", start.elapsed().as_micros())
                }
                MumbleEvent::Ping {
                    round_trip_ms: Some(ms),
                    ..
                } => {
                    eprintln!("control us={} rtt_ms={ms}", start.elapsed().as_micros());
                    recovery.pong(epoch.elapsed(), ms);
                }
                MumbleEvent::Disconnected { .. } | MumbleEvent::ServerSync(_) => {
                    panic!("lost original session")
                }
                _ => {}
            }
        }
        while let Some(done) = jobs.try_join_next() {
            passed &= done.unwrap();
        }
        assert!(jobs.len() < 2, "scoring fell behind");
        if output.len() < 5 * RATE {
            output.resize(5 * RATE, 0);
        }
        if let Some(writer) = &mut recorder {
            let n = if block + 1 == (seconds / 5) as usize {
                output.len()
            } else {
                5 * RATE
            };
            writer
                .submit(Pcm::Window(output[..n].to_vec()))
                .expect("retain scheduled PCM");
        }
        let tail = output[5 * RATE..].to_vec();
        let evidence = recovery.clone();
        jobs.spawn_blocking(move || measure(block, mixed, output, base, &evidence));
        output = tail;
    }
    if let Some(writer) = recorder {
        writer.finish().expect("flush PCM evidence");
    }
    assert!(last.elapsed() <= Duration::from_secs(1), "early stop");
    while let Some(done) = jobs.join_next().await {
        passed &= done.unwrap();
    }
    eprintln!("complete marker_checks={passed}");
    assert!(passed, "scheduled evidence failed");
}

pub async fn drive(
    alice: &MumbleConnection,
    carol: &MumbleConnection,
    bob: u32,
    controlled: bool,
    observed: (&Link, &Recovery),
    schedule: std::ops::Range<u64>,
    peers: &[(&str, Link)],
) {
    let (link, recovery) = observed;
    let seconds = schedule.end - schedule.start;
    let base = (schedule.start / 5) as usize;
    let input = prepare(0, controlled, base);
    fs::write("armed", []).unwrap();
    timeout(Duration::from_secs(20), async {
        while !Path::new("begin").exists() {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("both clean gates required");
    let start = Instant::now();
    // Keep source and capture on real elapsed time. Only the impairment
    // controller, marker indices and budgets use the selected schedule slice.
    eprintln!("schedule start={}s duration={seconds}s", schedule.start);
    link.arm(start - Duration::from_secs(schedule.start));
    eprintln!(
        "origin utc_ns={} Carol={:?} isolated_room={:?}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        carol.state().await.session_id,
        alice
            .state()
            .await
            .user_channel(carol.state().await.session_id.unwrap())
    );
    let monitor = async {
        for t in 1..=seconds {
            sleep_until(start + Duration::from_secs(t)).await;
            for (name, peer) in peers {
                peer.check();
                eprintln!(
                    "peer us={} name={name} udp={:?}",
                    start.elapsed().as_micros(),
                    peer.counts()
                );
            }
            if t % 10 == 0 {
                eprintln!(
                    "isolation us={} Carol_clean=true Carol_pongs={}",
                    start.elapsed().as_micros(),
                    carol.state().await.ping_received
                );
            }
        }
    };
    let (_, _, _, negative) = tokio::join!(
        monitor,
        transmit(
            alice,
            controlled,
            (seconds / 5) as usize,
            base,
            start,
            input,
            recovery
        ),
        listen(alice, bob, start, seconds, controlled, base, recovery),
        capture(carol.subscribe_events(), None, start, seconds as usize)
    );
    assert!(negative.playback.is_empty() && negative.decoded.is_empty());
    link.check();
    assert_eq!(alice.state().await.get_user_session("Bob"), Some(bob));
}
