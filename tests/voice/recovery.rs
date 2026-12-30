//! Per-call evidence. Only a fully decoded marker can satisfy a deadline.
use super::{MARK, RATE};
use mumblers::state::VoiceRoute::{self, Tcp, Udp};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const BLACKOUTS: [usize; 2] = [600, 1200];

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Budget {
    Percent(usize),
    Recovery(VoiceRoute, usize),
}

pub fn budget(second: usize, speaker: u32) -> Budget {
    if speaker <= 2 {
        for onset in BLACKOUTS {
            if (onset..onset + 15).contains(&second) {
                return Budget::Recovery(Tcp, onset + 15);
            }
            if (onset + 45..onset + 65).contains(&second) {
                return Budget::Recovery(Udp, onset + 65);
            }
        }
        if matches!(second, 300..315 | 420..430) {
            return Budget::Percent(70);
        }
    }
    Budget::Percent(95)
}

#[derive(Default)]
struct Direction {
    // Times are samples on the same monotonic clock as the marker matcher.
    wire: Vec<(usize, VoiceRoute)>,
    audio: Vec<(usize, VoiceRoute)>,
    matches: Vec<(usize, usize)>,
}

impl Direction {
    fn recovered(&self, onset: usize, deadline: usize, route: VoiceRoute) -> Option<usize> {
        self.matches
            .iter()
            .filter_map(|&(source, end)| {
                if source < onset * RATE || end > deadline * RATE {
                    return None;
                }
                // Corroborate the media events with sustained traffic over the
                // marker, not a single TLS control write or UDP keepalive.
                let span = |events: &[(usize, VoiceRoute)], wire: bool| {
                    let mut first = None;
                    let mut last = 0;
                    let mut expected = 0;
                    let mut other = 0;
                    for &(at, observed) in events {
                        if (source..end).contains(&at) {
                            if observed == route {
                                first.get_or_insert(at);
                                last = at;
                                expected += 1;
                            } else {
                                other += 1;
                            }
                        }
                    }
                    // A control write or probe can coexist with speech, but
                    // all observed Audio must be on the recovered route.
                    (expected >= 3 && other <= usize::from(wire)).then_some((first?, last))
                };
                let (a, b) = span(&self.wire, true)?;
                let (c, d) = span(&self.audio, false)?;
                (b.min(d) >= a.max(c) + MARK / 2).then_some(end)
            })
            .min()
    }
}

#[derive(Default)]
struct Call {
    directions: [Direction; 2],
    control: [bool; 2],
}

#[derive(Default, Clone)]
pub struct Recovery(Arc<Mutex<Call>>);

fn sample(t: Duration) -> usize {
    (t.as_nanos() * RATE as u128 / 1_000_000_000) as usize
}

impl Recovery {
    pub fn traffic(&self, t: Duration, up: bool, tcp: bool, size: usize) {
        if size != 0 && matches!(budget(t.as_secs() as usize, 1), Budget::Recovery(..)) {
            let route = if tcp { Tcp } else { Udp };
            eprintln!(
                "wire us={} up={up} route={route:?} bytes={size}",
                t.as_micros()
            );
            self.0.lock().unwrap().directions[usize::from(!up)]
                .wire
                .push((sample(t), route));
        }
    }

    pub fn audio(&self, t: Duration, up: bool, route: Option<VoiceRoute>) {
        if let (Budget::Recovery(..), Some(route)) = (budget(t.as_secs() as usize, 1), route) {
            self.0.lock().unwrap().directions[usize::from(!up)]
                .audio
                .push((sample(t), route));
        }
    }

    pub fn marker(&self, speaker: u32, source: usize, lag: usize) {
        if lag <= RATE / 2 && matches!(budget(source / RATE, speaker), Budget::Recovery(..)) {
            self.0.lock().unwrap().directions[(speaker - 1) as usize]
                .matches
                .push((source, source + lag + MARK));
        }
    }

    pub fn pong(&self, t: Duration, ms: f64) {
        if !ms.is_finite() || ms < 0. {
            return;
        }
        for (i, onset) in BLACKOUTS.into_iter().enumerate() {
            let elapsed = t.as_secs_f64() - onset as f64;
            if elapsed >= ms / 1000. && elapsed < 45. {
                self.0.lock().unwrap().control[i] = true;
            }
        }
    }

    pub fn passed(&self) -> bool {
        self.verify(&BLACKOUTS)
    }
    pub fn first_handover(&self) -> bool {
        self.verify(&BLACKOUTS[..1])
    }
    fn verify(&self, blackouts: &[usize]) -> bool {
        let call = self.0.lock().unwrap();
        let mut passed = true;
        for (i, &onset) in blackouts.iter().enumerate() {
            eprintln!("blackout t={onset} control={}", call.control[i]);
            passed &= call.control[i];
            for start in [onset, onset + 45] {
                let Budget::Recovery(route, deadline) = budget(start, 1) else {
                    return false;
                };
                for (direction, label) in call.directions.iter().zip(["Alice->Bob", "Bob->Alice"]) {
                    let end = direction.recovered(start, deadline, route);
                    eprintln!("recovery {label} t={start} route={route:?} deadline={deadline} decoded_end_sample={end:?}");
                    passed &= end.is_some();
                }
            }
        }
        passed
    }
}

#[test]
fn no_unconditional_recovery_exemptions() {
    use Budget::{Percent, Recovery as Deadline};
    for t in BLACKOUTS {
        for speaker in [1, 2] {
            for second in t - 1..=t + 65 {
                let expected = match second - (t - 1) {
                    1..=15 => Deadline(Tcp, t + 15),
                    46..=65 => Deadline(Udp, t + 65),
                    _ => Percent(95),
                };
                assert_eq!(budget(second, speaker), expected);
                assert_eq!(budget(second, 4), Percent(95));
                assert_eq!(budget(second, 5), Percent(95));
            }
        }
    }
    for t in [300, 314, 420, 429] {
        assert_eq!(budget(t, 1), Percent(70));
    }
    for t in [299, 315, 419, 430] {
        assert_eq!(budget(t, 2), Percent(95));
    }
    assert!(!Recovery::default().passed());
}

// A real correlation result, a route observation and a burst of forwarded
// traffic are separate inputs. No one of the three identifies recovered speech.
fn observations() -> Recovery {
    let evidence = Recovery::default();
    let marker = super::speech(1, 1);
    let mut pcm = vec![0; MARK];
    pcm.extend_from_slice(&marker);
    let (lag, _) = super::locate(&marker, &pcm).unwrap();
    for t in BLACKOUTS {
        evidence.pong(Duration::from_secs((t + 10) as u64), 10.0);
        for (deadline, route) in [(t + 15, Tcp), (t + 65, Udp)] {
            let source = deadline * RATE - 2 * MARK;
            for speaker in [1, 2] {
                evidence.marker(speaker, source, lag);
                for ms in (20..240).step_by(20) {
                    let at = Duration::from_millis((deadline * 1000 - 500 + ms) as u64);
                    evidence.audio(at, speaker == 1, Some(route));
                    evidence.traffic(at, speaker == 1, route == Tcp, 96);
                }
            }
        }
    }
    evidence
}

#[test]
fn each_path_requires_both_directions_at_every_deadline() {
    let a = observations();
    assert!(a.passed(), "exact deadline should count");
    for direction in 0..2 {
        for index in 0..4 {
            let b = observations();
            b.0.lock().unwrap().directions[direction].matches[index].1 += 1;
            assert!(!b.passed(), "one sample late");
            let b = observations();
            b.0.lock().unwrap().directions[direction]
                .matches
                .remove(index);
            assert!(!b.passed(), "missing marker");
        }
    }
    assert!(a.passed());
}

#[test]
fn wrong_or_missing_transport_fails_closed() {
    for direction in 0..2 {
        for wire in [true, false] {
            let call = observations();
            {
                let mut data = call.0.lock().unwrap();
                let d = &mut data.directions[direction];
                let samples = if wire { &mut d.wire } else { &mut d.audio };
                for (_, r) in samples {
                    *r = if *r == Tcp { Udp } else { Tcp };
                }
            }
            assert!(!call.passed());
        }
        let flags_only = observations();
        flags_only.0.lock().unwrap().directions[direction]
            .wire
            .clear();
        assert!(!flags_only.passed());
        let control_only = observations();
        let mut data = control_only.0.lock().unwrap();
        data.directions[direction].wire.truncate(1);
        drop(data);
        assert!(!control_only.passed());
    }
}

#[test]
fn each_blackout_requires_a_complete_matched_round_trip() {
    for (i, t) in BLACKOUTS.into_iter().enumerate() {
        let call = observations();
        call.0.lock().unwrap().control[i] = false;
        call.pong(Duration::from_secs(t as u64), 1.0);
        call.pong(Duration::from_secs((t + 45) as u64), 1.0);
        assert!(!call.passed());
        call.pong(Duration::from_secs((t + 1) as u64), 1.0);
        assert!(call.passed());
    }
}

#[test]
fn unrelated_activity_cannot_prove_recovery() {
    let evidence = observations();
    let mut call = evidence.0.lock().unwrap();
    for (sample, _) in &mut call.directions[0].wire {
        *sample += MARK;
    }
    drop(call);
    assert!(!evidence.passed());
}

#[tokio::test]
async fn observes_forwarded_traffic_on_both_legs() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};
    use tokio::time::{timeout, Instant};
    timeout(Duration::from_secs(3), async {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let socket = UdpSocket::bind(address).await.unwrap();
        let evidence = Recovery::default();
        let observer = evidence.clone();
        let link = super::link::Link::observed(
            address.port(),
            Some(Arc::new(move |t, up, tcp, n| {
                observer.traffic(t, up, tcp, n)
            })),
        )
        .await;
        let local = ("127.0.0.1", link.port);
        let mut client = TcpStream::connect(local).await.unwrap();
        let (mut upstream, _) = server.accept().await.unwrap();
        let voice = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Observe in the return interval, with the bridge open in both directions.
        link.arm(Instant::now() - Duration::from_secs(650));
        client.write_u8(1).await.unwrap();
        assert_eq!(upstream.read_u8().await.unwrap(), 1);
        upstream.write_u8(2).await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), 2);
        voice.send_to(&[3], local).await.unwrap();
        let mut byte = [0];
        let (_, peer) = socket.recv_from(&mut byte).await.unwrap();
        assert_eq!(byte, [3]);
        socket.send_to(&[4], peer).await.unwrap();
        voice.recv_from(&mut byte).await.unwrap();
        assert_eq!(byte, [4]);
        for direction in &evidence.0.lock().unwrap().directions {
            assert_eq!(
                direction.wire.iter().map(|(_, r)| *r).collect::<Vec<_>>(),
                [Tcp, Udp]
            );
        }
        link.check();
    })
    .await
    .unwrap();
}
