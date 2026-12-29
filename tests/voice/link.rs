//! Per-peer loopback bridge. Only Alice is armed. TLS passes through untouched. The two UDP
//! directions have separate counters and at most one held datagram each.
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::{Duration, Instant};

pub const SECONDS: u64 = 1800;

#[derive(Debug, PartialEq, Eq)]
pub enum Speech {
    Normal,
    Tunnel,
    Terminal,
    Pause,
    Restart,
}

pub fn speech(ms: u64, controlled: bool) -> Speech {
    match ms {
        602_000..647_000 | 1_202_000..1_247_000 if controlled => Speech::Tunnel,
        1_439_980 => Speech::Terminal,
        1_440_000..1_442_000 | 1_560_000..1_566_000 => Speech::Pause,
        1_442_000 | 1_566_000 => Speech::Restart,
        _ => Speech::Normal,
    }
}

#[derive(Default)]
struct Leg {
    loss: usize,
    shuffle: usize,
    held: Option<Vec<u8>>,
    sent: usize,
}

impl Leg {
    fn forward(&mut self, second: u64, outbound: bool, packet: &[u8]) -> Vec<Vec<u8>> {
        let mut batch = Vec::with_capacity(2);
        if !(420..430).contains(&second) {
            batch.extend(self.held.take());
        }
        match second {
            300..315 => {
                self.loss += 1;
                if self.loss.is_multiple_of(5) {
                    return batch;
                }
            }
            420..430 => {
                self.shuffle += 1;
                match self.shuffle % 10 {
                    2 => {
                        self.held = Some(packet.to_vec());
                        return batch;
                    }
                    4 => batch.push(packet.to_vec()),
                    _ => {}
                }
            }
            600..645 => return batch,
            1200..1245 if outbound => return batch,
            _ => {}
        }
        batch.push(packet.to_vec());
        batch.extend(self.held.take());
        self.sent += batch.len();
        batch
    }
}

// Observe only successful forwards, never the contents of TLS or UDP.
type Observer = Arc<dyn Fn(Duration, bool, bool, usize) + Send + Sync>;
#[derive(Clone, Default)]
struct Tap {
    origin: Arc<OnceLock<Instant>>,
    observer: Option<Observer>,
}
impl Tap {
    fn forwarded(&self, up: bool, tcp: bool, size: usize) {
        if let (Some(start), Some(observe)) = (self.origin.get(), &self.observer) {
            observe(start.elapsed(), up, tcp, size);
        }
    }
}

async fn pipe(
    mut src: tokio::net::tcp::ReadHalf<'_>,
    mut dst: tokio::net::tcp::WriteHalf<'_>,
    tap: &Tap,
    up: bool,
) -> std::io::Result<()> {
    let mut buffer = [0; 8192];
    loop {
        let n = src.read(&mut buffer).await?;
        if n == 0 {
            return dst.shutdown().await;
        }
        dst.write_all(&buffer[..n]).await?;
        tap.forwarded(up, true, n);
    }
}

pub struct Link {
    pub port: u16,
    origin: Arc<OnceLock<Instant>>,
    counts: Arc<[AtomicUsize; 2]>,
    tls: JoinHandle<()>,
    udp: JoinHandle<()>,
}

impl Link {
    pub async fn start(server_port: u16) -> Self {
        Self::observed(server_port, None).await
    }
    pub async fn observed(server_port: u16, observer: Option<Observer>) -> Self {
        let server = SocketAddr::from(([127, 0, 0, 1], server_port));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        let socket = UdpSocket::bind(local).await.unwrap();
        let tap = Tap {
            observer,
            ..Default::default()
        };
        let tcp = tap.clone();
        let tls = tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut upstream = TcpStream::connect(server).await.unwrap();
            let (cr, cw) = client.split();
            let (sr, sw) = upstream.split();
            tokio::try_join!(pipe(cr, sw, &tcp, true), pipe(sr, cw, &tcp, false)).unwrap();
        });
        let origin = tap.origin.clone();
        let counts = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
        let udp = tokio::spawn(relay(socket, server, tap, counts.clone()));
        Self {
            port: local.port(),
            origin,
            tls,
            udp,
            counts,
        }
    }

    pub fn counts(&self) -> [usize; 2] {
        std::array::from_fn(|i| self.counts[i].load(Ordering::Relaxed))
    }

    pub fn arm(&self, start: Instant) {
        self.origin.set(start).unwrap();
    }

    pub fn check(&self) {
        assert!(
            !self.tls.is_finished() && !self.udp.is_finished(),
            "peer link stopped"
        );
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.tls.abort();
        self.udp.abort();
    }
}

async fn relay(socket: UdpSocket, server: SocketAddr, tap: Tap, counts: Arc<[AtomicUsize; 2]>) {
    let origin = &tap.origin;
    let mut client = None;
    let (mut up, mut down) = (Leg::default(), Leg::default());
    let mut buf = [0; 65536];
    let mut last = None;
    loop {
        let (size, from) = socket.recv_from(&mut buf).await.unwrap();
        let outbound = from != server;
        let (leg, to) = if outbound {
            assert_eq!(*client.get_or_insert(from), from);
            (&mut up, server)
        } else {
            (&mut down, client.expect("unsolicited UDP"))
        };
        let elapsed = origin.get().map(Instant::elapsed).unwrap_or(Duration::ZERO);
        let second = elapsed.as_secs();
        let batch = leg.forward(second, outbound, &buf[..size]);
        if origin.get().is_some() && std::env::var_os("VOICE_EVIDENCE").is_some() {
            eprintln!(
                "link us={} up={outbound} bytes={size} forwarded={}",
                elapsed.as_micros(),
                batch.len()
            );
        }
        for packet in batch {
            socket.send_to(&packet, to).await.unwrap();
            tap.forwarded(outbound, false, packet.len());
            counts[usize::from(!outbound)].fetch_add(1, Ordering::Relaxed);
        }
        if origin.get().is_some() && last != Some(second) {
            eprintln!(
                "Alice UDP t={elapsed:?} forwarded up={} down={}",
                up.sent, down.sent
            );
            last = Some(second);
        }
    }
}

// Exercise the real relay sockets at selected offsets without waiting for
// the wall-clock profile. This checks only the controller, not recovery.
#[tokio::test]
async fn relay_impairs_each_direction_independently() {
    use tokio::time::timeout;
    for (offset, expected) in [(300, &[1, 2, 3, 4, 6][..]), (420, &[1, 3, 2, 4, 4, 5, 6])] {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let link = Link::start(server.local_addr().unwrap().port()).await;
        let proxy = SocketAddr::from(([127, 0, 0, 1], link.port));
        link.arm(Instant::now() - Duration::from_secs(offset));
        for (src, dst) in [(&client, &server), (&server, &client)] {
            for i in 1..=6 {
                src.send_to(&[i], proxy).await.unwrap();
            }
            for &value in expected {
                let mut buf = [0];
                let (_, addr) = timeout(Duration::from_secs(1), dst.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(addr, proxy);
                assert_eq!(buf[0], value);
            }
        }
        assert_eq!(link.counts(), [expected.len(); 2]);
    }
}

#[test]
fn exact_profile_boundaries() {
    for outbound in [true, false] {
        let mut leg = Leg::default();
        let mut sequence = |second, count| {
            (1..=count)
                .flat_map(|i| leg.forward(second, outbound, &[i]))
                .flatten()
                .collect::<Vec<u8>>()
        };
        assert_eq!(sequence(299, 5), [1, 2, 3, 4, 5]);
        assert_eq!(sequence(300, 10), [1, 2, 3, 4, 6, 7, 8, 9]);
        assert_eq!(sequence(315, 5), [1, 2, 3, 4, 5]);
        assert_eq!(sequence(420, 10), [1, 3, 2, 4, 4, 5, 6, 7, 8, 9, 10]);
        assert_eq!(sequence(429, 2), [1]);
        assert_eq!(sequence(430, 1), [2, 1]);
        for onset in [600, 1200] {
            for second in onset..onset + 45 {
                assert_eq!(sequence(second, 1).is_empty(), onset == 600 || outbound);
            }
            assert_eq!(sequence(onset + 45, 1), [1]);
        }
    }
    let steps = (0..SECONDS * 1000).step_by(20);
    assert_eq!(
        steps
            .clone()
            .filter(|&t| speech(t, true) == Speech::Tunnel)
            .count(),
        4500
    );
    assert_eq!(
        steps
            .clone()
            .filter(|&t| speech(t, false) == Speech::Tunnel)
            .count(),
        0
    );
    assert_eq!(
        steps
            .clone()
            .filter(|&t| speech(t, false) == Speech::Pause)
            .count(),
        400
    );
    for start in [602_000, 1_202_000] {
        assert_eq!(speech(start - 20, true), Speech::Normal);
        assert_eq!(speech(start, true), Speech::Tunnel);
        assert_eq!(speech(start + 45_000, true), Speech::Normal);
    }
    assert_eq!(speech(1_439_980, true), Speech::Terminal);
    assert_eq!(speech(1_559_980, true), Speech::Normal);
    for end in [1_442_000, 1_566_000] {
        assert_eq!(speech(end, true), Speech::Restart);
    }
}
