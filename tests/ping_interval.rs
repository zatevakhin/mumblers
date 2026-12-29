use std::time::Duration;

#[tokio::test]
async fn tokio_interval_stays_within_bounds() {
    let interval = Duration::from_millis(50);
    let mut ticker = tokio::time::interval(interval);
    // Skip the immediate first tick to measure steady-state intervals.
    ticker.tick().await;
    let mut previous = tokio::time::Instant::now();
    for _ in 0..5 {
        ticker.tick().await;
        let now = tokio::time::Instant::now();
        let elapsed = now.duration_since(previous);
        assert!(
            elapsed + Duration::from_millis(2) >= interval,
            "tick fired too early: {:?} < {:?}",
            elapsed,
            interval
        );
        assert!(
            elapsed <= interval + Duration::from_millis(20),
            "tick drift too large: {:?} > {:?}",
            elapsed,
            interval + Duration::from_millis(20)
        );
        previous = now;
    }
}

mod common;
use mumblers::{
    messages::{read_envelope, write_message, MessageEnvelope, MumbleMessage, TcpMessageKind},
    proto::mumble::{Ping, ServerSync, Version},
    ConnectionConfig, MumbleConnection, MumbleEvent,
};
use tokio::time::{sleep, timeout};

fn timed_client(port: u16) -> MumbleConnection {
    let mut cfg = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .accept_invalid_certs(true)
        .enable_udp(true)
        .build();
    cfg.ping_interval = Duration::from_millis(100);
    cfg.pong_timeout = Duration::from_millis(650);
    MumbleConnection::new(cfg)
}

#[tokio::test]
async fn scheduled_exchanges_measure_both_directions() {
    let (port, _) = common::start_server().await;
    let mut c = timed_client(port);
    c.connect().await.unwrap();
    c.wait_for_udp_ready(Some(Duration::from_secs(2)))
        .await
        .unwrap();
    let mut events = c.subscribe_events();
    let start = tokio::time::Instant::now();
    for _ in 0..5 {
        common::wait_for_event(&mut events, Duration::from_millis(500), |e| {
            matches!(
                e,
                MumbleEvent::Ping {
                    round_trip_ms: Some(_),
                    ..
                }
            )
        })
        .await
        .unwrap();
    }
    assert!(start.elapsed() >= Duration::from_millis(350));
    let s = c.state().await;
    let remote = s.peer_ping.unwrap();
    assert!(s.ping_received >= 5 && s.ping_sent >= s.ping_received);
    assert!(s.ping_average_ms > 0. && s.ping_variance_ms2 >= 0.);
    assert!(s.udp_ping.samples > 0);
    assert!(s.udp_ping.mean_ms > 0.);
    assert!(remote.good.unwrap() > 0);
    assert_eq!(remote.good, remote.udp_packets);
    assert!(remote.tcp_packets.unwrap() >= 5);
}

#[tokio::test]
async fn mixed_traffic_and_replayed_pong_do_not_renew_deadline() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut c = timed_client(listener.local_addr().unwrap().port());
    let mut events = c.subscribe_events();
    let peer = tokio::spawn(async move {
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
            common::minimal_roster(9)[0].clone(),
            common::minimal_roster(9)[1].clone(),
            MumbleMessage::ServerSync(ServerSync {
                session: Some(9),
                ..Default::default()
            }),
        ] {
            write_message(&mut io, &msg).await.unwrap();
        }
        let MumbleMessage::Ping(first) =
            MumbleMessage::try_from(read_envelope(&mut io).await.unwrap()).unwrap()
        else {
            panic!()
        };
        let pong = MumbleMessage::Ping(Ping {
            timestamp: first.timestamp,
            good: Some(77),
            ..Default::default()
        });
        write_message(&mut io, &pong).await.unwrap();
        let next = read_envelope(&mut io).await.unwrap();
        let MumbleMessage::Ping(second) = MumbleMessage::try_from(next).unwrap() else {
            panic!()
        };
        assert_eq!(second.tcp_packets, Some(1));
        assert_eq!(second.good, Some(0));
        assert!(second.tcp_ping_avg.unwrap() > 0.);
        assert_eq!(second.tcp_ping_var, Some(0.));
        loop {
            sleep(Duration::from_millis(50)).await;
            for msg in [
                pong.clone(),
                MumbleMessage::Ping(Ping {
                    timestamp: Some(42),
                    ..Default::default()
                }),
                MumbleMessage::Unknown(MessageEnvelope::new(TcpMessageKind::Ping, vec![0xff])),
                MumbleMessage::TextMessage(Default::default()),
            ] {
                if write_message(&mut io, &msg).await.is_err() {
                    return;
                }
            }
        }
    });
    c.connect().await.unwrap();
    let event = common::wait_for_event(&mut events, Duration::from_secs(2), |e| {
        matches!(e, MumbleEvent::Disconnected { .. })
    })
    .await;
    assert!(
        matches!(event,Some(MumbleEvent::Disconnected{reason}) if reason.contains("ping timeout"))
    );
    assert_eq!(c.state().await.ping_received, 1);
    timeout(Duration::from_secs(1), peer)
        .await
        .unwrap()
        .unwrap();
}
