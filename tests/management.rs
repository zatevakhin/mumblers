#![cfg(all(unix, feature = "server-bin"))]
mod common;
use common::wait_for_event;
use mumblers::{
    messages::MumbleMessage as Msg, proto::mumble::UserState, ConnectionConfig, MumbleConnection,
    MumbleError, MumbleEvent,
};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
const WAIT: Duration = Duration::from_secs(5);
struct Fixture {
    root: PathBuf,
    port: u16,
    child: Option<Child>,
    server: CertificateDer<'static>,
    ca: rcgen::Certificate,
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    secret: String,
    guest: String,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(mut p) = self.child.take() {
            let _ = p.kill();
            let _ = p.wait();
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}
impl Fixture {
    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_mumblersd"));
        cmd.env_clear().current_dir(&self.root);
        cmd
    }
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("mrs-account-{}", rand::random::<u128>()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let server = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = rcgen::Certificate::from_params(params).unwrap();
        let client = rcgen::generate_simple_self_signed(vec!["member".into()]).unwrap();
        let f = Self {
            root,
            port,
            child: None,
            server: server.serialize_der().unwrap().into(),
            cert: client.serialize_der_with_signer(&ca).unwrap().into(),
            key: PrivateKeyDer::Pkcs8(client.serialize_private_key_der().into()),
            ca,
            secret: format!("{:x}", rand::random::<u128>()),
            guest: format!("{:x}", rand::random::<u128>()),
        };
        for (file, data) in [
            ("server.pem", server.serialize_pem().unwrap()),
            ("key.pem", server.serialize_private_key_pem()),
            ("ca.pem", f.ca.serialize_pem().unwrap()),
        ] {
            fs::write(f.root.join(file), data).unwrap();
        }
        f.configure(false);
        f
    }
    fn configure(&self, closed: bool) {
        fs::write(self.root.join("mumblers.toml"),format!("bind_host='127.0.0.1'\nbind_port={}\nudp_bind_port=0\ncertificate='server.pem'\nprivate_key='key.pem'\nclient_ca='ca.pem'\nmanaged_directory='accounts'\npassword='{}'\n[[channels]]\nname='Room'\nnoenter={closed}\n",self.port,self.guest)).unwrap();
    }
    fn bootstrap(&self) {
        let mut proc = self
            .command()
            .args(["bootstrap", "--name", "Owner"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let mut input = proc.stdin.take().unwrap();
        writeln!(input, "{}", self.secret).unwrap();
        drop(input);
        assert!(proc.wait().unwrap().success());
    }
    async fn start(&mut self) {
        self.child = Some(
            self.command()
                .arg("serve")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        self.ready().await;
    }
    async fn ready(&mut self) {
        tokio::time::timeout(WAIT, async {
            loop {
                assert!(
                    self.child.as_mut().unwrap().try_wait().unwrap().is_none(),
                    "daemon exited"
                );
                if tokio::net::TcpStream::connect(("127.0.0.1", self.port))
                    .await
                    .is_ok()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
    }
    fn terminate(&mut self) {
        let child = self.child.as_mut().unwrap();
        assert!(Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status()
            .unwrap()
            .success());
        let deadline = std::time::Instant::now() + WAIT;
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        self.child.take();
    }
    fn stop(&mut self) {
        let mut p = self.child.take().unwrap();
        p.kill().unwrap();
        p.wait().unwrap();
    }
    fn client(&self, name: &str, password: &str, cert: bool) -> MumbleConnection {
        let mut builder = ConnectionConfig::builder("127.0.0.1")
            .port(self.port)
            .tls_server_name("localhost")
            .trust_roots(vec![self.server.clone()])
            .username(name)
            .password(password)
            .enable_udp(false);
        if cert {
            builder = builder.client_identity(vec![self.cert.clone()], self.key.clone_key());
        }
        MumbleConnection::new(builder.build())
    }
    async fn login(&self, name: &str, cert: bool) -> MumbleConnection {
        let mut peer = self.client(
            name,
            if name == "Owner" {
                &self.secret
            } else {
                &self.guest
            },
            cert,
        );
        peer.connect().await.unwrap();
        peer
    }
}
#[tokio::test]
async fn stock_text_permissions() {
    use mumblers::proto::mumble::{acl::ChanAcl, Acl, ChannelState};
    let mut f = Fixture::new();
    f.bootstrap();
    f.start().await;
    let first = f.login("First", false).await;
    let second = f.login("Second", false).await;
    let owner = f.login("Owner", false).await;
    for peer in [&first, &second] {
        assert_eq!(peer.state().await.permissions, Some(0xb0e));
        assert_eq!(
            peer.submit_join(1).await.unwrap().wait(WAIT).await,
            mumblers::JoinOutcome::Observed
        );
        let mut events = peer.subscribe_events();
        peer.query_permissions(1).await.unwrap();
        wait_for_event(&mut events,WAIT,|e|matches!(e,MumbleEvent::PermissionQuery(q) if q.channel_id==Some(1)&&q.permissions==Some(0xb0e))).await.unwrap();
        peer.send_message(Msg::ChannelState(ChannelState {
            parent: Some(1),
            name: Some("Temp".into()),
            temporary: Some(true),
            ..Default::default()
        }))
        .await
        .unwrap();
        wait_for_event(&mut events, WAIT, |e| {
            matches!(e, MumbleEvent::PermissionDenied(_))
        })
        .await
        .unwrap();
    }
    for (a, b) in [(&first, &second), (&second, &first)] {
        let actor = a.state().await.session_id;
        let recipient = b.state().await.session_id.unwrap();
        let mut rx = b.subscribe_events();
        a.send_channel_message(1, "room".into()).await.unwrap();
        wait_for_event(&mut rx,WAIT,|e|matches!(e,MumbleEvent::TextMessage(m) if m.actor==actor&&m.channel_id==[1]&&m.message=="room")).await.unwrap();
        a.send_private_message(recipient, "direct".into())
            .await
            .unwrap();
        wait_for_event(&mut rx,WAIT,|e|matches!(e,MumbleEvent::TextMessage(m) if m.actor==actor&&m.session==[recipient]&&m.message=="direct")).await.unwrap();
    }
    let mut events = first.subscribe_events();
    let mut rx = second.subscribe_events();
    owner
        .send_message(Msg::Acl(Acl {
            channel_id: 1,
            acls: vec![ChanAcl {
                group: Some("all".into()),
                deny: Some(0x200),
                ..Default::default()
            }],
            ..Default::default()
        }))
        .await
        .unwrap();
    wait_for_event(
        &mut events,
        WAIT,
        |e| matches!(e,MumbleEvent::PermissionQuery(q) if q.flush==Some(true)),
    )
    .await
    .unwrap();
    first.query_permissions(1).await.unwrap();
    wait_for_event(&mut events,WAIT,|e|matches!(e,MumbleEvent::PermissionQuery(q) if q.channel_id==Some(1)&&q.permissions==Some(0x90e))).await.unwrap();
    first.send_channel_message(1, "room".into()).await.unwrap();
    first
        .send_private_message(second.state().await.session_id.unwrap(), "direct".into())
        .await
        .unwrap();
    for _ in 0..2 {
        wait_for_event(
            &mut events,
            WAIT,
            |e| matches!(e,MumbleEvent::PermissionDenied(d) if d.permission==Some(0x200)),
        )
        .await
        .unwrap();
    }
    assert!(
        wait_for_event(&mut rx, Duration::from_millis(150), |e| matches!(
            e,
            MumbleEvent::TextMessage(_)
        ))
        .await
        .is_none()
    );
}

#[test]
fn numeric_text_rules() {
    use mumblers::server::ServerConfig;
    for field in ["allow", "deny"] {
        let rule = |bits| {
            ServerConfig::from_toml_str(&format!("[[permissions]]\nchannel='Root'\n{field}={bits}"))
        };
        assert!(rule(512).is_ok());
        assert!(rule(1024).is_err());
    }
}

#[tokio::test]
async fn selective_refusal() {
    use mumblers::messages::{MessageEnvelope, TcpMessageKind};
    let mut f = Fixture::new();
    f.bootstrap();
    f.start().await;
    let owner = f.login("Owner", false).await;
    let mut admin = owner.subscribe_events();
    let guest = f.login("Guest", true).await;
    let session = guest.state().await.session_id.unwrap();
    let mut wire = Msg::UserRemove(mumblers::proto::mumble::UserRemove {
        session,
        ban: Some(true),
        ..Default::default()
    })
    .encode()
    .unwrap()
    .payload;
    wire.extend([40, 1, 48, 0]);
    owner
        .send_message(Msg::Unknown(MessageEnvelope::new(
            TcpMessageKind::UserRemove,
            wire,
        )))
        .await
        .unwrap();
    wait_for_event(&mut admin, WAIT, |e| {
        matches!(e, MumbleEvent::PermissionDenied(_))
    })
    .await
    .expect("baseline must refuse selective bans");
    assert!(guest.state().await.is_connected);
}

#[tokio::test]
async fn extension_profiles() {
    use mumblers::messages::BanSelectors;
    let mut f = Fixture::new();
    f.bootstrap();
    let path = f.root.join("mumblers.toml");
    let cfg = fs::read_to_string(&path).unwrap();
    fs::write(
        &path,
        format!("docs_extensions=true\npaused_admission=true\n{cfg}"),
    )
    .unwrap();
    f.start().await;
    assert!(matches!(
        f.client("Guest", &f.guest, false).connect().await,
        Err(MumbleError::Rejected { code: Some(9), .. })
    ));
    f.stop();
    fs::write(&path, format!("docs_extensions=true\n{cfg}")).unwrap();
    f.start().await;
    let owner = f.login("Owner", false).await;
    let mut admin = owner.subscribe_events();
    for certificate in [true, false] {
        let peer = f.login("Guest", certificate).await;
        let sid = peer.state().await.session_id.unwrap();
        owner
            .send_message(
                BanSelectors {
                    ban_ip: Some(!certificate),
                    ban_certificate: Some(certificate),
                }
                .request(sid, None)
                .unwrap(),
            )
            .await
            .unwrap();
        wait_for_event(
            &mut admin,
            WAIT,
            |e| matches!(e,MumbleEvent::UserRemove(r) if r.session==sid&&r.ban==Some(true)),
        )
        .await
        .unwrap();
        owner
            .send_message(Msg::BanList(mumblers::proto::mumble::BanList {
                query: Some(true),
                ..Default::default()
            }))
            .await
            .unwrap();
        let Some(MumbleEvent::BanList(list)) =
            wait_for_event(&mut admin, WAIT, |e| matches!(e, MumbleEvent::BanList(_))).await
        else {
            panic!()
        };
        let last = list.bans.last().unwrap();
        assert_eq!(last.hash.is_some(), certificate);
        assert_eq!(last.address.is_empty(), certificate);
        assert!(matches!(
            f.client("Other", &f.guest, certificate).connect().await,
            Err(MumbleError::Rejected { code: Some(0), .. })
        ));
    }
}

#[tokio::test]
async fn diagnostics() {
    use mumblers::proto::mumble::{Ping, UserStats};
    let mut f = Fixture::new();
    f.bootstrap();
    f.start().await;
    let owner = f.login("Owner", false).await;
    let mut admin = owner.subscribe_events();
    let guest = f.login("Guest", true).await;
    let session = guest.state().await.session_id;
    let mut events = guest.subscribe_events();
    let request = |session, stats_only| {
        Msg::UserStats(UserStats {
            session,
            stats_only: Some(stats_only),
            ..Default::default()
        })
    };
    guest
        .send_message(request(owner.state().await.session_id, false))
        .await
        .unwrap();
    wait_for_event(&mut events, WAIT, |e| {
        matches!(e, MumbleEvent::PermissionDenied(_))
    })
    .await
    .unwrap();
    guest
        .send_message(Msg::Ping(Ping {
            timestamp: Some(77),
            good: Some(41),
            lost: Some(3),
            late: Some(2),
            resync: Some(1),
            tcp_ping_avg: Some(12.),
            tcp_ping_var: Some(3.),
            udp_ping_avg: Some(11.),
            udp_ping_var: Some(2.),
            ..Default::default()
        }))
        .await
        .unwrap();
    wait_for_event(
        &mut events,
        WAIT,
        |e| matches!(e,MumbleEvent::Ping{message,..} if message.timestamp==Some(77)),
    )
    .await
    .unwrap();
    for limited in [true, false] {
        owner.send_message(request(session, limited)).await.unwrap();
        let Some(MumbleEvent::UserStats(reply)) =
            wait_for_event(&mut admin, WAIT, |e| matches!(e, MumbleEvent::UserStats(_))).await
        else {
            panic!("missing stats reply")
        };
        assert_eq!(reply.stats_only, Some(limited));
        assert_eq!(reply.session, session);
        assert!(reply.tcp_packets.unwrap() >= 2);
        assert_eq!(reply.udp_packets, Some(0));
        assert_eq!(reply.from_client.unwrap().good, Some(0));
        let peer = reply.from_server.unwrap();
        assert_eq!(
            (peer.good, peer.late, peer.lost, peer.resync),
            (Some(41), Some(2), Some(3), Some(1))
        );
        assert_eq!(
            (
                reply.tcp_ping_avg,
                reply.tcp_ping_var,
                reply.udp_ping_avg,
                reply.udp_ping_var
            ),
            (Some(12.), Some(3.), Some(11.), Some(2.))
        );
        assert!(reply.rolling_stats.is_none());
        if limited {
            assert!(
                reply.address.is_none()
                    && reply.version.is_none()
                    && reply.certificates.is_empty()
                    && reply.opus.is_none()
                    && reply.onlinesecs.is_none()
                    && reply.bandwidth.is_none()
            );
        } else {
            assert_eq!(reply.address.unwrap().len(), 16);
            assert_eq!(reply.certificates[0], f.cert.as_ref());
            assert!(reply.version.is_some());
            assert_eq!(reply.opus, Some(true));
            assert!(reply.idlesecs.unwrap() <= reply.onlinesecs.unwrap());
        }
    }
    use mumblers::audio::{AudioHeader, VoicePacket};
    let mut udp = MumbleConnection::new(
        ConnectionConfig::builder("127.0.0.1")
            .port(f.port)
            .tls_server_name("localhost")
            .trust_roots(vec![f.server.clone()])
            .username("audio")
            .password(&f.guest)
            .enable_udp(true)
            .build(),
    );
    udp.connect().await.unwrap();
    udp.wait_for_udp_ready(Some(WAIT)).await.unwrap();
    let sid = udp.state().await.session_id;
    udp.send_audio(VoicePacket {
        header: AudioHeader::Target(0),
        sender_session: None,
        frame_number: 1,
        opus_data: vec![0xf8, 255, 254],
        positional_data: None,
        volume_adjustment: None,
        is_terminator: false,
    })
    .await
    .unwrap();
    wait_for_event(
        &mut admin,
        WAIT,
        |e| matches!(e,MumbleEvent::UdpAudio(p) if p.sender_session==sid),
    )
    .await
    .unwrap();
    owner.send_message(request(sid, false)).await.unwrap();
    let Some(MumbleEvent::UserStats(reply)) =
        wait_for_event(&mut admin, WAIT, |e| matches!(e, MumbleEvent::UserStats(_))).await
    else {
        panic!()
    };
    assert!(reply.udp_packets.unwrap() >= 2);
    assert_eq!(reply.from_client.unwrap().good, reply.udp_packets);
    assert!(reply.bandwidth.unwrap() > 0);
}

#[tokio::test]
async fn replace_bans() {
    use mumblers::proto::mumble::{ban_list::BanEntry, BanList};
    let mut f = Fixture::new();
    f.bootstrap();
    f.start().await;
    let owner = f.login("Owner", false).await;
    let mut admin = owner.subscribe_events();
    let guest = f.login("Guest", false).await;
    let mut events = guest.subscribe_events();
    let list = BanList {
        query: Some(false),
        bans: vec![BanEntry {
            address: std::net::Ipv4Addr::LOCALHOST
                .to_ipv6_mapped()
                .octets()
                .to_vec(),
            mask: 128,
            start: Some("2001-01-01T00:00:00Z".into()),
            duration: Some(0),
            ..Default::default()
        }],
    };
    let query = || {
        Msg::BanList(BanList {
            query: Some(true),
            ..Default::default()
        })
    };
    owner
        .send_message(Msg::BanList(list.clone()))
        .await
        .unwrap();
    owner.send_message(query()).await.unwrap();
    wait_for_event(
        &mut admin,
        WAIT,
        |e| matches!(e,MumbleEvent::BanList(l) if l.bans==list.bans),
    )
    .await
    .unwrap();
    guest
        .send_message(Msg::BanList(BanList::default()))
        .await
        .unwrap();
    wait_for_event(&mut events, WAIT, |e| {
        matches!(e, MumbleEvent::PermissionDenied(_))
    })
    .await
    .unwrap();
    assert!(matches!(
        f.client("New", &f.guest, false).connect().await,
        Err(MumbleError::Rejected { code: Some(0), .. })
    ));
    let mut expired = list;
    expired.bans[0].duration = Some(1);
    expired.bans[0].start = Some("2000-01-01T00:00:00Z".into());
    owner.send_message(Msg::BanList(expired)).await.unwrap();
    owner.send_message(query()).await.unwrap();
    wait_for_event(
        &mut admin,
        WAIT,
        |e| matches!(e,MumbleEvent::BanList(l) if l.bans.is_empty()),
    )
    .await
    .unwrap();
    f.login("New", false).await;
}

#[tokio::test]
async fn moderation() {
    use mumblers::proto::mumble::UserRemove;
    let mut f = Fixture::new();
    f.bootstrap();
    f.start().await;
    let owner = f.login("Owner", false).await;
    let mut admin = owner.subscribe_events();
    let actor = owner.state().await.session_id;
    for ban in [false, true] {
        let guest = f.login("Guest", true).await;
        let mut events = guest.subscribe_events();
        let id = guest.state().await.session_id.unwrap();
        let removal = |session| {
            Msg::UserRemove(UserRemove {
                session,
                actor: Some(id),
                reason: Some("decision".into()),
                ban: Some(ban),
            })
        };
        guest.send_message(removal(actor.unwrap())).await.unwrap();
        wait_for_event(&mut events, WAIT, |e| {
            matches!(e, MumbleEvent::PermissionDenied(_))
        })
        .await
        .expect("unauthorized removal must be refused");
        owner.send_message(removal(id)).await.unwrap();
        for stream in [&mut admin, &mut events] {
            wait_for_event(stream,WAIT,|e|matches!(e,MumbleEvent::UserRemove(r) if r.session==id&&r.actor==actor&&r.ban==Some(ban)&&r.reason.as_deref()==Some("decision"))).await.unwrap();
        }
    }
    use mumblers::proto::mumble::BanList;
    let query = || {
        Msg::BanList(BanList {
            query: Some(true),
            ..Default::default()
        })
    };
    owner.send_message(query()).await.unwrap();
    let Some(MumbleEvent::BanList(list)) =
        wait_for_event(&mut admin, WAIT, |e| matches!(e, MumbleEvent::BanList(_))).await
    else {
        panic!()
    };
    assert_eq!(list.bans.len(), 1);
    let entry = &list.bans[0];
    assert_eq!(entry.mask, 128);
    assert_eq!(entry.address.len(), 16);
    assert_eq!(entry.name.as_deref(), Some("Guest"));
    assert_eq!(entry.reason.as_deref(), Some("decision"));
    assert!(entry.hash.is_some() && entry.start.is_some());
    assert_eq!(entry.duration, Some(0));
    let mut invalid = list.clone();
    invalid.bans[0].mask = 129;
    owner.send_message(Msg::BanList(invalid)).await.unwrap();
    wait_for_event(&mut admin, WAIT, |e| {
        matches!(e, MumbleEvent::PermissionDenied(_))
    })
    .await
    .unwrap();
    owner.send_message(query()).await.unwrap();
    wait_for_event(
        &mut admin,
        WAIT,
        |e| matches!(e,MumbleEvent::BanList(result) if result==&list),
    )
    .await
    .unwrap();
    f.stop();
    f.start().await;
    assert!(matches!(
        f.client("Guest", &f.guest, true).connect().await,
        Err(MumbleError::Rejected { code: Some(0), .. })
    ));
}

#[tokio::test]
async fn inherited_access() {
    use mumblers::{
        audio::{AudioHeader, VoicePacket},
        proto::mumble::{
            acl::{ChanAcl, ChanGroup},
            Acl,
        },
        server::{ENTER, MODERATE, SPEAK, TEXT},
    };
    let mut f = Fixture::new();
    f.bootstrap();
    f.start().await;
    let owner = f.login("Owner", false).await;
    let mut admin = owner.subscribe_events();
    let guest = f.login("Guest", true).await;
    let mut rx = guest.subscribe_events();
    let sid = guest.state().await.session_id.unwrap();
    let observer = f.login("Observer", false).await;
    let mut other = observer.subscribe_events();
    owner
        .send_message(Msg::UserState(UserState {
            session: Some(sid),
            user_id: Some(0),
            ..Default::default()
        }))
        .await
        .unwrap();
    let Some(MumbleEvent::UserState(user)) = wait_for_event(
        &mut rx,
        WAIT,
        |e| matches!(e,MumbleEvent::UserState(u) if u.user_id.is_some()),
    )
    .await
    else {
        panic!()
    };
    let id = user.user_id.unwrap();
    let query = Acl {
        channel_id: 1,
        query: Some(true),
        ..Default::default()
    };
    guest.send_message(Msg::Acl(query.clone())).await.unwrap();
    wait_for_event(&mut rx,WAIT,|e|matches!(e,MumbleEvent::PermissionDenied(d) if d.channel_id==Some(1)&&d.permission==Some(1))).await.unwrap();
    for peer in [&guest, &observer] {
        assert_eq!(
            peer.submit_join(1).await.unwrap().wait(WAIT).await,
            mumblers::JoinOutcome::Observed
        );
    }
    let voice = |n| VoicePacket {
        header: AudioHeader::Target(0),
        sender_session: None,
        frame_number: n,
        opus_data: vec![0xf8, 255, 254],
        positional_data: None,
        volume_adjustment: None,
        is_terminator: false,
    };
    guest.send_audio(voice(1)).await.unwrap();
    wait_for_event(&mut other, WAIT, |e| matches!(e, MumbleEvent::UdpAudio(_)))
        .await
        .unwrap();
    let rule = Acl {
        channel_id: 0,
        inherit_acls: Some(true),
        groups: vec![ChanGroup {
            name: "team".into(),
            add: vec![id],
            inherit: Some(true),
            inheritable: Some(true),
            ..Default::default()
        }],
        acls: vec![ChanAcl {
            apply_here: Some(false),
            apply_subs: Some(true),
            group: Some("team".into()),
            deny: Some(ENTER | TEXT | SPEAK),
            grant: Some(MODERATE),
            ..Default::default()
        }],
        ..Default::default()
    };
    owner.send_message(Msg::Acl(rule)).await.unwrap();
    wait_for_event(
        &mut rx,
        WAIT,
        |e| matches!(e,MumbleEvent::PermissionQuery(q) if q.flush==Some(true)),
    )
    .await
    .unwrap();
    wait_for_event(&mut rx,WAIT,|e|matches!(e,MumbleEvent::ChannelState(c) if c.channel_id==Some(1)&&c.can_enter==Some(false))).await.unwrap();
    owner.send_message(Msg::Acl(query.clone())).await.unwrap();
    let Some(MumbleEvent::Acl(mut result)) =
        wait_for_event(&mut admin, WAIT, |e| matches!(e, MumbleEvent::Acl(_))).await
    else {
        panic!("missing ACL query")
    };
    assert_eq!(result.inherit_acls, Some(true));
    assert_eq!(result.groups[0].inherited_members, [id]);
    assert_eq!(result.acls[0].inherited, Some(true));
    assert_eq!(result.acls[0].deny, Some(ENTER | TEXT | SPEAK));
    result.query = Some(false);
    owner.send_message(Msg::Acl(result)).await.unwrap();
    wait_for_event(&mut admin, WAIT, |e| {
        matches!(e, MumbleEvent::PermissionDenied(_))
    })
    .await
    .unwrap();
    guest.send_audio(voice(2)).await.unwrap();
    guest
        .send_channel_message(1, "denied".into())
        .await
        .unwrap();
    wait_for_event(&mut rx, WAIT, |e| {
        matches!(e, MumbleEvent::PermissionDenied(_))
    })
    .await
    .unwrap();
    assert!(
        wait_for_event(&mut other, Duration::from_millis(150), |e| matches!(
            e,
            MumbleEvent::UdpAudio(_) | MumbleEvent::TextMessage(_)
        ))
        .await
        .is_none()
    );
    let subject = observer.state().await.session_id.unwrap();
    guest.mute_user(subject).await.unwrap();
    wait_for_event(
        &mut other,
        WAIT,
        |e| matches!(e,MumbleEvent::UserState(u) if u.mute==Some(true)&&u.actor==Some(sid)),
    )
    .await
    .unwrap();
    assert_eq!(
        guest.submit_join(0).await.unwrap().wait(WAIT).await,
        mumblers::JoinOutcome::Observed
    );
    assert!(matches!(
        guest.submit_join(1).await.unwrap().wait(WAIT).await,
        mumblers::JoinOutcome::Refused(_)
    ));
    owner
        .send_message(Msg::Acl(Acl {
            channel_id: 1,
            groups: vec![ChanGroup {
                name: "team".into(),
                remove: vec![id],
                ..Default::default()
            }],
            ..Default::default()
        }))
        .await
        .unwrap();
    wait_for_event(&mut rx,WAIT,|e|matches!(e,MumbleEvent::ChannelState(c) if c.channel_id==Some(1)&&c.can_enter==Some(true))).await.unwrap();
    assert_eq!(
        guest.submit_join(1).await.unwrap().wait(WAIT).await,
        mumblers::JoinOutcome::Observed
    );
    guest.unmute_user(subject).await.unwrap();
    wait_for_event(
        &mut rx,
        WAIT,
        |e| matches!(e,MumbleEvent::PermissionDenied(d) if d.permission==Some(MODERATE)),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn live_rooms() {
    use mumblers::proto::mumble::{ChannelRemove, ChannelState as Room, ServerConfig as Policy};
    let mut f = Fixture::new();
    f.bootstrap();
    f.start().await;
    let owner = f.login("Owner", false).await;
    let guest = f.login("Guest", false).await;
    let mut rx = guest.subscribe_events();
    let mut admin = owner.subscribe_events();
    let create = |name: &str, parent, temporary| {
        Msg::ChannelState(Room {
            parent: Some(parent),
            name: Some(name.into()),
            temporary: Some(temporary),
            description: Some("details".into()),
            position: Some(3),
            max_users: Some(2),
            ..Default::default()
        })
    };
    owner.send_message(create("New", 0, false)).await.unwrap();
    let Some(MumbleEvent::ChannelState(created)) = wait_for_event(
        &mut rx,
        WAIT,
        |e| matches!(e,MumbleEvent::ChannelState(c) if c.name.as_deref()==Some("New")),
    )
    .await
    else {
        panic!("missing new channel")
    };
    let id = created.channel_id.unwrap();
    assert_eq!(
        (
            created.parent,
            created.position,
            created.max_users,
            created.temporary
        ),
        (Some(0), Some(3), Some(2), Some(false))
    );
    assert_eq!(created.description.as_deref(), Some("details"));
    owner
        .send_message(Msg::ChannelState(Room {
            channel_id: Some(id),
            parent: Some(1),
            links_add: vec![1],
            ..Default::default()
        }))
        .await
        .unwrap();
    wait_for_event(&mut rx,WAIT,|e|matches!(e,MumbleEvent::ChannelState(c) if c.channel_id==Some(id)&&c.parent==Some(1)&&c.links_add==[1])).await.unwrap();
    let state = guest.state().await;
    let room = state.channels.lock().await.get(id).unwrap().clone();
    assert_eq!(room.name.as_deref(), Some("New"));
    assert_eq!(room.position, Some(3));
    for m in [
        create("New", 1, false),
        create("bad/name", 0, false),
        Msg::ChannelState(Room {
            channel_id: Some(1),
            parent: Some(id),
            ..Default::default()
        }),
        Msg::ChannelRemove(ChannelRemove { channel_id: 0 }),
    ] {
        owner.send_message(m).await.unwrap();
        wait_for_event(&mut admin, WAIT, |e| {
            matches!(e, MumbleEvent::PermissionDenied(_))
        })
        .await
        .unwrap();
    }
    guest
        .send_message(create("Unauthorized", 0, false))
        .await
        .unwrap();
    wait_for_event(&mut rx, WAIT, |e| {
        matches!(e, MumbleEvent::PermissionDenied(_))
    })
    .await
    .unwrap();
    owner
        .send_message(Msg::ChannelState(Room {
            channel_id: Some(id),
            links_remove: vec![1],
            ..Default::default()
        }))
        .await
        .unwrap();
    wait_for_event(
        &mut rx,
        WAIT,
        |e| matches!(e,MumbleEvent::ChannelState(c) if c.channel_id==Some(id)&&c.links_remove==[1]),
    )
    .await
    .unwrap();
    assert_eq!(
        guest.submit_join(id).await.unwrap().wait(WAIT).await,
        mumblers::JoinOutcome::Observed
    );
    owner
        .send_message(Msg::ChannelRemove(ChannelRemove { channel_id: id }))
        .await
        .unwrap();
    wait_for_event(
        &mut rx,
        WAIT,
        |e| matches!(e,MumbleEvent::ChannelRemove(r) if r.channel_id==id),
    )
    .await
    .unwrap();
    let state = guest.state().await;
    assert_eq!(state.user_channel(state.session_id.unwrap()), Some(1));
    assert!(state.channels.lock().await.get(id).is_none());
    owner
        .send_message(Msg::ChannelState(Room {
            channel_id: Some(0),
            name: Some("Live".into()),
            ..Default::default()
        }))
        .await
        .unwrap();
    wait_for_event(&mut rx,WAIT,|e|matches!(e,MumbleEvent::ChannelState(c) if c.channel_id==Some(0)&&c.name.as_deref()==Some("Live"))).await.unwrap();
    let mut parent = 1;
    for _ in 1..32 {
        owner
            .send_message(create("Depth", parent, false))
            .await
            .unwrap();
        let Some(MumbleEvent::ChannelState(room)) = wait_for_event(
            &mut admin,
            WAIT,
            |e| matches!(e,MumbleEvent::ChannelState(c) if c.name.as_deref()==Some("Depth")),
        )
        .await
        else {
            panic!()
        };
        parent = room.channel_id.unwrap();
    }
    owner
        .send_message(create("Overflow", parent, false))
        .await
        .unwrap();
    wait_for_event(&mut admin, WAIT, |e| {
        matches!(e, MumbleEvent::PermissionDenied(_))
    })
    .await
    .unwrap();
    owner.send_message(create("Temp", 0, true)).await.unwrap();
    let Some(MumbleEvent::ChannelState(temp)) = wait_for_event(
        &mut admin,
        WAIT,
        |e| matches!(e,MumbleEvent::ChannelState(c) if c.temporary==Some(true)),
    )
    .await
    else {
        panic!()
    };
    let tmp = temp.channel_id.unwrap();
    wait_for_event(
        &mut admin,
        WAIT,
        |e| matches!(e,MumbleEvent::UserState(u) if u.channel_id==Some(tmp)),
    )
    .await
    .unwrap();
    owner
        .send_message(create("Nested", tmp, false))
        .await
        .unwrap();
    wait_for_event(&mut admin, WAIT, |e| {
        matches!(e, MumbleEvent::PermissionDenied(_))
    })
    .await
    .unwrap();
    owner.join_channel(0).await.unwrap();
    wait_for_event(
        &mut admin,
        WAIT,
        |e| matches!(e,MumbleEvent::ChannelRemove(r) if r.channel_id==tmp),
    )
    .await
    .unwrap();
    owner
        .send_message(Msg::ServerConfig(Policy {
            message_length: Some(5),
            ..Default::default()
        }))
        .await
        .unwrap();
    wait_for_event(
        &mut rx,
        WAIT,
        |e| matches!(e,MumbleEvent::ServerConfig(s) if s.message_length==Some(5)),
    )
    .await
    .unwrap();
    assert!(guest
        .send_channel_message(1, "too long".into())
        .await
        .is_err());
    let raw = Msg::TextMessage(mumblers::proto::mumble::TextMessage {
        channel_id: vec![1],
        message: "too long".into(),
        ..Default::default()
    })
    .encode()
    .unwrap();
    guest.send_message(Msg::Unknown(raw)).await.unwrap();
    wait_for_event(&mut rx, WAIT, |e| {
        matches!(e, MumbleEvent::PermissionDenied(_))
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn expired_and_renewed_certificate() {
    let mut f = Fixture::new();
    f.bootstrap();
    f.start().await;
    let owner = f.login("Owner", false).await;
    let issue = |expired| {
        let mut params = rcgen::CertificateParams::default();
        if expired {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        }
        let leaf = rcgen::Certificate::from_params(params).unwrap();
        (
            CertificateDer::from(leaf.serialize_der_with_signer(&f.ca).unwrap()),
            PrivateKeyDer::Pkcs8(leaf.serialize_private_key_der().into()),
        )
    };
    let (old_cert, old_key) = issue(true);
    let (new_cert, new_key) = issue(false);
    f.cert = old_cert;
    f.key = old_key;
    assert!(f.client("Renewed", &f.guest, true).connect().await.is_err());
    f.cert = new_cert;
    f.key = new_key;
    let mut member = f.login("Renewed", true).await;
    let sid = member.state().await.session_id;
    let mut events = member.subscribe_events();
    owner
        .send_message(Msg::UserState(UserState {
            session: sid,
            user_id: Some(0),
            ..Default::default()
        }))
        .await
        .unwrap();
    let Some(MumbleEvent::UserState(update)) = wait_for_event(
        &mut events,
        WAIT,
        |e| matches!(e,MumbleEvent::UserState(u) if u.session==sid&&u.user_id.is_some()),
    )
    .await
    else {
        panic!()
    };
    f.terminate();
    let path = f.root.join("mumblers.toml");
    let cfg = fs::read_to_string(&path).unwrap();
    fs::write(&path, format!("registered_only=true\n{cfg}")).unwrap();
    f.start().await;
    member.reconnect().await.unwrap();
    let state = member.state().await;
    assert_eq!(
        state.users[&state.session_id.unwrap()].user_id,
        update.user_id
    );
    assert!(matches!(
        f.client("Guest", &f.guest, false).connect().await,
        Err(MumbleError::Rejected { .. })
    ));
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "private loopback namespace only; requires an explicit approved tier"]
async fn bounded_endurance() {
    assert!(
        fs::read_to_string("/proc/net/dev")
            .unwrap()
            .lines()
            .skip(2)
            .all(|s| s.trim_start().starts_with("lo:")),
        "isolated loopback required"
    );
    let (count, seconds) = match std::env::var("MUMBLERS_TIER").as_deref() {
        Ok("smoke") => (3, 3),
        Ok("50") => (50, 60),
        Ok("100") => (100, 60),
        Ok("250") => (250, 60),
        Ok("soak") => (50, 86400),
        _ => panic!("choose an approved tier"),
    };
    run_tier(count, seconds, 786432).await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "private loopback namespace only"]
async fn resource_stop_cleanup() {
    assert!(fs::read_to_string("/proc/net/dev")
        .unwrap()
        .lines()
        .skip(2)
        .all(|s| s.trim_start().starts_with("lo:")));
    assert_eq!(run_tier(3, 3, 1).await, Err("resource limit"));
}

#[cfg(target_os = "linux")]
async fn run_tier(count: usize, seconds: u64, rss_limit: u64) -> Result<(), &'static str> {
    use std::{collections::HashSet, time::Instant};
    let mut f = Fixture::new();
    f.bootstrap();
    f.start().await;
    let pid = f.child.as_ref().unwrap().id();
    let descriptors = || fs::read_dir(format!("/proc/{pid}/fd")).unwrap().count() as u64;
    let initial = descriptors();
    let hz = String::from_utf8(
        Command::new("getconf")
            .arg("CLK_TCK")
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .parse::<f64>()
    .unwrap();
    let mut peak = (0u64, 0u64, None::<u64>);
    let mut samples = 0;
    let mut last = None;
    let mut sample = || {
        let prefix = PathBuf::from(format!("/proc/{pid}"));
        let stat = fs::read_to_string(prefix.join("stat")).unwrap();
        let ticks = stat
            .split_whitespace()
            .skip(13)
            .take(2)
            .map(|s| s.parse::<u64>().unwrap())
            .sum::<u64>();
        let rss = fs::read_to_string(prefix.join("status"))
            .unwrap()
            .lines()
            .find(|l| l.starts_with("VmRSS:"))
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u64>()
            .unwrap();
        let fds = fs::read_dir(prefix.join("fd")).unwrap().count() as u64;
        let now = Instant::now();
        let mut cpu = None;
        if let Some((then, old)) = last {
            let seconds = now.duration_since(then).as_secs_f64();
            if seconds >= 1. {
                cpu = Some(((ticks - old) as f64 * 100. / hz / seconds) as u64);
                last = Some((now, ticks));
            }
        } else {
            last = Some((now, ticks));
        }
        peak = (peak.0.max(rss), peak.1.max(fds), peak.2.max(cpu));
        samples += 1;
        rss < rss_limit && fds < 1024 && cpu.is_none_or(|v| v < 200)
    };
    let exercise = async {
        let mut peers = Vec::with_capacity(count);
        for i in 0..count {
            peers.push(
                tokio::time::timeout(WAIT, f.login(&format!("Member{i}"), false))
                    .await
                    .unwrap(),
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut ids = HashSet::new();
        for peer in &peers {
            assert!(ids.insert(peer.state().await.session_id.unwrap()));
        }
        let mut max_ms = 0;
        let mut rounds = 0;
        let mut recovered = false;
        let start = Instant::now();
        let duration = Duration::from_secs(seconds);
        loop {
            let final_round = start.elapsed() >= duration;
            if !recovered && start.elapsed() >= duration / 2 {
                let mut departed = peers[0].subscribe_events();
                let last = peers.last_mut().unwrap();
                let old = last.state().await.session_id.unwrap();
                tokio::time::timeout(WAIT, last.close())
                    .await
                    .unwrap()
                    .unwrap();
                wait_for_event(
                    &mut departed,
                    WAIT,
                    |e| matches!(e,MumbleEvent::UserRemove(r) if r.session==old),
                )
                .await
                .unwrap();
                tokio::time::timeout(WAIT, last.reconnect())
                    .await
                    .unwrap()
                    .unwrap();
                let fresh = last.state().await.session_id.unwrap();
                assert_ne!(fresh, old);
                assert!(ids.remove(&old));
                assert!(ids.insert(fresh));
                recovered = true;
            }
            // Every peer supplies a fresh barrier before its exact roster is checked.
            for peer in &peers {
                let mut events = peer.subscribe_events();
                let began = Instant::now();
                tokio::time::timeout(WAIT,async{
                    peer.query_permissions(0).await.unwrap();
                    wait_for_event(&mut events,WAIT,|e|matches!(e,MumbleEvent::PermissionQuery(q) if q.channel_id==Some(0)&&q.permissions.is_some())).await.unwrap();
                }).await.unwrap();
                max_ms = max_ms.max(began.elapsed().as_millis());
                let state = peer.state().await;
                assert!(state.is_connected);
                assert_eq!(state.users.keys().copied().collect::<HashSet<_>>(), ids);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            rounds += 1;
            if final_round {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert!(recovered);
        let elapsed = start.elapsed();
        assert!(elapsed >= duration);
        eprintln!("hold_ms={} clients={count} rounds={rounds} max_response_ms={max_ms} recovered={recovered}",elapsed.as_millis());
        let mut observer = peers.remove(0);
        for mut peer in peers {
            tokio::time::timeout(WAIT, peer.close())
                .await
                .unwrap()
                .unwrap();
        }
        tokio::time::timeout(WAIT, async {
            while observer.state().await.users.len() != 1 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        tokio::time::timeout(WAIT, observer.close())
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(WAIT, async {
            while descriptors() > initial {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        let mut clean = f.login("Cleanup", false).await;
        assert_eq!(clean.state().await.users.len(), 1);
        clean.close().await.unwrap();
        tokio::time::timeout(WAIT, async {
            while descriptors() > initial {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        eprintln!(
            "sessions_remaining=0 initial_fds={initial} final_fds={}",
            descriptors()
        );
    };
    let mut cadence = tokio::time::interval(Duration::from_millis(200));
    cadence.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let result = {
        tokio::pin!(exercise);
        loop {
            tokio::select! {biased;
                _=cadence.tick()=>if !sample(){break Err("resource limit");},
                ()=&mut exercise=>break Ok(()),
            }
        }
    };
    eprintln!("samples={samples} measured_peak_rss_kib={} measured_peak_fds={} measured_peak_cpu_pct={:?}",peak.0,peak.1,peak.2);
    assert!(f.child.as_mut().unwrap().try_wait().unwrap().is_none());
    f.terminate();
    let root = f.root.clone();
    drop(f);
    assert!(!root.exists());
    eprintln!("daemon_reaped=true fixture_removed=true");
    result
}

#[tokio::test]
#[ignore = "requires age and Python 3.11 in the private devShell"]
async fn encrypted_restore() {
    use std::os::unix::fs::PermissionsExt;
    let mut f = Fixture::new();
    f.bootstrap();
    let service = f.root.join("source");
    fs::create_dir(&service).unwrap();
    fs::set_permissions(&service, fs::Permissions::from_mode(0o700)).unwrap();
    for file in [
        "mumblers.toml",
        "accounts",
        "server.pem",
        "key.pem",
        "ca.pem",
    ] {
        fs::rename(f.root.join(file), service.join(file)).unwrap();
        if file != "accounts" {
            fs::set_permissions(service.join(file), fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    let identity = f.root.join("external.key");
    let recipients = f.root.join("recipients");
    assert!(Command::new("age-keygen")
        .arg("-o")
        .arg(&identity)
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success());
    assert!(Command::new("age-keygen")
        .arg("-y")
        .arg(&identity)
        .stdout(fs::File::create(&recipients).unwrap())
        .status()
        .unwrap()
        .success());
    let root = f.root.clone();
    let run = |op: &str, src: &str, dest: &str, key: &std::path::Path| {
        Command::new("python3")
            .args(["-B", "tools/managed_backup.py", op])
            .arg(root.join(src))
            .arg(root.join(dest))
            .arg(key)
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    };
    f.root = service;
    f.start().await;
    let owner = f.login("Owner", false).await;
    let member = f.login("Member", true).await;
    let session = member.state().await.session_id.unwrap();
    let mut events = member.subscribe_events();
    owner
        .send_message(Msg::UserState(UserState {
            session: Some(session),
            user_id: Some(0),
            ..Default::default()
        }))
        .await
        .unwrap();
    wait_for_event(
        &mut events,
        WAIT,
        |e| matches!(e,MumbleEvent::UserState(u) if u.session==Some(session)&&u.user_id.is_some()),
    )
    .await
    .unwrap();
    let registered = member.state().await.users[&session].user_id.unwrap();
    assert_ne!(registered, 0);
    assert!(!run("backup", "source", "live.age", &recipients));
    f.terminate();
    let path = f.root.join("mumblers.toml");
    let cfg = fs::read_to_string(&path).unwrap();
    fs::write(&path, format!("registered_only=true\n{cfg}")).unwrap();
    assert!(run("backup", "source", "bundle.age", &recipients));
    let mut bytes = fs::read(root.join("bundle.age")).unwrap();
    assert!(bytes.starts_with(b"age-encryption.org/v1"));
    assert!(!bytes
        .windows(f.guest.len())
        .any(|w| w == f.guest.as_bytes()));
    bytes.truncate(bytes.len() / 2);
    fs::write(root.join("partial.age"), bytes).unwrap();
    assert!(!run("restore", "partial.age", "restored", &identity));
    assert!(!root.join("restored").exists());
    assert!(Command::new("python3")
        .args([
            "-B",
            "tests/scheduled_backup.py",
            env!("CARGO_BIN_EXE_mumblersd")
        ])
        .arg(&root)
        .arg(f.port.to_string())
        .status()
        .unwrap()
        .success());
    assert!(run("restore", "scheduled.age", "restored", &identity));
    assert!(!run("restore", "bundle.age", "restored", &identity));
    f.root = root.join("restored");
    f.start().await;
    f.login("Owner", false).await;
    let restored = f.login("Member", true).await.state().await;
    assert_eq!(
        restored.users[&restored.session_id.unwrap()].user_id,
        Some(registered)
    );
    assert!(
        matches!(f.client("Visitor",&f.guest,false).connect().await,Err(MumbleError::Rejected{reason,..}) if reason=="Registration required; contact the server administrator.")
    );
    f.terminate();
    f.root = root;
}

#[tokio::test]
async fn reload_and_health() {
    let mut f = Fixture::new();
    f.bootstrap();
    let log = f.root.join("status");
    f.child = Some(
        f.command()
            .env("NO_COLOR", "1")
            .env("RUST_LOG", "mumblers::audit=info,mumblers::health=info")
            .args(["serve", "--renewal-marker", "renewed"])
            .stdout(fs::File::create(&log).unwrap())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    f.ready().await;
    let established = f.login("Observer", false).await;
    let pid = f.child.as_ref().unwrap().id().to_string();
    let signal = |sig: &str| {
        assert!(Command::new("kill")
            .args([sig, &pid])
            .status()
            .unwrap()
            .success())
    };
    let wait = async |needle: &str| {
        tokio::time::timeout(WAIT, async {
            while !fs::read_to_string(&log).unwrap().contains(needle) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
    };
    let check_health = async |rotations: u64, failures: u64| {
        signal("-USR1");
        let fields = format!("rotations={rotations} failures={failures}");
        wait(&fields).await;
        assert!(fs::read_to_string(&log)
            .unwrap()
            .lines()
            .any(|line| line.contains("local health") && line.contains(&fields)));
    };
    check_health(0, 0).await;
    let mut expired = rcgen::CertificateParams::new(vec!["localhost".into()]);
    expired.not_before = rcgen::date_time_ymd(2000, 1, 1);
    expired.not_after = rcgen::date_time_ymd(2001, 1, 1);
    let expired = rcgen::Certificate::from_params(expired).unwrap();
    fs::write(f.root.join("key.pem"), expired.serialize_private_key_pem()).unwrap();
    fs::write(f.root.join("server.pem"), expired.serialize_pem().unwrap()).unwrap();
    fs::write(f.root.join("renewed"), []).unwrap();
    wait("reload_tls").await;
    let previous = f.login("Previous", false).await;
    let wait_reload = async |n: usize| {
        tokio::time::timeout(WAIT, async {
            while fs::read_to_string(&log)
                .unwrap()
                .matches("reload_tls")
                .count()
                < n
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
    };
    let next = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    fs::write(f.root.join("key.pem"), next.serialize_private_key_pem()).unwrap();
    fs::remove_file(f.root.join("server.pem")).unwrap();
    fs::write(f.root.join("renewed"), []).unwrap();
    wait_reload(2).await;
    let retained = f.login("Retained", false).await;
    let unmatched = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    fs::write(
        f.root.join("server.pem"),
        unmatched.serialize_pem().unwrap(),
    )
    .unwrap();
    signal("-HUP");
    wait_reload(3).await;
    let _unchanged = f.login("StillValid", false).await;
    check_health(0, 3).await;

    // The external publisher knows the intended clients' trust root and hostname.
    use tokio_rustls::rustls::{self, pki_types::UnixTime};
    let issuer = |name: &str| {
        let mut params = rcgen::CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        rcgen::Certificate::from_params(params).unwrap()
    };
    let root = issuer("server root");
    let intermediate = issuer("intermediate");
    let anchor = CertificateDer::from(root.serialize_der().unwrap());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(anchor.clone()).unwrap();
    let verifier = rustls::client::WebPkiServerVerifier::builder(std::sync::Arc::new(roots))
        .build()
        .unwrap();
    let leaf = next.serialize_pem_with_signer(&intermediate).unwrap();
    let chain = leaf.clone() + &intermediate.serialize_pem_with_signer(&root).unwrap();
    // A matching leaf/key alone can start, but cannot satisfy this client.
    let mut incomplete = Fixture::new();
    incomplete.bootstrap();
    incomplete.server = anchor.clone();
    fs::write(incomplete.root.join("server.pem"), &leaf).unwrap();
    fs::write(
        incomplete.root.join("key.pem"),
        next.serialize_private_key_pem(),
    )
    .unwrap();
    incomplete.start().await;
    assert!(incomplete
        .client("Missing", &incomplete.guest, false)
        .connect()
        .await
        .is_err());
    incomplete.terminate();

    let publish = |pem: &str, name: &'static str| {
        use rustls::{client::danger::ServerCertVerifier, pki_types::pem::PemObject};
        let certificates = CertificateDer::pem_slice_iter(pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let (server, issuers) = certificates.split_first().unwrap();
        verifier.verify_server_cert(
            server,
            issuers,
            &name.try_into().unwrap(),
            &[],
            UnixTime::now(),
        )?;
        fs::write(f.root.join("server.pem"), pem).unwrap();
        fs::write(f.root.join("renewed"), []).unwrap();
        Ok::<_, rustls::Error>(())
    };
    let stamp = fs::metadata(f.root.join("renewed"))
        .unwrap()
        .modified()
        .unwrap();
    assert!(matches!(
        publish(&leaf, "localhost"),
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer
        ))
    ));
    assert!(publish(&chain, "wrong.invalid").is_err());
    assert_eq!(
        fs::metadata(f.root.join("renewed"))
            .unwrap()
            .modified()
            .unwrap(),
        stamp
    );
    publish(&chain, "localhost").unwrap();
    wait_reload(4).await;
    check_health(1, 3).await;
    assert!(f.client("OldPin", &f.guest, false).connect().await.is_err());
    f.server = anchor;
    let fresh = f.login("Fresh", false).await;
    for peer in [&established, &previous, &retained, &fresh] {
        let mut rx = peer.subscribe_events();
        peer.query_permissions(0).await.unwrap();
        wait_for_event(
            &mut rx,
            WAIT,
            |e| matches!(e,MumbleEvent::PermissionQuery(q) if q.channel_id==Some(0)),
        )
        .await
        .unwrap();
    }
    f.terminate();
}

#[tokio::test]
async fn minimum_handshake() {
    let mut f = Fixture::new();
    f.bootstrap();
    let path = f.root.join("mumblers.toml");
    let cfg = fs::read_to_string(&path).unwrap();
    for budget in [2, 256] {
        fs::write(&path, format!("control_per_second={budget}\n{cfg}")).unwrap();
        f.start().await;
        let guest = f.login("Ordinary", false).await;
        assert!(guest.state().await.is_connected);
        f.terminate();
    }
    assert!(mumblers::server::ServerConfig::from_toml_str("control_per_second=1").is_err());
}

#[tokio::test]
async fn audit_is_redacted() {
    let mut f = Fixture::new();
    f.bootstrap();
    let log = f.root.join("audit");
    f.child = Some(
        f.command()
            .env("RUST_LOG", "mumblers::audit=info")
            .arg("serve")
            .stdout(fs::File::create(&log).unwrap())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    f.ready().await;
    let owner = f.login("Owner", false).await;
    fs::rename(f.root.join("accounts"), f.root.join("paused")).unwrap();
    assert!(matches!(
        f.client("Unavailable", &f.guest, false).connect().await,
        Err(MumbleError::Rejected { code: Some(8), .. })
    ));
    fs::rename(f.root.join("paused"), f.root.join("accounts")).unwrap();
    let guest = f.login("DoNotRecordName", false).await;
    let mut rx = owner.subscribe_events();
    owner
        .send_message(Msg::ServerConfig(mumblers::proto::mumble::ServerConfig {
            message_length: Some(90),
            ..Default::default()
        }))
        .await
        .unwrap();
    wait_for_event(
        &mut rx,
        WAIT,
        |e| matches!(e,MumbleEvent::ServerConfig(m) if m.message_length==Some(90)),
    )
    .await
    .unwrap();
    let mut denied = guest.subscribe_events();
    guest
        .send_message(Msg::UserList(Default::default()))
        .await
        .unwrap();
    wait_for_event(&mut denied, WAIT, |e| {
        matches!(e, MumbleEvent::PermissionDenied(_))
    })
    .await
    .unwrap();
    f.terminate();
    let audit = fs::read_to_string(log).unwrap();
    for (operation, outcome, count) in [
        ("authentication", "true", 2),
        ("tls", "false", 1),
        ("account_store", "false", 1),
        ("policy", "true", 1),
        ("directory", "false", 1),
    ] {
        assert_eq!(
            audit
                .lines()
                .filter(|l| l.contains(&format!("\"{operation}\"")) && l.contains(outcome))
                .count(),
            count,
            "audit {operation}"
        );
    }
    for value in ["DoNotRecordName", "Owner", "127.0.0.1", &f.secret, &f.guest] {
        assert!(!audit.contains(value));
    }
}

#[tokio::test]
async fn directory() {
    use mumblers::proto::mumble::{user_list::User, QueryUsers, UserList};
    let mut f = Fixture::new();
    f.bootstrap();
    f.start().await;
    let owner = f.login("Owner", false).await;
    let member = f.login("Member", true).await;
    let session = member.state().await.session_id;
    let mut rx = owner.subscribe_events();
    let mut other = member.subscribe_events();
    owner
        .send_message(Msg::UserState(UserState {
            session,
            user_id: Some(0),
            ..Default::default()
        }))
        .await
        .unwrap();
    let Some(MumbleEvent::UserState(event)) = wait_for_event(
        &mut rx,
        WAIT,
        |e| matches!(e,MumbleEvent::UserState(u) if u.session==session&&u.user_id.is_some()),
    )
    .await
    else {
        panic!()
    };
    let id = event.user_id.unwrap();
    let query = QueryUsers {
        ids: vec![id, 99],
        names: vec!["absent".into(), "OWNER".into()],
    };
    owner.send_message(Msg::QueryUsers(query)).await.unwrap();
    let Some(MumbleEvent::QueryUsers(pairs)) =
        wait_for_event(&mut rx, WAIT, |e| matches!(e, MumbleEvent::QueryUsers(_))).await
    else {
        panic!()
    };
    assert_eq!(pairs.ids, [id, 0]);
    assert_eq!(pairs.names, ["Member", "Owner"]);
    let edit = |id, name: Option<&str>| User {
        user_id: id,
        name: name.map(String::from),
        ..Default::default()
    };
    for (peer, events, users) in [
        (&member, &mut other, vec![edit(id, None)]),
        (
            &owner,
            &mut rx,
            vec![edit(id, Some("Changed")), edit(0, None)],
        ),
    ] {
        peer.send_message(Msg::UserList(UserList { users }))
            .await
            .unwrap();
        wait_for_event(events, WAIT, |e| {
            matches!(e, MumbleEvent::PermissionDenied(_))
        })
        .await
        .unwrap();
    }
    owner
        .send_message(Msg::UserList(UserList::default()))
        .await
        .unwrap();
    let Some(MumbleEvent::UserList(list)) =
        wait_for_event(&mut rx, WAIT, |e| matches!(e, MumbleEvent::UserList(_))).await
    else {
        panic!()
    };
    assert_eq!(list.users.len(), 2);
    let entry = &list.users[1];
    assert_eq!(entry.name.as_deref(), Some("Member"));
    assert_eq!(entry.last_channel, Some(0));
    assert!(entry.last_seen.is_some());
    let owner_id = owner.state().await.session_id;
    for name in [Some("Renamed"), None] {
        owner
            .send_message(Msg::UserList(UserList {
                users: vec![edit(id, name)],
            }))
            .await
            .unwrap();
        if name.is_none() {
            for events in [&mut rx, &mut other] {
                wait_for_event(events,WAIT,|e|matches!(e,MumbleEvent::UserRemove(r) if Some(r.session)==session&&r.actor==owner_id)).await.expect("revocation must disconnect the active member");
            }
            assert!(!member.state().await.is_connected);
            assert!(!owner.state().await.users.contains_key(&session.unwrap()));
            break;
        }
        wait_for_event(&mut other,WAIT,|e|matches!(e,MumbleEvent::UserState(u) if u.session==session && u.user_id==Some(id)&&u.name.as_deref()==name)).await.unwrap();
        let state = member.state().await;
        let user = &state.users[&session.unwrap()];
        assert_eq!(user.user_id, Some(id));
        assert_eq!(user.name.as_deref(), Some("Renamed"));
    }
    let previous = session.unwrap();
    let guest = f.login("Renamed", true).await;
    let now = guest.state().await;
    let fresh = now.session_id.unwrap();
    assert_ne!(fresh, previous);
    assert_eq!(now.users[&fresh].user_id, None);
    let mut fresh_events = guest.subscribe_events();
    owner
        .send_private_message(previous, "old".into())
        .await
        .unwrap();
    owner
        .send_private_message(fresh, "new".into())
        .await
        .unwrap();
    assert!(
        matches!(wait_for_event(&mut fresh_events,WAIT,|e|matches!(e,MumbleEvent::TextMessage(_))).await,Some(MumbleEvent::TextMessage(m)) if m.message=="new")
    );
    f.terminate();
    let path = f.root.join("mumblers.toml");
    let cfg = fs::read_to_string(&path).unwrap();
    fs::write(&path, format!("registered_only=true\n{cfg}")).unwrap();
    f.start().await;
    assert!(
        matches!(f.client("Renamed",&f.guest,true).connect().await,Err(MumbleError::Rejected{reason,..}) if reason=="Registration required; contact the server administrator.")
    );
    assert!(
        matches!(f.client("Owner",&f.guest,false).connect().await,Err(MumbleError::Rejected{reason,..}) if reason=="Authentication refused")
    );
    f.login("Owner", false).await;
    f.terminate();
    fs::write(&path, cfg).unwrap();
    f.start().await;
    let guest = f.login("Renamed", false).await;
    let state = guest.state().await;
    assert_eq!(state.users[&state.session_id.unwrap()].user_id, None);
}

#[tokio::test]
async fn registered_restart() {
    let mut f = Fixture::new();
    f.bootstrap();
    f.start().await;
    assert!(matches!(
        f.client("Owner", &f.guest, false).connect().await,
        Err(MumbleError::Rejected { code: Some(3), .. })
    ));
    let owner = f.login("Owner", false).await;
    let mut notifications = owner.subscribe_events();
    let mut member = f.login("Member", true).await;
    let session = member.state().await.session_id.unwrap();
    let expected: String =
        ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, f.cert.as_ref())
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
    let Some(MumbleEvent::UserState(join)) = wait_for_event(
        &mut notifications,
        WAIT,
        |e| matches!(e, MumbleEvent::UserState(u) if u.session == Some(session)),
    )
    .await
    else {
        panic!("missing guest announcement")
    };
    assert!(
        join.hash.as_ref() == Some(&expected),
        "missing or incorrect public leaf hash"
    );
    assert!(join.user_id.is_none());
    assert_ne!(owner.state().await.permissions.unwrap() & (1 | 0x80000), 0);
    assert!(member.state().await.users[&session].hash.as_ref() == Some(&expected));
    let absent = f.login("NoCertificate", false).await;
    let roster = absent.state().await;
    assert!(roster.users[&session].hash.as_ref() == Some(&expected));
    let absent_id = roster.session_id.unwrap();
    assert!(roster.users[&absent_id].hash.is_none());
    let mut denials = absent.subscribe_events();
    absent
        .send_message(Msg::UserState(UserState {
            session: Some(absent_id),
            hash: Some(expected.clone()),
            ..Default::default()
        }))
        .await
        .unwrap();
    wait_for_event(&mut denials, WAIT, |e| {
        matches!(e, MumbleEvent::PermissionDenied(_))
    })
    .await
    .unwrap();
    owner
        .send_message(Msg::UserState(UserState {
            session: Some(absent_id),
            user_id: Some(0),
            ..Default::default()
        }))
        .await
        .unwrap();
    wait_for_event(&mut notifications, WAIT, |e| {
        matches!(e, MumbleEvent::PermissionDenied(_))
    })
    .await
    .unwrap();
    let unchanged = owner.state().await;
    assert!(
        unchanged.users[&absent_id].hash.is_none() && unchanged.users[&absent_id].user_id.is_none()
    );
    let mut events = member.subscribe_events();
    let register = |id| {
        Msg::UserState(UserState {
            session: Some(session),
            user_id: Some(id),
            ..Default::default()
        })
    };
    member.send_message(register(0)).await.unwrap();
    wait_for_event(&mut events, WAIT, |e| {
        matches!(e, MumbleEvent::PermissionDenied(_))
    })
    .await
    .unwrap();
    member.send_message(register(42)).await.unwrap();
    wait_for_event(&mut events, WAIT, |e| {
        matches!(e, MumbleEvent::PermissionDenied(_))
    })
    .await
    .unwrap();
    let owner_session = owner.state().await.session_id;
    let mut admin_events = owner.subscribe_events();
    owner
        .send_message(Msg::UserState(UserState {
            session: owner_session,
            user_id: Some(u32::MAX),
            ..Default::default()
        }))
        .await
        .unwrap();
    wait_for_event(&mut admin_events, WAIT, |e| {
        matches!(e, MumbleEvent::PermissionDenied(_))
    })
    .await
    .unwrap();
    // ServerHandler::registerUser: session (field 1), explicit user_id zero (field 4).
    let request = register(0);
    assert_eq!(
        request.encode().unwrap().payload,
        [8, u8::try_from(session).unwrap(), 32, 0]
    );
    owner.send_message(request).await.unwrap();
    wait_for_event(
        &mut events,
        WAIT,
        |e| matches!(e,MumbleEvent::UserState(u) if u.session==Some(session)&&u.user_id.is_some()),
    )
    .await
    .unwrap();
    let registered = member.state().await.users[&session].user_id.unwrap();
    assert_ne!(registered, session);
    assert_ne!(registered, 0);
    member
        .send_message(Msg::UserState(UserState {
            comment: Some("saved".into()),
            texture: Some(vec![1, 2]),
            ..Default::default()
        }))
        .await
        .unwrap();
    wait_for_event(
        &mut events,
        WAIT,
        |e| matches!(e,MumbleEvent::UserState(u) if u.comment.as_deref()==Some("saved")),
    )
    .await
    .unwrap();
    assert_eq!(
        member.submit_join(1).await.unwrap().wait(WAIT).await,
        mumblers::JoinOutcome::Observed
    );
    f.stop();
    f.start().await;
    assert!(matches!(
        f.client("Member", &f.guest, false).connect().await,
        Err(MumbleError::Rejected { code: Some(7), .. })
    ));
    let rejected = format!("{:x}", rand::random::<u128>());
    assert!(matches!(
        f.client("New", &rejected, false).connect().await,
        Err(MumbleError::Rejected { code: Some(4), .. })
    ));
    member.reconnect().await.unwrap();
    let state = member.state().await;
    let fresh = state.session_id.unwrap();
    assert_ne!(fresh, session);
    let user = &state.users[&fresh];
    assert_eq!(user.user_id, Some(registered));
    assert!(user.hash.as_ref() == Some(&expected));
    assert_eq!(user.comment.as_deref(), Some("saved"));
    assert_eq!(user.texture.as_deref(), Some(&[1, 2][..]));
    assert_eq!(state.user_channel(fresh), Some(1));
    f.stop();
    f.configure(true);
    f.start().await;
    member.reconnect().await.unwrap();
    let state = member.state().await;
    assert_eq!(state.user_channel(state.session_id.unwrap()), Some(0));
    let owner = f.login("Owner", false).await;
    let state = owner.state().await;
    assert_eq!(state.users[&state.session_id.unwrap()].user_id, Some(0));
}

#[tokio::test]
async fn durable_layout() {
    use mumblers::proto::mumble::{
        acl::{ChanAcl, ChanGroup},
        Acl, ChannelRemove, ChannelState as Room, ServerConfig as Policy,
    };
    let mut f = Fixture::new();
    f.bootstrap();
    f.start().await;
    let owner = f.login("Owner", false).await;
    let mut admin = owner.subscribe_events();
    let member = f.login("Member", true).await;
    let session = member.state().await.session_id;
    owner
        .send_message(Msg::UserState(UserState {
            session,
            user_id: Some(0),
            ..Default::default()
        }))
        .await
        .unwrap();
    let Some(MumbleEvent::UserState(user)) = wait_for_event(
        &mut admin,
        WAIT,
        |e| matches!(e,MumbleEvent::UserState(u) if u.session==session&&u.user_id.is_some()),
    )
    .await
    else {
        panic!()
    };
    let account = user.user_id.unwrap();
    let create = |name: &str, temp| {
        Msg::ChannelState(Room {
            parent: Some(0),
            name: Some(name.into()),
            temporary: Some(temp),
            ..Default::default()
        })
    };
    owner.send_message(create("New", false)).await.unwrap();
    let Some(MumbleEvent::ChannelState(created)) = wait_for_event(
        &mut admin,
        WAIT,
        |e| matches!(e,MumbleEvent::ChannelState(c) if c.name.as_deref()==Some("New")),
    )
    .await
    else {
        panic!()
    };
    let id = created.channel_id.unwrap();
    owner
        .send_message(Msg::ChannelState(Room {
            channel_id: Some(id),
            name: Some("Saved".into()),
            parent: Some(1),
            description: Some("durable".into()),
            max_users: Some(4),
            position: Some(5),
            links_add: vec![1],
            ..Default::default()
        }))
        .await
        .unwrap();
    wait_for_event(
        &mut admin,
        WAIT,
        |e| matches!(e,MumbleEvent::ChannelState(c) if c.name.as_deref()==Some("Saved")),
    )
    .await
    .unwrap();
    let acl = Acl {
        channel_id: 1,
        groups: vec![ChanGroup {
            name: "members".into(),
            add: vec![account],
            inheritable: Some(true),
            ..Default::default()
        }],
        acls: vec![
            ChanAcl {
                apply_here: Some(false),
                apply_subs: Some(true),
                group: Some("all".into()),
                deny: Some(4),
                ..Default::default()
            },
            ChanAcl {
                apply_here: Some(false),
                apply_subs: Some(true),
                group: Some("members".into()),
                grant: Some(4),
                deny: Some(512),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    owner.send_message(Msg::Acl(acl)).await.unwrap();
    owner
        .send_message(Msg::ServerConfig(Policy {
            message_length: Some(8),
            allow_html: Some(false),
            max_users: Some(8),
            image_message_length: Some(2048),
            ..Default::default()
        }))
        .await
        .unwrap();
    wait_for_event(
        &mut admin,
        WAIT,
        |e| matches!(e,MumbleEvent::ServerConfig(p) if p.message_length==Some(8)),
    )
    .await
    .unwrap();
    assert_eq!(
        member.submit_join(id).await.unwrap().wait(WAIT).await,
        mumblers::JoinOutcome::Observed
    );
    owner.send_message(create("Transient", true)).await.unwrap();
    wait_for_event(
        &mut admin,
        WAIT,
        |e| matches!(e,MumbleEvent::ChannelState(c) if c.name.as_deref()==Some("Transient")),
    )
    .await
    .unwrap();
    // Crash with a temporary room occupied; committed edits must already be durable.
    f.stop();
    let config = f.root.join("mumblers.toml");
    let original = fs::read_to_string(&config).unwrap();
    fs::write(
        &config,
        format!(
            "message_length=128\n{}",
            original.replace("name='Room'", "name='Changed'")
        ),
    )
    .unwrap();
    f.start().await;
    let member = f.login("Member", true).await;
    let mut barrier = member.subscribe_events();
    member.query_permissions(id).await.unwrap();
    wait_for_event(
        &mut barrier,
        WAIT,
        |e| matches!(e,MumbleEvent::PermissionQuery(q) if q.channel_id==Some(id)),
    )
    .await
    .unwrap();
    let state = member.state().await;
    assert_eq!(
        state.user_channel(state.session_id.unwrap()),
        Some(id),
        "lost durable room"
    );
    assert_eq!(state.users.len(), 1);
    let policy = state.server_config.unwrap();
    assert_eq!(
        (
            policy.message_length,
            policy.image_message_length,
            policy.allow_html,
            policy.max_users
        ),
        (Some(8), Some(2048), Some(false), Some(8))
    );
    {
        let rooms = state.channels.lock().await;
        assert_eq!(rooms.get(1).unwrap().name.as_deref(), Some("Room"));
        let room = rooms.get(id).unwrap();
        assert_eq!(room.parent, Some(1));
        assert_eq!(room.name.as_deref(), Some("Saved"));
        assert_eq!(room.description.as_deref(), Some("durable"));
        assert_eq!(room.max_users, Some(4));
        assert_eq!(room.position, Some(5));
        assert!(room.links.contains(&1));
        assert!(rooms.get(1).unwrap().links.contains(&id));
        assert!(rooms.find_by_name("Transient").is_none());
    }
    let mut rx = member.subscribe_events();
    member
        .send_channel_message(id, "blocked".into())
        .await
        .unwrap();
    wait_for_event(
        &mut rx,
        WAIT,
        |e| matches!(e,MumbleEvent::PermissionDenied(d) if d.permission==Some(512)),
    )
    .await
    .unwrap();
    let guest = f.login("Visitor", false).await;
    assert!(matches!(
        guest.submit_join(id).await.unwrap().wait(WAIT).await,
        mumblers::JoinOutcome::Refused(_)
    ));
    let owner = f.login("Owner", false).await;
    let mut admin = owner.subscribe_events();
    owner
        .send_message(Msg::Acl(Acl {
            channel_id: id,
            query: Some(true),
            ..Default::default()
        }))
        .await
        .unwrap();
    wait_for_event(&mut admin,WAIT,|e|matches!(e,MumbleEvent::Acl(a) if a.groups.iter().any(|g|g.inherited_members==[account])&&a.acls.len()==2)).await.unwrap();
    owner
        .send_message(Msg::ChannelRemove(ChannelRemove { channel_id: id }))
        .await
        .unwrap();
    wait_for_event(
        &mut rx,
        WAIT,
        |e| matches!(e,MumbleEvent::ChannelRemove(c) if c.channel_id==id),
    )
    .await
    .unwrap();
    f.terminate();
    f.start().await;
    let member = f.login("Member", true).await;
    let state = member.state().await;
    assert_eq!(state.user_channel(state.session_id.unwrap()), Some(1));
    assert!(state.channels.lock().await.get(id).is_none());
    assert!(!state
        .channels
        .lock()
        .await
        .get(1)
        .unwrap()
        .links
        .contains(&id));
    let owner = f.login("Owner", false).await;
    let mut admin = owner.subscribe_events();
    owner.send_message(create("Later", false)).await.unwrap();
    wait_for_event(&mut admin,WAIT,|e|matches!(e,MumbleEvent::ChannelState(c) if c.name.as_deref()==Some("Later")&&c.channel_id.unwrap()>id)).await.unwrap();
    f.terminate();
}

#[tokio::test]
async fn exclusive_directory() {
    let mut f = Fixture::new();
    f.bootstrap();
    let dir = f.root.join("accounts");
    assert!(dir.join("managed.redb").is_file(), "expected a redb file");
    f.start().await;
    assert!(mumblers::server::bootstrap(&dir, "Owner", &f.secret, true).is_err());
    assert!(mumblers::server::bootstrap(&dir, "Owner", &f.secret, false).is_err());
    f.login("Owner", false).await;
    f.stop();
    let old = dir.join("directory.pb");
    fs::write(&old, b"unrecognized").unwrap();
    assert!(mumblers::server::bootstrap(&dir, "Owner", &f.secret, true).is_err());
    assert_eq!(fs::read(&old).unwrap(), b"unrecognized");
    fs::remove_file(old).unwrap();
    let db = dir.join("managed.redb");
    fs::remove_file(&db).unwrap();
    assert!(mumblers::server::bootstrap(&dir, "Owner", &f.secret, true).is_err());
    assert!(!db.exists());
    fs::write(&db, b"not a managed database").unwrap();
    assert!(mumblers::server::bootstrap(&dir, "Owner", &f.secret, true).is_err());
    assert_eq!(fs::read(db).unwrap(), b"not a managed database");
}

#[tokio::test]
async fn unavailable_storage_fails_closed() {
    use std::os::unix::fs::PermissionsExt;
    let mut f = Fixture::new();
    f.bootstrap();
    f.start().await;
    let owner = f.login("Owner", false).await;
    let witness = f.login("Witness", false).await;
    let mut observed = witness.subscribe_events();
    witness.query_permissions(0).await.unwrap();
    wait_for_event(
        &mut observed,
        WAIT,
        |e| matches!(e,MumbleEvent::PermissionQuery(q) if q.channel_id==Some(0)),
    )
    .await
    .unwrap();
    let path = f.root.join("accounts");
    let snapshot = fs::read(path.join("managed.redb")).unwrap();
    fs::rename(&path, f.root.join("offline")).unwrap();
    assert!(matches!(
        f.client("Guest", &f.guest, false).connect().await,
        Err(MumbleError::Rejected { code: Some(8), .. })
    ));
    let mut rx = owner.subscribe_events();
    owner
        .send_message(Msg::UserState(UserState {
            comment: Some("must not persist".into()),
            ..Default::default()
        }))
        .await
        .unwrap();
    wait_for_event(&mut rx, WAIT, |e| {
        matches!(e, MumbleEvent::PermissionDenied(_))
    })
    .await
    .unwrap();
    let state = owner.state().await;
    assert!(state.users[&state.session_id.unwrap()].comment.is_none());
    use mumblers::proto::mumble::{
        acl::ChanAcl, Acl, ChannelRemove, ChannelState, ServerConfig as Policy,
    };
    for request in [
        Msg::ChannelState(ChannelState {
            parent: Some(0),
            name: Some("Rejected".into()),
            ..Default::default()
        }),
        Msg::ChannelState(ChannelState {
            channel_id: Some(1),
            name: Some("Rejected".into()),
            links_add: vec![0],
            ..Default::default()
        }),
        Msg::ChannelRemove(ChannelRemove { channel_id: 1 }),
        Msg::ServerConfig(Policy {
            message_length: Some(1),
            ..Default::default()
        }),
        Msg::Acl(Acl {
            channel_id: 1,
            acls: vec![ChanAcl {
                group: Some("all".into()),
                deny: Some(4),
                ..Default::default()
            }],
            ..Default::default()
        }),
    ] {
        owner.send_message(request).await.unwrap();
        wait_for_event(&mut rx, WAIT, |e| {
            matches!(e, MumbleEvent::PermissionDenied(_))
        })
        .await
        .expect("failed edit was not refused");
    }
    // A real message is a barrier on the witness queue, not a sleep.
    owner
        .send_channel_message(0, "unchanged".into())
        .await
        .unwrap();
    let next = wait_for_event(&mut observed, WAIT, |e| {
        matches!(
            e,
            MumbleEvent::ChannelState(_)
                | MumbleEvent::ChannelRemove(_)
                | MumbleEvent::ServerConfig(_)
                | MumbleEvent::TextMessage(_)
        ) || matches!(e,MumbleEvent::PermissionQuery(q) if q.flush==Some(true))
    })
    .await;
    assert!(matches!(next,Some(MumbleEvent::TextMessage(m)) if m.message=="unchanged"));
    assert_eq!(
        witness.submit_join(1).await.unwrap().wait(WAIT).await,
        mumblers::JoinOutcome::Observed
    );
    fs::rename(f.root.join("offline"), &path).unwrap();
    assert!(snapshot == fs::read(path.join("managed.redb")).unwrap());
    assert_eq!(
        fs::metadata(path.join("managed.redb"))
            .unwrap()
            .permissions()
            .mode()
            & 0o077,
        0
    );
    f.terminate();
    let snapshot = fs::read(path.join("managed.redb")).unwrap();
    let mut rotate = f
        .command()
        .args(["bootstrap", "--name", "Owner", "--rotate"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let new = format!("{:x}", rand::random::<u128>());
    writeln!(rotate.stdin.take().unwrap(), "{new}").unwrap();
    assert!(rotate.wait().unwrap().success());
    f.start().await;
    assert!(matches!(
        f.client("Owner", &f.secret, false).connect().await,
        Err(MumbleError::Rejected { code: Some(3), .. })
    ));
    let previous = std::mem::replace(&mut f.secret, new);
    f.login("Owner", false).await;
    f.stop();

    // Offline rollback of the disposable snapshot, with the original TLS pin.
    fs::write(path.join("managed.redb"), snapshot).unwrap();
    f.start().await;
    assert!(matches!(
        f.client("Owner", &f.secret, false).connect().await,
        Err(MumbleError::Rejected { code: Some(3), .. })
    ));
    f.secret = previous;
    let restored = f.login("Owner", false).await;
    let state = restored.state().await;
    assert_eq!(state.users[&state.session_id.unwrap()].user_id, Some(0));
    f.login("Guest", false).await;
}
