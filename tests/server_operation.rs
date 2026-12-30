#![cfg(feature = "config")]
use mumblers::server::{ServerConfig, ServerState};

#[test]
fn invalid_settings_fail_closed() {
    for input in [
        "password=''",
        "bind_host='not-an-ip'",
        "default_channel='absent'",
        "[[channels]]\nname='a'\nparent='missing'",
        "[[channels]]\nname='a'\nparent='b'\n[[channels]]\nname='b'\nparent='a'",
        "[[channels]]\nname='a'\n[[channels]]\nname='a'",
        "[[permissions]]\nchannel='missing'",
    ] {
        assert!(
            ServerConfig::from_toml_str(&format!("bind_port=0\nudp_bind_port=0\n{input}")).is_err()
        );
    }
}

#[tokio::test]
async fn distinct_paths_and_root_label() {
    let text="server_name='Voice'\ndefault_channel='/B/Staff'\n[[channels]]\nname='Staff'\nparent='A'\n[[channels]]\nname='Staff'\nparent='B'\n[[channels]]\nname='B'\n[[channels]]\nname='A'";
    let cfg = ServerConfig::from_toml_str(text).unwrap();
    assert!(ServerConfig::from_toml_str(&format!(
        "{text}\n[[channels]]\nname='child'\nparent='Staff'"
    ))
    .is_err());
    let state = ServerState::new(cfg).unwrap();
    assert_eq!(state.channel_info(0).await.unwrap().name, "Voice");
    assert!(state.channel_id_by_name("Staff").await.is_none());
    assert_eq!(
        state.channel_id_by_name("/B/Staff").await,
        Some(state.default_channel_id().await)
    );
    assert_ne!(
        state.channel_id_by_name("/A/Staff").await,
        state.channel_id_by_name("/B/Staff").await
    );
}

#[cfg(all(unix, feature = "server-bin"))]
#[test]
fn isolated_daemon_init_and_overrides() {
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, PermissionsExt},
        process::Command,
    };
    struct Private(std::path::PathBuf);
    impl Drop for Private {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let dir = std::env::temp_dir().join(format!("mumblers-test-{}", rand::random::<u64>()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let scratch = Private(dir);
    let root = &scratch.0;
    let run = |args: &[&str], port: &str| {
        Command::new(env!("CARGO_BIN_EXE_mumblersd"))
            .env_clear()
            .current_dir(root)
            .env("MUMBLE_BIND_PORT", port)
            .args(args)
            .output()
            .unwrap()
    };
    assert!(run(&["config", "--init"], "0").status.success());
    for file in ["mumblers.toml", "certs/mumblers.key"] {
        assert_eq!(
            fs::metadata(root.join(file)).unwrap().permissions().mode() & 0o077,
            0
        );
    }
    let config = root.join("mumblers.toml");
    let certificate = root.join("certs/mumblers.crt");
    let key = root.join("certs/mumblers.key");
    let original = [&certificate, &key, &config].map(|p| fs::read(p).unwrap());
    fs::create_dir(root.join("blocked")).unwrap();
    assert!(
        !run(&["config", "--init", "--force", "--path", "blocked"], "0")
            .status
            .success()
    );
    assert!(
        original == [&certificate, &key, &config].map(|p| fs::read(p).unwrap()),
        "failed replacement changed identity"
    );
    assert_eq!(fs::read_dir(root.join("certs")).unwrap().count(), 2);
    assert_eq!(fs::read_dir(root).unwrap().count(), 3);
    let contents = fs::read_to_string(&config).unwrap();
    assert!(contents.contains("127.0.0.1"));
    let password = format!("{:x}", rand::random::<u128>());
    fs::write(&config, format!("password='{password}'\n{contents}")).unwrap();
    let result = run(&["config"], "50123");
    assert!(result.status.success());
    let display = String::from_utf8(result.stdout).unwrap();
    assert!(display.contains("50123"));
    assert!(!display.contains(password.as_str()));
    let invalid = run(&["config"], "oops");
    assert!(!invalid.status.success());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("MUMBLE_BIND_PORT"));
    let missing = root.join("missing.toml");
    fs::write(
        &missing,
        "certificate='absent.crt'\nprivate_key='absent.key'\n",
    )
    .unwrap();
    assert!(!run(&["serve", "--config", "missing.toml"], "0")
        .status
        .success());
    assert!(!run(&["config", "--init"], "0").status.success());
    assert!(fs::read_to_string(config).unwrap().starts_with("password="));
    assert!(!run(&["config", "--init", "--path", "second.toml"], "0")
        .status
        .success());
}

mod common;
#[tokio::test]
async fn repeated_stop_and_rebind() {
    use mumblers::server::MumbleServer;
    use tokio::{
        io::AsyncReadExt,
        net::{TcpListener, TcpStream, UdpSocket},
        time::{timeout, Duration},
    };
    let cfg = ServerConfig {
        bind_port: 0,
        udp_bind_port: 0,
        ..Default::default()
    };
    let tls = common::make_tls();
    let handle = MumbleServer::new(cfg.clone(), tls.clone())
        .serve()
        .await
        .unwrap();
    let addr = handle.local_addr();
    let a = common::voice_peer(addr.port(), "A").await;
    let b = common::voice_peer(addr.port(), "B").await;
    a.send_audio(mumblers::VoicePacket {
        header: mumblers::AudioHeader::Target(0),
        frame_number: 0,
        opus_data: vec![248, 255, 254],
        sender_session: None,
        volume_adjustment: None,
        positional_data: None,
        is_terminator: false,
    })
    .await
    .unwrap();
    let mut pending = TcpStream::connect(addr).await.unwrap();
    let mut events = b.subscribe_events();
    handle.shutdown();
    handle.shutdown();
    timeout(Duration::from_secs(2), handle.stop())
        .await
        .unwrap()
        .unwrap();
    handle.wait().await.unwrap();
    common::wait_for_event(&mut events, Duration::from_secs(2), |e| {
        matches!(e, mumblers::MumbleEvent::Disconnected { .. })
    })
    .await
    .unwrap();
    assert!(matches!(
        timeout(Duration::from_secs(1), pending.read(&mut [0])).await,
        Ok(Ok(0) | Err(_))
    ));
    drop(TcpListener::bind(addr).await.unwrap());
    drop(UdpSocket::bind(addr).await.unwrap());
    let again = MumbleServer::new(
        ServerConfig {
            bind_port: addr.port(),
            ..cfg
        },
        tls,
    )
    .serve()
    .await
    .unwrap();
    again.stop().await.unwrap();
}

#[cfg(all(unix, feature = "server-bin"))]
#[tokio::test]
async fn daemon_service_stop_and_restart() {
    use mumblers::{ConnectionConfig, MumbleConnection};
    use std::{
        fs,
        os::unix::fs::DirBuilderExt,
        process::{Child, Command, Stdio},
        time::Duration,
    };
    use tokio::{
        net::{TcpListener, TcpStream, UdpSocket},
        time::timeout,
    };
    struct Private(std::path::PathBuf);
    impl Drop for Private {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    struct Daemon(Child);
    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let root = std::env::temp_dir().join(format!("mumblers-stop-{}", rand::random::<u64>()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let scratch = Private(root);
    let root = &scratch.0;
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let der = cert.serialize_der().unwrap();
    use base64::{engine::general_purpose::STANDARD, Engine};
    fs::write(
        root.join("local.crt"),
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(&der)
        ),
    )
    .unwrap();
    fs::write(root.join("local.key"), cert.serialize_private_key_pem()).unwrap();
    let addr = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let password = format!("{:x}", rand::random::<u128>());
    let config=format!("bind_port={}\nudp_bind_port=0\ncertificate='local.crt'\nprivate_key='local.key'\npassword='{password}'\ndefault_channel='Lobby'\n[[channels]]\nname='Lobby'\n[[permissions]]\nchannel='Lobby'\ndeny=1024\n",addr.port());
    let path = root.join("mumblers.toml");
    fs::write(&path, &config).unwrap();
    let start = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_mumblersd"));
        cmd.env_clear()
            .current_dir(root)
            .arg("serve")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd
    };
    let limit = Duration::from_secs(5);
    for _ in 0..2 {
        let mut child = Daemon(start().spawn().unwrap());
        let pending = timeout(limit, async {
            loop {
                assert!(child.0.try_wait().unwrap().is_none());
                if let Ok(socket) = TcpStream::connect(addr).await {
                    break socket;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let cfg = ConnectionConfig::builder("127.0.0.1")
            .port(addr.port())
            .tls_server_name("localhost")
            .trust_roots(vec![der.clone().into()])
            .username("listener")
            .enable_udp(true);
        assert!(matches!(
            MumbleConnection::new(cfg.clone().build()).connect().await,
            Err(mumblers::MumbleError::Rejected { code: Some(4), .. })
        ));
        let mut c = MumbleConnection::new(cfg.password(password.as_str()).build());
        c.connect().await.unwrap();
        c.wait_for_udp_ready(Some(limit)).await.unwrap();
        let state = c.state().await;
        assert_eq!(state.users.len(), 1);
        assert_eq!(state.user_channel(state.session_id.unwrap()), Some(1));
        let mut events = c.subscribe_events();
        c.query_permissions(1).await.unwrap();
        common::wait_for_event(&mut events,limit,|e|matches!(e,mumblers::MumbleEvent::PermissionQuery(q) if q.channel_id==Some(1)&&q.permissions.unwrap()&1024==0)).await.unwrap();
        assert!(Command::new("kill")
            .args(["-TERM", &child.0.id().to_string()])
            .status()
            .unwrap()
            .success());
        timeout(limit, async {
            loop {
                if let Some(status) = child.0.try_wait().unwrap() {
                    assert!(status.success());
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        drop(TcpListener::bind(addr).await.unwrap());
        drop(UdpSocket::bind(addr).await.unwrap());
        drop(pending);
        common::wait_for_event(&mut events, limit, |e| {
            matches!(e, mumblers::MumbleEvent::Disconnected { .. })
        })
        .await
        .unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), config);
    }
    fs::write(root.join("bad.toml"), "bind_host='not-an-ip'").unwrap();
    assert!(!start()
        .args(["--config", "bad.toml"])
        .status()
        .unwrap()
        .success());
    assert_eq!(fs::read_to_string(path).unwrap(), config);
}
