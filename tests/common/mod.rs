#![allow(dead_code)]

use mumblers::server::{MumbleServer, ServerConfig};
use mumblers::{ConnectionConfig, MumbleConnection, MumbleEvent};
use rcgen::generate_simple_self_signed;
use std::sync::Arc;
use tokio::time::{timeout, Duration, Instant};
use tokio_rustls::rustls;

/// Generate a self-signed TLS config for localhost.
pub fn make_tls() -> Arc<rustls::ServerConfig> {
    let cert = generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.serialize_private_key_der().into());
    let cert_der = rustls::pki_types::CertificateDer::from(cert.serialize_der().unwrap());
    Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key)
            .unwrap(),
    )
}

/// Start a server with the default config on an OS-assigned port.
/// Returns `(port, join_handle)`.
pub async fn start_server() -> (u16, tokio::task::JoinHandle<()>) {
    start_server_with_config(ServerConfig::default()).await
}

/// Start a server with the given config on one OS-assigned TCP and UDP port.
pub async fn start_server_with_config(mut cfg: ServerConfig) -> (u16, tokio::task::JoinHandle<()>) {
    cfg.bind_port = 0;
    cfg.udp_bind_port = 0;
    let tls = make_tls();
    let server = MumbleServer::new(cfg, tls);
    let shutdown = server.serve().await.expect("server serve");
    let port = shutdown.local_addr().port();
    // Return a JoinHandle that keeps the shutdown handle alive until aborted
    let handle = tokio::spawn(async move {
        let _shutdown = shutdown;
        std::future::pending::<()>().await;
    });
    (port, handle)
}

/// Initialize tracing (safe to call multiple times).
pub fn init_tracing() {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let filter = tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .try_init()
            .ok();
    });
}

/// Wait for a matching event, returning it if found within the timeout.
pub async fn wait_for_event<F>(
    rx: &mut tokio::sync::broadcast::Receiver<MumbleEvent>,
    limit: Duration,
    mut predicate: F,
) -> Option<MumbleEvent>
where
    F: FnMut(&MumbleEvent) -> bool,
{
    let deadline = Instant::now() + limit;
    loop {
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let remaining = deadline - now;
        match timeout(remaining, rx.recv()).await {
            Ok(Ok(ev)) => {
                if predicate(&ev) {
                    return Some(ev);
                }
            }
            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => continue,
            Ok(Err(_)) => return None,
            Err(_) => return None,
        }
    }
}

pub async fn voice_peer(port: u16, name: &str) -> MumbleConnection {
    let cfg = ConnectionConfig::builder("127.0.0.1")
        .port(port)
        .username(name)
        .accept_invalid_certs(true)
        .enable_udp(true)
        .build();
    let mut client = MumbleConnection::new(cfg);
    client.connect().await.unwrap();
    client
        .wait_for_udp_ready(Some(Duration::from_secs(3)))
        .await
        .unwrap();
    client
}

pub fn minimal_roster(session: u32) -> [mumblers::messages::MumbleMessage; 2] {
    use mumblers::{
        messages::MumbleMessage as Msg,
        proto::mumble::{ChannelState, UserState},
    };
    [
        Msg::ChannelState(ChannelState {
            channel_id: Some(0),
            name: Some("Root".into()),
            ..Default::default()
        }),
        Msg::UserState(UserState {
            session: Some(session),
            name: Some("Local".into()),
            channel_id: Some(0),
            ..Default::default()
        }),
    ]
}
