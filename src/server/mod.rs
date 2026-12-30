//! Minimal in-crate Mumble-compatible server scaffolding.

mod config;
mod limits;
mod managed;
#[cfg(feature = "managed")]
pub use managed::bootstrap;
mod conn;
mod state;
mod udp;

pub use config::{
    ChannelConfig, PermissionRule, ServerConfig, ENTER, LISTEN, MODERATE, MOVE, SPEAK, TEXT,
    WHISPER,
};
pub use state::{ServerState, SessionId};

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::rustls::ServerConfig as TlsServerConfig;

#[derive(Default)]
struct Pending {
    total: u32,
    by_ip: std::collections::HashMap<IpAddr, u32>,
}

// The permit lives in the handshake future, including before its first poll.
// Dropping the future on timeout or cancellation releases both counters.
struct Permit {
    counts: Arc<std::sync::Mutex<Pending>>,
    ip: IpAddr,
    deadline: tokio::time::Instant,
}
impl Permit {
    fn acquire(
        counts: &Arc<std::sync::Mutex<Pending>>,
        cfg: &ServerConfig,
        ip: IpAddr,
    ) -> Option<Self> {
        let ip = ip.to_canonical();
        let mut pending = counts.lock().unwrap();
        if pending.total >= cfg.max_pending
            || pending.by_ip.get(&ip).copied().unwrap_or_default() >= cfg.max_pending_per_ip
        {
            return None;
        }
        pending.total += 1;
        *pending.by_ip.entry(ip).or_default() += 1;
        Some(Self {
            counts: counts.clone(),
            ip,
            deadline: tokio::time::Instant::now()
                + std::time::Duration::from_secs(cfg.handshake_timeout_secs.into()),
        })
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        let mut pending = self.counts.lock().unwrap();
        pending.total -= 1;
        if let Some(n) = pending.by_ip.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                pending.by_ip.remove(&self.ip);
            }
        }
    }
}

/// Handle returned by [`MumbleServer::serve`] to trigger graceful shutdown.
#[derive(Clone)]
pub struct ShutdownHandle {
    state: std::sync::Weak<ServerState>,
    tls: watch::Sender<Arc<TlsServerConfig>>,
    tx: watch::Sender<bool>,
    completion: watch::Receiver<Option<Result<(), String>>>,
    local_addr: SocketAddr,
    udp_addr: SocketAddr,
}

/// One validated invocation. The caller comes from the authenticated connection.
#[derive(Debug, Clone)]
pub struct Invocation {
    pub caller: u32,
    pub request: crate::proto::mumble::ContextAction,
}

impl ShutdownHandle {
    /// Replace the TLS configuration for future handshakes only.
    pub fn replace_tls(&self, tls: Arc<TlsServerConfig>) -> Result<(), &'static str> {
        self.tls.send(tls).map_err(|_| "server stopped")
    }
    /// Local health data; no identities, content or network endpoint.
    pub async fn active_sessions(&self) -> Option<usize> {
        Some(self.state.upgrade()?.user_count().await)
    }

    /// Register a named action and its required target permission mask (root for server).
    pub async fn add_action(
        &self,
        action: crate::proto::mumble::ContextActionModify,
        required: u32,
    ) -> Result<tokio::sync::mpsc::Receiver<Invocation>, &'static str> {
        let state = self.state.upgrade().ok_or("server stopped")?;
        let _roster = state.roster.lock().await;
        if action.action.is_empty()
            || action.text.as_deref().is_none_or(str::is_empty)
            || !matches!(action.context, Some(1..=7))
            || action.operation.unwrap_or(0) != 0
        {
            return Err("invalid action");
        }
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        let mut actions = state.actions.write().await;
        if actions.contains_key(&action.action) {
            return Err("action already registered");
        }
        actions.insert(
            action.action.clone(),
            state::Action {
                info: action.clone(),
                required,
                tx,
            },
        );
        drop(actions);
        state
            .broadcast_except(
                0,
                crate::messages::MumbleMessage::ContextActionModify(action),
            )
            .await;
        Ok(rx)
    }
    /// Stop accepting invocations and notify connected clients.
    pub async fn remove_action(&self, id: &str) -> bool {
        let Some(state) = self.state.upgrade() else {
            return false;
        };
        let _roster = state.roster.lock().await;
        let Some(mut action) = state.actions.write().await.remove(id) else {
            return false;
        };
        action.info.operation = Some(1);
        state
            .broadcast_except(
                0,
                crate::messages::MumbleMessage::ContextActionModify(action.info),
            )
            .await;
        true
    }
    /// Return the address that the TCP listener successfully bound.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Actual UDP endpoint. Alternate ports require explicit client support.
    pub fn udp_addr(&self) -> SocketAddr {
        self.udp_addr
    }

    /// Observe termination, including accept, media and task failures. Repeatable.
    pub async fn wait(&self) -> Result<(), String> {
        let mut completion = self.completion.clone();
        loop {
            if let Some(result) = completion.borrow_and_update().clone() {
                return result;
            }
            completion
                .changed()
                .await
                .map_err(|_| "server supervisor stopped unexpectedly")?;
        }
    }

    /// Request termination and wait for all endpoints to be released.
    pub async fn stop(&self) -> Result<(), String> {
        self.shutdown();
        self.wait().await
    }

    /// Signal the server to stop accepting new connections and shut down.
    pub fn shutdown(&self) {
        let _ = self.tx.send(true);
    }
}

/// Server builder entry point for tests/examples.
pub struct MumbleServer {
    pub cfg: ServerConfig,
    tls: Arc<TlsServerConfig>,
}

impl MumbleServer {
    pub fn new(cfg: ServerConfig, tls: Arc<TlsServerConfig>) -> Self {
        Self { cfg, tls }
    }

    /// Bind and start accepting connections.
    ///
    /// A zero TCP port asks the operating system to assign a port. A zero UDP
    /// port then uses the TCP listener's assigned port. UDP must bind before
    /// this method reports a running server.
    ///
    /// Returns a [`ShutdownHandle`] that can be used to stop the server
    /// and await termination with `stop()`.
    pub async fn serve(self) -> Result<ShutdownHandle, Box<dyn std::error::Error + Send + Sync>> {
        self.cfg.validate()?;
        let bind_addr = SocketAddr::new(self.cfg.bind_host.parse::<IpAddr>()?, self.cfg.bind_port);
        let listener = TcpListener::bind(bind_addr).await?;
        self.start_with_listener(listener).await
    }

    async fn start_with_listener(
        self,
        listener: TcpListener,
    ) -> Result<ShutdownHandle, Box<dyn std::error::Error + Send + Sync>> {
        let local_addr = listener.local_addr()?;
        let mut cfg = self.cfg;
        let udp_port = if cfg.udp_bind_port == 0 {
            local_addr.port()
        } else {
            cfg.udp_bind_port
        };
        cfg.udp_bind_port = udp_port;

        cfg.bind_port = local_addr.port();
        let state = Arc::new(tokio::task::spawn_blocking(move || ServerState::new(cfg)).await??);
        state
            .ensure_udp_bound(&state.cfg.bind_host, udp_port)
            .await?;
        let udp_addr = state
            .udp_socket()
            .await
            .ok_or("missing UDP binding")?
            .local_addr()?;
        tracing::info!(tcp=%local_addr,udp=%udp_addr,"server listening");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (done, completion) = watch::channel(None);
        let (tls, active_tls) = watch::channel(self.tls);
        let handle = ShutdownHandle {
            tls,
            state: Arc::downgrade(&state),
            completion,
            tx: shutdown_tx,
            local_addr,
            udp_addr,
        };

        tokio::spawn(async move {
            let udp = state.udp.clone();
            let result = Self::accept_loop(listener, active_tls, state.clone(), shutdown_rx).await;
            let result = result.and(state.close_storage().await);
            // An action may retain the shared state beyond the accept loop.
            udp.lock().await.take();
            done.send_replace(Some(result));
        });

        Ok(handle)
    }

    async fn accept_loop(
        listener: TcpListener,
        tls: watch::Receiver<Arc<TlsServerConfig>>,
        state: Arc<ServerState>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<(), String> {
        let pending = Arc::new(std::sync::Mutex::new(Pending::default()));
        let mut sessions = tokio::task::JoinSet::new();
        let udp = conn::receive_udp((*state).clone());
        tokio::pin!(udp);
        let result = loop {
            tokio::select! {
                biased;
                _=shutdown_rx.changed()=>break Ok(()),
                result=&mut udp=>break result.map_err(|e|format!("UDP receiver: {e}")),
                Some(joined)=sessions.join_next(),if !sessions.is_empty()=>{
                    if let Err(e)=joined{break Err(format!("session task: {e}"));}
                }
                accepted=listener.accept()=>{
                    let (sock,peer)=match accepted {Ok(pair)=>pair,Err(e)=>break Err(format!("TCP listener: {e}"))};
                    if sessions.len()>=state.cfg.connection_budget as usize{continue;}
                    if !state.admission.lock().unwrap().accept(&state.cfg,peer.ip(),std::time::Instant::now()){continue;}
                    let Some(permit)=Permit::acquire(&pending,&state.cfg,peer.ip()) else{continue};
                    let tls=tls.borrow().clone();let state=(*state).clone();
                    sessions.spawn(async move {
                        if let Err(err)=conn::handle_connection(sock,peer,tls,state,permit).await {tracing::debug!(%peer,error=?err,"connection closed");}
                    });
                }
            }
        };
        drop(listener);
        sessions.shutdown().await;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::generate_simple_self_signed;
    use std::io::ErrorKind;
    use tokio::net::{TcpStream, UdpSocket};
    use tokio_rustls::rustls;

    #[tokio::test]
    async fn ruling_shutdown_with_state_holder() {
        let h = MumbleServer::new(
            ServerConfig {
                bind_port: 0,
                udp_bind_port: 0,
                ..Default::default()
            },
            test_tls(),
        )
        .serve()
        .await
        .unwrap();
        let held = h.state.upgrade().unwrap();
        let roster = held.roster.lock().await;
        h.stop().await.unwrap();
        let _socket = UdpSocket::bind(h.udp_addr()).await.unwrap();
        drop(roster);
    }

    #[tokio::test]
    async fn ruling_description_during_login() {
        let server = MumbleServer::new(
            ServerConfig {
                bind_port: 0,
                udp_bind_port: 0,
                ..Default::default()
            },
            test_tls(),
        )
        .serve()
        .await
        .unwrap();
        let state = server.state.upgrade().unwrap();
        let cut = state.roster.lock().await;
        let mut client = crate::MumbleConnection::new(
            crate::ConnectionConfig::builder("127.0.0.1")
                .port(server.local_addr().port())
                .username("reader")
                .accept_invalid_certs(true)
                .build(),
        );
        let mut events = client.subscribe_events();
        let login = tokio::spawn(async move {
            client.connect().await.unwrap();
            client
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !matches!(
                events.recv().await.unwrap(),
                crate::MumbleEvent::ChannelState(_)
            ) {}
        })
        .await
        .unwrap();
        state.set_description(0, "new".into()).await;
        drop(cut);
        let client = login.await.unwrap();
        assert_eq!(
            client
                .state()
                .await
                .channels
                .lock()
                .await
                .get(0)
                .unwrap()
                .description
                .as_deref(),
            Some("new")
        );
        server.stop().await.unwrap();
    }

    fn test_tls() -> Arc<rustls::ServerConfig> {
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

    #[tokio::test]
    async fn cancelling_pending_task_releases_both_counts() {
        let pending = Arc::new(std::sync::Mutex::new(Pending::default()));
        let cfg = ServerConfig {
            max_pending: 1,
            max_pending_per_ip: 1,
            ..Default::default()
        };
        let ip = IpAddr::from([127, 0, 0, 1]);
        let permit = Permit::acquire(&pending, &cfg, ip).unwrap();
        let task = tokio::spawn(async move {
            let _guard = permit;
            std::future::pending::<()>().await
        });
        assert!(Permit::acquire(&pending, &cfg, ip).is_none());
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(Permit::acquire(&pending, &cfg, ip).is_some());
    }

    #[tokio::test]
    async fn zero_ports_use_one_os_assigned_tcp_and_udp_port() {
        let cfg = ServerConfig {
            bind_port: 0,
            udp_bind_port: 0,
            ..Default::default()
        };

        let handle = MumbleServer::new(cfg, test_tls()).serve().await.unwrap();
        let local_addr = handle.local_addr();
        assert_ne!(local_addr.port(), 0);
        assert_eq!(local_addr, handle.udp_addr());
        TcpStream::connect(local_addr).await.unwrap();

        let err = UdpSocket::bind(local_addr).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AddrInUse);
        handle.shutdown();
    }

    #[tokio::test]
    async fn explicit_tcp_and_udp_ports_remain_honored() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = listener.local_addr().unwrap();
        let alternate = UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let cfg = ServerConfig {
            bind_port: local_addr.port(),
            udp_bind_port: alternate.port(),
            ..Default::default()
        };

        let handle = MumbleServer::new(cfg, test_tls())
            .start_with_listener(listener)
            .await
            .unwrap();
        assert_eq!(handle.local_addr(), local_addr);
        assert_eq!(handle.udp_addr(), alternate);
        assert_eq!(
            UdpSocket::bind(alternate).await.unwrap_err().kind(),
            ErrorKind::AddrInUse
        );
        TcpStream::connect(local_addr).await.unwrap();
        handle.shutdown();
    }

    #[tokio::test]
    async fn udp_bind_failure_prevents_server_startup() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = listener.local_addr().unwrap();
        let occupied_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cfg = ServerConfig {
            bind_port: 0,
            udp_bind_port: occupied_udp.local_addr().unwrap().port(),
            ..Default::default()
        };

        let err = MumbleServer::new(cfg, test_tls())
            .start_with_listener(listener)
            .await
            .err()
            .expect("occupied UDP port must prevent server startup");
        TcpListener::bind(tcp)
            .await
            .expect("partial TCP binding leaked");
        let io_err = err.downcast_ref::<std::io::Error>().unwrap();
        assert_eq!(io_err.kind(), ErrorKind::AddrInUse);
    }
}
