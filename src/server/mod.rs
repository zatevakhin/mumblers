//! Minimal in-crate Mumble-compatible server scaffolding.

mod config;
mod conn;
mod state;
mod udp;

pub use config::{ChannelConfig, ServerConfig};
pub use state::{ServerState, SessionId};

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::rustls::ServerConfig as TlsServerConfig;

/// Handle returned by [`MumbleServer::serve`] to trigger graceful shutdown.
#[derive(Clone)]
pub struct ShutdownHandle {
    tx: watch::Sender<bool>,
    local_addr: SocketAddr,
}

impl ShutdownHandle {
    /// Return the address that the TCP listener successfully bound.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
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
    /// gracefully. When shutdown is signalled, the accept loop exits and
    /// a `UserRemove` is broadcast for each connected user.
    pub async fn serve(self) -> Result<ShutdownHandle, Box<dyn std::error::Error + Send + Sync>> {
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

        tracing::info!(%local_addr, "server listening");
        let state = ServerState::new(cfg);
        if state
            .ensure_udp_bound(&state.cfg.bind_host, udp_port)
            .await?
        {
            conn::spawn_udp_receiver(state.clone());
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = ShutdownHandle {
            tx: shutdown_tx,
            local_addr,
        };

        tokio::spawn(async move {
            Self::accept_loop(listener, self.tls, state, shutdown_rx).await;
        });

        Ok(handle)
    }

    async fn accept_loop(
        listener: TcpListener,
        tls: Arc<TlsServerConfig>,
        state: ServerState,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        loop {
            tokio::select! {
                result = listener.accept() => {
                    match result {
                        Ok((sock, peer)) => {
                            let tls = tls.clone();
                            let state = state.clone();
                            tokio::spawn(async move {
                                if let Err(e) =
                                    crate::server::conn::handle_connection(
                                        sock, peer, tls.clone(), state.clone(),
                                    )
                                    .await
                                {
                                    tracing::warn!(%peer, error=?e, "connection ended with error");
                                }
                            });
                        }
                        Err(err) => {
                            tracing::warn!(error=?err, "server: accept failed");
                        }
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        tracing::info!("server: shutdown signal received");
                        // Broadcast UserRemove for all connected users
                        let users = state.list_users().await;
                        for user in &users {
                            let msg = crate::messages::MumbleMessage::UserRemove(
                                crate::proto::mumble::UserRemove {
                                    session: user.session,
                                    reason: Some("Server shutting down".to_string()),
                                    ..Default::default()
                                },
                            );
                            state.broadcast_except(u32::MAX, msg).await;
                        }
                        break;
                    }
                }
            }
        }
        tracing::info!("server: accept loop stopped");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::generate_simple_self_signed;
    use std::io::ErrorKind;
    use tokio::net::{TcpStream, UdpSocket};
    use tokio_rustls::rustls;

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
    async fn zero_ports_use_one_os_assigned_tcp_and_udp_port() {
        let cfg = ServerConfig {
            bind_port: 0,
            udp_bind_port: 0,
            ..Default::default()
        };

        let handle = MumbleServer::new(cfg, test_tls()).serve().await.unwrap();
        let local_addr = handle.local_addr();
        assert_ne!(local_addr.port(), 0);
        TcpStream::connect(local_addr).await.unwrap();

        let err = UdpSocket::bind(local_addr).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AddrInUse);
        handle.shutdown();
    }

    #[tokio::test]
    async fn explicit_tcp_and_udp_ports_remain_honored() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = listener.local_addr().unwrap();
        let cfg = ServerConfig {
            bind_port: local_addr.port(),
            udp_bind_port: local_addr.port(),
            ..Default::default()
        };

        let handle = MumbleServer::new(cfg, test_tls())
            .start_with_listener(listener)
            .await
            .unwrap();
        assert_eq!(handle.local_addr(), local_addr);
        TcpStream::connect(local_addr).await.unwrap();
        handle.shutdown();
    }

    #[tokio::test]
    async fn udp_bind_failure_prevents_server_startup() {
        let occupied_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cfg = ServerConfig {
            bind_port: 0,
            udp_bind_port: occupied_udp.local_addr().unwrap().port(),
            ..Default::default()
        };

        let err = MumbleServer::new(cfg, test_tls())
            .serve()
            .await
            .err()
            .expect("occupied UDP port must prevent server startup");
        let io_err = err.downcast_ref::<std::io::Error>().unwrap();
        assert_eq!(io_err.kind(), ErrorKind::AddrInUse);
    }
}
