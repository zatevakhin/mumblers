use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use prost::Message;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch, Mutex};
use tokio::task::JoinHandle;
use tokio::time::{interval, Duration};

#[cfg(feature = "audio")]
use crate::audio::AudioPlaybackManager;
use crate::audio::VoicePacket;
use crate::connection::MumbleEvent;
use crate::crypto::ocb2::{CryptStateOcb2, DecryptError};
use crate::proto::mumble_udp;
use crate::state::{UdpState, VoiceRoute};

const UDP_PING_INTERVAL: Duration = Duration::from_secs(1);
const UDP_BUFFER_SIZE: usize = 2048;
const MSG_TYPE_AUDIO: u8 = 0;
const MSG_TYPE_PING: u8 = 1;

/// Manages the UDP tunnel lifecycle.
pub struct UdpTunnel {
    shutdown_tx: watch::Sender<bool>,
    cmd_tx: mpsc::Sender<TunnelCommand>,
    task: JoinHandle<()>,
}

#[derive(Debug)]
enum TunnelCommand {
    SendAudio(VoicePacket),
    UpdateKey(Arc<UdpState>),
    Resync([u8; 16]),
    SendingNonce(tokio::sync::oneshot::Sender<[u8; 16]>),
}

impl UdpTunnel {
    /// Spawn a UDP tunnel task which encrypts/decrypts packets using OCB2.
    #[allow(clippy::too_many_arguments)]
    pub async fn start(
        notify: Arc<tokio::sync::Notify>,
        state: Arc<Mutex<crate::state::ClientState>>,
        target: SocketAddr,
        params: Arc<UdpState>,
        event_tx: tokio::sync::broadcast::Sender<MumbleEvent>,
        #[cfg(feature = "audio")] playback: Option<Arc<AudioPlaybackManager>>,
        resync_tx: mpsc::Sender<()>,
        resync_interval: Duration,
    ) -> std::io::Result<Self> {
        let socket = UdpSocket::bind(if target.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        })
        .await?;
        socket.connect(target).await?;

        let mut crypt = CryptStateOcb2::new();
        crypt.set_key(&params.key, &params.client_nonce, &params.server_nonce);
        let crypt = Arc::new(Mutex::new(crypt));

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (cmd_tx, mut cmd_rx) = mpsc::channel(32);
        let crypt_clone = Arc::clone(&crypt);
        let event_tx_clone = event_tx.clone();
        #[cfg(feature = "audio")]
        let playback_clone = playback.clone();
        let task = tokio::spawn(async move {
            let mut ticker = interval(UDP_PING_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut active = params;
            let mut pending = None;
            let mut missed = 0u8;
            let mut buffer = vec![0u8; UDP_BUFFER_SIZE];
            let mut last_resync_request: Option<Instant> = None;
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        if pending.is_some() {
                            missed = missed.saturating_add(1);
                            if missed >= 3 {
                                let mut current=state.lock().await;
                                if current.udp_ready {
                                    current.udp_ready=false;
                                    let _=event_tx_clone.send(MumbleEvent::VoiceRouteChanged(VoiceRoute::Tcp));
                                }
                            }
                        }
                        let token = rand::random::<u64>();
                        pending=Some((token,Instant::now()));
                        if let Err(err) = send_ping(&socket, &crypt_clone,token).await {
                            tracing::warn!("failed to send UDP ping: {err}");
                        }
                    }
                    recv = socket.recv(&mut buffer) => {
                        match recv {
                            Ok(len) => {
                                if len == 0 {
                                    continue;
                                }
                                let packet = &buffer[..len];
                                match decrypt_packet(&crypt_clone, packet).await {
                                    Ok(plain) => {
                                        let mut current = state.lock().await;
                                        if current.udp.as_ref().is_none_or(|u|u.key!=active.key) {continue;}
                                        {
                                            let metrics=crypt_clone.lock().await;
                                            current.local_ping.good=Some(metrics.ui_good);
                                            current.local_ping.late=Some(metrics.ui_late);
                                            current.local_ping.lost=Some(metrics.ui_lost.max(0) as u32);
                                            current.local_ping.udp_packets=Some(metrics.ui_good);
                                        }
                                        if plain.first()==Some(&MSG_TYPE_PING) {
                                            let Ok(reply)=mumble_udp::Ping::decode(&plain[1..]) else {continue};
                                            if !pending.is_some_and(|(token,sent)|reply.timestamp==token && sent.elapsed()<UDP_PING_INTERVAL) {continue;}
                                            if let Some((_,sent))=pending.take(){
                                                current.udp_ping.observe(sent.elapsed().as_secs_f64()*1000.);
                                                current.local_ping.udp_ping_avg=Some(current.udp_ping.mean_ms as f32);
                                                current.local_ping.udp_ping_var=Some(current.udp_ping.variance_ms2 as f32);
                                            }
                                            missed=0;
                                            if !current.udp_ready {
                                                current.udp_ready=true;
                                                let _=event_tx_clone.send(MumbleEvent::VoiceRouteChanged(VoiceRoute::Udp));
                                            }
                                            notify.notify_waiters();
                                        }
                                        if plain.first()==Some(&MSG_TYPE_AUDIO) && !current.opus_available(){continue;}
                                        drop(current);
                                        if let Err(err) = handle_plain_packet(
                                            &plain,
                                            VoiceRoute::Udp,
                                            &state,
                                            &event_tx_clone,
                                            #[cfg(feature = "audio")]
                                            playback_clone.as_ref(),
                                        ).await {
                                            tracing::warn!("unable to handle UDP packet: {err}");
                                        }
                                    }
                                    Err(err) => {
                                        tracing::debug!("dropping UDP packet: {err:?}");
                                        let now = Instant::now();
                                        let last_good = {
                                            let guard = crypt_clone.lock().await;
                                            guard.t_last_good
                                        };
                                        let stale = last_good
                                            .map(|good| now.duration_since(good) > resync_interval)
                                            .unwrap_or(true);
                                        let can_request = last_resync_request
                                            .map(|prev| now.duration_since(prev) > resync_interval)
                                            .unwrap_or(true);
                                        if stale
                                            && can_request
                                            && resync_tx.try_send(()).is_ok()
                                        {
                                            last_resync_request = Some(now);
                                        }
                                    }
                                }
                            }
                            Err(err) => {
                                tracing::warn!("UDP receive error: {err}");
                            }
                        }
                    }
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(TunnelCommand::SendAudio(packet)) => {
                                if let Err(err) = send_audio(&socket, &crypt_clone, packet).await {
                                    tracing::warn!("failed to send audio frame: {err}");
                                }
                            }
                            Some(TunnelCommand::UpdateKey(params)) => {
                                active=params.clone();
                                pending=None;
                                missed=0;
                                ticker.reset_immediately();
                                last_resync_request=None;
                                if let Err(err) = apply_full_key(&crypt_clone, &params).await {
                                    tracing::warn!("failed to update UDP key: {err}");
                                }
                            }
                            Some(TunnelCommand::Resync(nonce)) => {
                                crypt_clone.lock().await.set_decrypt_iv(&nonce);
                            }
                            Some(TunnelCommand::SendingNonce(tx)) => {
                                let _=tx.send(crypt_clone.lock().await.encrypt_iv());
                            }
                            None => break,
                        }
                    }
                    result = shutdown_rx.changed() => {
                        if result.is_ok() && *shutdown_rx.borrow() {
                            tracing::debug!("udp tunnel shutdown");
                            break;
                        }
                    }
                }
            }
        });

        Ok(Self {
            shutdown_tx,
            cmd_tx,
            task,
        })
    }

    /// Queue an encrypted audio frame for transmission to the server.
    pub async fn send_audio(&self, packet: VoicePacket) -> std::io::Result<()> {
        self.cmd_tx
            .send(TunnelCommand::SendAudio(packet))
            .await
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::BrokenPipe, err.to_string()))
    }

    pub async fn update_key(&self, params: Arc<UdpState>) -> std::io::Result<()> {
        self.cmd_tx
            .send(TunnelCommand::UpdateKey(params))
            .await
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::BrokenPipe, err.to_string()))
    }

    pub async fn resync(&self, nonce: [u8; 16]) -> std::io::Result<()> {
        self.cmd_tx
            .send(TunnelCommand::Resync(nonce))
            .await
            .map_err(|_| std::io::ErrorKind::BrokenPipe.into())
    }

    pub async fn stop(mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
    }

    pub async fn sending_nonce(&self) -> std::io::Result<[u8; 16]> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(TunnelCommand::SendingNonce(tx))
            .await
            .map_err(|_| std::io::ErrorKind::BrokenPipe)?;
        rx.await.map_err(|_| std::io::ErrorKind::BrokenPipe.into())
    }
}

impl Drop for UdpTunnel {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.task.abort();
    }
}

async fn send_ping(
    socket: &UdpSocket,
    crypt: &Arc<Mutex<CryptStateOcb2>>,
    timestamp: u64,
) -> std::io::Result<()> {
    let ping = crate::proto::mumble_udp::Ping {
        timestamp,
        ..Default::default()
    };
    let mut payload = ping.encode_to_vec();
    payload.insert(0, MSG_TYPE_PING);
    let packet = {
        let mut guard = crypt.lock().await;
        guard
            .encrypt(&payload)
            .map_err(|err| std::io::Error::other(err.to_string()))?
    };
    socket.send(&packet).await?;
    Ok(())
}

async fn send_audio(
    socket: &UdpSocket,
    crypt: &Arc<Mutex<CryptStateOcb2>>,
    packet: VoicePacket,
) -> std::io::Result<()> {
    let proto = packet.into_proto();
    let frame = proto.frame_number;
    let mut payload = proto.encode_to_vec();
    payload.insert(0, MSG_TYPE_AUDIO);
    let encrypted = {
        let mut guard = crypt.lock().await;
        guard
            .encrypt(&payload)
            .map_err(|err| std::io::Error::other(err.to_string()))?
    };
    tracing::debug!(frame, bytes = encrypted.len(), "client: udp audio sent");
    socket.send(&encrypted).await?;
    Ok(())
}

async fn apply_full_key(
    crypt: &Arc<Mutex<CryptStateOcb2>>,
    params: &UdpState,
) -> std::io::Result<()> {
    let mut guard = crypt.lock().await;
    guard.set_key(&params.key, &params.client_nonce, &params.server_nonce);
    Ok(())
}

async fn decrypt_packet(
    crypt: &Arc<Mutex<CryptStateOcb2>>,
    packet: &[u8],
) -> Result<Vec<u8>, DecryptError> {
    let mut guard = crypt.lock().await;
    guard.decrypt(packet)
}

pub(crate) async fn handle_plain_packet(
    plain: &[u8],
    route: VoiceRoute,
    state: &Mutex<crate::state::ClientState>,
    event_tx: &tokio::sync::broadcast::Sender<MumbleEvent>,
    #[cfg(feature = "audio")] playback: Option<&Arc<AudioPlaybackManager>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if plain.is_empty() {
        return Ok(());
    }
    match plain[0] {
        MSG_TYPE_AUDIO => {
            let audio = mumble_udp::Audio::decode(&plain[1..])?;
            if !crate::audio::valid_audio(&audio, plain.len() - 1)
                || audio.sender_session == 0
                || !matches!(
                    audio.header,
                    Some(mumble_udp::audio::Header::Context(0..=3))
                )
                || !audio.volume_adjustment.is_finite()
                || audio.volume_adjustment < 0.0
            {
                return Ok(());
            }
            if let Some(packet) = VoicePacket::from_proto(&audio) {
                state.lock().await.received_voice_route = Some(route);
                #[cfg(feature = "audio")]
                if let Some(manager) = playback {
                    if let Err(err) = manager.ingest(&packet).await {
                        tracing::warn!("failed to buffer audio packet: {err}");
                    }
                }
                let _ = event_tx.send(MumbleEvent::UdpAudio(packet));
            } else {
                tracing::debug!("audio packet missing header metadata");
            }
        }
        MSG_TYPE_PING if route == VoiceRoute::Udp => {
            let ping = mumble_udp::Ping::decode(&plain[1..])?;
            let _ = event_tx.send(MumbleEvent::UdpPing(ping));
        }
        _ => {
            tracing::debug!("unhandled UDP message type: {}", plain[0]);
        }
    }
    Ok(())
}

#[cfg(test)]
mod resync_tests {
    use super::*;
    use tokio::time::{sleep, timeout, Duration};

    fn sample_packet() -> VoicePacket {
        VoicePacket {
            header: crate::audio::AudioHeader::Target(0),
            sender_session: None,
            frame_number: 1,
            opus_data: vec![1, 2, 3],
            positional_data: None,
            volume_adjustment: None,
            is_terminator: false,
        }
    }

    #[tokio::test]
    async fn decrypt_failure_triggers_resync_request() {
        let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_socket.local_addr().unwrap();

        let params = Arc::new(UdpState {
            key: rand::random(),
            client_nonce: [2u8; 16],
            server_nonce: [3u8; 16],
        });
        let (event_tx, _event_rx) = tokio::sync::broadcast::channel(4);
        let (resync_tx, mut resync_rx) = mpsc::channel(1);
        let tunnel = UdpTunnel::start(
            Arc::new(tokio::sync::Notify::new()),
            Arc::new(Mutex::new(crate::state::ClientState::default())),
            server_addr,
            params,
            event_tx,
            #[cfg(feature = "audio")]
            None,
            resync_tx,
            Duration::from_millis(1),
        )
        .await
        .unwrap();

        tunnel.send_audio(sample_packet()).await.unwrap();

        let mut buf = [0u8; 1500];
        let (_, client_addr) = server_socket.recv_from(&mut buf).await.unwrap();

        sleep(Duration::from_millis(2)).await;
        server_socket.send_to(&[0u8; 8], client_addr).await.unwrap();

        timeout(Duration::from_secs(1), resync_rx.recv())
            .await
            .expect("resync signal")
            .expect("resync message");
        drop(tunnel);
    }
}
