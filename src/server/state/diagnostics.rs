use super::*;
use crate::proto::mumble::{user_stats::Stats, UserStats, Version};

#[derive(Debug)]
pub(in crate::server) struct ConnectionInfo {
    pub version: Option<Version>,
    pub certificates: Vec<Vec<u8>>,
    pub celt: Vec<i32>,
    pub bot: bool,
    pub connected: Instant,
    pub active: Instant,
    pub received: u32,
}
impl ServerState {
    pub(in crate::server) async fn received(&self, id: u32, count: u32, activity: bool) {
        if let Some(info) = self.inner.write().await.connections.get_mut(&id) {
            info.received = count;
            if activity {
                info.active = Instant::now();
            }
        }
    }
    pub(in crate::server) async fn stats(
        &self,
        caller: u32,
        request: UserStats,
    ) -> Option<UserStats> {
        let id = request.session?;
        let g = self.inner.read().await;
        let user = g.users.get(&id)?;
        let limited = request.stats_only.unwrap_or(false);
        if g.store.is_none()
            || (id != caller
                && g.users.get(&caller)?.user_id != Some(0)
                && (!limited
                    || self.session_mask(&g, user.channel_id, caller) & super::super::MODERATE
                        == 0))
        {
            return None;
        }
        let voice = g.voice_stats.get(&id)?;
        let info = g.connections.get(&id)?;
        let peer = voice.peer_ping.unwrap_or_default();
        let live = g.crypt_states.get(&id)?.clone();
        let mut reply = UserStats {
            session: Some(id),
            stats_only: Some(limited),
            from_server: voice.peer_ping.map(|p| Stats {
                good: p.good,
                late: p.late,
                lost: p.lost,
                resync: p.resync,
            }),
            tcp_packets: Some(info.received),
            udp_ping_avg: peer.udp_ping_avg,
            udp_ping_var: peer.udp_ping_var,
            tcp_ping_avg: peer.tcp_ping_avg,
            tcp_ping_var: peer.tcp_ping_var,
            ..Default::default()
        };
        let resync = voice.resyncs;
        if !limited {
            reply.version = info.version.clone();
            reply.opus = Some(true);
            reply.celt_versions.clone_from(&info.celt);
            reply.address = Some(super::moderation::address(*g.peers.get(&id)?).to_vec());
            reply.certificates.clone_from(&info.certificates);
            reply.strong_certificate = Some(!info.certificates.is_empty());
            reply.onlinesecs = Some(info.connected.elapsed().as_secs() as u32);
            reply.idlesecs = Some(
                voice
                    .last_update
                    .unwrap_or(info.active)
                    .max(info.active)
                    .elapsed()
                    .as_secs() as u32,
            );
            reply.bandwidth = g.traffic.get(&id).map(|t| {
                t.voice
                    .iter()
                    .filter(|(at, _)| at.elapsed().as_secs() == 0)
                    .map(|(_, bits)| *bits / 8)
                    .sum()
            });
        }
        drop(g);
        let metrics = live.lock().await;
        reply.udp_packets = Some(metrics.ui_good);
        reply.from_client = Some(Stats {
            good: Some(metrics.ui_good),
            late: Some(metrics.ui_late),
            lost: Some(metrics.ui_lost.max(0) as u32),
            resync: Some(resync),
        });
        Some(reply)
    }
}
