//! Constant space per tracked source. Saturated tables refuse new sources until expiry.
use super::ServerConfig;
use crate::messages::TcpMessageKind as Kind;
use std::{
    collections::HashMap,
    net::IpAddr,
    time::{Duration, Instant},
};

#[derive(Debug, Default)]
struct Window {
    start: Option<Instant>,
    used: u32,
}
impl Window {
    fn take(&mut self, now: Instant, secs: u32, limit: u32) -> bool {
        if self
            .start
            .is_none_or(|s| now.saturating_duration_since(s) >= Duration::from_secs(secs.into()))
        {
            self.start = Some(now);
            self.used = 0;
        }
        if self.used >= limit {
            return false;
        }
        self.used += 1;
        true
    }
}
#[derive(Debug, Default)]
struct Source {
    attempts: Window,
    failures: Window,
    blocked: Option<Instant>,
    expires: Option<Instant>,
}
#[derive(Debug, Default)]
pub(super) struct AdmissionLimits {
    sources: HashMap<IpAddr, Source>,
    global: Window,
    swept: Option<Instant>,
}
impl AdmissionLimits {
    pub fn accept(&mut self, cfg: &ServerConfig, ip: IpAddr, now: Instant) -> bool {
        if !self.global.take(now, 1, cfg.attempts_per_second) {
            return false;
        }
        if self
            .swept
            .is_none_or(|last| now.saturating_duration_since(last) >= Duration::from_secs(1))
        {
            self.sources
                .retain(|_, s| s.expires.is_some_and(|d| now < d));
            self.swept = Some(now);
        }
        let ip = ip.to_canonical();
        if self.sources.len() >= cfg.tracked_sources as usize && !self.sources.contains_key(&ip) {
            return false;
        }
        let source = self.sources.entry(ip).or_default();
        if source.blocked.is_some_and(|deadline| now < deadline) {
            return false;
        }
        if !source.attempts.take(now, 1, cfg.attempts_per_ip) {
            return false;
        }
        source.expires = Some(now + Duration::from_secs(cfg.handshake_timeout_secs.max(60).into()));
        true
    }
    pub fn failure(&mut self, cfg: &ServerConfig, ip: IpAddr, now: Instant) {
        let Some(source) = self.sources.get_mut(&ip.to_canonical()) else {
            return;
        };
        if source.blocked.is_some_and(|d| now < d) {
            return;
        }
        source.failures.take(now, 60, cfg.auth_failures);
        source.expires = Some(now + Duration::from_secs(60));
        if source.failures.used == cfg.auth_failures {
            source.blocked = Some(now + Duration::from_secs(cfg.auto_ban_secs.into()));
            source.expires = source.blocked;
            source.failures = Window::default();
        }
    }
}
#[derive(Debug, Default)]
pub(super) struct Control {
    all: Window,
    admin: Window,
}
impl Control {
    pub fn frame(&mut self, cfg: &ServerConfig, kind: Kind, payload: &[u8], now: Instant) -> bool {
        (kind == Kind::UdpTunnel && payload.first() == Some(&super::conn::UDP_MSG_TYPE_AUDIO))
            || self.allow(cfg, kind, now)
    }
    pub fn allow(&mut self, cfg: &ServerConfig, kind: Kind, now: Instant) -> bool {
        self.all.take(now, 1, cfg.control_per_second)
            && (!matches!(
                kind,
                Kind::Acl
                    | Kind::BanList
                    | Kind::UserList
                    | Kind::QueryUsers
                    | Kind::UserStats
                    | Kind::UserRemove
                    | Kind::ChannelRemove
                    | Kind::ChannelState
                    | Kind::ServerConfig
                    | Kind::ContextAction
                    | Kind::UserState
                    | Kind::RequestBlob
                    | Kind::Authenticate
            ) || self.admin.take(now, 1, cfg.admin_per_second))
    }
}
#[derive(Debug, Default)]
pub(super) struct Discovery(Window);
impl Discovery {
    pub fn allow(&mut self, cfg: &ServerConfig, ip: IpAddr, now: Instant) -> bool {
        cfg.discovery
            && (!cfg.discovery_loopback_only || ip.to_canonical().is_loopback())
            && self.0.take(now, 1, cfg.discovery_per_second)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn synthetic_admission() {
        let cfg = ServerConfig {
            tracked_sources: 2,
            attempts_per_ip: 2,
            attempts_per_second: 4,
            auth_failures: 2,
            auto_ban_secs: 5,
            ..Default::default()
        };
        let a = IpAddr::from([127, 0, 0, 1]);
        let b = IpAddr::from([127, 0, 0, 2]);
        let c = IpAddr::from([127, 0, 0, 3]);
        let mut gate = AdmissionLimits::default();
        let t = Instant::now();
        let at = |s| t + Duration::from_secs(s);
        assert!(gate.accept(&cfg, a, t));
        assert!(gate.accept(&cfg, a, t));
        assert!(!gate.accept(&cfg, a, t));
        assert!(gate.accept(&cfg, b, t));
        assert!(!gate.accept(&cfg, b, t));
        assert!(!gate.accept(&cfg, c, at(1)));
        assert!(gate.accept(&cfg, a, at(1)));
        gate.failure(&cfg, a, at(1));
        assert!(gate.accept(&cfg, a, at(1)));
        gate.failure(&cfg, a, at(1));
        assert!(!gate.accept(&cfg, a, at(5)));
        assert!(gate.accept(&cfg, b, at(5)));
        assert!(gate.accept(&cfg, a, at(6)));
        gate.failure(&cfg, a, at(6));
        assert!(gate.accept(&cfg, a, at(66)));
        gate.failure(&cfg, a, at(66));
        assert!(gate.accept(&cfg, a, at(67)));
        assert!(gate.accept(&cfg, c, at(67)));
        assert_eq!(gate.sources.len(), 2);
    }
    #[test]
    fn separate_budgets() {
        let cfg = ServerConfig {
            control_per_second: 3,
            admin_per_second: 1,
            discovery_per_second: 1,
            discovery_loopback_only: true,
            ..Default::default()
        };
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        let mut policy = Control::default();
        assert!(policy.allow(&cfg, Kind::Acl, now));
        assert!(!policy.allow(&cfg, Kind::UserList, now));
        assert!(policy.allow(&cfg, Kind::Ping, now));
        assert!(!policy.allow(&cfg, Kind::TextMessage, now));
        assert!(
            !policy.frame(&cfg, Kind::UdpTunnel, &[1, 8, 7], now),
            "tunneled ping bypassed control budget"
        );
        assert!(policy.frame(&cfg, Kind::UdpTunnel, &[0, 8, 7], now));
        assert!(policy.frame(&cfg, Kind::UdpTunnel, &[1, 8, 7], later));
        assert!(policy.allow(&cfg, Kind::Acl, later));
        let mut discovery = Discovery::default();
        let ip = IpAddr::from([127, 0, 0, 1]);
        assert!(!discovery.allow(&cfg, IpAddr::from([192, 0, 2, 1]), now));
        assert!(discovery.allow(&cfg, ip, now));
        assert!(!discovery.allow(&cfg, ip, now));
        assert!(discovery.allow(&cfg, ip, later));
    }
}
