use super::*;
use crate::proto::mumble::{ban_list::BanEntry, BanList, UserRemove};

pub(in crate::server) const KICK: u32 = 0x10000;
pub(in crate::server) const BAN: u32 = 0x20000;
pub(super) fn address(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v) => v.to_ipv6_mapped(),
        IpAddr::V6(v) => v,
    }
    .octets()
}

// The baseline represents UTC timestamps to whole seconds.
fn timestamp(s: &str) -> Option<i64> {
    let (date, clock) = s.trim_end_matches('Z').split_once('T')?;
    fn parts(s: &str, separator: char) -> Option<[u32; 3]> {
        let mut it = s.split(separator);
        let p = [
            it.next()?.parse().ok()?,
            it.next()?.parse().ok()?,
            it.next()?.parse().ok()?,
        ];
        it.next().is_none().then_some(p)
    }
    let [y, m, d] = parts(date, '-')?;
    let [h, min, sec] = parts(clock, ':')?;
    let date = time::Date::from_calendar_date(
        y.try_into().ok()?,
        time::Month::try_from(u8::try_from(m).ok()?).ok()?,
        d.try_into().ok()?,
    )
    .ok()?;
    Some(
        date.with_hms(
            h.try_into().ok()?,
            min.try_into().ok()?,
            sec.try_into().ok()?,
        )
        .ok()?
        .assume_utc()
        .unix_timestamp(),
    )
}
fn active(entry: &BanEntry) -> bool {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let start = entry.start.as_deref().and_then(timestamp).unwrap_or(0);
    let duration = entry.duration.unwrap_or_default();
    start <= now && (duration == 0 || now - start < i64::from(duration))
}
impl ServerState {
    pub(in crate::server) async fn banned(&self, ip: IpAddr, hash: Option<&str>) -> bool {
        let g = self.inner.read().await;
        let Some(store) = &g.store else { return false };
        let address = u128::from_be_bytes(address(ip));
        store.data.bans.iter().any(|entry| {
            if !active(entry) {
                return false;
            }
            if hash
                .zip(entry.hash.as_deref())
                .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
            {
                return true;
            }
            let Ok(bytes) = entry.address.as_slice().try_into() else {
                return false;
            };
            (u128::from_be_bytes(bytes) ^ address).leading_zeros() >= entry.mask
        })
    }
    pub(in crate::server) async fn ban_list(&self, caller: u32, mut msg: BanList) -> Option<()> {
        let mut g = self.inner.write().await;
        if self.session_mask(&g, 0, caller) & BAN == 0 {
            return None;
        }
        let store = g.store.as_mut()?;
        if msg.query == Some(true) {
            msg.query = None;
            msg.bans = store
                .data
                .bans
                .iter()
                .filter(|b| active(b))
                .cloned()
                .collect();
            drop(g);
            self.send_to(caller, MumbleMessage::BanList(msg)).await;
        } else {
            for entry in &mut msg.bans {
                let cert_only = self.cfg.docs_extensions
                    && entry.address.is_empty()
                    && entry
                        .hash
                        .as_ref()
                        .is_some_and(|h| h.len() == 40 && h.bytes().all(|c| c.is_ascii_hexdigit()));
                if entry.mask > 128 || (entry.address.len() != 16 && !cert_only) {
                    return None;
                }
                timestamp(entry.start.get_or_insert_with(super::super::managed::now))?;
            }
            let mut next = store.data.clone();
            next.bans = msg.bans;
            drop(self.persist(g, next).await?);
        }
        Some(())
    }
    pub(in crate::server) async fn moderate(
        &self,
        caller: u32,
        mut request: UserRemove,
        selectors: Option<crate::messages::BanSelectors>,
    ) -> Option<()> {
        let mut g = self.inner.write().await;
        let victim = request.session;
        let user = g.users.get(&victim)?;
        let ban = selectors.is_some() || request.ban.unwrap_or(false);
        let (ip, certificate) = if let Some(s) = selectors {
            if !self.cfg.docs_extensions {
                return None;
            }
            let ip = s.ban_ip.unwrap_or(false);
            let certificate = s.ban_certificate.unwrap_or(false);
            if (!ip && !certificate) || (certificate && !g.fingerprints.contains_key(&victim)) {
                return None;
            }
            (ip, certificate)
        } else {
            (true, true)
        };
        let right = if ban { BAN } else { KICK };
        if g.store.is_none()
            || victim == caller
            || user.user_id == Some(0)
            || self.session_mask(&g, 0, caller) & right == 0
            || !g.stalled.contains_key(&victim)
        {
            return None;
        }
        if ban {
            let entry = BanEntry {
                address: if ip {
                    address(*g.peers.get(&victim)?).to_vec()
                } else {
                    vec![]
                },
                mask: 128,
                name: user.name.clone(),
                hash: if certificate {
                    g.fingerprints.get(&victim).cloned()
                } else {
                    None
                },
                reason: request.reason.clone(),
                start: Some(super::super::managed::now()),
                duration: Some(0),
            };
            let store = g.store.as_mut()?;
            let mut next = store.data.clone();
            next.bans.push(entry);
            g = self.persist(g, next).await?;
        }
        request.actor = Some(caller);
        request.ban = Some(ban);
        // Stop the subject's reader first. Its writer drains the final reason.
        let stop = g.stalled.remove(&victim)?;
        drop(g);
        let notice = MumbleMessage::UserRemove(request);
        self.send_to(victim, notice.clone()).await;
        self.remove_user(victim).await;
        let _ = stop.send(true);
        self.broadcast_except(victim, notice).await;
        Some(())
    }
}
