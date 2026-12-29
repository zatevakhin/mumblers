use super::*;
use crate::proto::mumble::{acl::ChanGroup, Acl, PermissionQuery, UserState};

impl InnerState {
    fn lineage(&self, room: u32) -> Vec<u32> {
        let mut path = vec![room];
        let mut node = room;
        while let Some(parent) = self.channels.get(&node).and_then(|r| r.parent) {
            if self.acls.get(&node).and_then(|a| a.inherit_acls) == Some(false) {
                break;
            }
            path.push(parent);
            node = parent;
        }
        path.reverse();
        path
    }
    fn effective_groups(&self, room: u32) -> HashMap<String, ChanGroup> {
        let mut groups = HashMap::<String, ChanGroup>::new();
        for id in self.lineage(room) {
            groups.retain(|_, group| group.inheritable.unwrap_or(true));
            for group in groups.values_mut() {
                let mut members = members(group);
                members.sort_unstable();
                group.inherited = Some(true);
                group.inherited_members = members;
                group.add.clear();
                group.remove.clear();
            }
            if let Some(acl) = self.acls.get(&id) {
                for local in &acl.groups {
                    let mut group = local.clone();
                    group.inherited = Some(false);
                    if local.inherit.unwrap_or(true) {
                        if let Some(parent) = groups.get(&local.name) {
                            group
                                .inherited_members
                                .clone_from(&parent.inherited_members);
                        }
                    }
                    groups.insert(local.name.clone(), group);
                }
            }
        }
        groups
    }
    pub(super) fn acl_mask(&self, room: u32, user: Option<u32>, mut mask: u32) -> u32 {
        if self.acls.is_empty() {
            return mask;
        }
        let groups = self.effective_groups(room);
        for id in self.lineage(room) {
            let Some(acl) = self.acls.get(&id) else {
                continue;
            };
            for rule in &acl.acls {
                let scope = if id == room {
                    rule.apply_here
                } else {
                    rule.apply_subs
                };
                if !scope.unwrap_or(true) {
                    continue;
                }
                let applies = match rule.group.as_deref() {
                    Some("all") => true,
                    Some("auth") => user.is_some(),
                    Some(name) => groups
                        .get(name)
                        .is_some_and(|group| user.is_some_and(|u| members(group).contains(&u))),
                    None => user.is_some() && user == rule.user_id,
                };
                if applies {
                    mask = (mask | rule.grant.unwrap_or(0)) & !rule.deny.unwrap_or(0);
                }
            }
        }
        mask
    }
}
fn members(group: &ChanGroup) -> Vec<u32> {
    let mut ids = group.inherited_members.clone();
    ids.extend(&group.add);
    ids.sort_unstable();
    ids.dedup();
    ids.retain(|u| !group.remove.contains(u));
    ids
}
impl ServerState {
    pub(in crate::server) async fn acl(&self, caller: u32, mut msg: Acl) -> Option<()> {
        let mut g = self.inner.write().await;
        let room = msg.channel_id;
        let data = &g.store.as_ref()?.data;
        if !g.channels.contains_key(&room) || self.session_mask(&g, room, caller) & 1 == 0 {
            return None;
        }
        if msg.query == Some(true) {
            let mut out = Acl {
                channel_id: room,
                inherit_acls: Some(
                    g.acls
                        .get(&room)
                        .and_then(|a| a.inherit_acls)
                        .unwrap_or(true),
                ),
                groups: g.effective_groups(room).into_values().collect(),
                ..Default::default()
            };
            for id in g.lineage(room) {
                if let Some(acl) = g.acls.get(&id) {
                    for rule in &acl.acls {
                        if id == room || rule.apply_subs.unwrap_or(true) {
                            let mut r = rule.clone();
                            r.inherited = Some(id != room);
                            out.acls.push(r);
                        }
                    }
                }
            }
            drop(g);
            self.send_to(caller, MumbleMessage::Acl(out)).await;
            return Some(());
        }
        let known = |id: &u32| data.accounts.iter().any(|a| a.id == *id);
        let mut names = HashSet::new();
        for group in &msg.groups {
            if group.inherited == Some(true)
                || !group.inherited_members.is_empty()
                || group.name.trim().is_empty()
                || matches!(group.name.as_str(), "all" | "auth")
                || !names.insert(&group.name)
                || !group.add.iter().chain(&group.remove).all(known)
            {
                return None;
            }
        }
        for rule in &msg.acls {
            if rule.inherited == Some(true)
                || rule.group.is_some() == rule.user_id.is_some()
                || rule.user_id.as_ref().is_some_and(|id| !known(id))
                || rule.group.as_ref().is_some_and(|s| s.trim().is_empty())
            {
                return None;
            }
        }
        msg.query = None;
        #[cfg(feature = "managed")]
        if !g.temporary.contains(&room) {
            let mut next = g.store.as_ref()?.data.clone();
            Arc::make_mut(&mut next.layout).rooms.get_mut(&room)?.acl =
                Some(prost::Message::encode_to_vec(&msg));
            g = self.persist(g, next).await?;
        }
        g.acls.insert(room, msg);
        drop(g);
        self.invalidate().await;
        Some(())
    }
    pub(in crate::server) async fn invalidate(&self) {
        let mut g = self.inner.write().await;
        let mut revoked = Vec::new();
        for (session, mut rooms) in std::mem::take(&mut g.listeners) {
            let mut removed = Vec::new();
            rooms.retain(|&room, _| {
                let keep = self.session_mask(&g, room, session) & LISTEN != 0;
                if !keep {
                    removed.push(room);
                }
                keep
            });
            if !rooms.is_empty() {
                g.listeners.insert(session, rooms);
            }
            if !removed.is_empty() {
                revoked.push(UserState {
                    session: Some(session),
                    listening_channel_remove: removed,
                    ..Default::default()
                });
            }
        }
        let sessions = g.conns.keys().copied().collect::<Vec<_>>();
        drop(g);
        for state in revoked {
            self.broadcast_except(0, MumbleMessage::UserState(state))
                .await;
        }
        let rooms = self.channels_snapshot().await;
        for session in sessions {
            self.send_to(
                session,
                MumbleMessage::PermissionQuery(PermissionQuery {
                    flush: Some(true),
                    ..Default::default()
                }),
            )
            .await;
            for room in &rooms {
                let mask = self.permissions(session, room.id).await.unwrap_or_default();
                let update = crate::proto::mumble::ChannelState {
                    channel_id: Some(room.id),
                    can_enter: Some(mask & ENTER != 0),
                    is_enter_restricted: Some(
                        mask & ENTER == 0 || self.rights(room.id, None).await & ENTER == 0,
                    ),
                    ..Default::default()
                };
                self.send_to(session, MumbleMessage::ChannelState(update))
                    .await;
            }
        }
    }
}
