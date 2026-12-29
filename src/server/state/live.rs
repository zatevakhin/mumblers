//! Owner edits are serialized with the login cut. Validate before mutating.
use super::*;
use crate::proto::mumble::{ChannelRemove, ChannelState, ServerConfig as Policy, UserState};

pub(super) fn index(rooms: &HashMap<u32, ChannelInfo>) -> Option<HashMap<String, u32>> {
    let mut names = HashMap::from([("Root".to_owned(), 0), ("/".to_owned(), 0)]);
    let mut aliases = HashMap::new();
    for room in rooms.values().filter(|r| r.id != 0) {
        let mut path = Vec::new();
        let mut node = room;
        while node.id != 0 {
            if path.len() >= 32 {
                return None;
            }
            path.push(node.name.as_str());
            node = rooms.get(&node.parent?)?;
        }
        path.reverse();
        if names
            .insert(format!("/{}", path.join("/")), room.id)
            .is_some()
        {
            return None;
        }
        aliases
            .entry(room.name.clone())
            .and_modify(|id| *id = None)
            .or_insert(Some(room.id));
    }
    names.extend(
        aliases
            .into_iter()
            .filter_map(|(name, id)| Some((name, id?))),
    );
    Some(names)
}

impl ServerState {
    pub(in crate::server) async fn owner(&self, caller: u32) -> bool {
        self.inner
            .read()
            .await
            .users
            .get(&caller)
            .is_some_and(|u| u.user_id == Some(0))
    }
    pub(in crate::server) async fn policy(&self) -> Policy {
        self.inner.read().await.policy.clone()
    }
    pub(in crate::server) async fn links(&self) -> Vec<[u32; 2]> {
        self.inner.read().await.links.clone()
    }
    pub(in crate::server) async fn temporary(&self, id: u32) -> bool {
        self.inner.read().await.temporary.contains(&id)
    }
    pub(in crate::server) async fn change_policy(&self, delta: Policy) -> Option<()> {
        // Only these live settings have matching enforcement. Reject mixed edits atomically.
        if delta
            != (Policy {
                message_length: delta.message_length,
                image_message_length: delta.image_message_length,
                allow_html: delta.allow_html,
                max_users: delta.max_users,
                ..Default::default()
            })
        {
            return None;
        }
        let mut g = self.inner.write().await;
        let mut policy = g.policy.clone();
        if let Some(limit) = delta.max_users {
            if limit == 0 || (limit as usize) < g.users.len() {
                return None;
            }
            policy.max_users = Some(limit);
        }
        if delta.message_length.is_some() {
            policy.message_length = delta.message_length;
        }
        if delta.image_message_length.is_some() {
            policy.image_message_length = delta.image_message_length;
        }
        if delta.allow_html.is_some() {
            policy.allow_html = delta.allow_html;
        }
        #[cfg(feature = "managed")]
        {
            let mut next = g.store.as_ref()?.data.clone();
            Arc::make_mut(&mut next.layout).set_policy(&policy);
            g = self.persist(g, next).await?;
        }
        g.policy = policy;
        drop(g);
        self.broadcast_except(0, MumbleMessage::ServerConfig(delta))
            .await;
        Some(())
    }
    pub(in crate::server) async fn change_room(
        &self,
        caller: u32,
        delta: ChannelState,
    ) -> Option<()> {
        let mut g = self.inner.write().await;
        let create = delta.channel_id.is_none();
        let id = delta.channel_id.unwrap_or(g.next_room);
        let temporary = delta.temporary.unwrap_or(false);
        if delta.description_hash.is_some()
            || delta.can_enter.is_some()
            || delta.is_enter_restricted.is_some()
            || !delta.links.is_empty()
            || (!create && delta.temporary.is_some())
            || delta
                .description
                .as_ref()
                .is_some_and(|t| g.policy.check_blob(t).is_err())
        {
            return None;
        }
        let mut rooms = g.channels.clone();
        if create {
            if rooms.len() >= 1000 {
                return None;
            }
            rooms.insert(
                id,
                ChannelInfo {
                    id,
                    parent: Some(delta.parent?),
                    name: delta.name.clone()?,
                    description: None,
                    position: Some(0),
                    max_users: None,
                    no_enter: false,
                    silent: false,
                },
            );
        }
        let room = rooms.get_mut(&id)?;
        if let Some(name) = delta.name {
            if name.trim() != name
                || name.is_empty()
                || name.len() > 255
                || name.contains('/')
                || name.chars().any(char::is_control)
                || (id != 0 && name == "Root")
            {
                return None;
            }
            room.name = name;
        }
        if let Some(parent) = delta.parent {
            if id == 0 || g.temporary.contains(&parent) {
                return None;
            }
            room.parent = Some(parent);
        }
        if delta.position.is_some() {
            room.position = delta.position;
        }
        if delta.description.is_some() {
            room.description = delta.description;
        }
        if let Some(n) = delta.max_users {
            if n != 0
                && g.channel_members
                    .get(&id)
                    .is_some_and(|m| m.len() > n as usize)
            {
                return None;
            }
            room.max_users = (n != 0).then_some(n);
        }
        let room = room.clone();
        let names = index(&rooms)?;
        let mut links = g.links.clone();
        for &peer in delta.links_add.iter().chain(&delta.links_remove) {
            if id == peer
                || !rooms.contains_key(&peer)
                || temporary
                || g.temporary.contains(&id)
                || g.temporary.contains(&peer)
            {
                return None;
            }
            let edge = [id.min(peer), id.max(peer)];
            if delta.links_add.contains(&peer) {
                if links.contains(&edge) || delta.links_remove.contains(&peer) {
                    return None;
                }
                links.push(edge);
            } else {
                links.remove(links.iter().position(|v| *v == edge)?);
            }
        }
        #[cfg(feature = "managed")]
        if !temporary && !g.temporary.contains(&id) {
            let mut next = g.store.as_ref()?.data.clone();
            let layout = Arc::make_mut(&mut next.layout);
            if create {
                layout.header.next_room = id.checked_add(1)?;
            }
            layout.set_room(&room);
            layout.set_links(&links);
            g = self.persist(g, next).await?;
        }
        if create {
            g.next_room = id.checked_add(1)?;
            g.channel_members.insert(id, HashSet::new());
        }
        if temporary {
            g.temporary.insert(id);
            let old = g.users[&caller].channel_id;
            g.channel_members.get_mut(&old)?.remove(&caller);
            g.channel_members.get_mut(&id)?.insert(caller);
            g.users.get_mut(&caller)?.channel_id = id;
        }
        g.channel_name_idx = names;
        g.channels = rooms;
        g.links = links;
        let mut updates = Vec::new();
        for &session in g.conns.keys() {
            let mut msg = super::super::conn::make_channel_state(
                &room,
                self.session_mask(&g, id, session),
                self.mask(&g, id, None, None),
            );
            msg.max_users = Some(room.max_users.unwrap_or(0));
            msg.temporary = Some(g.temporary.contains(&id));
            msg.links_add = delta.links_add.clone();
            msg.links_remove = delta.links_remove.clone();
            updates.push((session, msg));
        }
        drop(g);
        for (session, msg) in updates {
            self.send_to(session, MumbleMessage::ChannelState(msg))
                .await;
        }
        for (add, peers) in [(true, delta.links_add), (false, delta.links_remove)] {
            for peer in peers {
                let mut msg = ChannelState {
                    channel_id: Some(peer),
                    ..Default::default()
                };
                if add {
                    msg.links_add.push(id);
                } else {
                    msg.links_remove.push(id);
                }
                self.broadcast_except(0, MumbleMessage::ChannelState(msg))
                    .await;
            }
        }
        if delta.parent.is_some() && !create {
            self.invalidate().await;
        }
        if temporary {
            self.broadcast_except(
                0,
                MumbleMessage::UserState(UserState {
                    session: Some(caller),
                    channel_id: Some(id),
                    actor: Some(caller),
                    ..Default::default()
                }),
            )
            .await;
            self.expire_rooms().await;
        }
        Some(())
    }
    pub(in crate::server) async fn expire_rooms(&self) {
        let ids = {
            let g = self.inner.read().await;
            g.temporary
                .iter()
                .copied()
                .filter(|id| g.channel_members[id].is_empty())
                .collect::<Vec<_>>()
        };
        for id in ids {
            self.delete_room(id).await;
        }
    }
    pub(in crate::server) async fn delete_room(&self, id: u32) -> Option<()> {
        let mut g = self.inner.write().await;
        let parent = g.channels.get(&id)?.parent?;
        if g.channels.values().any(|r| r.parent == Some(id))
            || g.pending
                .iter()
                .filter_map(std::sync::Weak::upgrade)
                .any(|p| p.channel == id)
        {
            return None;
        }
        let members = g.channel_members.get(&id)?;
        if g.channels[&parent]
            .max_users
            .is_some_and(|n| g.channel_members[&parent].len() + members.len() > n as usize)
            || members
                .iter()
                .any(|s| self.session_mask(&g, parent, *s) & ENTER == 0)
        {
            return None;
        }
        let mut rooms = g.channels.clone();
        rooms.remove(&id);
        let names = index(&rooms)?;
        #[cfg(feature = "managed")]
        if !g.temporary.contains(&id) {
            let mut next = g.store.as_ref()?.data.clone();
            let layout = Arc::make_mut(&mut next.layout);
            layout.rooms.remove(&id)?;
            for record in layout.rooms.values_mut() {
                record.links.retain(|p| *p != id);
            }
            if g.default_channel == id {
                layout.header.default_room = parent;
            }
            for account in &mut next.accounts {
                if account.last_channel == Some(id) {
                    Arc::make_mut(account).last_channel = Some(parent);
                }
            }
            g = self.persist(g, next).await?;
        }
        let moved = g.channel_members.remove(&id)?;
        g.channels = rooms;
        g.channel_name_idx = names;
        g.links.retain(|pair| !pair.contains(&id));
        g.temporary.remove(&id);
        g.acls.remove(&id);
        if g.default_channel == id {
            g.default_channel = parent;
        }
        for subs in g.listeners.values_mut() {
            subs.remove(&id);
        }
        for table in g.voice_targets.values_mut() {
            for targets in table.values_mut() {
                targets.retain(|entry| entry.channel_id != Some(id));
            }
        }
        for s in &moved {
            g.users.get_mut(s)?.channel_id = parent;
            g.channel_members.get_mut(&parent)?.insert(*s);
        }
        drop(g);
        for s in moved {
            self.broadcast_except(
                0,
                MumbleMessage::UserState(UserState {
                    session: Some(s),
                    channel_id: Some(parent),
                    ..Default::default()
                }),
            )
            .await;
        }
        self.broadcast_except(
            0,
            MumbleMessage::ChannelRemove(ChannelRemove { channel_id: id }),
        )
        .await;
        Some(())
    }
}
