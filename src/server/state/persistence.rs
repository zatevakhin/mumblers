//! Projection between durable records and the runtime graph. No session state is serialized.
use super::*;
use crate::proto::mumble::{Acl, ChannelState, ServerConfig as Policy};
use crate::server::managed::{Directory, Layout};
use mumblers_storage::{Room, Rule};
use prost::Message;
use std::io;

fn invalid() -> io::Error {
    io::Error::other("invalid managed room or policy")
}

impl Layout {
    pub(super) fn set_policy(&mut self, policy: &Policy) {
        self.header.policy = Some(
            Policy {
                max_users: policy.max_users,
                allow_html: policy.allow_html,
                message_length: policy.message_length,
                image_message_length: policy.image_message_length,
                ..Default::default()
            }
            .encode_to_vec(),
        );
    }
    pub(super) fn set_room(&mut self, room: &ChannelInfo) {
        let record = self.rooms.entry(room.id).or_default();
        record.channel = ChannelState {
            channel_id: Some(room.id),
            parent: room.parent,
            name: Some(room.name.clone()),
            description: room.description.clone(),
            position: room.position,
            max_users: room.max_users,
            ..Default::default()
        }
        .encode_to_vec();
    }
    pub(super) fn set_links(&mut self, links: &[[u32; 2]]) {
        for room in self.rooms.values_mut() {
            room.links.clear();
        }
        // Each undirected edge is stored once at its lower endpoint.
        for &[a, b] in links {
            self.rooms
                .get_mut(&a)
                .expect("validated permanent endpoint")
                .links
                .push(b);
        }
    }
}

impl InnerState {
    // Called on the blocking startup thread, before the state is shared.
    pub(super) fn seed_or_restore(&mut self, data: &mut Directory) -> io::Result<bool> {
        let layout = Arc::make_mut(&mut data.layout);
        let Some(policy) = layout.header.policy.as_deref() else {
            if !layout.rooms.is_empty() || layout.header.next_room != 0 {
                return Err(invalid());
            }
            live::index(&self.channels).ok_or_else(invalid)?;
            layout.header.default_room = self.default_channel;
            layout.header.next_room = self.next_room;
            layout.set_policy(&self.policy);
            for room in self.channels.values() {
                layout.set_room(room);
                let record = layout.rooms.get_mut(&room.id).unwrap();
                record.seed_path = self.channel_name_idx.iter().find_map(|(name, &id)| {
                    (id == room.id && name.starts_with('/')).then(|| name.clone())
                });
            }
            for (id, rule) in &self.rules {
                layout
                    .rooms
                    .get_mut(id)
                    .ok_or_else(invalid)?
                    .rules
                    .push(Rule {
                        group: rule.group.clone(),
                        allow: rule.allow,
                        deny: rule.deny,
                    });
            }
            layout.set_links(&self.links);
            return Ok(true);
        };
        let saved = Policy::decode(policy).map_err(|_| invalid())?;
        if saved.message_length.is_none()
            || saved.image_message_length.is_none()
            || saved.allow_html.is_none()
            || saved.max_users == Some(0)
        {
            return Err(invalid());
        }
        self.policy.message_length = saved.message_length;
        self.policy.image_message_length = saved.image_message_length;
        self.policy.max_users = saved.max_users;
        self.policy.allow_html = saved.allow_html;
        self.links.clear();
        self.rules.clear();
        self.channel_members.clear();
        let mut rooms = HashMap::new();
        for (
            &id,
            Room {
                channel,
                acl,
                links,
                rules,
                seed_path,
            },
        ) in &layout.rooms
        {
            let msg = ChannelState::decode(channel.as_slice()).map_err(|_| invalid())?;
            if msg.channel_id != Some(id)
                || id >= layout.header.next_room
                || (id == 0) != msg.parent.is_none()
            {
                return Err(invalid());
            }
            let name = msg.name.filter(|n| !n.is_empty()).ok_or_else(invalid)?;
            // Operator safety flags follow their original seed path, even after a live rename.
            let guard = seed_path
                .as_ref()
                .and_then(|path| self.channel_name_idx.get(path))
                .and_then(|key| self.channels.get(key));
            rooms.insert(
                id,
                ChannelInfo {
                    id,
                    parent: msg.parent,
                    name,
                    description: msg.description,
                    position: msg.position,
                    max_users: msg.max_users,
                    no_enter: guard.is_some_and(|r| r.no_enter),
                    silent: guard.is_some_and(|r| r.silent),
                },
            );
            self.channel_members.insert(id, HashSet::new());
            for &peer in links {
                if peer <= id || !layout.rooms.contains_key(&peer) {
                    return Err(invalid());
                }
                self.links.push([id, peer]);
            }
            for rule in rules {
                self.rules.push((
                    id,
                    super::super::PermissionRule {
                        channel: String::new(),
                        group: rule.group.clone(),
                        allow: rule.allow,
                        deny: rule.deny,
                    },
                ));
            }
            if let Some(bytes) = acl {
                let acl = Acl::decode(bytes.as_slice()).map_err(|_| invalid())?;
                if acl.channel_id != id || acl.query == Some(true) {
                    return Err(invalid());
                }
                self.acls.insert(id, acl);
            }
        }
        if !rooms.contains_key(&0) || !rooms.contains_key(&layout.header.default_room) {
            return Err(invalid());
        }
        self.channel_name_idx = live::index(&rooms).ok_or_else(invalid)?;
        self.channels = rooms;
        self.default_channel = layout.header.default_room;
        self.next_room = layout.header.next_room;
        Ok(false)
    }
}
