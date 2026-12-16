//! Derive both DNS names and packet routes from the same signed admissions.
use crate::auth::Member;
use ipnet::Ipv4Net;
use libp2p::PeerId;
use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct Owner {
    peer: PeerId,
    expires: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Routes {
    /// Signed local address, used for all authorization and wire traffic.
    pub local: Ipv4Net,
    /// Address presented to this device's kernel and resolver.
    pub interface: Ipv4Net,
    owners: HashMap<Ipv4Addr, Owner>,
    names: HashMap<String, Ipv4Addr>,
    connected: HashSet<PeerId>,
}

impl Routes {
    pub fn build(
        local: PeerId,
        members: &HashMap<PeerId, &Member>,
        connected: HashSet<PeerId>,
        allowed: Option<&HashSet<PeerId>>,
    ) -> Option<Self> {
        let range = members.get(&local)?.tun?;
        let mut owners = HashMap::new();
        let mut names = HashMap::new();
        let mut conflicts = HashSet::new();
        let mut duplicate_names = HashSet::new();
        for m in members.values() {
            let Some(addr) = m.tun.map(|n| n.addr()) else {
                continue;
            };
            if !range.contains(&addr)
                || addr == range.network()
                || addr == range.broadcast()
                || addr.is_loopback()
                || addr.is_multicast()
                || addr.is_unspecified()
            {
                continue;
            }
            if owners
                .insert(
                    addr,
                    Owner {
                        peer: m.peer,
                        expires: m.expires,
                    },
                )
                .is_some()
            {
                conflicts.insert(addr);
            }
            let name = m.name.to_ascii_lowercase();
            if !name.is_empty() && names.insert(name.clone(), addr).is_some() {
                duplicate_names.insert(name);
            }
        }
        // Never pick a winner based on hash iteration order.
        owners.retain(|ip, owner| {
            !conflicts.contains(ip)
                && (owner.peer == local || allowed.is_none_or(|peers| peers.contains(&owner.peer)))
        });
        names.retain(|n, ip| !duplicate_names.contains(n) && owners.contains_key(ip));
        if owners.get(&range.addr())?.peer != local {
            return None;
        }
        Some(Self {
            local: range,
            interface: range,
            owners,
            names,
            connected,
        })
    }

    fn owner(&self, addr: Ipv4Addr, now: u64) -> Option<PeerId> {
        let entry = self.owners.get(&addr)?;
        (now < entry.expires).then_some(entry.peer)
    }

    pub fn resolve(&self, name: &str, now: u64) -> Option<Ipv4Addr> {
        let addr = *self.names.get(&name.to_ascii_lowercase())?;
        self.owner(self.local.addr(), now)?;
        self.owner(addr, now)?;
        Some(super::translate::mapped(addr, self.interface))
    }

    pub fn local_ip(&self, peer: PeerId, ip: Ipv4Addr, now: u64) -> Option<Ipv4Net> {
        self.owner(self.local.addr(), now)?;
        (self.owner(ip, now)? == peer)
            .then(|| super::translate::mapped(ip, self.interface))
            .and_then(|addr| Ipv4Net::new(addr, self.interface.prefix_len()).ok())
    }

    pub fn device_packet(&self, packet: &mut [u8], now: u64) -> Option<PeerId> {
        super::translate::rewrite(packet, self.interface, self.local)?;
        self.outbound(packet, now)
    }

    pub fn to_device(&self, peer: PeerId, packet: &mut [u8], now: u64) -> bool {
        self.inbound(peer, packet, now)
            && super::translate::rewrite(packet, self.local, self.interface).is_some()
    }

    pub fn online(&self, peer: &PeerId, now: u64) -> bool {
        self.connected.contains(peer)
            && self.owner(self.local.addr(), now).is_some()
            && self
                .owners
                .values()
                .any(|m| &m.peer == peer && now < m.expires)
    }

    pub fn outbound(&self, packet: &[u8], now: u64) -> Option<PeerId> {
        let (src, dst) = endpoints(packet)?;
        if src != self.local.addr() || src == dst {
            return None;
        }
        self.owner(src, now)?;
        let peer = self.owner(dst, now)?;
        self.connected.contains(&peer).then_some(peer)
    }

    pub fn inbound(&self, peer: PeerId, packet: &[u8], now: u64) -> bool {
        let Some((src, dst)) = endpoints(packet) else {
            return false;
        };
        dst == self.local.addr()
            && src != dst
            && self.owner(dst, now).is_some()
            && self.connected.contains(&peer)
            && self.owner(src, now) == Some(peer)
    }
}

pub(super) fn endpoints(packet: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let header = packet.get(..20)?;
    let header_len = usize::from(header[0] & 15) * 4;
    let length = u16::from_be_bytes([header[2], header[3]]) as usize;
    if header[0] >> 4 != 4 || header_len < 20 || header_len > length || length != packet.len() {
        return None;
    }
    let ip = |i: usize| Ipv4Addr::new(header[i], header[i + 1], header[i + 2], header[i + 3]);
    Some((ip(12), ip(16)))
}
