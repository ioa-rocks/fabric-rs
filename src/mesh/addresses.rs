//! Signed libp2p peer records. Go uses Unix nanoseconds for the sequence
//! while rust-libp2p's constructor uses seconds. Preserve a common ordering.
use anyhow::Result;
use libp2p::{
    Multiaddr, PeerId,
    core::{PeerRecord, SignedEnvelope},
    identity::Keypair,
};
use prost::Message;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use std::{
    collections::BTreeMap,
    time::{SystemTime, UNIX_EPOCH},
};

const TTL: u64 = 48 * 3600;

#[derive(Message)]
struct Record {
    #[prost(bytes, tag = "1")]
    peer_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    seq: u64,
    #[prost(message, repeated, tag = "3")]
    addresses: Vec<Address>,
}

#[derive(Message)]
struct Address {
    #[prost(bytes, tag = "1")]
    multiaddr: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Cached {
    pub raw: ByteBuf,
    pub seen: u64,
}

#[derive(Clone, Default)]
pub(super) struct Book(BTreeMap<PeerId, (PeerRecord, Cached)>);

impl Book {
    pub fn sequence(&self, peer: &PeerId) -> u64 {
        self.0.get(peer).map_or(0, |(r, _)| r.seq())
    }
    pub fn get(&self, peer: &PeerId, now: u64) -> Option<&PeerRecord> {
        let (rec, c) = self.0.get(peer)?;
        (now.saturating_sub(c.seen) < TTL).then_some(rec)
    }

    pub fn saved(&self) -> Vec<Cached> {
        self.0.values().map(|(_, cached)| cached.clone()).collect()
    }

    pub fn envelope(&self, peer: &PeerId, now: u64) -> Option<ByteBuf> {
        self.get(peer, now).map(|_| self.0[peer].1.raw.clone())
    }

    pub fn parse(raw: &[u8]) -> Result<PeerRecord> {
        Ok(PeerRecord::from_signed_envelope_interop(
            SignedEnvelope::from_protobuf_encoding(raw)?,
        )?)
    }

    pub fn insert(&mut self, rec: PeerRecord, cached: Cached) -> bool {
        let peer = rec.peer_id();
        if let Some((old, last)) = self.0.get(&peer) {
            if old.seq() > rec.seq() {
                return false;
            }
            if old.seq() == rec.seq() {
                // Equal sequence can only refresh the exact signed record.
                if last.raw != cached.raw || cached.seen.saturating_sub(last.seen) < 3600 {
                    return false;
                }
            }
        }
        self.0.insert(peer, (rec, cached));
        true
    }

    pub fn publish(&mut self, key: &Keypair, addrs: Vec<Multiaddr>, now: u64) -> Result<bool> {
        let peer = key.public().to_peer_id();
        let mut seq = SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_nanos()
            .try_into()?;
        if let Some((previous, last)) = self.0.get(&peer) {
            if previous.addresses() == addrs && now.saturating_sub(last.seen) < 6 * 3600 {
                return Ok(false);
            }
            seq = std::cmp::max(
                seq,
                previous
                    .seq()
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("address sequence exhausted"))?,
            );
        }
        let payload = Record {
            peer_id: peer.to_bytes(),
            seq,
            addresses: addrs
                .iter()
                .map(|addr| Address {
                    multiaddr: addr.to_vec(),
                })
                .collect(),
        };
        let raw = SignedEnvelope::new(
            key,
            "libp2p-peer-record".into(),
            vec![3, 1],
            payload.encode_to_vec(),
        )?
        .into_protobuf_encoding();
        let rec = Self::parse(&raw)?;
        Ok(self.insert(
            rec,
            Cached {
                raw: raw.into(),
                seen: now,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn superseded_addresses_cannot_return_after_expiry_or_reload() -> Result<()> {
        let k = Keypair::generate_ed25519();
        let peer = k.public().to_peer_id();
        let mut book = Book::default();
        let first: Multiaddr = "/ip4/127.0.0.1/tcp/101".parse()?;
        let second: Multiaddr = "/ip4/127.0.0.1/tcp/102".parse()?;
        assert!(book.publish(&k, vec![first.clone()], 1)?);
        assert!(!book.publish(&k, vec![first], 2)?);
        let stale = book.saved().pop().unwrap();
        assert!(book.publish(&k, vec![second.clone()], 2)?);
        let fresh = book.saved().pop().unwrap();
        let mut reloaded = Book::default();
        reloaded.insert(Book::parse(&fresh.raw)?, fresh.clone());
        assert_eq!(
            reloaded.get(&peer, 3).unwrap().addresses(),
            std::slice::from_ref(&second)
        );
        assert!(reloaded.get(&peer, TTL + 2).is_none());
        assert!(!reloaded.insert(
            Book::parse(&stale.raw)?,
            Cached {
                seen: TTL + 3,
                ..stale
            }
        ));
        assert!(reloaded.get(&peer, TTL + 3).is_none());
        assert!(reloaded.insert(
            Book::parse(&fresh.raw)?,
            Cached {
                seen: TTL + 4,
                ..fresh
            }
        ));
        assert_eq!(reloaded.get(&peer, TTL + 4).unwrap().addresses(), [second]);
        Ok(())
    }
}
