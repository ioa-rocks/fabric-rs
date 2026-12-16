//! Build a disposable admission without starting the mesh.
use crate::{
    auth::Member,
    authority::{Chain, Resource},
    mesh::ledger::Ledger,
};
use libp2p::PeerId;
use serde_bytes::ByteBuf;

pub(super) fn device(ledger: &mut Ledger, serial: u8, scope: &str, verbs: &[&str]) -> PeerId {
    let peer = PeerId::random();
    let id = [serial; 32];
    let mut chain = Chain::fixture(peer, id, 1, u64::MAX);
    let terms = &mut chain.links[0].terms;
    terms.sub = ledger.root.clone();
    terms.aud = peer.to_string();
    terms.res = vec![Resource {
        sub: String::new(),
        kind: "bucket".into(),
        name: scope.into(),
    }];
    terms.verbs = verbs.iter().map(|s| s.to_string()).collect();
    ledger.admit(
        Member {
            fingerprint: String::new(),
            peer,
            chain,
            id,
            did: peer.to_string(),
            name: format!("device-{serial}"),
            issued: 1,
            starts: 1,
            expires: u64::MAX,
            tun: None,
        },
        ByteBuf::new(),
    );
    peer
}
