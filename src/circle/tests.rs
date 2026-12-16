use super::{
    apply,
    issue::{self, Role, Terms},
    keys, label,
};
use crate::{auth, mesh::ledger::Ledger};
use anyhow::Result;
use libp2p::identity::Keypair;
use serde_bytes::ByteBuf;

fn terms<'a>(device: &'a str, name: &'a str) -> Terms<'a> {
    Terms {
        scope: None,
        delegate_subnet: None,
        device,
        name,
        role: Role::Device,
        prefix: Some("100.70.0.0/30".parse().unwrap()),
        ip: None,
    }
}

#[test]
fn workspace_names_are_single_path_components() {
    for bad in [
        "", "..", ".", "../state", "abc/dev", "a b", "a\nb", "a\0b", "\\root",
    ] {
        assert!(label(bad).is_err());
    }
    assert!(label("my-home").is_ok());
}

#[test]
fn assignments_survive_removal_and_cannot_collide() -> Result<()> {
    let key = Keypair::generate_ed25519();
    let mut ledger = Ledger::new(keys::did(&key)?);
    let a = keys::did(&Keypair::generate_ed25519())?;
    let b = keys::did(&Keypair::generate_ed25519())?;
    let c = keys::did(&Keypair::generate_ed25519())?;
    let first = issue::admit(&key, &ledger, terms(&a, "first"))?;
    apply(&mut ledger, first)?;
    ledger.revoke(issue::remove(&key, &ledger, &a)?)?;
    assert!(issue::admit(&key, &ledger, terms(&a, "again")).is_err());
    assert!(issue::admit(&key, &ledger, terms(&b, "FIRST")).is_err());
    for ip in ["100.70.0.0", "100.70.0.1", "100.70.0.3", "100.70.1.1"] {
        let mut t = terms(&b, "second");
        t.ip = Some(ip.parse()?);
        assert!(issue::admit(&key, &ledger, t).is_err());
    }
    let second = issue::admit(&key, &ledger, terms(&b, "second"))?;
    apply(&mut ledger, second)?;
    assert!(issue::admit(&key, &ledger, terms(&c, "third")).is_err());
    Ok(())
}

#[test]
fn gate_restoration_preserves_scope_and_acknowledges_every_removal() -> Result<()> {
    let key = Keypair::generate_ed25519();
    let mut ledger = Ledger::new(keys::did(&key)?);
    let device = keys::did(&Keypair::generate_ed25519())?;
    let mut t = terms(&device, "gate");
    t.role = Role::Gate;
    let initial = issue::admit(&key, &ledger, t)?;
    apply(&mut ledger, initial.clone())?;
    assert!(issue::reissue(&key, &ledger, &device, true).is_err());
    for n in 1..=2 {
        ledger.revoke(issue::remove(&key, &ledger, &device)?)?;
        assert!(issue::reissue(&key, &ledger, &device, false).is_err());
        let raw = issue::reissue(&key, &ledger, &device, true)?;
        #[derive(serde::Deserialize)]
        struct Grant {
            verbs: Vec<String>,
            acks: Vec<ByteBuf>,
        }
        let (_, grant): (_, Grant) = auth::signed(&raw, &ledger.root)?;
        assert_eq!(grant.verbs, ["member", "host"]);
        assert_eq!(grant.acks.len(), n);
        assert!(auth::admission(&raw, &ledger.root)?.tun.is_none());
        apply(&mut ledger, raw)?;
        assert!(apply(&mut ledger, initial.clone()).is_err());
    }
    Ok(())
}

#[test]
fn revoked_parent_never_promotes_an_older_admission() -> Result<()> {
    let owner = Keypair::generate_ed25519();
    let admin = Keypair::generate_ed25519();
    let admin_id = keys::did(&admin)?;
    let child = Keypair::generate_ed25519();
    let device = keys::did(&child)?;
    let peer = child.public().to_peer_id();
    let mut base = Ledger::new(keys::did(&owner)?);
    let appointment = issue::admit(
        &owner,
        &base,
        Terms {
            role: Role::Admin,
            ..terms(&admin_id, "admin")
        },
    )?;
    apply(&mut base, appointment)?;

    // Two issuers admit the same device while disconnected. The later
    // grant descends from the administrator and has no overlay access.
    let direct = issue::admit(&owner, &base, terms(&device, "direct"))?;
    let (_, mut earlier) = auth::signed::<crate::authority::Assertion>(&direct, &base.root)?;
    earlier.iat -= 60;
    earlier.nbf -= 60;
    let direct = issue::sign(&owner, earlier)?;
    let delegated = issue::admit(
        &admin,
        &base,
        Terms {
            prefix: None,
            ..terms(&device, "child")
        },
    )?;
    let mut branch = base.clone();
    apply(&mut branch, delegated.clone())?;
    let child_cut = issue::remove(&admin, &branch, &device)?;
    let admin_cut = issue::remove(&owner, &base, &admin_id)?;
    let now = auth::now()?;
    for facts in [[&direct, &delegated], [&delegated, &direct]] {
        let mut merged = base.clone();
        for raw in facts {
            merged.admit(auth::admission(raw, &base.root)?, raw.clone());
        }
        assert_eq!(merged.live(now)[&peer].name, "child");
        merged.revoke(admin_cut.clone())?;
        assert!(!merged.live(now).contains_key(&peer));
    }
    // An administrator's cut cannot reach an independent root grant.
    apply(&mut base, direct)?;
    base.revoke(child_cut)?;
    assert_eq!(base.live(now)[&peer].name, "direct");
    Ok(())
}

#[test]
fn delegated_renewal_and_removal_survive_admin_renewal() -> Result<()> {
    let owner = Keypair::generate_ed25519();
    let admin = Keypair::generate_ed25519();
    let admin_id = keys::did(&admin)?;
    let device = keys::did(&Keypair::generate_ed25519())?;
    let mut ledger = Ledger::new(keys::did(&owner)?);
    let appointment = issue::admit(
        &owner,
        &ledger,
        Terms {
            role: Role::Admin,
            ..terms(&admin_id, "admin")
        },
    )?;
    apply(&mut ledger, appointment)?;
    let child = issue::admit(
        &admin,
        &ledger,
        Terms {
            prefix: None,
            ..terms(&device, "child")
        },
    )?;
    apply(&mut ledger, child)?;
    let renewed = issue::reissue(&admin, &ledger, &device, false)?;
    apply(&mut ledger, renewed)?;
    let appointment = issue::reissue(&owner, &ledger, &admin_id, false)?;
    apply(&mut ledger, appointment)?;
    ledger.revoke(issue::remove(&admin, &ledger, &device)?)?;
    assert!(
        !ledger
            .live(auth::now()?)
            .contains_key(&auth::key(&device)?.to_peer_id())
    );
    Ok(())
}
