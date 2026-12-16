//! Test the admission boundary independently of network scheduling.
mod replication;
use super::*;
use crate::{
    mesh::ledger::Ledger,
    vault::store::fixture::device,
    vault::{encode, object::Revision, store::Store},
};
use libp2p::identity::Keypair;

fn signing_key() -> Result<(Keypair, String)> {
    let owner = Keypair::generate_ed25519();
    let mut key = vec![0xed, 1];
    key.extend(owner.public().try_into_ed25519()?.to_bytes());
    let root = format!("did:key:z{}", bs58::encode(key).into_string());
    Ok((owner, root))
}

#[tokio::test]
async fn sync_permission_filters_catalog_and_cannot_publish_object_edits() -> Result<()> {
    let (owner, root) = signing_key()?;
    let (genesis, policy) = bucket::create(&owner, root.clone(), "shared".into())?;
    let (other, settings) = bucket::create(&owner, root.clone(), "private".into())?;
    let mut ledger = Ledger::new(root);
    let (id, _) = bucket::verify(&genesis, &ledger)?;
    let local = device(&mut ledger, 1, "*", &["write", "blob"]);
    let reader = device(&mut ledger, 2, &id, &["sync"]);
    let writer = device(&mut ledger, 3, &id, &["write"]);
    let dir = tempfile::tempdir()?;
    let store = Store::open(
        &dir.path().join("vault"),
        &ledger,
        local,
        true,
        Default::default(),
    )?;
    store
        .run(move |s| {
            s.create(&genesis, &policy)?;
            s.create(&other, &settings)?;
            let mut outgoing = s.snapshot(reader)?.buckets.unwrap();
            assert_eq!(outgoing.len(), 1);
            assert_eq!(outgoing[0].genesis.as_ref(), genesis.as_slice());
            let mut allowed = outgoing.pop().unwrap();
            let new = Object::new(
                "entry".into(),
                Revision {
                    kind: "dir".into(),
                    ..Default::default()
                },
                &reader.to_string(),
                1,
            )?;
            allowed.objects = Some(vec![encode(&new)?.into()]);
            s.receive(reader, allowed)?;
            let b = s.bucket(&id)?;
            assert!(s.object(&b, &new.id, false).is_err());
            assert!(s.peer_may(reader, &id, "blob").is_err());
            // A writer can publish under this ID, but cannot relay any
            // claims under a different bucket signed by the same owner.
            let batch = |genesis: Vec<u8>, policy: Vec<u8>| -> Result<Batch> {
                Ok(Batch {
                    genesis: genesis.into(),
                    policy: policy.into(),
                    objects: Some(vec![encode(&new)?.into()]),
                    locations: None,
                })
            };
            assert!(s.receive(writer, batch(other, settings)?).is_err());
            s.receive(writer, batch(genesis, policy)?)?;
            assert_eq!(s.object(&b, &new.id, false)?, new);
            Ok(())
        })
        .await
}

#[tokio::test]
async fn wildcard_authority_cannot_expand_local_consent() -> Result<()> {
    use crate::participation::{Access, Participation, Rule};
    let (owner, root) = signing_key()?;
    let mut ledger = Ledger::new(root.clone());
    let local = device(&mut ledger, 1, "*", &["write", "blob"]);
    let trusted = device(&mut ledger, 2, "*", &["write", "blob"]);
    let added = device(&mut ledger, 3, "*", &["write", "blob"]);
    let create = || -> Result<Batch> {
        let (genesis, policy) = bucket::create(&owner, root.clone(), "shared".into())?;
        Ok(Batch {
            genesis: genesis.into(),
            policy: policy.into(),
            objects: None,
            locations: None,
        })
    };
    let allowed = create()?;
    let id = bucket::verify(&allowed.genesis, &ledger)?.0;
    let same_name = create()?;
    let dir = tempfile::tempdir()?;
    for access in [Access::Metadata, Access::Pull, Access::Share] {
        let rule = Rule {
            access,
            peers: Some(BTreeSet::from([trusted.to_string()])),
        };
        let policy = Participation {
            vault_default: Access::Deny,
            buckets: BTreeMap::from([(id.clone(), rule)]),
            ..Default::default()
        };
        let store = Store::open(
            &dir.path().join(format!("{access:?}")),
            &ledger,
            local,
            true,
            policy,
        )?;
        let allowed_raw = encode(&allowed)?;
        let other_raw = encode(&same_name)?;
        let id = id.clone();
        store
            .run(move |s| {
                s.receive(trusted, crate::auth::decode(&other_raw)?)?;
                s.receive(added, crate::auth::decode(&allowed_raw)?)?;
                assert!(s.all_buckets()?.is_empty());
                s.receive(trusted, crate::auth::decode(&allowed_raw)?)?;
                let b = s.bucket(&id)?;
                assert_eq!(s.allow(&b.id, "blob").is_ok(), access != Access::Metadata);
                assert_eq!(s.allow(&b.id, "write").is_ok(), access == Access::Share);
                for peer in [trusted, added] {
                    let shares = access == Access::Share && peer == trusted;
                    assert_eq!(
                        s.snapshot(peer)?.buckets.unwrap().len(),
                        usize::from(shares)
                    );
                    assert_eq!(s.holdings(peer, &id, &[]).is_ok(), shares);
                    assert_eq!(s.peer_may(peer, &id, "blob").is_ok(), peer == trusted);
                }
                Ok(())
            })
            .await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_second_reference_cannot_disclose_a_restricted_blob() -> Result<()> {
    use crate::participation::{Access, Participation, Rule};
    let (owner, root) = signing_key()?;
    let mut ledger = Ledger::new(root.clone());
    let local = device(&mut ledger, 1, "*", &["write", "blob"]);
    let peer = device(&mut ledger, 2, "*", &["write", "blob"]);
    let (first, private_policy) = bucket::create(&owner, root.clone(), "private".into())?;
    let (second, shared_policy) = bucket::create(&owner, root, "public".into())?;
    let id = bucket::verify(&second, &ledger)?.0;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("vault");
    let hash = blake3::hash(b"secret").to_hex().to_string();
    {
        let store = Store::open(&path, &ledger, local, true, Default::default())?;
        let hash = hash.clone();
        store
            .run(move |s| {
                s.create(&first, &private_policy)?;
                s.create(&second, &shared_policy)?;
                std::fs::write(s.blobs.path(&hash)?, b"secret")?;
                for name in ["private", "public"] {
                    s.put(
                        &s.bucket(name)?,
                        "entry".into(),
                        Revision {
                            blob: hash.clone(),
                            size: 6,
                            ..Default::default()
                        },
                        &[],
                    )?;
                }
                s.open_shared(peer, &s.bucket("public")?.id, &hash)?;
                Ok(())
            })
            .await?;
    }
    let policy = Participation {
        vault_default: Access::Deny,
        buckets: BTreeMap::from([(
            id.clone(),
            Rule {
                access: Access::Share,
                peers: None,
            },
        )]),
        ..Default::default()
    };
    let store = Store::open(&path, &ledger, local, true, policy)?;
    store
        .run(move |s| {
            assert!(s.open_shared(peer, &id, &hash).is_err());
            assert_eq!(s.holdings(peer, &id, &[hash])?.1, [false]);
            assert!(
                s.snapshot(peer)?.buckets.unwrap()[0]
                    .locations
                    .as_ref()
                    .unwrap()
                    .is_empty()
            );
            assert!(s.all_buckets().is_err());
            Ok(())
        })
        .await
}
