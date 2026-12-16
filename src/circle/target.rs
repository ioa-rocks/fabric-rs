//! Resolve device selectors inside one signed roster before unlocking
//! the owner key. A selector only identifies a key. Issuance still
//! checks the admission and the signer's authority.
use crate::{auth, mesh::ledger::Ledger};
use anyhow::{Context, Result, ensure};
use libp2p::PeerId;

pub(super) fn resolve(ledger: &Ledger, target: &str, protect: Option<PeerId>) -> Result<String> {
    if target.starts_with("did:") {
        auth::key(target)?;
        return Ok(target.to_owned());
    }
    ensure!(!target.is_empty(), "empty device selector");

    // Keep removed devices addressable for restore. A reused name must
    // remain ambiguous while both devices are retained.
    let mut matches = ledger.device_targets().filter(|m| {
        m.name == target
            || (target.len() >= 8
                && (m.peer.to_string().starts_with(target) || m.fingerprint.starts_with(target)))
    });
    let device = matches
        .next()
        .context("unknown device, see circle list or use the device DID")?;
    ensure!(
        matches.next().is_none(),
        "ambiguous device selector, use the device DID"
    );
    ensure!(
        protect != Some(device.peer),
        "use the full DID to revoke this device"
    );
    Ok(device.did.clone())
}
