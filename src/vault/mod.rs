//! Native Vault. Only the CLI opens the owner's encrypted key.
//! The daemon, offline CLI and peers use the same signed records.
mod api;
mod blob;
mod bucket;
pub mod cli;
mod object;
mod peer;
mod store;

pub(crate) use api::Server;

use anyhow::Result;
use std::time::{SystemTime, UNIX_EPOCH};

fn nanos() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_nanos()
        .try_into()?)
}

fn encode(value: &impl serde::Serialize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes)?;
    Ok(bytes)
}

fn nonce() -> Result<[u8; 16]> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(bytes)
}

fn check_name(name: &str) -> Result<()> {
    anyhow::ensure!(
        !name.chars().any(char::is_control)
            && name.split('/').all(|part| !matches!(part, "" | "." | "..")),
        "invalid Vault name"
    );
    Ok(())
}
