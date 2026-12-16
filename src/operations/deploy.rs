//! Upgrade an already installed Rust service over the operator's SSH connection.
use anyhow::{Context, Result, ensure};
use clap::Args;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek},
    process::{Command, Stdio},
};

#[derive(Args)]
pub struct Deploy {
    /// Upgrade the system service using an administrative SSH account.
    #[arg(long)]
    system: bool,
    /// Inspect the running installation without uploading or restarting it.
    #[arg(long)]
    check: bool,
    /// SSH destination or configured alias. Upgrade in order, stopping on error.
    #[arg(required = true)]
    hosts: Vec<String>,
}

impl Deploy {
    pub fn run(self) -> Result<()> {
        let mut binary = File::open("/proc/self/exe")?;
        let digest = if self.check {
            "check".to_string()
        } else {
            let mut hash = Sha256::new();
            let mut buffer = vec![0; 128 * 1024];
            loop {
                let n = binary.read(&mut buffer)?;
                if n == 0 {
                    break;
                }
                hash.update(&buffer[..n]);
            }
            hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
        };
        // The host is only ever an SSH argument. The remote shell receives
        // bundled code and two fixed-format arguments, never a caller path.
        let scope = if self.system { "system" } else { "user" };
        let script = include_str!("upgrade.sh").replace('\'', "'\\''");
        let remote = format!("bash -c '{script}' fabric-rs-deploy {scope} {digest}");
        for host in self.hosts {
            ensure!(
                !host.is_empty()
                    && !host.starts_with('-')
                    && !host.chars().any(char::is_whitespace),
                "invalid SSH destination"
            );
            println!("Checking {host} ({scope} service)");
            let input = if self.check {
                Stdio::null()
            } else {
                binary.rewind()?;
                Stdio::from(binary.try_clone()?)
            };
            let status = Command::new("ssh")
                .args([
                    "-T",
                    "-oBatchMode=yes",
                    "-oConnectTimeout=10",
                    "-oServerAliveInterval=10",
                    "-oServerAliveCountMax=3",
                    "--",
                ])
                .arg(&host)
                .arg(&remote)
                .stdin(input)
                .status()
                .with_context(|| format!("launching SSH for {host}"))?;
            ensure!(status.success(), "deployment to {host} failed ({status})");
        }
        Ok(())
    }
}
