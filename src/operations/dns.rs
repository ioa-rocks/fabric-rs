//! Policy for the installed Rust system unit. The daemon registers its
//! own link when it starts. Never change a running Go node's resolver.
use anyhow::{Context, Result, ensure};
use clap::Subcommand;
use std::{
    fs::{self, File},
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
};
use tempfile::NamedTempFile;

const DIRECTORY: &str = "/etc/polkit-1/rules.d";
const FILE: &str = "50-fabric-rs-dns.rules";
const MARKER: &str = "// Managed by fabric-rs dns setup\n";

#[derive(Subcommand)]
pub enum Dns {
    /// Allow the Rust system service to register its resolver at startup.
    Setup {
        /// Non-root account from the unit's User setting. Defaults to SUDO_USER.
        #[arg(long)]
        user: Option<String>,
        /// Show the rule without installing it.
        #[arg(long)]
        print: bool,
    },
}

impl Dns {
    pub fn run(self) -> Result<()> {
        let Self::Setup { user, print } = self;
        let user = user
            .or_else(|| std::env::var("SUDO_USER").ok())
            .context("supply the daemon account with --user")?;
        let rule = policy(&user)?;
        if print {
            print!("{rule}");
            return Ok(());
        }
        ensure!(
            rustix::process::geteuid().is_root(),
            "installing the polkit rule requires root"
        );
        let account = Command::new("/usr/bin/id")
            .args(["-u", "--", &user])
            .output()?;
        ensure!(
            account.status.success()
                && std::str::from_utf8(&account.stdout)?
                    .trim()
                    .parse::<u32>()?
                    != 0,
            "expected an existing non-root service account"
        );
        install(Path::new(DIRECTORY), &rule)?;
        println!(
            "Installed {DIRECTORY}/{FILE} for {user}. Applies on the next Rust service start."
        );
        Ok(())
    }
}

fn policy(user: &str) -> Result<String> {
    ensure!(
        user != "root"
            && user.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && user
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)),
        "expected a non-root service account name"
    );
    Ok(format!(
        r#"{MARKER}polkit.addRule(function(action, subject) {{
    if (subject.user === "{user}" &&
        subject.system_unit === "fabric-rs.service" &&
        (action.id === "org.freedesktop.resolve1.set-dns-servers" ||
         action.id === "org.freedesktop.resolve1.set-domains")) {{
        return polkit.Result.YES;
    }}
}});
"#
    ))
}

fn install(dir: &Path, rule: &str) -> Result<()> {
    let target = dir.join(FILE);
    if let Ok(meta) = target.symlink_metadata() {
        ensure!(
            meta.is_file() && fs::read_to_string(&target)?.starts_with(MARKER),
            "refusing to replace an unmanaged rule at {}",
            target.display()
        );
    }
    let mut tmp = NamedTempFile::new_in(dir)?;
    tmp.write_all(rule.as_bytes())?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    tmp.as_file().sync_all()?;
    tmp.persist(target)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn updates_only_the_native_rule_and_rejects_unsafe_account_names() -> Result<()> {
        for invalid in ["", "root", "0", "-u", "a/b", "name\"field", "x\ny"] {
            assert!(policy(invalid).is_err());
        }
        let lab = tempfile::tempdir()?;
        let dir = lab.path();
        let go = dir.join("50-fabric-dns.rules");
        fs::write(&go, "existing")?;
        let target = dir.join(FILE);
        let rule = policy("mesh-user")?;
        install(dir, &rule)?;
        let next = policy("other_user")?;
        install(dir, &next)?;
        assert_eq!(fs::read_to_string(&target)?, next);
        fs::write(&target, "operator-owned")?;
        assert!(install(dir, &rule).is_err());
        fs::remove_file(&target)?;
        symlink(&go, &target)?;
        assert!(install(dir, &rule).is_err());
        assert_eq!(fs::read_to_string(go)?, "existing");
        Ok(())
    }
}
