//! A changed stat is an ordinary local edit. Bytes changed under the same
//! stat are reported for review. Never repair working files automatically.
use super::{Folder, Manifest, Stamp, Store, disk::regular};
use anyhow::Result;
use serde_json::{Value, json};
use tokio::task::spawn_blocking;

impl Folder {
    fn damaged(&self, entries: Manifest) -> Result<(u64, Vec<String>)> {
        let dir = self.open()?;
        let mut checked = 0;
        let mut damage = vec![];
        for (name, item) in entries {
            if item.rev.kind != "file" {
                continue;
            }
            let Ok((parent, leaf)) = dir.parent(&name, false) else {
                continue;
            };
            let Ok(mut file) = regular(&parent.path().join(leaf)) else {
                continue;
            };
            if Stamp::from(&file.metadata()?) != item.stamp {
                continue;
            }
            let mut hash = blake3::Hasher::new();
            hash.update_reader(&mut file)?;
            if Stamp::from(&file.metadata()?) != item.stamp {
                continue;
            }
            checked += 1;
            if hash.finalize().to_hex().as_str() != item.rev.blob {
                damage.push(name)
            }
        }
        Ok((checked, damage))
    }
}

impl Store {
    pub(in crate::vault::store) async fn scrub_folders(
        &self,
        bucket: &str,
    ) -> Result<(u64, Vec<Value>)> {
        let _guard = self.placement_lock.lock().await;
        let reference = bucket.to_owned();
        let dirs = self
            .local(move |s| {
                if reference.is_empty() {
                    s.folder_dirs()
                } else {
                    Ok(s.folder_path(&s.bucket(&reference)?.id)?
                        .into_iter()
                        .collect())
                }
            })
            .await?;
        let mut checked = 0;
        let mut report = vec![];
        for dir in dirs {
            let path = dir.clone();
            let (folder, entries) = self
                .local(move |s| {
                    let f = s.folder(path)?;
                    let entries = s.manifest(&f.id)?;
                    Ok((f, entries))
                })
                .await?;
            let Ok((count, damage)) = spawn_blocking(move || folder.damaged(entries)).await? else {
                continue;
            };
            checked += count;
            if bucket.is_empty() {
                let n = i64::try_from(damage.len())?;
                let path = dir.clone();
                self.local(move |s| {
                    s.db.execute(
                        "UPDATE folders SET damaged=?2 WHERE dir=?1",
                        rusqlite::params![path, n],
                    )?;
                    Ok(())
                })
                .await?;
            }
            if !damage.is_empty() {
                report.push(json!({"dir":dir,"files":damage}))
            }
        }
        Ok((checked, report))
    }
}
