//! Conflict copies are views of existing heads. Rendering a conflict
//! never creates a second object that could replicate as a duplicate.
use super::Object;
use anyhow::Result;
use serde_json::{Value, json};
use time::OffsetDateTime;

pub(super) fn conflict_name(name: &str, ts: i64, by: &str) -> Result<String> {
    let file = name.rsplit('/').next().unwrap_or(name);
    let ext = file
        .rfind('.')
        .map(|index| &file[index..])
        .unwrap_or_default();
    let base = &name[..name.len() - ext.len()];
    let at = OffsetDateTime::from_unix_timestamp_nanos(ts.into())?;
    let device = by.char_indices().rev().nth(6).map_or(by, |(i, _)| &by[i..]);
    let device: String = device
        .chars()
        .map(|c| if c == '/' || c.is_control() { '_' } else { c })
        .collect();
    Ok(format!(
        "{base}.conflict-{:04}{:02}{:02}-{:02}{:02}{:02}-{device}{ext}",
        at.year(),
        at.month() as u8,
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    ))
}

impl Object {
    pub fn conflicts(&self) -> Result<Vec<Value>> {
        self.head()?;
        self.heads[..self.heads.len() - 1]
            .iter()
            .filter(|head| !head.deleted)
            .map(|r| {
                let name = conflict_name(&self.name.v, r.ts, &r.by)?;
                Ok(json!({"name":name, "blob":r.blob, "size":r.size,
                "kind":r.kind, "mtime":r.mtime, "ts":r.ts, "by":r.by}))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn date_and_extension_are_stable() -> Result<()> {
        assert_eq!(
            conflict_name("x.y/film.mkv", 0, "did:key:abcdefg")?,
            "x.y/film.conflict-19700101-000000-abcdefg.mkv"
        );
        Ok(())
    }
}
