use super::*;
use std::os::unix::fs::symlink;

#[test]
fn damaged_map_or_truncated_file_requires_refetch() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let blobs = Blobs::open(dir.path())?;
    let hash = blake3::hash(b"partial").to_hex();
    let (data, map) = paths(&blobs, &hash)?;
    let size = i64::MAX as u64;
    let plan = || Partial::plan(&blobs, &hash, Some(size), 0, GROUP);
    let write = || -> Result<()> {
        let Plan::Fetch(partial, range) = plan()? else {
            anyhow::bail!("unexpected cache hit")
        };
        assert_eq!(range, 0..GROUP);
        partial.append(&blobs, &hash, size, 0, &vec![1; GROUP as usize])?;
        assert_eq!(map.metadata()?.len(), 64);
        assert!(matches!(plan()?, Plan::Read(_)));
        Ok(())
    };
    write()?;
    let mut raw = fs::read(&map)?;
    raw[31] ^= 1;
    fs::write(&map, raw)?;
    write()?;
    fs::write(&data, b"short")?;
    write()?;
    fs::write(&map, b"incomplete")?;
    write()?;
    Ok(())
}

#[test]
fn orphaned_symlink_is_never_written() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let blobs = Blobs::open(dir.path())?;
    let hash = blake3::hash(b"a").to_hex();
    let (data, _) = paths(&blobs, &hash)?;
    fs::create_dir(data.parent().unwrap())?;
    let other = dir.path().join("other");
    symlink(&other, &data)?;
    assert!(
        Partial::default()
            .append(&blobs, &hash, 1, 0, b"a")
            .is_err()
    );
    assert!(!other.exists());
    Ok(())
}
