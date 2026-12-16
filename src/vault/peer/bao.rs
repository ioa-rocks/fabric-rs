//! Bao with 16 KiB groups, as used by Go vault/verified. A tree is an
//! eight-byte size followed by pairs of child chaining values in preorder.
//! The slice sends only parents and groups intersecting the requested range.
mod verify;
pub(super) use verify::receive;

use crate::vault::blob::Blobs;
use anyhow::{Result, ensure};
use blake3::hazmat::{self, ChainingValue, HasherExt, Mode};
use std::{
    fs::File,
    io::Write,
    ops::Range,
    os::unix::fs::{FileExt, MetadataExt},
};

pub(super) const GROUP: u64 = 16 * 1024;
const HEADER: u64 = 8;
const PAIR: u64 = 64;

#[derive(Clone, Copy)]
struct Node {
    offset: u64,
    span: u64,
    tree_offset: u64,
}

impl Node {
    fn root(size: u64) -> Self {
        Self {
            offset: 0,
            span: size,
            tree_offset: HEADER,
        }
    }

    fn parents(self) -> u64 {
        self.span.div_ceil(GROUP).saturating_sub(1)
    }

    fn children(self) -> (Self, Self) {
        let span = hazmat::left_subtree_len(self.span);
        let left = Self {
            offset: self.offset,
            span,
            tree_offset: self.tree_offset + PAIR,
        };
        let right = Self {
            offset: self.offset + span,
            span: self.span - span,
            tree_offset: left.tree_offset + PAIR * left.parents(),
        };
        (left, right)
    }

    fn leaf(self, bytes: &[u8]) -> ChainingValue {
        if self.tree_offset == HEADER {
            return blake3::hash(bytes).into();
        }
        blake3::Hasher::new()
            .set_input_offset(self.offset)
            .update(bytes)
            .finalize_non_root()
    }

    fn parent(self, a: &ChainingValue, b: &ChainingValue) -> ChainingValue {
        if self.tree_offset == HEADER {
            hazmat::merge_subtrees_root(a, b, Mode::Hash).into()
        } else {
            hazmat::merge_subtrees_non_root(a, b, Mode::Hash)
        }
    }

    fn build(self, data: &File, tree: &File, buffer: &mut [u8]) -> Result<ChainingValue> {
        if self.span <= GROUP {
            let bytes = &mut buffer[..self.span as usize];
            data.read_exact_at(bytes, self.offset)?;
            return Ok(self.leaf(bytes));
        }
        let (left, right) = self.children();
        let a = left.build(data, tree, buffer)?;
        let b = right.build(data, tree, buffer)?;
        buffer[..32].copy_from_slice(&a);
        buffer[32..64].copy_from_slice(&b);
        tree.write_all_at(&buffer[..64], self.tree_offset)?;
        Ok(self.parent(&a, &b))
    }
}

pub(super) struct Slice {
    data: File,
    tree: File,
    root: Node,
}

impl Slice {
    pub fn open(data: File, blobs: &Blobs, hash: &str) -> Result<Self> {
        let meta = data.metadata()?;
        let size = meta.len();
        let root = Node::root(size);
        let expected = blake3::Hash::from_hex(hash)?;
        let _building = blobs.lock_tree(&expected)?;
        let dir = blobs.outboards();
        Blobs::ensure_dir(&dir)?;
        let path = dir.join(hash);
        let mut header = [0; HEADER as usize];
        if let Ok(tree) = File::open(&path)
            && tree.metadata()?.modified()? >= meta.modified()?
            && tree.metadata()?.len() == HEADER + PAIR * root.parents()
            && tree.read_exact_at(&mut header, 0).is_ok()
            && header == size.to_le_bytes()
        {
            return Ok(Self { data, tree, root });
        }
        let temp = tempfile::NamedTempFile::new_in(dir)?;
        temp.as_file().write_all_at(&size.to_le_bytes(), 0)?;
        let computed = root.build(&data, temp.as_file(), &mut vec![0; GROUP as usize])?;
        ensure!(expected.as_bytes() == &computed, "content hash mismatch");
        temp.as_file().sync_all()?;
        // A concurrent scrub, reclaim or replacement may have retired
        // this descriptor while the tree was being computed.
        let _publish = blobs.lock()?;
        let current = blobs.path(hash)?.metadata()?;
        ensure!(
            (meta.dev(), meta.ino()) == (current.dev(), current.ino()),
            "blob replaced during tree build"
        );
        let tree = temp.persist(path)?;
        Ok(Self { data, tree, root })
    }

    pub fn write(self, range: Range<u64>, mut out: impl Write) -> Result<()> {
        ensure!(range.end <= self.root.span, "range beyond end of file");
        if range.is_empty() {
            return Ok(());
        }
        out.write_all(&self.root.span.to_le_bytes())?;
        let mut stack = vec![self.root];
        let mut buffer = vec![0; GROUP as usize];
        while let Some(node) = stack.pop() {
            if node.offset >= range.end || node.offset + node.span <= range.start {
                continue;
            }
            if node.span <= GROUP {
                let data = &mut buffer[..node.span as usize];
                self.data.read_exact_at(data, node.offset)?;
                out.write_all(data)?;
            } else {
                let pair = &mut buffer[..PAIR as usize];
                self.tree.read_exact_at(pair, node.tree_offset)?;
                out.write_all(pair)?;
                let (left, right) = node.children();
                stack.push(right);
                stack.push(left);
            }
        }
        out.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn rejects_wrong_root_before_caching_and_handles_ragged_trees() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let blobs = Blobs::open(&dir.path().join("blobs"))?;
        for size in [0, 1, 16384, 16385, 32768, 65432, 262145] {
            let data = vec![7u8; size];
            let hash = blake3::hash(&data).to_hex();
            fs::write(blobs.path(&hash)?, &data)?;
            let f = File::open(blobs.path(&hash)?)?;
            let wrong = blake3::hash(b"other").to_hex();
            assert!(Slice::open(f.try_clone()?, &blobs, &wrong).is_err());
            assert!(!blobs.outboards().join(wrong.as_str()).exists());
            let slice = Slice::open(f, &blobs, &hash)?;
            let mut result = vec![];
            slice.write(0..size as u64, &mut result)?;
            let tree = fs::read(blobs.outboards().join(hash.as_str()))?;
            assert_eq!(tree.len(), 8 + 64 * size.div_ceil(16384).saturating_sub(1));
            assert_eq!(result.len(), if size == 0 { 0 } else { tree.len() + size });
        }
        Ok(())
    }
}
