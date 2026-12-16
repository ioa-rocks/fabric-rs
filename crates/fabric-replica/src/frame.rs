//! Fixed-width big-endian integers. The checkpoint at revision zero is
//! the digest of the scope. Subsequent digests include the previous one.
//! The transport must authenticate the peer separately.
use anyhow::{Result, ensure};
use std::io::Read;

pub const MAX_PAGE: usize = 512 * 1024;
pub const MAX_PAYLOAD: usize = 256 * 1024;
pub const MAX_RECORDS: usize = 64;
const MAGIC: &[u8; 4] = b"FRP1";
const HEADER: usize = MAGIC.len() + Checkpoint::SIZE + 2;
pub(crate) const OVERHEAD: usize = 4 + 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Checkpoint {
    pub revision: i64,
    pub digest: [u8; 32],
}

impl Checkpoint {
    pub const SIZE: usize = 40;

    pub fn encode(self) -> [u8; Self::SIZE] {
        let mut out = [0; Self::SIZE];
        out[..8].copy_from_slice(&self.revision.to_be_bytes());
        out[8..].copy_from_slice(&self.digest);
        out
    }

    pub fn decode(bytes: [u8; Self::SIZE]) -> Result<Self> {
        let revision = i64::from_be_bytes(bytes[..8].try_into()?);
        ensure!(revision >= 0, "revision overflow");
        Ok(Self {
            revision,
            digest: bytes[8..].try_into()?,
        })
    }

    pub(crate) fn next(self, payload: &[u8]) -> Result<Self> {
        ensure!(payload.len() <= MAX_PAYLOAD, "change too large");
        ensure!(self.revision < i64::MAX, "revision overflow");
        let mut hash = blake3::Hasher::new();
        hash.update(b"fabric-replica/change/v1\0");
        hash.update(&self.encode());
        hash.update(&(payload.len() as u32).to_be_bytes());
        hash.update(payload);
        Ok(Self {
            revision: self.revision + 1,
            digest: hash.finalize().into(),
        })
    }
}

/// The page describes a contiguous range. Revision and predecessor are
/// implied by the base and record order. Each digest is checked on decode.
pub struct Page {
    pub(crate) base: Checkpoint,
    pub(crate) records: Vec<(Checkpoint, Vec<u8>)>,
    size: usize,
}

impl Page {
    pub(crate) fn new(base: Checkpoint) -> Self {
        Self {
            base,
            records: vec![],
            size: HEADER,
        }
    }

    pub fn end(&self) -> Checkpoint {
        self.records.last().map_or(self.base, |(point, _)| *point)
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub(crate) fn push(&mut self, payload: &[u8], expected: Checkpoint) -> Result<bool> {
        ensure!(
            self.end().next(payload)? == expected,
            "inconsistent revision or digest"
        );
        let size = self.size + OVERHEAD + payload.len();
        if size > MAX_PAGE || self.records.len() >= MAX_RECORDS {
            return Ok(false);
        }
        self.records.push((expected, payload.to_owned()));
        self.size = size;
        Ok(true)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.size);
        out.extend(MAGIC);
        out.extend(self.base.encode());
        out.extend((self.records.len() as u16).to_be_bytes());
        for (point, payload) in &self.records {
            out.extend((payload.len() as u32).to_be_bytes());
            out.extend(payload);
            out.extend(point.digest);
        }
        out
    }

    pub fn decode(mut bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= MAX_PAGE, "oversized page");
        ensure!(&take(&mut bytes)? == MAGIC, "unsupported page version");
        let mut page = Self::new(Checkpoint::decode(take(&mut bytes)?)?);
        let count = usize::from(u16::from_be_bytes(take(&mut bytes)?));
        ensure!(count <= MAX_RECORDS, "too many changes");
        for _ in 0..count {
            let n = u32::from_be_bytes(take(&mut bytes)?) as usize;
            ensure!(
                n <= MAX_PAYLOAD && n <= bytes.len(),
                "invalid payload length"
            );
            let (payload, mut rest) = bytes.split_at(n);
            let point = Checkpoint {
                revision: page
                    .end()
                    .revision
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("revision overflow"))?,
                digest: take(&mut rest)?,
            };
            ensure!(page.push(payload, point)?, "page limit");
            bytes = rest;
        }
        ensure!(bytes.is_empty(), "trailing data");
        Ok(page)
    }
}

fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N]> {
    let mut field = [0; N];
    bytes.read_exact(&mut field)?;
    Ok(field)
}
