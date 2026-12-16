//! Deliver a contiguous HTTP range in small chunks. Fetch its first
//! window before returning headers so a missing holder is an API error.
use super::{Available, Transfer};
use anyhow::{Result, ensure};
use axum::body::{Body, Bytes};
use std::io::SeekFrom;
use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncSeekExt},
};

struct Reader {
    transfer: Transfer,
    position: u64,
    end: u64,
    file: File,
    ready: u64,
}

impl Reader {
    async fn open(available: Available, position: u64) -> Result<File> {
        ensure!(
            available.end > position,
            "no verified bytes at requested offset"
        );
        let mut file = File::from_std(available.file);
        file.seek(SeekFrom::Start(position)).await?;
        Ok(file)
    }

    async fn next(mut self) -> Result<Option<(Bytes, Self)>> {
        if self.position == self.end {
            return Ok(None);
        }
        if self.position == self.ready {
            let available = self.transfer.window(self.position).await?;
            self.ready = available.end;
            self.file = Self::open(available, self.position).await?;
        }
        let len = (self.end.min(self.ready) - self.position).min(64 * 1024);
        let mut buf = vec![0; len as usize];
        self.file.read_exact(&mut buf).await?;
        self.position += len;
        Ok(Some((Bytes::from(buf), self)))
    }
}

impl Transfer {
    pub async fn size(&mut self) -> Result<u64> {
        if let Some(n) = self.target.size {
            return Ok(n);
        }
        Ok(self.window(0).await?.size)
    }

    pub async fn body(mut self, position: u64, len: u64) -> Result<Body> {
        let first = self.window(position).await?;
        let target = self.target.clone();
        self.store
            .local(move |s| s.touch(&target.bucket, &target.hash))
            .await?;
        if len == 0 {
            return Ok(Body::empty());
        }
        let reader = Reader {
            transfer: self,
            position,
            end: position + len,
            ready: first.end,
            file: Reader::open(first, position).await?,
        };
        Ok(Body::from_stream(futures::stream::try_unfold(
            reader,
            Reader::next,
        )))
    }
}
