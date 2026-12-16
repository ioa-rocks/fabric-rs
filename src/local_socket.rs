//! Local APIs share a Unix-user trust boundary. The private directory
//! protects the bind-to-chmod interval. Check credentials again before
//! allowing either a control frame or HTTP request to reach a handler.
use anyhow::{Result, ensure};
use axum::serve::Listener;
use std::{
    fs::{self, File},
    io,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
};
use tokio::net::{UnixListener, UnixStream, unix::SocketAddr};

pub(crate) use fabric_client::socket;

pub(crate) struct OwnerListener {
    inner: UnixListener,
    uid: u32,
}

impl OwnerListener {
    pub(crate) fn bind(dir: &File) -> Result<Self> {
        let meta = dir.metadata()?;
        ensure!(
            meta.is_dir() && meta.mode() & 0o077 == 0,
            "control directory must be private"
        );
        let uid = meta.uid();
        let addr = socket(dir);
        match addr.symlink_metadata() {
            Ok(old) => {
                ensure!(
                    old.file_type().is_socket() && old.uid() == uid,
                    "unexpected control path"
                );
                fs::remove_file(&addr)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let inner = UnixListener::bind(&addr)?;
        fs::set_permissions(&addr, fs::Permissions::from_mode(0o600))?;
        Ok(Self { inner, uid })
    }
}

impl Listener for OwnerListener {
    type Io = UnixStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, addr) = Listener::accept(&mut self.inner).await;
            if stream.peer_cred().is_ok_and(|peer| peer.uid() == self.uid) {
                return (stream, addr);
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn reject_other_uid_then_accept_owner() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = File::open(temp.path())?;
        dir.set_permissions(fs::Permissions::from_mode(0o700))?;
        let mut listener = OwnerListener::bind(&dir)?;
        assert_eq!(socket(&dir).metadata()?.mode() & 0o777, 0o600);
        let owner = listener.uid;
        // Vary the expected UID so this exercises real Unix credentials
        // without needing a privileged process to change users.
        listener.uid ^= 1;
        let mut denied = UnixStream::connect(socket(&dir)).await?;
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut byte = [0u8; 1];
            tokio::select! {
                _ = listener.accept() => panic!("admitted a different UID"),
                n = denied.read(&mut byte) => assert_eq!(n.unwrap(), 0),
            }
        })
        .await?;
        listener.uid = owner;
        let _client = UnixStream::connect(socket(&dir)).await?;
        let (accepted, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept()).await?;
        assert_eq!(accepted.peer_cred()?.uid(), owner);
        Ok(())
    }

    #[tokio::test]
    async fn refuse_shared_directory_and_preserve_unexpected_entries() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = File::open(temp.path())?;
        dir.set_permissions(fs::Permissions::from_mode(0o750))?;
        assert!(OwnerListener::bind(&dir).is_err());
        assert!(!socket(&dir).exists());
        dir.set_permissions(fs::Permissions::from_mode(0o700))?;
        fs::write(socket(&dir), b"keep")?;
        assert!(OwnerListener::bind(&dir).is_err());
        assert_eq!(fs::read(socket(&dir))?, b"keep");
        Ok(())
    }
}
