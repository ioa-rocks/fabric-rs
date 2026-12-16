//! Kernel mounts share the daemon's object transactions and verified
//! downloads. Synchronous FUSE callbacks run on their own thread.
mod backend;
mod callbacks;
mod index;
mod mutations;
mod registry;
mod writer;
pub(super) use registry::{Registry, outside_mounts};

use super::{Bucket, Session, Store};
use crate::vault::object::{Object, Revision};
use backend::Backend;
use fuser::{Errno, INodeNo};
use index::{Index, Node};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::runtime::Handle;
use writer::Writer;

type FsResult<T> = Result<T, Errno>;

struct Volume {
    alive: Arc<AtomicBool>,
    state: Mutex<State>,
}

struct State {
    backend: Backend,
    index: Index,
    writers: BTreeMap<INodeNo, Writer>,
    readers: BTreeMap<u64, Node>,
    next_reader: u64,
}

impl Volume {
    fn new(
        store: Store,
        runtime: Handle,
        bucket: String,
        write: bool,
        alive: Arc<AtomicBool>,
    ) -> Self {
        let backend = Backend {
            store,
            runtime,
            bucket,
            write,
        };
        Self {
            alive,
            state: Mutex::new(State {
                backend,
                index: Index::default(),
                writers: BTreeMap::new(),
                readers: Default::default(),
                next_reader: 0,
            }),
        }
    }

    fn with<T>(&self, f: impl FnOnce(&mut State) -> FsResult<T>) -> FsResult<T> {
        if !self.alive.load(Ordering::Acquire) {
            return Err(Errno::EIO);
        }
        let mut state = self.state.lock().map_err(|_| Errno::EIO)?;
        state.refresh()?;
        f(&mut state)
    }
}

impl State {
    fn refresh(&mut self) -> FsResult<()> {
        let generation = self.backend.store.generation.load(Ordering::Acquire);
        if self.index.stale(generation) {
            self.index.load(generation, self.backend.objects()?)?;
            for writer in self.writers.values().filter(|w| !w.unlinked) {
                self.index.insert(writer.node.clone());
            }
        }
        Ok(())
    }
}
