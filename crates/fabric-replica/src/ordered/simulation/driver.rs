//! Run the real proposer up to its next RPC boundary. The scheduler owns
//! time, transport delivery and the lifetime of each SQLite connection.
use super::{Operation, names};
use crate::{
    Checkpoint,
    ordered::{Replica, Reply, Request, Transport},
};
use anyhow::{Context, Result};
use std::{
    cell::Cell,
    future::poll_fn,
    pin::Pin,
    rc::Rc,
    task::{Context as TaskContext, Poll, Waker},
};

type Completion = (Replica, Result<Checkpoint>);

#[derive(Clone, Default)]
struct Port {
    outgoing: Rc<Cell<Option<(usize, Request)>>>,
    incoming: Rc<Cell<Option<Option<Reply>>>>,
}

impl Transport for Port {
    async fn call(&mut self, peer: &str, request: Request) -> Result<Option<Reply>> {
        let to = names()
            .iter()
            .position(|id| id == peer)
            .context("unknown peer")?;
        self.outgoing.set(Some((to, request)));
        // An explicit scheduler step will poll again on delivery or timeout.
        Ok(poll_fn(|_| match self.incoming.take() {
            None => Poll::Pending,
            Some(reply) => Poll::Ready(reply),
        })
        .await)
    }
}

pub(super) struct Running {
    task: Pin<Box<dyn Future<Output = Completion>>>,
    port: Port,
    pub op: Operation,
    pub minimum_revision: usize,
    pub rpc: usize,
    pub deadline: usize,
}

impl Running {
    pub fn new(mut replica: Replica, op: Operation, minimum_revision: usize) -> Self {
        let port = Port::default();
        let mut net = port.clone();
        let task = Box::pin(async move {
            let result = replica.execute(&mut net, |db| op.plan(db)).await;
            (replica, result)
        });
        Self {
            task,
            port,
            op,
            minimum_revision,
            rpc: 0,
            deadline: 0,
        }
    }

    pub fn advance(&mut self, answer: Option<Reply>) -> Poll<Completion> {
        if self.rpc != 0 {
            self.port.incoming.set(Some(answer));
        }
        self.task
            .as_mut()
            .poll(&mut TaskContext::from_waker(Waker::noop()))
    }

    pub fn request(&self) -> (usize, Request) {
        self.port.outgoing.take().expect("paused outside transport")
    }
}
