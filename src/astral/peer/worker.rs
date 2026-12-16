//! Standalone worker. A throwaway transport reaches one listed gate.
//! The portable grant signs each request, including the claim after a wait.
use super::wire::{self, Answer, MAX, PROTOCOL, Query};
use crate::{
    Config, Event, Node,
    astral::{credential::Signer, dispatch::nanos, model::Request},
    auth,
};
use anyhow::{Context, Result, bail, ensure};
use libp2p::{Multiaddr, PeerId, identity::Keypair, multiaddr::Protocol};
use libp2p_stream::Control;
use serde_json::Value;
use std::time::Duration;
use tokio::time::timeout;

pub(super) struct Worker {
    signer: Signer,
    gate: PeerId,
    control: Control,
    presented: bool,
}

impl Worker {
    pub(super) async fn connect(text: &str) -> Result<(Node, PeerId)> {
        let addr: Multiaddr = text.parse()?;
        let Some(Protocol::P2p(peer)) = addr.iter().last() else {
            bail!("expected a gate address ending in /p2p/PEER_ID")
        };
        ensure!(
            !addr.iter().any(|p| p == Protocol::P2pCircuit),
            "expected a direct gate address"
        );
        let mut node = Node::new(
            Keypair::generate_ed25519(),
            Config {
                max_reservations: 0,
                ..Default::default()
            },
        )?;
        node.dial(addr)?;
        loop {
            match node.next_event().await {
                Event::ConnectionEstablished {
                    peer_id,
                    connection_id,
                    ..
                } if peer_id == peer => {
                    // The worker has no inbound listener and sends no Fabric hello.
                    node.grace.remove(&connection_id);
                    return Ok((node, peer));
                }
                Event::OutgoingConnectionError { error, .. } => return Err(error.into()),
                _ => {}
            }
        }
    }

    async fn call(&mut self, op: &str, mut r: Request) -> Result<Value> {
        if matches!(op, "append" | "complete") {
            r.event.at = nanos()?;
        }
        self.signer.sign(op, &mut r)?;
        r.validate(op)?;
        if self.presented {
            r.principal
                .as_mut()
                .context("missing worker signature")?
                .chain
                .clear();
        }
        let query = Query::new(op, &r);
        let raw = wire::encode(&query)?;
        let mut stream = self.control.open_stream(self.gate, PROTOCOL).await?;
        crate::wire::write(MAX, &mut stream, raw).await?;
        let answer: Answer = auth::decode(&crate::wire::read(MAX, &mut stream).await?)?;
        ensure!(answer.err.is_empty(), "{}", answer.err);
        self.presented = true;
        answer.local(op, &r)
    }

    async fn run(&mut self, op: &str, r: Request, wait_s: u32) -> Result<Value> {
        if wait_s != 0 {
            self.call(
                "wait",
                Request {
                    name: r.name.clone(),
                    timeout_s: wait_s,
                    ..Default::default()
                },
            )
            .await?;
        }
        self.call(op, r).await
    }
}

pub(in crate::astral) async fn run(
    signer: Signer,
    gates: Vec<String>,
    op: &str,
    r: Request,
    wait_s: u32,
) -> Result<Value> {
    ensure!(!r.reply, "standalone workers support one-way append only");
    ensure!(
        r.timeout_s <= 600 && wait_s <= 600,
        "maximum wait is 600 seconds"
    );
    let gates = if gates.is_empty() {
        &signer.gates
    } else {
        &gates
    };
    ensure!(!gates.is_empty(), "key has no gate hints, pass --gate");
    let mut last = None;
    for gate in gates {
        let (mut node, peer) = match timeout(Duration::from_secs(15), Worker::connect(gate)).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => {
                last = Some(e);
                continue;
            }
            Err(e) => {
                last = Some(e.into());
                continue;
            }
        };
        // Never replay a possibly committed request at a different gate.
        let control = node.swarm.behaviour().streams.new_control();
        let mut worker = Worker {
            signer,
            gate: peer,
            control,
            presented: false,
        };
        let limit = Duration::from_secs(15 + u64::from(wait_s + r.timeout_s));
        let work = timeout(limit, worker.run(op, r, wait_s));
        tokio::pin!(work);
        loop {
            tokio::select! {
                result = &mut work => return result.context("worker request timed out")?,
                event = node.next_event() => {
                    if matches!(event, Event::ConnectionClosed{peer_id, num_established:0, ..} if peer_id==peer) {
                        bail!("gate disconnected");
                    }
                }
            }
        }
    }
    Err(last.context("no gate hints")?).context("no reachable gate")
}
