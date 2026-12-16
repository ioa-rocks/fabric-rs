//! Ask a known gate for admission. The caller pins both identities before
//! the first dial. Repeated polls reuse the same local device key.
use super::{Card, apply, bootstrap::Contact, cli::Listen};
use crate::{BehaviourEvent, Config, Event, Mode, Node, auth, mesh::ledger::Ledger};
use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use libp2p::request_response::{Event as Response, Message};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use std::time::Duration;
use tokio::time::{sleep, timeout};

#[derive(Args)]
pub struct Request {
    #[command(flatten)]
    selection: super::selection::Selection,
    #[arg(long)]
    name: String,
    /// Expected circle DID, verified with the owner.
    #[arg(long)]
    circle: String,
    /// Local name for this circle.
    #[arg(long, default_value = "home")]
    label: String,
    /// Direct multiaddr ending in /p2p/ID or a hostname with _fabric TXT.
    #[arg(long)]
    gate: String,
    #[arg(long,default_value_t=300,value_parser=clap::value_parser!(u64).range(1..=3600))]
    seconds: u64,
    #[command(flatten)]
    addresses: Listen,
}

#[derive(Serialize)]
struct Join<'a> {
    device_pub: ByteBuf,
    name: &'a str,
    version: &'static str,
    circle: &'a str,
}

#[derive(Deserialize)]
struct Decision {
    status: String,
    namespace: String,
    #[serde(default)]
    cert: ByteBuf,
}

impl Request {
    pub async fn run(self) -> Result<()> {
        super::label(&self.name)?;
        super::label(&self.label)?;
        auth::key(&self.circle)?;
        let gate = Contact::resolve(&self.gate, &self.circle).await?;
        let workspace = self.selection.enroll(Some(&self.circle), true)?;
        ensure!(!workspace.node.try_exists()?, "already enrolled");
        let key = workspace.device.public().try_into_ed25519()?.to_bytes();
        println!(
            "Verify fingerprint {} with the owner",
            auth::fingerprint(&key)
        );
        let mut bytes = vec![];
        ciborium::into_writer(
            &Join {
                device_pub: key.to_vec().into(),
                name: &self.name,
                version: env!("CARGO_PKG_VERSION"),
                circle: &self.circle,
            },
            &mut bytes,
        )?;
        let mut node = Node::build(workspace.device.clone(), Config::default(), Mode::Applicant)?;
        let raw = timeout(
            Duration::from_secs(self.seconds),
            self.poll(&mut node, &gate, bytes),
        )
        .await
        .context("timed out waiting for approval")??;
        let mut ledger = Ledger::new(self.circle.clone());
        ledger.keys = crate::authority::Chain::embedded_history(&raw, &self.circle)?;
        let member = ledger.admission(&raw)?;
        ensure!(member.peer == node.id(), "approval names another device");
        let prefix = member
            .tun
            .map(|ip| ip.trunc().to_string())
            .unwrap_or_default();
        apply(&mut ledger, raw)?;
        let card = Card {
            name: self.label,
            did: self.circle,
            prefix,
            gates: gate.pins(),
        };
        workspace.install(
            &card,
            &ledger,
            &self.addresses.addresses(self.selection.secondary())?,
            None,
        )?;
        println!("Enrolled {}", workspace.did()?);
        Ok(())
    }

    async fn poll(&self, node: &mut Node, gate: &Contact, request: Vec<u8>) -> Result<ByteBuf> {
        let peer = gate.peer;
        gate.dial(node)?;
        let mut timer = Box::pin(sleep(Duration::ZERO));
        let mut pending = false;
        loop {
            let event = tokio::select! {
                _ = &mut timer, if !pending && node.swarm.is_connected(&peer) => {
                    let join = node.swarm.behaviour_mut().join.as_mut().unwrap();
                    join.send_request(&peer, request.clone());
                    pending = true;
                    continue;
                }
                event = node.next_event() => event,
            };
            match event {
                Event::ConnectionClosed { peer_id, .. } if peer_id == peer => {
                    // A queue host can close the introduction connection
                    // while the owner is comparing fingerprints.
                    gate.dial(node)?;
                }
                Event::OutgoingConnectionError { error, .. } => bail!("gate dial failed: {error}"),
                Event::Behaviour(BehaviourEvent::Join(Response::Message {
                    peer: from,
                    message: Message::Response { response, .. },
                    ..
                })) if from == peer => {
                    let answer: Decision = auth::decode(&response)?;
                    ensure!(
                        answer.namespace == self.circle,
                        "gate returned an unexpected circle"
                    );
                    match answer.status.as_str() {
                        "pending" => {}
                        "approved" => return Ok(answer.cert),
                        "denied" => bail!("request denied"),
                        _ => bail!("invalid queue response"),
                    }
                }
                Event::Behaviour(BehaviourEvent::Join(Response::OutboundFailure {
                    error, ..
                })) => {
                    if node.swarm.is_connected(&peer) {
                        bail!("join request failed: {error}")
                    }
                }
                _ => continue,
            }
            pending = false;
            timer
                .as_mut()
                .reset(tokio::time::Instant::now() + Duration::from_secs(2));
        }
    }
}
