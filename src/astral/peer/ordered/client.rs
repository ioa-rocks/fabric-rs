//! The caller trusts only the three endpoints in the signed placement.
//! Redirects can select an index, never supply a new address.
use super::{CLIENT, Call, FRAME, Manifest, Response, Route, encode};
use crate::{
    Event,
    astral::{
        credential::Signer,
        dispatch::nanos,
        model::Request,
        peer::{
            wire::{self, Query},
            worker::Worker,
        },
    },
    auth,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::time::Duration;
use tokio::time::timeout;

async fn contact(addr: &str, raw: Vec<u8>) -> Result<Response> {
    let (mut node, peer) = timeout(Duration::from_secs(3), Worker::connect(addr)).await??;
    let mut control = node.swarm.behaviour().streams.new_control();
    let work = async {
        let mut stream = control.open_stream(peer, CLIENT).await?;
        crate::wire::write(FRAME, &mut stream, raw).await?;
        auth::decode(&crate::wire::read(FRAME, &mut stream).await?)
    };
    tokio::pin!(work);
    loop {
        tokio::select! {
            result = &mut work => return result,
            event = node.next_event() => {
                if matches!(event, Event::ConnectionClosed { peer_id, num_established: 0, .. } if peer_id == peer) {
                    bail!("ordered gate disconnected")
                }
            }
        }
    }
}

pub(in crate::astral) async fn run(
    signer: Signer,
    manifest: &[u8],
    op: &str,
    mut req: Request,
) -> Result<Value> {
    let m = Manifest::verify(manifest, &signer.proof.leaf().terms.sub)?;
    ensure!(req.name == m.subject, "wrong placement subject");
    ensure!(
        matches!(
            op,
            "append" | "board-read" | "board-commit" | "board-withdraw"
        ) && !req.reply,
        "unsupported ordered operation"
    );
    if op == "append" {
        req.event.at = nanos()?;
    }
    signer.sign(op, &mut req)?;
    req.validate(op)?;
    let mut call = Call {
        query: wire::encode(&Query::new(op, &req))?,
        campaign: None,
        signature: vec![],
    };
    let mut route = Route::default();
    let mut candidate = 0;
    // Cold probes use term zero. Once an election exists they merely
    // discover the coordinator. Only a failed attempt at that coordinator
    // lets this client request a replacement using the observed term.
    let mut campaign = true;
    let mut last = None;
    for _ in 0..9 {
        call.campaign = campaign.then_some(route.term);
        call.signature = signer.key.sign(&call.digest(&m))?;
        let raw = encode(&call)?;
        let mut response = Response::Retry;
        for delay in [0, 75] {
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            match timeout(
                Duration::from_secs(13),
                contact(&m.gates[candidate], raw.clone()),
            )
            .await
            {
                Ok(Ok(Response::Retry)) => break,
                Ok(Ok(reply)) => {
                    response = reply;
                    break;
                }
                Ok(Err(e)) => last = Some(e),
                Err(e) => last = Some(e.into()),
            }
        }
        match response {
            Response::Reply(answer) => {
                ensure!(answer.err.is_empty(), "{}", answer.err);
                ensure!(!campaign, "unexpected campaign reply");
                return answer.local(op, &req);
            }
            Response::Route(hint) if hint.term > route.term => {
                ensure!(hint.voter < 3, "invalid coordinator");
                route = hint;
                candidate = hint.voter as usize;
                campaign = false;
            }
            _ => {
                candidate = (candidate + 1) % 3;
                campaign = true;
            }
        }
    }
    if let Some(err) = last {
        return Err(err).context("ordered board unavailable");
    }
    bail!("ordered board majority unavailable")
}
