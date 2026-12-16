//! Pull-only diagnostics. Never feed an observed edge back into routing.
mod view;

use super::Mesh;
use crate::{auth, control::Reply, wire};
use anyhow::Result;
use futures::{AsyncWriteExt, StreamExt, stream};
use libp2p::{PeerId, Stream, StreamProtocol};
use libp2p_stream::{Control, IncomingStreams};
use std::{collections::BTreeSet, time::Duration};
use tokio::{
    task::JoinSet,
    time::{Instant, timeout, timeout_at},
};
use view::{Report, View};

const PROTOCOL: StreamProtocol = StreamProtocol::new("/fabric/links/1");
const MAX_FRAME: usize = 256 * 1024;
const DEADLINE: Duration = Duration::from_secs(3);
const CACHE_TTL: Duration = Duration::from_secs(10);
const CONCURRENCY: usize = 16;
// Bound retained remote observations separately from each peer's wire limit.
const MAX_REPORTS: usize = 2048;

pub(super) struct Graph {
    control: Control,
    incoming: IncomingStreams,
    writes: JoinSet<()>,
    pulls: JoinSet<Vec<Report>>,
    sources: BTreeSet<PeerId>,
    cache: Option<(Instant, Vec<Report>)>,
    waiting: Vec<(bool, Reply)>,
}

pub(super) enum Event {
    Request(PeerId, Stream),
    Complete(Vec<Report>),
}

impl Graph {
    pub fn new(mut control: Control) -> Result<Self> {
        Ok(Self {
            incoming: control.accept(PROTOCOL)?,
            control,
            writes: JoinSet::new(),
            pulls: JoinSet::new(),
            sources: BTreeSet::new(),
            cache: None,
            waiting: Vec::new(),
        })
    }

    pub async fn next(&mut self) -> Event {
        loop {
            tokio::select! {
                Some((peer, stream)) = self.incoming.next() => return Event::Request(peer, stream),
                Some(result) = self.pulls.join_next(), if !self.pulls.is_empty() =>
                    return Event::Complete(result.unwrap_or_default()),
                _ = self.writes.join_next(), if !self.writes.is_empty() => {}
            }
        }
    }
}

impl Mesh {
    pub(super) fn request_graph(&mut self, json: bool, reply: Reply, now: u64) {
        let view = View::new(self, now);
        let graph = &mut self.graph;
        if graph.sources == view.sources
            && let Some((at, reports)) = &graph.cache
            && at.elapsed() < CACHE_TTL
        {
            let _ = reply.send(Ok(view.render(json, reports)));
            return;
        }
        graph.waiting.push((json, reply));
        if graph.pulls.is_empty() {
            graph.cache = None;
            graph.sources.clone_from(&view.sources);
            graph.pulls.spawn(collect(graph.control.clone(), view));
        }
    }

    pub(super) fn graph_event(&mut self, event: Event, now: u64) {
        match event {
            Event::Request(peer, mut stream) => {
                if self.graph.writes.len() >= CONCURRENCY
                    || !self.links.values().any(|l| l.peer == peer && l.verified)
                {
                    return;
                }
                let view = View::new(self, now);
                let Some(bytes) = view.response(peer) else {
                    return;
                };
                self.graph.writes.spawn(async move {
                    let _ = timeout(DEADLINE, async {
                        wire::write(MAX_FRAME, &mut stream, bytes).await?;
                        stream.close().await
                    })
                    .await;
                });
            }
            Event::Complete(reports) => {
                let view = View::new(self, now);
                for (json, reply) in self.graph.waiting.drain(..) {
                    let _ = reply.send(Ok(view.render(json, &reports)));
                }
                self.graph.cache = Some((Instant::now(), reports));
            }
        }
    }
}

async fn query(mut control: Control, peer: PeerId) -> Result<Vec<Report>> {
    // Negotiation alone requests the report. Go sends CBOR null for an empty list.
    let mut stream = control.open_stream(peer, PROTOCOL).await?;
    let bytes = wire::read(MAX_FRAME, &mut stream).await?;
    Ok(auth::decode::<Option<Vec<Report>>>(&bytes)?.unwrap_or_default())
}

async fn collect(control: Control, view: View) -> Vec<Report> {
    let deadline = Instant::now() + DEADLINE;
    let mut pending = stream::iter(view.sources.iter().copied())
        .map(|peer| {
            let control = control.clone();
            async move { (peer, query(control, peer).await) }
        })
        .buffer_unordered(CONCURRENCY);
    let mut out = Vec::new();
    while let Ok(Some((peer, result))) = timeout_at(deadline, pending.next()).await {
        let Ok(rows) = result else { continue };
        for report in view.filter(peer, rows) {
            out.push(report);
            if out.len() >= MAX_REPORTS {
                return out;
            }
        }
    }
    out
}
