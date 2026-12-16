//! A local operator can route a data request. Incoming streams never
//! transit to another host. A spread subject has independent journals.
use super::{
    Host, Network,
    wire::{self, Query},
};
use crate::{
    astral::{dispatch::nanos, error::Failure, model::Request, signing},
    auth,
};
use anyhow::{Context, Result, bail, ensure};
use futures::{StreamExt, stream::FuturesUnordered};
use libp2p::PeerId;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    cmp::Reverse,
    sync::{Arc, atomic::Ordering},
};

fn rank(hosts: &mut [Host], circle: &str, name: &str) {
    // Go Ref.key is length-prefixed by UTF-8 byte count.
    let prefix = format!("{circle}/{}:{name}\0", name.len());
    hosts.sort_by_cached_key(|h| Reverse(Sha256::digest(format!("{prefix}{}", h.peer))));
}

impl Network {
    pub async fn dispatch(&self, op: &str, r: Arc<Request>) -> Result<Value> {
        ensure!(r.circle == self.snapshot().root, "wrong circle");
        r.validate(op)?;
        if !wire::data_op(op) {
            let mut result = self.db.execute(op, r, None).await?;
            if op == "status" {
                let ledger = self.snapshot();
                let members = ledger.live(auth::now()?);
                let mut connected = self
                    .links
                    .borrow()
                    .iter()
                    .filter_map(|id| members.get(id).map(|m| &m.name))
                    .collect::<Vec<_>>();
                connected.sort();
                result["connected"] = json!(connected);
            }
            if matches!(
                op,
                "subjects" | "drain" | "remove" | "mirror-fence" | "mirror-promote"
            ) {
                self.announce.notify_one()
            }
            return Ok(result);
        }
        let result = self.route(op, r, true).await;
        if matches!(op, "watch" | "heartbeat") && result.is_ok() {
            self.retry.notify_one();
        }
        if op == "release"
            && let Err(ref error) = result
            && matches!(
                error.downcast_ref::<Failure>(),
                Some(Failure::Missing("event or call absent"))
            )
        {
            return Ok(json!({"ok":true}));
        }
        result
    }

    fn prepare(&self, op: &str, r: &mut Request) -> Result<String> {
        let ledger = self.snapshot();
        let now = auth::now()?;
        let actor = signing::actor(&ledger, self.local, r, op, now)?;
        actor.authorize(ledger.as_ref(), r, op, now)?;
        if op == "append" {
            r.event.prepare(&actor.label, nanos()?)?;
            r.event.signature.clear();
            r.event.signer.clear();
        } else if op == "complete" {
            if r.event.correlation_id.is_empty() {
                r.event.correlation_id.clone_from(&r.event_id);
            }
            r.event.prepare(&actor.label, nanos()?)?;
            if r.principal.is_none() && r.event.signature.is_empty() {
                r.event
                    .sign_reply(&self.key, &actor.did, &r.circle, &r.name)?;
            }
            r.event
                .verify_reply(&r.circle, &r.name, &r.event_id, &actor.did)?;
        }
        Ok(actor.did)
    }

    pub(super) async fn route(&self, op: &str, mut r: Arc<Request>, park: bool) -> Result<Value> {
        let did = self.prepare(op, Arc::make_mut(&mut r))?;
        let resource = r.resource(op);
        let mut hosts = self
            .db
            .submit(move |db, ledger, now| {
                db.hosts(ledger, &resource, (now / 1_000_000_000) as u64)
            })
            .await?;
        if hosts.is_empty() {
            // Let the local store distinguish an expired name from an
            // unknown one. Registers can also exist without an inbox.
            return self.db.execute(op, r, None).await;
        }
        rank(&mut hosts, &r.circle, &r.name);
        let spread = hosts[0].spread;
        if spread && matches!(op, "board-read" | "board-commit") {
            bail!("a board requires a single host")
        }
        if spread && matches!(op, "get" | "set" | "watch" | "heartbeat") {
            bail!("registers and monitors require one host")
        }
        match op {
            "append" => self.publish(&hosts, r, did, park).await,
            "claim" => self.claim(&mut hosts, r, did).await,
            "wait" => self.wait(&hosts, r).await,
            _ if spread => self.on_origin(op, &hosts, r, did).await,
            _ => self.invoke(hosts[0].peer, op, r).await,
        }
    }

    async fn invoke(&self, peer: PeerId, op: &str, r: Arc<Request>) -> Result<Value> {
        if peer == self.local {
            return self.db.execute(op, r, None).await;
        }
        let current = self.snapshot();
        let now = auth::now()?;
        let live = current.live(now);
        let host = live.get(&peer).context(Failure::Denied("host inactive"))?;
        current.authorize(
            &host.chain,
            &host.did,
            "subject",
            &r.resource(op),
            "host",
            now,
        )?;
        let mut query = Query::new(op, &r);
        // The outer wait loop refreshes the route and checks the latest
        // roster between short parks, including after a disconnect.
        query.short_park(op);
        let response = self.send(peer, query).await?;
        if op == "outcome" {
            self.verify_outcome(&response, &r)
                .context(Failure::Unverified)?;
        }
        response.local(op, &r)
    }

    async fn publish(
        &self,
        hosts: &[Host],
        r: Arc<Request>,
        did: String,
        park: bool,
    ) -> Result<Value> {
        let mut tried = false;
        let mut refusal = None;
        for host in hosts {
            if host.spread && host.draining {
                continue;
            }
            tried = true;
            match self.invoke(host.peer, "append", r.clone()).await {
                Ok(result) => {
                    if r.reply && host.spread {
                        let peer = host.peer;
                        self.db
                            .submit(move |db, _, now| {
                                db.remember(
                                    &r,
                                    &did,
                                    peer,
                                    "call",
                                    std::slice::from_ref(&r.event.id),
                                    now,
                                )
                            })
                            .await?;
                    }
                    return Ok(result);
                }
                Err(e) => match e.downcast_ref::<Failure>() {
                    Some(Failure::Offline) => continue,
                    Some(
                        Failure::Missing("unknown subject")
                        | Failure::Conflict("subject is draining"),
                    ) if host.spread => refusal = Some(e),
                    _ => return Err(e),
                },
            }
        }
        if let Some(e) = refusal {
            return Err(e);
        }
        ensure!(tried, Failure::Conflict("subject is draining"));
        ensure!(park && r.principal.is_none() && !r.reply, Failure::Offline);
        let id = r.event.id.clone();
        let fresh = self.db.submit(move |db, _, _| db.park(&r)).await?;
        Ok(json!({"fresh":fresh,"id":id,"parked":true}))
    }

    async fn claim(&self, hosts: &mut [Host], r: Arc<Request>, did: String) -> Result<Value> {
        let shift = self.rotation.fetch_add(1, Ordering::Relaxed) % hosts.len();
        hosts.rotate_left(shift);
        let mut claimed = vec![];
        let mut answered = false;
        let mut last = anyhow::Error::new(Failure::Offline);
        let n = r.n.clamp(1, 256) as usize;
        for host in hosts {
            let mut batch = (*r).clone();
            batch.n = (n - claimed.len()) as u32;
            match self.invoke(host.peer, "claim", Arc::new(batch)).await {
                Ok(data) => {
                    let items = data.as_array().context("invalid claim response")?;
                    ensure!(items.len() <= n - claimed.len(), "oversized claim batch");
                    if host.spread && !items.is_empty() {
                        let peer = host.peer;
                        let (req, worker) = (r.clone(), did.clone());
                        let ids = items
                            .iter()
                            .map(|i| {
                                i["event"]["id"]
                                    .as_str()
                                    .map(str::to_owned)
                                    .context("missing claim id")
                            })
                            .collect::<Result<Vec<_>>>()?;
                        self.db
                            .submit(move |db, _, now| {
                                db.remember(&req, &worker, peer, "lease", &ids, now)
                            })
                            .await?;
                    }
                    answered = true;
                    claimed.extend_from_slice(items);
                    if claimed.len() == n {
                        break;
                    }
                }
                Err(e) => last = e,
            }
        }
        if !answered {
            return Err(last);
        }
        Ok(Value::Array(claimed))
    }

    async fn wait(&self, hosts: &[Host], r: Arc<Request>) -> Result<Value> {
        let mut pending: FuturesUnordered<_> = hosts
            .iter()
            .map(|h| self.invoke(h.peer, "wait", r.clone()))
            .collect();
        let mut result = Err(anyhow::Error::new(Failure::Offline));
        while let Some(answer) = pending.next().await {
            if let Ok(value) = &answer
                && value["woke"] == "mail"
            {
                return answer;
            }
            if result.is_err() {
                result = answer
            }
        }
        result
    }

    async fn on_origin(
        &self,
        op: &str,
        hosts: &[Host],
        r: Arc<Request>,
        did: String,
    ) -> Result<Value> {
        let kind = if matches!(op, "outcome" | "release") {
            "call"
        } else {
            "lease"
        };
        let req = r.clone();
        let origin = self
            .db
            .submit(move |db, _, _| db.origin(&req, &did, kind))
            .await?;
        if let Some(peer) = origin {
            ensure!(hosts.iter().any(|h| h.peer == peer), Failure::Offline);
            return self.invoke(peer, op, r).await;
        }
        // The caller can move to another node between request and
        // outcome. Search by event ID only when no host was recorded.
        let mut last = None;
        for host in hosts {
            match self.invoke(host.peer, op, r.clone()).await {
                Ok(value) => return Ok(value),
                Err(e)
                    if matches!(
                        e.downcast_ref::<Failure>(),
                        Some(Failure::Missing(_) | Failure::Offline)
                    ) =>
                {
                    last = Some(e)
                }
                Err(e) => return Err(e),
            }
        }
        Err(last.unwrap_or_else(|| Failure::Missing("unknown event").into()))
    }
}
