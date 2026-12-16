//! HTTP over a private Unix socket, independent of Fabric's operator
//! socket. The database runs on its own thread so a durable commit
//! cannot delay libp2p heartbeats or packet routing.
use super::{
    dispatch::{Local, waiting},
    journal::Journal,
    model::Request,
    peer::Network,
    placement,
};
use crate::local_socket::{OwnerListener, socket};
use crate::mesh::ledger::Ledger;
use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path as Route, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use libp2p::PeerId;
use libp2p::identity::Keypair;
use std::collections::HashSet;

use std::{
    fs::{self, File},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{sync::watch, task::JoinHandle};

pub(crate) struct Server {
    pub visitors: super::peer::Visitors,
    links: watch::Sender<HashSet<PeerId>>,
    tasks: tokio::task::JoinSet<()>,
    directory: File,
    listener: JoinHandle<()>,
    ledger: watch::Sender<Arc<Ledger>>,
}

#[derive(Clone)]
struct Endpoint {
    net: Network,
    circle: String,
}

impl Server {
    pub fn start(
        path: &Path,
        ledger: &Ledger,
        key: Keypair,
        control: libp2p_stream::Control,
    ) -> Result<Self> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
        let directory = File::open(path)?;
        let meta = directory.metadata()?;
        ensure!(meta.mode() & 0o077 == 0, "Astral directory must be private");
        let local = key.clone();
        let mut db = Journal::open(&path.join("journal.sqlite"), key)?;
        let ordered = placement::load(path, &ledger.root, local.public().to_peer_id())?;
        if let Some((manifest, _)) = &ordered {
            db.reserve_ordered(&manifest.subject)?;
        }
        let listener = OwnerListener::bind(&directory)?;
        let (updates, snapshot) = watch::channel(Arc::new(ledger.clone()));
        let (links, verified) = watch::channel(HashSet::new());
        let writer = Local::start(db, snapshot.clone())?;
        let mut tasks = tokio::task::JoinSet::new();
        let net = Network::start(local, control, writer, snapshot, verified, &mut tasks)?;
        if let Some((placement, voter)) = ordered {
            net.start_ordered(placement, voter, &mut tasks)?;
        }
        let visitors = net.visitors.clone();
        let endpoint = Endpoint {
            net,
            circle: ledger.root.clone(),
        };
        let router = Router::new()
            .route("/v0/status", get(status))
            .route("/v0/get", get(register).post(signed_register))
            .route("/v0/{op}", post(request))
            .layer(DefaultBodyLimit::max(1 << 20))
            .with_state(endpoint);
        let task = tokio::spawn(async move {
            if let Err(e) = axum::serve(listener, router).await {
                eprintln!("Astral control stopped: {e}")
            }
        });
        Ok(Self {
            visitors,
            directory,
            links,
            tasks,
            listener: task,
            ledger: updates,
        })
    }

    pub fn connected(&self, active: HashSet<PeerId>) {
        self.links.send_if_modified(|old| {
            if *old == active {
                return false;
            }
            *old = active;
            true
        });
    }
    pub fn refresh(&self, ledger: &Ledger) {
        self.ledger.send_replace(Arc::new(ledger.clone()));
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.tasks.abort_all();
        self.listener.abort();
        let _ = fs::remove_file(socket(&self.directory));
    }
}

async fn status(State(api): State<Endpoint>) -> Response {
    api.handle("status", Request::default()).await
}
async fn register(State(api): State<Endpoint>, Query(req): Query<Request>) -> Response {
    api.handle("get", req).await
}
async fn signed_register(State(api): State<Endpoint>, Json(req): Json<Request>) -> Response {
    api.handle("get", req).await
}
async fn request(
    State(api): State<Endpoint>,
    Route(op): Route<String>,
    Json(req): Json<Request>,
) -> Response {
    api.handle(&op, req).await
}

impl Endpoint {
    async fn handle(&self, op: &str, mut req: Request) -> Response {
        if matches!(op, "heartbeat" | "watch") && !req.entity.is_empty() {
            req.name = std::mem::take(&mut req.entity);
            req.consumer = std::mem::take(&mut req.watcher);
            req.lease_s = req.ttl_s;
        }
        if req.circle.is_empty() {
            req.circle.clone_from(&self.circle);
        }
        let until = Instant::now() + Duration::from_secs(req.timeout_s.min(600).into());
        let req = Arc::new(req);
        loop {
            let changed = self.net.db.notify.notified();
            let answer = match self.net.dispatch(op, req.clone()).await {
                Ok(result) => result,
                Err(e) => return error(e),
            };
            if !waiting(op, &answer) || Instant::now() >= until {
                return Json(answer).into_response();
            }
            // Recheck expiry and authority even if no publisher wakes us.
            let delay = until
                .saturating_duration_since(Instant::now())
                .min(Duration::from_secs(1));
            let _ = tokio::time::timeout(delay, changed).await;
        }
    }
}

fn error(e: anyhow::Error) -> Response {
    use super::error::Failure;
    let status = match e.downcast_ref::<Failure>() {
        Some(Failure::Missing(_)) => StatusCode::NOT_FOUND,
        Some(Failure::Gone(_)) => StatusCode::GONE,
        Some(Failure::Conflict(_)) => StatusCode::CONFLICT,
        Some(Failure::Offline) => StatusCode::SERVICE_UNAVAILABLE,
        Some(Failure::Quota) => StatusCode::TOO_MANY_REQUESTS,
        Some(Failure::Denied(_)) => StatusCode::FORBIDDEN,
        Some(Failure::Unverified) => StatusCode::BAD_GATEWAY,
        None if e.is::<rusqlite::Error>() => StatusCode::INTERNAL_SERVER_ERROR,
        None => StatusCode::BAD_REQUEST,
    };
    (status, format!("astral: {e:#}")).into_response()
}
