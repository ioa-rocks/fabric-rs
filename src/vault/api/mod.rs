//! The Unix API and offline CLI run the same handlers. Only signed
//! bucket records cross the control socket, never the owner secret.
mod content;
mod folder;
mod mount;

use super::{
    bucket::Policy,
    check_name,
    store::{Edit, Forbidden, Placement, Store},
};
use crate::local_socket::{OwnerListener, socket};
use crate::mesh::ledger::Ledger;
use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    body::Body,
    extract::{Path as Route, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, prelude::BASE64_STANDARD as B64};
use libp2p::PeerId;
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};
use tokio::{sync::watch, task::JoinSet};

pub(crate) struct Server {
    store: Store,
    links: watch::Sender<HashSet<PeerId>>,
    tasks: JoinSet<()>,
}

impl Server {
    pub fn start(
        path: &Path,
        policy: crate::participation::Participation,
        ledger: &Ledger,
        peer: PeerId,
        control: libp2p_stream::Control,
    ) -> Result<Self> {
        let mut store = Store::open(path, ledger, peer, true, policy)?;
        let mut tasks = JoinSet::new();
        let (links, verified) = watch::channel(HashSet::new());
        super::peer::Network::start(&mut store, control, verified, &mut tasks)?;
        let listener = OwnerListener::bind(&store.directory)?;
        tasks.spawn(store.clone().maintain());
        tasks.spawn(store.clone().folders_loop());
        tasks.spawn(store.clone().mounts_loop());
        let app = router(store.clone());
        tasks.spawn(async move {
            if let Err(e) = axum::serve(listener, app).await {
                eprintln!("Vault API stopped: {e}");
            }
        });
        Ok(Self {
            store,
            links,
            tasks,
        })
    }

    pub(crate) fn active_downloads(&self) -> Vec<String> {
        self.store.downloads.activity.buckets()
    }

    pub fn connected(&self, peers: HashSet<PeerId>) {
        self.links.send_if_modified(|current| {
            if *current == peers {
                return false;
            }
            *current = peers;
            true
        });
    }

    pub fn refresh(&self, ledger: &Ledger) {
        self.store.refresh(ledger);
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.tasks.abort_all();
        self.store.stop_mounts();
        let _ = fs::remove_file(socket(&self.store.directory));
    }
}

struct ApiError(anyhow::Error);

impl<E: Into<anyhow::Error>> From<E> for ApiError {
    fn from(e: E) -> Self {
        Self(e.into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = if self.0.is::<Forbidden>() {
            StatusCode::FORBIDDEN
        } else if self.0.is::<rusqlite::Error>() || self.0.is::<std::io::Error>() {
            StatusCode::INTERNAL_SERVER_ERROR
        } else {
            StatusCode::BAD_REQUEST
        };
        (status, self.0.to_string()).into_response()
    }
}

type Reply<T = Value> = Result<Json<T>, ApiError>;

pub(super) fn router(store: Store) -> Router {
    Router::new()
        .route("/v0/mounts", get(mount::list).post(mount::add))
        .route("/v0/mounts/remove", post(mount::remove))
        .route("/v0/folders", get(folder::list).post(folder::add))
        .route("/v0/folders/remove", post(folder::remove))
        .route("/v0/folders/rescan", post(folder::rescan))
        .route("/v0/status", get(status))
        .route("/v0/scrub", post(scrub))
        .route("/v0/reclaim", post(reclaim))
        .route("/v0/recovery", get(reviews).post(recover))
        .route("/v0/buckets", get(buckets).post(create))
        .route(
            "/v0/buckets/{bucket}/policy",
            get(policy).put(update_policy),
        )
        .route("/v0/buckets/{bucket}/signed", get(signed))
        .route("/v0/buckets/{bucket}/sub", get(placement).post(place))
        .route("/v0/buckets/{bucket}/project", post(project))
        .route("/v0/buckets/{bucket}/objects", get(list).post(put))
        .route("/v0/buckets/{bucket}/objects/page", get(page))
        .route(
            "/v0/buckets/{bucket}/content",
            get(content::get).put(replace),
        )
        .route("/v0/buckets/{bucket}/trash", get(trash))
        .route("/v0/buckets/{bucket}/conflicts", get(conflicts))
        .route("/v0/buckets/{bucket}/held", get(held))
        .route("/v0/buckets/{bucket}/held/{decision}", post(decide))
        .route("/v0/buckets/{bucket}/versions", get(versions))
        .route("/v0/buckets/{bucket}/{op}", post(edit))
        .with_state(store)
}

async fn status(State(store): State<Store>) -> Reply {
    let running = store.scrub_running();
    Ok(Json(store.run(move |s| s.status(running)).await?))
}

async fn reviews(State(store): State<Store>) -> Reply<Vec<super::bucket::Review>> {
    Ok(Json(store.run(|s| s.reviews()).await?))
}

#[derive(Deserialize)]
struct Approval {
    digest: String,
    genesis_b64: String,
    policy_b64: String,
}

async fn recover(State(store): State<Store>, Json(body): Json<Approval>) -> Reply {
    let genesis = B64.decode(body.genesis_b64)?;
    let policy = B64.decode(body.policy_b64)?;
    Ok(Json(
        store
            .run(move |s| s.recover(&body.digest, &genesis, &policy))
            .await?,
    ))
}

async fn buckets(State(store): State<Store>) -> Reply<Vec<Value>> {
    Ok(Json(store.run(|s| s.list_buckets()).await?))
}

#[derive(Deserialize, serde::Serialize)]
struct Signed {
    #[serde(default)]
    genesis_b64: String,
    policy_b64: String,
}

async fn signed(State(store): State<Store>, Route(name): Route<String>) -> Reply<Signed> {
    let (genesis, policy) = store.run(move |s| s.signed(&s.bucket(&name)?)).await?;
    Ok(Json(Signed {
        genesis_b64: B64.encode(genesis),
        policy_b64: B64.encode(policy),
    }))
}

async fn create(State(store): State<Store>, Json(signed): Json<Signed>) -> Reply {
    let genesis = B64.decode(signed.genesis_b64)?;
    let policy = B64.decode(signed.policy_b64)?;
    Ok(Json(store.run(move |s| s.create(&genesis, &policy)).await?))
}

async fn policy(State(store): State<Store>, Route(name): Route<String>) -> Reply<Policy> {
    Ok(Json(store.run(move |s| Ok(s.bucket(&name)?.policy)).await?))
}

async fn update_policy(
    State(store): State<Store>,
    Route(name): Route<String>,
    Json(body): Json<Signed>,
) -> Reply<Policy> {
    let raw = B64.decode(body.policy_b64)?;
    Ok(Json(
        store
            .run(move |s| s.update_policy(&s.bucket(&name)?, &raw))
            .await?,
    ))
}

async fn placement(State(store): State<Store>, Route(name): Route<String>) -> Reply {
    Ok(Json(store.run(move |s| s.info(&s.bucket(&name)?)).await?))
}

async fn place(
    State(store): State<Store>,
    Route(name): Route<String>,
    Json(p): Json<Placement>,
) -> Reply {
    let _guard = store.placement_lock.lock().await;
    if let Some(root) = &p.root {
        store.check_mount_path(PathBuf::from(root)).await?;
    }
    let id = store.run(move |s| s.place(&s.bucket(&name)?, p)).await?;
    store.downloads.enforce();
    Ok(Json(store.local(move |s| s.info(&s.bucket(&id)?)).await?))
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Params {
    #[serde(rename = "ref")]
    reference: String,
    blob: String,
    tags: String,
    name: String,
    after: String,
}

impl Params {
    fn tags(&self) -> Vec<String> {
        self.tags
            .split(',')
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .collect()
    }
}

async fn list(
    State(store): State<Store>,
    Route(name): Route<String>,
    Query(p): Query<Params>,
) -> Reply {
    Ok(Json(
        store
            .run(move |s| s.list(&s.bucket(&name)?, false, &p.tags(), "", false))
            .await?,
    ))
}

async fn page(
    State(store): State<Store>,
    Route(name): Route<String>,
    Query(p): Query<Params>,
) -> Reply {
    Ok(Json(
        store
            .run(move |s| s.list(&s.bucket(&name)?, false, &p.tags(), &p.after, true))
            .await?,
    ))
}

async fn conflicts(State(store): State<Store>, Route(name): Route<String>) -> Reply {
    Ok(Json(
        store.run(move |s| s.conflicts(&s.bucket(&name)?)).await?,
    ))
}

async fn held(State(store): State<Store>, Route(name): Route<String>) -> Reply {
    Ok(Json(store.run(move |s| s.held(&s.bucket(&name)?)).await?))
}

async fn decide(
    State(store): State<Store>,
    Route((name, decision)): Route<(String, String)>,
) -> Reply {
    Ok(Json(
        store
            .run(move |s| s.decide(&s.bucket(&name)?, &decision))
            .await?,
    ))
}

async fn trash(State(store): State<Store>, Route(name): Route<String>) -> Reply {
    Ok(Json(
        store
            .run(move |s| s.list(&s.bucket(&name)?, true, &[], "", false))
            .await?,
    ))
}

async fn versions(
    State(store): State<Store>,
    Route(name): Route<String>,
    Query(p): Query<Params>,
) -> Reply {
    Ok(Json(
        store
            .run(move |s| s.versions(&s.bucket(&name)?, &p.reference))
            .await?,
    ))
}

async fn edit(
    State(store): State<Store>,
    Route((name, op)): Route<(String, String)>,
    Json(edit): Json<Edit>,
) -> Reply {
    Ok(Json(
        store
            .run(move |s| s.edit(&s.bucket(&name)?, &op, edit))
            .await?,
    ))
}

async fn put(
    State(store): State<Store>,
    Route(name): Route<String>,
    Query(p): Query<Params>,
    body: Body,
) -> Reply {
    check_name(&p.name)?;
    let (id, blobs) = store
        .run(move |s| {
            let b = s.bucket(&name)?;
            s.writable(&b)?;
            Ok((b.id.clone(), s.roots.writer(&b.id)?.clone()))
        })
        .await?;
    let (rev, temp) = blobs.stage(body).await?;
    let tags = p.tags();
    let reply = store
        .run(move |s| {
            let b = s.publish_upload(&id, &blobs, &temp, &rev.blob)?;
            s.put(&b, p.name, rev, &tags)
        })
        .await?;
    store.downloads.enforce();
    Ok(Json(reply))
}

async fn replace(
    State(store): State<Store>,
    Route(name): Route<String>,
    Query(p): Query<Params>,
    body: Body,
) -> Reply {
    let (id, obj, blobs) = store
        .run(move |s| {
            let b = s.bucket(&name)?;
            s.writable(&b)?;
            let obj = s.object(&b, &p.reference, false)?;
            ensure!(obj.head()?.kind == "file", "expected a file");
            Ok((b.id.clone(), obj, s.roots.writer(&b.id)?.clone()))
        })
        .await?;
    let (rev, temp) = blobs.stage(body).await?;
    let reply = store
        .run(move |s| {
            let b = s.publish_upload(&id, &blobs, &temp, &rev.blob)?;
            s.replace(&b, &obj, rev)
        })
        .await?;
    store.downloads.enforce();
    Ok(Json(reply))
}

#[derive(Deserialize)]
struct Scrub {
    #[serde(default)]
    bucket: String,
}
#[derive(Deserialize)]
struct Reclaim {
    dry_run: bool,
}

async fn scrub(State(store): State<Store>, Json(body): Json<Scrub>) -> Reply {
    Ok(Json(store.scrub(body.bucket).await?))
}

async fn reclaim(State(store): State<Store>, Json(body): Json<Reclaim>) -> Reply {
    Ok(Json(store.reclaim(body.dry_run).await?))
}

#[derive(Deserialize)]
struct Project {
    dir: PathBuf,
}

async fn project(
    State(store): State<Store>,
    Route(name): Route<String>,
    Json(body): Json<Project>,
) -> Reply {
    let count = store.project(name, body.dir).await?;
    Ok(Json(serde_json::json!({"count":count})))
}
