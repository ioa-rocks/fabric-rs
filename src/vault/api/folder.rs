use super::*;
use serde_json::json;

#[derive(Deserialize)]
pub(super) struct Request {
    dir: String,
    #[serde(default)]
    bucket: String,
}

pub(super) async fn list(State(store): State<Store>) -> Reply {
    Ok(Json(Value::Array(store.local(|s| s.folders()).await?)))
}

pub(super) async fn add(State(store): State<Store>, Json(r): Json<Request>) -> Reply {
    Ok(Json(store.add_folder(r.bucket, r.dir).await?))
}

pub(super) async fn remove(State(store): State<Store>, Json(r): Json<Request>) -> Reply {
    store.remove_folder(r.dir.clone()).await?;
    Ok(Json(json!({"dir":r.dir})))
}

pub(super) async fn rescan(State(store): State<Store>, Json(r): Json<Request>) -> Reply {
    store.rescan_folder(r.dir.clone()).await?;
    Ok(Json(json!({"dir":r.dir})))
}
