use super::*;
use serde_json::json;

#[derive(Deserialize)]
pub(super) struct Request {
    dir: String,
    #[serde(default)]
    bucket: String,
    #[serde(default)]
    write: bool,
}

pub(super) async fn list(State(store): State<Store>) -> Reply {
    Ok(Json(Value::Array(store.local(|s| s.mount_infos()).await?)))
}

pub(super) async fn add(State(store): State<Store>, Json(r): Json<Request>) -> Reply {
    Ok(Json(store.add_mount(r.bucket, r.dir, r.write).await?))
}

pub(super) async fn remove(State(store): State<Store>, Json(r): Json<Request>) -> Reply {
    store.remove_mount(r.dir.clone()).await?;
    Ok(Json(json!({"dir":r.dir})))
}
