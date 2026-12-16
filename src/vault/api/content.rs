//! Serve one contiguous range without reading the rest of the blob.
use super::{ApiError, Params, Store};
use crate::vault::peer::{Target, Transfer};
use anyhow::Result;
use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::Response,
};
use std::time::{Duration, UNIX_EPOCH};
fn range(value: &str, size: u64) -> Option<(u64, u64)> {
    let (first, last) = value.strip_prefix("bytes=")?.split_once('-')?;
    if first.is_empty() {
        let count = last.parse::<u64>().ok()?.min(size);
        return (count > 0).then_some((size - count, count));
    }
    let start = first.parse::<u64>().ok()?;
    if start >= size {
        return None;
    }
    let end = if last.is_empty() {
        size - 1
    } else {
        last.parse::<u64>().ok()?.min(size - 1)
    };
    if end < start {
        return None;
    }
    Some((start, end - start + 1))
}

pub(super) async fn get(
    State(store): State<Store>,
    Path(bucket): Path<String>,
    Query(p): Query<Params>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let (bucket, obj, rev) = store
        .run(move |s| {
            let b = s.bucket(&bucket)?;
            let (obj, rev) = s.content(&b, &p.reference, &p.blob)?;
            Ok((b.id, obj, rev))
        })
        .await?;
    let etag = format!("\"{}\"", rev.blob);
    let modified = UNIX_EPOCH + Duration::from_secs(rev.ts.max(0) as u64 / 1_000_000_000);
    let header = |name| headers.get(name).and_then(|h| h.to_str().ok());
    let mut response = Response::builder()
        .header(header::ETAG, &etag)
        .header(header::LAST_MODIFIED, httpdate::fmt_http_date(modified))
        .header(header::ACCEPT_RANGES, "bytes")
        .header("x-vault-object", obj.id)
        .header("x-vault-name", obj.name.v.as_bytes());
    let unchanged = if let Some(tags) = header(header::IF_NONE_MATCH) {
        tags.split(',')
            .map(str::trim)
            .any(|t| t == "*" || t.trim_start_matches("W/") == etag)
    } else {
        header(header::IF_MODIFIED_SINCE)
            .and_then(|t| httpdate::parse_http_date(t).ok())
            .is_some_and(|at| at >= modified)
    };
    if unchanged {
        return Ok(response
            .status(StatusCode::NOT_MODIFIED)
            .body(Body::empty())?);
    }
    let mut transfer = Transfer::new(store, Target::new(bucket, &rev, false))?;
    let size = transfer.size().await?;
    let validator = header(header::IF_RANGE)
        .is_none_or(|t| t == etag || httpdate::parse_http_date(t).is_ok_and(|at| at == modified));
    let (start, len) = if let Some(spec) = header(header::RANGE).filter(|_| validator) {
        let Some((start, n)) = range(spec, size) else {
            return Ok(response
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(header::CONTENT_RANGE, format!("bytes */{size}"))
                .body(Body::empty())?);
        };
        response = response.status(StatusCode::PARTIAL_CONTENT).header(
            header::CONTENT_RANGE,
            format!("bytes {start}-{}/{size}", start + n - 1),
        );
        (start, n)
    } else {
        (0, size)
    };
    Ok(response
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, len)
        .body(transfer.body(start, len).await?)?)
}

#[cfg(test)]
mod tests {
    use super::range;
    #[test]
    fn ranges_clamp_and_reject_unsatisfiable_requests() {
        assert_eq!(range("bytes=2-10", 5), Some((2, 3)));
        assert_eq!(range("bytes=2-", 5), Some((2, 3)));
        assert_eq!(range("bytes=-2", 5), Some((3, 2)));
        for bad in ["bytes=-0", "bytes=5-", "bytes=3-1", "bytes=0-2,4-5"] {
            assert_eq!(range(bad, 5), None);
        }
        assert_eq!(range("bytes=0-", 0), None);
    }
}
