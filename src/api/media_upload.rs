//! `POST /api/v1/media/upload`: receiving a file and handing it to IPFS.
//!
//! The largest file is the operator's `ipfs.max_upload_size_mb`; clients read
//! it from `/api/v1/health` (`max_upload_bytes`). The route has a body limit
//! of its own ([`body_limit`]), all other routes keep `MAX_REQUEST_BYTES`.
//!
//! A file is held in memory until IPFS has it, so uploads are bounded together:
//! every MiB that arrives takes a slot of [`UploadBudget`], and one network
//! (/24 or /64) has only a few uploads at a time. Slow clients take slots only
//! for what they have sent, and are cut off after [`IDLE_TIMEOUT`] of silence
//! or [`TOTAL_TIMEOUT`].
//!
//! The multipart reader keeps everything it can't place yet, and searches all of
//! it again whenever something arrives, with a pattern as long as the boundary.
//! So a body may have only [`MAX_OUTSIDE_FILE_BYTES`] outside the file, where a
//! small piece counts as [`MIN_PIECE_BYTES`], and the boundary must be short. Else
//! a client could keep a CPU core busy with single bytes.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Extension, FromRequest, Multipart, Request};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures::StreamExt;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::auth::AuthUser;
use super::media_limiter::{PerIpSemaphore, RejectReason};
use super::routes::resolve_client_ip;
use super::state::AppState;
use crate::ipfs::client::IpfsClient;

const MIB: u64 = 1024 * 1024;

/// Room for the multipart headers and the `encrypted` field around the file.
const FORM_OVERHEAD_BYTES: u64 = 64 * 1024;
/// Smallest memory budget for all running uploads together.
const MIN_BUDGET_BYTES: u64 = 256 * MIB;
/// Longest wait for the next part of the body.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest time for a whole body: 50 MiB at about 0.5 Mbit/s.
const TOTAL_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// Most data outside the file: headers, the `encrypted` field, unknown fields.
/// Generous, as the pieces up to the file's headers count in full (up to three),
/// and hyper hands out pieces of up to about 400 KiB.
const MAX_OUTSIDE_FILE_BYTES: u64 = 2 * MIB;
/// What a piece outside the file counts at least, as each costs a search.
const MIN_PIECE_BYTES: u64 = 4096;
/// Longest `Content-Type` header, which holds the boundary (at most 70
/// characters, RFC 2046).
const MAX_CONTENT_TYPE_BYTES: usize = 256;
/// Longest `encrypted` value that is read.
const MAX_FLAG_BYTES: usize = 16;

/// Largest request body of the upload route for files up to `max_file` bytes.
pub fn body_limit(max_file: u64) -> usize {
    usize::try_from(max_file.saturating_add(FORM_OVERHEAD_BYTES)).unwrap_or(usize::MAX)
}

/// Limits shared by all running uploads.
pub struct UploadBudget {
    /// One slot per MiB of received data.
    memory: Arc<Semaphore>,
    /// Uploads at a time per network. Its global part is unused (unlimited).
    pub per_ip: Arc<PerIpSemaphore>,
}

impl UploadBudget {
    /// Budget for files up to `max_file` bytes: at least two of them fit, and
    /// one network can't use up the room for the last one.
    pub fn new(max_file: u64, per_ip_uploads: usize, max_tracked_ips: usize) -> Self {
        let bytes = MIN_BUDGET_BYTES.max((body_limit(max_file) as u64).saturating_mul(2));
        let slots = usize::try_from(bytes.div_ceil(MIB)).unwrap_or(usize::MAX);
        let fitting = usize::try_from(bytes / body_limit(max_file) as u64).unwrap_or(usize::MAX);
        let per_ip_uploads = per_ip_uploads.min(fitting.saturating_sub(1)).max(1);
        Self {
            memory: Arc::new(Semaphore::new(slots.min(Semaphore::MAX_PERMITS))),
            per_ip: PerIpSemaphore::new(Semaphore::MAX_PERMITS, per_ip_uploads, max_tracked_ips),
        }
    }
}

/// Why the body was cut off. The multipart reader hides the cause of a stream
/// error, so it is kept beside the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
enum Cutoff {
    #[error("no memory left for uploads")]
    Busy,
    #[error("upload too slow")]
    Timeout,
    #[error("too much data outside the file")]
    Malformed,
}

/// What one upload holds, for as long as its data is in memory.
#[derive(Default)]
struct Held {
    slots: Option<OwnedSemaphorePermit>,
    received: u64,
    /// Set by [`read_form`] while it reads the file.
    in_file: bool,
    outside_file: u64,
    cutoff: Option<Cutoff>,
}

/// `body`, taking memory slots and watching the clock while it is read.
fn metered(body: Body, memory: Arc<Semaphore>, held: Arc<Mutex<Held>>) -> Body {
    let deadline = tokio::time::Instant::now() + TOTAL_TIMEOUT;
    let stream = futures::stream::unfold(Some(body.into_data_stream()), move |state| {
        let (memory, held) = (memory.clone(), held.clone());
        async move {
            let mut stream = state?;
            // The multipart reader takes all it can get before it looks at any
            // of it. A pause after each piece makes it look, so that `in_file`
            // is right when the next one is counted.
            tokio::task::yield_now().await;
            let wait = deadline.min(tokio::time::Instant::now() + IDLE_TIMEOUT);
            let cutoff = match tokio::time::timeout_at(wait, stream.next()).await {
                Ok(None) => return None,
                Ok(Some(Err(e))) => return Some((Err(axum::BoxError::from(e)), None)),
                Ok(Some(Ok(chunk))) => match take_slots(&memory, &held, &chunk) {
                    Ok(()) => return Some((Ok(chunk), Some(stream))),
                    Err(c) => c,
                },
                Err(_) => Cutoff::Timeout,
            };
            held.lock().unwrap_or_else(|p| p.into_inner()).cutoff = Some(cutoff);
            Some((Err(cutoff.into()), None))
        }
    });
    Body::from_stream(stream)
}

/// Take the slots for `chunk`. Never waits: uploads that wait for each other
/// while holding memory would block for good.
fn take_slots(memory: &Arc<Semaphore>, held: &Mutex<Held>, chunk: &Bytes) -> Result<(), Cutoff> {
    let mut held = held.lock().unwrap_or_else(|p| p.into_inner());
    if !held.in_file {
        held.outside_file += (chunk.len() as u64).max(MIN_PIECE_BYTES);
        if held.outside_file > MAX_OUTSIDE_FILE_BYTES {
            return Err(Cutoff::Malformed);
        }
    }
    held.received += chunk.len() as u64;
    let have = held.slots.as_ref().map_or(0, |s| s.num_permits() as u64);
    let missing = held.received.div_ceil(MIB).saturating_sub(have);
    if missing == 0 {
        return Ok(());
    }
    let missing = u32::try_from(missing).map_err(|_| Cutoff::Busy)?;
    let more = memory.clone().try_acquire_many_owned(missing).map_err(|_| Cutoff::Busy)?;
    match held.slots.as_mut() {
        Some(slots) => slots.merge(more),
        None => held.slots = Some(more),
    }
    Ok(())
}

/// The parts of the upload form.
struct Form {
    data: Vec<u8>,
    filename: Option<String>,
    content_type: String,
    encrypted: bool,
}

/// Read the form. The file is the field `file`, or the first unknown field;
/// `encrypted` (`1`/`true`/`yes`) marks an opaque end-to-end encrypted blob
/// (spec 04 §9.4). The order of the fields does not matter.
async fn read_form(mut multipart: Multipart, max_file: u64, held: &Mutex<Held>) -> Result<Form, Response> {
    let in_file = |on: bool| held.lock().unwrap_or_else(|p| p.into_inner()).in_file = on;
    let bad = |e: axum::extract::multipart::MultipartError| {
        if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
            return too_large(max_file);
        }
        tracing::warn!(error = %e, "multipart parse error");
        (StatusCode::BAD_REQUEST, "invalid multipart data").into_response()
    };
    let mut file: Option<(Vec<u8>, Option<String>, String)> = None;
    let mut encrypted = false;
    while let Some(mut field) = multipart.next_field().await.map_err(bad)? {
        if field.name() == Some("encrypted") {
            let mut value = Vec::new();
            while let Some(chunk) = field.chunk().await.map_err(bad)? {
                if value.len() + chunk.len() > MAX_FLAG_BYTES {
                    return Err((StatusCode::BAD_REQUEST, "invalid encrypted field").into_response());
                }
                value.extend_from_slice(&chunk);
            }
            encrypted = matches!(value.trim_ascii(), b"1" | b"true" | b"yes");
        } else if file.is_none() {
            let filename = field.file_name().map(str::to_string);
            let content_type = field.content_type().unwrap_or("application/octet-stream").to_string();
            let mut data = Vec::new();
            in_file(true);
            while let Some(chunk) = field.chunk().await.map_err(bad)? {
                if (data.len() + chunk.len()) as u64 > max_file {
                    return Err(too_large(max_file));
                }
                data.extend_from_slice(&chunk);
            }
            in_file(false);
            file = Some((data, filename, content_type));
        }
        // Further fields are skipped.
    }
    let Some((data, filename, content_type)) = file else {
        return Err((StatusCode::BAD_REQUEST, "no file in request").into_response());
    };
    Ok(Form { data, filename, content_type, encrypted })
}

fn too_large(max_file: u64) -> Response {
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        format!("file too large: this node accepts up to {max_file} bytes"),
    )
        .into_response()
}

fn retry_later(status: StatusCode, secs: u32, text: &'static str) -> Response {
    (status, [(header::RETRY_AFTER, secs.to_string())], text).into_response()
}

/// Receive the form within all limits. The returned [`Held`] keeps the memory
/// slots; drop it when the data is gone.
async fn receive(
    req: Request,
    budget: &UploadBudget,
    max_file: u64,
) -> Result<(Form, Arc<Mutex<Held>>), Response> {
    let announced = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
    if announced.is_some_and(|n| n > body_limit(max_file) as u64) {
        return Err(too_large(max_file));
    }
    if req.headers().get(header::CONTENT_TYPE).is_some_and(|v| v.len() > MAX_CONTENT_TYPE_BYTES) {
        return Err((StatusCode::BAD_REQUEST, "invalid multipart data").into_response());
    }
    let held = Arc::new(Mutex::new(Held::default()));
    let req = req.map(|body| metered(body, budget.memory.clone(), held.clone()));
    let multipart = match Multipart::from_request(req, &()).await {
        Ok(m) => m,
        Err(e) => return Err(e.into_response()),
    };
    match read_form(multipart, max_file, &held).await {
        Ok(form) => Ok((form, held)),
        Err(resp) => {
            let cutoff = held.lock().unwrap_or_else(|p| p.into_inner()).cutoff;
            Err(match cutoff {
                Some(Cutoff::Busy) => retry_later(
                    StatusCode::SERVICE_UNAVAILABLE,
                    30,
                    "too many uploads on this node at the moment; retry shortly",
                ),
                Some(Cutoff::Malformed) => (StatusCode::BAD_REQUEST, "invalid multipart data").into_response(),
                Some(Cutoff::Timeout) => (StatusCode::REQUEST_TIMEOUT, "upload too slow").into_response(),
                None => resp,
            })
        }
    }
}

/// POST /api/v1/media/upload — upload a file to IPFS (authenticated).
pub async fn upload_media(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    req: Request,
) -> Response {
    let Some(ipfs) = &state.ipfs else {
        return (StatusCode::SERVICE_UNAVAILABLE, "IPFS not configured").into_response();
    };

    let client_ip = resolve_client_ip(peer, &headers, &state.trusted_proxies);
    let _slot = match state.upload_budget.per_ip.acquire(client_ip).await {
        Ok(p) => p,
        Err(RejectReason::PerIpExceeded) => {
            return retry_later(
                StatusCode::TOO_MANY_REQUESTS,
                5,
                "too many uploads at a time from this network; retry shortly",
            )
        }
        Err(RejectReason::CapacityExceeded) => {
            return retry_later(StatusCode::SERVICE_UNAVAILABLE, 300, "media subsystem at capacity; retry shortly")
        }
        Err(RejectReason::Shutdown) => {
            return (StatusCode::SERVICE_UNAVAILABLE, "shutting down").into_response()
        }
    };

    let (form, _held) = match receive(req, &state.upload_budget, ipfs.max_upload_bytes()).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    store(ipfs, form, &auth_user.address).await
}

/// Hand the file to IPFS and build the answer.
async fn store(ipfs: &IpfsClient, form: Form, user: &str) -> Response {
    let upload = if form.encrypted {
        ipfs.upload_encrypted(form.data, form.filename).await
    } else {
        ipfs.upload(form.data, form.filename, &form.content_type).await
    };
    match upload {
        Ok(result) => {
            tracing::info!(cid = %result.cid, user = %user, size = result.size, "Media uploaded");
            Json(serde_json::json!({
                "cid": result.cid,
                "size": result.size,
                "mime_type": result.mime_type,
            }))
            .into_response()
        }
        Err(e) => {
            tracing::error!(user = %user, error = %e, "IPFS upload failed");
            // "Storage offline" (IPFS configured but not running, e.g. a
            // text-only node) gets a 503 that tells the client to switch nodes.
            // The CACHED `is_available()` (≤15 s old) is used on purpose: a
            // fresh probe per failed upload would let a client trigger 5 s
            // probes against a dead IPFS at will (security audit, 0.48.7).
            if !ipfs.is_available().await {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "media uploads unavailable on this node (storage backend offline) — switch to a node with media support",
                )
                    .into_response();
            }
            (StatusCode::INTERNAL_SERVER_ERROR, "upload failed").into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::DefaultBodyLimit;
    use axum::routing::post;
    use axum::Router;
    use tower::ServiceExt;

    const BOUNDARY: &str = "XBOUNDARYX";

    /// The route as `build_router` nests it: own limit inside the general one.
    fn app(max_file: u64, budget: Arc<UploadBudget>) -> Router {
        let handler = move |req: Request| {
            let budget = budget.clone();
            async move {
                match receive(req, &budget, max_file).await {
                    Ok((f, held)) => {
                        let slots = held.lock().unwrap().slots.as_ref().map_or(0, |s| s.num_permits());
                        format!("{} {} {slots}", f.data.len(), f.encrypted).into_response()
                    }
                    Err(r) => r,
                }
            }
        };
        Router::new()
            .route("/up", post(handler).layer(DefaultBodyLimit::max(body_limit(max_file))))
            .route("/other", post(|b: Bytes| async move { b.len().to_string() }))
            .layer(DefaultBodyLimit::max(crate::api::MAX_REQUEST_BYTES))
    }

    fn budget(max_file: u64) -> Arc<UploadBudget> {
        Arc::new(UploadBudget::new(max_file, 4, 100))
    }

    fn form(size: usize, flag_first: bool) -> Vec<u8> {
        let flag = format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"encrypted\"\r\n\r\n1\r\n");
        let mut out = Vec::new();
        if flag_first {
            out.extend_from_slice(flag.as_bytes());
        }
        out.extend_from_slice(
            format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a\"\r\n\r\n").as_bytes(),
        );
        out.resize(out.len() + size, 7);
        out.extend_from_slice(b"\r\n");
        if !flag_first {
            out.extend_from_slice(flag.as_bytes());
        }
        out.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
        out
    }

    async fn send(app: &Router, path: &str, body: Body, length: Option<usize>) -> (StatusCode, String) {
        let mut b = Request::post(path)
            .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={BOUNDARY}"));
        if let Some(n) = length {
            b = b.header(header::CONTENT_LENGTH, n);
        }
        let res = app.clone().oneshot(b.body(body).unwrap()).await.unwrap();
        let status = res.status();
        let text = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
        (status, String::from_utf8_lossy(&text).into_owned())
    }

    /// In pieces of 64 KiB and without a length, as a chunked request.
    fn chunked(data: Vec<u8>) -> Body {
        let parts: Vec<_> = data.chunks(65536).map(|c| Ok::<_, std::io::Error>(Bytes::copy_from_slice(c))).collect();
        Body::from_stream(futures::stream::iter(parts))
    }

    /// Until 0.165.0 the general limit of 10 MiB overrode the operator's setting.
    #[tokio::test]
    async fn the_operators_limit_decides_not_the_general_one() {
        let max = 20 * MIB;
        let app = app(max, budget(max));
        for flag_first in [true, false] {
            let (status, text) = send(&app, "/up", chunked(form(max as usize, flag_first)), None).await;
            assert_eq!((status, text.as_str()), (StatusCode::OK, "20971520 true 21"));
        }
        let (status, _) = send(&app, "/other", Body::from(vec![0; 11 * MIB as usize]), None).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "other routes keep the general limit");
    }

    #[tokio::test]
    async fn oversize_files_get_413_with_the_limit() {
        let max = MIB;
        let budget = budget(max);
        let app = app(max, budget.clone());
        let free = budget.memory.available_permits();
        // One byte over, far over, and announced as far over.
        for (size, length) in [(MIB as usize + 1, None), (3 * MIB as usize, None), (10, Some(3 * MIB as usize))] {
            let (status, text) = send(&app, "/up", chunked(form(size, true)), length).await;
            assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{size}");
            assert!(text.contains("1048576"), "{text}");
        }
        assert_eq!(budget.memory.available_permits(), free, "all slots are back");
    }

    #[tokio::test]
    async fn uploads_beyond_the_memory_budget_are_turned_away() {
        let max = MIB;
        let budget = budget(max);
        let app = app(max, budget.clone());
        let all = budget.memory.available_permits();
        let rest = budget.memory.clone().try_acquire_many_owned(all as u32).unwrap();
        let (status, _) = send(&app, "/up", chunked(form(1000, true)), None).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        drop(rest);
        let (status, _) = send(&app, "/up", chunked(form(1000, true)), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(budget.memory.available_permits(), all);
    }

    #[tokio::test(start_paused = true)]
    async fn silent_and_endless_uploads_are_cut_off() {
        let max = 50 * MIB;
        let budget = budget(max);
        let app = app(max, budget.clone());
        let all = budget.memory.available_permits();
        let start = form(1000, true)[..500].to_vec();

        let silent = futures::stream::iter([Ok::<_, std::io::Error>(Bytes::from(start.clone()))])
            .chain(futures::stream::pending());
        let t = tokio::time::Instant::now();
        let (status, _) = send(&app, "/up", Body::from_stream(silent), None).await;
        assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
        assert!(t.elapsed() < IDLE_TIMEOUT * 2);

        let drip = futures::stream::iter([Ok::<_, std::io::Error>(Bytes::from(start))]).chain(
            futures::stream::repeat(()).then(|_| async {
                tokio::time::sleep(Duration::from_secs(20)).await;
                Ok(Bytes::from_static(b"x"))
            }),
        );
        let t = tokio::time::Instant::now();
        let (status, _) = send(&app, "/up", Body::from_stream(drip), None).await;
        assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
        assert!(t.elapsed() <= TOTAL_TIMEOUT + Duration::from_secs(1));
        assert_eq!(budget.memory.available_permits(), all);
    }

    #[tokio::test]
    async fn the_flag_field_and_missing_files_are_checked() {
        let app = app(MIB, budget(MIB));
        let long = format!(
            "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"encrypted\"\r\n\r\n{}\r\n--{BOUNDARY}--\r\n",
            "1".repeat(100)
        );
        assert_eq!(send(&app, "/up", Body::from(long), None).await.0, StatusCode::BAD_REQUEST);
        let none = format!("--{BOUNDARY}--\r\n");
        assert_eq!(send(&app, "/up", Body::from(none), None).await.0, StatusCode::BAD_REQUEST);
    }

    /// Without a boundary the multipart reader would keep and search it all.
    #[tokio::test]
    async fn data_outside_the_file_is_limited() {
        let max = 50 * MIB;
        let budget = budget(max);
        let app = app(max, budget.clone());
        let all = budget.memory.available_permits();
        let headers = format!("--{BOUNDARY}\r\nX: ").into_bytes();
        let after = form(1000, true); // closed form, then more fields' worth of data
        for start in [Vec::new(), headers, after[..after.len() - 4].to_vec()] {
            let read = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let count = read.clone();
            let junk = futures::stream::iter([Ok::<_, std::io::Error>(Bytes::from(start))]).chain(
                futures::stream::repeat(Bytes::from(vec![b'a'; 65536])).take(700).map(move |b| {
                    count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    Ok(b)
                }),
            );
            let (status, _) = send(&app, "/up", Body::from_stream(junk), None).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(read.load(std::sync::atomic::Ordering::Relaxed) <= 34, "cut off after about 2 MiB");
        }
        assert_eq!(budget.memory.available_permits(), all);
    }

    /// Each small piece costs a search of all that was kept.
    #[tokio::test]
    async fn many_small_pieces_outside_the_file_are_limited() {
        let app = app(50 * MIB, budget(50 * MIB));
        let read = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let count = read.clone();
        let drip = futures::stream::iter([Ok::<_, std::io::Error>(Bytes::from(vec![b'a'; 500_000]))]).chain(
            futures::stream::repeat(Bytes::from_static(b"-")).take(100_000).map(move |b| {
                count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(b)
            }),
        );
        let (status, _) = send(&app, "/up", Body::from_stream(drip), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(read.load(std::sync::atomic::Ordering::Relaxed) <= 512);
    }

    #[tokio::test]
    async fn long_boundaries_are_refused() {
        let app = app(MIB, budget(MIB));
        let req = Request::post("/up")
            .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={}", "b".repeat(300)))
            .body(Body::from("x"))
            .unwrap();
        assert_eq!(app.oneshot(req).await.unwrap().status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn one_network_cannot_take_all_the_memory() {
        let ip: std::net::IpAddr = "203.0.113.7".parse().unwrap();
        for (max, uploads) in [(50, 4), (64, 2), (1024, 1)] {
            let b = UploadBudget::new(max * MIB, 4, 100);
            let mut slots = Vec::new();
            while let Ok(s) = b.per_ip.acquire(ip).await {
                slots.push(s);
            }
            assert_eq!(slots.len(), uploads, "{max} MiB");
        }
    }

    #[test]
    fn budget_fits_two_of_the_largest_files() {
        assert_eq!(UploadBudget::new(50 * MIB, 4, 1).memory.available_permits(), 256);
        assert_eq!(UploadBudget::new(1024 * MIB, 4, 1).memory.available_permits(), 2049);
    }
}
