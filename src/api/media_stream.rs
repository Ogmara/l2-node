//! Answers with large media files, passed on from IPFS as they arrive.
//!
//! Files over `ipfs.media_cache_item_mb` were read into memory for every request
//! until l2-node 0.165.0, and stayed there until the client had taken them, which
//! a slow client could draw out. Now a task holds a few pieces at most, gives up
//! after [`IDLE_TIMEOUT`] without progress, and one network has a limited number
//! of such downloads.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use tokio::sync::{mpsc, Semaphore};

use super::media_limiter::{PerIpSemaphore, RejectReason};
use super::routes::{build_416, detect_content_type, media_content_disposition, parse_byte_range};
use crate::ipfs::client::IpfsClient;

/// Longest time without the client taking, or IPFS giving, a piece. A paused
/// video reaches it; players then ask for the rest when they need it.
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Longest download.
const TOTAL_TIMEOUT: Duration = Duration::from_secs(60 * 60);
/// Longest wait for IPFS to start sending. The request holds one of the few
/// `media_handler_permits` meanwhile.
const OPEN_TIMEOUT: Duration = Duration::from_secs(15);
/// Pieces waiting for the client.
const QUEUE: usize = 2;
/// Downloads per network, as a multiple of `ipfs.media_per_ip_permits`. Players
/// open several at a time, and keep them while a video is paused.
const PER_IP_FACTOR: usize = 4;

/// The limiter for [`serve`]. Only the number per network is limited.
pub fn limiter(per_ip_permits: usize, max_tracked_ips: usize) -> Arc<PerIpSemaphore> {
    PerIpSemaphore::new(Semaphore::MAX_PERMITS, per_ip_permits.saturating_mul(PER_IP_FACTOR), max_tracked_ips)
}

/// What to send.
pub struct Request<'a> {
    pub cid: &'a str,
    pub is_head: bool,
    /// The `Range` header, if it applies. Without it the whole file is sent.
    pub range: Option<&'a str>,
    /// Size of the file.
    pub total: u64,
    pub etag: String,
    pub cache_control: &'static str,
}

/// Answer with the file, or the requested part of it.
pub async fn serve(limiter: &PerIpSemaphore, ipfs: &IpfsClient, client: IpAddr, req: Request<'_>) -> Response {
    let Request { cid, is_head, range, total, etag, cache_control } = req;
    let (status, start, end) = match range {
        None => (StatusCode::OK, 0, total.saturating_sub(1)),
        Some(r) => match parse_byte_range(r, total) {
            Some((start, end)) => (StatusCode::PARTIAL_CONTENT, start, end),
            None => return build_416(total),
        },
    };
    let length = end - start + 1;

    // The type is recognised by the first bytes of the file, whatever part is asked for.
    let head = tokio::time::timeout(OPEN_TIMEOUT, ipfs.get_range(cid, 0, 16.min(total)));
    let content_type = match head.await {
        Ok(Ok(head)) => detect_content_type(&head),
        failed => {
            let error = failed.map_or("no answer".to_string(), |r| r.err().map_or(String::new(), |e| format!("{e:#}")));
            tracing::warn!(cid = %cid, error = %error, "sniff prefix fetch failed");
            return (StatusCode::BAD_GATEWAY, "sniff fetch failed").into_response();
        }
    };
    let disposition = media_content_disposition(&content_type, cid);
    let mut headers = vec![
        (header::CONTENT_TYPE, content_type.to_string()),
        (header::ACCEPT_RANGES, "bytes".to_string()),
        // No `Vary: Range`: it defeats immutable caching (see `serve_from_cached`).
        (header::ETAG, etag),
        (header::CACHE_CONTROL, cache_control.to_string()),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
        (header::CONTENT_DISPOSITION, disposition),
        (header::CONTENT_LENGTH, length.to_string()),
    ];
    if status == StatusCode::PARTIAL_CONTENT {
        headers.push((header::CONTENT_RANGE, format!("bytes {start}-{end}/{total}")));
    }
    let headers = axum::response::AppendHeaders(headers);
    if is_head {
        return (status, headers).into_response();
    }

    let slot = match limiter.acquire(client).await {
        Ok(s) => s,
        Err(RejectReason::PerIpExceeded) => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [(header::RETRY_AFTER, "5")],
                "too many downloads at a time from this network; retry shortly",
            )
                .into_response()
        }
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::RETRY_AFTER, "300")],
                "media subsystem at capacity; retry shortly",
            )
                .into_response()
        }
    };
    // An earlier attempt to fetch the file may have left only its first block
    // here, which is enough for `total`. IPFS then fetches the rest, except for
    // files this node would not have fetched either: they could fill the disk.
    let local_only = total > ipfs.max_upload_bytes();
    let open = ipfs.open_range(cid, start, length, local_only, TOTAL_TIMEOUT);
    let source = match tokio::time::timeout(OPEN_TIMEOUT, open).await {
        Ok(Ok(r)) => r,
        failed => {
            let error = match failed {
                Ok(Err(e)) => format!("{e:#}"),
                _ => "no answer".to_string(),
            };
            tracing::warn!(cid = %cid, error = %error, "IPFS range fetch failed");
            return (StatusCode::BAD_GATEWAY, "range fetch failed").into_response();
        }
    };
    let (tx, rx) = mpsc::channel(QUEUE);
    let cid = cid.to_string();
    tokio::spawn(async move {
        let _slot = slot;
        let work = tokio::time::timeout(TOTAL_TIMEOUT, pass_on(source, length, &tx));
        let error = match work.await {
            Ok(Ok(())) => return,
            Ok(Err(e)) => e,
            Err(_) => "download took too long",
        };
        tracing::debug!(cid = %cid, error, "media download ended early");
    });
    let body = futures::stream::unfold(Some((rx, length)), |state| async move {
        let (mut rx, left) = state?;
        match rx.recv().await {
            Some(piece) => {
                let left = left - piece.len() as u64;
                Some((Ok(piece), Some((rx, left))))
            }
            None if left == 0 => None,
            // Ends the connection, so that nobody takes the part for the file.
            None => Some((Err(std::io::Error::other("media download ended early")), None)),
        }
    });
    (status, headers, Body::from_stream(body)).into_response()
}

/// Pass exactly `length` bytes of `source` on to the client.
async fn pass_on(
    mut source: reqwest::Response,
    length: u64,
    client: &mpsc::Sender<Bytes>,
) -> Result<(), &'static str> {
    let mut left = length;
    while left > 0 {
        let piece = match tokio::time::timeout(IDLE_TIMEOUT, source.chunk()).await {
            Ok(Ok(Some(p))) => p,
            Ok(Ok(None)) => return Err("IPFS sent less than announced"),
            Ok(Err(_)) => return Err("IPFS connection failed"),
            Err(_) => return Err("IPFS too slow"),
        };
        // Never more than announced, whatever IPFS sends.
        let piece = piece.slice(..piece.len().min(usize::try_from(left).unwrap_or(usize::MAX)));
        left -= piece.len() as u64;
        match client.send_timeout(piece, IDLE_TIMEOUT).await {
            Ok(()) => {}
            Err(mpsc::error::SendTimeoutError::Closed(_)) => return Err("client left"),
            Err(mpsc::error::SendTimeoutError::Timeout(_)) => return Err("client too slow"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::Query;
    use axum::routing::post;
    use axum::Router;
    use futures::StreamExt;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    const CID: &str = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";
    const SIZE: u64 = 8 * 1024 * 1024;

    /// An IPFS holding one file of `SIZE` bytes (byte n is n % 251) that sends
    /// `missing` bytes less than asked. Counts what it has handed out.
    async fn ipfs(missing: u64) -> (IpfsClient, Arc<AtomicU64>) {
        ipfs_with(missing, false, 1).await
    }

    /// `only_first_block`: the rest has to come from the IPFS network.
    async fn ipfs_with(missing: u64, only_first_block: bool, limit_mb: u64) -> (IpfsClient, Arc<AtomicU64>) {
        let sent = Arc::new(AtomicU64::new(0));
        let count = sent.clone();
        let cat = move |Query(q): Query<HashMap<String, String>>| {
            let count = count.clone();
            async move {
                let (from, len): (u64, u64) = (q["offset"].parse().unwrap(), q["length"].parse().unwrap());
                if only_first_block && from + len > 262_144 && q.get("offline").is_some_and(|v| v == "true") {
                    return (StatusCode::INTERNAL_SERVER_ERROR, "block was not found locally").into_response();
                }
                let end = from + if len > 16 { len - missing } else { len };
                Body::from_stream(futures::stream::iter((from..end).step_by(65536)).map(move |at| {
                    let piece: Vec<u8> = (at..end.min(at + 65536)).map(|n| (n % 251) as u8).collect();
                    count.fetch_add(piece.len() as u64, Ordering::Relaxed);
                    Ok::<_, std::io::Error>(Bytes::from(piece))
                }))
                .into_response()
            }
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = crate::config::IpfsConfig {
            api_url: format!("http://{}", listener.local_addr().unwrap()),
            max_upload_size_mb: limit_mb, // 1 is smaller than the file: only the pieces are in memory
            ..Default::default()
        };
        tokio::spawn(async move { axum::serve(listener, Router::new().route("/api/v0/cat", post(cat))).await });
        (IpfsClient::new(&config).unwrap(), sent)
    }

    fn request(range: Option<&str>, is_head: bool) -> Request<'_> {
        Request { cid: CID, is_head, range, total: SIZE, etag: "\"e\"".into(), cache_control: "x" }
    }

    fn client() -> IpAddr {
        "203.0.113.7".parse().unwrap()
    }

    fn header_of<'a>(r: &'a Response, name: header::HeaderName) -> &'a str {
        r.headers()[name].to_str().unwrap()
    }

    #[tokio::test]
    async fn sends_whole_files_and_ranges() {
        let (ipfs, sent) = ipfs(0).await;
        let limits = limiter(4, 100);
        let last = format!("bytes {}-{}/{SIZE}", SIZE - 100, SIZE - 1);
        for (range, from, len, content_range) in [
            (None, 0, SIZE, None),
            (Some("bytes=0-"), 0, SIZE, Some(format!("bytes 0-{}/{SIZE}", SIZE - 1))),
            (Some("bytes=100000-299999"), 100_000, 200_000, Some(format!("bytes 100000-299999/{SIZE}"))),
            (Some("bytes=-100"), SIZE - 100, 100, Some(last)),
        ] {
            let res = serve(&limits, &ipfs, client(), request(range, false)).await;
            let status = if range.is_some() { StatusCode::PARTIAL_CONTENT } else { StatusCode::OK };
            assert_eq!(res.status(), status);
            assert_eq!(header_of(&res, header::CONTENT_LENGTH), len.to_string());
            assert_eq!(res.headers().get(header::CONTENT_RANGE).map(|v| v.to_str().unwrap().to_string()), content_range);
            let body = axum::body::to_bytes(res.into_body(), usize::MAX).await.unwrap();
            assert_eq!(body.len() as u64, len);
            assert!(body.iter().enumerate().all(|(i, b)| *b == ((from + i as u64) % 251) as u8));
        }
        let res = serve(&limits, &ipfs, client(), request(Some("bytes=99999999-"), false)).await;
        assert_eq!(res.status(), StatusCode::RANGE_NOT_SATISFIABLE);

        let before = sent.load(Ordering::Relaxed);
        let res = serve(&limits, &ipfs, client(), request(None, true)).await;
        assert_eq!(header_of(&res, header::CONTENT_LENGTH), SIZE.to_string());
        assert_eq!(sent.load(Ordering::Relaxed) - before, 16, "HEAD reads only what tells the type");
    }

    #[tokio::test]
    async fn a_short_answer_from_ipfs_is_an_error_not_a_shorter_file() {
        let (ipfs, _) = ipfs(1000).await;
        let res = serve(&limiter(4, 100), &ipfs, client(), request(None, false)).await;
        assert!(axum::body::to_bytes(res.into_body(), usize::MAX).await.is_err());
    }

    /// After an interrupted fetch, IPFS has the first block but not the rest.
    #[tokio::test]
    async fn incomplete_files_are_completed_unless_they_are_over_the_limit() {
        for (limit_mb, status) in [(50, StatusCode::OK), (1, StatusCode::BAD_GATEWAY)] {
            let (ipfs, _) = ipfs_with(0, true, limit_mb).await;
            let res = serve(&limiter(4, 100), &ipfs, client(), request(None, false)).await;
            assert_eq!(res.status(), status, "limit {limit_mb} MiB");
        }
    }

    /// Clients that don't read cost a slot and a few pieces, not the file.
    #[tokio::test]
    async fn waiting_clients_are_limited_and_free_their_slot() {
        let (ipfs, _) = ipfs(0).await;
        let limits = limiter(1, 100);
        let mut open = Vec::new();
        for _ in 0..PER_IP_FACTOR {
            let res = serve(&limits, &ipfs, client(), request(None, false)).await;
            assert_eq!(res.status(), StatusCode::OK);
            open.push(res);
        }
        let res = serve(&limits, &ipfs, client(), request(None, false)).await;
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        let other = "198.51.100.1".parse().unwrap();
        assert_eq!(serve(&limits, &ipfs, other, request(None, false)).await.status(), StatusCode::OK);

        drop(open);
        for _ in 0..200 {
            if serve(&limits, &ipfs, client(), request(None, false)).await.status() == StatusCode::OK {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("slots of clients that left are not free again");
    }

    #[tokio::test]
    async fn a_client_that_stops_reading_is_given_up() {
        let (ipfs, sent) = ipfs(0).await;
        let source = ipfs.open_range(CID, 0, SIZE, true, TOTAL_TIMEOUT).await.unwrap();
        let (tx, _rx) = mpsc::channel(QUEUE);
        tokio::time::pause();
        assert_eq!(pass_on(source, SIZE, &tx).await, Err("client too slow"));
        assert!(sent.load(Ordering::Relaxed) <= SIZE);
    }
}
