//! Taking the rest of a refused upload off the wire.
//!
//! The server closes a connection when an answer goes out before the request has
//! arrived completely. A web server in front of the node is still sending then,
//! sees a broken connection and tells the client "502 Bad Gateway" instead of
//! "file too large" or "too many uploads". So [`drain_refused`] reads the rest of
//! a refused upload and throws it away, piece by piece, before the answer goes out.
//!
//! This also runs for clients that are not logged in, so it is bounded in size,
//! time and number. Beyond that the connection is closed as before.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, BodyDataStream, Bytes};
use axum::extract::Request;
use axum::http::header;
use axum::middleware::Next;
use axum::response::Response;
use futures::{Stream, StreamExt};
use tokio::sync::Semaphore;

/// Most bytes read for nothing per upload.
const MAX_BYTES: u64 = 128 * 1024 * 1024;
/// Longest time per upload.
const TOTAL_TIMEOUT: Duration = Duration::from_secs(60);
/// Longest wait for the next piece.
const IDLE_TIMEOUT: Duration = Duration::from_secs(5);
/// Refused uploads read at the same time.
static RUNNING: Semaphore = Semaphore::const_new(32);

/// Gets the body back from the handler, and whether any of it was asked for;
/// stays empty if it was read to its end.
type Slot = Arc<Mutex<Option<(BodyDataStream, bool)>>>;

/// A request body that returns to `slot` when the handler drops it unfinished.
struct Lent {
    body: Option<BodyDataStream>,
    polled: bool,
    slot: Slot,
}

impl Stream for Lent {
    type Item = Result<Bytes, axum::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.polled = true;
        let Some(body) = self.body.as_mut() else { return Poll::Ready(None) };
        let item = std::task::ready!(body.poll_next_unpin(cx));
        if !matches!(item, Some(Ok(_))) {
            self.body = None;
        }
        Poll::Ready(item)
    }
}

impl Drop for Lent {
    fn drop(&mut self) {
        *self.slot.lock().unwrap_or_else(|p| p.into_inner()) = self.body.take().map(|b| (b, self.polled));
    }
}

/// Middleware for the upload route, outside the login check so that its refusals
/// arrive too.
pub async fn drain_refused(req: Request, next: Next) -> Response {
    let announced = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
    // Such a client waits for a go-ahead, which reading the body would give.
    let waits = req.headers().contains_key(header::EXPECT);
    let slot = Slot::default();
    let lent = slot.clone();
    let response = next
        .run(req.map(|body| Body::from_stream(Lent {
            body: Some(body.into_data_stream()),
            polled: false,
            slot: lent,
        })))
        .await;
    // Too much to read: end it now instead of after MAX_BYTES.
    if response.status().is_success() || announced.is_some_and(|n| n > MAX_BYTES) {
        return response;
    }
    let rest = slot.lock().unwrap_or_else(|p| p.into_inner()).take();
    let Some((rest, polled)) = rest else { return response };
    if waits && !polled {
        return response;
    }
    if let Ok(_permit) = RUNNING.try_acquire() {
        let _ = tokio::time::timeout(TOTAL_TIMEOUT, drain(rest)).await;
    }
    response
}

async fn drain(mut rest: BodyDataStream) {
    let mut bytes = 0;
    while let Ok(Some(Ok(piece))) = tokio::time::timeout(IDLE_TIMEOUT, rest.next()).await {
        bytes += piece.len() as u64;
        if bytes > MAX_BYTES {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;
    use axum::routing::post;
    use axum::Router;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Send `size` bytes like a web server in front of the node does: all of the
    /// body first, then read the answer.
    async fn send_all_then_read(app: Router, size: usize) -> std::io::Result<String> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let mut conn = tokio::net::TcpStream::connect(addr).await?;
        let head = format!("POST /up HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {size}\r\n\r\n");
        let result = async {
            conn.write_all(head.as_bytes()).await?;
            let piece = vec![7; 65536];
            let mut left = size;
            while left > 0 {
                let n = left.min(piece.len());
                conn.write_all(&piece[..n]).await?;
                left -= n;
            }
            let mut answer = String::new();
            conn.read_to_string(&mut answer).await?;
            Ok(answer)
        }
        .await;
        server.abort();
        result
    }

    fn refusing() -> Router {
        Router::new().route("/up", post(|| async { (StatusCode::PAYLOAD_TOO_LARGE, "file too large") }))
    }

    #[tokio::test]
    async fn a_refusal_reaches_a_client_that_sends_everything_first() {
        let size = 20 * 1024 * 1024;
        let answer = send_all_then_read(refusing().layer(axum::middleware::from_fn(drain_refused)), size).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 413") && answer.ends_with("file too large"), "{answer}");
        // The reason for this module: without it the client can't send its request.
        assert!(send_all_then_read(refusing(), size).await.is_err());
    }

    #[tokio::test]
    async fn a_client_waiting_for_the_go_ahead_is_not_asked_for_the_file() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = refusing().layer(axum::middleware::from_fn(drain_refused));
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
        conn.write_all(b"POST /up HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 9999999\r\n\r\n")
            .await
            .unwrap();
        let mut answer = [0; 12];
        conn.read_exact(&mut answer).await.unwrap();
        server.abort();
        assert_eq!(&answer, b"HTTP/1.1 413");
    }

    /// A refused upload that doesn't end is given up, and one that ends early or was read
    /// by the handler is answered at once.
    #[tokio::test(start_paused = true)]
    async fn the_drain_is_bounded() {
        use tower::ServiceExt;
        let piece = || Ok::<_, std::io::Error>(Bytes::from_static(&[0; 1024]));
        let bodies = [
            (Body::from_stream(futures::stream::iter([piece()]).chain(futures::stream::pending())), IDLE_TIMEOUT),
            (
                Body::from_stream(futures::stream::unfold((), move |_| async move {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    Some((piece(), ()))
                })),
                TOTAL_TIMEOUT,
            ),
            (Body::from("short"), Duration::ZERO),
        ];
        for (body, expected) in bodies {
            let app = refusing().layer(axum::middleware::from_fn(drain_refused));
            let start = tokio::time::Instant::now();
            let res = app.oneshot(Request::post("/up").body(body).unwrap()).await.unwrap();
            assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
            let took = start.elapsed();
            assert!(took >= expected && took < expected + Duration::from_secs(1), "{took:?}");
        }
    }
}
