//! IPFS HTTP API client for media upload and retrieval.
//!
//! Interfaces with a local Kubo node via the HTTP API (spec 04-ipfs.md).
//! Supports upload (with pinning), retrieval by CID, and pin management.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use bytes::Bytes;
use serde::Deserialize;
use tracing::{debug, info, warn};

use crate::config::IpfsConfig;

/// How long a cached availability result is trusted before the next
/// `is_available()` call re-probes Kubo. Keeps the hot `/api/v1/health`
/// path cheap while still reflecting a daemon that just went up or down.
const AVAILABILITY_TTL_MS: u64 = 15_000;

/// Short timeout for liveness probes (`/api/v0/id`). The shared HTTP
/// client defaults to 120s so slow uploads don't abort, but a liveness
/// probe against a dead or blackholed daemon must fail fast — otherwise
/// `/api/v1/health` (which clients poll) could stall for minutes.
const HEALTH_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Allowed MIME types for media uploads (spec 04-ipfs.md section 3.1).
const ALLOWED_MIME_PREFIXES: &[&str] = &[
    "image/",
    "video/",
    "audio/",
    "application/pdf",
    "text/plain",
];

/// Maximum bytes to read from a stat-shaped IPFS response (files/stat,
/// object/stat). Real Kubo responses are ~200 bytes JSON; this is
/// generous headroom while still protecting against a hostile or
/// corrupted daemon streaming gigabytes into our lightweight probes.
const MAX_STAT_RESPONSE_BYTES: usize = 8 * 1024;

/// Read a `reqwest::Response` body into a `Vec<u8>` with an
/// INCREMENTAL size cap. The cap is enforced as bytes accumulate
/// rather than after the full body is buffered — important because
/// a `Content-Length`-less chunked-transfer response can otherwise
/// stream unbounded data into the post-buffer length check before
/// any limit fires.
///
/// Used by the stat-shaped endpoints (`get_size`, `exists_local`)
/// where we always expect a tiny response and any large body is a
/// signal that something is wrong with the upstream Kubo.
///
/// Returns `Err` if the response declares a `Content-Length` larger
/// than `max_bytes`, OR if accumulated bytes exceed `max_bytes`
/// during the streamed read, OR on transport-level read failures.
async fn read_body_capped(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    // Cheap pre-check: reject early when the server declares an
    // oversize Content-Length. Saves the streaming round-trip when
    // the server is honest about its body size.
    if let Some(declared) = resp.content_length() {
        if declared > max_bytes as u64 {
            anyhow::bail!(
                "response too large: declared {} bytes (max {})",
                declared,
                max_bytes
            );
        }
    }
    let mut resp = resp;
    let mut buf: Vec<u8> = Vec::with_capacity(max_bytes.min(8 * 1024));
    while let Some(chunk) = resp
        .chunk()
        .await
        .context("reading body chunk")?
    {
        if buf.len() + chunk.len() > max_bytes {
            anyhow::bail!(
                "response exceeded {} bytes during streamed read",
                max_bytes
            );
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// IPFS client for the Ogmara L2 node.
#[derive(Clone)]
pub struct IpfsClient {
    /// Base URL for the IPFS HTTP API (e.g., "http://127.0.0.1:5001").
    api_url: String,
    /// Maximum upload size in bytes.
    max_upload_bytes: u64,
    /// HTTP client.
    http: reqwest::Client,
    /// Last known media-backend liveness, refreshed lazily by
    /// [`IpfsClient::is_available`]. Seeded optimistically to `true`;
    /// the first call (with `availability_checked_ms == 0`) forces a
    /// real probe. Shared via `Arc` so clones (the client is `Clone`
    /// and stored in `AppState`) observe the same cached state.
    available: Arc<AtomicBool>,
    /// Unix-ms timestamp of the last availability probe (0 = never).
    availability_checked_ms: Arc<AtomicU64>,
}

/// Response from IPFS `add` endpoint.
#[derive(Debug, Deserialize)]
struct IpfsAddResponse {
    #[serde(rename = "Hash")]
    hash: String,
}

/// Result of a successful media upload.
#[derive(Debug, Clone)]
pub struct UploadResult {
    /// IPFS CID (CIDv1 base32).
    pub cid: String,
    /// File size in bytes.
    pub size: u64,
    /// Detected MIME type.
    pub mime_type: String,
}

impl IpfsClient {
    /// Create a new IPFS client from configuration.
    pub fn new(config: &IpfsConfig) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(120)) // uploads can be slow
            .build()
            .context("creating IPFS HTTP client")?;

        Ok(Self {
            api_url: config.api_url.clone(),
            max_upload_bytes: config.max_upload_size_mb.saturating_mul(1024 * 1024),
            http,
            available: Arc::new(AtomicBool::new(true)),
            availability_checked_ms: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Check if the IPFS node is reachable. Uses a short timeout
    /// ([`HEALTH_PROBE_TIMEOUT`]) so a dead daemon fails fast instead of
    /// inheriting the 120s upload timeout.
    pub async fn health_check(&self) -> Result<bool> {
        let url = format!("{}/api/v0/id", self.api_url);
        match self.http.post(&url).timeout(HEALTH_PROBE_TIMEOUT).send().await {
            Ok(resp) => Ok(resp.status().is_success()),
            Err(_) => Ok(false),
        }
    }

    /// Cheap, cached media-backend liveness signal.
    ///
    /// Re-probes Kubo via [`IpfsClient::health_check`] at most once per
    /// [`AVAILABILITY_TTL_MS`]; otherwise returns the last known state.
    /// Used by `/api/v1/health` to advertise the `media_uploads`
    /// capability (so clients can disable the upload UI and explain
    /// why) and by the upload handler to return a precise
    /// "backend offline" error instead of a generic 500.
    ///
    /// Concurrent stale callers don't stampede: the timestamp is bumped
    /// *before* the probe, so in-flight callers read the fresh stamp and
    /// return the previous cached value rather than each firing a probe.
    pub async fn is_available(&self) -> bool {
        let now = now_ms();
        let last = self.availability_checked_ms.load(Ordering::Relaxed);
        if now.saturating_sub(last) < AVAILABILITY_TTL_MS {
            return self.available.load(Ordering::Relaxed);
        }
        self.availability_checked_ms.store(now, Ordering::Relaxed);
        let ok = self.health_check().await.unwrap_or(false);
        self.available.store(ok, Ordering::Relaxed);
        ok
    }

    /// Upload a file to IPFS with automatic pinning.
    ///
    /// Validates file size and MIME type before uploading.
    pub async fn upload(
        &self,
        data: Vec<u8>,
        filename: Option<String>,
        mime_type: &str,
    ) -> Result<UploadResult> {
        self.upload_inner(data, filename, mime_type, false).await
    }

    /// Upload an **opaque encrypted blob** (P5 / spec 04 §9.4).
    ///
    /// Identical to [`upload`](Self::upload) but bypasses the MIME allowlist —
    /// E2E-encrypted media is `application/octet-stream` ciphertext and would
    /// otherwise be rejected. The size cap and pinning are unchanged; the stored
    /// content type is forced to `application/octet-stream` so the node never
    /// pretends to know what the ciphertext is. The node holds no `file_key` and
    /// cannot decrypt the blob.
    pub async fn upload_encrypted(
        &self,
        data: Vec<u8>,
        filename: Option<String>,
    ) -> Result<UploadResult> {
        // Filename is dropped for encrypted uploads — it could leak the real name.
        let _ = filename;
        self.upload_inner(data, None, "application/octet-stream", true)
            .await
    }

    async fn upload_inner(
        &self,
        data: Vec<u8>,
        filename: Option<String>,
        mime_type: &str,
        encrypted: bool,
    ) -> Result<UploadResult> {
        // Validate file size
        if data.len() as u64 > self.max_upload_bytes {
            anyhow::bail!(
                "file too large: {} bytes (max: {} bytes)",
                data.len(),
                self.max_upload_bytes
            );
        }

        // Validate MIME type. Encrypted blobs are opaque octet-streams (spec 04
        // §9.4) and are exempt from the allowlist — the size cap still applies.
        if !encrypted && !is_allowed_mime(mime_type) {
            anyhow::bail!("MIME type not allowed: {}", mime_type);
        }

        let size = data.len() as u64;

        // Upload to IPFS with pinning
        let url = format!("{}/api/v0/add?pin=true&cid-version=1", self.api_url);

        let part = reqwest::multipart::Part::bytes(data)
            .file_name(filename.unwrap_or_else(|| "upload".to_string()));

        let form = reqwest::multipart::Form::new().part("file", part);

        let resp: IpfsAddResponse = self
            .http
            .post(&url)
            .multipart(form)
            .send()
            .await
            .context("uploading to IPFS")?
            .json()
            .await
            .context("parsing IPFS add response")?;

        info!(cid = %resp.hash, size, "File uploaded to IPFS");

        Ok(UploadResult {
            cid: resp.hash,
            size,
            mime_type: mime_type.to_string(),
        })
    }

    /// Retrieve content from IPFS by CID.
    ///
    /// Returns the raw bytes, bounded by `max_upload_bytes` to prevent
    /// memory exhaustion. The IPFS node will fetch from the network
    /// if the content is not cached locally.
    pub async fn get(&self, cid: &str) -> Result<Bytes> {
        validate_cid(cid)?;

        let url = format!("{}/api/v0/cat?arg={}", self.api_url, cid);

        let resp = self
            .http
            .post(&url)
            .send()
            .await
            .context("fetching from IPFS")?;

        // audit 2026-06-07 (W19): bound the body during the streamed read.
        // `resp.bytes()` buffers the WHOLE response before any post-check
        // fires, so a chunked (Content-Length-less) response from a hostile
        // or buggy Kubo could OOM the node. `read_body_capped` rejects an
        // oversize declared Content-Length early and aborts mid-stream the
        // moment the accumulated body exceeds `max_upload_bytes`.
        let max = self.max_upload_bytes as usize;
        let bytes = Bytes::from(read_body_capped(resp, max).await?);

        debug!(cid = %cid, bytes = bytes.len(), "Retrieved from IPFS");

        // Return reference-counted `Bytes` instead of `Vec<u8>` so that
        // callers (chiefly the media handler's LRU cache) can clone and
        // slice the body without copying the underlying buffer.
        Ok(bytes)
    }

    /// Fetch a byte range of an IPFS object without loading the whole
    /// blob into memory. Used by the media handler when the requested
    /// range is smaller than the cache threshold (large videos), so we
    /// never buffer megabytes we won't serve.
    ///
    /// Uses Kubo's `/api/v0/cat?offset=&length=` parameters. Both are
    /// in bytes; `length` capped server-side at the file size minus
    /// `offset`. Returns the raw range as `Bytes` (zero-copy share).
    pub async fn get_range(&self, cid: &str, offset: u64, length: u64) -> Result<Bytes> {
        validate_cid(cid)?;

        // Refuse ranges larger than max_upload_bytes — same defense as
        // `get()` but applied to the requested slice. An attacker who
        // requests `length = u64::MAX` should not be able to coerce us
        // into a multi-GB allocation; cap it here.
        if length > self.max_upload_bytes {
            anyhow::bail!(
                "IPFS range too large: {} bytes (max: {})",
                length,
                self.max_upload_bytes
            );
        }

        let url = format!(
            "{}/api/v0/cat?arg={}&offset={}&length={}",
            self.api_url, cid, offset, length
        );

        let resp = self
            .http
            .post(&url)
            .send()
            .await
            .context("fetching IPFS range")?;

        // audit 2026-06-07 (W19): stream-bounded read — see `get()`. A daemon
        // that ignores `offset/length` and returns the whole (possibly
        // chunked) blob can't OOM us: the read aborts past `max_upload_bytes`.
        let max = self.max_upload_bytes as usize;
        let bytes = Bytes::from(read_body_capped(resp, max).await?);

        debug!(
            cid = %cid,
            offset = offset,
            length = length,
            actual = bytes.len(),
            "Retrieved IPFS range"
        );

        Ok(bytes)
    }

    /// Like [`get_range`](Self::get_range), but the answer is read by the
    /// caller, piece by piece, for at most `timeout`. It may be longer or
    /// shorter than `length` if IPFS misbehaves. `local_only` keeps IPFS from
    /// fetching missing blocks from its network.
    pub async fn open_range(
        &self,
        cid: &str,
        offset: u64,
        length: u64,
        local_only: bool,
        timeout: Duration,
    ) -> Result<reqwest::Response> {
        validate_cid(cid)?;
        let url = format!(
            "{}/api/v0/cat?arg={}&offset={}&length={}&offline={}",
            self.api_url, cid, offset, length, local_only
        );
        self.http
            .post(&url)
            .timeout(timeout)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .context("opening IPFS range")
    }

    /// Get the actual file size of an IPFS object in bytes without
    /// fetching its content. Used by the media handler for Range
    /// bounds validation and `Content-Range: bytes start-end/<total>`.
    ///
    /// Uses Kubo's `/api/v0/files/stat?arg=/ipfs/<cid>` endpoint and
    /// returns the `Size` field — the ACTUAL file size, not the
    /// `CumulativeSize` from `object/stat` (which over-counts DAG
    /// framing on chunked uploads and produces wrong `Content-Range`
    /// totals).
    ///
    /// The `&offline=true` parameter restricts the lookup to the local
    /// blockstore. Without it, an attacker could spam queries for
    /// random CIDs and force the Kubo daemon into expensive DHT walks
    /// (audit security finding W-3). Callers that DO want network
    /// resolution (e.g. unconditional gateway-style fetch) use
    /// `get()` directly, which falls back to the network as needed.
    pub async fn get_size(&self, cid: &str) -> Result<u64> {
        validate_cid(cid)?;

        let url = format!(
            "{}/api/v0/files/stat?arg=/ipfs/{}&offline=true",
            self.api_url, cid
        );

        let resp = self
            .http
            .post(&url)
            .send()
            .await
            .context("fetching IPFS files/stat")?;

        // Stream-read with an INCREMENTAL cap. The v0.39 code buffered
        // the full body and then checked size — fine when Kubo declares
        // Content-Length, but a chunked-transfer response with no
        // Content-Length could stream gigabytes before the post-buffer
        // check fired (audit security warning W-2). `read_body_capped`
        // aborts the read as soon as accumulated bytes exceed the cap.
        let body = read_body_capped(resp, MAX_STAT_RESPONSE_BYTES)
            .await
            .context("reading IPFS stat body")?;

        let val: serde_json::Value = serde_json::from_slice(&body)
            .context("parsing IPFS files/stat response")?;

        // `Size` is the actual file size in bytes (not `CumulativeSize`).
        let size = val["Size"]
            .as_u64()
            .context("files/stat returned no Size")?;

        Ok(size)
    }

    /// Check whether the given CID is present in the LOCAL blockstore
    /// without triggering a DHT walk or remote fetch. Used by the
    /// media handler's `If-None-Match` 304 short-circuit so an
    /// attacker can't weaponize the existence probe into a network-
    /// amplification vector.
    ///
    /// Returns `Ok(true)` when the object resolves locally,
    /// `Ok(false)` when it doesn't, and `Err` only on transport-level
    /// failures (Kubo unreachable, etc.). A "not found" response is
    /// not treated as an error — it's the expected answer for an
    /// unknown CID.
    ///
    /// **Behavior across Kubo versions** (v0.40 audit hardening):
    /// Kubo has historically signalled "not local" in two ways:
    ///   * HTTP 500 + error JSON  (current convention)
    ///   * HTTP 200 + `{"Error": "..."}` body (older builds, and a
    ///     plausible future regression — Kubo's HTTP API has flipped
    ///     between these before)
    ///
    /// We treat BOTH as "not local" to make the probe stable across
    /// Kubo upgrades. A successful response with no `Error` key is
    /// the only path that reports the CID as local.
    ///
    /// Exposed for the peer-fallback streaming path
    /// ([`crate::api::media_fallback::fetch_one`]) which streams the
    /// peer's response body and aborts mid-stream once this cap is
    /// reached. Defense-in-depth against a hostile peer streaming an
    /// oversized body to exhaust requester memory before
    /// [`Self::add_and_verify_cid`] gets to reject it.
    pub fn max_upload_bytes(&self) -> u64 {
        self.max_upload_bytes
    }

    /// Add untrusted bytes received from a peer to the local Kubo,
    /// pin them, and verify the returned CID matches `expected_cid`.
    /// Used by the v0.46.7 media peer-fallback path
    /// ([`crate::api::media_fallback`]).
    ///
    /// **Security property.** Content-addressed verification: a peer
    /// cannot substitute a different file for the requested CID
    /// because Kubo's `add` computes the CID from the bytes; a
    /// mismatch is hard-rejected by this function. The pin side
    /// effect is desired — once verified, subsequent local lookups
    /// hit and no further fallback is needed.
    ///
    /// **On CID mismatch, we explicitly unpin** (Security Audit final
    /// pre-mainnet W4). Kubo's `add?pin=true` already pins the blob
    /// before this function can see the mismatch, and — despite an
    /// earlier version of this comment claiming otherwise — Kubo's
    /// background GC never reclaims pinned objects. Without the unpin,
    /// every mismatch (e.g. a registered peer winning the `select_ok`
    /// race with valid-but-wrong media) permanently grew the pinset —
    /// an unbounded-storage DoS vector. The unpin is best-effort: its
    /// own failure is logged but never masks the mismatch error itself.
    ///
    /// **CID version handling.** Kubo's `add` defaults to CIDv0 for
    /// dag-pb leaves and CIDv1 with `cid-version=1`. We invoke with
    /// the version that matches the expected CID's prefix (`Qm...`
    /// → v0; everything else → v1) so the comparison is direct
    /// string-equality. If the expected CID format is exotic we
    /// fall back to v1 (the multibase prefix space is well-defined
    /// for v1).
    pub async fn add_and_verify_cid(
        &self,
        expected_cid: &str,
        data: Vec<u8>,
    ) -> Result<()> {
        validate_cid(expected_cid)?;
        if data.len() as u64 > self.max_upload_bytes {
            anyhow::bail!(
                "peer-fallback bytes exceed max_upload_bytes: {} > {}",
                data.len(),
                self.max_upload_bytes
            );
        }
        // Pick CID version matching the expected form. CIDv0 is the
        // legacy base58 form starting with "Qm"; everything else is
        // CIDv1 (multibase-prefixed).
        let cid_version = if expected_cid.starts_with("Qm") { 0 } else { 1 };
        let url = format!(
            "{}/api/v0/add?pin=true&cid-version={}",
            self.api_url, cid_version
        );

        let part = reqwest::multipart::Part::bytes(data).file_name("peer-fallback");
        let form = reqwest::multipart::Form::new().part("file", part);

        let resp: IpfsAddResponse = self
            .http
            .post(&url)
            .multipart(form)
            .send()
            .await
            .context("peer-fallback add to IPFS")?
            .json()
            .await
            .context("parsing IPFS add response for peer-fallback")?;

        if resp.hash != expected_cid {
            // Security Audit final pre-mainnet W4: Kubo's `add?pin=true`
            // already pinned the wrong-content blob before we could see
            // the mismatch. The doc comment above USED to say "Background
            // GC will reclaim them" — false, Kubo GC never reclaims
            // pinned objects, so every mismatch (a registered peer
            // winning the `select_ok` race with valid-but-wrong media)
            // permanently grew the pinset. Undo the pin explicitly.
            // Best-effort: if `unpin` itself fails, the mismatch error
            // (the actually important one — it's what tells the caller
            // this content is unusable) must still be returned, not
            // masked by a secondary cleanup failure.
            if let Err(e) = self.unpin(&resp.hash).await {
                warn!(
                    cid = %resp.hash,
                    error = %e,
                    "peer-fallback: failed to unpin mismatched-CID content — pinset may grow"
                );
            }
            anyhow::bail!(
                "peer-fallback CID mismatch: peer delivered content for CID {} \
                 but caller asked for {}",
                resp.hash,
                expected_cid
            );
        }
        Ok(())
    }

    pub async fn exists_local(&self, cid: &str) -> Result<bool> {
        validate_cid(cid)?;

        let url = format!(
            "{}/api/v0/files/stat?arg=/ipfs/{}&offline=true",
            self.api_url, cid
        );

        let resp = self
            .http
            .post(&url)
            .send()
            .await
            .context("checking IPFS local existence")?;

        // Non-success status → not local. The most common case is
        // Kubo's "block not found locally" returned as 500.
        if !resp.status().is_success() {
            return Ok(false);
        }

        // 2xx body — parse to disambiguate between a real
        // local-stat response and the older `200 + {"Error":...}`
        // convention. Bounded INCREMENTAL read protects against a
        // hostile chunked-transfer body that could otherwise stream
        // gigabytes before a post-buffer check (audit security W-2).
        let body = match read_body_capped(resp, MAX_STAT_RESPONSE_BYTES).await {
            Ok(b) => b,
            Err(e) => {
                // Body too large or read error → conservative answer.
                // Logging at debug — this is expected in some failure
                // modes and isn't an action item for the operator.
                debug!(cid = %cid, error = %e, "exists_local body read failed");
                return Ok(false);
            }
        };
        let val: serde_json::Value =
            match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(_) => {
                    // Unparseable success body — Kubo is misbehaving.
                    // Conservative answer: not local.
                    return Ok(false);
                }
            };
        // Treat any `Error` key (string or nested object) as
        // "not local", regardless of HTTP status.
        if !val["Error"].is_null() {
            return Ok(false);
        }
        Ok(true)
    }

    /// Pin a CID on the local IPFS node.
    pub async fn pin(&self, cid: &str) -> Result<()> {
        validate_cid(cid)?;
        let url = format!("{}/api/v0/pin/add?arg={}", self.api_url, cid);

        let resp = self
            .http
            .post(&url)
            .send()
            .await
            .context("pinning on IPFS")?;

        // Kubo signals pin failure (e.g. "context deadline exceeded", unreachable
        // CID) via a non-2xx status. The previous code returned Ok(()) on ANY
        // response, so callers treated failures as success — fixed here.
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            // audit 2026-06-07 (W16): char-boundary-safe truncation.
            anyhow::bail!(
                "pin/add HTTP {}: {}",
                status,
                crate::util::truncate_str(&body, 200)
            );
        }

        debug!(cid = %cid, "Pinned on IPFS");
        Ok(())
    }

    /// Online variant of [`get_size`] — resolves the CID over the IPFS network
    /// (DHT + bitswap) to read its declared size. Used to enforce a size cap
    /// BEFORE pinning unknown remote content: the UnixFS size is part of the
    /// content-addressed DAG, so a CID can't understate it, and this fetches
    /// only the DAG root/structure (not all leaf data), so it's far cheaper
    /// than a full fetch. Reserve for callers that have already missed the
    /// local blockstore and are about to fetch from the network anyway.
    pub async fn size_online(&self, cid: &str) -> Result<u64> {
        validate_cid(cid)?;
        let url = format!("{}/api/v0/files/stat?arg=/ipfs/{}", self.api_url, cid);

        let resp = self
            .http
            .post(&url)
            .send()
            .await
            .context("fetching IPFS files/stat (online)")?;
        if !resp.status().is_success() {
            anyhow::bail!("files/stat (online) HTTP {}", resp.status());
        }
        let body = read_body_capped(resp, MAX_STAT_RESPONSE_BYTES)
            .await
            .context("reading IPFS stat body")?;
        let val: serde_json::Value = serde_json::from_slice(&body)
            .context("parsing IPFS files/stat response")?;
        val["Size"]
            .as_u64()
            .context("files/stat returned no Size")
    }

    /// Unpin a CID from the local IPFS node.
    pub async fn unpin(&self, cid: &str) -> Result<()> {
        validate_cid(cid)?;
        let url = format!("{}/api/v0/pin/rm?arg={}", self.api_url, cid);

        let resp = self
            .http
            .post(&url)
            .send()
            .await
            .context("unpinning from IPFS")?;

        // Security Audit follow-up (W4, l2-node 0.103.0): mirror `pin()`'s
        // status check — Kubo signals pin/rm failure (already-unpinned
        // races, disk contention, etc.) via a non-2xx status, and
        // `reqwest::send()` alone does NOT treat that as an `Err`. Without
        // this check, `unpin()` always returned `Ok(())` regardless of
        // whether Kubo actually removed the pin, which meant
        // `add_and_verify_cid`'s mismatch-cleanup `warn!` on a failed
        // unpin would almost never fire — the exact silent-failure
        // pattern `pin()` already had to fix once before (see its own
        // comment above).
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            anyhow::bail!(
                "pin/rm HTTP {}: {}",
                status,
                crate::util::truncate_str(&body, 200)
            );
        }

        debug!(cid = %cid, "Unpinned from IPFS");
        Ok(())
    }

    /// Get IPFS repo statistics (total size and pinned object count).
    ///
    /// Used by the metrics collector for dashboard stats (spec 10-dashboard.md §6.1).
    pub async fn repo_stat(&self) -> Result<(u64, u64)> {
        // Get repo size
        let url = format!("{}/api/v0/repo/stat", self.api_url);
        let resp: serde_json::Value = self
            .http
            .post(&url)
            .send()
            .await
            .context("fetching IPFS repo stat")?
            .json()
            .await
            .context("parsing IPFS repo stat response")?;

        let repo_size = resp["RepoSize"].as_u64().unwrap_or(0);
        let num_objects = resp["NumObjects"].as_u64().unwrap_or(0);

        Ok((repo_size, num_objects))
    }
}

/// Check if a MIME type is in the allowlist.
fn is_allowed_mime(mime_type: &str) -> bool {
    ALLOWED_MIME_PREFIXES
        .iter()
        .any(|prefix| mime_type.starts_with(prefix))
}

/// Validate a CID string format to prevent injection.
///
/// Accepts CIDv0 (Qm...) and CIDv1 (bafy...) formats.
/// Only allows alphanumeric characters and safe base-encoding chars.
fn validate_cid(cid: &str) -> Result<()> {
    if cid.is_empty() || cid.len() > 128 {
        anyhow::bail!("invalid CID length: {}", cid.len());
    }
    // CIDs are base-encoded and should only contain safe characters
    for ch in cid.chars() {
        if !ch.is_ascii_alphanumeric() {
            anyhow::bail!("invalid character in CID: {:?}", ch);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_allowed_mime_types() {
        assert!(is_allowed_mime("image/png"));
        assert!(is_allowed_mime("image/jpeg"));
        assert!(is_allowed_mime("video/mp4"));
        assert!(is_allowed_mime("audio/mpeg"));
        assert!(is_allowed_mime("application/pdf"));
        assert!(is_allowed_mime("text/plain"));

        assert!(!is_allowed_mime("application/javascript"));
        assert!(!is_allowed_mime("application/x-executable"));
        assert!(!is_allowed_mime("application/zip"));
        assert!(!is_allowed_mime("text/html"));
    }

    /// E2E-encrypted media (P5 / spec 04 §9.4) is opaque `application/octet-stream`
    /// ciphertext, which the allowlist deliberately rejects — hence the dedicated
    /// `upload_encrypted` path that bypasses the MIME check. This guards against a
    /// future allowlist edit silently letting arbitrary octet-streams through the
    /// normal (non-encrypted) upload path.
    #[test]
    fn test_octet_stream_rejected_by_allowlist() {
        assert!(!is_allowed_mime("application/octet-stream"));
    }
}
