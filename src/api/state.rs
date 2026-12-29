//! Shared application state for the API layer.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use bytes::Bytes;
use moka::future::Cache;
use tokio::sync::{broadcast, mpsc, oneshot};

use super::media_limiter::PerIpSemaphore;
use super::media_upload::UploadBudget;

use crate::ipfs::client::IpfsClient;
use crate::trusted_proxies::TrustedProxies;
use crate::messages::router::MessageRouter;
use crate::metrics::counters::NetworkCounters;
use crate::metrics::ring_buffer::RingBuffer;
use crate::metrics::MetricsSnapshot;
use crate::notifications::alerts::SharedAlertHistory;
use crate::notifications::engine::NotificationEngine;
use crate::pow::PowManager;
use crate::storage::identity::IdentityResolver;
use crate::storage::rocks::Storage;

/// Which bootstrap tier produced a connected peer's dial chain *this
/// session*. Set when libp2p Identify completes for the peer. The
/// session-time property has no persisted byte — peers are not "from
/// the book" until they actually connect on a subsequent startup,
/// even if `PEER_DIRECTORY` holds an entry.
///
/// Spec 13 §4.1 / §8: drives the dashboard Network-tab peer-source
/// breakdown column and the `bootstrap-candidates` REST response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DiscoverySource {
    /// Tier 1 — peer was in `PEER_DIRECTORY` at startup (persisted
    /// from a prior session) and connected on this startup.
    Book,
    /// Tier 2 — peer was in `[network] bootstrap_nodes` config and
    /// connected from that dial.
    Config,
    /// Tier 3 — peer was added by sc_discovery (§4.3) this session.
    Sc,
    /// Tier 4 — peer was learned at runtime: Kademlia DHT, mDNS,
    /// peer-exchange, or accepted as an inbound dial.
    Runtime,
}

/// Info about a connected Ogmara peer (from libp2p Identify).
#[derive(Debug, Clone)]
pub struct ConnectedPeerInfo {
    /// Agent version string (e.g. "ogmara-node/0.21.0").
    pub agent_version: String,
    /// Which bootstrap tier produced this peer's dial chain this
    /// session (spec 13 §4.1). Set on Identify::Received.
    pub source: DiscoverySource,
    /// libp2p PeerId in base58 (`12D3KooW...`). Stored alongside the
    /// Ogmara `node_id` (which keys this map) so consumers like
    /// `/api/v1/network/nodes` can return both encodings, letting the
    /// website dedup presence-gossip rows (keyed by libp2p PeerId)
    /// against peer-list rows (keyed by Ogmara `node_id`). Both forms
    /// derive from the same libp2p public key — the binding is known
    /// at Identify time, this just persists it.
    pub peer_id: String,
}

// --- Media handler tunables (v0.39, config-driven in v0.40) ----------------
//
// These caps shape the memory footprint of `/api/v1/media/:cid`. The
// rationale is documented in CHANGELOG v0.39.0 — short version: the
// pre-0.39 handler buffered the full IPFS blob on every request with
// no concurrency cap, which made the endpoint a candidate DoS vector
// under sustained load (200 concurrent clients × 50 MB ≈ 10 GB RSS).
//
// `cache_total_bytes` bounds the moka LRU's total weight; entries are
// evicted least-recently-used when adding pushes over the cap.
// `cache_item_bytes` skips caching files larger than this (large
// videos are streamed from IPFS each time — the content-addressed
// property means Apache + browser caches still help on repeated
// viewers, and a single video doesn't push out hundreds of small
// thumbnails).
//
// `handler_permits` caps concurrent media handlers; further requests
// queue on the semaphore. Combined with the per-fetch
// `max_upload_bytes`, peak transient RSS is bounded at
// permits × max_upload. With defaults (32 × 50 MB = 1.6 GB) this is
// comfortably below a single-node OOM threshold.

/// Default total bytes the media LRU is allowed to hold across all
/// entries (used when no `IpfsConfig::media_cache_total_mb` is set).
pub const DEFAULT_MEDIA_CACHE_TOTAL_BYTES: u64 = 256 * 1024 * 1024;

/// Default per-item cache cap.
pub const DEFAULT_MEDIA_CACHE_ITEM_BYTES: usize = 16 * 1024 * 1024;

/// Default concurrent media handler permits.
pub const DEFAULT_MEDIA_HANDLER_PERMITS: usize = 32;

/// Default per-IP concurrent media handler permits.
pub const DEFAULT_MEDIA_PER_IP_PERMITS: usize = 4;

/// Default hard cap on distinct IP buckets tracked by the per-IP
/// limiter (v0.42). 65,536 entries at ~150 bytes apiece ≈ 10 MiB
/// of resident DashMap state under worst-case fill — comfortable for
/// any deployment that already provisioned enough RAM for the media
/// cache. The cap engages only under adversarial /24 rotation; honest
/// nodes typically sit well under 1,000 distinct buckets.
pub const DEFAULT_MEDIA_MAX_TRACKED_IPS: usize = 65_536;

/// Runtime values for media-handler resource caps. Built from
/// `IpfsConfig` at node startup and passed into `AppState`; tests use
/// `MediaTuning::default()` to get the documented defaults without
/// dragging `IpfsConfig` into the test surface.
#[derive(Debug, Clone, Copy)]
pub struct MediaTuning {
    /// Total LRU weight in bytes.
    pub cache_total_bytes: u64,
    /// Per-item cache cap in bytes.
    pub cache_item_bytes: usize,
    /// Concurrent media handler permits (global cap).
    pub handler_permits: usize,
    /// Per-IP sub-cap on the global permits (v0.41). One client IP
    /// can hold at most this many permits at once. Caps the
    /// single-IP DoS surface that the v0.39 audit flagged.
    pub per_ip_permits: usize,
    /// Hard cap on the per-IP limiter's tracking map (v0.42). Bounds
    /// memory growth under an adversarial /24-rotation flood that
    /// would otherwise inflate the DashMap between the 5-minute
    /// background sweeps.
    pub max_tracked_ips: usize,
}

impl Default for MediaTuning {
    fn default() -> Self {
        Self {
            cache_total_bytes: DEFAULT_MEDIA_CACHE_TOTAL_BYTES,
            cache_item_bytes: DEFAULT_MEDIA_CACHE_ITEM_BYTES,
            handler_permits: DEFAULT_MEDIA_HANDLER_PERMITS,
            per_ip_permits: DEFAULT_MEDIA_PER_IP_PERMITS,
            max_tracked_ips: DEFAULT_MEDIA_MAX_TRACKED_IPS,
        }
    }
}

/// One cached media body + its sniffed Content-Type. Caching the type
/// alongside the bytes avoids re-running `detect_content_type` on
/// every cache hit AND avoids a second IPFS round-trip in the
/// stream-range path (where the requested range may not start at byte
/// 0 — without a cached type we'd otherwise have to fetch a 16-byte
/// prefix just to sniff). The `Bytes` is reference-counted so cloning
/// is O(1).
///
/// `last_modified` records when the entry was first cached. Used to
/// emit `Last-Modified` on responses and to match `If-Range`
/// HTTP-date validators (v0.42). CIDs are immutable so semantically
/// the value is "when this node first observed the content"; on cache
/// eviction + re-fetch the value updates, which means a client that
/// got `Last-Modified: T1` from a previous request and tries to
/// resume with `If-Range: T1` after eviction will see no match and
/// fall back to a fresh 200 — correct per RFC 7233 §3.2.
#[derive(Clone)]
pub struct CachedMedia {
    pub bytes: Bytes,
    pub content_type: String,
    pub last_modified: std::time::SystemTime,
}

/// Who may receive a `WsOutbound` broadcast frame. The WS broadcast channel
/// fans out to ALL connected clients, so any participant-private payload (a DM)
/// MUST carry a `Wallets` audience; the per-connection forward loop drops a
/// frame whose audience doesn't include that connection's authenticated wallet.
#[derive(Clone, Debug)]
pub enum WsAudience {
    /// Deliver to every connected client (e.g. public-channel messages).
    Everyone,
    /// Deliver only to connections authenticated as one of these wallets.
    Wallets(Vec<String>),
}

impl WsAudience {
    /// Whether a connection authenticated as `wallet` should receive this frame.
    /// An unauthenticated (public) WS passes the empty string, so it only ever
    /// receives `Everyone` frames — never a DM.
    pub fn allows(&self, wallet: &str) -> bool {
        match self {
            WsAudience::Everyone => true,
            WsAudience::Wallets(wallets) => wallets.iter().any(|w| w == wallet),
        }
    }
}

/// A single WS broadcast frame: the JSON payload plus its delivery audience.
/// Wrapped in `Arc` on the channel so fan-out to N receivers is a cheap
/// refcount bump rather than N string clones.
#[derive(Clone, Debug)]
pub struct WsOutbound {
    pub audience: WsAudience,
    pub json: String,
}

/// Gate for the identity-sync pulls an EMPTY `GET /users/{a}/enc-keys`
/// result may trigger (l2-node 0.151.0, G1). The route is unauthenticated,
/// so two bounds apply before anything reaches the network task:
///
/// * a per-wallet dedup: a wallet admitted in the last [`Self::DEDUP_TTL`]
///   is not admitted again (and costs no budget) — the network task's own
///   per-session dedup (`identity_sync_triggered`) then also applies;
/// * a node-wide budget of [`Self::BUDGET_PER_WINDOW`] pulls per
///   [`Self::WINDOW`], so a flood of distinct (even well-formed) addresses
///   is capped at that many P2P pulls per window, each racing at most
///   `identity_sync::FANOUT` peers.
///
/// The dedup map is bounded ([`Self::MAX_TRACKED`], oldest evicted first —
/// an evicted wallet merely becomes admissible again, still under budget).
#[derive(Debug, Default)]
pub struct EncKeysPullGate {
    window_start: Option<Instant>,
    used: usize,
    recent: HashMap<String, Instant>,
    order: std::collections::VecDeque<String>,
}

impl EncKeysPullGate {
    /// Pulls admitted per window, node-wide.
    pub const BUDGET_PER_WINDOW: usize = 20;
    /// Budget window.
    pub const WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
    /// A wallet admitted within this long is not admitted again.
    pub const DEDUP_TTL: std::time::Duration = std::time::Duration::from_secs(600);
    /// Max wallets remembered for the dedup.
    pub const MAX_TRACKED: usize = 10_000;

    /// `true` if a pull for `wallet` may be sent now (and records it).
    /// Dedup is checked before the budget, so repeats of one wallet never
    /// spend it.
    pub fn try_admit(&mut self, wallet: &str, now: Instant) -> bool {
        if self
            .window_start
            .is_none_or(|t| now.saturating_duration_since(t) >= Self::WINDOW)
        {
            self.window_start = Some(now);
            self.used = 0;
        }
        if let Some(&at) = self.recent.get(wallet) {
            if now.saturating_duration_since(at) < Self::DEDUP_TTL {
                return false;
            }
        }
        if self.used >= Self::BUDGET_PER_WINDOW {
            return false;
        }
        self.used += 1;
        if self.recent.insert(wallet.to_string(), now).is_none() {
            self.order.push_back(wallet.to_string());
            while self.recent.len() > Self::MAX_TRACKED {
                match self.order.pop_front() {
                    Some(old) => {
                        self.recent.remove(&old);
                    }
                    None => break,
                }
            }
        }
        true
    }
}

/// Shared state accessible to all API handlers.
pub struct AppState {
    /// Persistent storage.
    pub storage: Storage,
    /// Message router for processing incoming envelopes.
    pub router: MessageRouter,
    /// Node ID.
    pub node_id: String,
    /// When the node started.
    pub started_at: Instant,
    /// Connected peer count (shared with the network layer).
    peers: Arc<AtomicU32>,
    /// Broadcast channel for forwarding messages to WebSocket clients. Each
    /// frame carries a [`WsAudience`] so participant-private payloads (DMs) are
    /// delivered only to the relevant wallets' connections.
    pub ws_broadcast: broadcast::Sender<Arc<WsOutbound>>,
    /// Klever network name ("testnet" or "mainnet"), derived from config.
    pub klever_network: String,
    /// Klever node RPC URL (e.g. https://node.testnet.klever.org). Used
    /// by admin handlers that need to make SC view calls — the node
    /// itself anchors via the same URL but holds it inside
    /// `StateAnchorer`, not in `AppState`.
    pub klever_node_url: String,
    /// Shared `reqwest::Client` for outbound Klever VM view calls from
    /// admin handlers. One pooled client across all handlers — avoids
    /// the per-request TLS-pool reallocation that the v0.43.0 code
    /// audit flagged. 15s timeout matches the rest of the codebase.
    pub klever_view_http: reqwest::Client,
    /// Ogmara KApp smart contract address (from config).
    pub contract_address: String,
    /// The node's address on Klever (klv1...): its anchoring wallet, or its
    /// identity address when anchoring is off.
    pub node_address: String,
    /// IPFS client for media upload/retrieval (None if IPFS not configured).
    pub ipfs: Option<IpfsClient>,
    /// Device-to-wallet identity resolver (cached lookups).
    pub identity: IdentityResolver,
    /// Public URL where this node's API is reachable (from config).
    pub public_url: Option<String>,
    /// Notification engine for mention detection and push delivery.
    /// `None` if push gateway is not configured.
    pub notification_engine: Option<Arc<NotificationEngine>>,
    /// Channel to trigger an immediate state anchor from the admin API.
    /// `None` if anchoring is not enabled.
    pub anchor_trigger: Option<mpsc::Sender<oneshot::Sender<Result<String, String>>>>,
    /// Channel to submit an arbitrary governance SC-invoke `call_data`
    /// string for server-side signing by the anchoring task's wallet
    /// (governance-dashboard-plan.md Phase 6). `None` if anchoring is
    /// not enabled (no signing key is loaded in that case). See
    /// `chain::anchoring::GovernanceSubmitRequest`.
    pub governance_submit: Option<crate::chain::anchoring::GovernanceSubmitSender>,
    /// The klv1... address that anchors and signs governance TXs: that of
    /// the env/config `wallet_key`, or the node identity key if unset. The
    /// same as `node_address` when set. `None` if anchoring is not enabled,
    /// so that nothing is offered that would need a signature.
    pub anchor_wallet_address: Option<String>,
    /// Proves that this node and its separate anchor wallet belong together
    /// (spec 12 §4.5). `None` when the identity key anchors or anchoring is
    /// off. Holds the identity key, never the wallet's.
    pub anchor_wallet_link: Option<Arc<crate::crypto::anchor_link::AnchorWalletLink>>,
    /// Channel to publish messages to GossipSub via the network layer.
    /// Carries a [`crate::network::GossipPublish`] (topic + bytes +
    /// optional outcome responder, l2-node 0.48.4).
    pub gossip_tx: tokio::sync::mpsc::UnboundedSender<crate::network::GossipPublish>,
    /// Channel asking the network task to lazily pull a wallet's identity
    /// bundle from peers (P-1 identity-sync, l2-node 0.50.0+). Fired when a
    /// wallet is first seen on this node or a device can't be resolved.
    pub identity_sync_tx:
        tokio::sync::mpsc::UnboundedSender<crate::network::IdentitySyncCommand>,
    /// Bounds the identity-sync pulls `GET /users/{a}/enc-keys` may fire
    /// for an empty directory (l2-node 0.151.0, G1). That route needs no
    /// auth, so without this gate a flood of lookups would turn into a flood
    /// of P2P requests (and of `identity_sync_tx` sends — the channel is
    /// unbounded). See [`EncKeysPullGate`].
    pub enc_keys_pull_gate: std::sync::Mutex<EncKeysPullGate>,
    /// Tells the network task to subscribe to a wallet's DM gossip topic so this
    /// node receives that user's cross-node DMs. Sent on each WS connect and
    /// each REST authenticated call, optionally carrying a wallet-signed
    /// dm-sync backfill authorization for this node (audit W5).
    pub dm_subscribe_tx: tokio::sync::mpsc::UnboundedSender<crate::network::DmSubscribeEvent>,
    /// Tells the network task to lazily backfill a private channel's missed
    /// history for a wallet that just federated it here (closes the F2
    /// backfill gap, l2-node 0.138.0+). Fired by `/channels/{id}/federate`,
    /// optionally carrying a wallet-signed private-channel-sync backfill
    /// authorization for this node.
    pub private_channel_sync_tx:
        tokio::sync::mpsc::UnboundedSender<crate::network::PrivateChannelSyncTrigger>,
    /// Tells the network task to subscribe to a channel's gossip topic so this
    /// node receives that channel's cross-node messages/keys (private-channel
    /// federation, F1). Fired by the `/channels/{id}/federate` endpoint. Reuses the
    /// same subscribe path the chain scanner uses for public channels.
    pub channel_subscribe_tx: tokio::sync::mpsc::UnboundedSender<u64>,
    /// Connected Ogmara peers (keyed by node_id), updated by the network layer.
    /// Used by `/api/v1/network/nodes` to include peers that haven't announced yet.
    pub connected_peers: Arc<RwLock<HashMap<String, ConnectedPeerInfo>>>,
    /// Shared network counters for metrics collection (dashboard spec §6.2).
    pub counters: Arc<NetworkCounters>,
    /// Latest metrics snapshot from the MetricsCollector (dashboard spec §6).
    pub metrics_latest: Arc<RwLock<MetricsSnapshot>>,
    /// Metrics history ring buffer (24h at 1-min resolution).
    pub metrics_history: Arc<RwLock<RingBuffer<MetricsSnapshot>>>,
    /// Shared alert history from the AlertEngine (spec 10-dashboard.md §9).
    pub alert_history: SharedAlertHistory,
    /// Snapshot of `[alerts]` config, cloned at startup — drives
    /// `GET /admin/alerts/config` (governance-dashboard-plan.md Phase
    /// 8). Secret fields (`telegram.bot_token`, `discord.webhook_url`,
    /// `ogmara_channel.signing_key_path`) are already
    /// `#[serde(skip_serializing)]` on the underlying config structs,
    /// so serializing this field directly is safe — no hand-built
    /// reshaping needed (or permitted: reshaping by hand risks a
    /// future secret field going unredacted).
    pub alerts_config: crate::config::AlertsConfig,
    /// Bot command discovery bounds (spec 3 §4.1, l2-node 0.127.0).
    pub bots_config: crate::config::BotsConfig,
    /// Channel to request a one-off test dispatch from the running
    /// `AlertEngine` (`POST /admin/alerts/test`). `None` when alerts
    /// are disabled (`[alerts] enabled = false`, no engine running).
    pub alert_test_tx: Option<crate::notifications::alerts::TestAlertSender>,
    /// Hot Topics mesh aggregator (spec 3 §3.9, l2-node 0.124.0+). Shared
    /// with `NetworkService` — `GET /api/v1/news/hot-topics` reads the merged
    /// view the network task folds inbound digests into. `None` only in the
    /// storage-less test constructor.
    pub hot_topics: Option<Arc<crate::network::hot_topics::HotTopicsAggregator>>,
    /// PoW anti-spam manager (None = PoW disabled).
    pub pow: Option<Arc<PowManager>>,
    /// Shared snapshot cache (spec 11-snapshot-sync.md). Populated by the
    /// background cache builder; read by `/admin/snapshot/status`.
    /// Inner option is `None` until the first build completes.
    pub snapshot_cache: crate::network::snapshot::SharedSnapshotCache,
    /// LRU cache of fully-fetched media (body + sniffed content-type),
    /// keyed by CID. Hot media (small thumbnails, frequently-accessed
    /// images) serves from memory; items above
    /// `media_cache_item_bytes` are never inserted and stream-from-IPFS
    /// on every request. Bounded total weight at
    /// `IpfsConfig::media_cache_total_mb` (in `with_broadcast`).
    pub media_cache: Cache<String, CachedMedia>,
    /// Per-IP-bounded semaphore limiting concurrent
    /// `/api/v1/media/:cid` handlers (v0.41). Each request needs one
    /// per-IP slot AND one global slot. Per-IP exhaustion → 429;
    /// global exhaustion → FIFO queue. Closes the single-IP DoS
    /// surface that the v0.39 audit flagged on the global-only design.
    pub media_limiter: Arc<PerIpSemaphore>,
    /// Downloads of large files at a time per network (`media_stream`).
    pub stream_limiter: Arc<PerIpSemaphore>,
    /// Memory and per-network limits of running media uploads.
    pub upload_budget: Arc<UploadBudget>,
    /// Per-item cache cap (bytes). Items above this size are NOT
    /// inserted into `media_cache`; they're streamed from IPFS each
    /// time. Read by `get_media` to decide between full-fetch and
    /// stream-range paths. Set from `IpfsConfig::media_cache_item_mb`.
    pub media_cache_item_bytes: usize,
    /// Trusted-proxy set for client-IP resolution (v0.42). Built
    /// from `api.trusted_proxies` at startup. The per-IP media
    /// limiter and any future trust-the-proxy surface consult this
    /// alongside the implicit loopback trust. Arc'd because handlers
    /// hold cheap clones.
    pub trusted_proxies: Arc<TrustedProxies>,
    /// Consecutive canonicalized heights at which our submitted root
    /// disagreed with the on-chain canonical root (spec 12 §6.1).
    /// Reset to 0 on every match; reaching `anchor_divergence_consecutive`
    /// trips the `anchor_divergence` alert. Written by the divergence
    /// watcher in `chain::anchoring::StateAnchorer::check_divergence`,
    /// read by both the metrics collector (into `MetricsSnapshot`) and
    /// the admin registration endpoint.
    pub anchor_divergence_counter: Arc<AtomicU32>,
    /// Lifetime count of our submissions that reached canonical
    /// (quorum-confirmed) status. Increments per match observed by
    /// the divergence watcher. Resets across node restarts —
    /// process-local counter, not persisted.
    pub anchor_canonical_counter: Arc<AtomicU64>,
    /// libp2p listen port from `[network] listen_port`. Used by the
    /// `/admin/node/metadata` endpoint to auto-derive the published
    /// multiaddr when `[anchoring.metadata]` enables publish without
    /// explicit multiaddrs (spec 12 §2.10 + spec 13 §6.1).
    pub network_listen_port: u16,
    /// Local libp2p peer-id (base58, e.g. `12D3KooW...`). Required by
    /// the `[anchoring.metadata]` auto-derive path so the published
    /// multiaddr includes `/p2p/<peer_id>` — without it,
    /// `sc_discovery::persist_multiaddr` rejects the entry at the
    /// consumer side (v0.45.0 → 0.45.1 hotfix: every consumer of the
    /// multiaddr needs the peer_id at storage-key time).
    pub network_peer_id: String,
    /// Snapshot of `[anchoring.metadata]` (publish flag + explicit
    /// multiaddrs). Drives `GET /admin/node/metadata`'s effective vs.
    /// on-chain diff. Cloned at startup — operators must restart to
    /// change.
    pub anchor_metadata_config: crate::config::AnchorMetadataConfig,
    /// Snapshot of `[anchoring] pause_on_shutdown`. Drives the
    /// pause-status payload's `pause_on_shutdown` field. Cloned at
    /// startup — operators must restart to change.
    pub anchor_pause_on_shutdown: bool,
    /// Whether `[anchoring] wallet_key` (or the
    /// `OGMARA_ANCHOR_WALLET_KEY` env var) was set at startup. The
    /// SIGTERM handler only signs `pauseNode` when this is true AND
    /// `pause_on_shutdown` is true; the dashboard surfaces it so the
    /// operator sees why a `pause_on_shutdown = true` config is inert.
    /// Never holds the key itself.
    pub anchor_wallet_key_configured: bool,
    /// Cached `bootstrap-candidates` payload body + age tracking.
    /// Spec 13 §4.5 — 5-min positive TTL, 60-s negative TTL.
    ///
    /// `tokio::sync::RwLock` so concurrent cache-hit readers never
    /// serialize behind each other (Security Audit W2 + Code Audit
    /// W1). Refresh writers also acquire write here, but only briefly
    /// at the END of regeneration — the SC RPC fan-out happens
    /// LOCK-FREE under the separate `bootstrap_candidates_refresh`
    /// mutex below.
    pub bootstrap_candidates_cache:
        Arc<tokio::sync::RwLock<Option<CachedBootstrapCandidates>>>,
    /// Single-flight gate for `bootstrap-candidates` regeneration.
    /// Held across SC RPC calls; one regeneration in flight at a
    /// time. Cache-hit readers do NOT touch this — they use the
    /// RwLock above. Concurrent miss-readers serialize here, but the
    /// one that wins the lock typically completes within seconds;
    /// the rest re-check the cache after acquiring and skip the
    /// fan-out if a sibling refresh populated it in the meantime.
    pub bootstrap_candidates_refresh: Arc<tokio::sync::Mutex<()>>,
    /// Cached `registration/info` payload (v0.126.0). 60-second TTL.
    ///
    /// The endpoint exists so a client can read the live registration fee
    /// before building its transaction, which means it is polled on a user-
    /// facing path. Without a cache every page load would fan out to the
    /// Klever RPC; the cache turns unbounded client polling into at most one
    /// SC round-trip per minute. Same RwLock + single-flight shape as
    /// `bootstrap_candidates_cache` above, for the same reasons.
    pub registration_info_cache:
        Arc<tokio::sync::RwLock<Option<CachedRegistrationInfo>>>,
    /// Single-flight gate for `registration/info` regeneration.
    pub registration_info_refresh: Arc<tokio::sync::Mutex<()>>,
    /// Snapshot of `[network.discovery] max_peer_staleness_days`,
    /// converted to seconds. Used by the bootstrap-candidates handler
    /// to filter out registry entries whose last anchor is too old to
    /// be a useful dial target (spec 13 §7 + spec 13 §6.3 cap).
    pub max_peer_staleness_secs: u64,
    /// Snapshot of `[network] bootstrap_nodes` at startup. Powers the
    /// tier-2 source in the `bootstrap-candidates` REST union (spec 13
    /// §4.5). Cloned once — operators must restart to change.
    pub bootstrap_nodes: Vec<String>,
    /// Snapshot of `[network.sc_discovery] enabled` at startup. When
    /// `false`, the `bootstrap-candidates` handler MUST NOT call any
    /// Klever SC views for the tier-3 source — the operator is in
    /// isolated-subnet mode (spec 13 §4.2, l2-node 0.46.5+) and the
    /// audit invariant requires zero on-chain RPC traffic from the
    /// discovery path.
    pub sc_discovery_enabled: bool,
    /// Shared drift snapshot written by the
    /// [`crate::chain::metadata_reconcile::MetadataReconciler`] task
    /// (spec 13 §6.1) and read by the `node_metadata` admin endpoint.
    /// `None` when no drift has been observed, when the reconciler is
    /// not spawned (anchoring or publish disabled), or when the most
    /// recent reconcile pass found the on-chain list in sync.
    pub metadata_drift: crate::chain::metadata_reconcile::SharedMetadataDrift,
    /// Shared GossipSub mesh-state snapshot — refreshed by
    /// `NetworkService` every 30s, read by the
    /// `/admin/network/mesh-stats` endpoint (spec 10 §9.2, l2-node
    /// 0.46.6+). Default-initialized to an empty snapshot before the
    /// first refresh so the endpoint always returns valid JSON.
    pub mesh_stats: crate::network::mesh_stats::SharedMeshStats,
    /// Cumulative publish-failure counters partitioned by
    /// `PublishError` variant. Mirrors the snapshot fields but lives
    /// in `Arc<AtomicU64>` so the endpoint reads live values without
    /// waiting for the next 30s tick.
    pub publish_failure_counters: crate::network::mesh_stats::PublishFailureCounters,
    /// Cross-node media-fetch fallback policy + shared state (spec 3
    /// §media-fetch, l2-node 0.46.7+). `None` when the operator
    /// disabled `[media] peer_fallback_enabled`, when the Klever
    /// wiring is unset, or when IPFS is unconfigured. `get_media`
    /// branches on this — fallback runs only when all conditions
    /// align.
    pub media_fallback: Option<crate::api::media_fallback::MediaFallbackState>,
    /// Snapshot of `[network.tor]` taken at startup (spec 13 §6.4,
    /// l2-node 0.46.9+). Used by the `node_metadata` admin endpoint
    /// to append the onion multiaddr to the desired list when the
    /// operator has opted in. Operators restart to change.
    pub tor_config: crate::config::TorConfig,
    /// Presence-gossip manager handle (spec 13 §10, l2-node 0.48.0+).
    /// `Some` iff `[network.presence] enabled = true` at startup;
    /// drives the `/api/v1/network/presence*` REST surface. The
    /// manager owns the cache + rate limiter; `AppState` holds an
    /// `Arc` clone for read-only handler access.
    pub presence_manager: Option<Arc<crate::network::presence::PresenceManager>>,
    /// `[network] network_id` snapshot — used by the `/network/identity`
    /// endpoint (spec 03 §4.1). Single string ("mainnet" / "testnet"),
    /// cloned once at startup.
    pub network_id: String,
    /// Replay-protection cache for REST/WS auth nonces (audit 2026-06-07
    /// host-binding). Key = `"{signing_address}:{nonce}"`; an entry's mere
    /// presence means "already used" (value is unit). TTL is the auth
    /// freshness window plus a margin so a nonce cannot be replayed even
    /// just after its signing timestamp ages out. Bounded capacity caps
    /// memory under a flood of distinct nonces — evicted entries are safe
    /// to forget because their signing timestamps have already expired.
    pub auth_nonce_seen: Cache<String, ()>,
    /// Dedup guard for governance SC-invoke submissions
    /// (governance-dashboard-plan.md Phase 6 audit follow-up). Key =
    /// the exact `call_data` string about to be broadcast. An entry's
    /// presence means "already successfully enqueued to the anchoring
    /// task, do not enqueue an identical one" — closes the window
    /// where a client retries `create-proposal`/`vote`/`execute` after
    /// a `GATEWAY_TIMEOUT` while the original submission is still
    /// in-flight (or has already broadcast), which would otherwise
    /// waste real KLV gas on a second broadcast of the same TX intent.
    /// 60s TTL comfortably outlives `submit_signed_call`'s 30s
    /// budget; self-expires so a later, genuinely-new action with the
    /// same encoded arguments isn't blocked forever.
    pub governance_inflight: Cache<String, ()>,
    /// pchansync claim gate (l2-node 0.142.0): key = RESOLVED wallet. Set
    /// ONLY once a client-supplied private-channel-sync claim fully
    /// VERIFIED (and was forwarded) on an authenticated REST request or WS
    /// connect; while present (60 s TTL) further claims from that wallet
    /// are not even signature-checked, so at most one claim per wallet per
    /// minute reaches the network task. The key is the authenticated
    /// caller's own wallet — nobody can gate someone else's claims.
    pub pchansync_claim_gate: Cache<String, ()>,
    /// Negative cache for device-signed pchansync claims whose device
    /// signature verified but for which this node holds no wallet-signed
    /// delegation proof (l2-node 0.142.0, W1). Key = `"{wallet}|{signing
    /// device}"`, 60 s TTL, 100k entries: skips the storage lookup for that
    /// exact (wallet, device) pair without gating the wallet's other
    /// devices or its wallet-direct claims.
    pub pchansync_no_proof: Cache<String, ()>,
    /// Throttle for the private-channel lifecycle's lazy touch in
    /// `check_channel_access` (l2-node 0.149.0): `(channel_id, wallet)` →
    /// unix ms of the last `record_local_channel_home` call, so a member
    /// polling a channel costs one map lookup, not two RocksDB reads, per
    /// request. Cleared wholesale at `CHANNEL_HOME_TOUCH_MAX_ENTRIES`
    /// (a clear only costs one extra storage check per pair).
    pub channel_home_touch: Arc<std::sync::Mutex<HashMap<(u64, String), u64>>>,
}

/// Cap of `AppState::channel_home_touch`.
pub const CHANNEL_HOME_TOUCH_MAX_ENTRIES: usize = 100_000;
/// How long one lazy touch of a `(channel, wallet)` pair suppresses the next.
pub const CHANNEL_HOME_TOUCH_INTERVAL_MS: u64 = 10 * 60 * 1000;

/// Cached `registration/info` body + age tracking (v0.126.0).
#[derive(Clone)]
pub struct CachedRegistrationInfo {
    /// Already-rendered response body, cloned on each cache hit.
    pub payload: serde_json::Value,
    /// `Instant` at generation — used for TTL comparison.
    pub generated_at: Instant,
    /// Whether this entry records a FAILED refresh. Negative entries are
    /// held under a shorter TTL so the node recovers quickly once the RPC
    /// comes back, and are never served as if authoritative.
    pub is_negative: bool,
}

/// Cached bootstrap-candidates response (spec 13 §4.5).
///
/// Wraps the rendered JSON (which carries its own `generated_at` unix
/// timestamp so consumers can compute cache-age). The TTL check in the
/// handler uses the monotonic `Instant` for drift-immunity.
#[derive(Clone)]
pub struct CachedBootstrapCandidates {
    /// Body of the cached response — already rendered. Cloned on
    /// cache hit so the response handler never re-serializes.
    pub payload: serde_json::Value,
    /// `Instant` at generation — used for TTL comparison.
    pub generated_at: Instant,
    /// PeerIds the contract itself names, by the wallet that published them
    /// (spec 13 §10.6 `verified_on_chain`), this node included. Unlike
    /// `payload`, which also lists known and configured peers. What could not
    /// be read keeps its previous entry.
    pub sc_peers: HashMap<String, ScPeerIds>,
}

/// PeerIds in the published addresses of one active registered node.
#[derive(Clone)]
pub struct ScPeerIds {
    pub ids: Vec<String>,
    /// When the contract said so.
    pub read_at: Instant,
}

impl AppState {
    /// Simplified test constructor. **Production goes through
    /// `with_broadcast`** because that's where the StateAnchorer and
    /// MetricsCollector get clones of the same shared counters / channels.
    /// Anchor-divergence and canonical counters created here are
    /// process-local to the returned AppState — writers (StateAnchorer,
    /// not constructed by this fn) won't share them, so the dashboard
    /// will always read 0. Fine for tests; do not use in production.
    #[cfg(test)]
    pub fn new(
        storage: Storage,
        router: MessageRouter,
        node_id: String,
        klever_network: String,
        klever_node_url: String,
        contract_address: String,
        ipfs: Option<IpfsClient>,
        identity: IdentityResolver,
        public_url: Option<String>,
        notification_engine: Option<Arc<NotificationEngine>>,
        anchor_trigger: Option<mpsc::Sender<oneshot::Sender<Result<String, String>>>>,
    ) -> Self {
        let (ws_broadcast, _) = broadcast::channel(1024);
        let (gossip_tx, _) = tokio::sync::mpsc::unbounded_channel();
        let (identity_sync_tx, _) = tokio::sync::mpsc::unbounded_channel();
        let (dm_subscribe_tx, _) = tokio::sync::mpsc::unbounded_channel();
        let (private_channel_sync_tx, _) = tokio::sync::mpsc::unbounded_channel();
        let (channel_subscribe_tx, _) = tokio::sync::mpsc::unbounded_channel();
        let counters = Arc::new(NetworkCounters::new());
        let metrics_latest = Arc::new(RwLock::new(MetricsSnapshot::default()));
        let metrics_history = Arc::new(RwLock::new(RingBuffer::new(1440)));
        let alert_history = Arc::new(RwLock::new(std::collections::VecDeque::new()));
        let anchor_divergence_counter = Arc::new(AtomicU32::new(0));
        let anchor_canonical_counter = Arc::new(AtomicU64::new(0));
        Self::with_broadcast(
            storage,
            router,
            node_id,
            klever_network,
            klever_node_url,
            contract_address,
            ipfs,
            identity,
            public_url,
            notification_engine,
            ws_broadcast,
            anchor_trigger,
            Arc::new(AtomicU32::new(0)),
            gossip_tx,
            identity_sync_tx,
            dm_subscribe_tx,
            private_channel_sync_tx,
            channel_subscribe_tx,
            Arc::new(RwLock::new(HashMap::new())),
            counters,
            metrics_latest,
            metrics_history,
            alert_history,
            None, // PoW disabled in test/simplified constructor
            String::new(), // node_address not needed in test constructor
            Arc::new(RwLock::new(None)), // snapshot cache — empty in tests
            MediaTuning::default(),
            Arc::new(TrustedProxies::default()),
            anchor_divergence_counter,
            anchor_canonical_counter,
            0,                                              // network_listen_port — unused in tests
            String::new(),                                  // network_peer_id — unused in tests
            crate::config::AnchorMetadataConfig::default(), // anchor_metadata_config
            false,                                          // anchor_pause_on_shutdown
            false,                                          // anchor_wallet_key_configured
            7 * 24 * 3600,                                  // max_peer_staleness_secs — 7d default
            Vec::new(),                                     // bootstrap_nodes — empty in tests
            true,                                           // sc_discovery_enabled — on by default
            crate::chain::metadata_reconcile::shared_metadata_drift(),
            crate::network::mesh_stats::shared_empty(),     // mesh_stats — empty in tests
            crate::network::mesh_stats::PublishFailureCounters::default(), // publish_failure_counters
            None,                                           // media_fallback — disabled in tests
            crate::config::TorConfig::default(),            // tor_config — disabled in tests
            None,                                           // presence_manager — disabled in tests
            "testnet".to_string(),                          // network_id — fine for tests
            None,                                           // governance_submit — disabled in tests
            None,                                           // anchor_wallet_address — disabled in tests
            None,                                           // anchor_wallet_link — disabled in tests
            crate::config::AlertsConfig::default(),         // alerts_config — default in tests
            crate::config::BotsConfig::default(),           // bots_config — default in tests
            None,                                           // alert_test_tx — disabled in tests
            None,                                           // hot_topics — storage-less test state
        )
    }

    /// Create AppState with an externally provided broadcast channel.
    ///
    /// Used when the notification engine needs to share the same broadcast
    /// channel as the WebSocket layer.
    #[allow(clippy::too_many_arguments)]
    pub fn with_broadcast(
        storage: Storage,
        router: MessageRouter,
        node_id: String,
        klever_network: String,
        klever_node_url: String,
        contract_address: String,
        ipfs: Option<IpfsClient>,
        identity: IdentityResolver,
        public_url: Option<String>,
        notification_engine: Option<Arc<NotificationEngine>>,
        ws_broadcast: broadcast::Sender<Arc<WsOutbound>>,
        anchor_trigger: Option<mpsc::Sender<oneshot::Sender<Result<String, String>>>>,
        peer_count: Arc<AtomicU32>,
        gossip_tx: tokio::sync::mpsc::UnboundedSender<crate::network::GossipPublish>,
        identity_sync_tx: tokio::sync::mpsc::UnboundedSender<crate::network::IdentitySyncCommand>,
        dm_subscribe_tx: tokio::sync::mpsc::UnboundedSender<crate::network::DmSubscribeEvent>,
        private_channel_sync_tx: tokio::sync::mpsc::UnboundedSender<crate::network::PrivateChannelSyncTrigger>,
        channel_subscribe_tx: tokio::sync::mpsc::UnboundedSender<u64>,
        connected_peers: Arc<RwLock<HashMap<String, ConnectedPeerInfo>>>,
        counters: Arc<NetworkCounters>,
        metrics_latest: Arc<RwLock<MetricsSnapshot>>,
        metrics_history: Arc<RwLock<RingBuffer<MetricsSnapshot>>>,
        alert_history: SharedAlertHistory,
        pow: Option<Arc<PowManager>>,
        node_address: String,
        snapshot_cache: crate::network::snapshot::SharedSnapshotCache,
        media_tuning: MediaTuning,
        trusted_proxies: Arc<TrustedProxies>,
        anchor_divergence_counter: Arc<AtomicU32>,
        anchor_canonical_counter: Arc<AtomicU64>,
        network_listen_port: u16,
        network_peer_id: String,
        anchor_metadata_config: crate::config::AnchorMetadataConfig,
        anchor_pause_on_shutdown: bool,
        anchor_wallet_key_configured: bool,
        max_peer_staleness_secs: u64,
        bootstrap_nodes: Vec<String>,
        sc_discovery_enabled: bool,
        metadata_drift: crate::chain::metadata_reconcile::SharedMetadataDrift,
        mesh_stats: crate::network::mesh_stats::SharedMeshStats,
        publish_failure_counters: crate::network::mesh_stats::PublishFailureCounters,
        media_fallback: Option<crate::api::media_fallback::MediaFallbackState>,
        tor_config: crate::config::TorConfig,
        presence_manager: Option<Arc<crate::network::presence::PresenceManager>>,
        network_id: String,
        governance_submit: Option<crate::chain::anchoring::GovernanceSubmitSender>,
        anchor_wallet_address: Option<String>,
        anchor_wallet_link: Option<Arc<crate::crypto::anchor_link::AnchorWalletLink>>,
        alerts_config: crate::config::AlertsConfig,
        bots_config: crate::config::BotsConfig,
        alert_test_tx: Option<crate::notifications::alerts::TestAlertSender>,
        hot_topics: Option<Arc<crate::network::hot_topics::HotTopicsAggregator>>,
    ) -> Self {
        // moka LRU with size-weighted eviction. `weigher` returns the
        // byte count of each value's body (content-type string is
        // negligible); once `max_capacity` is reached, moka evicts
        // least-recently-used entries until the new insert fits. The
        // `try_into().unwrap_or(u32::MAX)` is defensive — we already
        // gate inserts at `media_cache_item_bytes` so values can't
        // exceed u32::MAX, but a future bug that bypasses the gate
        // should saturate rather than panic on the cast.
        let media_cache: Cache<String, CachedMedia> = Cache::builder()
            .weigher(|_k: &String, v: &CachedMedia| {
                v.bytes.len().try_into().unwrap_or(u32::MAX)
            })
            .max_capacity(media_tuning.cache_total_bytes)
            .build();
        let media_limiter = PerIpSemaphore::new(
            media_tuning.handler_permits,
            media_tuning.per_ip_permits,
            media_tuning.max_tracked_ips,
        );
        let stream_limiter = super::media_stream::limiter(
            media_tuning.per_ip_permits,
            media_tuning.max_tracked_ips,
        );
        let upload_budget = Arc::new(UploadBudget::new(
            ipfs.as_ref().map_or(0, |c| c.max_upload_bytes()),
            media_tuning.per_ip_permits,
            media_tuning.max_tracked_ips,
        ));
        // Pool one HTTP client for all admin-side Klever view calls.
        // Falls back to `Client::new()` if the configured client fails
        // to build (extremely unlikely — only known cause is missing
        // TLS backend; default reqwest features include `default-tls`).
        let klever_view_http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        // Auth-nonce replay cache (audit 2026-06-07 host-binding). A
        // timestamp T is accepted by `check_timestamp_fresh` across a real-
        // time span of (MAX_AUTH_AGE_MS + MAX_AUTH_FUTURE_SKEW_MS): from
        // T - future_skew (claimed early) to T + past_age. The cache TTL is
        // measured from CLAIM time, so to guarantee the entry outlives the
        // *entire* acceptance window even when the original was stamped at
        // max future skew, the TTL must be the full span PLUS another
        // future-skew margin (audit follow-up W1). Capped at 100k entries;
        // at this TTL that absorbs >1k distinct authed requests/sec before
        // early eviction — far above any node's authenticated write load.
        let auth_nonce_seen: Cache<String, ()> = Cache::builder()
            .time_to_live(std::time::Duration::from_millis(
                crate::api::auth::MAX_AUTH_AGE_MS + 2 * crate::api::auth::MAX_AUTH_FUTURE_SKEW_MS,
            ))
            .max_capacity(100_000)
            .build();
        // 1,000 entries is generous headroom for how many DISTINCT
        // governance call_data strings could plausibly be in flight
        // within any 60s window — this is a duplicate-broadcast guard,
        // not a general-purpose cache, so realistic occupancy is
        // single digits.
        let governance_inflight: Cache<String, ()> = Cache::builder()
            .time_to_live(std::time::Duration::from_secs(60))
            .max_capacity(1_000)
            .build();
        let pchansync_claim_gate: Cache<String, ()> = Cache::builder()
            .time_to_live(std::time::Duration::from_secs(
                crate::api::auth::PCHANSYNC_CLAIM_MIN_INTERVAL_SECS,
            ))
            .max_capacity(100_000)
            .build();
        let pchansync_no_proof: Cache<String, ()> = Cache::builder()
            .time_to_live(std::time::Duration::from_secs(
                crate::api::auth::PCHANSYNC_CLAIM_MIN_INTERVAL_SECS,
            ))
            .max_capacity(100_000)
            .build();
        Self {
            storage,
            router,
            node_id,
            started_at: Instant::now(),
            peers: peer_count,
            ws_broadcast,
            klever_network,
            klever_node_url,
            klever_view_http,
            contract_address,
            node_address,
            ipfs,
            identity,
            public_url,
            notification_engine,
            anchor_trigger,
            gossip_tx,
            identity_sync_tx,
            enc_keys_pull_gate: std::sync::Mutex::new(EncKeysPullGate::default()),
            dm_subscribe_tx,
            private_channel_sync_tx,
            channel_subscribe_tx,
            connected_peers,
            counters,
            metrics_latest,
            metrics_history,
            alert_history,
            pow,
            snapshot_cache,
            media_cache,
            media_limiter,
            stream_limiter,
            upload_budget,
            media_cache_item_bytes: media_tuning.cache_item_bytes,
            trusted_proxies,
            anchor_divergence_counter,
            anchor_canonical_counter,
            network_listen_port,
            network_peer_id,
            anchor_metadata_config,
            anchor_pause_on_shutdown,
            anchor_wallet_key_configured,
            bootstrap_candidates_cache: Arc::new(tokio::sync::RwLock::new(None)),
            bootstrap_candidates_refresh: Arc::new(tokio::sync::Mutex::new(())),
            registration_info_cache: Arc::new(tokio::sync::RwLock::new(None)),
            registration_info_refresh: Arc::new(tokio::sync::Mutex::new(())),
            max_peer_staleness_secs,
            bootstrap_nodes,
            sc_discovery_enabled,
            metadata_drift,
            mesh_stats,
            publish_failure_counters,
            media_fallback,
            tor_config,
            presence_manager,
            network_id,
            auth_nonce_seen,
            governance_submit,
            anchor_wallet_address,
            anchor_wallet_link,
            governance_inflight,
            pchansync_claim_gate,
            pchansync_no_proof,
            channel_home_touch: Arc::new(std::sync::Mutex::new(HashMap::new())),
            alerts_config,
            bots_config,
            alert_test_tx,
            hot_topics,
        }
    }

    pub fn peer_count(&self) -> u32 {
        self.peers.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod ws_audience_tests {
    use super::{WsAudience, WsOutbound};

    #[test]
    fn everyone_reaches_all_including_unauthenticated() {
        let a = WsAudience::Everyone;
        assert!(a.allows("klv1alice"));
        assert!(a.allows("klv1bob"));
        // Public (unauthenticated) WS passes the empty string.
        assert!(a.allows(""));
    }

    #[test]
    fn wallets_reach_only_listed_participants() {
        let a = WsAudience::Wallets(vec!["klv1alice".into(), "klv1bob".into()]);
        assert!(a.allows("klv1alice"));
        assert!(a.allows("klv1bob"));
        // A third party MUST NOT receive a participant-private DM.
        assert!(!a.allows("klv1carol"));
        // The public WS (empty string) MUST NOT receive a DM.
        assert!(!a.allows(""));
    }

    #[test]
    fn outbound_carries_audience_and_json() {
        let out = WsOutbound {
            audience: WsAudience::Wallets(vec!["klv1alice".into()]),
            json: r#"{"type":"dm"}"#.into(),
        };
        assert!(out.audience.allows("klv1alice"));
        assert!(!out.audience.allows("klv1eve"));
        assert_eq!(out.json, r#"{"type":"dm"}"#);
    }
}

#[cfg(test)]
mod enc_keys_pull_gate_tests {
    //! G1 (l2-node 0.151.0): the unauthenticated `GET /users/{a}/enc-keys`
    //! route must not be able to turn a lookup flood into a P2P flood.
    use super::EncKeysPullGate;
    use std::time::{Duration, Instant};

    #[test]
    fn repeated_lookups_of_one_wallet_fire_once_and_spend_no_budget() {
        let mut g = EncKeysPullGate::default();
        let t0 = Instant::now();
        assert!(g.try_admit("klv1alice", t0));
        for _ in 0..10_000 {
            assert!(!g.try_admit("klv1alice", t0));
        }
        // The repeats did not spend the window budget.
        let admitted = (0..100).filter(|i| g.try_admit(&format!("klv1w{i}"), t0)).count();
        assert_eq!(admitted, EncKeysPullGate::BUDGET_PER_WINDOW - 1);
        // Re-admissible only after the dedup TTL.
        assert!(!g.try_admit("klv1alice", t0 + EncKeysPullGate::WINDOW + Duration::from_secs(1)));
        assert!(g.try_admit("klv1alice", t0 + EncKeysPullGate::DEDUP_TTL));
    }

    #[test]
    fn a_flood_of_distinct_wallets_is_capped_per_window_and_refills() {
        let mut g = EncKeysPullGate::default();
        let t0 = Instant::now();
        let n = |g: &mut EncKeysPullGate, at: Instant, tag: &str| {
            (0..5_000).filter(|i| g.try_admit(&format!("klv1{tag}{i}"), at)).count()
        };
        assert_eq!(n(&mut g, t0, "a"), EncKeysPullGate::BUDGET_PER_WINDOW);
        assert_eq!(n(&mut g, t0 + Duration::from_secs(30), "b"), 0, "same window: spent");
        assert_eq!(n(&mut g, t0 + EncKeysPullGate::WINDOW, "c"), EncKeysPullGate::BUDGET_PER_WINDOW);
    }

    #[test]
    fn dedup_memory_is_bounded() {
        let mut g = EncKeysPullGate::default();
        let mut t = Instant::now();
        // One admission per window for many windows.
        for i in 0..(EncKeysPullGate::MAX_TRACKED + 50) {
            t += EncKeysPullGate::WINDOW;
            assert!(g.try_admit(&format!("klv1x{i}"), t));
        }
        assert!(g.recent.len() <= EncKeysPullGate::MAX_TRACKED);
        assert!(g.order.len() <= EncKeysPullGate::MAX_TRACKED);
    }
}
