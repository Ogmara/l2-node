//! Configuration loading and validation for the Ogmara L2 node.
//!
//! Loads from `ogmara.toml` (spec section 5). All Klever URLs are user-configured,
//! never hardcoded. Secrets (API tokens, webhook URLs) come from environment variables.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};

/// Top-level node configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub node: NodeConfig,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub klever: KleverConfig,
    #[serde(default)]
    pub ipfs: IpfsConfig,
    #[serde(default)]
    pub api: ApiConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub cache: CacheConfig,
    #[serde(default)]
    pub push_gateway: PushGatewayConfig,
    #[serde(default)]
    pub anchoring: AnchoringConfig,
    /// Auto-execution of this node's own node-track governance
    /// proposals (l2-node 0.134.0). See [`GovernanceConfig`].
    #[serde(default)]
    pub governance: GovernanceConfig,
    #[serde(default)]
    pub snapshot: SnapshotConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(default)]
    pub alerts: AlertsConfig,
    #[serde(default)]
    pub metrics: MetricsConfig,
    /// Bot command discovery (spec 3 §4.1, l2-node 0.127.0).
    #[serde(default)]
    pub bots: BotsConfig,
    /// Cross-node media fallback policy (spec 3 §media-fetch, l2-node
    /// 0.46.7+). Separate from `[ipfs]` because the concerns are
    /// distinct: `[ipfs]` is local-Kubo connection + handler resource
    /// caps; `[media]` is the SC-registered-peer fallback used when a
    /// CID misses locally.
    #[serde(default)]
    pub media: MediaConfig,
    /// Channel-history backfill / reconciliation policy (spec 1
    /// §channel-history-reconciliation, l2-node 0.47.0+).
    #[serde(default)]
    pub backfill: BackfillConfig,
    /// Direct-message offline store-and-forward policy (spec 3
    /// §dm-offline-store-and-forward, l2-node 0.69.0+).
    #[serde(default)]
    pub dm: DmConfig,
    /// Persisted-notification retention policy (audit final pre-mainnet
    /// W31, l2-node 0.104.0+).
    #[serde(default)]
    pub notifications: NotificationsConfig,
    /// Device encryption-key tombstone retention policy (audit final
    /// pre-mainnet W15, l2-node 0.105.0+).
    #[serde(default)]
    pub device_enc: DeviceEncConfig,
    /// Pending channel-delete-claim retention policy (audit final
    /// pre-mainnet W14, l2-node 0.106.0+).
    #[serde(default)]
    pub channel_delete: ChannelDeleteConfig,
    /// Pending channel-member-removal-claim retention policy (W18 residual,
    /// l2-node 0.108.0+).
    #[serde(default)]
    pub channel_member_removal: ChannelMemberRemovalConfig,
    /// Trending-news-hashtag aggregation (spec 3 §3.9, l2-node 0.124.0+).
    #[serde(default)]
    pub hot_topics: HotTopicsConfig,
    /// Identity-sync coverage-gap policy (design doc "Closing the
    /// Identity-Sync Coverage Gap", l2-node 0.132.0+).
    #[serde(default)]
    pub identity_resync: IdentityResyncConfig,
    /// Periodic public-channel creator re-verification against the SC
    /// (audit 2026-09-28, closes the permanent-squat risk from a chain-scan
    /// gap — see `ChannelVerifyConfig`).
    #[serde(default)]
    pub channel_verify: ChannelVerifyConfig,
    /// Private-channel-history backfill policy (closes the F2 backfill
    /// gap, l2-node 0.138.0+). See `network::private_channel_sync`.
    #[serde(default)]
    pub private_channel_sync: PrivateChannelSyncConfig,
    /// Private-channel lifecycle on this node (l2-node 0.149.0): when the
    /// last local member of a private channel is gone, its gossip topic is
    /// unsubscribed and its local data scheduled for cleanup after a grace
    /// period. See `storage::channel_lifecycle`.
    #[serde(default)]
    pub private_channels: PrivateChannelsConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeConfig {
    /// Path to store node identity key and data.
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
}

fn default_data_dir() -> PathBuf {
    PathBuf::from("./data")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    /// libp2p listen port (default: 41720).
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,
    /// Bootstrap node multiaddresses for peer discovery.
    #[serde(default = "default_bootstrap_nodes")]
    pub bootstrap_nodes: Vec<String>,
    /// Maximum peer connections.
    #[serde(default = "default_max_peers")]
    pub max_peers: u32,
    /// Enable mDNS for local peer discovery.
    #[serde(default = "default_true")]
    pub enable_mdns: bool,
    /// Network identifier for peer isolation ("mainnet" or "testnet").
    /// Nodes on different networks will refuse to peer with each other.
    /// If not set, auto-detected from klever.node_url at startup.
    #[serde(default)]
    pub network_id: Option<String>,
    /// On-chain peer-discovery tuning (spec 13 §7). Added in v0.45.0.
    #[serde(default)]
    pub discovery: DiscoveryConfig,
    /// SC-driven bootstrap control surface (spec 13 §4.2, l2-node
    /// 0.46.5+). Tier 3 is the primary boot path when
    /// `bootstrap_nodes = []`; isolated-subnet mode is `enabled =
    /// false` + non-empty `bootstrap_nodes`.
    #[serde(default)]
    pub sc_discovery: ScDiscoveryConfig,
    /// Onion transport — external Tor daemon + SOCKS5 wrapper (spec
    /// 13 §6.4, l2-node 0.46.9+). Operator-facing knobs for hosting
    /// a hidden service and dialling `/onion3` peers through a local
    /// Tor SOCKS proxy. Disabled by default —
    /// operators with regulatory-resilience requirements opt in.
    #[serde(default)]
    pub tor: TorConfig,
    /// Presence-gossip subsystem (spec 13 §10, l2-node 0.48.0+). Off-
    /// chain, opt-in discovery channel for service-provider operators
    /// who want to be discoverable without committing to on-chain
    /// anchoring economics. Default-off — participation is explicit,
    /// mirroring `[anchoring]`. Independent of `[anchoring]` and
    /// `[anchoring.metadata]`.
    #[serde(default)]
    pub presence: PresenceConfig,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            listen_port: default_listen_port(),
            bootstrap_nodes: default_bootstrap_nodes(),
            max_peers: default_max_peers(),
            enable_mdns: true,
            network_id: None,
            discovery: DiscoveryConfig::default(),
            sc_discovery: ScDiscoveryConfig::default(),
            tor: TorConfig::default(),
            presence: PresenceConfig::default(),
        }
    }
}

/// On-chain peer-discovery tuning. All fields are optional with
/// spec-aligned defaults; operators only need to override for local
/// deployments or unusually-tight networks.
///
/// Reference: [docs/specs/13-node-discovery.md §7](../../docs/specs/13-node-discovery.md#7-client-side-filtering-rules).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryConfig {
    /// Drop dial-candidate peers whose on-chain `lastAnchorAt` is
    /// older than this many days. Default 7 (spec 13 §7). Local
    /// dev/test deployments may want a longer threshold; production-
    /// facing nodes should stick with the default.
    #[serde(default = "default_max_peer_staleness_days")]
    pub max_peer_staleness_days: u32,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            max_peer_staleness_days: default_max_peer_staleness_days(),
        }
    }
}

fn default_max_peer_staleness_days() -> u32 {
    7
}

/// SC-driven bootstrap control surface (spec 13 §4.2, l2-node 0.46.5+).
///
/// Reference: [docs/specs/13-node-discovery.md §4.2](../../docs/specs/13-node-discovery.md#42-tier-2--bootstrap_nodes-config-override-no-defaults-l2-node-0465).
///
/// Three operating modes by combination with `[network] bootstrap_nodes`:
///
/// | `bootstrap_nodes` | `enabled` | Mode |
/// |---|---|---|
/// | `[]` (default) | `true` (default) | Pure SC — tier 3 is the only boot path; cold-start retries every `retry_interval_secs` if Klever RPC is unreachable. |
/// | non-empty | `true` | Hybrid — dial explicit peers; SC supplements the book in parallel. |
/// | non-empty | `false` | Isolated subnet — dial explicit peers only; Klever API never queried for discovery. |
/// | `[]` | `false` | **Rejected at config-load** — no way to discover peers. |
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScDiscoveryConfig {
    /// Whether the SC-discovery background task runs at all. Default
    /// `true`. Set `false` for an isolated subnet that never queries
    /// Klever for peer discovery — useful for operators in regions
    /// where Klever endpoints are geo-blocked or surveilled. Note: on-
    /// chain identity resolution (`klv1...` → wallet) is unavailable
    /// in this mode; users on the subnet operate as ephemeral
    /// `ogd1...` identities until they can reach the chain layer.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Cold-start retry cadence in seconds — how often the discovery
    /// task retries `getActiveNodes` when `bootstrap_nodes = []` AND
    /// the peer book is empty AND the previous fan-out persisted zero
    /// new peers. Default 60 seconds. Only applies during cold-start;
    /// once at least one peer is persisted, the task transitions to
    /// the steady-state 1-hour periodic cadence.
    #[serde(default = "default_sc_retry_interval_secs")]
    pub retry_interval_secs: u64,
    /// Maximum number of SC-discovered peers to dial per cold-start
    /// fan-out. Default 5. The fan-out still PERSISTS up to 256 peers
    /// (matches `PEER_DIRECTORY` cap); this knob caps the immediate
    /// dial set so a fresh node doesn't burst-connect to dozens of
    /// peers it doesn't have routes for yet.
    #[serde(default = "default_sc_max_candidates")]
    pub max_candidates: u32,
}

impl Default for ScDiscoveryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            retry_interval_secs: default_sc_retry_interval_secs(),
            max_candidates: default_sc_max_candidates(),
        }
    }
}

fn default_sc_retry_interval_secs() -> u64 {
    60
}

fn default_sc_max_candidates() -> u32 {
    5
}

/// Onion-transport configuration (spec 13 §6.4, l2-node 0.46.9+).
///
/// We integrate with an **external** Tor daemon (the operator manages
/// the daemon lifecycle) via a SOCKS5 dialer + an inbound TCP listen
/// for the hidden-service forward. No embedded Tor (arti) dependency
/// in v0.46.9 — keeps the build minimal and the audit surface
/// focused on the small hand-rolled SOCKS5 module
/// ([`crate::network::tor`]).
///
/// **Scope:**
/// - SOCKS5 dialer module with security-critical properties
///   (DNS-leak prevention, no IP-fallthrough, RFC 1928 compliance).
/// - **Inbound onion support** (0.46.9+): when `listen_onion_hostname`
///   is set AND `listen_onion_port` is non-zero, the swarm listens on
///   `/ip4/127.0.0.1/tcp/listen_onion_port` so the operator's Tor
///   hidden-service can forward traffic to it.
/// - **Outbound onion support** (onion Phase 2, 0.146.0+): `/onion3`
///   multiaddrs are dialed through the SOCKS proxy by
///   `network::onion_transport`, then upgraded with Noise + yamux like
///   TCP. With `enabled = false` they stay undialable.
///
/// **Operator workflow:** see spec 13 §6.4.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TorConfig {
    /// Master switch. Default `false` — onion support is opt-in.
    /// Enabling this:
    /// 1. Validates `socks_proxy` parses cleanly.
    /// 2. Arms the SOCKS5-backed libp2p transport for outbound
    ///    `/onion3/...` dials (`network::onion_transport`, 0.146.0+).
    /// 3. Configures inbound listen on the loopback TCP port that
    ///    the operator's external Tor service forwards the hidden
    ///    service to.
    #[serde(default)]
    pub enabled: bool,
    /// Address of the local Tor SOCKS5 proxy. Default
    /// `127.0.0.1:9050` (the Tor daemon default). Operators with
    /// non-standard Tor setups override.
    ///
    /// The dialer enforces a localhost-only check at config-load:
    /// non-loopback SOCKS proxies are refused because they would
    /// route every onion dial through a remote SOCKS server,
    /// breaking the deanonymisation model. Operators with genuine
    /// remote-SOCKS needs document an override path in a future
    /// release.
    #[serde(default = "default_tor_socks_proxy")]
    pub socks_proxy: String,
    /// Loopback TCP port the swarm listens on when
    /// `listen_onion_hostname` is set. The operator's Tor service
    /// forwards `<listen_onion_hostname>:<onion_virtual_port>` to
    /// this port (typically `127.0.0.1:<listen_onion_port>` in the
    /// `HiddenServicePort` torrc directive). Zero disables the
    /// inbound listen even when other tor fields are set.
    #[serde(default)]
    pub listen_onion_port: u16,
    /// `.onion` hostname of this node's hidden service, copied from
    /// `/var/lib/tor/<hs_dir>/hostname` after the Tor daemon
    /// generates it. Empty disables both the inbound listen and any
    /// `setNodeMetadata` advertisement. The string is validated at
    /// config-load: must end in `.onion`, must be ASCII, must parse
    /// as a v3 onion address (56-char base32 plus the suffix) when
    /// non-empty.
    #[serde(default)]
    pub listen_onion_hostname: String,
    /// When `true`, the metadata reconciler appends the onion
    /// multiaddr (`/onion3/<hostname-without-suffix>:<port>`) to the
    /// desired list it compares against the on-chain
    /// `getNodeMetadata(self)`. The operator still has to click
    /// Publish in the dashboard to actually broadcast — no proxy
    /// signing (spec 12 §6.2). Default `false` so operators opt
    /// into the advertisement separately from running the hidden
    /// service.
    #[serde(default)]
    pub advertise_onion_in_metadata: bool,
}

impl Default for TorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            socks_proxy: default_tor_socks_proxy(),
            listen_onion_port: 0,
            listen_onion_hostname: String::new(),
            advertise_onion_in_metadata: false,
        }
    }
}

fn default_tor_socks_proxy() -> String {
    "127.0.0.1:9050".to_string()
}

/// Presence-gossip subsystem configuration (spec 13 §10, l2-node 0.48.0+).
///
/// Off-chain, opt-in discovery channel. When `enabled = true` AND
/// `[api] public_url` is non-empty, the node periodically broadcasts a
/// signed `PresenceRecord` on the
/// `/ogmara/{network_id}/presence/v1` gossipsub topic so other nodes
/// and the public Network page can list this node without on-chain
/// registration.
///
/// Independent of `[anchoring]` and `[anchoring.metadata]`:
///   - presence-only: lightweight, no KLV, no anchoring duties
///   - anchoring + metadata: full participant, on-chain trust anchor
///   - both: belt-and-suspenders, recommended for production anchoring
///     operators because it provides discovery resilience even if
///     Klever RPC is briefly unreachable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresenceConfig {
    /// Master switch. Default `false` — participation is explicit,
    /// mirroring `[anchoring]`. Independent of `[anchoring]`.
    #[serde(default)]
    pub enabled: bool,
    /// How long our records stay valid in peers' caches (and the cap
    /// on how stale our cached records of OTHER nodes can be before we
    /// drop them). 24h default; max 7 days = 604_800 (spec 13 §10.3).
    /// Validated at config-load when `enabled = true`.
    #[serde(default = "default_presence_record_ttl_secs")]
    pub record_ttl_secs: u64,
    /// How often we re-sign and re-broadcast our own record. Must be
    /// strictly less than `record_ttl_secs / 2` so peers always have a
    /// valid record between re-broadcasts (spec 13 §10.5). Validated
    /// at config-load when `enabled = true`. Default 6h = 21_600.
    #[serde(default = "default_presence_rebroadcast_interval_secs")]
    pub rebroadcast_interval_secs: u64,
    /// Peers whose presence records we never accept (libp2p PeerIds,
    /// base58-encoded `12D3KooW...` strings). Useful for surgical
    /// exclusion of known-bad operators without touching the SC
    /// denylist. Empty default. Validated at config-load — entries
    /// that fail to parse as a `PeerId` abort startup with a
    /// config-fix message.
    #[serde(default)]
    pub denylist: Vec<String>,
}

impl Default for PresenceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            record_ttl_secs: default_presence_record_ttl_secs(),
            rebroadcast_interval_secs: default_presence_rebroadcast_interval_secs(),
            denylist: Vec::new(),
        }
    }
}

fn default_presence_record_ttl_secs() -> u64 {
    86_400
}
fn default_presence_rebroadcast_interval_secs() -> u64 {
    // 1 hour. Earlier drafts of spec 13 §10.5 chose 6h (= 21_600s)
    // to minimize gossip traffic, but real-operator testing on small
    // testnets (2-3 active nodes) showed that combined with the
    // <= 3 peers initial-broadcast threshold (lowered to >= 1 in
    // v0.48.2, see network/mod.rs maybe_publish_initial_presence), a
    // 6h cadence meant freshly-restarted nodes saw an empty presence
    // cache for hours. 1h is the smallest interval that still keeps
    // gossip traffic bounded but lets caches converge within a
    // realistic operator-debug window.
    3_600
}

/// Upper bound on `record_ttl_secs` (7 days, per spec 13 §10.3).
pub const PRESENCE_MAX_RECORD_TTL_SECS: u64 = 7 * 24 * 3600;

/// Cross-node media-fetch fallback policy (spec 3 §media-fetch,
/// l2-node 0.46.7+).
///
/// When a `/api/v1/media/:cid` request misses the local Kubo, the
/// node optionally fans out to SC-registered peers to retrieve the
/// content. Trust set is strict at launch (spec 3, D2 of the
/// mainnet-blockers plan): only nodes returned by the SC's
/// `getActiveNodes` AND with `lastAnchorAt` within the
/// `[network.discovery] max_peer_staleness_days` window AND with a
/// usable `api_endpoint` known to the local peer directory. No
/// unregistered-peer fallback at launch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaConfig {
    /// Master switch. Default `true` — enables the fallback for fresh
    /// installs. Operators who want strictly-local serving (e.g.
    /// privacy-conscious archive nodes that should not generate
    /// outbound HTTP requests to peers) set this to `false`.
    #[serde(default = "default_true")]
    pub peer_fallback_enabled: bool,
    /// Max number of peer candidates to dial in parallel per fallback
    /// fetch. Each candidate is dialed concurrently; the first 200
    /// response wins, the others are cancelled. Default 3 (spec 3,
    /// D2 of the mainnet-blockers plan).
    #[serde(default = "default_media_peer_fallback_fanout")]
    pub peer_fallback_fanout: usize,
    /// Connect timeout per peer fallback dial, in seconds. Default 5.
    /// Short enough that a dead peer doesn't stall the request; long
    /// enough that a healthy peer behind moderate latency still
    /// responds in time.
    #[serde(default = "default_media_peer_fallback_connect_secs")]
    pub peer_fallback_connect_timeout_secs: u64,
    /// End-to-end read budget per peer fallback dial, in seconds.
    /// Default 30 — accommodates a large image transfer over a slow
    /// link. The overall fallback fetch is bounded by this timeout
    /// for the racing future as well.
    #[serde(default = "default_media_peer_fallback_read_secs")]
    pub peer_fallback_read_timeout_secs: u64,
    /// Global cap on concurrent fan-out operations across all
    /// clients. Bounds the node's outbound network footprint when
    /// many clients trigger fallbacks simultaneously. Default 16
    /// (spec 3, mainnet-blockers plan §3 step 3).
    #[serde(default = "default_media_peer_fallback_global_concurrent")]
    pub peer_fallback_global_concurrent: usize,
    /// How long the SC-active-nodes candidate snapshot is cached
    /// before the next fallback request triggers a refresh. Bounds
    /// SC view-call load — at the default 300s, a node serving
    /// continuous fallback fetches makes at most ~12 calls/hour
    /// against `getActiveNodes`. Spec 3, mainnet-blockers plan §3
    /// step 3.
    #[serde(default = "default_media_peer_fallback_candidate_cache_secs")]
    pub peer_fallback_candidate_cache_secs: u64,
}

impl Default for MediaConfig {
    fn default() -> Self {
        Self {
            peer_fallback_enabled: true,
            peer_fallback_fanout: default_media_peer_fallback_fanout(),
            peer_fallback_connect_timeout_secs:
                default_media_peer_fallback_connect_secs(),
            peer_fallback_read_timeout_secs:
                default_media_peer_fallback_read_secs(),
            peer_fallback_global_concurrent:
                default_media_peer_fallback_global_concurrent(),
            peer_fallback_candidate_cache_secs:
                default_media_peer_fallback_candidate_cache_secs(),
        }
    }
}

fn default_media_peer_fallback_fanout() -> usize {
    3
}

fn default_media_peer_fallback_connect_secs() -> u64 {
    5
}

fn default_media_peer_fallback_read_secs() -> u64 {
    30
}

fn default_media_peer_fallback_global_concurrent() -> usize {
    16
}

fn default_media_peer_fallback_candidate_cache_secs() -> u64 {
    300
}

/// Channel-history backfill / reconciliation (spec 1 §channel-history-
/// reconciliation, l2-node 0.47.0+).
///
/// Triggered on the **first** `subscribe_channel(channel_id)` for a
/// channel whose local `CHANNEL_MSGS` index is empty (cold-join). The
/// node requests the missing history from up to `fanout` peers
/// concurrently, races for the first non-empty response, then keeps
/// requesting from the same peer in cursor batches until the peer
/// signals `has_more = false`.
///
/// **Per-node semantics**: completion is tracked per channel in
/// `storage::schema::cf::CHANNEL_BACKFILL_STATE` (stamped when some peer's
/// response signals `has_more = false` after delivering real data), NOT
/// inferred from "does CHANNEL_MSGS have any row" — that any-row proxy
/// flipped true, and locked out backfill for the rest of the process, the
/// moment a single message arrived via live gossip ahead of a full
/// backfill (found 2026-09-30). A never-completed channel is retried on
/// every `subscribe_channel` call and by the periodic
/// `retry_incomplete_channel_backfills` sweep; an already-completed one is
/// re-checked every `channel_catchup_interval_hours`.
///
/// **Wire protocol**: forward-compatible with a future negentropy-
/// style multi-round fingerprint exchange. v0.47.0 always sends an
/// empty `fingerprint` payload, which responders interpret as
/// "the requester has no data — bulk-send everything in the
/// configured window". The `fingerprint` field will be populated in
/// a future v0.47.x when the steady-state-overlap case becomes
/// worth the bandwidth-savings work.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackfillConfig {
    /// Master switch. Default `true` — fresh nodes auto-reconcile on
    /// cold-join. Operators on bandwidth-constrained connections set
    /// `false` to force users to rely on real-time gossip only.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// How far back the request asks for envelopes, in days. Default
    /// 30. Archive operators set `max_age_days = unlimited` (which we
    /// represent as `u64::MAX`); responder-side this maps to "no
    /// time-window filter, just respect max_envelopes_per_response".
    #[serde(default = "default_backfill_max_age_days")]
    pub max_age_days: u64,
    /// Cap on concurrent peer-side reconciliation requests per cold-
    /// join. Default 3. Lower to 1 on bandwidth-tight connections.
    #[serde(default = "default_backfill_fanout")]
    pub fanout: usize,
    /// Server-side: max concurrent reconciliation requests this node
    /// will serve to ONE peer simultaneously. Default 4. Excess
    /// requests respond with `server_capped = true` + empty envelopes
    /// so the requester knows to back off.
    #[serde(default = "default_backfill_server_max_concurrent_per_peer")]
    pub server_max_concurrent_per_peer: usize,
    /// Server-side: max concurrent reconciliation requests this node
    /// will serve to ONE (peer, channel) tuple simultaneously. Default
    /// 1. Stops a single peer hammering a single channel with
    /// pipelined requests.
    #[serde(default = "default_backfill_server_max_concurrent_per_channel")]
    pub server_max_concurrent_per_channel: usize,
    /// How often, in hours, to re-check a channel whose backfill has
    /// already completed (default 6) — mirrors `news_catchup_interval_hours`
    /// below. `0` disables re-checking completed channels entirely (a
    /// never-completed channel is still always retried regardless of this
    /// setting). Catches drift the gossip mesh alone can miss: a
    /// `ChannelTransferred`/history-affecting event that lands in a scan
    /// gap, or a peer whose own data was itself incomplete when it
    /// confirmed our completion.
    #[serde(default = "default_backfill_channel_catchup_interval_hours")]
    pub channel_catchup_interval_hours: u64,
    /// Max channels examined per periodic retry-sweep tick (default 25).
    /// The sweep (`retry_incomplete_channel_backfills`) walks a rotating
    /// cursor over all known channels every 30s, calling the same trigger
    /// `subscribe_channel` does; this caps per-tick cost to a fixed batch
    /// regardless of total channel count, so a channel that's already
    /// complete and not due is a cheap point-read, not a full-table scan.
    #[serde(default = "default_backfill_catchup_batch_size")]
    pub catchup_batch_size: usize,
    /// Server-side: max envelopes per response. Default 1000. Larger
    /// fits more in a single libp2p response (cap is ~10 MiB CBOR);
    /// smaller cuts the worst-case latency. Total transfer is the
    /// same — clients page via the `next_cursor` field until
    /// `has_more = false`.
    #[serde(default = "default_backfill_max_envelopes_per_response")]
    pub max_envelopes_per_response: usize,
    /// Server-side: BURST of the rolling work budget per `(peer, channel)`
    /// (default 200_000 units; one unit ≈ one envelope sent or index row
    /// examined). **Meaning changed in l2-node 0.141.0** (name kept for
    /// config compatibility): it used to be a LIFETIME ceiling that only
    /// reset when this node restarted; it is now the bucket size of a
    /// rolling window refilled at `total_envelopes_refill_per_hour`. Still
    /// stops a malicious client from inducing an unbounded scan.
    #[serde(default = "default_backfill_total_envelopes_cap")]
    pub total_envelopes_cap: usize,
    /// Server-side: refill rate of the per-`(peer, channel)` rolling budget
    /// above, in units per hour (default 10_000; l2-node 0.141.0). A peer
    /// that spent the whole burst is served again as the budget refills,
    /// instead of being answered `server_capped` until restart.
    #[serde(default = "default_backfill_total_envelopes_refill_per_hour")]
    pub total_envelopes_refill_per_hour: u64,
    /// Requester: after a reconcile comparison proved the channel IN SYNC
    /// (every candidate answered with a first page of byte-verified
    /// duplicates — a throttle state, never a completion), wait this many
    /// minutes (±20 % jitter) before trying the channel again (default 60;
    /// l2-node 0.141.0). In memory only.
    #[serde(default = "default_backfill_in_sync_recheck_minutes")]
    pub in_sync_recheck_minutes: u64,
    /// Requester: cap of the exponential backoff (30 s, 60 s, 120 s, …)
    /// between attempts on a channel whose attempts keep failing (no
    /// candidates answering, `server_capped`, nothing verifiable), in
    /// minutes (default 30; l2-node 0.141.0). In memory only.
    #[serde(default = "default_backfill_retry_backoff_max_minutes")]
    pub retry_backoff_max_minutes: u64,
    /// Global-news backfill window in days (P-3, l2-node 0.52.0+). A fresh
    /// node with an empty NEWS_FEED pulls only the last `news_max_age_days` of
    /// news (default 7) — never years of history. `0` = unlimited (archive
    /// nodes that want to serve/keep the full feed). The per-page and total
    /// caps in `network::news_sync` apply on top of the window.
    #[serde(default = "default_backfill_news_max_age_days")]
    pub news_max_age_days: u64,
    /// How often, in hours, to re-run the global-news reconciliation once the
    /// feed is no longer empty (default 6). `0` disables catch-up, restoring
    /// the pre-0.119.0 behaviour of a single cold-join sync.
    ///
    /// This exists because news propagation is otherwise permanently lossy. A
    /// node only learns about a post via live gossip, and any post it misses
    /// while restarting, partitioned, or not yet meshed on the news topic used
    /// to be unrecoverable: the cold-join backfill ran only on a completely
    /// EMPTY feed, so a node holding a single post would never reconcile again.
    /// Observed in the field as one node holding 32 posts and its peer 4, with
    /// no mechanism that could ever close the gap.
    #[serde(default = "default_backfill_news_catchup_interval_hours")]
    pub news_catchup_interval_hours: u64,
    /// Server-side: BURST of the news-sync responder's rolling budget per
    /// requesting peer (default 2_000 units; one unit ≈ one envelope sent or
    /// index row examined, ride-alongs included — l2-node 0.151.0). Replaces
    /// the former hard-coded LIFETIME cap of 2,000 envelopes per peer, which
    /// only reset when this node restarted. Validated (`1..=100_000_000`)
    /// even when `enabled = false`: the responder serves peers regardless.
    #[serde(default = "default_backfill_news_responder_budget_burst")]
    pub news_responder_budget_burst: u64,
    /// Server-side: refill rate of the news-sync budget above, in units per
    /// hour (default 2_000; l2-node 0.151.0).
    #[serde(default = "default_backfill_news_responder_budget_refill_per_hour")]
    pub news_responder_budget_refill_per_hour: u64,
    /// Consecutive first-page reconcile comparisons (l2-node 0.137.0)
    /// where a peer's reported count was meaningfully behind the
    /// leading candidate before it's flagged "stale" and deprioritized
    /// (never excluded) in future fanout candidate selection. Default 3.
    /// `0` disables staleness tracking entirely (every peer always
    /// treated as equally healthy). A flagged peer sheds the flag the
    /// moment it's competitive again — see `is_reconcile_count_competitive`.
    #[serde(default = "default_backfill_stale_peer_threshold")]
    pub stale_peer_threshold: u32,
    /// How often, in hours, a currently-stale peer gets one extra,
    /// above-`fanout` probe chance to requalify (default 24 — roughly
    /// once a day). Without this, a stale peer surrounded by plenty of
    /// healthy siblings could be deprioritized forever even after it
    /// genuinely recovers, since it would never get re-contacted at all.
    #[serde(default = "default_backfill_stale_peer_reprobe_hours")]
    pub stale_peer_reprobe_hours: u64,
}

impl Default for BackfillConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_age_days: default_backfill_max_age_days(),
            fanout: default_backfill_fanout(),
            server_max_concurrent_per_peer:
                default_backfill_server_max_concurrent_per_peer(),
            server_max_concurrent_per_channel:
                default_backfill_server_max_concurrent_per_channel(),
            channel_catchup_interval_hours:
                default_backfill_channel_catchup_interval_hours(),
            catchup_batch_size: default_backfill_catchup_batch_size(),
            max_envelopes_per_response:
                default_backfill_max_envelopes_per_response(),
            total_envelopes_cap: default_backfill_total_envelopes_cap(),
            total_envelopes_refill_per_hour: default_backfill_total_envelopes_refill_per_hour(),
            in_sync_recheck_minutes: default_backfill_in_sync_recheck_minutes(),
            retry_backoff_max_minutes: default_backfill_retry_backoff_max_minutes(),
            stale_peer_threshold: default_backfill_stale_peer_threshold(),
            stale_peer_reprobe_hours: default_backfill_stale_peer_reprobe_hours(),
            news_max_age_days: default_backfill_news_max_age_days(),
            news_catchup_interval_hours:
                default_backfill_news_catchup_interval_hours(),
            news_responder_budget_burst: default_backfill_news_responder_budget_burst(),
            news_responder_budget_refill_per_hour:
                default_backfill_news_responder_budget_refill_per_hour(),
        }
    }
}

fn default_backfill_max_age_days() -> u64 {
    30
}
fn default_backfill_news_max_age_days() -> u64 {
    7
}
fn default_backfill_news_catchup_interval_hours() -> u64 {
    6
}
fn default_backfill_news_responder_budget_burst() -> u64 {
    2_000
}
fn default_backfill_news_responder_budget_refill_per_hour() -> u64 {
    2_000
}
fn default_backfill_fanout() -> usize {
    3
}
fn default_backfill_server_max_concurrent_per_peer() -> usize {
    4
}
fn default_backfill_server_max_concurrent_per_channel() -> usize {
    1
}
fn default_backfill_max_envelopes_per_response() -> usize {
    1000
}
fn default_backfill_total_envelopes_cap() -> usize {
    200_000
}
fn default_backfill_total_envelopes_refill_per_hour() -> u64 {
    10_000
}
fn default_backfill_in_sync_recheck_minutes() -> u64 {
    60
}
fn default_backfill_retry_backoff_max_minutes() -> u64 {
    30
}
fn default_backfill_channel_catchup_interval_hours() -> u64 {
    6
}
fn default_backfill_catchup_batch_size() -> usize {
    25
}
fn default_backfill_stale_peer_threshold() -> u32 {
    3
}
fn default_backfill_stale_peer_reprobe_hours() -> u64 {
    24
}

/// Private-channel-history backfill policy (closes the F2 backfill gap,
/// l2-node 0.138.0+). A federated private channel's history is otherwise
/// permanently lossy for whatever a node missed before federating or
/// while offline — `network::reconcile` (the general backfill protocol)
/// refuses every private-channel request outright (no authenticated
/// membership proof in its wire format). `network::private_channel_sync`
/// closes that gap with an authenticated, membership-checked protocol.
/// Mirrors `BackfillConfig`'s equivalent knobs (a deliberately small
/// subset — this protocol's eligible-peer pool is inherently small and
/// individually authenticated, so it doesn't need `BackfillConfig`'s
/// fanout/stale-peer-comparison machinery).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateChannelSyncConfig {
    /// Master switch. Default `true`.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// How far back a backfill request asks for envelopes, in days.
    /// Default 30. `0` = unlimited.
    #[serde(default = "default_private_channel_sync_max_age_days")]
    pub max_age_days: u64,
    /// How often, in hours, to re-check a `(wallet, channel)` pair whose
    /// sync has already completed (default 6). `0` disables re-checking
    /// completed pairs (a never-completed pair is still always retried).
    #[serde(default = "default_private_channel_sync_channel_catchup_interval_hours")]
    pub channel_catchup_interval_hours: u64,
    /// Max `(wallet, channel)` pairs examined per periodic retry-sweep
    /// tick (default 25). Caps per-tick cost to a fixed batch regardless
    /// of how many channels have been federated locally.
    #[serde(default = "default_private_channel_sync_catchup_batch_size")]
    pub catchup_batch_size: usize,
    /// Responder: burst of the rolling work budget per requesting PEER
    /// (all channels and wallets together), in units (≈ envelopes sent or
    /// rows examined). Default 20_000 (l2-node 0.141.0; replaces the
    /// former fixed per-process lifetime cap of 20,000).
    #[serde(default = "default_private_channel_sync_responder_budget_burst")]
    pub responder_budget_burst: u64,
    /// Responder: refill rate of that budget, in units per hour (default
    /// 5_000; l2-node 0.141.0).
    #[serde(default = "default_private_channel_sync_responder_budget_refill_per_hour")]
    pub responder_budget_refill_per_hour: u64,
    /// Requester: after a session proved a `(wallet, channel)` pair IN
    /// SYNC (nothing new, every envelope a byte-verified duplicate — a
    /// throttle state, never a completion), wait this many minutes (±20 %
    /// jitter) before trying it again (default 60; l2-node 0.141.0).
    #[serde(default = "default_private_channel_sync_in_sync_recheck_minutes")]
    pub in_sync_recheck_minutes: u64,
    /// Requester: cap of the exponential backoff between failing attempts
    /// on a pair, in minutes (default 30; l2-node 0.141.0). A federate call
    /// carrying a fresh wallet claim may bypass the throttle once the last
    /// attempt is at least 60 s old.
    #[serde(default = "default_private_channel_sync_retry_backoff_max_minutes")]
    pub retry_backoff_max_minutes: u64,
    /// Requester: how long, in hours, a persisted resume cursor
    /// (`PRIVATE_CHANNEL_SYNC_RESUME`, l2-node 0.149.0) stays usable after
    /// its last update (default 72). An older row starts the walk over from
    /// the first page. `0` turns the resume cursor off (every session starts
    /// from the first page and no row is written). Soft-clamped to
    /// `1..=720` otherwise.
    #[serde(default = "default_private_channel_sync_resume_ttl_hours")]
    pub resume_ttl_hours: u64,
    /// Requester: a catch-up after a finished walk resumes from the walk's
    /// high-water mark minus this many hours (default 24), so rows that
    /// reached the responder late (offline authors, its own backfill) are
    /// still picked up. Soft-clamped to `1..=720`.
    #[serde(default = "default_private_channel_sync_catchup_overlap_hours")]
    pub catchup_overlap_hours: u64,
}

impl Default for PrivateChannelSyncConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_age_days: default_private_channel_sync_max_age_days(),
            channel_catchup_interval_hours:
                default_private_channel_sync_channel_catchup_interval_hours(),
            catchup_batch_size: default_private_channel_sync_catchup_batch_size(),
            responder_budget_burst: default_private_channel_sync_responder_budget_burst(),
            responder_budget_refill_per_hour:
                default_private_channel_sync_responder_budget_refill_per_hour(),
            in_sync_recheck_minutes: default_private_channel_sync_in_sync_recheck_minutes(),
            retry_backoff_max_minutes: default_private_channel_sync_retry_backoff_max_minutes(),
            resume_ttl_hours: default_private_channel_sync_resume_ttl_hours(),
            catchup_overlap_hours: default_private_channel_sync_catchup_overlap_hours(),
        }
    }
}

fn default_private_channel_sync_max_age_days() -> u64 {
    30
}
fn default_private_channel_sync_channel_catchup_interval_hours() -> u64 {
    6
}
fn default_private_channel_sync_catchup_batch_size() -> usize {
    25
}
fn default_private_channel_sync_responder_budget_burst() -> u64 {
    20_000
}
fn default_private_channel_sync_responder_budget_refill_per_hour() -> u64 {
    5_000
}
fn default_private_channel_sync_in_sync_recheck_minutes() -> u64 {
    60
}
fn default_private_channel_sync_retry_backoff_max_minutes() -> u64 {
    30
}
fn default_private_channel_sync_resume_ttl_hours() -> u64 {
    72
}
fn default_private_channel_sync_catchup_overlap_hours() -> u64 {
    24
}
/// Accepted range of `[private_channel_sync] resume_ttl_hours` when not 0
/// (l2-node 0.149.0; soft clamp).
pub const PRIVATE_SYNC_RESUME_TTL_RANGE: std::ops::RangeInclusive<u64> = 1..=720;
/// Accepted range of `[private_channel_sync] catchup_overlap_hours`
/// (l2-node 0.149.0; soft clamp).
pub const PRIVATE_SYNC_CATCHUP_OVERLAP_RANGE: std::ops::RangeInclusive<u64> = 1..=720;

/// Private-channel lifecycle policy (l2-node 0.149.0, `[private_channels]`,
/// `storage::channel_lifecycle`). A private channel with no local member
/// left is unsubscribed at once and its local data kept for
/// `purge_grace_hours` before cleanup; a member returning within the grace
/// cancels the cleanup. Pinned channels (`[storage] pinned_channels`) are
/// never affected, and public channels never are either.
///
/// Defaults live in the `default_private_channels_*` functions below, in
/// `Config::default_toml()` and in `ogmara.example.toml` — keep all three
/// in step.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateChannelsConfig {
    /// Hours a private channel's local data is kept after its last local
    /// member is gone (default 168 = 7 days). `0` = never clean up (the
    /// gossip topic is still unsubscribed) — this also disables the purge of
    /// creator-DELETED private channels (operator opt-out). Clamped to at
    /// most 8760.
    #[serde(default = "default_private_channels_purge_grace_hours")]
    pub purge_grace_hours: u64,
    /// Seconds between backstop passes that re-apply every pending
    /// lifecycle decision to the gossip subscriptions (default 30; the
    /// normal path is event-driven). Clamped to 5..=600.
    #[serde(default = "default_private_channels_lifecycle_check_interval_secs")]
    pub lifecycle_check_interval_secs: u64,
    /// Seconds between passes of the purge reaper that deletes the local
    /// data of private channels whose grace has run out (default 300).
    /// Clamped to 10..=86400.
    #[serde(default = "default_private_channels_purge_interval_secs")]
    pub purge_interval_secs: u64,
    /// Max rows the purge reaper deletes per pass (default 5000), so a
    /// large channel is removed over several passes instead of stalling the
    /// node. A soft cap: a message's side rows (reactions, edit history,
    /// reports, …) are deleted together with it, so a pass can overshoot;
    /// only a message with 4096 or more rows in one side column family is
    /// spread over several passes. Clamped to 100..=100000.
    #[serde(default = "default_private_channels_purge_batch_rows")]
    pub purge_batch_rows: u64,
}

impl Default for PrivateChannelsConfig {
    fn default() -> Self {
        Self {
            purge_grace_hours: default_private_channels_purge_grace_hours(),
            lifecycle_check_interval_secs: default_private_channels_lifecycle_check_interval_secs(),
            purge_interval_secs: default_private_channels_purge_interval_secs(),
            purge_batch_rows: default_private_channels_purge_batch_rows(),
        }
    }
}

fn default_private_channels_purge_grace_hours() -> u64 {
    168
}
fn default_private_channels_lifecycle_check_interval_secs() -> u64 {
    30
}
fn default_private_channels_purge_interval_secs() -> u64 {
    300
}
fn default_private_channels_purge_batch_rows() -> u64 {
    5000
}

/// Ceiling for `[private_channels] purge_grace_hours` (one year).
pub const MAX_PRIVATE_CHANNELS_PURGE_GRACE_HOURS: u64 = 8760;
/// Bounds for `[private_channels] lifecycle_check_interval_secs`.
pub const PRIVATE_CHANNELS_LIFECYCLE_CHECK_RANGE: std::ops::RangeInclusive<u64> = 5..=600;
/// Bounds for `[private_channels] purge_interval_secs`.
pub const PRIVATE_CHANNELS_PURGE_INTERVAL_RANGE: std::ops::RangeInclusive<u64> = 10..=86_400;
/// Bounds for `[private_channels] purge_batch_rows`.
pub const PRIVATE_CHANNELS_PURGE_BATCH_RANGE: std::ops::RangeInclusive<u64> = 100..=100_000;

/// Ceilings for the l2-node 0.141.0 rolling responder budgets and the
/// requester attempt throttle (`Config::validate`).
const MAX_BUDGET_BURST: u64 = 100_000_000;
const MAX_BUDGET_REFILL_PER_HOUR: u64 = 1_000_000_000;
/// A full burst must refill within a year (longer is a lifetime cap in
/// disguise — the behaviour 0.141.0 removed).
const MAX_BUDGET_FULL_REFILL_HOURS: u64 = 365 * 24;
const MAX_IN_SYNC_RECHECK_MINUTES: u64 = 7 * 24 * 60;
const MAX_RETRY_BACKOFF_MAX_MINUTES: u64 = 24 * 60;
/// Rough upper bound of one public reconcile page's budget charge beyond
/// its chat rows: metadata ride-along (≤ 256 rows + per-type seeks) and the
/// edit/delete ride-along (≤ 2,000 markers + probe). Only drives a warning.
const RECONCILE_RIDE_ALONG_CHARGE_ESTIMATE: u64 = 2_300;
/// Rough upper bound of one private-channel-sync page's budget charge
/// (200-envelope pages plus metadata / ride-along work). Only drives a
/// warning.
const PRIVATE_SYNC_PAGE_CHARGE_ESTIMATE: u64 = 800;

/// Validate one rolling budget + throttle block (l2-node 0.141.0). HARD
/// rejects values that break the runtime (zero, absurd ceilings, a refill
/// slower than a year); only WARNS (`eprintln!`, tracing is not up yet)
/// when the burst is smaller than one page's charge — that still works,
/// it just serves at most about one page per refill interval.
#[allow(clippy::too_many_arguments)]
/// Range checks shared by every rolling responder budget (burst + refill
/// rate): both in range, and a full burst refills within a year.
fn validate_burst_refill(
    section: &str,
    burst_key: &str,
    burst: u64,
    refill_key: &str,
    refill_per_hour: u64,
) -> Result<()> {
    if burst == 0 || burst > MAX_BUDGET_BURST {
        anyhow::bail!("{section}.{burst_key} = {burst} must be in 1..={MAX_BUDGET_BURST}");
    }
    if refill_per_hour == 0 || refill_per_hour > MAX_BUDGET_REFILL_PER_HOUR {
        anyhow::bail!(
            "{section}.{refill_key} = {refill_per_hour} must be in 1..={MAX_BUDGET_REFILL_PER_HOUR}"
        );
    }
    if burst / refill_per_hour > MAX_BUDGET_FULL_REFILL_HOURS {
        anyhow::bail!(
            "{section}.{burst_key} / {section}.{refill_key} = {} h exceeds {MAX_BUDGET_FULL_REFILL_HOURS} h \
             (a full burst must refill within a year)",
            burst / refill_per_hour
        );
    }
    Ok(())
}

fn validate_budget_block(
    section: &str,
    burst_key: &str,
    burst: u64,
    refill_key: &str,
    refill_per_hour: u64,
    in_sync_recheck_minutes: u64,
    retry_backoff_max_minutes: u64,
    page_charge_estimate: u64,
) -> Result<()> {
    validate_burst_refill(section, burst_key, burst, refill_key, refill_per_hour)?;
    if in_sync_recheck_minutes == 0 || in_sync_recheck_minutes > MAX_IN_SYNC_RECHECK_MINUTES {
        anyhow::bail!(
            "{section}.in_sync_recheck_minutes = {in_sync_recheck_minutes} must be in \
             1..={MAX_IN_SYNC_RECHECK_MINUTES}"
        );
    }
    if retry_backoff_max_minutes == 0 || retry_backoff_max_minutes > MAX_RETRY_BACKOFF_MAX_MINUTES {
        anyhow::bail!(
            "{section}.retry_backoff_max_minutes = {retry_backoff_max_minutes} must be in \
             1..={MAX_RETRY_BACKOFF_MAX_MINUTES}"
        );
    }
    if burst < page_charge_estimate {
        eprintln!(
            "WARNING: {section}.{burst_key} = {burst} is below one page's estimated budget \
             charge (~{page_charge_estimate}); peers will be served about one page per \
             refill interval"
        );
    }
    Ok(())
}

/// Direct-message offline store-and-forward policy (spec 3
/// §dm-offline-store-and-forward, l2-node 0.69.0+).
///
/// A node persistently subscribes to the DM gossip topics of the wallets it is
/// "home" for (those tracked in `LOCAL_DM_USERS`) so it receives their DMs even
/// while they are offline, and can serve those DMs back on reconnect. These
/// knobs bound how many such subscriptions the node maintains and how far back
/// the lazy `dm-sync` backfill (Phase 2) reaches.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DmConfig {
    /// Max persistent DM-topic subscriptions this node maintains for its local
    /// users. When the cap is hit, the least-recently-active wallet is evicted
    /// (LRU on `last_active_ms`) and its topic unsubscribed. Default and
    /// maximum 2000 ([`MAX_LOCAL_DM_TOPICS`]); `0` or more becomes that.
    /// Bounds gossipsub subscription state + the startup re-subscribe cost.
    #[serde(default = "default_dm_max_local_subscriptions")]
    pub max_local_subscriptions: usize,
    /// Days a DM row is retained before the reaper deletes it. Also the
    /// natural ceiling on how far back `dm-sync` backfill can reach — you
    /// cannot serve what was reaped. `0` = unlimited. Default 30 (matches the
    /// spec's NOTIFICATIONS retention). Enforced by the DM retention reaper
    /// (`NetworkService::reap_expired_dms`, ticking every `reap_interval_secs`
    /// — audit final pre-mainnet W11, l2-node 0.101.0+).
    #[serde(default = "default_dm_retention_days")]
    pub retention_days: u64,
    /// Lazy `dm-sync` backfill window in days: on a user's first auth this
    /// process, the node pulls only DMs newer than `now - backfill_max_age_days`
    /// from peers. `0` = unlimited. Default 30. Clamped to `retention_days` in
    /// practice. The per-page + total caps in `network::dm_sync` apply on top.
    #[serde(default = "default_dm_backfill_max_age_days")]
    pub backfill_max_age_days: u64,
    /// Max `DM_MESSAGES` rows attributable to a single recipient wallet,
    /// aggregate across all senders/conversations (audit final pre-mainnet
    /// W11). Enforced at write time by REJECTING further incoming DMs to an
    /// at-cap recipient — deliberately NOT by evicting their oldest stored
    /// messages: `DirectMessagePayload.recipient` is an unauthenticated,
    /// sender-chosen field, so an evict-oldest cap would let a single
    /// PoW-solved attacker wallet blow through any cap by addressing many
    /// throwaway DMs at a real victim, then keep evicting the victim's
    /// genuine DM history forever — recreating this same finding's
    /// eviction-attack shape one layer down. `0` = unlimited (test-only).
    /// Default 2000 (comfortably above organic single-recipient volume
    /// within `retention_days`).
    #[serde(default = "default_dm_max_stored_messages_per_recipient")]
    pub max_stored_messages_per_recipient: usize,
    /// How much of that cap strangers may fill, all of them together, so that
    /// a flood of free identities cannot block a wallet's contacts. A sender
    /// is a stranger until the recipient has written to them or invited them to
    /// a private channel, unless the sender is registered. `0` = no separate
    /// share. Default 500. Slots are freed by the retention cleanup only, so
    /// with `retention_days = 0` a used-up share stays used up until the
    /// recipient answers someone.
    #[serde(default = "default_dm_max_stranger_messages_per_recipient")]
    pub max_stranger_messages_per_recipient: usize,
    /// How often the DM retention reaper sweeps `DM_MESSAGES`/`MESSAGES`/
    /// `DM_CONVERSATIONS`/`DM_EDIT_DELETE_MSGS` for rows older than
    /// `retention_days`. Each sweep is batch-capped and resumes from a
    /// persisted cursor (`state_keys::DM_REAP_CURSOR_*`), so a large
    /// post-upgrade backlog drains incrementally across many ticks rather
    /// than blocking. Default 900 (15 min).
    #[serde(default = "default_dm_reap_interval_secs")]
    pub reap_interval_secs: u64,
    /// Server-side: BURST of the dm-sync responder's rolling budget per
    /// requesting peer, all wallets together (default 5_000 units; one unit
    /// ≈ one envelope sent or index row examined — l2-node 0.151.0).
    /// Replaces the former hard-coded LIFETIME cap of 5,000 envelopes per
    /// peer, which only reset when this node restarted.
    #[serde(default = "default_dm_sync_responder_budget_burst")]
    pub sync_responder_budget_burst: u64,
    /// Server-side: refill rate of the dm-sync budget above, in units per
    /// hour (default 2_500; l2-node 0.151.0).
    #[serde(default = "default_dm_sync_responder_budget_refill_per_hour")]
    pub sync_responder_budget_refill_per_hour: u64,
}

impl Default for DmConfig {
    fn default() -> Self {
        Self {
            max_local_subscriptions: default_dm_max_local_subscriptions(),
            retention_days: default_dm_retention_days(),
            backfill_max_age_days: default_dm_backfill_max_age_days(),
            max_stored_messages_per_recipient: default_dm_max_stored_messages_per_recipient(),
            max_stranger_messages_per_recipient: default_dm_max_stranger_messages_per_recipient(),
            reap_interval_secs: default_dm_reap_interval_secs(),
            sync_responder_budget_burst: default_dm_sync_responder_budget_burst(),
            sync_responder_budget_refill_per_hour: default_dm_sync_responder_budget_refill_per_hour(),
        }
    }
}

/// Upper bound of `[dm] max_local_subscriptions` (l2-node 0.168.1): peers accept
/// a bounded number of topics per node.
pub const MAX_LOCAL_DM_TOPICS: usize = 2_000;

fn default_dm_max_local_subscriptions() -> usize {
    MAX_LOCAL_DM_TOPICS
}
fn default_dm_retention_days() -> u64 {
    30
}
fn default_dm_backfill_max_age_days() -> u64 {
    30
}
fn default_dm_max_stored_messages_per_recipient() -> usize {
    2000
}
fn default_dm_max_stranger_messages_per_recipient() -> usize {
    500
}
fn default_dm_reap_interval_secs() -> u64 {
    900
}
fn default_dm_sync_responder_budget_burst() -> u64 {
    5_000
}
fn default_dm_sync_responder_budget_refill_per_hour() -> u64 {
    2_500
}

/// Identity-sync coverage-gap policy (design doc "Closing the Identity-Sync
/// Coverage Gap", l2-node 0.132.0+).
///
/// The original identity-sync (P-1, 0.50.0+) only ever fires when a wallet
/// personally, authenticatedly connects to THIS node — a wallet whose peers
/// only ever see it via gossip-relayed messages never triggers a backfill
/// on this node at all, even after months, if the one live gossip delivery
/// of its ProfileUpdate/Follow/Unfollow is ever missed (peering gap, node
/// restart timing, small-mesh gossip drop — confirmed live: a wallet's
/// display name set 2026-07-27 on one testnet node never reached the
/// other). These knobs close that gap two ways: (1) trigger on first
/// OBSERVING an incomplete-looking author via live gossip, not just on that
/// wallet's own auth; (2) a slow, bounded, resumable-cursor sweep of
/// `USERS` that re-checks previously-seen wallets whose local identity
/// record still looks incomplete (catches a LATER update whose gossip is
/// also missed, which a one-shot trigger alone cannot).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityResyncConfig {
    /// Master switch for BOTH the broadened observed-author trigger and the
    /// periodic sweep. Default true.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// How often, in seconds, the periodic `USERS` staleness sweep ticks.
    /// Default 300 (5 min). **`0` disables BOTH the periodic sweep AND the
    /// observed-author trigger below** — this same tick is also the ONLY
    /// place `max_observed_triggers_per_interval`'s budget is refilled
    /// (re-audit finding: an earlier version of this comment claimed the
    /// observed-author trigger "stays active" at `0`, which was wrong — it
    /// instead runs its initial budget down to 0 within one interval's
    /// worth of gossip and then goes permanently inert, silently, for the
    /// rest of the process's life). There is no way to run the
    /// observed-author trigger without the sweep also running at the same
    /// cadence; set this to a small positive value instead of 0 if the
    /// sweep's own request cost (bounded separately by
    /// `max_retriggers_per_sweep`) needs to be minimized.
    #[serde(default = "default_identity_resync_sweep_interval_secs")]
    pub sweep_interval_secs: u64,
    /// Max `USERS` rows examined per sweep tick (cursor resumes across
    /// ticks, same shape as the DM reaper above). Default 500. Bounds
    /// RocksDB scan cost per tick — NOT network requests, see
    /// `max_retriggers_per_sweep` for the request-rate bound.
    #[serde(default = "default_identity_resync_sweep_batch_size")]
    pub sweep_batch_size: usize,
    /// Max identity-sync pulls the periodic sweep may newly (re-)trigger
    /// per tick, independent of how many incomplete rows it finds in the
    /// batch. Default 5. Bounds the SWEEP's own outbound requests to
    /// 5 pulls / 5 min at the default interval, each racing at most
    /// `identity_sync::FANOUT` (3) peers. Tune down on small meshes; tune
    /// up only alongside peer-count growth, not `USERS` table growth (scan
    /// cost already scales with the table independently via
    /// `sweep_batch_size`/`sweep_interval_secs`). Clamped to 100 in
    /// `Config::validate`.
    #[serde(default = "default_identity_resync_max_retriggers_per_sweep")]
    pub max_retriggers_per_sweep: usize,
    /// Max NEW identity-sync pulls the OBSERVED-AUTHOR trigger (a live
    /// gossip message from an author with no/incomplete local record) may
    /// fire per `sweep_interval_secs` window — refilled on the same tick
    /// as the sweep above. Default 20. **This, not
    /// `max_retriggers_per_sweep`, is the actual DoS-relevant knob**: the
    /// observed-author trigger fires from LIVE GOSSIP, which has no PoW
    /// gate (`pow = None` on the gossip router — verified during the
    /// security audit that added this field) and no per-wallet rate limit
    /// that bites a flood of DISTINCT fresh keypairs (an attacker's cost to
    /// mint one is free). Without this budget, one attacker publishing N
    /// messages under N fresh keys costs this node — and, worse, `identity_
    /// sync::FANOUT` (3) RANDOMLY CHOSEN PEERS PER MESSAGE — N × 3 outbound
    /// identity-sync requests with no ceiling at all; a single published
    /// gossip message fans out network-wide, not just to this node. This
    /// budget bounds that to `max_observed_triggers_per_interval × FANOUT`
    /// requests per `sweep_interval_secs`, full stop, regardless of gossip
    /// volume. Auth-triggered pulls (the original mechanism,
    /// `api/auth.rs`) are UNAFFECTED — they're already IP-rate-limited and
    /// represent a real authenticated user, not gossip observation.
    /// Clamped to 1000 in `Config::validate`.
    #[serde(default = "default_identity_resync_max_observed_triggers_per_interval")]
    pub max_observed_triggers_per_interval: usize,
    /// Server-side: BURST of the identity-sync responder's rolling budget
    /// per `(requesting peer, wallet)` (default 4_000 units; one unit ≈ one
    /// envelope sent or index row examined — l2-node 0.151.0). Replaces the
    /// former hard-coded LIFETIME cap of 4,000 envelopes per (peer, wallet),
    /// which only reset when this node restarted. Not affected by `enabled`
    /// (the responder serves peers regardless).
    #[serde(default = "default_identity_resync_responder_budget_burst")]
    pub responder_budget_burst: u64,
    /// Server-side: refill rate of the identity-sync budget above, in units
    /// per hour (default 1_000; l2-node 0.151.0).
    #[serde(default = "default_identity_resync_responder_budget_refill_per_hour")]
    pub responder_budget_refill_per_hour: u64,
}

impl Default for IdentityResyncConfig {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            sweep_interval_secs: default_identity_resync_sweep_interval_secs(),
            sweep_batch_size: default_identity_resync_sweep_batch_size(),
            max_retriggers_per_sweep: default_identity_resync_max_retriggers_per_sweep(),
            max_observed_triggers_per_interval:
                default_identity_resync_max_observed_triggers_per_interval(),
            responder_budget_burst: default_identity_resync_responder_budget_burst(),
            responder_budget_refill_per_hour: default_identity_resync_responder_budget_refill_per_hour(),
        }
    }
}

fn default_identity_resync_sweep_interval_secs() -> u64 {
    300
}
fn default_identity_resync_sweep_batch_size() -> usize {
    500
}
fn default_identity_resync_max_retriggers_per_sweep() -> usize {
    5
}
fn default_identity_resync_max_observed_triggers_per_interval() -> usize {
    20
}
fn default_identity_resync_responder_budget_burst() -> u64 {
    4_000
}
fn default_identity_resync_responder_budget_refill_per_hour() -> u64 {
    1_000
}

/// Periodic re-verification of channel `creator` claims against the SC's
/// live registry (see `chain::types::ChannelVerificationState`).
/// `ChainScanner::sweep_channel_verification` walks the SC's OWN
/// authoritative id space (`1..=channel_count`, via `sc_views::
/// get_stats`) directly, NOT a cursor over the local `CHANNELS` table —
/// channel_ids are minted strictly sequentially on-chain and never
/// reused, so this space is complete and immune to local-table flooding.
/// Three lanes, each with its OWN reserved share of the per-tick request
/// budget (`chain::scanner::partition_sweep_budget` — a saturated lane
/// can only degrade its own throughput, never another lane's): new ids
/// beyond a high-water mark (closes a fresh squat fast); a bounded
/// rotation through `[channel_count+1, channel_count+
/// PUBLIC_CHANNEL_ID_MARGIN]` (closes squatting an id before it's even
/// real on-chain — `channel_id` otherwise has no upper bound at all; the
/// window's SIZE is capped at ingestion, in `messages::router`'s
/// `ChannelCreate` handler, not merely made expensive to fill); then a
/// round-robin pass re-walking the FULL space including already-verified
/// rows (catches a transfer/stale-import the other two lanes wouldn't
/// revisit). `sweep_batch_size` bounds LOCAL RocksDB work per tick
/// (cheap) for the priority and round-robin lanes specifically — the
/// out-of-range lane's local work is separately bounded by the small,
/// fixed `PUBLIC_CHANNEL_ID_MARGIN` window itself.
/// `max_retriggers_per_sweep` bounds actual outbound Klever calls (a
/// single id can cost 1 or 2 — a correction that also needs
/// `getChannelInfo`'s authoritative type costs 2) and shares `ChainScanner
/// ::throttle_klever_request`'s pacing with this scanner's other Klever
/// RPC calls, so keep it conservative relative to the scanner's overall
/// ~13.3 req/min self-imposed ceiling.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelVerifyConfig {
    /// Master switch for the periodic sweep. Default true.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// How often, in seconds, the periodic verification sweep ticks.
    /// Default 300 (5 min). `0` disables the sweep entirely.
    #[serde(default = "default_channel_verify_sweep_interval_secs")]
    pub sweep_interval_secs: u64,
    /// Max ids/rows LOCALLY considered per sweep tick by the priority and
    /// round-robin lanes (each lane's own cursor resumes across ticks).
    /// Default 500. Bounds RocksDB scan/read cost — NOT Klever RPC calls,
    /// see `max_retriggers_per_sweep` for that bound. The out-of-range
    /// lane does not use this — its per-tick local work is bounded by
    /// the small, fixed `PUBLIC_CHANNEL_ID_MARGIN` window instead.
    #[serde(default = "default_channel_verify_sweep_batch_size")]
    pub sweep_batch_size: usize,
    /// Max outbound Klever calls (`getChannelCreator`/`getChannelInfo`)
    /// the sweep may make per tick, split into an independent reserved
    /// share per lane (`chain::scanner::partition_sweep_budget`),
    /// independent of how many ids each lane finds. Default 5. This is
    /// the Klever-RPC-request budget — keep it small; it shares the
    /// scanner's overall self-imposed rate ceiling with block-height
    /// polling and transaction paging. Clamped to [3, 100] in
    /// `Config::validate` — the floor of 3 guarantees every lane a
    /// nonzero share (see `partition_sweep_budget`'s doc comment).
    #[serde(default = "default_channel_verify_max_retriggers_per_sweep")]
    pub max_retriggers_per_sweep: usize,
    /// Security fix (2026-10-06): require a PRIVATE `ChannelCreate`'s
    /// `channel_id` to verify against its Keccak-256(wallet+slug+ts)
    /// derivation (`docs/specs/05-clients.md` §private-channel-creation)
    /// when the envelope was synced/backfilled (`is_sync = true`) AND no
    /// local `CHANNELS` row for that id already exists — i.e. this
    /// node's first-ever encounter with the id. Closes the
    /// `federate_channel` first-sight-trust residual: without this, a
    /// node's first encounter with a private channel_id trusted
    /// whichever self-signed `ChannelCreate` arrived first, with no way
    /// to tell a genuine creator's envelope from an attacker's. A LIVE
    /// create (not synced) is always required regardless of this flag —
    /// the timestamp-freshness check already ran, so a "legacy" live
    /// create is impossible by construction. Default `true`. `false` only
    /// relaxes first-sight acceptance of a synced/backfilled create
    /// without `id_derivation_ts` (see `MessageRouter::require_private_id_
    /// derivation`). **Since l2-node 0.140.0 it no longer affects
    /// `federate_channel`:** the federation bootstrap gate always requires
    /// and verifies the derivation, because a forged `ChannelCreate` would
    /// otherwise make its signer the "creator" the join gate trusts. A
    /// pre-0.139 private channel without the field therefore cannot be
    /// federated onto a node that has never seen it, even by its creator;
    /// nodes that already hold it are unaffected.
    #[serde(default = "default_true")]
    pub require_private_id_derivation: bool,
    /// Private-channel join gate (l2-node 0.140.0) — unix-ms activation
    /// instant `PRIVATE_JOIN_PROOF_ACTIVATION_MS`. A `ChannelJoin` to a
    /// PRIVATE channel whose own signed timestamp is at or after this
    /// instant must carry a valid signed invite (`ChannelJoinPayload::
    /// invite`); one strictly before it is accepted without proof. This is
    /// the ONE grandfathering knob: it lets pre-existing testnet join
    /// history still backfill, and it is compared against the JOIN's signed
    /// envelope timestamp — on the live path that timestamp is pinned to
    /// ±5 min of now by the drift check, so once this instant has passed a
    /// live proofless join is rejected everywhere. **On mainnet this is
    /// ALWAYS `0`**: any configured value is ignored (forced at config
    /// load by `Config::enforce_mainnet_private_join_activation`, and again
    /// by `MessageRouter::join_proof_activation_ms`). The same
    /// instant also gates the legacy chat auto-add for private channels.
    /// Default: `DEFAULT_PRIVATE_JOIN_PROOF_ACTIVATION_MS` (2026-11-01
    /// 00:00 UTC), a date after the invite-carrying clients ship.
    #[serde(default = "default_private_join_proof_activation_ms")]
    pub private_join_proof_activation_ms: u64,
}

/// The official Ogmara mainnet KApp contract.
pub const MAINNET_CONTRACT_ADDRESS: &str =
    "klv1qqqqqqqqqqqqqpgq8c9yag9vuc2pe64fwvqsq9e8ul8w5zuglf5qfgh7z3";

/// The official Ogmara testnet KApp contract. Only used to refuse a config
/// that pairs it with a mainnet `network_id` (see `Config::validate`).
pub const TESTNET_CONTRACT_ADDRESS: &str =
    "klv1qqqqqqqqqqqqqpgq0ja2j7xwz843ryfsk9vlz6xzsaak590h6pgq7nwr02";

/// Default fresh-node scan start for [`MAINNET_CONTRACT_ADDRESS`]: a few
/// blocks before its first user event (`register`, block 29,751,487). The
/// only earlier transactions are the owner's deploy (29,686,185) and
/// `changeContractName` (29,686,209), which emit nothing the node indexes.
/// The scanner resumes at `start_block + 1`, so this MUST stay strictly
/// below 29,751,487 — raising it to or past that block silently drops the
/// registration from every fresh node.
pub const MAINNET_DEFAULT_START_BLOCK: u64 = 29_751_480;

/// Default for `[channel_verify] private_join_proof_activation_ms`:
/// 2026-11-01T00:00:00Z in unix ms (testnet transition date). Mainnet
/// config sets `0`.
pub const DEFAULT_PRIVATE_JOIN_PROOF_ACTIVATION_MS: u64 = 1_793_491_200_000;

fn default_private_join_proof_activation_ms() -> u64 {
    DEFAULT_PRIVATE_JOIN_PROOF_ACTIVATION_MS
}

impl Default for ChannelVerifyConfig {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            sweep_interval_secs: default_channel_verify_sweep_interval_secs(),
            sweep_batch_size: default_channel_verify_sweep_batch_size(),
            max_retriggers_per_sweep: default_channel_verify_max_retriggers_per_sweep(),
            require_private_id_derivation: default_true(),
            private_join_proof_activation_ms: default_private_join_proof_activation_ms(),
        }
    }
}

fn default_channel_verify_sweep_interval_secs() -> u64 {
    300
}
fn default_channel_verify_sweep_batch_size() -> usize {
    500
}
fn default_channel_verify_max_retriggers_per_sweep() -> usize {
    5
}

/// Persisted-notification retention (audit final pre-mainnet W31,
/// l2-node 0.104.0+). `GET /api/v1/notifications` reads from the
/// `NOTIFICATIONS` CF; before this reaper, nothing ever deleted a row —
/// an attacker posting unbounded messages that each mention the same
/// locally-connected wallet grew the CF without bound (per-message
/// mentions are capped, but there was no bound over time). `store.rs`'s
/// schema comment has long documented "30-day TTL" as the policy; this
/// config makes that policy actually enforced, and operator-tunable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationsConfig {
    /// Days a stored notification is retained before the reaper deletes
    /// it. `0` = unlimited. Default 30 (the long-documented, previously
    /// unenforced policy).
    #[serde(default = "default_notifications_retention_days")]
    pub retention_days: u64,
    /// How often the retention reaper sweeps `NOTIFICATIONS` for expired
    /// rows. Batch-capped and resumes from a persisted cursor, so a
    /// large post-upgrade backlog drains incrementally. Default 900
    /// (15 min) — same cadence as the DM retention reaper (W11).
    #[serde(default = "default_notifications_reap_interval_secs")]
    pub reap_interval_secs: u64,
    /// Max stored notifications per target address, enforced at write
    /// time by evicting the OLDEST stored notification for that address
    /// (Security Audit follow-up, W31). The time-based reaper above
    /// bounds growth only if ingest stays under its fixed drain rate — a
    /// single already-rate-limited sender can flood far faster than that
    /// (30 ChatMessages/min × 50 mentions/message), so this orthogonal
    /// per-address cap bounds worst-case storage regardless of flood
    /// rate. `0` = unlimited (test-only). Default 1000.
    #[serde(default = "default_notifications_max_stored_per_address")]
    pub max_stored_per_address: u64,
}

impl Default for NotificationsConfig {
    fn default() -> Self {
        Self {
            retention_days: default_notifications_retention_days(),
            reap_interval_secs: default_notifications_reap_interval_secs(),
            max_stored_per_address: default_notifications_max_stored_per_address(),
        }
    }
}

fn default_notifications_retention_days() -> u64 {
    30
}
fn default_notifications_reap_interval_secs() -> u64 {
    900
}
fn default_notifications_max_stored_per_address() -> u64 {
    1000
}

/// Device encryption-key tombstone retention (audit final pre-mainnet
/// W15, l2-node 0.105.0+). Every accepted `DeviceEncBinding`/
/// `DeviceEncRevoke` writes a permanent `DEVICE_ENC_KEYS` row keyed by
/// `enc_pub` — active or immediately superseded/revoked — and nothing
/// deleted a tombstoned row before this. This config makes the reaper's
/// cadence/retention operator-tunable, alongside the `DeviceEnc` rate
/// category (`messages/router.rs`) that closes the same growth vector
/// from the ingest side.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceEncConfig {
    /// Days a SUPERSEDE row in `DEVICE_ENC_KEYS` (a device rotated to a new
    /// key) is retained, counted from when it was superseded, before the
    /// reaper deletes it. `0` = unlimited. Never deleted: active keys, rows
    /// with KEM history, and explicit revokes (l2-node 0.156.0 keeps those in
    /// `DEVICE_ENC_REVOKED`). Default 7. A reaped row is not restored by a
    /// replay (its envelope is a Duplicate by `msg_id` / claim): if a later,
    /// earlier-dated revoke of the key that superseded it would make it the
    /// device's newest key again, the device has no active key on this node
    /// until the client re-publishes its unlisted key (protocol §2.4 residual).
    #[serde(default = "default_device_enc_tombstone_retention_days")]
    pub tombstone_retention_days: u64,
    /// How often the reaper sweeps `DEVICE_ENC_KEYS` for expired
    /// tombstones. Default 3600 (1h) — less frequent than the DM/
    /// notification reapers' 900s since this CF grows far more slowly
    /// under both normal use and the tightened `DeviceEnc` rate limit.
    #[serde(default = "default_device_enc_reap_interval_secs")]
    pub reap_interval_secs: u64,
}

impl Default for DeviceEncConfig {
    fn default() -> Self {
        Self {
            tombstone_retention_days: default_device_enc_tombstone_retention_days(),
            reap_interval_secs: default_device_enc_reap_interval_secs(),
        }
    }
}

fn default_device_enc_tombstone_retention_days() -> u64 {
    7
}
fn default_device_enc_reap_interval_secs() -> u64 {
    3600
}

/// Pending channel-delete-claim retention (audit final pre-mainnet W14,
/// l2-node 0.106.0+). A `ChannelDelete` received before this node knows
/// the channel (out-of-order gossip / chain-scan lag) can't be
/// authorized immediately — creator identity isn't knowable until the
/// channel exists — so it's recorded as a pending claim instead of
/// rejected, and consumed (converging to deleted, or silently dropped on
/// a claimant mismatch) the first time the channel is actually created.
/// This config makes the reaper that expires an unclaimed pending row
/// operator-tunable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelDeleteConfig {
    /// Hours a pending delete claim is retained before the reaper expires
    /// it unclaimed. `0` = unlimited. Default 24 — the real bug window is
    /// bounded by chain-scan interval (default 3s) plus normal gossip
    /// propagation, typically low-single-digit seconds, but a node
    /// catching up from a backlog could plausibly take longer; 24h costs
    /// nothing extra since the CF is small and reaped, so there's no
    /// reason to cut the margin close.
    #[serde(default = "default_channel_delete_pending_retention_hours")]
    pub pending_retention_hours: u64,
    /// How often the reaper sweeps `PENDING_CHANNEL_DELETES` for expired
    /// claims. Default 3600 (1h), matching the device-enc reaper's
    /// low-growth cadence — `ChannelDelete` requires on-chain-verified
    /// identity and sits in the 30/hour `ChannelAdmin` rate category, so
    /// this CF grows slowly even under sustained abuse.
    #[serde(default = "default_channel_delete_reap_interval_secs")]
    pub reap_interval_secs: u64,
}

impl Default for ChannelDeleteConfig {
    fn default() -> Self {
        Self {
            pending_retention_hours: default_channel_delete_pending_retention_hours(),
            reap_interval_secs: default_channel_delete_reap_interval_secs(),
        }
    }
}

fn default_channel_delete_pending_retention_hours() -> u64 {
    24
}
fn default_channel_delete_reap_interval_secs() -> u64 {
    3600
}

/// Pending channel-member-removal-claim retention (W18 residual, l2-node
/// 0.108.0+). A `ChannelKick`/`ChannelBan`/`ChannelLeave` for a channel this
/// node doesn't know about yet (out-of-order gossip / chain-scan lag) can't
/// apply its removal (or, for private channels, its P2d key-epoch-floor
/// raise) immediately, so it's recorded as a pending claim instead of
/// silently dropped, and consumed (replayed) the first time the channel is
/// actually created. Same shape as `ChannelDeleteConfig` — this config makes
/// the reaper that expires an unclaimed pending row operator-tunable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelMemberRemovalConfig {
    /// Hours a pending removal claim is retained before the reaper expires
    /// it unclaimed. `0` = unlimited. Default 24, same rationale as
    /// `ChannelDeleteConfig::pending_retention_hours`.
    #[serde(default = "default_channel_member_removal_pending_retention_hours")]
    pub pending_retention_hours: u64,
    /// How often the reaper sweeps `PENDING_CHANNEL_MEMBER_REMOVALS` for
    /// expired claims. Default 3600 (1h), same cadence as the sibling
    /// channel-delete-claim reaper.
    #[serde(default = "default_channel_member_removal_reap_interval_secs")]
    pub reap_interval_secs: u64,
}

impl Default for ChannelMemberRemovalConfig {
    fn default() -> Self {
        Self {
            pending_retention_hours: default_channel_member_removal_pending_retention_hours(),
            reap_interval_secs: default_channel_member_removal_reap_interval_secs(),
        }
    }
}

fn default_channel_member_removal_pending_retention_hours() -> u64 {
    24
}
fn default_channel_member_removal_reap_interval_secs() -> u64 {
    3600
}

/// Trending-news-hashtag aggregation (spec 3 §3.9, protocol §3.15). Feeds
/// `GET /api/v1/news/hot-topics`. Counts are network-wide distinct-post
/// estimates folded from peer `HotTopicsDigest` gossip (0xE1) by HLL union;
/// abuse resistance is a sender-identity gate + per-node contribution clamp +
/// query-time median trim + minimum-contributors gate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HotTopicsConfig {
    /// Master switch for the whole subsystem (ingest sketches, endpoint,
    /// digests). Default true.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Exchange `HotTopicsDigest` gossip with peers for a network-wide count.
    /// `false` → serve this node's own local counts only, `scope` always
    /// `"local"`. Default true.
    #[serde(default = "default_true")]
    pub mesh_enabled: bool,
    /// Rolling window width in hours. Only 24 is meaningful in this version;
    /// validation clamps to `1..=168` and rejects 0. Default 24.
    #[serde(default = "default_hot_topics_window_hours")]
    pub window_hours: u64,
    /// Default `limit` for the endpoint when the caller doesn't specify one.
    #[serde(default = "default_hot_topics_limit_default")]
    pub limit_default: usize,
    /// Operator ceiling on the endpoint's `limit`. Hard-capped at 100
    /// regardless of config. Default 50.
    #[serde(default = "default_hot_topics_limit_cap")]
    pub limit_cap: usize,
    /// Server-side TTL (seconds) for the computed hot-topics result. Rejects
    /// 0. Default 60.
    #[serde(default = "default_hot_topics_cache_ttl_secs")]
    pub cache_ttl_secs: u64,
    /// A tag must reach this many distinct posts (in the merged view, or in
    /// this node's own local view) to appear at all. `>= 1`. Default 2.
    #[serde(default = "default_hot_topics_min_count")]
    pub min_count: u64,
    /// Per-bucket cap on DISTINCT tracked tags. Once hit, a NEW tag for that
    /// bucket is not tracked (existing tags still count). Rejects 0; warns
    /// above 65536. Default 4096.
    #[serde(default = "default_hot_topics_max_tracked_tags_per_bucket")]
    pub max_tracked_tags_per_bucket: usize,
    /// Extra hours a bucket is kept past `window_hours` before hourly
    /// eviction. Default 2.
    #[serde(default = "default_hot_topics_eviction_slack_hours")]
    pub eviction_slack_hours: u64,
    /// Outbound digest cadence (seconds). Clamped to `120..=3600`. Default
    /// 600 (matches `NodeAnnouncement`).
    #[serde(default = "default_hot_topics_publish_interval_secs")]
    pub publish_interval_secs: u64,
    /// Random `0..=publish_jitter_secs` added to the FIRST post-boot digest
    /// publish to avoid a restart thundering herd. Default 60.
    #[serde(default = "default_hot_topics_publish_jitter_secs")]
    pub publish_jitter_secs: u64,
    /// Max buckets carried in one outbound digest (current hour + a few
    /// recent). Default 3.
    #[serde(default = "default_hot_topics_max_buckets_per_digest")]
    pub max_buckets_per_digest: usize,
    /// Max tags per bucket in one digest — sender self-caps, receiver rejects
    /// a digest that exceeds it. Default 48.
    #[serde(default = "default_hot_topics_max_tags_per_digest")]
    pub max_tags_per_digest: usize,
    /// HLL precision. Fixed at 12 in this version — validation rejects any
    /// other value. Default 12.
    #[serde(default = "default_hot_topics_sketch_precision")]
    pub sketch_precision: u8,
    /// Per-tag serialized-sketch wire cap (the dense zstd form is ~4 KiB
    /// worst case). Default 8192.
    #[serde(default = "default_hot_topics_max_sketch_bytes")]
    pub max_sketch_bytes: usize,
    /// Whole-digest-envelope size guard, checked BEFORE msgpack decode.
    /// Default 524288 (512 KiB).
    #[serde(default = "default_hot_topics_digest_max_envelope_bytes")]
    pub digest_max_envelope_bytes: usize,
    /// Max distinct peers whose contribution is tracked per `(tag, bucket)`.
    /// Default 64.
    #[serde(default = "default_hot_topics_digest_max_peers")]
    pub digest_max_peers: usize,
    /// Minimum gap (seconds) between ACCEPTED inbound digests per PeerId —
    /// shares the presence rate-limiter type. Default 300.
    #[serde(default = "default_hot_topics_inbound_rate_limit_secs")]
    pub inbound_rate_limit_secs: u64,
    /// Per-node contribution clamp: an incoming `approx` above this still
    /// unions but WARNs; above `2×` it drops that tag from the digest.
    /// Default 5000.
    #[serde(default = "default_hot_topics_max_node_tag_contribution")]
    pub max_node_tag_contribution: u32,
    /// Query-time cap: reported count `<= trim_multiplier × median(contributor
    /// approx)`. Default 3.
    #[serde(default = "default_hot_topics_trim_multiplier")]
    pub trim_multiplier: u32,
    /// A tag is reported as `scope:"network"` only with at least this many
    /// contributors. Default 2.
    #[serde(default = "default_hot_topics_min_contributors")]
    pub min_contributors: u16,
    /// Below this contributor count the trim falls back to
    /// `local_cardinality × local_only_multiplier` instead of the median.
    /// Default 3.
    #[serde(default = "default_hot_topics_min_contributors_for_trim")]
    pub min_contributors_for_trim: u16,
    /// Fallback trim multiplier vs this node's own local cardinality when
    /// there are too few contributors for a median. Default 4.
    #[serde(default = "default_hot_topics_local_only_multiplier")]
    pub local_only_multiplier: u32,
    /// Fold digests only from nodes whose libp2p PeerId is in the trusted set
    /// — the PeerIds resolved from SC `getActiveNodes` nodes' on-chain
    /// published multiaddrs (`/p2p/<peer_id>`). The digest's self-asserted
    /// `node_address` is never consulted. If true but no `[klever]` RPC is
    /// configured, or the active nodes publish no multiaddrs, the node has no
    /// trusted set and folds **nothing** (it still serves its own local
    /// view). There is no accept-all fallback. Default true.
    #[serde(default = "default_true")]
    pub require_sc_registered_sender: bool,
    /// TTL (seconds) of the cached SC `getActiveNodes` set used by the
    /// sender-identity gate. Default 3600.
    #[serde(default = "default_hot_topics_active_set_refresh_secs")]
    pub active_set_refresh_secs: u64,
    /// PeerIds whose digests are never accepted (in addition to
    /// `[network.presence] denylist`). Default empty.
    #[serde(default)]
    pub digest_denylist: Vec<String>,
}

impl Default for HotTopicsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mesh_enabled: true,
            window_hours: default_hot_topics_window_hours(),
            limit_default: default_hot_topics_limit_default(),
            limit_cap: default_hot_topics_limit_cap(),
            cache_ttl_secs: default_hot_topics_cache_ttl_secs(),
            min_count: default_hot_topics_min_count(),
            max_tracked_tags_per_bucket: default_hot_topics_max_tracked_tags_per_bucket(),
            eviction_slack_hours: default_hot_topics_eviction_slack_hours(),
            publish_interval_secs: default_hot_topics_publish_interval_secs(),
            publish_jitter_secs: default_hot_topics_publish_jitter_secs(),
            max_buckets_per_digest: default_hot_topics_max_buckets_per_digest(),
            max_tags_per_digest: default_hot_topics_max_tags_per_digest(),
            sketch_precision: default_hot_topics_sketch_precision(),
            max_sketch_bytes: default_hot_topics_max_sketch_bytes(),
            digest_max_envelope_bytes: default_hot_topics_digest_max_envelope_bytes(),
            digest_max_peers: default_hot_topics_digest_max_peers(),
            inbound_rate_limit_secs: default_hot_topics_inbound_rate_limit_secs(),
            max_node_tag_contribution: default_hot_topics_max_node_tag_contribution(),
            trim_multiplier: default_hot_topics_trim_multiplier(),
            min_contributors: default_hot_topics_min_contributors(),
            min_contributors_for_trim: default_hot_topics_min_contributors_for_trim(),
            local_only_multiplier: default_hot_topics_local_only_multiplier(),
            require_sc_registered_sender: true,
            active_set_refresh_secs: default_hot_topics_active_set_refresh_secs(),
            digest_denylist: Vec::new(),
        }
    }
}

fn default_hot_topics_window_hours() -> u64 {
    24
}
fn default_hot_topics_limit_default() -> usize {
    20
}
fn default_hot_topics_limit_cap() -> usize {
    50
}
fn default_hot_topics_cache_ttl_secs() -> u64 {
    60
}
fn default_hot_topics_min_count() -> u64 {
    2
}
fn default_hot_topics_max_tracked_tags_per_bucket() -> usize {
    4096
}
fn default_hot_topics_eviction_slack_hours() -> u64 {
    2
}
fn default_hot_topics_publish_interval_secs() -> u64 {
    600
}
fn default_hot_topics_publish_jitter_secs() -> u64 {
    60
}
fn default_hot_topics_max_buckets_per_digest() -> usize {
    3
}
fn default_hot_topics_max_tags_per_digest() -> usize {
    48
}
fn default_hot_topics_sketch_precision() -> u8 {
    12
}
fn default_hot_topics_max_sketch_bytes() -> usize {
    8192
}
fn default_hot_topics_digest_max_envelope_bytes() -> usize {
    524_288
}
fn default_hot_topics_digest_max_peers() -> usize {
    64
}
fn default_hot_topics_inbound_rate_limit_secs() -> u64 {
    300
}
fn default_hot_topics_max_node_tag_contribution() -> u32 {
    5000
}
fn default_hot_topics_trim_multiplier() -> u32 {
    3
}
fn default_hot_topics_min_contributors() -> u16 {
    2
}
fn default_hot_topics_min_contributors_for_trim() -> u16 {
    3
}
fn default_hot_topics_local_only_multiplier() -> u32 {
    4
}
fn default_hot_topics_active_set_refresh_secs() -> u64 {
    3600
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KleverConfig {
    /// Klever node RPC URL (user-configured, not hardcoded).
    #[serde(default)]
    pub node_url: String,
    /// Klever API URL (user-configured, not hardcoded).
    #[serde(default)]
    pub api_url: String,
    /// Ogmara KApp smart contract address.
    #[serde(default)]
    pub contract_address: String,
    /// Block scan interval in milliseconds.
    #[serde(default = "default_scan_interval")]
    pub scan_interval_ms: u64,
    /// Block height to start scanning from (skip blocks before SC deployment).
    /// Only used when the chain cursor is 0 (fresh node). Ignored if the node
    /// has already scanned past this block. Default: 0 (scan from genesis).
    #[serde(default)]
    pub start_block: u64,
}

impl Default for KleverConfig {
    fn default() -> Self {
        Self {
            node_url: String::new(),
            api_url: String::new(),
            contract_address: String::new(),
            scan_interval_ms: default_scan_interval(),
            start_block: 0,
        }
    }
}

/// Ceiling for `ipfs.max_upload_size_mb`: a file is held in memory until IPFS
/// has it.
pub const MAX_UPLOAD_SIZE_MB: u64 = 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpfsConfig {
    /// IPFS HTTP API URL.
    #[serde(default = "default_ipfs_api")]
    pub api_url: String,
    /// IPFS gateway URL. Currently unused: the node serves media by
    /// fetching through `api_url`. Still accepted so existing configs load.
    #[serde(default = "default_ipfs_gateway")]
    pub gateway_url: String,
    /// Largest file users can upload, in MiB (at most [`MAX_UPLOAD_SIZE_MB`],
    /// 0 = no media: neither uploads nor downloads). Published on `/health`. Up to 0.165.0 the API's
    /// general 10 MiB request limit applied as well.
    #[serde(default = "default_max_upload")]
    pub max_upload_size_mb: u64,
    /// Auto-generate thumbnails for images/videos.
    #[serde(default = "default_true")]
    pub auto_thumbnail: bool,
    /// Total bytes (in MiB) the media LRU cache may hold across all
    /// entries (spec 4.1, v0.40 tunable). 256 MiB default — fits a few
    /// thousand small thumbnails or a few hundred reasonable images.
    /// Raise for high-readership nodes; lower on small VMs.
    #[serde(default = "default_media_cache_total_mb")]
    pub media_cache_total_mb: u64,
    /// Per-item cap (in MiB) for the media cache. Items larger than
    /// this are never inserted (large videos stream from IPFS instead).
    /// 16 MiB default. Should be smaller than
    /// `media_cache_total_mb` and `max_upload_size_mb`.
    #[serde(default = "default_media_cache_item_mb")]
    pub media_cache_item_mb: u64,
    /// Max concurrent in-flight `/api/v1/media/:cid` handlers. Caps
    /// peak transient RSS from the media endpoint at roughly
    /// `permits * max_upload_size_mb` MiB. Default 32. Lower for
    /// resource-constrained nodes; raise for high-throughput.
    #[serde(default = "default_media_handler_permits")]
    pub media_handler_permits: usize,
    /// Per-client-IP sub-cap on concurrent media handlers (v0.41).
    /// Stops a single IP from grabbing all `media_handler_permits`
    /// slots with slow requests and starving other clients. Defaults
    /// to 4 of the 32 global permits — generous enough that a real
    /// browser opening multiple tabs is fine, tight enough that one
    /// IP can never monopolize the endpoint. Must be > 0 and
    /// <= `media_handler_permits` (validated at config-load).
    #[serde(default = "default_media_per_ip_permits")]
    pub media_per_ip_permits: usize,
    /// Hard cap on the per-IP limiter's tracking map (v0.42).
    /// Bounds memory growth under an adversarial /24-rotation flood
    /// — an attacker burning through millions of source subnets in
    /// the 5 minutes between background sweeps would otherwise
    /// inflate the DashMap to hundreds of MB. At this cap, the
    /// limiter first runs an inline sweep; if still full, new
    /// (untracked) buckets get 503 Service Unavailable until the map
    /// drains. Existing buckets continue normally — legitimate
    /// clients are never displaced. Default 65,536 ≈ 10 MiB resident.
    #[serde(default = "default_media_max_tracked_ips")]
    pub media_max_tracked_ips: usize,
}

impl Default for IpfsConfig {
    fn default() -> Self {
        Self {
            api_url: default_ipfs_api(),
            gateway_url: default_ipfs_gateway(),
            max_upload_size_mb: default_max_upload(),
            auto_thumbnail: true,
            media_cache_total_mb: default_media_cache_total_mb(),
            media_cache_item_mb: default_media_cache_item_mb(),
            media_handler_permits: default_media_handler_permits(),
            media_per_ip_permits: default_media_per_ip_permits(),
            media_max_tracked_ips: default_media_max_tracked_ips(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiConfig {
    /// REST/WS API listen address.
    #[serde(default = "default_api_addr")]
    pub listen_addr: String,
    /// REST/WS API listen port (default: 41721).
    #[serde(default = "default_api_port")]
    pub listen_port: u16,
    /// Public URL where this node's API is reachable (e.g. "https://node.ogmara.org").
    /// Used to advertise this node in the network node list.
    #[serde(default)]
    pub public_url: Option<String>,
    /// CORS allowed origins.
    #[serde(default = "default_cors")]
    pub cors_origins: Vec<String>,
    /// Rate limit per IP (requests per minute). `/api/v1/health` has its own allowance.
    #[serde(default = "default_rate_limit")]
    pub rate_limit_per_ip: u32,
    /// Trusted-proxy CIDRs for client-IP resolution (v0.42).
    ///
    /// When the immediate TCP peer matches one of these CIDRs (or is
    /// loopback, which is always implicitly trusted), the node walks
    /// the `Forwarded` / `X-Forwarded-For` header right-to-left,
    /// skipping addresses that are themselves trusted proxies, and
    /// reports the first untrusted address as the real client.
    ///
    /// Each entry is a CIDR string (`"10.0.0.0/8"`,
    /// `"2001:db8::/32"`) or a bare host address (`"192.0.2.5"`,
    /// `"::1"`). Validated at config-load; a malformed entry aborts
    /// startup rather than silently degrade to "trust nothing extra"
    /// (which would change the security model from "behaves as
    /// configured" to "behaves as misconfigured").
    ///
    /// Leave empty for the default single-host setup (Apache on
    /// loopback in front of L2). Add CDN/edge ranges for multi-hop
    /// CDN deployments where forwarding-header trust must extend
    /// past the immediate proxy.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Proof-of-Work anti-spam configuration.
    #[serde(default)]
    pub pow: PowConfig,
    /// Admin API configuration.
    #[serde(default)]
    pub admin: AdminConfig,
    /// Per-wallet message rate limits (news posts, l2-node 0.122.0+).
    #[serde(default)]
    pub rate_limits: RateLimitsConfig,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            listen_addr: default_api_addr(),
            listen_port: default_api_port(),
            public_url: None,
            cors_origins: default_cors(),
            rate_limit_per_ip: default_rate_limit(),
            trusted_proxies: Vec::new(),
            pow: PowConfig::default(),
            admin: AdminConfig::default(),
            rate_limits: RateLimitsConfig::default(),
        }
    }
}

/// Compiled hard ceilings for `RateLimitsConfig` fields, enforced by
/// `Config::validate()`. Enforcement of the underlying rate limits is
/// ingress-only (`messages/router.rs` step 6 skips gossiped/synced
/// messages entirely — see `docs/planning/l2-node-rate-limit-rework.md`
/// §1.5), so the network's effective limit is already whatever the most
/// permissive reachable node allows. Without a compiled ceiling, a
/// misconfigured or hostile node's config value alone would determine the
/// mesh-wide spam ceiling. Set at ~10x the shipped defaults: generous
/// headroom for an operator tuning a busy community, still bounded. Lives
/// here (not in `messages::router`) because the `lib` target (integration
/// tests) compiles `config` but not `messages`.
pub const MAX_NEWS_BURST_UNVERIFIED: u32 = 50;
pub const MAX_NEWS_BURST_REGISTERED: u32 = 100;
pub const MAX_NEWS_DAILY_UNVERIFIED: u32 = 500;
pub const MAX_NEWS_DAILY_REGISTERED: u32 = 2_000;

/// Per-wallet message rate limits (l2-node 0.122.0+, rate-limit rework).
///
/// Covers the `NewsPost` category's dual burst/sustained budget, tiered by
/// on-chain registration (`docs/planning/l2-node-rate-limit-rework.md`).
/// Other rate-limited categories (chat, reactions, channel admin, ...) are
/// NOT configurable here — see `RateCategory::limits` in
/// `messages/router.rs` — because enforcement is ingress-only (§1.5 of the
/// plan): a gossiped/synced message skips the limiter entirely, so any
/// configurable value MUST be clamped to a compiled hard ceiling
/// (`MAX_NEWS_*`, defined above) or a single misconfigured/hostile
/// node becomes an unbounded spam ingress for the whole mesh. Out-of-range
/// values are clamped with an `eprintln!` warning at config-load (validation
/// runs before the tracing subscriber is initialized), not rejected —
/// a node stuck in a crash loop over a rate limit is worse than a clamped one.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitsConfig {
    /// News posts allowed per 10-minute burst window, unverified wallets.
    #[serde(default = "default_news_burst_unverified")]
    pub news_burst_unverified: u32,
    /// News posts allowed per 10-minute burst window, on-chain registered wallets.
    #[serde(default = "default_news_burst_registered")]
    pub news_burst_registered: u32,
    /// News posts allowed per rolling day, unverified wallets.
    #[serde(default = "default_news_daily_unverified")]
    pub news_daily_unverified: u32,
    /// News posts allowed per rolling day, on-chain registered wallets.
    #[serde(default = "default_news_daily_registered")]
    pub news_daily_registered: u32,
}

impl Default for RateLimitsConfig {
    fn default() -> Self {
        Self {
            news_burst_unverified: default_news_burst_unverified(),
            news_burst_registered: default_news_burst_registered(),
            news_daily_unverified: default_news_daily_unverified(),
            news_daily_registered: default_news_daily_registered(),
        }
    }
}

fn default_news_burst_unverified() -> u32 {
    5
}
fn default_news_burst_registered() -> u32 {
    20
}
fn default_news_daily_unverified() -> u32 {
    50
}
fn default_news_daily_registered() -> u32 {
    300
}

/// Proof-of-Work anti-spam configuration.
///
/// New wallets must solve a SHA-256 hash puzzle before their first message
/// is accepted. On-chain registered wallets and wallets that already solved
/// a challenge are exempt. The difficulty is measured in leading zero bits.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowConfig {
    /// Enable PoW challenges for unknown wallets.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Difficulty: number of leading zero bits required in the hash.
    /// 20 bits ≈ ~1M hashes ≈ 2-3 seconds on a phone.
    #[serde(default = "default_pow_difficulty")]
    pub difficulty: u8,
    /// Challenge TTL in seconds (default: 300 = 5 minutes).
    #[serde(default = "default_pow_ttl")]
    pub challenge_ttl_seconds: u64,
}

impl Default for PowConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            difficulty: default_pow_difficulty(),
            challenge_ttl_seconds: default_pow_ttl(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminConfig {
    /// Enable admin API.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Serve built-in admin dashboard.
    #[serde(default = "default_true")]
    pub dashboard: bool,
    /// Wallet addresses authorized for remote dashboard access.
    /// Empty list = localhost-only (no auth required from localhost).
    #[serde(default)]
    pub admin_wallets: Vec<String>,
    /// Session token lifetime in hours (default: 24).
    #[serde(default = "default_24")]
    pub session_ttl_hours: u64,
    /// Localhost bypass (l2-node 0.140.0, default `true`): a direct local
    /// request — loopback TCP peer, no proxy header, loopback `Host`,
    /// absent or same-origin `Origin` (see
    /// `trusted_proxies::direct_loopback_request`) — reaches the admin API
    /// without signing in. `false` = every admin request needs an
    /// `admin_wallets` session, local or not. Turn it off when a forwarder
    /// that adds no forwarding header (bare `proxy_pass`, HAProxy without
    /// `forwardfor`, stunnel/socat/`ssh -L`, a Tor hidden service on the
    /// API port) can reach the API port: its remote requests look local.
    #[serde(default = "default_true")]
    pub localhost_bypass: bool,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            dashboard: true,
            admin_wallets: Vec::new(),
            session_ttl_hours: 24,
            localhost_bypass: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    /// Storage engine (only "rocksdb" supported).
    #[serde(default = "default_engine")]
    pub engine: String,
    /// Maximum database size in GB.
    #[serde(default = "default_max_db_size")]
    pub max_db_size_gb: u64,
    /// Channels to always keep data for.
    #[serde(default)]
    pub pinned_channels: Vec<u64>,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            engine: default_engine(),
            max_db_size_gb: default_max_db_size(),
            pinned_channels: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheConfig {
    /// Cache TTL in seconds (0 = no expiry).
    #[serde(default = "default_cache_ttl")]
    pub ttl_seconds: u64,
    /// Max cache size in MB.
    #[serde(default = "default_cache_size")]
    pub max_size_mb: u64,
    /// Auto-pin channels on user interaction.
    #[serde(default = "default_true")]
    pub auto_pin_on_interaction: bool,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            ttl_seconds: default_cache_ttl(),
            max_size_mb: default_cache_size(),
            auto_pin_on_interaction: true,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PushGatewayConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub url: String,
    #[serde(default, skip_serializing)]
    pub auth_token: String,
}

impl std::fmt::Debug for PushGatewayConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushGatewayConfig")
            .field("enabled", &self.enabled)
            .field("url", &self.url)
            .field("auth_token", &if self.auth_token.is_empty() { "<none>" } else { "<redacted>" })
            .finish()
    }
}

impl Default for PushGatewayConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: String::new(),
            auth_token: String::new(),
        }
    }
}

/// State anchoring configuration.
///
/// When enabled, the node submits the anchored state root (v4, its mirror
/// of the Ogmara KApp's users, channels and delegations) sealed at each
/// shared anchor boundary to the Klever blockchain (spec 02 §7, 03 §3.2).
#[derive(Clone, Serialize, Deserialize)]
pub struct AnchoringConfig {
    /// Enable periodic state anchoring to the Klever blockchain.
    #[serde(default)]
    pub enabled: bool,
    /// Anchoring interval in seconds (default: 3600 = ~24 anchors/day).
    /// Rounded to the nearest divisor of 24 h (1, 2, 3, 4, 6, 8, 12 or
    /// 24 h — see [`AnchoringConfig::interval_blocks`]) so nodes anchor
    /// shared block heights; every node anchors every 24 h boundary.
    #[serde(default = "default_anchor_interval")]
    pub interval_seconds: u64,
    /// Optional: hex-encoded 32-byte Ed25519 private key for the anchor wallet.
    /// If absent (or empty string), uses the node's identity key. The
    /// corresponding klv1... address must be registered on the smart contract
    /// via `registerNode` (spec 12 §2.3).
    ///
    /// **Security:** Prefer the `OGMARA_ANCHOR_WALLET_KEY` environment variable
    /// over putting the key in the config file. The key must be on-disk if
    /// `pause_on_shutdown = true` — the SIGTERM handler signs `pauseNode` from
    /// this key without operator interaction.
    ///
    /// **Residency:** the field is wrapped in [`secrecy::SecretString`] so the
    /// hex-string source is zeroized on drop and redacted by `Debug` /
    /// log-formatting paths. `Serialize` is intentionally skipped — the field
    /// must never round-trip through any config-dump output. Consumers reach
    /// the inner `&str` via [`SecretString::expose_secret`] at the two
    /// signing-key derivation callsites only (v0.46.0 Phase C / plan C1).
    /// Empty-string TOML values deserialize to `None`, mirroring pre-0.46.0
    /// behavior where empty meant absent.
    #[serde(default, deserialize_with = "deserialize_wallet_key", skip_serializing)]
    pub wallet_key: Option<SecretString>,
    /// v0.45.0 (spec 13 §6.3): if `true`, the SIGTERM handler signs and
    /// broadcasts a `pauseNode` TX before exit, signaling to other
    /// nodes + clients that this anchorer is going offline gracefully.
    /// Requires `wallet_key` set (env or config) — otherwise the
    /// handler logs a warn and exits without pausing.
    ///
    /// Default false. Enabling this is opt-in because it broadens the
    /// wallet-key threat surface: instead of the key only being used
    /// once-per-hour by the anchoring loop, it's also held in process
    /// memory for shutdown signing. See spec 13 §6.3 wallet-safety
    /// note + the v0.45.0 security audit.
    ///
    /// Contest tenure (SC 0.12.0, spec 12 §2.9a/§2.11): time spent paused
    /// does not count toward this node's 7-day contest tenure — a pause
    /// pushes the clock back by its own length. Resume promptly after
    /// maintenance; until a node has 7 days of unpaused tenure its anchors
    /// do not count toward a trusted root.
    ///
    /// **Restart required for changes:** this flag is read once at
    /// node startup and cloned into `AppState`. Toggling it in the
    /// config file (and sending SIGHUP, or relying on any reload
    /// flow) does NOT update the in-process value — the SIGTERM
    /// handler continues to use whatever was set when the process
    /// started. Operators must restart the node for a change to
    /// take effect. v0.46.0 Phase B3 surfaces this as a banner in
    /// the dashboard Pause card; the live-reload refactor is
    /// deliberately out-of-scope (plan OPEN 3 resolution 2026-05-17).
    #[serde(default)]
    pub pause_on_shutdown: bool,
    /// v0.45.0 (spec 12 §2.10): optional metadata publication for
    /// on-chain peer discovery (spec 13 §4.3 / §6.1).
    #[serde(default)]
    pub metadata: AnchorMetadataConfig,
}

impl std::fmt::Debug for AnchoringConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `<configured>` rather than `<redacted>` — distinguishes
        // "operator set the field, value hidden" from `<none>` ("field
        // absent, no key configured"). The wrapped `SecretString`'s own
        // Debug impl is also redacting, but we keep the manual line for
        // a uniform two-state representation.
        f.debug_struct("AnchoringConfig")
            .field("enabled", &self.enabled)
            .field("interval_seconds", &self.interval_seconds)
            .field(
                "wallet_key",
                &if self.wallet_key.is_some() { "<configured>" } else { "<none>" },
            )
            .field("pause_on_shutdown", &self.pause_on_shutdown)
            .field("metadata", &self.metadata)
            .finish()
    }
}

impl Default for AnchoringConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_seconds: default_anchor_interval(),
            wallet_key: None,
            pause_on_shutdown: false,
            metadata: AnchorMetadataConfig::default(),
        }
    }
}

/// Field-level custom deserializer for `AnchoringConfig.wallet_key`.
/// Accepts a TOML string; empty string maps to `None` (preserves the
/// pre-0.46.0 contract where `wallet_key = ""` and an absent field
/// both meant "use the node identity key"); non-empty wraps in
/// `SecretString` so the source is zeroized on drop.
///
/// The `#[serde(default)]` on the field handles the absent-field case
/// without invoking this function; this is only called when TOML
/// actually contains `wallet_key = "..."`.
///
/// **Residency note (Phase C Security Audit N1):** between the
/// `String::deserialize` call and `SecretString::from(s)` consuming
/// the owned `String`, the hex value briefly lives in a plain heap
/// allocation. `SecretString::from(String)` calls `into_boxed_str()`
/// which reuses the allocation when `capacity == len` but reallocates
/// + copies otherwise — the discarded allocation is freed without
/// zeroize. The window is brief and the threat model already assumes
/// config-file confidentiality on disk (an attacker with heap-residue
/// access typically also has the config), so we accept this gap. The
/// env-var path in `Node::run` has the same property by construction.
fn deserialize_wallet_key<'de, D>(deserializer: D) -> Result<Option<SecretString>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s = String::deserialize(deserializer)?;
    Ok(if s.is_empty() {
        None
    } else {
        Some(SecretString::from(s))
    })
}

/// Convenience accessor — returns `Some(&str)` for the hex-encoded key
/// when configured, `None` when absent. Crosses the `ExposeSecret`
/// boundary so callers don't need to handle the `secrecy` type
/// directly. The returned `&str` borrows from the `SecretString`'s
/// internal `Box<str>` and lives for the lifetime of the `AnchoringConfig`
/// reference.
impl AnchoringConfig {
    pub fn wallet_key_hex(&self) -> Option<&str> {
        self.wallet_key.as_ref().map(|s| s.expose_secret())
    }
}

/// Optional on-chain metadata publication for the anchorer wallet
/// (spec 12 §2.10 `setNodeMetadata`).
///
/// Opt-in (`publish = false` by default) because spec 13 §6.2 treats
/// non-publication as a first-class operator profile — operators can
/// register + anchor without ever appearing in `getActiveNodes` for
/// privacy / regulatory-resilience reasons.
///
/// When `publish = true` and `multiaddrs = []`, the node auto-derives
/// a multiaddr from `[network] listen_port` + `[api] public_url` so
/// the operator doesn't have to hand-construct the string. Operators
/// with non-trivial topology (NAT, anonymizer front, onion) set
/// `multiaddrs` explicitly instead.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AnchorMetadataConfig {
    /// Opt-in flag. Default false — node anchors silently without
    /// appearing in `getActiveNodes`.
    #[serde(default)]
    pub publish: bool,
    /// Explicit multiaddr list (≤ 8 entries, each ≤ 256 bytes per
    /// SC caps). When empty AND `publish = true`, the node
    /// auto-derives a single multiaddr from `[api] public_url`.
    #[serde(default)]
    pub multiaddrs: Vec<String>,
}

/// `[governance]` — auto-execution of this node's OWN node-track
/// governance proposals (l2-node 0.134.0, `chain::governance_autoexec`).
///
/// `executeNodeProposal` is on-chain permissionless (see
/// `smart-contract/src/node_governance.rs`), but historically nothing
/// called it once voting ended — a passed proposal just sat `closed`
/// until an operator noticed and clicked the dashboard Execute button.
/// This section drives a background task that auto-executes ONLY
/// proposals this node itself created, using the exact same signing
/// channel the dashboard button already goes through (no new signing
/// path, no broader trust boundary than a click already had).
///
/// Unlike `[anchoring.metadata]`, default is opt-OUT (`auto_execute =
/// true`) rather than opt-in: the scope is inherently self-limited (a
/// node can never touch another node's proposal) and it removes pure
/// operational friction, not a privacy/visibility trade-off the way
/// `getActiveNodes` publication is. Operators who want to keep the
/// manual-only workflow can still set `auto_execute = false`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernanceConfig {
    /// Auto-execute this node's own passed proposals once voting ends.
    /// Requires `[anchoring] enabled = true` (the task reuses the
    /// anchor wallet's signing channel) — a no-op otherwise.
    #[serde(default = "default_true")]
    pub auto_execute: bool,
    /// How often to check this node's own open proposals for a closed
    /// (passed, unexecuted) tally. Default 900s (15 min) — proposals
    /// run 7-30 days, so promptness here is a courtesy, not a
    /// correctness requirement.
    #[serde(default = "default_governance_check_interval_secs")]
    pub check_interval_secs: u64,
    /// Backoff applied after a submit attempt fails because the anchor
    /// wallet can't pay the tx fee, so a drained wallet doesn't get
    /// hammered every `check_interval_secs` — see
    /// `governance_autoexec`'s module doc. Default 21600s (6h).
    #[serde(default = "default_governance_funds_retry_interval_secs")]
    pub funds_retry_interval_secs: u64,
}

impl Default for GovernanceConfig {
    fn default() -> Self {
        Self {
            auto_execute: true,
            check_interval_secs: default_governance_check_interval_secs(),
            funds_retry_interval_secs: default_governance_funds_retry_interval_secs(),
        }
    }
}

fn default_governance_check_interval_secs() -> u64 {
    900
}
fn default_governance_funds_retry_interval_secs() -> u64 {
    21600
}

/// Snapshot bootstrap configuration (spec 11-snapshot-sync.md).
///
/// Controls peer-to-peer state snapshots: a serving node periodically caches
/// a Merkle-rooted summary of its SC-derived state (users, channels, anchors)
/// so new nodes can bootstrap without scanning millions of Klever blocks.
///
/// **Phase 1 (v0.34):** serve-only — caches a manifest and serves chunks on request.
/// **Phase 2 (v0.35):** opt-in client fetch + quorum + apply path.
/// **Phase 3 (v0.36):** anchor re-verification against Klever; default-on bootstrap.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotConfig {
    // --- Serving (Phase 1+) ---
    /// Whether this node advertises and serves snapshots to peers.
    /// Disable on resource-constrained nodes to skip the periodic cache build.
    #[serde(default = "default_true")]
    pub serve_enabled: bool,
    /// How often to rebuild the cached snapshot from live storage (seconds).
    /// 3600 = once per hour. Lower values are wasteful; higher values mean
    /// fresh joiners replay more blocks after applying the snapshot.
    #[serde(default = "default_snapshot_rebuild_interval")]
    pub serve_rebuild_interval_secs: u64,
    /// Target chunk size in bytes for the per-CF byte stream (default 4 MiB).
    /// Smaller chunks = more parallelism but more overhead; larger = fewer
    /// requests but heavier failure-retry cost.
    #[serde(default = "default_snapshot_chunk_size")]
    pub chunk_size_bytes: u32,
    /// Maximum in-flight chunk responses across all peers. Throttles outbound
    /// bandwidth when many peers are simultaneously bootstrapping.
    #[serde(default = "default_snapshot_max_concurrent")]
    pub serve_max_concurrent_requests: u32,

    // --- Bootstrap / receive (Phase 2+) ---
    /// Whether to fetch a snapshot at startup if conditions are met.
    /// **Defaults to `true` in v0.36+** — Phase 3 added anchor
    /// re-verification against Klever AND producer signature
    /// verification, making the apply path safe to run by default on
    /// fresh nodes. Set to `false` to keep the legacy block-by-block
    /// scan from `start_block`.
    #[serde(default = "default_true")]
    pub bootstrap_enabled: bool,
    /// Only attempt bootstrap when the chain cursor is "fresh" — either zero,
    /// or below the configured `klever.start_block`. Prevents accidentally
    /// rewriting a healthy node's state if `bootstrap_enabled` is flipped on.
    #[serde(default = "default_true")]
    pub bootstrap_only_if_fresh: bool,
    /// Permit applying a snapshot onto a non-empty node (i.e., not fresh
    /// per `bootstrap_only_if_fresh`). Dangerous — the apply path clears
    /// snapshot-domain CFs before writing chunks. Default false.
    #[serde(default)]
    pub allow_apply_over_existing: bool,
    /// Total peers to sample for snapshot quorum.
    #[serde(default = "default_snapshot_quorum_sample")]
    pub quorum_sample_size: u32,
    /// Minimum peers that must agree on the snapshot root before accepting.
    #[serde(default = "default_snapshot_quorum_min")]
    pub quorum_min_peers: u32,
    /// Number of mirrors to fetch chunks from in parallel (clamped to the
    /// number of agreeing peers actually available).
    #[serde(default = "default_snapshot_parallel_fetches")]
    pub parallel_fetches: u32,
    /// Per-chunk retry budget across all mirrors before aborting bootstrap.
    #[serde(default = "default_snapshot_chunk_retries")]
    pub chunk_retries: u32,
    /// How long to wait for snapshot-capable peers before giving up
    /// and falling back to a full chain scan (seconds).
    #[serde(default = "default_snapshot_discovery_timeout")]
    pub discovery_timeout_secs: u64,
    /// Per-request timeout for `Advertise` and `GetManifest` (seconds).
    #[serde(default = "default_snapshot_manifest_timeout")]
    pub manifest_timeout_secs: u64,
    /// Per-request timeout for `GetChunk` (seconds).
    #[serde(default = "default_snapshot_chunk_timeout")]
    pub chunk_timeout_secs: u64,
    /// Hard cap on a single snapshot's combined uncompressed bytes
    /// (sum of `CfManifest.total_bytes`). Reject manifests beyond this.
    #[serde(default = "default_snapshot_max_total_bytes")]
    pub max_total_bytes: u64,
    /// **DANGEROUS — TESTNET / SMALL-NETWORK ONLY.** Skip the Klever
    /// `getStateRoot` re-verification of every anchor in the received
    /// snapshot before applying it.
    ///
    /// Phase 3 (v0.36) made anchor verification mandatory because in a
    /// real multi-anchorer network it's the strongest defense against
    /// a malicious snapshot producer — `getStateRoot` returns only the
    /// quorum-canonical root (`ANCHOR_QUORUM_MIN` = 3 distinct
    /// anchorers must agree on the same root for any given height
    /// before the SC promotes it to canonical). On a single-anchorer
    /// testnet that threshold can never be satisfied → `getStateRoot`
    /// always returns "Anchor not found" → the receiver's
    /// anti-downgrade ratchet (audit Sec W1) trips after >2 newer
    /// NotAnchored claims and the apply is refused.
    ///
    /// Setting this flag to `true` short-circuits the entire anchor
    /// loop. The receiver still verifies quorum (the snapshot root
    /// must be agreed by `quorum_min_peers` peers), Merkle (every
    /// chunk hash-checked + rolled up to the manifest's
    /// `snapshot_root`), and the producer's Ed25519 signature. What
    /// is given up is the on-chain truth check — if your single
    /// trusted producer is dishonest, you have no Klever-based
    /// independent witness.
    ///
    /// Use this exclusively on networks where you control every
    /// participant and the SC's quorum precondition is genuinely
    /// unsatisfiable. Production deployments must leave this `false`
    /// (the default). A loud warning is logged at startup whenever
    /// it is `true`.
    #[serde(default)]
    pub experimental_skip_anchor_verify: bool,
}

impl Default for SnapshotConfig {
    fn default() -> Self {
        Self {
            serve_enabled: true,
            serve_rebuild_interval_secs: default_snapshot_rebuild_interval(),
            chunk_size_bytes: default_snapshot_chunk_size(),
            serve_max_concurrent_requests: default_snapshot_max_concurrent(),
            bootstrap_enabled: true,
            bootstrap_only_if_fresh: true,
            allow_apply_over_existing: false,
            quorum_sample_size: default_snapshot_quorum_sample(),
            quorum_min_peers: default_snapshot_quorum_min(),
            parallel_fetches: default_snapshot_parallel_fetches(),
            chunk_retries: default_snapshot_chunk_retries(),
            discovery_timeout_secs: default_snapshot_discovery_timeout(),
            manifest_timeout_secs: default_snapshot_manifest_timeout(),
            chunk_timeout_secs: default_snapshot_chunk_timeout(),
            max_total_bytes: default_snapshot_max_total_bytes(),
            experimental_skip_anchor_verify: false,
        }
    }
}

fn default_snapshot_rebuild_interval() -> u64 { 3600 }
fn default_snapshot_chunk_size() -> u32 { 4 * 1024 * 1024 }
fn default_snapshot_max_concurrent() -> u32 { 8 }
fn default_snapshot_quorum_sample() -> u32 { 5 }
fn default_snapshot_quorum_min() -> u32 { 3 }
fn default_snapshot_parallel_fetches() -> u32 { 3 }
fn default_snapshot_chunk_retries() -> u32 { 5 }
fn default_snapshot_discovery_timeout() -> u64 { 30 }
fn default_snapshot_manifest_timeout() -> u64 { 10 }
fn default_snapshot_chunk_timeout() -> u64 { 60 }
fn default_snapshot_max_total_bytes() -> u64 { 2 * 1024 * 1024 * 1024 } // 2 GiB

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    /// Log level: trace, debug, info, warn, error.
    #[serde(default = "default_log_level")]
    pub level: String,
    /// Log format: json or pretty.
    #[serde(default = "default_log_format")]
    pub format: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            format: default_log_format(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub telegram: TelegramAlertConfig,
    #[serde(default)]
    pub discord: DiscordAlertConfig,
    #[serde(default)]
    pub webhook: WebhookAlertConfig,
    /// Post alerts to an Ogmara channel using a wallet identity.
    #[serde(default)]
    pub ogmara_channel: OgmaraChannelAlertConfig,
    #[serde(default)]
    pub thresholds: AlertThresholds,
    #[serde(default)]
    pub cooldown: AlertCooldown,
}

impl Default for AlertsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            telegram: TelegramAlertConfig::default(),
            discord: DiscordAlertConfig::default(),
            webhook: WebhookAlertConfig::default(),
            ogmara_channel: OgmaraChannelAlertConfig::default(),
            thresholds: AlertThresholds::default(),
            cooldown: AlertCooldown::default(),
        }
    }
}

/// Configuration for posting alerts to an Ogmara channel (spec 10-dashboard.md §9.4).
///
/// The configured wallet must already be a member of the target channel
/// (joined via a client app before enabling this feature).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OgmaraChannelAlertConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Target channel ID (see spec 10-dashboard.md §2.2 for retrieval).
    #[serde(default)]
    pub channel_id: u64,
    /// Klever address (klv1...) to post alerts as.
    #[serde(default)]
    pub wallet_address: String,
    /// Path to Ed25519 private key file. Prefer OGMARA_ALERT_SIGNING_KEY env var.
    #[serde(default, skip_serializing)]
    pub signing_key_path: String,
}

/// Bot command discovery for `GET /api/v1/channels/{channel_id}/bots`
/// (spec 3 §4.1, l2-node 0.127.0).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotsConfig {
    /// Staleness ceiling on a channel's resolved bot list, in seconds.
    ///
    /// Not a refresh interval — the entry is also evicted early on a membership
    /// change for that channel. A bot editing its commands, or being muted or
    /// banned, needs NO invalidation — only the address list is cached, and
    /// commands and moderation state are re-read on every request. Raising this
    /// therefore only widens the window in which a newly-JOINED bot is missing.
    #[serde(default = "default_bots_cache_ttl")]
    pub channel_bots_cache_ttl_secs: u64,
    /// Hard ceiling on the CHANNEL_MEMBERS scan behind the endpoint. Past it the
    /// handler stops and reports `scan_capped`, rather than returning a partial
    /// list as though it were complete.
    #[serde(default = "default_bots_max_scanned")]
    pub channel_bots_max_members_scanned: usize,
    /// Hard ceiling on how many bots one response may carry.
    ///
    /// NOT redundant with the scan cap: that bounds the INPUT, this bounds the
    /// OUTPUT. A channel well under the scan ceiling can still be almost
    /// entirely bots, and an uncapped response is
    /// `bots x 32 commands x ~224 B` — tens of MB on a path the composer hits on
    /// every channel open.
    #[serde(default = "default_bots_max_returned")]
    pub channel_bots_max_returned: usize,
    /// Max channels held in the discovery cache. Bounds the cache itself; each
    /// entry is a list of bot addresses, not a rendered response.
    #[serde(default = "default_bots_cache_max_entries")]
    pub channel_bots_cache_max_entries: usize,
}

fn default_bots_cache_ttl() -> u64 {
    60
}
fn default_bots_max_scanned() -> usize {
    5000
}
fn default_bots_max_returned() -> usize {
    50
}
fn default_bots_cache_max_entries() -> usize {
    1000
}

impl Default for BotsConfig {
    fn default() -> Self {
        Self {
            channel_bots_cache_ttl_secs: default_bots_cache_ttl(),
            channel_bots_max_members_scanned: default_bots_max_scanned(),
            channel_bots_max_returned: default_bots_max_returned(),
            channel_bots_cache_max_entries: default_bots_cache_max_entries(),
        }
    }
}

/// Metrics collection configuration (spec 10-dashboard.md §10.3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricsConfig {
    /// Enable metrics collection (default: true).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// System metrics sampling interval in seconds.
    #[serde(default = "default_10")]
    pub system_interval_seconds: u64,
    /// IPFS metrics polling interval in seconds.
    #[serde(default = "default_30")]
    pub ipfs_interval_seconds: u64,
    /// Storage metrics polling interval in seconds.
    #[serde(default = "default_60")]
    pub storage_interval_seconds: u64,
    /// Ring buffer capacity (1-minute snapshots to retain).
    #[serde(default = "default_1440")]
    pub history_capacity: u64,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            system_interval_seconds: 10,
            ipfs_interval_seconds: 30,
            storage_interval_seconds: 60,
            history_capacity: 1440,
        }
    }
}

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct TelegramAlertConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Loaded from environment variable in production. Never put in config file.
    #[serde(default, skip_serializing)]
    pub bot_token: String,
    #[serde(default)]
    pub chat_id: String,
}

impl std::fmt::Debug for TelegramAlertConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelegramAlertConfig")
            .field("enabled", &self.enabled)
            .field("bot_token", &if self.bot_token.is_empty() { "<none>" } else { "<redacted>" })
            .field("chat_id", &self.chat_id)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct DiscordAlertConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Loaded from environment variable in production. Never put in config file.
    #[serde(default, skip_serializing)]
    pub webhook_url: String,
}

impl std::fmt::Debug for DiscordAlertConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscordAlertConfig")
            .field("enabled", &self.enabled)
            .field("webhook_url", &if self.webhook_url.is_empty() { "<none>" } else { "<redacted>" })
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WebhookAlertConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertThresholds {
    #[serde(default = "default_60")]
    pub klever_disconnect_seconds: u64,
    #[serde(default = "default_30")]
    pub ipfs_disconnect_seconds: u64,
    #[serde(default = "default_3")]
    pub min_peers: u32,
    #[serde(default = "default_90")]
    pub max_disk_usage_percent: u8,
    #[serde(default = "default_85")]
    pub max_memory_usage_percent: u8,
    #[serde(default = "default_anchor_overdue")]
    pub anchor_overdue_multiplier: f64,
    #[serde(default = "default_100_u64")]
    pub sc_sync_max_lag_blocks: u64,
    #[serde(default = "default_100_u32")]
    pub rate_limit_alert_per_min: u32,
    #[serde(default = "default_50")]
    pub failed_sig_alert_per_min: u32,
    /// Number of consecutive canonicalized heights at which the local
    /// computed root must differ from the on-chain canonical root
    /// before the `anchor_divergence` alert fires (spec 12 §6.1,
    /// spec 10 §9.2). Default 2 — one mismatch could be transient,
    /// two consecutive is a real divergence signal.
    #[serde(default = "default_anchor_divergence_consecutive")]
    pub anchor_divergence_consecutive: u32,
}

impl Default for AlertThresholds {
    fn default() -> Self {
        Self {
            klever_disconnect_seconds: 60,
            ipfs_disconnect_seconds: 30,
            min_peers: 3,
            max_disk_usage_percent: 90,
            max_memory_usage_percent: 85,
            anchor_overdue_multiplier: 2.0,
            sc_sync_max_lag_blocks: 100,
            rate_limit_alert_per_min: 100,
            failed_sig_alert_per_min: 50,
            anchor_divergence_consecutive: default_anchor_divergence_consecutive(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertCooldown {
    /// Minimum seconds between repeated alerts of the same type.
    #[serde(default = "default_300")]
    pub seconds: u64,
}

impl Default for AlertCooldown {
    fn default() -> Self {
        Self { seconds: 300 }
    }
}

// --- Default value functions ---

fn default_listen_port() -> u16 {
    41720
}
fn default_max_peers() -> u32 {
    50
}
fn default_bootstrap_nodes() -> Vec<String> {
    // Empty default — SC-driven discovery (tier 3 per spec 13 §4.3) is
    // the primary boot path from l2-node 0.46.5+. Operators with a
    // non-empty `bootstrap_nodes` list run in hybrid mode (explicit
    // peers + SC supplementary); operators with both empty and
    // `network.sc_discovery.enabled = false` run an isolated subnet
    // (validated at config-load — see `validate`).
    Vec::new()
}
fn default_scan_interval() -> u64 {
    3000
}
fn default_ipfs_api() -> String {
    "http://127.0.0.1:5001".to_string()
}
fn default_ipfs_gateway() -> String {
    "http://127.0.0.1:8080".to_string()
}
fn default_max_upload() -> u64 {
    50
}
fn default_media_cache_total_mb() -> u64 {
    256
}
fn default_media_cache_item_mb() -> u64 {
    16
}
fn default_media_handler_permits() -> usize {
    32
}
fn default_media_per_ip_permits() -> usize {
    4
}
fn default_media_max_tracked_ips() -> usize {
    65_536
}
fn default_api_addr() -> String {
    "127.0.0.1".to_string()
}
fn default_api_port() -> u16 {
    41721
}
fn default_cors() -> Vec<String> {
    // Allow ANY browser origin by default ("*").
    //
    // Ogmara is a decentralized, public-read network: a web client served
    // from ANY origin — ogmara.org, a community fork on another domain, an
    // IPFS gateway, a self-host, localhost — must be able to read whatever
    // node the user points it at. Hardcoding a specific website (the old
    // default listed `https://ogmara.org`) re-centralizes the whole web app
    // onto one domain: if that domain dies or someone forks the app, every
    // node would need reconfiguring before the new client could talk to it.
    // That contradicts the point of running independent nodes.
    //
    // This is SAFE because CORS is not Ogmara's auth boundary. Every write /
    // sensitive endpoint is gated by an Ed25519 request signature, not by
    // origin (see `crate::api::auth`). A page at any origin can read public
    // channels/news (already public), but cannot forge authenticated actions
    // without the user's signing key — which the browser same-origin policy
    // keeps isolated to the real app's origin. No cookies/credentials are
    // used, so the `*`-with-credentials restriction doesn't apply.
    //
    // Operators who deliberately want a node restricted to specific origins
    // can set an explicit `cors_origins` list (e.g. for a private node).
    vec!["*".to_string()]
}
fn default_rate_limit() -> u32 {
    300
}
fn default_pow_difficulty() -> u8 {
    20
}
fn default_pow_ttl() -> u64 {
    300
}
fn default_engine() -> String {
    "rocksdb".to_string()
}
fn default_max_db_size() -> u64 {
    50
}
fn default_cache_ttl() -> u64 {
    86400
}
fn default_cache_size() -> u64 {
    1024
}
fn default_anchor_interval() -> u64 {
    3600
}

/// Klever blocks per hour (4 s blocks, measured on testnet).
pub const BLOCKS_PER_HOUR: u64 = 900;
/// Anchor intervals a node may use, in hours: the divisors of 24, so any
/// mix of nodes shares every 24 h boundary.
pub const ANCHOR_INTERVAL_HOURS: [u64; 8] = [1, 2, 3, 4, 6, 8, 12, 24];

impl AnchoringConfig {
    /// The configured interval rounded to the nearest allowed one (ties go
    /// to the shorter), in hours.
    pub fn interval_hours(&self) -> u64 {
        let wanted = self.interval_seconds;
        ANCHOR_INTERVAL_HOURS
            .into_iter()
            .min_by_key(|h| (h * 3600).abs_diff(wanted))
            .expect("non-empty")
    }

    /// Anchor heights are exactly the multiples of this many blocks.
    pub fn interval_blocks(&self) -> u64 {
        self.interval_hours() * BLOCKS_PER_HOUR
    }
}
fn default_log_level() -> String {
    "info".to_string()
}
fn default_log_format() -> String {
    "json".to_string()
}
fn default_true() -> bool {
    true
}
fn default_60() -> u64 {
    60
}
fn default_30() -> u64 {
    30
}
fn default_3() -> u32 {
    3
}
fn default_90() -> u8 {
    90
}
fn default_85() -> u8 {
    85
}
fn default_anchor_divergence_consecutive() -> u32 {
    2
}

fn default_anchor_overdue() -> f64 {
    2.0
}
fn default_100_u64() -> u64 {
    100
}
fn default_100_u32() -> u32 {
    100
}
fn default_50() -> u32 {
    50
}
fn default_300() -> u64 {
    300
}
fn default_10() -> u64 {
    10
}
fn default_24() -> u64 {
    24
}
fn default_1440() -> u64 {
    1440
}

/// Detect network ID from a Klever node URL.
///
/// Returns "testnet" if the URL contains "testnet", otherwise "mainnet".
/// This is the safe default: unknown URLs are treated as mainnet to prevent
/// testnet nodes from accidentally peering with mainnet.
fn detect_network_id(node_url: &str) -> String {
    if node_url.contains("testnet") {
        "testnet".to_string()
    } else {
        "mainnet".to_string()
    }
}

impl Config {
    /// Load configuration from a TOML file.
    pub fn load(path: &Path) -> Result<Self> {
        let content =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let mut config: Config =
            toml::from_str(&content).with_context(|| format!("parsing {}", path.display()))?;
        config.apply_migrations();
        config.validate()?;
        Ok(config)
    }

    /// Apply runtime migrations for configs created by older versions.
    ///
    /// This ensures existing node operators get critical defaults (like
    /// `network_id` auto-detection) without manually editing their config
    /// files after upgrades.
    fn apply_migrations(&mut self) {
        // NOTE: prior versions (<0.46.5) auto-filled an empty
        // `bootstrap_nodes` with the legacy `node.ogmara.org` seed list.
        // That migration is removed in 0.46.5 because empty is now the
        // intentional default — it triggers pure SC-driven discovery
        // (spec 13 §4.2 / §4.3). Existing operators with an explicit
        // legacy entry in their config.toml retain it (hybrid mode);
        // operators who relied on the previous auto-fill behaviour
        // transition into pure SC discovery on first 0.46.5 boot.

        // Migration: auto-detect network_id from klever.node_url if not set.
        // Configs created before v0.28.0 have no network_id field.
        if self.network.network_id.is_none() {
            let detected = detect_network_id(&self.klever.node_url);
            tracing::info!(
                network_id = %detected,
                "Config migration: auto-detected network_id from klever.node_url"
            );
            self.network.network_id = Some(detected);
        }
    }

    /// Return the resolved network ID (always present after apply_migrations).
    pub fn network_id(&self) -> &str {
        self.network.network_id.as_deref().unwrap_or("mainnet")
    }

    /// Fresh-node scan start for the official mainnet contract (l2-node
    /// 0.154.0): when `klever.start_block` is left at `0` and
    /// `klever.contract_address` is [`MAINNET_CONTRACT_ADDRESS`], start at
    /// [`MAINNET_DEFAULT_START_BLOCK`] instead of genesis. Mainnet holds ~34M
    /// blocks with no Ogmara activity before the contract's first user event,
    /// so a genesis scan cost a first mainnet node ~1.5 days for nothing.
    /// Keyed on the CONTRACT, not `network_id`: the block is a fact about
    /// that contract's history. Any start at or before its first user event
    /// yields the same anchored state (genesis, the deploy block and this
    /// default all converge); a start PAST an event would not. An explicit
    /// non-zero `start_block` is respected unchanged.
    pub(crate) fn apply_mainnet_start_block_default(&mut self) {
        if self.klever.start_block == 0
            && self.klever.contract_address.trim() == MAINNET_CONTRACT_ADDRESS
        {
            self.klever.start_block = MAINNET_DEFAULT_START_BLOCK;
        }
    }

    /// Private-channel join gate (l2-node 0.140.0, security audit B1): on
    /// MAINNET the proofless-join grandfather window must not exist, so
    /// `private_join_proof_activation_ms` is forced to `0` whatever the
    /// config says — the default (a testnet transition date) would
    /// otherwise silently accept proofless private joins on a mainnet node
    /// running a default/generated config until that date, and backdated
    /// proofless joins via backfill forever. Forcing (with a one-time
    /// warning) rather than refusing to start keeps an operator who copied
    /// a testnet config from bricking their node. `MessageRouter` applies
    /// the same rule independently (`join_proof_activation_ms`), so this is
    /// not the only line of defence.
    pub(crate) fn enforce_mainnet_private_join_activation(&mut self) {
        if self.network_id() == "mainnet" && self.channel_verify.private_join_proof_activation_ms != 0 {
            eprintln!(
                "[config] channel_verify.private_join_proof_activation_ms = {} is ignored on \
                 mainnet; forcing 0 (every private-channel join must carry an invite proof).",
                self.channel_verify.private_join_proof_activation_ms,
            );
            self.channel_verify.private_join_proof_activation_ms = 0;
        }
    }

    /// Validate the configuration for consistency.
    ///
    /// Audit Phase 3 Sec W3: snapshot bootstrap (default-on in v0.36+)
    /// relies on Klever's `getStateRoot(block_height)` view for anchor
    /// re-verification — the entire trust model of the apply path. If
    /// `klever.node_url` is plain HTTP an on-path attacker can serve
    /// fabricated `getStateRoot` responses that match a poisoned
    /// snapshot. We warn (not hard-error) at config load so operators
    /// notice; a future version will refuse non-HTTPS outright.
    fn warn_if_non_https_klever_url(&self) {
        let url = self.klever.node_url.trim();
        if url.is_empty() {
            return;
        }
        // Allow localhost / 127.0.0.1 / private LAN URLs (often used in
        // dev / WireGuard setups where TLS terminates elsewhere).
        let is_local = url.starts_with("http://localhost")
            || url.starts_with("http://127.")
            || url.starts_with("http://10.")
            || url.starts_with("http://192.168.")
            || url.starts_with("http://[::1]");
        if url.starts_with("http://") && !is_local {
            tracing::warn!(
                klever_node_url = %url,
                "Snapshot bootstrap re-verifies anchors via Klever RPC. \
                 Using a non-HTTPS klever.node_url lets an on-path attacker forge \
                 getStateRoot responses that match a poisoned snapshot. \
                 Set https:// before enabling snapshot.bootstrap_enabled in production."
            );
        }
    }

    /// Refuse a `[klever]` / `network_id` pair that mixes networks
    /// (l2-node 0.155.0). The generated config is prefilled for mainnet, so
    /// "switching to testnet" by uncommenting only `network_id = "testnet"`
    /// would otherwise run testnet gossip against the mainnet chain and
    /// contract — and re-enable the testnet private-join grandfather window
    /// (`enforce_mainnet_private_join_activation` keys on `network_id`) for
    /// mainnet channels. The URL check only covers the official Klever
    /// hosts: a self-hosted Klever node URL says nothing about its network.
    fn validate_network_consistency(&self) -> Result<()> {
        // Validate network_id if explicitly set (first, so a typo gets this
        // message rather than a confusing mismatch below).
        if let Some(ref nid) = self.network.network_id {
            if nid != "mainnet" && nid != "testnet" {
                anyhow::bail!(
                    "network.network_id must be \"mainnet\" or \"testnet\", got \"{}\"",
                    nid
                );
            }
        }
        let net = self.network_id();
        for (key, url) in [("node_url", &self.klever.node_url), ("api_url", &self.klever.api_url)] {
            let url = url.trim();
            if !url.contains("klever.org") {
                continue;
            }
            let url_net = detect_network_id(url);
            if url_net != net {
                anyhow::bail!(
                    "the node runs on {net} (network_id / node_url) but klever.{key} \
                     ({url}) is a {url_net} endpoint. Set node_url, api_url and \
                     contract_address for the same network (network_id is \
                     auto-detected from node_url; an explicit one must agree)."
                );
            }
        }
        let contract = self.klever.contract_address.trim();
        let contract_net = if contract == MAINNET_CONTRACT_ADDRESS {
            "mainnet"
        } else if contract == TESTNET_CONTRACT_ADDRESS {
            "testnet"
        } else {
            return Ok(());
        };
        if contract_net != net {
            anyhow::bail!(
                "klever.contract_address is the official {contract_net} contract but the \
                 node runs on {net} (network_id / node_url). Use the {net} contract \
                 address, or switch node_url and api_url to {contract_net}."
            );
        }
        Ok(())
    }

    pub fn validate(&mut self) -> Result<()> {
        self.warn_if_non_https_klever_url();
        self.validate_network_consistency()?;
        // Spec 13 §4.2 (l2-node 0.46.5+): refuse to start in the
        // both-empty case. An operator with `bootstrap_nodes = []` AND
        // `sc_discovery.enabled = false` has no way to discover peers
        // at all — the node would idle silently, never joining any
        // network. Fail loudly with a config-fix pointer instead.
        if self.network.bootstrap_nodes.is_empty() && !self.network.sc_discovery.enabled {
            anyhow::bail!(
                "network.bootstrap_nodes = [] AND network.sc_discovery.enabled = false: \
                 no way to discover peers. Either (a) leave sc_discovery.enabled = true \
                 (default) so the node discovers peers from the on-chain registry, or \
                 (b) populate bootstrap_nodes with explicit peer multiaddrs for an \
                 isolated subnet. See docs/specs/13-node-discovery.md §4.2 for the \
                 three supported modes."
            );
        }
        // Spec 13 §4.2: an operator typo of `retry_interval_secs = 0`
        // would yield `tokio::time::sleep(Duration::ZERO)` in the
        // cold-start retry loop and a hot-spin against the Klever
        // endpoint at full thread speed (Security Audit W2, 0.46.5).
        // Floor at 5 seconds — fast enough for any realistic
        // bootstrap recovery, slow enough to never melt an RPC.
        const MIN_SC_DISCOVERY_RETRY_SECS: u64 = 5;
        if self.network.sc_discovery.retry_interval_secs < MIN_SC_DISCOVERY_RETRY_SECS {
            anyhow::bail!(
                "network.sc_discovery.retry_interval_secs = {} is too small \
                 (minimum {} seconds — values lower would hot-spin the SC RPC). \
                 Default is 60.",
                self.network.sc_discovery.retry_interval_secs,
                MIN_SC_DISCOVERY_RETRY_SECS,
            );
        }
        // Code Audit W2: a `max_candidates = 0` would otherwise be
        // silently clamped at construction time. Reject loudly so
        // operator misconfiguration surfaces at config-load.
        if self.network.sc_discovery.max_candidates == 0 {
            anyhow::bail!(
                "network.sc_discovery.max_candidates must be > 0 (default is 5)"
            );
        }
        // `tokio::time::interval` panics on a zero `Duration` — a
        // Code Audit pass on l2-node 0.134.0 found `governance_autoexec`
        // had no guard for this, unlike every other interval-driven
        // config knob in this function, so a `check_interval_secs = 0`
        // (or `funds_retry_interval_secs = 0`, used the same way in the
        // funds-blocked backoff arithmetic) would boot the node fine and
        // panic the background task on its first tick.
        if self.governance.check_interval_secs == 0 {
            anyhow::bail!("governance.check_interval_secs must be > 0 (default is 900)");
        }
        if self.governance.funds_retry_interval_secs == 0 {
            anyhow::bail!("governance.funds_retry_interval_secs must be > 0 (default is 21600)");
        }
        // Spec 3 §4.1 — bot discovery bounds. Zeros here fail SILENTLY rather
        // than loudly: a zero scan cap makes the endpoint return an empty list
        // forever while reporting `scan_capped: true`, and a zero TTL keeps the
        // cache's full memory cost at a 0% hit rate. The scan cap also carries a
        // hard ceiling because it IS the endpoint's DoS bound — an operator who
        // raises it to "unlimited" removes the protection the design relies on.
        if self.bots.channel_bots_max_members_scanned == 0 {
            anyhow::bail!("bots.channel_bots_max_members_scanned must be > 0 (default is 5000)");
        }
        if self.bots.channel_bots_max_members_scanned > 100_000 {
            anyhow::bail!(
                "bots.channel_bots_max_members_scanned must be <= 100000 (default is 5000) — \
                 it is the scan bound on an endpoint clients hit on every channel open"
            );
        }
        if self.bots.channel_bots_max_returned == 0 {
            anyhow::bail!("bots.channel_bots_max_returned must be > 0 (default is 50)");
        }
        if self.bots.channel_bots_cache_ttl_secs == 0 {
            anyhow::bail!("bots.channel_bots_cache_ttl_secs must be > 0 (default is 60)");
        }
        if self.bots.channel_bots_cache_max_entries == 0 {
            anyhow::bail!("bots.channel_bots_cache_max_entries must be > 0 (default is 1000)");
        }
        // Spec 3 §media-fetch (l2-node 0.46.7+) — media peer-fallback
        // tunables. Zero values would either deadlock (fanout=0 fans
        // out to nothing) or hot-spin (timeouts=0 fail immediately).
        // Hard ceilings prevent operator misconfig from amplifying
        // load onto the peer mesh.
        if self.media.peer_fallback_enabled {
            if self.media.peer_fallback_fanout == 0 {
                anyhow::bail!(
                    "media.peer_fallback_fanout must be > 0 when \
                     peer_fallback_enabled = true (default is 3)"
                );
            }
            const MAX_MEDIA_PEER_FALLBACK_FANOUT: usize = 16;
            if self.media.peer_fallback_fanout > MAX_MEDIA_PEER_FALLBACK_FANOUT {
                anyhow::bail!(
                    "media.peer_fallback_fanout = {} exceeds the cap of {} \
                     (per-fetch amplification — reduce or disable)",
                    self.media.peer_fallback_fanout,
                    MAX_MEDIA_PEER_FALLBACK_FANOUT
                );
            }
            if self.media.peer_fallback_connect_timeout_secs == 0 {
                anyhow::bail!(
                    "media.peer_fallback_connect_timeout_secs must be > 0 \
                     (default is 5)"
                );
            }
            if self.media.peer_fallback_read_timeout_secs == 0 {
                anyhow::bail!(
                    "media.peer_fallback_read_timeout_secs must be > 0 \
                     (default is 30)"
                );
            }
            if self.media.peer_fallback_global_concurrent == 0 {
                anyhow::bail!(
                    "media.peer_fallback_global_concurrent must be > 0 \
                     (default is 16)"
                );
            }
            const MAX_MEDIA_PEER_FALLBACK_GLOBAL: usize = 256;
            if self.media.peer_fallback_global_concurrent
                > MAX_MEDIA_PEER_FALLBACK_GLOBAL
            {
                anyhow::bail!(
                    "media.peer_fallback_global_concurrent = {} exceeds the \
                     cap of {} (global outbound footprint — reduce)",
                    self.media.peer_fallback_global_concurrent,
                    MAX_MEDIA_PEER_FALLBACK_GLOBAL
                );
            }
            if self.media.peer_fallback_candidate_cache_secs == 0 {
                anyhow::bail!(
                    "media.peer_fallback_candidate_cache_secs must be > 0 \
                     — would hammer the SC RPC on every fallback fetch \
                     (default is 300)"
                );
            }
        }
        // Spec 1 §channel-history-reconciliation (l2-node 0.47.0+).
        if self.backfill.enabled {
            if self.backfill.fanout == 0 {
                anyhow::bail!(
                    "backfill.fanout must be > 0 when enabled (default 3)"
                );
            }
            const MAX_BACKFILL_FANOUT: usize = 16;
            if self.backfill.fanout > MAX_BACKFILL_FANOUT {
                anyhow::bail!(
                    "backfill.fanout = {} exceeds cap of {} (amplification \
                     — reduce or disable)",
                    self.backfill.fanout,
                    MAX_BACKFILL_FANOUT
                );
            }
            if self.backfill.server_max_concurrent_per_peer == 0 {
                anyhow::bail!(
                    "backfill.server_max_concurrent_per_peer must be > 0 \
                     (default 4)"
                );
            }
            if self.backfill.server_max_concurrent_per_channel == 0 {
                anyhow::bail!(
                    "backfill.server_max_concurrent_per_channel must be > 0 \
                     (default 1)"
                );
            }
            if self.backfill.max_envelopes_per_response == 0 {
                anyhow::bail!(
                    "backfill.max_envelopes_per_response must be > 0 \
                     (default 1000)"
                );
            }
            const MAX_ENVELOPES_PER_RESPONSE_CEILING: usize = 50_000;
            if self.backfill.max_envelopes_per_response
                > MAX_ENVELOPES_PER_RESPONSE_CEILING
            {
                anyhow::bail!(
                    "backfill.max_envelopes_per_response = {} exceeds the \
                     ceiling of {} (single libp2p response cap is ~10 MiB \
                     CBOR; large batches cause memory spikes on the \
                     receiver)",
                    self.backfill.max_envelopes_per_response,
                    MAX_ENVELOPES_PER_RESPONSE_CEILING
                );
            }
            if self.backfill.total_envelopes_cap == 0 {
                anyhow::bail!(
                    "backfill.total_envelopes_cap must be > 0 (default \
                     200000)"
                );
            }
            if self.backfill.max_age_days == 0 {
                anyhow::bail!(
                    "backfill.max_age_days must be > 0 when enabled — use \
                     `enabled = false` to disable backfill entirely"
                );
            }
            if self.backfill.catchup_batch_size == 0 {
                anyhow::bail!(
                    "backfill.catchup_batch_size must be > 0 (default 25)"
                );
            }
            const MAX_CATCHUP_BATCH_SIZE: usize = 10_000;
            if self.backfill.catchup_batch_size > MAX_CATCHUP_BATCH_SIZE {
                anyhow::bail!(
                    "backfill.catchup_batch_size = {} exceeds the ceiling of \
                     {} (each examined channel can fan out up to \
                     `fanout` outbound requests every ~30s — a huge batch \
                     turns the periodic sweep into a request storm)",
                    self.backfill.catchup_batch_size,
                    MAX_CATCHUP_BATCH_SIZE
                );
            }
            // l2-node 0.141.0: rolling responder budget + requester
            // attempt throttle. Inside `enabled` like every other
            // `[backfill]` check (a disabled section may carry zeros — an
            // existing, tested contract); `budget::Gcra::new` clamps a 0
            // burst/refill to 1 so such a config cannot divide by zero.
            validate_budget_block(
                "backfill",
                "total_envelopes_cap",
                u64::try_from(self.backfill.total_envelopes_cap).unwrap_or(u64::MAX),
                "total_envelopes_refill_per_hour",
                self.backfill.total_envelopes_refill_per_hour,
                self.backfill.in_sync_recheck_minutes,
                self.backfill.retry_backoff_max_minutes,
                (self.backfill.max_envelopes_per_response as u64)
                    .saturating_add(RECONCILE_RIDE_ALONG_CHARGE_ESTIMATE),
            )?;
        }
        // `[private_channels]` (l2-node 0.149.0). SOFT clamps: an
        // out-of-range value has an obvious nearest sane value, and refusing
        // to start over a retention knob would be worse than clamping it.
        if self.private_channels.purge_grace_hours > MAX_PRIVATE_CHANNELS_PURGE_GRACE_HOURS {
            eprintln!(
                "[config] private_channels.purge_grace_hours ({}) exceeds the maximum; \
                 clamping to {} (one year). Use 0 to never clean up.",
                self.private_channels.purge_grace_hours, MAX_PRIVATE_CHANNELS_PURGE_GRACE_HOURS,
            );
            self.private_channels.purge_grace_hours = MAX_PRIVATE_CHANNELS_PURGE_GRACE_HOURS;
        }
        let check = self.private_channels.lifecycle_check_interval_secs;
        let clamped = check.clamp(
            *PRIVATE_CHANNELS_LIFECYCLE_CHECK_RANGE.start(),
            *PRIVATE_CHANNELS_LIFECYCLE_CHECK_RANGE.end(),
        );
        if clamped != check {
            eprintln!(
                "[config] private_channels.lifecycle_check_interval_secs ({}) is outside \
                 {}..={}; clamping to {}.",
                check,
                PRIVATE_CHANNELS_LIFECYCLE_CHECK_RANGE.start(),
                PRIVATE_CHANNELS_LIFECYCLE_CHECK_RANGE.end(),
                clamped,
            );
            self.private_channels.lifecycle_check_interval_secs = clamped;
        }
        for (name, value, range) in [
            (
                "purge_interval_secs",
                &mut self.private_channels.purge_interval_secs,
                PRIVATE_CHANNELS_PURGE_INTERVAL_RANGE,
            ),
            (
                "purge_batch_rows",
                &mut self.private_channels.purge_batch_rows,
                PRIVATE_CHANNELS_PURGE_BATCH_RANGE,
            ),
        ] {
            let clamped = (*value).clamp(*range.start(), *range.end());
            if clamped != *value {
                eprintln!(
                    "[config] private_channels.{} ({}) is outside {}..={}; clamping to {}.",
                    name,
                    value,
                    range.start(),
                    range.end(),
                    clamped,
                );
                *value = clamped;
            }
        }
        // Rolling responder budgets of news-sync / dm-sync / identity-sync
        // (l2-node 0.151.0). Validated regardless of any `enabled` switch:
        // the responders serve peers either way. Out-of-range values refuse
        // to start (same contract as the reconcile / private-sync budgets).
        validate_burst_refill(
            "backfill",
            "news_responder_budget_burst",
            self.backfill.news_responder_budget_burst,
            "news_responder_budget_refill_per_hour",
            self.backfill.news_responder_budget_refill_per_hour,
        )?;
        // Peers accept a bounded number of topics (l2-node 0.168.1).
        let max_dm_topics = MAX_LOCAL_DM_TOPICS;
        if self.dm.max_local_subscriptions == 0 || self.dm.max_local_subscriptions > max_dm_topics {
            eprintln!(
                "[config] dm.max_local_subscriptions = {} is not possible; using {max_dm_topics}",
                self.dm.max_local_subscriptions,
            );
            self.dm.max_local_subscriptions = max_dm_topics;
        }
        validate_burst_refill(
            "dm",
            "sync_responder_budget_burst",
            self.dm.sync_responder_budget_burst,
            "sync_responder_budget_refill_per_hour",
            self.dm.sync_responder_budget_refill_per_hour,
        )?;
        validate_burst_refill(
            "identity_resync",
            "responder_budget_burst",
            self.identity_resync.responder_budget_burst,
            "responder_budget_refill_per_hour",
            self.identity_resync.responder_budget_refill_per_hour,
        )?;
        // `[private_channel_sync]` budget + throttle (l2-node 0.141.0) —
        // validated regardless of `enabled`: the responder side serves
        // peers even when this node's own private sync is off.
        validate_budget_block(
            "private_channel_sync",
            "responder_budget_burst",
            self.private_channel_sync.responder_budget_burst,
            "responder_budget_refill_per_hour",
            self.private_channel_sync.responder_budget_refill_per_hour,
            self.private_channel_sync.in_sync_recheck_minutes,
            self.private_channel_sync.retry_backoff_max_minutes,
            PRIVATE_SYNC_PAGE_CHARGE_ESTIMATE,
        )?;
        // `[private_channel_sync]` resume cursor (l2-node 0.149.0). SOFT
        // clamps like `[private_channels]`: 0 keeps its meaning (off).
        let ttl = self.private_channel_sync.resume_ttl_hours;
        if ttl != 0 {
            let clamped = ttl.clamp(*PRIVATE_SYNC_RESUME_TTL_RANGE.start(), *PRIVATE_SYNC_RESUME_TTL_RANGE.end());
            if clamped != ttl {
                eprintln!(
                    "[config] private_channel_sync.resume_ttl_hours ({}) is outside {}..={}; \
                     clamping to {}. Use 0 to turn the resume cursor off.",
                    ttl,
                    PRIVATE_SYNC_RESUME_TTL_RANGE.start(),
                    PRIVATE_SYNC_RESUME_TTL_RANGE.end(),
                    clamped,
                );
                self.private_channel_sync.resume_ttl_hours = clamped;
            }
        }
        let overlap = self.private_channel_sync.catchup_overlap_hours;
        let clamped = overlap.clamp(
            *PRIVATE_SYNC_CATCHUP_OVERLAP_RANGE.start(),
            *PRIVATE_SYNC_CATCHUP_OVERLAP_RANGE.end(),
        );
        if clamped != overlap {
            eprintln!(
                "[config] private_channel_sync.catchup_overlap_hours ({}) is outside {}..={}; \
                 clamping to {}.",
                overlap,
                PRIVATE_SYNC_CATCHUP_OVERLAP_RANGE.start(),
                PRIVATE_SYNC_CATCHUP_OVERLAP_RANGE.end(),
                clamped,
            );
            self.private_channel_sync.catchup_overlap_hours = clamped;
        }
        // Spec 13 §6.4 (l2-node 0.46.9+) — onion-transport surface.
        // We only check the operator-controlled inputs here; the
        // SOCKS5 dialer module enforces the runtime properties (DNS
        // leak, IP fallthrough).
        if self.network.tor.enabled {
            // socks_proxy must parse as `host:port` AND host must be
            // a loopback address. A remote SOCKS proxy would route
            // every onion connection through that server, which the
            // operator must not unwittingly do — it inverts the
            // deanonymisation model. Operators with a real cross-
            // host SOCKS5 need have a documented future override
            // path; v0.46.9 keeps the rule strict.
            let socks = self.network.tor.socks_proxy.trim();
            let parsed: std::net::SocketAddr = socks.parse().with_context(|| {
                format!(
                    "network.tor.socks_proxy = {:?} must be a valid host:port \
                     SocketAddr (default is 127.0.0.1:9050)",
                    socks
                )
            })?;
            if !parsed.ip().is_loopback() {
                anyhow::bail!(
                    "network.tor.socks_proxy = {} must point at a loopback \
                     address (default 127.0.0.1:9050). A non-loopback SOCKS \
                     proxy would route every onion dial through a remote \
                     server, breaking the deanonymisation model. If you \
                     genuinely need a remote SOCKS proxy, raise an issue \
                     describing the threat model.",
                    parsed
                );
            }
            // Hidden-service hostname format check (v3 onion is
            // 56 base32 chars + ".onion" = 62 chars). Allow empty —
            // operators may enable Tor for outbound only (future release).
            let host = self.network.tor.listen_onion_hostname.trim();
            if !host.is_empty() {
                if !host.is_ascii() {
                    anyhow::bail!(
                        "network.tor.listen_onion_hostname must be ASCII"
                    );
                }
                if !host.ends_with(".onion") {
                    anyhow::bail!(
                        "network.tor.listen_onion_hostname = {:?} must end in \
                         '.onion'",
                        host
                    );
                }
                // v3 onion: 56 base32 + ".onion" — v2 is dead since
                // 2021 (Tor 0.4.6). Refuse anything else.
                let stem = &host[..host.len() - ".onion".len()];
                if stem.len() != 56 || !stem.bytes().all(|b| {
                    matches!(b, b'a'..=b'z' | b'2'..=b'7')
                }) {
                    anyhow::bail!(
                        "network.tor.listen_onion_hostname = {:?} must be a \
                         v3 onion address (56 lowercase-base32 chars + \
                         '.onion'); v2 onions were deprecated by Tor in 2021",
                        host
                    );
                }
                if self.network.tor.listen_onion_port == 0 {
                    anyhow::bail!(
                        "network.tor.listen_onion_port must be > 0 when \
                         listen_onion_hostname is set — the inbound listen \
                         needs a non-zero loopback port for the Tor service \
                         to forward to"
                    );
                }
            }
            // advertise_onion_in_metadata requires a hostname AND a
            // port — refuse the case where advertise is on but no
            // hostname is configured (would advertise an empty
            // multiaddr).
            if self.network.tor.advertise_onion_in_metadata
                && (host.is_empty() || self.network.tor.listen_onion_port == 0)
            {
                anyhow::bail!(
                    "network.tor.advertise_onion_in_metadata = true requires \
                     both listen_onion_hostname and listen_onion_port to be \
                     set — cannot advertise an empty onion multiaddr"
                );
            }
        }
        // Spec 13 §10 (l2-node 0.48.0+) — presence-gossip subsystem
        // tunables. Only checked when `enabled = true` so operators
        // who leave the block untouched / disabled never hit these
        // gates.
        if self.network.presence.enabled {
            // Hard ceiling on record TTL (spec 13 §10.3: max 7 days).
            // A larger value would cause peers to keep stale records
            // indefinitely; the topic-validation hook rejects incoming
            // records that exceed the cap, so a self-configured TTL
            // above the cap would also produce records that our own
            // peers would refuse to relay.
            if self.network.presence.record_ttl_secs == 0 {
                anyhow::bail!(
                    "network.presence.record_ttl_secs must be > 0 when \
                     enabled (default 86400 = 24h)"
                );
            }
            if self.network.presence.record_ttl_secs > PRESENCE_MAX_RECORD_TTL_SECS {
                anyhow::bail!(
                    "network.presence.record_ttl_secs = {} exceeds the \
                     spec 13 §10.3 maximum of {} seconds (7 days). Reduce \
                     record_ttl_secs to {} or less.",
                    self.network.presence.record_ttl_secs,
                    PRESENCE_MAX_RECORD_TTL_SECS,
                    PRESENCE_MAX_RECORD_TTL_SECS,
                );
            }
            // Re-broadcast cadence must be strictly less than
            // `record_ttl_secs / 2` so peers always hold a valid record
            // between re-broadcasts (spec 13 §10.5). Zero would hot-spin
            // the publish loop.
            if self.network.presence.rebroadcast_interval_secs == 0 {
                anyhow::bail!(
                    "network.presence.rebroadcast_interval_secs must be > 0 \
                     when enabled (default 21600 = 6h)"
                );
            }
            let half_ttl = self.network.presence.record_ttl_secs / 2;
            if self.network.presence.rebroadcast_interval_secs >= half_ttl {
                anyhow::bail!(
                    "network.presence.rebroadcast_interval_secs = {} must be \
                     strictly less than network.presence.record_ttl_secs / 2 \
                     ({}). Either lower rebroadcast_interval_secs or raise \
                     record_ttl_secs so peers always hold a valid record \
                     between re-broadcasts (spec 13 §10.5).",
                    self.network.presence.rebroadcast_interval_secs,
                    half_ttl,
                );
            }
            // Denylist entries must parse as libp2p PeerIds. Silent
            // dropping would let an operator typo a PeerId and never
            // notice that the bad operator's records still get cached.
            for (idx, entry) in self.network.presence.denylist.iter().enumerate() {
                if entry.trim().is_empty() {
                    anyhow::bail!(
                        "network.presence.denylist[{}] is empty — remove or \
                         replace with a valid libp2p PeerId (base58)",
                        idx,
                    );
                }
                entry.parse::<libp2p::PeerId>().with_context(|| {
                    format!(
                        "network.presence.denylist[{}] = {:?} must be a \
                         valid libp2p PeerId (base58, e.g. \"12D3KooW...\")",
                        idx, entry,
                    )
                })?;
            }
        }
        if self.network.listen_port == 0 {
            anyhow::bail!("network.listen_port must be > 0");
        }
        if self.api.listen_port == 0 {
            anyhow::bail!("api.listen_port must be > 0");
        }
        if self.api.listen_port == self.network.listen_port {
            anyhow::bail!("api.listen_port and network.listen_port must be different");
        }
        // network_id values are checked in validate_network_consistency().
        // Validate media-handler tunables (v0.40). Two classes of check:
        //
        //   HARD REJECTS — values that produce broken runtime behavior:
        //     * zero permits → semaphore deadlocks every request
        //     * zero cache caps → degenerate (cache that holds nothing)
        //     * absurd upper bounds → reverts the v0.39 memory
        //       amplification mitigation
        //
        //   SOFT FIXES — cross-field inconsistencies that DON'T affect
        //   correctness but indicate operator confusion:
        //     * item_mb > total_mb → every cached item evicts everything
        //     * item_mb > max_upload_mb → harmless (items > max_upload
        //       can't enter the system anyway), but suggests the
        //       operator is unaware of the implicit cap
        //
        //   v0.40.1 fix: soft cases now auto-clamp + warn instead of
        //   bailing. Pre-0.40.1 this branch hard-rejected legitimate
        //   pre-v0.40 production configs (e.g. `max_upload_size_mb = 10`
        //   combined with the default `media_cache_item_mb = 16`), which
        //   prevented upgrades. The hard rejects remain to catch values
        //   that actually break runtime.
        if self.ipfs.media_handler_permits == 0 {
            anyhow::bail!("ipfs.media_handler_permits must be > 0 (zero deadlocks the media endpoint)");
        }
        const MAX_MEDIA_PERMITS: usize = 4096;
        if self.ipfs.media_handler_permits > MAX_MEDIA_PERMITS {
            anyhow::bail!(
                "ipfs.media_handler_permits = {} exceeds the safety cap of {}",
                self.ipfs.media_handler_permits,
                MAX_MEDIA_PERMITS
            );
        }
        if self.ipfs.media_cache_total_mb == 0 {
            anyhow::bail!("ipfs.media_cache_total_mb must be > 0");
        }
        if self.ipfs.media_cache_item_mb == 0 {
            anyhow::bail!("ipfs.media_cache_item_mb must be > 0");
        }
        // Per-IP permits (v0.41). HARD reject zero (would 429
        // everyone — endpoint becomes unusable). HARD reject
        // exceeding the global permits (no sub-cap effect; values
        // larger than global silently degrade to "no per-IP cap"
        // which defeats the feature). SOFT clamp the upper bound to
        // global so a misconfigured `per_ip = 9999` with global = 32
        // doesn't fail upgrade — it just gets pulled back to 32.
        if self.ipfs.media_per_ip_permits == 0 {
            anyhow::bail!("ipfs.media_per_ip_permits must be > 0 (zero rejects every media request as 429)");
        }
        if self.ipfs.media_per_ip_permits > self.ipfs.media_handler_permits {
            eprintln!(
                "[config] ipfs.media_per_ip_permits ({}) > ipfs.media_handler_permits ({}); \
                 clamping to {} (per-IP cap can't exceed global cap).",
                self.ipfs.media_per_ip_permits,
                self.ipfs.media_handler_permits,
                self.ipfs.media_handler_permits,
            );
            self.ipfs.media_per_ip_permits = self.ipfs.media_handler_permits;
        }
        // Per-IP tracking map cap (v0.42). HARD reject zero — would
        // make every acquire from an untracked /24 fail-503 (no inline
        // sweep can save it from cap=0). HARD reject absurd ceilings
        // (>16M entries ≈ 2.4 GiB resident) — that's clearly a typo,
        // not a tuning choice. Honest ceilings live well under 1M.
        if self.ipfs.media_max_tracked_ips == 0 {
            anyhow::bail!(
                "ipfs.media_max_tracked_ips must be > 0 (zero would 503 every new client)",
            );
        }
        const MAX_TRACKED_IPS_CEILING: usize = 16_777_216; // 2^24
        if self.ipfs.media_max_tracked_ips > MAX_TRACKED_IPS_CEILING {
            anyhow::bail!(
                "ipfs.media_max_tracked_ips = {} exceeds the safety ceiling of {} entries",
                self.ipfs.media_max_tracked_ips,
                MAX_TRACKED_IPS_CEILING
            );
        }
        // 64 GiB is a generous ceiling for the total cache — beyond
        // this you're shifting the bottleneck to host memory. Configure
        // explicitly with a justification.
        const MAX_MEDIA_CACHE_TOTAL_MB: u64 = 65_536;
        if self.ipfs.media_cache_total_mb > MAX_MEDIA_CACHE_TOTAL_MB {
            anyhow::bail!(
                "ipfs.media_cache_total_mb = {} exceeds the safety cap of {} MiB",
                self.ipfs.media_cache_total_mb,
                MAX_MEDIA_CACHE_TOTAL_MB
            );
        }
        // SOFT FIXES below — auto-clamp and emit a warning rather than
        // bailing. `eprintln` is used instead of `tracing::warn` because
        // validation runs BEFORE the tracing subscriber is initialized;
        // a tracing warn would be silently dropped.
        //
        // SOFT clamp: configs with larger values started before 0.166.0.
        if self.ipfs.max_upload_size_mb > MAX_UPLOAD_SIZE_MB {
            eprintln!(
                "[config] ipfs.max_upload_size_mb ({}) is above the maximum; clamping to {}.",
                self.ipfs.max_upload_size_mb, MAX_UPLOAD_SIZE_MB,
            );
            self.ipfs.max_upload_size_mb = MAX_UPLOAD_SIZE_MB;
        }
        // Per-item cap larger than max upload: items that large can't
        // enter the system in the first place, so the over-spec is
        // harmless. Clamp to keep the displayed config self-consistent.
        if self.ipfs.media_cache_item_mb > self.ipfs.max_upload_size_mb {
            eprintln!(
                "[config] ipfs.media_cache_item_mb ({}) > ipfs.max_upload_size_mb ({}); \
                 clamping to {} (items larger than max_upload can't enter the system).",
                self.ipfs.media_cache_item_mb,
                self.ipfs.max_upload_size_mb,
                self.ipfs.max_upload_size_mb,
            );
            self.ipfs.media_cache_item_mb = self.ipfs.max_upload_size_mb;
        }
        // Per-item cap larger than total cache: each cached item would
        // evict every other item. Clamp so the LRU has room to keep
        // SOMETHING after each insert.
        if self.ipfs.media_cache_item_mb > self.ipfs.media_cache_total_mb {
            eprintln!(
                "[config] ipfs.media_cache_item_mb ({}) > ipfs.media_cache_total_mb ({}); \
                 clamping to {} (cap per item must fit within total cache).",
                self.ipfs.media_cache_item_mb,
                self.ipfs.media_cache_total_mb,
                self.ipfs.media_cache_total_mb,
            );
            self.ipfs.media_cache_item_mb = self.ipfs.media_cache_total_mb;
        }
        // audit 2026-06-07 (W21): PoW difficulty is leading-zero bits and is
        // fed unclamped into the solver. A typo or hostile config (e.g. 250)
        // would make the puzzle effectively unsolvable (2^250 hashes) and hang
        // every new client forever. Clamp to a sane ceiling — 32 bits (~4B
        // hashes) is already at the edge of acceptable on a phone. SOFT clamp +
        // warn, matching the media-cache fixes above.
        const MAX_POW_DIFFICULTY: u8 = 32;
        if self.api.pow.difficulty > MAX_POW_DIFFICULTY {
            eprintln!(
                "[config] api.pow.difficulty ({}) exceeds the safe maximum; \
                 clamping to {} leading-zero bits (higher values make PoW \
                 unsolvable and hang new clients).",
                self.api.pow.difficulty, MAX_POW_DIFFICULTY,
            );
            self.api.pow.difficulty = MAX_POW_DIFFICULTY;
        }
        // Rate-limit rework (l2-node 0.122.0): news-post budgets are
        // operator-configurable but enforcement is ingress-only (a
        // gossiped/synced message skips the limiter — see
        // `messages/router.rs` step 6), so the network's effective limit is
        // already whatever the most permissive reachable node allows. A
        // config value above the compiled ceiling would turn one
        // misconfigured or hostile node into an unbounded spam ingress for
        // the whole mesh. SOFT clamp + warn, matching the PoW-difficulty
        // clamp above — a node stuck in a crash loop over a rate limit is
        // worse than a clamped one.
        macro_rules! clamp_rate_limit {
            ($field:ident, $max:expr, $label:literal) => {
                if self.api.rate_limits.$field > $max {
                    eprintln!(
                        "[config] api.rate_limits.{} ({}) exceeds the compiled maximum \
                         ({}) for {}; clamping.",
                        stringify!($field),
                        self.api.rate_limits.$field,
                        $max,
                        $label,
                    );
                    self.api.rate_limits.$field = $max;
                }
            };
        }
        clamp_rate_limit!(
            news_burst_unverified,
            MAX_NEWS_BURST_UNVERIFIED,
            "unverified news-post bursts"
        );
        clamp_rate_limit!(
            news_burst_registered,
            MAX_NEWS_BURST_REGISTERED,
            "registered news-post bursts"
        );
        clamp_rate_limit!(
            news_daily_unverified,
            MAX_NEWS_DAILY_UNVERIFIED,
            "unverified daily news posts"
        );
        clamp_rate_limit!(
            news_daily_registered,
            MAX_NEWS_DAILY_REGISTERED,
            "registered daily news posts"
        );
        // Trusted-proxy CIDRs (v0.42). Parse-validate each entry at
        // load time; HARD reject on first malformed entry. Silently
        // dropping a bad CIDR would flip the security model: an
        // operator who typo'd "10.0.0/8" expecting it to cover
        // "10.0.0.0/8" would have the immediate peer NOT trusted —
        // requests from their proxy would return the proxy IP, not
        // the real client, which the operator wouldn't notice until
        // their rate-limit metrics looked off.
        for (idx, entry) in self.api.trusted_proxies.iter().enumerate() {
            crate::trusted_proxies::TrustedProxy::parse(entry).with_context(|| {
                format!("api.trusted_proxies[{}] = {:?}", idx, entry)
            })?;
        }

        // Hot Topics aggregation (spec 3 §3.9, l2-node 0.124.0+). Only
        // gated when `enabled` — an operator who leaves the block at its
        // defaults never trips these. Zero values that would hot-spin a
        // loop or make the endpoint degenerate are HARD rejects; a
        // too-wide window or a too-fast publish cadence is a SOFT clamp
        // (a node crash-looping over a trending-widget knob is worse).
        if self.hot_topics.enabled {
            let ht = &mut self.hot_topics;
            if ht.sketch_precision != 12 {
                anyhow::bail!(
                    "hot_topics.sketch_precision = {} is unsupported — this version \
                     only implements p = 12 (the on-wire sketch format is fixed). \
                     Remove the override or set it to 12.",
                    ht.sketch_precision
                );
            }
            if ht.window_hours == 0 {
                anyhow::bail!("hot_topics.window_hours must be > 0 (default 24)");
            }
            if ht.window_hours > 168 {
                eprintln!(
                    "[config] hot_topics.window_hours ({}) exceeds the 168h (7d) \
                     maximum; clamping.",
                    ht.window_hours
                );
                ht.window_hours = 168;
            }
            if ht.eviction_slack_hours > 168 {
                eprintln!(
                    "[config] hot_topics.eviction_slack_hours ({}) is very large; \
                     clamping to 168 (window_hours + slack must stay well under \
                     u64 to avoid overflow in the bucket math).",
                    ht.eviction_slack_hours
                );
                ht.eviction_slack_hours = 168;
            }
            if ht.cache_ttl_secs == 0 {
                anyhow::bail!(
                    "hot_topics.cache_ttl_secs must be > 0 (zero recomputes the \
                     result on every request; default 60)"
                );
            }
            if ht.min_count == 0 {
                anyhow::bail!("hot_topics.min_count must be >= 1 (default 2)");
            }
            if ht.max_tracked_tags_per_bucket == 0 {
                anyhow::bail!(
                    "hot_topics.max_tracked_tags_per_bucket must be > 0 (default 4096)"
                );
            }
            if ht.max_tracked_tags_per_bucket > 65_536 {
                eprintln!(
                    "[config] hot_topics.max_tracked_tags_per_bucket ({}) is very \
                     large — write amplification from tag-spam is bounded only by \
                     this value.",
                    ht.max_tracked_tags_per_bucket
                );
            }
            if ht.publish_interval_secs < 120 {
                eprintln!(
                    "[config] hot_topics.publish_interval_secs ({}) is below the 120s \
                     floor; clamping (a faster cadence just floods the /network topic).",
                    ht.publish_interval_secs
                );
                ht.publish_interval_secs = 120;
            }
            if ht.publish_interval_secs > 3600 {
                eprintln!(
                    "[config] hot_topics.publish_interval_secs ({}) exceeds the 3600s \
                     ceiling; clamping.",
                    ht.publish_interval_secs
                );
                ht.publish_interval_secs = 3600;
            }
            if ht.inbound_rate_limit_secs == 0 {
                anyhow::bail!(
                    "hot_topics.inbound_rate_limit_secs must be > 0 (zero accepts an \
                     unbounded digest rate per peer; default 300)"
                );
            }
            if ht.max_buckets_per_digest == 0 || ht.max_tags_per_digest == 0 {
                anyhow::bail!(
                    "hot_topics.max_buckets_per_digest and max_tags_per_digest must \
                     both be > 0 (defaults 3 and 48)"
                );
            }
            // Upper clamps — `build_and_sign_digest` runs on the swarm event
            // loop, so a grossly oversized value would stall it each publish
            // interval (Auditor N2). Operator-self-harm only; receivers reject
            // oversized digests via their own caps.
            if ht.max_buckets_per_digest > 24 {
                eprintln!(
                    "[config] hot_topics.max_buckets_per_digest ({}) exceeds 24; clamping.",
                    ht.max_buckets_per_digest
                );
                ht.max_buckets_per_digest = 24;
            }
            if ht.max_tags_per_digest > 512 {
                eprintln!(
                    "[config] hot_topics.max_tags_per_digest ({}) exceeds 512; clamping.",
                    ht.max_tags_per_digest
                );
                ht.max_tags_per_digest = 512;
            }
            if ht.digest_max_envelope_bytes < 4096 {
                anyhow::bail!(
                    "hot_topics.digest_max_envelope_bytes = {} is too small — a single \
                     sketch alone can approach 4 KiB (default 524288)",
                    ht.digest_max_envelope_bytes
                );
            }
            if ht.publish_jitter_secs > 3600 {
                eprintln!(
                    "[config] hot_topics.publish_jitter_secs ({}) exceeds 3600; \
                     clamping (also guards the `% (jitter + 1)` in the publish \
                     timer against overflow).",
                    ht.publish_jitter_secs
                );
                ht.publish_jitter_secs = 3600;
            }
            if ht.digest_max_envelope_bytes > 8 * 1024 * 1024 {
                eprintln!(
                    "[config] hot_topics.digest_max_envelope_bytes ({}) exceeds the \
                     8 MiB ceiling; clamping (this gates a pre-decode allocation).",
                    ht.digest_max_envelope_bytes
                );
                ht.digest_max_envelope_bytes = 8 * 1024 * 1024;
            }
            if ht.max_sketch_bytes == 0 {
                anyhow::bail!(
                    "hot_topics.max_sketch_bytes must be > 0 (zero rejects every \
                     peer sketch, silently disabling the mesh; default 8192)"
                );
            }
            if ht.digest_max_peers == 0 || ht.digest_max_peers > u16::MAX as usize {
                anyhow::bail!(
                    "hot_topics.digest_max_peers must be 1..={} (default 64) — it \
                     caps the distinct-contributor map per (tag, bucket)",
                    u16::MAX
                );
            }
            if ht.min_contributors == 0 {
                anyhow::bail!(
                    "hot_topics.min_contributors must be >= 1 (0 marks every tag \
                     network-scope; default 2)"
                );
            }
            if ht.min_contributors_for_trim == 0 {
                anyhow::bail!(
                    "hot_topics.min_contributors_for_trim must be >= 1 (default 3)"
                );
            }
            if ht.local_only_multiplier == 0 {
                anyhow::bail!(
                    "hot_topics.local_only_multiplier must be >= 1 (default 4)"
                );
            }
            if ht.max_node_tag_contribution == 0 {
                anyhow::bail!(
                    "hot_topics.max_node_tag_contribution must be >= 1 (default 5000)"
                );
            }
            if ht.active_set_refresh_secs < 60 {
                eprintln!(
                    "[config] hot_topics.active_set_refresh_secs ({}) is below 60; \
                     clamping (avoids hammering the SC RPC).",
                    ht.active_set_refresh_secs
                );
                ht.active_set_refresh_secs = 60;
            }
            if ht.trim_multiplier == 0 {
                anyhow::bail!("hot_topics.trim_multiplier must be >= 1 (default 3)");
            }
            if ht.limit_cap == 0 || ht.limit_default == 0 {
                anyhow::bail!(
                    "hot_topics.limit_cap and limit_default must both be > 0 \
                     (defaults 50 and 20)"
                );
            }
            for (idx, entry) in ht.digest_denylist.iter().enumerate() {
                if entry.trim().is_empty() {
                    anyhow::bail!(
                        "hot_topics.digest_denylist[{}] is empty — remove it or \
                         replace with a valid libp2p PeerId (base58)",
                        idx
                    );
                }
                entry.parse::<libp2p::PeerId>().with_context(|| {
                    format!(
                        "hot_topics.digest_denylist[{}] = {:?} must be a valid libp2p \
                         PeerId (base58, e.g. \"12D3KooW...\")",
                        idx, entry
                    )
                })?;
            }
        }

        // Identity-resync (l2-node 0.132.0+, security-audit-driven): both
        // knobs are fed straight into per-tick work with no other ceiling —
        // `sweep_batch_size` into `iter_cf_from`'s in-memory Vec (the
        // `.min(500)` inside `iter_cf_from` only bounds its INITIAL
        // allocation, the loop still collects up to the full `limit`
        // requested), `max_retriggers_per_sweep`/
        // `max_observed_triggers_per_interval` into outbound identity-sync
        // requests. A typo or hostile config (e.g. a stray extra zero) would
        // turn one misconfigured node into a large per-tick memory spike or
        // a network-wide request-flood source respectively. SOFT clamp +
        // warn, matching the PoW-difficulty/rate-limit clamps above.
        const MAX_IDENTITY_SWEEP_BATCH: usize = 10_000;
        if self.identity_resync.sweep_batch_size > MAX_IDENTITY_SWEEP_BATCH {
            eprintln!(
                "[config] identity_resync.sweep_batch_size ({}) exceeds the safe \
                 maximum; clamping to {} rows per tick.",
                self.identity_resync.sweep_batch_size, MAX_IDENTITY_SWEEP_BATCH,
            );
            self.identity_resync.sweep_batch_size = MAX_IDENTITY_SWEEP_BATCH;
        }
        // Unlike `sweep_interval_secs` (where 0 is a meaningful "disabled"),
        // `sweep_batch_size = 0` has no such meaning: `iter_cf_from` would
        // return zero rows on every tick, silently making the sweep and the
        // observed-trigger budget refill run forever while doing nothing
        // (re-audit finding) — not disabled, just permanently ineffective,
        // with no warning at startup.
        const MIN_IDENTITY_SWEEP_BATCH: usize = 1;
        if self.identity_resync.enabled && self.identity_resync.sweep_batch_size < MIN_IDENTITY_SWEEP_BATCH
        {
            eprintln!(
                "[config] identity_resync.sweep_batch_size (0) would make the \
                 staleness sweep scan nothing on every tick; clamping to {}.",
                MIN_IDENTITY_SWEEP_BATCH,
            );
            self.identity_resync.sweep_batch_size = MIN_IDENTITY_SWEEP_BATCH;
        }
        const MAX_IDENTITY_RETRIGGERS: usize = 100;
        if self.identity_resync.max_retriggers_per_sweep > MAX_IDENTITY_RETRIGGERS {
            eprintln!(
                "[config] identity_resync.max_retriggers_per_sweep ({}) exceeds the \
                 safe maximum; clamping to {} pulls per tick.",
                self.identity_resync.max_retriggers_per_sweep, MAX_IDENTITY_RETRIGGERS,
            );
            self.identity_resync.max_retriggers_per_sweep = MAX_IDENTITY_RETRIGGERS;
        }
        const MAX_IDENTITY_OBSERVED_TRIGGERS: usize = 1_000;
        if self.identity_resync.max_observed_triggers_per_interval > MAX_IDENTITY_OBSERVED_TRIGGERS {
            eprintln!(
                "[config] identity_resync.max_observed_triggers_per_interval ({}) \
                 exceeds the safe maximum; clamping to {} pulls per interval — this \
                 is the knob bounding how much outbound P2P traffic a flood of \
                 gossip messages from unknown authors can force.",
                self.identity_resync.max_observed_triggers_per_interval,
                MAX_IDENTITY_OBSERVED_TRIGGERS,
            );
            self.identity_resync.max_observed_triggers_per_interval = MAX_IDENTITY_OBSERVED_TRIGGERS;
        }

        // Channel-verify (audit 2026-09-28): same shape/rationale as the
        // identity-resync clamps above, but `max_retriggers_per_sweep` here
        // bounds Klever RPC calls (getChannelCreator), not P2P requests —
        // it shares `ChainScanner::throttle_klever_request`'s pacing with
        // this scanner's other calls, so an oversized value risks pushing
        // the WHOLE scanner (block polling, transaction paging too) over
        // Klever's documented rate limit, not just this sweep.
        const MAX_CHANNEL_VERIFY_SWEEP_BATCH: usize = 10_000;
        if self.channel_verify.sweep_batch_size > MAX_CHANNEL_VERIFY_SWEEP_BATCH {
            eprintln!(
                "[config] channel_verify.sweep_batch_size ({}) exceeds the safe \
                 maximum; clamping to {} rows per tick.",
                self.channel_verify.sweep_batch_size, MAX_CHANNEL_VERIFY_SWEEP_BATCH,
            );
            self.channel_verify.sweep_batch_size = MAX_CHANNEL_VERIFY_SWEEP_BATCH;
        }
        const MIN_CHANNEL_VERIFY_SWEEP_BATCH: usize = 1;
        if self.channel_verify.enabled
            && self.channel_verify.sweep_batch_size < MIN_CHANNEL_VERIFY_SWEEP_BATCH
        {
            eprintln!(
                "[config] channel_verify.sweep_batch_size (0) would make the \
                 verification sweep scan nothing on every tick; clamping to {}.",
                MIN_CHANNEL_VERIFY_SWEEP_BATCH,
            );
            self.channel_verify.sweep_batch_size = MIN_CHANNEL_VERIFY_SWEEP_BATCH;
        }
        const MAX_CHANNEL_VERIFY_RETRIGGERS: usize = 100;
        if self.channel_verify.max_retriggers_per_sweep > MAX_CHANNEL_VERIFY_RETRIGGERS {
            eprintln!(
                "[config] channel_verify.max_retriggers_per_sweep ({}) exceeds the \
                 safe maximum; clamping to {} getChannelCreator calls per tick.",
                self.channel_verify.max_retriggers_per_sweep, MAX_CHANNEL_VERIFY_RETRIGGERS,
            );
            self.channel_verify.max_retriggers_per_sweep = MAX_CHANNEL_VERIFY_RETRIGGERS;
        }
        // Round-3.1 re-audit (LOW finding): unlike `sweep_batch_size`
        // above, `0` here had no floor at all — every lane's `budget > 0`
        // guard in `sweep_channel_verification` is false from the first
        // check, so `enabled = true` with this at 0 silently runs a
        // complete no-op forever (high-water never advances, no channel
        // is ever verified) with nothing in the logs to say so. Round-5
        // re-audit finding: a floor of `1` was not enough — with three
        // lanes now sharing this budget (`chain::scanner::
        // partition_sweep_budget`), a total below 3 forces at least one
        // lane to zero, and `1` specifically zeroed BOTH Lane 2 and Lane
        // 3, silently disabling everything except the fast-squat-
        // detection lane. Floored at 3 (one full unit per lane) instead —
        // the smallest value that guarantees no lane is silently zeroed.
        const MIN_CHANNEL_VERIFY_RETRIGGERS: usize = 3;
        if self.channel_verify.enabled
            && self.channel_verify.max_retriggers_per_sweep < MIN_CHANNEL_VERIFY_RETRIGGERS
        {
            eprintln!(
                "[config] channel_verify.max_retriggers_per_sweep ({}) is below the minimum \
                 that guarantees every sweep lane a nonzero share; clamping to {}.",
                self.channel_verify.max_retriggers_per_sweep, MIN_CHANNEL_VERIFY_RETRIGGERS,
            );
            self.channel_verify.max_retriggers_per_sweep = MIN_CHANNEL_VERIFY_RETRIGGERS;
        }

        self.enforce_mainnet_private_join_activation();
        self.apply_mainnet_start_block_default();

        Ok(())
    }

    /// Generate a default configuration file content.
    pub fn default_toml() -> String {
        r#"[node]
data_dir = "./data"

[network]
listen_port = 41720
# Bootstrap peer multiaddrs (spec 13 §4.2).
#
# Empty default → pure SC-driven discovery: the node queries
# getActiveNodes + getNodeMetadata on the Ogmara KApp to find peers.
# Populate with explicit peer multiaddrs (including /p2p/<peer_id>) to
# either supplement SC discovery (hybrid mode, sc_discovery.enabled =
# true) or replace it entirely (isolated subnet, sc_discovery.enabled
# = false). See [network.sc_discovery] below.
bootstrap_nodes = []
max_peers = 50
enable_mdns = true
# Network isolation: auto-detected from klever.node_url if not set.
# Valid values: "testnet", "mainnet". Must match [klever] below: the node
# refuses to start when it names a different network than node_url or
# contract_address. To run on testnet, change [klever], not this line.
# network_id = "mainnet"

[network.discovery]
# Drop dial-candidate peers whose on-chain `lastAnchorAt` is older than
# this many days (spec 13 §7). Tier 3 (SC registry) entries only; tier
# 1 (peer book) and tier 2 (config bootstrap) carry no anchor timestamp.
# Default 7. Local-only dev deployments may want a longer threshold;
# production nodes should stick with the default.
max_peer_staleness_days = 7

[network.tor]
# Onion-transport surface — external Tor daemon + SOCKS5 wrapper
# (spec 13 §6.4, l2-node 0.46.9+). Disabled by default; operators
# with regulatory-resilience requirements opt in.
#
# When enabled = true, the operator MUST already run a Tor daemon
# (apt install tor / brew install tor / etc.). The L2 node uses the
# daemon's local SOCKS proxy for outbound /onion3 dials (0.146.0+)
# and accepts inbound connections forwarded by the daemon's
# hidden-service definition for the loopback port below.
enabled = false
# Local Tor SOCKS5 proxy. Must be a loopback host (validator refuses
# non-loopback to prevent operators from unwittingly routing onion
# traffic through a remote SOCKS server).
socks_proxy = "127.0.0.1:9050"
# Loopback TCP port the swarm listens on when an onion hostname is
# configured. The torrc HiddenServicePort directive forwards
# `<onion_virtual_port>` to `127.0.0.1:<listen_onion_port>`. Zero
# disables inbound onion listen.
listen_onion_port = 0
# .onion hostname from /var/lib/tor/<hs_dir>/hostname. Must be a v3
# onion (56 base32 chars + ".onion"). Empty disables inbound onion
# listen and metadata advertisement.
listen_onion_hostname = ""
# When true, the metadata reconciler appends the onion multiaddr to
# the desired list it compares against on-chain getNodeMetadata(self).
# Operator still has to click Publish in the dashboard to broadcast
# (spec 12 §6.2 no-proxy-signing rule).
advertise_onion_in_metadata = false

[network.sc_discovery]
# SC-driven bootstrap control surface (spec 13 §4.2, l2-node 0.46.5+).
# `enabled = true` (default) keeps the node discovering peers from the
# on-chain registry. Set `enabled = false` together with an explicit
# `bootstrap_nodes` list to run an isolated subnet that never queries
# Klever for peer discovery (useful where Klever endpoints are
# geo-blocked or surveilled). The both-empty case is rejected at
# config-load.
enabled = true
# Cold-start retry cadence (seconds). When bootstrap_nodes is empty
# and the peer book is empty, the discovery task retries on this
# cadence until at least one peer is persisted. Once warm, it falls
# back to the steady-state 1-hour periodic refresh.
retry_interval_secs = 60
# Maximum peers to dial per cold-start fan-out. The fan-out still
# PERSISTS up to 256 peers (matches PEER_DIRECTORY cap); this knob
# caps the immediate dial set so a fresh node doesn't burst-connect.
max_candidates = 5

[network.presence]
# Off-chain presence-gossip subsystem (spec 13 §10, l2-node 0.48.0+).
#
# When `enabled = true` AND [api] public_url is non-empty, the node
# broadcasts a signed PresenceRecord on the
# /ogmara/{network_id}/presence/v1 gossipsub topic so other nodes and
# the public Network page can list this node as a service provider
# WITHOUT on-chain registration. Independent of [anchoring] —
# operators may participate in presence gossip alone, in SC anchoring
# alone, or in both (the recommended production configuration for
# anchoring operators).
#
# Default off — participation is explicit, mirroring [anchoring].
enabled = false
# How long our records stay valid in peers' caches (and the cap on
# how stale our cached records of OTHER nodes can be before we drop
# them). Default 24h; max 7 days (604_800). Validated at startup.
record_ttl_secs = 86400
# How often we re-sign and re-broadcast our own record. Must be
# strictly less than record_ttl_secs / 2 so peers always have a valid
# record between re-broadcasts. Validated at startup — invalid values
# abort with a config-fix message. v0.48.2: default lowered from
# 21600 (6h) to 3600 (1h) so caches converge in a realistic
# operator-debug window on small testnets.
rebroadcast_interval_secs = 3600
# Peers whose presence records we never accept (libp2p PeerIds).
# Useful for surgical exclusion of known-bad operators without
# touching the SC denylist. Empty default. Each entry must parse as a
# base58-encoded libp2p PeerId (e.g. "12D3KooW..."); malformed entries
# abort startup.
denylist = []

[klever]
# Klever mainnet + the official Ogmara KApp contract (prefilled).
# network_id is auto-detected from node_url (see [network] above).
node_url = "https://node.mainnet.klever.org"
api_url = "https://api.mainnet.klever.org"
contract_address = "klv1qqqqqqqqqqqqqpgq8c9yag9vuc2pe64fwvqsq9e8ul8w5zuglf5qfgh7z3"
# Testnet instead — replace the three lines above and set start_block = 9100000:
# node_url = "https://node.testnet.klever.org"
# api_url = "https://api.testnet.klever.org"
# contract_address = "klv1qqqqqqqqqqqqqpgq0ja2j7xwz843ryfsk9vlz6xzsaak590h6pgq7nwr02"
scan_interval_ms = 3000
# Skip blocks before SC deployment (saves hours on first sync).
# Only used when chain cursor is 0 (fresh node). Ignored once scanning has started.
# 0 = automatic: with the official mainnet contract a fresh node starts at
# 29751480 (just before its first user event); any other contract scans
# from genesis. Testnet: 9100000
start_block = 0

[ipfs]
api_url = "http://127.0.0.1:5001"
gateway_url = "http://127.0.0.1:8080"  # currently unused; media is fetched via api_url
# Largest file users can upload, in MiB (1-1024). Clients read it from /health.
# Files are held in memory until IPFS has them: running uploads may use 256 MiB
# or two files of this size, whichever is more. A reverse proxy must allow it too.
max_upload_size_mb = 50
auto_thumbnail = true
# Media handler tuning (v0.39+). All optional with sensible defaults
# for a ~4 GiB-RAM VPS. Lower for resource-constrained nodes; raise
# for high-readership deployments. See IpfsConfig field docs for the
# safety constraints (validated at config-load).
media_cache_total_mb = 256        # Total LRU weight cap
media_cache_item_mb = 16          # Per-item insert cap; larger items stream
media_handler_permits = 32        # Concurrent /api/v1/media/:cid handlers (global)
media_per_ip_permits = 4          # Per-client-IP sub-cap (must be <= handler_permits)
media_max_tracked_ips = 65536     # Hard cap on the per-IP limiter map

[media]
# Cross-node media-fetch fallback (spec 3, l2-node 0.46.7+).
#
# When a media request misses the local Kubo, the node optionally
# fans out to SC-registered peers (from getActiveNodes filtered by
# anchor recency) and races their /api/v1/media/:cid responses.
# Trust set is strict at launch: only on-chain-registered, anchoring,
# unpaused peers. The retrieved content is re-added to the local
# Kubo, content-verified against the requested CID, and pinned for
# future requests.
#
# Set peer_fallback_enabled = false for strictly-local serving
# (privacy-conscious archive nodes that should not generate outbound
# HTTP requests to peers).
peer_fallback_enabled = true
peer_fallback_fanout = 3                 # parallel dials per fetch (cap 16)
peer_fallback_connect_timeout_secs = 5   # connect timeout per dial
peer_fallback_read_timeout_secs = 30     # end-to-end read budget per dial
peer_fallback_global_concurrent = 16     # global concurrent fan-out ops (cap 256)
peer_fallback_candidate_cache_secs = 300 # SC candidate snapshot TTL

[backfill]
# Channel-history reconciliation (spec 1, l2-node 0.47.0+).
#
# On the first subscribe to a channel where the local index is empty
# (cold-join), the node requests missing history from peers and
# applies it through the standard message router (signature verify,
# storage admission, the works). Default on so fresh nodes catch up
# automatically; set enabled = false for bandwidth-constrained
# deployments that want users to rely on real-time gossip only.
enabled = true
# How far back to fetch. Archive operators set u64::MAX (currently
# 18446744073709551615) for "everything ever stored by the peer".
max_age_days = 30
# Client-side concurrent peer dials. First peer with a non-empty
# response wins; the others are dropped.
fanout = 3
# Server-side caps — refuse to drown a single requester (per peer
# and per channel) but always respond promptly with server_capped =
# true so they know to back off.
server_max_concurrent_per_peer = 4
server_max_concurrent_per_channel = 1
# Per-response envelope cap. Total bandwidth is the SAME as a
# bigger cap — clients page via the cursor — but smaller batches
# cut worst-case latency.
max_envelopes_per_response = 1000
# Rolling work budget per (peer, channel), in units (~ one envelope
# sent or index row examined). Since l2-node 0.141.0 this is the BURST
# of a budget that refills at total_envelopes_refill_per_hour (before,
# it was a lifetime cap that only reset on restart). Stops a malicious
# client from inducing an unbounded scan.
total_envelopes_cap = 200000
# Refill rate of that budget, units per hour.
total_envelopes_refill_per_hour = 10000
# Requester: minutes to wait (+/-20% jitter) before re-checking a channel
# that every peer proved in sync (nothing new; never marked complete).
in_sync_recheck_minutes = 60
# Requester: cap (minutes) of the exponential backoff between failing
# attempts on one channel (30s, 60s, 120s, ...).
retry_backoff_max_minutes = 30
# How often (hours) to re-check a channel whose backfill already
# completed. 0 disables re-checking completed channels (a
# never-completed channel is always retried regardless).
channel_catchup_interval_hours = 6
# Max channels examined per periodic retry-sweep tick (every 30s).
# Bounds the sweep's cost to a fixed batch regardless of total
# channel count.
catchup_batch_size = 25
# Consecutive reconcile comparisons a peer has to lose (report
# meaningfully less than the leading candidate) before it's flagged
# stale and deprioritized in future fanouts. 0 disables staleness
# tracking. Never permanently excludes a peer.
stale_peer_threshold = 3
# How often (hours) a stale peer gets one extra probe chance to
# requalify. 0 disables re-probing (a stale peer stays deprioritized
# until it happens to win a comparison some other way).
stale_peer_reprobe_hours = 24
# News-sync responder (l2-node 0.151.0): rolling work budget per requesting
# peer — burst in units (~ one envelope sent or index row examined), refilled
# per hour. Replaces the old lifetime cap that only reset on restart.
# Applies even when enabled = false (the responder serves peers regardless).
news_responder_budget_burst = 2000
news_responder_budget_refill_per_hour = 2000

[private_channel_sync]
# Authenticated, membership-checked history backfill for PRIVATE channels
# (closes the F2 backfill gap — [backfill] above refuses every private
# channel outright, since its wire protocol carries no membership proof).
enabled = true
# How far back a backfill request asks for envelopes, in days. 0 = unlimited.
max_age_days = 30
# How often (hours) to re-check a (wallet, channel) pair whose sync already
# completed. 0 disables re-checking completed pairs (a never-completed pair
# is always retried regardless).
channel_catchup_interval_hours = 6
# Max (wallet, channel) pairs examined per periodic retry-sweep tick (every
# 30s). Bounds the sweep's cost to a fixed batch regardless of how many
# channels have been federated locally.
catchup_batch_size = 25
# Responder: rolling work budget per requesting peer (all channels and
# wallets together): burst in units, refilled per hour.
responder_budget_burst = 20000
responder_budget_refill_per_hour = 5000
# Requester: minutes to wait (+/-20% jitter) before re-checking a
# (wallet, channel) pair proven in sync, and the backoff cap (minutes)
# between failing attempts.
in_sync_recheck_minutes = 60
retry_backoff_max_minutes = 30
# Requester: a walk that ends early (responder budget, page backstops)
# continues later from a persisted cursor with the same peer instead of
# starting over. Hours a cursor stays usable after its last update
# (0 = off, otherwise 1..=720).
resume_ttl_hours = 72
# Requester: a catch-up after a finished walk starts this many hours
# before the walk's high-water mark (1..=720).
catchup_overlap_hours = 24

[private_channels]
# Private-channel lifecycle on this node. When the last LOCAL member of a
# private channel is gone, the node unsubscribes its gossip topic at once
# and keeps its local data for purge_grace_hours; a member returning within
# that time cancels the cleanup. Pinned channels ([storage]
# pinned_channels) are never affected (a pin made after a channel's purge
# started does not stop that purge).
# Hours to keep the data. 0 = never clean up (still unsubscribes; also
# disables purging creator-deleted private channels). Max 8760.
purge_grace_hours = 168
# Seconds between backstop passes that re-apply pending decisions to the
# gossip subscriptions (the normal path is event-driven). 5..=600.
lifecycle_check_interval_secs = 30
# Seconds between purge passes that delete the local data of channels
# whose grace has run out (a creator-deleted private channel: at once).
# 10..=86400.
purge_interval_secs = 300
# Max rows deleted per purge pass (a big channel takes several passes;
# progress survives restarts). A soft cap: a message's side rows are deleted
# together with it, so a pass can overshoot; only a message with 4096 or
# more rows in one side column family is spread over several passes.
# 100..=100000.
purge_batch_rows = 5000

[api]
# Set to "0.0.0.0" to accept connections from all interfaces
listen_addr = "127.0.0.1"
listen_port = 41721
# Public URL where this node's API is reachable from the public internet
# (e.g. "https://node.example.org"). REQUIRED for:
#   - inclusion in `/api/v1/network/nodes` advertising
#   - [anchoring.metadata] auto-derive (spec 13 §6.1) to compute the
#     /dns4|/ip4|/ip6 multiaddr the SC publishes on chain
# v0.46.0 Phase D supports bracketed IPv6 (`http://[2001:db8::1]:41721`).
# public_url = "https://node.example.org"
# Allow ANY browser origin ("*") so a web client served from any domain
# (ogmara.org, a fork, an IPFS gateway, a self-host, localhost) can read
# this node — Ogmara is a decentralized public-read network and shouldn't
# hardcode one website. Safe: writes are gated by request signatures, not
# origin. Set an explicit list (e.g. ["https://my.app"]) for a private node.
cors_origins = ["*"]
# Requests per minute and IP. Several devices at home share one IP, and an app
# start alone needs dozens. `/api/v1/health` has its own allowance (600 per minute).
rate_limit_per_ip = 300
# Trusted-proxy CIDRs for client-IP resolution behind a reverse proxy
# (v0.42). Each entry is a CIDR (`"10.0.0.0/8"`, `"2001:db8::/32"`) or
# a bare address (`"192.0.2.5"`, `"::1"`). Loopback is always implicitly
# trusted. Leave empty for single-host deployments where Apache/nginx
# sits on loopback in front of the node. Malformed entries abort startup.
# If the proxy reaches the node from a NON-loopback address (Docker
# bridge gateway, e.g. "172.17.0.0/16"; a separate proxy host), list it
# here: otherwise every client shares the proxy's IP for the per-IP
# limits (API rate limit, and federation, where one IP may hold at most
# 2 of the node's 8 outbound fetch slots). Forwarding headers are read
# right-to-left and only through trusted hops (the first untrusted hop is
# the client); a proxied request never gets the admin localhost bypass.
# trusted_proxies = []

[api.pow]
enabled = true
difficulty = 20
challenge_ttl_seconds = 300

[api.admin]
enabled = true
dashboard = true
# Klever bech32 addresses (klv1...) with admin dashboard access. TOML strings
# MUST be quoted — a bare address is parsed as an identifier, not a string,
# and fails config-load with "string values must be quoted, expected literal
# string". Example: admin_wallets = ["klv1nrnd939xzz4ys0pgpfzm2czhv4r77can6vzqz7ajlq9acm8w5d9qrznx8n"]
admin_wallets = []
session_ttl_hours = 24
# Localhost bypass: a direct request from this machine (loopback TCP peer,
# no proxy headers, Host 127.x.x.x / [::1] / localhost, no cross-origin
# Origin) may use the admin API without signing in. A reverse proxy or
# forwarder that adds NO forwarding headers (bare nginx proxy_pass, HAProxy
# without forwardfor, stunnel/socat/ssh -L, a Tor hidden service on the API
# port) makes remote requests look local: configure it to add
# X-Forwarded-For, or set this to false so every admin request needs an
# admin_wallets sign-in.
localhost_bypass = true

[api.rate_limits]
# Per-wallet news-post budgets (l2-node 0.122.0+, rate-limit rework). Two
# windows apply together: a short burst allowance so posting several items
# in a row (breaking story, feed backlog) doesn't lock you out, and a daily
# sustained cap that bounds total volume. Registered = on-chain verified
# wallet (paid the registration fee, a real anti-sybil signal); unverified
# wallets get the lower tier. Values are clamped to a compiled maximum (see
# MAX_NEWS_* in config.rs) — enforcement is ingress-only, so an
# unbounded value here would make this node an unbounded spam source for
# the whole mesh once its posts propagate. Other rate-limited categories
# (chat, reactions, channel admin, ...) are not configurable.
news_burst_unverified = 5   # per 10 min
news_burst_registered = 20  # per 10 min
news_daily_unverified = 50  # per day
news_daily_registered = 300 # per day

[storage]
engine = "rocksdb"
max_db_size_gb = 50
pinned_channels = []

[cache]
ttl_seconds = 86400
max_size_mb = 1024
auto_pin_on_interaction = true

[dm]
# DM offline store-and-forward (spec 03 §3.5.1, l2-node 0.69.0+)
# Max persistent DM-topic subscriptions for this node's local users.
# LRU-evicted on last_active_ms when exceeded. At most 2000 (also used for 0).
max_local_subscriptions = 2000
# Days a DM row is retained (also bounds how far back dm-sync serves).
# 0 = unlimited. Enforced by the DM retention reaper (W11, l2-node 0.101.0+).
retention_days = 30
# dm-sync backfill window: on a user's first auth, pull only DMs newer than
# now - backfill_max_age_days from peers. 0 = unlimited.
backfill_max_age_days = 30
# Max DM_MESSAGES rows per recipient wallet, aggregate across all senders
# (W11). Enforced by rejecting new DMs to an at-cap recipient, never by
# evicting their existing stored messages. 0 = unlimited (test-only).
max_stored_messages_per_recipient = 2000
# How much of that cap strangers may fill together. A sender is a stranger until
# the recipient has written to them or invited them to a private channel, unless
# registered. 0 = no separate share.
max_stranger_messages_per_recipient = 500
# How often the DM retention reaper sweeps for expired rows (W11).
reap_interval_secs = 900
# dm-sync responder (l2-node 0.151.0): rolling work budget per requesting
# peer (all wallets together) — burst in units, refilled per hour. Replaces
# the old lifetime cap that only reset on restart.
sync_responder_budget_burst = 5000
sync_responder_budget_refill_per_hour = 2500

[identity_resync]
# Identity-sync coverage-gap policy: closes the gap where a wallet whose
# ProfileUpdate/Follow/Unfollow gossip is missed by this node, and who
# never personally authenticates here, would otherwise never backfill.
# Master switch for both the broadened observed-author trigger and the
# periodic sweep below.
enabled = true
# How often, in seconds, the periodic USERS staleness sweep ticks. This is
# ALSO the only refill cadence for max_observed_triggers_per_interval below
# — 0 disables BOTH the sweep AND the observed-author trigger (its initial
# budget runs out within one interval's worth of gossip, then it goes
# permanently inert for the rest of the process's life; there is no way to
# run one without the other at the same cadence).
sweep_interval_secs = 300
# Max USERS rows examined per sweep tick (cursor resumes across ticks).
# Bounds scan cost, not network requests — see max_retriggers_per_sweep.
sweep_batch_size = 500
# Max identity-sync pulls the periodic sweep may newly trigger per tick.
# Bounds the SWEEP's own outbound requests, independent of table size or
# how many incomplete rows one batch happens to contain.
max_retriggers_per_sweep = 5
# Max NEW identity-sync pulls the observed-author trigger (a live gossip
# message from an unknown/incomplete author) may fire per
# sweep_interval_secs window. THIS is the actual DoS-relevant knob: gossip
# has no PoW gate and no per-wallet rate limit that bites a flood of
# distinct fresh keypairs, so without this budget a single attacker
# publishing N messages under N free keys could force N x FANOUT(3)
# outbound requests network-wide, with no ceiling. Auth-triggered pulls
# are unaffected (already IP-rate-limited).
max_observed_triggers_per_interval = 20
# identity-sync responder (l2-node 0.151.0): rolling work budget per
# (requesting peer, wallet) — burst in units, refilled per hour. Replaces the
# old lifetime cap that only reset on restart. Applies even when
# enabled = false (the responder serves peers regardless).
responder_budget_burst = 4000
responder_budget_refill_per_hour = 1000

[channel_verify]
# Periodic re-verification of channel creator claims against the SC's
# live registry. Walks the SC's OWN authoritative id space
# (1..=channel_count) directly, not a cursor over the local CHANNELS
# table — immune to local-table flooding. Three lanes, each with its OWN
# reserved share of the per-tick budget (a saturated lane can only
# degrade its own throughput, never another lane's): new ids past a
# high-water mark; a bounded rotation just above channel_count (closes
# squatting an id before it's even real on-chain — the window's SIZE is
# capped at ingestion, not merely made expensive to fill); then a
# round-robin pass re-walking everything including already-verified rows
# (catches a transfer/stale-import). Master switch for the sweep.
enabled = true
# How often, in seconds, the periodic verification sweep ticks. 0
# disables the sweep entirely.
sweep_interval_secs = 300
# Max ids/rows LOCALLY considered per tick by the priority and
# round-robin lanes (each lane's own cursor resumes across ticks). Bounds
# RocksDB scan/read cost, not Klever RPC calls — see
# max_retriggers_per_sweep. The out-of-range lane doesn't use this — its
# local work is bounded by its own small, fixed candidate window instead.
sweep_batch_size = 500
# Max outbound Klever calls (getChannelCreator/getChannelInfo) the sweep
# may make per tick, split into an independent reserved share per lane.
# A single id can cost 1 or 2 calls. This is the Klever-RPC-request
# budget — keep it small; it shares the chain scanner's overall
# self-imposed rate ceiling with block-height polling and transaction
# paging. Floored at 3 so no lane is ever silently given a zero share.
max_retriggers_per_sweep = 5
# Require a PRIVATE ChannelCreate's channel_id to verify against its
# Keccak-256(wallet+slug+ts) derivation on this node's first-ever
# encounter with that id (closes the federate_channel first-sight-trust
# residual). A live create (not synced/backfilled) is always required
# regardless of this flag. Since l2-node 0.140.0 this flag NO LONGER
# affects federation: the federate bootstrap always requires the
# derivation (a forged ChannelCreate would otherwise make its signer the
# "creator"), so a pre-0.139 private channel without it cannot be
# federated onto a node that has never seen it, even by its creator.
# false only relaxes first-sight acceptance on the backfill/sync path.
require_private_id_derivation = true
# Private-channel join gate (l2-node 0.140.0). Unix-ms instant after which
# every ChannelJoin to a PRIVATE channel must carry a signed invite from
# the creator or a moderator. Joins signed before this instant are accepted
# without proof, so existing (pre-gate) join history still backfills.
# MAINNET IS ALWAYS 0: on mainnet this value is ignored and forced to 0.
# The default (1793491200000 = 2026-11-01T00:00:00Z) exists only for the
# testnet transition — do not raise it to re-open uninvited joins. All
# nodes of one network must use the same value.
private_join_proof_activation_ms = 1793491200000

[notifications]
# Persisted-notification retention (W31, l2-node 0.104.0+)
# Days a stored notification is retained. 0 = unlimited. Enforced by the
# notification retention reaper.
retention_days = 30
# How often the notification retention reaper sweeps for expired rows.
reap_interval_secs = 900
# Max stored notifications per target address, enforced at write time by
# evicting the oldest. The time-based reaper above only bounds growth if
# ingest stays under its fixed drain rate; this orthogonal cap bounds
# worst-case per-address storage regardless of flood rate. 0 = unlimited
# (test-only).
max_stored_per_address = 1000

[device_enc]
# Device encryption-key tombstone retention (W15, l2-node 0.105.0+)
# Days a DEVICE_ENC_KEYS supersede tombstone (a device rotated to a new
# key) is retained, counted from when it was superseded. 0 = unlimited.
# Never deleted: active bindings, explicit revokes (0.156.0+: a revoked key
# must stay revoked) and rows with KEM history (a later revoke must still
# retire their KEM keys). Enforced by the device-enc tombstone reaper.
tombstone_retention_days = 7
# How often the reaper sweeps for expired tombstones.
reap_interval_secs = 3600

[channel_delete]
# Pending channel-delete-claim retention (W14, l2-node 0.106.0+)
# Hours a pending delete claim (recorded when a ChannelDelete arrives
# before this node knows the channel) is retained before the reaper
# expires it unclaimed. 0 = unlimited.
pending_retention_hours = 24
# How often the reaper sweeps for expired pending claims.
reap_interval_secs = 3600

[channel_member_removal]
# Pending channel-member-removal-claim retention (W18 residual, l2-node 0.108.0+)
# Hours a pending removal claim (recorded when a Kick/Ban/Leave arrives
# before this node knows the channel) is retained before the reaper
# expires it unclaimed. 0 = unlimited.
pending_retention_hours = 24
# How often the reaper sweeps for expired pending claims.
reap_interval_secs = 3600

[push_gateway]
enabled = false
url = ""
auth_token = ""

[anchoring]
enabled = false
# Rounded to the nearest divisor of 24 h (1, 2, 3, 4, 6, 8, 12 or 24 h):
# anchors are sealed at block heights every node shares.
interval_seconds = 3600
# wallet_key = ""  # optional, defaults to node identity key. Prefer
# the OGMARA_ANCHOR_WALLET_KEY env var over putting the key in the
# config file. v0.46.0 wraps this field in `secrecy::SecretString` so
# the source is zeroized on drop and redacted in logs.
# pause_on_shutdown = false  # spec 13 §6.3: if true, SIGTERM signs +
# broadcasts pauseNode before exit. Requires wallet_key set. Opt-in
# because it broadens the wallet-key threat surface (key held in
# process memory for shutdown signing, not just during the anchor loop).
# SC 0.12.0: paused time does not count toward contest tenure (the 7 days
# before a node's anchors count toward trusted roots) - resume promptly.

[anchoring.metadata]
# On-chain peer-discovery publication (spec 12 §2.10, spec 13 §6.1).
# Opt-in — non-publishers still anchor and count toward quorum but
# do not appear in `getActiveNodes` discovery output. This is the
# first-class privacy mode per spec 13 §6.2.
publish = false
# When `publish = true` AND this list is empty, the node auto-derives
# from [api] public_url + [network] listen_port:
#   /dns4/<hostname>/tcp/<port>/p2p/<peer_id> + QUIC variant for DNS
#   /ip4/<addr>/...                              for IPv4 literals
#   /ip6/<addr>/...                              for routable IPv6 literals
# Operators with non-trivial topology (NAT, load-balancer, anonymizer,
# onion) set this explicitly. Cap: 8 entries × 256 bytes each (SC limit).
multiaddrs = []

[governance]
# Auto-execution of THIS node's OWN node-track governance proposals
# once voting ends and the tally passes (l2-node 0.134.0). Scope is
# narrow by construction: a node can only ever execute a proposal it
# itself created (matched by proposer address), never another node's —
# `executeNodeProposal` is already permissionless on-chain, this just
# stops a passed proposal from sitting unexecuted until someone notices
# the dashboard and clicks a button. Reuses the SAME signing channel the
# dashboard's manual Execute button already goes through — no new key,
# no new signing path.
#
# Defaults to true (opt-OUT, unlike [anchoring.metadata]'s opt-in) —
# there is no privacy trade-off here and it cannot affect anyone else's
# proposal, only friction removal. Set to false to keep the fully
# manual, dashboard-click-only workflow.
auto_execute = true
# How often to check this node's own proposals for a closed (passed,
# unexecuted) tally. Proposals run 7-30 days, so promptness here is a
# courtesy, not a correctness requirement. Must be > 0.
check_interval_secs = 900
# Backoff applied after a submit fails because the anchor wallet can't
# pay the transaction fee, so a drained wallet isn't hammered every
# check_interval_secs — a warning alert fires and the next attempt on
# that proposal waits this long. Must be > 0.
funds_retry_interval_secs = 21600

[snapshot]
# Peer-to-peer state snapshots (spec 11-snapshot-sync.md).
# Phase 3 (v0.36): default-on. Fresh nodes fetch the snapshot from
# peers and re-verify every anchor against Klever before applying.
serve_enabled = true
serve_rebuild_interval_secs = 3600
chunk_size_bytes = 4194304            # 4 MiB
serve_max_concurrent_requests = 8

# Bootstrap client — default-on in v0.36. Fresh nodes auto-bootstrap
# from peers if a quorum agrees on a snapshot AND every anchor up to
# cutoff_height verifies against Klever's getStateRoot view function.
bootstrap_enabled = true
bootstrap_only_if_fresh = true           # Refuse to overwrite an existing node's state
allow_apply_over_existing = false        # Force operator override to apply over data

quorum_sample_size = 5
# Minimum agreeing peers required for the bootstrap quorum. The default
# of 3 is production-safe (no single peer can foist a poisoned snapshot
# on a new node). On a SMALL / PRIVATE NETWORK — local dev box pair,
# 2-node testnet, single-tenant rollout — bootstrap will silently never
# run because fewer than 3 peers exist to even probe. Lower to 1 or 2
# for those setups; understand that you're trading the quorum vote for
# trust in your immediate peer. The anchor re-verification against
# Klever still applies regardless, so a single dishonest peer can't
# trick you into accepting state that doesn't match the chain.
quorum_min_peers = 3
parallel_fetches = 3
chunk_retries = 5
discovery_timeout_secs = 30
manifest_timeout_secs = 10
chunk_timeout_secs = 60
max_total_bytes = 2147483648             # 2 GiB hard cap on snapshot size

# DANGEROUS — TESTNET / SMALL-NETWORK ONLY. Skip the Klever
# `getStateRoot` re-verification of every anchor in the received
# snapshot. The SC requires ANCHOR_QUORUM_MIN=3 distinct anchorers
# to agree on a state root before promoting it to canonical, so
# `getStateRoot` returns "Anchor not found" on networks with fewer
# than 3 active anchorers. Setting this true short-circuits the
# anchor loop while still requiring quorum + Merkle + producer
# signature. Leave false in production. A loud warning is logged
# at startup whenever this is true.
experimental_skip_anchor_verify = false

[bots]
# Bot command discovery (spec 3 §4.1), behind
# GET /api/v1/channels/{channel_id}/bots — the source for the "/" command
# autocomplete in the clients. A bot is an ordinary wallet that self-declares
# `is_bot` in its profile; nothing here grants a bot any capability.
#
# How long a channel's resolved bot MEMBERSHIP is cached, in seconds. Only the
# address list is cached — commands, bans and mutes are re-read on every
# request, so a bot editing its commands (or being muted) takes effect at once
# regardless of this value. Raising it only widens the window in which a
# newly-JOINED bot is missing from the picker.
channel_bots_cache_ttl_secs = 60
# Hard ceiling on the CHANNEL_MEMBERS scan behind that endpoint. This is the
# endpoint's DoS bound: past it the handler stops and reports
# `scan_capped: true` rather than returning a partial list as if complete.
# Lower it on a node serving very large channels. Rejected at load if 0, and
# capped at 100000.
channel_bots_max_members_scanned = 5000
# Max bots in one response. Bounds the OUTPUT, which the scan cap does not —
# a small channel can still be almost entirely bots. Clients render at most
# 20 rows regardless.
channel_bots_max_returned = 50
# Max channels held in the discovery cache.
channel_bots_cache_max_entries = 1000

[metrics]
enabled = true
system_interval_seconds = 10
ipfs_interval_seconds = 30
storage_interval_seconds = 60
history_capacity = 1440

[alerts]
enabled = false

[alerts.cooldown]
seconds = 300

[alerts.thresholds]
min_peers = 3
max_disk_usage_percent = 90
max_memory_usage_percent = 85
# Anchor divergence: fire `anchor_divergence` (critical) when this many
# consecutive canonicalized heights show our local root differing from
# the on-chain canonical root (spec 12 §6.1, spec 10 §9.2). Default: 2.
anchor_divergence_consecutive = 2

# --- Alert dispatcher backends (spec 10 §9.4) -------------------------
# Each backend is independent; enable any subset. Secrets (bot_token,
# webhook_url) should be loaded from environment variables in production
# rather than written to the config file. The shipping pattern: leave
# `enabled = false` here, set the secret env var, then flip enabled to
# `true` in a deployment overlay or before container start.

[alerts.telegram]
enabled = false
# chat_id = "-100123456789"
# bot_token loaded from $TELEGRAM_BOT_TOKEN env var (preferred) —
# avoid putting the token in this file.

[alerts.discord]
enabled = false
# webhook_url loaded from $DISCORD_WEBHOOK_URL env var (preferred) —
# avoid putting the URL in this file (it grants post-as-channel rights).

[alerts.webhook]
enabled = false
# url = "https://example.org/ogmara-alert"

[logging]
level = "info"
format = "json"
"#
        .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a baseline `Config` for validation tests by parsing the
    /// canonical `default_toml()`. Each test mutates the fields it
    /// cares about, then calls `validate()`.
    fn baseline_config() -> Config {
        toml::from_str(&Config::default_toml()).expect("default toml parses")
    }

    #[test]
    fn anchor_interval_rounds_to_a_divisor_of_24h() {
        let blocks = |secs: u64| AnchoringConfig { interval_seconds: secs, ..Default::default() };
        for (secs, hours) in [
            (60, 1),
            (3600, 1),
            (5 * 3600, 4), // tie between 4 and 6 → shorter
            (6 * 3600, 6),
            (7 * 3600, 6), // tie between 6 and 8 → shorter
            (10 * 3600, 8),
            (11 * 3600, 12),
            (48 * 3600, 24),
        ] {
            assert_eq!(blocks(secs).interval_hours(), hours, "{secs}s");
        }
        assert_eq!(blocks(6 * 3600).interval_blocks(), 5_400);
        // Every allowed interval divides the 24 h boundary.
        for h in ANCHOR_INTERVAL_HOURS {
            assert_eq!((24 * BLOCKS_PER_HOUR) % (h * BLOCKS_PER_HOUR), 0);
        }
    }

    // --- Hard rejects ---------------------------------------------------

    #[test]
    fn validate_rejects_zero_media_permits() {
        let mut c = baseline_config();
        c.ipfs.media_handler_permits = 0;
        let err = c.validate().expect_err("zero permits must reject");
        assert!(format!("{}", err).contains("media_handler_permits"));
    }

    #[test]
    fn validate_rejects_zero_media_cache_total() {
        let mut c = baseline_config();
        c.ipfs.media_cache_total_mb = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn validate_rejects_zero_media_cache_item() {
        let mut c = baseline_config();
        c.ipfs.media_cache_item_mb = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn validate_rejects_oversized_media_cache_total() {
        let mut c = baseline_config();
        c.ipfs.media_cache_total_mb = 1_000_000; // 1 TiB — way over cap
        let err = c.validate().expect_err("oversized total must reject");
        assert!(format!("{}", err).contains("media_cache_total_mb"));
    }

    #[test]
    fn validate_rejects_oversized_permits() {
        let mut c = baseline_config();
        c.ipfs.media_handler_permits = 100_000;
        assert!(c.validate().is_err());
    }

    // --- Soft fixes (v0.40.1 regression) --------------------------------

    /// Regression: pre-0.40.1 this combination (default item_mb=16
    /// against a smaller-than-default max_upload_mb=10) caused the
    /// process to exit at startup. The fix clamps + warns instead of
    /// bailing — production nodes with pre-v0.40 configs upgrade
    /// without operator intervention.
    #[test]
    fn validate_clamps_item_to_max_upload_instead_of_failing() {
        let mut c = baseline_config();
        c.ipfs.max_upload_size_mb = 10;
        c.ipfs.media_cache_item_mb = 16; // would have been the v0.40.0 default
        c.validate().expect("must NOT bail on this combination");
        assert_eq!(
            c.ipfs.media_cache_item_mb, 10,
            "item_mb should be clamped to max_upload_mb",
        );
    }

    #[test]
    fn validate_clamps_huge_upload_limit() {
        let mut c = baseline_config();
        c.ipfs.max_upload_size_mb = u64::MAX;
        c.validate().expect("must NOT stop a node that started before");
        assert_eq!(c.ipfs.max_upload_size_mb, MAX_UPLOAD_SIZE_MB);
    }

    #[test]
    fn validate_clamps_item_to_total_when_misconfigured() {
        let mut c = baseline_config();
        c.ipfs.media_cache_total_mb = 8;
        c.ipfs.media_cache_item_mb = 100;
        c.ipfs.max_upload_size_mb = 200; // not the bottleneck this time
        c.validate().expect("must NOT bail; clamp instead");
        assert!(
            c.ipfs.media_cache_item_mb <= 8,
            "item_mb clamped via max_upload then total: got {}",
            c.ipfs.media_cache_item_mb
        );
    }

    #[test]
    fn validate_passes_defaults_unchanged() {
        // Sanity: the canonical default config from `default_toml()`
        // must pass validation without any clamping. Catches a future
        // bump to a default value that conflicts with the validation.
        let mut c = baseline_config();
        let before = c.ipfs.media_cache_item_mb;
        c.validate().expect("defaults must pass");
        assert_eq!(c.ipfs.media_cache_item_mb, before, "no clamping on defaults");
    }

    #[test]
    fn validate_passes_when_item_equals_max_upload() {
        // Boundary case — equality is allowed.
        let mut c = baseline_config();
        c.ipfs.max_upload_size_mb = 16;
        c.ipfs.media_cache_item_mb = 16;
        c.validate().expect("equality is fine");
        assert_eq!(c.ipfs.media_cache_item_mb, 16);
    }

    // --- 0.46.5 SC-driven bootstrap (spec 13 §4.2) -------------------

    #[test]
    fn validate_rejects_empty_bootstrap_and_disabled_sc() {
        // Both-empty case: no way to discover peers.
        let mut c = baseline_config();
        c.network.bootstrap_nodes.clear();
        c.network.sc_discovery.enabled = false;
        let err = c
            .validate()
            .expect_err("both-empty must be rejected");
        let msg = format!("{err}");
        assert!(msg.contains("bootstrap_nodes"), "error should mention bootstrap_nodes: {msg}");
        assert!(msg.contains("sc_discovery"), "error should mention sc_discovery: {msg}");
    }

    #[test]
    fn validate_accepts_empty_bootstrap_with_sc_enabled() {
        // Pure SC mode — the new default. Must pass.
        let mut c = baseline_config();
        c.network.bootstrap_nodes.clear();
        c.network.sc_discovery.enabled = true;
        c.validate().expect("pure SC mode must validate");
    }

    #[test]
    fn validate_accepts_explicit_peers_with_sc_disabled() {
        // Isolated subnet mode — explicit peers + SC disabled. Must pass.
        let mut c = baseline_config();
        c.network.bootstrap_nodes =
            vec!["/dns4/example.invalid/tcp/41720/p2p/12D3KooWNx9TnsmVQux3fMm6sUUe5tFdeXjECUSyDqYtYfsbt3Mo".to_string()];
        c.network.sc_discovery.enabled = false;
        c.validate().expect("isolated subnet mode must validate");
    }

    #[test]
    fn default_bootstrap_nodes_is_empty() {
        // Spec 13 §4.2: 0.46.5+ ships an empty default. The legacy
        // node.ogmara.org seed list MUST NOT be reintroduced via the
        // default helper.
        assert!(super::default_bootstrap_nodes().is_empty());
    }

    #[test]
    fn validate_rejects_zero_sc_retry_interval() {
        // Security Audit W2: 0 would hot-spin the SC RPC.
        let mut c = baseline_config();
        c.network.sc_discovery.retry_interval_secs = 0;
        let err = c.validate().expect_err("0 retry must be rejected");
        assert!(format!("{err}").contains("retry_interval_secs"));
    }

    #[test]
    fn validate_rejects_below_floor_sc_retry_interval() {
        // 1, 2, 3, 4 are all below the 5-second floor.
        for v in 1..=4 {
            let mut c = baseline_config();
            c.network.sc_discovery.retry_interval_secs = v;
            assert!(
                c.validate().is_err(),
                "retry_interval_secs = {v} must be rejected",
            );
        }
    }

    #[test]
    fn validate_accepts_floor_sc_retry_interval() {
        let mut c = baseline_config();
        c.network.sc_discovery.retry_interval_secs = 5;
        c.validate().expect("floor value must pass");
    }

    #[test]
    fn validate_rejects_zero_max_candidates() {
        // Code Audit W2: silently clamping operator misconfig is
        // worse than failing loudly at config-load.
        let mut c = baseline_config();
        c.network.sc_discovery.max_candidates = 0;
        let err = c.validate().expect_err("0 max_candidates must be rejected");
        assert!(format!("{err}").contains("max_candidates"));
    }

    // --- 0.134.0 governance auto-executor -----------------------------

    #[test]
    fn validate_rejects_zero_governance_check_interval() {
        // Code Audit finding, l2-node 0.134.0: `tokio::time::interval`
        // panics on a zero duration; must fail loudly at config-load
        // instead of panicking the background task on first tick.
        let mut c = baseline_config();
        c.governance.check_interval_secs = 0;
        let err = c.validate().expect_err("0 check_interval_secs must be rejected");
        assert!(format!("{err}").contains("check_interval_secs"));
    }

    #[test]
    fn validate_rejects_zero_governance_funds_retry_interval() {
        let mut c = baseline_config();
        c.governance.funds_retry_interval_secs = 0;
        let err = c
            .validate()
            .expect_err("0 funds_retry_interval_secs must be rejected");
        assert!(format!("{err}").contains("funds_retry_interval_secs"));
    }

    #[test]
    fn validate_passes_default_governance_config() {
        let mut c = baseline_config();
        assert!(c.governance.auto_execute);
        assert_eq!(c.governance.check_interval_secs, 900);
        assert_eq!(c.governance.funds_retry_interval_secs, 21600);
        c.validate().expect("defaults must pass validation");
    }

    // --- 0.46.7 media peer-fallback (spec 3) -------------------------

    #[test]
    fn validate_passes_disabled_media_fallback_with_zeros() {
        // When peer_fallback_enabled = false, zero-valued tunables are
        // ignored (the path is unused). Don't make operators set
        // bookkeeping values they will never exercise.
        let mut c = baseline_config();
        c.media.peer_fallback_enabled = false;
        c.media.peer_fallback_fanout = 0;
        c.media.peer_fallback_connect_timeout_secs = 0;
        c.media.peer_fallback_read_timeout_secs = 0;
        c.media.peer_fallback_global_concurrent = 0;
        c.media.peer_fallback_candidate_cache_secs = 0;
        c.validate().expect("zero values are fine when disabled");
    }

    #[test]
    fn validate_rejects_zero_media_fanout_when_enabled() {
        let mut c = baseline_config();
        c.media.peer_fallback_enabled = true;
        c.media.peer_fallback_fanout = 0;
        let err = c.validate().expect_err("0 fanout must be rejected when enabled");
        assert!(format!("{err}").contains("peer_fallback_fanout"));
    }

    #[test]
    fn validate_rejects_oversized_media_fanout() {
        let mut c = baseline_config();
        c.media.peer_fallback_fanout = 17;
        let err = c.validate().expect_err("oversize fanout must be rejected");
        assert!(format!("{err}").contains("peer_fallback_fanout"));
    }

    #[test]
    fn validate_rejects_zero_media_timeouts() {
        let mut c = baseline_config();
        c.media.peer_fallback_connect_timeout_secs = 0;
        assert!(c.validate().is_err(), "0 connect timeout must be rejected");

        let mut c = baseline_config();
        c.media.peer_fallback_read_timeout_secs = 0;
        assert!(c.validate().is_err(), "0 read timeout must be rejected");
    }

    #[test]
    fn validate_rejects_zero_media_candidate_cache() {
        // 0 cache would hammer the SC RPC on every fallback fetch.
        let mut c = baseline_config();
        c.media.peer_fallback_candidate_cache_secs = 0;
        let err = c
            .validate()
            .expect_err("0 candidate cache TTL must be rejected when enabled");
        assert!(format!("{err}").contains("peer_fallback_candidate_cache_secs"));
    }

    #[test]
    fn validate_rejects_oversized_media_global_concurrent() {
        let mut c = baseline_config();
        c.media.peer_fallback_global_concurrent = 257;
        let err = c
            .validate()
            .expect_err("oversize global concurrent cap must be rejected");
        assert!(format!("{err}").contains("peer_fallback_global_concurrent"));
    }

    // --- 0.46.9 Tor / onion transport (spec 13 §6.4) -----------------

    #[test]
    fn validate_passes_disabled_tor_with_any_values() {
        // When `enabled = false`, none of the Tor knobs are checked.
        // Operators can leave a stale config that referenced
        // network.tor in place without the validator complaining.
        let mut c = baseline_config();
        c.network.tor.enabled = false;
        c.network.tor.socks_proxy = "not even a valid address".to_string();
        c.network.tor.listen_onion_hostname = "garbage".to_string();
        c.network.tor.listen_onion_port = 0;
        c.network.tor.advertise_onion_in_metadata = true;
        c.validate().expect("disabled tor skips field-level checks");
    }

    #[test]
    fn validate_rejects_non_loopback_socks_proxy() {
        let mut c = baseline_config();
        c.network.tor.enabled = true;
        c.network.tor.socks_proxy = "8.8.8.8:9050".to_string();
        let err = c
            .validate()
            .expect_err("non-loopback SOCKS proxy must be rejected");
        let msg = format!("{err}");
        assert!(msg.contains("loopback"), "error must mention loopback: {msg}");
    }

    #[test]
    fn validate_rejects_malformed_socks_proxy() {
        let mut c = baseline_config();
        c.network.tor.enabled = true;
        c.network.tor.socks_proxy = "not-a-socket".to_string();
        let err = c.validate().expect_err("malformed socks_proxy must reject");
        assert!(format!("{err}").contains("socks_proxy"));
    }

    #[test]
    fn validate_rejects_short_onion_hostname() {
        let mut c = baseline_config();
        c.network.tor.enabled = true;
        c.network.tor.listen_onion_hostname = "tooshort.onion".to_string();
        c.network.tor.listen_onion_port = 41720;
        let err = c
            .validate()
            .expect_err("non-v3 hostname must be rejected");
        assert!(format!("{err}").contains("v3 onion"));
    }

    #[test]
    fn validate_rejects_v3_onion_with_zero_port() {
        let mut c = baseline_config();
        c.network.tor.enabled = true;
        c.network.tor.listen_onion_hostname =
            format!("{}.onion", "a".repeat(56));
        c.network.tor.listen_onion_port = 0;
        let err = c
            .validate()
            .expect_err("zero port with hostname set must be rejected");
        assert!(format!("{err}").contains("listen_onion_port"));
    }

    #[test]
    fn validate_rejects_advertise_without_hostname() {
        let mut c = baseline_config();
        c.network.tor.enabled = true;
        c.network.tor.advertise_onion_in_metadata = true;
        c.network.tor.listen_onion_hostname = String::new();
        c.network.tor.listen_onion_port = 41720;
        let err = c
            .validate()
            .expect_err("advertise without hostname must be rejected");
        assert!(format!("{err}").contains("advertise_onion_in_metadata"));
    }

    #[test]
    fn validate_accepts_v3_onion_hostname() {
        // 56 lowercase-base32 chars + ".onion".
        let mut c = baseline_config();
        c.network.tor.enabled = true;
        c.network.tor.listen_onion_hostname =
            format!("{}.onion", "a".repeat(56));
        c.network.tor.listen_onion_port = 41720;
        c.validate().expect("valid v3 onion config must pass");
    }

    #[test]
    fn validate_rejects_non_ascii_onion_hostname() {
        let mut c = baseline_config();
        c.network.tor.enabled = true;
        c.network.tor.listen_onion_hostname = "ünicode.onion".to_string();
        c.network.tor.listen_onion_port = 41720;
        let err = c.validate().expect_err("non-ASCII onion must be rejected");
        assert!(format!("{err}").contains("ASCII"));
    }

    #[test]
    fn validate_passes_outbound_only_tor() {
        // Tor enabled but no inbound listen — outbound-only mode.
        let mut c = baseline_config();
        c.network.tor.enabled = true;
        c.network.tor.socks_proxy = "127.0.0.1:9050".to_string();
        c.network.tor.listen_onion_hostname = String::new();
        c.network.tor.listen_onion_port = 0;
        c.network.tor.advertise_onion_in_metadata = false;
        c.validate().expect("outbound-only tor must pass");
    }

    // --- 0.47.0 channel-history backfill (spec 1) -------------------

    // --- 0.149.0 private-channel lifecycle ----------------------------

    #[test]
    fn private_channels_defaults_validate_and_match_the_struct_default() {
        let mut c = baseline_config();
        c.validate().expect("defaults validate");
        assert_eq!(c.private_channels.purge_grace_hours, 168);
        assert_eq!(c.private_channels.lifecycle_check_interval_secs, 30);
        assert_eq!(c.private_channels.purge_interval_secs, 300);
        assert_eq!(c.private_channels.purge_batch_rows, 5000);
        let d = PrivateChannelsConfig::default();
        assert_eq!(d.purge_grace_hours, c.private_channels.purge_grace_hours);
        assert_eq!(d.lifecycle_check_interval_secs, c.private_channels.lifecycle_check_interval_secs);
        assert_eq!(d.purge_interval_secs, c.private_channels.purge_interval_secs);
        assert_eq!(d.purge_batch_rows, c.private_channels.purge_batch_rows);
        // A config written before 0.149.0 (no section) gets the defaults.
        let mut old = baseline_config();
        old.private_channels = toml::from_str("").unwrap();
        old.validate().unwrap();
        assert_eq!(old.private_channels.purge_grace_hours, 168);
    }

    #[test]
    fn private_channels_values_are_soft_clamped() {
        let mut c = baseline_config();
        c.private_channels.purge_grace_hours = 0; // 0 = never: valid as-is
        c.private_channels.lifecycle_check_interval_secs = 1;
        c.private_channels.purge_interval_secs = 0;
        c.private_channels.purge_batch_rows = 1;
        c.validate().unwrap();
        assert_eq!(c.private_channels.purge_grace_hours, 0);
        assert_eq!(c.private_channels.lifecycle_check_interval_secs, 5);
        assert_eq!(c.private_channels.purge_interval_secs, 10);
        assert_eq!(c.private_channels.purge_batch_rows, 100);
        c.private_channels.purge_grace_hours = 100_000;
        c.private_channels.lifecycle_check_interval_secs = 100_000;
        c.private_channels.purge_interval_secs = u64::MAX;
        c.private_channels.purge_batch_rows = u64::MAX;
        c.validate().unwrap();
        assert_eq!(c.private_channels.purge_grace_hours, MAX_PRIVATE_CHANNELS_PURGE_GRACE_HOURS);
        assert_eq!(c.private_channels.lifecycle_check_interval_secs, 600);
        assert_eq!(c.private_channels.purge_interval_secs, 86_400);
        assert_eq!(c.private_channels.purge_batch_rows, 100_000);
    }

    #[test]
    fn private_sync_resume_keys_default_and_soft_clamp() {
        let mut c = baseline_config();
        c.validate().expect("defaults validate");
        assert_eq!(c.private_channel_sync.resume_ttl_hours, 72);
        assert_eq!(c.private_channel_sync.catchup_overlap_hours, 24);
        let d = PrivateChannelSyncConfig::default();
        assert_eq!(d.resume_ttl_hours, 72);
        assert_eq!(d.catchup_overlap_hours, 24);
        // A config written before 0.149.0 (keys absent) gets the defaults.
        let old: Config = toml::from_str(
            &Config::default_toml()
                .lines()
                .filter(|l| !l.starts_with("resume_ttl_hours") && !l.starts_with("catchup_overlap_hours"))
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .unwrap();
        assert_eq!(old.private_channel_sync.resume_ttl_hours, 72);
        assert_eq!(old.private_channel_sync.catchup_overlap_hours, 24);
        // 0 = off is kept; out-of-range values are clamped, not rejected.
        let mut c = baseline_config();
        c.private_channel_sync.resume_ttl_hours = 0;
        c.private_channel_sync.catchup_overlap_hours = 0;
        c.validate().unwrap();
        assert_eq!(c.private_channel_sync.resume_ttl_hours, 0);
        assert_eq!(c.private_channel_sync.catchup_overlap_hours, 1);
        c.private_channel_sync.resume_ttl_hours = u64::MAX;
        c.private_channel_sync.catchup_overlap_hours = 10_000;
        c.validate().unwrap();
        assert_eq!(c.private_channel_sync.resume_ttl_hours, 720);
        assert_eq!(c.private_channel_sync.catchup_overlap_hours, 720);
        // Edges are accepted unchanged.
        c.private_channel_sync.resume_ttl_hours = 1;
        c.private_channel_sync.catchup_overlap_hours = 720;
        c.validate().unwrap();
        assert_eq!(c.private_channel_sync.resume_ttl_hours, 1);
        assert_eq!(c.private_channel_sync.catchup_overlap_hours, 720);
    }

    // --- 0.141.0 rolling budgets + attempt throttle -------------------

    #[test]
    fn validate_passes_default_budget_and_throttle_keys() {
        let c = baseline_config();
        assert_eq!(c.backfill.total_envelopes_cap, 200_000);
        assert_eq!(c.backfill.total_envelopes_refill_per_hour, 10_000);
        assert_eq!(c.backfill.in_sync_recheck_minutes, 60);
        assert_eq!(c.backfill.retry_backoff_max_minutes, 30);
        assert_eq!(c.private_channel_sync.responder_budget_burst, 20_000);
        assert_eq!(c.private_channel_sync.responder_budget_refill_per_hour, 5_000);
        assert_eq!(c.private_channel_sync.in_sync_recheck_minutes, 60);
        assert_eq!(c.private_channel_sync.retry_backoff_max_minutes, 30);
        let mut c = c;
        c.validate().expect("defaults validate");
        // A pre-0.141 config without the new keys gets the same defaults.
        let old: Config = toml::from_str(
            &Config::default_toml()
                .lines()
                .filter(|l| {
                    !l.starts_with("total_envelopes_refill_per_hour")
                        && !l.starts_with("in_sync_recheck_minutes")
                        && !l.starts_with("retry_backoff_max_minutes")
                        && !l.starts_with("responder_budget_")
                })
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .unwrap();
        assert_eq!(old.backfill.total_envelopes_refill_per_hour, 10_000);
        assert_eq!(old.private_channel_sync.responder_budget_burst, 20_000);
    }

    #[test]
    fn validate_rejects_bad_budget_and_throttle_values() {
        type Set = fn(&mut Config);
        let cases: [(Set, &str); 12] = [
            (|c| c.backfill.total_envelopes_cap = 0, "backfill.total_envelopes_cap"),
            (|c| c.backfill.total_envelopes_refill_per_hour = 0, "backfill.total_envelopes_refill_per_hour"),
            (|c| c.backfill.total_envelopes_refill_per_hour = 1_000_000_001, "backfill.total_envelopes_refill_per_hour"),
            (|c| c.backfill.in_sync_recheck_minutes = 0, "backfill.in_sync_recheck_minutes"),
            (|c| c.backfill.retry_backoff_max_minutes = 24 * 60 + 1, "backfill.retry_backoff_max_minutes"),
            (|c| c.private_channel_sync.responder_budget_burst = 0, "private_channel_sync.responder_budget_burst"),
            (
                |c| {
                    // Fast refill so only the burst ceiling (not the year rule) can fire.
                    c.private_channel_sync.responder_budget_burst = 100_000_001;
                    c.private_channel_sync.responder_budget_refill_per_hour = 1_000_000_000;
                },
                "responder_budget_burst = 100000001 must be in 1..=100000000",
            ),
            (|c| c.private_channel_sync.responder_budget_refill_per_hour = 0, "private_channel_sync.responder_budget_refill_per_hour"),
            (|c| c.private_channel_sync.in_sync_recheck_minutes = 7 * 24 * 60 + 1, "private_channel_sync.in_sync_recheck_minutes"),
            (|c| c.private_channel_sync.retry_backoff_max_minutes = 0, "private_channel_sync.retry_backoff_max_minutes"),
            // A full burst must refill within a year.
            (
                |c| {
                    c.private_channel_sync.responder_budget_burst = 10_000_000;
                    c.private_channel_sync.responder_budget_refill_per_hour = 1;
                },
                "within a year",
            ),
            // Private keys are checked even when private sync is disabled.
            (
                |c| {
                    c.private_channel_sync.enabled = false;
                    c.private_channel_sync.responder_budget_refill_per_hour = 0;
                },
                "private_channel_sync.responder_budget_refill_per_hour",
            ),
        ];
        for (set, want) in cases {
            let mut c = baseline_config();
            set(&mut c);
            let err = c.validate().expect_err(want);
            assert!(format!("{err}").contains(want), "{want}: {err}");
        }
        // Positive controls at the edges.
        let mut c = baseline_config();
        c.backfill.total_envelopes_refill_per_hour = 1_000_000_000;
        c.backfill.in_sync_recheck_minutes = 7 * 24 * 60;
        c.backfill.retry_backoff_max_minutes = 24 * 60;
        c.private_channel_sync.responder_budget_burst = 8_760;
        c.private_channel_sync.responder_budget_refill_per_hour = 1;
        c.validate().expect("edge values are accepted");
        // A burst below one page's charge only warns.
        let mut c = baseline_config();
        c.backfill.total_envelopes_cap = 10;
        c.validate().expect("small burst warns, does not fail");
    }

    // --- 0.151.0 news / dm / identity-sync responder budgets ----------

    #[test]
    fn sync_responder_budgets_default_from_toml_and_old_configs() {
        let c = baseline_config();
        assert_eq!(c.backfill.news_responder_budget_burst, 2_000);
        assert_eq!(c.backfill.news_responder_budget_refill_per_hour, 2_000);
        assert_eq!(c.dm.sync_responder_budget_burst, 5_000);
        assert_eq!(c.dm.sync_responder_budget_refill_per_hour, 2_500);
        assert_eq!(c.identity_resync.responder_budget_burst, 4_000);
        assert_eq!(c.identity_resync.responder_budget_refill_per_hour, 1_000);
        // A pre-0.151 config without the keys gets the same defaults.
        let old: Config = toml::from_str(
            &Config::default_toml()
                .lines()
                .filter(|l| {
                    !l.starts_with("news_responder_budget_")
                        && !l.starts_with("sync_responder_budget_")
                        && !l.starts_with("responder_budget_")
                })
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .unwrap();
        assert_eq!(old.backfill.news_responder_budget_burst, 2_000);
        assert_eq!(old.backfill.news_responder_budget_refill_per_hour, 2_000);
        assert_eq!(old.dm.sync_responder_budget_burst, 5_000);
        assert_eq!(old.dm.sync_responder_budget_refill_per_hour, 2_500);
        assert_eq!(old.identity_resync.responder_budget_burst, 4_000);
        assert_eq!(old.identity_resync.responder_budget_refill_per_hour, 1_000);
    }

    #[test]
    fn sync_responder_budgets_are_range_checked_even_when_disabled() {
        type Set = fn(&mut Config);
        let cases: [(Set, &str); 7] = [
            (|c| c.backfill.news_responder_budget_burst = 0, "backfill.news_responder_budget_burst"),
            (
                |c| {
                    c.backfill.enabled = false;
                    c.backfill.news_responder_budget_refill_per_hour = 0;
                },
                "backfill.news_responder_budget_refill_per_hour",
            ),
            (|c| c.dm.sync_responder_budget_burst = 100_000_001, "dm.sync_responder_budget_burst"),
            (|c| c.dm.sync_responder_budget_refill_per_hour = 0, "dm.sync_responder_budget_refill_per_hour"),
            (
                |c| {
                    c.identity_resync.enabled = false;
                    c.identity_resync.responder_budget_burst = 0;
                },
                "identity_resync.responder_budget_burst",
            ),
            (
                |c| c.identity_resync.responder_budget_refill_per_hour = 1_000_000_001,
                "identity_resync.responder_budget_refill_per_hour",
            ),
            (
                |c| {
                    c.dm.sync_responder_budget_burst = 10_000_000;
                    c.dm.sync_responder_budget_refill_per_hour = 1;
                },
                "within a year",
            ),
        ];
        for (set, want) in cases {
            let mut c = baseline_config();
            set(&mut c);
            let err = c.validate().expect_err(want);
            assert!(format!("{err}").contains(want), "{want}: {err}");
        }
    }

    #[test]
    fn validate_passes_disabled_backfill_with_zeros() {
        let mut c = baseline_config();
        c.backfill.enabled = false;
        c.backfill.fanout = 0;
        c.backfill.server_max_concurrent_per_peer = 0;
        c.backfill.server_max_concurrent_per_channel = 0;
        c.backfill.max_envelopes_per_response = 0;
        c.backfill.total_envelopes_cap = 0;
        c.backfill.max_age_days = 0;
        c.validate().expect("disabled backfill skips field checks");
    }

    #[test]
    fn validate_rejects_zero_backfill_fanout() {
        let mut c = baseline_config();
        c.backfill.fanout = 0;
        let err = c.validate().expect_err("0 fanout must be rejected");
        assert!(format!("{err}").contains("backfill.fanout"));
    }

    #[test]
    fn validate_rejects_oversized_backfill_fanout() {
        let mut c = baseline_config();
        c.backfill.fanout = 17;
        let err = c.validate().expect_err("oversize fanout must be rejected");
        assert!(format!("{err}").contains("backfill.fanout"));
    }

    #[test]
    fn validate_rejects_zero_catchup_batch_size() {
        let mut c = baseline_config();
        c.backfill.catchup_batch_size = 0;
        let err = c.validate().expect_err("0 catchup_batch_size must be rejected");
        assert!(format!("{err}").contains("catchup_batch_size"));
    }

    #[test]
    fn validate_rejects_oversized_catchup_batch_size() {
        let mut c = baseline_config();
        c.backfill.catchup_batch_size = 10_001;
        let err = c
            .validate()
            .expect_err("oversize catchup_batch_size must be rejected");
        assert!(format!("{err}").contains("catchup_batch_size"));
    }

    #[test]
    fn validate_rejects_zero_backfill_server_caps() {
        let mut c = baseline_config();
        c.backfill.server_max_concurrent_per_peer = 0;
        assert!(c.validate().is_err());

        let mut c = baseline_config();
        c.backfill.server_max_concurrent_per_channel = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn validate_rejects_zero_backfill_envelopes_per_response() {
        let mut c = baseline_config();
        c.backfill.max_envelopes_per_response = 0;
        let err = c.validate().expect_err("0 envelopes/response must reject");
        assert!(format!("{err}").contains("max_envelopes_per_response"));
    }

    #[test]
    fn validate_rejects_oversized_backfill_envelopes_per_response() {
        let mut c = baseline_config();
        c.backfill.max_envelopes_per_response = 50_001;
        let err = c
            .validate()
            .expect_err("oversize envelopes/response must reject");
        assert!(format!("{err}").contains("max_envelopes_per_response"));
    }

    #[test]
    fn validate_rejects_zero_backfill_max_age_days() {
        let mut c = baseline_config();
        c.backfill.max_age_days = 0;
        let err = c
            .validate()
            .expect_err("0 max_age_days must reject when enabled");
        assert!(format!("{err}").contains("max_age_days"));
    }

    #[test]
    fn validate_accepts_archive_backfill_unlimited_age() {
        let mut c = baseline_config();
        c.backfill.max_age_days = u64::MAX;
        c.validate().expect("u64::MAX archive mode must pass");
    }

    // --- v0.41 per-IP permit field ----------------------------------

    #[test]
    fn validate_bounds_the_local_dm_subscriptions() {
        for (given, used) in [(0, MAX_LOCAL_DM_TOPICS), (MAX_LOCAL_DM_TOPICS + 1, MAX_LOCAL_DM_TOPICS), (7, 7)] {
            let mut c: Config = toml::from_str(&Config::default_toml()).unwrap();
            c.dm.max_local_subscriptions = given;
            c.validate().unwrap();
            assert_eq!(c.dm.max_local_subscriptions, used);
        }
    }

    #[test]
    fn validate_rejects_zero_per_ip_permits() {
        let mut c = baseline_config();
        c.ipfs.media_per_ip_permits = 0;
        let err = c.validate().expect_err("zero per-IP permits must reject");
        assert!(format!("{}", err).contains("media_per_ip_permits"));
    }

    #[test]
    fn validate_clamps_per_ip_to_global_permits() {
        // Operator typo / pre-v0.41 config that explicitly set
        // per_ip = 1000. The auto-clamp lets the node still boot
        // while quietly pulling per_ip back to the global cap.
        let mut c = baseline_config();
        c.ipfs.media_handler_permits = 32;
        c.ipfs.media_per_ip_permits = 1000;
        c.validate().expect("must clamp, not bail");
        assert_eq!(c.ipfs.media_per_ip_permits, 32);
    }

    #[test]
    fn validate_passes_default_per_ip_permits() {
        // Default per-IP (4) is well below default global (32).
        let mut c = baseline_config();
        c.validate().expect("defaults pass");
        assert_eq!(c.ipfs.media_per_ip_permits, 4);
    }

    // --- v0.42 max_tracked_ips field --------------------------------

    #[test]
    fn validate_rejects_zero_max_tracked_ips() {
        let mut c = baseline_config();
        c.ipfs.media_max_tracked_ips = 0;
        let err = c.validate().expect_err("zero must reject");
        assert!(format!("{}", err).contains("media_max_tracked_ips"));
    }

    #[test]
    fn validate_rejects_oversized_max_tracked_ips() {
        let mut c = baseline_config();
        c.ipfs.media_max_tracked_ips = 100_000_000; // way over ceiling
        let err = c.validate().expect_err("oversized must reject");
        assert!(format!("{}", err).contains("media_max_tracked_ips"));
    }

    #[test]
    fn validate_passes_default_max_tracked_ips() {
        let mut c = baseline_config();
        c.validate().expect("defaults pass");
        assert_eq!(c.ipfs.media_max_tracked_ips, 65_536);
    }

    // --- v0.42 trusted_proxies field --------------------------------

    #[test]
    fn validate_accepts_empty_trusted_proxies() {
        let mut c = baseline_config();
        assert!(c.api.trusted_proxies.is_empty());
        c.validate().expect("empty list (= loopback-only) is fine");
    }

    #[test]
    fn validate_accepts_well_formed_trusted_proxies() {
        let mut c = baseline_config();
        c.api.trusted_proxies = vec![
            "10.0.0.0/8".to_string(),
            "192.168.1.5".to_string(),
            "2001:db8::/32".to_string(),
            "::1".to_string(),
        ];
        c.validate().expect("all entries parse");
    }

    #[test]
    fn validate_rejects_malformed_trusted_proxy() {
        let mut c = baseline_config();
        c.api.trusted_proxies = vec![
            "10.0.0.0/8".to_string(),
            "not-an-ip".to_string(),
        ];
        let err = c.validate().expect_err("garbage entry must reject");
        assert!(format!("{:?}", err).contains("trusted_proxies"));
    }

    // --- Rate-limit rework (l2-node 0.122.0) ------------------------

    #[test]
    fn validate_clamps_rate_limits_above_compiled_ceiling_instead_of_rejecting() {
        let mut c = baseline_config();
        c.api.rate_limits.news_burst_unverified = MAX_NEWS_BURST_UNVERIFIED + 1000;
        c.api.rate_limits.news_burst_registered = MAX_NEWS_BURST_REGISTERED + 1000;
        c.api.rate_limits.news_daily_unverified = MAX_NEWS_DAILY_UNVERIFIED + 1000;
        c.api.rate_limits.news_daily_registered = MAX_NEWS_DAILY_REGISTERED + 1000;

        c.validate()
            .expect("an out-of-range rate limit must clamp, never abort startup");

        assert_eq!(c.api.rate_limits.news_burst_unverified, MAX_NEWS_BURST_UNVERIFIED);
        assert_eq!(c.api.rate_limits.news_burst_registered, MAX_NEWS_BURST_REGISTERED);
        assert_eq!(c.api.rate_limits.news_daily_unverified, MAX_NEWS_DAILY_UNVERIFIED);
        assert_eq!(c.api.rate_limits.news_daily_registered, MAX_NEWS_DAILY_REGISTERED);
    }

    #[test]
    fn validate_leaves_in_range_rate_limits_untouched() {
        let mut c = baseline_config();
        c.api.rate_limits = RateLimitsConfig::default();
        c.validate().unwrap();
        assert_eq!(c.api.rate_limits.news_burst_unverified, 5);
        assert_eq!(c.api.rate_limits.news_burst_registered, 20);
        assert_eq!(c.api.rate_limits.news_daily_unverified, 50);
        assert_eq!(c.api.rate_limits.news_daily_registered, 300);
    }

    #[test]
    fn validate_rejects_oversized_prefix() {
        let mut c = baseline_config();
        c.api.trusted_proxies = vec!["1.2.3.4/33".to_string()];
        assert!(c.validate().is_err());
    }

    // --- AnchoringConfig.wallet_key SecretString round-trip (v0.46.0 Phase C) ---

    #[test]
    fn wallet_key_default_is_none() {
        let cfg = AnchoringConfig::default();
        assert!(cfg.wallet_key.is_none());
        assert_eq!(cfg.wallet_key_hex(), None);
    }

    #[test]
    fn wallet_key_absent_in_toml_is_none() {
        let toml = "enabled = false\ninterval_seconds = 3600\n";
        let cfg: AnchoringConfig = toml::from_str(toml).expect("parses");
        assert!(cfg.wallet_key.is_none());
    }

    #[test]
    fn wallet_key_empty_string_in_toml_is_none() {
        // Pre-0.46.0 contract: explicit `wallet_key = ""` meant "absent".
        // The custom deserializer must preserve that for backwards compat.
        let toml = "enabled = false\ninterval_seconds = 3600\nwallet_key = \"\"\n";
        let cfg: AnchoringConfig = toml::from_str(toml).expect("parses");
        assert!(cfg.wallet_key.is_none());
        assert_eq!(cfg.wallet_key_hex(), None);
    }

    #[test]
    fn wallet_key_non_empty_string_wraps_in_secret() {
        let hex = "deadbeef".repeat(8); // 64 hex chars = 32 bytes
        let toml = format!(
            "enabled = true\ninterval_seconds = 3600\nwallet_key = \"{}\"\n",
            hex
        );
        let cfg: AnchoringConfig = toml::from_str(&toml).expect("parses");
        assert!(cfg.wallet_key.is_some());
        // expose_secret round-trips the exact string the operator put in.
        assert_eq!(cfg.wallet_key_hex(), Some(hex.as_str()));
    }

    #[test]
    fn wallet_key_debug_redacts_when_configured() {
        let hex = "ab".repeat(32);
        let toml = format!(
            "enabled = true\ninterval_seconds = 3600\nwallet_key = \"{}\"\n",
            hex
        );
        let cfg: AnchoringConfig = toml::from_str(&toml).expect("parses");
        let rendered = format!("{:?}", cfg);
        // Must NOT contain the hex string itself.
        assert!(
            !rendered.contains(&hex),
            "Debug rendering must not leak wallet_key; got: {}",
            rendered
        );
        // Must report the configured-vs-absent state.
        assert!(rendered.contains("\"<configured>\""));
    }

    #[test]
    fn wallet_key_debug_shows_none_when_absent() {
        let cfg = AnchoringConfig::default();
        let rendered = format!("{:?}", cfg);
        assert!(rendered.contains("\"<none>\""));
    }

    #[test]
    fn wallet_key_rejects_non_string_toml() {
        // `String::deserialize` rejects non-string TOML values. Guards
        // against a future refactor that swaps `String` for a more
        // permissive type (e.g., serde_json::Value) that would silently
        // accept integers or booleans (Phase C Code Audit / Security
        // Audit N4).
        let toml = "enabled = false\ninterval_seconds = 3600\nwallet_key = 42\n";
        assert!(toml::from_str::<AnchoringConfig>(toml).is_err());

        let toml = "enabled = false\ninterval_seconds = 3600\nwallet_key = true\n";
        assert!(toml::from_str::<AnchoringConfig>(toml).is_err());
    }

    #[test]
    fn wallet_key_clone_preserves_secret() {
        // `SecretString` implements `Clone`; the cloned struct must
        // expose the same secret. Both copies zeroize independently on
        // drop (verified at runtime by Drop; the test just confirms
        // semantic equality).
        let hex = "1234567890abcdef".repeat(4);
        let toml = format!(
            "enabled = true\ninterval_seconds = 3600\nwallet_key = \"{}\"\n",
            hex
        );
        let cfg: AnchoringConfig = toml::from_str(&toml).expect("parses");
        let cloned = cfg.clone();
        assert_eq!(cfg.wallet_key_hex(), cloned.wallet_key_hex());
        assert_eq!(cloned.wallet_key_hex(), Some(hex.as_str()));
    }

    // --- Config discoverability (v0.46.1) ----------------------------------
    //
    // `default_toml()` is the operator-facing surface: `ogmara-node init`
    // writes it, the docker entrypoint auto-creates it, and `ogmara.example.toml`
    // is regenerated from it. The tests below guard the discoverability
    // contract — every operator-tunable section must be visible (commented
    // or set) in the default, and the static example file must stay in sync.

    #[test]
    fn default_toml_includes_all_operator_tunable_sections() {
        let s = Config::default_toml();
        for section in &[
            "[node]",
            "[network]",
            "[network.discovery]",
            "[klever]",
            "[ipfs]",
            "[api]",
            "[api.pow]",
            "[api.admin]",
            "[api.rate_limits]",
            "[storage]",
            "[private_channels]",
            "[cache]",
            "[dm]",
            "[identity_resync]",
            "[notifications]",
            "[device_enc]",
            "[channel_delete]",
            "[channel_member_removal]",
            "[push_gateway]",
            "[anchoring]",
            "[anchoring.metadata]",
            "[governance]",
            "[snapshot]",
            "[bots]",
            "[metrics]",
            "[alerts]",
            "[alerts.cooldown]",
            "[alerts.thresholds]",
            "[alerts.telegram]",
            "[alerts.discord]",
            "[alerts.webhook]",
            "[logging]",
        ] {
            assert!(
                s.contains(section),
                "default_toml must include `{}` section — operators rely on \
                 `ogmara-node init` to expose every tunable surface",
                section
            );
        }
    }

    #[test]
    fn default_toml_documents_v046_knobs() {
        // Sentinel field names that must appear (commented or set) so
        // operators using `ogmara-node init` can discover the v0.45/v0.46
        // surface area. Missing means the section header is there but
        // a critical field inside isn't.
        let s = Config::default_toml();
        for needle in &[
            "max_peer_staleness_days",   // [network.discovery]
            "public_url",                // [api] — needed by auto-derive
            "trusted_proxies",           // [api] — reverse-proxy IP resolution
            "media_cache_total_mb",      // [ipfs]
            "media_per_ip_permits",      // [ipfs] — v0.41 DoS mitigation
            "pause_on_shutdown",         // [anchoring] — spec 13 §6.3
            "publish",                   // [anchoring.metadata]
        ] {
            assert!(
                s.contains(needle),
                "default_toml must mention `{}` (commented is fine) so \
                 operators can discover the knob",
                needle
            );
        }
    }

    #[test]
    fn default_toml_is_mainnet_ready() {
        // A fresh `ogmara-node init` / docker first start must come up on
        // mainnet against the official contract without hand-editing [klever].
        let mut c: Config = toml::from_str(&Config::default_toml()).unwrap();
        assert_eq!(c.klever.node_url, "https://node.mainnet.klever.org");
        assert_eq!(c.klever.api_url, "https://api.mainnet.klever.org");
        assert_eq!(c.klever.contract_address, MAINNET_CONTRACT_ADDRESS);
        c.apply_migrations();
        c.validate().unwrap();
        assert_eq!(c.network.network_id.as_deref(), Some("mainnet"));
        assert_eq!(c.klever.start_block, MAINNET_DEFAULT_START_BLOCK);
    }

    #[test]
    fn mixed_network_configs_are_refused() {
        let base = || -> Config { toml::from_str(&Config::default_toml()).unwrap() };
        // Uncommenting only `network_id = "testnet"` on the mainnet template.
        let mut a = base();
        a.network.network_id = Some("testnet".into());
        assert!(a.validate().is_err());
        // Testnet URLs with the mainnet contract left in place.
        let mut b = base();
        b.klever.node_url = "https://node.testnet.klever.org".into();
        b.apply_migrations();
        assert!(b.validate().is_err());
        // Mainnet with the testnet contract.
        let mut c = base();
        c.klever.contract_address = TESTNET_CONTRACT_ADDRESS.into();
        assert!(c.validate().is_err());
        // A complete testnet switch is accepted.
        let mut d = base();
        d.klever.node_url = "https://node.testnet.klever.org".into();
        d.klever.api_url = "https://api.testnet.klever.org".into();
        d.klever.contract_address = TESTNET_CONTRACT_ADDRESS.into();
        d.apply_migrations();
        d.validate().unwrap();
        // A testnet api_url left on a mainnet node_url.
        let mut f = base();
        f.klever.api_url = "https://api.testnet.klever.org".into();
        assert!(f.validate().is_err());
        // An invalid network_id gets the value error, not a mismatch.
        let mut g = base();
        g.network.network_id = Some("devnet".into());
        assert!(g.validate().unwrap_err().to_string().contains("must be \"mainnet\" or \"testnet\""));
        // Self-hosted Klever URL WITHOUT network_id auto-detects mainnet, so
        // the testnet contract is refused (the operator must set network_id).
        let mut h = base();
        h.klever.node_url = "http://10.0.0.5:8080".into();
        h.klever.contract_address = TESTNET_CONTRACT_ADDRESS.into();
        h.apply_migrations();
        assert!(h.validate().is_err());
        // A self-hosted Klever URL is not judged by its name.
        let mut e = base();
        e.klever.node_url = "http://10.0.0.5:8080".into();
        e.klever.api_url = "http://10.0.0.5:9090".into();
        e.klever.contract_address = TESTNET_CONTRACT_ADDRESS.into();
        e.network.network_id = Some("testnet".into());
        e.validate().unwrap();
    }

    #[test]
    fn mainnet_contract_defaults_start_block() {
        let mut c: Config = toml::from_str(&Config::default_toml()).unwrap();
        c.klever.contract_address = MAINNET_CONTRACT_ADDRESS.into();
        c.apply_mainnet_start_block_default();
        assert_eq!(c.klever.start_block, MAINNET_DEFAULT_START_BLOCK);
        // An explicit value wins.
        let mut e: Config = toml::from_str(&Config::default_toml()).unwrap();
        e.klever.contract_address = MAINNET_CONTRACT_ADDRESS.into();
        e.klever.start_block = 123;
        e.apply_mainnet_start_block_default();
        assert_eq!(e.klever.start_block, 123);
        // Wired into config validation, not only callable.
        let mut v: Config = toml::from_str(&Config::default_toml()).unwrap();
        v.klever.contract_address = MAINNET_CONTRACT_ADDRESS.into();
        v.validate().unwrap();
        assert_eq!(v.klever.start_block, MAINNET_DEFAULT_START_BLOCK);
        // Any other contract (testnet, private deployments) keeps genesis.
        let mut t: Config = toml::from_str(&Config::default_toml()).unwrap();
        t.klever.contract_address =
            "klv1qqqqqqqqqqqqqpgq0ja2j7xwz843ryfsk9vlz6xzsaak590h6pgq7nwr02".into();
        t.apply_mainnet_start_block_default();
        assert_eq!(t.klever.start_block, 0);
    }

    #[test]
    fn mainnet_forces_private_join_activation_to_zero() {
        // Security audit B1.
        let mut c: Config = toml::from_str(&Config::default_toml()).unwrap();
        c.network.network_id = Some("mainnet".into());
        assert_ne!(c.channel_verify.private_join_proof_activation_ms, 0);
        c.enforce_mainnet_private_join_activation();
        assert_eq!(c.channel_verify.private_join_proof_activation_ms, 0);
        let mut t: Config = toml::from_str(&Config::default_toml()).unwrap();
        t.network.network_id = Some("testnet".into());
        t.enforce_mainnet_private_join_activation();
        assert_eq!(
            t.channel_verify.private_join_proof_activation_ms,
            DEFAULT_PRIVATE_JOIN_PROOF_ACTIVATION_MS
        );
    }

    #[test]
    fn ogmara_example_toml_matches_default_toml() {
        // The static `ogmara.example.toml` shipped in the repo and the
        // docker image MUST stay in sync with `default_toml()` (the
        // single source of truth used by `ogmara-node init` and the
        // docker entrypoint). When this test fails after changing
        // `default_toml()`, regenerate the example file:
        //   cargo run --release -- init -o ogmara.example.toml
        let example = include_str!("../ogmara.example.toml");
        let generated = Config::default_toml();
        assert_eq!(
            example, generated,
            "ogmara.example.toml is out of sync with `Config::default_toml()`. \
             Regenerate: `cargo run --release -- init -o ogmara.example.toml`"
        );
    }
}
