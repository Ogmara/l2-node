//! SC-based peer discovery — bootstraps the L2 mesh from the on-chain
//! node registry when the persisted peer book is empty/stale OR the
//! configured `bootstrap_nodes` are unreachable.
//!
//! This is **tier 3** of the bootstrap layering per spec 13 §4. Tier 1
//! is the persisted peer book ([`super::mod::dial_persisted_peers`]),
//! tier 2 is the static `bootstrap_nodes` config, tier 4 is libp2p's
//! Kademlia DHT + mDNS at runtime. SC discovery sits between static
//! config and DHT: it's how a new node finds the network without
//! depending on any specific hardcoded seed staying online.
//!
//! Triggered:
//!   - On startup (early — within ~60s of `NetworkService::run`
//!     entering its loop) if the peer book has fewer than
//!     `BOOTSTRAP_SC_FALLBACK_BOOK_THRESHOLD` entries.
//!   - **Cold-start retry loop (0.46.5+)** — when
//!     `bootstrap_nodes = []` AND the peer book is empty AND the
//!     initial fan-out persisted zero peers, the task retries every
//!     `retry_interval` (default 60s) until at least one peer is
//!     persisted OR `identify_success_count > 0` (some other discovery
//!     path produced a peer). This makes tier 3 the primary boot path
//!     when no static peers are configured (spec 13 §4.2 / §4.3).
//!   - Periodically every `BOOTSTRAP_SC_REFRESH_INTERVAL` (1h) during
//!     steady-state operation to keep the persisted book in sync with
//!     operator churn (new registrations, paused nodes, unregistrations).
//!
//! Flow per run:
//!   1. Read all pages of `getActiveNodes` from the SC.
//!   2. Filter each returned `(address, lastAnchorAt)` tuple:
//!      - Skip if `lastAnchorAt < (now - PEER_STALENESS_THRESHOLD)`
//!        (default 7 days per spec 13 §7).
//!      - Skip if `isNodePaused(address)` is true (defense-in-depth
//!        even though `getActiveNodes` already excludes paused).
//!      - Skip if `address == self_address` (don't dial ourselves).
//!   3. For each surviving address, fetch `getNodeMetadata(address)`
//!      and parse each entry as a libp2p [`Multiaddr`].
//!   4. Persist successfully-parsed multiaddrs to `PEER_DIRECTORY`
//!      via [`super::mod::NetworkService::persist_peer_addr`] (this
//!      is reachable through the storage handle directly — same
//!      key prefix `pa:`).
//!   5. Send a reconnect signal so `NetworkService` calls
//!      `dial_persisted_peers()` out-of-cycle (the alternative would
//!      be waiting up to 30s for the next periodic bootstrap pass).
//!   6. On the FIRST successful run that persisted at least one new
//!      multiaddr in a startup window, fire `BootstrapScFallbackUsed`
//!      (info) so the operator sees confirmation that SC discovery
//!      actually engaged.
//!
//! Rate limits: one fan-out per `BOOTSTRAP_SC_REFRESH_INTERVAL` per
//! node; per-address metadata fetches are uncached at this layer (the
//! reqwest client may have HTTP-level caching but we don't assume it).
//! At realistic scale (≤ 100 registered nodes, 1h cadence) total view-
//! call load is ≤ ~200 calls/hour, well within Klever RPC budgets.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libp2p::{Multiaddr, PeerId};
use tokio::sync::{broadcast, mpsc};
use tracing::{debug, info, warn};

use crate::chain::sc_views;
use crate::storage::schema::{cf, state_keys};
use crate::notifications::alerts::{AlertEvent, AlertEventSender, AlertType};
use crate::storage::rocks::Storage;

/// Minimum entries in the persisted peer book below which the startup
/// fan-out is triggered. Matches the spec 13 §4.3 threshold.
pub const BOOTSTRAP_SC_FALLBACK_BOOK_THRESHOLD: usize = 3;

/// Steady-state cadence for the periodic refresh fan-out.
pub const BOOTSTRAP_SC_REFRESH_INTERVAL: Duration = Duration::from_secs(3600);

/// Max nodes whose addresses are read in a single run, chosen at random.
/// Matches the `PEER_DIRECTORY` cap so we never persist more than the
/// book can hold.
pub const MAX_SC_DISCOVERY_TOTAL: usize = 256;

/// Rows of the peer book, shared with `NetworkService::persist_peer_addr`.
const PEER_DIRECTORY_CAP: usize = 256;

/// Time to read the published addresses of all candidates.
const METADATA_READ_TIME: std::time::Duration = std::time::Duration::from_secs(120);

/// Spec 13 §4.3 stall trigger window. If no successful Identify from
/// tier 1 / tier 2 fires within this window, sc_discovery runs an
/// out-of-cycle fan-out to recover from total isolation (stale book +
/// dead bootstrap seeds — the post-2026-05-16 testnet failure mode the
/// resilience pack is designed for).
pub const STALL_TRIGGER_WINDOW: Duration = Duration::from_secs(60);

/// Key prefix for persisted peer addresses in `PEER_DIRECTORY`.
/// **Must match** `NetworkService::PEER_ADDR_PREFIX` — keep these two
/// constants in sync. The two callers (NetworkService::persist and
/// sc_discovery::persist below) write to the same key space so the
/// existing dial_persisted_peers() path picks up both sources
/// uniformly.
const PEER_ADDR_PREFIX: &[u8] = b"pa:";

/// SC-based peer discovery task. Owns the SC view-call surface and
/// the storage write path; communicates with `NetworkService` only
/// via the reconnect-trigger channel.
pub struct ScDiscovery {
    klever_node_url: String,
    contract_address: String,
    http: reqwest::Client,
    storage: Storage,
    /// Our own anchorer address (bech32 klv1...) — excluded from
    /// dial candidates.
    self_address: String,
    /// Send a `()` here whenever new multiaddrs have been persisted,
    /// signaling `NetworkService` to call `dial_persisted_peers()`
    /// out-of-cycle.
    reconnect_trigger_tx: mpsc::Sender<()>,
    /// Optional alert sender. `None` when alerts are disabled.
    alert_event_tx: Option<AlertEventSender>,
    /// Has the `BootstrapScFallbackUsed` alert fired for THIS process
    /// startup window? Reset on process restart only. One-shot per
    /// startup keeps the alert from spamming once steady-state
    /// operation kicks in.
    fallback_alert_fired: bool,
    /// Shared counter incremented by `NetworkService` on every
    /// successful Identify::Received event. Read once at
    /// `STALL_TRIGGER_WINDOW` post-startup to decide whether tier 1 +
    /// tier 2 produced any peers; zero ⇒ fire SC fan-out (spec 13
    /// §4.3 stall trigger).
    identify_success_count: Arc<AtomicU64>,
    /// Cross-task shared set of PeerIds this task has persisted to
    /// `PEER_DIRECTORY` this session — used by `NetworkService` to
    /// classify the corresponding Identify::Received events as `sc`
    /// tier (spec 13 §4.1). Push-only here; NetworkService reads it
    /// under a brief read-lock.
    sc_added_peer_ids: Arc<RwLock<HashSet<PeerId>>>,
    /// Spec 13 §7 staleness cutoff — entries older than this in seconds
    /// are filtered out. Mirrors `AppState::max_peer_staleness_secs` so
    /// `sc_discovery` and `bootstrap-candidates` agree on the cutoff
    /// (Spec Compliance gap #3).
    peer_staleness_secs: u64,
    /// Cold-start retry cadence (0.46.5+). Only consulted when
    /// `bootstrap_nodes_empty == true` — that's the case where tier 3
    /// is the only bootstrap path and the task must keep trying if
    /// Klever RPC is briefly unreachable. Default 60s
    /// (`[network.sc_discovery] retry_interval_secs`).
    cold_start_retry_interval: Duration,
    /// True iff the operator left `bootstrap_nodes = []` (pure-SC
    /// mode). Drives whether the cold-start branch retries or one-shots
    /// — in hybrid mode (`bootstrap_nodes` non-empty) the explicit
    /// peers are the primary path and the existing 60s stall-trigger
    /// handles the "all bootstrap peers unreachable" recovery.
    bootstrap_nodes_empty: bool,
    /// Per-fan-out cap on candidates evaluated. Default 5
    /// (`[network.sc_discovery] max_candidates`). The whole registry is
    /// listed, but after the staleness / self-exclusion filter the
    /// list is truncated to this cap before per-candidate metadata
    /// fetches — keeps the cold-start initial dial set small while
    /// preserving the larger candidate pool for the steady-state 1h
    /// refresh (which is capped by `MAX_SC_DISCOVERY_TOTAL` only).
    cold_start_max_candidates: usize,
    /// Audit final pre-mainnet W35: shared with `ChainScanner`/
    /// `StateAnchorer`/`MetadataReconciler` — see
    /// `ChainScanner::klever_health`'s doc comment.
    klever_health: Arc<AtomicU64>,
}

impl ScDiscovery {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        klever_node_url: String,
        contract_address: String,
        storage: Storage,
        self_address: String,
        reconnect_trigger_tx: mpsc::Sender<()>,
        alert_event_tx: Option<AlertEventSender>,
        identify_success_count: Arc<AtomicU64>,
        sc_added_peer_ids: Arc<RwLock<HashSet<PeerId>>>,
        peer_staleness_secs: u64,
        cold_start_retry_interval: Duration,
        bootstrap_nodes_empty: bool,
        cold_start_max_candidates: usize,
        klever_health: Arc<AtomicU64>,
    ) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()?;
        // Defense-in-depth: `Config::validate` already rejects
        // `max_candidates == 0` at config-load, but if a future
        // caller constructs `ScDiscovery` directly the bad value
        // would otherwise make the cold-start loop spin forever
        // persisting nothing. Clamp loudly so the misconfiguration
        // is visible in journald.
        let cold_start_max_candidates = if cold_start_max_candidates == 0 {
            warn!(
                "sc_discovery: cold_start_max_candidates was 0 (should have been rejected \
                 by config validation); clamping to 5"
            );
            5
        } else {
            cold_start_max_candidates
        };
        Ok(Self {
            klever_node_url,
            contract_address,
            http,
            storage,
            self_address,
            reconnect_trigger_tx,
            alert_event_tx,
            fallback_alert_fired: false,
            identify_success_count,
            sc_added_peer_ids,
            peer_staleness_secs,
            cold_start_retry_interval,
            bootstrap_nodes_empty,
            cold_start_max_candidates,
            klever_health,
        })
    }

    /// Run the sc_discovery loop until shutdown. Returns when the
    /// shutdown channel fires.
    pub async fn run(mut self, mut shutdown_rx: broadcast::Receiver<()>) {
        if self.klever_node_url.is_empty() || self.contract_address.is_empty() {
            warn!(
                "sc_discovery: klever_node_url or contract_address not set; \
                 SC peer discovery disabled (tier 3 of spec 13 §4.3)"
            );
            let _ = shutdown_rx.recv().await;
            return;
        }

        info!(
            contract = %self.contract_address,
            refresh_interval_secs = BOOTSTRAP_SC_REFRESH_INTERVAL.as_secs(),
            staleness_threshold_days = self.peer_staleness_secs / 86400,
            cold_start_retry_secs = self.cold_start_retry_interval.as_secs(),
            bootstrap_nodes_empty = self.bootstrap_nodes_empty,
            "sc_discovery started (spec 13 §4.3 tier 3)"
        );

        // Initial fan-out check: count entries in the peer book. If
        // below threshold, do an immediate fan-out — this is the
        // cold-start case (fresh node, no persisted peers from prior
        // session) and the whole point of the SC-fallback layer.
        // Read with limit = threshold + 1 so the comparison below
        // (`< threshold`) is unambiguous regardless of whether the
        // actual book has many more entries (Code Audit W2).
        let book_count = self
            .storage
            .prefix_iter_cf(
                crate::storage::schema::cf::PEER_DIRECTORY,
                PEER_ADDR_PREFIX,
                BOOTSTRAP_SC_FALLBACK_BOOK_THRESHOLD + 1,
            )
            .map(|e| e.len())
            .unwrap_or(0);
        if book_count < BOOTSTRAP_SC_FALLBACK_BOOK_THRESHOLD {
            info!(
                book_count,
                threshold = BOOTSTRAP_SC_FALLBACK_BOOK_THRESHOLD,
                "sc_discovery: cold-start detected, running immediate SC fan-out"
            );
            // Pure-SC mode (`bootstrap_nodes = []`): tier 3 is the only
            // boot path, so retry on `cold_start_retry_interval` until
            // we either persist a peer OR another discovery path
            // (DHT/mDNS/inbound) produces one. Hybrid mode
            // (`bootstrap_nodes` non-empty) keeps the original one-shot
            // behaviour — the 60s stall-trigger handles the recovery
            // case where the explicit peers are unreachable.
            if self.bootstrap_nodes_empty {
                let cap = self.cold_start_max_candidates;
                loop {
                    let persisted = self.fan_out_once(cap).await;
                    let identified =
                        self.identify_success_count.load(Ordering::Relaxed);
                    if persisted > 0 || identified > 0 {
                        debug!(
                            persisted,
                            identified,
                            "sc_discovery: cold-start retry loop exiting — \
                             tier 3 or another discovery path produced peers"
                        );
                        break;
                    }
                    warn!(
                        retry_secs = self.cold_start_retry_interval.as_secs(),
                        "sc_discovery: cold-start fan-out produced 0 peers; \
                         retrying (pure-SC mode, bootstrap_nodes = [])"
                    );
                    tokio::select! {
                        _ = tokio::time::sleep(self.cold_start_retry_interval) => {}
                        _ = shutdown_rx.recv() => {
                            debug!("sc_discovery: shutdown during cold-start retry");
                            return;
                        }
                    }
                }
            } else {
                self.fan_out_once(self.cold_start_max_candidates).await;
            }
        } else {
            debug!(
                book_count,
                "sc_discovery: peer book sufficient, deferring to periodic refresh"
            );
        }

        // Steady-state loop. Interval cadence — periodic refresh keeps
        // the persisted book aligned with operator churn (new
        // registrations, paused nodes).
        let mut interval = tokio::time::interval(BOOTSTRAP_SC_REFRESH_INTERVAL);
        // Skip the first immediate tick — we either just ran fan_out_once
        // above OR deliberately skipped it; either way, don't double-fire.
        interval.tick().await;

        // Spec 13 §4.3 third trigger: 60s post-startup, if tier 1 +
        // tier 2 have produced zero successful Identify events, fire
        // an out-of-cycle fan-out. The cold-start branch above handles
        // an empty book; the stall trigger handles the harder case
        // where the book has entries but every one of them is stale /
        // unreachable (the failure mode the spec calls out as the
        // motivation for this whole resilience pack).
        let stall_check = tokio::time::sleep(STALL_TRIGGER_WINDOW);
        tokio::pin!(stall_check);
        let mut stall_check_done = false;

        loop {
            tokio::select! {
                _ = interval.tick() => {
                    // Steady-state refresh uses an uncapped fan-out so
                    // newly-registered operators flow into the book.
                    let _ = self.fan_out_once(usize::MAX).await;
                }
                _ = &mut stall_check, if !stall_check_done => {
                    stall_check_done = true;
                    // Spec 13 §4.3 third trigger fires unless we have a
                    // robust set of peers identified. A single Identify
                    // is NOT enough — a hostile peer that completes
                    // Identify quickly could otherwise suppress the
                    // fallback indefinitely and pin the node in a
                    // 1-peer partition with itself (Security Audit W1).
                    // 2 is the smallest threshold that defeats a
                    // single-attacker suppression and still avoids
                    // false positives on legitimate sparse-network
                    // bootstraps (where 2+ peers in 60s is normal).
                    const STALL_MIN_IDENTIFIES: u64 = 2;
                    let identifies = self.identify_success_count.load(Ordering::Relaxed);
                    if identifies < STALL_MIN_IDENTIFIES {
                        info!(
                            identifies,
                            min_identifies = STALL_MIN_IDENTIFIES,
                            window_secs = STALL_TRIGGER_WINDOW.as_secs(),
                            "sc_discovery: stall trigger — insufficient Identify events from \
                             tiers 1+2 within window, firing SC fan-out"
                        );
                        let _ = self.fan_out_once(usize::MAX).await;
                    } else {
                        debug!(
                            identifies,
                            "sc_discovery: stall check OK, tiers 1+2 produced peers"
                        );
                    }
                }
                _ = shutdown_rx.recv() => {
                    debug!("sc_discovery shutting down");
                    break;
                }
            }
        }
    }

    /// Execute a single fan-out: query the SC for active nodes, fetch
    /// metadata, filter, persist new multiaddrs, signal reconnect.
    ///
    /// `max_candidates` caps the post-filter candidate set evaluated
    /// for metadata fetch + persist. Cold-start passes
    /// `cold_start_max_candidates` (default 5) for a small initial
    /// dial set; steady-state passes `usize::MAX` so the full
    /// `getActiveNodes` page flows into the book.
    ///
    /// Returns the number of new multiaddrs persisted in this run.
    /// Used by the cold-start retry loop to decide whether another
    /// attempt is needed.
    ///
    /// Errors from any SC call are logged at debug level and skipped
    /// — sc_discovery is best-effort and shouldn't take the node down
    /// if Klever RPC is briefly unreachable.
    async fn fan_out_once(&mut self, max_candidates: usize) -> usize {
        let now = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_secs(),
            Err(_) => {
                debug!("sc_discovery: system clock before epoch, skipping");
                return 0;
            }
        };
        let staleness_cutoff = now.saturating_sub(self.peer_staleness_secs);

        let collected = match sc_views::list_active_nodes(
            &self.http,
            &self.klever_node_url,
            &self.contract_address,
            0,
        )
        .await
        {
            Ok(nodes) => nodes,
            Err(e) => {
                debug!(error = %e, "sc_discovery: getActiveNodes failed; aborting this run");
                return 0;
            }
        };
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        self.klever_health.store(now_ms, Ordering::Relaxed);

        if collected.is_empty() {
            debug!("sc_discovery: SC returned 0 active nodes");
            return 0;
        }

        // Filter by staleness and self-exclusion. The SC's
        // `getActiveNodes` view already excludes paused nodes server-
        // side (single contract, single source of truth — they cannot
        // disagree within one fan-out), so no separate `isNodePaused`
        // recheck. Earlier drafts had a per-candidate recheck for
        // defense-in-depth, but Code Audit W1 + Security Audit N2
        // surfaced it as redundant RPC load with near-zero security
        // value and meaningful liveness cost (one slow Klever endpoint
        // could stall the loop for minutes).
        let (mut candidates, rank) =
            anchoring_nodes(collected, &self.self_address, staleness_cutoff);

        if candidates.is_empty() {
            debug!("sc_discovery: 0 candidates survived filtering");
            return 0;
        }

        // Apply caller-supplied cap on candidates evaluated. Cold-start
        // passes a small cap (default 5) for a focused initial dial
        // set; steady-state passes `usize::MAX`, which the size of the
        // peer book limits.
        //
        // Security Audit W3 (0.46.5): randomize before truncating so
        // a coordinated attacker who controls early `getActiveNodes`
        // ordering (e.g., by registering + anchoring first) cannot
        // deterministically dominate every fresh node's cold-start
        // dial set with a 5-node clique.
        let uncapped = max_candidates == usize::MAX;
        let max_candidates = max_candidates.min(MAX_SC_DISCOVERY_TOTAL);
        if candidates.len() > max_candidates {
            use rand::seq::SliceRandom;
            candidates.shuffle(&mut rand::thread_rng());
            debug!(
                full = candidates.len(),
                cap = max_candidates,
                "sc_discovery: shuffling + capping candidate set"
            );
            candidates.truncate(max_candidates);
            candidates.sort_by_key(|n| rank.get(&n.address).copied());
        }

        info!(
            count = candidates.len(),
            uncapped,
            "sc_discovery: fetched candidate set, fetching metadata"
        );

        // Fetch metadata per candidate, parse multiaddrs, persist.
        let mut published: Vec<(String, Vec<Multiaddr>)> = Vec::new();
        let read = sc_views::get_metadata_of(
            &self.http,
            &self.klever_node_url,
            &self.contract_address,
            candidates,
            std::time::Instant::now() + METADATA_READ_TIME,
        )
        .await;
        for (node, multiaddrs) in read {
            let multiaddrs = match multiaddrs {
                Ok(addrs) => addrs,
                Err(e) => {
                    debug!(
                        address = %node.address,
                        error = %e,
                        "sc_discovery: getNodeMetadata failed for candidate; skipping"
                    );
                    continue;
                }
            };
            // An empty list is deliberate (spec 13 §6 privacy profile): the
            // operator contributes to quorum without contributing to
            // discovery.
            let mut parsed: Vec<Multiaddr> = Vec::with_capacity(multiaddrs.len());
            for s in multiaddrs {
                match s.parse::<Multiaddr>() {
                    Ok(m) => parsed.push(m),
                    // Debug-formatted via `?` to escape newlines /
                    // control chars in attacker-controlled SC content
                    // (Security Audit W2: log forging).
                    Err(e) => debug!(
                        address = %node.address,
                        raw = ?s,
                        error = %e,
                        "sc_discovery: unparseable multiaddr; skipping"
                    ),
                }
            }
            published.push((node.address, parsed));
        }

        // `PEER_DIRECTORY` holds ONE address per peer (`pa:<peer_id>`), so
        // persist only the preferred one. Writing every published address
        // made the last one win and the stored value flip on every refresh
        // (tcp → quic → tcp…), re-triggering a redial each time; with an
        // onion address published last, Tor-less nodes could no longer
        // reach a dual-stack peer at all.
        let from_candidates = published.iter().filter(|(_, m)| !m.is_empty()).count();
        let persisted_count = self.update_peer_book(&published, &rank);

        if persisted_count == 0 {
            debug!("sc_discovery: no new multiaddrs persisted");
            return 0;
        }

        info!(
            persisted = persisted_count,
            from_candidates,
            "sc_discovery: persisted new multiaddrs from SC registry"
        );

        // Signal NetworkService to redial out-of-cycle. try_send is
        // fine — if a previous trigger is still pending, the redial
        // will pick up our newly-persisted entries anyway.
        let _ = self.reconnect_trigger_tx.try_send(());

        // One-shot alert per startup window. The dashboard sees this
        // confirmation that the SC-fallback tier actually engaged
        // (the operational answer to "is on-chain peer discovery
        // working?"). Subsequent steady-state refreshes don't re-fire
        // to avoid noise.
        if !self.fallback_alert_fired {
            self.fallback_alert_fired = true;
            self.fire_event_alert(
                AlertType::BootstrapScFallbackUsed,
                format!(
                    "SC peer-discovery fallback engaged: persisted {} multiaddr(s) from {} registry entries",
                    persisted_count,
                    from_candidates
                ),
            );
        }
        persisted_count
    }

    /// Bring the peer book in line with what the operators publish now, and
    /// return the number of new or changed rows.
    ///
    /// Nobody proves that a published PeerId exists, so each operator holds
    /// ONE row: a new PeerId replaces the previous one. Otherwise a single
    /// registration could fill the book with invented peers over time, and
    /// restarted nodes would find nobody. `published` is in registry order and
    /// has only the operators whose addresses could be read in this run;
    /// `listed` holds every operator that still anchors and its position. One
    /// that stopped must not be in it, or its old address would stay for good.
    fn update_peer_book(
        &self,
        published: &[(String, Vec<Multiaddr>)],
        listed: &HashMap<String, usize>,
    ) -> usize {
        let mut held = self.load_held_rows();
        let before = held.clone();
        if self.peer_book_len() >= PEER_DIRECTORY_CAP {
            self.make_room(&mut held, published, listed);
        }
        let read_now: HashSet<&str> = published.iter().map(|(owner, _)| owner.as_str()).collect();
        let mut claimed: HashSet<PeerId> = HashSet::new();
        let mut changed = 0;
        for (owner, multiaddrs) in published {
            let chosen = preferred_multiaddr(multiaddrs)
                .and_then(|m| Some((peer_id_of(m)?, m)))
                .filter(|(peer, _)| !claimed.contains(peer))
                .filter(|(peer, _)| {
                    // An operator that could not be read this time keeps its peer.
                    let peer = peer.to_string();
                    let position = listed.get(owner);
                    !held.iter().any(|(other, row)| {
                        row.peer == peer
                            && !read_now.contains(other.as_str())
                            && listed.get(other).is_some_and(|p| position.is_none_or(|own| p < own))
                    })
                });
            let Some((peer, multiaddr)) = chosen else {
                self.release_row(&mut held, owner);
                continue;
            };
            claimed.insert(peer);
            if held.get(owner).is_some_and(|row| row.peer != peer.to_string()) {
                self.release_row(&mut held, owner);
            }
            changed += usize::from(self.claim_row(&mut held, owner, &peer, multiaddr));
        }
        // Keeps the record as small as the registry and the book are.
        held.retain(|owner, row| listed.contains_key(owner) || self.row_is(&row.peer, &row.multiaddr));
        if held != before {
            match serde_json::to_vec(&held) {
                Ok(json) => {
                    if let Err(e) = self.storage.put_cf(cf::NODE_STATE, state_keys::SC_PEER_ROWS, &json) {
                        warn!(error = %e, "sc_discovery: failed to save who published which peer");
                    }
                }
                Err(e) => warn!(error = %e, "sc_discovery: failed to encode the published peers"),
            }
        }
        changed
    }

    /// Drop rows from a full book that are still worth a try, but not at the
    /// cost of a current one: those of operators that left, and those written
    /// from the registry before it was recorded for whom.
    fn make_room(
        &self,
        held: &mut BTreeMap<String, HeldRow>,
        published: &[(String, Vec<Multiaddr>)],
        listed: &HashMap<String, usize>,
    ) {
        let gone: Vec<String> =
            held.keys().filter(|owner| !listed.contains_key(*owner)).cloned().collect();
        for owner in gone {
            self.release_row(held, &owner);
        }
        let mut current: HashSet<String> = held.values().map(|row| row.peer.clone()).collect();
        current.extend(
            published
                .iter()
                .filter_map(|(_, addrs)| preferred_multiaddr(addrs).and_then(peer_id_of))
                .map(|peer| peer.to_string()),
        );
        let rows = self
            .storage
            .prefix_iter_cf(cf::PEER_DIRECTORY, PEER_ADDR_PREFIX, PEER_DIRECTORY_CAP + 1)
            .unwrap_or_default();
        for (key, value) in rows {
            // Rows learned by connecting have no `/p2p/` part.
            let from_registry = std::str::from_utf8(&value).is_ok_and(|v| v.contains("/p2p/"));
            let peer = key.strip_prefix(PEER_ADDR_PREFIX).and_then(|p| std::str::from_utf8(p).ok());
            if from_registry && peer.is_some_and(|p| !current.contains(p)) {
                if let Err(e) = self.storage.delete_cf(cf::PEER_DIRECTORY, &key) {
                    warn!(error = %e, "sc_discovery: failed to delete an old peer");
                }
            }
        }
    }

    /// Which row of the peer book was written for which operator.
    fn load_held_rows(&self) -> BTreeMap<String, HeldRow> {
        self.storage
            .get_cf(cf::NODE_STATE, state_keys::SC_PEER_ROWS)
            .ok()
            .flatten()
            .and_then(|json| serde_json::from_slice(&json).ok())
            .unwrap_or_default()
    }

    fn peer_book_len(&self) -> usize {
        self.storage
            .prefix_iter_cf(cf::PEER_DIRECTORY, PEER_ADDR_PREFIX, PEER_DIRECTORY_CAP + 1)
            .map(|rows| rows.len())
            .unwrap_or(0)
    }

    /// The address the book has for `peer`.
    fn book_row(&self, peer: &str) -> Option<String> {
        let key = [PEER_ADDR_PREFIX, peer.as_bytes()].concat();
        let row = self.storage.get_cf(cf::PEER_DIRECTORY, &key).ok().flatten()?;
        String::from_utf8(row).ok()
    }

    /// Whether the book has exactly this address for `peer`. Addresses learned
    /// by connecting are stored without `/p2p/…`, so they differ.
    fn row_is(&self, peer: &str, multiaddr: &str) -> bool {
        self.book_row(peer).as_deref() == Some(multiaddr)
    }

    /// Make `owner` the only holder of `peer` and write its address. Returns
    /// whether the book changed.
    ///
    /// The holder is recorded even if the book has the address already or has
    /// no room: the next run must know whose peer this is.
    fn claim_row(
        &self,
        held: &mut BTreeMap<String, HeldRow>,
        owner: &str,
        peer: &PeerId,
        multiaddr: &Multiaddr,
    ) -> bool {
        let peer = peer.to_string();
        let previous = self.book_row(&peer);
        let mut written_for_operator = None;
        held.retain(|_, row| {
            if row.peer != peer {
                return true;
            }
            if previous.as_deref() == Some(row.multiaddr.as_str()) {
                written_for_operator = Some(row.replaced.take());
            }
            false
        });
        let written = self.persist_multiaddr(owner, multiaddr);
        let replaced = match written_for_operator {
            Some(replaced) => replaced,
            None if written => previous,
            None => None,
        };
        held.insert(owner.to_owned(), HeldRow { peer, multiaddr: multiaddr.to_string(), replaced });
        written
    }

    /// Give up the row held for `owner`: put back what it replaced, or delete
    /// it. Only if it still is what was written for this operator: if the peer
    /// connected meanwhile, the row is not this operator's any more.
    fn release_row(&self, held: &mut BTreeMap<String, HeldRow>, owner: &str) {
        let Some(row) = held.remove(owner) else { return };
        if !self.row_is(&row.peer, &row.multiaddr) {
            return;
        }
        let key = [PEER_ADDR_PREFIX, row.peer.as_bytes()].concat();
        let result = match &row.replaced {
            Some(replaced) => self.storage.put_cf(cf::PEER_DIRECTORY, &key, replaced.as_bytes()),
            None => self.storage.delete_cf(cf::PEER_DIRECTORY, &key),
        };
        if let Err(e) = result {
            warn!(error = %e, "sc_discovery: failed to give up a replaced peer");
        }
    }

    /// Write a multiaddr to `PEER_DIRECTORY` under the shared `pa:`
    /// key prefix used by `NetworkService::persist_peer_addr`. The
    /// existing `dial_persisted_peers` path then dials it. Returns
    /// true iff the entry was newly written (caller uses the count
    /// for the BootstrapScFallbackUsed alert message).
    ///
    /// Key shape mirrors NetworkService's: `pa:<peer_id_str>`. We
    /// extract `peer_id` from the multiaddr's `/p2p/<peer_id>`
    /// component; if missing, the entry is skipped (a multiaddr
    /// without a peer ID can't be dialed productively by libp2p).
    fn persist_multiaddr(&self, owner_addr: &str, multiaddr: &Multiaddr) -> bool {
        let peer_id = peer_id_of(multiaddr);
        let Some(peer_id) = peer_id else {
            debug!(
                owner = ?owner_addr,
                multiaddr = ?multiaddr.to_string(),
                "sc_discovery: multiaddr lacks /p2p/<peer_id>; skipping"
            );
            return false;
        };

        // SSRF guard (audit 2026-06-07 C2). Node registration is
        // permissionless, so any operator can `setNodeMetadata` a multiaddr
        // pointing at a private / loopback / link-local target (incl. the
        // 169.254.169.254 cloud-metadata endpoint). Tier-3 SC discovery is the
        // primary cold-start boot path, so an unguarded write here forces every
        // bootstrapping node to dial that target. Refuse to persist anything
        // that classifies as `Unknown` — `classify_transport` returns Unknown
        // for every non-routable IP literal; routable clearnet, DNS, and
        // overlay (onion/i2p — proxy-dialed, no internal-IP reach) addresses
        // are allowed.
        let multiaddr_str = multiaddr.to_string();
        if matches!(
            crate::chain::sc_views::classify_transport(&multiaddr_str),
            crate::chain::sc_views::TransportKind::Unknown
        ) {
            debug!(
                owner = %owner_addr,
                multiaddr = %multiaddr_str,
                "sc_discovery: refusing non-routable/private multiaddr (SSRF guard)"
            );
            return false;
        }

        let cf = cf::PEER_DIRECTORY;

        // Enforce the same 256-entry cap that `NetworkService::persist_peer_addr`
        // uses. Without this guard, on-chain registry churn could
        // crowd out organically-learned peers (Sybil registry attacker
        // floods setNodeMetadata refreshes — Security Audit W1).
        // Check cap BEFORE the per-key get below so a full book
        // short-circuits cheaply.
        let existing_count = self.peer_book_len();

        let mut key = Vec::with_capacity(PEER_ADDR_PREFIX.len() + 64);
        key.extend_from_slice(PEER_ADDR_PREFIX);
        key.extend_from_slice(peer_id.to_string().as_bytes());

        let new_value = multiaddr.to_string();
        let new_value_bytes = new_value.as_bytes();

        // l2-node 0.47.1 fix: previously this code short-circuited
        // on any existing entry, which meant a stale PEER_DIRECTORY
        // row (e.g., `pa:<peer_id> → /ip4/127.0.0.1/tcp/41720` left
        // over from a colocated test) was NEVER updated even when
        // the SC returned the correct current address. Now we
        // compare against the stored value:
        //   * identical → return false (no-op, no reconnect needed)
        //   * different → overwrite + return true (cures the stale
        //                 row and re-triggers dial via reconnect_tx)
        //   * missing   → insert (subject to the cap check below)
        // Discovered during the Odroid testnet bake-in 2026-05-31.
        match self.storage.get_cf(cf, &key) {
            Ok(Some(existing))
                if existing == new_value_bytes
                    || std::str::from_utf8(&existing)
                        .is_ok_and(|e| without_p2p(e) == without_p2p(&new_value)) =>
            {
                // Identical — already up-to-date.
                return false;
            }
            Ok(Some(_existing)) => {
                // Stale value, overwrite. UPDATE does NOT grow the
                // set so the cap check is skipped on this branch.
                debug!(
                    owner = %owner_addr,
                    peer_id = %peer_id,
                    new_multiaddr = %new_value,
                    "sc_discovery: updating stale PEER_DIRECTORY entry"
                );
                if let Err(e) = self.storage.put_cf(cf, &key, new_value_bytes) {
                    warn!(
                        owner = %owner_addr,
                        error = %e,
                        "sc_discovery: failed to update stale multiaddr"
                    );
                    return false;
                }
                if let Ok(mut set) = self.sc_added_peer_ids.write() {
                    set.insert(peer_id);
                }
                return true;
            }
            Ok(None) => {
                // Falls through to the cap check + fresh insert below.
            }
            Err(e) => {
                warn!(
                    owner = %owner_addr,
                    error = %e,
                    "sc_discovery: failed to read existing PEER_DIRECTORY entry"
                );
                return false;
            }
        }

        // Fresh insert path — enforce the per-CF cap so the SC
        // registry can't crowd out organically-learned peers.
        if existing_count >= PEER_DIRECTORY_CAP {
            debug!(
                cap = PEER_DIRECTORY_CAP,
                "sc_discovery: PEER_DIRECTORY at cap, skipping new entry"
            );
            return false;
        }

        if let Err(e) = self.storage.put_cf(cf, &key, new_value_bytes) {
            warn!(
                owner = ?owner_addr,
                error = %e,
                "sc_discovery: failed to persist multiaddr"
            );
            return false;
        }

        // Spec 13 §4.1 — mark this PeerId as `sc` tier so the next
        // Identify event NetworkService observes for it can be
        // classified correctly. Lock contention is negligible: this
        // task writes a few hundred entries per startup at most, and
        // the read side touches the set once per Identify.
        if let Ok(mut set) = self.sc_added_peer_ids.write() {
            set.insert(peer_id);
        }
        true
    }

    /// Best-effort send to the AlertEngine's event channel.
    fn fire_event_alert(&self, alert_type: AlertType, details: String) {
        let Some(tx) = self.alert_event_tx.as_ref() else {
            return;
        };
        let event = AlertEvent {
            alert_type,
            details,
        };
        if let Err(e) = tx.try_send(event) {
            debug!(error = %e, "Alert event channel full or closed; dropping event");
        }
    }
}

/// The other nodes that still anchor, and the position of each in the
/// registry: the earlier of two operators that name the same peer wins.
fn anchoring_nodes(
    registered: Vec<sc_views::ActiveNode>,
    self_address: &str,
    staleness_cutoff: u64,
) -> (Vec<sc_views::ActiveNode>, HashMap<String, usize>) {
    let mut nodes = registered;
    nodes.retain(|node| {
        let stale = node.last_anchor_at == 0 || node.last_anchor_at < staleness_cutoff;
        if stale {
            debug!(
                address = %node.address,
                last_anchor_at = node.last_anchor_at,
                cutoff = staleness_cutoff,
                "sc_discovery: skipping stale entry"
            );
        }
        !stale && node.address != self_address
    });
    let positions = nodes.iter().enumerate().map(|(i, n)| (n.address.clone(), i)).collect();
    (nodes, positions)
}

/// A row of the peer book, as it was written for an operator. Each peer has at
/// most one holder.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct HeldRow {
    peer: String,
    multiaddr: String,
    /// What the book had for this peer before, if that was not written for an
    /// operator: mostly the address the peer itself reported.
    #[serde(default)]
    replaced: Option<String>,
}

fn peer_id_of(multiaddr: &Multiaddr) -> Option<PeerId> {
    multiaddr.iter().find_map(|proto| match proto {
        libp2p::multiaddr::Protocol::P2p(id) => Some(id),
        _ => None,
    })
}

/// Pick the one multiaddr to persist for a peer from its published list:
/// the first clearnet address (publish order), else the first overlay
/// (onion/i2p) address. Addresses without `/p2p/<peer_id>` or that fail
/// the SSRF classification are never chosen. Clearnet wins because every
/// node can dial it; an onion-only peer still gets its onion address,
/// which Tor-enabled nodes dial and other nodes simply fail on.
fn preferred_multiaddr(multiaddrs: &[Multiaddr]) -> Option<&Multiaddr> {
    multiaddrs
        .iter()
        .filter(|m| {
            m.iter()
                .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2p(_)))
        })
        .filter_map(|m| persist_rank(m).map(|rank| (rank, m)))
        .min_by_key(|(rank, _)| *rank)
        .map(|(_, m)| m)
}

/// Ranking for the single address the peer book keeps per peer, shared
/// by SC discovery and the Identify path: clearnet `0`, overlay
/// (onion/i2p) `1`, non-routable `None` (never stored).
pub(crate) fn persist_rank(addr: &Multiaddr) -> Option<u8> {
    use crate::chain::sc_views::{classify_transport, TransportKind};
    match classify_transport(&addr.to_string()) {
        TransportKind::Clearnet => Some(0),
        TransportKind::Onion | TransportKind::I2p => Some(1),
        TransportKind::Unknown => None,
    }
}

/// `addr` as a string without any `/p2p/<peer_id>` segment. Identify-learned
/// rows are stored without it and SC rows with it, so comparisons go
/// through this to treat the two forms of one address as equal.
fn without_p2p(addr: &str) -> String {
    match addr.parse::<Multiaddr>() {
        Ok(m) => m
            .iter()
            .filter(|p| !matches!(p, libp2p::multiaddr::Protocol::P2p(_)))
            .collect::<Multiaddr>()
            .to_string(),
        Err(_) => addr.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONION: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid";

    fn addrs(peer: &PeerId, list: &[&str]) -> Vec<Multiaddr> {
        list.iter()
            .map(|s| format!("{s}/p2p/{peer}").parse().unwrap())
            .collect()
    }

    fn discovery() -> (ScDiscovery, tempfile::TempDir) {
        let dir = tempfile::TempDir::new().unwrap();
        let (tx, _rx) = mpsc::channel(1);
        let d = ScDiscovery::new(
            "http://127.0.0.1:1".into(), "klv1c".into(), Storage::open(dir.path()).unwrap(), "klv1self".into(),
            tx, None, Default::default(), Default::default(), 604_800, Duration::from_secs(1), true, 5,
            Default::default(),
        )
        .unwrap();
        (d, dir)
    }

    fn at(host: &str, peer: &PeerId) -> Vec<Multiaddr> {
        addrs(peer, &[&format!("/dns4/{host}.example.org/tcp/1")])
    }

    fn publish(d: &ScDiscovery, all: &[(&str, Vec<Multiaddr>)]) -> usize {
        let listed = all.iter().enumerate().map(|(i, (o, _))| (o.to_string(), i)).collect();
        let all: Vec<_> = all.iter().map(|(o, m)| (o.to_string(), m.clone())).collect();
        d.update_peer_book(&all, &listed)
    }

    fn row(d: &ScDiscovery, peer: &PeerId) -> Option<String> {
        let key = [PEER_ADDR_PREFIX, peer.to_string().as_bytes()].concat();
        d.storage.get_cf(cf::PEER_DIRECTORY, &key).unwrap().map(|v| String::from_utf8(v).unwrap())
    }

    #[test]
    fn one_operator_holds_one_row_however_often_it_changes() {
        let (d, _dir) = discovery();
        let honest = PeerId::random();
        for _ in 0..300 {
            let invented = PeerId::random();
            publish(&d, &[("honest", at("h", &honest)), ("hostile", at("x", &invented))]);
            assert!(row(&d, &invented).is_some());
        }
        assert_eq!(d.peer_book_len(), 2);
        assert!(row(&d, &honest).is_some());
        // Unchanged: nothing to do. Withdrawn: the row goes.
        assert_eq!(publish(&d, &[("honest", at("h", &honest))]), 0);
        publish(&d, &[("honest", at("h", &honest)), ("hostile", vec![])]);
        assert_eq!(d.peer_book_len(), 1);
    }

    #[test]
    fn a_later_operator_cannot_take_over_a_registered_peer() {
        let (d, _dir) = discovery();
        let peer = PeerId::random();
        publish(&d, &[("first", at("real", &peer))]);
        for _ in 0..3 {
            assert_eq!(publish(&d, &[("first", at("real", &peer)), ("thief", at("dead", &peer))]), 0);
            assert!(row(&d, &peer).unwrap().contains("real"));
        }
        // The thief moves on; the row stays.
        publish(&d, &[("first", at("real", &peer)), ("thief", at("dead", &PeerId::random()))]);
        assert!(row(&d, &peer).unwrap().contains("real"));
    }

    #[test]
    fn a_row_learned_from_the_peer_itself_is_not_deleted() {
        let (d, _dir) = discovery();
        let peer = PeerId::random();
        publish(&d, &[("op", at("a", &peer))]);
        // As `persist_peer_addr` writes it after a connection.
        let key = [PEER_ADDR_PREFIX, peer.to_string().as_bytes()].concat();
        d.storage.put_cf(cf::PEER_DIRECTORY, &key, b"/ip4/8.8.8.8/tcp/1").unwrap();
        publish(&d, &[("op", at("b", &PeerId::random()))]);
        assert_eq!(row(&d, &peer).unwrap(), "/ip4/8.8.8.8/tcp/1");
    }

    fn learn(d: &ScDiscovery, peer: &PeerId, address: &str) {
        let key = [PEER_ADDR_PREFIX, peer.to_string().as_bytes()].concat();
        d.storage.put_cf(cf::PEER_DIRECTORY, &key, address.as_bytes()).unwrap();
    }

    #[test]
    fn an_operator_that_could_not_be_read_keeps_its_peer() {
        // Also if the book already had the same address from a connection.
        for learned in [false, true] {
            let (d, _dir) = discovery();
            let peer = PeerId::random();
            if learned {
                learn(&d, &peer, "/dns4/real.example.org/tcp/1");
            }
            publish(&d, &[("first", at("real", &peer))]);
            let listed: HashMap<String, usize> = [("first".into(), 0), ("thief".into(), 1)].into();
            let only_thief = [("thief".to_string(), at("dead", &peer))];
            assert_eq!(d.update_peer_book(&only_thief, &listed), 0);
            assert!(row(&d, &peer).unwrap().contains("real"));
            // Once the operator has left, the peer is free.
            let listed: HashMap<String, usize> = [("thief".into(), 0)].into();
            assert_eq!(d.update_peer_book(&only_thief, &listed), 1);
        }
    }

    #[test]
    fn an_operator_that_stopped_anchoring_does_not_block_its_peer() {
        let (d, _dir) = discovery();
        let peer = PeerId::random();
        publish(&d, &[("old", at("before", &peer))]);
        let node = |address: &str, last_anchor_at| sc_views::ActiveNode {
            address: address.into(),
            last_anchor_at,
        };
        let (nodes, listed) = anchoring_nodes(
            vec![node("never", 0), node("old", 99), node("klv1self", 200), node("new", 100)],
            "klv1self",
            100,
        );
        assert_eq!(nodes.iter().map(|n| n.address.as_str()).collect::<Vec<_>>(), ["new"]);
        assert_eq!(d.update_peer_book(&[("new".into(), at("now", &peer))], &listed), 1);
        assert!(row(&d, &peer).unwrap().contains("now"));
    }

    #[test]
    fn the_operator_listed_first_gets_its_peer_back() {
        let (d, _dir) = discovery();
        let peer = PeerId::random();
        let listed: HashMap<String, usize> = [("first".into(), 0), ("thief".into(), 1)].into();
        // The first run could not read the real operator.
        d.update_peer_book(&[("thief".to_string(), at("dead", &peer))], &listed);
        let both = [("first", at("real", &peer)), ("thief", at("dead", &peer))];
        assert_eq!(publish(&d, &both), 1);
        assert!(row(&d, &peer).unwrap().contains("real"));
        assert_eq!(d.load_held_rows().len(), 1);
    }

    #[test]
    fn giving_up_a_row_restores_what_the_peer_reported() {
        let (d, _dir) = discovery();
        let peer = PeerId::random();
        learn(&d, &peer, "/ip4/8.8.8.8/tcp/1");
        // Several addresses and a change of the operator in between.
        publish(&d, &[("a", at("one", &peer))]);
        publish(&d, &[("a", at("two", &peer))]);
        publish(&d, &[("b", at("three", &peer)), ("a", at("two", &peer))]);
        assert!(row(&d, &peer).unwrap().contains("three"));
        publish(&d, &[("b", vec![]), ("a", vec![])]);
        assert_eq!(row(&d, &peer).unwrap(), "/ip4/8.8.8.8/tcp/1");
        assert!(d.load_held_rows().is_empty());
    }

    #[test]
    fn a_full_book_drops_old_rows_without_a_holder() {
        let (d, _dir) = discovery();
        let learned = PeerId::random();
        learn(&d, &learned, "/ip4/8.8.8.8/tcp/1");
        for _ in 1..PEER_DIRECTORY_CAP {
            let invented = PeerId::random();
            learn(&d, &invented, &format!("/dns4/x.example.org/tcp/1/p2p/{invented}"));
        }
        let new = PeerId::random();
        assert_eq!(publish(&d, &[("new", at("n", &new))]), 1);
        assert!(row(&d, &new).is_some() && row(&d, &learned).is_some());
        assert_eq!(d.peer_book_len(), 2);
    }

    #[test]
    fn a_full_book_makes_room_by_dropping_operators_that_left() {
        let (d, _dir) = discovery();
        let peers: Vec<PeerId> = (0..PEER_DIRECTORY_CAP).map(|_| PeerId::random()).collect();
        let owners: Vec<String> = (0..PEER_DIRECTORY_CAP).map(|i| format!("op{i}")).collect();
        let all: Vec<_> = owners.iter().zip(&peers).map(|(o, p)| (o.as_str(), at("n", p))).collect();
        assert_eq!(publish(&d, &all), PEER_DIRECTORY_CAP);
        let new = PeerId::random();
        let mut next = all[1..].to_vec();
        next.push(("new", at("n", &new)));
        assert_eq!(publish(&d, &next), 1);
        assert!(row(&d, &new).is_some() && row(&d, &peers[0]).is_none());
        assert_eq!(d.peer_book_len(), PEER_DIRECTORY_CAP);
    }

    #[test]
    fn prefers_first_clearnet_over_a_later_onion() {
        let peer = PeerId::random();
        let list = addrs(
            &peer,
            &[
                "/dns4/node.example.org/tcp/41720",
                "/dns4/node.example.org/udp/41720/quic-v1",
                &format!("/onion3/{ONION}:41720"),
            ],
        );
        assert_eq!(preferred_multiaddr(&list), Some(&list[0]));
    }

    #[test]
    fn prefers_clearnet_even_when_onion_is_listed_first() {
        let peer = PeerId::random();
        let list = addrs(
            &peer,
            &[&format!("/onion3/{ONION}:41720"), "/dns4/node.example.org/tcp/41720"],
        );
        assert_eq!(preferred_multiaddr(&list), Some(&list[1]));
    }

    #[test]
    fn onion_only_peer_keeps_its_onion_address() {
        let peer = PeerId::random();
        let list = addrs(&peer, &[&format!("/onion3/{ONION}:41720")]);
        assert_eq!(preferred_multiaddr(&list), Some(&list[0]));
    }

    #[test]
    fn p2p_suffix_does_not_make_an_address_differ() {
        let peer = PeerId::random();
        let bare = "/dns4/node.example.org/tcp/41720";
        assert_eq!(without_p2p(&format!("{bare}/p2p/{peer}")), without_p2p(bare));
        assert_ne!(without_p2p(bare), without_p2p("/dns4/node.example.org/tcp/41721"));
    }

    #[test]
    fn skips_private_targets_and_addresses_without_peer_id() {
        let peer = PeerId::random();
        let mut list = addrs(&peer, &["/ip4/169.254.169.254/tcp/80"]);
        list.push("/dns4/node.example.org/tcp/41720".parse().unwrap());
        assert_eq!(preferred_multiaddr(&list), None);
    }
}
