//! State anchoring — submits sealed anchored-state roots to the Klever blockchain.
//!
//! The chain scanner seals the anchored state (root v4 over the chain
//! mirror) at every anchor boundary — a multiple of
//! `AnchoringConfig::interval_blocks`, shared by every node — and this task
//! submits the newest sealed root it has not submitted yet via the KApp's
//! `anchorState` endpoint. Nodes that have seen the same chain seal the same
//! root at the same height, so their submissions reach the SC's quorum.
//!
//! TX flow (verified on Klever testnet):
//! 1. Build TX via POST /transaction/send
//! 2. Decode TX hash via POST /transaction/decode
//! 3. Sign raw hash bytes with Ed25519
//! 4. Broadcast via POST /transaction/broadcast

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use ed25519_dalek::SigningKey;
use serde_json::Value;
use tracing::{debug, error, info, warn};

use crate::config::{AnchoringConfig, KleverConfig};
use crate::crypto;
use crate::crypto::signing;
use crate::notifications::alerts::{AlertEvent, AlertEventSender, AlertType};
use crate::storage::rocks::Storage;
use crate::storage::schema::state_keys;

/// Cap on `divergence_observed` HashSet — bounds memory if the SC
/// stalls and lots of heights enter divergence without resolution.
/// At a 1-hour anchor interval, 1000 entries ≈ 42 days of unresolved
/// divergence before the oldest get pruned (logged at warn).
const MAX_DIVERGENCE_OBSERVED: usize = 1000;

/// Cap on `matched_watch` — heights whose root matched the canonical one
/// but that can still be contested (younger than the SC finality window).
/// At a 1-hour interval about 24 are live at a time; 200 bounds memory and
/// RPCs if the chain stalls.
const MAX_MATCHED_WATCH: usize = 200;

/// A submission this node made that has not yet been observed reaching
/// (or failing to reach) canonical status on-chain. The divergence
/// watcher walks this list every `DIVERGENCE_CHECK_INTERVAL` and
/// resolves each entry by querying `getCanonicalAnchor(height)`.
#[derive(Debug, Clone)]
struct PendingSubmission {
    block_height: u64,
    our_root: String,
}

/// Cap on `pending_submissions` size — bounds memory under sustained
/// Klever RPC failure. Each entry is ~80 bytes; 100 entries ≈ 8 KB.
/// At a 1-hour anchor interval that's ~4 days of unresolved
/// submissions before the oldest get dropped (logged at warn).
const MAX_PENDING_SUBMISSIONS: usize = 100;

/// One arbitrary-calldata SC-invoke request routed to the anchoring
/// task for signing with whatever key it resolved at startup (anchor
/// `[anchoring] wallet_key`, or the node identity key if unset — see
/// `node.rs`'s anchor-wallet-key loading block). Used by the node-gated
/// governance REST endpoints (`api::admin`) — the SAME "task owns the
/// key, ask via channel" idiom as the manual-anchor-trigger channel
/// (this file, `run()`'s `trigger_rx` param) and `TestAlertSender`
/// (`notifications::alerts`, governance-dashboard-plan.md Phase 8).
/// Kept as a SEPARATE channel from the anchor-trigger one rather than
/// extending that channel's message type: the trigger channel has
/// fixed "run `perform_anchor` now" semantics and its own working
/// caller (`admin::trigger_anchor`); folding an arbitrary-calldata
/// variant into it would force an unrelated endpoint's message type to
/// grow a discriminant for a feature it has nothing to do with.
pub struct GovernanceSubmitRequest {
    pub call_data: String,
    pub reply: tokio::sync::oneshot::Sender<Result<String, String>>,
}

/// Channel type governance-write REST handlers hold in `AppState` to
/// reach the anchoring task's signing key.
pub type GovernanceSubmitSender = tokio::sync::mpsc::Sender<GovernanceSubmitRequest>;

/// How often the divergence watcher walks `pending_submissions` and
/// queries `getCanonicalAnchor` for each. 5 minutes is well below
/// the default 1-hour anchor interval, fast enough that an alert
/// fires within a few minutes of a real divergence, and slow enough
/// that the Klever RPC load is bounded: per walk, up to 2 chain-tip reads,
/// ≤ 100 pending entries × ≤ 3 views (the extra ones only for entries a
/// full finality window old), ≤ 200 matched-watch entries × 1 view (~24 in
/// steady state at a 1 h interval) and ≤ 1 000 divergent heights × ≤ 3
/// views (normally none). Steady state is a few dozen calls per walk;
/// the worst case is bounded by these caps.
const DIVERGENCE_CHECK_INTERVAL: Duration = Duration::from_secs(300);

/// How often the anchoring loop looks for a newly sealed checkpoint.
const SEAL_POLL_INTERVAL: Duration = Duration::from_secs(60);

/// Which sealed height to submit next: the LOWEST unsubmitted daily trust
/// boundary (`sc_views::TRUST_BOUNDARY_BLOCKS`) if one is pending, else the
/// newest sealed height above `last`. Verifiers trust only daily roots with
/// at least three tenured votes (l2-node 0.154.0), and the SC's per-anchorer
/// floor is monotonic — so after a restart or a failed broadcast, jumping
/// straight to the newest height would skip that day's daily boundary for
/// good, and on a small fleet one skipped vote leaves the day without a
/// trusted root. Submitting the daily one first keeps both submittable.
fn pick_anchor_height(sealed: &[u64], last: u64) -> Option<u64> {
    let trust = crate::chain::sc_views::TRUST_BOUNDARY_BLOCKS;
    sealed
        .iter()
        .copied()
        .filter(|h| *h > last && *h % trust == 0)
        .min()
        .or_else(|| sealed.iter().copied().filter(|h| *h > last).max())
}

/// Outcome of one anchoring attempt.
enum AnchorOutcome {
    /// Submitted; the broadcast tx hash.
    Submitted(String),
    /// No sealed checkpoint newer than the last submission.
    NothingNew,
}

/// Background service that anchors L2 state to the Klever blockchain.
pub struct StateAnchorer {
    klever: KleverConfig,
    config: AnchoringConfig,
    http: reqwest::Client,
    storage: Storage,
    signing_key: SigningKey,
    node_id: String,
    sender_address: String,
    consecutive_failures: u32,
    /// Submissions awaiting on-chain canonical resolution. Pushed by
    /// `perform_anchor` on success; drained by `check_divergence`
    /// each `DIVERGENCE_CHECK_INTERVAL` tick. Capped to
    /// `MAX_PENDING_SUBMISSIONS` so a long Klever outage doesn't
    /// inflate node memory — oldest entries dropped with a warn.
    pending_submissions: VecDeque<PendingSubmission>,
    /// Consecutive canonicalized heights at which our submitted root
    /// disagreed with the on-chain canonical root (spec 12 §6.1).
    /// Shared with `AppState` and `MetricsCollector` so the alert
    /// engine can fire `anchor_divergence` when this crosses
    /// `anchor_divergence_consecutive`.
    divergence_counter: Arc<AtomicU32>,
    /// Lifetime count of our submissions that reached canonical
    /// status with a matching root. Process-local; resets across
    /// restarts. Exposed via `/admin/node/registration`'s
    /// `canonical_count` field.
    canonical_counter: Arc<AtomicU64>,
    /// Heights where we observed a mismatch against the on-chain
    /// canonical and which have not yet been resolved by a closed
    /// contest (SC 0.12.0) or dropped as uncontestable/disputed. Polled each tick via `isDivergenceEscalated`; when
    /// the SC reports escalation, the watcher fires the
    /// `anchor_divergence_resolved` info alert and removes the entry.
    /// Capped at `MAX_DIVERGENCE_OBSERVED` (oldest dropped on overflow).
    divergence_observed: HashSet<u64>,
    /// Heights whose root matched the on-chain canonical one and were marked
    /// canonical-confirmed, kept until they are a full SC finality window
    /// old: until then the height can still be escalated (SC 0.12.0), and a
    /// takeover of a root we matched must be noticed — alert, drop the
    /// canonical mark so it is no longer served, and track it as divergent.
    /// Capped at `MAX_MATCHED_WATCH` (oldest dropped).
    matched_watch: BTreeSet<u64>,
    /// Matched daily heights already reported as UNTRUSTED (their root holds
    /// fewer than 3 tenured votes or under 2/3 of the tenured votes at the
    /// height), so the warning fires once per height. Pruned together with
    /// `matched_watch`.
    untrusted_reported: HashSet<u64>,
    /// Optional sender for one-shot event alerts (resolved divergence).
    /// `None` when the operator runs with `alerts.enabled = false` —
    /// in that case the watcher logs but does not fire alerts.
    alert_event_tx: Option<AlertEventSender>,
    /// Audit final pre-mainnet W35: shared with `ChainScanner`/
    /// `MetadataReconciler`/`ScDiscovery` — see `ChainScanner::klever_health`'s
    /// doc comment. Recorded once per successful anchor submission (this
    /// module's own top-level tick, `interval_seconds`, default 1h) — coarser
    /// than the chain scanner's signal (which ticks far more often and will
    /// dominate the alert's actual responsiveness in practice), but still a
    /// real, additional data point when it fires.
    klever_health: Arc<AtomicU64>,
}

impl StateAnchorer {
    /// Create a new state anchorer.
    ///
    /// `divergence_counter` and `canonical_counter` are typically
    /// cloned from `AppState` so the metrics collector and admin
    /// endpoint observe the same values the watcher writes.
    pub fn new(
        klever: KleverConfig,
        config: AnchoringConfig,
        storage: Storage,
        signing_key: SigningKey,
        node_id: String,
        divergence_counter: Arc<AtomicU32>,
        canonical_counter: Arc<AtomicU64>,
        alert_event_tx: Option<AlertEventSender>,
        klever_health: Arc<AtomicU64>,
    ) -> Result<Self> {
        let sender_address = crypto::pubkey_to_address(&signing_key.verifying_key())
            .map_err(|e| anyhow::anyhow!("computing anchor wallet address: {}", e))?;

        Ok(Self {
            klever,
            config,
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .context("creating HTTP client for anchoring")?,
            storage,
            signing_key,
            node_id,
            sender_address,
            consecutive_failures: 0,
            pending_submissions: VecDeque::new(),
            divergence_counter,
            canonical_counter,
            divergence_observed: HashSet::new(),
            matched_watch: BTreeSet::new(),
            untrusted_reported: HashSet::new(),
            alert_event_tx,
            klever_health,
        })
    }

    /// Run the anchoring background loop until shutdown.
    pub async fn run(
        &mut self,
        mut shutdown_rx: tokio::sync::broadcast::Receiver<()>,
        mut trigger_rx: tokio::sync::mpsc::Receiver<
            tokio::sync::oneshot::Sender<Result<String, String>>,
        >,
        mut gov_rx: tokio::sync::mpsc::Receiver<GovernanceSubmitRequest>,
    ) {
        if !self.config.enabled {
            info!("State anchoring disabled");
            let _ = shutdown_rx.recv().await;
            return;
        }

        if self.klever.node_url.is_empty() || self.klever.contract_address.is_empty() {
            warn!("State anchoring enabled but klever.node_url or klever.contract_address not set");
            let _ = shutdown_rx.recv().await;
            return;
        }

        // Spec 12 §3.1 — wait for on-chain registration before entering
        // the anchor loop. The SC would reject our `anchorState` calls
        // anyway, but checking up front gives the operator a clear
        // log message and avoids a 1-hour wait + failure cycle.
        //
        // This is a best-effort check — the SC view calls might fail
        // (transport, contract not yet upgraded, etc.). On failure we
        // proceed into the loop and rely on per-anchor failure backoff.
        if !self.wait_for_registration(&mut shutdown_rx).await {
            info!("State anchorer shutting down (waiting for registration)");
            return;
        }

        info!(
            address = %self.sender_address,
            interval_seconds = self.config.interval_seconds,
            contract = %self.klever.contract_address,
            "State anchoring started"
        );

        // Poll for a newly sealed checkpoint; seals happen on the scanner's
        // schedule (anchor boundaries), so a short poll keeps the submission
        // close to the seal without anchoring more often than the interval.
        let mut interval = tokio::time::interval(SEAL_POLL_INTERVAL);
        // Skip the first immediate tick — let the node settle before first anchor
        interval.tick().await;

        // Independent divergence-watcher tick. Compares our recent
        // submissions against `getCanonicalAnchor` once each height
        // has had time to canonicalize. Runs more frequently than the
        // anchor interval so the `anchor_divergence` alert can fire
        // within a few minutes of a real divergence (spec 12 §6.1).
        let mut divergence_check = tokio::time::interval(DIVERGENCE_CHECK_INTERVAL);
        // Skip the first immediate tick — let the node anchor at least
        // once before we start asking the chain for canonical roots.
        divergence_check.tick().await;

        loop {
            tokio::select! {
                _ = interval.tick() => {
                    if self.do_anchor_with_backoff(&mut shutdown_rx, &mut trigger_rx, &mut gov_rx).await {
                        info!("State anchorer shutting down (during backoff)");
                        break;
                    }
                }
                Some(reply_tx) = trigger_rx.recv() => {
                    self.handle_trigger(reply_tx).await;
                }
                Some(req) = gov_rx.recv() => {
                    self.handle_gov(req).await;
                }
                _ = divergence_check.tick() => {
                    self.check_divergence().await;
                }
                _ = shutdown_rx.recv() => {
                    info!("State anchorer shutting down");
                    // v0.45.0 (spec 13 §6.3): opt-in graceful pause.
                    // Only fires when explicitly enabled — the wallet
                    // key is in memory by virtue of running the anchor
                    // loop, so this doesn't widen the at-rest surface;
                    // it just adds a single signed call on the way out.
                    if self.config.pause_on_shutdown {
                        match self.submit_pause_for_shutdown().await {
                            Ok(tx_hash) => info!(
                                tx_hash = %tx_hash,
                                "pauseNode broadcast on shutdown — node will appear paused to peers and dashboard consumers"
                            ),
                            Err(e) => warn!(
                                error = %e,
                                "pauseNode on shutdown failed — node will still exit (operator should manually pause from the dashboard if needed)"
                            ),
                        }
                    }
                    break;
                }
            }
        }
    }

    /// Walk `pending_submissions` and resolve each entry against
    /// `getCanonicalAnchor(height)`:
    ///   - Match → reset `divergence_counter` to 0, bump `canonical_counter`, drop entry.
    ///   - Divergence → bump `divergence_counter`, log warn, drop entry.
    ///   - Not yet canonical (Ok(None)) → keep entry for the next tick.
    ///   - Transport error → keep entry, log debug.
    ///   - Escalated but not yet finalized (SC 0.7.0, checked via
    ///     `getEscalatedCanonical`) → keep entry; `getCanonicalAnchor`'s
    ///     answer for such a height is only a provisional §2.9 tiebreak
    ///     preview that can still flip, so no verdict is committed on it.
    ///
    /// The divergence counter tracks **consecutive** canonicalized
    /// heights at which our root disagreed — so a single match resets
    /// the streak. Matches the spec 10 §9.2 alert semantics
    /// (`anchor_divergence_consecutive`).
    async fn check_divergence(&mut self) {
        // Phase 2 (v0.44.0): first walk previously-divergent heights to
        // see if the SC has now entered escalated mode and produced a
        // final result (contest closed, SC 0.12.0 — winner or disputed). Fires the
        // `anchor_divergence_resolved` info alert for each newly-
        // resolved entry. Bounded by `MAX_DIVERGENCE_OBSERVED` —
        // entries that stay unresolved indefinitely are pruned LIFO
        // to keep the set finite.
        self.poll_divergence_resolutions().await;

        if self.pending_submissions.is_empty() {
            return;
        }
        // Chain tip, once per tick (gates the disputed check below) — the
        // Klever node's own nonce, the same clock the SC's finality window
        // uses; NOT the SC submission watermark, which a pre-0.12.0
        // contract let anyone push past the tip. 0 on error → no disputed
        // checks this tick.
        let tip = crate::chain::sc_views::get_node_nonce(&self.http, &self.klever.node_url)
            .await
            .unwrap_or(0);
        // Drain into a new deque, push-back the ones we keep.
        let drained: Vec<PendingSubmission> = self.pending_submissions.drain(..).collect();
        let mut keep: VecDeque<PendingSubmission> = VecDeque::with_capacity(drained.len());
        for sub in drained {
            match crate::chain::sc_views::get_canonical_anchor(
                &self.http,
                &self.klever.node_url,
                &self.klever.contract_address,
                sub.block_height,
            )
            .await
            {
                Ok(Some(canonical)) => {
                    // SC 0.7.0: `getCanonicalAnchor`'s answer is only
                    // trustworthy as-is for a NON-escalated height (Phase 1
                    // base quorum, permanent once reached). For an escalated
                    // height it may be the §2.9 tiebreak's PROVISIONAL
                    // preview, which can still change while the 24 h contest
                    // is open (SC 0.12.0: decided only when it closes). Check finality before judging a
                    // match/divergence on it, rather than committing to a
                    // (possibly wrong) verdict and dropping the height.
                    //
                    // Fail-closed on transport error: if we can't confirm
                    // whether this height is escalated, do NOT default to
                    // "not escalated" — that would fall through to judging
                    // the `canonical` fetched above (potentially a
                    // provisional preview) directly. Defer instead, exactly
                    // like the `Err` arm of `get_escalated_canonical` just
                    // below and like `poll_divergence_resolutions` handles
                    // the identical call.
                    let escalated = match crate::chain::sc_views::is_divergence_escalated(
                        &self.http,
                        &self.klever.node_url,
                        &self.klever.contract_address,
                        sub.block_height,
                    )
                    .await
                    {
                        Ok(b) => b,
                        Err(e) => {
                            debug!(
                                error = %e,
                                block_height = sub.block_height,
                                "isDivergenceEscalated failed; will retry on next divergence-check tick"
                            );
                            keep.push_back(sub);
                            continue;
                        }
                    };
                    let canonical = if escalated {
                        match crate::chain::sc_views::get_escalated_canonical(
                            &self.http,
                            &self.klever.node_url,
                            &self.klever.contract_address,
                            sub.block_height,
                        )
                        .await
                        {
                            Ok(Some(finalized)) => finalized,
                            Ok(None) => {
                                // Escalated but not yet finalized — the
                                // `canonical` we fetched is only a preview.
                                // Keep waiting rather than judge on it.
                                debug!(
                                    block_height = sub.block_height,
                                    "height is escalated and its contest is still open — deferring divergence judgment"
                                );
                                keep.push_back(sub);
                                continue;
                            }
                            Err(e) => {
                                debug!(
                                    error = %e,
                                    block_height = sub.block_height,
                                    "getEscalatedCanonical failed; will retry on next divergence-check tick"
                                );
                                keep.push_back(sub);
                                continue;
                            }
                        }
                    } else {
                        canonical
                    };
                    if canonical.eq_ignore_ascii_case(&sub.our_root) {
                        // Reset the consecutive-divergence streak; bump
                        // the lifetime canonical counter.
                        self.divergence_counter.store(0, Ordering::Relaxed);
                        self.canonical_counter.fetch_add(1, Ordering::Relaxed);
                        // State proofs default to canonical-confirmed
                        // checkpoints (clients verify against this root).
                        if let Err(e) = self
                            .storage
                            .mark_state_checkpoint_canonical(sub.block_height, &canonical)
                        {
                            warn!(block_height = sub.block_height, error = %e, "Failed to mark state checkpoint canonical");
                        }
                        info!(
                            block_height = sub.block_height,
                            "Anchor canonicalized — our root matches"
                        );
                        if !escalated {
                            self.matched_watch.insert(sub.block_height);
                            while self.matched_watch.len() > MAX_MATCHED_WATCH {
                                self.matched_watch.pop_first();
                            }
                        }
                    } else {
                        let consecutive =
                            self.divergence_counter.fetch_add(1, Ordering::Relaxed) + 1;
                        warn!(
                            block_height = sub.block_height,
                            ours = %sub.our_root,
                            canonical = %canonical,
                            consecutive,
                            "ANCHOR DIVERGENCE: local root differs from on-chain canonical"
                        );
                        // Phase 2 (v0.44.0): track this height in
                        // `divergence_observed` so the next ticks can
                        // detect when the SC resolves it via the §2.8
                        // escalation path and fire the
                        // `anchor_divergence_resolved` info alert.
                        // Bounded — overflow drops the lowest height
                        // (LIFO retention favors the most recent
                        // disagreements, which are operationally most
                        // interesting).
                        self.track_observed_divergence(sub.block_height);
                    }
                    // Either way: this height has a definitive answer. Drop.
                }
                Ok(None) => {
                    // No root: not yet canonicalized, a contest still tied
                    // while open, or — SC 0.12.0 — a closed contest whose
                    // top vote count is tied (disputed: it will never have a
                    // root). Our root did not win a disputed height, so it
                    // counts as a divergence; anything else keeps waiting.
                    // A contest closes 24 h after escalation, which is after
                    // the submission, so only ask once the chain tip is a
                    // full finality window past this height
                    // (one extra RPC per old entry, not per entry). An older
                    // contract without `isAnchorDisputed` errors → keep
                    // waiting, as before.
                    if tip < sub.block_height.saturating_add(crate::chain::sc_views::SC_FINALITY_WINDOW_BLOCKS) {
                        keep.push_back(sub);
                        continue;
                    }
                    match crate::chain::sc_views::is_anchor_disputed(
                        &self.http,
                        &self.klever.node_url,
                        &self.klever.contract_address,
                        sub.block_height,
                    )
                    .await
                    {
                        Ok(true) => {
                            let consecutive =
                                self.divergence_counter.fetch_add(1, Ordering::Relaxed) + 1;
                            warn!(
                                block_height = sub.block_height,
                                ours = %sub.our_root,
                                consecutive,
                                "ANCHOR DISPUTED: contest closed with tied vote counts — this height has no canonical root"
                            );
                        }
                        Ok(false) => {
                            // Past the finality window with no root and no
                            // dispute: if it never escalated it can never
                            // reach quorum any more (SC 0.12.0) — stop
                            // polling it. An escalated one may still be an
                            // open contest; keep it.
                            match crate::chain::sc_views::is_divergence_escalated(
                                &self.http,
                                &self.klever.node_url,
                                &self.klever.contract_address,
                                sub.block_height,
                            )
                            .await
                            {
                                Ok(false) => warn!(
                                    block_height = sub.block_height,
                                    "Anchor height never reached quorum and is past the SC finality window — no longer tracked"
                                ),
                                _ => keep.push_back(sub),
                            }
                        }
                        Err(_) => keep.push_back(sub),
                    }
                }
                Err(e) => {
                    debug!(
                        error = %e,
                        block_height = sub.block_height,
                        "getCanonicalAnchor failed; will retry on next divergence-check tick"
                    );
                    keep.push_back(sub);
                }
            }
        }
        self.pending_submissions = keep;
    }

    /// Walk `divergence_observed` and check each height for a final
    /// on-chain result. Fires `anchor_divergence_resolved` (info)
    /// for each newly-resolved entry and removes it from the set.
    /// Skipped silently when no entries are tracked (the common case
    /// in a healthy network).
    ///
    /// SC 0.7.0: uses `get_escalated_canonical` (raw read of
    /// `escalated_canonical`, empty until materialized) rather than
    /// `get_canonical_anchor`. The latter starts returning the §2.9
    /// tiebreak's PROVISIONAL preview the instant a height escalates —
    /// well before the `TIEBREAK_GRACE_PERIOD_SECS` (24h, SC 0.6.0)
    /// window closes, and that preview can still change until the contest
    /// closes (SC 0.12.0).
    /// Before 0.7.0 this function treated the provisional preview as a
    /// settled resolution — firing the "resolved" alert and dropping the
    /// height from tracking — so a later flip to a different canonical
    /// would go completely unnoticed. Using the finality-only view means
    /// a height simply stays tracked (silently, correctly) until it is
    /// genuinely resolved.
    async fn poll_divergence_resolutions(&mut self) {
        if self.divergence_observed.is_empty() && self.matched_watch.is_empty() {
            return;
        }
        let heights: Vec<u64> = self.divergence_observed.iter().copied().collect();
        // Chain tip (Klever node nonce, not the SC watermark — see
        // `check_divergence`), once per poll: a non-escalated height a full
        // finality window behind it can never escalate any more (SC 0.12.0,
        // spec 12 §2.8a), so it is dropped instead of polled until evicted.
        // 0 on error → nothing is pruned this round.
        let tip = crate::chain::sc_views::get_node_nonce(&self.http, &self.klever.node_url)
            .await
            .unwrap_or(0);
        self.poll_matched_watch(tip).await;
        for height in heights {
            // Is this height now in escalated mode? If not, leave it
            // tracked — the SC's `divergence_escalated` flag is
            // one-shot per height and only flips once a SECOND root
            // hits base quorum.
            let escalated = match crate::chain::sc_views::is_divergence_escalated(
                &self.http,
                &self.klever.node_url,
                &self.klever.contract_address,
                height,
            )
            .await
            {
                Ok(b) => b,
                Err(e) => {
                    debug!(error = %e, height, "isDivergenceEscalated failed; will retry");
                    continue;
                }
            };
            if !escalated {
                if tip >= height.saturating_add(crate::chain::sc_views::SC_FINALITY_WINDOW_BLOCKS) {
                    self.divergence_observed.remove(&height);
                    debug!(height, "divergent height is past the SC finality window un-contested — no longer tracked");
                }
                continue;
            }
            // Escalated. Fetch the MATERIALIZED resolution only — `None`
            // means still provisional (grace window open, no escalated-
            // quorum agreement yet), so we keep waiting rather than
            // reporting on an answer that could still change.
            let canonical = match crate::chain::sc_views::get_escalated_canonical(
                &self.http,
                &self.klever.node_url,
                &self.klever.contract_address,
                height,
            )
            .await
            {
                Ok(Some(c)) => c,
                Ok(None) => {
                    // Still open — or, SC 0.12.0, closed DISPUTED (tied
                    // vote counts): that one never gets a root, so report
                    // it and stop tracking. An older contract errors here →
                    // keep waiting.
                    if let Ok(true) = crate::chain::sc_views::is_anchor_disputed(
                        &self.http,
                        &self.klever.node_url,
                        &self.klever.contract_address,
                        height,
                    )
                    .await
                    {
                        self.divergence_observed.remove(&height);
                        warn!(height, "A previously-divergent height closed DISPUTED (tied vote counts) — it has no canonical root");
                        self.fire_event_alert(
                            AlertType::AnchorDivergenceResolved,
                            format!(
                                "Height {} closed disputed on-chain: tied vote counts, no canonical root (spec 12 §2.9a).",
                                height
                            ),
                        );
                    }
                    continue;
                }
                Err(e) => {
                    debug!(error = %e, height, "getEscalatedCanonical failed during resolution poll");
                    continue;
                }
            };
            // Final (SC 0.12.0: the contest closed, or `resolveTiebreak`
            // stored it). Remove from tracking and fire the info alert.
            self.divergence_observed.remove(&height);
            // If our sealed root won (e.g. a matched height whose takeover
            // failed), restore its canonical-confirmed mark; the mark
            // function itself only marks a checkpoint whose root matches.
            if let Err(e) = self.storage.mark_state_checkpoint_canonical(height, &canonical) {
                warn!(height, error = %e, "Failed to re-mark a resolved checkpoint canonical");
            }
            info!(
                height,
                canonical = %canonical,
                "A previously-divergent height was resolved on-chain"
            );
            self.fire_event_alert(
                AlertType::AnchorDivergenceResolved,
                format!(
                    "Height {} resolved on-chain (contest closed). Canonical root: {}",
                    height, canonical
                ),
            );
        }
    }

    /// Re-check heights whose root we matched while they can still be
    /// contested (SC 0.12.0): one `isDivergenceEscalated` call each. A
    /// height a full finality window behind the chain tip can no longer
    /// escalate and is dropped. The watch is in memory only: heights matched
    /// before a restart are not re-watched (their divergence would still be
    /// seen by other nodes and by `isAnchorDisputed` readers). An escalated one is a takeover
    /// attempt on a root we confirmed: warn, drop its canonical mark (so it
    /// is no longer served as canonical-confirmed) and hand it to
    /// `divergence_observed`, which reports the final result, and fire an
    /// `anchor_untrusted` event.
    async fn poll_matched_watch(&mut self, tip: u64) {
        let heights: Vec<u64> = self.matched_watch.iter().copied().collect();
        self.untrusted_reported.retain(|h| self.matched_watch.contains(h));
        for height in heights {
            if tip >= height.saturating_add(crate::chain::sc_views::SC_FINALITY_WINDOW_BLOCKS) {
                self.matched_watch.remove(&height);
                self.untrusted_reported.remove(&height);
                continue;
            }
            match crate::chain::sc_views::is_divergence_escalated(
                &self.http,
                &self.klever.node_url,
                &self.klever.contract_address,
                height,
            )
            .await
            {
                Ok(true) => {
                    self.matched_watch.remove(&height);
                    if let Err(e) = self.storage.unmark_state_checkpoint_canonical(height) {
                        warn!(height, error = %e, "Failed to drop the canonical mark of a contested height");
                    }
                    let consecutive = self.divergence_counter.fetch_add(1, Ordering::Relaxed) + 1;
                    // The divergence counter alone would not alert (matches
                    // reset it), so fire a one-shot event; the final result
                    // is reported by `divergence_observed`.
                    warn!(
                        height,
                        consecutive,
                        "ANCHOR CONTESTED: a height whose root we matched has been escalated on-chain; decided when its 24 h contest closes"
                    );
                    self.fire_event_alert(
                        AlertType::AnchorUntrusted,
                        format!(
                            "Height {height}, whose root matched ours, is contested on-chain; it is untrusted until its 24 h contest closes (spec 12 §2.9a)."
                        ),
                    );
                    self.track_observed_divergence(height);
                }
                Ok(false) => self.check_matched_daily_trust(height, tip).await,
                Err(e) => debug!(error = %e, height, "isDivergenceEscalated failed for a matched height; will retry"),
            }
        }
    }

    /// For a settled DAILY height whose root matched ours: would verifiers
    /// trust it (≥ 3 tenured votes and ≥ 2/3 of all tenured votes at the
    /// height)? If not, colluders are silently denying trust — e.g. by
    /// voting junk roots with tenured nodes, which needs no contest and so
    /// raises no other signal (security audit 2026-11-22, round 7, W1).
    /// Warn and fire one `anchor_untrusted` event per height. Re-checked
    /// every tick while the height is watched, since dissenting votes can
    /// arrive late.
    async fn check_matched_daily_trust(&mut self, height: u64, tip: u64) {
        use crate::chain::sc_views as v;
        if height % v::TRUST_BOUNDARY_BLOCKS != 0
            || tip < height.saturating_add(v::ANCHOR_SETTLE_BLOCKS)
            || self.untrusted_reported.contains(&height)
        {
            return;
        }
        let Ok(Some(header)) = self.storage.load_state_checkpoint_header(height) else {
            return;
        };
        let root = hex::encode(header.state_root);
        let (url, sc) = (&self.klever.node_url, &self.klever.contract_address);
        let (Ok(tenured), Ok(total)) = (
            v::get_eligible_agreement_count(&self.http, url, sc, height, &root).await,
            v::get_tenured_votes_at(&self.http, url, sc, height).await,
        ) else {
            return; // transport error (or an older contract): retry next tick
        };
        if !v::tenured_quorum_holds(tenured, total) {
            self.untrusted_reported.insert(height);
            warn!(
                height,
                tenured,
                total,
                "ANCHOR UNTRUSTED: our daily root is canonical but lacks tenured quorum (≥ 3 and ≥ 2/3 of tenured votes) — verifiers will refuse it"
            );
            // A one-shot event: the consecutive-divergence counter would not
            // do — every matched anchor resets it, so a daily signal never
            // reaches its threshold (code audit round 8, W1).
            self.fire_event_alert(
                AlertType::AnchorUntrusted,
                format!(
                    "Daily height {height}: our root is canonical but holds {tenured} of {total} tenured votes — verifiers need ≥ 3 and ≥ 2/3, so they refuse it (spec 12 §2.9a)."
                ),
            );
        }
    }

    /// Add a height to `divergence_observed`, evicting the
    /// lowest-numbered height on overflow. Block heights increase
    /// monotonically with chain progress, so "lowest" effectively
    /// means "oldest" for normal anchoring traffic; the eviction
    /// rule favors more-recent (= operationally more interesting)
    /// divergences. Edge case: an operator who backfills via
    /// snapshot bootstrap may see low-numbered historical heights
    /// enter divergence later — those would be evicted first, which
    /// is a known limitation flagged in Security Audit N4.
    fn track_observed_divergence(&mut self, height: u64) {
        if self.divergence_observed.len() >= MAX_DIVERGENCE_OBSERVED
            && !self.divergence_observed.contains(&height)
        {
            if let Some(&lowest) = self.divergence_observed.iter().min() {
                self.divergence_observed.remove(&lowest);
                warn!(
                    pruned_height = lowest,
                    "divergence_observed full ({}), pruned oldest height",
                    MAX_DIVERGENCE_OBSERVED
                );
            }
        }
        self.divergence_observed.insert(height);
    }

    /// Best-effort send to the AlertEngine's event channel. Uses
    /// `try_send` so the watcher never blocks on a slow AlertEngine.
    /// Drops the event (with a debug log) if the channel is full or
    /// the engine is disabled.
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

    /// Wait until the node's anchorer wallet is registered on-chain
    /// (spec 12 §3.1). Returns `true` to proceed into the anchor loop,
    /// `false` if the caller should bail (shutdown signal received).
    ///
    /// On a registered network the first call typically returns `true`
    /// immediately and we incur a single SC view RPC. On a fresh node
    /// this loops with a 60-second cadence until the operator registers
    /// via the dashboard.
    ///
    /// View-call failures (transport errors, contract not yet upgraded
    /// to v0.3.0) are logged and treated as "registered=false" — we
    /// keep polling rather than entering the anchor loop blind. The
    /// dashboard's /admin/node/registration endpoint surfaces the
    /// same status to the operator.
    async fn wait_for_registration(
        &self,
        shutdown_rx: &mut tokio::sync::broadcast::Receiver<()>,
    ) -> bool {
        let mut first = true;
        loop {
            match crate::chain::sc_views::is_node_registered(
                &self.http,
                &self.klever.node_url,
                &self.klever.contract_address,
                &self.sender_address,
            )
            .await
            {
                Ok(true) => return true,
                Ok(false) => {
                    if first {
                        warn!(
                            address = %self.sender_address,
                            contract = %self.klever.contract_address,
                            "Anchor wallet is NOT registered on-chain. Anchoring will not start \
                             until the operator registers via the dashboard's Anchoring tab. \
                             Re-checking every 60s.",
                        );
                        first = false;
                    } else {
                        debug!(address = %self.sender_address, "Still not registered; will re-check");
                    }
                }
                Err(e) => {
                    warn!(
                        address = %self.sender_address,
                        contract = %self.klever.contract_address,
                        error = %e,
                        "Failed to query isNodeRegistered (treated as not-registered for now); will retry"
                    );
                }
            }
            // Sleep with shutdown awareness — 60s default re-poll cadence.
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(60)) => continue,
                _ = shutdown_rx.recv() => return false,
            }
        }
    }

    /// Handles one manual-anchor-trigger request (`trigger_rx`). Shared
    /// between `run()`'s main `select!` and `do_anchor_with_backoff`'s
    /// inner one so a request arriving during backoff is serviced
    /// identically to one arriving between ticks, not dropped or
    /// starved.
    async fn handle_trigger(&mut self, reply_tx: tokio::sync::oneshot::Sender<Result<String, String>>) {
        info!("Manual anchor trigger received");
        // Same rule as the loop: only a sealed boundary height is ever
        // submitted (never an off-grid one nobody else anchors).
        match self.perform_anchor().await {
            Ok(AnchorOutcome::Submitted(tx_hash)) => {
                self.consecutive_failures = 0;
                let _ = reply_tx.send(Ok(tx_hash));
            }
            Ok(AnchorOutcome::NothingNew) => {
                let _ = reply_tx.send(Err(
                    "no sealed checkpoint newer than the last submission — the next one is sealed at the next anchor boundary".into(),
                ));
            }
            Err(e) => {
                let _ = reply_tx.send(Err(e.to_string()));
            }
        }
    }

    /// Handles one governance SC-invoke submission (`gov_rx`). Shared
    /// between `run()`'s main `select!` and `do_anchor_with_backoff`'s
    /// inner one for the same starvation-avoidance reason as
    /// `handle_trigger`.
    async fn handle_gov(&mut self, req: GovernanceSubmitRequest) {
        info!("Governance SC-invoke submission received");
        // submit_signed_sc_invoke is already &self and already generic
        // over call_data — no new signing code, just a new caller
        // (governance-dashboard-plan.md Phase 6).
        let result = self.submit_signed_sc_invoke(&req.call_data).await
            .map_err(|e| e.to_string());
        let _ = req.reply.send(result);
    }

    /// Perform anchor with backoff on failure.
    ///
    /// Backoff is implemented with a nested `tokio::select!` so shutdown
    /// signals are still processed promptly during the sleep. It ALSO
    /// keeps servicing `trigger_rx`/`gov_rx` during the (up to 300s)
    /// sleep — without this, a flaky Klever RPC backing off the anchor
    /// loop would silently block every manual-anchor and governance
    /// request behind it, since `run()`'s outer `select!` only resumes
    /// polling those channels once this call returns (confirmed by a
    /// Code Audit pass on v0.114.0's governance-channel addition: a
    /// vote/create-proposal submitted mid-backoff was timing out at the
    /// caller's 30s HTTP budget even though it was still queued and
    /// would have succeeded once backoff ended).
    async fn do_anchor_with_backoff(
        &mut self,
        shutdown_rx: &mut tokio::sync::broadcast::Receiver<()>,
        trigger_rx: &mut tokio::sync::mpsc::Receiver<
            tokio::sync::oneshot::Sender<Result<String, String>>,
        >,
        gov_rx: &mut tokio::sync::mpsc::Receiver<GovernanceSubmitRequest>,
    ) -> bool {
        match self.perform_anchor().await {
            Ok(AnchorOutcome::NothingNew) => {
                self.consecutive_failures = 0;
                false
            }
            Ok(AnchorOutcome::Submitted(tx_hash)) => {
                self.consecutive_failures = 0;
                info!(tx_hash = %tx_hash, "State anchor submitted successfully");
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as u64;
                self.klever_health.store(now_ms, Ordering::Relaxed);
                false
            }
            Err(e) => {
                self.consecutive_failures += 1;
                let backoff_secs = (30u64 * (1u64 << self.consecutive_failures.min(4))).min(300);
                error!(
                    error = %e,
                    consecutive_failures = self.consecutive_failures,
                    backoff_seconds = backoff_secs,
                    "State anchoring failed"
                );
                let deadline = tokio::time::Instant::now() + Duration::from_secs(backoff_secs);
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep_until(deadline) => return false,
                        _ = shutdown_rx.recv() => return true,
                        Some(reply_tx) = trigger_rx.recv() => {
                            self.handle_trigger(reply_tx).await;
                        }
                        Some(req) = gov_rx.recv() => {
                            self.handle_gov(req).await;
                        }
                    }
                }
            }
        }
    }

    /// The last submitted height (persisted, so a restart never re-submits).
    fn last_anchor_height(&self) -> u64 {
        self.storage
            .get_cf(crate::storage::schema::cf::NODE_STATE, state_keys::LAST_ANCHOR_HEIGHT)
            .ok()
            .flatten()
            .and_then(|raw| Some(u64::from_be_bytes(raw.as_slice().try_into().ok()?)))
            .unwrap_or(0)
    }

    fn set_last_anchor_height(&self, height: u64) {
        if let Err(e) = self.storage.put_cf(
            crate::storage::schema::cf::NODE_STATE,
            state_keys::LAST_ANCHOR_HEIGHT,
            &height.to_be_bytes(),
        ) {
            warn!(height, error = %e, "Failed to persist last anchor height");
        }
    }

    /// Submit the next sealed checkpoint above the last submission (see
    /// [`pick_anchor_height`]): build TX, sign, broadcast. On success the (block_height, our_root) tuple is
    /// pushed onto `pending_submissions` so the divergence watcher can later
    /// resolve it against the on-chain canonical anchor.
    async fn perform_anchor(&mut self) -> Result<AnchorOutcome> {
        let last = self.last_anchor_height();
        let Some(block_height) = pick_anchor_height(
            &self
                .storage
                .state_checkpoint_heights()
                .context("listing sealed checkpoints")?,
            last,
        ) else {
            return Ok(AnchorOutcome::NothingNew);
        };
        let header = self
            .storage
            .load_state_checkpoint_header(block_height)
            .context("reading sealed checkpoint")?
            .context("sealed checkpoint vanished")?;
        let state_root_hex = hex::encode(header.state_root);
        let message_count = self
            .storage
            .get_stat(state_keys::TOTAL_MESSAGES)
            .context("reading message count")?;
        let user_count = u32::try_from(header.subtrees[0].0).unwrap_or(u32::MAX);
        let channel_count = u32::try_from(header.subtrees[1].0).unwrap_or(u32::MAX);

        debug!(
            block_height,
            state_root = %state_root_hex,
            message_count,
            channel_count,
            user_count,
            "Submitting sealed state root"
        );

        // Build SC call data (6 args — timestamp is generated by the SC)
        let call_data = self.build_sc_call_data(
            block_height,
            &state_root_hex,
            message_count,
            channel_count,
            user_count,
        );

        // Nonce + raw TX build + send + decode + sign + broadcast. Shared
        // with the SIGTERM `pauseNode` path (`submit_signed_sc_invoke`).
        let tx_hash_hex = match self.submit_signed_sc_invoke(&call_data).await {
            Ok(h) => h,
            Err(e) => {
                // The SC refuses a height at or below this anchorer's floor,
                // one it already submitted (e.g. state lost across a
                // restart), one past its finality window, or an escalated
                // height whose contest has closed (SC 0.12.0, spec 12
                // §2.8a/§2.9a): that height is done — move past it instead
                // of retrying it forever.
                let msg = format!("{e:#}");
                if msg.contains("already submitted for this height")
                    || msg.contains("must be greater than this anchorer")
                    || msg.contains("past the finality window")
                    || msg.contains("contest for this height is closed")
                    || msg.contains("must be an anchor boundary")
                {
                    warn!(block_height, error = %msg, "SC refuses this height for our anchorer — marking it done");
                    self.set_last_anchor_height(block_height);
                    return Ok(AnchorOutcome::NothingNew);
                }
                return Err(e);
            }
        };
        self.set_last_anchor_height(block_height);

        // Store last anchor timestamp locally
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if let Err(e) = self.storage.put_cf(
            crate::storage::schema::cf::NODE_STATE,
            state_keys::LAST_ANCHOR_TS,
            &now.to_be_bytes(),
        ) {
            warn!(error = %e, "Failed to persist last anchor timestamp");
        }

        info!(
            tx_hash = %tx_hash_hex,
            block_height,
            state_root = %state_root_hex,
            message_count,
            channel_count,
            user_count,
            "State anchor broadcast"
        );

        // Record submission for the divergence watcher. Capped to
        // MAX_PENDING_SUBMISSIONS so a long Klever RPC outage doesn't
        // inflate node memory — oldest entries dropped with a warn so
        // the operator notices their pending queue is overflowing.
        self.pending_submissions.push_back(PendingSubmission {
            block_height,
            our_root: state_root_hex.clone(),
        });
        while self.pending_submissions.len() > MAX_PENDING_SUBMISSIONS {
            if let Some(dropped) = self.pending_submissions.pop_front() {
                warn!(
                    dropped_height = dropped.block_height,
                    pending_size = self.pending_submissions.len(),
                    "Divergence-watcher pending queue overflow — Klever RPC has been unreachable for a long time; oldest submission dropped (will not be checked for canonical agreement)"
                );
            }
        }

        Ok(AnchorOutcome::Submitted(tx_hash_hex))
    }

    /// Build + send + decode + sign + broadcast an SC-invoke TX whose
    /// SC call data is `call_data` (e.g. `"anchorState@..."` or
    /// `"pauseNode"`). Returns the broadcast tx-hash on success.
    ///
    /// Shared between `perform_anchor` and `submit_pause_for_shutdown`
    /// (the SIGTERM `pauseNode` path). The post-call-data flow is
    /// identical: fetch nonce → build raw TX → /transaction/send →
    /// /transaction/decode → Ed25519-sign the tx-hash → /transaction/broadcast.
    async fn submit_signed_sc_invoke(&self, call_data: &str) -> Result<String> {
        let nonce = self.get_nonce().await?;
        let data_b64 = BASE64.encode(call_data.as_bytes());

        let raw_tx = self.build_raw_tx(nonce, &data_b64)?;
        let send_resp = self
            .http
            .post(format!("{}/transaction/send", self.klever.node_url))
            .json(&raw_tx)
            .send()
            .await
            .context("POST /transaction/send")?;

        // Klever /transaction/send can return HTTP 200 with both error
        // and data fields. Only treat HTTP-level errors (5xx, network)
        // as failures here; we surface a body-embedded error below
        // when the result field is missing.
        let send_status = send_resp.status();
        let send_text = send_resp.text().await.context("reading /transaction/send body")?;
        let send_body: Value = serde_json::from_str(&send_text)
            // audit 2026-06-07 (W16): char-boundary-safe truncation.
            .with_context(|| format!("/transaction/send returned non-JSON (HTTP {}): {}", send_status, crate::util::truncate_str(&send_text, 500)))?;
        if send_status.is_server_error() {
            let err_msg = send_body.get("error").and_then(|e| e.as_str()).unwrap_or("server error");
            return Err(anyhow::anyhow!(
                "TX send HTTP {}: {}",
                send_status,
                crate::util::truncate_str(err_msg, 500)
            ));
        }
        debug!(response = %send_body, "TX send response");

        let tx_result = send_body
            .get("data")
            .and_then(|d| d.get("result"))
            .ok_or_else(|| {
                let err_msg = send_body
                    .get("error")
                    .and_then(|e| e.as_str())
                    .unwrap_or("unknown error");
                anyhow::anyhow!("TX build failed: {}", crate::util::truncate_str(err_msg, 500))
            })?
            .clone();

        // `/transaction/send` SIMULATES the SC invoke while building the raw
        // TX. A panicked or `require!`-reverted simulation still returns
        // `data.result`, but WITHOUT the `KAppFee`/`BandwidthFee` estimate —
        // and signing + broadcasting that fee-less TX gets it rejected with a
        // misleading `invalid transaction fees: (0/..) (0/..)` that buries
        // the real cause. `simulation_error` classifies the response by
        // whether that fee estimate is present; surface the real error here
        // instead of broadcasting a doomed TX.
        match simulation_error(&send_body) {
            SimulationOutcome::Ok => {}
            SimulationOutcome::Benign(err) => {
                warn!(error = %err, "TX send reported a benign error alongside a built TX; proceeding");
            }
            SimulationOutcome::Failed(err) => {
                return Err(anyhow::anyhow!(
                    "TX simulation failed in /transaction/send (not broadcast): {}",
                    err
                ));
            }
        }

        // Decode TX to get the canonical hash to sign.
        let decode_resp = self
            .http
            .post(format!("{}/transaction/decode", self.klever.node_url))
            .json(&tx_result)
            .send()
            .await
            .context("POST /transaction/decode")?;

        let decode_status = decode_resp.status();
        let decode_text = decode_resp.text().await.context("reading /transaction/decode body")?;
        debug!(status = %decode_status, body = %decode_text, "TX decode response");

        let decode_json: Value = serde_json::from_str(&decode_text)
            // audit 2026-06-07 (W16): char-boundary-safe truncation.
            .with_context(|| format!("/transaction/decode returned non-JSON (HTTP {}): {}", decode_status, crate::util::truncate_str(&decode_text, 500)))?;
        let tx_hash_hex = decode_json
            .pointer("/data/tx/hash")
            .and_then(|h| h.as_str())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "no hash in /transaction/decode response: {}",
                    crate::util::truncate_str(&decode_text, 500)
                )
            })?
            .to_string();

        debug!(tx_hash = %tx_hash_hex, "TX hash decoded");

        let hash_bytes: [u8; 32] = hex::decode(&tx_hash_hex)
            .context("decoding tx hash hex")?
            .try_into()
            .map_err(|v: Vec<u8>| anyhow::anyhow!("tx hash wrong length: {} bytes", v.len()))?;

        let signature = signing::sign_tx_hash(&self.signing_key, &hash_bytes);
        let sig_b64 = BASE64.encode(signature.to_bytes());

        let mut broadcast_tx = tx_result;
        broadcast_tx["Signature"] = serde_json::json!([sig_b64]);

        let broadcast_body = serde_json::json!({ "tx": broadcast_tx });
        debug!(body = %broadcast_body, "Broadcasting signed TX");
        let broadcast_resp = self
            .http
            .post(format!("{}/transaction/broadcast", self.klever.node_url))
            .json(&broadcast_body)
            .send()
            .await
            .context("POST /transaction/broadcast")?;

        let broadcast_json: Value = broadcast_resp.json().await.context("parsing broadcast response")?;

        if let Some(err) = broadcast_json.get("error").and_then(|e| e.as_str()) {
            if !err.is_empty() {
                if broadcast_json.pointer("/data/txsHashes").is_none() {
                    return Err(anyhow::anyhow!("broadcast failed: {}", err));
                }
                warn!(error = %err, "Broadcast returned error but TX may have succeeded");
            }
        }

        Ok(tx_hash_hex)
    }

    /// Sign and broadcast a `pauseNode` SC TX from the anchorer wallet.
    ///
    /// Invoked by the SIGTERM handler when `[anchoring] pause_on_shutdown = true`
    /// (spec 13 §6.3). Operator-visible effect: the node signals to the
    /// network — and to dashboard consumers via `isNodePaused` — that
    /// it is going offline gracefully rather than crash-stopping. On
    /// next startup the operator can resume manually from the
    /// Anchoring tab.
    ///
    /// Best-effort: shutdown proceeds even if this fails. The caller
    /// (the `run()` shutdown branch) bounds the call by the outer
    /// shutdown-timeout in `Node::run`.
    ///
    /// **Wallet-safety scope (spec 12 §5.2 v0.45.0 row):** this is the
    /// first node-side SC-signing path. The `wallet_key` lives in
    /// process memory for the lifetime of `StateAnchorer`, same as
    /// the anchor loop. Operators who would rather scope the key to
    /// the anchor loop only must keep `pause_on_shutdown = false`
    /// (the default).
    // pub(super) so only `run()`'s shutdown branch can call this —
    // external callers risk double-broadcast (nonce conflict, wasted
    // KLV) per Code Audit W5.
    pub(super) async fn submit_pause_for_shutdown(&self) -> Result<String> {
        if self.klever.node_url.is_empty() || self.klever.contract_address.is_empty() {
            anyhow::bail!(
                "cannot send pauseNode: klever.node_url or klever.contract_address not configured"
            );
        }
        // Spec 12 §2.11: `pauseNode(reason: ManagedBuffer)`. SIGTERM-
        // initiated pauses always carry the same reason so operators
        // and dashboard consumers can distinguish a graceful auto-
        // pause from a manual operator pause. The SC's 256-byte cap
        // is far above our fixed string. Reason is hex-encoded as
        // the single argument: pauseNode@<hex>.
        const SHUTDOWN_REASON: &str = "graceful-shutdown";
        let call_data = format!("pauseNode@{}", hex::encode(SHUTDOWN_REASON.as_bytes()));
        self.submit_signed_sc_invoke(&call_data).await
    }

    /// Get the current nonce for the sender address from the Klever API.
    async fn get_nonce(&self) -> Result<u64> {
        let url = format!(
            "{}/v1.0/address/{}",
            self.klever.api_url, self.sender_address
        );
        let resp = self.http.get(&url).send().await;

        match resp {
            Ok(r) if r.status().as_u16() == 404 => {
                debug!(address = %self.sender_address, "Account not found, using nonce 0");
                Ok(0)
            }
            Ok(r) => {
                let body: Value = r.json().await.context("parsing nonce response")?;
                let nonce = body
                    .pointer("/data/account/nonce")
                    .and_then(|n| n.as_u64())
                    .unwrap_or(0);
                debug!(address = %self.sender_address, nonce, "Fetched sender nonce");
                Ok(nonce)
            }
            Err(e) => Err(anyhow::anyhow!("fetching nonce: {}", e)),
        }
    }

    /// Build the SC call data string for `anchorState`.
    ///
    /// Format: `anchorState@hexBlockHeight@hexStateRoot@hexMsgCount@hexChanCount@hexUserCount@hexNodeId`
    /// The SC generates the timestamp from the blockchain block context.
    ///
    /// In the `@`-delimited Klever SC call format, the VM hex-decodes each argument.
    /// For `u64`/`u32` args: hex is decoded to big-endian bytes → integer.
    /// For `ManagedBuffer` args (state_root, node_id): hex is decoded to raw bytes.
    /// Since the SC checks `state_root.len() == 64` (expects the hex STRING, not raw bytes),
    /// we must double-hex-encode: hex(ascii_hex_string) so the VM decodes it back to the
    /// 64-char hex string the SC expects.
    fn build_sc_call_data(
        &self,
        block_height: u64,
        state_root_hex: &str,
        message_count: u64,
        channel_count: u32,
        user_count: u32,
    ) -> String {
        // state_root: SC expects ManagedBuffer of length 64 (the hex string, not raw bytes).
        // Double-hex-encode so VM decodes hex → ASCII hex string.
        let state_root_encoded = hex::encode(state_root_hex.as_bytes());
        format!(
            "anchorState@{}@{}@{}@{}@{}@{}",
            encode_u64_hex(block_height),
            state_root_encoded,
            encode_u64_hex(message_count),
            encode_u32_hex(channel_count),
            encode_u32_hex(user_count),
            hex::encode(self.node_id.as_bytes()),
        )
    }

    /// Build the raw TX JSON for a SmartContract invoke.
    ///
    /// Format matches the koperator CLI's verified working format:
    /// - `type: 63` at top level (SmartContract TX type)
    /// - `contracts` array without `contractType` (already implied by top-level type)
    /// - `permID: 0` and `kdaFee: ""` required by the Klever node
    fn build_raw_tx(&self, nonce: u64, data_b64: &str) -> Result<Value> {
        let contract = serde_json::json!({
            "scType": 0,
            "address": self.klever.contract_address,
            "callValue": null
        });
        Ok(serde_json::json!({
            "type": 63,
            "sender": self.sender_address,
            "nonce": nonce,
            "permID": 0,
            "data": [data_b64],
            "contract": contract,
            "contracts": [contract],
            "kdaFee": ""
        }))
    }
}

/// Hex-encode a u64 with minimal even-length hex (Klever SC requires whole bytes).
fn encode_u64_hex(v: u64) -> String {
    if v == 0 {
        "00".to_string()
    } else {
        let trimmed = format!("{:016x}", v).trim_start_matches('0').to_string();
        // Klever SC expects even-length hex (each arg is decoded as bytes)
        if trimmed.len() % 2 != 0 {
            format!("0{}", trimmed)
        } else {
            trimmed
        }
    }
}

/// Hex-encode a u32 with minimal even-length hex.
fn encode_u32_hex(v: u32) -> String {
    if v == 0 {
        "00".to_string()
    } else {
        let trimmed = format!("{:08x}", v).trim_start_matches('0').to_string();
        if trimmed.len() % 2 != 0 {
            format!("0{}", trimmed)
        } else {
            trimmed
        }
    }
}

/// Classification of the top-level `error` field on a `/transaction/send`
/// response that also carried a built `data.result`.
#[derive(Debug, PartialEq, Eq)]
enum SimulationOutcome {
    /// No error, or an empty one — proceed to decode/sign/broadcast.
    Ok,
    /// A known-benign error that does not invalidate the built TX; proceed
    /// but log it.
    Benign(String),
    /// A real simulation failure (VM panic, `require!` revert, validation
    /// error). The built TX has no fees and must not be broadcast.
    Failed(String),
}

/// Inspect a `/transaction/send` body and decide whether the built TX is
/// safe to sign and broadcast.
///
/// The Klever node SIMULATES the SC invoke while building the raw TX, and on
/// a failed simulation it still returns `data.result` (so the caller cannot
/// rely on that field's absence). The signal that actually matters for the
/// broadcast is the **fee estimate**: a completed build carries a non-zero
/// flat `KAppFee` plus a size-based `BandwidthFee` on the `RawData`
/// envelope; a panicked or `require!`-reverted simulation omits both (and
/// sets `code: "bad_request"`, `ResultCode` non-zero). Broadcasting a
/// fee-less TX is exactly what earns the misleading
/// `invalid transaction fees: (0/..) (0/..)` rejection — so a missing fee
/// estimate is the fatal condition, NOT the presence of an `error` string.
/// Keying on the fee estimate means an unrecognised-but-harmless `error`
/// alongside an otherwise valid, fee-bearing TX does not stall the anchor
/// loop (audit W1, 2026-09-03).
///
/// `nil address in GetExistingAccount` is whitelisted outright: it is
/// emitted for a sender with no on-chain history yet, the built TX is still
/// valid, and it is treated as benign even if this particular build did not
/// carry a fee estimate (see the Klever TX API notes / memory).
fn simulation_error(send_body: &Value) -> SimulationOutcome {
    let err = send_body.get("error").and_then(|e| e.as_str()).unwrap_or("");
    let msg = || crate::util::truncate_str(err, 500).to_string();

    if err.contains("nil address in GetExistingAccount") {
        return SimulationOutcome::Benign(msg());
    }

    let raw = send_body.pointer("/data/result/RawData");
    let fee = |name: &str| -> u64 {
        raw.and_then(|r| r.get(name))
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_f64().map(|f| f as u64))
                    .or_else(|| v.as_str()?.parse().ok())
            })
            .unwrap_or(0)
    };

    if fee("KAppFee") > 0 && fee("BandwidthFee") > 0 {
        // Built and fee-bearing: broadcastable. An empty `error` is the
        // clean path; a non-empty one is the historical "RawData present,
        // proceed despite the error" case — logged, not fatal.
        if err.is_empty() {
            SimulationOutcome::Ok
        } else {
            SimulationOutcome::Benign(msg())
        }
    } else if !err.is_empty() {
        SimulationOutcome::Failed(msg())
    } else {
        // No fee estimate and no error string — a malformed/failed build
        // that would still be rejected at broadcast. Surface the `code`
        // (a short server token; truncated defensively all the same).
        let code = send_body
            .get("code")
            .and_then(|c| c.as_str())
            .unwrap_or("unknown");
        SimulationOutcome::Failed(format!(
            "transaction/send produced no fee estimate (code: {})",
            crate::util::truncate_str(code, 100)
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Real `/transaction/send` `data.result` for a build whose simulation
    // SUCCEEDED — captured from testnet (pauseNode invoke). Carries the fee
    // estimate that marks the TX broadcastable.
    fn fee_bearing_result() -> serde_json::Value {
        serde_json::json!({
            "RawData": {
                "Nonce": 802,
                "Sender": "wyY1ryh8gUX/HzziZPQajR7U9NcA+ajSLf1c/ba4llY=",
                "Data": ["cGF1c2VOb2RlQDcwNzI2ZjYyNjU="],
                "KAppFee": 2000000i64,
                "BandwidthFee": 5991913i64,
                "Version": 1,
                "ChainID": "MTA5",
            },
            "GasLimit": 400000000i64,
        })
    }

    #[test]
    fn simulation_error_classifies_send_responses() {
        // Clean build: fee estimate present, no error.
        let ok = serde_json::json!({
            "data": { "result": fee_bearing_result(), "txHash": "b691f9" },
            "error": "",
            "code": "successful",
        });
        assert_eq!(simulation_error(&ok), SimulationOutcome::Ok);

        // Missing `error` key entirely, fee estimate present → still Ok.
        let no_err_key = serde_json::json!({
            "data": { "result": fee_bearing_result() },
        });
        assert_eq!(simulation_error(&no_err_key), SimulationOutcome::Ok);

        // Benign: brand-new sender. Whitelisted regardless of fee estimate.
        let benign = serde_json::json!({
            "data": { "result": {} },
            "error": "nil address in GetExistingAccount",
        });
        assert_eq!(
            simulation_error(&benign),
            SimulationOutcome::Benign("nil address in GetExistingAccount".to_string()),
        );

        // Unrecognised, non-empty error BUT the build still produced a fee
        // estimate → proceed (Benign), do not stall the anchor loop (W1).
        let odd_but_fee_bearing = serde_json::json!({
            "data": { "result": fee_bearing_result() },
            "error": "some future non-fatal warning",
        });
        assert_eq!(
            simulation_error(&odd_but_fee_bearing),
            SimulationOutcome::Benign("some future non-fatal warning".to_string()),
        );

        // Real failure: the exact body a governance createNodeProposal against
        // a fail-allocator contract returned on testnet — no fee fields,
        // ResultCode 57, code "bad_request".
        let panicked = serde_json::json!({
            "data": { "result": { "RawData": {}, "ResultCode": 57 }, "txHash": "" },
            "error": "validation error: invalid argument: VMUserError - (panic occurred)",
            "code": "bad_request",
        });
        match simulation_error(&panicked) {
            SimulationOutcome::Failed(msg) => assert!(msg.contains("panic occurred"), "{msg}"),
            other => panic!("expected Failed, got {other:?}"),
        }

        // No fee estimate and no error string → Failed, surfacing the code.
        let no_fees_no_err = serde_json::json!({
            "data": { "result": { "RawData": {} } },
            "code": "bad_request",
        });
        match simulation_error(&no_fees_no_err) {
            SimulationOutcome::Failed(msg) => assert!(msg.contains("bad_request"), "{msg}"),
            other => panic!("expected Failed, got {other:?}"),
        }

        // Fees serialised as strings are still recognised.
        let string_fees = serde_json::json!({
            "data": { "result": { "RawData": { "KAppFee": "2000000", "BandwidthFee": "394" } } },
            "error": "nonsense",
        });
        assert_eq!(
            simulation_error(&string_fees),
            SimulationOutcome::Benign("nonsense".to_string()),
        );

        // A pathologically long error is truncated before it reaches a log
        // line or the admin HTTP response (N1).
        let long = "x".repeat(4000);
        let huge_err = serde_json::json!({
            "data": { "result": { "RawData": {} } },
            "error": long,
        });
        match simulation_error(&huge_err) {
            SimulationOutcome::Failed(msg) => assert!(msg.len() <= 500, "len {}", msg.len()),
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    #[test]
    fn test_encode_u64_hex() {
        assert_eq!(encode_u64_hex(0), "00");
        assert_eq!(encode_u64_hex(1), "01");           // padded to even
        assert_eq!(encode_u64_hex(1000), "03e8");      // padded to even
        assert_eq!(encode_u64_hex(258), "0102");       // padded to even
        assert_eq!(encode_u64_hex(256), "0100");       // already even
        assert_eq!(encode_u64_hex(0xFF), "ff");        // already even
        assert_eq!(encode_u64_hex(0xABCD), "abcd");    // already even
    }

    #[test]
    fn test_encode_u32_hex() {
        assert_eq!(encode_u32_hex(0), "00");
        assert_eq!(encode_u32_hex(1), "01");           // padded to even
        assert_eq!(encode_u32_hex(20), "14");          // already even
        assert_eq!(encode_u32_hex(11), "0b");          // padded to even
    }

    #[test]
    fn test_build_sc_call_data() {
        let signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
        let klever = KleverConfig::default();
        let config = AnchoringConfig::default();
        let storage_dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(storage_dir.path()).unwrap();
        let anchorer = StateAnchorer::new(
            klever,
            config,
            storage,
            signing_key,
            "TestNode123".to_string(),
            std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0)),
            std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            None, // alert_event_tx — tests don't need the alert channel
            std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)), // klever_health
        )
        .unwrap();

        let data = anchorer.build_sc_call_data(
            1000,
            "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
            258,
            20,
            11,
        );

        assert!(data.starts_with("anchorState@"));
        let parts: Vec<&str> = data.split('@').collect();
        assert_eq!(parts.len(), 7); // 6 args + function name
        assert_eq!(parts[0], "anchorState");
        assert_eq!(parts[1], "03e8"); // block_height 1000 (padded to even)
        // state_root is double-hex-encoded (hex of the ASCII hex string)
        assert_eq!(parts[2], hex::encode("abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890".as_bytes()));
        assert_eq!(parts[3], "0102"); // message_count 258 (padded to even)
        assert_eq!(parts[4], "14");   // channel_count 20 (already even)
        assert_eq!(parts[5], "0b");   // user_count 11 (padded to even)
        assert_eq!(parts[6], hex::encode("TestNode123".as_bytes()));
    }
}

#[cfg(test)]
mod pick_anchor_height_tests {
    use super::*;

    const D: u64 = crate::chain::sc_views::TRUST_BOUNDARY_BLOCKS * 10;

    #[test]
    fn newest_sealed_height_when_no_daily_boundary_is_pending() {
        assert_eq!(pick_anchor_height(&[D + 900, D + 1_800], D), Some(D + 1_800));
        assert_eq!(pick_anchor_height(&[D, D + 900], D + 900), None);
    }

    #[test]
    fn a_pending_daily_boundary_goes_first() {
        // Restart/retry: both D and D + 900 are sealed and unsubmitted.
        assert_eq!(pick_anchor_height(&[D - 900, D, D + 900], D - 900), Some(D));
        // Then the newest one.
        assert_eq!(pick_anchor_height(&[D - 900, D, D + 900], D), Some(D + 900));
    }
}
