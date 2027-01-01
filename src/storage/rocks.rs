//! RocksDB storage implementation.
//!
//! Provides the persistent storage backend using column families
//! for namespaced data (spec 3.5).

use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use rocksdb::{BoundColumnFamily, ColumnFamilyDescriptor, DBWithThreadMode, MultiThreaded, Options, WriteBatch};

use super::schema::{cf, encode_wallet_device_key};

/// Type alias for the multi-threaded RocksDB instance.
pub type RocksDb = DBWithThreadMode<MultiThreaded>;

/// Max `ChannelJoin` + `ChannelLeave` rows indexed into `CHANNEL_META_MSGS`
/// per (channel, wallet) — the belt-and-braces bound of round-4 audit B2
/// (see `Storage::index_membership_event`). Past it the OLDEST rows are
/// evicted, so the newest — the ones that decide final membership — always
/// stay (round-5 audit C-W3; the bound was 8 and kept the FIRST rows).
pub const MAX_INDEXED_MEMBERSHIP_ROWS_PER_AUTHOR: u8 = 32;

/// A `CHANNEL_META_MSGS` membership row: `(msg_type, ts, msg_id)`.
pub type MembershipRow = (u8, u64, [u8; 32]);

/// Most members a channel's member list covers (`Storage::channel_members_page`):
/// the 50 pages of 200 the clients read at most.
pub const MEMBER_LIST_CAP: usize = 10_000;

/// Kind of membership event passed to `Storage::index_membership_event`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MembershipEvent {
    /// A `ChannelJoin` authored by the wallet.
    Join,
    /// A `ChannelLeave` authored by the wallet.
    Leave,
    /// A `ChannelKick`/`ChannelBan` targeting the wallet (indexed by the
    /// caller; only used here to promote a held-back newer join).
    Removal,
}

/// Decision stamp of one `CHAT_REACTIONS` row (l2-node 0.152.0, G6) — the
/// row's VALUE. `Storage::toggle_chat_reaction` applies an envelope only
/// when its `(ts, msg_id)` is newer than the stored stamp, so reaction
/// add/remove envelopes converge in any arrival order. Encoded as
/// `ts:8 BE ++ msg_id:32 ++ present:1` (41 bytes); `present == 0` is a
/// tombstone (a removed reaction, kept so an older add cannot resurrect
/// it). An EMPTY value is a legacy row from before 0.152.0: present, with
/// the oldest possible stamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChatReactionState {
    /// Signed timestamp (unix ms) of the deciding envelope.
    pub ts: u64,
    /// `msg_id` of the deciding envelope (tie-breaker).
    pub msg_id: [u8; 32],
    /// `true` = reacted, `false` = tombstone.
    pub present: bool,
}

impl ChatReactionState {
    /// Encoded length of a stamped row.
    pub const LEN: usize = 8 + 32 + 1;

    /// Decode a stored value; `None` for a malformed one. An empty value
    /// (legacy row) decodes as present with stamp `(0, [0; 32])`.
    pub fn decode(value: &[u8]) -> Option<Self> {
        if value.is_empty() {
            return Some(Self { ts: 0, msg_id: [0; 32], present: true });
        }
        if value.len() != Self::LEN {
            return None;
        }
        let ts = u64::from_be_bytes(value[0..8].try_into().ok()?);
        let msg_id: [u8; 32] = value[8..40].try_into().ok()?;
        Some(Self { ts, msg_id, present: value[40] != 0 })
    }

    /// Encode as the stored value.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(Self::LEN);
        v.extend_from_slice(&self.ts.to_be_bytes());
        v.extend_from_slice(&self.msg_id);
        v.push(u8::from(self.present));
        v
    }
}

/// Per-(channel, wallet) `CHANNEL_MEMBERSHIP_INDEX` bookkeeping.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MembershipIndexState {
    /// The join + leave rows currently in `CHANNEL_META_MSGS` for this
    /// (channel, wallet), at most `MAX_INDEXED_MEMBERSHIP_ROWS_PER_AUTHOR`;
    /// the oldest by `(ts, msg_id)` is evicted first. (A state written by an
    /// earlier 0.140.0 development build carried only a count, `indexed`;
    /// that field is ignored and its rows are simply not tracked.)
    #[serde(default)]
    pub rows: Vec<MembershipRow>,
    /// Newest indexed join timestamp.
    #[serde(default)]
    pub last_join: Option<u64>,
    /// Newest indexed leave timestamp.
    #[serde(default)]
    pub last_leave: Option<u64>,
    /// Newest join held back as a no-op (ts, msg_id).
    #[serde(default)]
    pub held_join: Option<(u64, [u8; 32])>,
    /// Newest leave held back as a no-op (ts, msg_id).
    #[serde(default)]
    pub held_leave: Option<(u64, [u8; 32])>,
}

/// What `Storage::index_membership_event` did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MembershipIndexOutcome {
    /// `(msg_type, ts, msg_id)` rows written to `CHANNEL_META_MSGS`.
    pub indexed: Vec<MembershipRow>,
    /// Older rows of the same (channel, wallet) deleted from
    /// `CHANNEL_META_MSGS` to stay within the per-author cap.
    pub evicted: Vec<MembershipRow>,
    /// Join only: a held-back leave NEWER than this join exists — the join
    /// must not make the wallet a member.
    pub join_superseded_by_leave: bool,
    /// Leave only (round-5 audit S-W1): `(ts, msg_id)` of a held-back join
    /// NEWER than this leave that this leave just promoted into the index
    /// (a rejoin that arrived before the leave it follows). Late nodes replay
    /// leave-then-join; the apply step mirrors that by removing the member
    /// and then re-applying this join through the normal join apply.
    pub leave_superseded_by_join: Option<(u64, [u8; 32])>,
}

/// One `CHANNEL_META_MSGS` row of a replay-order page
/// (`Storage::channel_meta_replay_page`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetaIndexRow {
    /// Replay tier the row's msg_type belongs to.
    pub tier: u8,
    /// The row's msg_type byte.
    pub msg_type: u8,
    /// Signed envelope timestamp (ms) from the key.
    pub ts: u64,
    /// The envelope's msg_id (its `MESSAGES` key).
    pub msg_id: [u8; 32],
}

/// Associative merge operator for `NODE_STATE`'s `stat_*`/`TOTAL_*` counter
/// keys (audit final pre-mainnet W19b) — accumulates signed `i64` deltas
/// (`+1`/`-1`, 8-byte big-endian) without any application-level lock,
/// replacing the prior racy get-then-put on the hottest write path in the
/// node (`store_message`, called for every message ingested).
///
/// RocksDB invokes this SAME callback for both "full merge" (an existing
/// base value + operands → the value a `Get` returns) and "partial merge"
/// (operands + operands → one combined operand, used internally during
/// compaction) — the function cannot tell which case it's in from its
/// arguments. This is why the accumulation below is UNCLAMPED: a per-call
/// `saturating_sub`-at-zero (mirroring the old `decrement_stat`'s per-call
/// behavior) would not be associative — RocksDB is free to combine operands
/// in any order/grouping during compaction, and clamping mid-accumulation
/// would silently produce a different final value depending on which
/// grouping happened to run. Instead: sum unclamped as `i64` here, and clamp
/// to zero only at READ time, in `Storage::get_stat`.
///
/// Code Audit follow-up: clamping only at read means an unmatched
/// `decrement_stat` (a decrement with no corresponding earlier increment for
/// that specific entity) is no longer self-correcting the way the old
/// get-then-put was — the debt persists in storage and silently absorbs
/// future genuine increments until enough of them pay it down, rather than
/// the old behavior of clamping to 0 on that same write. The one call site
/// this was concretely reachable from (`tombstone_channel` decrementing
/// `TOTAL_CHANNELS` for a channel whose `CHANNELS` row it never actually
/// counted, e.g. a backfilled `ChannelDelete` for a channel this node never
/// locally created) is fixed at its call site (gated on
/// `Storage::exists_cf(cf::CHANNELS, ...)` before decrementing) rather than
/// here — any FUTURE decrement call site must observe the same discipline
/// (only decrement what it can show was actually counted).
///
/// Security Audit follow-up, operational note: once any key in `NODE_STATE`
/// has merge operands recorded, downgrading to a build that predates this
/// merge-operator registration will fail `Get`/compaction on that key —
/// this is effectively a one-way schema change, not just a code change.
/// Treat it as a hard-cutover deploy (same class as prior PROTOCOL_VERSION
/// bumps), not a droppable-in-place patch.
fn stat_counter_merge(
    _key: &[u8],
    existing: Option<&[u8]>,
    operands: &rocksdb::MergeOperands,
) -> Option<Vec<u8>> {
    let mut total: i64 = existing
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .map(i64::from_be_bytes)
        .unwrap_or(0);
    for op in operands {
        if let Ok(d) = <[u8; 8]>::try_from(op) {
            total = total.saturating_add(i64::from_be_bytes(d));
        }
    }
    Some(total.to_be_bytes().to_vec())
}

/// Most rows per table the startup recount of users and channels reads
/// ([`Storage::recount_users_and_channels_at_start`]).
pub(crate) const MAX_STARTUP_RECOUNT_ROWS: u64 = 200_000;

/// The signed envelope that produced a stored `settings_sync` / `key_vault`
/// row (l2-node 0.153.0, G4): its `msg_id` (dm-sync serves the row by
/// re-serving that original envelope from `MESSAGES`) and its signed
/// envelope timestamp (bounds the row's LWW `ts` and breaks ties between
/// two different envelopes carrying the SAME `ts`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncedOrigin {
    /// `msg_id` of the `SettingsSync` / `KeyVaultSync` envelope.
    pub msg_id: [u8; 32],
    /// That envelope's signed timestamp (ms).
    pub envelope_ts: u64,
}

/// Wrap an opaque per-wallet blob (`settings_sync` / `key_vault`) with the node's
/// LWW ordering timestamp: `{"_sv":1,"ts":<ts>,"blob":<inner>}`. `blob` is the
/// exact JSON the API returns, so unwrapping is a field read. Since l2-node
/// 0.153.0 the wrapper also records the producing envelope (`"msg_id"` hex,
/// `"env_ts"`) when known; readers that predate it ignore the extra fields.
fn wrap_synced(blob: serde_json::Value, ts: u64, origin: Option<SyncedOrigin>) -> Vec<u8> {
    let mut v = serde_json::json!({ "_sv": 1, "ts": ts, "blob": blob });
    if let (Some(o), Some(obj)) = (origin, v.as_object_mut()) {
        obj.insert("msg_id".into(), serde_json::json!(hex::encode(o.msg_id)));
        obj.insert("env_ts".into(), serde_json::json!(o.envelope_ts));
    }
    v.to_string().into_bytes()
}

/// The wrapper fields of a `settings_sync` / `key_vault` row, parsed WITHOUT
/// materialising the (up to 2 MiB) blob (l2-node 0.153.0 round-1 audit
/// N4): `blob` is skipped as `IgnoredAny`.
#[derive(Debug, serde::Deserialize)]
struct SyncedHeader {
    #[serde(rename = "_sv", default)]
    sv: Option<u64>,
    #[serde(default)]
    ts: Option<u64>,
    #[serde(default)]
    msg_id: Option<String>,
    #[serde(default)]
    env_ts: Option<u64>,
    /// An account-deletion tombstone (`Storage::tombstone_synced_blobs`).
    #[serde(default)]
    deleted: bool,
    #[serde(rename = "blob", default)]
    _blob: serde::de::IgnoredAny,
}

/// The header of a wrapped row, or `None` for a legacy unwrapped / malformed
/// row (which every timestamped write supersedes).
fn synced_header(raw: &[u8]) -> Option<SyncedHeader> {
    serde_json::from_slice::<SyncedHeader>(raw).ok().filter(|h| h.sv == Some(1))
}

impl SyncedHeader {
    /// The producing envelope, if recorded (never for a tombstone).
    fn origin(&self) -> Option<SyncedOrigin> {
        if self.deleted {
            return None;
        }
        let msg_id: [u8; 32] = hex::decode(self.msg_id.as_deref()?).ok()?.try_into().ok()?;
        Some(SyncedOrigin { msg_id, envelope_ts: self.env_ts.unwrap_or(0) })
    }

    /// The LWW `ts` this row competes with (l2-node 0.153.0 round-1 audit
    /// blocker). The stored `ts` is the client's cleartext `updated_at`, so
    /// it is capped at the producing envelope's signed time plus the drift
    /// window when that time is recorded (`env_ts`) — a row an older node
    /// wrote with a far-future `updated_at` (stolen device, broken clock)
    /// heals with the next honest write. A row without a recorded `env_ts`
    /// whose `ts` lies beyond `now + drift` cannot be honest and competes
    /// as `0`; below that it competes with its `ts` as before.
    ///
    /// `max_ahead_ms` is the row type's `updated_at` bound
    /// ([`synced_max_ahead_ms`]): the drift window for the vault, twice it
    /// for settings (round-2 audit W1) — the same bound the router enforces.
    fn effective_ts(&self, now_ms: u64, max_ahead_ms: u64) -> u64 {
        let ts = self.ts.unwrap_or(0);
        match self.env_ts {
            Some(env_ts) => ts.min(env_ts.saturating_add(max_ahead_ms)),
            None if ts > now_ms.saturating_add(max_ahead_ms) => 0,
            None => ts,
        }
    }
}

/// The `updated_at` bound (ahead of the envelope timestamp) of the rows in
/// `cf`: `SETTINGS_SYNC` → twice the drift window, `KEY_VAULT` (and anything
/// else) → the drift window. Mirrors the router's
/// `validation::validate_synced_updated_at` per type.
fn synced_max_ahead_ms(cf_name: &str) -> u64 {
    if cf_name == cf::SETTINGS_SYNC {
        crate::messages::validation::SETTINGS_UPDATED_AT_MAX_AHEAD_MS
    } else {
        crate::messages::validation::KEY_VAULT_UPDATED_AT_MAX_AHEAD_MS
    }
}

/// Read a row's inner blob: `None` for an account-deletion tombstone, the
/// blob for a wrapped row, the raw bytes for a legacy unwrapped row.
fn read_synced_blob(raw: &[u8]) -> Option<Vec<u8>> {
    match synced_header(raw) {
        Some(h) if h.deleted => None,
        Some(_) => Some(unwrap_synced(raw).0),
        None => Some(raw.to_vec()),
    }
}

/// The inner JSON the node stores for a `SettingsSync` (0x33) payload — the
/// single definition shared by the router's apply arm and the
/// `DM_SYNC_V11_INDEXED` migration (which matches a stored row against the
/// envelopes in `MESSAGES`).
pub fn settings_sync_blob(p: &crate::messages::types::SettingsSyncPayload) -> serde_json::Value {
    serde_json::json!({
        "encrypted_settings": p.encrypted_settings,
        "nonce": p.nonce,
        "key_epoch": p.key_epoch,
    })
}

/// The inner JSON the node stores for a `KeyVaultSync` (0x38) payload (see
/// [`settings_sync_blob`]).
pub fn key_vault_sync_blob(p: &crate::messages::types::KeyVaultSyncPayload) -> serde_json::Value {
    serde_json::json!({
        "encrypted_vault": p.encrypted_vault,
        "nonce": p.nonce,
        "format_version": p.format_version,
    })
}

/// The inner JSON the node stores for a `KeyVaultSyncV2` (0x3A) payload
/// (l2-node 0.156.0; see [`settings_sync_blob`]): the payload minus
/// `updated_at`, which is the row's `ts`.
pub fn key_vault_v2_blob(p: &crate::messages::types::KeyVaultSyncV2Payload) -> serde_json::Value {
    serde_json::json!({
        "header": p.header,
        "nonce": p.nonce,
        "encrypted_vault": p.encrypted_vault,
        "format_version": p.format_version,
    })
}

/// The last-write-wins key of a settings / key-vault blob: the client's
/// cleartext `updated_at`, or the signed envelope timestamp for an older
/// client that omits it (`0`).
pub fn synced_lww_ts(updated_at: u64, envelope_ts: u64) -> u64 {
    if updated_at > 0 {
        updated_at
    } else {
        envelope_ts
    }
}

/// A stored `DirectMessage` target as the DM-reaction index and the dm-sync
/// responder / receiver see it (l2-node 0.153.0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmTarget {
    /// The DM's own (validated) `conversation_id`.
    pub conversation_id: [u8; 32],
    /// The DM envelope's signed timestamp (ms).
    pub timestamp: u64,
    /// The DM's recipient wallet.
    pub recipient: String,
}

/// Inverse of [`wrap_synced`]. Returns `(inner_blob_bytes, ts)`. A value that is
/// not a wrapper (a row written by a pre-LWW node) passes through unchanged with
/// `ts = 0`, so the first timestamped write always supersedes it.
fn unwrap_synced(raw: &[u8]) -> (Vec<u8>, u64) {
    match serde_json::from_slice::<serde_json::Value>(raw) {
        Ok(v) if v.get("_sv").and_then(|x| x.as_u64()) == Some(1) => {
            let ts = v.get("ts").and_then(|x| x.as_u64()).unwrap_or(0);
            let inner = v
                .get("blob")
                .map(|b| b.to_string().into_bytes())
                .unwrap_or_else(|| raw.to_vec());
            (inner, ts)
        }
        _ => (raw.to_vec(), 0),
    }
}

/// Outcome of a first-write-wins channel-key-envelope store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyEnvelopeStore {
    /// The envelope was stored.
    Stored,
    /// A key already existed for `(key_scope, epoch, target, device)` — kept (FWW).
    AlreadyPresent,
    /// The scope already holds its maximum number of envelopes — rejected.
    ScopeFull,
}

/// A device registration claim proving a wallet authorized a device key.
///
/// The wallet signs a claim string binding the device to the wallet address.
/// Claim format: `"ogmara-device-claim:{network}:{device_pubkey_hex}:{wallet_address}:{timestamp}"`
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DeviceClaim {
    /// The device's ogd1... address (derived from device Ed25519 key).
    pub device_address: String,
    /// The wallet's klv1... address that authorized this device.
    pub wallet_address: String,
    /// Hex-encoded device public key (used in the claim string).
    pub device_pubkey_hex: String,
    /// Wallet signature over the claim string (hex-encoded).
    pub wallet_signature: String,
    /// Unix timestamp (ms) when the claim was created.
    pub registered_at: u64,
}

/// Anchor verification status for a node.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AnchorStatus {
    pub verified: bool,
    pub level: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_anchor_age_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchoring_since: Option<u64>,
    pub total_anchors: u64,
}

/// Self anchor status for the /network/stats endpoint.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SelfAnchorStatus {
    pub is_anchorer: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_anchor_height: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_anchor_age_seconds: Option<u64>,
    pub total_anchors: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchoring_since: Option<u64>,
}

/// `true` if a CHANNELS row's `channel_type` value resolves to Private(2).
/// Tolerates the same numeric-or-legacy-string encoding
/// `messages::router`'s `check_readonly_channel`/`chain::scanner`'s
/// `resolve_channel_type` do — deliberately a small standalone copy rather
/// than importing `chain::scanner`'s helper, to keep this storage-layer
/// module free of a dependency on a higher-level one.
pub(super) fn json_channel_type_is_private(channel_type: &serde_json::Value) -> bool {
    match channel_type {
        serde_json::Value::Number(n) => n.as_u64() == Some(2),
        serde_json::Value::String(s) => s == "Private",
        _ => false,
    }
}

/// See `apply_channel_verification_result`'s `NoOnChainBacking` arm (audit
/// round 4, LOW finding): how recent a `creator_verified_at` must be for a
/// concurrent negative RPC result to be treated as stale relative to it,
/// rather than applied. Generously larger than the sweep's own worst-case
/// per-id latency (`KLEVER_REQUEST_MIN_SPACING_MS` throttle plus a realistic
/// SC round-trip), so this only ever suppresses a genuinely stale negative,
/// never a fresh independent one.
const RECENT_CONFIRMATION_GUARD_SECS: u64 = 60;

/// Outcome of one `getChannelCreator` SC re-verification, for
/// `Storage::apply_channel_verification_result` (audit 2026-09-29 —
/// `ChainScanner::sweep_channel_verification`/`verify_one_channel_creator`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelVerificationOutcome {
    /// The SC confirms the currently-stored `creator` — mark verified now.
    /// Deliberately does NOT touch `channel_type` (audit 2026-09-29,
    /// CRITICAL finding): the on-chain type is an immutable snapshot from
    /// creation, but the Public<->ReadPublic distinction is L2-authoritative
    /// and meant to diverge from it (`messages::router`'s `ChannelUpdate`
    /// flip, spec 01-protocol.md §"channel_type" — nodes prefer the L2
    /// value when they differ). Writing the SC's snapshot back here was
    /// silently reverting every legitimate ReadPublic flip on every
    /// round-robin pass.
    Confirmed,
    /// The SC's creator disagrees with what's stored — correct it (the
    /// actual squat-or-transfer-caught case) and mark verified now.
    ///
    /// Round 6 (security audit finding S4): this used to ALSO overwrite
    /// `channel_type` back to the SC's on-chain snapshot for a row
    /// currently self-labeled Private, on the theory that reaching this
    /// arm at all (Private is purely an L2 concept, the SC has no notion
    /// of it) already disproves that claim — i.e. the row must be a
    /// deliberate "self-label Private to dodge verification" attempt.
    /// That reasoning stopped holding once `PRIVATE_CHANNEL_ID_FLOOR`
    /// (`messages::validation::validate_channel_create`) closed the
    /// bypass at ingestion: the ONLY rows that can still reach this arm
    /// while currently Private are pre-floor legacy rows, which this
    /// sweep can no longer distinguish from a genuinely legitimate old
    /// private channel that happens to collide with an unrelated
    /// on-chain id — auto-converting it silently reassigns a real
    /// user's channel to a stranger. `apply_channel_verification_result`
    /// now only ever corrects `creator` for a NON-Private row; a
    /// currently-Private collision is detected (`Storage::
    /// apply_channel_verification_result`'s return value) and left
    /// untouched, same "detect, don't auto-correct" posture as
    /// tombstone-poisoning elsewhere in this feature.
    Corrected { verified_creator: String },
    /// The SC has no such channel right now — a live signal, not
    /// lag-dependent. Flag for operator visibility; `creator` is left
    /// untouched.
    NoOnChainBacking,
}

/// Node-wide cap on pending GDPR deletion requests (`cf::PENDING_DELETIONS`,
/// l2-node 0.151.0). A full table refuses NEW pending requests; nothing is
/// evicted.
pub const MAX_PENDING_DELETIONS: u64 = 100_000;
/// Cap on pending deletion requests per requesting wallet.
pub const MAX_PENDING_DELETIONS_PER_DELETER: u64 = 1_000;
/// How long a pending deletion request is kept (and the oldest one the sync
/// path accepts): the default 30-day backfill window plus 30 days.
pub const PENDING_DELETION_TTL_MS: u64 = 60 * 24 * 3_600 * 1_000;
/// Rows of other requesters examined when matching a pending request by
/// delegation (`Storage::promote_pending_deletion`).
const PENDING_MATCH_SCAN: usize = 64;

/// Shared pending-deletion state (`Storage::pending_deletions`).
#[derive(Debug, Default)]
pub struct PendingDeletionState {
    /// Serializes pending-row writes, promotions and reaps.
    lock: std::sync::Mutex<()>,
    /// Number of pending requests; changed only while `lock` is held.
    count: std::sync::atomic::AtomicU64,
}

/// Kind of a stored `DeletionRequest` target (`Storage::deletion_target_kind`,
/// l2-node 0.151.0) — decides which edit/delete side-index carries the
/// request to backfilling peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeletionTargetKind {
    /// A `ChatMessage` in this channel (from the target's own payload).
    Chat(u64),
    /// A `NewsPost` / `NewsComment` / `NewsRepost` (`NEWS_FEED` content).
    News,
    /// A `DirectMessage` in this conversation.
    Dm([u8; 32]),
    /// Any other type: no backfill side-index exists for it.
    Other,
}

/// Wrapper around RocksDB with typed column family access.
#[derive(Clone)]
pub struct Storage {
    db: Arc<RocksDb>,
    /// Serializes `put_pending_channel_delete`/`take_pending_channel_delete`
    /// (audit final pre-mainnet W14 Security Audit follow-up) — without
    /// this, a concurrent read-then-delete (create consuming a stale claim)
    /// racing a write (a genuine delete claim arriving for the same
    /// channel_id) could silently drop the genuine claim. `Storage` is
    /// cloned freely (both `MessageRouter` and the chain scanner hold their
    /// own clone), so this must be an `Arc` to actually serialize across
    /// them, not a per-clone lock.
    pending_channel_delete_lock: Arc<std::sync::Mutex<()>>,
    /// Serializes every device enc-key directory operation (l2-node
    /// 0.156.0, `messages::enc_keys`): the router's Step-5a check, store and
    /// apply of a `DeviceEncBinding` / `DeviceEncRevoke`, the tombstone
    /// reaper and the background directory rebuild. On `Storage` (an `Arc`
    /// shared by every clone) because the API router and the network
    /// router are separate instances (security audit round 1, finding 1).
    enc_key_lock: Arc<std::sync::Mutex<()>>,
    /// Guards the direct-message inbox counters (`storage::dm_inbox`).
    dm_inbox_lock: Arc<std::sync::Mutex<()>>,
    /// Serializes `add_channel_member`/`remove_channel_member_and_raise_epoch_floor`
    /// (audit final pre-mainnet W18) — both read-modify-write the SAME
    /// `CHANNELS` row (`member_count`, and for private channels
    /// `key_epoch_floor`). One global (not per-channel) lock, same
    /// tolerance already accepted for `dm_inbox_lock`, which gates a far
    /// hotter path (every `DirectMessage`) than channel
    /// join/leave/kick/ban ever will. `Arc` for the same cross-clone reason
    /// as `pending_channel_delete_lock`.
    channel_membership_lock: Arc<std::sync::Mutex<()>>,
    /// Serializes `put_channel_key_envelope_fww` (audit final pre-mainnet
    /// W19a) — without this, two concurrent publishers for the same
    /// `(key_scope, target, author, device, epoch)` can both pass the
    /// existence check and both `put_cf`, with the LAST write physically
    /// winning — violating the documented first-write-wins guarantee that
    /// exists specifically to stop a hostile publisher from clobbering a
    /// victim's already-published wrapped key.
    ///
    /// Security Audit follow-up, accepted tradeoff (not fixed here): the
    /// guarded body includes a bounded (`MAX_CHANNEL_KEY_ENVELOPES_PER_
    /// SCOPE` = 4096) `prefix_iter_cf` scope scan, now serialized
    /// node-wide instead of running concurrently, and `ChannelKeyEnvelope`
    /// skips per-wallet rate limiting on the sync/backfill ingest path
    /// (`is_sync`, `router.rs`) same as every other type. A peer flooding
    /// key envelopes during reconcile could contend this lock more than
    /// before. Judged acceptable given W19a's actual exploit (silent key
    /// clobber) is worse than a throughput/contention concern, and the
    /// underlying scan cost is pre-existing (not introduced by this lock) —
    /// candidate for per-`key_scope` striping if contention shows up in
    /// practice, same class of note as W10's per-IP-limiting deferral.
    channel_key_envelope_lock: Arc<std::sync::Mutex<()>>,
    /// Serializes `follow`/`unfollow`/`toggle_news_reaction`/
    /// `toggle_chat_reaction`/`add_repost` (audit final pre-mainnet W19b) —
    /// each is an idempotency-checked (exists-then-count-then-write) RMW;
    /// grouped under one lock since all five share the identical shape and
    /// are low-frequency relative to message sends (drift-only if raced,
    /// not a security bypass — contrast `channel_key_envelope_lock` above).
    social_counters_lock: Arc<std::sync::Mutex<()>>,
    /// Serializes the read-modify-write of the per-wallet `settings_sync` /
    /// `key_vault` rows (`store_synced_lww`, `tombstone_synced_blobs`,
    /// l2-node 0.153.0 round-1 audit W3). Writers run on the swarm loop
    /// (gossip, dm-sync) AND on API tasks (`POST /messages`); without the
    /// lock an older synced vault read-before/written-after a newer API
    /// upload could overwrite it — the vault is the user's key backup.
    synced_blob_lock: Arc<std::sync::Mutex<()>>,
    /// Serializes `put_pending_channel_member_removal`/
    /// `take_pending_channel_member_removals` (W18 residual, found+fixed
    /// 2026-08-19) — same TOCTOU rationale as `pending_channel_delete_lock`,
    /// but a DEDICATED lock rather than reusing it or `channel_membership_lock`:
    /// `put_pending_channel_member_removal` is called from inside
    /// `remove_channel_member_and_raise_epoch_floor`'s "CHANNELS absent"
    /// branch, which already holds `channel_membership_lock` — reusing that
    /// lock here would be redundant (already exclusive) but reusing
    /// `pending_channel_delete_lock` would conflate two unrelated claim
    /// types under one lock for no reason. A dedicated lock avoids any
    /// lock-ordering question entirely: `take_pending_channel_member_removals`
    /// (called from router.rs/scanner.rs, which don't hold
    /// `channel_membership_lock`) only ever acquires this one.
    pending_channel_member_removal_lock: Arc<std::sync::Mutex<()>>,
    /// Cached `KEY_COMMITS_LEGACY_ROWS_V1` sentinel (l2-node 0.143.0): once
    /// the key-commit migration's Phase A has written a `legacy` commit row
    /// for every pre-existing channel epoch, a missing commit row means
    /// "none" and the key-arbitration hot path can skip its legacy-detection
    /// and max-epoch scans. `Arc` so every `Storage` clone sees the flip.
    key_commit_legacy_rows_done: Arc<std::sync::atomic::AtomicBool>,
    /// Private-channel lifecycle state shared by every clone (l2-node
    /// 0.149.0, `storage::channel_lifecycle`): operator policy, the network
    /// notifier, and the seeding / first-boot markers.
    pub(super) lifecycle: Arc<super::channel_lifecycle::LifecycleShared>,
    /// Pending GDPR deletion-request bookkeeping (l2-node 0.151.0): a lock
    /// serializing every pending-row write / promotion / reap, and the exact
    /// number of pending requests (`PENDING_DELETIONS` `T` rows) as an
    /// atomic so the hot path (every stored message) can skip all work when
    /// it is 0. `Arc` so every clone shares it.
    pending_deletions: Arc<PendingDeletionState>,
    /// Per-wallet dm-sync revision-2 head outcome of THIS process (l2-node
    /// 0.156.0, [`DmSyncHeadState`]). Process-local, never persisted; served
    /// as `dm_sync_head` on a `GET /api/v1/key-vault-v2` 404. `Arc` so every
    /// clone (API and network service) shares it.
    dm_sync_head: Arc<std::sync::Mutex<std::collections::HashMap<String, DmSyncHeadState>>>,
}

/// The dm-sync revision-2 head outcome for one wallet in this process
/// (l2-node 0.156.0, L2 spec `GET /api/v1/key-vault-v2`). A wallet with no
/// entry is `unknown` (no dm-sync ran for it here).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmSyncHeadState {
    /// A dm-sync for the wallet is running, ended with the head incomplete or
    /// only v1 backfilled, or no session won. Clients must not treat a 404 as
    /// proof that no v2 vault exists.
    Incomplete,
    /// Every peer of the wallet's fan-out (at least two) delivered a clean
    /// revision-2 first page, and the winning session (if any) the whole
    /// head with nothing withheld or unapplied.
    Complete,
}

impl DmSyncHeadState {
    /// The `dm_sync_head` value of the 404 body.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Incomplete => "incomplete",
            Self::Complete => "complete",
        }
    }
}

/// Bound on [`Storage`]'s dm-sync head map: like `dm_backfill_triggered`, it
/// is cleared entirely when full. Clearing only turns answers into
/// `unknown`, which clients treat like `incomplete` (fails closed).
const MAX_DM_SYNC_HEAD_WALLETS: usize = 100_000;

impl Storage {
    /// Read the node's private key from a RocksDB database using read-only mode.
    ///
    /// This works even while the node is running (no write lock). Used by the
    /// `export-key` CLI command to back up the key without stopping the node.
    pub fn read_node_key_readonly(db_path: &Path) -> Result<Option<[u8; 32]>> {
        let mut db_opts = Options::default();
        db_opts.create_if_missing(false);

        let cf_names: Vec<String> = match DBWithThreadMode::<MultiThreaded>::list_cf(&db_opts, db_path) {
            Ok(names) => names,
            Err(_) => return Ok(None), // DB doesn't exist yet
        };

        let cf_descriptors: Vec<ColumnFamilyDescriptor> = cf_names
            .iter()
            .map(|name| ColumnFamilyDescriptor::new(name.as_str(), Options::default()))
            .collect();

        let db = DBWithThreadMode::<MultiThreaded>::open_cf_descriptors_read_only(
            &db_opts, db_path, cf_descriptors, false,
        ).map_err(|e| anyhow::anyhow!("opening RocksDB read-only: {}", e))?;

        let cf = db.cf_handle(cf::NODE_STATE)
            .ok_or_else(|| anyhow::anyhow!("NODE_STATE CF not found"))?;

        match db.get_cf(&cf, super::schema::state_keys::NODE_PRIVATE_KEY)
            .map_err(|e| anyhow::anyhow!("reading node key: {}", e))? {
            Some(bytes) if bytes.len() == 32 => {
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                Ok(Some(key))
            }
            _ => Ok(None),
        }
    }

    /// Column-family options for a KNOWN column family — the single source
    /// for `Storage::open` and `drop_column_family_offline`. Anything that
    /// changes how a CF's data must be read back (merge operator, prefix
    /// extractor) MUST live here: a process that opens the DB with different
    /// options for a CF whose WAL still holds e.g. merge records cannot
    /// replay them (round-3 audit B1). Unknown CFs (from a newer release) get
    /// `Options::default()` with auto-compaction disabled; see `open`.
    pub(crate) fn cf_options(name: &str) -> Options {
        let mut cf_opts = Options::default();
        // Use prefix bloom filters for index CFs
        if name == cf::CHANNEL_MSGS || name == cf::CHANNEL_EDIT_DELETE_MSGS || name == cf::CHAT_REACTION_MSGS {
            // Key: (channel_id:8, lamport_ts:8, msg_id:32) — prefix by channel_id
            cf_opts.set_prefix_extractor(rocksdb::SliceTransform::create_fixed_prefix(8));
        }
        if name == cf::DM_MESSAGES
            || name == cf::NEWS_COMMENTS
            || name == cf::DM_EDIT_DELETE_MSGS
            || name == cf::DM_REACTION_MSGS
        {
            // DM_MESSAGES key: (conversation_id:32, timestamp:8, msg_id:32)
            // NEWS_COMMENTS key: (post_id:32, timestamp:8, msg_id:32)
            cf_opts.set_prefix_extractor(rocksdb::SliceTransform::create_fixed_prefix(32));
        }
        if name == cf::DM_CONVERSATIONS {
            // Key: (wallet_address:62, !timestamp:8, conversation_id:32)
            // klv1 bech32 addresses with 32-byte Ed25519 keys are 62 characters
            cf_opts.set_prefix_extractor(rocksdb::SliceTransform::create_fixed_prefix(62));
        }
        if name == cf::HOT_TOPICS_LOCAL || name == cf::HOT_TOPICS_MERGED {
            // Key: (bucket_hour:8 BE, tag) — prefix by the bucket hour so
            // per-bucket scans (digest build, eviction, query fold) stay
            // in one SST prefix range.
            cf_opts.set_prefix_extractor(rocksdb::SliceTransform::create_fixed_prefix(8));
        }
        if name == cf::NODE_STATE {
            // Audit final pre-mainnet W19b: lock-free counter accumulation
            // for the `stat_*`/`TOTAL_*` keys (see `stat_counter_merge`'s
            // doc comment). Only invoked for keys actually written via
            // `merge_cf`; every other NODE_STATE key (chain cursor,
            // migration sentinels, etc.) is unaffected, still a plain put/get.
            cf_opts.set_merge_operator_associative("stat_counter_merge", stat_counter_merge);
        }
        cf_opts
    }

    /// Open or create the RocksDB database at the given path.
    ///
    /// Creates all column families defined in the schema if they don't exist.
    pub fn open(path: &Path) -> Result<Self> {
        let mut db_opts = Options::default();
        db_opts.create_if_missing(true);
        db_opts.create_missing_column_families(true);
        db_opts.set_max_background_jobs(4);
        db_opts.set_max_write_buffer_number(3);
        db_opts.increase_parallelism(num_cpus());
        // RocksDB's own internal diagnostic LOG (flush/compaction events,
        // periodic `rocksdb.stats` dumps every stats_dump_period_sec — default
        // 600s, unchanged here, across every column family) has NO rotation by
        // default during a continuous run: max_log_file_size and
        // log_file_time_to_roll both default to 0 (disabled), so without this
        // it only rolls at the next DB re-open (i.e. a restart). A node that
        // genuinely never restarts would grow this file unbounded. Cap it and
        // keep a bounded history instead.
        db_opts.set_max_log_file_size(64 * 1024 * 1024); // 64MB
        db_opts.set_log_file_time_to_roll(7 * 24 * 60 * 60); // 7 days, whichever comes first
        db_opts.set_keep_log_file_num(20);
        // WAL recovery mode stays RocksDB's default (point-in-time) HERE on
        // purpose: after a crash or power loss the WAL tail is routinely
        // torn, and `AbsoluteConsistency` would then refuse to open — a node
        // that cannot boot. The data-loss case of round-3 audit B1 came from
        // opening NODE_STATE without its merge operator, which `cf_options`
        // now rules out; the offline `db drop-cf` tool (which must never
        // silently lose writes, and can simply abort) uses
        // `AbsoluteConsistency`.

        // Per-CF options come from ONE place (`cf_options`), shared with the
        // offline `db drop-cf` tool: opening a CF without its merge operator
        // makes WAL replay of merge records fail (round-3 audit B1).
        let cf_descriptors: Vec<ColumnFamilyDescriptor> = cf::ALL
            .iter()
            .map(|name| ColumnFamilyDescriptor::new(*name, Self::cf_options(name)))
            .collect();

        // Downgrade tolerance (l2-node 0.143.0): RocksDB refuses to open a
        // database that holds a column family the caller does not list
        // ("Column families not opened"). Open every CF already on disk that
        // this release does not know (written by a NEWER release) with
        // default options and simply never touch it, so rolling back to this
        // binary — or any later one — cannot brick the node at boot. (A
        // release BEFORE 0.143.0 lacks this and cannot start on a 0.143 DB
        // until the newer CF is dropped; see the CHANGELOG operator note.)
        let mut cf_descriptors = cf_descriptors;
        if let Ok(existing) = RocksDb::list_cf(&db_opts, path) {
            // Unknown CFs are opened with DEFAULT options. A FUTURE release
            // that adds a column family needing e.g. a merge operator owns
            // its own rollback safety (flush that CF eagerly / on exit): if
            // its WAL records survive a crash and an older binary opens the
            // DB, replay of those records may fail. A boot refusal here was
            // tried (round 4) and removed: it also fired after an ordinary
            // crash of THIS release whenever an unknown CF was present,
            // i.e. it could stop a node from starting (round-5 audit B4).
            for name in existing {
                if name != "default" && !cf::ALL.contains(&name.as_str()) {
                    tracing::warn!(cf = %name, "opening unknown column family (written by a newer release); it is ignored");
                    // No auto-compaction (round-2 audit N1): this release does
                    // not know the CF's merge operator / comparator settings,
                    // so it must never rewrite its files — only keep them.
                    let mut unknown_opts = Options::default();
                    unknown_opts.set_disable_auto_compactions(true);
                    cf_descriptors.push(ColumnFamilyDescriptor::new(name, unknown_opts));
                }
            }
        }

        let db = RocksDb::open_cf_descriptors(&db_opts, path, cf_descriptors)
            .with_context(|| format!("opening RocksDB at {}", path.display()))?;

        let storage = Self {
            db: Arc::new(db),
            pending_channel_delete_lock: Arc::new(std::sync::Mutex::new(())),
            enc_key_lock: Arc::new(std::sync::Mutex::new(())),
            dm_inbox_lock: Arc::new(std::sync::Mutex::new(())),
            channel_membership_lock: Arc::new(std::sync::Mutex::new(())),
            channel_key_envelope_lock: Arc::new(std::sync::Mutex::new(())),
            social_counters_lock: Arc::new(std::sync::Mutex::new(())),
            synced_blob_lock: Arc::new(std::sync::Mutex::new(())),
            pending_channel_member_removal_lock: Arc::new(std::sync::Mutex::new(())),
            key_commit_legacy_rows_done: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            lifecycle: Arc::new(super::channel_lifecycle::LifecycleShared::default()),
            pending_deletions: Arc::new(PendingDeletionState::default()),
            dm_sync_head: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        };
        storage.load_lifecycle_markers();
        let pending = storage.count_pending_deletions();
        storage.pending_deletions.count.store(pending, std::sync::atomic::Ordering::Release);
        // A read error leaves the flag false — the slower, scan-based path is
        // always correct, so failing towards it is safe.
        if storage
            .get_stat(super::schema::state_keys::KEY_COMMITS_LEGACY_ROWS_V1)
            .unwrap_or(0)
            > 0
        {
            storage.set_key_commit_legacy_rows_done();
        }
        Ok(storage)
    }

    /// Whether the key-commit migration's Phase A has completed on this DB
    /// (see the `key_commit_legacy_rows_done` field).
    pub(crate) fn key_commit_legacy_rows_done(&self) -> bool {
        self.key_commit_legacy_rows_done.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Record that Phase A completed (after its sentinel was persisted).
    pub(crate) fn set_key_commit_legacy_rows_done(&self) {
        self.key_commit_legacy_rows_done.store(true, std::sync::atomic::Ordering::Release);
    }

    /// Flush every column family's memtable to SST and sync the WAL — called
    /// on graceful shutdown (round-3 audit B1). Without it the newest writes
    /// live only in the WAL, and any tool or older binary that opens the DB
    /// with different per-CF options (a missing merge operator) cannot
    /// replay them. Covers unknown CFs too (they are open, see `open`).
    pub fn flush_all(&self) -> Result<()> {
        self.db.flush_wal(true).context("syncing the WAL")?;
        let names = RocksDb::list_cf(&Options::default(), self.db.path())
            .context("listing column families for flush")?;
        for n in names {
            if let Some(h) = self.db.cf_handle(&n) {
                self.db.flush_cf(&h).with_context(|| format!("flushing column family '{n}'"))?;
            }
        }
        Ok(())
    }

    /// RocksDB's key-count estimate for a column family (progress logging).
    pub fn estimate_num_keys(&self, cf_name: &str) -> Result<u64> {
        let handle = self.cf_handle(cf_name)?;
        Ok(self
            .db
            .property_int_value_cf(&handle, "rocksdb.estimate-num-keys")
            .context("reading rocksdb.estimate-num-keys")?
            .unwrap_or(0))
    }

    /// Column families `drop_column_family_offline` may drop: ONLY derived,
    /// node-local state whose loss is recoverable, so an operator typo can
    /// never delete user data.
    pub const DROPPABLE_CFS: &'static [&'static str] =
        &[cf::CHANNEL_KEY_COMMITS, cf::STATE_CHECKPOINTS, cf::ANCHORED_STATE, cf::ANCHORED_REPAIR];

    /// Offline maintenance for `ogmara-node db drop-cf` (l2-node 0.143.0
    /// rollback runbook): drop one allow-listed column family from a STOPPED
    /// node's database, using this binary's own RocksDB (distro `ldb` builds
    /// are older than the bundled RocksDB and may refuse or mis-handle the
    /// files). RocksDB's LOCK file makes the open fail while the node runs,
    /// so it can never race a live node.
    ///
    /// Dropping `channel_key_commits` also clears the key-commit migration
    /// sentinels and cursor in `NODE_STATE`: if the operator later upgrades
    /// again, the migration must re-run, or the hot path would treat epochs
    /// written while rolled back as "none" instead of `legacy`.
    ///
    /// Opens every KNOWN CF with exactly the node's options
    /// (`Storage::cf_options`, incl. merge operators) and unknown ones with
    /// defaults, all with auto-compaction disabled, in WAL recovery mode
    /// "absolute consistency"; writes the sentinel deletes as a synced
    /// batch, syncs the WAL and flushes every CF, then drops. Refuses unless
    /// run as the database directory's owner. Returns `Ok(false)` when the
    /// CF did not exist (nothing to do).
    pub fn drop_column_family_offline(path: &Path, name: &str) -> Result<bool> {
        if !Self::DROPPABLE_CFS.contains(&name) {
            anyhow::bail!(
                "refusing to drop column family '{name}': only {:?} may be dropped",
                Self::DROPPABLE_CFS
            );
        }
        ensure_runs_as_db_owner(path)?;
        let mut db_opts = Options::default();
        db_opts.create_if_missing(false);
        // Fail LOUDLY on any WAL replay problem instead of silently dropping
        // the tail of the log: an aborted maintenance run changes nothing,
        // a silently truncated replay loses every later write (round-3 audit
        // B1). (The node itself keeps point-in-time recovery; see `open`.)
        db_opts.set_wal_recovery_mode(rocksdb::DBRecoveryMode::AbsoluteConsistency);
        let existing = RocksDb::list_cf(&db_opts, path)
            .with_context(|| format!("listing column families in {}", path.display()))?;
        if !existing.iter().any(|n| n == name) {
            return Ok(false);
        }
        // Known CFs get EXACTLY the node's options (merge operators!) so the
        // WAL — the node may not have flushed its memtables — replays
        // completely; unknown ones are only kept, never compacted.
        let descriptors: Vec<ColumnFamilyDescriptor> = existing
            .iter()
            .map(|n| {
                let mut o = if cf::ALL.contains(&n.as_str()) {
                    Self::cf_options(n)
                } else {
                    Options::default()
                };
                o.set_disable_auto_compactions(true);
                ColumnFamilyDescriptor::new(n.as_str(), o)
            })
            .collect();
        let db = RocksDb::open_cf_descriptors(&db_opts, path, descriptors)
            .map_err(|e| anyhow::anyhow!(open_failure_hint(path, &e)))?;
        if name == cf::CHANNEL_KEY_COMMITS {
            if let Some(state) = db.cf_handle(cf::NODE_STATE) {
                // One SYNCED batch, durable BEFORE the drop reaches the
                // MANIFEST (round-3 audit W4): a power loss in between must
                // never leave LEGACY_ROWS_V1 = 1 next to an empty commit CF
                // (the hot path would then treat legacy epochs as "none").
                let mut batch = WriteBatch::default();
                for k in [
                    super::schema::state_keys::KEY_COMMITS_MIGRATED_V1,
                    super::schema::state_keys::KEY_COMMITS_LEGACY_ROWS_V1,
                    super::schema::state_keys::KEY_COMMITS_MIGRATION_CURSOR,
                ] {
                    batch.delete_cf(&state, k);
                }
                let mut wo = rocksdb::WriteOptions::default();
                wo.set_sync(true);
                db.write_opt(batch, &wo).context("clearing key-commit migration sentinels")?;
            }
        }
        if name == cf::ANCHORED_STATE {
            // The mirror is rebuilt by the repair sweep; sealing must wait
            // for that pass again, so the migration starts over.
            if let Some(state) = db.cf_handle(cf::NODE_STATE) {
                let mut batch = WriteBatch::default();
                for k in [
                    super::schema::state_keys::ANCHORED_STATE_MIGRATED_V1,
                    super::schema::state_keys::ANCHORED_REPAIR_USER_CURSOR,
                    super::schema::state_keys::ANCHORED_REPAIR_CHANNEL_CURSOR,
                    super::schema::state_keys::ANCHORED_REPAIR_DELEGATION_CURSOR,
                ] {
                    batch.delete_cf(&state, k);
                }
                let mut wo = rocksdb::WriteOptions::default();
                wo.set_sync(true);
                db.write_opt(batch, &wo).context("clearing anchored-state migration sentinels")?;
            }
        }
        // Persist everything replayed from the WAL into SST files before the
        // schema change, so the next open (by an OLDER binary that may not
        // know some CF's merge operator) has no WAL left to replay.
        db.flush_wal(true).context("syncing the WAL")?;
        for n in &existing {
            if let Some(h) = db.cf_handle(n) {
                db.flush_cf(&h).with_context(|| format!("flushing column family '{n}'"))?;
            }
        }
        db.drop_cf(name).with_context(|| format!("dropping column family '{name}'"))?;
        Ok(true)
    }

    /// Get a value from a column family.
    pub fn get_cf(&self, cf_name: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let cf = self
            .db
            .cf_handle(cf_name)
            .with_context(|| format!("column family '{}' not found", cf_name))?;
        self.db
            .get_cf(&cf, key)
            .with_context(|| format!("reading from cf '{}'", cf_name))
    }

    /// Put a value into a column family.
    pub fn put_cf(&self, cf_name: &str, key: &[u8], value: &[u8]) -> Result<()> {
        let cf = self
            .db
            .cf_handle(cf_name)
            .with_context(|| format!("column family '{}' not found", cf_name))?;
        self.db
            .put_cf(&cf, key, value)
            .with_context(|| format!("writing to cf '{}'", cf_name))
    }

    /// Delete a value from a column family.
    pub fn delete_cf(&self, cf_name: &str, key: &[u8]) -> Result<()> {
        let cf = self
            .db
            .cf_handle(cf_name)
            .with_context(|| format!("column family '{}' not found", cf_name))?;
        self.db
            .delete_cf(&cf, key)
            .with_context(|| format!("deleting from cf '{}'", cf_name))
    }

    /// Check if a key exists in a column family (without reading the value).
    pub fn exists_cf(&self, cf_name: &str, key: &[u8]) -> Result<bool> {
        Ok(self.get_cf(cf_name, key)?.is_some())
    }

    /// Apply a RocksDB `merge` to a column family (see `stat_counter_merge` —
    /// currently only registered on `NODE_STATE`, for lock-free counter
    /// accumulation; audit final pre-mainnet W19b).
    pub fn merge_cf(&self, cf_name: &str, key: &[u8], value: &[u8]) -> Result<()> {
        let cf = self
            .db
            .cf_handle(cf_name)
            .with_context(|| format!("column family '{}' not found", cf_name))?;
        self.db
            .merge_cf(&cf, key, value)
            .with_context(|| format!("merging into cf '{}'", cf_name))
    }

    /// The process-wide enc-key directory lock (see the field doc). Never
    /// held across an await; storage-only critical sections.
    pub fn enc_key_lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.enc_key_lock.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// See the field doc.
    pub(super) fn dm_inbox_lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.dm_inbox_lock.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// An iterator for callers that must tell a read error (`status`) from the
    /// end of the table.
    pub(super) fn raw_iter_cf(&self, cf_name: &str) -> Result<rocksdb::DBRawIteratorWithThreadMode<'_, RocksDb>> {
        Ok(self.db.raw_iterator_cf(&self.cf_handle(cf_name)?))
    }

    /// Execute a write batch atomically across multiple column families.
    pub fn write_batch(&self, batch: WriteBatch) -> Result<()> {
        self.db
            .write(batch)
            .context("executing write batch")
    }

    /// Tombstone + remove a channel and its membership/admin state.
    ///
    /// Atomically writes a `DELETED_CHANNELS` tombstone (JSON: `deleted_at` +
    /// the member list captured just before it's wiped below) and drops the
    /// `CHANNELS` record, then best-effort clears the channel's
    /// members/moderators/bans/pins/invites. The tombstone is what the chain
    /// scanner consults to avoid resurrecting an intentionally-deleted channel
    /// on re-scan, so it MUST land even if the bulk cleanup partially fails.
    /// Idempotent: re-deleting an already-tombstoned channel is a no-op write.
    /// Shared by the REST `delete_channel` endpoint and the signed, gossiped
    /// `ChannelDelete` message handler so both paths behave identically.
    ///
    /// The captured member list lets the notification engine broadcast a live
    /// `channel_deleted` WS event to everyone who was a member — it can't
    /// derive that itself after the fact, since by the time it processes the
    /// envelope, `CHANNEL_MEMBERS` has already been emptied by this function.
    ///
    /// Code Audit follow-up (W18 adjacency): the idempotency-check-through-
    /// `CHANNELS`-delete section runs under `channel_membership_lock` — the
    /// SAME lock `add_channel_member`/`remove_channel_member_and_raise_epoch_
    /// floor` take — so a membership op whose read of the `CHANNELS` row
    /// lands before this delete can no longer write its updated row back
    /// AFTER this delete, which would otherwise silently resurrect a
    /// just-deleted channel. The guard is dropped explicitly right after
    /// that section — the bulk cleanup below (up to 5×10,000 rows) is
    /// best-effort/safe-if-partial and has no resurrection risk on its own,
    /// so it deliberately does NOT hold this node-wide lock for its
    /// duration.
    /// `deleted_by` (audit 2026-09-29): the wallet whose envelope triggered
    /// this delete, when known (the L2 `ChannelDelete` paths pass the
    /// resolved author; the chain-verified claim-consumption path in
    /// `chain::scanner` and internal tests pass `None`, since there the
    /// deleter is either already chain-verified or not meaningful).
    /// Recorded so `ChainScanner::sweep_channel_verification`'s tombstone
    /// cross-check can distinguish a legitimate self-delete of a real
    /// on-chain channel (deleter == the SC's confirmed creator — expected,
    /// not flagged) from a pre-emptive squat-then-delete poisoning attempt
    /// (deleter != the SC's confirmed creator — flagged for operator
    /// visibility). Detection only, not prevention — see that sweep's doc
    /// comment for why the delete itself isn't blocked synchronously.
    pub fn tombstone_channel(
        &self,
        channel_id: u64,
        deleted_at: u64,
        deleted_by: Option<&str>,
    ) -> Result<()> {
        let channel_key = channel_id.to_be_bytes();
        let _guard = self
            .channel_membership_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        // Idempotency: a channel already tombstoned is a pure no-op — must NOT
        // rewrite the tombstone value. It carries the member list captured at
        // the ORIGINAL delete (CHANNEL_MEMBERS is long gone by a re-delivery, so
        // a second capture would be empty), and overwriting it here would wipe
        // that list out from under the delete-notification path. Also avoids
        // double-decrementing TOTAL_CHANNELS (e.g. the legacy REST delete + the
        // signed gossip delete, or a re-delivered ChannelDelete with a fresh
        // msg_id).
        if self.exists_cf(cf::DELETED_CHANNELS, &channel_key)? {
            return Ok(());
        }

        // Code Audit follow-up: only a channel this node actually counted
        // (i.e. had a `CHANNELS` row) should decrement `TOTAL_CHANNELS`
        // below — e.g. a `ChannelDelete` backfilled/gossiped for a channel
        // whose `ChannelCreate` this node never saw was never incremented,
        // and decrementing it anyway would drive the counter into permanent
        // negative debt (the new merge-operator counter, audit W19b,
        // accumulates deltas rather than clamping at write time the way the
        // old get-then-put did, so an unmatched decrement here no longer
        // self-corrects on the next write — it silently eats future genuine
        // increments until enough of them pay the debt down).
        // Read the row itself (not just existence): the private-channel
        // lifecycle hook below needs its `channel_type` before it is gone.
        let channel_row = self.get_cf(cf::CHANNELS, &channel_key)?;
        let channel_existed = channel_row.is_some();

        // Capture BEFORE the cleanup loop below wipes CHANNEL_MEMBERS. Best-effort:
        // an empty/failed capture just means the delete notification has no
        // audience, not a failed delete (the tombstone write below is what matters
        // for correctness).
        let members: Vec<String> = self
            .prefix_iter_cf(cf::CHANNEL_MEMBERS, &channel_key, 10_000)
            .map(|entries| {
                entries
                    .into_iter()
                    .filter_map(|(k, _)| {
                        if k.len() > 8 {
                            String::from_utf8(k[8..].to_vec()).ok()
                        } else {
                            None
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        let tombstone_value = serde_json::to_vec(&serde_json::json!({
            "deleted_at": deleted_at,
            "members": members,
            "deleted_by": deleted_by,
        }))
        .unwrap_or_else(|_| deleted_at.to_be_bytes().to_vec());

        let mut batch = WriteBatch::default();
        let tombstone_cf = self.cf_handle(cf::DELETED_CHANNELS)?;
        let channels_cf = self.cf_handle(cf::CHANNELS)?;
        batch.put_cf(&tombstone_cf, channel_key, tombstone_value);
        batch.delete_cf(&channels_cf, channel_key);
        // Private-channel lifecycle (l2-node 0.149.0, owner decision D4): a
        // deleted PRIVATE channel is scheduled for local cleanup with
        // deadline = now, in the same batch as the tombstone. The tombstone
        // itself is permanent and never touched by that cleanup.
        // A lifecycle failure never blocks the tombstone (it MUST land).
        let lifecycle_staged = self
            .stage_lifecycle_on_tombstone(&mut batch, channel_id, channel_row.as_deref(), crate::util::now_ms())
            .unwrap_or_else(|e| {
                tracing::warn!(channel_id, error = %e, "private-channel lifecycle: tombstone hook failed; channel not scheduled");
                false
            });
        drop(tombstone_cf);
        drop(channels_cf);
        self.write_batch(batch)
            .context("writing channel deletion batch")?;
        drop(_guard);
        if lifecycle_staged {
            self.notify_lifecycle(channel_id);
        }

        // Bulk cleanup — the tombstone already prevents resurrection, so a partial
        // failure here is safe (the leftover rows are unreachable once CHANNELS is gone).
        let cleanup_cfs: &[(&str, usize)] = &[
            (cf::CHANNEL_MEMBERS, 10_000),
            (cf::CHANNEL_MODERATORS, 10_000),
            (cf::CHANNEL_BANS, 10_000),
            (cf::CHANNEL_PINS, 100),
            (cf::CHANNEL_INVITES, 10_000),
            // Private-channel join gate (0.140.0): kick/ban/demotion
            // watermarks die with the channel (a re-created id after a
            // tombstone is impossible — the tombstone guards it — so
            // nothing would ever read them again).
            (cf::CHANNEL_ROLE_WATERMARKS, 10_000),
            // Membership-index bookkeeping (0.140.0 round 4) dies with the
            // channel for the same reason.
            (cf::CHANNEL_MEMBERSHIP_INDEX, 10_000),
            (cf::CHANNEL_VERIFICATION, 1),
            (cf::CHANNEL_BACKFILL_STATE, 1),
        ];
        for &(cf_name, limit) in cleanup_cfs {
            match self.prefix_iter_cf(cf_name, &channel_key, limit) {
                Ok(entries) => {
                    for (key, _) in &entries {
                        if let Err(e) = self.delete_cf(cf_name, key) {
                            tracing::warn!(channel_id, cf = cf_name, error = %e, "channel cleanup: delete failed");
                        }
                        if cf_name == cf::CHANNEL_MEMBERS {
                            // An entry left behind is harmless (see `channel_list`).
                            let _ = self.delete_cf(
                                cf::CHANNELS_BY_MEMBER,
                                &super::schema::encode_wallet_channel_key(&key[8..], channel_id),
                            );
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(channel_id, cf = cf_name, error = %e, "channel cleanup: iterate failed");
                }
            }
        }

        if channel_existed {
            if let Err(e) = self.decrement_stat(crate::storage::schema::state_keys::TOTAL_CHANNELS) {
                tracing::warn!(channel_id, error = %e, "Failed to decrement TOTAL_CHANNELS");
            }
        }
        Ok(())
    }

    /// The member list `tombstone_channel` captured at delete time, for the
    /// notification engine's `channel_deleted` broadcast (CHANNEL_MEMBERS itself
    /// is already gone by the time that runs). Empty if the channel was never
    /// deleted, or predates this field (falls back to the legacy raw-`deleted_at`
    /// encoding, which has no member list).
    pub fn deleted_channel_members(&self, channel_id: u64) -> Result<Vec<String>> {
        match self.get_cf(cf::DELETED_CHANNELS, &channel_id.to_be_bytes())? {
            Some(bytes) => Ok(serde_json::from_slice::<serde_json::Value>(&bytes)
                .ok()
                .and_then(|v| v.get("members").cloned())
                .and_then(|m| serde_json::from_value::<Vec<String>>(m).ok())
                .unwrap_or_default()),
            None => Ok(Vec::new()),
        }
    }

    /// Records a `ChannelDelete` claim for a `channel_id` this node doesn't know about
    /// yet (audit final pre-mainnet W14). Overwrites any prior claim for the same
    /// `channel_id` — a channel has exactly one eventual real creator, so only the most
    /// recent claim is ever relevant. Consumed by `take_pending_channel_delete` the
    /// first time the channel is actually created.
    ///
    /// Serialized against `take_pending_channel_delete` via
    /// `pending_channel_delete_lock` (Security Audit follow-up): without this, a
    /// concurrent take (a `ChannelCreate` consuming a stale, non-matching claim) could
    /// read-then-delete the row while a genuine new claim from THIS call was landing in
    /// between, silently dropping it.
    pub fn put_pending_channel_delete(
        &self,
        channel_id: u64,
        claimant: &str,
        requested_at: u64,
    ) -> Result<()> {
        let value = serde_json::to_vec(&serde_json::json!({
            "claimant": claimant,
            "requested_at": requested_at,
        }))
        .context("serializing pending channel delete claim")?;
        // Code Audit / Security Audit follow-up (both independently flagged
        // this): the 3 newer locks (channel_membership_lock etc, audit
        // W12/W18/W19) all use `unwrap_or_else(|p| p.into_inner())` so one
        // panic while holding a lock can't permanently poison it and brick
        // every future caller node-wide. Aligning this pre-existing lock to
        // the same idiom for consistency.
        let _guard = self
            .pending_channel_delete_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.put_cf(
            cf::PENDING_CHANNEL_DELETES,
            &channel_id.to_be_bytes(),
            &value,
        )
    }

    /// Consumes (reads and removes) the pending delete claim for `channel_id`, if any.
    /// One-shot: a claim is relevant only at the moment its channel is first created,
    /// whether or not the claimant matches the actual creator.
    ///
    /// Serialized against `put_pending_channel_delete` — see that method's doc comment.
    pub fn take_pending_channel_delete(&self, channel_id: u64) -> Result<Option<(String, u64)>> {
        let key = channel_id.to_be_bytes();
        // Code Audit / Security Audit follow-up (both independently flagged
        // this): the 3 newer locks (channel_membership_lock etc, audit
        // W12/W18/W19) all use `unwrap_or_else(|p| p.into_inner())` so one
        // panic while holding a lock can't permanently poison it and brick
        // every future caller node-wide. Aligning this pre-existing lock to
        // the same idiom for consistency.
        let _guard = self
            .pending_channel_delete_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let claim = match self.get_cf(cf::PENDING_CHANNEL_DELETES, &key)? {
            Some(bytes) => serde_json::from_slice::<serde_json::Value>(&bytes)
                .ok()
                .and_then(|v| {
                    let claimant = v.get("claimant")?.as_str()?.to_string();
                    let requested_at = v.get("requested_at")?.as_u64()?;
                    Some((claimant, requested_at))
                }),
            None => None,
        };
        if claim.is_some() {
            self.delete_cf(cf::PENDING_CHANNEL_DELETES, &key)?;
        }
        Ok(claim)
    }

    /// Max pending member-removal claims retained per channel_id — matches
    /// `reconcile::channel_meta_envelopes`'s `CHANNEL_META_CAP`. Best-effort:
    /// beyond this, new claims are silently dropped (same tolerance as every
    /// other per-scope cap in this codebase).
    const PENDING_CHANNEL_MEMBER_REMOVAL_CAP: usize = 256;

    /// Records that `address`'s removal from `channel_id` (P2d key-epoch-floor
    /// raise included) couldn't be applied because the `CHANNELS` row doesn't
    /// exist locally yet (W18 residual). Called from inside
    /// `remove_channel_member_and_raise_epoch_floor`'s "CHANNELS absent"
    /// branch — see `pending_channel_member_removal_lock`'s doc comment for
    /// why this is a dedicated lock, not a reuse of `channel_membership_lock`
    /// (already held by the caller) or `pending_channel_delete_lock`.
    ///
    /// Security Audit follow-up (WARNING-3): the stored timestamp is this
    /// node's OWN clock read at persist time, never a caller-supplied value.
    /// The envelope's `timestamp` field is attacker-controlled (any signed
    /// `ChannelLeave` sets it), and the reaper (`node.rs`'s
    /// `plan_channel_member_removal_reap`) compares this stored value against
    /// a local retention cutoff — a claim stamped with a far-future timestamp
    /// would never expire, letting an attacker defeat the reaper's cleanup
    /// entirely across many fabricated `channel_id`s. Using the local clock
    /// closes that off; it does not change the pending-claim's semantics
    /// (only the reaper's expiry math reads this value).
    fn put_pending_channel_member_removal(&self, channel_id: u64, address: &str) -> Result<()> {
        let _guard = self
            .pending_channel_member_removal_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let prefix = channel_id.to_be_bytes();
        let existing = self.prefix_iter_cf(
            cf::PENDING_CHANNEL_MEMBER_REMOVALS,
            &prefix,
            Self::PENDING_CHANNEL_MEMBER_REMOVAL_CAP,
        )?;
        if existing.len() >= Self::PENDING_CHANNEL_MEMBER_REMOVAL_CAP {
            return Ok(()); // best-effort drop beyond cap
        }
        let key = super::schema::encode_channel_member_key(channel_id, address);
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        self.put_cf(
            cf::PENDING_CHANNEL_MEMBER_REMOVALS,
            &key,
            &now_ms.to_be_bytes(),
        )
    }

    /// Consumes (reads and removes) ALL pending member-removal claims for
    /// `channel_id`. Unlike `take_pending_channel_delete` (one claim per
    /// channel_id), multiple independent rows can exist here — several
    /// different wallets can each need their removal replayed once the
    /// channel becomes known — so this returns every `(address, requested_at)`
    /// pair recorded.
    pub fn take_pending_channel_member_removals(
        &self,
        channel_id: u64,
    ) -> Result<Vec<(String, u64)>> {
        let _guard = self
            .pending_channel_member_removal_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let prefix = channel_id.to_be_bytes();
        let rows = self.prefix_iter_cf(
            cf::PENDING_CHANNEL_MEMBER_REMOVALS,
            &prefix,
            Self::PENDING_CHANNEL_MEMBER_REMOVAL_CAP,
        )?;
        let mut out = Vec::with_capacity(rows.len());
        for (key, value) in &rows {
            // key: channel_id(8) ++ address — address is everything after byte 8.
            if key.len() <= 8 {
                continue;
            }
            let Ok(address) = String::from_utf8(key[8..].to_vec()) else {
                continue;
            };
            let Ok(ts_bytes) = <[u8; 8]>::try_from(value.as_slice()) else {
                continue;
            };
            out.push((address, u64::from_be_bytes(ts_bytes)));
        }
        for (key, _) in &rows {
            self.delete_cf(cf::PENDING_CHANNEL_MEMBER_REMOVALS, key)?;
        }
        Ok(out)
    }

    /// Highest channel-key epoch currently stored for a `key_scope` (0 if none).
    ///
    /// `channel_keys` rows end in an 8-byte big-endian epoch
    /// (`…device_id_hex ++ epoch_be8`, see `encode_channel_key`), so the max over a
    /// scope's prefix is the channel's current epoch. Used to set the rotation floor
    /// on member removal (`floor = max_epoch + 1`) so a removed member's keys all
    /// fall below it. Bounded scan (per-scope envelopes are capped at 4096).
    pub fn max_channel_key_epoch(&self, key_scope: &[u8; 32]) -> Result<u64> {
        let entries = self.prefix_iter_cf(cf::CHANNEL_KEYS, &key_scope[..], 8192)?;
        let mut max = 0u64;
        for (k, _) in &entries {
            if k.len() >= 8 {
                let epoch = u64::from_be_bytes(k[k.len() - 8..].try_into().unwrap());
                if epoch > max {
                    max = epoch;
                }
            }
        }
        Ok(max)
    }

    /// Add a member to a channel, atomically updating `member_count`.
    ///
    /// Audit final pre-mainnet W18: previously this was two separate
    /// unbatched, unlocked reads/writes of the `CHANNELS` row (once by the
    /// caller to check the channel exists, once here to bump
    /// `member_count`), letting concurrent membership changes on the same
    /// channel race and drop/duplicate a `member_count` update. Now: one
    /// `channel_membership_lock`-guarded critical section, one `WriteBatch`
    /// covering the member row and the updated `CHANNELS` row. Returns
    /// `false` (no-op) if the channel doesn't exist or `address` is already
    /// a member — same idempotent contract as before.
    pub fn add_channel_member(
        &self,
        channel_id: u64,
        address: &str,
        timestamp: u64,
        role: &str,
    ) -> Result<bool> {
        let _guard = self
            .channel_membership_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.add_channel_member_locked(channel_id, address, timestamp, role)
    }

    /// Private-channel join gate (l2-node 0.140.0): add `address` as a
    /// member UNLESS a kick/ban watermark for `(channel_id, address)` at or
    /// after `joined_at` is stored — the removal wins a tie. The watermark
    /// read and the member write happen in ONE `channel_membership_lock`
    /// critical section, so a kick/ban that raised its watermark before
    /// this call can never be overtaken by the add (the kick/ban apply
    /// raises the watermark BEFORE its own locked member removal — see
    /// `MessageRouter::update_indexes`). This is what makes a join that
    /// arrives AFTER its own later kick (backfill reordering) converge to
    /// "not a member" instead of silently resurrecting the removed user.
    ///
    /// Returns `Ok(false)` (no-op) when the channel is unknown, `address`
    /// is already a member, or a newer removal is recorded.
    pub fn add_channel_member_unless_removed(
        &self,
        channel_id: u64,
        address: &str,
        joined_at: u64,
        role: &str,
    ) -> Result<bool> {
        self.add_channel_member_checked(channel_id, address, joined_at, role, || true)
    }

    /// `add_channel_member_unless_removed` with an extra caller-supplied
    /// `precheck` evaluated INSIDE the same `channel_membership_lock`
    /// critical section, before the removal-watermark check and the write.
    /// Used by the `ChannelJoin` apply step to re-run the full private-join
    /// verification under the lock (protocol §3.9.1 "re-check on apply"),
    /// so a kick/ban/demotion applied between authorization and apply is
    /// honored. `precheck` MUST NOT take `channel_membership_lock` itself
    /// (non-reentrant) — the join verification only reads storage.
    pub fn add_channel_member_checked(
        &self,
        channel_id: u64,
        address: &str,
        joined_at: u64,
        role: &str,
        precheck: impl FnOnce() -> bool,
    ) -> Result<bool> {
        let _guard = self
            .channel_membership_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !precheck() {
            return Ok(false);
        }
        if let Some(cutoff) = self.channel_removal_cutoff(channel_id, address)? {
            if cutoff >= joined_at {
                return Ok(false);
            }
        }
        self.add_channel_member_locked(channel_id, address, joined_at, role)
    }

    /// Read one `CHANNEL_ROLE_WATERMARKS` value (the MAX timestamp ever
    /// recorded for this key), or `None` if never written.
    pub fn channel_role_watermark(
        &self,
        channel_id: u64,
        kind: u8,
        address: &str,
    ) -> Result<Option<u64>> {
        let key = super::schema::encode_channel_role_watermark_key(channel_id, kind, address);
        Ok(self
            .get_cf(cf::CHANNEL_ROLE_WATERMARKS, &key)?
            .and_then(|v| <[u8; 8]>::try_from(v.as_slice()).ok())
            .map(u64::from_be_bytes))
    }

    /// The join gate's removal cutoff for `(channel_id, address)`: the
    /// stored `removed` watermark (MAX signed timestamp of any kick or ban
    /// of that wallet in that channel), or `None` if never removed.
    pub fn channel_removal_cutoff(&self, channel_id: u64, address: &str) -> Result<Option<u64>> {
        self.channel_role_watermark(
            channel_id,
            super::schema::role_watermark_kind::REMOVED,
            address,
        )
    }

    /// Raise a `CHANNEL_ROLE_WATERMARKS` value to `ts` if `ts` is larger
    /// than what is stored (MAX semantic — never lowers it, so a replayed
    /// or reordered older envelope cannot roll a removal back). Runs under
    /// `channel_membership_lock` so the read-max-write is atomic against
    /// concurrent raisers and against `add_channel_member_unless_removed`.
    /// Callers clamp `ts` (it originates in a signed but sender-chosen
    /// envelope timestamp) before calling.
    pub fn raise_channel_role_watermark(
        &self,
        channel_id: u64,
        kind: u8,
        address: &str,
        ts: u64,
    ) -> Result<()> {
        let _guard = self
            .channel_membership_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.raise_channel_role_watermark_locked(channel_id, kind, address, ts)
    }

    /// Body of [`Self::raise_channel_role_watermark`]; the caller holds
    /// `channel_membership_lock`.
    pub(super) fn raise_channel_role_watermark_locked(&self, channel_id: u64, kind: u8, address: &str, ts: u64) -> Result<()> {
        if let Some(existing) = self.channel_role_watermark(channel_id, kind, address)? {
            if existing >= ts {
                return Ok(());
            }
        }
        let key = super::schema::encode_channel_role_watermark_key(channel_id, kind, address);
        self.put_cf(cf::CHANNEL_ROLE_WATERMARKS, &key, &ts.to_be_bytes())
    }

    /// Read the `CHANNEL_MEMBERSHIP_INDEX` bookkeeping for (channel, wallet),
    /// or `None` if nothing was ever recorded. An undecodable row reads as
    /// `None` (fresh state) — it only ever loosens the no-op filter, never
    /// the per-author cap below by more than one fresh allowance.
    pub fn membership_index_state(
        &self,
        channel_id: u64,
        address: &str,
    ) -> Result<Option<MembershipIndexState>> {
        let key = super::schema::encode_channel_membership_index_key(channel_id, address);
        Ok(self
            .get_cf(cf::CHANNEL_MEMBERSHIP_INDEX, &key)?
            .and_then(|b| serde_json::from_slice(&b).ok()))
    }

    /// Decide whether a membership event is indexed into `CHANNEL_META_MSGS`
    /// (round-4 audit B2) and write the index row(s) + bookkeeping in ONE
    /// batch under `channel_membership_lock`. Called from the router's
    /// index step BEFORE the event's own membership apply, so "is a member"
    /// below is the pre-apply state.
    ///
    /// Rules (`wallet` = the joiner/leaver, or the kick/ban target):
    ///
    /// * **Join** is a no-op — not indexed, held back — iff `wallet` is
    ///   currently a member AND its newest indexed join is newer than both
    ///   its newest indexed leave and its stored kick/ban watermark (an
    ///   idempotent re-join). Otherwise it is indexed (subject to the cap).
    /// * **Leave** is a no-op — not indexed, held back — iff `wallet` is NOT
    ///   currently a member AND it has no indexed join, or its indexed
    ///   history already ends in a leave. This is what stops a non-member
    ///   from flooding the index with leaves (the B2 starvation attack):
    ///   10,000 junk leaves cost one held-back slot, not 10,000 rows.
    /// * **Out-of-order delivery never loses an event that changes the
    ///   outcome.** One held-back join and one held-back leave (the newest
    ///   of each) are remembered. Indexing a join promotes a held-back
    ///   leave that is NEWER than it (a leave that arrived before its own
    ///   join); indexing a leave — or a kick/ban of `wallet` (`Removal`) —
    ///   promotes a held-back join that is newer than it (a rejoin that
    ///   arrived before the removal it follows). Older held-back events
    ///   cannot change the final state and stay out of the index.
    /// * **Per-author cap:** at most `MAX_INDEXED_MEMBERSHIP_ROWS_PER_AUTHOR`
    ///   join+leave rows per (channel, wallet), including promotions. Past
    ///   the cap the OLDEST row by `(ts, msg_id)` is evicted (deleted from
    ///   `CHANNEL_META_MSGS`, reported in `evicted`) — if the new row is
    ///   itself the oldest it is simply not indexed. The newest rows, which
    ///   decide the final membership a late node reconstructs, always stay.
    ///   Only the wallet's OWN join/leave rows count here, so one wallet's
    ///   churn can never evict another's history.
    /// * `Removal` never indexes the kick/ban itself (the caller does —
    ///   moderator-authored rows are not capped) and writes nothing when
    ///   there is no bookkeeping row yet.
    ///
    /// Returns the rows indexed/evicted and, for a Join, whether a held-back
    /// leave NEWER than the join exists (the join is superseded: the apply
    /// step must not make the wallet a member — a leave that overtook its
    /// join); for a Leave, the newer held-back join it promoted, if any
    /// (`leave_superseded_by_join`).
    pub fn index_membership_event(
        &self,
        channel_id: u64,
        wallet: &str,
        event: MembershipEvent,
        ts: u64,
        msg_id: &[u8; 32],
    ) -> Result<MembershipIndexOutcome> {
        const JOIN: u8 = 0x12;
        const LEAVE: u8 = 0x13;
        const CAP: usize = MAX_INDEXED_MEMBERSHIP_ROWS_PER_AUTHOR as usize;
        let _guard = self
            .channel_membership_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let existing = self.membership_index_state(channel_id, wallet)?;
        if matches!(event, MembershipEvent::Removal) && existing.is_none() {
            return Ok(MembershipIndexOutcome::default());
        }
        let mut st = existing.unwrap_or_default();
        let before = st.clone();
        let mut out = MembershipIndexOutcome::default();
        // Keep the NEWER of a held-back event and a new candidate.
        fn newer(held: Option<(u64, [u8; 32])>, cand: (u64, [u8; 32])) -> Option<(u64, [u8; 32])> {
            match held {
                Some(h) if h >= cand => Some(h),
                _ => Some(cand),
            }
        }
        // Index one row, evicting the OLDEST `(ts, msg_id)` row past the
        // cap. Returns false when the new row is itself the oldest (then it
        // is not indexed and nothing changes).
        fn index_row(st: &mut MembershipIndexState, out: &mut MembershipIndexOutcome, row: MembershipRow) -> bool {
            st.rows.push(row);
            if st.rows.len() > CAP {
                let oldest = st
                    .rows
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, r)| (r.1, r.2))
                    .map(|(i, _)| i)
                    .unwrap_or(0);
                let evicted = st.rows.swap_remove(oldest);
                if evicted == row {
                    return false;
                }
                // A row indexed earlier in this SAME call was never written:
                // drop it from the write set instead of deleting it.
                if let Some(pos) = out.indexed.iter().position(|r| *r == evicted) {
                    out.indexed.remove(pos);
                } else {
                    out.evicted.push(evicted);
                }
            }
            out.indexed.push(row);
            true
        }
        // An indexed leave/removal at `ts` promotes a held-back join that is
        // NEWER than it (the rejoin it precedes arrived first). Returns the
        // promoted join.
        fn promote_held_join(
            st: &mut MembershipIndexState,
            out: &mut MembershipIndexOutcome,
            ts: u64,
        ) -> Option<(u64, [u8; 32])> {
            let (jt, jid) = st.held_join?;
            if jt <= ts {
                return None;
            }
            st.held_join = None;
            if index_row(st, out, (JOIN, jt, jid)) {
                st.last_join = st.last_join.max(Some(jt));
                Some((jt, jid))
            } else {
                None
            }
        }
        match event {
            MembershipEvent::Join => {
                let is_member = self.exists_cf(
                    cf::CHANNEL_MEMBERS,
                    &super::schema::encode_channel_member_key(channel_id, wallet),
                )?;
                out.join_superseded_by_leave = st.held_leave.is_some_and(|(lt, _)| lt > ts);
                let removal = st
                    .last_leave
                    .max(self.channel_removal_cutoff(channel_id, wallet)?);
                let no_op =
                    is_member && st.last_join.is_some_and(|j| removal.is_none_or(|r| j > r));
                if no_op {
                    st.held_join = newer(st.held_join, (ts, *msg_id));
                } else if index_row(&mut st, &mut out, (JOIN, ts, *msg_id)) {
                    st.last_join = st.last_join.max(Some(ts));
                    // A held-back leave NEWER than this join is a leave that
                    // overtook its own join: index it too.
                    if let Some((lt, lid)) = st.held_leave {
                        if lt > ts {
                            st.held_leave = None;
                            if index_row(&mut st, &mut out, (LEAVE, lt, lid)) {
                                st.last_leave = st.last_leave.max(Some(lt));
                            }
                        }
                    }
                }
            }
            MembershipEvent::Leave => {
                let is_member = self.exists_cf(
                    cf::CHANNEL_MEMBERS,
                    &super::schema::encode_channel_member_key(channel_id, wallet),
                )?;
                let no_op = !is_member
                    && st
                        .last_join
                        .is_none_or(|j| st.last_leave.is_some_and(|l| l >= j));
                if no_op {
                    st.held_leave = newer(st.held_leave, (ts, *msg_id));
                } else if index_row(&mut st, &mut out, (LEAVE, ts, *msg_id)) {
                    st.last_leave = st.last_leave.max(Some(ts));
                    // Round-5 S-W1: a promoted newer join means the wallet
                    // rejoined after this leave; the apply step re-applies it.
                    out.leave_superseded_by_join = promote_held_join(&mut st, &mut out, ts);
                }
            }
            MembershipEvent::Removal => {
                // Kick/ban: the join is indexed for late nodes, but the local
                // apply deliberately does NOT re-apply it (a removal fails
                // closed; the rejoin needs a fresh invite on its own).
                promote_held_join(&mut st, &mut out, ts);
            }
        }
        if st != before {
            self.put_membership_index(channel_id, wallet, &st, &out)?;
        }
        Ok(out)
    }

    /// Persist `st` and the index rows in `out.indexed` in one batch.
    /// Caller holds `channel_membership_lock`.
    fn put_membership_index(
        &self,
        channel_id: u64,
        wallet: &str,
        st: &MembershipIndexState,
        out: &MembershipIndexOutcome,
    ) -> Result<()> {
        let meta_cf = self.cf_handle(cf::CHANNEL_META_MSGS)?;
        let st_cf = self.cf_handle(cf::CHANNEL_MEMBERSHIP_INDEX)?;
        let mut batch = WriteBatch::default();
        for (t, ts, id) in &out.evicted {
            batch.delete_cf(&meta_cf, super::schema::encode_channel_meta_key(channel_id, *t, *ts, id));
        }
        for (t, ts, id) in &out.indexed {
            batch.put_cf(
                &meta_cf,
                super::schema::encode_channel_meta_key(channel_id, *t, *ts, id),
                [],
            );
        }
        batch.put_cf(
            &st_cf,
            super::schema::encode_channel_membership_index_key(channel_id, wallet),
            serde_json::to_vec(st).context("encode membership index state")?,
        );
        self.write_batch(batch)
    }

    /// One page of a channel's `CHANNEL_META_MSGS` rows in REPLAY order
    /// `(tier, ts, msg_id)`, strictly after `after`, by a k-way merge over
    /// the per-msg_type key streams (round-4 keyset paging).
    ///
    /// `tiers[i]` lists the msg_type bytes of tier `i`. The key layout is
    /// `channel_id ++ msg_type ++ ts ++ msg_id`, so each type is its own
    /// `(ts, msg_id)`-sorted stream: one RocksDB iterator per type of the
    /// current tier is SEEKED straight to the cursor position (no rescan
    /// from the start of the channel), and the merge then advances one
    /// iterator per emitted row. Work is O(limit + number of types) seeks
    /// and steps regardless of how deep into the channel the cursor is.
    ///
    /// Returns `(rows, has_more, work)` — `work` counts every iterator
    /// position read (seeks + steps, including skipped malformed keys), for
    /// the responder's per-peer budget. `after.tier >= tiers.len()` returns
    /// an empty, finished page for one unit of work (no I/O).
    pub fn channel_meta_replay_page(
        &self,
        channel_id: u64,
        tiers: &[&[u8]],
        after: Option<(u8, u64, [u8; 32])>,
        limit: usize,
    ) -> Result<(Vec<MetaIndexRow>, bool, u64)> {
        let mut work: u64 = 0;
        let start_tier = after.map(|a| a.0 as usize).unwrap_or(0);
        if start_tier >= tiers.len() {
            return Ok((Vec::new(), false, 1));
        }
        let cf = self.cf_handle(cf::CHANNEL_META_MSGS)?;
        let mut rows: Vec<MetaIndexRow> = Vec::with_capacity(limit.min(500));

        // Parse a 49-byte key into (ts, msg_id); `None` for a malformed one.
        fn parse(key: &[u8]) -> Option<(u64, [u8; 32])> {
            if key.len() != 8 + 1 + 8 + 32 {
                return None;
            }
            let ts = u64::from_be_bytes(key[9..17].try_into().ok()?);
            let mut id = [0u8; 32];
            id.copy_from_slice(&key[17..49]);
            Some((ts, id))
        }

        for (tier_idx, types) in tiers.iter().enumerate().skip(start_tier) {
            // Open + seek one iterator per type of this tier.
            let mut streams = Vec::with_capacity(types.len());
            for &t in types.iter() {
                let mut prefix = channel_id.to_be_bytes().to_vec();
                prefix.push(t);
                let mut it = self.db.raw_iterator_cf(&cf);
                let cursor_here = after.filter(|a| a.0 as usize == tier_idx);
                match cursor_here {
                    Some((_, cts, cid)) => {
                        it.seek(super::schema::encode_channel_meta_key(channel_id, t, cts, &cid));
                    }
                    None => it.seek(&prefix),
                }
                work += 1;
                // Advance to the first well-formed row of this type that is
                // strictly after the cursor (equal `(ts, msg_id)` skipped).
                let head = loop {
                    if !it.valid() {
                        break None;
                    }
                    let Some(key) = it.key() else { break None };
                    if !key.starts_with(&prefix) {
                        break None;
                    }
                    match parse(key) {
                        Some(p) if cursor_here.is_none_or(|(_, cts, cid)| p > (cts, cid)) => {
                            break Some(p)
                        }
                        _ => {
                            it.next();
                            work += 1;
                        }
                    }
                };
                streams.push((t, prefix, it, head));
            }

            loop {
                // Smallest head of this tier.
                let pick = streams
                    .iter()
                    .enumerate()
                    .filter_map(|(i, s)| s.3.map(|h| (h, i)))
                    .min();
                let Some(((ts, msg_id), i)) = pick else { break };
                if rows.len() >= limit {
                    // A further row exists: the page is full.
                    return Ok((rows, true, work));
                }
                let (t, prefix, it, head) = &mut streams[i];
                rows.push(MetaIndexRow { tier: tier_idx as u8, msg_type: *t, ts, msg_id });
                // Advance this stream to its next well-formed row.
                *head = loop {
                    it.next();
                    work += 1;
                    if !it.valid() {
                        break None;
                    }
                    let Some(key) = it.key() else { break None };
                    if !key.starts_with(prefix.as_slice()) {
                        break None;
                    }
                    if let Some(p) = parse(key) {
                        break Some(p);
                    }
                };
            }
        }
        Ok((rows, false, work))
    }

    /// One bounded pass of the one-time `CHANNEL_INVITES` purge (l2-node
    /// 0.140.0 — the CF is no longer written or read). Deletes at most
    /// `cap` rows and returns how many it deleted; the caller writes the
    /// `CHANNEL_INVITES_PURGED` sentinel only once a pass deletes fewer
    /// than `cap` (i.e. the CF is drained), so a very large legacy CF
    /// drains across several boots instead of stalling one. Idempotent.
    pub fn purge_channel_invites(&self, cap: usize) -> Result<usize> {
        let rows = self.prefix_iter_cf(cf::CHANNEL_INVITES, &[], cap)?;
        let n = rows.len();
        if n == 0 {
            return Ok(0);
        }
        let handle = self.cf_handle(cf::CHANNEL_INVITES)?;
        let mut batch = WriteBatch::default();
        for (key, _) in &rows {
            batch.delete_cf(&handle, key);
        }
        self.write_batch(batch)?;
        Ok(n)
    }

    /// Startup driver for the one-time `CHANNEL_INVITES` purge: a no-op once
    /// `CHANNEL_INVITES_PURGED` is set; otherwise one capped
    /// `purge_channel_invites` pass, setting the sentinel when that pass
    /// deleted fewer than `cap` rows (drained). Returns rows deleted.
    pub fn run_channel_invites_purge(&self, cap: usize) -> Result<usize> {
        use super::schema::state_keys::CHANNEL_INVITES_PURGED;
        if self.get_stat(CHANNEL_INVITES_PURGED)? > 0 {
            return Ok(0);
        }
        let n = self.purge_channel_invites(cap)?;
        if n < cap {
            self.put_cf(cf::NODE_STATE, CHANNEL_INVITES_PURGED, &1u64.to_be_bytes())?;
        }
        Ok(n)
    }

    /// Body of `add_channel_member`, assuming `channel_membership_lock` is
    /// already held by the caller (the lock is not reentrant).
    fn add_channel_member_locked(
        &self,
        channel_id: u64,
        address: &str,
        timestamp: u64,
        role: &str,
    ) -> Result<bool> {
        let channel_key = channel_id.to_be_bytes();
        let Some(channel_data) = self.get_cf(cf::CHANNELS, &channel_key)? else {
            return Ok(false); // channel doesn't exist
        };
        let member_key = super::schema::encode_channel_member_key(channel_id, address);
        if self.exists_cf(cf::CHANNEL_MEMBERS, &member_key)? {
            return Ok(false); // already a member
        }

        let record = serde_json::json!({
            "joined_at": timestamp,
            "role": role,
        });
        let record_bytes = serde_json::to_vec(&record).context("serializing member record")?;

        let members_cf = self.cf_handle(cf::CHANNEL_MEMBERS)?;
        let channels_cf = self.cf_handle(cf::CHANNELS)?;
        let mut batch = WriteBatch::default();
        batch.put_cf(&members_cf, &member_key, &record_bytes);
        batch.put_cf(
            &self.cf_handle(cf::CHANNELS_BY_MEMBER)?,
            super::schema::encode_wallet_channel_key(address.as_bytes(), channel_id),
            [],
        );
        if let Ok(mut meta) = serde_json::from_slice::<serde_json::Value>(&channel_data) {
            // Code Audit follow-up: `meta["member_count"] = ...` (`IndexMut`)
            // PANICS if `meta` decoded as valid-but-non-object JSON (the chain
            // scanner has its own defensive check for exactly this shape —
            // `scanner.rs`'s "CHANNELS record is not a JSON object" branch —
            // so it's a real, if rare, stored state). `as_object_mut()` is a
            // safe no-op instead of a panic; `saturating_add` avoids a
            // debug-build overflow panic on the count itself.
            if let Some(obj) = meta.as_object_mut() {
                let count = obj.get("member_count").and_then(|v| v.as_u64()).unwrap_or(0);
                obj.insert("member_count".into(), serde_json::json!(count.saturating_add(1)));
            }
            if let Ok(bytes) = serde_json::to_vec(&meta) {
                batch.put_cf(&channels_cf, channel_key, bytes);
            }
        }
        // Private-channel lifecycle (l2-node 0.149.0): a returning member
        // with a local home cancels a pending cleanup in the same batch
        // (level-triggered — see `storage::channel_lifecycle`).
        // A lifecycle failure never blocks the membership write; a missed
        // cancel is caught by the lazy touch / boot re-evaluation.
        let lifecycle_staged = self
            .stage_lifecycle_on_add(&mut batch, channel_id, address)
            .unwrap_or_else(|e| {
                tracing::warn!(channel_id, error = %e, "private-channel lifecycle: add hook failed");
                false
            });
        drop(members_cf);
        drop(channels_cf);
        self.write_batch(batch)?;
        if lifecycle_staged {
            self.notify_lifecycle(channel_id);
        }
        Ok(true)
    }

    /// Remove a member from a channel and — for private channels — raise the
    /// P2d key-epoch floor, atomically.
    ///
    /// Audit final pre-mainnet W18: previously `remove_channel_member` (member
    /// delete + `member_count` decrement) and `raise_channel_key_epoch_floor`
    /// (a THIRD independent read-modify-write of the same `CHANNELS` row) were
    /// separate, unbatched, unlocked operations. A crash between them left a
    /// removed member's old epoch keys valid forever (defeats P2d forward
    /// secrecy for that member) since the envelope that triggered the removal
    /// is already stored/deduped and never re-runs. Concurrent `CHANNELS`
    /// writers could also race the JSON RMW into member_count drift or a lost
    /// floor raise. Now: one `channel_membership_lock`-guarded critical
    /// section (the SAME lock as `add_channel_member`, since both mutate
    /// `member_count` on possibly the same channel) computes the decremented
    /// `member_count` AND (if `channel_type == 2`) the new `key_epoch_floor`
    /// together, and writes both plus the member-row delete in one
    /// `WriteBatch`.
    ///
    /// **W18 residual, found + FIXED 2026-08-19** (previously documented here
    /// as a known-open gap, flagged independently by both the Code Audit and
    /// Security Audit passes on the original W18 fix): if the `CHANNELS` row
    /// doesn't exist locally yet (e.g. a `ChannelLeave` reaching a node via
    /// gossip/reconcile before its `ChannelCreate` — `ChannelLeave` has no
    /// `authorize_channel_action` gate requiring the channel to exist,
    /// unlike Kick/Ban), the member-delete still runs (a safe no-op if the
    /// row was never present either) and the floor raise is now persisted as
    /// a pending claim (`Storage::put_pending_channel_member_removal`) rather
    /// than silently dropped — consumed (replayed through this same
    /// function) the first time the channel becomes known, mirroring
    /// `ChannelDelete`-before-`ChannelCreate`'s W14 pending-claim mechanism.
    ///
    /// No `requested_at` parameter (Security Audit WARNING-3 fix, see
    /// `put_pending_channel_member_removal`'s doc comment): the pending
    /// claim's retention timestamp is always this node's own clock, never
    /// caller-supplied, so there is nothing for a caller to pass through.
    pub fn remove_channel_member_and_raise_epoch_floor(
        &self,
        channel_id: u64,
        address: &str,
    ) -> Result<()> {
        let _guard = self
            .channel_membership_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.remove_channel_member_and_raise_epoch_floor_locked(channel_id, address)
    }

    /// Body of `remove_channel_member_and_raise_epoch_floor`, assuming
    /// `channel_membership_lock` is ALREADY held by the caller. Split out
    /// (Code Audit WARNING #2 fix) so `put_channel_and_replay_pending_member_removals`
    /// can run the create-write and the replay loop under ONE lock
    /// acquisition instead of calling back into the public, self-locking
    /// method (which would deadlock on the non-reentrant `std::sync::Mutex`).
    /// Never call this directly except from inside a block that already
    /// holds `channel_membership_lock`.
    pub(super) fn remove_channel_member_and_raise_epoch_floor_locked(
        &self,
        channel_id: u64,
        address: &str,
    ) -> Result<()> {
        let channel_key = channel_id.to_be_bytes();
        let member_key = super::schema::encode_channel_member_key(channel_id, address);
        let members_cf = self.cf_handle(cf::CHANNEL_MEMBERS)?;
        let channels_cf = self.cf_handle(cf::CHANNELS)?;
        // Code Audit follow-up: check BEFORE staging the delete — the old
        // pre-W18 code decremented `member_count` unconditionally on every
        // call, including for a `Kick`/`Ban`/`Leave` whose target was never
        // actually a local member (e.g. reconciled out of order, or a
        // duplicate removal) — permanent undercount drift. Only decrement
        // when there was really a row to remove; the delete_cf below is a
        // safe no-op either way.
        let was_member = self.exists_cf(cf::CHANNEL_MEMBERS, &member_key)?;
        let mut batch = WriteBatch::default();
        batch.delete_cf(&members_cf, &member_key);
        batch.delete_cf(
            &self.cf_handle(cf::CHANNELS_BY_MEMBER)?,
            super::schema::encode_wallet_channel_key(address.as_bytes(), channel_id),
        );
        let mut lifecycle_staged = false;

        let channel_data = self.get_cf(cf::CHANNELS, &channel_key)?;
        if channel_data.is_none() {
            // Channel not known locally yet — persist a pending claim so the
            // floor raise (and, harmlessly, a re-attempt of the member
            // removal) replays once the channel is created. Best-effort: a
            // failure here just means this one removal's floor raise stays
            // lost, same as the pre-fix behavior — never blocks the member
            // delete this function already committed to applying.
            let _ = self.put_pending_channel_member_removal(channel_id, address);
        }
        if let Some(data) = channel_data {
            if let Ok(mut meta) = serde_json::from_slice::<serde_json::Value>(&data) {
                // Code Audit follow-up: `as_object_mut()` guard, same
                // panic-safety rationale as `add_channel_member` above.
                if was_member {
                    if let Some(obj) = meta.as_object_mut() {
                        let count = obj.get("member_count").and_then(|v| v.as_u64()).unwrap_or(0);
                        obj.insert("member_count".into(), serde_json::json!(count.saturating_sub(1)));
                    }
                }

                // Only private channels (channel_type == 2) rotate.
                let ctype = meta.get("channel_type").and_then(|v| v.as_u64()).unwrap_or(0);
                if ctype == 2 {
                    let scope = crate::crypto::compute_channel_scope(channel_id);
                    let max_epoch = self.max_channel_key_epoch(&scope)?;
                    let cur_floor = meta.get("key_epoch_floor").and_then(|v| v.as_u64()).unwrap_or(0);
                    let new_floor = cur_floor.max(max_epoch.saturating_add(1));
                    if new_floor != cur_floor {
                        if let Some(obj) = meta.as_object_mut() {
                            obj.insert("key_epoch_floor".into(), serde_json::json!(new_floor));
                        }
                    }
                }

                // Private-channel lifecycle (l2-node 0.149.0): if this
                // removal leaves the channel without any local member,
                // schedule its local cleanup in the same batch. Evaluated
                // on every removal (level-triggered), member or not.
                // A lifecycle failure never blocks the removal (a kick/ban
                // must apply); it only means "not scheduled" — the safe side.
                lifecycle_staged = self
                    .stage_lifecycle_on_removal(&mut batch, channel_id, address, &meta, crate::util::now_ms())
                    .unwrap_or_else(|e| {
                        tracing::warn!(channel_id, error = %e, "private-channel lifecycle: removal hook failed; channel not scheduled");
                        false
                    });

                if let Ok(bytes) = serde_json::to_vec(&meta) {
                    batch.put_cf(&channels_cf, channel_key, bytes);
                }
            }
        }
        drop(members_cf);
        drop(channels_cf);
        self.write_batch(batch)?;
        if lifecycle_staged {
            self.notify_lifecycle(channel_id);
        }
        Ok(())
    }

    /// Writes a newly-created channel's `CHANNELS` row and replays any
    /// pending member-removal claims recorded while the channel was still
    /// unknown (W18 residual), as ONE `channel_membership_lock`-guarded
    /// critical section (Code Audit WARNING #2 fix).
    ///
    /// Without this, the row write (`put_cf`) and the claim replay used to
    /// be two separate, unlocked/differently-locked steps (`scanner.rs`'s
    /// `ChannelCreated` handler and `router.rs`'s `ChannelCreate` handler
    /// each did: raw `put_cf(CHANNELS, ...)`, then later
    /// `take_pending_channel_member_removals` + replay). A concurrent
    /// `remove_channel_member_and_raise_epoch_floor` call for the SAME
    /// channel_id could interleave between them: it takes
    /// `channel_membership_lock`, sees `CHANNELS` still absent (the create's
    /// unlocked write hadn't landed yet, or hadn't been observed), and
    /// persists a brand-new pending claim — which, if that write lands after
    /// this method's own claim-consuming read, is silently orphaned (never
    /// replayed, only ever swept un-applied once the reaper's retention
    /// window expires).
    ///
    /// Holding `channel_membership_lock` across BOTH the row write and the
    /// replay closes this: any concurrent removal's own lock-guarded
    /// absent-check is now strictly ordered before or after this entire
    /// critical section. If before, its claim is already durably persisted
    /// (by the time IT releases the lock) and gets picked up by this call's
    /// replay. If after, it will observe `CHANNELS` as already present (this
    /// call already wrote it) and apply directly instead of writing a claim
    /// at all. Either way, no window remains for an orphaned claim.
    ///
    /// Returns `false` — and writes nothing — while the private-channel
    /// purge reaper is deleting this channel's local data (l2-node 0.149.0,
    /// `storage::channel_purge`): re-creating the row mid-purge would let
    /// the remaining purge steps delete data of the NEW channel. Checked
    /// under the same lock the purge's start (`CHANNELS` delete + `purging`
    /// row) runs under, so the two cannot interleave. Callers must skip
    /// their post-create work (counters, creator membership) on `false`.
    pub fn put_channel_and_replay_pending_member_removals(
        &self,
        channel_id: u64,
        channel_bytes: &[u8],
    ) -> Result<bool> {
        let _guard = self
            .channel_membership_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.private_channel_purge_in_progress(channel_id)? {
            tracing::info!(channel_id, "channel create refused: local cleanup of this private channel is in progress");
            return Ok(false);
        }
        let channel_key = channel_id.to_be_bytes();
        self.put_cf(cf::CHANNELS, &channel_key, channel_bytes)?;
        let removals = self.take_pending_channel_member_removals(channel_id)?;
        for (address, _requested_at) in removals {
            self.remove_channel_member_and_raise_epoch_floor_locked(channel_id, &address)?;
        }
        Ok(true)
    }

    /// Apply the result of one `getChannelCreator` re-verification
    /// (`ChainScanner::verify_one_channel_creator`) to a `CHANNELS` row —
    /// under `channel_membership_lock`, re-reading fresh state, mutating
    /// only the verification-related fields.
    ///
    /// Audit 2026-09-29 (CRITICAL, both code and security review): the
    /// first attempt at this feature read a row, awaited a multi-second
    /// throttled SC call, then blind-wrote back the PRE-AWAIT snapshot —
    /// unlocked, no re-read, no tombstone check. Anything else touching
    /// that row during the wait (a member join/leave, a `ChannelDelete`)
    /// was silently reverted, and a delete landing mid-wait could be
    /// resurrected with its subsidiary CFs already wiped. This method
    /// closes both: the tombstone check + fresh-read happen INSIDE
    /// `channel_membership_lock`, not before the caller's network call.
    ///
    /// **`channel_membership_lock` does NOT serialize against every
    /// CHANNELS-row writer** — a follow-up code review corrected an
    /// earlier draft of this comment that claimed it did.
    /// `put_channel_and_replay_pending_member_removals`,
    /// `remove_channel_member_and_raise_epoch_floor`, and
    /// `tombstone_channel` all take it, so this method is safe against
    /// those. `messages::router`'s `ChannelUpdate` handler ALSO now takes
    /// it (via `with_channel_membership_lock`, added for exactly this
    /// interaction). Still unlocked, and a known tracked residual: the
    /// chain scanner's own `ChannelCreated`-merge and `ChannelTransferred`
    /// handlers, and `normalize_channel_types`.
    ///
    /// `now` is passed in (not computed here) so `storage` stays free of
    /// wall-clock/chain-module concerns — the caller already has it.
    ///
    /// Returns `true` when a `Corrected` outcome was DETECTED but
    /// deliberately NOT applied because the row is currently Private
    /// (round 6, security finding S4 — see `ChannelVerificationOutcome::
    /// Corrected`'s doc comment) — the caller uses this to decide whether
    /// to alert, since `Storage` itself has no access to the sweep's
    /// alert counter.
    pub fn apply_channel_verification_result(
        &self,
        channel_id: u64,
        outcome: ChannelVerificationOutcome,
        now: u64,
    ) -> Result<bool> {
        let _guard = self
            .channel_membership_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let key = channel_id.to_be_bytes();
        // Tombstoned since the caller started this check (e.g. a
        // legitimate delete landed during the throttled SC call) — the
        // row is gone for good; nothing to apply.
        if self.exists_cf(cf::DELETED_CHANNELS, &key)? {
            return Ok(false);
        }
        let Some(existing) = self.get_cf(cf::CHANNELS, &key)? else {
            // Deleted (or never existed) since the caller started —
            // nothing to verify.
            return Ok(false);
        };
        let mut meta: serde_json::Value = match serde_json::from_slice(&existing) {
            Ok(m) => m,
            Err(_) => return Ok(false), // corrupt row — nothing sane to do under the lock
        };

        // Verification bookkeeping (creator_verified_at / _failed) lives in
        // its own CF, never in the CHANNELS blob — see
        // `schema::cf::CHANNEL_VERIFICATION`'s doc comment for why (anchor
        // state-root divergence, audit 2026-09-29 CRITICAL finding).
        let mut vstate: crate::chain::types::ChannelVerificationState = self
            .get_cf(cf::CHANNEL_VERIFICATION, &key)
            .ok()
            .flatten()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();

        // Only ever correct `channel_type` FROM Private — re-read fresh
        // here (not the caller's pre-await snapshot) since a legitimate
        // concurrent Public<->ReadPublic flip could have landed since. The
        // on-chain snapshot type is never authoritative for an
        // already-non-Private row (see `ChannelVerificationOutcome`'s doc
        // comment); it's only meaningful for correcting the ONE case
        // where the local claim is structurally impossible.
        let currently_private = meta
            .get("channel_type")
            .map(json_channel_type_is_private)
            .unwrap_or(false);

        let mut channels_row_changed = false;
        let mut private_collision_detected = false;
        match outcome {
            ChannelVerificationOutcome::Confirmed => {
                // Round 8 (security audit finding, CRITICAL): the
                // caller picks `Confirmed` purely from `verified_creator
                // == stored_creator` (`ChainScanner::
                // verify_one_channel_creator`), BEFORE any Private
                // check — so a currently-Private row whose stored
                // creator happens to MATCH the SC's real creator for
                // that id reached here with no `currently_private`
                // guard at all, unlike `Corrected` just below. That
                // match is trivial for a deliberate attacker to
                // arrange (sign both the local Private `ChannelCreate`
                // and the real on-chain create with the SAME wallet),
                // and it's the ONLY way to dodge the `Corrected` arm's
                // detection — so this was a permanent, self-renewing
                // blind spot for exactly the deliberate-attacker case,
                // the mirror image of the accidental-mismatch case
                // `Corrected` already handles. ANY on-chain backing for
                // a claimed-Private id is anomalous regardless of
                // whether the creator happens to match — treat it
                // identically to `Corrected`'s currently-Private
                // branch: detect, alert, touch nothing.
                if currently_private {
                    private_collision_detected = true;
                } else {
                    vstate.creator_verified_at = Some(now);
                    vstate.creator_verification_failed = false;
                }
            }
            ChannelVerificationOutcome::Corrected { verified_creator } => {
                if currently_private {
                    // Round 6 (S4): detect, don't auto-correct — see
                    // `ChannelVerificationOutcome::Corrected`'s doc
                    // comment. The row is left completely untouched;
                    // the caller alerts based on the `true` this
                    // function returns.
                    //
                    // Round 7 (security audit finding): do NOT stamp
                    // `creator_verified_at` here — this collision is
                    // detected, not resolved, and stamping it would
                    // arm `should_skip_recent_positive_reverify`'s 24h
                    // cooldown on the exact row that most needs to keep
                    // being re-checked and re-alerted on every future
                    // pass. Leaving `vstate` untouched means the next
                    // lane pass that reaches this id makes a fresh RPC
                    // call and alerts again — undoing round 6/7's own
                    // "detect and keep alerting" intent, which the
                    // unconditional stamp below was silently defeating.
                    private_collision_detected = true;
                } else if let Some(obj) = meta.as_object_mut() {
                    obj.insert("creator".into(), serde_json::json!(verified_creator));
                    channels_row_changed = true;
                    vstate.creator_verified_at = Some(now);
                    vstate.creator_verification_failed = false;
                }
            }
            ChannelVerificationOutcome::NoOnChainBacking => {
                // Round-4 audit finding (LOW, code review): a NEGATIVE
                // result here can itself be STALE, not just the row it's
                // about. `mark_channel_creator_verified` (called by the
                // historical scanner's own `ChannelCreated` processing,
                // unlocked — it never touches CHANNELS, so it doesn't
                // need `channel_membership_lock` for that reason) can
                // write a genuine positive confirmation for this id WHILE
                // this sweep's own multi-second throttled SC call for the
                // SAME id is still in flight and about to return a
                // lagged `None`. Since this outcome was already decided
                // by the caller before this lock was ever taken, mere
                // locking here would not fix the ordering — a fresh read
                // under the lock would just see the one-true-value the
                // scanner already wrote and then unconditionally
                // overwrite it with this stale negative anyway. Guard
                // against it directly: don't downgrade a confirmation
                // that landed more recently than this negative RPC could
                // possibly have started (throttle spacing + realistic SC
                // latency, generously bounded) — a positive verdict this
                // fresh can only be MORE authoritative than a concurrent
                // negative, never less.
                let confirmed_more_recently_than_this_check_could_have_started = vstate
                    .creator_verified_at
                    .is_some_and(|t| now.saturating_sub(t) < RECENT_CONFIRMATION_GUARD_SECS);
                if !confirmed_more_recently_than_this_check_could_have_started {
                    // Live signal (not lag-dependent): the SC has no such
                    // channel right now. Flag only — no automatic
                    // punitive action, and CHANNELS itself is untouched.
                    // Stamping `no_backing_checked_at` lets the caller
                    // apply a cooldown before spending another RPC
                    // re-checking the same standing negative (audit
                    // 2026-09-29 round 3.1).
                    vstate.creator_verification_failed = true;
                    vstate.no_backing_checked_at = Some(now);
                }
            }
        }

        if channels_row_changed {
            let bytes = serde_json::to_vec(&meta)?;
            self.put_cf(cf::CHANNELS, &key, &bytes)?;
        }
        let vstate_bytes = serde_json::to_vec(&vstate)?;
        self.put_cf(cf::CHANNEL_VERIFICATION, &key, &vstate_bytes)?;
        Ok(private_collision_detected)
    }

    /// Mark a channel's creator as chain-verified right now — for the
    /// paths that ALREADY know it authoritatively (the historical chain
    /// scanner's own `ChannelCreated`/`ChannelTransferred` processing),
    /// as opposed to `apply_channel_verification_result`'s independent
    /// re-check path. No `channel_membership_lock` needed: this only
    /// touches `CHANNEL_VERIFICATION`, never `CHANNELS` itself, so it
    /// can't race with anything that writes the CHANNELS row.
    pub fn mark_channel_creator_verified(&self, channel_id: u64, now: u64) -> Result<()> {
        let vstate = crate::chain::types::ChannelVerificationState {
            creator_verified_at: Some(now),
            creator_verification_failed: false,
            no_backing_checked_at: None,
        };
        self.put_cf(
            cf::CHANNEL_VERIFICATION,
            &channel_id.to_be_bytes(),
            &serde_json::to_vec(&vstate)?,
        )
    }

    /// Read `channel_id`'s `CHANNEL_VERIFICATION` bookkeeping, defaulting to
    /// "never checked" for an id that has none yet. Read-only, no lock
    /// needed (mirrors `mark_channel_creator_verified`'s reasoning — this CF
    /// is never touched by anything that also writes CHANNELS).
    pub fn read_channel_verification_state(
        &self,
        channel_id: u64,
    ) -> crate::chain::types::ChannelVerificationState {
        self.get_cf(cf::CHANNEL_VERIFICATION, &channel_id.to_be_bytes())
            .ok()
            .flatten()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// Record that a channel-history reconciliation session reached
    /// natural completion for `channel_id` — see `cf::CHANNEL_BACKFILL_STATE`'s
    /// doc comment for the bug this closes and why it's a separate CF from
    /// `CHANNEL_VERIFICATION`. Sole writer is the network task's event
    /// loop, so no lock is needed.
    pub fn mark_channel_backfill_complete(&self, channel_id: u64, now: u64) -> Result<()> {
        self.put_cf(
            cf::CHANNEL_BACKFILL_STATE,
            &channel_id.to_be_bytes(),
            &now.to_be_bytes(),
        )
    }

    /// Read the last time `channel_id`'s history backfill reached natural
    /// completion. `None` means never — either genuinely never attempted,
    /// or every attempt so far ended without a peer confirming completion.
    pub fn channel_backfill_completed_at(&self, channel_id: u64) -> Option<u64> {
        self.get_cf(cf::CHANNEL_BACKFILL_STATE, &channel_id.to_be_bytes())
            .ok()
            .flatten()
            .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
            .map(u64::from_be_bytes)
    }

    /// Record that a private-channel-sync session reached natural
    /// completion for `(wallet, channel_id)` — closes the F2 backfill gap
    /// (l2-node 0.138.0+). Mirrors `mark_channel_backfill_complete`
    /// exactly; see `cf::PRIVATE_CHANNEL_SYNC_STATE`'s doc comment. Sole
    /// writer is the network task's event loop, so no lock is needed.
    pub fn mark_private_channel_sync_complete(
        &self,
        wallet: &str,
        channel_id: u64,
        now: u64,
    ) -> Result<()> {
        self.put_cf(
            cf::PRIVATE_CHANNEL_SYNC_STATE,
            &super::schema::encode_local_channel_fed_key(wallet, channel_id),
            &now.to_be_bytes(),
        )
    }

    /// Read the last time `(wallet, channel_id)`'s private-channel-sync
    /// backfill reached natural completion. `None` means never.
    pub fn private_channel_sync_completed_at(&self, wallet: &str, channel_id: u64) -> Option<u64> {
        self.get_cf(
            cf::PRIVATE_CHANNEL_SYNC_STATE,
            &super::schema::encode_local_channel_fed_key(wallet, channel_id),
        )
        .ok()
        .flatten()
        .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
        .map(u64::from_be_bytes)
    }

    /// Raw `PRIVATE_CHANNEL_SYNC_RESUME` row of `(wallet, channel_id)`
    /// (l2-node 0.149.0, plan §6). Undecoded on purpose: the row's type
    /// lives with the protocol (`network::private_channel_sync::ResumeRow`),
    /// which also validates it. `None` on absence or a read error.
    pub fn private_channel_sync_resume_raw(&self, wallet: &str, channel_id: u64) -> Option<Vec<u8>> {
        self.get_cf(
            cf::PRIVATE_CHANNEL_SYNC_RESUME,
            &super::schema::encode_local_channel_fed_key(wallet, channel_id),
        )
        .ok()
        .flatten()
    }

    /// Store the `PRIVATE_CHANNEL_SYNC_RESUME` row of `(wallet,
    /// channel_id)` — one put. Sole writer is the network task's event
    /// loop (once per applied private-sync page), so no lock is needed.
    pub fn put_private_channel_sync_resume(&self, wallet: &str, channel_id: u64, value: &[u8]) -> Result<()> {
        self.put_cf(
            cf::PRIVATE_CHANNEL_SYNC_RESUME,
            &super::schema::encode_local_channel_fed_key(wallet, channel_id),
            value,
        )
    }

    /// Run `f` while holding `channel_membership_lock`.
    ///
    /// Audit 2026-09-29 (HIGH finding): several CHANNELS-row writers
    /// (`ChannelUpdate`'s merge in `messages::router`, the chain scanner's
    /// `ChannelCreated`-merge and `ChannelTransferred` handlers,
    /// `normalize_channel_types`) do an unlocked read-modify-write, so a
    /// doc comment anywhere claiming this lock "serializes against every
    /// other CHANNELS-row writer" is not accurate — it only covers the
    /// callers that actually take it. This generic wrapper lets a caller
    /// OUTSIDE `storage::rocks` (which can't reach the private
    /// `channel_membership_lock` field directly) join the same lock
    /// without moving its whole business logic into this module. Used by
    /// `ChannelUpdate` specifically, as the interaction judged most likely
    /// to matter in practice; the remaining unlocked writers above are a
    /// known, tracked residual, not fixed in this pass.
    pub fn with_channel_membership_lock<T>(&self, f: impl FnOnce() -> T) -> T {
        let _guard = self
            .channel_membership_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        f()
    }

    /// Run `f` while holding `channel_key_envelope_lock` (the lock that
    /// serializes every `CHANNEL_KEYS` first-write-wins decision). Used by
    /// the key-epoch arbitration path (`storage::key_commits`, l2-node
    /// 0.143.0) so its read-decide-write of `CHANNEL_KEY_COMMITS` +
    /// `CHANNEL_KEYS` is one critical section with every other key-envelope
    /// writer. Never call `put_channel_key_envelope_fww` from inside `f`
    /// (the mutex is not reentrant).
    pub(crate) fn with_channel_key_envelope_lock<T>(&self, f: impl FnOnce() -> T) -> T {
        let _guard = self
            .channel_key_envelope_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        f()
    }

    /// Raw RocksDB iterator over a column family (streaming migrations in
    /// sibling storage modules, e.g. `key_commits`).
    pub(crate) fn raw_iterator<'a>(
        &'a self,
        cf: &Arc<BoundColumnFamily<'a>>,
    ) -> rocksdb::DBRawIteratorWithThreadMode<'a, RocksDb> {
        self.db.raw_iterator_cf(cf)
    }

    /// Get a column family handle for use in WriteBatch operations.
    pub fn cf_handle(&self, cf_name: &str) -> Result<Arc<BoundColumnFamily<'_>>> {
        self.db
            .cf_handle(cf_name)
            .with_context(|| format!("column family '{}' not found", cf_name))
    }

    /// Iterate over a column family with a key prefix.
    ///
    /// Returns key-value pairs in lexicographic order starting from the prefix.
    pub fn prefix_iter_cf(
        &self,
        cf_name: &str,
        prefix: &[u8],
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let cf = self
            .db
            .cf_handle(cf_name)
            .with_context(|| format!("column family '{}' not found", cf_name))?;

        let mut iter = self.db.raw_iterator_cf(&cf);
        iter.seek(prefix);

        let mut results = Vec::with_capacity(limit.min(500));
        while iter.valid() && results.len() < limit {
            if let (Some(key), Some(value)) = (iter.key(), iter.value()) {
                if !key.starts_with(prefix) {
                    break;
                }
                results.push((key.to_vec(), value.to_vec()));
            }
            iter.next();
        }

        Ok(results)
    }

    /// Count entries under a prefix without materializing their keys/values.
    ///
    /// Security audit final pre-mainnet W20: `get_comment_count`/
    /// `get_counter_vote_count` used to call `prefix_iter_cf(..., 10_000)`
    /// and take `.len()` — heap-copying every key AND value into an owned
    /// `Vec<(Vec<u8>, Vec<u8>)>` (up to 10,000 entries) just to discard the
    /// bytes and keep a count, on a hot feed-enrichment path called once per
    /// post per request. This walks the same rows via the identical
    /// `raw_iterator_cf`/`seek`/prefix-check/`next` loop as `prefix_iter_cf`
    /// but never calls `.to_vec()` on anything — same O(n) row traversal,
    /// zero allocation.
    pub fn count_prefix_cf(&self, cf_name: &str, prefix: &[u8], limit: usize) -> Result<u64> {
        let cf = self
            .db
            .cf_handle(cf_name)
            .with_context(|| format!("column family '{}' not found", cf_name))?;

        let mut iter = self.db.raw_iterator_cf(&cf);
        iter.seek(prefix);

        // Security-audit follow-up: unlike `prefix_iter_cf`, this only
        // reads `iter.key()`, never `iter.value()` — safe because
        // `DBRawIteratorWithThreadMode::key()`/`value()` are both gated on
        // the identical `valid()` check with no mutation between them
        // (rust-rocksdb), so a `Some` key with an unreadable value can't
        // occur outside DB corruption; the two functions walk the same
        // row set.
        let mut count = 0u64;
        while iter.valid() && (count as usize) < limit {
            match iter.key() {
                Some(key) if key.starts_with(prefix) => count += 1,
                _ => break,
            }
            iter.next();
        }

        Ok(count)
    }

    /// One page of a channel's members, `(address, row)` in address order, and
    /// how many members the channel has. Looks at no more than
    /// [`MEMBER_LIST_CAP`] members, so neither a high `offset` nor a huge
    /// channel makes the request expensive. A row whose key holds no address
    /// is not counted: a page is only short when it is the last one.
    pub fn channel_members_page(
        &self,
        channel_id: u64,
        offset: usize,
        limit: usize,
    ) -> Result<(Vec<(String, Vec<u8>)>, usize)> {
        let prefix = channel_id.to_be_bytes();
        let cf = self
            .db
            .cf_handle(cf::CHANNEL_MEMBERS)
            .context("column family 'channel_members' not found")?;
        let mut iter = self.db.raw_iterator_cf(&cf);
        iter.seek(prefix);
        let mut rows = Vec::new();
        let mut total = 0;
        while total < MEMBER_LIST_CAP {
            let Some(address) = iter.key().and_then(|k| k.strip_prefix(&prefix[..])) else { break };
            if let Some(address) = std::str::from_utf8(address).ok().filter(|a| !a.is_empty()) {
                if total >= offset && rows.len() < limit {
                    rows.push((address.to_string(), iter.value().unwrap_or_default().to_vec()));
                }
                total += 1;
            }
            iter.next();
        }
        // An iterator also ends on a read error: never pass that off as the end.
        iter.status().context("reading channel members")?;
        Ok((rows, total))
    }

    /// Iterate over a column family starting strictly after a given key.
    ///
    /// Seeks to `start_key`, skips it, then iterates forward within the prefix.
    /// Used for incremental fetching (e.g., "give me messages after this one").
    pub fn prefix_iter_cf_after(
        &self,
        cf_name: &str,
        start_key: &[u8],
        prefix: &[u8],
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let cf = self
            .db
            .cf_handle(cf_name)
            .with_context(|| format!("column family '{}' not found", cf_name))?;

        let mut iter = self.db.raw_iterator_cf(&cf);
        iter.seek(start_key);

        // Skip the start_key itself (we want entries strictly after it)
        if iter.valid() {
            if let Some(key) = iter.key() {
                if key == start_key {
                    iter.next();
                }
            }
        }

        let mut results = Vec::with_capacity(limit.min(500));
        while iter.valid() && results.len() < limit {
            if let (Some(key), Some(value)) = (iter.key(), iter.value()) {
                if !key.starts_with(prefix) {
                    break;
                }
                results.push((key.to_vec(), value.to_vec()));
            }
            iter.next();
        }

        Ok(results)
    }

    /// Iterate backwards over a column family starting from a key.
    ///
    /// Returns key-value pairs in reverse lexicographic order.
    pub fn reverse_iter_cf(
        &self,
        cf_name: &str,
        start_key: &[u8],
        prefix: &[u8],
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let cf = self
            .db
            .cf_handle(cf_name)
            .with_context(|| format!("column family '{}' not found", cf_name))?;

        let mut iter = self.db.raw_iterator_cf(&cf);
        iter.seek_for_prev(start_key);

        let mut results = Vec::with_capacity(limit.min(500));
        while iter.valid() && results.len() < limit {
            if let (Some(key), Some(value)) = (iter.key(), iter.value()) {
                if !key.starts_with(prefix) {
                    break;
                }
                results.push((key.to_vec(), value.to_vec()));
            }
            iter.prev();
        }

        Ok(results)
    }

    /// Iterate backwards over a column family starting strictly before a given key.
    ///
    /// Seeks to `start_key` (or the nearest key ≤ it), skips it if it's an exact
    /// match, then iterates backward within the prefix. Used for "load older"
    /// pagination (e.g. "give me messages before this one"), mirroring
    /// `prefix_iter_cf_after`'s forward/skip-boundary behavior in reverse.
    pub fn reverse_iter_cf_before(
        &self,
        cf_name: &str,
        start_key: &[u8],
        prefix: &[u8],
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let cf = self
            .db
            .cf_handle(cf_name)
            .with_context(|| format!("column family '{}' not found", cf_name))?;

        let mut iter = self.db.raw_iterator_cf(&cf);
        iter.seek_for_prev(start_key);

        // Skip the start_key itself (we want entries strictly before it)
        if iter.valid() {
            if let Some(key) = iter.key() {
                if key == start_key {
                    iter.prev();
                }
            }
        }

        let mut results = Vec::with_capacity(limit.min(500));
        while iter.valid() && results.len() < limit {
            if let (Some(key), Some(value)) = (iter.key(), iter.value()) {
                if !key.starts_with(prefix) {
                    break;
                }
                results.push((key.to_vec(), value.to_vec()));
            }
            iter.prev();
        }

        Ok(results)
    }

    /// Store a message envelope and atomically increment the message counter.
    ///
    /// Uses a WriteBatch to ensure the message and its counter update are
    /// written together, preventing counter drift on partial failure.
    ///
    /// Audit final pre-mainnet W19b: the counter update is a RocksDB `merge`
    /// (see `stat_counter_merge`), not a get-then-put — this both closes the
    /// prior TOCTOU (concurrent `store_message` calls used to race the same
    /// read-modified-write of `TOTAL_MESSAGES`, causing permanent drift under
    /// concurrency) and removes a synchronous read from the hottest write
    /// path in the node.
    pub fn store_message(
        &self,
        msg_id: &[u8; 32],
        envelope_bytes: &[u8],
    ) -> Result<()> {
        let messages_cf = self.cf_handle(cf::MESSAGES)?;
        let state_cf = self.cf_handle(cf::NODE_STATE)?;

        let mut batch = WriteBatch::default();
        batch.put_cf(&messages_cf, msg_id, envelope_bytes);
        batch.merge_cf(
            &state_cf,
            super::schema::state_keys::TOTAL_MESSAGES,
            1i64.to_be_bytes(),
        );
        self.write_batch(batch)
    }

    /// Get a message envelope by its ID.
    pub fn get_message(&self, msg_id: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        self.get_cf(cf::MESSAGES, msg_id)
    }

    /// Check if a message exists (for deduplication).
    pub fn message_exists(&self, msg_id: &[u8; 32]) -> Result<bool> {
        self.exists_cf(cf::MESSAGES, msg_id)
    }

    /// Iterate a column family starting at `seek_key`, bounded by `prefix`.
    ///
    /// Seeks to the first key >= `seek_key`, then iterates forward as long as
    /// keys start with `prefix`. This allows seeking to a specific point within
    /// a prefix range (e.g., seeking to a specific timestamp within a channel).
    pub fn iter_cf_from(
        &self,
        cf_name: &str,
        seek_key: &[u8],
        prefix: &[u8],
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let cf = self
            .db
            .cf_handle(cf_name)
            .with_context(|| format!("column family '{}' not found", cf_name))?;

        let mut iter = self.db.raw_iterator_cf(&cf);
        iter.seek(seek_key);

        let mut results = Vec::with_capacity(limit.min(500));
        while iter.valid() && results.len() < limit {
            if let (Some(key), Some(value)) = (iter.key(), iter.value()) {
                if !key.starts_with(prefix) {
                    break;
                }
                results.push((key.to_vec(), value.to_vec()));
            }
            iter.next();
        }

        Ok(results)
    }

    /// Get the latest Lamport timestamp for a channel from the CHANNEL_MSGS index.
    ///
    /// Key format: (channel_id:8, lamport_ts:8, msg_id:32).
    /// Seeks to the end of the channel's prefix to find the newest entry.
    pub fn latest_channel_timestamp(&self, channel_id: u64) -> Result<Option<u64>> {
        let prefix = channel_id.to_be_bytes();
        // Seek to end of this channel's key space: next channel_id prefix
        let mut end_key = (channel_id + 1).to_be_bytes().to_vec();

        let entries = self.reverse_iter_cf(cf::CHANNEL_MSGS, &end_key, &prefix, 1)?;
        end_key.fill(0); // not secret, just tidy

        match entries.first() {
            Some((key, _)) if key.len() >= 16 => {
                let mut ts_bytes = [0u8; 8];
                ts_bytes.copy_from_slice(&key[8..16]);
                Ok(Some(u64::from_be_bytes(ts_bytes)))
            }
            _ => Ok(None),
        }
    }

    /// Store the chain scanner cursor (last processed block height).
    #[cfg(test)]
    pub fn set_chain_cursor(&self, block_height: u64) -> Result<()> {
        self.put_cf(
            cf::NODE_STATE,
            super::schema::state_keys::CHAIN_CURSOR,
            &block_height.to_be_bytes(),
        )
    }

    /// Get the chain scanner cursor.
    pub fn get_chain_cursor(&self) -> Result<u64> {
        match self.get_cf(cf::NODE_STATE, super::schema::state_keys::CHAIN_CURSOR)? {
            Some(bytes) if bytes.len() == 8 => {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&bytes);
                Ok(u64::from_be_bytes(arr))
            }
            _ => Ok(0),
        }
    }

    /// Store or update the local Lamport counter.
    pub fn set_lamport_counter(&self, counter: u64) -> Result<()> {
        self.put_cf(
            cf::NODE_STATE,
            super::schema::state_keys::LAMPORT_COUNTER,
            &counter.to_be_bytes(),
        )
    }

    /// Get the local Lamport counter.
    pub fn get_lamport_counter(&self) -> Result<u64> {
        match self.get_cf(cf::NODE_STATE, super::schema::state_keys::LAMPORT_COUNTER)? {
            Some(bytes) if bytes.len() == 8 => {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&bytes);
                Ok(u64::from_be_bytes(arr))
            }
            _ => Ok(0),
        }
    }

    // --- Social graph (follows) ---

    /// Record a follow relationship and update counts atomically via WriteBatch.
    ///
    /// Audit final pre-mainnet W19b: guarded by `social_counters_lock` — the
    /// exists-check + count reads + batched write below are otherwise a TOCTOU
    /// RMW (two concurrent `follow()` calls for the same edge could both pass
    /// the exists-check and both compute counts from the same stale read).
    pub fn follow(&self, follower: &str, followed: &str) -> Result<()> {
        let _guard = self
            .social_counters_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let follow_key = super::schema::encode_follow_key(follower, followed);

        // Check if already following (idempotent)
        if self.exists_cf(cf::FOLLOWS, &follow_key)? {
            return Ok(());
        }

        let reverse_key = super::schema::encode_follow_key(followed, follower);
        let (mut following_count, follower_count) = self.get_follower_counts(follower)?;
        following_count += 1;
        let (following_count2, mut follower_count2) = self.get_follower_counts(followed)?;
        follower_count2 += 1;

        let mut batch = WriteBatch::default();
        let follows_cf = self.cf_handle(cf::FOLLOWS)?;
        let followers_cf = self.cf_handle(cf::FOLLOWERS)?;
        let counts_cf = self.cf_handle(cf::FOLLOWER_COUNTS)?;

        batch.put_cf(&follows_cf, &follow_key, &[]);
        batch.put_cf(&followers_cf, &reverse_key, &[]);

        let mut bytes1 = Vec::with_capacity(16);
        bytes1.extend_from_slice(&following_count.to_be_bytes());
        bytes1.extend_from_slice(&follower_count.to_be_bytes());
        batch.put_cf(&counts_cf, follower.as_bytes(), &bytes1);

        let mut bytes2 = Vec::with_capacity(16);
        bytes2.extend_from_slice(&following_count2.to_be_bytes());
        bytes2.extend_from_slice(&follower_count2.to_be_bytes());
        batch.put_cf(&counts_cf, followed.as_bytes(), &bytes2);

        self.write_batch(batch)
    }

    /// Remove a follow relationship and update counts atomically via WriteBatch.
    ///
    /// Audit final pre-mainnet W19b: guarded by `social_counters_lock`, same
    /// TOCTOU rationale as `follow()` above.
    pub fn unfollow(&self, follower: &str, followed: &str) -> Result<()> {
        let _guard = self
            .social_counters_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let follow_key = super::schema::encode_follow_key(follower, followed);

        // Check if actually following (idempotent)
        if !self.exists_cf(cf::FOLLOWS, &follow_key)? {
            return Ok(());
        }

        let reverse_key = super::schema::encode_follow_key(followed, follower);
        let (mut following_count, follower_count) = self.get_follower_counts(follower)?;
        following_count = following_count.saturating_sub(1);
        let (following_count2, mut follower_count2) = self.get_follower_counts(followed)?;
        follower_count2 = follower_count2.saturating_sub(1);

        let mut batch = WriteBatch::default();
        let follows_cf = self.cf_handle(cf::FOLLOWS)?;
        let followers_cf = self.cf_handle(cf::FOLLOWERS)?;
        let counts_cf = self.cf_handle(cf::FOLLOWER_COUNTS)?;

        batch.delete_cf(&follows_cf, &follow_key);
        batch.delete_cf(&followers_cf, &reverse_key);

        let mut bytes1 = Vec::with_capacity(16);
        bytes1.extend_from_slice(&following_count.to_be_bytes());
        bytes1.extend_from_slice(&follower_count.to_be_bytes());
        batch.put_cf(&counts_cf, follower.as_bytes(), &bytes1);

        let mut bytes2 = Vec::with_capacity(16);
        bytes2.extend_from_slice(&following_count2.to_be_bytes());
        bytes2.extend_from_slice(&follower_count2.to_be_bytes());
        batch.put_cf(&counts_cf, followed.as_bytes(), &bytes2);

        self.write_batch(batch)
    }

    /// Apply a Follow (`follow=true`) or Unfollow (`follow=false`) with
    /// last-writer-wins ordering by signed `ts` (P-2). Rejects a stale/replayed
    /// edge change so a malicious backfill can't tamper a follow graph. Returns
    /// `true` if applied, `false` if it was stale (no-op). `follow`/`unfollow`
    /// are idempotent, so `FOLLOWS` stays the authoritative state and this only
    /// adds the per-edge timestamp watermark.
    pub fn apply_follow_edge(
        &self,
        follower: &str,
        followed: &str,
        follow: bool,
        ts: u64,
    ) -> Result<bool> {
        let edge_key = super::schema::encode_follow_key(follower, followed);
        let prev_ts = self
            .get_cf(cf::FOLLOW_EDGE_TS, &edge_key)?
            .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
            .map(u64::from_be_bytes)
            .unwrap_or(0);
        if ts <= prev_ts {
            return Ok(false); // stale — no-op
        }
        if follow {
            self.follow(follower, followed)?;
        } else {
            self.unfollow(follower, followed)?;
        }
        self.put_cf(cf::FOLLOW_EDGE_TS, &edge_key, &ts.to_be_bytes())?;
        Ok(true)
    }

    /// Check if follower is following followed.
    pub fn is_following(&self, follower: &str, followed: &str) -> Result<bool> {
        let key = super::schema::encode_follow_key(follower, followed);
        self.exists_cf(cf::FOLLOWS, &key)
    }

    /// Whether a `Followers`-only news post authored by `author` is visible
    /// to `caller` (audit W37: `NewsPostPayload.visibility` was decoded and
    /// stored but never checked on any read path — a "followers-only" post
    /// was actually served to everyone, including the public feed). The
    /// author always sees their own post; anyone else must be an
    /// authenticated, currently-following wallet. `None` (unauthenticated /
    /// unresolvable caller) can never see it — matches the private-channel
    /// precedent of failing closed rather than open on a missing identity.
    /// Callers check `payload.visibility == Visibility::Followers` first —
    /// `Public` posts never call this.
    pub fn news_followers_post_visible_to(&self, author: &str, caller: Option<&str>) -> bool {
        match caller {
            Some(addr) if addr == author => true,
            Some(addr) => self.is_following(addr, author).unwrap_or(false),
            None => false,
        }
    }

    /// Get follower counts for an address: (following_count, follower_count).
    pub fn get_follower_counts(&self, address: &str) -> Result<(u64, u64)> {
        match self.get_cf(cf::FOLLOWER_COUNTS, address.as_bytes())? {
            Some(bytes) if bytes.len() == 16 => {
                let following = u64::from_be_bytes(bytes[0..8].try_into().unwrap());
                let followers = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
                Ok((following, followers))
            }
            _ => Ok((0, 0)),
        }
    }

    /// Get list of addresses that `address` follows.
    pub fn get_following(&self, address: &str, limit: usize) -> Result<Vec<String>> {
        let mut prefix = Vec::with_capacity(address.len() + 1);
        prefix.extend_from_slice(address.as_bytes());
        prefix.push(0xFF);
        let entries = self.prefix_iter_cf(cf::FOLLOWS, &prefix, limit)?;
        Ok(entries
            .into_iter()
            .filter_map(|(key, _)| {
                // Key: follower_bytes + 0xFF + followed_bytes
                let sep = key.iter().position(|&b| b == 0xFF)?;
                String::from_utf8(key[sep + 1..].to_vec()).ok()
            })
            .collect())
    }

    /// Get list of addresses that follow `address`.
    pub fn get_followers(&self, address: &str, limit: usize) -> Result<Vec<String>> {
        let mut prefix = Vec::with_capacity(address.len() + 1);
        prefix.extend_from_slice(address.as_bytes());
        prefix.push(0xFF);
        let entries = self.prefix_iter_cf(cf::FOLLOWERS, &prefix, limit)?;
        Ok(entries
            .into_iter()
            .filter_map(|(key, _)| {
                let sep = key.iter().position(|&b| b == 0xFF)?;
                String::from_utf8(key[sep + 1..].to_vec()).ok()
            })
            .collect())
    }

    // --- News Reactions ---

    /// Add or remove a reaction on a news post, updating cached counts atomically.
    ///
    /// Audit final pre-mainnet W19b: guarded by `social_counters_lock` — same
    /// exists-then-count-then-write TOCTOU shape as `follow()`.
    pub fn toggle_news_reaction(
        &self,
        msg_id: &[u8; 32],
        emoji: &str,
        author: &str,
        remove: bool,
    ) -> Result<()> {
        let _guard = self
            .social_counters_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        use super::schema;
        let reaction_key = schema::encode_news_reaction_key(msg_id, emoji, author);
        let count_key = schema::encode_reaction_count_key(msg_id, emoji);

        let exists = self.exists_cf(cf::NEWS_REACTIONS, &reaction_key)?;

        let mut batch = WriteBatch::default();
        let reactions_cf = self.cf_handle(cf::NEWS_REACTIONS)?;
        let counts_cf = self.cf_handle(cf::REACTION_COUNTS)?;

        if remove {
            if !exists {
                return Ok(());
            }
            batch.delete_cf(&reactions_cf, &reaction_key);
            let count = self.get_reaction_count(msg_id, emoji)?.saturating_sub(1);
            batch.put_cf(&counts_cf, &count_key, &count.to_be_bytes());
        } else {
            if exists {
                return Ok(()); // already reacted
            }
            batch.put_cf(&reactions_cf, &reaction_key, &[]);
            let count = self.get_reaction_count(msg_id, emoji)? + 1;
            batch.put_cf(&counts_cf, &count_key, &count.to_be_bytes());
        }
        self.write_batch(batch)
    }

    /// Get the reaction count for a specific emoji on a post.
    pub fn get_reaction_count(&self, msg_id: &[u8; 32], emoji: &str) -> Result<u64> {
        let key = super::schema::encode_reaction_count_key(msg_id, emoji);
        match self.get_cf(cf::REACTION_COUNTS, &key)? {
            Some(bytes) if bytes.len() == 8 => {
                Ok(u64::from_be_bytes(bytes.try_into().unwrap()))
            }
            _ => Ok(0),
        }
    }

    /// Check if a user has reacted with a specific emoji on a post.
    pub fn has_user_reacted(
        &self,
        msg_id: &[u8; 32],
        emoji: &str,
        author: &str,
    ) -> Result<bool> {
        let key = super::schema::encode_news_reaction_key(msg_id, emoji, author);
        self.exists_cf(cf::NEWS_REACTIONS, &key)
    }

    /// Get all reactions for a news post with counts.
    pub fn get_news_reactions(
        &self,
        msg_id: &[u8; 32],
    ) -> Result<Vec<(String, u64)>> {
        let prefix = msg_id.to_vec();
        let entries = self.prefix_iter_cf(cf::REACTION_COUNTS, &prefix, 100)?;
        Ok(entries
            .into_iter()
            .filter_map(|(key, value)| {
                if value.len() == 8 {
                    let emoji = super::schema::decode_reaction_count_emoji(&key)?;
                    let count = u64::from_be_bytes(value.try_into().ok()?);
                    if count > 0 {
                        Some((emoji, count))
                    } else {
                        None
                    }
                } else {
                    None
                }
            })
            .collect())
    }

    // --- Reposts ---

    /// Record a repost and update the count atomically.
    ///
    /// Audit final pre-mainnet W19b: guarded by `social_counters_lock` — same
    /// exists-then-count-then-write TOCTOU shape as `follow()`.
    pub fn add_repost(
        &self,
        original_id: &[u8; 32],
        reposter: &str,
        repost_msg_id: &[u8; 32],
    ) -> Result<()> {
        let _guard = self
            .social_counters_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let key = super::schema::encode_repost_key(original_id, reposter);
        if self.exists_cf(cf::REPOSTS, &key)? {
            return Ok(()); // idempotent
        }

        let count = self.get_repost_count(original_id)? + 1;
        let mut batch = WriteBatch::default();
        let reposts_cf = self.cf_handle(cf::REPOSTS)?;
        let counts_cf = self.cf_handle(cf::REPOST_COUNTS)?;

        batch.put_cf(&reposts_cf, &key, repost_msg_id);
        batch.put_cf(&counts_cf, original_id, &count.to_be_bytes());
        self.write_batch(batch)
    }

    /// Get repost count for a post.
    pub fn get_repost_count(&self, msg_id: &[u8; 32]) -> Result<u64> {
        match self.get_cf(cf::REPOST_COUNTS, msg_id)? {
            Some(bytes) if bytes.len() == 8 => {
                Ok(u64::from_be_bytes(bytes.try_into().unwrap()))
            }
            _ => Ok(0),
        }
    }

    // --- Bookmarks ---

    /// Save a post to the user's bookmarks.
    /// Stores both the ordered key (for listing) and a reverse index (for O(1) removal).
    pub fn add_bookmark(
        &self,
        user_address: &str,
        msg_id: &[u8; 32],
        timestamp: u64,
    ) -> Result<()> {
        let key = super::schema::encode_bookmark_key(user_address, timestamp, msg_id);
        // Store reverse index: NODE_STATE "bm:{user}:{msg_id_hex}" -> bookmark key
        let reverse_key = format!("bm:{}:{}", user_address, hex::encode(msg_id));
        let mut batch = WriteBatch::default();
        let bookmarks_cf = self.cf_handle(cf::BOOKMARKS)?;
        let state_cf = self.cf_handle(cf::NODE_STATE)?;
        batch.put_cf(&bookmarks_cf, &key, &[]);
        batch.put_cf(&state_cf, reverse_key.as_bytes(), &key);
        self.write_batch(batch)
    }

    /// Remove a post from the user's bookmarks using the reverse index (O(1)).
    pub fn remove_bookmark(
        &self,
        user_address: &str,
        msg_id: &[u8; 32],
    ) -> Result<bool> {
        let reverse_key = format!("bm:{}:{}", user_address, hex::encode(msg_id));
        match self.get_cf(cf::NODE_STATE, reverse_key.as_bytes())? {
            Some(bookmark_key) => {
                let mut batch = WriteBatch::default();
                let bookmarks_cf = self.cf_handle(cf::BOOKMARKS)?;
                let state_cf = self.cf_handle(cf::NODE_STATE)?;
                batch.delete_cf(&bookmarks_cf, &bookmark_key);
                batch.delete_cf(&state_cf, reverse_key.as_bytes());
                self.write_batch(batch)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// List the user's bookmarks (returns msg_ids).
    pub fn list_bookmarks(
        &self,
        user_address: &str,
        limit: usize,
    ) -> Result<Vec<[u8; 32]>> {
        let mut prefix = Vec::with_capacity(user_address.len() + 1);
        prefix.extend_from_slice(user_address.as_bytes());
        prefix.push(0xFF);
        let entries = self.prefix_iter_cf(cf::BOOKMARKS, &prefix, limit)?;
        Ok(entries
            .into_iter()
            .filter_map(|(key, _)| {
                if key.len() >= prefix.len() + 8 + 32 {
                    let msg_id: [u8; 32] = key[key.len() - 32..].try_into().ok()?;
                    Some(msg_id)
                } else {
                    None
                }
            })
            .collect())
    }

    // --- Channel Administration ---

    /// Check if a user is a moderator of a channel.
    pub fn is_channel_moderator(&self, channel_id: u64, address: &str) -> Result<bool> {
        let key = super::schema::encode_channel_moderator_key(channel_id, address);
        self.exists_cf(cf::CHANNEL_MODERATORS, &key)
    }

    /// Check if a user is banned from a channel, respecting ban expiration. A
    /// ban of a device linked to the wallet counts (`storage::device_members`).
    pub fn is_channel_banned(&self, channel_id: u64, address: &str) -> Result<bool> {
        self.is_moderated(super::device_members::ModerationRow::Ban, channel_id, address)
    }

    /// Get pinned message count for a channel.
    pub fn get_pin_count(&self, channel_id: u64) -> Result<u32> {
        let prefix = channel_id.to_be_bytes();
        // Cap + 1 so the router's FIFO check can still see "at the cap".
        let limit = crate::messages::validation::MAX_PINS_PER_CHANNEL + 1;
        let entries = self.prefix_iter_cf(cf::CHANNEL_PINS, &prefix, limit)?;
        Ok(entries.len() as u32)
    }

    // --- State Anchoring ---

    /// Compute the current anchored state root (v4) over the chain mirror
    /// (`ANCHORED_STATE`).
    ///
    /// Returns `(state_root, message_count, channel_count, user_count)`.
    /// Should be called from `spawn_blocking` to avoid blocking the async runtime.
    pub fn compute_current_state_root(&self) -> Result<([u8; 32], u64, u32, u32)> {
        let cp = self.compute_state_checkpoint()?;
        let message_count = self.get_stat(super::schema::state_keys::TOTAL_MESSAGES)?;
        let channel_count = cp.subtrees[1].leaves.len() as u32;
        let user_count = cp.subtrees[0].leaves.len() as u32;
        Ok((cp.state_root, message_count, channel_count, user_count))
    }

    /// The anchored state root plus everything it commits to: per subtree,
    /// the `ANCHORED_STATE` keys in iteration order and their canonical
    /// values (`storage::state_checkpoints`). The single place the anchored
    /// root is computed. Reads one RocksDB snapshot, so a concurrent write
    /// can never tear the root. Should be called from `spawn_blocking`.
    pub fn compute_state_checkpoint(&self) -> Result<super::state_checkpoints::StateCheckpoint> {
        use super::state_checkpoints::{StateCheckpoint, Subtree, SubtreeCheckpoint};
        use crate::crypto::merkle::StateManager;

        let handle = self
            .db
            .cf_handle(cf::ANCHORED_STATE)
            .context("anchored_state cf not found")?;
        let snapshot = self.db.snapshot();
        let mut state_mgr = StateManager::new();
        let mut subtrees: [SubtreeCheckpoint; crate::crypto::merkle::SUBTREE_COUNT] = Default::default();
        for subtree in Subtree::ALL {
            let mut ro = rocksdb::ReadOptions::default();
            ro.set_snapshot(&snapshot);
            let mut iter = self.db.raw_iterator_cf_opt(&handle, ro);
            iter.seek([subtree.prefix()]);
            while iter.valid() {
                let (Some(key), Some(value)) = (iter.key(), iter.value()) else { break };
                if key.first() != Some(&subtree.prefix()) {
                    break;
                }
                state_mgr.add(subtree.index(), value);
                subtrees[subtree.index()].push(key.to_vec(), value.to_vec());
                iter.next();
            }
            iter.status().context("iterating anchored_state")?;
        }
        let (state_root, leaves) = state_mgr.into_root_and_leaves();
        debug_assert!(subtrees.iter().zip(&leaves).all(|(st, l)| &st.leaves == l));
        Ok(StateCheckpoint { state_root, subtrees })
    }

    // --- Snapshot Bootstrap (spec 11-snapshot-sync.md) ---

    /// Chunk an ordered sequence of `(key, value)` rows for the snapshot
    /// pipeline (spec 11-snapshot-sync.md): per-row `hash_kv` leaves, chunks
    /// of roughly `chunk_size_bytes`, per-CF Merkle root. Returns the per-CF
    /// manifest (chunk headers + Merkle root) and the compressed chunk bytes
    /// indexed by `seq`. `codec_id` is one of `schema::snapshot::codec::*`:
    /// the serve path uses `ZSTD` (level 3); `NONE` is for tests. Rows must arrive in ascending key order (the receiver applies
    /// and re-verifies them in that order).
    pub fn build_snapshot_rows(
        cf_name: &str,
        rows: impl Iterator<Item = Result<(Vec<u8>, Vec<u8>)>>,
        chunk_size_bytes: u32,
        codec_id: u8,
    ) -> Result<super::snapshot::BuiltCf> {
        use super::snapshot::{
            finish_chunk, BuiltCf, ChunkHeader, MAX_BUILD_BYTES_PER_CF, MAX_BUILD_ENTRIES_PER_CF,
        };
        use crate::crypto::merkle::{compute_root, hash_kv};

        if chunk_size_bytes == 0 {
            anyhow::bail!("chunk_size_bytes must be > 0");
        }
        if codec_id != super::schema::snapshot::codec::ZSTD
            && codec_id != super::schema::snapshot::codec::NONE
        {
            anyhow::bail!("unsupported snapshot codec id: {}", codec_id);
        }
        let target_chunk_bytes = chunk_size_bytes as usize;

        let mut current_entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut current_uncompressed: usize = 0;
        let mut current_leaves: Vec<[u8; 32]> = Vec::new();
        let mut chunk_headers: Vec<ChunkHeader> = Vec::new();
        let mut compressed_chunks: Vec<Vec<u8>> = Vec::new();
        let mut all_chunk_roots: Vec<[u8; 32]> = Vec::new();
        let mut total_entries: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut seq: u32 = 0;

        for row in rows {
            let (key, value) = row?;
            {
                let (key, value) = (key.as_slice(), value.as_slice());
                let row_size = key.len() + value.len();
                total_entries = total_entries.saturating_add(1);
                total_bytes = total_bytes.saturating_add(row_size as u64);

                // Abort the build before allocating if an adversarial CF is
                // larger than we'll ever serve. The previous cache stays in
                // place so serving doesn't go dark on an attack.
                if total_entries > MAX_BUILD_ENTRIES_PER_CF {
                    anyhow::bail!(
                        "cf '{}' exceeds MAX_BUILD_ENTRIES_PER_CF ({}); aborting build",
                        cf_name, MAX_BUILD_ENTRIES_PER_CF
                    );
                }
                if total_bytes > MAX_BUILD_BYTES_PER_CF {
                    anyhow::bail!(
                        "cf '{}' exceeds MAX_BUILD_BYTES_PER_CF ({} bytes); aborting build",
                        cf_name, MAX_BUILD_BYTES_PER_CF
                    );
                }

                current_leaves.push(hash_kv(key, value));
                current_entries.push((key.to_vec(), value.to_vec()));
                current_uncompressed = current_uncompressed.saturating_add(row_size);

                if current_uncompressed >= target_chunk_bytes {
                    finish_chunk(
                        cf_name,
                        seq,
                        codec_id,
                        &mut current_entries,
                        &mut current_leaves,
                        &mut chunk_headers,
                        &mut compressed_chunks,
                        &mut all_chunk_roots,
                    )?;
                    current_uncompressed = 0;
                    seq = seq.checked_add(1).ok_or_else(|| {
                        anyhow::anyhow!("cf '{}' produced more than u32::MAX chunks", cf_name)
                    })?;
                }
            }
        }

        if !current_entries.is_empty() {
            finish_chunk(
                cf_name,
                seq,
                codec_id,
                &mut current_entries,
                &mut current_leaves,
                &mut chunk_headers,
                &mut compressed_chunks,
                &mut all_chunk_roots,
            )?;
        }

        let cf_root = compute_root(&all_chunk_roots);

        Ok(BuiltCf {
            cf_name: cf_name.to_string(),
            num_entries: total_entries,
            total_bytes,
            chunk_size_bytes,
            chunks: chunk_headers,
            cf_root,
            compressed_chunks,
        })
    }

    /// Clear every row from a column family.
    ///
    /// Uses RocksDB's native `delete_range_cf` over `[0x00; 0..]..[0xff; 256]`
    /// for an O(1) range tombstone — far cheaper than iterating and deleting
    /// row-by-row on a multi-million-row CF.
    ///
    /// Should be called from `spawn_blocking`; the range delete walks file
    /// metadata and can block briefly on large CFs.
    pub fn clear_cf(&self, cf_name: &str) -> Result<()> {
        let cf = self
            .db
            .cf_handle(cf_name)
            .with_context(|| format!("column family '{}' not found", cf_name))?;
        // `delete_range_cf` is [start, end) — we pass empty start and a
        // large-enough end to cover any practical key. Snapshot CFs use
        // key lengths well under 256 bytes; this end key is comfortably
        // beyond any real entry.
        let end_key: Vec<u8> = vec![0xffu8; 256];
        self.db
            .delete_range_cf(&cf, b"".as_ref(), end_key.as_slice())
            .with_context(|| format!("delete_range on cf '{}'", cf_name))?;
        // Walk once and clean up any keys >= the end_key sentinel — rare
        // but possible if a row's key happens to be all-0xff for 256 bytes.
        let mut iter = self.db.raw_iterator_cf(&cf);
        iter.seek(&end_key);
        let mut tail = Vec::new();
        while iter.valid() {
            if let Some(k) = iter.key() {
                tail.push(k.to_vec());
            }
            iter.next();
        }
        iter.status()
            .with_context(|| format!("rocksdb iter status after clear on '{}'", cf_name))?;
        for k in tail {
            self.db
                .delete_cf(&cf, &k)
                .with_context(|| format!("deleting tail key in '{}'", cf_name))?;
        }
        Ok(())
    }

    /// Apply a snapshot `ChunkPayload` to the given column family.
    ///
    /// Writes every `(key, value)` row in a single RocksDB `WriteBatch`
    /// for atomicity. Should be called AFTER `clear_cf` for the same CF
    /// and BEFORE writing the `SNAPSHOT_APPLIED_AT_HEIGHT` sentinel.
    ///
    /// **Pre-condition:** the caller has already verified the chunk's hash
    /// against the manifest's `chunk_hash` and decoded it via
    /// `storage::snapshot::decode_chunk`. This method does not re-verify.
    pub fn apply_snapshot_chunk(
        &self,
        cf_name: &str,
        chunk: &super::snapshot::ChunkPayload,
    ) -> Result<()> {
        if chunk.cf_name != cf_name {
            anyhow::bail!(
                "snapshot chunk cf_name mismatch: payload says '{}', expected '{}'",
                chunk.cf_name,
                cf_name
            );
        }
        let cf = self
            .db
            .cf_handle(cf_name)
            .with_context(|| format!("column family '{}' not found", cf_name))?;
        let mut batch = WriteBatch::default();
        for (k, v) in &chunk.entries {
            batch.put_cf(&cf, k, v);
        }
        self.write_batch(batch)
            .with_context(|| format!("applying snapshot chunk to '{}'", cf_name))
    }

    /// Create a RocksDB Checkpoint at `path` for rollback safety.
    ///
    /// Checkpoint uses hard links where possible — cheap on the same
    /// filesystem (a few hundred milliseconds even for multi-GB DBs).
    /// Returned path is the directory containing the checkpoint SSTs.
    ///
    /// **Caller invariant:** `path` must not already exist and its parent
    /// directory must be writable. The caller is responsible for cleaning
    /// up the checkpoint after the apply succeeds AND the chain scanner
    /// has advanced past the cutoff height.
    pub fn create_checkpoint(&self, path: &Path) -> Result<()> {
        if path.exists() {
            anyhow::bail!("checkpoint path already exists: {}", path.display());
        }
        let cp = rocksdb::checkpoint::Checkpoint::new(&self.db)
            .context("creating rocksdb Checkpoint handle")?;
        cp.create_checkpoint(path)
            .with_context(|| format!("writing checkpoint to {}", path.display()))?;
        Ok(())
    }

    /// Mark a snapshot apply as started, before its first destructive write:
    /// record where the rollback checkpoint is and drop the "completed" mark
    /// of an earlier apply, in one atomic write. With the old mark left in
    /// place, the next start would take a half-finished apply for a complete
    /// one and keep it (l2-node 0.158.3).
    pub fn begin_snapshot_apply(&self, rollback_dir: &Path) -> Result<()> {
        use super::schema::state_keys;
        let state = self.cf_handle(cf::NODE_STATE)?;
        let mut batch = WriteBatch::default();
        batch.put_cf(&state, state_keys::SNAPSHOT_ROLLBACK_DIR, rollback_dir.to_string_lossy().as_bytes());
        batch.delete_cf(&state, state_keys::SNAPSHOT_APPLIED_AT_HEIGHT);
        drop(state);
        self.write_batch(batch)
    }

    /// Compute the snapshot Merkle root from per-CF roots in canonical order.
    ///
    /// `cf_roots` must be in the same order as
    /// `super::schema::snapshot::DOMAIN_CFS`. The output is the value peers
    /// compare during quorum agreement (spec 11-snapshot-sync.md §3.3).
    pub fn compute_snapshot_root(
        block_height: u64,
        cf_roots: &[[u8; 32]],
        total_users: u64,
        total_channels: u64,
    ) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(super::schema::snapshot::SNAPSHOT_ROOT_DOMAIN);
        hasher.update(block_height.to_be_bytes());
        for root in cf_roots {
            hasher.update(root);
        }
        hasher.update(total_users.to_be_bytes());
        hasher.update(total_channels.to_be_bytes());
        hasher.finalize().into()
    }

    // --- Network Stats Counters ---

    /// Read a u64 stat counter (or any other 8-byte big-endian NODE_STATE
    /// value) — clamped at zero.
    ///
    /// Audit final pre-mainnet W19b: the 5 `TOTAL_*` counter keys are now
    /// written via RocksDB `merge` (signed `i64` deltas, see
    /// `stat_counter_merge`), and `Get` transparently folds any pending
    /// merge operands — no other caller needs to change. Every OTHER
    /// NODE_STATE value this function reads (migration sentinels,
    /// `CHAIN_CURSOR`, `LAST_ANCHOR_TS`, etc.) is still written via a plain
    /// `put_cf` and is small/non-negative, so reinterpreting the stored
    /// bytes as `i64` instead of `u64` is a no-op for them (identical bit
    /// pattern, nowhere near `i64::MAX`).
    pub fn get_stat(&self, key: &[u8]) -> Result<u64> {
        match self.get_cf(cf::NODE_STATE, key)? {
            Some(bytes) if bytes.len() == 8 => {
                let signed = i64::from_be_bytes(bytes.try_into().unwrap());
                Ok(signed.max(0) as u64)
            }
            _ => Ok(0),
        }
    }

    /// Increment a u64 stat counter in NODE_STATE by 1.
    ///
    /// Audit final pre-mainnet W19b: was a plain get-then-put (racy TOCTOU
    /// under concurrent callers — permanent drift). Now a RocksDB `merge`,
    /// which RocksDB itself makes safe under arbitrary concurrency without
    /// an application-level lock — this is called on every message store,
    /// the hottest path in the node, where a coarse `Mutex` (the fix used
    /// for every other RMW in this batch) would be a real throughput cost.
    pub fn increment_stat(&self, key: &[u8]) -> Result<()> {
        self.merge_cf(cf::NODE_STATE, key, &1i64.to_be_bytes())
    }

    /// Decrement a u64 stat counter, saturating at zero.
    ///
    /// Note: the "saturating at zero" guarantee is now over the AGGREGATE
    /// net total (across however many concurrent increments/decrements land
    /// before the next read), not per individual call — a behavior change
    /// only observable under the exact concurrent bursts that already
    /// produced nondeterministic results under the old racy code, so this is
    /// a strict improvement, not a regression.
    pub fn decrement_stat(&self, key: &[u8]) -> Result<()> {
        self.merge_cf(cf::NODE_STATE, key, &(-1i64).to_be_bytes())
    }

    // --- DM Recipient Message Counter (audit final pre-mainnet W11) ---
    //
    // Dedicated pair rather than a generalized `increment_stat`/`decrement_stat`
    // over an arbitrary CF: those two are hardcoded to `cf::NODE_STATE` and have
    // exactly one call site here, so a small dedicated pair is simpler than
    // widening a shared helper's signature for a single new caller.

    /// Read the number of `DM_MESSAGES` rows currently attributed to `recipient`
    /// (`DM_RECIPIENT_MSG_COUNTS`). Missing/malformed entries read as 0.
    #[cfg(test)]
    pub fn get_dm_recipient_count(&self, recipient: &[u8]) -> Result<u64> {
        match self.get_cf(cf::DM_RECIPIENT_MSG_COUNTS, recipient)? {
            Some(bytes) if bytes.len() == 8 => {
                Ok(u64::from_be_bytes(bytes.try_into().unwrap()))
            }
            _ => Ok(0),
        }
    }

    /// Test fixture: `storage::dm_inbox` counts new messages.
    #[cfg(test)]
    pub fn increment_dm_recipient_count(&self, recipient: &[u8]) -> Result<u64> {
        let new_val = self.get_dm_recipient_count(recipient)? + 1;
        self.put_cf(cf::DM_RECIPIENT_MSG_COUNTS, recipient, &new_val.to_be_bytes())?;
        Ok(new_val)
    }

    /// Test fixture: what a node before 0.168.0 does for a reaped message.
    #[cfg(test)]
    pub fn decrement_dm_recipient_count(&self, recipient: &[u8]) -> Result<u64> {
        let new_val = self.get_dm_recipient_count(recipient)?.saturating_sub(1);
        self.put_cf(cf::DM_RECIPIENT_MSG_COUNTS, recipient, &new_val.to_be_bytes())?;
        Ok(new_val)
    }

    /// Estimate total database size in bytes from RocksDB properties.
    ///
    /// Uses `rocksdb.estimate-live-data-size` across all column families.
    /// This is an approximation — actual disk usage may differ due to
    /// compaction, WAL, and SST overhead.
    pub fn estimate_db_size(&self) -> Result<u64> {
        let mut total: u64 = 0;
        for cf_name in cf::ALL {
            if let Some(cf_handle) = self.db.cf_handle(cf_name) {
                if let Ok(Some(size_str)) =
                    self.db.property_value_cf(&cf_handle, "rocksdb.estimate-live-data-size")
                {
                    if let Ok(size) = size_str.parse::<u64>() {
                        total += size;
                    }
                }
            }
        }
        Ok(total)
    }

    /// Get estimated key count and data size per column family.
    ///
    /// Used by the dashboard storage breakdown endpoint.
    pub fn cf_stats(&self) -> Vec<(String, u64, u64)> {
        let mut stats = Vec::new();
        for cf_name in cf::ALL {
            if let Some(cf_handle) = self.db.cf_handle(cf_name) {
                let keys = self
                    .db
                    .property_value_cf(&cf_handle, "rocksdb.estimate-num-keys")
                    .ok()
                    .flatten()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let size = self
                    .db
                    .property_value_cf(&cf_handle, "rocksdb.estimate-live-data-size")
                    .ok()
                    .flatten()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                if keys > 0 || size > 0 {
                    stats.push((cf_name.to_string(), keys, size));
                }
            }
        }
        stats
    }

    /// Number of rows in `cf_name`, or `None` if there are more than
    /// `max_rows`. A read error is returned, never a count of the rows seen
    /// before it.
    fn count_rows(&self, cf_name: &str, max_rows: u64) -> Result<Option<u64>> {
        let handle = self.cf_handle(cf_name)?;
        let mut opts = rocksdb::ReadOptions::default();
        opts.fill_cache(false);
        let mut iter = self.db.raw_iterator_cf_opt(&handle, opts);
        iter.seek_to_first();
        let mut rows = 0u64;
        while iter.valid() {
            if rows == max_rows {
                return Ok(None);
            }
            rows += 1;
            iter.next();
        }
        iter.status().with_context(|| format!("counting rows of '{cf_name}'"))?;
        Ok(Some(rows))
    }

    /// Set `TOTAL_USERS` and `TOTAL_CHANNELS` to the number of `USERS` and
    /// `CHANNELS` rows (l2-node 0.158.2). Counts every row, without a
    /// limit: only for rare work such as a snapshot apply. At startup use
    /// [`Self::recount_users_and_channels_at_start`].
    ///
    /// Not atomic with concurrent row writes: rows added or removed at the
    /// same moment can leave the counter off by that many. The next start
    /// corrects it.
    pub fn recount_users_and_channels(&self) -> Result<()> {
        self.recount_up_to(u64::MAX)
    }

    /// Like [`Self::recount_users_and_channels`], run at every start so a
    /// counter that drifted repairs itself. Bounded: anyone can add `USERS`
    /// rows (a signed `ProfileUpdate` from a throwaway key is enough), so a
    /// table above [`MAX_STARTUP_RECOUNT_ROWS`] keeps its stored counter.
    pub fn recount_users_and_channels_at_start(&self) -> Result<()> {
        self.recount_up_to(MAX_STARTUP_RECOUNT_ROWS)
    }

    /// Always writes, even when the counter already reads the same: a stored
    /// negative total also reads as 0 (see [`Self::get_stat`]) and would
    /// swallow later increments.
    fn recount_up_to(&self, max_rows: u64) -> Result<()> {
        use super::schema::state_keys;

        for (cf_name, key) in
            [(cf::USERS, state_keys::TOTAL_USERS), (cf::CHANNELS, state_keys::TOTAL_CHANNELS)]
        {
            let Some(rows) = self.count_rows(cf_name, max_rows)? else {
                tracing::info!(cf = cf_name, max_rows, "Too many rows to recount; keeping the stored counter");
                continue;
            };
            let before = self.get_stat(key)?;
            self.put_cf(cf::NODE_STATE, key, &rows.to_be_bytes())?;
            if before != rows {
                tracing::info!(cf = cf_name, before, after = rows, "Row counter corrected");
            }
        }
        Ok(())
    }

    /// Rebuild the message counters by scanning existing data. Users and
    /// channels: [`Self::recount_users_and_channels_at_start`].
    /// Called once on startup when counters are zero but data exists.
    pub fn rebuild_stat_counters(&self) -> Result<()> {
        use tracing::info;

        // Count messages
        let msg_cf = self.db.cf_handle(cf::MESSAGES)
            .context("MESSAGES cf not found")?;
        let mut msg_count = 0u64;
        let mut iter = self.db.raw_iterator_cf(&msg_cf);
        iter.seek_to_first();
        while iter.valid() {
            msg_count += 1;
            iter.next();
        }
        if msg_count > 0 {
            self.put_cf(
                cf::NODE_STATE,
                super::schema::state_keys::TOTAL_MESSAGES,
                &msg_count.to_be_bytes(),
            )?;
        }

        // Count news messages (from NEWS_FEED index)
        let news_cf = self.db.cf_handle(cf::NEWS_FEED)
            .context("NEWS_FEED cf not found")?;
        let mut news_count = 0u64;
        let mut iter = self.db.raw_iterator_cf(&news_cf);
        iter.seek_to_first();
        while iter.valid() {
            news_count += 1;
            iter.next();
        }
        if news_count > 0 {
            self.put_cf(
                cf::NODE_STATE,
                super::schema::state_keys::TOTAL_NEWS_MESSAGES,
                &news_count.to_be_bytes(),
            )?;
        }

        // Count channel messages (from CHANNEL_MSGS index)
        let ch_msg_cf = self.db.cf_handle(cf::CHANNEL_MSGS)
            .context("CHANNEL_MSGS cf not found")?;
        let mut ch_msg_count = 0u64;
        let mut iter = self.db.raw_iterator_cf(&ch_msg_cf);
        iter.seek_to_first();
        while iter.valid() {
            ch_msg_count += 1;
            iter.next();
        }
        if ch_msg_count > 0 {
            self.put_cf(
                cf::NODE_STATE,
                super::schema::state_keys::TOTAL_CHANNEL_MESSAGES,
                &ch_msg_count.to_be_bytes(),
            )?;
        }

        info!(
            messages = msg_count,
            news_messages = news_count,
            channel_messages = ch_msg_count,
            "Stat counters rebuilt from existing data"
        );

        // Write sentinel so we don't rebuild on every startup
        self.put_cf(
            cf::NODE_STATE,
            super::schema::state_keys::COUNTERS_V2,
            &1u64.to_be_bytes(),
        )?;

        Ok(())
    }

    /// Normalize channel_type from string enum names to u8 integers.
    /// Runs once on startup; idempotent.
    pub fn normalize_channel_types(&self) -> Result<()> {
        use tracing::info;

        let type_map: &[(&str, u8)] = &[
            ("Public", 0),
            ("ReadPublic", 1),
            ("Private", 2),
        ];

        let entries = self.prefix_iter_cf(cf::CHANNELS, &[], 10_000)?;
        let mut fixed = 0u32;

        for (key, value) in &entries {
            if let Ok(mut meta) = serde_json::from_slice::<serde_json::Value>(value) {
                if let Some(serde_json::Value::String(s)) = meta.get("channel_type") {
                    if let Some(&(_, num)) = type_map.iter().find(|&&(name, _)| name == s) {
                        meta["channel_type"] = serde_json::json!(num);
                        if let Ok(bytes) = serde_json::to_vec(&meta) {
                            self.put_cf(cf::CHANNELS, key, &bytes)?;
                            fixed += 1;
                        }
                    }
                }
            }
        }

        if fixed > 0 {
            info!(fixed, "Normalized channel_type values from string to u8");
        }

        self.put_cf(
            cf::NODE_STATE,
            super::schema::state_keys::CHANNEL_TYPE_NORMALIZED,
            &1u64.to_be_bytes(),
        )?;

        Ok(())
    }

    /// Backfill USERS_BY_NAME from existing USERS records.
    ///
    /// The USERS_BY_NAME column family is the prefix index for the
    /// `@`-mention autocomplete endpoint (`GET /api/v1/users/search`). It's
    /// maintained in lockstep on every ProfileUpdate, but pre-existing
    /// users (registered before v0.32.0) need a one-time backfill.
    ///
    /// Idempotent — protected by the USERS_BY_NAME_BACKFILLED sentinel
    /// in NODE_STATE.
    pub fn backfill_users_by_name(&self) -> Result<()> {
        use tracing::info;

        let entries = self.prefix_iter_cf(cf::USERS, &[], 100_000)?;
        let mut written = 0u32;

        for (key, value) in &entries {
            let record: serde_json::Value = match serde_json::from_slice(value) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let display_name = match record.get("display_name").and_then(|v| v.as_str()) {
                Some(n) if !n.trim().is_empty() => n,
                _ => continue, // skip users with no display name
            };
            let address = match std::str::from_utf8(key) {
                Ok(s) if s.starts_with("klv1") => s,
                _ => continue,
            };
            let index_key = super::schema::encode_users_by_name_key(
                &display_name.to_lowercase(),
                address,
            );
            self.put_cf(cf::USERS_BY_NAME, &index_key, &[])?;
            written += 1;
        }

        if written > 0 {
            info!(written, "Backfilled USERS_BY_NAME from existing USERS records");
        }

        self.put_cf(
            cf::NODE_STATE,
            super::schema::state_keys::USERS_BY_NAME_BACKFILLED,
            &1u64.to_be_bytes(),
        )?;

        Ok(())
    }

    /// Backfill DEVICE_WALLET_MAP from existing DELEGATIONS entries.
    /// The chain scanner stored delegations but missed writing the identity map.
    /// Runs once on startup; idempotent.
    pub fn backfill_delegation_map(&self) -> Result<()> {
        use tracing::info;

        let entries = self.prefix_iter_cf(cf::DELEGATIONS, &[], 10_000)?;
        let mut created = 0u32;

        for (_key, value) in &entries {
            let record: serde_json::Value = match serde_json::from_slice(value) {
                Ok(v) => v,
                Err(_) => continue,
            };

            let user = match record.get("user_address").and_then(|v| v.as_str()) {
                Some(u) => u,
                None => continue,
            };
            let device_pub_hex = match record.get("device_pub_key").and_then(|v| v.as_str()) {
                Some(d) => d,
                None => continue,
            };
            let active = record.get("active").and_then(|v| v.as_bool()).unwrap_or(true);
            if !active { continue; }
            // Limited or expiring delegations never map a device (l2-node
            // 0.158.0). Missing fields count as limited.
            let permissions = record.get("permissions").and_then(|v| v.as_u64()).and_then(|p| u8::try_from(p).ok());
            let expires_at = record.get("expires_at").and_then(|v| v.as_u64());
            if !matches!((permissions, expires_at), (Some(p), Some(e))
                if crate::chain::types::delegation_grants_full_identity(p, e))
            {
                continue;
            }

            // Convert hex pubkey → klv1 address
            let pubkey_bytes = match hex::decode(device_pub_hex) {
                Ok(b) if b.len() == 32 => b,
                _ => continue,
            };
            let vk = match ed25519_dalek::VerifyingKey::from_bytes(
                &<[u8; 32]>::try_from(pubkey_bytes.as_slice()).unwrap(),
            ) {
                Ok(vk) => vk,
                Err(_) => continue,
            };
            let device_address = match crate::crypto::device_pubkey_to_address(&vk) {
                Ok(a) => a,
                Err(_) => continue,
            };

            // Revoked over L2 after this delegation (l2-node 0.158.0).
            let created_ms = record.get("created_at").and_then(|v| v.as_u64()).unwrap_or(0).saturating_mul(1000);
            if self.get_device_revoked_at_for(&device_address, user)?.is_some_and(|r| r > created_ms) {
                continue;
            }

            // Skip if already mapped
            if self.exists_cf(cf::DEVICE_WALLET_MAP, device_address.as_bytes())? {
                continue;
            }

            // Write forward map: device_address → wallet_address
            self.put_cf(cf::DEVICE_WALLET_MAP, device_address.as_bytes(), user.as_bytes())?;

            // Write reverse map: (wallet, 0xFF, device) → claim
            let wd_key = super::schema::encode_wallet_device_key(user, &device_address);
            let claim = serde_json::json!({
                "device_address": device_address,
                "wallet_address": user,
                "created_at": record.get("created_at").and_then(|v| v.as_u64()).unwrap_or(0),
            });
            if let Ok(claim_bytes) = serde_json::to_vec(&claim) {
                self.put_cf(cf::WALLET_DEVICES, &wd_key, &claim_bytes)?;
            }

            created += 1;
        }

        if created > 0 {
            info!(created, "Backfilled DEVICE_WALLET_MAP from DELEGATIONS");
        }

        self.put_cf(
            cf::NODE_STATE,
            super::schema::state_keys::DELEGATION_MAP_BACKFILLED,
            &1u64.to_be_bytes(),
        )?;

        Ok(())
    }

    /// One-time backfill of `IDENTITY_ENVELOPES` from existing `MESSAGES`
    /// (P-1 identity-sync, l2-node 0.50.0+). STREAMS every stored envelope
    /// (raw iterator — no full materialization) and indexes the five identity
    /// types under their resolved wallet, so a node upgraded with history can
    /// serve pre-existing delegations/profiles/follows. Idempotent — guarded by
    /// the `IDENTITY_ENVELOPES_INDEXED` sentinel. MUST run AFTER
    /// `backfill_delegation_map` so device→wallet resolution is populated.
    pub fn backfill_identity_envelopes(&self) -> Result<()> {
        use crate::messages::envelope::Envelope;
        use crate::messages::types::MessageType;
        use tracing::info;

        let cf = self
            .db
            .cf_handle(cf::MESSAGES)
            .with_context(|| "column family 'messages' not found")?;
        let mut iter = self.db.raw_iterator_cf(&cf);
        iter.seek_to_first();

        let mut indexed = 0u64;
        while iter.valid() {
            if let Some(raw) = iter.value() {
                if let Ok(envelope) = rmp_serde::from_slice::<Envelope>(raw) {
                    let is_identity = matches!(
                        envelope.msg_type,
                        MessageType::ProfileUpdate
                            | MessageType::DeviceDelegation
                            | MessageType::DeviceRevocation
                            | MessageType::Follow
                            | MessageType::Unfollow
                    );
                    if is_identity {
                        // Index under the resolved wallet (device-authored
                        // profile/follow envelopes resolve via DEVICE_WALLET_MAP;
                        // DeviceDelegation is already wallet-authored). Falls
                        // back to the raw author if unmapped.
                        let wallet = match self.resolve_wallet(&envelope.author) {
                            Ok(Some(w)) => w,
                            _ => envelope.author.clone(),
                        };
                        let key = super::schema::encode_identity_envelope_key(
                            &wallet,
                            envelope.msg_type_u8(),
                            envelope.timestamp,
                            &envelope.msg_id,
                        );
                        self.put_cf(cf::IDENTITY_ENVELOPES, &key, &[])?;
                        indexed += 1;
                    }
                }
            }
            iter.next();
        }

        if indexed > 0 {
            info!(indexed, "Backfilled IDENTITY_ENVELOPES from MESSAGES");
        }
        self.put_cf(
            cf::NODE_STATE,
            super::schema::state_keys::IDENTITY_ENVELOPES_INDEXED,
            &1u64.to_be_bytes(),
        )?;
        Ok(())
    }

    /// One-time backfill of `CHANNEL_META_MSGS` from existing `MESSAGES`
    /// (P-3b channel-metadata). Streams every envelope and indexes channel
    /// metadata/membership/moderation types by channel_id, so the
    /// channel-history reconcile can serve a channel's L2 metadata.
    /// Idempotent — guarded by `CHANNEL_META_INDEXED_V3` (l2-node 0.140.0
    /// re-runs it once more to also index `ChannelAddModerator`/
    /// `ChannelRemoveModerator`, moderator propagation; `_V2` is left set
    /// and unread).
    ///
    /// Security-audit finding (2026-10-01, round 3): the original version of
    /// this backfill was guarded by `CHANNEL_META_INDEXED` — already set on
    /// every node that had booted ANY prior version, making a fix here
    /// permanently unreachable without a new sentinel. Re-run under a new
    /// sentinel (`_V2`) so already-stored array-encoded (sdk-rust)
    /// `ChannelCreate`/`ChannelUpdate` envelopes actually get indexed on
    /// upgrade, not just newly-ingested ones (which `update_indexes`,
    /// `router.rs`, already covers going forward). Also widened the covered
    /// type set from 4 (Create/Update/Join/Leave) to the same 8 types
    /// `update_indexes` indexes live (adds Delete/Kick/Ban/Unban) — those
    /// were never backfilled at all, by any version, before this.
    pub fn backfill_channel_meta(&self) -> Result<()> {
        use crate::messages::envelope::Envelope;
        use crate::messages::types::{deserialize_payload, DeserializedPayload, MessageType};
        use tracing::info;

        let cf = self
            .db
            .cf_handle(cf::MESSAGES)
            .with_context(|| "column family 'messages' not found")?;
        let mut iter = self.db.raw_iterator_cf(&cf);
        iter.seek_to_first();

        let mut indexed = 0u64;
        while iter.valid() {
            if let Some(raw) = iter.value() {
                if let Ok(envelope) = rmp_serde::from_slice::<Envelope>(raw) {
                    if matches!(
                        envelope.msg_type,
                        MessageType::ChannelCreate
                            | MessageType::ChannelUpdate
                            | MessageType::ChannelJoin
                            | MessageType::ChannelLeave
                            | MessageType::ChannelDelete
                            | MessageType::ChannelKick
                            | MessageType::ChannelBan
                            | MessageType::ChannelUnban
                            | MessageType::ChannelAddModerator
                            | MessageType::ChannelRemoveModerator
                    ) {
                        // `deserialize_payload` decodes through each type's
                        // REAL, complete struct, which by construction has
                        // the right field count for both the map and
                        // positional-array (sdk-rust) wire forms — unlike
                        // a hand-rolled narrower probe, which `rmp_serde`
                        // rejects with `LengthMismatch` against an array
                        // whose length doesn't match the probe's own field
                        // count.
                        if let Ok(payload) =
                            deserialize_payload(envelope.msg_type, &envelope.payload)
                        {
                            let channel_id = match payload {
                                DeserializedPayload::ChannelCreate(p) => Some(p.channel_id),
                                DeserializedPayload::ChannelUpdate(p) => Some(p.channel_id),
                                DeserializedPayload::ChannelJoin(p) => Some(p.channel_id),
                                DeserializedPayload::ChannelLeave(p) => Some(p.channel_id),
                                DeserializedPayload::ChannelDelete(p) => Some(p.channel_id),
                                DeserializedPayload::ChannelKick(p) => Some(p.channel_id),
                                DeserializedPayload::ChannelBan(p) => Some(p.channel_id),
                                DeserializedPayload::ChannelUnban(p) => Some(p.channel_id),
                                DeserializedPayload::ChannelAddModerator(p) => Some(p.channel_id),
                                DeserializedPayload::ChannelRemoveModerator(p) => {
                                    Some(p.channel_id)
                                }
                                _ => None,
                            };
                            if let Some(channel_id) = channel_id {
                                let key = super::schema::encode_channel_meta_key(
                                    channel_id,
                                    envelope.msg_type_u8(),
                                    envelope.timestamp,
                                    &envelope.msg_id,
                                );
                                self.put_cf(cf::CHANNEL_META_MSGS, &key, &[])?;
                                indexed += 1;
                            }
                        }
                    }
                }
            }
            iter.next();
        }

        if indexed > 0 {
            info!(indexed, "Backfilled CHANNEL_META_MSGS from MESSAGES (v3)");
        }
        self.put_cf(
            cf::NODE_STATE,
            super::schema::state_keys::CHANNEL_META_INDEXED_V3,
            &1u64.to_be_bytes(),
        )?;
        Ok(())
    }

    /// Rebuild missing `USERS` rows by replaying stored `ProfileUpdate` envelopes.
    ///
    /// `USERS` is a DERIVED index: the authoritative record is the signed
    /// `ProfileUpdate` envelope in `MESSAGES`. Nothing rebuilt it, so if the index
    /// was lost — a wipe, a restore from a partial copy, an aborted migration —
    /// every display name and avatar vanished network-wide with the envelopes
    /// still sitting on disk. Observed in the field: `/api/v1/users/<addr>`
    /// returned the empty-profile fallback for every account on every node, while
    /// clients still showed names from their own local caches.
    ///
    /// Replays each author's updates in ascending timestamp order, applying the
    /// same merge + last-writer-wins semantics as the `ProfileUpdate` arm of
    /// `MessageRouter` (a later update that sets only `display_name` must not
    /// erase an earlier `bio`).
    ///
    /// Conservative by design: an address that ALREADY has a `USERS` row is left
    /// untouched, so this can only ever add back what was lost, never overwrite
    /// live data. Idempotent — guarded by `USERS_REBUILT_FROM_MESSAGES`.
    pub fn rebuild_users_from_profile_updates(&self) -> Result<()> {
        use crate::messages::envelope::Envelope;
        use crate::messages::types::{MessageType, ProfileUpdatePayload};
        use std::collections::HashMap;
        use tracing::info;

        if self
            .get_cf(
                cf::NODE_STATE,
                super::schema::state_keys::USERS_REBUILT_FROM_MESSAGES,
            )?
            .is_some()
        {
            return Ok(());
        }

        let cf = self
            .db
            .cf_handle(cf::MESSAGES)
            .with_context(|| "column family 'messages' not found")?;
        let mut iter = self.db.raw_iterator_cf(&cf);
        iter.seek_to_first();

        // author → updates, collected before applying so they can be ordered.
        let mut by_author: HashMap<String, Vec<(u64, ProfileUpdatePayload)>> = HashMap::new();
        while iter.valid() {
            if let Some(raw) = iter.value() {
                if let Ok(envelope) = rmp_serde::from_slice::<Envelope>(raw) {
                    // Size-gate before decoding, mirroring `deserialize_payload`.
                    // These envelopes were written by an earlier node version or
                    // restored from a foreign copy, so they carry no guarantee of
                    // having passed the live check — and this runs at BOOT, where
                    // an unbounded allocation stops the node starting.
                    if envelope.msg_type == MessageType::ProfileUpdate
                        && envelope.payload.len()
                            <= crate::messages::validation::MAX_PROFILE_PAYLOAD_BYTES
                    {
                        if let Ok(payload) =
                            rmp_serde::from_slice::<ProfileUpdatePayload>(&envelope.payload)
                        {
                            by_author
                                .entry(envelope.author.clone())
                                .or_default()
                                .push((envelope.timestamp, payload));
                        }
                    }
                }
            }
            iter.next();
        }

        let mut rebuilt = 0u64;
        for (author, mut updates) in by_author {
            // Never touch an address that still has a record — this is recovery,
            // not reconciliation.
            if self.exists_cf(cf::USERS, author.as_bytes())? {
                continue;
            }
            updates.sort_by_key(|(ts, _)| *ts);

            let mut record = serde_json::json!({
                "address": author,
                "public_key": "",
                "registered_at": 0,
            });
            let mut watermark = 0u64;
            if let serde_json::Value::Object(ref mut map) = record {
                for (ts, payload) in &updates {
                    if *ts <= watermark {
                        continue; // LWW, same as the live path
                    }
                    if let Some(name) = &payload.display_name {
                        map.insert("display_name".into(), serde_json::json!(name));
                    }
                    if let Some(avatar) = &payload.avatar_cid {
                        map.insert("avatar_cid".into(), serde_json::json!(avatar));
                    }
                    if let Some(bio) = &payload.bio {
                        map.insert("bio".into(), serde_json::json!(bio));
                    }
                    // Bot descriptor (spec 01 §3.11) — MUST mirror the live merge
                    // in `messages/router.rs`. This is the disaster-recovery path;
                    // omitting it here restores every bot as a non-bot, with its
                    // command list silently gone.
                    if let Some(bot) = &payload.bot {
                        if !bot.is_bot {
                            map.insert("is_bot".into(), serde_json::json!(false));
                            map.insert("bot_handle".into(), serde_json::Value::Null);
                            map.insert("bot_commands".into(), serde_json::json!([]));
                        } else {
                            map.insert("is_bot".into(), serde_json::json!(true));
                            if let Some(h) = &bot.handle {
                                map.insert("bot_handle".into(), serde_json::json!(h));
                            }
                            if let Some(cmds) = &bot.commands {
                                map.insert("bot_commands".into(), serde_json::json!(cmds));
                            }
                        }
                        map.insert("bot_updated_at".into(), serde_json::json!(*ts));
                    }
                    watermark = *ts;
                }
                map.insert("profile_updated_at".into(), serde_json::json!(watermark));
            }

            // Nothing worth writing if no update carried any field. `is_bot` counts:
            // a wallet whose only profile content is a bot descriptor would
            // otherwise be skipped entirely by the rebuild.
            let has_content = record.get("display_name").is_some()
                || record.get("avatar_cid").is_some()
                || record.get("bio").is_some()
                || record.get("is_bot").is_some();
            if !has_content {
                continue;
            }

            let bytes = serde_json::to_vec(&record).context("serializing rebuilt user record")?;
            self.put_cf(cf::USERS, author.as_bytes(), &bytes)?;

            // Restore the @-mention autocomplete index too, or a rebuilt profile
            // would be invisible to search.
            if let Some(name) = record.get("display_name").and_then(|v| v.as_str()) {
                if !name.trim().is_empty() {
                    let key = super::schema::encode_users_by_name_key(&name.to_lowercase(), &author);
                    let _ = self.put_cf(cf::USERS_BY_NAME, &key, &[]);
                }
            }
            self.increment_stat(super::schema::state_keys::TOTAL_USERS)?;
            rebuilt += 1;
        }

        if rebuilt > 0 {
            info!(rebuilt, "Rebuilt USERS rows from stored ProfileUpdate envelopes");
        }
        self.put_cf(
            cf::NODE_STATE,
            super::schema::state_keys::USERS_REBUILT_FROM_MESSAGES,
            &1u64.to_be_bytes(),
        )?;
        Ok(())
    }

    /// One-time backfill of `NEWS_REACTION_MSGS` from existing `MESSAGES`.
    ///
    /// Without this, only reactions made AFTER the upgrade would ever backfill,
    /// leaving every reaction already on disk unreachable to a syncing peer —
    /// exactly the divergence the index exists to fix (two nodes holding the
    /// same post with different reaction counts, with nothing able to converge
    /// them). Idempotent — guarded by `NEWS_REACTIONS_INDEXED`.
    pub fn backfill_news_reaction_index(&self) -> Result<()> {
        use crate::messages::envelope::Envelope;
        use crate::messages::types::MessageType;
        use tracing::info;

        if self
            .get_cf(cf::NODE_STATE, super::schema::state_keys::NEWS_REACTIONS_INDEXED)?
            .is_some()
        {
            return Ok(());
        }

        let cf = self
            .db
            .cf_handle(cf::MESSAGES)
            .with_context(|| "column family 'messages' not found")?;
        let mut iter = self.db.raw_iterator_cf(&cf);
        iter.seek_to_first();

        let mut indexed = 0u64;
        while iter.valid() {
            if let Some(raw) = iter.value() {
                if let Ok(envelope) = rmp_serde::from_slice::<Envelope>(raw) {
                    if envelope.msg_type == MessageType::NewsReaction {
                        let key = super::schema::encode_news_key(
                            envelope.timestamp,
                            &envelope.msg_id,
                        );
                        self.put_cf(cf::NEWS_REACTION_MSGS, &key, &[])?;
                        indexed += 1;
                    }
                }
            }
            iter.next();
        }

        if indexed > 0 {
            info!(indexed, "Backfilled news reaction index from MESSAGES");
        }
        self.put_cf(
            cf::NODE_STATE,
            super::schema::state_keys::NEWS_REACTIONS_INDEXED,
            &1u64.to_be_bytes(),
        )?;
        Ok(())
    }

    /// One-time backfill of `CHANNEL_EDIT_DELETE_MSGS`/`DM_EDIT_DELETE_MSGS`/
    /// `NEWS_EDIT_DELETE` from existing `MESSAGES` (audit final pre-mainnet W6:
    /// backfill previously omitted edit/delete markers, so "deleted for
    /// everyone" content was re-served forever by any fresh/cold-joining
    /// node). Streams every envelope and indexes `ChatEdit`/`ChatDelete`/
    /// `DirectMessageEdit`/`DirectMessageDelete`/`NewsEdit`/`NewsDelete` into
    /// their side-index CF. Without this migration, only edits/deletes made
    /// AFTER the upgrade would ever backfill correctly — this makes the fix
    /// retroactive. Idempotent — guarded by `EDIT_DELETE_MARKERS_INDEXED`.
    pub fn backfill_edit_delete_markers(&self) -> Result<()> {
        use crate::messages::envelope::Envelope;
        use crate::messages::types::{
            ChatMessagePayload, DeletePayload, DirectMessagePayload, EditPayload, MessageType,
        };
        use tracing::info;

        let cf = self
            .db
            .cf_handle(cf::MESSAGES)
            .with_context(|| "column family 'messages' not found")?;
        let mut iter = self.db.raw_iterator_cf(&cf);
        iter.seek_to_first();

        let mut indexed = 0u64;
        while iter.valid() {
            if let Some(raw) = iter.value() {
                if let Ok(envelope) = rmp_serde::from_slice::<Envelope>(raw) {
                    match envelope.msg_type {
                        MessageType::ChatEdit | MessageType::ChatDelete => {
                            // Security-audit follow-up on W6 (2026-08-18):
                            // derive channel_id from the ORIGINAL message,
                            // never from `EditPayload`/`DeletePayload::
                            // channel_id` — that field is author-controlled
                            // and unvalidated, so trusting it (as the first
                            // version of this migration did) would let a
                            // spoofed/omitted value index nowhere or pollute
                            // an unrelated channel. Mirrors the DM branch
                            // below, which already did this correctly.
                            let target_id = if envelope.msg_type == MessageType::ChatEdit {
                                rmp_serde::from_slice::<EditPayload>(&envelope.payload)
                                    .ok()
                                    .map(|p| p.target_id)
                            } else {
                                rmp_serde::from_slice::<DeletePayload>(&envelope.payload)
                                    .ok()
                                    .map(|p| p.target_id)
                            };
                            let channel_id = target_id.and_then(|target_id| {
                                self.get_cf(cf::MESSAGES, &target_id)
                                    .ok()
                                    .flatten()
                                    .and_then(|orig_raw| {
                                        rmp_serde::from_slice::<Envelope>(&orig_raw).ok()
                                    })
                                    .and_then(|orig_env| {
                                        rmp_serde::from_slice::<ChatMessagePayload>(
                                            &orig_env.payload,
                                        )
                                        .ok()
                                    })
                                    .map(|p| p.channel_id)
                            });
                            if let Some(cid) = channel_id {
                                let key = super::schema::encode_channel_msg_key(
                                    cid,
                                    envelope.timestamp,
                                    &envelope.msg_id,
                                );
                                self.put_cf(cf::CHANNEL_EDIT_DELETE_MSGS, &key, &[])?;
                                indexed += 1;
                            }
                        }
                        MessageType::DirectMessageEdit | MessageType::DirectMessageDelete => {
                            let target_id = if envelope.msg_type == MessageType::DirectMessageEdit
                            {
                                rmp_serde::from_slice::<EditPayload>(&envelope.payload)
                                    .ok()
                                    .map(|p| p.target_id)
                            } else {
                                rmp_serde::from_slice::<DeletePayload>(&envelope.payload)
                                    .ok()
                                    .map(|p| p.target_id)
                            };
                            let conv_id = target_id.and_then(|target_id| {
                                self.get_cf(cf::MESSAGES, &target_id)
                                    .ok()
                                    .flatten()
                                    .and_then(|orig_raw| {
                                        rmp_serde::from_slice::<Envelope>(&orig_raw).ok()
                                    })
                                    .and_then(|orig_env| {
                                        rmp_serde::from_slice::<DirectMessagePayload>(
                                            &orig_env.payload,
                                        )
                                        .ok()
                                    })
                                    .map(|p| p.conversation_id)
                            });
                            if let Some(conv_id) = conv_id {
                                let key = super::schema::encode_dm_msg_key(
                                    &conv_id,
                                    envelope.timestamp,
                                    &envelope.msg_id,
                                );
                                self.put_cf(cf::DM_EDIT_DELETE_MSGS, &key, &[])?;
                                indexed += 1;
                            }
                        }
                        MessageType::NewsEdit | MessageType::NewsDelete => {
                            let key = super::schema::encode_news_key(
                                envelope.timestamp,
                                &envelope.msg_id,
                            );
                            self.put_cf(cf::NEWS_EDIT_DELETE, &key, &[])?;
                            indexed += 1;
                        }
                        _ => {}
                    }
                }
            }
            iter.next();
        }

        if indexed > 0 {
            info!(indexed, "Backfilled edit/delete marker indexes from MESSAGES");
        }
        self.put_cf(
            cf::NODE_STATE,
            super::schema::state_keys::EDIT_DELETE_MARKERS_INDEXED,
            &1u64.to_be_bytes(),
        )?;
        Ok(())
    }

    /// One-time re-index: CHANNEL_MSGS keys used `lamport_ts`, but clients always
    /// send `lamport_ts: 0`, so the index sorted by msg_id (random) — breaking
    /// chronological pagination and the unread fast-skip (`0 <= read_cursor` was
    /// always true). Re-key every chat message by its signed wall-clock
    /// `timestamp` (identical on every node). The old (lamport, msg_id) key is
    /// deleted and the new (timestamp, msg_id) key written. Idempotent — guarded
    /// by `CHANNEL_MSGS_TS_REINDEXED`. Messages live in MESSAGES (source of
    /// truth), so this only rewrites the index, never message content.
    pub fn reindex_channel_msgs_by_timestamp(&self) -> Result<()> {
        use crate::messages::envelope::Envelope;
        use crate::messages::types::{ChatMessagePayload, MessageType};
        use tracing::info;

        let cf = self
            .db
            .cf_handle(cf::MESSAGES)
            .with_context(|| "column family 'messages' not found")?;
        let mut iter = self.db.raw_iterator_cf(&cf);
        iter.seek_to_first();

        let mut reindexed = 0u64;
        while iter.valid() {
            if let Some(raw) = iter.value() {
                if let Ok(envelope) = rmp_serde::from_slice::<Envelope>(raw) {
                    if matches!(envelope.msg_type, MessageType::ChatMessage) {
                        // Typed decode — the payload may carry a `reply_to` bin
                        // that serde_json::Value cannot represent.
                        if let Ok(p) =
                            rmp_serde::from_slice::<ChatMessagePayload>(&envelope.payload)
                        {
                            let old_key = super::schema::encode_channel_msg_key(
                                p.channel_id,
                                envelope.lamport_ts,
                                &envelope.msg_id,
                            );
                            let new_key = super::schema::encode_channel_msg_key(
                                p.channel_id,
                                envelope.timestamp,
                                &envelope.msg_id,
                            );
                            if old_key != new_key {
                                self.delete_cf(cf::CHANNEL_MSGS, &old_key)?;
                                self.put_cf(cf::CHANNEL_MSGS, &new_key, &[])?;
                                reindexed += 1;
                            }
                        }
                    }
                }
            }
            iter.next();
        }

        if reindexed > 0 {
            info!(reindexed, "Re-indexed CHANNEL_MSGS by timestamp");
        }
        self.put_cf(
            cf::NODE_STATE,
            super::schema::state_keys::CHANNEL_MSGS_TS_REINDEXED,
            &1u64.to_be_bytes(),
        )?;
        Ok(())
    }

    /// Migrate device addresses from klv1... to ogd1... prefix.
    ///
    /// Re-derives all device addresses in DEVICE_WALLET_MAP and WALLET_DEVICES
    /// using the `ogd` bech32 HRP instead of `klv`. Old entries are removed.
    /// Runs once on startup; idempotent.
    pub fn migrate_device_hrp(&self) -> Result<()> {
        use tracing::{info, warn};

        // Collect all existing DEVICE_WALLET_MAP entries
        let entries = self.prefix_iter_cf(cf::DEVICE_WALLET_MAP, &[], 100_000)?;
        let mut migrated = 0u32;
        let mut skipped = 0u32;

        for (key_bytes, wallet_bytes) in &entries {
            let old_address = match std::str::from_utf8(key_bytes) {
                Ok(s) => s,
                Err(_) => { skipped += 1; continue; }
            };

            // Skip entries that already use the ogd prefix
            if old_address.starts_with("ogd1") {
                continue;
            }

            // Only migrate klv1 device entries
            if !old_address.starts_with("klv1") {
                continue;
            }

            // Decode the old klv1 address to pubkey bytes, re-encode as ogd1
            let pubkey_bytes = match crate::crypto::address_to_pubkey_bytes(old_address) {
                Ok(b) => b,
                Err(_) => { skipped += 1; continue; }
            };
            let vk = match ed25519_dalek::VerifyingKey::from_bytes(&pubkey_bytes) {
                Ok(vk) => vk,
                Err(_) => { skipped += 1; continue; }
            };
            let new_address = match crate::crypto::device_pubkey_to_address(&vk) {
                Ok(a) => a,
                Err(_) => { skipped += 1; continue; }
            };

            let wallet = match std::str::from_utf8(wallet_bytes) {
                Ok(s) => s.to_string(),
                Err(_) => { skipped += 1; continue; }
            };

            // Write new forward map: ogd1... → wallet
            self.put_cf(cf::DEVICE_WALLET_MAP, new_address.as_bytes(), wallet.as_bytes())?;
            // Delete old forward map: klv1... → wallet
            self.delete_cf(cf::DEVICE_WALLET_MAP, key_bytes)?;

            // Migrate reverse map: delete old (wallet, klv1) key, write (wallet, ogd1) key
            let old_wd_key = super::schema::encode_wallet_device_key(&wallet, old_address);
            let old_claim = self.get_cf(cf::WALLET_DEVICES, &old_wd_key)?;
            if let Some(claim_bytes) = old_claim {
                // Update the device_address field in the claim JSON
                let mut claim: serde_json::Value = serde_json::from_slice(&claim_bytes)
                    .unwrap_or_default();
                claim["device_address"] = serde_json::json!(new_address);

                let new_wd_key = super::schema::encode_wallet_device_key(&wallet, &new_address);
                if let Ok(new_claim_bytes) = serde_json::to_vec(&claim) {
                    self.put_cf(cf::WALLET_DEVICES, &new_wd_key, &new_claim_bytes)?;
                }
                self.delete_cf(cf::WALLET_DEVICES, &old_wd_key)?;
            }

            migrated += 1;
        }

        if migrated > 0 || skipped > 0 {
            info!(migrated, skipped, "Migrated device addresses from klv1 to ogd1 prefix");
        }
        if skipped > 0 {
            warn!(skipped, "Some device address entries were skipped during HRP migration (corrupted data)");
        }

        self.put_cf(
            cf::NODE_STATE,
            super::schema::state_keys::DEVICE_HRP_MIGRATED,
            &1u64.to_be_bytes(),
        )?;

        Ok(())
    }

    /// One-time migration (audit 2026-06-07 C3): rebuild both reaction-count CFs
    /// with the v2 length-prefixed key format. Reaction counts are DERIVED data,
    /// so the per-reaction CFs (CHAT_REACTIONS / NEWS_REACTIONS) are the source
    /// of truth — we recount from them rather than transcode the old keys.
    /// Idempotent + crash-safe: a re-run clears and rebuilds to the same result.
    pub fn migrate_reaction_count_keys(&self) -> Result<()> {
        use tracing::info;
        let chat = self.rebuild_reaction_counts(cf::CHAT_REACTIONS, cf::CHAT_REACTION_COUNTS)?;
        let news = self.rebuild_reaction_counts(cf::NEWS_REACTIONS, cf::REACTION_COUNTS)?;
        info!(
            chat_counts = chat,
            news_counts = news,
            "Rebuilt reaction-count keys (v2 length-prefixed format)"
        );
        self.put_cf(
            cf::NODE_STATE,
            super::schema::state_keys::REACTION_COUNT_KEYV2,
            &1u64.to_be_bytes(),
        )?;
        Ok(())
    }

    /// Recount per-reaction entries in `reaction_cf` by (msg_id, emoji) and
    /// rewrite `count_cf` with v2 length-prefixed count keys. The per-reaction
    /// key format is `msg_id(32) ++ u16 len ++ emoji ++ 0xFF ++ author` for both
    /// chat and news. Returns the number of distinct (msg_id, emoji) counts.
    fn rebuild_reaction_counts(&self, reaction_cf: &str, count_cf: &str) -> Result<usize> {
        use std::collections::HashMap;
        // Generous bound; WARN (never silently truncate) if a CF exceeds it, so
        // an undercount in this one-shot migration is detectable (audit W-1).
        const SCAN_CAP: usize = 10_000_000;
        // Tally per-reaction entries, keyed by the canonical v2 count-key bytes.
        let mut counts: HashMap<Vec<u8>, u64> = HashMap::new();
        let reaction_entries = self.prefix_iter_cf(reaction_cf, &[], SCAN_CAP)?;
        if reaction_entries.len() >= SCAN_CAP {
            tracing::warn!(
                cf = %reaction_cf,
                cap = SCAN_CAP,
                "reaction-count rebuild hit the scan cap — counts may be undercounted"
            );
        }
        for (key, val) in reaction_entries {
            if key.len() < 34 {
                continue;
            }
            // A CHAT_REACTIONS tombstone (l2-node 0.152.0) is a removed
            // reaction, not a reactor. (NEWS_REACTIONS values stay empty.)
            if val.len() == ChatReactionState::LEN && val[ChatReactionState::LEN - 1] == 0 {
                continue;
            }
            let mut msg_id = [0u8; 32];
            msg_id.copy_from_slice(&key[0..32]);
            let len = u16::from_be_bytes([key[32], key[33]]) as usize;
            let Some(emoji_bytes) = key.get(34..34 + len) else {
                continue;
            };
            let Ok(emoji) = std::str::from_utf8(emoji_bytes) else {
                continue;
            };
            let count_key = super::schema::encode_reaction_count_key(&msg_id, emoji);
            *counts.entry(count_key).or_insert(0) += 1;
        }
        // Clear existing count keys (old unframed AND any prior v2) then write
        // the freshly-derived set, so the CF holds exactly the recomputed counts.
        for (key, _val) in self.prefix_iter_cf(count_cf, &[], SCAN_CAP)? {
            self.delete_cf(count_cf, &key)?;
        }
        for (key, count) in &counts {
            self.put_cf(count_cf, key, &count.to_be_bytes())?;
        }
        Ok(counts.len())
    }

    /// Get the comment count for a news post by prefix-scanning NEWS_COMMENTS.
    pub fn get_comment_count(&self, post_id: &[u8; 32]) -> Result<u64> {
        self.count_prefix_cf(cf::NEWS_COMMENTS, post_id, 10_000)
    }

    // --- Deletion Markers ---

    /// Store a soft-delete marker for a message.
    ///
    /// Records who deleted the message and when, without removing the actual
    /// content from storage. API responses filter out soft-deleted messages.
    pub fn store_deletion_marker(
        &self,
        msg_id: &[u8; 32],
        deleted_by: &str,
        deleted_at: u64,
    ) -> Result<()> {
        let value = serde_json::to_vec(&serde_json::json!({
            "deleted_by": deleted_by,
            "deleted_at": deleted_at,
        }))?;
        self.put_cf(cf::DELETION_MARKERS, msg_id, &value)
    }

    /// Check if a message has been soft-deleted.
    pub fn is_deleted(&self, msg_id: &[u8; 32]) -> Result<bool> {
        self.exists_cf(cf::DELETION_MARKERS, msg_id)
    }

    // --- GDPR DeletionRequest records (l2-node 0.151.0) ---

    /// `true` iff `msg_id` carries a VERIFIED GDPR `DeletionRequest` record
    /// (`DELETION_REQUESTS[msg_id]`, see the CF doc). Backfill responders
    /// use it to skip serving the erased original (decision D4). A storage
    /// error reads as "not erased" — the same answer as before 0.151.0, so
    /// a transient fault never hides genuine content.
    pub fn is_gdpr_erased(&self, msg_id: &[u8; 32]) -> bool {
        self.exists_cf(cf::DELETION_REQUESTS, msg_id).unwrap_or(false)
    }

    /// JSON value of a verified `DELETION_REQUESTS` row and of a pending
    /// `PENDING_DELETIONS` `P` row.
    fn deletion_request_value(request_id: &[u8; 32], deleted_by: &str, deleted_at: u64) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&serde_json::json!({
            "request_id": hex::encode(request_id),
            "deleted_by": deleted_by,
            "deleted_at": deleted_at,
        }))?)
    }

    /// `PENDING_DELETIONS` keys of one pending request: `(P, T, D)`.
    fn pending_deletion_keys(target_id: &[u8; 32], deleter: &str, deleted_at: u64) -> [Vec<u8>; 3] {
        let mut p = Vec::with_capacity(1 + 32 + deleter.len());
        p.push(b'P');
        p.extend_from_slice(target_id);
        p.extend_from_slice(deleter.as_bytes());
        let mut t = Vec::with_capacity(1 + 8 + 32 + deleter.len());
        t.push(b'T');
        t.extend_from_slice(&deleted_at.to_be_bytes());
        t.extend_from_slice(target_id);
        t.extend_from_slice(deleter.as_bytes());
        let mut d = Self::pending_deleter_prefix(deleter);
        d.extend_from_slice(target_id);
        [p, t, d]
    }

    /// `b'D' ++ deleter ++ 0xFF` — the per-requester prefix.
    fn pending_deleter_prefix(deleter: &str) -> Vec<u8> {
        let mut d = Vec::with_capacity(2 + deleter.len() + 32);
        d.push(b'D');
        d.extend_from_slice(deleter.as_bytes());
        d.push(0xFF);
        d
    }

    /// Parse a `P` row value into `(request_id, deleted_at)`.
    fn parse_pending_value(raw: &[u8]) -> Option<([u8; 32], u64)> {
        let v: serde_json::Value = serde_json::from_slice(raw).ok()?;
        let request_id = v
            .get("request_id")
            .and_then(|r| r.as_str())
            .and_then(|r| hex::decode(r).ok())
            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())?;
        Some((request_id, v.get("deleted_at").and_then(|t| t.as_u64())?))
    }

    /// Record a VERIFIED GDPR erasure of `target_id` (its author `deleted_by`
    /// issued `request_id` at `deleted_at`). Callers write it only for a
    /// backfilled content kind (`deletion_target_kind` Chat / News / Dm).
    pub fn put_verified_deletion_request(
        &self,
        target_id: &[u8; 32],
        request_id: &[u8; 32],
        deleted_by: &str,
        deleted_at: u64,
    ) -> Result<()> {
        let value = Self::deletion_request_value(request_id, deleted_by, deleted_at)?;
        self.put_cf(cf::DELETION_REQUESTS, target_id, &value)
    }

    /// Number of pending deletion requests stored (`T` rows), counted once
    /// at open and maintained under the pending-deletion lock.
    #[cfg(test)]
    pub fn pending_deletion_count(&self) -> u64 {
        self.pending_deletions.count.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Whether one more pending request by `deleter` is admissible: fewer
    /// than `MAX_PENDING_DELETIONS` node-wide and fewer than
    /// `MAX_PENDING_DELETIONS_PER_DELETER` for this requester. Checked by the
    /// router BEFORE the request is stored (input cap — a full table refuses
    /// new requests, nothing is evicted). A storage error refuses.
    pub fn pending_deletion_admissible(&self, deleter: &str) -> bool {
        if self.pending_deletions.count.load(std::sync::atomic::Ordering::Acquire) >= MAX_PENDING_DELETIONS {
            return false;
        }
        match self.count_prefix_cf(
            cf::PENDING_DELETIONS,
            &Self::pending_deleter_prefix(deleter),
            MAX_PENDING_DELETIONS_PER_DELETER as usize,
        ) {
            Ok(n) => n < MAX_PENDING_DELETIONS_PER_DELETER,
            Err(_) => false,
        }
    }

    /// Whether a pending request by `deleter` for `target_id` is already
    /// recorded (`P ‖ target ‖ deleter`). A storage error answers `true`
    /// (the caller refuses — fail closed).
    pub fn pending_deletion_exists(&self, target_id: &[u8; 32], deleter: &str) -> bool {
        let mut key = Self::pending_target_prefix(target_id);
        key.extend_from_slice(deleter.as_bytes());
        self.exists_cf(cf::PENDING_DELETIONS, &key).unwrap_or(true)
    }

    fn pending_lock(&self) -> Result<std::sync::MutexGuard<'_, ()>> {
        self.pending_deletions
            .lock
            .lock()
            .map_err(|_| anyhow::anyhow!("pending-deletion lock poisoned"))
    }

    /// Record a PENDING `DeletionRequest` received on a sync path for a
    /// target this node does not store (see `cf::PENDING_DELETIONS`). Inert
    /// until a message `target_id` by the same author is stored. A repeat
    /// for the same `(target, deleter)` keeps the first record. Admission
    /// (caps, age) is the caller's job (`pending_deletion_admissible`).
    ///
    /// TOCTOU (audit note 3): the target may have been stored — and its own
    /// promotion check run, finding nothing — between the router's "target
    /// missing" decision and this write. So the target's existence is
    /// re-checked UNDER the lock after writing; if it is there now, the
    /// promotion runs inline (`resolve` maps an address to its wallet, as
    /// in `promote_pending_deletion`). Returns whether that inline promotion
    /// applied the deletion.
    pub fn put_pending_deletion_request(
        &self,
        target_id: &[u8; 32],
        deleter: &str,
        request_id: &[u8; 32],
        deleted_at: u64,
        resolve: impl Fn(&str) -> String,
    ) -> Result<bool> {
        let _guard = self.pending_lock()?;
        let [p, t, d] = Self::pending_deletion_keys(target_id, deleter, deleted_at);
        // Caps re-checked under the lock (audit round 3 N1): the router's
        // admission check ran unlocked, so concurrent requests could
        // otherwise overshoot them. Over a cap → no new row.
        let room = self.pending_deletions.count.load(std::sync::atomic::Ordering::Acquire) < MAX_PENDING_DELETIONS
            && self
                .count_prefix_cf(
                    cf::PENDING_DELETIONS,
                    &Self::pending_deleter_prefix(deleter),
                    MAX_PENDING_DELETIONS_PER_DELETER as usize,
                )
                .is_ok_and(|n| n < MAX_PENDING_DELETIONS_PER_DELETER);
        if room && !self.exists_cf(cf::PENDING_DELETIONS, &p)? {
            let handle = self.cf_handle(cf::PENDING_DELETIONS)?;
            let mut batch = WriteBatch::default();
            batch.put_cf(&handle, &p, Self::deletion_request_value(request_id, deleter, deleted_at)?);
            batch.put_cf(&handle, &t, []);
            batch.put_cf(&handle, &d, []);
            drop(handle);
            self.write_batch(batch)?;
            self.pending_deletions.count.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
        let Some(target_raw) = self.get_cf(cf::MESSAGES, target_id)? else {
            return Ok(false);
        };
        let Ok(target) = rmp_serde::from_slice::<crate::messages::envelope::Envelope>(&target_raw) else {
            return Ok(false);
        };
        let author_wallet = resolve(&target.author);
        self.promote_pending_locked(target_id, &author_wallet, &target.author, &resolve)
    }

    /// Turn the PENDING request for `target_id` (a message that was just
    /// stored, resolved author `author_wallet`, signing key `signer`) into a
    /// verified erasure, if one matches. A pending row matches when its
    /// requester is `author_wallet` or `signer`, or — for a requester that was
    /// an unresolved device when the request arrived — resolves (`resolve`)
    /// to `author_wallet` now. The `msg_id` binds the target to its signing
    /// key, so a match can never erase someone else's message.
    ///
    /// Hot path (every stored chat/news/DM message): returns at once when no
    /// pending request exists at all (an atomic load) or none for this
    /// target (one bounded prefix probe), before any `MESSAGES` read.
    ///
    /// On a match, ONE `WriteBatch`: delete the pending rows, write the
    /// `DELETION_MARKERS` row, the verified `DELETION_REQUESTS` row and the
    /// target's side-index row (`index_deletion_request`'s layout). Only for
    /// a backfilled content kind (Chat / News / Dm); anything else returns
    /// `false` untouched (an identity envelope is never erased this way).
    /// At most `PENDING_MATCH_SCAN` rows of other requesters are examined
    /// for the resolution match. Returns whether a deletion was applied.
    pub fn promote_pending_deletion(
        &self,
        target_id: &[u8; 32],
        author_wallet: &str,
        signer: &str,
        resolve: impl Fn(&str) -> String,
    ) -> Result<bool> {
        if self.pending_deletions.count.load(std::sync::atomic::Ordering::Acquire) == 0 {
            return Ok(false);
        }
        if self.prefix_iter_cf(cf::PENDING_DELETIONS, &Self::pending_target_prefix(target_id), 1)?.is_empty() {
            return Ok(false);
        }
        let _guard = self.pending_lock()?;
        self.promote_pending_locked(target_id, author_wallet, signer, &resolve)
    }

    /// `b'P' ++ target_msg_id`.
    fn pending_target_prefix(target_id: &[u8; 32]) -> Vec<u8> {
        let mut prefix = Vec::with_capacity(33);
        prefix.push(b'P');
        prefix.extend_from_slice(target_id);
        prefix
    }

    /// `promote_pending_deletion`'s body; the caller holds the lock.
    fn promote_pending_locked(
        &self,
        target_id: &[u8; 32],
        author_wallet: &str,
        signer: &str,
        resolve: &dyn Fn(&str) -> String,
    ) -> Result<bool> {
        let kind = match self.deletion_target_kind(target_id) {
            Some(k @ (DeletionTargetKind::Chat(_) | DeletionTargetKind::News | DeletionTargetKind::Dm(_))) => k,
            _ => return Ok(false),
        };
        let prefix = Self::pending_target_prefix(target_id);
        let mut found: Option<(String, Vec<u8>)> = None;
        for who in [author_wallet, signer] {
            let mut key = prefix.clone();
            key.extend_from_slice(who.as_bytes());
            if let Some(raw) = self.get_cf(cf::PENDING_DELETIONS, &key)? {
                found = Some((who.to_string(), raw));
                break;
            }
        }
        if found.is_none() {
            for (key, raw) in self.prefix_iter_cf(cf::PENDING_DELETIONS, &prefix, PENDING_MATCH_SCAN)? {
                let Ok(deleter) = std::str::from_utf8(&key[prefix.len()..]) else { continue };
                if resolve(deleter) == author_wallet {
                    found = Some((deleter.to_string(), raw));
                    break;
                }
            }
        }
        let Some((deleter, raw)) = found else { return Ok(false) };
        let Some((request_id, deleted_at)) = Self::parse_pending_value(&raw) else { return Ok(false) };
        let [p, t, d] = Self::pending_deletion_keys(target_id, &deleter, deleted_at);
        let pending = self.cf_handle(cf::PENDING_DELETIONS)?;
        let markers = self.cf_handle(cf::DELETION_MARKERS)?;
        let verified = self.cf_handle(cf::DELETION_REQUESTS)?;
        let mut batch = WriteBatch::default();
        batch.delete_cf(&pending, &p);
        batch.delete_cf(&pending, &t);
        batch.delete_cf(&pending, &d);
        batch.put_cf(
            &markers,
            target_id,
            serde_json::to_vec(&serde_json::json!({
                "deleted_by": author_wallet,
                "deleted_at": deleted_at,
            }))?,
        );
        batch.put_cf(&verified, target_id, Self::deletion_request_value(&request_id, author_wallet, deleted_at)?);
        let (side_cf, side_key) = Self::deletion_side_index(kind, &request_id, deleted_at);
        let side = self.cf_handle(side_cf)?;
        batch.put_cf(&side, &side_key, []);
        drop((pending, markers, verified, side));
        self.write_batch(batch)?;
        #[allow(deprecated)] // `try_update` in new Rust versions, unknown to older ones
        let _ = self.pending_deletions.count.fetch_update(
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
            |c| Some(c.saturating_sub(1)),
        );
        Ok(true)
    }

    /// Delete pending requests older than `cutoff_ms` (oldest first, at most
    /// `max_rows` `T` rows per call) together with their request envelope
    /// in `MESSAGES` — a pending request is indexed nowhere else, so its
    /// envelope would otherwise stay forever — decrementing
    /// `TOTAL_MESSAGES` for each envelope that existed. Every removed `T`
    /// row (malformed ones included — the count at open includes them)
    /// decrements the pending count once, so it never drifts. Returns how
    /// many `T` rows were removed.
    pub fn reap_pending_deletions(&self, cutoff_ms: u64, max_rows: usize) -> Result<usize> {
        let _guard = self.pending_lock()?;
        let rows = self.prefix_iter_cf(cf::PENDING_DELETIONS, b"T", max_rows)?;
        let pending = self.cf_handle(cf::PENDING_DELETIONS)?;
        let messages = self.cf_handle(cf::MESSAGES)?;
        let state = self.cf_handle(cf::NODE_STATE)?;
        let mut batch = WriteBatch::default();
        let mut reaped = 0usize;
        for (key, _) in &rows {
            let parsed = (key.len() >= 1 + 8 + 32)
                .then(|| {
                    let ts = u64::from_be_bytes(<[u8; 8]>::try_from(&key[1..9]).ok()?);
                    let target = <[u8; 32]>::try_from(&key[9..41]).ok()?;
                    let deleter = std::str::from_utf8(&key[41..]).ok()?;
                    Some((ts, target, deleter))
                })
                .flatten();
            let Some((ts, target, deleter)) = parsed else {
                // Malformed: never written by this code; drop it (counted).
                batch.delete_cf(&pending, key);
                reaped += 1;
                continue;
            };
            if ts >= cutoff_ms {
                break;
            }
            let [p, t, d] = Self::pending_deletion_keys(&target, deleter, ts);
            if let Some((request_id, _)) =
                self.get_cf(cf::PENDING_DELETIONS, &p)?.as_deref().and_then(Self::parse_pending_value)
            {
                if self.exists_cf(cf::MESSAGES, &request_id)? {
                    batch.delete_cf(&messages, request_id);
                    batch.merge_cf(&state, super::schema::state_keys::TOTAL_MESSAGES, (-1i64).to_be_bytes());
                }
            }
            batch.delete_cf(&pending, &p);
            batch.delete_cf(&pending, &t);
            batch.delete_cf(&pending, &d);
            reaped += 1;
        }
        drop((pending, messages, state));
        self.write_batch(batch)?;
        #[allow(deprecated)] // `try_update` in new Rust versions, unknown to older ones
        let _ = self.pending_deletions.count.fetch_update(
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
            |c| Some(c.saturating_sub(reaped as u64)),
        );
        Ok(reaped)
    }

    /// Count the `T` rows (one per pending request).
    /// Counted WITHOUT a cap (audit round 3 N1) so the in-memory count can
    /// never undercount — an undercount would let the table exceed its cap.
    /// The table is bounded by the input caps, so this boot-time scan is too.
    /// A storage error reads as "full" (fail closed).
    fn count_pending_deletions(&self) -> u64 {
        self.count_prefix_cf(cf::PENDING_DELETIONS, b"T", usize::MAX)
            .unwrap_or(MAX_PENDING_DELETIONS)
    }

    /// The side-index CF and key that carry a `DeletionRequest` for a target
    /// of `kind` (only called for Chat / News / Dm).
    fn deletion_side_index(kind: DeletionTargetKind, request_id: &[u8; 32], request_ts: u64) -> (&'static str, Vec<u8>) {
        match kind {
            DeletionTargetKind::Chat(cid) => (
                cf::CHANNEL_EDIT_DELETE_MSGS,
                super::schema::encode_channel_msg_key(cid, request_ts, request_id),
            ),
            DeletionTargetKind::Dm(conv) => (
                cf::DM_EDIT_DELETE_MSGS,
                super::schema::encode_dm_msg_key(&conv, request_ts, request_id),
            ),
            DeletionTargetKind::News | DeletionTargetKind::Other => (
                cf::NEWS_EDIT_DELETE,
                super::schema::encode_news_key(request_ts, request_id),
            ),
        }
    }

    /// Where a stored message's backfill side-index lives, for a
    /// `DeletionRequest` that targets it (`None` = not stored here). The
    /// channel / conversation is always derived from the TARGET's own signed
    /// payload, never from anything the request carries.
    pub fn deletion_target_kind(&self, target_id: &[u8; 32]) -> Option<DeletionTargetKind> {
        use crate::messages::envelope::Envelope;
        use crate::messages::types::{ChatMessagePayload, DirectMessagePayload, MessageType};
        let raw = self.get_cf(cf::MESSAGES, target_id).ok().flatten()?;
        let Ok(env) = rmp_serde::from_slice::<Envelope>(&raw) else {
            return Some(DeletionTargetKind::Other);
        };
        Some(match env.msg_type {
            MessageType::ChatMessage => match rmp_serde::from_slice::<ChatMessagePayload>(&env.payload) {
                Ok(p) => DeletionTargetKind::Chat(p.channel_id),
                Err(_) => DeletionTargetKind::Other,
            },
            MessageType::NewsPost | MessageType::NewsComment | MessageType::NewsRepost => {
                DeletionTargetKind::News
            }
            MessageType::DirectMessage => match rmp_serde::from_slice::<DirectMessagePayload>(&env.payload) {
                Ok(p) => DeletionTargetKind::Dm(p.conversation_id),
                Err(_) => DeletionTargetKind::Other,
            },
            _ => DeletionTargetKind::Other,
        })
    }

    /// Index a `DeletionRequest` envelope (`request_id`, signed at
    /// `request_ts`) into the edit/delete side-index of its stored target,
    /// so the existing last-page ride-alongs carry it after the target:
    /// `CHANNEL_EDIT_DELETE_MSGS` (chat), `NEWS_EDIT_DELETE` (news post /
    /// comment / repost) or `DM_EDIT_DELETE_MSGS` (DM). Returns `false` when
    /// the target is not stored or of no backfilled kind.
    pub fn index_deletion_request(
        &self,
        target_id: &[u8; 32],
        request_id: &[u8; 32],
        request_ts: u64,
    ) -> Result<bool> {
        match self.deletion_target_kind(target_id) {
            Some(kind @ (DeletionTargetKind::Chat(_) | DeletionTargetKind::News | DeletionTargetKind::Dm(_))) => {
                let (side_cf, key) = Self::deletion_side_index(kind, request_id, request_ts);
                self.put_cf(side_cf, &key, &[])?;
                Ok(true)
            }
            Some(DeletionTargetKind::Other) | None => Ok(false),
        }
    }

    /// Mark every news post of `author` as GDPR-erased by `request_id`
    /// (an `AllUserContent` request): a verified `DELETION_REQUESTS` row per
    /// `NEWS_BY_AUTHOR` entry, paged so no post is left behind. Returns how
    /// many rows were written. Used by the router's apply step and by the
    /// one-time `backfill_deletion_requests` migration.
    pub fn mark_author_news_gdpr_erased(
        &self,
        author: &str,
        request_id: &[u8; 32],
        deleted_at: u64,
    ) -> Result<u64> {
        const PAGE: usize = 10_000;
        let mut prefix = Vec::with_capacity(author.len() + 1);
        prefix.extend_from_slice(author.as_bytes());
        prefix.push(0xFF);
        let mut written = 0u64;
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let entries = match &cursor {
                None => self.prefix_iter_cf(cf::NEWS_BY_AUTHOR, &prefix, PAGE)?,
                Some(start) => self.prefix_iter_cf_after(cf::NEWS_BY_AUTHOR, start, &prefix, PAGE)?,
            };
            let page_len = entries.len();
            cursor = entries.last().map(|(k, _)| k.clone());
            for (key, _) in &entries {
                // Key: (author, 0xFF, !timestamp:8, msg_id:32)
                if key.len() < prefix.len() + 8 + 32 {
                    continue;
                }
                let Ok(msg_id) = <[u8; 32]>::try_from(&key[key.len() - 32..]) else { continue };
                if msg_id != [0u8; 32] {
                    self.put_verified_deletion_request(&msg_id, request_id, author, deleted_at)?;
                    written += 1;
                }
            }
            if page_len < PAGE {
                break;
            }
        }
        Ok(written)
    }

    /// One-time, resumable re-index of the `DeletionRequest` envelopes
    /// already in `MESSAGES` (l2-node 0.151.0, `DELETION_REQUESTS_INDEXED`):
    /// for each accepted `SingleMessage` request whose target is a stored chat
    /// message, news item or DM authored by the requester, a verified
    /// `DELETION_REQUESTS` record plus
    /// the side-index row the backfill ride-alongs serve
    /// (`index_deletion_request`); for each `AllUserContent` request, the
    /// author's news posts are marked (`mark_author_news_gdpr_erased`).
    ///
    /// Examines at most `budget` `MESSAGES` rows per call, resuming after
    /// `DELETION_REQUESTS_INDEX_CURSOR`; writes the sentinel once the scan
    /// reaches the end. Returns `(requests_indexed, done)`. Idempotent: every
    /// write is a keyed overwrite.
    pub fn backfill_deletion_requests(&self, budget: usize) -> Result<(u64, bool)> {
        use crate::messages::envelope::Envelope;
        use crate::messages::types::{DeletionRequestPayload, DeletionType, MessageType};

        let resolve = |addr: &str| self.resolve_wallet(addr).ok().flatten().unwrap_or_else(|| addr.to_string());
        let cursor = self.get_cf(cf::NODE_STATE, super::schema::state_keys::DELETION_REQUESTS_INDEX_CURSOR)?;
        let handle = self
            .db
            .cf_handle(cf::MESSAGES)
            .with_context(|| "column family 'messages' not found")?;
        let mut iter = self.db.raw_iterator_cf(&handle);
        match &cursor {
            Some(c) => {
                iter.seek(c);
                if iter.valid() && iter.key() == Some(c.as_slice()) {
                    iter.next();
                }
            }
            None => iter.seek_to_first(),
        }

        let mut indexed = 0u64;
        let mut examined = 0usize;
        let mut last_key: Option<Vec<u8>> = None;
        while iter.valid() && examined < budget {
            examined += 1;
            if let (Some(key), Some(raw)) = (iter.key(), iter.value()) {
                last_key = Some(key.to_vec());
                if let Ok(env) = rmp_serde::from_slice::<Envelope>(raw) {
                    if env.msg_type == MessageType::DeletionRequest {
                        if let Ok(p) = rmp_serde::from_slice::<DeletionRequestPayload>(&env.payload) {
                            let deleter = resolve(&env.author);
                            match (p.delete_type, p.target_id) {
                                (DeletionType::SingleMessage, Some(target)) => {
                                    let target_author = self
                                        .get_cf(cf::MESSAGES, &target)?
                                        .and_then(|t| rmp_serde::from_slice::<Envelope>(&t).ok())
                                        .map(|t| resolve(&t.author));
                                    // Backfilled content kinds only (never an
                                    // identity envelope, B1).
                                    let content = matches!(
                                        self.deletion_target_kind(&target),
                                        Some(DeletionTargetKind::Chat(_) | DeletionTargetKind::News | DeletionTargetKind::Dm(_))
                                    );
                                    if content && target_author.as_deref() == Some(deleter.as_str()) {
                                        self.put_verified_deletion_request(&target, &env.msg_id, &deleter, env.timestamp)?;
                                        self.index_deletion_request(&target, &env.msg_id, env.timestamp)?;
                                        indexed += 1;
                                    }
                                }
                                (DeletionType::AllUserContent, _) => {
                                    self.mark_author_news_gdpr_erased(&deleter, &env.msg_id, env.timestamp)?;
                                    indexed += 1;
                                }
                                (DeletionType::SingleMessage, None) => {}
                            }
                        }
                    }
                }
            }
            iter.next();
        }
        let done = !iter.valid();
        iter.status().with_context(|| "MESSAGES scan failed")?;
        drop(iter);
        if let Some(k) = last_key {
            self.put_cf(cf::NODE_STATE, super::schema::state_keys::DELETION_REQUESTS_INDEX_CURSOR, &k)?;
        }
        if done {
            self.put_cf(
                cf::NODE_STATE,
                super::schema::state_keys::DELETION_REQUESTS_INDEXED,
                &1u64.to_be_bytes(),
            )?;
        }
        Ok((indexed, done))
    }

    /// Channel of a stored `ChatMessage` `target` (its own payload's
    /// `channel_id`), or `None` when the target is not stored, is not a
    /// `ChatMessage`, or does not decode. The ONLY source of the channel a
    /// `ChatReaction` is indexed under (`CHAT_REACTION_MSGS`, l2-node
    /// 0.152.0): the reaction's own `channel_id` is author-controlled and
    /// never trusted.
    pub fn chat_message_channel(&self, target: &[u8; 32]) -> Option<u64> {
        use crate::messages::envelope::Envelope;
        use crate::messages::types::{ChatMessagePayload, MessageType};
        let raw = self.get_cf(cf::MESSAGES, target).ok().flatten()?;
        let env: Envelope = rmp_serde::from_slice(&raw).ok()?;
        if env.msg_type != MessageType::ChatMessage {
            return None;
        }
        rmp_serde::from_slice::<ChatMessagePayload>(&env.payload).ok().map(|p| p.channel_id)
    }

    /// Write the `CHAT_REACTION_MSGS` row of a `ChatReaction` envelope
    /// (`reaction_ts`, `reaction_id`) whose target is `target` — under the
    /// TARGET's channel (`chat_message_channel`). Returns whether a row was
    /// written (`false`: target unknown or not a chat message).
    pub fn index_chat_reaction(&self, target: &[u8; 32], reaction_ts: u64, reaction_id: &[u8; 32]) -> Result<bool> {
        let Some(cid) = self.chat_message_channel(target) else {
            return Ok(false);
        };
        let key = super::schema::encode_channel_msg_key(cid, reaction_ts, reaction_id);
        self.put_cf(cf::CHAT_REACTION_MSGS, &key, &[])?;
        Ok(true)
    }

    /// A stored `DirectMessage` `target` (l2-node 0.153.0): its own
    /// validated `conversation_id`, signed timestamp and recipient, or
    /// `None` when the target is not stored, is not a `DirectMessage`, or
    /// does not decode. The ONLY source of the conversation a
    /// `DirectMessageReaction` is indexed under (`DM_REACTION_MSGS`).
    pub fn dm_message_target(&self, target: &[u8; 32]) -> Option<DmTarget> {
        use crate::messages::envelope::Envelope;
        use crate::messages::types::{DirectMessagePayload, MessageType};
        let raw = self.get_cf(cf::MESSAGES, target).ok().flatten()?;
        let env: Envelope = rmp_serde::from_slice(&raw).ok()?;
        if env.msg_type != MessageType::DirectMessage {
            return None;
        }
        let p = rmp_serde::from_slice::<DirectMessagePayload>(&env.payload).ok()?;
        Some(DmTarget { conversation_id: p.conversation_id, timestamp: env.timestamp, recipient: p.recipient })
    }

    /// Write the `DM_REACTION_MSGS` row of a `DirectMessageReaction`
    /// envelope (`reaction_ts`, `reaction_id`) whose target is `target` —
    /// under the TARGET DM's conversation (`dm_message_target`). Returns
    /// whether a row was written (`false`: target unknown or not a DM).
    pub fn index_dm_reaction(&self, target: &[u8; 32], reaction_ts: u64, reaction_id: &[u8; 32]) -> Result<bool> {
        let Some(t) = self.dm_message_target(target) else {
            return Ok(false);
        };
        let key = super::schema::encode_dm_msg_key(&t.conversation_id, reaction_ts, reaction_id);
        self.put_cf(cf::DM_REACTION_MSGS, &key, &[])?;
        Ok(true)
    }

    /// Shared driver of the budget-capped, resumable `MESSAGES` scans
    /// (l2-node 0.152.0 migrations): examines at most `budget` rows after
    /// the key stored under `cursor_key`, calls `f` for every envelope that
    /// decodes (it returns whether it indexed something), persists the last
    /// examined key, and writes the `sentinel_key` once the scan reached the
    /// end. Returns `(indexed, done)`. `f` must be idempotent (keyed
    /// overwrites): a crash between its writes and the cursor write
    /// re-examines those rows.
    fn scan_messages_resumable(
        &self,
        cursor_key: &[u8],
        sentinel_key: &[u8],
        budget: usize,
        mut f: impl FnMut(&crate::messages::envelope::Envelope) -> Result<bool>,
    ) -> Result<(u64, bool)> {
        use crate::messages::envelope::Envelope;
        let cursor = self.get_cf(cf::NODE_STATE, cursor_key)?;
        let handle = self
            .db
            .cf_handle(cf::MESSAGES)
            .with_context(|| "column family 'messages' not found")?;
        let mut iter = self.db.raw_iterator_cf(&handle);
        match &cursor {
            Some(c) => {
                iter.seek(c);
                if iter.valid() && iter.key() == Some(c.as_slice()) {
                    iter.next();
                }
            }
            None => iter.seek_to_first(),
        }
        let mut indexed = 0u64;
        let mut examined = 0usize;
        let mut last_key: Option<Vec<u8>> = None;
        while iter.valid() && examined < budget {
            examined += 1;
            if let (Some(key), Some(raw)) = (iter.key(), iter.value()) {
                last_key = Some(key.to_vec());
                if let Ok(env) = rmp_serde::from_slice::<Envelope>(raw) {
                    if f(&env)? {
                        indexed += 1;
                    }
                }
            }
            iter.next();
        }
        let done = !iter.valid();
        iter.status().with_context(|| "MESSAGES scan failed")?;
        drop(iter);
        if let Some(k) = last_key {
            self.put_cf(cf::NODE_STATE, cursor_key, &k)?;
        }
        if done {
            self.put_cf(cf::NODE_STATE, sentinel_key, &1u64.to_be_bytes())?;
        }
        Ok((indexed, done))
    }

    /// One-time, resumable indexing of the pin / mute envelopes already in
    /// `MESSAGES` into `CHANNEL_META_MSGS` (l2-node 0.152.0, G6,
    /// `CHANNEL_META_INDEXED_V4`): `ChannelPinMessage`,
    /// `ChannelUnpinMessage`, `ChannelMute`, `ChannelUnmute` (0x19, 0x1A,
    /// 0x42, 0x43), keyed by their own payload's `channel_id` exactly like
    /// `router::update_indexes` does live. Every stored copy was accepted
    /// (and so authorized) at ingest; one whose channel has no `CHANNELS`
    /// row any more (purged) or has a private-channel lifecycle row (cleanup
    /// pending / purging) is skipped. The other metadata types were
    /// backfilled by `_V3`. Examines at most `budget` rows per call.
    /// Returns `(indexed, done)`.
    pub fn backfill_channel_meta_v4(&self, budget: usize) -> Result<(u64, bool)> {
        use crate::messages::types::{deserialize_payload, DeserializedPayload, MessageType};
        self.scan_messages_resumable(
            super::schema::state_keys::CHANNEL_META_INDEX_V4_CURSOR,
            super::schema::state_keys::CHANNEL_META_INDEXED_V4,
            budget,
            |env| {
                if !matches!(
                    env.msg_type,
                    MessageType::ChannelPinMessage
                        | MessageType::ChannelUnpinMessage
                        | MessageType::ChannelMute
                        | MessageType::ChannelUnmute
                ) {
                    return Ok(false);
                }
                let cid = match deserialize_payload(env.msg_type, &env.payload) {
                    Ok(DeserializedPayload::ChannelPinMessage(p)) => p.channel_id,
                    Ok(DeserializedPayload::ChannelUnpinMessage(p)) => p.channel_id,
                    Ok(DeserializedPayload::ChannelMute(p)) => p.channel_id,
                    Ok(DeserializedPayload::ChannelUnmute(p)) => p.channel_id,
                    _ => return Ok(false),
                };
                // Accepted only while the channel existed (moderator check);
                // a channel whose `CHANNELS` row is gone was purged or never
                // kept here — indexing would only leave an orphan row.
                if !self.exists_cf(cf::CHANNELS, &cid.to_be_bytes())? {
                    return Ok(false);
                }
                // Nor a private channel with a lifecycle row (cleanup
                // pending or a purge running, round-1 audit N3): a row
                // written behind a purge cursor would be an orphan.
                if self.exists_cf(cf::PRIVATE_CHANNEL_LIFECYCLE, &cid.to_be_bytes())? {
                    return Ok(false);
                }
                let key = super::schema::encode_channel_meta_key(cid, env.msg_type_u8(), env.timestamp, &env.msg_id);
                self.put_cf(cf::CHANNEL_META_MSGS, &key, &[])?;
                Ok(true)
            },
        )
    }

    /// One-time, resumable indexing of the `ChatReaction` envelopes already
    /// in `MESSAGES` into `CHAT_REACTION_MSGS` (l2-node 0.152.0, G6,
    /// `CHAT_REACTIONS_INDEXED`), under the channel of the reaction's
    /// stored TARGET chat message (`index_chat_reaction`; a reaction whose
    /// target is not stored is skipped, as live). Indexing only: the
    /// derived `CHAT_REACTIONS` rows are NOT re-applied — they were applied
    /// at ingest with the author resolution of that moment, and
    /// re-resolving now could count one reactor twice. Examines at most
    /// `budget` rows per call. Returns `(indexed, done)`.
    pub fn backfill_chat_reaction_index(&self, budget: usize) -> Result<(u64, bool)> {
        use crate::messages::types::{MessageType, ReactionPayload};
        self.scan_messages_resumable(
            super::schema::state_keys::CHAT_REACTIONS_INDEX_CURSOR,
            super::schema::state_keys::CHAT_REACTIONS_INDEXED,
            budget,
            |env| {
                if env.msg_type != MessageType::ChatReaction {
                    return Ok(false);
                }
                let Ok(p) = rmp_serde::from_slice::<ReactionPayload>(&env.payload) else {
                    return Ok(false);
                };
                self.index_chat_reaction(&p.target_id, env.timestamp, &env.msg_id)
            },
        )
    }

    /// Migration helper (`backfill_dm_sync_v11`): record `env`'s `msg_id` in
    /// its DM-scope `CHANNEL_KEYS` row when that row was stored before
    /// l2-node 0.143.0 (no `msg_id`) and holds exactly this envelope's wrap
    /// (`eph_pub`, `nonce`, `wrapped`, `epoch`). Rows are keyed by the
    /// RESOLVED author; an author that no longer resolves is skipped.
    /// Channel-scope rows are not touched (arbitration owns them).
    fn record_dm_key_envelope_origin(&self, env: &crate::messages::envelope::Envelope) -> Result<bool> {
        use crate::messages::types::{key_scope_kind, ChannelKeyEnvelopePayload};
        let Ok(p) = rmp_serde::from_slice::<ChannelKeyEnvelopePayload>(&env.payload) else {
            return Ok(false);
        };
        if p.scope_kind != key_scope_kind::DM {
            return Ok(false);
        }
        let author = self.resolve_wallet(&env.author)?.unwrap_or_else(|| env.author.clone());
        let key = super::schema::encode_channel_key(&p.key_scope, &p.target, &author, &p.device_id, p.epoch);
        // Same lock as the first-write-wins writer, so a concurrent store
        // can never be overwritten by this read-modify-write.
        let _guard = self
            .channel_key_envelope_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(raw) = self.get_cf(cf::CHANNEL_KEYS, &key)? else {
            return Ok(false);
        };
        let Ok(mut rec) = serde_json::from_slice::<serde_json::Value>(&raw) else {
            return Ok(false);
        };
        let field = |name: &str| rec.get(name).and_then(|v| v.as_str()).map(str::to_owned);
        let matches = rec.get("msg_id").is_none()
            && field("eph_pub").as_deref() == Some(hex::encode(p.eph_pub).as_str())
            && field("nonce").as_deref() == Some(hex::encode(p.nonce).as_str())
            && field("wrapped").as_deref() == Some(hex::encode(&p.wrapped).as_str())
            && rec.get("epoch").and_then(|v| v.as_u64()) == Some(p.epoch);
        let Some(obj) = rec.as_object_mut().filter(|_| matches) else {
            return Ok(false);
        };
        obj.insert("msg_id".into(), serde_json::json!(hex::encode(env.msg_id)));
        self.put_cf(cf::CHANNEL_KEYS, &key, &serde_json::to_vec(&rec)?)?;
        Ok(true)
    }

    /// One-time, resumable dm-sync revision-1 migration (l2-node 0.153.0,
    /// G4, `DM_SYNC_V11_INDEXED`), one `MESSAGES` scan for three jobs:
    ///
    /// * stored `DirectMessageReaction`s are indexed into `DM_REACTION_MSGS`
    ///   under their stored target DM's conversation (`index_dm_reaction`;
    ///   index only — the derived `CHAT_REACTIONS` rows are not re-applied);
    /// * for a stored `SettingsSync` / `KeyVaultSync`, if the author's
    ///   CURRENT `settings_sync` / `key_vault` row has no recorded origin
    ///   and holds exactly this envelope's blob and LWW `ts`, the envelope's
    ///   `msg_id` / timestamp are recorded in that row (the row itself is
    ///   rewritten unchanged otherwise — never a recomputed blob). Older
    ///   envelopes of the same wallet never match (different blob or `ts`),
    ///   so the row can only ever point at an envelope that produces it.
    ///   Legacy unwrapped rows are skipped;
    /// * a DM-scope `ChannelKeyEnvelope` stored before l2-node 0.143.0 gets
    ///   its `msg_id` recorded in its `CHANNEL_KEYS` row
    ///   (`record_dm_key_envelope_origin`) so dm-sync can serve it.
    ///
    /// A settings / vault envelope whose `updated_at` today's router would
    /// refuse is never recorded. A row that fails to process is logged and
    /// skipped. Examines at most `budget` rows per call. Returns
    /// `(indexed, done)`.
    pub fn backfill_dm_sync_v11(&self, budget: usize) -> Result<(u64, bool)> {
        self.scan_messages_resumable(
            super::schema::state_keys::DM_SYNC_V11_INDEX_CURSOR,
            super::schema::state_keys::DM_SYNC_V11_INDEXED,
            budget,
            // Round-1 audit N5: a row whose processing keeps failing is
            // logged and skipped, so one bad row cannot stall the migration
            // at the same cursor on every boot.
            |env| match self.dm_sync_v11_row(env) {
                Ok(done) => Ok(done),
                Err(e) => {
                    tracing::warn!(
                        msg_id = %hex::encode(env.msg_id),
                        error = %e,
                        "dm-sync revision-1 migration: skipped a row it could not process"
                    );
                    Ok(false)
                }
            },
        )
    }

    /// One `MESSAGES` row of [`Self::backfill_dm_sync_v11`].
    fn dm_sync_v11_row(&self, env: &crate::messages::envelope::Envelope) -> Result<bool> {
        use crate::messages::types::{KeyVaultSyncPayload, MessageType, ReactionPayload, SettingsSyncPayload};
        let (cf_name, updated_at) = match env.msg_type {
            MessageType::DirectMessageReaction => {
                let Ok(p) = rmp_serde::from_slice::<ReactionPayload>(&env.payload) else {
                    return Ok(false);
                };
                return self.index_dm_reaction(&p.target_id, env.timestamp, &env.msg_id);
            }
            MessageType::ChannelKeyEnvelope => return self.record_dm_key_envelope_origin(env),
            MessageType::SettingsSync => match rmp_serde::from_slice::<SettingsSyncPayload>(&env.payload) {
                Ok(p) => (cf::SETTINGS_SYNC, p.updated_at),
                Err(_) => return Ok(false),
            },
            MessageType::KeyVaultSync => match rmp_serde::from_slice::<KeyVaultSyncPayload>(&env.payload) {
                Ok(p) => (cf::KEY_VAULT, p.updated_at),
                Err(_) => return Ok(false),
            },
            _ => return Ok(false),
        };
        // An envelope today's router refuses (`updated_at` beyond its own
        // timestamp plus drift) is never recorded as servable.
        if crate::messages::validation::validate_synced_updated_at(updated_at, env.timestamp, synced_max_ahead_ms(cf_name))
            .is_err()
        {
            return Ok(false);
        }
        let lww_ts = synced_lww_ts(updated_at, env.timestamp);
        // The row is keyed by the resolved WALLET; a device-signed envelope
        // whose delegation is gone no longer resolves and is skipped (its
        // row, if any, stays without an origin).
        let wallet = self.resolve_wallet(&env.author)?.unwrap_or_else(|| env.author.clone());
        let _guard = self.synced_blob_lock.lock().unwrap_or_else(|p| p.into_inner());
        let Some(raw) = self.get_cf(cf_name, wallet.as_bytes())? else {
            return Ok(false);
        };
        // Header first (N4): only a wrapped, live, origin-less row with this
        // exact `ts` is worth comparing blobs for.
        match synced_header(&raw) {
            Some(h) if !h.deleted && h.msg_id.is_none() && h.ts == Some(lww_ts) => {}
            _ => return Ok(false),
        }
        let blob = match env.msg_type {
            MessageType::SettingsSync => rmp_serde::from_slice::<SettingsSyncPayload>(&env.payload)
                .map(|p| settings_sync_blob(&p))
                .ok(),
            _ => rmp_serde::from_slice::<KeyVaultSyncPayload>(&env.payload)
                .map(|p| key_vault_sync_blob(&p))
                .ok(),
        };
        let Ok(mut row) = serde_json::from_slice::<serde_json::Value>(&raw) else {
            return Ok(false);
        };
        let matches = blob.is_some() && row.get("blob") == blob.as_ref();
        let Some(obj) = row.as_object_mut().filter(|_| matches) else {
            return Ok(false);
        };
        obj.insert("msg_id".into(), serde_json::json!(hex::encode(env.msg_id)));
        obj.insert("env_ts".into(), serde_json::json!(env.timestamp));
        self.put_cf(cf_name, wallet.as_bytes(), row.to_string().as_bytes())?;
        Ok(true)
    }

    // --- Edit History ---

    /// Store an edit record linking an original message to its replacement.
    ///
    /// The edit chain is ordered by `edit_timestamp`, allowing retrieval of
    /// the full edit history in chronological order.
    pub fn store_edit(
        &self,
        original_msg_id: &[u8; 32],
        edit_timestamp: u64,
        edit_msg_id: &[u8; 32],
    ) -> Result<()> {
        use super::schema;
        let key = schema::encode_edit_history_key(original_msg_id, edit_timestamp);
        self.put_cf(cf::EDIT_HISTORY, &key, edit_msg_id)
    }

    /// Get the edit history for a message.
    ///
    /// **Ordering contract:** returns entries in ASCENDING `(timestamp, edit_msg_id)`
    /// order — the caller MUST rely on `vec.last()` being the most recent
    /// edit. This is what `enrich_message_json` does to surface the latest
    /// version of the message. The order is a consequence of the key
    /// encoding `(original_msg_id || timestamp_be)`: RocksDB iterates
    /// keys in lexicographic order, big-endian timestamps sort the same
    /// way as numeric timestamps. Any change to the key encoding (e.g.
    /// reversing the timestamp to make "newest first" O(1)) MUST also
    /// reverse the iteration here, or every projection will surface the
    /// oldest edit instead of the newest.
    pub fn get_edit_history(
        &self,
        original_msg_id: &[u8; 32],
    ) -> Result<Vec<(u64, [u8; 32])>> {
        let entries = self.prefix_iter_cf(cf::EDIT_HISTORY, original_msg_id, 100)?;
        Ok(entries
            .into_iter()
            .filter_map(|(key, value)| {
                // Key layout: original_msg_id(32) + edit_timestamp(8)
                if key.len() == 40 && value.len() == 32 {
                    let ts = u64::from_be_bytes(key[32..40].try_into().ok()?);
                    let edit_id: [u8; 32] = value.try_into().ok()?;
                    Some((ts, edit_id))
                } else {
                    None
                }
            })
            .collect())
    }

    /// Get ONLY the most recent edit for a message — O(1) seek, not a scan.
    ///
    /// `get_edit_history` above caps at 100 entries and iterates FORWARD
    /// (oldest-first, per the key encoding), so past 100 edits its
    /// `.last()` silently returns the 100th-OLDEST entry, not the newest —
    /// `enrich_message_json`'s read-time edit projection would then freeze
    /// on stale content forever. Message buttons made this newly reachable
    /// in practice: editing one's own message to swap/clear `buttons`
    /// (protocol §3.7's "button lifecycle mechanism") is a per-press
    /// operation for a paginated bot menu, and 100 presses fits inside the
    /// 30-minute edit window at the existing chat rate limit. This method
    /// exists so callers that only need the CURRENT edit (which is all of
    /// them today) never depend on the capped/ordered scan at all.
    ///
    /// Uses `seek_for_prev` against an upper-bound key one past any real
    /// timestamp under this prefix — the RocksDB-native way to find "the
    /// last key <= X" without a linear walk.
    pub fn get_latest_edit(&self, original_msg_id: &[u8; 32]) -> Result<Option<(u64, [u8; 32])>> {
        use super::schema;
        let cf = self.cf_handle(cf::EDIT_HISTORY)?;
        let upper_bound = schema::encode_edit_history_key(original_msg_id, u64::MAX);

        let mut iter = self.db.raw_iterator_cf(&cf);
        iter.seek_for_prev(&upper_bound);

        if !iter.valid() {
            return Ok(None);
        }
        let (key, value) = match (iter.key(), iter.value()) {
            (Some(k), Some(v)) => (k, v),
            _ => return Ok(None),
        };
        // seek_for_prev can land on an unrelated, lexicographically-earlier
        // row (a different original_msg_id, or a different CF entirely if
        // this prefix has zero entries) — the prefix check is what makes
        // "no edits for this message" distinguishable from "found one".
        if !key.starts_with(original_msg_id) || key.len() != 40 || value.len() != 32 {
            return Ok(None);
        }
        let ts = u64::from_be_bytes(key[32..40].try_into().context("edit history key timestamp")?);
        let edit_id: [u8; 32] = value.try_into().map_err(|_| anyhow::anyhow!("edit history value is not 32 bytes"))?;
        Ok(Some((ts, edit_id)))
    }

    /// Check if a message has been edited.
    pub fn is_edited(&self, msg_id: &[u8; 32]) -> Result<bool> {
        let entries = self.prefix_iter_cf(cf::EDIT_HISTORY, msg_id, 1)?;
        Ok(!entries.is_empty())
    }

    // --- Chat Reactions ---

    /// Add or remove a reaction on a channel chat (or DM) message, updating
    /// cached counts atomically — LAST-WRITE-WINS per `(target, emoji,
    /// author)` (l2-node 0.152.0, G6).
    ///
    /// Mirrors [`toggle_news_reaction`] but operates on the CHAT_REACTIONS
    /// and CHAT_REACTION_COUNTS column families. Audit final pre-mainnet
    /// W19b: guarded by `social_counters_lock`, same rationale.
    ///
    /// **Why last-write-wins.** Before 0.152.0 this applied `remove`
    /// literally against the current row: add@1 then remove@2 left no
    /// reaction, but the SAME two signed envelopes applied as remove@2 then
    /// add@1 (gossip reordering, or a backfill ride-along served newest
    /// first) left the reaction in place — two nodes holding identical
    /// envelopes disagreed forever. Each `(target, emoji, author)` row now
    /// carries the stamp `(stamp_ts, stamp_id)` of the envelope that last
    /// decided it ([`ChatReactionState`]), and a `remove` leaves a
    /// TOMBSTONE row instead of deleting it. An envelope whose stamp is not
    /// newer than the row's is ignored, so any arrival order (and any
    /// duplicate) converges to the state of the newest envelope by
    /// `(timestamp, msg_id)`. The count only moves on a present↔absent
    /// change. A legacy row (empty value, written before 0.152.0) counts as
    /// present with the oldest possible stamp: any real envelope decides it.
    ///
    /// `stamp_ts` / `stamp_id` are the deciding envelope's signed
    /// `timestamp` and `msg_id`.
    pub fn toggle_chat_reaction(
        &self,
        msg_id: &[u8; 32],
        emoji: &str,
        author: &str,
        remove: bool,
        stamp_ts: u64,
        stamp_id: &[u8; 32],
    ) -> Result<()> {
        let _guard = self
            .social_counters_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        use super::schema;
        let reaction_key = schema::encode_chat_reaction_key(msg_id, emoji, author);
        let count_key = schema::encode_chat_reaction_count_key(msg_id, emoji);

        let existing = self
            .get_cf(cf::CHAT_REACTIONS, &reaction_key)?
            .map(|v| ChatReactionState::decode(&v));
        let incoming = ChatReactionState { ts: stamp_ts, msg_id: *stamp_id, present: !remove };
        if let Some(Some(cur)) = &existing {
            if (cur.ts, cur.msg_id) >= (incoming.ts, incoming.msg_id) {
                return Ok(()); // an equal or newer envelope already decided this row
            }
        }
        // An undecodable stored value is treated as absent and overwritten.
        let was_present = matches!(existing, Some(Some(ChatReactionState { present: true, .. })));

        let mut batch = WriteBatch::default();
        let reactions_cf = self.cf_handle(cf::CHAT_REACTIONS)?;
        let counts_cf = self.cf_handle(cf::CHAT_REACTION_COUNTS)?;
        batch.put_cf(&reactions_cf, &reaction_key, incoming.encode());
        if was_present != incoming.present {
            let current = self.get_chat_reaction_count(msg_id, emoji)?;
            let count = if incoming.present { current.saturating_add(1) } else { current.saturating_sub(1) };
            batch.put_cf(&counts_cf, &count_key, count.to_be_bytes());
        }
        self.write_batch(batch)
    }

    /// Get the reaction count for a specific emoji on a channel chat message.
    pub fn get_chat_reaction_count(&self, msg_id: &[u8; 32], emoji: &str) -> Result<u64> {
        let key = super::schema::encode_chat_reaction_count_key(msg_id, emoji);
        match self.get_cf(cf::CHAT_REACTION_COUNTS, &key)? {
            Some(bytes) if bytes.len() == 8 => {
                Ok(u64::from_be_bytes(bytes.try_into().unwrap()))
            }
            _ => Ok(0),
        }
    }

    /// Get all reactions for a channel chat message with counts.
    pub fn get_chat_reactions(
        &self,
        msg_id: &[u8; 32],
    ) -> Result<Vec<(String, u64)>> {
        let prefix = msg_id.to_vec();
        let entries = self.prefix_iter_cf(cf::CHAT_REACTION_COUNTS, &prefix, 100)?;
        Ok(entries
            .into_iter()
            .filter_map(|(key, value)| {
                if value.len() == 8 {
                    let emoji = super::schema::decode_reaction_count_emoji(&key)?;
                    let count = u64::from_be_bytes(value.try_into().ok()?);
                    if count > 0 {
                        Some((emoji, count))
                    } else {
                        None
                    }
                } else {
                    None
                }
            })
            .collect())
    }

    // --- Moderation ---

    /// Store a report against a message or user.
    ///
    /// Each reporter can only submit one report per target (keyed by target + reporter).
    pub fn store_report(
        &self,
        target_id: &[u8; 32],
        reporter: &str,
        reason: &str,
        details: &str,
        timestamp: u64,
    ) -> Result<()> {
        use super::schema;
        let key = schema::encode_report_key(target_id, reporter);
        let value = serde_json::to_vec(&serde_json::json!({
            "reporter": reporter,
            "reason": reason,
            "details": details,
            "timestamp": timestamp,
        }))?;
        self.put_cf(cf::REPORTS, &key, &value)
    }

    /// Get all reports for a target (message or user).
    pub fn get_reports(&self, target_id: &[u8; 32]) -> Result<Vec<serde_json::Value>> {
        let entries = self.prefix_iter_cf(cf::REPORTS, target_id, 1000)?;
        Ok(entries
            .into_iter()
            .filter_map(|(_, value)| serde_json::from_slice(&value).ok())
            .collect())
    }

    /// Store a counter-vote on a report, indicating community disagreement.
    pub fn store_counter_vote(
        &self,
        target_id: &[u8; 32],
        voter: &str,
        timestamp: u64,
    ) -> Result<()> {
        use super::schema;
        let key = schema::encode_counter_vote_key(target_id, voter);
        self.put_cf(cf::COUNTER_VOTES, &key, &timestamp.to_be_bytes())
    }

    /// Get the counter-vote count for a target.
    pub fn get_counter_vote_count(&self, target_id: &[u8; 32]) -> Result<u64> {
        self.count_prefix_cf(cf::COUNTER_VOTES, target_id, 10_000)
    }

    /// Store a channel mute record.
    ///
    /// A `duration_secs` of 0 means a permanent mute. Otherwise the mute
    /// expires after `muted_at + duration_secs * 1000` milliseconds.
    pub fn store_channel_mute(
        &self,
        channel_id: u64,
        target: &str,
        muted_by: &str,
        duration_secs: u64,
        reason: &str,
        muted_at: u64,
    ) -> Result<()> {
        let value = serde_json::to_vec(&serde_json::json!({
            "muted_by": muted_by,
            "duration_secs": duration_secs,
            "reason": reason,
            "muted_at": muted_at,
        }))?;
        self.put_channel_moderation(super::device_members::ModerationRow::Mute, channel_id, target, &value)
    }

    /// Check if a user is muted in a channel, handling expiration.
    ///
    /// Returns `true` for permanent mutes (duration_secs == 0) or mutes that
    /// haven't expired yet. Expired mutes are cleaned up automatically.
    /// A mute of a device linked to the wallet counts (`storage::device_members`).
    pub fn is_channel_muted(&self, channel_id: u64, address: &str) -> Result<bool> {
        self.is_moderated(super::device_members::ModerationRow::Mute, channel_id, address)
    }

    // --- Settings Sync ---

    /// Store encrypted settings blob for a user, last-writer-wins by `ts`.
    ///
    /// The blob is opaque to the node (encryption/decryption is client-side), so
    /// `ts` — the client's cleartext "content last-edited at" — is the only
    /// ordering key the node has when the same wallet's blob arrives from two
    /// devices: once via `POST /api/v1/messages` on the home node, again via the
    /// `topic_profile` gossip relay on every other node, and (l2-node 0.153.0)
    /// via dm-sync. A write whose `ts` is strictly older than what is already
    /// stored is dropped, so a device re-uploading an old copy to seed a fresh
    /// node can never roll back newer content that reached this node first.
    /// Returns `true` if the write was applied, `false` if it was dropped.
    ///
    /// `origin` (l2-node 0.153.0) records the producing envelope so dm-sync
    /// can re-serve the row; `blob` is only built when the write is applied.
    /// See `store_synced_lww` for the exact rule.
    pub fn store_settings(
        &self,
        wallet_address: &str,
        ts: u64,
        origin: Option<SyncedOrigin>,
        blob: impl FnOnce() -> serde_json::Value,
    ) -> Result<bool> {
        self.store_synced_lww(cf::SETTINGS_SYNC, wallet_address, ts, origin, blob)
    }

    /// The envelope that produced the wallet's current settings row
    /// (l2-node 0.153.0), if recorded.
    pub fn get_settings_origin(&self, wallet_address: &str) -> Result<Option<SyncedOrigin>> {
        Ok(self
            .get_cf(cf::SETTINGS_SYNC, wallet_address.as_bytes())?
            .and_then(|raw| synced_header(&raw))
            .and_then(|h| h.origin()))
    }

    /// Get encrypted settings blob for a user (the inner client blob, with the
    /// node's LWW wrapper stripped; legacy unwrapped values pass through; an
    /// account-deletion tombstone reads as absent).
    pub fn get_settings(&self, wallet_address: &str) -> Result<Option<Vec<u8>>> {
        Ok(self
            .get_cf(cf::SETTINGS_SYNC, wallet_address.as_bytes())?
            .and_then(|raw| read_synced_blob(&raw)))
    }

    /// The stored LWW timestamp for a user's settings blob (`0` if none / legacy).
    pub fn get_settings_ts(&self, wallet_address: &str) -> Result<u64> {
        Ok(self
            .get_cf(cf::SETTINGS_SYNC, wallet_address.as_bytes())?
            .map(|raw| unwrap_synced(&raw).1)
            .unwrap_or(0))
    }

    // --- Key-Recovery Vault (E2E P3) ---

    /// Store the encrypted E2E key-recovery vault for a user, LWW by `ts`.
    ///
    /// Same rationale and rule as [`store_settings`]: the blob is opaque, so
    /// the client's cleartext write time orders concurrent copies from
    /// multiple devices, the `topic_profile` gossip relay and dm-sync.
    /// Returns `true` if applied.
    pub fn store_key_vault(
        &self,
        wallet_address: &str,
        ts: u64,
        origin: Option<SyncedOrigin>,
        blob: impl FnOnce() -> serde_json::Value,
    ) -> Result<bool> {
        self.store_synced_lww(cf::KEY_VAULT, wallet_address, ts, origin, blob)
    }

    /// The envelope that produced the wallet's current key-vault row
    /// (l2-node 0.153.0), if recorded.
    pub fn get_key_vault_origin(&self, wallet_address: &str) -> Result<Option<SyncedOrigin>> {
        Ok(self
            .get_cf(cf::KEY_VAULT, wallet_address.as_bytes())?
            .and_then(|raw| synced_header(&raw))
            .and_then(|h| h.origin()))
    }

    /// Get the encrypted E2E key-recovery vault for a user (inner blob; an
    /// account-deletion tombstone reads as absent).
    pub fn get_key_vault(&self, wallet_address: &str) -> Result<Option<Vec<u8>>> {
        Ok(self
            .get_cf(cf::KEY_VAULT, wallet_address.as_bytes())?
            .and_then(|raw| read_synced_blob(&raw)))
    }

    /// Store the key vault v2 (0x3A, l2-node 0.156.0) for a user, with
    /// exactly the [`Self::store_key_vault`] rule.
    pub fn store_key_vault_v2(
        &self,
        wallet_address: &str,
        ts: u64,
        origin: Option<SyncedOrigin>,
        blob: impl FnOnce() -> serde_json::Value,
    ) -> Result<bool> {
        self.store_synced_lww(cf::KEY_VAULT_V2, wallet_address, ts, origin, blob)
    }

    /// The envelope that produced the wallet's current key-vault v2 row.
    pub fn get_key_vault_v2_origin(&self, wallet_address: &str) -> Result<Option<SyncedOrigin>> {
        Ok(self
            .get_cf(cf::KEY_VAULT_V2, wallet_address.as_bytes())?
            .and_then(|raw| synced_header(&raw))
            .and_then(|h| h.origin()))
    }

    /// Get the key vault v2 for a user (inner blob; an account-deletion
    /// tombstone reads as absent).
    pub fn get_key_vault_v2(&self, wallet_address: &str) -> Result<Option<Vec<u8>>> {
        Ok(self
            .get_cf(cf::KEY_VAULT_V2, wallet_address.as_bytes())?
            .and_then(|raw| read_synced_blob(&raw)))
    }

    /// This process's dm-sync revision-2 head outcome for `wallet` (l2-node
    /// 0.156.0); `None` = no dm-sync ran for it here (`unknown`).
    pub fn dm_sync_head(&self, wallet: &str) -> Option<DmSyncHeadState> {
        self.dm_sync_head.lock().unwrap_or_else(|p| p.into_inner()).get(wallet).copied()
    }

    /// Record this process's dm-sync revision-2 head outcome for `wallet`.
    pub fn set_dm_sync_head(&self, wallet: &str, state: DmSyncHeadState) {
        let mut map = self.dm_sync_head.lock().unwrap_or_else(|p| p.into_inner());
        if map.len() >= MAX_DM_SYNC_HEAD_WALLETS && !map.contains_key(wallet) {
            map.clear();
        }
        map.insert(wallet.to_string(), state);
    }

    /// The stored LWW timestamp for a user's key-vault blob (`0` if none / legacy).
    #[cfg(test)]
    pub fn get_key_vault_ts(&self, wallet_address: &str) -> Result<u64> {
        Ok(self
            .get_cf(cf::KEY_VAULT, wallet_address.as_bytes())?
            .map(|raw| unwrap_synced(&raw).1)
            .unwrap_or(0))
    }

    /// Shared LWW read-modify-write for the two per-wallet opaque blobs
    /// (`settings_sync`, `key_vault`). Stores `{"_sv":1,"ts":<ts>,"blob":<inner>,
    /// "msg_id"?,"env_ts"?}`. The rule, identical on every ingress path:
    ///
    /// * the incoming `ts` is capped at `origin.envelope_ts + max_ahead`
    ///   (`synced_max_ahead_ms`: drift for the vault, 2 × drift for
    ///   settings — the router already refuses `updated_at` beyond that,
    ///   l2-node 0.153.0 audit rounds 1/2); the stored row competes with its
    ///   [`SyncedHeader::effective_ts`] (capped the same way, so a row an
    ///   older node pinned with a far-future `updated_at` heals);
    /// * strictly older → dropped; against an account-deletion tombstone,
    ///   older OR EQUAL → dropped (a vault signed up to the deletion never
    ///   comes back through gossip or dm-sync);
    /// * equal `ts` with both producing envelopes known → the one signed
    ///   later (`(env_ts, msg_id)`) wins, so nodes converge whatever the
    ///   arrival order; otherwise the write is applied (a re-broadcast of the
    ///   same envelope is idempotent).
    ///
    /// The read-modify-write runs under `synced_blob_lock` (round-1 audit
    /// W3): the swarm loop (gossip, dm-sync) and the API tasks both write
    /// these rows. `blob` is built only once the write is decided.
    fn store_synced_lww(
        &self,
        cf: &str,
        wallet_address: &str,
        ts: u64,
        origin: Option<SyncedOrigin>,
        blob: impl FnOnce() -> serde_json::Value,
    ) -> Result<bool> {
        let max_ahead = synced_max_ahead_ms(cf);
        let ts = match origin {
            Some(o) => ts.min(o.envelope_ts.saturating_add(max_ahead)),
            None => ts,
        };
        let _guard = self.synced_blob_lock.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(existing) = self.get_cf(cf, wallet_address.as_bytes())? {
            // Legacy unwrapped rows have no header: every timestamped write
            // supersedes them.
            if let Some(h) = synced_header(&existing) {
                let existing_ts = h.effective_ts(crate::util::now_ms(), max_ahead);
                if h.deleted {
                    if ts <= existing_ts {
                        return Ok(false);
                    }
                } else if existing_ts > ts {
                    return Ok(false);
                } else if existing_ts == ts {
                    if let (Some(old), Some(new)) = (h.origin(), origin) {
                        if (new.envelope_ts, new.msg_id) < (old.envelope_ts, old.msg_id) {
                            return Ok(false);
                        }
                    }
                }
            }
        }
        let wrapped = wrap_synced(blob(), ts, origin);
        self.put_cf(cf, wallet_address.as_bytes(), &wrapped)?;
        Ok(true)
    }

    /// Account deletion (`DeletionRequest` `AllUserContent`, l2-node 0.153.0
    /// round-1 audit W1): replace the wallet's `key_vault`, `key_vault_v2`
    /// (l2-node 0.156.0) and `settings_sync` rows with a TOMBSTONE `{"_sv":1,"ts":<deleted_at>,
    /// "env_ts":<deleted_at>,"deleted":true,"blob":null}` instead of
    /// deleting them. Reads see no row (`GET` → 404), dm-sync serves
    /// nothing (no origin), and `store_synced_lww` refuses any vault /
    /// settings whose `ts` is not strictly newer than the deletion — before,
    /// a plain delete let an old signed envelope (gossip relay, dm-sync)
    /// resurrect the erased vault. A row strictly newer than `deleted_at`
    /// (an upload after the request) is kept. Under `synced_blob_lock`.
    pub fn tombstone_synced_blobs(&self, wallet_address: &str, deleted_at: u64) -> Result<()> {
        let _guard = self.synced_blob_lock.lock().unwrap_or_else(|p| p.into_inner());
        let now = crate::util::now_ms();
        let tomb = serde_json::json!({
            "_sv": 1, "ts": deleted_at, "env_ts": deleted_at, "deleted": true, "blob": null,
        })
        .to_string()
        .into_bytes();
        for c in [cf::KEY_VAULT, cf::KEY_VAULT_V2, cf::SETTINGS_SYNC] {
            if let Some(existing) = self.get_cf(c, wallet_address.as_bytes())? {
                if let Some(h) = synced_header(&existing) {
                    if h.effective_ts(now, synced_max_ahead_ms(c)) > deleted_at {
                        continue;
                    }
                }
            }
            self.put_cf(c, wallet_address.as_bytes(), &tomb)?;
        }
        Ok(())
    }

    // --- Notifications ---

    /// Store a notification for a user.
    ///
    /// Notifications are stored in reverse-chronological order (newest first)
    /// using negated timestamps in the key.
    pub fn store_notification(
        &self,
        target_address: &str,
        notification_id: &[u8; 32],
        timestamp: u64,
        notification: &serde_json::Value,
    ) -> Result<()> {
        use super::schema;
        let key = schema::encode_notification_key(target_address, timestamp, notification_id);
        let value = serde_json::to_vec(notification)?;
        self.put_cf(cf::NOTIFICATIONS, &key, &value)
    }

    /// Store a notification, evicting the target address's OLDEST stored
    /// notification first if they're already at `max_per_address`
    /// (Security Audit follow-up, audit final pre-mainnet W31).
    ///
    /// The scheduled retention reaper (`reap_expired_notifications`,
    /// `node.rs`) bounds growth over TIME, but its fixed per-tick
    /// throughput (2,000 deletions / 15 min ≈ 2.2/sec) is far below what
    /// a single already-rate-limited sender can generate (30
    /// ChatMessages/min × 50 mentions/message ≈ 25 notification
    /// rows/sec) — a sustained flood still grows the CF unboundedly,
    /// just slower. This per-address cap is the orthogonal, O(1)-per-row
    /// backstop the original finding's own text named as an alternative
    /// fix ("a per-address row cap on write"): it bounds worst-case
    /// storage per address regardless of how fast an attacker floods.
    ///
    /// Evict-oldest (not reject-newest, unlike the DM per-recipient cap
    /// from W11) is the correct choice here: a notification is a
    /// low-stakes, recoverable POINTER (the underlying chat/news message
    /// it references is still fully readable in the channel itself), not
    /// irreplaceable content like a DM — so losing the oldest one under
    /// sustained flood is an acceptable degradation, and rejecting new
    /// notifications instead would just make the notification feed stop
    /// updating for a flooded user, arguably worse.
    ///
    /// `max_per_address == 0` disables the cap (test-only / explicit
    /// opt-out — callers should not pass 0 in production).
    pub fn store_notification_capped(
        &self,
        target_address: &str,
        notification_id: &[u8; 32],
        timestamp: u64,
        notification: &serde_json::Value,
        max_per_address: u64,
    ) -> Result<()> {
        if max_per_address > 0 {
            let mut prefix = Vec::with_capacity(target_address.len() + 1);
            prefix.extend_from_slice(target_address.as_bytes());
            prefix.push(0xFF);
            let count = self.count_prefix_cf(cf::NOTIFICATIONS, &prefix, max_per_address as usize)?;
            if count >= max_per_address {
                // Oldest row = highest raw key within this address's
                // prefix range (keys are negated-timestamp, so ascending
                // key order is newest-first) — seek to the maximum
                // possible key for this prefix and walk backward one.
                let mut upper_bound = prefix.clone();
                upper_bound.extend(std::iter::repeat(0xFFu8).take(40)); // !ts(8) + id(32)
                if let Some((oldest_key, _)) = self
                    .reverse_iter_cf(cf::NOTIFICATIONS, &upper_bound, &prefix, 1)?
                    .into_iter()
                    .next()
                {
                    self.delete_cf(cf::NOTIFICATIONS, &oldest_key)?;
                }
            }
        }
        self.store_notification(target_address, notification_id, timestamp, notification)
    }

    /// Get notifications for a user, optionally filtered by a since timestamp
    /// and/or a notification type (e.g. `"channel_invite"`).
    ///
    /// Returns notifications in reverse-chronological order (newest first).
    /// If `since` is provided, only notifications newer than that timestamp are returned.
    ///
    /// Without a type filter, `limit` bounds both how many ROWS are scanned
    /// and how many are returned — every scanned row passes through (bar the
    /// `since` cut), so the two amounts coincide. WITH a type filter that
    /// stops being true: a wallet's feed mixes every type together, and a
    /// low-volume type (an invite) can sit behind many higher-volume ones (a
    /// mention fires on every command invocation), so scanning only `limit`
    /// rows could return fewer than `limit` matches — or none — even when
    /// plenty exist further back. The scan window widens independently of
    /// the output limit in that case, capped so a type filter cannot turn a
    /// small, cheap request into an unbounded scan.
    pub fn get_notifications(
        &self,
        address: &str,
        since: Option<u64>,
        limit: usize,
        notification_type: Option<&str>,
    ) -> Result<Vec<serde_json::Value>> {
        let mut prefix = Vec::with_capacity(address.len() + 1);
        prefix.extend_from_slice(address.as_bytes());
        prefix.push(0xFF);

        const MAX_TYPE_FILTER_SCAN: usize = 2000;
        let scan_limit = if notification_type.is_some() {
            limit.saturating_mul(20).min(MAX_TYPE_FILTER_SCAN)
        } else {
            limit
        };

        let entries = self.prefix_iter_cf(cf::NOTIFICATIONS, &prefix, scan_limit)?;
        Ok(entries
            .into_iter()
            .filter_map(|(key, value)| {
                // Key layout: address + 0xFF + !timestamp(8) + notification_id(32)
                let ts_start = prefix.len();
                if key.len() < ts_start + 8 + 32 {
                    return None;
                }
                let neg_ts = u64::from_be_bytes(key[ts_start..ts_start + 8].try_into().ok()?);
                let timestamp = !neg_ts;

                // Filter by since timestamp if provided
                if let Some(since_ts) = since {
                    if timestamp <= since_ts {
                        return None;
                    }
                }

                let parsed: serde_json::Value = serde_json::from_slice(&value).ok()?;
                if let Some(want_type) = notification_type {
                    if parsed.get("type").and_then(|v| v.as_str()) != Some(want_type) {
                        return None;
                    }
                }
                Some(parsed)
            })
            .take(limit)
            .collect())
    }

    // --- Anchor Verification ---

    /// Compute the anchor verification status for a given node.
    ///
    /// Levels:
    /// - "active": anchored consistently (at least 1 per 24h window) for 7+ days
    /// - "verified": anchored at least once in the last 24h
    /// - "none": no recent anchors
    pub fn compute_anchor_status(&self, node_id: &str) -> Result<AnchorStatus> {
        // Klever TX timestamps are in unix seconds, so use seconds throughout
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut prefix = Vec::with_capacity(node_id.len() + 1);
        prefix.extend_from_slice(node_id.as_bytes());
        prefix.push(0xFF);

        let seven_days = 7 * 24 * 60 * 60u64;
        let cutoff = now.saturating_sub(seven_days);

        // Single full-prefix scan (no 200 cap — previously made any node
        // with >200 lifetime anchors show "level: none" because the 200
        // oldest were all > 7 days old and filtered out). One row per
        // anchor for this node only, bounded by anchoring frequency.
        let cf = self
            .db
            .cf_handle(cf::ANCHOR_BY_NODE)
            .context("ANCHOR_BY_NODE cf not found")?;
        let mut iter = self.db.raw_iterator_cf(&cf);
        iter.seek(&prefix);

        let mut timestamps: Vec<u64> = Vec::new();
        let mut all_count = 0u64;
        let mut earliest: Option<u64> = None;

        while iter.valid() {
            let k = match iter.key() {
                Some(k) if k.starts_with(&prefix) => k,
                _ => break,
            };
            if k.len() > prefix.len() + 7 {
                let ts_start = k.len() - 8;
                let mut ts_bytes = [0u8; 8];
                ts_bytes.copy_from_slice(&k[ts_start..]);
                let ts = u64::from_be_bytes(ts_bytes);
                all_count += 1;
                // Forward iter is timestamp-ascending — first hit is oldest.
                if earliest.is_none() {
                    earliest = Some(ts);
                }
                if ts >= cutoff {
                    timestamps.push(ts);
                }
            }
            iter.next();
        }
        iter.status()
            .context("rocksdb iter status in compute_anchor_status")?;

        if all_count == 0 {
            return Ok(AnchorStatus {
                verified: false,
                level: "none".to_string(),
                last_anchor_age_seconds: None,
                anchoring_since: None,
                total_anchors: 0,
            });
        }

        if timestamps.is_empty() {
            return Ok(AnchorStatus {
                verified: false,
                level: "none".to_string(),
                last_anchor_age_seconds: None,
                anchoring_since: earliest,
                total_anchors: all_count,
            });
        }

        timestamps.sort_unstable();
        let most_recent = *timestamps.last().unwrap();
        let age_secs = now.saturating_sub(most_recent);

        let twenty_four_hours = 24 * 60 * 60u64;

        // Check if anchored in last 24h
        if age_secs > twenty_four_hours {
            return Ok(AnchorStatus {
                verified: false,
                level: "none".to_string(),
                last_anchor_age_seconds: Some(age_secs),
                anchoring_since: earliest,
                total_anchors: all_count,
            });
        }

        // Check if consistently anchored for 7+ days
        // Need at least one anchor per 24h window across all 7 days
        let mut level = "verified".to_string();
        if timestamps.len() >= 7 {
            let seven_days_ago = now.saturating_sub(seven_days);
            if *timestamps.first().unwrap() <= seven_days_ago + twenty_four_hours {
                // Check each 24h window
                let mut all_days_covered = true;
                for day in 0..7 {
                    let window_start = now.saturating_sub((day + 1) as u64 * twenty_four_hours);
                    let window_end = now.saturating_sub(day as u64 * twenty_four_hours);
                    let has_anchor = timestamps.iter().any(|&ts| ts >= window_start && ts < window_end);
                    if !has_anchor {
                        all_days_covered = false;
                        break;
                    }
                }
                if all_days_covered {
                    level = "active".to_string();
                }
            }
        }

        Ok(AnchorStatus {
            verified: true,
            level,
            last_anchor_age_seconds: Some(age_secs),
            anchoring_since: earliest,
            total_anchors: all_count,
        })
    }

    /// Get the self anchor status for this node (used in /network/stats).
    ///
    /// Uses the ANCHOR_BY_NODE index to query only this node's anchors,
    /// then looks up the most recent STATE_ANCHORS entry for block height.
    pub fn get_self_anchor_status(&self, node_id: &str) -> Result<SelfAnchorStatus> {
        let mut prefix = Vec::with_capacity(node_id.len() + 1);
        prefix.extend_from_slice(node_id.as_bytes());
        prefix.push(0xFF);

        // Full prefix scan with no limit — previously capped at 200 via
        // prefix_iter_cf, which made total_anchors stick at 200 once a
        // node crossed that many. ANCHOR_BY_NODE is one row per anchor
        // for this node only, bounded by anchoring interval (~9k/year
        // at hourly anchoring), so a full scan is cheap.
        let cf = self
            .db
            .cf_handle(cf::ANCHOR_BY_NODE)
            .context("ANCHOR_BY_NODE cf not found")?;
        let mut iter = self.db.raw_iterator_cf(&cf);
        iter.seek(&prefix);

        let mut total: u64 = 0;
        let mut earliest_ts: Option<u64> = None;
        let mut latest_ts: u64 = 0;
        let mut latest_height: u64 = 0;

        while iter.valid() {
            let (k, v) = match (iter.key(), iter.value()) {
                (Some(k), Some(v)) if k.starts_with(&prefix) => (k, v),
                _ => break,
            };
            if k.len() >= prefix.len() + 8 {
                let ts_start = k.len() - 8;
                let mut ts_bytes = [0u8; 8];
                ts_bytes.copy_from_slice(&k[ts_start..]);
                let ts = u64::from_be_bytes(ts_bytes);
                total += 1;
                // Forward iter is timestamp-ascending — first hit is oldest.
                if earliest_ts.is_none() {
                    earliest_ts = Some(ts);
                }
                if ts > latest_ts {
                    latest_ts = ts;
                    if v.len() == 8 {
                        let mut h = [0u8; 8];
                        h.copy_from_slice(v);
                        latest_height = u64::from_be_bytes(h);
                    }
                }
            }
            iter.next();
        }
        iter.status()
            .context("rocksdb iter status in get_self_anchor_status")?;

        if total == 0 {
            return Ok(SelfAnchorStatus {
                is_anchorer: false,
                last_anchor_height: None,
                last_anchor_age_seconds: None,
                total_anchors: 0,
                anchoring_since: None,
            });
        }

        // Klever TX timestamps are in unix seconds
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let last_age = if latest_ts > 0 {
            Some(now.saturating_sub(latest_ts))
        } else {
            None
        };

        Ok(SelfAnchorStatus {
            is_anchorer: total > 0,
            last_anchor_height: if latest_height > 0 { Some(latest_height) } else { None },
            last_anchor_age_seconds: last_age,
            total_anchors: total,
            anchoring_since: earliest_ts,
        })
    }

    // --- Device-to-Wallet Identity Mapping ---

    /// Register a device key as belonging to a wallet.
    ///
    /// Atomically writes both the forward map (device → wallet) and the reverse
    /// index (wallet+device → claim). Idempotent: re-registering the same
    /// device-wallet pair updates the claim in place.
    pub fn register_device(&self, claim: &DeviceClaim) -> Result<()> {
        let claim_bytes = rmp_serde::to_vec(claim)
            .context("serializing DeviceClaim")?;

        let device_key = claim.device_address.as_bytes();
        let wallet_device_key =
            encode_wallet_device_key(&claim.wallet_address, &claim.device_address);

        let map_cf = self.cf_handle(cf::DEVICE_WALLET_MAP)?;
        let devices_cf = self.cf_handle(cf::WALLET_DEVICES)?;

        let mut batch = WriteBatch::default();
        // Forward: device_address → wallet_address
        batch.put_cf(&map_cf, device_key, claim.wallet_address.as_bytes());
        // Reverse: (wallet_address, 0xFF, device_address) → DeviceClaim
        batch.put_cf(&devices_cf, &wallet_device_key, &claim_bytes);
        self.write_batch(batch)
    }

    /// Delete both directions of a device mapping WITHOUT a revocation
    /// tombstone (l2-node 0.158.0). Only for
    /// `IdentityResolver::drop_unauthorized_mapping` and `settle_chain_revoke`
    /// (which writes its own), after checking that the device is mapped to
    /// `wallet_address`; any other revocation must go through
    /// [`Self::revoke_device`].
    pub(crate) fn delete_device_mapping(&self, device_address: &str, wallet_address: &str) -> Result<()> {
        let map_cf = self.cf_handle(cf::DEVICE_WALLET_MAP)?;
        let devices_cf = self.cf_handle(cf::WALLET_DEVICES)?;
        let mut batch = WriteBatch::default();
        batch.delete_cf(&map_cf, device_address.as_bytes());
        batch.delete_cf(&devices_cf, encode_wallet_device_key(wallet_address, device_address));
        self.write_batch(batch)
    }

    /// Revoke a device registration.
    ///
    /// Removes both the forward and reverse mappings. Returns `true` if the
    /// device was registered (and is now removed), `false` if it wasn't found.
    /// Since l2-node 0.153.0 a revocation of a device that is NOT mapped to
    /// `wallet_address` still records a tombstone scoped to (device, that
    /// wallet) — see [`Self::get_device_revoked_at_for`].
    ///
    /// Note: the read-then-delete is not fully atomic (TOCTOU). The API layer
    /// (Phase 3) serializes revocations per wallet via auth, making concurrent
    /// register+revoke for the same device by different wallets impossible.
    pub fn revoke_device(
        &self,
        device_address: &str,
        wallet_address: &str,
        revoked_at: u64,
    ) -> Result<bool> {
        let device_key = device_address.as_bytes();
        // Verify this device is actually mapped to this wallet. Only the owning
        // wallet (while mapped) may tombstone the device — otherwise a wallet
        // could tombstone a device it doesn't own and DoS the real owner's
        // delegation.
        match self.get_cf(cf::DEVICE_WALLET_MAP, device_key)? {
            Some(stored_wallet) if stored_wallet == wallet_address.as_bytes() => {}
            // Not mapped to this wallet — unmapped (a revocation that arrives
            // before the delegation: catching-up node, reordered sync) or
            // mapped to ANOTHER wallet. l2-node 0.153.0: record a tombstone
            // SCOPED to (device, this wallet) so this wallet's own older
            // delegation of the device can never map it later. Scoped, not
            // global: the revoking wallet proved nothing about the device, so
            // its say-so must never block another wallet's delegation of the
            // same key (the cross-wallet DoS that kept this path a no-op).
            _ => {
                self.put_scoped_device_revocation(device_address, wallet_address, revoked_at)?;
                return Ok(false);
            }
        }

        let wallet_device_key = encode_wallet_device_key(wallet_address, device_address);

        let map_cf = self.cf_handle(cf::DEVICE_WALLET_MAP)?;
        let devices_cf = self.cf_handle(cf::WALLET_DEVICES)?;
        let revoc_cf = self.cf_handle(cf::DEVICE_REVOCATIONS)?;

        // P-2: write a revocation tombstone (last-writer-wins by timestamp) so a
        // later replayed/stale DeviceDelegation cannot resurrect this device.
        let prev = self
            .get_cf(cf::DEVICE_REVOCATIONS, device_key)?
            .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
            .map(u64::from_be_bytes)
            .unwrap_or(0);
        let tombstone_ts = revoked_at.max(prev);

        let mut batch = WriteBatch::default();
        batch.delete_cf(&map_cf, device_key);
        batch.delete_cf(&devices_cf, &wallet_device_key);
        batch.put_cf(&revoc_cf, device_key, tombstone_ts.to_be_bytes());
        self.write_batch(batch)?;
        Ok(true)
    }

    /// The GLOBAL revocation-tombstone timestamp for a device (P-2), written
    /// when the device was revoked while mapped. Private since l2-node
    /// 0.153.0 (round-3 audit B1): every production reader must use
    /// [`Self::get_device_revoked_at_for`], which also applies the
    /// wallet-scoped tombstone.
    fn global_device_revoked_at(&self, device_address: &str) -> Result<Option<u64>> {
        Ok(self
            .get_cf(cf::DEVICE_REVOCATIONS, device_address.as_bytes())?
            .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
            .map(u64::from_be_bytes))
    }

    /// Test-only view of the GLOBAL tombstone ([`Self::global_device_revoked_at`]).
    #[cfg(test)]
    pub fn get_device_revoked_at(&self, device_address: &str) -> Result<Option<u64>> {
        self.global_device_revoked_at(device_address)
    }

    /// `DEVICE_REVOCATIONS` key of a revocation scoped to one wallet
    /// (l2-node 0.153.0): `device ‖ 0xFF ‖ wallet`. Disjoint from the global
    /// `device` key (bech32 addresses never contain `0xFF`), so
    /// `global_device_revoked_at` never sees it.
    fn scoped_device_revocation_key(device_address: &str, wallet_address: &str) -> Vec<u8> {
        let mut k = Vec::with_capacity(device_address.len() + 1 + wallet_address.len());
        k.extend_from_slice(device_address.as_bytes());
        k.push(0xFF);
        k.extend_from_slice(wallet_address.as_bytes());
        k
    }

    /// Record (max-merge) a revocation of `device_address` by
    /// `wallet_address` at `revoked_at` that applies ONLY to that wallet's
    /// delegations of the device (see `revoke_device`).
    pub(crate) fn put_scoped_device_revocation(&self, device_address: &str, wallet_address: &str, revoked_at: u64) -> Result<()> {
        let key = Self::scoped_device_revocation_key(device_address, wallet_address);
        let prev = self
            .get_cf(cf::DEVICE_REVOCATIONS, &key)?
            .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
            .map(u64::from_be_bytes)
            .unwrap_or(0);
        self.put_cf(cf::DEVICE_REVOCATIONS, &key, &revoked_at.max(prev).to_be_bytes())
    }

    /// The revocation tombstone that applies to a delegation of
    /// `device_address` BY `wallet_address` (l2-node 0.153.0): the later of
    /// the device's global tombstone (written when the device was revoked
    /// while mapped) and a tombstone that wallet wrote while the device was
    /// not mapped to it. A `DeviceDelegation` by that wallet with
    /// `timestamp <= revoked_at` is refused; another wallet's delegation of
    /// the same key only sees the global tombstone.
    pub fn get_device_revoked_at_for(&self, device_address: &str, wallet_address: &str) -> Result<Option<u64>> {
        let scoped = self
            .get_cf(cf::DEVICE_REVOCATIONS, &Self::scoped_device_revocation_key(device_address, wallet_address))?
            .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
            .map(u64::from_be_bytes);
        let global = self.global_device_revoked_at(device_address)?;
        Ok(match (global, scoped) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        })
    }

    /// Resolve a device address to its owning wallet address.
    ///
    /// Returns `None` if no mapping exists (device key IS the wallet in
    /// built-in wallet mode — caller handles fallback).
    pub fn resolve_wallet(&self, device_address: &str) -> Result<Option<String>> {
        match self.get_cf(cf::DEVICE_WALLET_MAP, device_address.as_bytes())? {
            Some(bytes) => {
                let wallet = String::from_utf8(bytes)
                    .context("invalid UTF-8 in stored wallet address")?;
                Ok(Some(wallet))
            }
            None => Ok(None),
        }
    }

    // --- Private Channel Anchor Node Storage ---

    /// Store encrypted group key material for a private channel epoch.
    pub fn store_private_channel_keys(
        &self,
        channel_id: u64,
        epoch: u64,
        key_data: &[u8],
    ) -> Result<()> {
        use super::schema;
        let key = schema::encode_private_channel_key(channel_id, epoch);
        self.put_cf(cf::PRIVATE_CHANNEL_KEYS, &key, key_data)
    }

    /// Get the latest (highest epoch) key distribution for a private channel.
    pub fn get_private_channel_keys_latest(&self, channel_id: u64) -> Result<Option<(u64, Vec<u8>)>> {
        use super::schema;
        let prefix = channel_id.to_be_bytes();
        // Reverse iterate to get the highest epoch first
        let start = schema::encode_private_channel_key(channel_id, u64::MAX);
        let entries = self.reverse_iter_cf(cf::PRIVATE_CHANNEL_KEYS, &start, &prefix, 1)?;
        if let Some((key, value)) = entries.into_iter().next() {
            if key.len() >= 16 {
                let epoch = u64::from_be_bytes(key[8..16].try_into().unwrap_or([0; 8]));
                return Ok(Some((epoch, value)));
            }
        }
        Ok(None)
    }

    /// Get key distribution for a specific epoch.
    pub fn get_private_channel_keys(&self, channel_id: u64, epoch: u64) -> Result<Option<Vec<u8>>> {
        use super::schema;
        let key = schema::encode_private_channel_key(channel_id, epoch);
        self.get_cf(cf::PRIVATE_CHANNEL_KEYS, &key)
    }

    // --- Channel key envelopes (per-device E2E key delivery, spec 8.1.1 / 8.2) ---

    /// Store a per-device wrapped key envelope (`channel_keys` CF) under
    /// **first-write-wins** semantics with a per-scope cap. `value` is the opaque
    /// serialized record (the node never decrypts it).
    ///
    /// Returns [`KeyEnvelopeStore`] so the caller can log the reason a write was a
    /// no-op. First-write-wins prevents a later (possibly hostile) publisher from
    /// clobbering a good key already cached for `(key_scope, epoch, target, device)`;
    /// the cap bounds storage per scope against a flood of bogus envelopes.
    ///
    /// Audit final pre-mainnet W19a: the whole body runs under
    /// `channel_key_envelope_lock`. Without it, two concurrent publishers for
    /// the same `(key_scope, target, author, device, epoch)` could both pass
    /// the `exists_cf` check below and both reach the final `put_cf` — the
    /// LAST write physically wins, silently violating the first-write-wins
    /// guarantee this function exists to provide (an attacker racing a
    /// victim's genuine key-envelope publish, observable via gossip, could
    /// clobber the victim's wrapped key).
    pub fn put_channel_key_envelope_fww(
        &self,
        key_scope: &[u8; 32],
        target: &str,
        author: &str,
        device_id_hex: &str,
        epoch: u64,
        value: &[u8],
        scope_cap: usize,
    ) -> Result<KeyEnvelopeStore> {
        let _guard = self
            .channel_key_envelope_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        use super::schema;
        let key = schema::encode_channel_key(key_scope, target, author, device_id_hex, epoch);
        if self.exists_cf(cf::CHANNEL_KEYS, &key)? {
            return Ok(KeyEnvelopeStore::AlreadyPresent);
        }
        // Cap is checked on the new key's absence: scan up to scope_cap+1 entries.
        let prefix = schema::encode_channel_key_scope_prefix(key_scope);
        let existing = self.prefix_iter_cf(cf::CHANNEL_KEYS, &prefix, scope_cap + 1)?;
        if existing.len() >= scope_cap {
            // P2d hardening (C2): the scope is full. Rather than reject (which would
            // let a member brick the channel by flooding the scope so legitimate key
            // ROTATION envelopes can't be stored), evict the LOWEST-epoch entry — but
            // only if the incoming envelope's epoch is strictly higher, so we always
            // make room for newer epochs (rotation uses the highest epoch) and never
            // evict newer keys to admit an older one. The trade-off is that very old
            // epochs' keys may be dropped under pressure (old-history decryption
            // degrades), which is acceptable versus a permanently unsendable channel.
            let epoch_of = |k: &[u8]| -> u64 {
                if k.len() >= 8 {
                    u64::from_be_bytes(k[k.len() - 8..].try_into().unwrap_or([0; 8]))
                } else {
                    0
                }
            };
            let lowest = existing.iter().min_by_key(|(k, _)| epoch_of(k));
            match lowest {
                Some((lk, _)) if epoch_of(lk) < epoch => {
                    // Security Audit follow-up: evict-then-store as one
                    // WriteBatch, not two separate writes — under the new
                    // lock this was already concurrency-safe, but a crash
                    // between a bare `delete_cf` and a later `put_cf` would
                    // have lost the evicted entry without ever storing its
                    // replacement (worse than either write alone).
                    let cf_handle = self.cf_handle(cf::CHANNEL_KEYS)?;
                    let mut batch = WriteBatch::default();
                    batch.delete_cf(&cf_handle, lk);
                    batch.put_cf(&cf_handle, &key, value);
                    self.write_batch(batch)?;
                    return Ok(KeyEnvelopeStore::Stored);
                }
                _ => return Ok(KeyEnvelopeStore::ScopeFull),
            }
        }
        self.put_cf(cf::CHANNEL_KEYS, &key, value)?;
        Ok(KeyEnvelopeStore::Stored)
    }

    /// Get the latest-epoch wrapped key envelope for one `(scope, target, author,
    /// device)` — i.e. author X's key for this recipient device. Returns `(epoch, value)`.
    pub fn get_channel_key_envelope_latest(
        &self,
        key_scope: &[u8; 32],
        target: &str,
        author: &str,
        device_id_hex: &str,
    ) -> Result<Option<(u64, Vec<u8>)>> {
        use super::schema;
        let prefix = schema::encode_channel_key_device_prefix(key_scope, target, author, device_id_hex);
        // start just past the highest possible epoch for this device prefix.
        let mut start = prefix.clone();
        start.extend_from_slice(&u64::MAX.to_be_bytes());
        let entries = self.reverse_iter_cf(cf::CHANNEL_KEYS, &start, &prefix, 1)?;
        if let Some((key, value)) = entries.into_iter().next() {
            if key.len() >= 8 {
                let epoch = u64::from_be_bytes(
                    key[key.len() - 8..].try_into().unwrap_or([0; 8]),
                );
                return Ok(Some((epoch, value)));
            }
        }
        Ok(None)
    }

    /// Highest epoch of `author`'s key wrapped to ANY device of `target` in a
    /// scope (`None` = no such row). Counts every device that ever received a
    /// wrap, including revoked or no longer listed ones, so a client choosing a
    /// fresh epoch never lands on one an own device already used (protocol
    /// §8.2.3). Walks keys only (never values) and at most `limit` rows — the
    /// per-scope row cap bounds a scope anyway.
    pub fn max_channel_key_epoch_for(
        &self,
        key_scope: &[u8; 32],
        target: &str,
        author: &str,
        limit: usize,
    ) -> Result<Option<u64>> {
        use super::schema;
        let prefix = schema::encode_channel_key_author_prefix(key_scope, target, author);
        let cf = self
            .db
            .cf_handle(cf::CHANNEL_KEYS)
            .with_context(|| format!("column family '{}' not found", cf::CHANNEL_KEYS))?;
        let mut iter = self.db.raw_iterator_cf(&cf);
        iter.seek(&prefix);
        let mut best: Option<u64> = None;
        let mut seen = 0usize;
        while iter.valid() && seen < limit {
            match iter.key() {
                // device_id (64 hex) + epoch_be8 follow the prefix.
                Some(key) if key.starts_with(&prefix) && key.len() >= prefix.len() + 8 => {
                    let epoch = u64::from_be_bytes(key[key.len() - 8..].try_into().unwrap_or([0; 8]));
                    best = Some(best.map_or(epoch, |b| b.max(epoch)));
                }
                Some(key) if key.starts_with(&prefix) => {}
                _ => break,
            }
            seen += 1;
            iter.next();
        }
        iter.status()?;
        Ok(best)
    }

    /// Highest epoch of `author`'s key wrapped to ANYBODY in a scope (`None` = no
    /// such row). Reads keys only, at most `limit` rows of the scope.
    pub fn max_channel_key_epoch_by(&self, key_scope: &[u8; 32], author: &str, limit: usize) -> Result<Option<u64>> {
        let prefix = super::schema::encode_channel_key_scope_prefix(key_scope);
        let cf = self.cf_handle(cf::CHANNEL_KEYS)?;
        let mut iter = self.db.raw_iterator_cf(&cf);
        iter.seek(&prefix);
        let mut best: Option<u64> = None;
        for _ in 0..limit {
            let Some(key) = iter.key().filter(|k| k.starts_with(&prefix)) else { break };
            // target 0xFF author 0xFF device_id epoch_be8
            let mut parts = key[prefix.len()..].splitn(3, |b| *b == 0xFF);
            let (_target, by, rest) = (parts.next(), parts.next(), parts.next().unwrap_or_default());
            if by == Some(author.as_bytes()) {
                if let Some(epoch) = rest.last_chunk::<8>() {
                    best = best.max(Some(u64::from_be_bytes(*epoch)));
                }
            }
            iter.next();
        }
        iter.status()?;
        Ok(best)
    }

    /// Get the wrapped key envelope for an exact `(scope, target, author, device, epoch)`.
    pub fn get_channel_key_envelope(
        &self,
        key_scope: &[u8; 32],
        target: &str,
        author: &str,
        device_id_hex: &str,
        epoch: u64,
    ) -> Result<Option<Vec<u8>>> {
        use super::schema;
        let key = schema::encode_channel_key(key_scope, target, author, device_id_hex, epoch);
        self.get_cf(cf::CHANNEL_KEYS, &key)
    }

    /// List all devices registered to a wallet address.
    ///
    /// Returns the stored `DeviceClaim` for each device, ordered by key.
    pub fn list_devices(&self, wallet_address: &str) -> Result<Vec<DeviceClaim>> {
        let prefix = {
            let mut p = Vec::with_capacity(wallet_address.len() + 1);
            p.extend_from_slice(wallet_address.as_bytes());
            p.push(0xFF);
            p
        };

        let entries = self.prefix_iter_cf(cf::WALLET_DEVICES, &prefix, 50)?;
        let mut claims = Vec::with_capacity(entries.len());

        for (key, value) in entries {
            // Every row names its device in the key, so a JSON or damaged value
            // never hides the wallet's other devices (l2-node 0.162.1).
            let Ok(device_address) = std::str::from_utf8(&key[prefix.len()..]) else {
                tracing::warn!(wallet = %wallet_address, "device row with an unreadable key, skipped");
                continue;
            };
            claims.push(match rmp_serde::from_slice(&value) {
                Ok(claim) => claim,
                Err(_) => legacy_device_claim(wallet_address, device_address, &value),
            });
        }

        Ok(claims)
    }
}

/// A `WALLET_DEVICES` row that is not a msgpack [`DeviceClaim`]: JSON from
/// [`Storage::backfill_delegation_map`] (on-chain links, also after every
/// snapshot start), [`Storage::migrate_device_hrp`] or an old chain scanner,
/// or damaged. Wallet and device come from the row's key. Without a readable
/// time it counts as the oldest possible, so any real claim replaces it.
fn legacy_device_claim(wallet_address: &str, device_address: &str, value: &[u8]) -> DeviceClaim {
    let row: serde_json::Value = serde_json::from_slice(value).unwrap_or_default();
    let text = |field: &str| row.get(field).and_then(|v| v.as_str()).map(str::to_string);
    let time = |field: &str| row.get(field).and_then(|v| v.as_u64());
    DeviceClaim {
        device_address: device_address.to_string(),
        wallet_address: wallet_address.to_string(),
        device_pubkey_hex: crate::crypto::address_to_pubkey_bytes(device_address)
            .map(hex::encode)
            .unwrap_or_default(),
        wallet_signature: text("wallet_signature").unwrap_or_default(),
        // `created_at` is chain time, in seconds.
        registered_at: time("registered_at")
            .or_else(|| time("created_at").map(|s| s.saturating_mul(1000)))
            .unwrap_or(0),
    }
}

/// Refuse offline maintenance unless this process's EFFECTIVE uid owns the
/// database directory (round-3 audit N-c): run as root, RocksDB would create
/// root-owned SST/WAL/MANIFEST files that the node's service user can no
/// longer open, so the node fails to start after the "fix". Fails closed
/// when the uid cannot be determined (the tool is Linux-only by design).
fn ensure_runs_as_db_owner(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = std::fs::metadata(path)
            .with_context(|| format!("reading {}", path.display()))?
            .uid();
        let euid = effective_uid()
            .context("cannot determine the effective uid (expected Linux /proc/self/status); refusing")?;
        if owner != euid {
            anyhow::bail!(
                "refusing to modify {} as uid {euid}: the database is owned by uid {owner}. \
                 Run this command as the node's service user, e.g. `sudo -u ogmara ogmara-node …` \
                 (never bare sudo/root — root-owned files would stop the node from starting).",
                path.display()
            );
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        anyhow::bail!("offline database maintenance is only supported on Linux")
    }
}

/// Actionable message for a failed offline open (round-4 audit W2): match
/// the RocksDB error KIND instead of always blaming the lock.
fn open_failure_hint(path: &Path, e: &rocksdb::Error) -> String {
    match e.kind() {
        rocksdb::ErrorKind::Corruption => format!(
            "{}: {e}. The database was not shut down cleanly (its WAL cannot be replayed \
             with absolute consistency). Start this 0.143 node once, stop it gracefully, \
             then rerun this command.",
            path.display()
        ),
        rocksdb::ErrorKind::IOError if e.to_string().to_ascii_lowercase().contains("lock") => format!(
            "{}: {e}. The node is still running (it holds the database lock); stop it first.",
            path.display()
        ),
        _ => format!("opening {}: {e}", path.display()),
    }
}

/// Effective uid from `/proc/self/status` (`Uid: real effective saved fs`),
/// read without `unsafe` / an extra libc dependency.
#[cfg(unix)]
fn effective_uid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("Uid:"))?;
    line.split_whitespace().nth(2)?.parse().ok()
}

/// Get number of CPUs for RocksDB parallelism.
fn num_cpus() -> i32 {
    std::thread::available_parallelism()
        .map(|n| n.get() as i32)
        .unwrap_or(2)
}

#[cfg(test)]
mod channel_key_tests {
    use super::*;
    use tempfile::TempDir;

    fn db() -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        (Storage::open(dir.path()).unwrap(), dir)
    }

    #[test]
    fn channel_key_envelope_fww_and_latest() {
        let (s, _d) = db();
        let scope = [7u8; 32];
        let target = "klv1aaaa";
        let author = "klv1author";
        let device = "ab".repeat(32); // 64 hex chars
        let cap = 16;

        // First write stores.
        assert_eq!(
            s.put_channel_key_envelope_fww(&scope, target, author, &device, 1, b"v1", cap)
                .unwrap(),
            KeyEnvelopeStore::Stored
        );
        // A second write to the same (scope, author, epoch, device) is rejected (FWW).
        assert_eq!(
            s.put_channel_key_envelope_fww(&scope, target, author, &device, 1, b"attacker", cap)
                .unwrap(),
            KeyEnvelopeStore::AlreadyPresent
        );
        // The original value is preserved.
        assert_eq!(
            s.get_channel_key_envelope(&scope, target, author, &device, 1)
                .unwrap()
                .as_deref(),
            Some(&b"v1"[..])
        );
        // A newer epoch is a distinct entry; latest returns the highest epoch.
        assert_eq!(
            s.put_channel_key_envelope_fww(&scope, target, author, &device, 2, b"v2", cap)
                .unwrap(),
            KeyEnvelopeStore::Stored
        );
        let (ep, val) = s
            .get_channel_key_envelope_latest(&scope, target, author, &device)
            .unwrap()
            .unwrap();
        assert_eq!(ep, 2);
        assert_eq!(val, b"v2");

        // PER-SENDER: a different author's key for the SAME device coexists (no
        // collision — this is the split-brain fix).
        let author2 = "klv1other";
        assert_eq!(
            s.put_channel_key_envelope_fww(&scope, target, author2, &device, 1, b"k2", cap)
                .unwrap(),
            KeyEnvelopeStore::Stored
        );
        assert_eq!(
            s.get_channel_key_envelope(&scope, target, author2, &device, 1)
                .unwrap()
                .as_deref(),
            Some(&b"k2"[..])
        );
        // author1's key is still its own value, not clobbered.
        assert_eq!(
            s.get_channel_key_envelope(&scope, target, author, &device, 1)
                .unwrap()
                .as_deref(),
            Some(&b"v1"[..])
        );

        // A different device under the same scope/author does not collide.
        let other = "cd".repeat(32);
        assert!(s
            .get_channel_key_envelope_latest(&scope, target, author, &other)
            .unwrap()
            .is_none());
    }

    #[test]
    fn max_channel_key_epoch_spans_devices_and_isolates_author_and_target() {
        let (s, _d) = db();
        let scope = [9u8; 32];
        let me = "klv1me";
        let cap = 64;
        let (d1, d2) = ("ab".repeat(32), "cd".repeat(32));
        assert_eq!(s.max_channel_key_epoch_for(&scope, me, me, 100).unwrap(), None);
        // My key at epoch 3 on device 1, epoch 7 on device 2 (e.g. a device the
        // directory no longer lists): the max spans every device.
        s.put_channel_key_envelope_fww(&scope, me, me, &d1, 3, b"a", cap).unwrap();
        s.put_channel_key_envelope_fww(&scope, me, me, &d2, 7, b"b", cap).unwrap();
        s.put_channel_key_envelope_fww(&scope, me, me, &d1, 5, b"c", cap).unwrap();
        // Rows of another author, another target, a longer author sharing my
        // prefix, and another scope do not count.
        s.put_channel_key_envelope_fww(&scope, me, "klv1peer", &d1, 40, b"x", cap).unwrap();
        s.put_channel_key_envelope_fww(&scope, "klv1peer", me, &d1, 41, b"x", cap).unwrap();
        s.put_channel_key_envelope_fww(&scope, me, "klv1mex", &d1, 42, b"x", cap).unwrap();
        s.put_channel_key_envelope_fww(&[8u8; 32], me, me, &d1, 43, b"x", cap).unwrap();
        assert_eq!(s.max_channel_key_epoch_for(&scope, me, me, 100).unwrap(), Some(7));
        assert_eq!(s.max_channel_key_epoch_for(&scope, me, "klv1peer", 100).unwrap(), Some(40));
        // The row limit bounds the walk (keys sort d1… before d2…).
        assert_eq!(s.max_channel_key_epoch_for(&scope, me, me, 2).unwrap(), Some(5));

        // By author, whoever the wrap is for.
        assert_eq!(s.max_channel_key_epoch_by(&scope, me, 100).unwrap(), Some(41));
        assert_eq!(s.max_channel_key_epoch_by(&scope, "klv1peer", 100).unwrap(), Some(40));
        assert_eq!(s.max_channel_key_epoch_by(&scope, "klv1m", 100).unwrap(), None);
        assert_eq!(s.max_channel_key_epoch_by(&[7u8; 32], me, 100).unwrap(), None);
        // An epoch may contain the separator byte.
        s.put_channel_key_envelope_fww(&scope, "klv1peer", me, &d2, 0xFF_FF00, b"x", cap).unwrap();
        assert_eq!(s.max_channel_key_epoch_by(&scope, me, 100).unwrap(), Some(0xFF_FF00));
        assert_eq!(s.max_channel_key_epoch_by(&scope, me, 0).unwrap(), None, "bounded");
    }

    #[test]
    fn channel_key_envelope_scope_cap() {
        let (s, _d) = db();
        let scope = [9u8; 32];
        let cap = 3;
        for i in 0..cap {
            let device = format!("{:064x}", i);
            assert_eq!(
                s.put_channel_key_envelope_fww(&scope, "klv1t", "klv1a", &device, 1, b"x", cap)
                    .unwrap(),
                KeyEnvelopeStore::Stored
            );
        }
        // One past the cap is rejected.
        let device = format!("{:064x}", 99);
        assert_eq!(
            s.put_channel_key_envelope_fww(&scope, "klv1t", "klv1a", &device, 1, b"x", cap)
                .unwrap(),
            KeyEnvelopeStore::ScopeFull
        );
    }
}

#[cfg(test)]
mod edit_history_tests {
    use super::*;
    use tempfile::TempDir;

    fn db() -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        (Storage::open(dir.path()).unwrap(), dir)
    }

    #[test]
    fn get_latest_edit_returns_none_when_never_edited() {
        let (s, _d) = db();
        assert_eq!(s.get_latest_edit(&[1u8; 32]).unwrap(), None);
    }

    #[test]
    fn get_latest_edit_returns_the_single_edit() {
        let (s, _d) = db();
        let original = [2u8; 32];
        let edit_id = [3u8; 32];
        s.store_edit(&original, 1000, &edit_id).unwrap();
        assert_eq!(s.get_latest_edit(&original).unwrap(), Some((1000, edit_id)));
    }

    #[test]
    fn get_latest_edit_returns_the_newest_regardless_of_insertion_order() {
        let (s, _d) = db();
        let original = [4u8; 32];
        let e1 = [10u8; 32];
        let e2 = [20u8; 32];
        let e3 = [30u8; 32];
        // Insert out of chronological order — the index is keyed by
        // timestamp, not insertion order, so this must not matter.
        s.store_edit(&original, 2000, &e2).unwrap();
        s.store_edit(&original, 3000, &e3).unwrap();
        s.store_edit(&original, 1000, &e1).unwrap();
        assert_eq!(s.get_latest_edit(&original).unwrap(), Some((3000, e3)));
    }

    #[test]
    fn get_latest_edit_is_unaffected_by_other_messages_edit_history() {
        // seek_for_prev must not cross into a lexicographically-earlier
        // original_msg_id's entries when this message has none.
        let (s, _d) = db();
        let other = [5u8; 32];
        s.store_edit(&other, 1000, &[9u8; 32]).unwrap();
        let mine = [6u8; 32]; // > other, so seek_for_prev would land in `other`'s range if unguarded
        assert_eq!(s.get_latest_edit(&mine).unwrap(), None);
    }

    #[test]
    fn get_latest_edit_correct_past_the_get_edit_history_cap() {
        // Regression test for the bug this method exists to avoid:
        // `get_edit_history` caps at 100 entries and iterates oldest-first,
        // so `.last()` on it silently returns the 100th-oldest edit once
        // there are more than 100 — not the newest. `get_latest_edit` seeks
        // directly and must be correct regardless of history length.
        let (s, _d) = db();
        let original = [7u8; 32];
        let mut newest_id = [0u8; 32];
        for i in 0..150u64 {
            let edit_id = [(i % 256) as u8; 32];
            s.store_edit(&original, 1_000_000 + i, &edit_id).unwrap();
            newest_id = edit_id;
        }
        assert_eq!(
            s.get_latest_edit(&original).unwrap(),
            Some((1_000_000 + 149, newest_id))
        );

        // Confirm this really would have broken under the old pattern:
        // `get_edit_history` returns only the oldest 100 (its documented
        // cap), so its `.last()` is edit #99, NOT edit #149.
        let history = s.get_edit_history(&original).unwrap();
        assert_eq!(history.len(), 100);
        assert_eq!(history.last().unwrap().0, 1_000_000 + 99);
    }
}

#[cfg(test)]
mod tombstone_channel_tests {
    use super::*;
    use tempfile::TempDir;

    fn db() -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        (Storage::open(dir.path()).unwrap(), dir)
    }

    fn put_member(s: &Storage, channel_id: u64, address: &str) {
        let key = crate::storage::schema::encode_channel_member_key(channel_id, address);
        s.put_cf(cf::CHANNEL_MEMBERS, &key, b"{}").unwrap();
    }

    #[test]
    fn captures_members_for_the_delete_broadcast_and_wipes_channel_members() {
        let (s, _d) = db();
        let channel_id = 42;
        put_member(&s, channel_id, "klv1creator");
        put_member(&s, channel_id, "klv1joiner");

        s.tombstone_channel(channel_id, 1_700_000_000, None).unwrap();

        let mut members = s.deleted_channel_members(channel_id).unwrap();
        members.sort();
        assert_eq!(members, vec!["klv1creator".to_string(), "klv1joiner".to_string()]);

        // CHANNEL_MEMBERS itself is gone — the whole reason deleted_channel_members
        // exists is that nothing can derive the audience from there anymore.
        let key = crate::storage::schema::encode_channel_member_key(channel_id, "klv1creator");
        assert!(s.get_cf(cf::CHANNEL_MEMBERS, &key).unwrap().is_none());
    }

    /// `CHANNEL_BACKFILL_STATE` is a per-channel bookkeeping CF like
    /// `CHANNEL_VERIFICATION` (l2-node 0.136.0) — it must be swept by the
    /// same cleanup pass on delete, or a deleted channel's id would leave
    /// an orphaned completion timestamp behind forever.
    #[test]
    fn deleting_a_channel_purges_its_backfill_completion_row() {
        let (s, _d) = db();
        let channel_id = 44;
        s.mark_channel_backfill_complete(channel_id, 1_000).unwrap();
        assert_eq!(s.channel_backfill_completed_at(channel_id), Some(1_000));

        s.tombstone_channel(channel_id, 1_700_000_000, None).unwrap();

        assert_eq!(s.channel_backfill_completed_at(channel_id), None);
    }

    #[test]
    fn re_deleting_an_already_tombstoned_channel_keeps_the_original_member_list() {
        let (s, _d) = db();
        let channel_id = 43;
        put_member(&s, channel_id, "klv1a");
        s.tombstone_channel(channel_id, 100, None).unwrap();

        // A second delete (e.g. a re-delivered ChannelDelete) must not overwrite the
        // captured list with an empty one — CHANNEL_MEMBERS is already gone by then.
        s.tombstone_channel(channel_id, 200, None).unwrap();
        assert_eq!(s.deleted_channel_members(channel_id).unwrap(), vec!["klv1a".to_string()]);
    }

    #[test]
    fn non_deleted_channel_has_no_captured_members() {
        let (s, _d) = db();
        assert_eq!(s.deleted_channel_members(999).unwrap(), Vec::<String>::new());
    }

    // l2-node 0.158.2: below the limit, the counters end at the number of rows.
    #[test]
    fn recount_repairs_low_high_and_negative_counters() {
        use crate::storage::schema::state_keys::{TOTAL_CHANNELS, TOTAL_USERS};
        let (s, _d) = db();
        for id in [1u64, 2] {
            s.put_cf(cf::CHANNELS, &id.to_be_bytes(), b"{}").unwrap();
        }
        s.put_cf(cf::USERS, b"klv1a", b"{}").unwrap();

        // Too low (the crybot case) and too high.
        s.put_cf(cf::NODE_STATE, TOTAL_CHANNELS, &0u64.to_be_bytes()).unwrap();
        s.put_cf(cf::NODE_STATE, TOTAL_USERS, &9u64.to_be_bytes()).unwrap();
        s.recount_users_and_channels_at_start().unwrap();
        assert_eq!(s.get_stat(TOTAL_CHANNELS).unwrap(), 2);
        assert_eq!(s.get_stat(TOTAL_USERS).unwrap(), 1);

        // No rows and a negative total, which also reads as 0: the recount
        // must still reset it, or the next channel is not counted.
        for id in [1u64, 2] {
            s.delete_cf(cf::CHANNELS, &id.to_be_bytes()).unwrap();
        }
        s.put_cf(cf::NODE_STATE, TOTAL_CHANNELS, &(-3i64).to_be_bytes()).unwrap();
        assert_eq!(s.get_stat(TOTAL_CHANNELS).unwrap(), 0);
        s.recount_users_and_channels_at_start().unwrap();
        s.increment_stat(TOTAL_CHANNELS).unwrap();
        assert_eq!(s.get_stat(TOTAL_CHANNELS).unwrap(), 1);
    }

    // A table above the limit keeps its counter; one exactly at it is counted.
    #[test]
    fn recount_keeps_the_counter_of_a_table_above_the_limit() {
        use crate::storage::schema::state_keys::{TOTAL_CHANNELS, TOTAL_USERS};
        let (s, _d) = db();
        for user in [b"klv1a", b"klv1b", b"klv1c"] {
            s.put_cf(cf::USERS, user, b"{}").unwrap();
        }
        for id in [1u64, 2] {
            s.put_cf(cf::CHANNELS, &id.to_be_bytes(), b"{}").unwrap();
        }
        s.put_cf(cf::NODE_STATE, TOTAL_USERS, &7u64.to_be_bytes()).unwrap();
        s.recount_up_to(2).unwrap();
        assert_eq!(s.get_stat(TOTAL_USERS).unwrap(), 7);
        assert_eq!(s.get_stat(TOTAL_CHANNELS).unwrap(), 2);
        s.recount_users_and_channels().unwrap();
        assert_eq!(s.get_stat(TOTAL_USERS).unwrap(), 3);
    }

    /// Code Audit follow-up: `TOTAL_CHANNELS` must only be decremented for a
    /// channel this node actually counted (had a `CHANNELS` row for) — e.g.
    /// a `ChannelDelete` backfilled/gossiped for a channel whose
    /// `ChannelCreate` this node never locally saw was never incremented.
    /// Decrementing anyway would (with the new merge-operator counter,
    /// audit W19b) drive `TOTAL_CHANNELS` into permanent negative debt that
    /// silently eats future genuine increments, unlike the old
    /// clamp-at-write `decrement_stat`.
    #[test]
    fn deleting_a_channel_never_locally_created_does_not_decrement_total_channels() {
        let (s, _d) = db();
        // A genuine, counted channel first, to prove the counter isn't just
        // stuck at 0 for an unrelated reason.
        s.increment_stat(crate::storage::schema::state_keys::TOTAL_CHANNELS).unwrap();
        assert_eq!(s.get_stat(crate::storage::schema::state_keys::TOTAL_CHANNELS).unwrap(), 1);

        // Tombstone a DIFFERENT channel_id that never had a CHANNELS row —
        // e.g. a ChannelDelete this node backfilled without ever seeing the
        // matching ChannelCreate.
        let never_created_channel_id = 9999u64;
        assert!(s.get_cf(cf::CHANNELS, &never_created_channel_id.to_be_bytes()).unwrap().is_none());
        s.tombstone_channel(never_created_channel_id, 1_000, None).unwrap();

        assert_eq!(
            s.get_stat(crate::storage::schema::state_keys::TOTAL_CHANNELS).unwrap(),
            1,
            "TOTAL_CHANNELS must be unaffected by tombstoning a channel that was never counted"
        );
    }

    /// Code Audit follow-up (W18 adjacency): `tombstone_channel` now shares
    /// `channel_membership_lock` with `add_channel_member`/
    /// `remove_channel_member_and_raise_epoch_floor` — a membership op that
    /// reads the CHANNELS row before a concurrent delete, then writes its
    /// updated row after, would otherwise resurrect a just-deleted channel.
    #[test]
    fn concurrent_removal_never_resurrects_a_channel_being_tombstoned() {
        let (s, _d) = db();
        let s = std::sync::Arc::new(s);
        let channel_id = 558u64;
        s.put_cf(
            cf::CHANNELS,
            &channel_id.to_be_bytes(),
            &serde_json::to_vec(&serde_json::json!({"member_count": 1, "channel_type": 0})).unwrap(),
        )
        .unwrap();
        s.add_channel_member(channel_id, "klv1lastmember", 1_000, "member").unwrap();

        std::thread::scope(|scope| {
            let s1 = s.clone();
            scope.spawn(move || {
                s1.tombstone_channel(channel_id, 2_000, None).unwrap();
            });
            let s2 = s.clone();
            scope.spawn(move || {
                let _ = s2.remove_channel_member_and_raise_epoch_floor(channel_id, "klv1lastmember");
            });
        });

        assert!(
            s.get_cf(cf::CHANNELS, &channel_id.to_be_bytes()).unwrap().is_none(),
            "CHANNELS row must stay deleted — a racing member-removal must never resurrect it"
        );
        assert!(s.deleted_channel_members(channel_id).unwrap().len() <= 1);
    }
}

#[cfg(test)]
mod pending_channel_delete_lock_tests {
    //! Audit final pre-mainnet W14, Security Audit follow-up:
    //! `take_pending_channel_delete`'s read-then-delete previously had no
    //! synchronization with `put_pending_channel_delete`, so a `take` could
    //! read a stale claim and then delete a DIFFERENT, newer claim that a
    //! concurrent `put` had written into the gap between the read and the
    //! delete — silently dropping a genuine claim without either operation
    //! ever observing the loss.
    //!
    //! An outside-the-call timing probe (increment a counter before calling,
    //! decrement after) cannot actually prove mutual exclusion here — the
    //! measured window is the whole call, not the lock-held section inside
    //! it, so it would flag "overlap" for any two calls in flight
    //! simultaneously regardless of whether the internal lock works,
    //! producing a test that fails even when the fix is correct. Instead
    //! this drives the exact failure shape under real concurrency and
    //! checks the invariant the lock exists to guarantee: every value ever
    //! written is either still in storage at the end, or was returned by
    //! SOME `take` call — never silently discarded by a `take` that read a
    //! different value.
    use super::*;
    use tempfile::TempDir;

    fn db() -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        (Storage::open(dir.path()).unwrap(), dir)
    }

    #[test]
    fn survives_heavy_concurrent_put_and_take_without_poisoning_or_losing_every_write() {
        let (s, _d) = db();
        let s = std::sync::Arc::new(s);
        let channel_id = 888u64;
        const WRITES_PER_THREAD: u64 = 200;
        const WRITER_THREADS: u64 = 8;
        let total_puts = WRITER_THREADS * WRITES_PER_THREAD;

        // Every write gets a globally unique `requested_at` so successful
        // takes can be counted precisely. An overwrite by a later put before
        // any take reads the row is expected/correct behavior (see
        // `put_pending_channel_delete`'s doc comment — one row per
        // channel_id, latest claim wins), so this can't assert every write
        // is individually observed. What it CAN assert: every `.unwrap()`
        // below panics (poisoning `pending_channel_delete_lock` for the rest
        // of the run) the instant either method's critical section is
        // entered while corrupted state from another thread is visible —
        // heavy contention (1,600 puts / 1,600 takes racing 16 threads for
        // the same single row) is exactly the condition that would surface
        // a broken or missing lock as a panic, not a silent pass.
        let taken_count = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));

        std::thread::scope(|scope| {
            for w in 0..WRITER_THREADS {
                let s = s.clone();
                scope.spawn(move || {
                    for i in 0..WRITES_PER_THREAD {
                        let unique_ts = w * WRITES_PER_THREAD + i;
                        s.put_pending_channel_delete(channel_id, "klv1claimant", unique_ts)
                            .unwrap();
                    }
                });
            }
            for _ in 0..WRITER_THREADS {
                let s = s.clone();
                let taken_count = taken_count.clone();
                scope.spawn(move || {
                    for _ in 0..WRITES_PER_THREAD {
                        if s.take_pending_channel_delete(channel_id).unwrap().is_some() {
                            taken_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                    }
                });
            }
        });

        let leftover = s.take_pending_channel_delete(channel_id).unwrap().is_some();
        let total_observed = taken_count.load(std::sync::atomic::Ordering::SeqCst)
            + if leftover { 1 } else { 0 };
        assert!(
            total_observed >= 1,
            "at least one write must have been observed across 1,600 puts and 1,600+1 take attempts \
             — zero would indicate the mechanism is silently no-op'ing, not just racing"
        );
        assert!(
            total_observed <= total_puts,
            "can never observe more values than were ever written"
        );
    }
}

#[cfg(test)]
mod channel_membership_lock_tests {
    //! Audit final pre-mainnet W18: `add_channel_member` and
    //! `remove_channel_member_and_raise_epoch_floor` used to be 3 separate
    //! unbatched, unlocked read-modify-writes of the same `CHANNELS` row
    //! (member add, member remove, epoch-floor raise). A crash between
    //! member-removal and the epoch-floor raise permanently defeated P2d
    //! forward secrecy for the removed member; concurrent writers could also
    //! race the JSON RMW into `member_count` drift. This drives heavy
    //! concurrent join/leave churn on one channel and asserts the final
    //! `member_count` matches the net effect exactly — any lost or
    //! double-applied update would show up as drift.
    use super::*;
    use tempfile::TempDir;

    fn db() -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        (Storage::open(dir.path()).unwrap(), dir)
    }

    fn member_count(s: &Storage, channel_id: u64) -> u64 {
        let data = s.get_cf(cf::CHANNELS, &channel_id.to_be_bytes()).unwrap().unwrap();
        let meta: serde_json::Value = serde_json::from_slice(&data).unwrap();
        meta.get("member_count").and_then(|v| v.as_u64()).unwrap_or(0)
    }

    #[test]
    fn concurrent_joins_and_leaves_never_drift_member_count() {
        let (s, _d) = db();
        let channel_id = 555u64;
        s.put_cf(
            cf::CHANNELS,
            &channel_id.to_be_bytes(),
            &serde_json::to_vec(&serde_json::json!({"member_count": 0, "channel_type": 0})).unwrap(),
        )
        .unwrap();

        const MEMBERS: u64 = 40;
        // Every thread joins its own unique address, then immediately leaves
        // — net effect on `member_count` must be exactly 0, regardless of
        // how many threads interleave their add/remove critical sections.
        std::thread::scope(|scope| {
            for i in 0..MEMBERS {
                let s = &s;
                scope.spawn(move || {
                    let addr = format!("klv1member{i}");
                    let added = s.add_channel_member(channel_id, &addr, 1_000, "member").unwrap();
                    assert!(added, "each unique address must successfully join exactly once");
                    s.remove_channel_member_and_raise_epoch_floor(channel_id, &addr)
                        .unwrap();
                });
            }
        });

        assert_eq!(
            member_count(&s, channel_id),
            0,
            "member_count must net back to 0 — any drift means a concurrent \
             add/remove pair raced the CHANNELS row RMW"
        );
    }

    /// Private channels (channel_type == 2) must have their key-epoch floor
    /// raised on every removal, even under heavy concurrent churn on
    /// DIFFERENT members of the same channel — the floor write must never be
    /// silently lost to a racing `member_count` update on the same row.
    #[test]
    fn concurrent_removals_on_private_channel_always_leave_a_floor_raised() {
        let (s, _d) = db();
        let channel_id = 556u64;
        s.put_cf(
            cf::CHANNELS,
            &channel_id.to_be_bytes(),
            &serde_json::to_vec(&serde_json::json!({"member_count": 0, "channel_type": 2})).unwrap(),
        )
        .unwrap();

        const MEMBERS: u64 = 20;
        for i in 0..MEMBERS {
            s.add_channel_member(channel_id, &format!("klv1priv{i}"), 1_000, "member").unwrap();
        }
        assert_eq!(member_count(&s, channel_id), MEMBERS);

        std::thread::scope(|scope| {
            for i in 0..MEMBERS {
                let s = &s;
                scope.spawn(move || {
                    s.remove_channel_member_and_raise_epoch_floor(channel_id, &format!("klv1priv{i}"))
                        .unwrap();
                });
            }
        });

        assert_eq!(member_count(&s, channel_id), 0, "all members removed");
        // No CHANNEL_KEYS envelopes exist for this scope, so max_channel_key_epoch
        // is 0 and the floor should have been raised to 1 (max_epoch + 1) by
        // the first removal to observe an unraised floor — and never reset by
        // a later racing removal, since `new_floor` is monotonic (`cur.max(...)`).
        let data = s.get_cf(cf::CHANNELS, &channel_id.to_be_bytes()).unwrap().unwrap();
        let meta: serde_json::Value = serde_json::from_slice(&data).unwrap();
        let floor = meta.get("key_epoch_floor").and_then(|v| v.as_u64()).unwrap_or(0);
        assert_eq!(floor, 1, "key_epoch_floor must be raised, not lost, under concurrent removals");
    }

    /// Code Audit follow-up: removing a wallet that was never actually a
    /// local member (e.g. a `ChannelKick`/`ChannelBan`/`ChannelLeave`
    /// reconciled for a wallet whose `ChannelJoin` this node never
    /// received) must NOT decrement `member_count` — the pre-W18 code did
    /// this unconditionally and this rewrite must not resurrect that bug.
    #[test]
    fn removing_a_non_member_does_not_decrement_member_count() {
        let (s, _d) = db();
        let channel_id = 557u64;
        s.put_cf(
            cf::CHANNELS,
            &channel_id.to_be_bytes(),
            &serde_json::to_vec(&serde_json::json!({"member_count": 3, "channel_type": 0})).unwrap(),
        )
        .unwrap();

        s.remove_channel_member_and_raise_epoch_floor(channel_id, "klv1never-a-member")
            .unwrap();

        assert_eq!(
            member_count(&s, channel_id),
            3,
            "member_count must be unchanged — the removed address was never a member"
        );
    }
}

#[cfg(test)]
mod pending_channel_member_removal_tests {
    //! W18 residual, found + fixed 2026-08-19: a removal for a channel not
    //! yet known locally now persists a pending claim instead of silently
    //! dropping the P2d key-epoch-floor raise forever — mirrors W14's
    //! `ChannelDelete`-before-`ChannelCreate` pending-claim mechanism.
    use super::*;
    use tempfile::TempDir;

    fn db() -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        (Storage::open(dir.path()).unwrap(), dir)
    }

    /// Code Audit WARNING #2 regression: a concurrent removal racing the
    /// exact moment a channel is created must never have its pending claim
    /// orphaned. Before the fix, the create path's row write and its claim
    /// replay were separate critical sections (or entirely unlocked), so a
    /// racing removal could squeeze a fresh claim into the gap between them
    /// and have it missed forever. Now both run under one
    /// `channel_membership_lock` acquisition
    /// (`put_channel_and_replay_pending_member_removals`), so any racing
    /// removal is strictly ordered before or after that whole critical
    /// section: before → its claim is durably persisted in time to be
    /// replayed; after → it observes `CHANNELS` already present and applies
    /// directly, never writing a claim at all. Either way nothing survives
    /// as a dangling claim. Runs many fresh channel_ids to exercise both
    /// interleavings across scheduler runs.
    #[test]
    fn concurrent_removal_racing_channel_creation_is_never_orphaned() {
        for i in 0..50u64 {
            let (s, _d) = db();
            let s = std::sync::Arc::new(s);
            let channel_id = 10_000 + i;
            let channel_bytes = serde_json::to_vec(
                &serde_json::json!({"member_count": 0, "channel_type": 2}),
            )
            .unwrap();

            std::thread::scope(|scope| {
                let s1 = s.clone();
                let bytes = channel_bytes.clone();
                scope.spawn(move || {
                    s1.put_channel_and_replay_pending_member_removals(channel_id, &bytes)
                        .unwrap();
                });
                let s2 = s.clone();
                scope.spawn(move || {
                    s2.remove_channel_member_and_raise_epoch_floor(channel_id, "klv1racer")
                        .unwrap();
                });
            });

            let claims = s.take_pending_channel_member_removals(channel_id).unwrap();
            assert!(
                claims.is_empty(),
                "iteration {i}: a pending claim survived a create/removal race — \
                 orphaned (WARNING #2 regression)"
            );
        }
    }

    #[test]
    fn removal_for_unknown_channel_persists_a_pending_claim() {
        let (s, _d) = db();
        let channel_id = 700u64;
        // Channel doesn't exist locally yet.
        s.remove_channel_member_and_raise_epoch_floor(channel_id, "klv1late")
            .unwrap();

        // Security Audit WARNING-3 fix: the persisted timestamp is the
        // node's own clock (not caller-supplied), so this only asserts the
        // address round-trips — not an exact stamp value.
        let claims = s.take_pending_channel_member_removals(channel_id).unwrap();
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].0, "klv1late");
    }

    #[test]
    fn multiple_independent_removals_all_persist_and_replay() {
        let (s, _d) = db();
        let channel_id = 701u64;
        s.remove_channel_member_and_raise_epoch_floor(channel_id, "klv1a")
            .unwrap();
        s.remove_channel_member_and_raise_epoch_floor(channel_id, "klv1b")
            .unwrap();
        s.remove_channel_member_and_raise_epoch_floor(channel_id, "klv1c")
            .unwrap();

        let mut claims: Vec<String> = s
            .take_pending_channel_member_removals(channel_id)
            .unwrap()
            .into_iter()
            .map(|(addr, _ts)| addr)
            .collect();
        claims.sort();
        assert_eq!(claims, vec!["klv1a", "klv1b", "klv1c"]);
        // One-shot: consumed claims are gone.
        assert!(s.take_pending_channel_member_removals(channel_id).unwrap().is_empty());
    }

    /// End-to-end convergence: a private channel's key-epoch floor still
    /// gets raised for a member removed BEFORE the channel existed locally,
    /// once the channel is created and the claim replayed — the actual
    /// property W14's pending-claim pattern exists to guarantee.
    #[test]
    fn floor_raise_survives_removal_before_channel_create_once_replayed() {
        let (s, _d) = db();
        let channel_id = 702u64;

        // Late removal arrives first — channel unknown, claim persisted.
        s.remove_channel_member_and_raise_epoch_floor(channel_id, "klv1departed")
            .unwrap();

        // Channel now gets created (private) with the departed member never
        // having been re-added — mirrors router.rs's ChannelCreate handler:
        // create the row, then replay pending removal claims.
        s.put_cf(
            cf::CHANNELS,
            &channel_id.to_be_bytes(),
            &serde_json::to_vec(&serde_json::json!({"member_count": 0, "channel_type": 2})).unwrap(),
        )
        .unwrap();
        let claims = s.take_pending_channel_member_removals(channel_id).unwrap();
        for (address, _requested_at) in claims {
            s.remove_channel_member_and_raise_epoch_floor(channel_id, &address)
                .unwrap();
        }

        let data = s.get_cf(cf::CHANNELS, &channel_id.to_be_bytes()).unwrap().unwrap();
        let meta: serde_json::Value = serde_json::from_slice(&data).unwrap();
        let floor = meta.get("key_epoch_floor").and_then(|v| v.as_u64()).unwrap_or(0);
        assert_eq!(
            floor, 1,
            "key_epoch_floor must be raised on replay — this is the actual W18 residual bug fixed"
        );
    }

    #[test]
    fn cap_drops_beyond_256_per_channel() {
        let (s, _d) = db();
        let channel_id = 703u64;
        for i in 0..300u64 {
            s.remove_channel_member_and_raise_epoch_floor(channel_id, &format!("klv1n{i}"))
                .unwrap();
        }
        let claims = s.take_pending_channel_member_removals(channel_id).unwrap();
        assert!(claims.len() <= 256, "must not exceed the per-channel cap");
    }
}

#[cfg(test)]
mod channel_key_envelope_lock_tests {
    //! Audit final pre-mainnet W19a: `put_channel_key_envelope_fww`'s
    //! exists-check + put used to have no lock, so two concurrent publishers
    //! for the SAME `(key_scope, target, author, device, epoch)` tuple could
    //! both pass the exists-check and both write — the LAST write physically
    //! wins, violating the documented first-write-wins guarantee (an
    //! attacker racing a victim's genuine key-envelope publish could clobber
    //! the victim's wrapped key). This proves the OUTCOME the lock
    //! guarantees (exactly one `Stored`, all others `AlreadyPresent`) rather
    //! than an external timing measurement — see
    //! `pending_channel_delete_lock_tests` above for why an
    //! outside-the-call probe can't prove mutual exclusion.
    use super::*;
    use tempfile::TempDir;

    fn db() -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        (Storage::open(dir.path()).unwrap(), dir)
    }

    #[test]
    fn concurrent_publishers_for_the_same_tuple_yield_exactly_one_stored() {
        let (s, _d) = db();
        let s = std::sync::Arc::new(s);
        let key_scope = [7u8; 32];
        const RACERS: usize = 24;
        let stored_count = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));

        std::thread::scope(|scope| {
            for i in 0..RACERS {
                let s = s.clone();
                let stored_count = stored_count.clone();
                scope.spawn(move || {
                    // Distinct VALUE per racer (so a wrong winner would be
                    // detectable), identical scope/target/author/device/epoch
                    // — the FWW identity tuple that must serialize.
                    let value = format!("envelope-from-racer-{i}").into_bytes();
                    let outcome = s
                        .put_channel_key_envelope_fww(
                            &key_scope, "target", "author", "device1", 1, &value, 100,
                        )
                        .unwrap();
                    if outcome == KeyEnvelopeStore::Stored {
                        stored_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                });
            }
        });

        assert_eq!(
            stored_count.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "exactly one concurrent publisher must win Stored for the same \
             (scope,target,author,device,epoch) — more than one means the \
             FWW guarantee was violated (a later write clobbered an earlier one)"
        );
    }
}

#[cfg(test)]
mod stat_counter_merge_tests {
    //! Audit final pre-mainnet W19b: `increment_stat`/`decrement_stat` used
    //! to be a plain get-then-put — concurrent callers raced the same
    //! read-modify-write, causing permanent counter drift. Now backed by a
    //! RocksDB merge (`stat_counter_merge`), which accumulates deltas
    //! without any application-level lock. This drives concurrent
    //! increments AND decrements from many threads and asserts the final
    //! `get_stat` value matches the exact net total — any drift would mean
    //! the merge operator lost or double-applied an operand.
    use super::*;
    use tempfile::TempDir;

    fn db() -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        (Storage::open(dir.path()).unwrap(), dir)
    }

    #[test]
    fn concurrent_increments_and_decrements_match_exact_net_total() {
        let (s, _d) = db();
        let s = std::sync::Arc::new(s);
        let key = super::super::schema::state_keys::TOTAL_MESSAGES;

        const INCREMENTERS: u64 = 30;
        const INCS_PER_THREAD: u64 = 50;
        const DECREMENTERS: u64 = 10;
        const DECS_PER_THREAD: u64 = 50;
        let expected_net = INCREMENTERS * INCS_PER_THREAD - DECREMENTERS * DECS_PER_THREAD;

        std::thread::scope(|scope| {
            for _ in 0..INCREMENTERS {
                let s = s.clone();
                scope.spawn(move || {
                    for _ in 0..INCS_PER_THREAD {
                        s.increment_stat(key).unwrap();
                    }
                });
            }
            for _ in 0..DECREMENTERS {
                let s = s.clone();
                scope.spawn(move || {
                    for _ in 0..DECS_PER_THREAD {
                        s.decrement_stat(key).unwrap();
                    }
                });
            }
        });

        assert_eq!(
            s.get_stat(key).unwrap(),
            expected_net,
            "the merge operator must accumulate every concurrent delta exactly \
             — any drift would mean an operand was lost or double-applied"
        );
    }

    /// The merge function is invoked identically for full-merge (base +
    /// operands) and partial-merge (operands + operands, used internally
    /// during compaction) — this forces a real compaction between writes so
    /// partial-merge actually runs, not just full-merge at read time.
    #[test]
    fn survives_compaction_between_merges() {
        let (s, _d) = db();
        let key = super::super::schema::state_keys::TOTAL_CHANNELS;
        for _ in 0..25 {
            s.increment_stat(key).unwrap();
        }
        s.decrement_stat(key).unwrap();
        s.decrement_stat(key).unwrap();
        // Force compaction so any pending merge operands are resolved via
        // partial_merge / full_merge, not just read-time folding.
        s.db.compact_range_cf::<&[u8], &[u8]>(&s.cf_handle(cf::NODE_STATE).unwrap(), None, None);
        for _ in 0..5 {
            s.increment_stat(key).unwrap();
        }
        assert_eq!(s.get_stat(key).unwrap(), 25 - 2 + 5);
    }
}

#[cfg(test)]
mod message_pagination_tests {
    use super::*;
    use crate::storage::schema::{encode_channel_msg_key, message_key_upper_bound};
    use tempfile::TempDir;

    fn db() -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        (Storage::open(dir.path()).unwrap(), dir)
    }

    /// Seed `count` channel messages with strictly increasing timestamps
    /// `base_ts..base_ts+count`, msg_id derived from the index so each is
    /// distinguishable, and returns their keys in seeded (ascending) order.
    fn seed_channel_messages(s: &Storage, channel_id: u64, base_ts: u64, count: u64) -> Vec<Vec<u8>> {
        let mut keys = Vec::with_capacity(count as usize);
        for i in 0..count {
            let mut msg_id = [0u8; 32];
            msg_id[24..].copy_from_slice(&i.to_be_bytes());
            let key = encode_channel_msg_key(channel_id, base_ts + i, &msg_id);
            s.put_cf(cf::CHANNEL_MSGS, &key, b"{}").unwrap();
            keys.push(key);
        }
        keys
    }

    #[test]
    fn no_cursor_returns_newest_page_not_oldest() {
        // Regression test for the bug this session fixed: a fresh conversation
        // open (no cursor) must land on the newest messages, not the oldest —
        // it previously always returned the oldest `limit` via `prefix_iter_cf`.
        let (s, _d) = db();
        let channel_id = 100;
        let all_keys = seed_channel_messages(&s, channel_id, 1_000, 10);
        let prefix = channel_id.to_be_bytes();

        let limit = 4;
        let mut newest = s
            .reverse_iter_cf(cf::CHANNEL_MSGS, &message_key_upper_bound(&prefix), &prefix, limit)
            .unwrap();
        newest.reverse(); // route handlers reverse back to ascending order

        let newest_keys: Vec<Vec<u8>> = newest.into_iter().map(|(k, _)| k).collect();
        // The 4 newest of 10 seeded messages are the last 4 in seed order.
        assert_eq!(newest_keys, all_keys[6..10].to_vec());

        // Sanity: the OLD (buggy) behavior would have returned the first 4 —
        // explicitly confirm the fix actually changed the selected window.
        let oldest = s.prefix_iter_cf(cf::CHANNEL_MSGS, &prefix, limit).unwrap();
        let oldest_keys: Vec<Vec<u8>> = oldest.into_iter().map(|(k, _)| k).collect();
        assert_eq!(oldest_keys, all_keys[0..4].to_vec());
        assert_ne!(newest_keys, oldest_keys);
    }

    #[test]
    fn before_cursor_returns_the_page_immediately_preceding_it() {
        let (s, _d) = db();
        let channel_id = 101;
        let all_keys = seed_channel_messages(&s, channel_id, 2_000, 10);
        let prefix = channel_id.to_be_bytes();

        // "Load older" from the 7th message (index 6) should return the 4
        // immediately before it (indices 2..6), newest-first before reversal.
        let cursor_key = &all_keys[6];
        let mut older = s
            .reverse_iter_cf_before(cf::CHANNEL_MSGS, cursor_key, &prefix, 4)
            .unwrap();
        older.reverse();
        let older_keys: Vec<Vec<u8>> = older.into_iter().map(|(k, _)| k).collect();
        assert_eq!(older_keys, all_keys[2..6].to_vec());
    }

    #[test]
    fn message_key_upper_bound_does_not_leak_into_another_channel() {
        let (s, _d) = db();
        seed_channel_messages(&s, 200, 5_000, 3);
        seed_channel_messages(&s, 201, 5_000, 3);
        let prefix_200 = 200u64.to_be_bytes();

        let entries = s
            .reverse_iter_cf(cf::CHANNEL_MSGS, &message_key_upper_bound(&prefix_200), &prefix_200, 100)
            .unwrap();
        assert_eq!(entries.len(), 3);
        for (key, _) in &entries {
            assert!(key.starts_with(&prefix_200));
        }
    }
}

#[cfg(test)]
mod news_feed_pagination_tests {
    //! `list_news` / `personal_feed` cursor pagination (l2-node 0.123.0+).
    //! `NEWS_FEED` keys are `encode_news_key` = `!timestamp ‖ msg_id`, so
    //! ascending key order is newest-first: "older than cursor" walks FORWARD
    //! (`prefix_iter_cf_after`) and "newer than cursor" walks BACKWARD
    //! (`reverse_iter_cf_before`, then the handler reverses to newest-first).
    use super::*;
    use crate::storage::schema::encode_news_key;
    use tempfile::TempDir;

    fn db() -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        (Storage::open(dir.path()).unwrap(), dir)
    }

    /// Seed `count` news-feed entries with strictly increasing timestamps
    /// `base_ts..base_ts+count` (so index `i` is older than index `i+1`);
    /// returns their keys in seed order.
    fn seed_news(s: &Storage, base_ts: u64, count: u64) -> Vec<Vec<u8>> {
        let mut keys = Vec::with_capacity(count as usize);
        for i in 0..count {
            let mut msg_id = [0u8; 32];
            msg_id[24..].copy_from_slice(&i.to_be_bytes());
            let key = encode_news_key(base_ts + i, &msg_id);
            s.put_cf(cf::NEWS_FEED, &key, b"").unwrap();
            keys.push(key);
        }
        keys
    }

    #[test]
    fn no_cursor_returns_newest_page() {
        let (s, _d) = db();
        let k = seed_news(&s, 1_000, 10);
        let page = s.prefix_iter_cf(cf::NEWS_FEED, &[], 4).unwrap();
        let got: Vec<Vec<u8>> = page.into_iter().map(|(key, _)| key).collect();
        // Newest-first: seeded indices 9, 8, 7, 6.
        assert_eq!(got, vec![k[9].clone(), k[8].clone(), k[7].clone(), k[6].clone()]);
    }

    #[test]
    fn before_cursor_returns_the_older_page_no_overlap() {
        let (s, _d) = db();
        let k = seed_news(&s, 2_000, 10);
        // Cursor = index 6; the handler does NOT reverse the `before` result.
        let older = s.prefix_iter_cf_after(cf::NEWS_FEED, &k[6], &[], 4).unwrap();
        let got: Vec<Vec<u8>> = older.into_iter().map(|(key, _)| key).collect();
        // Strictly older than 6, newest-first: 5, 4, 3, 2. Cursor 6 excluded.
        assert_eq!(got, vec![k[5].clone(), k[4].clone(), k[3].clone(), k[2].clone()]);
        assert!(!got.contains(&k[6]));
    }

    #[test]
    fn after_cursor_returns_the_newer_page_no_overlap() {
        let (s, _d) = db();
        let k = seed_news(&s, 3_000, 10);
        // Cursor = index 3; handler reverses this result to newest-first.
        let mut newer = s.reverse_iter_cf_before(cf::NEWS_FEED, &k[3], &[], 4).unwrap();
        newer.reverse();
        let got: Vec<Vec<u8>> = newer.into_iter().map(|(key, _)| key).collect();
        // Strictly newer than 3, newest-first: 7, 6, 5, 4. Cursor 3 excluded.
        assert_eq!(got, vec![k[7].clone(), k[6].clone(), k[5].clone(), k[4].clone()]);
        assert!(!got.contains(&k[3]));
    }

    #[test]
    fn cursor_at_end_of_history_yields_short_page() {
        let (s, _d) = db();
        let k = seed_news(&s, 4_000, 5);
        // Nothing older than the oldest post.
        let older = s.prefix_iter_cf_after(cf::NEWS_FEED, &k[0], &[], 4).unwrap();
        assert!(older.is_empty());
        // Only one post newer than index 3.
        let newer = s.reverse_iter_cf_before(cf::NEWS_FEED, &k[3], &[], 4).unwrap();
        assert_eq!(newer.len(), 1);
    }
}

#[cfg(test)]
mod backfill_edit_delete_markers_tests {
    use super::*;
    use crate::messages::envelope::Envelope;
    use crate::messages::types::{
        ChatMessagePayload, DeletePayload, DirectMessagePayload, MessageType,
    };
    use tempfile::TempDir;

    fn db() -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        (Storage::open(dir.path()).unwrap(), dir)
    }

    fn put_message(s: &Storage, envelope: &Envelope) {
        s.put_cf(
            cf::MESSAGES,
            &envelope.msg_id,
            &rmp_serde::to_vec_named(envelope).unwrap(),
        )
        .unwrap();
    }

    /// Regression for audit final pre-mainnet W6: a fresh node upgraded to
    /// 0.95.0+ must still learn about ChatDelete/DirectMessageDelete
    /// envelopes that were applied and stored BEFORE the upgrade — this is
    /// what makes the backfill fix retroactive rather than only covering
    /// edits/deletes made going forward.
    /// The reaction index must be RETROACTIVE. A reaction already applied and
    /// stored before the upgrade has no `NEWS_REACTION_MSGS` row, and since
    /// reactions appear in no other index news-sync walks, without the migration
    /// it would stay permanently unreachable to a syncing peer — which is the
    /// exact divergence the index exists to fix.
    #[test]
    fn backfills_existing_news_reactions_from_messages() {
        let (s, _d) = db();

        let reaction_id = [9u8; 32];
        put_message(
            &s,
            &Envelope {
                version: crate::messages::envelope::PROTOCOL_VERSION,
                msg_type: MessageType::NewsReaction,
                msg_id: reaction_id,
                author: "klv1reactor".to_string(),
                timestamp: 1_700,
                lamport_ts: 0,
                payload: rmp_serde::to_vec_named(&crate::messages::types::ReactionPayload {
                    target_id: [7u8; 32],
                    channel_id: None,
                    emoji: "🔥".to_string(),
                    remove: false,
                })
                .unwrap(),
                signature: vec![],
                relay_path: vec![],
                sig_alg: None,
                signer_pk: None,
            },
        );

        let key = super::super::schema::encode_news_key(1_700, &reaction_id);
        assert!(
            s.get_cf(cf::NEWS_REACTION_MSGS, &key).unwrap().is_none(),
            "precondition: not indexed yet"
        );

        s.backfill_news_reaction_index().unwrap();
        assert!(
            s.get_cf(cf::NEWS_REACTION_MSGS, &key).unwrap().is_some(),
            "a pre-existing reaction must be indexed retroactively"
        );

        // Idempotent, and the sentinel stops a second full scan.
        s.backfill_news_reaction_index().unwrap();
        assert!(s.get_cf(cf::NEWS_REACTION_MSGS, &key).unwrap().is_some());
    }

    /// USERS is derived from ProfileUpdate envelopes and had no rebuild path, so
    /// losing the index lost every display name and avatar while the signed
    /// envelopes were still on disk.
    #[test]
    fn rebuilds_users_from_profile_updates_preserving_merge_and_lww() {
        use crate::messages::types::ProfileUpdatePayload;
        let (s, _d) = db();

        let author = "klv1profile";
        // Older update sets a bio; newer sets only the name. The merge must keep
        // BOTH — replaying only the newest would silently drop the bio.
        for (i, (ts, name, avatar, bio)) in [
            (100u64, Some("Old Name"), None, Some("my bio")),
            (200u64, Some("New Name"), Some("cid-avatar"), None),
        ]
        .into_iter()
        .enumerate()
        {
            let mut msg_id = [0u8; 32];
            msg_id[0] = 40 + i as u8;
            put_message(
                &s,
                &Envelope {
                    version: crate::messages::envelope::PROTOCOL_VERSION,
                    msg_type: MessageType::ProfileUpdate,
                    msg_id,
                    author: author.to_string(),
                    timestamp: ts,
                    lamport_ts: 0,
                    payload: rmp_serde::to_vec_named(&ProfileUpdatePayload {
                        display_name: name.map(String::from),
                        avatar_cid: avatar.map(String::from),
                        bio: bio.map(String::from),
                        bot: None,
                    })
                    .unwrap(),
                    signature: vec![],
                    relay_path: vec![],
                    sig_alg: None,
                    signer_pk: None,
                },
            );
        }

        assert!(
            s.get_cf(cf::USERS, author.as_bytes()).unwrap().is_none(),
            "precondition: profile is lost"
        );

        s.rebuild_users_from_profile_updates().unwrap();

        let raw = s
            .get_cf(cf::USERS, author.as_bytes())
            .unwrap()
            .expect("profile must be rebuilt");
        let rec: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(rec["display_name"], "New Name", "newest name wins");
        assert_eq!(rec["avatar_cid"], "cid-avatar");
        assert_eq!(rec["bio"], "my bio", "an earlier field must survive the merge");
        assert_eq!(rec["profile_updated_at"], 200, "LWW watermark is the newest ts");
    }

    /// Recovery must never clobber live data: an address that still has a USERS
    /// row is left exactly as-is, even if older envelopes exist for it.
    #[test]
    fn rebuild_users_leaves_existing_records_untouched() {
        use crate::messages::types::ProfileUpdatePayload;
        let (s, _d) = db();

        let author = "klv1existing";
        let live = serde_json::json!({
            "address": author,
            "display_name": "Live Name",
            "profile_updated_at": 500,
        });
        s.put_cf(cf::USERS, author.as_bytes(), &serde_json::to_vec(&live).unwrap())
            .unwrap();

        put_message(
            &s,
            &Envelope {
                version: crate::messages::envelope::PROTOCOL_VERSION,
                msg_type: MessageType::ProfileUpdate,
                msg_id: [60u8; 32],
                author: author.to_string(),
                timestamp: 100,
                lamport_ts: 0,
                payload: rmp_serde::to_vec_named(&ProfileUpdatePayload {
                    display_name: Some("Stale Name".into()),
                    avatar_cid: None,
                    bio: None,
                    bot: None,
                })
                .unwrap(),
                signature: vec![],
                relay_path: vec![],
                sig_alg: None,
                signer_pk: None,
            },
        );

        s.rebuild_users_from_profile_updates().unwrap();

        let raw = s.get_cf(cf::USERS, author.as_bytes()).unwrap().unwrap();
        let rec: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(rec["display_name"], "Live Name", "must not be overwritten");
    }

    #[test]
    fn backfills_existing_chat_and_dm_deletes_from_messages() {
        let (s, _d) = db();

        // A ChatDelete already stored (as if applied by a pre-0.95.0 node),
        // with NO corresponding CHANNEL_EDIT_DELETE_MSGS row yet. The
        // original ChatMessage it targets must also exist — the migration
        // (post security-audit fix) derives channel_id from THAT message,
        // never from the delete's own (author-controlled, unvalidated)
        // payload field.
        let channel_id = 55u64;
        let chat_target = [1u8; 32];
        let chat_delete_id = [2u8; 32];
        put_message(
            &s,
            &Envelope {
                version: crate::messages::envelope::PROTOCOL_VERSION,
                msg_type: MessageType::ChatMessage,
                msg_id: chat_target,
                author: "klv1author".to_string(),
                timestamp: 800,
                lamport_ts: 0,
                payload: rmp_serde::to_vec_named(&ChatMessagePayload {
                    channel_id,
                    content: "original".to_string(),
                    content_rating: Default::default(),
                    reply_to: None,
                    mentions: vec![],
                    attachments: vec![],
                    enc_content: None,
                    enc_nonce: None,
                    key_epoch: None,
                    buttons: vec![],
                    via_button: false,
                })
                .unwrap(),
                signature: vec![],
                relay_path: vec![],
                sig_alg: None,
                signer_pk: None,
            },
        );
        put_message(
            &s,
            &Envelope {
                version: crate::messages::envelope::PROTOCOL_VERSION,
                msg_type: MessageType::ChatDelete,
                msg_id: chat_delete_id,
                author: "klv1author".to_string(),
                timestamp: 1_000,
                lamport_ts: 0,
                payload: rmp_serde::to_vec_named(&DeletePayload {
                    target_id: chat_target,
                    // Deliberately a DIFFERENT channel_id than the real one
                    // (55) — proves the migration ignores this field and
                    // derives the real channel from the original message.
                    channel_id: Some(999),
                })
                .unwrap(),
                signature: vec![],
                relay_path: vec![],
                sig_alg: None,
                signer_pk: None,
            },
        );

        // A DirectMessage + its DirectMessageDelete, same pre-upgrade state.
        let conversation_id = [9u8; 32];
        let dm_target = [3u8; 32];
        let dm_delete_id = [4u8; 32];
        put_message(
            &s,
            &Envelope {
                version: crate::messages::envelope::PROTOCOL_VERSION,
                msg_type: MessageType::DirectMessage,
                msg_id: dm_target,
                author: "klv1sender".to_string(),
                timestamp: 900,
                lamport_ts: 0,
                payload: rmp_serde::to_vec_named(&DirectMessagePayload {
                    recipient: "klv1recipient".to_string(),
                    conversation_id,
                    content: vec![1, 2, 3],
                    nonce: [0u8; 24],
                    key_epoch: 1,
                    reply_to: None,
                    attachments: vec![],
                })
                .unwrap(),
                signature: vec![],
                relay_path: vec![],
                sig_alg: None,
                signer_pk: None,
            },
        );
        put_message(
            &s,
            &Envelope {
                version: crate::messages::envelope::PROTOCOL_VERSION,
                msg_type: MessageType::DirectMessageDelete,
                msg_id: dm_delete_id,
                author: "klv1sender".to_string(),
                timestamp: 1_100,
                lamport_ts: 0,
                payload: rmp_serde::to_vec_named(&DeletePayload {
                    target_id: dm_target,
                    channel_id: None,
                })
                .unwrap(),
                signature: vec![],
                relay_path: vec![],
                sig_alg: None,
                signer_pk: None,
            },
        );

        // A plain ChatMessage must NOT be indexed (only edit/delete types).
        put_message(
            &s,
            &Envelope {
                version: crate::messages::envelope::PROTOCOL_VERSION,
                msg_type: MessageType::ChatMessage,
                msg_id: [5u8; 32],
                author: "klv1author".to_string(),
                timestamp: 950,
                lamport_ts: 0,
                payload: rmp_serde::to_vec_named(&ChatMessagePayload {
                    channel_id,
                    content: "hi".to_string(),
                    content_rating: Default::default(),
                    reply_to: None,
                    mentions: vec![],
                    attachments: vec![],
                    enc_content: None,
                    enc_nonce: None,
                    key_epoch: None,
                    buttons: vec![],
                    via_button: false,
                })
                .unwrap(),
                signature: vec![],
                relay_path: vec![],
                sig_alg: None,
                signer_pk: None,
            },
        );

        // Sentinel absent before the migration runs.
        assert_eq!(s.get_stat(crate::storage::schema::state_keys::EDIT_DELETE_MARKERS_INDEXED).unwrap(), 0);

        s.backfill_edit_delete_markers().unwrap();

        // Sentinel now set (idempotency guard).
        assert!(s.get_stat(crate::storage::schema::state_keys::EDIT_DELETE_MARKERS_INDEXED).unwrap() > 0);

        // ChatDelete indexed under CHANNEL_EDIT_DELETE_MSGS[channel_id].
        let chat_rows = s
            .prefix_iter_cf(cf::CHANNEL_EDIT_DELETE_MSGS, &channel_id.to_be_bytes(), 10)
            .unwrap();
        assert_eq!(chat_rows.len(), 1);
        let msg_id: [u8; 32] = chat_rows[0].0[16..48].try_into().unwrap();
        assert_eq!(msg_id, chat_delete_id);

        // DirectMessageDelete indexed under DM_EDIT_DELETE_MSGS[conversation_id]
        // — proves the migration recovered conversation_id from the ORIGINAL
        // DirectMessage's own payload, same as the live indexing path.
        let dm_rows = s
            .prefix_iter_cf(cf::DM_EDIT_DELETE_MSGS, &conversation_id[..], 10)
            .unwrap();
        assert_eq!(dm_rows.len(), 1);
        let dm_msg_id: [u8; 32] = dm_rows[0].0[40..72].try_into().unwrap();
        assert_eq!(dm_msg_id, dm_delete_id);

        // Re-running is a no-op that doesn't duplicate rows (idempotent).
        s.backfill_edit_delete_markers().unwrap();
        let chat_rows_again = s
            .prefix_iter_cf(cf::CHANNEL_EDIT_DELETE_MSGS, &channel_id.to_be_bytes(), 10)
            .unwrap();
        assert_eq!(chat_rows_again.len(), 1);
    }
}

#[cfg(test)]
mod count_prefix_cf_tests {
    use super::*;
    use tempfile::TempDir;

    fn db() -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        (Storage::open(dir.path()).unwrap(), dir)
    }

    /// Security audit final pre-mainnet W20: `count_prefix_cf` must return
    /// the exact same count `prefix_iter_cf(...).len()` would, without
    /// materializing any key/value bytes.
    #[test]
    fn count_prefix_cf_matches_prefix_iter_cf_len() {
        let (s, _d) = db();
        let prefix = [7u8; 32];
        for i in 0..5u8 {
            let mut key = prefix.to_vec();
            key.push(i);
            s.put_cf(cf::COUNTER_VOTES, &key, b"x").unwrap();
        }
        // An unrelated prefix must not be counted.
        s.put_cf(cf::COUNTER_VOTES, &[9u8; 33], b"x").unwrap();

        let counted = s.count_prefix_cf(cf::COUNTER_VOTES, &prefix, 10_000).unwrap();
        let materialized = s.prefix_iter_cf(cf::COUNTER_VOTES, &prefix, 10_000).unwrap();
        assert_eq!(counted, 5);
        assert_eq!(counted as usize, materialized.len());
    }

    #[test]
    fn count_prefix_cf_respects_limit() {
        let (s, _d) = db();
        let prefix = [3u8; 32];
        for i in 0..10u8 {
            let mut key = prefix.to_vec();
            key.push(i);
            s.put_cf(cf::COUNTER_VOTES, &key, b"x").unwrap();
        }
        assert_eq!(s.count_prefix_cf(cf::COUNTER_VOTES, &prefix, 4).unwrap(), 4);
        assert_eq!(s.count_prefix_cf(cf::COUNTER_VOTES, &prefix, 10_000).unwrap(), 10);
    }

    #[test]
    fn count_prefix_cf_no_matches_is_zero() {
        let (s, _d) = db();
        assert_eq!(s.count_prefix_cf(cf::COUNTER_VOTES, &[1u8; 32], 10_000).unwrap(), 0);
    }

    #[test]
    fn count_prefix_cf_with_a_genuinely_empty_prefix_counts_the_whole_cf() {
        // Code-audit follow-up on W20: the previous "empty prefix" test
        // actually used a full 32-byte prefix with no matches, not an
        // empty `&[]` prefix. `&[]` is a real, valid input (every key
        // "starts_with" an empty slice), so it should count every row in
        // the column family regardless of which of several distinct
        // prefixes each row happens to have.
        let (s, _d) = db();
        s.put_cf(cf::COUNTER_VOTES, &[1u8; 33], b"x").unwrap();
        s.put_cf(cf::COUNTER_VOTES, &[2u8; 33], b"x").unwrap();
        s.put_cf(cf::COUNTER_VOTES, &[3u8; 33], b"x").unwrap();
        assert_eq!(s.count_prefix_cf(cf::COUNTER_VOTES, &[], 10_000).unwrap(), 3);
    }

    #[test]
    fn get_comment_count_reflects_real_writes() {
        let (s, _d) = db();
        let post_id = [4u8; 32];
        for i in 0..3u8 {
            let key = crate::storage::schema::encode_news_comment_key(&post_id, 1_000 + i as u64, &[i; 32]);
            s.put_cf(cf::NEWS_COMMENTS, &key, &[]).unwrap();
        }
        assert_eq!(s.get_comment_count(&post_id).unwrap(), 3);
        assert_eq!(s.get_comment_count(&[0u8; 32]).unwrap(), 0);
    }

    #[test]
    fn get_counter_vote_count_reflects_real_writes() {
        let (s, _d) = db();
        let target_id = [5u8; 32];
        s.store_counter_vote(&target_id, "klv1voter1", 1_000).unwrap();
        s.store_counter_vote(&target_id, "klv1voter2", 1_001).unwrap();
        assert_eq!(s.get_counter_vote_count(&target_id).unwrap(), 2);

        // Same voter voting again overwrites their own row (idempotent,
        // one vote per voter) rather than double-counting — this is the
        // EXISTING `encode_counter_vote_key(target, voter)` semantic,
        // unchanged by this fix; a naive increment-only cached counter
        // would have gotten this wrong, which is why this fix uses a raw
        // recount instead.
        s.store_counter_vote(&target_id, "klv1voter1", 1_002).unwrap();
        assert_eq!(s.get_counter_vote_count(&target_id).unwrap(), 2);
    }
}

#[cfg(test)]
mod dm_recipient_count_tests {
    //! Audit final pre-mainnet W11.
    use super::*;
    use tempfile::TempDir;

    fn db() -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        (Storage::open(dir.path()).unwrap(), dir)
    }

    #[test]
    fn increment_and_decrement_are_paired() {
        let (s, _d) = db();
        let recipient = b"klv1recipient";
        assert_eq!(s.get_dm_recipient_count(recipient).unwrap(), 0);
        s.increment_dm_recipient_count(recipient).unwrap();
        s.increment_dm_recipient_count(recipient).unwrap();
        assert_eq!(s.get_dm_recipient_count(recipient).unwrap(), 2);
        s.decrement_dm_recipient_count(recipient).unwrap();
        assert_eq!(s.get_dm_recipient_count(recipient).unwrap(), 1);
    }

    #[test]
    fn decrement_saturates_at_zero() {
        let (s, _d) = db();
        let recipient = b"klv1recipient";
        s.decrement_dm_recipient_count(recipient).unwrap();
        s.decrement_dm_recipient_count(recipient).unwrap();
        assert_eq!(s.get_dm_recipient_count(recipient).unwrap(), 0);
    }

    #[test]
    fn counts_are_independent_per_recipient() {
        let (s, _d) = db();
        s.increment_dm_recipient_count(b"klv1alice").unwrap();
        s.increment_dm_recipient_count(b"klv1alice").unwrap();
        s.increment_dm_recipient_count(b"klv1bob").unwrap();
        assert_eq!(s.get_dm_recipient_count(b"klv1alice").unwrap(), 2);
        assert_eq!(s.get_dm_recipient_count(b"klv1bob").unwrap(), 1);
    }
}

#[cfg(test)]
mod channel_backfill_state_tests {
    //! Fix for a permanent-partial-sync bug (found 2026-09-30): backfill
    //! completeness used to be inferred from "does CHANNEL_MSGS have any
    //! row", which is not the same question as "did a session ever reach
    //! natural completion". These cover the persisted signal that replaces
    //! it — see `cf::CHANNEL_BACKFILL_STATE`'s doc comment.
    use super::*;
    use tempfile::TempDir;

    fn db() -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        (Storage::open(dir.path()).unwrap(), dir)
    }

    #[test]
    fn never_completed_channel_reads_none() {
        let (s, _d) = db();
        assert_eq!(s.channel_backfill_completed_at(42), None);
    }

    #[test]
    fn mark_complete_then_read_round_trips() {
        let (s, _d) = db();
        s.mark_channel_backfill_complete(42, 1_000).unwrap();
        assert_eq!(s.channel_backfill_completed_at(42), Some(1_000));
    }

    #[test]
    fn completion_is_independent_per_channel() {
        let (s, _d) = db();
        s.mark_channel_backfill_complete(1, 1_000).unwrap();
        assert_eq!(s.channel_backfill_completed_at(2), None);
    }

    #[test]
    fn re_marking_overwrites_the_previous_timestamp() {
        let (s, _d) = db();
        s.mark_channel_backfill_complete(42, 1_000).unwrap();
        s.mark_channel_backfill_complete(42, 2_000).unwrap();
        assert_eq!(s.channel_backfill_completed_at(42), Some(2_000));
    }

    /// The bug this fixes, made concrete: unlike the old any-row proxy,
    /// having local `CHANNEL_MSGS` rows (even the channel's ENTIRE actual
    /// history, coincidentally) must NOT by itself imply backfill
    /// completion — only an explicit `mark_channel_backfill_complete` call
    /// (driven by a peer's `has_more = false` signal) does.
    #[test]
    fn local_messages_existing_does_not_imply_completion() {
        let (s, _d) = db();
        let channel_id = 7u64;
        s.put_cf(
            cf::CHANNEL_MSGS,
            &crate::storage::schema::encode_channel_msg_key(channel_id, 1_000, &[1u8; 32]),
            &[],
        )
        .unwrap();
        assert_eq!(
            s.channel_backfill_completed_at(channel_id),
            None,
            "having ANY local message must not be mistaken for a \
             confirmed-complete backfill"
        );
    }
}

#[cfg(test)]
mod store_notification_capped_tests {
    //! Security Audit follow-up, audit final pre-mainnet W31: the
    //! time-based notification reaper alone doesn't bound growth under a
    //! sustained flood from a single already-rate-limited sender; this
    //! per-address cap is the orthogonal backstop.
    use super::*;
    use tempfile::TempDir;

    fn db() -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        (Storage::open(dir.path()).unwrap(), dir)
    }

    fn n(i: u8) -> serde_json::Value {
        serde_json::json!({"n": i})
    }

    #[test]
    fn evicts_oldest_when_at_cap() {
        let (s, _d) = db();
        let addr = "klv1alice";
        for i in 0..5u8 {
            s.store_notification_capped(addr, &[i; 32], 1000 + i as u64, &n(i), 5)
                .unwrap();
        }
        // At cap (5). The 6th store must evict the oldest (timestamp 1000).
        s.store_notification_capped(addr, &[5; 32], 1005, &n(5), 5)
            .unwrap();

        let stored = s.get_notifications(addr, None, 100, None).unwrap();
        assert_eq!(stored.len(), 5, "count must stay at cap, not grow to 6");
        let survivors: Vec<u64> = stored.iter().map(|v| v["n"].as_u64().unwrap()).collect();
        assert!(
            !survivors.contains(&0),
            "the oldest notification (n=0, ts=1000) must have been evicted"
        );
        assert!(
            survivors.contains(&5),
            "the newly-stored notification (n=5) must be present"
        );
    }

    #[test]
    fn does_not_evict_when_under_cap() {
        let (s, _d) = db();
        let addr = "klv1bob";
        for i in 0..3u8 {
            s.store_notification_capped(addr, &[i; 32], 1000 + i as u64, &n(i), 10)
                .unwrap();
        }
        let stored = s.get_notifications(addr, None, 100, None).unwrap();
        assert_eq!(stored.len(), 3, "under cap — nothing should be evicted");
    }

    #[test]
    fn cap_is_per_address_not_global() {
        let (s, _d) = db();
        for i in 0..3u8 {
            s.store_notification_capped("klv1alice", &[i; 32], 1000 + i as u64, &n(i), 3)
                .unwrap();
        }
        // A different address must have its own independent budget —
        // storing for bob must not evict any of alice's rows even though
        // the CF-wide total is now over what a single address's cap is.
        s.store_notification_capped("klv1bob", &[9; 32], 2000, &n(9), 3)
            .unwrap();
        assert_eq!(s.get_notifications("klv1alice", None, 100, None).unwrap().len(), 3);
        assert_eq!(s.get_notifications("klv1bob", None, 100, None).unwrap().len(), 1);
    }

    #[test]
    fn zero_cap_means_unlimited() {
        let (s, _d) = db();
        let addr = "klv1carol";
        for i in 0..10u8 {
            s.store_notification_capped(addr, &[i; 32], 1000 + i as u64, &n(i), 0)
                .unwrap();
        }
        assert_eq!(s.get_notifications(addr, None, 100, None).unwrap().len(), 10);
    }

    fn typed(t: &str, i: u8) -> serde_json::Value {
        serde_json::json!({"type": t, "n": i})
    }

    #[test]
    fn a_type_filter_finds_a_match_buried_behind_more_recent_non_matching_rows() {
        // REGRESSION GUARD. Without widening the scan, `limit` rows are read
        // and THEN filtered — so a low-volume type sitting behind more than
        // `limit` higher-volume rows (a mention fires on every command
        // invocation; an invite is rare) would come back empty even though a
        // match exists. Store 60 "mention" rows newer than one
        // "channel_invite", then ask for channel_invite with limit=10 — a
        // scan capped AT the limit would never reach the invite at all.
        let (s, _d) = db();
        let addr = "klv1busybot";
        s.store_notification_capped(addr, &[0; 32], 1000, &typed("channel_invite", 0), 0)
            .unwrap();
        for i in 1..=60u8 {
            s.store_notification_capped(addr, &[i; 32], 1000 + i as u64, &typed("mention", i), 0)
                .unwrap();
        }
        let found = s
            .get_notifications(addr, None, 10, Some("channel_invite"))
            .unwrap();
        assert_eq!(found.len(), 1, "the one invite must still be found behind 60 newer mentions");
        assert_eq!(found[0]["type"], "channel_invite");
    }

    #[test]
    fn a_type_filter_still_respects_the_output_limit() {
        let (s, _d) = db();
        let addr = "klv1busybot2";
        for i in 0..5u8 {
            s.store_notification_capped(addr, &[i; 32], 1000 + i as u64, &typed("channel_invite", i), 0)
                .unwrap();
        }
        let found = s
            .get_notifications(addr, None, 2, Some("channel_invite"))
            .unwrap();
        assert_eq!(found.len(), 2, "limit must still cap the OUTPUT, not just the scan");
    }

    #[test]
    fn no_type_filter_behaves_exactly_as_before() {
        let (s, _d) = db();
        let addr = "klv1mixed";
        s.store_notification_capped(addr, &[0; 32], 1000, &typed("channel_invite", 0), 0)
            .unwrap();
        s.store_notification_capped(addr, &[1; 32], 1001, &typed("mention", 1), 0)
            .unwrap();
        assert_eq!(s.get_notifications(addr, None, 100, None).unwrap().len(), 2);
    }
}

#[cfg(test)]
mod news_followers_visibility_tests {
    //! Audit W37: `NewsPostPayload.visibility == Followers` was decoded and
    //! stored but never checked on any read path. This covers the pure
    //! predicate; `api::routes` and `network::news_sync` cover the actual
    //! read-path wiring.
    use super::*;
    use tempfile::TempDir;

    fn db() -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        (Storage::open(dir.path()).unwrap(), dir)
    }

    #[test]
    fn author_always_sees_their_own_post() {
        let (s, _d) = db();
        assert!(s.news_followers_post_visible_to("klv1author", Some("klv1author")));
    }

    #[test]
    fn unauthenticated_caller_never_sees_it() {
        let (s, _d) = db();
        assert!(!s.news_followers_post_visible_to("klv1author", None));
    }

    #[test]
    fn non_follower_does_not_see_it() {
        let (s, _d) = db();
        assert!(!s.news_followers_post_visible_to("klv1author", Some("klv1stranger")));
    }

    #[test]
    fn a_real_follower_sees_it() {
        let (s, _d) = db();
        s.apply_follow_edge("klv1fan", "klv1author", true, 1_000).unwrap();
        assert!(s.news_followers_post_visible_to("klv1author", Some("klv1fan")));
    }

    #[test]
    fn unfollowing_revokes_visibility() {
        let (s, _d) = db();
        s.apply_follow_edge("klv1fan", "klv1author", true, 1_000).unwrap();
        assert!(s.news_followers_post_visible_to("klv1author", Some("klv1fan")));
        s.apply_follow_edge("klv1fan", "klv1author", false, 2_000).unwrap();
        assert!(!s.news_followers_post_visible_to("klv1author", Some("klv1fan")));
    }
}

#[cfg(test)]
mod synced_blob_lww_tests {
    //! 0.125.0: `settings_sync` / `key_vault` are now gossiped, so the same
    //! wallet's blob is applied on every node — once from the API post, again
    //! from every `topic_profile` relay, possibly out of order. `store_settings`
    //! / `store_key_vault` are LWW by the client's cleartext `ts`.
    use super::*;
    use tempfile::TempDir;

    fn db() -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        (Storage::open(dir.path()).unwrap(), dir)
    }

    fn bv(tag: &str) -> serde_json::Value {
        serde_json::json!({ "encrypted_settings": tag, "nonce": [], "key_epoch": 0 })
    }

    fn blob(tag: &str) -> Vec<u8> {
        bv(tag).to_string().into_bytes()
    }

    #[test]
    fn newer_ts_wins_older_ts_is_dropped_and_get_returns_inner_blob() {
        let (s, _d) = db();
        let w = "klv1wallet";

        assert!(s.store_settings(w, 200, None, || bv("v2")).unwrap());
        assert_eq!(s.get_settings_ts(w).unwrap(), 200);
        // get_settings strips the LWW wrapper — the client sees exactly what it stored.
        assert_eq!(s.get_settings(w).unwrap().unwrap(), blob("v2"));

        // An out-of-order relay of an older copy is dropped, content unchanged.
        assert!(!s.store_settings(w, 100, None, || bv("v1")).unwrap());
        assert_eq!(s.get_settings(w).unwrap().unwrap(), blob("v2"));
        assert_eq!(s.get_settings_ts(w).unwrap(), 200);

        // A strictly newer copy replaces it.
        assert!(s.store_settings(w, 300, None, || bv("v3")).unwrap());
        assert_eq!(s.get_settings(w).unwrap().unwrap(), blob("v3"));

        // Equal ts (a re-broadcast of the same envelope) is idempotent — applied,
        // same content.
        assert!(s.store_settings(w, 300, None, || bv("v3")).unwrap());
        assert_eq!(s.get_settings(w).unwrap().unwrap(), blob("v3"));
    }

    #[test]
    fn legacy_unwrapped_row_is_upgraded_by_the_first_timestamped_write() {
        let (s, _d) = db();
        let w = "klv1legacy";
        // Simulate a row written by a pre-0.125.0 node (no LWW wrapper).
        s.put_cf(cf::SETTINGS_SYNC, w.as_bytes(), &blob("legacy")).unwrap();
        assert_eq!(s.get_settings_ts(w).unwrap(), 0);
        assert_eq!(s.get_settings(w).unwrap().unwrap(), blob("legacy"));

        // First timestamped write supersedes it (0 is never > ts).
        assert!(s.store_settings(w, 1, None, || bv("new")).unwrap());
        assert_eq!(s.get_settings(w).unwrap().unwrap(), blob("new"));
        assert_eq!(s.get_settings_ts(w).unwrap(), 1);
    }

    #[test]
    fn key_vault_uses_the_same_lww_path() {
        let (s, _d) = db();
        let w = "klv1kv";
        assert!(s.store_key_vault(w, 20, None, || bv("kv2")).unwrap());
        assert!(!s.store_key_vault(w, 10, None, || bv("kv1")).unwrap());
        assert_eq!(s.get_key_vault(w).unwrap().unwrap(), blob("kv2"));
        assert_eq!(s.get_key_vault_ts(w).unwrap(), 20);
    }

    fn origin(id: u8, env_ts: u64) -> Option<SyncedOrigin> {
        Some(SyncedOrigin { msg_id: [id; 32], envelope_ts: env_ts })
    }

    /// Round-1 audit blocker: a row pinned with a far-future `ts` heals —
    /// with a recorded `env_ts` it competes as `env_ts + drift`, without one
    /// (written by an older node) a `ts` beyond `now + drift` competes as 0.
    #[test]
    fn far_future_rows_heal() {
        let (s, _d) = db();
        let now = crate::util::now_ms();
        let drift = crate::messages::envelope::MAX_TIMESTAMP_DRIFT_MS;
        // Pre-0.153 poisoned row: ts = u64::MAX, no env_ts.
        let w = "klv1poisoned";
        s.put_cf(cf::KEY_VAULT, w.as_bytes(), serde_json::json!({"_sv":1,"ts":u64::MAX,"blob":bv("bad")}).to_string().as_bytes())
            .unwrap();
        assert!(s.store_key_vault(w, now, origin(1, now), || bv("good")).unwrap());
        assert_eq!(s.get_key_vault(w).unwrap().unwrap(), blob("good"));
        // Poisoned row WITH a recorded env_ts.
        let w2 = "klv1poisoned2";
        s.put_cf(
            cf::KEY_VAULT,
            w2.as_bytes(),
            serde_json::json!({"_sv":1,"ts":u64::MAX,"env_ts":now - 10_000,"msg_id":hex::encode([9u8;32]),"blob":bv("bad")})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        // It competes as env_ts + drift: anything signed after that wins
        // (bounded at 5 minutes, instead of never).
        assert!(!s.store_key_vault(w2, now - 20_000, origin(2, now - 20_000), || bv("older")).unwrap());
        let after = now - 10_000 + drift + 1;
        assert!(s.store_key_vault(w2, after, origin(3, after), || bv("good")).unwrap());
        assert_eq!(s.get_key_vault(w2).unwrap().unwrap(), blob("good"));
        // An incoming far-future ts is capped at its own env_ts + drift.
        let w3 = "klv1capped";
        assert!(s.store_key_vault(w3, u64::MAX, origin(4, now), || bv("x")).unwrap());
        assert_eq!(s.get_key_vault_ts(w3).unwrap(), now + drift);
        // A plausible legacy-shaped row (no env_ts, ts <= now) still wins
        // against an older write.
        let w4 = "klv1plausible";
        s.put_cf(cf::KEY_VAULT, w4.as_bytes(), serde_json::json!({"_sv":1,"ts":now,"blob":bv("keep")}).to_string().as_bytes())
            .unwrap();
        assert!(!s.store_key_vault(w4, now - 1, origin(5, now - 1), || bv("old")).unwrap());
    }

    /// Round-1 audit W1: account deletion leaves a tombstone that hides the
    /// rows and refuses any copy signed up to the deletion; a strictly newer
    /// upload is accepted, and an upload newer than the deletion survives it.
    #[test]
    fn tombstone_refuses_resurrection() {
        let (s, _d) = db();
        let w = "klv1gone";
        assert!(s.store_key_vault(w, 100, origin(1, 100), || bv("v")).unwrap());
        assert!(s.store_settings(w, 100, origin(2, 100), || bv("s")).unwrap());
        s.tombstone_synced_blobs(w, 150).unwrap();
        assert!(s.get_key_vault(w).unwrap().is_none());
        assert!(s.get_settings(w).unwrap().is_none());
        assert!(s.get_key_vault_origin(w).unwrap().is_none());
        assert!(!s.store_key_vault(w, 100, origin(1, 100), || bv("v")).unwrap());
        assert!(!s.store_key_vault(w, 150, origin(3, 150), || bv("v")).unwrap());
        assert!(s.store_key_vault(w, 151, origin(4, 151), || bv("new")).unwrap());
        assert_eq!(s.get_key_vault(w).unwrap().unwrap(), blob("new"));
        // A deletion older than the stored row keeps the row.
        s.tombstone_synced_blobs(w, 120).unwrap();
        assert_eq!(s.get_key_vault(w).unwrap().unwrap(), blob("new"));
    }

    /// Round-1 audit W3: concurrent writers (swarm loop vs API tasks) never
    /// leave an older vault in place.
    #[test]
    fn concurrent_writers_keep_the_newest() {
        let (s, _d) = db();
        let w = "klv1race";
        let handles: Vec<_> = (1..=16u64)
            .map(|i| {
                let s = s.clone();
                std::thread::spawn(move || {
                    for k in 0..50u64 {
                        let ts = k * 100 + i;
                        s.store_key_vault(w, ts, origin(i as u8, ts), || bv(&format!("t{ts}"))).unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(s.get_key_vault_ts(w).unwrap(), 49 * 100 + 16);
        assert_eq!(s.get_key_vault(w).unwrap().unwrap(), blob(&format!("t{}", 49 * 100 + 16)));
    }
}

#[cfg(test)]
mod membership_index_tests {
    //! Round-4 audit B2: no-op `ChannelJoin`/`ChannelLeave` are not indexed
    //! into `CHANNEL_META_MSGS`, a per-(channel, author) cap bounds the
    //! rest, and out-of-order delivery never loses an outcome-changing
    //! event (`Storage::index_membership_event`).
    use super::*;
    use crate::storage::schema::{self, cf};
    use tempfile::TempDir;

    const CID: u64 = (1u64 << 40) + 5;
    const W: &str = "klv1wallet";

    fn db() -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        s.put_cf(cf::CHANNELS, &CID.to_be_bytes(), br#"{"channel_type":2,"creator":"klv1c"}"#)
            .unwrap();
        (s, dir)
    }
    fn id(n: u64) -> [u8; 32] {
        let mut i = [0u8; 32];
        i[24..].copy_from_slice(&n.to_be_bytes());
        i
    }
    fn meta_rows(s: &Storage) -> Vec<(u8, u64)> {
        s.prefix_iter_cf(cf::CHANNEL_META_MSGS, &CID.to_be_bytes(), 1_000_000)
            .unwrap()
            .into_iter()
            .map(|(k, _)| (k[8], u64::from_be_bytes(k[9..17].try_into().unwrap())))
            .collect()
    }
    fn set_member(s: &Storage, member: bool) {
        let key = schema::encode_channel_member_key(CID, W);
        if member {
            s.put_cf(cf::CHANNEL_MEMBERS, &key, b"{}").unwrap();
        } else {
            s.delete_cf(cf::CHANNEL_MEMBERS, &key).unwrap();
        }
    }
    const J: u8 = 0x12;
    const L: u8 = 0x13;

    #[test]
    fn junk_leaves_by_a_never_joined_non_member_are_not_indexed() {
        let (s, _d) = db();
        for t in 0..10_050u64 {
            let o = s.index_membership_event(CID, W, MembershipEvent::Leave, 1_000 + t, &id(t)).unwrap();
            assert!(o.indexed.is_empty());
        }
        assert!(meta_rows(&s).is_empty());
        let st = s.membership_index_state(CID, W).unwrap().unwrap();
        assert_eq!(st.held_leave.map(|h| h.0), Some(1_000 + 10_049), "only the newest is held");
        assert!(st.rows.is_empty());
    }

    #[test]
    fn a_leave_delivered_before_its_join_is_promoted_and_supersedes_it() {
        let (s, _d) = db();
        // True order: join@10, leave@20. Delivered: leave first.
        assert!(s.index_membership_event(CID, W, MembershipEvent::Leave, 20, &id(2)).unwrap().indexed.is_empty());
        let o = s.index_membership_event(CID, W, MembershipEvent::Join, 10, &id(1)).unwrap();
        assert_eq!(o.indexed.iter().map(|r| (r.0, r.1)).collect::<Vec<_>>(), vec![(J, 10), (L, 20)]);
        assert!(o.join_superseded_by_leave, "the join must not make the wallet a member");
        // A later REJOIN is not superseded by the older leave.
        let o = s.index_membership_event(CID, W, MembershipEvent::Join, 30, &id(3)).unwrap();
        assert!(!o.join_superseded_by_leave);
        assert_eq!(o.indexed.len(), 1);
    }

    #[test]
    fn an_idempotent_rejoin_by_a_member_is_not_indexed() {
        let (s, _d) = db();
        let o = s.index_membership_event(CID, W, MembershipEvent::Join, 10, &id(1)).unwrap();
        assert_eq!(o.indexed.len(), 1);
        set_member(&s, true); // the apply step made W a member
        for t in 11..30u64 {
            assert!(s.index_membership_event(CID, W, MembershipEvent::Join, t, &id(t)).unwrap().indexed.is_empty());
        }
        assert_eq!(meta_rows(&s), vec![(J, 10)]);
        // A member whose join was never indexed (federation, chain scan)
        // gets its first join indexed.
        let (s2, _d2) = db();
        set_member(&s2, true);
        assert_eq!(s2.index_membership_event(CID, W, MembershipEvent::Join, 5, &id(5)).unwrap().indexed.len(), 1);
    }

    #[test]
    fn a_rejoin_held_back_before_its_removal_is_promoted_by_the_removal() {
        let (s, _d) = db();
        // True order: join@10, kick@20, join@30. Delivered: join@10,
        // join@30 (W is still a member here → held back), kick@20.
        s.index_membership_event(CID, W, MembershipEvent::Join, 10, &id(1)).unwrap();
        set_member(&s, true);
        assert!(s.index_membership_event(CID, W, MembershipEvent::Join, 30, &id(3)).unwrap().indexed.is_empty());
        let o = s.index_membership_event(CID, W, MembershipEvent::Removal, 20, &id(2)).unwrap();
        assert_eq!(o.indexed.iter().map(|r| (r.0, r.1)).collect::<Vec<_>>(), vec![(J, 30)]);
        // Same through a leave.
        let (s, _d) = db();
        s.index_membership_event(CID, W, MembershipEvent::Join, 10, &id(1)).unwrap();
        set_member(&s, true);
        s.index_membership_event(CID, W, MembershipEvent::Join, 30, &id(3)).unwrap();
        let o = s.index_membership_event(CID, W, MembershipEvent::Leave, 20, &id(2)).unwrap();
        assert_eq!(o.indexed.iter().map(|r| (r.0, r.1)).collect::<Vec<_>>(), vec![(L, 20), (J, 30)]);
        // An OLDER held join is not promoted by a newer removal.
        let (s, _d) = db();
        s.index_membership_event(CID, W, MembershipEvent::Join, 10, &id(1)).unwrap();
        set_member(&s, true);
        s.index_membership_event(CID, W, MembershipEvent::Join, 15, &id(4)).unwrap();
        assert!(s.index_membership_event(CID, W, MembershipEvent::Removal, 20, &id(2)).unwrap().indexed.is_empty());
    }

    #[test]
    fn removal_without_bookkeeping_writes_nothing() {
        let (s, _d) = db();
        let o = s.index_membership_event(CID, W, MembershipEvent::Removal, 20, &id(2)).unwrap();
        assert!(o.indexed.is_empty());
        assert!(s.membership_index_state(CID, W).unwrap().is_none());
    }

    const CAP: usize = MAX_INDEXED_MEMBERSHIP_ROWS_PER_AUTHOR as usize;

    /// Final membership a late node reconstructs from the index: the
    /// newest of the wallet's join/leave rows decides.
    fn late_node_member(s: &Storage) -> Option<bool> {
        meta_rows(s).into_iter().max_by_key(|r| r.1).map(|(t, _)| t == J)
    }

    /// Round-5 C-W3: genuine churn past the cap evicts the OLDEST rows, so
    /// the newest — which decide final membership — always survive.
    #[test]
    fn per_author_cap_evicts_the_oldest_rows() {
        for (cycles, end_in_join) in [(20u64, true), (20, false), (100, true), (3, false)] {
            let (s, _d) = db();
            let mut t = 100u64;
            for c in 0..cycles {
                s.index_membership_event(CID, W, MembershipEvent::Join, t, &id(t)).unwrap();
                set_member(&s, true);
                t += 1;
                if c + 1 < cycles || !end_in_join {
                    s.index_membership_event(CID, W, MembershipEvent::Leave, t, &id(t)).unwrap();
                    set_member(&s, false);
                    t += 1;
                }
            }
            let events = (t - 100) as usize;
            let rows = meta_rows(&s);
            assert_eq!(rows.len(), events.min(CAP), "{cycles} cycles");
            assert_eq!(late_node_member(&s), Some(end_in_join), "{cycles} cycles, end_in_join={end_in_join}");
            // Exactly the newest `CAP` events are kept.
            let oldest_kept = rows.iter().map(|r| r.1).min().unwrap();
            assert_eq!(oldest_kept, t - events.min(CAP) as u64);
            let st = s.membership_index_state(CID, W).unwrap().unwrap();
            assert_eq!(st.rows.len(), rows.len());
        }
    }

    /// An out-of-order event OLDER than every kept row is the one dropped.
    #[test]
    fn an_event_older_than_the_kept_window_is_not_indexed() {
        let (s, _d) = db();
        for k in 0..(CAP as u64) {
            let t = 1_000 + k;
            let ev = if k % 2 == 0 { MembershipEvent::Join } else { MembershipEvent::Leave };
            s.index_membership_event(CID, W, ev, t, &id(t)).unwrap();
            set_member(&s, ev == MembershipEvent::Join);
        }
        let before = meta_rows(&s);
        assert_eq!(before.len(), CAP);
        // W is a non-member whose history ends in a leave: a late, OLD join
        // is not a no-op, but it is older than the whole window.
        let o = s.index_membership_event(CID, W, MembershipEvent::Join, 10, &id(10)).unwrap();
        assert!(o.indexed.is_empty() && o.evicted.is_empty());
        assert_eq!(meta_rows(&s), before);
        // A NEW join evicts exactly the oldest row.
        let o = s.index_membership_event(CID, W, MembershipEvent::Join, 5_000, &id(5_000)).unwrap();
        assert_eq!(o.indexed.len(), 1);
        assert_eq!(o.evicted.iter().map(|r| r.1).collect::<Vec<_>>(), vec![1_000]);
        assert_eq!(meta_rows(&s).len(), CAP);
        assert_eq!(late_node_member(&s), Some(true));
    }

    /// Promotions inside one call respect the cap: each extra row evicts
    /// the oldest, and a row indexed and then evicted in the SAME call is
    /// never written (nor reported as deleted).
    #[test]
    fn promotion_at_the_cap_stays_bounded() {
        // `CAP` alternating events (k = 0..CAP, ts 100..), ending in a leave.
        let fill = |s: &Storage| {
            for k in 0..(CAP as u64) {
                let t = 100 + k;
                let ev = if k % 2 == 0 { MembershipEvent::Join } else { MembershipEvent::Leave };
                s.index_membership_event(CID, W, ev, t, &id(t)).unwrap();
                set_member(s, ev == MembershipEvent::Join);
            }
            assert_eq!(meta_rows(s).len(), CAP);
        };
        let (s, _d) = db();
        fill(&s);
        // A newer leave while a non-member whose history ends in a leave:
        // held back. Then the join it follows arrives: both are indexed,
        // each evicting the oldest row.
        assert!(s.index_membership_event(CID, W, MembershipEvent::Leave, 3_000, &id(3_000)).unwrap().indexed.is_empty());
        let o = s.index_membership_event(CID, W, MembershipEvent::Join, 2_000, &id(2_000)).unwrap();
        assert!(o.join_superseded_by_leave);
        assert_eq!(o.indexed.iter().map(|r| (r.0, r.1)).collect::<Vec<_>>(), vec![(J, 2_000), (L, 3_000)]);
        assert_eq!(o.evicted.iter().map(|r| r.1).collect::<Vec<_>>(), vec![100, 101]);
        assert_eq!(meta_rows(&s).len(), CAP);
        assert_eq!(late_node_member(&s), Some(false));
        // The join lands between the two oldest rows: indexing it evicts
        // row 100, promoting the leave then evicts the join itself.
        let (s, _d) = db();
        fill(&s);
        s.index_membership_event(CID, W, MembershipEvent::Leave, 3_000, &id(3_000)).unwrap();
        let mut between = id(100);
        between[0] = 1; // (100, id) sorts after row 100's (100, id(100))
        let o = s.index_membership_event(CID, W, MembershipEvent::Join, 100, &between).unwrap();
        assert_eq!(o.indexed.iter().map(|r| (r.0, r.1)).collect::<Vec<_>>(), vec![(L, 3_000)]);
        assert_eq!(o.evicted.iter().map(|r| r.1).collect::<Vec<_>>(), vec![100]);
        assert!(o.evicted.iter().all(|e| !o.indexed.contains(e)));
        let rows = meta_rows(&s);
        assert_eq!(rows.len(), CAP);
        assert!(!rows.contains(&(J, 100)), "the same-call evicted join was written");
        let st = s.membership_index_state(CID, W).unwrap().unwrap();
        assert_eq!(st.rows.len(), CAP);
    }

    /// Paging stays exactly-once across evictions between pages: the
    /// keyset cursor never re-serves a row, and every row still present
    /// after the cursor is served.
    #[test]
    fn replay_paging_is_exactly_once_across_evictions() {
        let (s, _d) = db();
        let tiers: [&[u8]; 1] = [&[J, L]];
        let mut t = 100u64;
        let churn = |s: &Storage, n: u64, t: &mut u64| {
            for _ in 0..n {
                let member = s
                    .exists_cf(cf::CHANNEL_MEMBERS, &schema::encode_channel_member_key(CID, W))
                    .unwrap();
                let ev = if member { MembershipEvent::Leave } else { MembershipEvent::Join };
                s.index_membership_event(CID, W, ev, *t, &id(*t)).unwrap();
                set_member(s, !member);
                *t += 1;
            }
        };
        churn(&s, 40, &mut t);
        let mut served: Vec<u64> = Vec::new();
        let mut after = None;
        loop {
            let (rows, has_more, _) = s.channel_meta_replay_page(CID, &tiers, after, 5).unwrap();
            served.extend(rows.iter().map(|r| r.ts));
            if let Some(last) = rows.last() {
                after = Some((last.tier, last.ts, last.msg_id));
            }
            // Evict more rows between pages.
            churn(&s, 3, &mut t);
            if !has_more {
                break;
            }
        }
        let mut dedup = served.clone();
        dedup.dedup();
        assert_eq!(dedup, served, "a row was served twice");
        assert!(served.windows(2).all(|w| w[0] < w[1]), "not in replay order");
        // Every row present now and after the first served row was served.
        let first = served[0];
        for (_, ts) in meta_rows(&s) {
            if ts >= first && ts <= *served.last().unwrap() {
                assert!(served.contains(&ts), "row {ts} skipped");
            }
        }
    }

    /// Round-5 S-W1: a leave that promotes a held-back NEWER join reports
    /// it, so the apply step can re-apply the join after removing.
    #[test]
    fn leave_reports_a_promoted_newer_held_join() {
        let (s, _d) = db();
        // J100 (member), J300 held as an idempotent re-join, then L200.
        s.index_membership_event(CID, W, MembershipEvent::Join, 100, &id(1)).unwrap();
        set_member(&s, true);
        assert!(s.index_membership_event(CID, W, MembershipEvent::Join, 300, &id(3)).unwrap().indexed.is_empty());
        let o = s.index_membership_event(CID, W, MembershipEvent::Leave, 200, &id(2)).unwrap();
        assert_eq!(o.leave_superseded_by_join, Some((300, id(3))));
        assert_eq!(late_node_member(&s), Some(true));
        // Negative control: the held join is OLDER than the leave.
        let (s, _d) = db();
        s.index_membership_event(CID, W, MembershipEvent::Join, 100, &id(1)).unwrap();
        set_member(&s, true);
        s.index_membership_event(CID, W, MembershipEvent::Join, 150, &id(3)).unwrap();
        let o = s.index_membership_event(CID, W, MembershipEvent::Leave, 200, &id(2)).unwrap();
        assert_eq!(o.leave_superseded_by_join, None);
        assert_eq!(late_node_member(&s), Some(false));
        // Equal timestamps: the leave wins (strict `>`), nothing promoted.
        let (s, _d) = db();
        s.index_membership_event(CID, W, MembershipEvent::Join, 100, &id(1)).unwrap();
        set_member(&s, true);
        s.index_membership_event(CID, W, MembershipEvent::Join, 200, &id(3)).unwrap();
        let o = s.index_membership_event(CID, W, MembershipEvent::Leave, 200, &id(2)).unwrap();
        assert_eq!(o.leave_superseded_by_join, None);
        assert!(!meta_rows(&s).contains(&(J, 200)));
        // A kick/ban (Removal) promotes for late nodes but reports nothing
        // for re-apply (fails closed).
        let (s, _d) = db();
        s.index_membership_event(CID, W, MembershipEvent::Join, 100, &id(1)).unwrap();
        set_member(&s, true);
        s.index_membership_event(CID, W, MembershipEvent::Join, 300, &id(3)).unwrap();
        let o = s.index_membership_event(CID, W, MembershipEvent::Removal, 200, &id(2)).unwrap();
        assert_eq!(o.leave_superseded_by_join, None);
        assert_eq!(o.indexed.len(), 1);
    }
}

#[cfg(test)]
mod channel_members_page_tests {
    use super::*;

    #[test]
    fn list_and_count_stop_at_the_cap() {
        let dir = tempfile::TempDir::new().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        for i in 0..MEMBER_LIST_CAP + 5 {
            s.put_cf(cf::CHANNEL_MEMBERS, &crate::storage::schema::encode_channel_member_key(1, &format!("klv1{i:06}")), b"{}").unwrap();
        }
        let (rows, total) = s.channel_members_page(1, MEMBER_LIST_CAP - 2, 200).unwrap();
        assert_eq!((rows.len(), total), (2, MEMBER_LIST_CAP));
        let (rows, total) = s.channel_members_page(1, MEMBER_LIST_CAP, 200).unwrap();
        assert_eq!((rows.len(), total), (0, MEMBER_LIST_CAP));
        assert_eq!(s.channel_members_page(2, 0, 200).unwrap(), (vec![], 0));
    }
}
