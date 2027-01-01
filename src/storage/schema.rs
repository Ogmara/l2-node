//! Column family definitions and key encoding for RocksDB.
//!
//! Each column family is a separate key-value namespace (spec 3.5).

/// Column family names for RocksDB (spec 3.5).
pub mod cf {
    /// msg_id → Envelope (serialized MessagePack)
    pub const MESSAGES: &str = "messages";
    /// (channel_id, lamport_ts, msg_id) → () — ordered channel message index
    pub const CHANNEL_MSGS: &str = "channel_msgs";
    /// (conversation_id, timestamp, msg_id) → () — DM index per conversation
    pub const DM_MESSAGES: &str = "dm_messages";
    /// (user_address, last_activity_ts, conversation_id) → () — user's DM list
    pub const DM_CONVERSATIONS: &str = "dm_conversations";
    /// wallet_address → (first_seen_ms:8 BE, last_active_ms:8 BE) — wallets this
    /// node is "home" for. The node persistently subscribes to each one's DM
    /// gossip topic (`/ogmara/<net>/v1/dm/<wallet>`) at startup + first-seen so
    /// it receives that user's cross-node DMs even when they are OFFLINE, then
    /// serves them on reconnect (offline store-and-forward, l2-node 0.69.0+).
    /// NODE-LOCAL membership, NOT network state → intentionally excluded from the
    /// snapshot `DOMAIN_CFS`. Bounded by `[dm] max_local_subscriptions` with LRU
    /// eviction on `last_active_ms`.
    pub const LOCAL_DM_USERS: &str = "local_dm_users";
    /// (wallet_address, 0xFF, channel_id_be8) → () — channels a LOCAL member has
    /// FEDERATED to this node (private-channel federation, F1). NODE-LOCAL; excluded
    /// from snapshot `DOMAIN_CFS`. Used to cap how many channels one wallet may
    /// federate (bounds the gossip-topic subscriptions a single user can drive).
    pub const LOCAL_CHANNEL_FED: &str = "local_channel_fed";
    /// (channel_id_be8, wallet_address) → (first_seen_ms:8 BE, last_seen_ms:8 BE)
    /// — node-local proof that `wallet` uses THIS node for the PRIVATE channel
    /// `channel_id` (private-channel lifecycle, l2-node 0.149.0,
    /// `storage::channel_lifecycle`). Written only for an authenticated
    /// caller acting as itself on a channel it is a member of (federate,
    /// local create/join/chat, the lazy touch in `check_channel_access`) and
    /// by the boot-time seeding. Indexed by channel so "does this channel
    /// still have a local member" is one bounded prefix scan. Rows are only
    /// ever deleted together with the channel's local data, by the last step
    /// of the purge (`storage::channel_purge`, `purge_phase::
    /// LOCAL_CHANNEL_HOMES`). NODE-LOCAL; not in snapshot `DOMAIN_CFS` (which is only the
    /// anchored chain mirror) and not droppable.
    pub const LOCAL_CHANNEL_HOMES: &str = "local_channel_homes";
    /// (wallet, 0xFF, channel_id_be8) → () — wallet-keyed secondary index of
    /// `LOCAL_CHANNEL_HOMES` (l2-node 0.150.0, Phase E). Same key bytes as
    /// `LOCAL_CHANNEL_FED`. Lets the private-sync requester enumerate the
    /// private channels a wallet uses this node for (claim refresh, HOMES
    /// retry sweep, the API claim gate) with one prefix scan.
    ///
    /// **Invariant: a candidate set only, never a retention input.**
    /// `LOCAL_CHANNEL_HOMES` stays the single source of truth; this index
    /// must never feed `has_local_member`, `local_member_scan`,
    /// `single_host_creator_protected`, the purge start gates or any other
    /// retention / purge decision. Every hit is verified against
    /// `LOCAL_CHANNEL_HOMES` before it is acted on (the cheap API claim gate
    /// excepted — its worst case is one extra claim verification). All
    /// writes go through `Storage::stage_home_put` / `stage_home_delete`
    /// (same `WriteBatch` as the HOMES row); the boot-time rebuild
    /// (`Storage::rebuild_local_channel_homes_wallet_index`) adds missing
    /// entries and removes orphans, so a divergence (e.g. a 0.149 binary
    /// ran meanwhile) can only cost a missed or wasted backfill attempt,
    /// never data. NODE-LOCAL; not in snapshot `DOMAIN_CFS` and not
    /// droppable.
    pub const LOCAL_CHANNEL_HOMES_BY_WALLET: &str = "local_channel_homes_by_wallet";
    /// (address, 0xFF, channel_id_be8) → () — address-keyed secondary index of
    /// `CHANNEL_MEMBERS` (l2-node 0.169.0, `storage::channel_list`), so "the
    /// channels of this wallet" needs no walk over all channels. A candidate
    /// set only: every hit is checked against `CHANNEL_MEMBERS`. Repaired at
    /// every start. NODE-LOCAL; not in snapshot `DOMAIN_CFS`.
    pub const CHANNELS_BY_MEMBER: &str = "channels_by_member";
    /// channel_id_be8 → JSON `PrivateChannelLifecycleRow` — a private
    /// channel this node no longer has a local member for (or that its
    /// creator deleted), pending local cleanup (l2-node 0.149.0,
    /// `storage::channel_lifecycle`). While a row exists the channel's
    /// gossip topic is not subscribed (pinned channels excepted). A separate
    /// CF rather than `NODE_STATE` keys because `NODE_STATE` carries the
    /// stat-counter merge operator. NODE-LOCAL; not in snapshot `DOMAIN_CFS`
    /// and not droppable (a downgrade simply ignores it — unknown CFs are
    /// tolerated since 0.143.0).
    pub const PRIVATE_CHANNEL_LIFECYCLE: &str = "private_channel_lifecycle";
    /// (wallet, 0xFF, channel_id_be8) → JSON `private_channel_sync::ResumeRow`
    /// — the persisted resume cursor of a `(wallet, channel)` private-channel
    /// sync walk (l2-node 0.149.0, plan §6): the peer that issued the
    /// cursors, the metadata/chat cursors, the cumulative `Accepted` count,
    /// a session counter and the high-water mark of the last finished walk.
    /// Same key bytes as `LOCAL_CHANNEL_FED`. Sole writer is the network
    /// task (one put per applied page); deleted with the channel's local
    /// data by the purge (`Storage::stage_purge_wallet_channel_rows`).
    /// Node-local and untrusted on read (a row that does not validate is
    /// treated as absent). NODE-LOCAL; not in snapshot `DOMAIN_CFS` and not
    /// droppable (a downgrade simply ignores it).
    pub const PRIVATE_CHANNEL_SYNC_RESUME: &str = "private_channel_sync_resume";
    /// (timestamp, msg_id) → () — global news feed index
    pub const NEWS_FEED: &str = "news_feed";
    /// (tag, timestamp, msg_id) → () — tag-based news index
    pub const NEWS_BY_TAG: &str = "news_by_tag";
    /// (author, timestamp, msg_id) → () — author's posts
    pub const NEWS_BY_AUTHOR: &str = "news_by_author";
    /// (bucket_hour:u64 BE, tag) → serialized `Hll` — this node's own
    /// HyperLogLog sketch of the distinct `NewsPost` msg_ids it has indexed
    /// for `(tag, hour)`. Source for this node's outbound `HotTopicsDigest`
    /// (0xE1, protocol §3.15). `tag` is canonical normalized form
    /// (`util::normalize_tag`). NODE-LOCAL derived aggregate — EXCLUDED from
    /// snapshot `DOMAIN_CFS` (a poisoned snapshot must not forge trending
    /// data; cheap to rebuild from `NEWS_FEED`). Hourly-evicted past
    /// `[hot_topics] window_hours + eviction_slack_hours`.
    pub const HOT_TOPICS_LOCAL: &str = "hot_topics_local";
    /// (bucket_hour:u64 BE, tag) → msgpack(`HotTopicsMerged`) — union of
    /// `HOT_TOPICS_LOCAL` and every accepted peer digest, plus a bounded ring
    /// of contributor cardinality estimates (drives the query-time median
    /// trim). Served by `GET /api/v1/news/hot-topics`. NODE-LOCAL — EXCLUDED
    /// from snapshot `DOMAIN_CFS`. Same eviction as `HOT_TOPICS_LOCAL`.
    pub const HOT_TOPICS_MERGED: &str = "hot_topics_merged";
    /// klever_address → UserProfile (serialized)
    pub const USERS: &str = "users";
    /// (display_name_lower, 0x00, klever_address) → () — case-insensitive
    /// prefix index for the @-mention autocomplete `GET /api/v1/users/search`
    /// endpoint. Maintained in lockstep with USERS on every ProfileUpdate
    /// (delete old name's row, insert new name's row). Backfilled from USERS
    /// on first startup after v0.32.0 via a one-time migration sentinel.
    pub const USERS_BY_NAME: &str = "users_by_name";
    /// channel_id → ChannelMetadata (serialized)
    pub const CHANNELS: &str = "channels";
    /// (user_address, device_pub_key) → Delegation (serialized)
    pub const DELEGATIONS: &str = "delegations";
    /// block_height → StateAnchor (serialized)
    pub const STATE_ANCHORS: &str = "state_anchors";
    /// node_id → NodeAnnouncement (serialized)
    pub const PEER_DIRECTORY: &str = "peer_directory";
    /// (source, id, timestamp) → Envelope — LRU cache of fetched content
    pub const CONTENT_CACHE: &str = "content_cache";
    /// key → value — cursor positions, node config, etc.
    pub const NODE_STATE: &str = "node_state";

    /// (follower_address, followed_address) → () — who you follow
    pub const FOLLOWS: &str = "follows";
    /// (followed_address, follower_address) → () — who follows you (reverse index)
    pub const FOLLOWERS: &str = "followers";
    /// address → (following_count: u64, follower_count: u64) — cached counts
    pub const FOLLOWER_COUNTS: &str = "follower_counts";

    // --- News Engagement ---

    /// (msg_id, emoji, author) → () — individual reactions on news posts
    pub const NEWS_REACTIONS: &str = "news_reactions";
    /// (msg_id, emoji) → u64 — cached reaction counts per post per emoji
    pub const REACTION_COUNTS: &str = "reaction_counts";
    /// (original_id, reposter_address) → repost_msg_id — who reposted what
    pub const REPOSTS: &str = "reposts";
    /// msg_id → u64 — cached repost count per post
    pub const REPOST_COUNTS: &str = "repost_counts";
    /// (user_address, timestamp, msg_id) → () — user's saved posts, ordered by save time
    pub const BOOKMARKS: &str = "bookmarks";

    // --- Channel Administration ---

    /// (channel_id, address) → ModeratorPermissions (serialized)
    pub const CHANNEL_MODERATORS: &str = "channel_moderators";
    /// (channel_id, address) → BanRecord (serialized: reason, duration, banned_at, banned_by)
    pub const CHANNEL_BANS: &str = "channel_bans";
    /// (channel_id, pin_order, msg_id) → () — max 10 pins per channel
    pub const CHANNEL_PINS: &str = "channel_pins";
    /// (channel_id, address) → MemberRecord (serialized: joined_at, role)
    pub const CHANNEL_MEMBERS: &str = "channel_members";
    /// (channel_id, address) → InviteRecord (serialized: invited_by, timestamp)
    ///
    /// **No longer written (l2-node 0.140.0).** A join now carries the
    /// signed invite envelope itself as proof (`ChannelJoinPayload::invite`),
    /// so this derived, never-pruned grant table had no remaining reader.
    /// Existing rows are purged once at startup (capped, sentinel-guarded —
    /// `Storage::purge_channel_invites`). The CF stays declared so RocksDB
    /// can still open databases that contain it.
    pub const CHANNEL_INVITES: &str = "channel_invites";
    /// (channel_id_be8, kind:1, address) → u64 big-endian unix-ms
    /// watermark (l2-node 0.140.0, private-channel join gate). Stores the
    /// MAXIMUM timestamp ever observed for that (channel, kind, address) —
    /// never "latest row wins" — so out-of-order delivery (backfill, gossip
    /// reordering) can only ever raise it. Kinds: `role_watermark_kind::
    /// REMOVED` (0x01, written by ChannelKick AND ChannelBan apply — NOT by
    /// ChannelLeave; the join gate's removal cutoff), `MODERATOR_REMOVED`
    /// (0x02, written by ChannelRemoveModerator apply; kills a demoted
    /// moderator's grant).
    /// Node-local derived state: NOT in snapshot `DOMAIN_CFS`. Cleared with
    /// the channel by `tombstone_channel`.
    pub const CHANNEL_ROLE_WATERMARKS: &str = "channel_role_watermarks";
    /// (channel_id_be8, address) → `MembershipIndexState` (JSON) — per
    /// (channel, wallet) bookkeeping for which `ChannelJoin`/`ChannelLeave`
    /// envelopes were indexed into `CHANNEL_META_MSGS` (l2-node 0.140.0,
    /// round-4 audit B2): how many rows, the newest indexed join/leave
    /// timestamps, and at most ONE held-back (not indexed) join and leave
    /// that a later out-of-order event can still promote into the index.
    /// No-op joins/leaves are not indexed, and at most
    /// `MAX_INDEXED_MEMBERSHIP_ROWS_PER_AUTHOR` rows are indexed per
    /// (channel, wallet). Node-local derived state: NOT in snapshot
    /// `DOMAIN_CFS`. Cleared with the channel by `tombstone_channel`.
    pub const CHANNEL_MEMBERSHIP_INDEX: &str = "channel_membership_index";

    /// (node_id, timestamp) → block_height — anchors indexed by submitting node
    pub const ANCHOR_BY_NODE: &str = "anchor_by_node";

    /// (post_id, timestamp, msg_id) → () — comments indexed by parent news post
    pub const NEWS_COMMENTS: &str = "news_comments";

    // --- Device-to-Wallet Identity Mapping ---

    /// device_address → wallet_address — resolves device key to owning wallet
    pub const DEVICE_WALLET_MAP: &str = "device_wallet_map";
    /// (wallet_address, 0xFF, device_address) → DeviceClaim (serialized) — wallet's registered devices
    pub const WALLET_DEVICES: &str = "wallet_devices";
    /// (wallet_address, 0xFF, enc_pub_hex) → DeviceEncKey (JSON) — active per-device
    /// X25519 encryption public keys (protocol §2.4). Opaque public key material;
    /// EXCLUDED from snapshot DOMAIN_CFS (churns with devices, re-fetched on demand).
    pub const DEVICE_ENC_KEYS: &str = "device_enc_keys";
    /// (wallet_address, 0xFF, enc_pub_hex) → JSON revoke record (l2-node
    /// 0.156.0, `messages::enc_keys`): explicit `DeviceEncRevoke`s. Absorbing,
    /// never reaped, capped per wallet. Excluded from snapshot DOMAIN_CFS.
    pub const DEVICE_ENC_REVOKED: &str = "device_enc_revoked";
    /// (wallet_address, 0xFF, keccak256(kem_pub)[32], enc_pub_hex) →
    /// revoked_at (u64 BE) (l2-node 0.156.0): KEM keys retired by a revoke,
    /// derived from DEVICE_ENC_REVOKED. Excluded from snapshot DOMAIN_CFS.
    pub const DEVICE_ENC_RETIRED_KEM: &str = "device_enc_retired_kem";
    /// (wallet_address, 0xFF, device_id_hex, 0xFF, enc_pub_hex) → order
    /// (`ts` u64 BE ‖ `claim_id` 32 B) (l2-node 0.156.0): the legitimate binding
    /// of each revoked key, by device — derived from DEVICE_ENC_REVOKED so the
    /// per-device supersede recompute reads only that device's revoked keys.
    /// Excluded from snapshot DOMAIN_CFS.
    pub const DEVICE_ENC_REVOKED_BOUND: &str = "device_enc_revoked_bound";
    /// (wallet_address, 0xFF, claim_id[32]) → msg_id[32] (l2-node 0.156.0):
    /// the first envelope accepted for each `DeviceEncBinding` /
    /// `DeviceEncRevoke` claim. A wallet signs the claim string, not the
    /// payload bytes, so re-encoding one signed claim mints new envelopes;
    /// a later envelope with an already-recorded claim is a Duplicate.
    /// Excluded from snapshot DOMAIN_CFS.
    pub const DEVICE_ENC_CLAIMS: &str = "device_enc_claims";

    /// (wallet_address, 0xFF, channel_id_be8) → last_read_ts (u64 BE) — per-user per-channel read cursor
    pub const CHANNEL_READ_STATE: &str = "channel_read_state";

    /// (wallet_address, 0xFF, conversation_id) → last_read_ts (u64 BE) — per-user per-DM read cursor
    pub const DM_READ_STATE: &str = "dm_read_state";

    /// channel_id (8 bytes BE) → deletion timestamp (u64 BE) — tombstone for deleted channels.
    /// Prevents chain scanner from re-creating channels that were intentionally deleted.
    pub const DELETED_CHANNELS: &str = "deleted_channels";

    /// Anchored state checkpoints: the ordered keys + values the anchored
    /// root commits to, sealed at each anchor height, for
    /// `GET /api/v1/state/proof` and snapshot serving (l2-node 0.147.0+,
    /// `storage::state_checkpoints`). Node-local, derived; droppable by
    /// `ogmara-node db drop-cf`.
    pub const STATE_CHECKPOINTS: &str = "state_checkpoints";

    /// The chain mirror the anchored state root (v4) covers — written ONLY by
    /// the chain scanner and its SC-confirmed repair sweep, never by gossip,
    /// the router or the API (l2-node 0.148.0, `storage::anchored_state`).
    /// `b'u' ++ address` → user, `b'c' ++ channel_id_be8` → channel,
    /// `b'd' ++ delegation key` → delegation; values are canonical JSON.
    /// Rebuilt from the SC by the repair sweep when dropped.
    pub const ANCHORED_STATE: &str = "anchored_state";

    /// Repair-sweep bookkeeping for `ANCHORED_STATE`: `b'n' ++ address` →
    /// unix seconds of the last "not registered" answer (negative cache).
    /// Node-local, derived; droppable.
    pub const ANCHORED_REPAIR: &str = "anchored_repair";

    /// channel_id (8 bytes BE) → JSON `{creator_verified_at, creator_verification_failed}`
    /// — `ChainScanner::sweep_channel_verification`'s bookkeeping (audit 2026-09-29).
    /// Deliberately a SEPARATE CF from `CHANNELS`, not a field on that row: a
    /// per-node wall-clock verification timestamp inside a shared row would make
    /// nodes' copies diverge permanently (every round-robin re-check rewrites a
    /// DIFFERENT timestamp on every node). Under the v3 state root `CHANNELS`
    /// was anchored, which made that fatal; since v4 (0.148.0) only the chain
    /// mirror (`ANCHORED_STATE`) is. Node-local operational state only, never
    /// in a snapshot.
    pub const CHANNEL_VERIFICATION: &str = "channel_verification";

    /// channel_id (8 bytes BE) → unix seconds (8 bytes BE) of the last time a
    /// channel-history reconciliation session reached NATURAL completion for
    /// this channel (some peer's `ReconcileResponse` signalled `has_more =
    /// false` after delivering real data — see
    /// `network::NetworkService::maybe_trigger_backfill`).
    ///
    /// Fixes a permanent-partial-sync bug (found 2026-09-30): the trigger
    /// used to gate on "does `CHANNEL_MSGS` have ANY row for this channel",
    /// which flips true — and locks out backfill for the rest of the
    /// process — the moment a single message arrives via live gossip ahead
    /// of a full backfill, leaving the channel stuck at whatever partial
    /// history it had at that moment. Mirrors the fix already shipped for
    /// the global news feed (`BackfillConfig::news_catchup_interval_hours`):
    /// a real completion signal plus periodic re-checks, not an any-row
    /// proxy.
    ///
    /// Deliberately a SEPARATE CF from `CHANNEL_VERIFICATION`, not a new
    /// field on `ChannelVerificationState`: that struct's row is written by
    /// the chain scanner task via a blind-overwrite path
    /// (`mark_channel_creator_verified`), and this row is written by the
    /// network task — sharing one row across two independently-scheduled
    /// tasks with no shared lock would reintroduce the same read-modify-
    /// write clobber class the verification CF was itself split out to
    /// avoid. Owned exclusively by the network task's event loop (never
    /// concurrent with itself), so no lock is needed here either.
    pub const CHANNEL_BACKFILL_STATE: &str = "channel_backfill_state";

    /// (wallet, 0xFF, channel_id_be8) → unix seconds (8 bytes BE) of the
    /// last time a private-channel-sync session reached NATURAL
    /// completion for that `(wallet, channel_id)` pair (closes the F2
    /// backfill gap, l2-node 0.138.0+ — see
    /// `network::private_channel_sync` and
    /// `network::NetworkService::maybe_trigger_private_channel_sync`).
    /// Same key shape as `LOCAL_CHANNEL_FED` (the exact candidate set the
    /// periodic retry sweep walks), and the same simple
    /// "unix-seconds-of-last-completion" shape as `CHANNEL_BACKFILL_STATE`
    /// — deliberately NOT a richer peer-health-scoring struct (this
    /// protocol's eligible-peer pool is small and individually
    /// authenticated; see the design doc's "do not port 0.137.0's
    /// staleness-comparison machinery" rationale). NODE-LOCAL operational
    /// state — excluded from snapshot `DOMAIN_CFS`, same as
    /// `LOCAL_CHANNEL_FED`/`CHANNEL_BACKFILL_STATE`.
    pub const PRIVATE_CHANNEL_SYNC_STATE: &str = "private_channel_sync_state";

    /// channel_id (8 bytes BE) → PendingChannelDelete JSON (claimant, requested_at) —
    /// a `ChannelDelete` received before the channel is known locally (out-of-order
    /// gossip / chain-scan lag, audit final pre-mainnet W14). Consumed the first time
    /// the channel is actually created: if the creator matches `claimant`, the channel
    /// is immediately tombstoned instead of resurrected; otherwise the claim is dropped.
    /// One row per channel_id (latest claim wins). Reaped after
    /// `[channel_delete] pending_retention_hours`.
    pub const PENDING_CHANNEL_DELETES: &str = "pending_channel_deletes";

    /// `channel_id(8) ++ address` (same key shape as `CHANNEL_MEMBERS`, via
    /// `encode_channel_member_key`) → `requested_at` (8 bytes BE) — a
    /// `ChannelKick`/`ChannelBan`/`ChannelLeave` whose removal (and, for
    /// private channels, P2d key-epoch-floor raise) couldn't be applied
    /// because the `CHANNELS` row didn't exist locally yet (W18 residual,
    /// found + fixed 2026-08-19). Unlike `PENDING_CHANNEL_DELETES`, multiple
    /// independent rows can exist per channel_id (one per removed address) —
    /// several different wallets can each need their removal replayed once
    /// the channel becomes known. Consumed (all rows for a channel_id,
    /// replayed through `Storage::remove_channel_member_and_raise_epoch_floor`)
    /// the first time the channel is actually created. Capped at 256 rows per
    /// channel_id (best-effort drop beyond, matches `CHANNEL_META_CAP`).
    /// Reaped after `[channel_member_removal] pending_retention_hours`.
    ///
    /// **Accepted residual (Code Audit WARNING #3, reviewed + deferred
    /// 2026-08-19)**: replay re-applies a claim's removal without
    /// re-checking who was authorized to kick/ban at replay time — a
    /// moderator demoted between the original (unknown-channel) attempt and
    /// the channel's eventual creation still gets their removal applied.
    /// Judged low-impact and left as-is: `ChannelLeave` (the only type that
    /// reaches this path live, per this CF's own doc above) can only ever
    /// target the sender's own membership — there is no "authorization" to
    /// re-check for a self-removal. Kick/Ban never reach this path at all
    /// (they hard-reject on an unknown channel via `require_mod_permission`/
    /// `is_channel_creator`), so the gap is theoretical for them today. If a
    /// future change lets Kick/Ban reach the pending-claim path, this
    /// residual should be revisited.
    pub const PENDING_CHANNEL_MEMBER_REMOVALS: &str = "pending_channel_member_removals";

    // --- Edit/Delete Tracking ---

    /// msg_id (32 bytes) → DeletionRecord JSON (deleted_by, deleted_at, msg_type)
    /// Soft-delete markers — content persists in storage but is hidden in API responses.
    pub const DELETION_MARKERS: &str = "deletion_markers";
    /// VERIFIED GDPR `DeletionRequest` (0x50) `SingleMessage` erasures
    /// (l2-node 0.151.0): key `target_msg_id:32` → JSON `{request_id,
    /// deleted_by, deleted_at}`. Written only for targets of a backfilled
    /// content kind — a `ChatMessage`, a `NewsPost`/`NewsComment`/
    /// `NewsRepost` or a `DirectMessage` (`Storage::deletion_target_kind`) —
    /// when the request was authorized against the stored target (its author
    /// is the target's author), and for every news post an `AllUserContent`
    /// request marks. Backfill responders consult it to withhold the erased
    /// original (decision D4); `DELETION_MARKERS` alone cannot tell a GDPR
    /// erasure from an ordinary `ChatDelete`. NEVER written for identity
    /// types: erasing one's own `DeviceRevocation`/`DeviceEncRevoke` must not
    /// hide the revocation from fresh nodes.
    pub const DELETION_REQUESTS: &str = "deletion_requests";
    /// PENDING GDPR deletion requests (l2-node 0.151.0): a `SingleMessage`
    /// request received on a SYNC path for a target this node does not store
    /// (responders withhold erased originals). Three key families, one row
    /// each per pending request:
    ///
    /// - `b'P' ++ target_msg_id:32 ++ deleter_wallet` → JSON `{request_id,
    ///   deleted_by, deleted_at}` (the record; looked up when a message with
    ///   that id is stored, `Storage::promote_pending_deletion`);
    /// - `b'T' ++ deleted_at:8 BE ++ target_msg_id:32 ++ deleter_wallet` → ()
    ///   (oldest-first, for the TTL reaper);
    /// - `b'D' ++ deleter_wallet ++ 0xFF ++ target_msg_id:32` → () (per-
    ///   requester count, for the input cap).
    ///
    /// A pending row hides nothing; it becomes a verified erasure only when a
    /// message with that id by the same author (directly, by signing key, or
    /// through a delegation known by then) is stored. Capped on input
    /// (`MAX_PENDING_DELETIONS` node-wide, `MAX_PENDING_DELETIONS_PER_DELETER`)
    /// and reaped after `PENDING_DELETION_TTL_MS` together with the request
    /// envelope.
    pub const PENDING_DELETIONS: &str = "pending_deletions";
    /// (original_msg_id:32, edit_timestamp:8) → edit_msg_id (32 bytes)
    /// Edit chain: tracks successive edits to a message.
    pub const EDIT_HISTORY: &str = "edit_history";

    // --- Chat Reactions ---

    /// (msg_id:32, emoji_len:2, emoji, 0xFF, author) → () — individual reactions on channel messages
    pub const CHAT_REACTIONS: &str = "chat_reactions";
    /// (msg_id:32, emoji) → u64 — cached reaction counts per channel message
    pub const CHAT_REACTION_COUNTS: &str = "chat_reaction_counts";

    // --- Moderation ---

    /// (target_id:32, reporter_address) → ReportRecord JSON (reason, details, timestamp)
    pub const REPORTS: &str = "reports";
    /// (target_id:32, voter_address) → timestamp (u64 BE) — counter-votes on reports
    pub const COUNTER_VOTES: &str = "counter_votes";
    /// (channel_id:8, target_address) → MuteRecord JSON (muted_by, duration_secs, muted_at, reason)
    pub const CHANNEL_MUTES: &str = "channel_mutes";

    // --- Private Channel Anchor Node ---

    /// (channel_id:8, epoch:8) → KeyDistribution JSON (member_keys map)
    /// Encrypted group key material per epoch, stored on the anchor node.
    pub const PRIVATE_CHANNEL_KEYS: &str = "private_channel_keys";
    /// DEAD — leftover of the never-built anchor-node design (spec 03).
    /// Nothing reads or writes it; it stays declared only because RocksDB
    /// refuses to open a database whose existing column families aren't
    /// all listed.
    pub const PRIVATE_CHANNEL_ANCHORS: &str = "private_channel_anchors";

    /// (key_scope:32, target_wallet, 0xFF, device_id_hex, epoch_be8)
    /// → ChannelKeyEnvelope (JSON) — per-device wrapped epoch key for E2E content
    /// (epoch is the TRAILING component so a reverse prefix-scan yields the latest
    /// epoch for one device — see `encode_channel_key` / `get_channel_key_envelope_latest`).
    /// (spec 8.1.1 / 8.2). Generalized over `key_scope`: a DM `conversation_id` or a
    /// channel scope. Opaque wrapped blobs; the node cannot decrypt them. First-write-
    /// wins per `(key_scope, epoch, device_id)`. EXCLUDED from snapshot DOMAIN_CFS
    /// (per-member secret material, re-fetched on demand — same rationale as
    /// `device_enc_keys` / `private_channel_keys`).
    pub const CHANNEL_KEYS: &str = "channel_keys";

    /// (key_scope:32, epoch_be8) → KeyCommitRecord JSON
    /// `{c, key_ts, author, msg_id, recorded_at, state, superseded}` — the
    /// node's key-epoch arbitration state for one channel `(scope, epoch)`
    /// (l2-node 0.143.0, protocol §8.1.2). `state` is `"arbitrated"` (a
    /// winning `key_commitment` is recorded) or `"legacy"` (the epoch's
    /// `CHANNEL_KEYS` rows predate arbitration → first-write-wins as before).
    /// A 32-byte key (the bare `key_scope`) holds the per-scope meta row
    /// `{evicted_below}` written when the per-scope row cap evicts the
    /// lowest epoch (see `encode_key_commit_scope_meta_key`).
    ///
    /// NODE-LOCAL DERIVED state: EXCLUDED from snapshot `DOMAIN_CFS`. Written
    /// atomically with the `CHANNEL_KEYS` row(s) it governs. ONE-WAY schema
    /// change: a pre-0.143 binary cannot even OPEN a database containing this
    /// CF (RocksDB refuses unlisted column families) until an operator drops
    /// it (`ldb --db=<path> drop_column_family channel_key_commits`); after
    /// that it runs, but without arbitration (forks possible again). From
    /// 0.143.0 on, `Storage::open` tolerates unknown CFs, so later
    /// downgrades need no such step. See CHANGELOG 0.143.0.
    pub const CHANNEL_KEY_COMMITS: &str = "channel_key_commits";

    // --- Cross-Device Sync ---

    /// wallet_address bytes → encrypted settings blob (SettingsSyncPayload serialized)
    pub const SETTINGS_SYNC: &str = "settings_sync";
    /// wallet_address bytes → encrypted E2E key-recovery vault (KeyVaultSyncPayload
    /// serialized to JSON). Opaque to the node (sealed under a wallet-signMessage-derived
    /// backup key). Per-wallet, last-write-wins; never gossiped, EXCLUDED from snapshot
    /// DOMAIN_CFS (user-private secret material — same rationale as `settings_sync`).
    pub const KEY_VAULT: &str = "key_vault";
    /// wallet_address bytes → key vault v2 (KeyVaultSyncV2Payload minus
    /// `updated_at`, JSON, l2-node 0.156.0, protocol §2.5.1, 0x3A). Same row
    /// shape, LWW rule and tombstone as `key_vault`; opaque (the node never
    /// parses `header`). Gossiped on the profile topic, backfilled only by
    /// dm-sync revision 2, EXCLUDED from snapshot DOMAIN_CFS and identity-sync.
    /// The `key_vault` (v1) row is kept alongside it. An older binary (0.143+)
    /// opens the DB with this as an unknown CF and ignores it.
    pub const KEY_VAULT_V2: &str = "key_vault_v2";
    /// (target_address, !timestamp:8, notification_id:32) → Notification JSON
    /// Reverse-chronological order. 30-day retention.
    pub const NOTIFICATIONS: &str = "notifications";

    // --- Anti-Spam / Proof-of-Work ---

    /// wallet_address → first_seen_ts (u64 BE) — wallets that have completed PoW or are on-chain registered.
    /// Presence in this CF means the wallet is "known" and skips future PoW challenges.
    /// Persists across restarts (unlike in-memory rate limit counters).
    pub const KNOWN_WALLETS: &str = "known_wallets";

    // --- Identity-Sync (P-1, l2-node 0.50.0+) ---

    /// (wallet_address, 0xFF, msg_type:1, timestamp:8 BE, msg_id:32) → ()
    ///
    /// Per-wallet index of a user's signed *identity* envelopes —
    /// DeviceDelegation (0x31), DeviceRevocation (0x32), ProfileUpdate (0x30),
    /// Follow (0x34), Unfollow (0x35). The lazy, per-wallet identity-sync
    /// protocol (`network/identity_sync.rs`) scans this prefix to re-serve a
    /// wallet's original signed envelopes to a node the user just connected to,
    /// so their delegation/profile/follows follow them to any node. Written in
    /// `router::update_indexes`; back-compat-backfilled from MESSAGES once via
    /// the `IDENTITY_ENVELOPES_INDEXED` sentinel. NOT a snapshot DOMAIN_CF
    /// (gossip-derived, no on-chain anchor).
    pub const IDENTITY_ENVELOPES: &str = "identity_envelopes";

    /// device_address → revoked_at (u64 BE) — device-revocation tombstone
    /// (P-2, l2-node 0.51.0+). Written by `revoke_device` with the revocation's
    /// timestamp (last-writer-wins: keeps the max). A `DeviceDelegation` whose
    /// `timestamp <= revoked_at` is rejected, so a replayed/stale delegation
    /// can never resurrect a revoked (possibly compromised) device — a genuine
    /// re-delegation simply carries a newer timestamp. Closes the
    /// resurrection/auth-bypass vector the identity-sync backfill (P-1) would
    /// otherwise weaponize.
    pub const DEVICE_REVOCATIONS: &str = "device_revocations";

    /// follow-edge key (same encoding as FOLLOWS) → last-applied timestamp
    /// (u64 BE) — Follow/Unfollow last-writer-wins watermark (P-2, l2-node
    /// 0.51.0+). A Follow/Unfollow with `timestamp <= stored` is rejected, so a
    /// stale/replayed follow or unfollow can't tamper a user's follow graph.
    /// `FOLLOWS` itself remains the queryable state (both follow/unfollow are
    /// idempotent), so no state byte is needed here — just the watermark. Edges
    /// that predate P-2 carry no watermark (treated as 0) until their next
    /// follow/unfollow establishes one.
    pub const FOLLOW_EDGE_TS: &str = "follow_edge_ts";

    /// (channel_id:8 BE, msg_type:1, timestamp:8 BE, msg_id:32) → () —
    /// per-channel index of L2 channel-metadata envelopes (ChannelCreate
    /// 0x10, ChannelUpdate 0x11, ChannelJoin 0x12, ChannelLeave 0x13). The
    /// chain scanner only writes a channel skeleton (slug/creator); the L2
    /// fields (display_name, description, logo_cid, banner_cid, membership)
    /// live in these signed envelopes. The channel-history reconcile serves
    /// them so a node that chain-discovers a public channel also gets its
    /// name/logo/members. Written in `router::update_indexes`; one-time
    /// backfilled from MESSAGES via `CHANNEL_META_INDEXED`. (P-3b, l2-node
    /// 0.53.0+.)
    pub const CHANNEL_META_MSGS: &str = "channel_meta_msgs";

    /// (channel_id:8 BE, timestamp:8 BE, msg_id:32) → () — same key shape as
    /// `CHANNEL_MSGS`, but for `ChatEdit`/`ChatDelete` envelopes only. Kept as
    /// a SEPARATE index (not folded into `CHANNEL_MSGS`) because
    /// `GET /channel/messages` reads `CHANNEL_MSGS` directly with no msg_type
    /// filter — mixing edit/delete envelopes in would make them render as
    /// garbage chat entries. This CF exists purely so the channel-history
    /// reconcile can ALSO ship edit/delete envelopes to a backfilling node
    /// (audit final pre-mainnet W6): without it, "deleted for everyone"
    /// content is re-served forever by any fresh/cold-joining node. Written
    /// in `router::update_indexes`; one-time backfilled via
    /// `EDIT_DELETE_MARKERS_INDEXED`. (l2-node 0.95.0+.)
    pub const CHANNEL_EDIT_DELETE_MSGS: &str = "channel_edit_delete_msgs";

    /// (conversation_id:32, timestamp:8 BE, msg_id:32) → () — same key shape
    /// as `DM_MESSAGES`, but for `DirectMessageEdit`/`DirectMessageDelete`
    /// envelopes only. Separate from `DM_MESSAGES` for the same reason as
    /// `CHANNEL_EDIT_DELETE_MSGS` above (`GET /dm/messages` reads
    /// `DM_MESSAGES` with no msg_type filter). Consulted only by dm-sync's
    /// backfill (audit final pre-mainnet W6). (l2-node 0.95.0+.)
    pub const DM_EDIT_DELETE_MSGS: &str = "dm_edit_delete_msgs";

    /// recipient_wallet_address → count:8 BE — how many `DM_MESSAGES` rows
    /// currently name this wallet as `DirectMessagePayload.recipient`
    /// (audit final pre-mainnet W11). Maintained by `storage::dm_inbox`:
    /// `+1` before a DM is stored, `-1` when the DM reaper expires it, and
    /// recounted at every start. Rows that start with a zero byte are that
    /// module's own (l2-node 0.168.0: the strangers' share).
    /// Enforces `[dm] max_stored_messages_per_recipient` by REJECTING new
    /// DMs to an at-cap recipient rather than evicting their existing
    /// stored messages — see the doc comment on
    /// `DmConfig::max_stored_messages_per_recipient` for why eviction would
    /// be trivially weaponizable (recipient is an unauthenticated,
    /// sender-chosen field).
    pub const DM_RECIPIENT_MSG_COUNTS: &str = "dm_recipient_msg_counts";

    /// (!timestamp:8 BE, msg_id:32) → () — same key shape as `NEWS_FEED`, but
    /// for `NewsEdit`/`NewsDelete` envelopes only. Separate from `NEWS_FEED`
    /// for the same reason as the two CFs above (`GET /api/v1/news` reads
    /// `NEWS_FEED` with no msg_type filter). Consulted only by news-sync's
    /// backfill (audit final pre-mainnet W6 — News shares the identical gap,
    /// not originally named in the finding but the same bug). (l2-node
    /// 0.95.0+.)
    pub const NEWS_EDIT_DELETE: &str = "news_edit_delete";
    /// (!timestamp:8 BE, msg_id:32) → () — same key shape as `NEWS_FEED`, but
    /// for `NewsReaction` envelopes only.
    ///
    /// Reactions are the one news type with no presence in `NEWS_FEED`:
    /// `NewsComment` and `NewsRepost` are indexed there (they are timeline
    /// content), while a reaction is not something to show in the feed. But
    /// news-sync's backfill walks `NEWS_FEED`, so reactions were served to a
    /// backfilling peer by no mechanism at all — a reaction missed while a node
    /// was down or unmeshed was lost permanently, and two nodes could hold the
    /// same post with different reaction counts forever.
    ///
    /// Consulted only by news-sync's ride-along, exactly like
    /// `NEWS_EDIT_DELETE`; never by the feed read path.
    pub const NEWS_REACTION_MSGS: &str = "news_reaction_msgs";

    /// (channel_id:8 BE, timestamp:8 BE, msg_id:32) → () — same key shape as
    /// `CHANNEL_MSGS`, but for `ChatReaction` (0x04) envelopes only
    /// (l2-node 0.152.0, G6). The channel is the one of the reaction's
    /// TARGET `ChatMessage` (`router::resolve_chat_channel_id`), never the
    /// author-controlled `ReactionPayload::channel_id`, so a reaction can
    /// only ever be served with the channel its target belongs to. A
    /// reaction whose target is not stored when it is applied is not
    /// indexed. Consulted only by the channel-reconcile and private-channel
    /// sync ride-alongs and by the private-channel purge; never by a read
    /// path. Written in `router::update_indexes`; one-time backfilled via
    /// `CHAT_REACTIONS_INDEXED`.
    pub const CHAT_REACTION_MSGS: &str = "chat_reaction_msgs";

    /// (conversation_id:32, timestamp:8 BE, msg_id:32) → () — same key shape
    /// as `DM_MESSAGES`, but for `DirectMessageReaction` (0x08) envelopes only
    /// (l2-node 0.153.0, G4). The conversation is the one of the reaction's
    /// stored TARGET `DirectMessage` (its own validated `conversation_id`),
    /// never anything the reactor supplies. A reaction whose target is not
    /// stored when it is applied is not indexed (the router refuses it
    /// anyway: `authorize_dm_reaction` needs the target). Consulted only by
    /// the dm-sync last-page ride-along (revision ≥ 1) and reaped by the DM
    /// retention reaper (its own pass); never by a read path. Written in
    /// `router::update_indexes`; one-time backfilled via `DM_SYNC_V11_INDEXED`.
    pub const DM_REACTION_MSGS: &str = "dm_reaction_msgs";

    /// All column family names for database initialization.
    pub const ALL: &[&str] = &[
        MESSAGES,
        CHANNEL_MSGS,
        DM_MESSAGES,
        DM_CONVERSATIONS,
        LOCAL_DM_USERS,
        LOCAL_CHANNEL_FED,
        NEWS_FEED,
        NEWS_BY_TAG,
        NEWS_BY_AUTHOR,
        HOT_TOPICS_LOCAL,
        HOT_TOPICS_MERGED,
        USERS,
        USERS_BY_NAME,
        CHANNELS,
        DELEGATIONS,
        STATE_ANCHORS,
        PEER_DIRECTORY,
        CONTENT_CACHE,
        NODE_STATE,
        FOLLOWS,
        FOLLOWERS,
        FOLLOWER_COUNTS,
        NEWS_REACTIONS,
        REACTION_COUNTS,
        REPOSTS,
        REPOST_COUNTS,
        BOOKMARKS,
        CHANNEL_MODERATORS,
        CHANNEL_BANS,
        CHANNEL_PINS,
        CHANNEL_MEMBERS,
        CHANNEL_INVITES,
        CHANNEL_ROLE_WATERMARKS,
        CHANNEL_MEMBERSHIP_INDEX,
        ANCHOR_BY_NODE,
        NEWS_COMMENTS,
        DEVICE_WALLET_MAP,
        WALLET_DEVICES,
        DEVICE_ENC_KEYS,
        DEVICE_ENC_REVOKED,
        DEVICE_ENC_RETIRED_KEM,
        DEVICE_ENC_REVOKED_BOUND,
        DEVICE_ENC_CLAIMS,
        CHANNEL_READ_STATE,
        DM_READ_STATE,
        DELETED_CHANNELS,
        CHANNEL_VERIFICATION,
        CHANNEL_BACKFILL_STATE,
        PRIVATE_CHANNEL_SYNC_STATE,
        PENDING_CHANNEL_DELETES,
        PENDING_CHANNEL_MEMBER_REMOVALS,
        DELETION_MARKERS,
        DELETION_REQUESTS,
        PENDING_DELETIONS,
        EDIT_HISTORY,
        CHAT_REACTIONS,
        CHAT_REACTION_COUNTS,
        REPORTS,
        COUNTER_VOTES,
        CHANNEL_MUTES,
        SETTINGS_SYNC,
        KEY_VAULT,
        KEY_VAULT_V2,
        NOTIFICATIONS,
        PRIVATE_CHANNEL_KEYS,
        PRIVATE_CHANNEL_ANCHORS,
        CHANNEL_KEYS,
        CHANNEL_KEY_COMMITS,
        KNOWN_WALLETS,
        IDENTITY_ENVELOPES,
        DEVICE_REVOCATIONS,
        FOLLOW_EDGE_TS,
        CHANNEL_META_MSGS,
        CHANNEL_EDIT_DELETE_MSGS,
        DM_EDIT_DELETE_MSGS,
        NEWS_EDIT_DELETE,
        NEWS_REACTION_MSGS,
        CHAT_REACTION_MSGS,
        DM_REACTION_MSGS,
        DM_RECIPIENT_MSG_COUNTS,
        STATE_CHECKPOINTS,
        ANCHORED_STATE,
        ANCHORED_REPAIR,
        LOCAL_CHANNEL_HOMES,
        LOCAL_CHANNEL_HOMES_BY_WALLET,
        CHANNELS_BY_MEMBER,
        PRIVATE_CHANNEL_LIFECYCLE,
        PRIVATE_CHANNEL_SYNC_RESUME,
    ];
}

/// Well-known keys in the NODE_STATE column family.
pub mod state_keys {
    /// Last processed Klever block height (u64 big-endian).
    pub const CHAIN_CURSOR: &[u8] = b"chain_cursor";
    /// Which chain this data directory holds: `"{network_id}|{contract}"`
    /// (UTF-8), written on the first start with a contract configured
    /// (l2-node 0.155.0). A later start with a different pair refuses to
    /// run instead of mixing two networks' state in one store.
    pub const CHAIN_BINDING: &[u8] = b"chain_binding";
    /// Which row of the peer book was written for which registered operator
    /// (JSON, l2-node 0.165.0): each holds one (`network::sc_discovery`).
    pub const SC_PEER_ROWS: &[u8] = b"sc_peer_rows";
    /// Sentinel: set to 1 once the first repair pass has filled
    /// `ANCHORED_STATE` from the SC (l2-node 0.148.0). Sealing waits for it.
    pub const ANCHORED_STATE_MIGRATED_V1: &[u8] = b"migration_anchored_state_v1";
    /// Chain cursor up to which the scanner has written `ANCHORED_STATE`
    /// (u64 BE). Behind `CHAIN_CURSOR` at startup means an older release ran
    /// the scanner without the mirror (a downgrade round-trip): the mirror
    /// may miss changes, so it is treated as unmigrated again.
    pub const ANCHORED_MIRROR_CURSOR: &[u8] = b"anchored_mirror_cursor";
    /// Repair-sweep cursors (last processed key / channel id) for
    /// `ANCHORED_STATE`.
    pub const ANCHORED_REPAIR_USER_CURSOR: &[u8] = b"anchored_repair_user_cursor";
    pub const ANCHORED_REPAIR_CHANNEL_CURSOR: &[u8] = b"anchored_repair_channel_cursor";
    pub const ANCHORED_REPAIR_DELEGATION_CURSOR: &[u8] = b"anchored_repair_delegation_cursor";
    /// Node's Ed25519 signing key (32 bytes).
    pub const NODE_PRIVATE_KEY: &[u8] = b"node_private_key";
    /// Local Lamport clock counter (u64 big-endian).
    pub const LAMPORT_COUNTER: &[u8] = b"lamport_counter";
    /// Total stored messages counter (u64 big-endian).
    pub const TOTAL_MESSAGES: &[u8] = b"stat_total_messages";
    /// Total news feed messages counter (u64 big-endian).
    pub const TOTAL_NEWS_MESSAGES: &[u8] = b"stat_total_news_messages";
    /// Total channel chat messages counter (u64 big-endian).
    pub const TOTAL_CHANNEL_MESSAGES: &[u8] = b"stat_total_channel_messages";
    /// Total registered users counter (u64 big-endian).
    pub const TOTAL_USERS: &[u8] = b"stat_total_users";
    /// Total channels counter (u64 big-endian).
    pub const TOTAL_CHANNELS: &[u8] = b"stat_total_channels";
    /// Sentinel: set to 1 after split counters are rebuilt (prevents repeated rebuilds).
    pub const COUNTERS_V2: &[u8] = b"stat_counters_v2";
    /// Sentinel: set to 1 after channel_type values are normalized from strings to u8.
    pub const CHANNEL_TYPE_NORMALIZED: &[u8] = b"migration_channel_type_normalized";
    /// Sentinel: set to 1 after USERS_BY_NAME is backfilled from existing USERS records.
    pub const USERS_BY_NAME_BACKFILLED: &[u8] = b"migration_users_by_name_backfilled";
    /// Sentinel: set to 1 after DELEGATIONS are backfilled into DEVICE_WALLET_MAP.
    pub const DELEGATION_MAP_BACKFILLED: &[u8] = b"migration_delegation_map_backfilled";
    /// Sentinel: set to 1 after IDENTITY_ENVELOPES is backfilled from existing
    /// MESSAGES (P-1 identity-sync index, l2-node 0.50.0+).
    pub const IDENTITY_ENVELOPES_INDEXED: &[u8] = b"migration_identity_envelopes_indexed";
    /// Sentinel: set to 1 after the `CHANNEL_META_MSGS` backfill runs
    /// (P-3b channel-metadata index, l2-node 0.53.0+; reworked and renamed
    /// `_V2` in 0.137.1 — the original key is already set on every node
    /// that had booted any prior version, which would have made a fix to
    /// the backfill itself permanently unreachable: array-encoded
    /// (sdk-rust) `ChannelCreate`/`ChannelUpdate` envelopes already on disk
    /// would never get indexed, and the newly-covered `ChannelDelete`/
    /// `Kick`/`Ban`/`Unban` types — matching `update_indexes`'s live set —
    /// would never be backfilled at all, on any version. The unversioned
    /// key is removed rather than kept as dead code; this history is the
    /// record of why `_V2` exists).
    /// No longer read since `_V3` (l2-node 0.140.0); kept as the record of
    /// which sentinel key earlier versions wrote.
    #[allow(dead_code)]
    pub const CHANNEL_META_INDEXED_V2: &[u8] = b"migration_channel_meta_indexed_v2";
    /// Sentinel: set to 1 after the `CHANNEL_META_MSGS` backfill re-runs
    /// with `ChannelAddModerator`/`ChannelRemoveModerator` added to the
    /// indexed type set (l2-node 0.140.0, moderator propagation) — so
    /// moderator grants that predate the upgrade also ride private-channel
    /// backfill. (It does not give pre-0.140.0 moderator records a
    /// `grant_msg_id`; the grant endpoint 404s for those.)
    pub const CHANNEL_META_INDEXED_V3: &[u8] = b"migration_channel_meta_indexed_v3";
    /// Sentinel: set to 1 once the one-time purge of the retired
    /// `CHANNEL_INVITES` CF has fully drained (l2-node 0.140.0). The purge
    /// is capped per boot; the sentinel is only written when a pass finds
    /// nothing left, so a large CF drains across restarts.
    pub const CHANNEL_INVITES_PURGED: &[u8] = b"migration_channel_invites_purged";
    /// Sentinel: set to 1 after the one-time purge of device mappings that
    /// only the removed K5 device-signed `/devices/register` fallback could
    /// have created (l2-node 0.142.0, `node::purge_unauthorized_device_
    /// registrations`).
    /// V2 (l2-node 0.158.0): runs again, no longer keeping a device-signed row
    /// for a limited or revoked on-chain delegation or a revoked envelope.
    pub const DEVICE_REGISTRATIONS_PURGED_V2: &[u8] = b"migration_device_registrations_purged_v2";
    /// Sentinel: set to 1 after the one-time removal of links created by
    /// `DeviceDelegation`s a device authored (l2-node 0.158.0,
    /// `node::purge_device_authored_delegations`).
    pub const DEVICE_AUTHORED_DELEGATIONS_PURGED_V1: &[u8] = b"migration_device_authored_delegations_purged_v1";
    /// Sentinel: set to 1 after the one-time removal of re-encoded copies of
    /// `DeviceDelegation`s from the identity index (l2-node 0.164.0,
    /// `node::drop_delegation_copies`).
    pub const DELEGATION_COPIES_DROPPED_V1: &[u8] = b"migration_delegation_copies_dropped_v1";
    /// Sentinel: set to 1 after the one-time rebuild of the device enc-key
    /// directory from the stored envelopes (l2-node 0.156.0,
    /// `node::rebuild_enc_key_directory`).
    pub const ENC_KEY_DIRECTORY_REBUILT_V1: &[u8] = b"migration_enc_key_directory_rebuilt_v1";
    /// Resume cursor of that rebuild: the last wallet it finished (bytes).
    pub const ENC_KEY_DIRECTORY_REBUILD_CURSOR: &[u8] = b"migration_enc_key_directory_rebuild_cursor";
    /// Sentinel: set to 1 after CHANNEL_EDIT_DELETE_MSGS/DM_EDIT_DELETE_MSGS/
    /// NEWS_EDIT_DELETE are backfilled from existing MESSAGES (audit final
    /// pre-mainnet W6, l2-node 0.95.0+).
    pub const EDIT_DELETE_MARKERS_INDEXED: &[u8] = b"migration_edit_delete_markers_indexed";
    /// Sentinel: set to 1 once every stored `DeletionRequest` (0x50) has
    /// been re-indexed (l2-node 0.151.0): verified `DELETION_REQUESTS` rows
    /// plus the request envelope in `CHANNEL_EDIT_DELETE_MSGS` /
    /// `NEWS_EDIT_DELETE` / `DM_EDIT_DELETE_MSGS`. Budget-capped per boot;
    /// resumes from `DELETION_REQUESTS_INDEX_CURSOR`.
    pub const DELETION_REQUESTS_INDEXED: &[u8] = b"migration_deletion_requests_indexed";
    /// Last `MESSAGES` key examined by the `DELETION_REQUESTS_INDEXED`
    /// migration (resume point across boots).
    pub const DELETION_REQUESTS_INDEX_CURSOR: &[u8] = b"migration_deletion_requests_index_cursor";
    /// Sentinel: set to 1 once every stored `ChannelPinMessage`/
    /// `ChannelUnpinMessage`/`ChannelMute`/`ChannelUnmute` envelope (0x19,
    /// 0x1A, 0x42, 0x43) has been indexed into `CHANNEL_META_MSGS`
    /// (l2-node 0.152.0, G6), so pins and mutes made before the upgrade
    /// ride the metadata backfill too. Budget-capped per boot; resumes from
    /// `CHANNEL_META_INDEX_V4_CURSOR`.
    pub const CHANNEL_META_INDEXED_V4: &[u8] = b"migration_channel_meta_indexed_v4";
    /// Last `MESSAGES` key examined by the `CHANNEL_META_INDEXED_V4`
    /// migration (resume point across boots).
    pub const CHANNEL_META_INDEX_V4_CURSOR: &[u8] = b"migration_channel_meta_index_v4_cursor";
    /// Sentinel: set to 1 once every stored `ChatReaction` (0x04) whose
    /// target chat message is stored has been indexed into
    /// `CHAT_REACTION_MSGS` (l2-node 0.152.0, G6). Budget-capped per boot;
    /// resumes from `CHAT_REACTIONS_INDEX_CURSOR`.
    pub const CHAT_REACTIONS_INDEXED: &[u8] = b"migration_chat_reactions_indexed";
    /// Last `MESSAGES` key examined by the `CHAT_REACTIONS_INDEXED`
    /// migration (resume point across boots).
    pub const CHAT_REACTIONS_INDEX_CURSOR: &[u8] = b"migration_chat_reactions_index_cursor";
    /// Sentinel: set to 1 once the dm-sync revision-1 migration (l2-node
    /// 0.153.0, G4) has scanned every stored `MESSAGES` row: stored
    /// `DirectMessageReaction`s are indexed into `DM_REACTION_MSGS`, and the
    /// `SettingsSync` / `KeyVaultSync` envelope that produced each wallet's
    /// CURRENT `settings_sync` / `key_vault` row has its `msg_id` recorded in
    /// that row (so dm-sync can serve it). Budget-capped per boot; resumes
    /// from `DM_SYNC_V11_INDEX_CURSOR`.
    pub const DM_SYNC_V11_INDEXED: &[u8] = b"migration_dm_sync_v11_indexed";
    /// Last `MESSAGES` key examined by the `DM_SYNC_V11_INDEXED` migration
    /// (resume point across boots).
    pub const DM_SYNC_V11_INDEX_CURSOR: &[u8] = b"migration_dm_sync_v11_index_cursor";
    /// Sentinel: set to 1 after `NEWS_REACTION_MSGS` is backfilled from existing
    /// `MESSAGES`, making the reaction ride-along retroactive rather than only
    /// covering reactions made after the upgrade (l2-node 0.121.0+).
    pub const NEWS_REACTIONS_INDEXED: &[u8] = b"migration_news_reactions_indexed";
    /// Sentinel: set to 1 after `USERS` rows are rebuilt from stored
    /// `ProfileUpdate` envelopes (l2-node 0.121.0+). `USERS` is a derived index
    /// and nothing rebuilt it, so losing it lost every display name and avatar
    /// network-wide while the signed envelopes were still on disk.
    pub const USERS_REBUILT_FROM_MESSAGES: &[u8] = b"migration_users_rebuilt_from_messages";
    /// Sentinel: set to 1 after CHANNEL_MSGS is re-keyed from `lamport_ts` (always
    /// 0 from clients) to the wall-clock `timestamp` — chronological ordering +
    /// working unread fast-skip (l2-node 0.58.0+).
    pub const CHANNEL_MSGS_TS_REINDEXED: &[u8] = b"migration_channel_msgs_ts_reindexed";
    /// Sentinel: set to 1 after device addresses are re-derived from klv1 → ogd1.
    pub const DEVICE_HRP_MIGRATED: &[u8] = b"migration_device_hrp_migrated";
    /// Sentinel: set to 1 after the reaction-count CFs are rebuilt with the v2
    /// length-prefixed key format (audit 2026-06-07 C3, l2-node 0.62.0+).
    pub const REACTION_COUNT_KEYV2: &[u8] = b"migration_reaction_count_keyv2";
    /// Unix timestamp of last successful state anchor submission (u64 big-endian).
    pub const LAST_ANCHOR_TS: &[u8] = b"last_anchor_ts";
    /// Height of the last sealed checkpoint this node submitted (or found
    /// already submitted) on-chain (u64 BE, l2-node 0.148.0).
    pub const LAST_ANCHOR_HEIGHT: &[u8] = b"last_anchor_height";
    /// Latest known Klever chain tip block height (u64 big-endian).
    /// Updated by the chain scanner on every poll cycle for dashboard sync lag.
    pub const CHAIN_TIP: &[u8] = b"chain_tip";
    /// Snapshot serve cache: block height of the most recently built cache (u64 big-endian).
    /// Diagnostic — surfaced via the admin /admin/snapshot/status endpoint.
    pub const SNAPSHOT_LAST_SERVED_HEIGHT: &[u8] = b"snapshot_last_served_height";
    /// Snapshot apply (Phase 2): block height of the most recent snapshot
    /// successfully applied locally (u64 big-endian). Written LAST in the
    /// apply pipeline — its presence means the apply completed atomically
    /// (CFs cleared, chunks written, cursor + counters committed). If a
    /// crash leaves the rollback checkpoint directory present but this
    /// sentinel absent, the next boot restores from the checkpoint.
    pub const SNAPSHOT_APPLIED_AT_HEIGHT: &[u8] = b"snapshot_applied_at_height";
    /// Snapshot apply: path of an in-flight rollback checkpoint, if any.
    /// Set BEFORE the destructive apply phase; cleared after the apply
    /// completes AND the chain scanner has advanced past the cutoff height
    /// (proving the snapshot was good). Empty = no rollback pending.
    pub const SNAPSHOT_ROLLBACK_DIR: &[u8] = b"snapshot_rollback_dir";
    /// DM retention reaper (audit final pre-mainnet W11, l2-node 0.101.0+):
    /// persisted cursor for the `DM_MESSAGES`/`MESSAGES` sweep — the raw key
    /// bytes to resume `iter_cf_from` at on the next tick. Absent/empty =
    /// resume from the start of the CF. Persisting this (rather than keeping
    /// it in-memory only) means a large post-upgrade backlog drains
    /// incrementally across restarts instead of restarting from scratch.
    pub const DM_REAP_CURSOR_MESSAGES: &[u8] = b"dm_reap_cursor_messages";
    /// DM retention reaper: persisted cursor for the `DM_CONVERSATIONS` sweep.
    pub const DM_REAP_CURSOR_CONVERSATIONS: &[u8] = b"dm_reap_cursor_conversations";
    /// DM retention reaper: persisted cursor for the `DM_EDIT_DELETE_MSGS` sweep.
    pub const DM_REAP_CURSOR_EDIT_DELETE: &[u8] = b"dm_reap_cursor_edit_delete";
    /// DM retention reaper: persisted cursor for the `DM_REACTION_MSGS` sweep
    /// (l2-node 0.153.0).
    pub const DM_REAP_CURSOR_REACTIONS: &[u8] = b"dm_reap_cursor_reactions";
    /// Notification retention reaper (audit final pre-mainnet W31, l2-node
    /// 0.104.0+): persisted cursor for the `NOTIFICATIONS` sweep. Same
    /// resume-across-restarts rationale as the DM reaper cursors above.
    pub const NOTIFICATION_REAP_CURSOR: &[u8] = b"notification_reap_cursor";
    /// Device-enc-key tombstone reaper (audit final pre-mainnet W15, l2-node
    /// 0.105.0+): persisted cursor for the `DEVICE_ENC_KEYS` sweep. Same
    /// resume-across-restarts rationale as the DM/notification reaper cursors above.
    pub const DEVICE_ENC_TOMBSTONE_REAP_CURSOR: &[u8] = b"device_enc_tombstone_reap_cursor";
    /// Pending-channel-delete-claim reaper (audit final pre-mainnet W14, l2-node
    /// 0.106.0+): persisted cursor for the `PENDING_CHANNEL_DELETES` sweep. Same
    /// resume-across-restarts rationale as the reaper cursors above.
    pub const CHANNEL_DELETE_CLAIM_REAP_CURSOR: &[u8] = b"channel_delete_claim_reap_cursor";
    /// Pending-channel-member-removal-claim reaper (W18 residual, l2-node
    /// 0.108.0+): persisted cursor for the `PENDING_CHANNEL_MEMBER_REMOVALS`
    /// sweep. Same resume-across-restarts rationale as the reaper cursors above.
    pub const CHANNEL_MEMBER_REMOVAL_REAP_CURSOR: &[u8] = b"channel_member_removal_reap_cursor";
    /// Identity-staleness sweep (design doc "Closing the Identity-Sync
    /// Coverage Gap"): persisted cursor for the `USERS` sweep. Same
    /// resume-across-restarts rationale as the reaper cursors above.
    pub const IDENTITY_STALENESS_CURSOR: &[u8] = b"identity_staleness_cursor";
    /// Channel-creator verification sweep, priority lane (audit
    /// 2026-09-29 v2 redesign): highest channel_id fully covered so far
    /// against the SC's own authoritative `1..=channel_count` id space
    /// (`ChainScanner::sweep_channel_verification`). Every id beyond this
    /// mark gets checked before the round-robin lane below spends any
    /// remaining per-tick budget — this is what closes a new squatting
    /// attempt fast.
    pub const CHANNEL_VERIFY_HIGH_WATER: &[u8] = b"channel_verify_high_water";
    /// Channel-creator verification sweep, round-robin lane: persisted
    /// cursor re-walking the FULL `1..=channel_count` id space (including
    /// already-verified ids), wrapping at the end. Same resume-across-
    /// restarts rationale as the reaper cursors above — catches a channel
    /// ownership transfer whose on-chain event fell into a permanent scan
    /// gap, or a row imported via snapshot bootstrap that inherited
    /// another node's verdict with no independent check, neither of which
    /// the priority lane alone (which only looks at NEW ids) would ever
    /// revisit.
    pub const CHANNEL_VERIFY_ROUND_ROBIN_CURSOR: &[u8] = b"channel_verify_round_robin_cursor";
    /// Channel-creator verification sweep, out-of-range lane: persisted
    /// cursor for the space above `channel_count` (audit round 5). A
    /// naive version of this lane always restarted its scan at
    /// `channel_count + 1` every tick — a code+security re-audit found
    /// that as few as ~13 cheap attacker-planted out-of-range rows at the
    /// LOWEST ids could occupy the lane's entire per-tick RPC budget
    /// forever, permanently hiding any real target planted above them
    /// (rounds 3.1 AND 4's attempted fixes each reduced the cost of this
    /// attack without removing the underlying unbounded/reactive
    /// resource — see [[feedback_fixes_cause_regressions]]). A rotating
    /// cursor guarantees eventual coverage of the WHOLE out-of-range set
    /// regardless of how much cheap padding sits at the bottom — paired
    /// with `PUBLIC_CHANNEL_ID_MARGIN` (validation-time bound on
    /// `ChannelCreate`, see `messages::validation`) that keeps the
    /// out-of-range set itself small, rather than merely raising the
    /// cost of padding it. Snapped forward to `channel_count + 1`
    /// whenever it falls behind the frontier (an id that became `<=
    /// channel_count` is Lane 1/Lane 3's job now, not this lane's).
    pub const CHANNEL_VERIFY_OUT_OF_RANGE_CURSOR: &[u8] = b"channel_verify_out_of_range_cursor";
    /// Cache of the SC's `channel_count` (from `sc_views::get_stats`),
    /// refreshed every `sweep_channel_verification` tick (audit round 5).
    /// Used by `messages::validation::validate_channel_create` to bound a
    /// Public/ReadPublic `channel_id` to `PUBLIC_CHANNEL_ID_MARGIN` above
    /// this cached value — the same "bound the untrusted input, don't
    /// just make it more expensive to abuse" pattern already proven for
    /// `PRIVATE_CHANNEL_ID_FLOOR`. `0` (default/absent) means "unknown"
    /// and the bound is NOT enforced (fail-open) — either the sweep
    /// hasn't run its first tick yet, or `[channel_verify]` is disabled
    /// entirely; both must never brick legitimate channel creation.
    pub const LAST_KNOWN_CHANNEL_COUNT: &[u8] = b"last_known_channel_count";
    /// Chain-scanner pagination gaps (audit 2026-09-28): a single
    /// JSON-serialized, capped `Vec<GapRecord>` (see
    /// `chain::scanner::GapRecord`) of block ranges the catch-up scan gave
    /// up on as permanently unreachable
    /// (`chain::scanner::PageOutcome::CapExceededTooDeep`). Read by
    /// `MetricsCollector` for `MetricsSnapshot::klever_scan_gap_count` so
    /// the dashboard stops reporting a gapped node as fully synced.
    pub const CHAIN_SCAN_GAPS: &[u8] = b"chain_scan_gaps";
    /// Monotonic lifetime total of blocks covered by every recorded chain-
    /// scan gap (audit 2026-09-29), as a big-endian `u64`. Separate from
    /// `CHAIN_SCAN_GAPS` above because that list is CAPPED (oldest dropped
    /// first) — deriving a "total blocks missed" figure from it alone
    /// would let the reported total DECREASE as a node accumulates more
    /// gaps than the cap, exactly the silently-reassuring-metric problem
    /// this feature exists to eliminate. Only ever incremented, in
    /// lockstep with a genuine (deduped) new `CHAIN_SCAN_GAPS` append —
    /// see `ChainScanner::record_chain_scan_gap`.
    pub const CHAIN_SCAN_GAP_BLOCKS_TOTAL: &[u8] = b"chain_scan_gap_blocks_total";
    /// Monotonic lifetime counter (big-endian `u64`) of channel-
    /// verification alerts: a `NoOnChainBacking` result (a channel claims
    /// Public/ReadPublic with zero on-chain backing) or a tombstone-
    /// poisoning mismatch (a squat-then-delete signature) — see
    /// `ChainScanner::verify_one_channel_creator`/
    /// `check_tombstoned_channel_for_poisoning`. Before this counter
    /// (audit 2026-09-29), both signals were `warn!`-log-only, unlike the
    /// chain-scan-gap fix in the same pass, which got a proper metrics
    /// field — an operator without active log scraping had no way to
    /// learn a squat or poisoning attempt occurred at all.
    pub const CHANNEL_VERIFICATION_ALERTS_TOTAL: &[u8] = b"channel_verification_alerts_total";
    /// Rotating cursor (raw `CHANNELS` key bytes, currently 8-byte BE
    /// channel_id) for the periodic channel-backfill retry sweep
    /// (`NetworkService::retry_incomplete_channel_backfills`, l2-node
    /// 0.136.0). Bounds the sweep's per-tick cost to a fixed batch size
    /// regardless of total channel count — the same reasoning as
    /// `ChainScanner::sweep_channel_verification`'s round-robin lane.
    /// Empty means "start from the beginning" (initial state, and
    /// whenever a sweep reaches the end of the table).
    pub const CHANNEL_BACKFILL_RETRY_CURSOR: &[u8] = b"channel_backfill_retry_cursor";
    /// Rotating cursor (raw `LOCAL_CHANNEL_FED` key bytes) for the periodic
    /// private-channel-sync retry sweep
    /// (`NetworkService::retry_incomplete_private_channel_syncs`, l2-node
    /// 0.138.0). Separate from `CHANNEL_BACKFILL_RETRY_CURSOR` so the two
    /// sweeps progress independently. Empty means "start from the
    /// beginning".
    pub const PRIVATE_CHANNEL_SYNC_RETRY_CURSOR: &[u8] = b"private_channel_sync_retry_cursor";
    /// Rotating cursor (raw `LOCAL_CHANNEL_HOMES_BY_WALLET` key bytes) for
    /// the periodic HOMES private-channel-sync retry sweep
    /// (`NetworkService::retry_incomplete_private_channel_syncs_homes`,
    /// l2-node 0.150.0). Independent of `PRIVATE_CHANNEL_SYNC_RETRY_CURSOR`.
    /// Empty means "start from the beginning".
    pub const PRIVATE_CHANNEL_SYNC_HOMES_RETRY_CURSOR: &[u8] = b"private_channel_sync_homes_retry_cursor";
    /// Resume cursor of the boot-time `LOCAL_CHANNEL_HOMES_BY_WALLET`
    /// rebuild (`Storage::rebuild_local_channel_homes_wallet_index`, l2-node
    /// 0.150.0): one pass byte (0 = adding missing entries from
    /// `LOCAL_CHANNEL_HOMES`, 1 = removing orphan index entries) followed by
    /// the last key examined in that pass. Present only while a budget-
    /// capped rebuild is unfinished; deleted on completion (the rebuild runs
    /// again from the start on the next boot).
    pub const HOMES_WALLET_INDEX_CURSOR: &[u8] = b"homes_wallet_index_cursor";
    /// Sentinel: set to 1 once the one-time `LOCAL_CHANNEL_HOMES` seeding
    /// pass over `CHANNEL_MEMBERS ∩ (LOCAL_DM_USERS ∪ CHANNEL_READ_STATE)`
    /// has reached the end of the private-channel member range (l2-node
    /// 0.149.0). Until it is set, no membership change schedules a private
    /// channel for cleanup (the evidence set is still incomplete).
    pub const PRIVATE_CHANNEL_HOMES_SEEDED_V1: &[u8] = b"migration_private_channel_homes_seeded_v1";
    /// Resume cursor (raw `CHANNEL_MEMBERS` key) for that seeding pass, so a
    /// budget-capped boot continues where it stopped. Deleted on completion.
    pub const PRIVATE_CHANNEL_HOMES_SEED_CURSOR: &[u8] = b"migration_private_channel_homes_seed_cursor";
    /// Unix ms at which this node first ran a release with the private-
    /// channel lifecycle (l2-node 0.149.0). No cleanup deadline is ever
    /// earlier than this plus `[private_channels] purge_grace_hours`.
    pub const PRIVATE_LIFECYCLE_MIGRATED_AT_MS: &[u8] = b"private_lifecycle_migrated_at_ms";
    /// Chain cursor stamp written in the same batch as `CHAIN_CURSOR` by
    /// this release (`set_chain_cursor_with_mirror`). Behind `CHAIN_CURSOR`
    /// at boot means another (older) binary ran the scanner meanwhile — it
    /// recorded no local-channel evidence, so every pending cleanup deadline
    /// is re-armed to `now + grace` (same detection as
    /// `ANCHORED_MIRROR_CURSOR`).
    pub const PRIVATE_LIFECYCLE_CHAIN_CURSOR: &[u8] = b"private_lifecycle_chain_cursor";
    /// Rotating scan cursor (a raw `PRIVATE_CHANNEL_LIFECYCLE` key) of the
    /// private-channel purge reaper (`Storage::run_private_channel_purge_
    /// pass`, l2-node 0.149.0): each pass reads one bounded page from here,
    /// so no row can be starved by rows before it. Empty / absent = from
    /// the start.
    pub const PRIVATE_CHANNEL_PURGE_CURSOR: &[u8] = b"private_channel_purge_cursor";
    /// Sentinel: set to 1 once the key-epoch arbitration migration
    /// (`Storage::migrate_channel_key_commits`, l2-node 0.143.0) has written
    /// `legacy` `CHANNEL_KEY_COMMITS` rows for every pre-existing channel
    /// `(scope, epoch)` and back-filled `msg_id` into existing channel-scope
    /// `CHANNEL_KEYS` records. Only set on full success.
    pub const KEY_COMMITS_MIGRATED_V1: &[u8] = b"migration_key_commits_v1";
    /// Sentinel: set to 1 once Phase A of the key-commit migration wrote a
    /// `legacy` commit row for every pre-existing channel `(scope, epoch)`.
    /// From then on a missing commit row means "none" (no scan needed).
    /// Cleared by `ogmara-node db drop-cf channel_key_commits`.
    pub const KEY_COMMITS_LEGACY_ROWS_V1: &[u8] = b"migration_key_commits_legacy_rows_v1";
    /// Resume cursor (raw `MESSAGES` key = msg_id) for the `msg_id`
    /// back-fill phase of the key-commit migration, so an interrupted or
    /// budget-capped pass resumes instead of restarting. Deleted on success.
    pub const KEY_COMMITS_MIGRATION_CURSOR: &[u8] = b"migration_key_commits_v1_cursor";
}

/// Snapshot bootstrap (spec 11-snapshot-sync.md).
pub mod snapshot {
    use super::cf;

    /// Column families included in a state snapshot, in deterministic order.
    ///
    /// The Merkle `snapshot_root` is computed by concatenating per-CF roots in
    /// this exact order, so the array MUST NOT be reordered between releases
    /// without bumping the snapshot manifest version. Receivers verify by
    /// recomputing the root with the same ordering.
    ///
    /// All entries are SC-derived: they are written by the chain scanner from
    /// Ogmara KApp events. Receivers can therefore catch up forward-scan from
    /// the snapshot height without re-deriving anything from local gossip.
    ///
    /// **NOTE — `DEVICE_WALLET_MAP` and `WALLET_DEVICES` are intentionally
    /// excluded.** They are fully derivable from `DELEGATIONS` (the chain
    /// scanner's existing `backfill_delegation_map` builds them from
    /// `DELEGATIONS` alone). Excluding them keeps device↔wallet linkages
    /// behind the same authentication boundary as `GET /api/v1/devices`
    /// rather than ship them in bulk to any peer that asks. Phase 2 apply
    /// path re-derives these CFs locally after receiving the snapshot.
    ///
    /// Since manifest v2 (l2-node 0.148.0) only the anchored chain mirror:
    /// its rows are served from a SEALED checkpoint (state at the manifest's
    /// `block_height`) and verified by the receiver against the final
    /// canonical anchored root on-chain. Gossip state (profiles, channel
    /// metadata, memberships) cannot be verified that way and is no longer
    /// shipped; a bootstrapped node gets it through the signed sync paths.
    pub const DOMAIN_CFS: &[&str] = &[cf::ANCHORED_STATE];

    /// Snapshot manifest format version.
    /// v2 (0.148.0): chain-mirror-only content from a sealed checkpoint.
    pub const MANIFEST_VERSION: u8 = 2;

    /// Domain-separation tag for the snapshot root hash.
    /// Prevents a snapshot root from being mistaken for a state root or message
    /// hash if both end up signed by the same Ed25519 key.
    pub const SNAPSHOT_ROOT_DOMAIN: &[u8] = b"ogmara-snapshot-v1";

    /// Chunk-payload compression codec identifier (manifest.codec field).
    pub mod codec {
        /// zstd at level 3 (default).
        pub const ZSTD: u8 = 0;
        /// No compression (uncompressed serialized payload).
        pub const NONE: u8 = 1;
    }
}

/// Encode a channel message index key: (channel_id, lamport_ts, msg_id).
///
/// Uses big-endian encoding for natural sort order.
pub fn encode_channel_msg_key(channel_id: u64, lamport_ts: u64, msg_id: &[u8; 32]) -> Vec<u8> {
    let mut key = Vec::with_capacity(8 + 8 + 32);
    key.extend_from_slice(&channel_id.to_be_bytes());
    key.extend_from_slice(&lamport_ts.to_be_bytes());
    key.extend_from_slice(msg_id);
    key
}

/// Length of the `(timestamp:8, msg_id:32)` suffix shared by both
/// `encode_channel_msg_key` and `encode_dm_msg_key` — the only variable part
/// is the prefix (channel_id or conversation_id).
const MESSAGE_KEY_SUFFIX_LEN: usize = 8 + 32;

/// Build an upper-bound key for a channel/DM message prefix: guaranteed to
/// sort at or after any real message key with that prefix, since no real
/// `(timestamp, msg_id)` suffix can exceed all-`0xFF` bytes. Used with
/// `reverse_iter_cf`/`seek_for_prev` to seek to the newest message in a
/// channel or conversation without needing a known cursor.
pub fn message_key_upper_bound(prefix: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(prefix.len() + MESSAGE_KEY_SUFFIX_LEN);
    key.extend_from_slice(prefix);
    key.extend(std::iter::repeat(0xFFu8).take(MESSAGE_KEY_SUFFIX_LEN));
    key
}

/// Encode an identity-envelope index key: `(wallet, 0xFF, msg_type, timestamp,
/// msg_id)` (P-1 identity-sync, l2-node 0.50.0+). Big-endian timestamp for
/// natural chronological sort. The `0xFF` separator delimits the variable-length
/// wallet address from the fixed-width tail, so a prefix of `wallet ++ 0xFF`
/// selects exactly one wallet's identity envelopes (and `wallet ++ 0xFF ++
/// msg_type` selects one message type). `0xFF` cannot appear in a bech32
/// `klv1…`/`ogd1…` address, so the boundary is unambiguous.
pub fn encode_identity_envelope_key(
    wallet_address: &str,
    msg_type: u8,
    timestamp: u64,
    msg_id: &[u8; 32],
) -> Vec<u8> {
    let addr = wallet_address.as_bytes();
    let mut key = Vec::with_capacity(addr.len() + 1 + 1 + 8 + 32);
    key.extend_from_slice(addr);
    key.push(0xFF);
    key.push(msg_type);
    key.extend_from_slice(&timestamp.to_be_bytes());
    key.extend_from_slice(msg_id);
    key
}

/// Prefix of a wallet's identity envelopes of one type with one timestamp.
pub fn identity_envelope_time_prefix(wallet_address: &str, msg_type: u8, timestamp: u64) -> Vec<u8> {
    let mut key = encode_identity_envelope_key(wallet_address, msg_type, timestamp, &[0; 32]);
    key.truncate(key.len() - 32);
    key
}

/// Encode a channel-metadata index key: `(channel_id, msg_type, timestamp,
/// msg_id)` (P-3b). Big-endian for natural sort. A prefix of the 8-byte
/// `channel_id` selects exactly one channel's metadata envelopes.
pub fn encode_channel_meta_key(
    channel_id: u64,
    msg_type: u8,
    timestamp: u64,
    msg_id: &[u8; 32],
) -> Vec<u8> {
    let mut key = Vec::with_capacity(8 + 1 + 8 + 32);
    key.extend_from_slice(&channel_id.to_be_bytes());
    key.push(msg_type);
    key.extend_from_slice(&timestamp.to_be_bytes());
    key.extend_from_slice(msg_id);
    key
}

/// Prefix selecting all identity envelopes for one wallet: `wallet ++ 0xFF`.
pub fn identity_envelope_prefix(wallet_address: &str) -> Vec<u8> {
    let addr = wallet_address.as_bytes();
    let mut p = Vec::with_capacity(addr.len() + 1);
    p.extend_from_slice(addr);
    p.push(0xFF);
    p
}

/// Encode a DM message index key: (conversation_id, timestamp, msg_id).
pub fn encode_dm_msg_key(conversation_id: &[u8; 32], timestamp: u64, msg_id: &[u8; 32]) -> Vec<u8> {
    let mut key = Vec::with_capacity(32 + 8 + 32);
    key.extend_from_slice(conversation_id);
    key.extend_from_slice(&timestamp.to_be_bytes());
    key.extend_from_slice(msg_id);
    key
}

/// Encode a DM conversation list key: (user_address_bytes, last_activity_ts, conversation_id).
pub fn encode_dm_conversation_key(
    user_address: &[u8],
    last_activity_ts: u64,
    conversation_id: &[u8; 32],
) -> Vec<u8> {
    let mut key = Vec::with_capacity(user_address.len() + 8 + 32);
    key.extend_from_slice(user_address);
    // Negate timestamp for reverse-chronological order (most recent first)
    key.extend_from_slice(&(!last_activity_ts).to_be_bytes());
    key.extend_from_slice(conversation_id);
    key
}

/// Encode a `LOCAL_DM_USERS` value: (first_seen_ms, last_active_ms) as two
/// big-endian u64s. Fixed 16 bytes — no serde overhead for this hot-path row.
pub fn encode_local_dm_user(first_seen_ms: u64, last_active_ms: u64) -> [u8; 16] {
    let mut v = [0u8; 16];
    v[0..8].copy_from_slice(&first_seen_ms.to_be_bytes());
    v[8..16].copy_from_slice(&last_active_ms.to_be_bytes());
    v
}

/// Decode a `LOCAL_DM_USERS` value into (first_seen_ms, last_active_ms).
/// Returns `None` if the row is malformed (wrong length).
pub fn decode_local_dm_user(value: &[u8]) -> Option<(u64, u64)> {
    if value.len() != 16 {
        return None;
    }
    let first = u64::from_be_bytes(value[0..8].try_into().ok()?);
    let last = u64::from_be_bytes(value[8..16].try_into().ok()?);
    Some((first, last))
}

/// Encode a news feed index key: (timestamp, msg_id).
pub fn encode_news_key(timestamp: u64, msg_id: &[u8; 32]) -> Vec<u8> {
    let mut key = Vec::with_capacity(8 + 32);
    // Negate timestamp for reverse-chronological order
    key.extend_from_slice(&(!timestamp).to_be_bytes());
    key.extend_from_slice(msg_id);
    key
}

/// Encode a news-by-tag index key: (tag, timestamp, msg_id).
///
/// `tag` MUST already be in canonical normalized form (`util::normalize_tag`,
/// protocol §3.5) — the index only ever stores and is only ever queried on
/// that form.
pub fn encode_news_by_tag_key(tag: &str, timestamp: u64, msg_id: &[u8; 32]) -> Vec<u8> {
    let tag_bytes = tag.as_bytes();
    let mut key = Vec::with_capacity(2 + tag_bytes.len() + 8 + 32);
    // Length-prefix the tag for clean key boundaries
    key.extend_from_slice(&(tag_bytes.len() as u16).to_be_bytes());
    key.extend_from_slice(tag_bytes);
    key.extend_from_slice(&(!timestamp).to_be_bytes());
    key.extend_from_slice(msg_id);
    key
}

/// The `NEWS_BY_TAG` key prefix that selects every entry for one canonical
/// tag: `(u16 len, tag_bytes)`. Iterating this prefix yields the tag's posts
/// newest-first (the timestamp is stored inverted).
pub fn news_by_tag_prefix(tag: &str) -> Vec<u8> {
    let tag_bytes = tag.as_bytes();
    let mut p = Vec::with_capacity(2 + tag_bytes.len());
    p.extend_from_slice(&(tag_bytes.len() as u16).to_be_bytes());
    p.extend_from_slice(tag_bytes);
    p
}

/// Decode `(timestamp, msg_id)` from a `NEWS_BY_TAG` key. Returns `None` if
/// the key is too short for the recorded tag length + 8 + 32 tail.
pub fn decode_news_by_tag_key(key: &[u8]) -> Option<(u64, [u8; 32])> {
    if key.len() < 2 {
        return None;
    }
    let tag_len = u16::from_be_bytes([key[0], key[1]]) as usize;
    let ts_at = 2 + tag_len;
    let id_at = ts_at + 8;
    if key.len() < id_at + 32 {
        return None;
    }
    let inv_ts = u64::from_be_bytes(key[ts_at..ts_at + 8].try_into().ok()?);
    let msg_id: [u8; 32] = key[id_at..id_at + 32].try_into().ok()?;
    Some((!inv_ts, msg_id))
}

/// Encode a `HOT_TOPICS_LOCAL` / `HOT_TOPICS_MERGED` key: `bucket_hour:u64 BE
/// ++ tag_bytes`. Non-inverted BE hour so a range over `[lo_hour, hi_hour]`
/// is a contiguous scan and stale-bucket eviction is a bounded forward walk.
/// `tag` MUST be canonical normalized form (`util::normalize_tag`).
pub fn encode_hot_topics_key(bucket_hour: u64, tag: &str) -> Vec<u8> {
    let tag_bytes = tag.as_bytes();
    let mut key = Vec::with_capacity(8 + tag_bytes.len());
    key.extend_from_slice(&bucket_hour.to_be_bytes());
    key.extend_from_slice(tag_bytes);
    key
}

/// Decode `(bucket_hour, tag)` from a hot-topics key. `None` if the key is
/// shorter than the 8-byte hour prefix or the tag bytes aren't UTF-8.
pub fn decode_hot_topics_key(key: &[u8]) -> Option<(u64, &str)> {
    if key.len() < 8 {
        return None;
    }
    let bucket_hour = u64::from_be_bytes(key[0..8].try_into().ok()?);
    let tag = std::str::from_utf8(&key[8..]).ok()?;
    Some((bucket_hour, tag))
}

/// Milliseconds per rolling-window bucket (1 hour). A `NewsPost`'s
/// `bucket_hour` is `envelope.timestamp / HOT_TOPICS_BUCKET_MS`, derived from
/// the post's own signed timestamp so every node buckets it identically.
pub const HOT_TOPICS_BUCKET_MS: u64 = 3_600_000;

/// Encode a news-by-author index key: (author_address, timestamp, msg_id).
pub fn encode_news_by_author_key(author: &str, timestamp: u64, msg_id: &[u8; 32]) -> Vec<u8> {
    let author_bytes = author.as_bytes();
    let mut key = Vec::with_capacity(author_bytes.len() + 1 + 8 + 32);
    key.extend_from_slice(author_bytes);
    key.push(0xFF); // separator
    key.extend_from_slice(&(!timestamp).to_be_bytes());
    key.extend_from_slice(msg_id);
    key
}

/// Encode a delegation key: (user_address, device_pub_key_hex).
pub fn encode_delegation_key(user_address: &str, device_pub_key: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(user_address.len() + 1 + device_pub_key.len());
    key.extend_from_slice(user_address.as_bytes());
    key.push(0xFF); // separator
    key.extend_from_slice(device_pub_key.as_bytes());
    key
}

/// Encode a follow key: (follower, followed) separated by 0xFF.
pub fn encode_follow_key(follower: &str, followed: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(follower.len() + 1 + followed.len());
    key.extend_from_slice(follower.as_bytes());
    key.push(0xFF);
    key.extend_from_slice(followed.as_bytes());
    key
}

/// Encode a USERS_BY_NAME key: (display_name_lower, 0x00, klever_address).
///
/// Display names are lowercased before insertion so prefix scans are
/// case-insensitive. The 0x00 separator distinguishes the name from the
/// address suffix and is below the printable ASCII range, ensuring
/// prefix-scan with just the name bytes matches every entry that starts
/// with that name (e.g. "ali" matches "alice" and "alicesimon").
///
/// Caller is responsible for lowercasing the name.
pub fn encode_users_by_name_key(display_name_lower: &str, klever_address: &str) -> Vec<u8> {
    let name_bytes = display_name_lower.as_bytes();
    let addr_bytes = klever_address.as_bytes();
    let mut key = Vec::with_capacity(name_bytes.len() + 1 + addr_bytes.len());
    key.extend_from_slice(name_bytes);
    key.push(0x00);
    key.extend_from_slice(addr_bytes);
    key
}

/// Decode a USERS_BY_NAME key into (display_name_lower, klever_address).
///
/// Returns `None` if the key doesn't contain the expected 0x00 separator
/// or the address suffix isn't valid UTF-8. Used by the search endpoint
/// to materialize results from index hits.
pub fn decode_users_by_name_key(key: &[u8]) -> Option<(&str, &str)> {
    let sep = key.iter().position(|&b| b == 0x00)?;
    let name = std::str::from_utf8(&key[..sep]).ok()?;
    let addr = std::str::from_utf8(&key[sep + 1..]).ok()?;
    Some((name, addr))
}

// --- News Engagement key encoding ---

/// Encode a news reaction key: (msg_id, emoji, author).
pub fn encode_news_reaction_key(msg_id: &[u8; 32], emoji: &str, author: &str) -> Vec<u8> {
    let emoji_bytes = emoji.as_bytes();
    let author_bytes = author.as_bytes();
    let mut key = Vec::with_capacity(32 + 2 + emoji_bytes.len() + 1 + author_bytes.len());
    key.extend_from_slice(msg_id);
    key.extend_from_slice(&(emoji_bytes.len() as u16).to_be_bytes());
    key.extend_from_slice(emoji_bytes);
    key.push(0xFF);
    key.extend_from_slice(author_bytes);
    key
}

/// Encode a reaction count key: (msg_id, len(emoji), emoji).
///
/// The emoji is u16-length-prefixed (audit 2026-06-07 C3) — matching
/// `encode_news_reaction_key` — so the format is unambiguous and robust if a
/// suffix is ever appended. v2 format; counts are rebuilt from
/// `NEWS_REACTIONS` by the `reaction_count_keyv2` migration.
pub fn encode_reaction_count_key(msg_id: &[u8; 32], emoji: &str) -> Vec<u8> {
    let emoji_bytes = emoji.as_bytes();
    let mut key = Vec::with_capacity(32 + 2 + emoji_bytes.len());
    key.extend_from_slice(msg_id);
    key.extend_from_slice(&(emoji_bytes.len() as u16).to_be_bytes());
    key.extend_from_slice(emoji_bytes);
    key
}

/// Decode the emoji from a v2 reaction-count key produced by
/// [`encode_reaction_count_key`] / [`encode_chat_reaction_count_key`]:
/// `msg_id(32) ++ u16 len ++ emoji`. Returns `None` on a malformed/old-format
/// key (the migration rebuilds the CF, so old-format keys are cleared).
pub fn decode_reaction_count_emoji(key: &[u8]) -> Option<String> {
    if key.len() < 34 {
        return None;
    }
    let len = u16::from_be_bytes([key[32], key[33]]) as usize;
    let emoji_bytes = key.get(34..34 + len)?;
    String::from_utf8(emoji_bytes.to_vec()).ok()
}

/// Encode a repost key: (original_id, reposter_address).
pub fn encode_repost_key(original_id: &[u8; 32], reposter: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(32 + reposter.len());
    key.extend_from_slice(original_id);
    key.extend_from_slice(reposter.as_bytes());
    key
}

/// Encode a bookmark key: (user_address, timestamp, msg_id).
pub fn encode_bookmark_key(user_address: &str, timestamp: u64, msg_id: &[u8; 32]) -> Vec<u8> {
    let addr_bytes = user_address.as_bytes();
    let mut key = Vec::with_capacity(addr_bytes.len() + 1 + 8 + 32);
    key.extend_from_slice(addr_bytes);
    key.push(0xFF);
    key.extend_from_slice(&(!timestamp).to_be_bytes()); // newest first
    key.extend_from_slice(msg_id);
    key
}

// --- Channel Administration key encoding ---

/// Encode a channel moderator key: (channel_id, address).
pub fn encode_channel_moderator_key(channel_id: u64, address: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(8 + address.len());
    key.extend_from_slice(&channel_id.to_be_bytes());
    key.extend_from_slice(address.as_bytes());
    key
}

/// Encode a channel ban key: (channel_id, address).
pub fn encode_channel_ban_key(channel_id: u64, address: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(8 + address.len());
    key.extend_from_slice(&channel_id.to_be_bytes());
    key.extend_from_slice(address.as_bytes());
    key
}

/// Encode a channel pin key: (channel_id, pin_order).
pub fn encode_channel_pin_key(channel_id: u64, pin_order: u32, msg_id: &[u8; 32]) -> Vec<u8> {
    let mut key = Vec::with_capacity(8 + 4 + 32);
    key.extend_from_slice(&channel_id.to_be_bytes());
    key.extend_from_slice(&pin_order.to_be_bytes());
    key.extend_from_slice(msg_id);
    key
}

/// Encode a channel member key: (channel_id, address).
pub fn encode_channel_member_key(channel_id: u64, address: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(8 + address.len());
    key.extend_from_slice(&channel_id.to_be_bytes());
    key.extend_from_slice(address.as_bytes());
    key
}

/// Prefix for a wallet's `LOCAL_CHANNEL_FED` entries: (wallet, 0xFF). Prefix
/// iteration counts/lists the channels that wallet has federated to this node.
pub fn encode_local_channel_fed_prefix(wallet: &str) -> Vec<u8> {
    let mut p = wallet.as_bytes().to_vec();
    p.push(0xFF);
    p
}

/// Encode a `LOCAL_CHANNEL_FED` key: (wallet, 0xFF, channel_id_be8).
pub fn encode_local_channel_fed_key(wallet: &str, channel_id: u64) -> Vec<u8> {
    let mut key = encode_local_channel_fed_prefix(wallet);
    key.extend_from_slice(&channel_id.to_be_bytes());
    key
}

/// Encode a `LOCAL_CHANNEL_HOMES` key: (channel_id_be8, wallet).
pub fn encode_local_channel_home_key(channel_id: u64, wallet: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(8 + wallet.len());
    key.extend_from_slice(&channel_id.to_be_bytes());
    key.extend_from_slice(wallet.as_bytes());
    key
}

/// Encode a `LOCAL_CHANNEL_HOMES_BY_WALLET` key: (wallet, 0xFF,
/// channel_id_be8) — byte-identical to [`encode_local_channel_fed_key`].
/// Takes raw wallet bytes (a HOMES key's wallet suffix); pass
/// `wallet.as_bytes()` for an address string.
pub fn encode_local_channel_home_wallet_key(wallet: &[u8], channel_id: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(wallet.len() + 1 + 8);
    key.extend_from_slice(wallet);
    key.push(0xFF);
    key.extend_from_slice(&channel_id.to_be_bytes());
    key
}

/// Encode a `(wallet, 0xFF, channel_id_be8)` key, e.g. for
/// `CHANNELS_BY_MEMBER`.
pub fn encode_wallet_channel_key(wallet: &[u8], channel_id: u64) -> Vec<u8> {
    encode_local_channel_home_wallet_key(wallet, channel_id)
}

/// Split a `(wallet, 0xFF, channel_id_be8)` key (`LOCAL_CHANNEL_FED`,
/// `LOCAL_CHANNEL_HOMES_BY_WALLET`, `CHANNELS_BY_MEMBER`) into `(wallet bytes, channel_id)`.
/// `None` for a key of any other shape.
pub fn decode_wallet_channel_key(key: &[u8]) -> Option<(&[u8], u64)> {
    if key.len() < 10 {
        return None;
    }
    let (wallet, rest) = key.split_at(key.len() - 9);
    if rest[0] != 0xFF {
        return None;
    }
    let cid = u64::from_be_bytes(<[u8; 8]>::try_from(&rest[1..]).ok()?);
    Some((wallet, cid))
}

/// Kind byte for `CHANNEL_ROLE_WATERMARKS` keys (spec 03 §3.5).
pub mod role_watermark_kind {
    /// `removed`: a `ChannelKick` or `ChannelBan` removed the address (the
    /// join gate's removal cutoff, protocol §3.9.1 rule 7). A voluntary
    /// `ChannelLeave` does NOT write it.
    pub const REMOVED: u8 = 0x01;
    /// `moderator_removed`: a `ChannelRemoveModerator` demoted the address
    /// (kills its older grants, protocol §3.9.1 rule 8).
    pub const MODERATOR_REMOVED: u8 = 0x02;
    /// `unbanned`: a `ChannelUnban` of the address (l2-node 0.162.0). Older
    /// bans of it that arrive later are not stored, and older bans of a
    /// wallet's linked devices no longer count for the wallet.
    pub const UNBANNED: u8 = 0x03;
    /// `unmuted`: the same for a `ChannelUnmute`.
    pub const UNMUTED: u8 = 0x04;
}

/// Encode a `CHANNEL_MEMBERSHIP_INDEX` key: (channel_id_be8, address).
pub fn encode_channel_membership_index_key(channel_id: u64, address: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(8 + address.len());
    key.extend_from_slice(&channel_id.to_be_bytes());
    key.extend_from_slice(address.as_bytes());
    key
}

/// Encode a `CHANNEL_ROLE_WATERMARKS` key: (channel_id_be8, kind, address).
pub fn encode_channel_role_watermark_key(channel_id: u64, kind: u8, address: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(8 + 1 + address.len());
    key.extend_from_slice(&channel_id.to_be_bytes());
    key.push(kind);
    key.extend_from_slice(address.as_bytes());
    key
}

/// Encode a channel invite key: (channel_id, address).
///
/// Only the key FORMAT of the retired `CHANNEL_INVITES` CF (l2-node
/// 0.140.0 no longer writes it); still used by tests that assert no row is
/// written.
#[allow(dead_code)]
pub fn encode_channel_invite_key(channel_id: u64, address: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(8 + address.len());
    key.extend_from_slice(&channel_id.to_be_bytes());
    key.extend_from_slice(address.as_bytes());
    key
}

/// Encode an anchor-by-node key: (node_id, timestamp).
pub fn encode_anchor_by_node_key(node_id: &str, timestamp: u64) -> Vec<u8> {
    let id_bytes = node_id.as_bytes();
    let mut key = Vec::with_capacity(id_bytes.len() + 1 + 8);
    key.extend_from_slice(id_bytes);
    key.push(0xFF); // separator
    key.extend_from_slice(&timestamp.to_be_bytes());
    key
}

/// Encode a news comment index key: (post_id, timestamp, msg_id).
pub fn encode_news_comment_key(post_id: &[u8; 32], timestamp: u64, msg_id: &[u8; 32]) -> Vec<u8> {
    let mut key = Vec::with_capacity(32 + 8 + 32);
    key.extend_from_slice(post_id);
    key.extend_from_slice(&timestamp.to_be_bytes());
    key.extend_from_slice(msg_id);
    key
}

// --- Device-to-Wallet Identity Mapping key encoding ---

/// Encode a wallet devices key: (wallet_address, 0xFF, device_address).
///
/// Prefix iteration on wallet_address bytes returns all devices for that wallet.
pub fn encode_wallet_device_key(wallet_address: &str, device_address: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(wallet_address.len() + 1 + device_address.len());
    key.extend_from_slice(wallet_address.as_bytes());
    key.push(0xFF); // separator
    key.extend_from_slice(device_address.as_bytes());
    key
}

/// Encode a device encryption-key directory key: (wallet_address, 0xFF, enc_pub_hex).
///
/// Keyed by the X25519 enc public key (the thing bound/revoked, protocol §2.4).
/// Prefix iteration on wallet_address bytes returns all enc keys for that wallet.
pub fn encode_device_enc_key(wallet_address: &str, enc_pub_hex: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(wallet_address.len() + 1 + enc_pub_hex.len());
    key.extend_from_slice(wallet_address.as_bytes());
    key.push(0xFF); // separator
    key.extend_from_slice(enc_pub_hex.as_bytes());
    key
}

// --- Channel Read State key encoding ---

/// Encode a channel read state key: (wallet_address, 0xFF, channel_id_be8).
pub fn encode_channel_read_key(wallet_address: &str, channel_id: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(wallet_address.len() + 1 + 8);
    key.extend_from_slice(wallet_address.as_bytes());
    key.push(0xFF);
    key.extend_from_slice(&channel_id.to_be_bytes());
    key
}

// --- DM Read State key encoding ---

/// Encode a DM read state key: (wallet_address, 0xFF, conversation_id).
pub fn encode_dm_read_key(wallet_address: &str, conversation_id: &[u8; 32]) -> Vec<u8> {
    let mut key = Vec::with_capacity(wallet_address.len() + 1 + 32);
    key.extend_from_slice(wallet_address.as_bytes());
    key.push(0xFF);
    key.extend_from_slice(conversation_id);
    key
}

// --- Edit/Delete key encoding ---

/// Encode an edit history key: (original_msg_id, edit_timestamp).
pub fn encode_edit_history_key(original_msg_id: &[u8; 32], edit_timestamp: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(32 + 8);
    key.extend_from_slice(original_msg_id);
    key.extend_from_slice(&edit_timestamp.to_be_bytes());
    key
}

// --- Chat Reaction key encoding ---

/// Encode a chat reaction key: (msg_id, emoji, author). Mirrors news reaction format.
pub fn encode_chat_reaction_key(msg_id: &[u8; 32], emoji: &str, author: &str) -> Vec<u8> {
    let emoji_bytes = emoji.as_bytes();
    let author_bytes = author.as_bytes();
    let mut key = Vec::with_capacity(32 + 2 + emoji_bytes.len() + 1 + author_bytes.len());
    key.extend_from_slice(msg_id);
    key.extend_from_slice(&(emoji_bytes.len() as u16).to_be_bytes());
    key.extend_from_slice(emoji_bytes);
    key.push(0xFF);
    key.extend_from_slice(author_bytes);
    key
}

/// Encode a chat reaction count key: (msg_id, len(emoji), emoji).
///
/// u16-length-prefixed emoji (audit 2026-06-07 C3) — see
/// [`encode_reaction_count_key`]. Decode with [`decode_reaction_count_emoji`].
pub fn encode_chat_reaction_count_key(msg_id: &[u8; 32], emoji: &str) -> Vec<u8> {
    let emoji_bytes = emoji.as_bytes();
    let mut key = Vec::with_capacity(32 + 2 + emoji_bytes.len());
    key.extend_from_slice(msg_id);
    key.extend_from_slice(&(emoji_bytes.len() as u16).to_be_bytes());
    key.extend_from_slice(emoji_bytes);
    key
}

// --- Moderation key encoding ---

/// Encode a report key: (target_id, reporter_address).
pub fn encode_report_key(target_id: &[u8; 32], reporter: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(32 + reporter.len());
    key.extend_from_slice(target_id);
    key.extend_from_slice(reporter.as_bytes());
    key
}

/// Encode a counter-vote key: (target_id, voter_address).
pub fn encode_counter_vote_key(target_id: &[u8; 32], voter: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(32 + voter.len());
    key.extend_from_slice(target_id);
    key.extend_from_slice(voter.as_bytes());
    key
}

/// Encode a channel mute key: (channel_id, target_address).
pub fn encode_channel_mute_key(channel_id: u64, address: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(8 + address.len());
    key.extend_from_slice(&channel_id.to_be_bytes());
    key.extend_from_slice(address.as_bytes());
    key
}

// --- Notification key encoding ---

/// Encode a notification key: (target_address, !timestamp, notification_id).
/// Negated timestamp for reverse-chronological order (newest first).
pub fn encode_notification_key(target_address: &str, timestamp: u64, notification_id: &[u8; 32]) -> Vec<u8> {
    let addr_bytes = target_address.as_bytes();
    let mut key = Vec::with_capacity(addr_bytes.len() + 1 + 8 + 32);
    key.extend_from_slice(addr_bytes);
    key.push(0xFF);
    key.extend_from_slice(&(!timestamp).to_be_bytes()); // newest first
    key.extend_from_slice(notification_id);
    key
}

// --- Private Channel key encoding ---

/// Encode a private channel key distribution key: (channel_id, epoch).
///
/// Prefix iteration on channel_id returns all epochs for that channel.
pub fn encode_private_channel_key(channel_id: u64, epoch: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(16);
    key.extend_from_slice(&channel_id.to_be_bytes());
    key.extend_from_slice(&epoch.to_be_bytes());
    key
}

/// Encode a `channel_keys` CF key:
/// `key_scope(32) ++ target ++ 0xFF ++ author ++ 0xFF ++ device_id_hex ++ epoch_be8`.
///
/// **Per-sender keys** (spec §8.2): the `author` (the wallet whose `conv_key`/
/// `channel_key` this envelope carries) is part of the key, so each participant's
/// own sending key for a given recipient device coexists — a recipient decrypts a
/// message from author X by fetching X's key. Without `author` in the key, two
/// participants' first-write-wins envelopes for the same `(scope, epoch, device)`
/// collide and one party can never obtain the other's key (the cross-node
/// "split-brain"). The `0xFF` separators are unambiguous (addresses are bech32,
/// device ids hex — neither contains `0xFF`); epoch trails so a reverse prefix-scan
/// over [`encode_channel_key_device_prefix`] yields the latest epoch.
pub fn encode_channel_key(
    key_scope: &[u8; 32],
    target: &str,
    author: &str,
    device_id_hex: &str,
    epoch: u64,
) -> Vec<u8> {
    let t = target.as_bytes();
    let a = author.as_bytes();
    let d = device_id_hex.as_bytes();
    let mut key = Vec::with_capacity(32 + t.len() + 1 + a.len() + 1 + d.len() + 8);
    key.extend_from_slice(key_scope);
    key.extend_from_slice(t);
    key.push(0xFF);
    key.extend_from_slice(a);
    key.push(0xFF);
    key.extend_from_slice(d);
    key.extend_from_slice(&epoch.to_be_bytes());
    key
}

/// Encode a `channel_key_commits` CF key: `key_scope(32) ++ epoch_be8`
/// (l2-node 0.143.0 key-epoch arbitration). Big-endian epoch so a forward
/// scan over the scope prefix visits epochs in ascending order.
pub fn encode_key_commit_key(key_scope: &[u8; 32], epoch: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(40);
    key.extend_from_slice(key_scope);
    key.extend_from_slice(&epoch.to_be_bytes());
    key
}

/// The per-scope meta row of `channel_key_commits`: the bare 32-byte
/// `key_scope`. Sorts before every `(scope, epoch)` row of the same scope and
/// is distinguished from them by its length (32 vs 40 bytes).
pub fn encode_key_commit_scope_meta_key(key_scope: &[u8; 32]) -> Vec<u8> {
    key_scope.to_vec()
}

/// Prefix selecting every epoch of a `channel_keys` entry for one `(scope, target,
/// author, device)` — reverse-iterate for the latest epoch of that author's key.
pub fn encode_channel_key_device_prefix(
    key_scope: &[u8; 32],
    target: &str,
    author: &str,
    device_id_hex: &str,
) -> Vec<u8> {
    let t = target.as_bytes();
    let a = author.as_bytes();
    let d = device_id_hex.as_bytes();
    let mut key = Vec::with_capacity(32 + t.len() + 1 + a.len() + 1 + d.len());
    key.extend_from_slice(key_scope);
    key.extend_from_slice(t);
    key.push(0xFF);
    key.extend_from_slice(a);
    key.push(0xFF);
    key.extend_from_slice(d);
    key
}

/// Prefix selecting every `channel_keys` entry of one `(scope, target, author)`
/// — all devices, all epochs. The trailing 0xFF ends the (ASCII) author, so
/// `klv1ab` never matches `klv1abc`.
pub fn encode_channel_key_author_prefix(key_scope: &[u8; 32], target: &str, author: &str) -> Vec<u8> {
    let t = target.as_bytes();
    let a = author.as_bytes();
    let mut key = Vec::with_capacity(32 + t.len() + 1 + a.len() + 1);
    key.extend_from_slice(key_scope);
    key.extend_from_slice(t);
    key.push(0xFF);
    key.extend_from_slice(a);
    key.push(0xFF);
    key
}

/// Prefix selecting every `channel_keys` entry for a scope (all targets/devices/
/// epochs) — used to enforce the per-scope envelope cap.
pub fn encode_channel_key_scope_prefix(key_scope: &[u8; 32]) -> Vec<u8> {
    key_scope.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `key_vault_v2` (l2-node 0.156.0) is opened with the DB and never part
    /// of a snapshot, like `key_vault`.
    #[test]
    fn key_vault_v2_is_a_cf_and_never_in_snapshots() {
        assert!(cf::ALL.contains(&cf::KEY_VAULT_V2));
        assert!(!snapshot::DOMAIN_CFS.contains(&cf::KEY_VAULT_V2));
        assert!(!snapshot::DOMAIN_CFS.contains(&cf::KEY_VAULT));
    }

    #[test]
    fn message_key_upper_bound_sorts_after_any_real_key() {
        // Channel message keys: prefix = channel_id (8 bytes).
        let channel_id: u64 = 42;
        let prefix = channel_id.to_be_bytes();
        let upper = message_key_upper_bound(&prefix);
        // The theoretical maximum real key for this channel: max timestamp,
        // max msg_id — must sort at or before the upper bound.
        let max_real = encode_channel_msg_key(channel_id, u64::MAX, &[0xFFu8; 32]);
        assert!(max_real <= upper);
        // A very ordinary real key must also sort before it.
        let ordinary = encode_channel_msg_key(channel_id, 1_700_000_000, &[3u8; 32]);
        assert!(ordinary < upper);
        // And the upper bound must not accidentally match another channel's prefix.
        assert!(!upper.starts_with(&(channel_id + 1).to_be_bytes()));
    }

    #[test]
    fn users_by_name_key_round_trips() {
        let key = encode_users_by_name_key("alice", "klv1abc");
        let (name, addr) = decode_users_by_name_key(&key).unwrap();
        assert_eq!(name, "alice");
        assert_eq!(addr, "klv1abc");
    }

    #[test]
    fn reaction_count_key_round_trips_v2() {
        // audit C3: v2 count key is msg_id(32) ++ u16 len ++ emoji.
        let msg_id = [7u8; 32];
        for emoji in ["👍", "❤️", "👨‍👩‍👧‍👦", "🇬🇧"] {
            let k = encode_reaction_count_key(&msg_id, emoji);
            assert_eq!(&k[0..32], &msg_id);
            assert_eq!(decode_reaction_count_emoji(&k).as_deref(), Some(emoji));
            // chat encoder produces byte-identical keys
            assert_eq!(encode_chat_reaction_count_key(&msg_id, emoji), k);
        }
    }

    #[test]
    fn decode_reaction_count_emoji_rejects_malformed() {
        assert_eq!(decode_reaction_count_emoji(&[0u8; 10]), None); // too short
        // declared len overruns the buffer → None (no panic)
        let mut k = [0u8; 34].to_vec();
        k[32] = 0xFF;
        k[33] = 0xFF; // len = 65535, but no emoji bytes follow
        assert_eq!(decode_reaction_count_emoji(&k), None);
    }

    #[test]
    fn users_by_name_prefix_scan_orders_by_name() {
        // Two users sharing a name prefix sort lexicographically by name first,
        // then by address. A scan with prefix "ali" matches both.
        let alice_a = encode_users_by_name_key("alice", "klv1aaa");
        let alice_b = encode_users_by_name_key("alice", "klv1bbb");
        let alicia = encode_users_by_name_key("alicia", "klv1ccc");
        // All three start with "ali"
        for k in [&alice_a, &alice_b, &alicia] {
            assert!(k.starts_with(b"ali"), "key {:?} should start with 'ali'", k);
        }
        // Lexicographic ordering: alice_a < alice_b < alicia
        assert!(alice_a < alice_b);
        assert!(alice_b < alicia);
    }

    #[test]
    fn users_by_name_decode_rejects_keys_without_separator() {
        let bad = b"justaname".to_vec();
        assert!(decode_users_by_name_key(&bad).is_none());
    }

    #[test]
    fn users_by_name_separator_below_klv_prefix() {
        // 0x00 is below '1' (the first byte after the "klv" hrp), so prefix
        // scans on the lowercased name don't accidentally extend into the
        // address bytes when names don't have a clean lex boundary.
        let key = encode_users_by_name_key("alice", "klv1xyz");
        let sep_pos = key.iter().position(|&b| b == 0x00).unwrap();
        assert_eq!(sep_pos, "alice".len());
        assert_eq!(key[sep_pos + 1], b'k');
    }
}
