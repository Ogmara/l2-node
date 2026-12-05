//! Private-channel-sync — bounded, authenticated backfill of a private
//! channel's missed history (l2-node 0.138.0+).
//!
//! Private channels (`channel_type == 2`) federate forward-only:
//! `federate_channel` (`api/routes.rs`) fetches metadata and subscribes to
//! the channel's gossip topic, but fetches zero history. `network::reconcile`
//! (the general channel-history backfill protocol) refuses every
//! private-channel request outright — its wire format carries no signed
//! requester/membership proof, so there is no way to verify the requester is
//! actually a member (see `reconcile::build_response`'s refusal branch). A
//! node that federates late, or goes offline and comes back, permanently
//! misses whatever history it didn't personally witness live. This module
//! closes that gap.
//!
//! An earlier attempt at exactly this (`sync.rs::SyncRequestType::
//! PrivateChannelMessages`/`PrivateChannelKeys`) was a complete, working
//! responder, abandoned mid-pivot and removed as dead code ("audit W8") —
//! its fatal flaw, per that removal's own comment, was an un-host-bound
//! signed proof: a captured proof could be replayed against a different
//! anchor node. This module avoids that by directly porting the mechanism
//! that already gets this right in production: `network::dm_sync`'s
//! two-layer, host-bound authenticated backfill for DMs. The wire protocol,
//! auth scheme, and DoS limits below mirror `dm_sync.rs` closely — the ONE
//! gate DMs don't need, and this does, is channel membership
//! (`reconcile::is_channel_member`).
//!
//! Unlike `dm_sync` (unauthenticated-content-wise — a DM conversation has
//! exactly two participants and membership is implicit), a private
//! channel's membership can change over time and is the actual
//! confidentiality boundary, so the responder re-checks
//! `reconcile::is_channel_member` on every single request — never cached,
//! never assumed from a prior check.
//!
//! **Scope note: message history only, NOT encryption-key backfill.** An
//! earlier draft of this module planned to also ride missed
//! `ChannelKeyEnvelope` records along on the last page, reasoning that a
//! backfilled message encrypted under a since-rotated epoch is useless
//! ciphertext without the matching key. Verified against the actual
//! storage before implementing: `CHANNEL_KEYS`' stored value
//! (`router.rs`'s `MessageType::ChannelKeyEnvelope` handler) is a DERIVED
//! JSON cache (`eph_pub`/`nonce`/`wrapped`/`epoch` as hex strings) built
//! AFTER the original signed envelope was validated — the original
//! signature and `msg_id` are not preserved in a re-verifiable form
//! (channel-scope records even force `author` to an empty string). There
//! is therefore no way to re-serve a `CHANNEL_KEYS` row to another PEER
//! and have that peer independently re-verify it the way `CHANNEL_MSGS`'
//! original signed envelope bytes can be — a malicious responder could
//! forge or substitute a wrapped-key record with nothing to catch it.
//! Shipping that would trade a disclosed, bounded gap (a member offline
//! for an entire key rotation stays unable to decrypt until the NEXT
//! rotation re-covers them) for an unbounded one (a malicious peer
//! planting forged key material). Deliberately deferred — closing it
//! properly needs the `ChannelKeyEnvelope` ingest path to ALSO retain the
//! original signed envelope bytes (mirroring how `ChatMessage`/
//! `DirectMessage` already call `store_message`), which is a change to a
//! different, already-hardened code path and out of scope for this pass.
//!
//! **Known limitation: a ForwardOnly channel with a large pre-join
//! backlog can exhaust the requester's own unproductive-page backstop
//! before reaching visible history.** `build_response`'s cursor now
//! correctly advances over every row it examines — including ones
//! filtered out by the `history_visibility` floor — so a page of
//! entirely-too-old rows no longer strands the session (code-audit
//! finding, 2026-10-01). But such a page still has zero `Accepted`
//! envelopes, so it counts against the shared
//! `MAX_CONSECUTIVE_UNPRODUCTIVE_PAGES` (5) requester-side backstop —
//! giving an effective skip budget of `5 * MAX_ENVELOPES_PER_RESPONSE`
//! (1,000) rows before the session gives up. A channel whose requesting
//! member joined after more than 1,000 earlier messages will abort
//! before reaching anything it's entitled to see. Same shape as
//! `reconcile::build_response`'s own documented KNOWN LIMITATION
//! (time-window filtering, not join-time filtering), just reached sooner
//! here (`MAX_ENVELOPES_PER_RESPONSE = 200` vs reconcile's configurable,
//! default-1000, cap). **Mitigated in l2-node 0.149.0** by the persisted
//! per-(wallet, channel) resume cursor (`PRIVATE_CHANNEL_SYNC_RESUME`, see
//! "Persisted resume cursor" below): the stopped session's position
//! survives, so the next session (same peer) continues past the skipped
//! rows instead of restarting at the oldest message — progress accumulates
//! 1,000 rows per session, bounded by `MAX_RESUME_SESSIONS` per walk.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tracing::warn;

use crate::crypto::signing;
use crate::messages::envelope::MAX_TIMESTAMP_DRIFT_MS;
use crate::network::budget::{BudgetMap, Gcra, Refusal};
use crate::network::reconcile::{self, is_channel_member, is_private_channel, MetaCursor};
use crate::storage::rocks::Storage;
use crate::storage::schema;

/// libp2p CBOR request/response codec for private-channel-sync.
pub type PrivateChannelSyncCodec =
    libp2p::request_response::cbor::Behaviour<PrivateChannelSyncRequest, PrivateChannelSyncResponse>;

/// Protocol string. Versioned independently of `dm_sync`/`reconcile`.
pub fn protocol_string(network_id: &str) -> String {
    format!("/ogmara/{}/private-channel-sync/1.0.0", network_id)
}

/// True iff `msg_type` is a type this protocol's response may legitimately
/// carry — the receiver's type-smuggling defense, mirroring
/// `dm_sync::is_dm_type`'s exact rationale ("so a responder can't inject
/// another type through this path", audit W6). Security-audit finding
/// (2026-10-01): the initial version reused `reconcile`'s shared
/// `envelope_targets_channel`, whose catch-all arm is `_ => true` BY
/// DESIGN for `reconcile` (every type it can't specifically bind is
/// already channel-scoped by construction of what's stored in
/// `CHANNEL_MSGS`/`CHANNEL_META_MSGS`/`CHANNEL_EDIT_DELETE_MSGS`, so
/// `reconcile` defers entirely to the router's own re-authorization).
/// That reasoning does not transfer here: a malicious responder's
/// RESPONSE is not actually bound by what is really stored anywhere —
/// without this allowlist, a captured, genuinely-signed envelope of ANY
/// OTHER type (a `DirectMessage`, a `ChannelKeyEnvelope`, a
/// `ProfileUpdate`) could be replayed through `process_synced_message`'s
/// `is_sync = true` path, which deliberately skips the timestamp-
/// freshness/per-wallet-rate-limit/PoW/registration gates that would
/// apply to a live-gossip-sourced copy. Exactly the gap `dm_sync` already
/// closed for its own protocol; this closes the equivalent gap here.
/// Covers every type `CHANNEL_MSGS`/`channel_meta_envelopes`/
/// `channel_edit_delete_envelopes_metered` can legitimately contain.
pub fn is_private_channel_sync_type(msg_type: u8) -> bool {
    use crate::messages::types::MessageType;
    matches!(
        MessageType::from_u8(msg_type),
        Some(
            MessageType::ChatMessage
                | MessageType::ChatEdit
                | MessageType::ChatDelete
                | MessageType::ChatReaction
                | MessageType::ChannelPinMessage
                | MessageType::ChannelUnpinMessage
                | MessageType::ChannelJoin
                | MessageType::ChannelLeave
                | MessageType::ChannelCreate
                | MessageType::ChannelUpdate
                | MessageType::ChannelDelete
                | MessageType::ChannelKick
                | MessageType::ChannelBan
                | MessageType::ChannelUnban
                // Moderator propagation (l2-node 0.140.0, B5): now indexed
                // into CHANNEL_META_MSGS, so a member's home node learns who
                // the moderators are (and accepts their invites/kicks).
                | MessageType::ChannelAddModerator
                | MessageType::ChannelRemoveModerator
                // GDPR DeletionRequest (l2-node 0.151.0, G5): indexed into
                // CHANNEL_EDIT_DELETE_MSGS under its chat target's channel, so
                // the edit/delete ride-along carries it. The receiver binds it
                // to the synced channel (`network::deletion_request_fit`).
                | MessageType::DeletionRequest
                // Mutes (l2-node 0.152.0, G6): now indexed into
                // CHANNEL_META_MSGS and served by the metadata phase (only to
                // a requester announcing `PRIVATE_SYNC_REVISION`). Pins and
                // reactions were already allowed; they are served since
                // 0.152.0 too.
                | MessageType::ChannelMute
                | MessageType::ChannelUnmute
        )
    )
}

/// Cheap top-level peek at `env_bytes`' `msg_type`, for the type-smuggling
/// check above — never touches the payload, so this is safe regardless of
/// what the payload contains (encrypted or not), same as every other
/// "top-level `Envelope` decode only" peek in this module family.
pub fn envelope_is_private_channel_sync_type(env_bytes: &[u8]) -> bool {
    match rmp_serde::from_slice::<crate::messages::envelope::Envelope>(env_bytes) {
        Ok(env) => is_private_channel_sync_type(env.msg_type_u8()),
        Err(_) => false,
    }
}

// --- Tuning ---

/// Max envelopes a responder returns per page. Same threat shape as
/// `dm_sync::MAX_ENVELOPES_PER_RESPONSE` — same value.
pub const MAX_ENVELOPES_PER_RESPONSE: usize = 200;
/// Share of a LEGACY first page (requester without metadata paging)
/// reserved for channel metadata, so a full chat page can never crowd the
/// removal/role state out (round-2 audit R2-1). Capped at half the page.
/// Paging requesters (0.140.0+) get ALL metadata rows on dedicated
/// metadata pages instead (round-3 audit R3-1, raw keyset paging since
/// round 4).
pub const META_RESERVE: usize = 64;
// Responder budget (l2-node 0.141.0, replaces the 0.138-0.140 lifetime
// `TOTAL_ENVELOPES_CAP = 20,000`): one rolling-window GCRA bucket per
// requesting PEER (all channels and wallets together), `[private_channel_
// sync] responder_budget_burst` units (default 20,000) refilled at
// `responder_budget_refill_per_hour` (default 5,000/h) — see
// `budget::Gcra`. Charged per request with `reconcile::budget_charge` —
// the larger of envelopes sent and storage rows examined, minimum 1 — so
// metadata rows count like chat rows and empty / garbage-cursor pages are
// not free (round 4). Refusals (auth, membership, concurrency, budget,
// build slot) are never charged. Keys are bounded by
// `MAX_TRACKED_SERVED_PEERS`; only full buckets are pruned and a full map
// refuses NEW peers, so cycling identities no longer buys a refill (the
// old FIFO eviction did).
//
// Before 0.141.0 the budget never refilled until the responder
// restarted, and a requester re-walked every already-in-sync (wallet,
// channel) pair on every 30 s sweep — burning the budget in hours. The
// requester side now also throttles its attempts (`budget::
// AttemptThrottle`): exponential backoff after a dispatch, an hourly
// recheck after a verified in-sync session (`SyncSession::advance`'s
// `in_sync`).
//
// A channel whose walk costs more than the burst (≈ 20,000 metadata + chat
// rows) used to restart from the first page every session and never
// complete against one responder. Since l2-node 0.149.0 the requester
// persists its position (`PRIVATE_CHANNEL_SYNC_RESUME`, "Persisted resume
// cursor" below) and continues with the same peer after the budget
// refills. Remaining bound: a walk is abandoned (fresh start) after
// `MAX_RESUME_SESSIONS` sessions or `resume_ttl_hours` without progress,
// so with the default budget (20k burst, 5k/h refill) and one responder a
// walk that needs more than 50 budget-limited sessions (very roughly
// 100,000–250,000 rows, depending on how often the retry backoff lets a
// session start) still cannot finish.
//
// (No constant: the burst and refill are config, `PrivateChannelSyncConfig`.)

/// Requester backstop on METADATA pages per session, separate from the
/// chat-phase `MAX_PAGES_PER_SESSION` so a large metadata history cannot
/// eat the chat budget: 500 pages × 200 rows = 100,000 rows (more than one
/// responder's default burst can serve in one go anyway). With a strictly
/// increasing cursor check (`SyncSession::advance`) a hostile responder
/// cannot loop the requester; at most it spends this many pages.
pub const MAX_META_PAGES_PER_SESSION: u32 = 500;
/// Max concurrent inbound requests served to one peer. Same as `dm_sync`.
pub const SERVER_MAX_CONCURRENT_PER_PEER: usize = 2;
/// How many peers an outbound backfill races. Same as `dm_sync::FANOUT`.
pub const FANOUT: usize = 3;
/// Auth freshness window for the per-request/per-page NODE self-signature.
/// Same as `dm_sync::AUTH_MAX_AGE_SECS`.
pub const AUTH_MAX_AGE_SECS: u64 = 120;
/// Freshness window for the WALLET's authorization claim. Same as
/// `dm_sync::WALLET_AUTH_MAX_AGE_SECS` — see that constant's doc for why
/// this is wider (signed once per session, not refreshed per page).
pub const WALLET_AUTH_MAX_AGE_SECS: u64 = 300;

// --- Auth (node-signed, host-bound to the responder AND the channel) ---

/// Build the host-bound, channel-bound auth string a requester signs (and a
/// responder verifies). Mirrors `dm_sync::build_auth_string` exactly, with
/// one addition: `channel_id` is bound into the signed string. `dm_sync`
/// has no per-request variable content selector (a wallet's DM backfill
/// request always means "all of this wallet's DMs"); here `channel_id`
/// selects WHICH channel's history is being asked for, so it must be part
/// of what's signed — otherwise a captured proof for channel A could be
/// replayed verbatim to request channel B's history from the same
/// responder. The responder's PeerId is known to the requester (it's the
/// peer being dialed) and re-derived locally by the responder, so a
/// signature captured for one responder fails verification on any other —
/// this is the exact host-binding property the removed `sync.rs` design
/// was missing.
pub fn build_auth_string(
    network: &str,
    responder_peer_id: &str,
    wallet: &str,
    channel_id: u64,
    timestamp_ms: u64,
) -> String {
    format!("ogmara-private-channel-sync:{network}:{responder_peer_id}:{wallet}:{channel_id}:{timestamp_ms}")
}

/// Build the private-channel-sync WALLET-authorization claim string:
/// proves the wallet at `wallet` authorized `node_id` SPECIFICALLY to
/// backfill its private channels. Mirrors `dm_sync::build_wallet_auth_claim`
/// with a DISTINCT domain-separation prefix, so a dm-sync claim can never
/// verify here and vice versa. Deliberately NOT channel-scoped (one claim
/// per node/session covers every private channel that wallet is a member
/// of on this node) — same ergonomics as `dm_sync`.
pub fn build_wallet_auth_claim(network: &str, node_id: &str, wallet: &str, timestamp_ms: u64) -> String {
    format!("ogmara-private-channel-sync-auth:{network}:{node_id}:{wallet}:{timestamp_ms}")
}

/// Build the DEVICE-SIGNED private-channel-sync claim string (l2-node
/// 0.142.0): proves the delegated device key `device_pubkey_hex` (64
/// lowercase hex chars) authorized `node_id` to backfill the private
/// channels of `wallet`, the wallet that device is delegated to. Signed by
/// the DEVICE key (Klever message format). A distinct domain-separation
/// prefix from `build_wallet_auth_claim`, and it binds the device key
/// itself, so a wallet-direct claim can never verify as a device claim or
/// the reverse. Only half of the proof: the wallet's own authorization of
/// the device is carried separately in [`DeviceAuthProof`].
pub fn build_device_auth_claim(
    network: &str,
    node_id: &str,
    wallet: &str,
    device_pubkey_hex: &str,
    timestamp_ms: u64,
) -> String {
    format!("ogmara-private-channel-sync-device-auth:{network}:{node_id}:{wallet}:{device_pubkey_hex}:{timestamp_ms}")
}

/// The canonical device-delegation claim string a wallet signs to delegate
/// a device key — byte-identical to the one `router::
/// verify_device_delegation_claim` and `POST /devices/register` verify.
pub fn device_delegation_claim_string(
    network: &str,
    device_pubkey_hex: &str,
    wallet: &str,
    timestamp_ms: u64,
) -> String {
    format!("ogmara-device-claim:{network}:{device_pubkey_hex}:{wallet}:{timestamp_ms}")
}

/// Verify a wallet's private-channel-sync authorization claim against a
/// SPECIFIC `node_id`. Pure function, zero local-state dependency.
///
/// * `claim.device == None` — the WALLET signed
///   `build_wallet_auth_claim(...)` directly (mirrors
///   `dm_sync::verify_wallet_claim` with a distinct domain prefix).
/// * `claim.device == Some(proof)` (l2-node 0.142.0) — the DEVICE signed
///   `build_device_auth_claim(...)`, AND the wallet signed the device's
///   delegation claim (`device_delegation_claim_string`). Both signatures
///   are verified here; device revocation is a storage question and is
///   checked separately (`device_claim_unrevoked`).
pub fn verify_wallet_claim(
    claim: &WalletAuthClaim,
    network: &str,
    node_id: &str,
    wallet: &str,
    now_ms: u64,
) -> bool {
    if claim.signature.len() != 64 {
        return false;
    }
    if now_ms.abs_diff(claim.timestamp) > WALLET_AUTH_MAX_AGE_SECS.saturating_mul(1000) {
        return false;
    }
    let Ok(wallet_vk) = crate::crypto::address_to_verifying_key(wallet) else {
        return false;
    };
    let Ok(sig) = ed25519_dalek::Signature::from_slice(&claim.signature) else {
        return false;
    };
    let Some(device) = claim.device.as_ref() else {
        let claim_string = build_wallet_auth_claim(network, node_id, wallet, claim.timestamp);
        return signing::verify_klever_message(&wallet_vk, claim_string.as_bytes(), &sig).is_ok();
    };
    let Ok(device_pk) = <[u8; 32]>::try_from(device.device_pubkey.as_slice()) else {
        return false;
    };
    let Ok(device_vk) = ed25519_dalek::VerifyingKey::from_bytes(&device_pk) else {
        return false;
    };
    // A wallet cannot "delegate" to itself through this path.
    if device_vk == wallet_vk {
        return false;
    }
    let Ok(delegation_sig) = ed25519_dalek::Signature::from_slice(&device.delegation_signature) else {
        return false;
    };
    // A delegation dated in the future would pass `device_claim_unrevoked`
    // (`revoked_at < delegation_timestamp`) against every revoke until that
    // date, so a revoked device could keep authorising sync with it.
    if device.delegation_timestamp > now_ms.saturating_add(MAX_TIMESTAMP_DRIFT_MS) {
        return false;
    }
    let device_hex = hex::encode(device_pk);
    let device_claim = build_device_auth_claim(network, node_id, wallet, &device_hex, claim.timestamp);
    if signing::verify_klever_message(&device_vk, device_claim.as_bytes(), &sig).is_err() {
        return false;
    }
    let delegation = device_delegation_claim_string(network, &device_hex, wallet, device.delegation_timestamp);
    signing::verify_klever_message(&wallet_vk, delegation.as_bytes(), &delegation_sig).is_ok()
}

/// Storage half of the device-claim check (l2-node 0.142.0): `true` for a
/// wallet-direct claim (or none), and for a device claim whose device has
/// no revocation tombstone at or after the delegation it presents. A
/// storage error fails CLOSED. Run by a responder only after the per-peer
/// slot was granted (it touches storage). Since l2-node 0.153.0 (round-3
/// audit B1) the tombstone is the one applying to `wallet`'s delegation of
/// the device — global or scoped to `wallet`
/// (`Storage::get_device_revoked_at_for`).
pub fn device_claim_unrevoked(storage: &Storage, wallet: &str, claim: Option<&WalletAuthClaim>) -> bool {
    let Some(device) = claim.and_then(|c| c.device.as_ref()) else {
        return true;
    };
    let Some(device_address) = <[u8; 32]>::try_from(device.device_pubkey.as_slice())
        .ok()
        .and_then(|pk| ed25519_dalek::VerifyingKey::from_bytes(&pk).ok())
        .and_then(|vk| crate::crypto::device_pubkey_to_address(&vk).ok())
    else {
        return false;
    };
    match storage.get_device_revoked_at_for(&device_address, wallet) {
        Ok(Some(revoked_at)) => revoked_at < device.delegation_timestamp,
        Ok(None) => true,
        Err(_) => false,
    }
}

/// Max `IDENTITY_ENVELOPES` DeviceDelegation / DeviceRevocation rows
/// examined per lookup.
const DELEGATION_PROOF_SCAN_CAP: usize = 64;

/// One stored, dual-signed `DeviceDelegation` of a device under a wallet:
/// the wallet's AND the device's Klever-message signature over
/// `device_delegation_claim_string(network, device_hex, wallet, timestamp)`
/// (the device signature is its proof-of-possession).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PopDelegation {
    /// Delegation (envelope) timestamp.
    pub timestamp: u64,
    /// Wallet signature (64 bytes).
    pub wallet_signature: Vec<u8>,
    /// Device proof-of-possession signature (64 bytes).
    pub device_signature: Vec<u8>,
}

/// Newest-first `IDENTITY_ENVELOPES` envelopes of `msg_type` for `wallet`
/// whose payload names `device_hex` (≤ `DELEGATION_PROOF_SCAN_CAP` rows
/// examined). Returns `(raw, envelope)` pairs; only envelopes authored by
/// the wallet itself for `DeviceDelegation`.
fn wallet_device_envelopes(
    storage: &Storage,
    wallet: &str,
    msg_type: crate::messages::types::MessageType,
    device_hex: &str,
) -> Vec<(Vec<u8>, crate::messages::envelope::Envelope)> {
    use crate::messages::types::{DeviceDelegationPayload, DeviceRevocationPayload, MessageType};
    let mut prefix = schema::identity_envelope_prefix(wallet);
    prefix.push(msg_type as u8);
    let mut start = prefix.clone();
    start.extend_from_slice(&[0xFF; 40]);
    let Ok(rows) = storage.reverse_iter_cf(schema::cf::IDENTITY_ENVELOPES, &start, &prefix, DELEGATION_PROOF_SCAN_CAP)
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (key, _) in rows {
        let Some(msg_id) = key.len().checked_sub(32).and_then(|at| <[u8; 32]>::try_from(&key[at..]).ok()) else {
            continue;
        };
        let Some(raw) = storage.get_message(&msg_id).ok().flatten() else { continue };
        let Ok(env) = rmp_serde::from_slice::<crate::messages::envelope::Envelope>(&raw) else { continue };
        if env.msg_type != msg_type {
            continue;
        }
        let named = match msg_type {
            MessageType::DeviceDelegation => {
                env.author == wallet
                    && rmp_serde::from_slice::<DeviceDelegationPayload>(&env.payload)
                        .is_ok_and(|p| p.device_pub_key.to_ascii_lowercase() == device_hex)
            }
            MessageType::DeviceRevocation => rmp_serde::from_slice::<DeviceRevocationPayload>(&env.payload)
                .is_ok_and(|p| p.device_pub_key.to_ascii_lowercase() == device_hex),
            _ => false,
        };
        if named {
            out.push((raw, env));
        }
    }
    out
}

/// `true` when `wallet`'s identity envelopes hold ANY stored
/// `DeviceDelegation` naming `device_hex` (lowercase), signatures not
/// re-checked — used only as a KEEP reason by the startup purge, where
/// older claim formats would fail today's verification.
///
/// Relies on an invariant of the router: a `DeviceDelegation` envelope is
/// only stored in `MESSAGES` / indexed in `IDENTITY_ENVELOPES` after
/// `verify_device_delegation_claim` accepted both signatures (ingest order
/// verify → store → index), so an unverified 0x31 envelope never reaches
/// this index. Do not use it anywhere that must itself prove a delegation —
/// use `lookup_pop_delegations` there.
pub fn has_stored_delegation_envelope(storage: &Storage, wallet: &str, device_hex: &str) -> bool {
    !wallet_device_envelopes(storage, wallet, crate::messages::types::MessageType::DeviceDelegation, device_hex)
        .is_empty()
}

/// Stored dual-signed (proof-of-possession) delegations of `device_address`
/// under `wallet`, newest first, BOTH signatures re-verified. Revocation is
/// deliberately NOT applied here — callers decide the time window
/// (`member-proofs` serves historical delegations for envelopes signed
/// before a revocation, l2-node 0.142.0 W4). Wallet-only sources (a
/// `/devices/register` row, a chain mapping) never appear: a wallet can
/// register a device pubkey it does not control, so only a device
/// co-signature proves the device side.
pub fn lookup_pop_delegations(
    storage: &Storage,
    network: &str,
    device_address: &str,
    wallet: &str,
) -> Vec<PopDelegation> {
    use crate::messages::types::{DeviceDelegationPayload, MessageType};
    if !crate::crypto::is_device_address(device_address) {
        return Vec::new();
    }
    let (Ok(device_pk), Ok(wallet_vk)) = (
        crate::crypto::address_to_pubkey_bytes(device_address),
        crate::crypto::address_to_verifying_key(wallet),
    ) else {
        return Vec::new();
    };
    let Ok(device_vk) = ed25519_dalek::VerifyingKey::from_bytes(&device_pk) else {
        return Vec::new();
    };
    let device_hex = hex::encode(device_pk);
    let mut out = Vec::new();
    for (_, env) in wallet_device_envelopes(storage, wallet, MessageType::DeviceDelegation, &device_hex) {
        let Ok(p) = rmp_serde::from_slice::<DeviceDelegationPayload>(&env.payload) else { continue };
        let Ok(dsig) = hex::decode(&p.device_signature) else { continue };
        let msg = device_delegation_claim_string(network, &device_hex, wallet, env.timestamp);
        let ok = |vk: &ed25519_dalek::VerifyingKey, sig: &[u8]| {
            ed25519_dalek::Signature::from_slice(sig)
                .is_ok_and(|s| signing::verify_klever_message(vk, msg.as_bytes(), &s).is_ok())
        };
        if ok(&wallet_vk, &env.signature) && ok(&device_vk, &dsig) {
            out.push(PopDelegation {
                timestamp: env.timestamp,
                wallet_signature: env.signature.clone(),
                device_signature: dsig,
            });
        }
    }
    out
}

/// Raw stored `DeviceRevocation` envelopes naming `device_address` among
/// `wallet`'s identity envelopes, newest first (≤ 64 rows examined).
pub fn lookup_device_revocations(storage: &Storage, device_address: &str, wallet: &str) -> Vec<Vec<u8>> {
    let Ok(device_pk) = crate::crypto::address_to_pubkey_bytes(device_address) else {
        return Vec::new();
    };
    wallet_device_envelopes(
        storage,
        wallet,
        crate::messages::types::MessageType::DeviceRevocation,
        &hex::encode(device_pk),
    )
    .into_iter()
    .map(|(raw, _)| raw)
    .collect()
}

/// `true` when `device_address` was a delegated device of `wallet` AT
/// `at_ts`: a proof-of-possession delegation with `ts <= at_ts` exists and
/// the device's revocation tombstone does not fall in `[ts, at_ts]`
/// (l2-node 0.142.0 W4 — a member whose join was signed by a since-revoked
/// device stays verifiable). The tombstone is global or scoped to `wallet`
/// (l2-node 0.153.0, round-3 audit B1).
pub fn device_delegated_at(storage: &Storage, network: &str, device_address: &str, wallet: &str, at_ts: u64) -> bool {
    let revoked_at = match storage.get_device_revoked_at_for(device_address, wallet) {
        Ok(r) => r,
        Err(_) => return false,
    };
    lookup_pop_delegations(storage, network, device_address, wallet)
        .iter()
        .any(|d| d.timestamp <= at_ts && !revoked_at.is_some_and(|r| r >= d.timestamp && r <= at_ts))
}

/// Find a wallet-signed delegation proof for device `device_address`
/// (ogd1…) under `wallet` in this node's storage, for a device-signed
/// PCHANSYNC claim (whose own device signature already proves possession).
/// Sources, in order (the plan's "Claim wire format" §1):
///
/// 1. the newest stored dual-signed `DeviceDelegation` envelope
///    (`lookup_pop_delegations`);
/// 2. the `WALLET_DEVICES` registration row for the device, if its
///    `wallet_signature` verifies as the WALLET's signature.
///
/// Chain-only (`delegateDevice` TX) mappings carry no off-chain signature
/// and never yield a proof. A device with a revocation tombstone at or
/// after the candidate's timestamp is skipped. Bounded: ≤ 64 point reads +
/// decodes and ≤ 129 signature verifications.
pub fn lookup_device_delegation_proof(
    storage: &Storage,
    network: &str,
    device_address: &str,
    wallet: &str,
) -> Option<DeviceAuthProof> {
    if !crate::crypto::is_device_address(device_address) {
        return None;
    }
    let device_pk = crate::crypto::address_to_pubkey_bytes(device_address).ok()?;
    let wallet_vk = crate::crypto::address_to_verifying_key(wallet).ok()?;
    let device_hex = hex::encode(device_pk);
    // Global or scoped to `wallet` (l2-node 0.153.0, round-3 audit B1): a
    // stale delegation refused by the router is still stored and indexed,
    // so the scoped tombstone must disqualify it here too.
    let revoked_at = storage.get_device_revoked_at_for(device_address, wallet).ok()?;
    // A row dated beyond the drift window (stored before l2-node 0.148.1,
    // when sync did not bound it) would outlast every revoke; never use it.
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let latest_ok = now_ms.saturating_add(MAX_TIMESTAMP_DRIFT_MS);
    let live = |ts: u64| ts <= latest_ok && revoked_at.is_none_or(|r| r < ts);
    let proof = |ts: u64, sig: Vec<u8>| DeviceAuthProof {
        device_pubkey: device_pk.to_vec(),
        delegation_timestamp: ts,
        delegation_signature: sig,
    };

    // 1. Stored dual-signed DeviceDelegation envelopes, newest first.
    if let Some(d) = lookup_pop_delegations(storage, network, device_address, wallet)
        .into_iter()
        .find(|d| live(d.timestamp))
    {
        return Some(proof(d.timestamp, d.wallet_signature));
    }

    // 2. A local registration whose stored signature is the WALLET's.
    let key = schema::encode_wallet_device_key(wallet, device_address);
    let claim = storage
        .get_cf(schema::cf::WALLET_DEVICES, &key)
        .ok()
        .flatten()
        .and_then(|b| rmp_serde::from_slice::<crate::storage::rocks::DeviceClaim>(&b).ok())?;
    if claim.device_pubkey_hex.to_ascii_lowercase() != device_hex
        || claim.wallet_address != wallet
        || !live(claim.registered_at)
    {
        return None;
    }
    let sig = hex::decode(&claim.wallet_signature).ok().filter(|s| s.len() == 64)?;
    let s = ed25519_dalek::Signature::from_slice(&sig).ok()?;
    let msg = device_delegation_claim_string(network, &device_hex, wallet, claim.registered_at);
    signing::verify_klever_message(&wallet_vk, msg.as_bytes(), &s).ok()?;
    Some(proof(claim.registered_at, sig))
}

/// Outcome of [`resolve_client_claim`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientClaimOutcome {
    /// A usable claim (wallet-direct, or device-signed with its wallet's
    /// delegation proof attached).
    Verified(WalletAuthClaim),
    /// The device-signed form's own signature verified, but this node has
    /// no wallet-signed delegation proof for the device (chain-only or K5
    /// device-signed registration, or a pre-0.142 gossip-only mapping whose
    /// envelope is gone). Not usable.
    NoDelegationProof,
    /// Neither form verified (bad signature, stale, wrong node, malformed).
    Invalid,
}

/// Turn a client-supplied pchansync claim (`x-ogmara-pchansync-auth*`
/// headers / WS `pchansync_*` fields) into a verified, P2P-ready
/// [`WalletAuthClaim`] for `wallet` (the request's RESOLVED wallet),
/// signed into THIS node (`node_id`). `signing_address` is the address
/// that signed the request itself.
///
/// Tries the wallet-direct form first; if that fails and the request was
/// signed by a delegated device (`signing_address` an ogd1 address
/// resolving to a different `wallet`), tries the device-signed form —
/// cheap signature check FIRST, storage lookup only after — and attaches
/// the wallet's delegation proof (`lookup_device_delegation_proof`).
/// Never an error: an absent/invalid claim only means no backfill is
/// authorized.
#[allow(clippy::too_many_arguments)]
pub fn resolve_client_claim(
    storage: &Storage,
    network: &str,
    node_id: &str,
    wallet: &str,
    signing_address: &str,
    timestamp: u64,
    signature: Vec<u8>,
    now_ms: u64,
) -> ClientClaimOutcome {
    if signature.len() != 64 {
        return ClientClaimOutcome::Invalid;
    }
    let direct = WalletAuthClaim { timestamp, signature, device: None };
    if verify_wallet_claim(&direct, network, node_id, wallet, now_ms) {
        return ClientClaimOutcome::Verified(direct);
    }
    if signing_address == wallet || !crate::crypto::is_device_address(signing_address) {
        return ClientClaimOutcome::Invalid;
    }
    if now_ms.abs_diff(timestamp) > WALLET_AUTH_MAX_AGE_SECS.saturating_mul(1000) {
        return ClientClaimOutcome::Invalid;
    }
    let Ok(device_vk) = crate::crypto::address_to_verifying_key(signing_address) else {
        return ClientClaimOutcome::Invalid;
    };
    let Ok(sig) = ed25519_dalek::Signature::from_slice(&direct.signature) else {
        return ClientClaimOutcome::Invalid;
    };
    let device_hex = hex::encode(device_vk.to_bytes());
    let msg = build_device_auth_claim(network, node_id, wallet, &device_hex, timestamp);
    if signing::verify_klever_message(&device_vk, msg.as_bytes(), &sig).is_err() {
        return ClientClaimOutcome::Invalid;
    }
    let Some(proof) = lookup_device_delegation_proof(storage, network, signing_address, wallet) else {
        return ClientClaimOutcome::NoDelegationProof;
    };
    let claim = WalletAuthClaim { device: Some(proof), ..direct };
    // Full pure re-check of the assembled claim (both signatures).
    if verify_wallet_claim(&claim, network, node_id, wallet, now_ms) {
        ClientClaimOutcome::Verified(claim)
    } else {
        ClientClaimOutcome::Invalid
    }
}

/// Keep the fresher (larger `timestamp`) of two optional claims.
pub fn freshest_claim(a: Option<WalletAuthClaim>, b: Option<WalletAuthClaim>) -> Option<WalletAuthClaim> {
    match (a, b) {
        (Some(a), Some(b)) => Some(if b.timestamp > a.timestamp { b } else { a }),
        (a, b) => a.or(b),
    }
}

// --- Wire types ---

/// A wallet's own Ed25519 signature authorizing a SPECIFIC node (by
/// `node_id`) to backfill its private channels on its behalf. `None` on a
/// request means a pre-fix client, or one that didn't attach one — the
/// responder must reject either way (fail closed). Identical shape to
/// `dm_sync::WalletAuthClaim`; kept as a separate type (not re-exported)
/// so the two protocols' wire formats never implicitly couple.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletAuthClaim {
    /// Unix-ms timestamp the claim was signed at (freshness, ±300 s).
    pub timestamp: u64,
    /// Ed25519 signature (64 bytes, Klever message format) — by the WALLET
    /// over `build_wallet_auth_claim`, or (when `device` is set) by the
    /// DEVICE over `build_device_auth_claim`.
    pub signature: Vec<u8>,
    /// Device-signed form (l2-node 0.142.0, additive): the delegated device
    /// key that produced `signature` plus the wallet's delegation of it.
    /// `#[serde(default)]` keeps pre-0.142 CBOR decodable (`None`); a
    /// pre-0.142 responder ignores the field and fails a device claim
    /// closed (its wallet-direct check cannot pass).
    #[serde(default)]
    pub device: Option<DeviceAuthProof>,
}

/// The wallet's authorization of a device key, carried inside a
/// device-signed [`WalletAuthClaim`] so any responder can verify it
/// without trusting (or having) the requester's identity store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAuthProof {
    /// The device's Ed25519 public key (32 bytes).
    pub device_pubkey: Vec<u8>,
    /// Timestamp of the wallet's delegation claim.
    pub delegation_timestamp: u64,
    /// The WALLET's Klever-message signature (64 bytes) over
    /// `device_delegation_claim_string(network, hex(device_pubkey), wallet,
    /// delegation_timestamp)`.
    pub delegation_signature: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateChannelSyncRequest {
    /// Target channel. Bound into the signed auth string — see
    /// `build_auth_string`.
    pub channel_id: u64,
    /// Wallet whose channel membership is being asserted.
    pub wallet: String,
    /// Requesting node's Ed25519 public key (32 bytes). MUST equal the
    /// public key of the connected peer.
    pub requester_pubkey: Vec<u8>,
    /// Unix-ms timestamp the request was signed at (freshness).
    pub timestamp: u64,
    /// Ed25519 signature (64 bytes) over `build_auth_string(...)`.
    pub signature: Vec<u8>,
    /// Only serve messages newer than `now - max_age_secs`. `u64::MAX` =
    /// unlimited (bounded by the responder's own retention window
    /// regardless).
    pub max_age_secs: u64,
    /// Opaque paging cursor.
    pub cursor: Option<PrivateChannelSyncCursor>,
    /// Wallet-signed proof that `wallet` authorized THIS node to backfill
    /// on its behalf. `#[serde(default)]` keeps old-shaped CBOR bytes
    /// decodable (decodes to `None`); a request without one just gets
    /// `auth_failed_response()`.
    #[serde(default)]
    pub wallet_claim: Option<WalletAuthClaim>,
    /// Metadata paging (l2-node 0.140.0, round-3 audit R3-1). A requester
    /// that understands it sets `true` and walks ALL of the channel's
    /// metadata rows (raw, every indexed row) page by page (`meta_cursor`) before
    /// any chat; a responder then serves metadata-only pages
    /// (`meta_phase = true`) until `meta_done`. Absent/false (an older
    /// requester) = the legacy first page (reserved metadata share + chat).
    /// Additive, `#[serde(default)]`.
    #[serde(default)]
    pub meta_paging: bool,
    /// Keyset cursor into the metadata in replay order (`None` = start;
    /// see `reconcile::channel_meta_page` for the exact rule).
    #[serde(default)]
    pub meta_cursor: Option<MetaCursor>,
    /// The requester finished the metadata phase; serve chat pages only.
    #[serde(default)]
    pub meta_done: bool,
    /// Requester protocol revision (l2-node 0.152.0): `0` (absent) = older
    /// than 0.152.0, [`PRIVATE_SYNC_REVISION`] = 0.152+. A revision-0
    /// requester is never served `ChannelMute`/`ChannelUnmute` (its
    /// allow-list lacks them, and it would count the muted member's refused
    /// history as taint — see `reconcile::META_REPLAY_TIERS_NO_MUTES`). Not part of
    /// the signed auth string: it only narrows what an authenticated member
    /// is served. Additive, `#[serde(default)]`.
    #[serde(default)]
    pub revision: u8,
}

/// The private-channel-sync revision this node speaks (l2-node 0.152.0):
/// mutes in the metadata phase.
pub const PRIVATE_SYNC_REVISION: u8 = 1;

impl PrivateChannelSyncRequest {
    /// A page AFTER the first of its session (round-5 C-W1): a chat cursor,
    /// a metadata cursor, or `meta_done` (the first chat page after this
    /// session's metadata phase). Only a non-continuation request is
    /// refused outright when every responder build slot is busy. The claim
    /// is the requester's own (cursors are not authenticated) — the wait it
    /// earns is bounded separately (`network::MAX_CONTINUATION_BUILD_WAITERS`).
    pub fn is_continuation(&self) -> bool {
        self.cursor.is_some() || self.meta_cursor.is_some() || self.meta_done
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateChannelSyncResponse {
    pub channel_id: u64,
    /// Original signed `ChatMessage` (+ meta/edit/delete ride-along)
    /// envelopes. Receiver re-validates each through the standard router
    /// pipeline — a relaying/responding peer is never trusted. Does NOT
    /// include encryption-key material — see the module doc "Scope note".
    pub envelopes: Vec<Vec<u8>>,
    pub has_more: bool,
    pub next_cursor: Option<PrivateChannelSyncCursor>,
    /// Set when the responder rate-capped the request. The requester ends
    /// the session there — no in-session retry; a later sweep starts the
    /// pair over from the first page.
    pub server_capped: bool,
    /// Set when the request failed authentication (distinct from
    /// rate-capped — the requester should NOT retry without a fresh,
    /// correctly-bound token/claim).
    #[serde(default)]
    pub auth_failed: bool,
    /// This page is a METADATA page (answer to a `meta_paging` request in
    /// the metadata phase). Older responders never set it, which is how a
    /// new requester recognises a legacy page. Additive.
    #[serde(default)]
    pub meta_phase: bool,
    /// More metadata remains after this page.
    #[serde(default)]
    pub meta_has_more: bool,
    /// Cursor for the next metadata page (the last row of this one).
    #[serde(default)]
    pub meta_next_cursor: Option<MetaCursor>,
}

/// Cursor over one channel's `CHANNEL_MSGS` index — same `(lamport_ts,
/// msg_id)` shape as `reconcile::ReconcileCursor`, since both page the
/// same underlying index.
/// Ordered by `(after_lamport_ts, after_msg_id)` — the index key order — so
/// the requester can insist that each cursor strictly advances.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PrivateChannelSyncCursor {
    pub after_lamport_ts: u64,
    pub after_msg_id: [u8; 32],
}

/// A `server_capped` response carrying nothing — sent when rate-limited.
pub fn capped_response(channel_id: u64) -> PrivateChannelSyncResponse {
    PrivateChannelSyncResponse {
        channel_id,
        envelopes: Vec::new(),
        has_more: false,
        next_cursor: None,
        server_capped: true,
        auth_failed: false,
        meta_phase: false,
        meta_has_more: false,
        meta_next_cursor: None,
    }
}

/// An `auth_failed` response carrying nothing — sent when the request's
/// signature / binding / freshness / membership check fails.
pub fn auth_failed_response(channel_id: u64) -> PrivateChannelSyncResponse {
    PrivateChannelSyncResponse {
        channel_id,
        envelopes: Vec::new(),
        has_more: false,
        next_cursor: None,
        server_capped: false,
        auth_failed: true,
        meta_phase: false,
        meta_has_more: false,
        meta_next_cursor: None,
    }
}

/// What a requester does after applying one response (round-3 audit
/// R3-1). Produced by the pure `SyncSession::advance`, so the two-phase
/// loop is unit-testable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextStep {
    /// Ask for the next metadata page from this cursor.
    MetaPage(MetaCursor),
    /// Metadata exhausted: ask for the first chat page (`meta_done`).
    StartChat,
    /// Ask for the next chat page from this cursor.
    ChatPage(PrivateChannelSyncCursor),
    /// Session over. `complete` = persist the completion marker.
    /// `in_sync` (l2-node 0.141.0, never together with `complete`) = the
    /// session ended naturally with nothing new and every envelope it saw a
    /// byte-verified duplicate — a requester THROTTLE state only (recheck
    /// after `[private_channel_sync] in_sync_recheck_minutes`); it is never
    /// persisted and never written to the completion CF.
    Finish { complete: bool, in_sync: bool },
}

/// Requester-side state of ONE private-channel-sync session with one peer
/// (round 4). Lives in `NetworkService`'s pending-request map and is
/// advanced once per applied response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncSession {
    /// The chat phase has started (a chat/legacy page was received or
    /// `StartChat` was issued). A metadata page after this point is a
    /// protocol violation.
    pub in_chat: bool,
    /// Metadata pages received (`MAX_META_PAGES_PER_SESSION`).
    pub meta_pages: u32,
    /// Chat (or legacy) pages received (`MAX_PAGES_PER_SESSION`).
    pub chat_pages: u32,
    /// Consecutive chat pages that admitted nothing.
    pub consecutive_unproductive_pages: u32,
    /// Session-cumulative count of genuinely NEW (`Accepted`, never
    /// `Duplicate`) envelopes over BOTH phases.
    pub accepted_total: usize,
    /// Last metadata cursor followed — the next must be strictly greater.
    pub last_meta_cursor: Option<MetaCursor>,
    /// Last chat cursor followed — the next must be strictly greater.
    pub last_chat_cursor: Option<PrivateChannelSyncCursor>,
    /// Session-cumulative count of `Duplicate` envelopes whose received
    /// bytes are byte-identical to the locally stored (ingest-verified)
    /// copy (`network::duplicate_is_verified`, l2-node 0.141.0).
    pub verified_dups: usize,
    /// Set once any page of this session carried something that is not
    /// clean evidence: an envelope dropped by the type/channel checks, one
    /// rejected/invalid/PoW-gated by the router, an oversized page, or a
    /// `Duplicate` whose bytes do NOT match the stored copy (a forged
    /// envelope reusing a known msg_id). A tainted session can still be
    /// COMPLETE (that only needs `Accepted`) but never `in_sync`.
    pub tainted: bool,
    /// Highest `(tier, timestamp, msg_id)` of a METADATA envelope this node
    /// verified and stored during the walk (`Accepted`, or a `Duplicate`
    /// byte-identical to the stored copy) — `record_verified`. The only
    /// source of the resume row's metadata high-water mark (l2-node
    /// 0.149.0); never a responder's cursor.
    pub verified_meta_hw: Option<MetaCursor>,
    /// The same for the chat phase: highest `(timestamp, msg_id)` of a
    /// verified, stored `ChatMessage` (the key order of `CHANNEL_MSGS`).
    pub verified_chat_hw: Option<PrivateChannelSyncCursor>,
    /// Envelopes received by THIS session (all pages, verified or not) —
    /// for the stall classification (`resume_session_outcome`).
    pub envelopes_seen: usize,
}

impl SyncSession {
    /// Advance after applying `resp`, which admitted `admitted` envelopes
    /// (`Accepted` or `Duplicate`) of which `accepted` were `Accepted`.
    ///
    /// * **Metadata page** (`meta_phase`): never ends the session as
    ///   complete. Continues with the next metadata page while
    ///   `meta_has_more` and the cursor STRICTLY advances, then
    ///   `StartChat`. Metadata pages never count as "unproductive" (a
    ///   re-sync legitimately re-serves rows the requester already has, as
    ///   `Duplicate`); they are bounded instead by the strictly-increasing
    ///   cursor and `MAX_META_PAGES_PER_SESSION`. A metadata page after the
    ///   chat phase started, a non-advancing cursor, or `meta_has_more`
    ///   without a cursor ends the session INCOMPLETE — a hostile responder
    ///   can neither loop the requester nor skip from chat back to
    ///   metadata.
    /// * **Chat page** (or a legacy page from an older responder, which
    ///   never sets `meta_phase`): continues while `has_more` and the
    ///   cursor strictly advances; otherwise finishes, `complete` iff the
    ///   whole session admitted at least one `Accepted` envelope. The
    ///   page / unproductive-page backstops finish incomplete — but only
    ///   when another page would be needed: a final page (metadata or chat)
    ///   that lands exactly on a backstop still moves on / finishes
    ///   normally (round-5 C-N7).
    /// * **In sync** (l2-node 0.141.0): a natural end that is not complete
    ///   is reported `in_sync` iff `is_in_sync_end` holds — a throttle
    ///   hint for the requester, never a completion.
    ///
    /// Call `record_evidence` for the page BEFORE `advance`.
    pub fn advance(
        &mut self,
        resp: &PrivateChannelSyncResponse,
        admitted: usize,
        accepted: usize,
    ) -> NextStep {
        const INCOMPLETE: NextStep = NextStep::Finish { complete: false, in_sync: false };
        self.accepted_total += accepted;
        if resp.meta_phase {
            if self.in_chat {
                return INCOMPLETE;
            }
            self.meta_pages += 1;
            // The FINAL metadata page moves on to chat even when it is the
            // `MAX_META_PAGES_PER_SESSION`-th (round-5 C-N7: the backstop
            // used to be checked first, so a channel whose metadata ended
            // exactly on the last allowed page never reached its chat). The
            // backstop only stops a session that would need ANOTHER page.
            if !resp.meta_has_more {
                self.in_chat = true;
                return NextStep::StartChat;
            }
            if self.meta_pages >= MAX_META_PAGES_PER_SESSION {
                return INCOMPLETE;
            }
            return match &resp.meta_next_cursor {
                Some(c) if self.last_meta_cursor.as_ref().is_none_or(|l| c > l) => {
                    self.last_meta_cursor = Some(c.clone());
                    NextStep::MetaPage(c.clone())
                }
                _ => INCOMPLETE,
            };
        }
        self.in_chat = true;
        self.chat_pages += 1;
        self.consecutive_unproductive_pages = if admitted > 0 {
            0
        } else {
            self.consecutive_unproductive_pages + 1
        };
        // A FINAL chat page finishes normally even when it is the page that
        // reaches a backstop (round-5 C-N7); the backstops only refuse to
        // ask for ANOTHER page.
        let Some(c) = resp.next_cursor.as_ref().filter(|_| resp.has_more) else {
            let complete = self.accepted_total > 0;
            return NextStep::Finish { complete, in_sync: !complete && self.is_in_sync_end(resp) };
        };
        if self.chat_pages >= super::MAX_PAGES_PER_SESSION
            || self.consecutive_unproductive_pages >= super::MAX_CONSECUTIVE_UNPRODUCTIVE_PAGES
        {
            return INCOMPLETE;
        }
        if self.last_chat_cursor.as_ref().is_some_and(|l| c <= l) {
            return INCOMPLETE;
        }
        self.last_chat_cursor = Some(c.clone());
        NextStep::ChatPage(c.clone())
    }

    /// Record one applied page's evidence for the in-sync decision:
    /// `verified_dups` byte-verified duplicates, `tainted` if the page had
    /// anything that is not clean evidence (see the field docs).
    pub fn record_evidence(&mut self, verified_dups: usize, tainted: bool) {
        self.verified_dups += verified_dups;
        self.tainted |= tainted;
    }

    /// Record one envelope of a page with `meta_phase` that THIS node
    /// verified and stored (`Accepted`, or a byte-verified `Duplicate`) as a
    /// high-water candidate of its phase: a metadata type on a metadata page
    /// (position `(replay tier, timestamp, msg_id)`, the metadata cursor
    /// order), a `ChatMessage` on a chat page (`(timestamp, msg_id)`, the
    /// `CHANNEL_MSGS` key order). Anything else — ride-along edits/deletes,
    /// legacy-page metadata, undecodable bytes — is not a position of the
    /// phase's index and is ignored (a lower mark only re-walks more).
    pub fn record_verified(&mut self, meta_phase: bool, env_bytes: &[u8]) {
        use crate::messages::types::MessageType;
        let Ok(env) = rmp_serde::from_slice::<crate::messages::envelope::Envelope>(env_bytes) else {
            return;
        };
        if meta_phase {
            let ty = env.msg_type_u8();
            let Some(tier) = reconcile::META_REPLAY_TIERS.iter().position(|types| types.contains(&ty)) else {
                return;
            };
            let pos = MetaCursor {
                tier: u8::try_from(tier).unwrap_or(u8::MAX),
                ts: env.timestamp,
                msg_id: env.msg_id,
            };
            if self.verified_meta_hw.as_ref().is_none_or(|c| pos > *c) {
                self.verified_meta_hw = Some(pos);
            }
        } else if matches!(env.msg_type, MessageType::ChatMessage) {
            let pos = PrivateChannelSyncCursor { after_lamport_ts: env.timestamp, after_msg_id: env.msg_id };
            if self.verified_chat_hw.as_ref().is_none_or(|c| pos > *c) {
                self.verified_chat_hw = Some(pos);
            }
        }
    }

    /// The in-sync conditions, checked at a natural end of the chat phase
    /// (`resp` is the final chat page): the chat phase really ended
    /// (`has_more == false` — a `has_more` page without a cursor does not
    /// count); the responder walked metadata with us (`meta_pages >= 1`, so
    /// a legacy pre-0.140 responder never qualifies); nothing new was
    /// admitted; at least one byte-verified duplicate was seen; and the
    /// session is not tainted. Backstop / cursor-violation endings never
    /// reach this (they return `INCOMPLETE`).
    fn is_in_sync_end(&self, resp: &PrivateChannelSyncResponse) -> bool {
        !resp.has_more
            && self.meta_pages >= 1
            && self.accepted_total == 0
            && self.verified_dups >= 1
            && !self.tainted
    }
}

/// `true` for an empty, finished response that is the FIRST of its
/// session (`session` still at its default): the responder knows nothing
/// about the pair, so the requester ends the session without completion or
/// evidence (l2-node 0.141.0). Any later empty final page — after a
/// productive or an all-duplicate metadata phase — must instead reach
/// `SyncSession::advance`, which records COMPLETE or IN_SYNC. (Before
/// 0.141.0 the condition was `accepted_total == 0`, which also cut off the
/// empty final chat page of an all-duplicate session.)
pub fn is_empty_first_response(resp: &PrivateChannelSyncResponse, session: &SyncSession) -> bool {
    resp.envelopes.is_empty() && !resp.has_more && *session == SyncSession::default()
}

impl SyncSession {
    /// Cursor fields of the NEXT request this session would send if it
    /// were (re)started now: `(cursor, meta_cursor, meta_done)`. A session
    /// in the chat phase asks for chat after its last chat cursor (`None` =
    /// the first chat page); otherwise it asks for metadata after its last
    /// metadata cursor. Used for a session seeded from a resume row
    /// (l2-node 0.149.0) and for `StartChat` (a catch-up enters the chat
    /// phase at its seeded chat cursor, not at the first chat row).
    pub fn request_cursors(&self) -> (Option<PrivateChannelSyncCursor>, Option<MetaCursor>, bool) {
        if self.in_chat {
            (self.last_chat_cursor.clone(), None, true)
        } else {
            (None, self.last_meta_cursor.clone(), false)
        }
    }
}

/// `true` when a session that just returned `NextStep::Finish` reached the
/// END of the responder's history: the final page is a chat page without
/// `has_more`. A backstop or a protocol violation (a metadata page, or a
/// chat page still claiming `has_more`) is not a natural end.
pub fn finished_naturally(resp: &PrivateChannelSyncResponse) -> bool {
    !resp.meta_phase && !resp.has_more
}

// --- Persisted resume cursor (l2-node 0.149.0, plan §6, owner decision D3) ---
//
// A `(wallet, channel)` walk whose cost exceeds the responder's burst used
// to restart from the first page every session and never complete (see the
// "Recorded limitation" above and the ForwardOnly limitation in the module
// doc). The requester now persists its position after every applied page
// (`PRIVATE_CHANNEL_SYNC_RESUME`, one put per page) and continues there:
//
// * An UNFINISHED walk (`phase` set) continues with the SAME peer that
//   issued its cursors — one request to that peer while it is connected,
//   for at most `MAX_SAME_PEER_SESSIONS` sessions in a row. A cursor is the
//   responder's own claim; following it with the peer that made it adds no
//   trust (that peer could already omit rows within one session), but it is
//   never handed to another peer. Peer not connected, or the same-peer cap
//   reached → a FANOUT continuation from this node's own verified position
//   of the walk (`walk_hw`, see `session_from_walk`), never a peer cursor;
//   the first responder becomes the new resume peer.
// * A FINISHED walk (`phase` cleared — it completed or was verified in
//   sync) leaves its high-water mark `hw`. The next catch-up starts at
//   `hw` minus `catchup_overlap_hours`, with any peer: `hw` is this node's
//   own record of where a finished walk ended, a position in the shared,
//   signed-timestamp key order, not a peer continuation.
// * Completion is judged on the CUMULATIVE `accepted_total` of the walk
//   (all its sessions), so a walk that took several budget refills still
//   completes.
// * Bounds: a row older than `resume_ttl_hours` (since its last UPDATE —
//   a stall never refreshes it) or with `MAX_RESUME_SESSIONS` sessions
//   since its walk started is ignored and a fresh walk from the first page
//   starts. A high-water CATCH-UP (after a finished walk) is replaced by a
//   fresh walk once the last FRESH walk started more than
//   `resume_ttl_hours` ago (`fresh_walk_at`, never refreshed by catch-ups
//   or resumes), so rows a responder withheld before a mark are
//   re-requested at least that often; an unfinished walk is never reset by
//   it (its continuations are bounded by the `updated_at` TTL and
//   `MAX_RESUME_SESSIONS`).
//   A same-peer continuation is abandoned (next session fans out) when the
//   stored peer rejects its auth, or after `MAX_RESUME_STALLS` consecutive
//   STALLED sessions; a session that took at least one verified envelope
//   resets that count, one that only moved the cursor over zero envelopes
//   (ForwardOnly-skipped rows) is neutral, anything else is a stall. A peer
//   can hold a walk with same-peer continuations for at most
//   `MAX_SAME_PEER_SESSIONS` sessions in a row; after that the walk fans
//   out from this node's own verified position. For a ForwardOnly channel
//   every fanout start of a current member begins its chat phase no
//   earlier than the member's own earliest known join minus
//   `catchup_overlap_hours` (`apply_chat_floor`), so a long pre-join
//   stretch the responder only skips is not re-walked by each fallback; a
//   member whose join is not recorded locally, the creator, and healing
//   walks get no floor (they may still re-walk such a stretch). `hw` and `walk_hw` come
//   only from envelopes this node verified and stored. A healing walk for a
//   wallet that is NOT a current member here always starts fresh (the
//   requester decides that, `NetworkService::maybe_trigger_private_channel_
//   sync`): the re-join it must recover may predate any mark.
// * Everything read back is validated (`decode_resume_row`); a row that
//   does not validate is treated as absent — never a panic, never a cursor
//   used with another peer.
// * Wire format unchanged: a resumed first request is an ordinary
//   continuation request (`PrivateChannelSyncRequest::is_continuation`).

/// On-disk format version of [`ResumeRow`]. A row with another version is
/// treated as absent.
///
/// `2` since l2-node 0.152.0 (round-1 audit W4): the row format is
/// unchanged, but version-1 rows carry metadata high-water marks computed
/// before pins and mutes were indexed, so a catch-up from them would skip
/// the migrated older pin/mute rows. Reading them as absent forces ONE
/// fresh walk per (wallet, channel) pair after the upgrade.
pub const RESUME_ROW_VERSION: u8 = 2;
/// Sessions per walk after which a resume row is ignored and a fresh walk
/// starts (plan §6).
pub const MAX_RESUME_SESSIONS: u32 = 50;
/// Consecutive STALLED same-peer resume sessions ([`SessionOutcome::Stall`]:
/// refused as `server_capped`, failed or timed out, or ended without taking
/// a verified envelope and without a zero-envelope cursor move) after which
/// the stored walk is abandoned and the next session fans out
/// (`resume_row_after_stall`). A session that took a verified envelope
/// resets the count; a zero-envelope cursor move leaves it unchanged.
pub const MAX_RESUME_STALLS: u32 = 3;
/// Same-peer resume sessions in a row after which an unfinished walk fans
/// out from this node's own verified position instead (`session_from_walk`).
pub const MAX_SAME_PEER_SESSIONS: u32 = 6;
/// A stored row larger than this is corrupt (a real row is a few hundred
/// bytes) and treated as absent without parsing it.
pub const MAX_RESUME_ROW_BYTES: usize = 4096;

/// Phase of an unfinished walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResumePhase {
    /// Walking metadata (`meta_cursor` is where to continue).
    Meta,
    /// Walking chat (`chat_cursor` is where to continue; `None` = the
    /// first chat page).
    Chat,
}

/// High-water mark of the last finished walk: where its metadata and chat
/// phases ended (`None` = that phase never needed a cursor).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeHighWater {
    pub meta: Option<MetaCursor>,
    pub chat: Option<PrivateChannelSyncCursor>,
}

/// One `PRIVATE_CHANNEL_SYNC_RESUME` row (JSON), keyed `wallet ‖ 0xFF ‖
/// cid_be8` like `LOCAL_CHANNEL_FED`. Node-local, written only by the
/// network task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeRow {
    /// [`RESUME_ROW_VERSION`].
    pub v: u8,
    /// `Some` while a walk is unfinished; `None` after it finished.
    pub phase: Option<ResumePhase>,
    /// Next metadata cursor of the unfinished walk.
    pub meta_cursor: Option<MetaCursor>,
    /// Next chat cursor of the unfinished walk.
    pub chat_cursor: Option<PrivateChannelSyncCursor>,
    /// The unfinished walk is in its chat phase.
    pub meta_done: bool,
    /// `Accepted` envelopes over every session of the unfinished walk.
    pub accepted_total: u64,
    /// Sessions since the walk chain started (fresh walk = 1).
    pub sessions: u32,
    /// PeerId (string form) that issued the cursors.
    pub peer: String,
    /// Unix ms of the last write.
    pub updated_at: u64,
    /// High-water mark of the last finished walk.
    pub hw: Option<ResumeHighWater>,
    /// Highest positions of envelopes this node verified and stored during
    /// the UNFINISHED walk (`SyncSession::verified_meta_hw` /
    /// `verified_chat_hw`), carried across its sessions; folded into `hw`
    /// when the walk finishes. `None` once the walk finished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub walk_hw: Option<ResumeHighWater>,
    /// Consecutive stalled same-peer resume sessions of the unfinished walk
    /// (at most [`MAX_RESUME_STALLS`]; `0` after any cursor progress).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub stalls: u32,
    /// Unix ms the last FRESH walk (from the first page) started; carried
    /// unchanged by catch-ups and resumes. `0` (absent) = unknown → the
    /// next catch-up is a fresh walk.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub fresh_walk_at: u64,
    /// Same-peer resume sessions in a row of the unfinished walk (at most
    /// [`MAX_SAME_PEER_SESSIONS`]; `0` after a fanout session).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub same_peer_sessions: u32,
}

fn is_zero_u64(n: &u64) -> bool {
    *n == 0
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// The cursor fields of a session's next request (`SyncSession::
/// request_cursors`): `(chat cursor, metadata cursor, meta_done)`.
pub type RequestCursors = (Option<PrivateChannelSyncCursor>, Option<MetaCursor>, bool);

/// What a new session for a `(wallet, channel)` pair starts from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumeStart {
    /// No usable row: a fresh walk from the first page (fanout).
    Fresh,
    /// Continue an unfinished walk with the peer that issued its cursors
    /// (one request, `session` seeded from the row).
    Resume { peer: libp2p::PeerId, session: SyncSession },
    /// A catch-up from the last finished walk's high-water mark minus the
    /// overlap (fanout, `session` seeded with the rewound cursors).
    CatchUp { session: SyncSession },
}

/// Per-session resume context carried with the pending request: what the
/// next row write needs that `SyncSession` does not hold.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResumeSeed {
    /// Value of the row's `sessions` for this session.
    pub sessions: u32,
    /// High-water mark carried over from the row.
    pub hw: Option<ResumeHighWater>,
    /// The row's stall count (same-peer resume only; `0` otherwise).
    pub stalls: u32,
    /// The request cursors the session was seeded with.
    pub start: RequestCursors,
    /// `accepted_total` the session was seeded with (the walk's count from
    /// earlier sessions): above it = this session accepted something.
    pub start_accepted: usize,
    /// The walk's last fresh start ([`ResumeRow::fresh_walk_at`]).
    pub fresh_walk_at: u64,
    /// Same-peer sessions in a row including this one (`0` for fanout).
    pub same_peer_sessions: u32,
}

/// How a same-peer resume session ended, for the stall count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionOutcome {
    /// It took at least one verified envelope (`Accepted`, or a `Duplicate`
    /// byte-identical to the stored copy): the stall count resets.
    Progress,
    /// It received no envelope at all but its cursors moved (pages of
    /// ForwardOnly-skipped rows): the stall count is left as it is.
    Neutral,
    /// Anything else (refused, failed, timed out, no cursor move, or only
    /// unverifiable envelopes): one stall.
    Stall,
}

/// Classify a session (`session` = its state when it ended, `seed` = what
/// it was seeded with). See [`SessionOutcome`].
pub fn resume_session_outcome(session: &SyncSession, seed: &ResumeSeed) -> SessionOutcome {
    if session.accepted_total > seed.start_accepted || session.verified_dups > 0 {
        SessionOutcome::Progress
    } else if session.envelopes_seen == 0 && session.request_cursors() != seed.start {
        SessionOutcome::Neutral
    } else {
        SessionOutcome::Stall
    }
}

/// A fresh walk from the first page, started at `now_ms`.
pub fn fresh_start(now_ms: u64) -> (ResumeStart, ResumeSeed) {
    (ResumeStart::Fresh, ResumeSeed { sessions: 1, fresh_walk_at: now_ms, ..ResumeSeed::default() })
}

/// Highest acceptable timestamp in a stored cursor or row: a stored row
/// never has one later than `now` plus the envelope drift window (synced
/// envelopes are bounded to it).
fn ts_ceiling(now_ms: u64) -> u64 {
    now_ms.saturating_add(MAX_TIMESTAMP_DRIFT_MS)
}

/// Decode and validate a stored row. `None` (= no row) for anything that
/// is not a well-formed row of this version: oversized bytes, bad JSON, an
/// unparseable peer, a timestamp past `now` + drift, or a phase that
/// contradicts its cursors.
pub fn decode_resume_row(raw: &[u8], now_ms: u64) -> Option<ResumeRow> {
    if raw.len() > MAX_RESUME_ROW_BYTES {
        return None;
    }
    let row: ResumeRow = serde_json::from_slice(raw).ok()?;
    if row.v != RESUME_ROW_VERSION
        || row.peer.parse::<libp2p::PeerId>().is_err()
        || row.stalls > MAX_RESUME_STALLS
        || row.same_peer_sessions > MAX_SAME_PEER_SESSIONS
    {
        return None;
    }
    let ceiling = ts_ceiling(now_ms);
    let meta_ok = |c: &Option<MetaCursor>| c.as_ref().is_none_or(|c| c.ts <= ceiling);
    let chat_ok = |c: &Option<PrivateChannelSyncCursor>| c.as_ref().is_none_or(|c| c.after_lamport_ts <= ceiling);
    if row.updated_at > ceiling
        || row.fresh_walk_at > ceiling
        || !meta_ok(&row.meta_cursor)
        || !chat_ok(&row.chat_cursor)
    {
        return None;
    }
    for hw in [&row.hw, &row.walk_hw].into_iter().flatten() {
        if !meta_ok(&hw.meta) || !chat_ok(&hw.chat) {
            return None;
        }
    }
    match row.phase {
        // A metadata-phase row always has a cursor (one is written only
        // after a page, and a final metadata page moves to chat).
        Some(ResumePhase::Meta) if row.meta_done || row.meta_cursor.is_none() => None,
        Some(ResumePhase::Chat) if !row.meta_done => None,
        _ => Some(row),
    }
}

/// Seed a session from an unfinished walk's row (same-peer continuation).
fn session_from_row(row: &ResumeRow) -> SyncSession {
    SyncSession {
        in_chat: row.meta_done,
        // The walk's metadata phase is done: counts as walked for the
        // in-sync evidence (`is_in_sync_end`).
        meta_pages: u32::from(row.meta_done),
        accepted_total: usize::try_from(row.accepted_total).unwrap_or(usize::MAX),
        last_meta_cursor: row.meta_cursor.clone(),
        last_chat_cursor: row.chat_cursor.clone(),
        verified_meta_hw: row.walk_hw.as_ref().and_then(|w| w.meta.clone()),
        verified_chat_hw: row.walk_hw.as_ref().and_then(|w| w.chat.clone()),
        ..SyncSession::default()
    }
}

/// Seed a catch-up session: the high-water cursors moved back by
/// `overlap_ms` (`msg_id` zeroed, so every row at or after the rewound
/// timestamp is served again).
fn session_from_high_water(hw: &ResumeHighWater, overlap_ms: u64) -> SyncSession {
    SyncSession {
        last_meta_cursor: hw.meta.as_ref().map(|c| MetaCursor {
            tier: c.tier,
            ts: c.ts.saturating_sub(overlap_ms),
            msg_id: [0u8; 32],
        }),
        last_chat_cursor: hw.chat.as_ref().map(|c| PrivateChannelSyncCursor {
            after_lamport_ts: c.after_lamport_ts.saturating_sub(overlap_ms),
            after_msg_id: [0u8; 32],
        }),
        ..SyncSession::default()
    }
}

/// Seed a FANOUT continuation of an unfinished walk from this node's own
/// verified position (`walk_hw`), never a responder cursor: a walk past its
/// metadata phase continues chat strictly after its newest verified chat
/// row (the first chat page if none); a walk still in metadata continues
/// after its newest verified metadata row (from the start if none). The
/// walk's cumulative `Accepted` count is carried.
fn session_from_walk(row: &ResumeRow) -> SyncSession {
    let walk = row.walk_hw.clone().unwrap_or_default();
    SyncSession {
        in_chat: row.meta_done,
        meta_pages: u32::from(row.meta_done),
        accepted_total: usize::try_from(row.accepted_total).unwrap_or(usize::MAX),
        last_meta_cursor: if row.meta_done { None } else { walk.meta.clone() },
        last_chat_cursor: if row.meta_done { walk.chat.clone() } else { None },
        verified_meta_hw: walk.meta,
        verified_chat_hw: walk.chat,
        ..SyncSession::default()
    }
}

/// ForwardOnly chat floor (round 4, W3): start the chat phase no earlier
/// than `floor` — raises the session's chat cursor to `floor` when it is
/// lower (never lowers it). Only the request cursor moves: the verified
/// positions (`verified_*_hw`, hence `walk_hw` / `hw`) are untouched. The
/// caller derives `floor` from the requester's OWN stored membership and
/// applies it only to fanout starts of a current member (never to a
/// same-peer continuation or a healing walk).
pub fn apply_chat_floor(session: &mut SyncSession, floor: PrivateChannelSyncCursor) {
    if session.last_chat_cursor.as_ref().is_none_or(|c| *c < floor) {
        session.last_chat_cursor = Some(floor);
    }
}

/// Decide what a new session starts from (pure; see the section comment).
/// `row` must already be validated (`decode_resume_row`); `ttl_hours == 0`
/// (resume off) always starts fresh. `connected` says whether a peer is
/// currently connected.
pub fn plan_resume(
    row: Option<&ResumeRow>,
    now_ms: u64,
    ttl_hours: u64,
    overlap_hours: u64,
    connected: impl Fn(&libp2p::PeerId) -> bool,
) -> (ResumeStart, ResumeSeed) {
    let fresh = fresh_start(now_ms);
    let Some(row) = row else { return fresh };
    let ttl_ms = ttl_hours.saturating_mul(3_600_000);
    if ttl_hours == 0 || now_ms.saturating_sub(row.updated_at) >= ttl_ms || row.sessions >= MAX_RESUME_SESSIONS {
        return fresh;
    }
    let seed = ResumeSeed {
        sessions: row.sessions.saturating_add(1),
        hw: row.hw.clone(),
        fresh_walk_at: row.fresh_walk_at,
        ..ResumeSeed::default()
    };
    if row.phase.is_some() && row.same_peer_sessions < MAX_SAME_PEER_SESSIONS {
        if let Ok(peer) = row.peer.parse::<libp2p::PeerId>() {
            if connected(&peer) {
                let session = session_from_row(row);
                let seed = ResumeSeed {
                    stalls: row.stalls,
                    start: session.request_cursors(),
                    start_accepted: session.accepted_total,
                    same_peer_sessions: row.same_peer_sessions.saturating_add(1),
                    ..seed
                };
                return (ResumeStart::Resume { peer, session }, seed);
            }
        }
    }
    // An unfinished walk continues by fanout from its own verified
    // position; it stays bounded by the `updated_at` TTL and
    // `MAX_RESUME_SESSIONS` above (a long walk is never reset mid-way).
    if row.phase.is_some() {
        let session = session_from_walk(row);
        let seed = ResumeSeed {
            start: session.request_cursors(),
            start_accepted: session.accepted_total,
            ..seed
        };
        return (ResumeStart::CatchUp { session }, seed);
    }
    // A high-water catch-up rests on marks from earlier walks; once the
    // last fresh walk is older than the TTL (or unknown), walk afresh.
    if row.fresh_walk_at == 0 || now_ms.saturating_sub(row.fresh_walk_at) > ttl_ms {
        return fresh;
    }
    match &row.hw {
        Some(hw) if hw.meta.is_some() || hw.chat.is_some() => {
            let session = session_from_high_water(hw, overlap_hours.saturating_mul(3_600_000));
            let seed = ResumeSeed { start: session.request_cursors(), ..seed };
            (ResumeStart::CatchUp { session }, seed)
        }
        _ => fresh,
    }
}

/// The larger of two optional cursors (`None` is the smallest).
fn max_cursor<T: Ord + Clone>(a: Option<&T>, b: Option<&T>) -> Option<T> {
    std::cmp::max(a, b).cloned()
}

/// Clamp a high-water mark to `now`: a signed envelope timestamp past the
/// present (inside the drift window) is never kept as this node's record.
fn clamp_high_water(mut hw: ResumeHighWater, now_ms: u64) -> ResumeHighWater {
    if let Some(c) = hw.meta.as_mut() {
        c.ts = c.ts.min(now_ms);
    }
    if let Some(c) = hw.chat.as_mut() {
        c.after_lamport_ts = c.after_lamport_ts.min(now_ms);
    }
    hw
}

/// The walk's verified positions so far (`None` when it verified nothing).
fn session_walk_hw(session: &SyncSession) -> Option<ResumeHighWater> {
    (session.verified_meta_hw.is_some() || session.verified_chat_hw.is_some()).then(|| ResumeHighWater {
        meta: session.verified_meta_hw.clone(),
        chat: session.verified_chat_hw.clone(),
    })
}

/// The row to persist after an applied page (one put per page). `step` is
/// what `SyncSession::advance` returned for that page and `resp` the page.
///
/// * Not finished, or finished at a backstop / protocol violation: the
///   walk's progress (`phase` set, cursors, cumulative `accepted_total`,
///   and its verified positions in `walk_hw`).
/// * Finished naturally as COMPLETE or IN SYNC: `phase` cleared and the
///   high-water mark raised to the highest position of an envelope THIS
///   node verified and stored during the walk, per phase, clamped to `now`
///   (never lowered — a catch-up that only re-read its overlap keeps the
///   old mark). A responder's cursors (`next_cursor`, `meta_next_cursor`,
///   the followed `last_*_cursor`) never move it: a hostile responder's
///   empty final page claiming a position at `now` changes nothing.
/// * Finished naturally otherwise (nothing new, but no verified evidence):
///   `phase` cleared, the previous high-water mark kept.
pub fn resume_row_after_page(
    session: &SyncSession,
    step: &NextStep,
    resp: &PrivateChannelSyncResponse,
    seed: &ResumeSeed,
    peer: &libp2p::PeerId,
    now_ms: u64,
) -> ResumeRow {
    let finished = match step {
        NextStep::Finish { complete, in_sync } if finished_naturally(resp) => Some(*complete || *in_sync),
        _ => None,
    };
    let Some(advance_hw) = finished else {
        return ResumeRow {
            v: RESUME_ROW_VERSION,
            phase: Some(if session.in_chat { ResumePhase::Chat } else { ResumePhase::Meta }),
            meta_cursor: session.last_meta_cursor.clone(),
            chat_cursor: session.last_chat_cursor.clone(),
            meta_done: session.in_chat,
            accepted_total: u64::try_from(session.accepted_total).unwrap_or(u64::MAX),
            sessions: seed.sessions,
            peer: peer.to_string(),
            updated_at: now_ms,
            hw: seed.hw.clone(),
            walk_hw: session_walk_hw(session),
            // Only a verified envelope resets the stall count (a bare cursor
            // move is neutral, `resume_session_outcome`).
            stalls: if resume_session_outcome(session, seed) == SessionOutcome::Progress { 0 } else { seed.stalls },
            fresh_walk_at: seed.fresh_walk_at,
            same_peer_sessions: seed.same_peer_sessions,
        };
    };
    let hw = match (advance_hw, session_walk_hw(session)) {
        (true, Some(walk)) => {
            let old = seed.hw.clone().unwrap_or_default();
            let end = clamp_high_water(walk, now_ms);
            Some(ResumeHighWater {
                meta: max_cursor(old.meta.as_ref(), end.meta.as_ref()),
                chat: max_cursor(old.chat.as_ref(), end.chat.as_ref()),
            })
        }
        _ => seed.hw.clone(),
    };
    ResumeRow {
        v: RESUME_ROW_VERSION,
        phase: None,
        meta_cursor: None,
        chat_cursor: None,
        meta_done: false,
        accepted_total: 0,
        sessions: seed.sessions,
        peer: peer.to_string(),
        updated_at: now_ms,
        hw,
        walk_hw: None,
        stalls: 0,
        fresh_walk_at: seed.fresh_walk_at,
        same_peer_sessions: 0,
    }
}

/// The row after a STALLED same-peer resume session (see
/// [`MAX_RESUME_STALLS`]): the stall count goes up while the walk's
/// position, cursors and mark are kept; at the cap the walk is abandoned
/// (`resume_row_abandon_walk`) so the next session fans out. `updated_at`
/// is NOT refreshed by a stall, so `resume_ttl_hours` still bounds how long
/// a peer that never serves can hold the walk. A row without an unfinished
/// walk is returned unchanged.
pub fn resume_row_after_stall(row: &ResumeRow, now_ms: u64) -> ResumeRow {
    if row.phase.is_none() {
        return row.clone();
    }
    let stalls = row.stalls.saturating_add(1);
    if stalls >= MAX_RESUME_STALLS {
        return resume_row_abandon_walk(row, now_ms);
    }
    ResumeRow { stalls, ..row.clone() }
}

/// The row after the stored peer rejected a same-peer RESUME session's auth,
/// or after [`MAX_RESUME_STALLS`] consecutive stalls: the unfinished walk is
/// abandoned (`phase` and its cursors cleared) so the next trigger fans out
/// (a catch-up from `hw`, or a fresh walk) instead of asking the same peer
/// again. `hw` and the session count are kept.
/// A row without an unfinished walk is returned unchanged.
pub fn resume_row_abandon_walk(row: &ResumeRow, now_ms: u64) -> ResumeRow {
    if row.phase.is_none() {
        return row.clone();
    }
    ResumeRow {
        phase: None,
        meta_cursor: None,
        chat_cursor: None,
        meta_done: false,
        accepted_total: 0,
        updated_at: now_ms,
        walk_hw: None,
        stalls: 0,
        same_peer_sessions: 0,
        ..row.clone()
    }
}

/// Sign a private-channel-sync request as the requesting node.
/// `responder_peer_id` is the `to_string()` of the peer being dialed
/// (host-binding target).
#[allow(clippy::too_many_arguments)]
pub fn sign_request(
    signing_key: &ed25519_dalek::SigningKey,
    network: &str,
    responder_peer_id: &str,
    wallet: &str,
    channel_id: u64,
    timestamp_ms: u64,
    max_age_secs: u64,
    cursor: Option<PrivateChannelSyncCursor>,
    wallet_claim: Option<WalletAuthClaim>,
) -> PrivateChannelSyncRequest {
    let auth_string = build_auth_string(network, responder_peer_id, wallet, channel_id, timestamp_ms);
    let sig = signing::sign_klever_message(signing_key, auth_string.as_bytes());
    PrivateChannelSyncRequest {
        channel_id,
        wallet: wallet.to_string(),
        requester_pubkey: signing_key.verifying_key().to_bytes().to_vec(),
        timestamp: timestamp_ms,
        signature: sig.to_bytes().to_vec(),
        max_age_secs,
        cursor,
        wallet_claim,
        meta_paging: false,
        meta_cursor: None,
        meta_done: false,
        revision: PRIVATE_SYNC_REVISION,
    }
}

/// Gate 5 — the channel must genuinely be private, and the wallet must be
/// a CURRENT member — re-checked fresh on every request, never cached.
/// The production handler (`NetworkService::
/// handle_private_channel_sync_event`) runs the gates in this order:
/// `verify_request_crypto_auth` (gates 1-4, pure crypto, no storage) →
/// per-peer `try_acquire` (DoS gate) → this storage-touching check (code-
/// audit finding 2026-10-01: a never-a-member peer must not force storage
/// I/O ahead of the per-peer rate limit). This is the SINGLE copy of the
/// membership gate. (The old combined `verify_request_auth` wrapper had no
/// production caller and was removed in round 4 — dead auth code is a
/// hazard; the tests compose the two gates themselves.)
pub fn verify_request_membership(storage: &Storage, channel_id: u64, wallet: &str) -> bool {
    is_private_channel(storage, channel_id) && is_channel_member(storage, channel_id, wallet)
}

/// Checks 1-4 of `verify_request_auth` ONLY — pure crypto, no storage
/// access. Security-audit finding (2026-10-01): the combined
/// `verify_request_auth` touched RocksDB (gate 5, membership) before the
/// responder's per-peer concurrency limit (`try_acquire`) was checked, so
/// a peer that never passes gate 5 at all (holds no valid membership for
/// any channel it asks about) could still force two point-lookups'
/// worth of storage I/O per request with no per-peer cap on request
/// rate. Split so the handler can run: cheap crypto (this function) →
/// `try_acquire` (DoS gate) → the storage-touching membership check —
/// gate 5 only runs for requests that already cleared both.
pub fn verify_request_crypto_auth(
    request: &PrivateChannelSyncRequest,
    responder_peer_id: &str,
    network: &str,
    now_ms: u64,
    peer: &libp2p::PeerId,
) -> bool {
    if request.requester_pubkey.len() != 32 || request.signature.len() != 64 {
        return false;
    }
    // 1. Bind the claimed node key to the transport-authenticated PeerId.
    let ed_pub =
        match libp2p::identity::ed25519::PublicKey::try_from_bytes(&request.requester_pubkey) {
            Ok(p) => p,
            Err(_) => return false,
        };
    let claimed_peer = libp2p::identity::PublicKey::from(ed_pub).to_peer_id();
    if &claimed_peer != peer {
        return false;
    }
    // 2. Freshness (tolerate small clock skew in either direction).
    if now_ms.abs_diff(request.timestamp) > AUTH_MAX_AGE_SECS.saturating_mul(1000) {
        return false;
    }
    // 3. Signature over the host-bound + channel-bound string.
    let pk_bytes: [u8; 32] = match request.requester_pubkey.as_slice().try_into() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let vk = match ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes) {
        Ok(k) => k,
        Err(_) => return false,
    };
    let sig = match ed25519_dalek::Signature::from_slice(&request.signature) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let auth_string = build_auth_string(
        network,
        responder_peer_id,
        &request.wallet,
        request.channel_id,
        request.timestamp,
    );
    if signing::verify_klever_message(&vk, auth_string.as_bytes(), &sig).is_err() {
        return false;
    }
    // 4. The wallet whose membership is claimed must have authorized THIS
    //    node specifically.
    let node_id = crate::crypto::compute_node_id(&vk);
    let claim_ok = match &request.wallet_claim {
        Some(claim) => verify_wallet_claim(claim, network, &node_id, &request.wallet, now_ms),
        None => false,
    };
    if !claim_ok {
        return false;
    }
    true
}

/// Build a response for an inbound request by scanning the local
/// `CHANNEL_MSGS` index forward from the cursor — same index, same key
/// layout, same paging shape as `reconcile::build_response`'s PUBLIC-channel
/// scan (private channels are already correctly indexed there; nothing
/// about `update_indexes` conditions on `channel_type`). The caller (the
/// swarm event handler) is responsible for calling `verify_request_auth`
/// BEFORE this — this function does no authorization itself, it assumes
/// the caller has already established the requester is a genuine member.
///
/// `history_visibility` enforcement (new relative to `reconcile`'s public
/// scan): when the channel's resolved `history_visibility == 0`
/// (ForwardOnly — the private-channel default), any message whose
/// timestamp predates the requester's own `CHANNEL_MEMBERS.joined_at` is
/// skipped. This is the FIRST code path capable of violating a creator's
/// ForwardOnly choice at all (live gossip has no history concept;
/// `reconcile` refuses private channels outright) — so this check is not
/// optional hardening, it is what keeps this new feature from being a
/// regression of an existing, explicit privacy setting. Fails closed: a
/// missing/malformed `history_visibility` or `joined_at` is treated as
/// ForwardOnly-since-right-now (serves nothing old) rather than
/// FullHistory.
///
/// (Test convenience wrapper — production calls the `_metered` variant,
/// which also returns the work done.)
#[cfg(test)]
pub fn build_response(
    storage: &Storage,
    request: &PrivateChannelSyncRequest,
    max_envelopes: usize,
    now_unix: u64,
    window_max_age_secs: u64,
) -> PrivateChannelSyncResponse {
    build_response_metered(storage, request, max_envelopes, now_unix, window_max_age_secs).0
}

/// `build_response` plus the storage work it did (index rows examined,
/// `MESSAGES` reads, ride-along work), which the responder charges to the
/// requesting peer's budget via `reconcile::budget_charge` (round 4: scan
/// work is charged, not only envelopes sent). Runs off the swarm event
/// loop (`tokio::task::spawn_blocking`, `NetworkService::
/// handle_private_channel_sync_event`).
pub fn build_response_metered(
    storage: &Storage,
    request: &PrivateChannelSyncRequest,
    max_envelopes: usize,
    now_unix: u64,
    window_max_age_secs: u64,
) -> (PrivateChannelSyncResponse, u64) {
    // Two point reads for the history floor below.
    let mut work: u64 = 2;
    let empty = PrivateChannelSyncResponse {
        channel_id: request.channel_id,
        envelopes: Vec::new(),
        has_more: false,
        next_cursor: None,
        server_capped: false,
        auth_failed: false,
        meta_phase: false,
        meta_has_more: false,
        meta_next_cursor: None,
    };

    let cap = max_envelopes.min(reconcile::MAX_ENVELOPES_PER_RESPONSE_CEILING);

    let effective_age = request.max_age_secs.min(window_max_age_secs);
    let min_timestamp = if effective_age == u64::MAX {
        0
    } else {
        now_unix.saturating_sub(effective_age)
    };

    // Fail-closed history-visibility floor: a message must be at or after
    // BOTH the time-window cutoff above AND (when ForwardOnly) the
    // requester's own join time. `CHANNEL_MEMBERS.joined_at` is stored in
    // unix MILLISECONDS (`routes::federate_channel` writes `now_ms`);
    // `reconcile::member_joined_at` converts to unix SECONDS, matching
    // `min_timestamp`/`now_unix`'s unit here.
    let history_floor = match reconcile::channel_history_visibility(storage, request.channel_id) {
        Some(1) => 0, // FullHistory — no join-time floor.
        _ => reconcile::member_joined_at(storage, request.channel_id, &request.wallet)
            .unwrap_or(now_unix), // Unknown/missing → serve nothing old.
    };
    let min_timestamp = min_timestamp.max(history_floor);

    // --- Metadata phase (paging requesters, round-3 audit R3-1) ---
    // ALL of the channel's metadata rows — raw, every indexed row (round 4:
    // a re-granted moderator's actions must survive, B1) — are served
    // on their own pages in replay order `(tier, ts, msg_id)` with a keyset
    // cursor, BEFORE any chat, so nothing is starved by a fixed per-page
    // share. Each page is O(page + types) seeks (`reconcile::
    // channel_meta_page`). `has_more` stays true (the chat phase is still
    // to come); the requester switches to chat with `meta_done` once
    // `meta_has_more` is false.
    // l2-node 0.152.0: mutes only for a 0.152+ requester (`revision`), and
    // the page is byte-bounded like the public reconcile pages.
    let no_mutes = request.revision < PRIVATE_SYNC_REVISION;
    if request.meta_paging && !request.meta_done {
        let tiers: &[&[u8]] = if no_mutes {
            &reconcile::META_REPLAY_TIERS_NO_MUTES
        } else {
            &reconcile::META_REPLAY_TIERS
        };
        let page = reconcile::channel_meta_page_with(
            storage,
            request.channel_id,
            tiers,
            request.meta_cursor.as_ref(),
            cap,
            reconcile::MAX_RESPONSE_ENVELOPE_BYTES,
        );
        return (
            PrivateChannelSyncResponse {
                channel_id: request.channel_id,
                envelopes: page.envelopes,
                has_more: true,
                next_cursor: None,
                server_capped: false,
                auth_failed: false,
                meta_phase: true,
                meta_has_more: page.has_more,
                meta_next_cursor: page.next_cursor,
            },
            page.work,
        );
    }

    // --- Legacy first page (requester without metadata paging) ---
    // Metadata from a RESERVED share of the page (round-2 audit R2-1): up
    // to `META_RESERVE` (never more than half the page, so chat keeps >= 1
    // slot and `has_more`/`next_cursor` stay meaningful), and after the
    // chat scan it may also take whatever room the chat left (R3-1 (3)).
    // Selected by priority with the budget passed IN (never `.take()` a
    // replay-sorted list; `reconcile::channel_meta_envelopes`). Later legacy
    // pages and every page of a paging requester's chat phase carry no
    // metadata. The reservation only needs to know whether the channel has
    // at least that many metadata rows: a bounded key count, no scan.
    let legacy_first_page = !request.meta_paging && request.cursor.is_none();
    let reserved = if legacy_first_page {
        let want = META_RESERVE.min(cap / 2);
        work += 1 + want as u64;
        storage
            .count_prefix_cf(schema::cf::CHANNEL_META_MSGS, &request.channel_id.to_be_bytes(), want)
            .map(|n| n as usize)
            .unwrap_or(0)
            .min(want)
    } else {
        0
    };
    let chat_cap = cap - reserved;

    let prefix = request.channel_id.to_be_bytes();
    let probe_limit = chat_cap.saturating_add(1);

    let rows = if let Some(c) = request.cursor.as_ref() {
        let start_key =
            schema::encode_channel_msg_key(request.channel_id, c.after_lamport_ts, &c.after_msg_id);
        storage.prefix_iter_cf_after(schema::cf::CHANNEL_MSGS, &start_key, &prefix, probe_limit)
    } else {
        storage.prefix_iter_cf(schema::cf::CHANNEL_MSGS, &prefix, probe_limit)
    };
    let rows = match rows {
        Ok(r) => r,
        Err(e) => {
            warn!(channel_id = request.channel_id, error = %e, "private-channel-sync: CHANNEL_MSGS iteration failed");
            return (empty, work + 1);
        }
    };
    // One unit per index row examined (its MESSAGES read included) —
    // filtered-out rows too, so a page of too-old rows is not free.
    work += 1 + rows.len() as u64;

    // Chat messages are collected into their own vec first — NEVER
    // shortchanged by ride-along content — and ride-alongs are appended
    // afterward, each truncated to whatever room remains under `cap`.
    // Code-audit finding (2026-10-01): the previous version appended
    // `channel_meta_envelopes` (up to 256) and `channel_edit_delete_
    // envelopes` (up to 2000) ON TOP of a full `cap` (200) of chat
    // envelopes, so any private channel with >=2 members (meta always
    // has at least the creator's `ChannelCreate`) and enough in-window
    // messages produced a page with MORE than `MAX_ENVELOPES_PER_
    // RESPONSE` total envelopes. The requester's own oversized-page
    // guard (`mod.rs`) then discarded the ENTIRE page — chat content
    // included — rather than just the overflow. For a single-page
    // channel this silently discarded the whole backfill, forever (the
    // cursor had already advanced, and completion can never be marked
    // without at least one `Accepted` envelope). Confirmed empirically
    // during audit: cap=3, 3 chat + 5 delete-markers => 8 envelopes.
    let mut chat_envelopes: Vec<Vec<u8>> = Vec::with_capacity(chat_cap);

    let mut last_cursor: Option<PrivateChannelSyncCursor> = None;
    // `rows` was fetched with `probe_limit = cap + 1` (see above) — the
    // same "fetch one extra, measure the raw count" trick `dm_sync` and
    // `reconcile` use to detect "more beyond this page" without needing
    // to actually process the extra row. Capture the raw count BEFORE
    // consuming `rows` into the loop below.
    let probed_count = rows.len();

    for (key, _val) in rows.into_iter().take(chat_cap) {
        if key.len() != 48 {
            continue;
        }
        let lamport_ts = u64::from_be_bytes(key[8..16].try_into().unwrap_or([0; 8]));
        let mut msg_id = [0u8; 32];
        msg_id.copy_from_slice(&key[16..48]);

        // Security-audit finding (2026-10-01): advance the cursor over
        // EVERY row examined in this page — even one filtered out below
        // by the time/history-visibility window, or whose MESSAGES entry
        // is missing — mirroring `dm_sync::build_response`'s documented
        // "so a sparse page can't strand rows". Without this, a
        // ForwardOnly channel whose first `cap` CHANNEL_MSGS rows (by
        // lamport order, NOT wall-clock order — `CHANNEL_MSGS`' key
        // layout means these need not correlate) are all older than the
        // requester's own join time left `last_cursor` at `None` AND
        // `hit_cap`/`has_more` at `false`, so the response came back
        // `envelopes: [], has_more: false` — read by the requester as
        // "nothing to backfill, done", even though further, genuinely
        // in-window history could lie beyond this page. That is exactly
        // the channel this feature exists to backfill.
        last_cursor = Some(PrivateChannelSyncCursor {
            after_lamport_ts: lamport_ts,
            after_msg_id: msg_id,
        });

        let raw = match storage.get_message(&msg_id) {
            Ok(Some(b)) => b,
            Ok(None) => continue,
            Err(_) => continue,
        };
        // Top-level `Envelope` decode only (never the inner `payload`
        // blob) — `timestamp` is a plain struct field, so this is safe
        // regardless of what the payload contains (encrypted or not).
        // This mirrors `reconcile::build_response`'s own window-check
        // decode exactly; it is NOT the class of bug 0.137.1 fixed (that
        // was about peeking inside the PAYLOAD via JSON/a narrow probe —
        // see `network::envelope_targets_channel`'s doc comment).
        let env: crate::messages::envelope::Envelope = match rmp_serde::from_slice(&raw) {
            Ok(e) => e,
            Err(_) => continue,
        };
        let env_secs = env.timestamp / 1000;
        if env_secs < min_timestamp {
            continue;
        }
        // D4 (l2-node 0.151.0): never re-serve a GDPR-erased original; its
        // DeletionRequest rides along with the edits/deletes instead.
        if storage.is_gdpr_erased(&msg_id) {
            continue;
        }

        chat_envelopes.push(raw);
    }
    // More beyond this page iff the probe actually returned the extra
    // sentinel row — same "probed_count > cap" shape as
    // `dm_sync::build_response`'s `conv_has_more`.
    let hit_cap = probed_count > chat_cap;

    let meta: Vec<Vec<u8>> = if legacy_first_page {
        let ride = reconcile::channel_meta_ride_along(
            storage,
            request.channel_id,
            cap.saturating_sub(chat_envelopes.len()),
            no_mutes,
        );
        work += ride.work;
        ride.envelopes
    } else {
        Vec::new()
    };
    let mut envelopes: Vec<Vec<u8>> = Vec::with_capacity(cap);
    envelopes.extend(meta);
    envelopes.extend(chat_envelopes);
    if !hit_cap {
        let room = cap.saturating_sub(envelopes.len());
        if room > 0 {
            // Read only the newest `room` markers (same rows the old
            // read-2,000-then-`take(room)` kept), not the full ride-along.
            let (ed, ed_work) = reconcile::channel_edit_delete_envelopes_metered(
                storage,
                request.channel_id,
                min_timestamp,
                room,
            );
            work += ed_work;
            envelopes.extend(ed);
        }
        // G6 (l2-node 0.152.0): chat reactions in whatever room the page
        // has left after the markers (newest first; withheld for a
        // GDPR-erased target). Every requester's allow-list has
        // `ChatReaction`, and the room keeps the page within
        // `MAX_ENVELOPES_PER_RESPONSE`.
        let room = cap.saturating_sub(envelopes.len());
        if room > 0 {
            let (re, re_work) = reconcile::channel_reaction_envelopes_metered(
                storage,
                request.channel_id,
                min_timestamp,
                room,
            );
            work += re_work;
            envelopes.extend(re);
        }
    }

    (
        PrivateChannelSyncResponse {
            channel_id: request.channel_id,
            envelopes,
            has_more: hit_cap,
            next_cursor: if hit_cap { last_cursor } else { None },
            server_capped: false,
            auth_failed: false,
            meta_phase: false,
            meta_has_more: false,
            meta_next_cursor: None,
        },
        work,
    )
}

// --- Responder rate limiting (per peer) ---

/// Bounds how much one peer can pull: per-peer concurrency plus a
/// rolling-window budget per peer (l2-node 0.141.0, `budget::Gcra` — see
/// the "Responder budget" doc above `MAX_META_PAGES_PER_SESSION`). The
/// pre-0.141.0 lifetime counter evicted its oldest entry FIFO past
/// `MAX_TRACKED_SERVED_PEERS`, which handed a Sybil cycling identities its
/// budget back; the budget map instead prunes only refilled buckets and
/// refuses NEW peers when full.
#[derive(Debug)]
pub struct PrivateChannelSyncResponderLimits {
    inner: Mutex<LimitsInner>,
}

impl Default for PrivateChannelSyncResponderLimits {
    fn default() -> Self {
        Self {
            inner: Mutex::new(LimitsInner {
                per_peer: HashMap::new(),
                budget: BudgetMap::new(MAX_TRACKED_SERVED_PEERS),
            }),
        }
    }
}

/// Hard cap on peers tracked by the responder budget.
pub(crate) const MAX_TRACKED_SERVED_PEERS: usize = 100_000;

#[derive(Debug)]
struct LimitsInner {
    per_peer: HashMap<libp2p::PeerId, usize>,
    budget: BudgetMap<libp2p::PeerId>,
}

impl PrivateChannelSyncResponderLimits {
    /// Admit one inbound request, or the reason it is refused (→
    /// `capped_response`). Refusals are never charged.
    pub fn try_acquire(
        self: &Arc<Self>,
        peer: libp2p::PeerId,
        max_concurrent_per_peer: usize,
        budget: &Gcra,
        now: Instant,
    ) -> Result<PrivateChannelSyncResponderGuard, Refusal> {
        // A poisoned lock is treated like a busy slot (fail closed).
        let mut inner = self.inner.lock().map_err(|_| Refusal::Concurrency)?;
        let in_flight = inner.per_peer.get(&peer).copied().unwrap_or(0);
        if in_flight >= max_concurrent_per_peer {
            return Err(Refusal::Concurrency);
        }
        inner.budget.admit(&peer, budget, now)?;
        inner.per_peer.insert(peer, in_flight + 1);
        Ok(PrivateChannelSyncResponderGuard {
            limits: Arc::clone(self),
            peer,
        })
    }

    /// Charge `units` (`reconcile::budget_charge`) to `peer`'s budget after
    /// a build, before the response is queued.
    pub fn charge(&self, peer: libp2p::PeerId, units: u64, budget: &Gcra, now: Instant) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.budget.charge(peer, units, budget, now);
        }
    }

    /// Drop every budget entry whose bucket is full again (never one in
    /// debt). Run on the 30 s tick. Returns how many were removed.
    pub fn prune(&self, now: Instant) -> usize {
        self.inner.lock().map(|mut inner| inner.budget.prune(now)).unwrap_or(0)
    }
}

/// RAII guard releasing a peer's in-flight slot on drop.
pub struct PrivateChannelSyncResponderGuard {
    limits: Arc<PrivateChannelSyncResponderLimits>,
    peer: libp2p::PeerId,
}

impl Drop for PrivateChannelSyncResponderGuard {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.limits.inner.lock() {
            if let Some(n) = inner.per_peer.get_mut(&self.peer) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    inner.per_peer.remove(&self.peer);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::rocks::Storage;
    use ed25519_dalek::SigningKey;
    use tempfile::TempDir;

    /// Gates 1-5 composed exactly as the production handler runs them
    /// (crypto first, then membership). Test-only: the production path
    /// calls the two gates separately around `try_acquire`.
    fn verify_request_auth(
        request: &PrivateChannelSyncRequest,
        responder_peer_id: &str,
        network: &str,
        now_ms: u64,
        peer: &libp2p::PeerId,
        storage: &Storage,
    ) -> bool {
        verify_request_crypto_auth(request, responder_peer_id, network, now_ms, peer)
            && verify_request_membership(storage, request.channel_id, &request.wallet)
    }

    fn keypair() -> (SigningKey, libp2p::PeerId) {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let ed_pub =
            libp2p::identity::ed25519::PublicKey::try_from_bytes(&sk.verifying_key().to_bytes())
                .unwrap();
        let peer = libp2p::identity::PublicKey::from(ed_pub).to_peer_id();
        (sk, peer)
    }

    fn wallet_keypair() -> (SigningKey, String) {
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let address = crate::crypto::pubkey_to_address(&sk.verifying_key()).unwrap();
        (sk, address)
    }

    fn valid_claim(
        wallet_sk: &SigningKey,
        node_sk: &SigningKey,
        network: &str,
        wallet: &str,
        timestamp_ms: u64,
    ) -> WalletAuthClaim {
        let node_id = crate::crypto::compute_node_id(&node_sk.verifying_key());
        let claim_string = build_wallet_auth_claim(network, &node_id, wallet, timestamp_ms);
        let sig = signing::sign_klever_message(wallet_sk, claim_string.as_bytes());
        WalletAuthClaim { timestamp: timestamp_ms, signature: sig.to_bytes().to_vec(), device: None }
    }

    /// Open a fresh store and register `wallet` as a member of a genuinely
    /// private channel `channel_id` — the storage state `verify_request_auth`'s
    /// 5th gate needs.
    fn storage_with_private_member(channel_id: u64, wallet: &str) -> (TempDir, Storage) {
        let dir = TempDir::new().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        storage
            .put_cf(
                schema::cf::CHANNELS,
                &channel_id.to_be_bytes(),
                br#"{"channel_type":2,"history_visibility":0}"#,
            )
            .unwrap();
        storage
            .put_cf(
                schema::cf::CHANNEL_MEMBERS,
                &schema::encode_channel_member_key(channel_id, wallet),
                br#"{"joined_at":0,"role":"member"}"#,
            )
            .unwrap();
        (dir, storage)
    }

    #[test]
    fn auth_roundtrip_accepts_valid_member_request() {
        let (sk, peer) = keypair();
        let (wallet_sk, wallet) = wallet_keypair();
        let now = 1_700_000_000_000u64;
        let channel_id = 42u64;
        let (_dir, storage) = storage_with_private_member(channel_id, &wallet);
        let claim = valid_claim(&wallet_sk, &sk, "testnet", &wallet, now);
        let req = sign_request(&sk, "testnet", &peer.to_string(), &wallet, channel_id, now, 3600, None, Some(claim));
        assert!(verify_request_auth(&req, &peer.to_string(), "testnet", now, &peer, &storage));
    }

    #[test]
    fn auth_rejects_cross_responder_replay() {
        let (sk, peer) = keypair();
        let (wallet_sk, wallet) = wallet_keypair();
        let now = 1_700_000_000_000u64;
        let channel_id = 42u64;
        let (_dir, storage) = storage_with_private_member(channel_id, &wallet);
        let claim = valid_claim(&wallet_sk, &sk, "testnet", &wallet, now);
        let req = sign_request(&sk, "testnet", "RESPONDER_A", &wallet, channel_id, now, 3600, None, Some(claim));
        assert!(!verify_request_auth(&req, "RESPONDER_B", "testnet", now, &peer, &storage));
    }

    #[test]
    fn auth_rejects_cross_channel_replay() {
        // A proof signed for channel 42 must not verify for channel 99 —
        // the field `dm_sync` has no equivalent of, added specifically so
        // a captured proof can't be repointed at a different channel.
        let (sk, peer) = keypair();
        let (wallet_sk, wallet) = wallet_keypair();
        let now = 1_700_000_000_000u64;
        let (_dir, storage) = storage_with_private_member(99, &wallet);
        let claim = valid_claim(&wallet_sk, &sk, "testnet", &wallet, now);
        let mut req = sign_request(&sk, "testnet", &peer.to_string(), &wallet, 42, now, 3600, None, Some(claim));
        req.channel_id = 99; // tamper post-sign
        assert!(!verify_request_auth(&req, &peer.to_string(), "testnet", now, &peer, &storage));
    }

    #[test]
    fn auth_rejects_tampered_wallet() {
        let (sk, peer) = keypair();
        let (wallet_sk, wallet) = wallet_keypair();
        let now = 1_700_000_000_000u64;
        let channel_id = 42u64;
        let (_dir, storage) = storage_with_private_member(channel_id, &wallet);
        let claim = valid_claim(&wallet_sk, &sk, "testnet", &wallet, now);
        let mut req = sign_request(&sk, "testnet", &peer.to_string(), &wallet, channel_id, now, 3600, None, Some(claim));
        req.wallet = "klv1evil000000000000000000000000000".into();
        assert!(!verify_request_auth(&req, &peer.to_string(), "testnet", now, &peer, &storage));
    }

    #[test]
    fn auth_rejects_stale_timestamp() {
        let (sk, peer) = keypair();
        let (wallet_sk, wallet) = wallet_keypair();
        let signed_at = 1_700_000_000_000u64;
        let channel_id = 42u64;
        let (_dir, storage) = storage_with_private_member(channel_id, &wallet);
        let claim = valid_claim(&wallet_sk, &sk, "testnet", &wallet, signed_at);
        let req = sign_request(&sk, "testnet", &peer.to_string(), &wallet, channel_id, signed_at, 3600, None, Some(claim));
        let now = signed_at + (AUTH_MAX_AGE_SECS + 60) * 1000;
        assert!(!verify_request_auth(&req, &peer.to_string(), "testnet", now, &peer, &storage));
    }

    #[test]
    fn auth_rejects_pubkey_not_matching_connection_peer() {
        let (sk, _peer) = keypair();
        let (wallet_sk, wallet) = wallet_keypair();
        let now = 1_700_000_000_000u64;
        let channel_id = 42u64;
        let (_dir, storage) = storage_with_private_member(channel_id, &wallet);
        let other_peer = libp2p::identity::Keypair::generate_ed25519().public().to_peer_id();
        let claim = valid_claim(&wallet_sk, &sk, "testnet", &wallet, now);
        let req = sign_request(&sk, "testnet", &other_peer.to_string(), &wallet, channel_id, now, 3600, None, Some(claim));
        assert!(!verify_request_auth(&req, &other_peer.to_string(), "testnet", now, &other_peer, &storage));
    }

    #[test]
    fn verify_request_auth_rejects_missing_wallet_claim() {
        let (sk, peer) = keypair();
        let (_wallet_sk, wallet) = wallet_keypair();
        let now = 1_700_000_000_000u64;
        let channel_id = 42u64;
        let (_dir, storage) = storage_with_private_member(channel_id, &wallet);
        let req = sign_request(&sk, "testnet", &peer.to_string(), &wallet, channel_id, now, 3600, None, None);
        assert!(!verify_request_auth(&req, &peer.to_string(), "testnet", now, &peer, &storage));
    }

    #[test]
    fn verify_request_auth_rejects_non_member() {
        // Everything about the request is genuinely valid EXCEPT the
        // wallet is not actually a member of the channel — the one gate
        // dm_sync has no equivalent of.
        let (sk, peer) = keypair();
        let (wallet_sk, wallet) = wallet_keypair();
        let now = 1_700_000_000_000u64;
        let channel_id = 42u64;
        let dir = TempDir::new().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        storage
            .put_cf(schema::cf::CHANNELS, &channel_id.to_be_bytes(), br#"{"channel_type":2}"#)
            .unwrap();
        // Deliberately no CHANNEL_MEMBERS row for `wallet`.
        let claim = valid_claim(&wallet_sk, &sk, "testnet", &wallet, now);
        let req = sign_request(&sk, "testnet", &peer.to_string(), &wallet, channel_id, now, 3600, None, Some(claim));
        assert!(!verify_request_auth(&req, &peer.to_string(), "testnet", now, &peer, &storage));
    }

    #[test]
    fn verify_request_auth_rejects_non_private_channel() {
        let (sk, peer) = keypair();
        let (wallet_sk, wallet) = wallet_keypair();
        let now = 1_700_000_000_000u64;
        let channel_id = 42u64;
        let dir = TempDir::new().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        storage
            .put_cf(schema::cf::CHANNELS, &channel_id.to_be_bytes(), br#"{"channel_type":0}"#)
            .unwrap();
        storage
            .put_cf(
                schema::cf::CHANNEL_MEMBERS,
                &schema::encode_channel_member_key(channel_id, &wallet),
                br#"{"joined_at":0,"role":"member"}"#,
            )
            .unwrap();
        let claim = valid_claim(&wallet_sk, &sk, "testnet", &wallet, now);
        let req = sign_request(&sk, "testnet", &peer.to_string(), &wallet, channel_id, now, 3600, None, Some(claim));
        assert!(!verify_request_auth(&req, &peer.to_string(), "testnet", now, &peer, &storage));
    }

    // --- verify_wallet_claim ---

    #[test]
    fn verify_wallet_claim_accepts_valid_claim() {
        let (node_sk, _peer) = keypair();
        let (wallet_sk, wallet) = wallet_keypair();
        let now = 1_700_000_000_000u64;
        let node_id = crate::crypto::compute_node_id(&node_sk.verifying_key());
        let claim = valid_claim(&wallet_sk, &node_sk, "testnet", &wallet, now);
        assert!(verify_wallet_claim(&claim, "testnet", &node_id, &wallet, now));
    }

    #[test]
    fn verify_wallet_claim_rejects_wrong_node_id() {
        let (node_sk, _peer) = keypair();
        let (wallet_sk, wallet) = wallet_keypair();
        let now = 1_700_000_000_000u64;
        let claim = valid_claim(&wallet_sk, &node_sk, "testnet", &wallet, now);
        assert!(!verify_wallet_claim(&claim, "testnet", "not-the-authorized-node", &wallet, now));
    }

    #[test]
    fn verify_wallet_claim_rejects_stale_timestamp() {
        let (node_sk, _peer) = keypair();
        let (wallet_sk, wallet) = wallet_keypair();
        let signed_at = 1_700_000_000_000u64;
        let node_id = crate::crypto::compute_node_id(&node_sk.verifying_key());
        let claim = valid_claim(&wallet_sk, &node_sk, "testnet", &wallet, signed_at);
        let now = signed_at + (WALLET_AUTH_MAX_AGE_SECS + 60) * 1000;
        assert!(!verify_wallet_claim(&claim, "testnet", &node_id, &wallet, now));
    }

    #[test]
    fn verify_wallet_claim_rejects_tampered_wallet() {
        let (node_sk, _peer) = keypair();
        let (wallet_sk, wallet) = wallet_keypair();
        let (_other_sk, other_wallet) = {
            let sk = SigningKey::from_bytes(&[11u8; 32]);
            (sk.clone(), crate::crypto::pubkey_to_address(&sk.verifying_key()).unwrap())
        };
        let now = 1_700_000_000_000u64;
        let node_id = crate::crypto::compute_node_id(&node_sk.verifying_key());
        let claim = valid_claim(&wallet_sk, &node_sk, "testnet", &wallet, now);
        assert!(!verify_wallet_claim(&claim, "testnet", &node_id, &other_wallet, now));
    }

    // --- build_response ---

    fn make_private_channel(storage: &Storage, channel_id: u64, history_visibility: u8) {
        storage
            .put_cf(
                schema::cf::CHANNELS,
                &channel_id.to_be_bytes(),
                format!(r#"{{"channel_type":2,"history_visibility":{history_visibility}}}"#).as_bytes(),
            )
            .unwrap();
    }

    fn put_chat_message(storage: &Storage, channel_id: u64, lamport_ts: u64, ts: u64, msg_id: [u8; 32]) {
        use crate::messages::envelope::Envelope;
        use crate::messages::types::{ChatMessagePayload, ContentRating, MessageType};
        let payload = ChatMessagePayload {
            channel_id,
            content: String::new(),
            content_rating: ContentRating::default(),
            reply_to: None,
            mentions: vec![],
            attachments: vec![],
            enc_content: Some(vec![1, 2, 3]),
            enc_nonce: Some([7u8; 24]),
            key_epoch: Some(1),
            buttons: vec![],
            via_button: false,
        };
        let env = Envelope {
            version: crate::messages::envelope::PROTOCOL_VERSION,
            msg_type: MessageType::ChatMessage,
            msg_id,
            author: "klv1author".to_string(),
            timestamp: ts,
            lamport_ts,
            payload: rmp_serde::to_vec_named(&payload).unwrap(),
            signature: vec![0u8; 64],
            relay_path: vec![],
            sig_alg: None,
            signer_pk: None,
        };
        storage
            .put_cf(schema::cf::CHANNEL_MSGS, &schema::encode_channel_msg_key(channel_id, lamport_ts, &msg_id), &[])
            .unwrap();
        storage.store_message(&msg_id, &rmp_serde::to_vec_named(&env).unwrap()).unwrap();
    }

    fn base_request(channel_id: u64, wallet: &str, cursor: Option<PrivateChannelSyncCursor>) -> PrivateChannelSyncRequest {
        PrivateChannelSyncRequest {
            channel_id,
            wallet: wallet.into(),
            requester_pubkey: vec![0u8; 32],
            timestamp: 0,
            signature: vec![0u8; 64],
            max_age_secs: u64::MAX,
            cursor,
            wallet_claim: None,
            meta_paging: false,
            meta_cursor: None,
            meta_done: false,
            revision: 0,
        }
    }

    #[test]
    fn build_response_forward_only_excludes_pre_join_messages() {
        let dir = TempDir::new().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let channel_id = 1u64;
        make_private_channel(&storage, channel_id, 0); // ForwardOnly
        let base_ts = 1_700_000_000u64; // seconds
        put_chat_message(&storage, channel_id, 1, base_ts * 1000, [1u8; 32]); // before join
        put_chat_message(&storage, channel_id, 2, (base_ts + 100) * 1000, [2u8; 32]); // after join
        let wallet = "klv1wallet";
        storage
            .put_cf(
                schema::cf::CHANNEL_MEMBERS,
                &schema::encode_channel_member_key(channel_id, wallet),
                // CHANNEL_MEMBERS.joined_at is stored in unix MILLISECONDS
                // (routes::federate_channel writes `now_ms`) — mirror that
                // unit here, not seconds.
                format!(r#"{{"joined_at":{},"role":"member"}}"#, (base_ts + 50) * 1000).as_bytes(),
            )
            .unwrap();
        let req = base_request(channel_id, wallet, None);
        let resp = build_response(&storage, &req, 200, base_ts + 1000, u64::MAX);
        assert_eq!(resp.envelopes.len(), 1, "only the post-join message should be served");
        assert_eq!(resp.envelopes[0], rmp_serde::to_vec_named(&{
            let mut raw = storage.get_message(&[2u8; 32]).unwrap().unwrap();
            let env: crate::messages::envelope::Envelope = rmp_serde::from_slice(&raw).unwrap();
            raw.clear();
            env
        }).unwrap());
    }

    #[test]
    fn build_response_full_history_serves_everything() {
        let dir = TempDir::new().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let channel_id = 2u64;
        make_private_channel(&storage, channel_id, 1); // FullHistory
        let base_ts = 1_700_000_000u64;
        put_chat_message(&storage, channel_id, 1, base_ts * 1000, [1u8; 32]);
        put_chat_message(&storage, channel_id, 2, (base_ts + 100) * 1000, [2u8; 32]);
        let wallet = "klv1wallet";
        storage
            .put_cf(
                schema::cf::CHANNEL_MEMBERS,
                &schema::encode_channel_member_key(channel_id, wallet),
                format!(r#"{{"joined_at":{},"role":"member"}}"#, (base_ts + 50) * 1000).as_bytes(),
            )
            .unwrap();
        let req = base_request(channel_id, wallet, None);
        let resp = build_response(&storage, &req, 200, base_ts + 1000, u64::MAX);
        assert_eq!(resp.envelopes.len(), 2, "FullHistory must serve messages from before the join too");
    }

    /// D4 + G5 (l2-node 0.151.0): an erased original is never served on
    /// private sync either; its DeletionRequest rides along with the
    /// edits/deletes and is an allowed type for the receiver.
    #[test]
    fn build_response_withholds_erased_original_and_serves_its_request() {
        use crate::messages::envelope::Envelope;
        use crate::messages::types::{DeletionRequestPayload, DeletionType, MessageType};
        let dir = TempDir::new().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let channel_id = 3u64;
        make_private_channel(&storage, channel_id, 1);
        let base_ts = 1_700_000_000u64;
        put_chat_message(&storage, channel_id, base_ts * 1000, base_ts * 1000, [1u8; 32]);
        put_chat_message(&storage, channel_id, base_ts * 1000 + 1, base_ts * 1000 + 1, [2u8; 32]);
        let wallet = "klv1wallet";
        storage
            .put_cf(
                schema::cf::CHANNEL_MEMBERS,
                &schema::encode_channel_member_key(channel_id, wallet),
                format!(r#"{{"joined_at":{},"role":"member"}}"#, base_ts * 1000).as_bytes(),
            )
            .unwrap();
        let req_id = [9u8; 32];
        let payload = DeletionRequestPayload { delete_type: DeletionType::SingleMessage, target_id: Some([2u8; 32]) };
        let env = Envelope {
            version: crate::messages::envelope::PROTOCOL_VERSION,
            msg_type: MessageType::DeletionRequest,
            msg_id: req_id,
            author: "klv1author".to_string(),
            timestamp: base_ts * 1000 + 5,
            lamport_ts: 0,
            payload: rmp_serde::to_vec_named(&payload).unwrap(),
            signature: vec![0u8; 64],
            relay_path: vec![],
            sig_alg: None,
            signer_pk: None,
        };
        let raw = rmp_serde::to_vec_named(&env).unwrap();
        storage.store_message(&req_id, &raw).unwrap();
        storage.put_verified_deletion_request(&[2u8; 32], &req_id, "klv1author", env.timestamp).unwrap();
        assert!(storage.index_deletion_request(&[2u8; 32], &req_id, env.timestamp).unwrap());

        let resp = build_response(&storage, &base_request(channel_id, wallet, None), 200, base_ts + 1000, u64::MAX);
        let ids: Vec<[u8; 32]> = resp
            .envelopes
            .iter()
            .map(|e| rmp_serde::from_slice::<Envelope>(e).unwrap().msg_id)
            .collect();
        assert!(ids.contains(&[1u8; 32]));
        assert!(!ids.contains(&[2u8; 32]), "erased original withheld");
        assert!(ids.contains(&req_id), "the DeletionRequest rides along");
        assert!(envelope_is_private_channel_sync_type(&raw));
    }

    /// Code-audit regression (2026-10-01): `build_response` must never
    /// return MORE than `cap` total envelopes, even after ride-alongs
    /// (`channel_meta_envelopes` on the first page, `channel_edit_delete_
    /// envelopes` on the last) are added on top of the chat scan. The
    /// requester (`NetworkService::handle_private_channel_sync_event`)
    /// discards an ENTIRE oversized page rather than just the overflow —
    /// so without this, a private channel with even a couple of chat
    /// messages plus its own `ChannelCreate` (always present) and a
    /// delete marker could have its whole backfill silently and
    /// permanently discarded. Uses a tiny `cap = 3` to make the overflow
    /// trivial to trigger with minimal seed data.
    #[test]
    fn build_response_never_exceeds_cap_even_with_ride_alongs() {
        use crate::messages::envelope::Envelope;
        use crate::messages::types::MessageType;

        let dir = TempDir::new().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let channel_id = 99u64;
        make_private_channel(&storage, channel_id, 1); // FullHistory — simplest to reason about
        let wallet = "klv1wallet";
        storage
            .put_cf(
                schema::cf::CHANNEL_MEMBERS,
                &schema::encode_channel_member_key(channel_id, wallet),
                br#"{"joined_at":0,"role":"member"}"#,
            )
            .unwrap();
        let base_ts = 1_700_000_000u64;

        // 3 chat messages — exactly `cap`.
        for n in 0u64..3 {
            let mut mid = [0u8; 32];
            mid[0] = n as u8 + 1;
            put_chat_message(&storage, channel_id, n, (base_ts + n) * 1000, mid);
        }
        // 1 meta envelope (rides the first page) — mirrors
        // `reconcile::channel_meta_order_tests::put_meta_envelope`.
        let meta_mid = [10u8; 32];
        let meta_env = Envelope {
            version: crate::messages::envelope::PROTOCOL_VERSION,
            msg_type: MessageType::ChannelCreate,
            msg_id: meta_mid,
            author: "klv1creator".to_string(),
            timestamp: base_ts * 1000,
            lamport_ts: 0,
            payload: Vec::new(),
            signature: vec![],
            relay_path: vec![],
            sig_alg: None,
            signer_pk: None,
        };
        storage
            .put_cf(
                schema::cf::CHANNEL_META_MSGS,
                &schema::encode_channel_meta_key(channel_id, MessageType::ChannelCreate as u8, base_ts * 1000, &meta_mid),
                &[],
            )
            .unwrap();
        storage
            .put_cf(schema::cf::MESSAGES, &meta_mid, &rmp_serde::to_vec_named(&meta_env).unwrap())
            .unwrap();
        // 5 edit/delete markers (would ride the LAST page) — key shape
        // matches `CHANNEL_MSGS`: channel_id:8 ++ timestamp_ms:8 ++ msg_id:32
        // (see `reconcile::channel_edit_delete_envelopes_metered`'s doc comment).
        for n in 0u64..5 {
            let mut mid = [0u8; 32];
            mid[1] = n as u8 + 1;
            let mut key = channel_id.to_be_bytes().to_vec();
            key.extend_from_slice(&((base_ts + n) * 1000).to_be_bytes());
            key.extend_from_slice(&mid);
            storage.put_cf(schema::cf::CHANNEL_EDIT_DELETE_MSGS, &key, &[]).unwrap();
            let env = Envelope {
                version: crate::messages::envelope::PROTOCOL_VERSION,
                msg_type: MessageType::ChatDelete,
                msg_id: mid,
                author: "klv1author".to_string(),
                timestamp: (base_ts + n) * 1000,
                lamport_ts: 0,
                payload: Vec::new(),
                signature: vec![],
                relay_path: vec![],
                sig_alg: None,
                signer_pk: None,
            };
            storage.put_cf(schema::cf::MESSAGES, &mid, &rmp_serde::to_vec_named(&env).unwrap()).unwrap();
        }

        let req = base_request(channel_id, wallet, None);
        let cap = 3usize;
        let resp = build_response(&storage, &req, cap, base_ts + 1000, u64::MAX);
        assert!(
            resp.envelopes.len() <= cap,
            "response carried {} envelopes, exceeding cap={cap} — the requester's own \
             oversized-page guard would discard this ENTIRE page, chat content included",
            resp.envelopes.len(),
        );
    }

    // --- responder budget (l2-node 0.141.0) ---

    /// Replaces the pre-0.141.0 `add_served_evicts_oldest_not_everyone`:
    /// the FIFO eviction is gone. A peer that spent its budget keeps its
    /// debt however many other peers arrive; a full map refuses NEW peers
    /// instead, and only refilled buckets are pruned.
    #[test]
    fn budget_never_evicts_a_peer_in_debt_and_refuses_new_peers_when_full() {
        let limits = Arc::new(PrivateChannelSyncResponderLimits::default());
        let budget = Gcra::new(20_000, 5_000);
        let now = std::time::Instant::now();
        let first_peer = libp2p::PeerId::random();
        // Overspent (two requests admitted together): 30,000 units of debt.
        limits.charge(first_peer, 30_000, &budget, now);
        for _ in 1..MAX_TRACKED_SERVED_PEERS {
            limits.charge(libp2p::PeerId::random(), 1, &budget, now);
        }
        let overflow_peer = libp2p::PeerId::random();
        assert!(matches!(
            limits.try_acquire(overflow_peer, SERVER_MAX_CONCURRENT_PER_PEER, &budget, now),
            Err(Refusal::MapFull)
        ));
        assert!(
            matches!(
                limits.try_acquire(first_peer, SERVER_MAX_CONCURRENT_PER_PEER, &budget, now),
                Err(Refusal::OverBudget)
            ),
            "the spent peer was not evicted and got no free refill"
        );
        // One unit refills in 0.72 s: the prune drops the Sybils only.
        let later = now + std::time::Duration::from_secs(1);
        assert_eq!(limits.prune(later), MAX_TRACKED_SERVED_PEERS - 1);
        assert!(limits.try_acquire(overflow_peer, SERVER_MAX_CONCURRENT_PER_PEER, &budget, later).is_ok());
        assert!(limits.try_acquire(first_peer, SERVER_MAX_CONCURRENT_PER_PEER, &budget, later).is_err());
        // …and the spent peer is admitted again once its budget refilled
        // (10,001 units at 5,000/h ≈ 2 h), not only after a restart.
        let refilled = now + std::time::Duration::from_secs(3 * 3_600);
        assert!(limits.try_acquire(first_peer, SERVER_MAX_CONCURRENT_PER_PEER, &budget, refilled).is_ok());
    }

    #[test]
    fn concurrency_cap_is_checked_and_released() {
        let limits = Arc::new(PrivateChannelSyncResponderLimits::default());
        let budget = Gcra::new(20_000, 5_000);
        let now = std::time::Instant::now();
        let peer = libp2p::PeerId::random();
        let g1 = limits.try_acquire(peer, 2, &budget, now).unwrap();
        let _g2 = limits.try_acquire(peer, 2, &budget, now).unwrap();
        assert!(matches!(limits.try_acquire(peer, 2, &budget, now), Err(Refusal::Concurrency)));
        drop(g1);
        assert!(limits.try_acquire(peer, 2, &budget, now).is_ok());
    }
}

#[cfg(test)]
mod meta_reserve_tests {
    //! Round-2 audit R2-1: the first page reserves room for channel
    //! metadata, selected by priority (cap passed IN), so neither 200
    //! ChannelUpdates nor a full chat page can crowd out kicks/demotions.
    use super::*;
    use crate::messages::envelope::Envelope;
    use crate::messages::types::MessageType;
    use tempfile::TempDir;

    const CID: u64 = (1u64 << 40) + 11;
    const BASE: u64 = 1_700_000_000;

    fn setup() -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        s.put_cf(
            schema::cf::CHANNELS,
            &CID.to_be_bytes(),
            br#"{"channel_type":2,"creator":"klv1c","history_visibility":1}"#,
        )
        .unwrap();
        s.put_cf(
            schema::cf::CHANNEL_MEMBERS,
            &schema::encode_channel_member_key(CID, "klv1w"),
            br#"{"joined_at":0,"role":"member"}"#,
        )
        .unwrap();
        (s, dir)
    }

    fn put_meta(s: &Storage, t: MessageType, ts_ms: u64, tag: u8, seq: u16) -> [u8; 32] {
        let mut id = [tag; 32];
        id[30..32].copy_from_slice(&seq.to_be_bytes());
        let env = Envelope {
            version: crate::messages::envelope::PROTOCOL_VERSION,
            msg_type: t,
            msg_id: id,
            author: "klv1c".into(),
            timestamp: ts_ms,
            lamport_ts: 0,
            payload: vec![],
            signature: vec![],
            relay_path: vec![],
            sig_alg: None,
            signer_pk: None,
        };
        s.put_cf(schema::cf::CHANNEL_META_MSGS, &schema::encode_channel_meta_key(CID, t as u8, ts_ms, &id), &[])
            .unwrap();
        s.put_cf(schema::cf::MESSAGES, &id, &rmp_serde::to_vec_named(&env).unwrap()).unwrap();
        id
    }

    fn put_chat(s: &Storage, n: u64) {
        let mut id = [0xC0u8; 32];
        id[24..32].copy_from_slice(&n.to_be_bytes());
        let env = Envelope {
            version: crate::messages::envelope::PROTOCOL_VERSION,
            msg_type: MessageType::ChatMessage,
            msg_id: id,
            author: "klv1a".into(),
            timestamp: (BASE + n) * 1000,
            lamport_ts: 0,
            payload: vec![],
            signature: vec![],
            relay_path: vec![],
            sig_alg: None,
            signer_pk: None,
        };
        s.put_cf(schema::cf::CHANNEL_MSGS, &schema::encode_channel_msg_key(CID, (BASE + n) * 1000, &id), &[])
            .unwrap();
        s.put_cf(schema::cf::MESSAGES, &id, &rmp_serde::to_vec_named(&env).unwrap()).unwrap();
    }

    fn req(cursor: Option<PrivateChannelSyncCursor>) -> PrivateChannelSyncRequest {
        PrivateChannelSyncRequest {
            channel_id: CID,
            wallet: "klv1w".into(),
            requester_pubkey: vec![0u8; 32],
            timestamp: 0,
            signature: vec![0u8; 64],
            max_age_secs: u64::MAX,
            cursor,
            wallet_claim: None,
            meta_paging: false,
            meta_cursor: None,
            meta_done: false,
            revision: 0,
        }
    }

    fn types(resp: &PrivateChannelSyncResponse) -> Vec<MessageType> {
        resp.envelopes
            .iter()
            .map(|raw| rmp_serde::from_slice::<Envelope>(raw).unwrap().msg_type)
            .collect()
    }

    fn has_id(resp: &PrivateChannelSyncResponse, id: &[u8; 32]) -> bool {
        resp.envelopes
            .iter()
            .any(|raw| &rmp_serde::from_slice::<Envelope>(raw).unwrap().msg_id == id)
    }

    #[test]
    fn many_updates_do_not_push_out_a_demotion_or_a_kick() {
        let (s, _d) = setup();
        put_meta(&s, MessageType::ChannelCreate, 1_000, 1, 0);
        for i in 0..200u16 {
            put_meta(&s, MessageType::ChannelUpdate, 10_000 + i as u64, 2, i);
        }
        let demote = put_meta(&s, MessageType::ChannelRemoveModerator, 5_000, 3, 0);
        let kick = put_meta(&s, MessageType::ChannelKick, 6_000, 4, 0);
        let resp = build_response(&s, &req(None), MAX_ENVELOPES_PER_RESPONSE, BASE + 10_000, u64::MAX);
        assert!(resp.envelopes.len() <= MAX_ENVELOPES_PER_RESPONSE);
        assert!(has_id(&resp, &demote), "demotion must be served");
        assert!(has_id(&resp, &kick), "kick must be served");
    }

    #[test]
    fn full_chat_first_page_still_carries_reserved_meta() {
        let (s, _d) = setup();
        put_meta(&s, MessageType::ChannelCreate, 1_000, 1, 0);
        let kick = put_meta(&s, MessageType::ChannelKick, 6_000, 4, 0);
        for n in 0..500u64 {
            put_chat(&s, n);
        }
        let resp = build_response(&s, &req(None), MAX_ENVELOPES_PER_RESPONSE, BASE + 10_000, u64::MAX);
        assert_eq!(resp.envelopes.len(), MAX_ENVELOPES_PER_RESPONSE);
        assert!(has_id(&resp, &kick), "a full chat page must not crowd metadata out");
        assert!(resp.has_more && resp.next_cursor.is_some());
        let t = types(&resp);
        assert_eq!(t.iter().filter(|m| **m == MessageType::ChatMessage).count(), 198);
        // Later pages: chat only, full page budget.
        let resp2 = build_response(&s, &req(resp.next_cursor), MAX_ENVELOPES_PER_RESPONSE, BASE + 10_000, u64::MAX);
        assert!(types(&resp2).iter().all(|m| *m == MessageType::ChatMessage));
        assert_eq!(resp2.envelopes.len(), MAX_ENVELOPES_PER_RESPONSE);
    }

    #[test]
    fn paging_and_completion_signals_unchanged_for_a_normal_channel() {
        // Walk every page: has_more/next_cursor must lead through ALL chat
        // exactly once and end with has_more=false, and every page is
        // within the cap.
        let (s, _d) = setup();
        put_meta(&s, MessageType::ChannelCreate, 1_000, 1, 0);
        for i in 0..100u16 {
            put_meta(&s, MessageType::ChannelJoin, 2_000 + i as u64, 5, i);
        }
        for n in 0..450u64 {
            put_chat(&s, n);
        }
        let mut cursor = None;
        let mut chat_seen = 0usize;
        let mut pages = 0;
        loop {
            let resp = build_response(&s, &req(cursor.clone()), MAX_ENVELOPES_PER_RESPONSE, BASE + 10_000, u64::MAX);
            pages += 1;
            assert!(resp.envelopes.len() <= MAX_ENVELOPES_PER_RESPONSE);
            assert!(!resp.envelopes.is_empty(), "no page may be empty");
            chat_seen += types(&resp).iter().filter(|m| **m == MessageType::ChatMessage).count();
            if !resp.has_more {
                assert!(resp.next_cursor.is_none());
                break;
            }
            cursor = resp.next_cursor.clone();
            assert!(cursor.is_some());
            assert!(pages < 10);
        }
        assert_eq!(chat_seen, 450);
        // Page 1 = 64 meta + 136 chat, page 2 = 200, page 3 = 114.
        assert_eq!(pages, 3);
    }

    #[test]
    fn tiny_cap_keeps_at_least_one_chat_slot() {
        let (s, _d) = setup();
        put_meta(&s, MessageType::ChannelCreate, 1_000, 1, 0);
        put_meta(&s, MessageType::ChannelKick, 2_000, 4, 0);
        for n in 0..5u64 {
            put_chat(&s, n);
        }
        let resp = build_response(&s, &req(None), 3, BASE + 10_000, u64::MAX);
        assert!(resp.envelopes.len() <= 3);
        assert!(types(&resp).contains(&MessageType::ChatMessage));
        assert!(resp.has_more && resp.next_cursor.is_some());
    }
}

#[cfg(test)]
mod meta_paging_tests {
    //! Round 4: ALL metadata rows, raw, served on keyset
    //! pages in replay order before chat. These tests drive
    //! `build_response` on a real responder store and apply every page
    //! through a real requester router, following `SyncSession::advance`
    //! exactly as the network loop does.
    use super::*;
    use crate::messages::envelope::Envelope;
    use crate::messages::router::{MessageRouter, RouteResult};
    use crate::messages::types::*;
    use crate::network::reconcile::MetaCursor;
    use crate::storage::identity::IdentityResolver;
    use std::collections::HashSet;
    use tempfile::TempDir;

    const CID: u64 = (1u64 << 40) + 21;
    const T0: u64 = 1_700_000_000_000; // ms

    struct W {
        sk: ed25519_dalek::SigningKey,
        addr: String,
    }
    fn wallet() -> W {
        let sk = crate::crypto::generate_keypair();
        let addr = crate::crypto::pubkey_to_address(&sk.verifying_key()).unwrap();
        W { sk, addr }
    }

    fn node_with(activation_ms: u64) -> (MessageRouter, Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let identity = IdentityResolver::new(storage.clone());
        let cfg = crate::config::ChannelVerifyConfig {
            private_join_proof_activation_ms: activation_ms,
            ..Default::default()
        };
        let r = MessageRouter::new(
            storage.clone(),
            identity,
            None,
            "testnet".into(),
            usize::MAX,
            std::sync::Arc::new(crate::metrics::counters::NetworkCounters::new()),
            crate::config::RateLimitsConfig::default(),
        )
        .with_channel_verify_config(cfg);
        (r, storage, dir)
    }
    /// Legacy (pre-activation) joins: the simplest valid history.
    fn node() -> (MessageRouter, Storage, TempDir) {
        node_with(u64::MAX / 2)
    }

    fn register(s: &Storage, addr: &str) {
        s.put_cf(
            schema::cf::USERS,
            addr.as_bytes(),
            serde_json::json!({"address": addr, "registered_at": 1}).to_string().as_bytes(),
        )
        .unwrap();
    }

    fn setup_channel(s: &Storage, creator: &str) {
        s.put_cf(
            schema::cf::CHANNELS,
            &CID.to_be_bytes(),
            serde_json::json!({"channel_id": CID, "channel_type": 2, "creator": creator,
                "history_visibility": 1, "member_count": 0}).to_string().as_bytes(),
        )
        .unwrap();
        s.add_channel_member(CID, creator, 1, "creator").unwrap();
        register(s, creator);
    }

    fn sign(w: &W, t: MessageType, payload: Vec<u8>, ts: u64) -> Vec<u8> {
        let pk: [u8; 32] = w.sk.verifying_key().to_bytes();
        let msg_id = crate::crypto::compute_msg_id("testnet", &pk, &payload, ts);
        let sig = signing::sign_ogmara_message(
            &w.sk, "testnet", crate::messages::envelope::PROTOCOL_VERSION, t as u8, &msg_id, ts, &payload,
        );
        rmp_serde::to_vec_named(&Envelope {
            version: crate::messages::envelope::PROTOCOL_VERSION,
            msg_type: t,
            msg_id,
            author: w.addr.clone(),
            timestamp: ts,
            lamport_ts: 0,
            payload,
            signature: sig.to_bytes().to_vec(),
            relay_path: vec![],
            sig_alg: None,
            signer_pk: None,
        })
        .unwrap()
    }
    fn join(w: &W, ts: u64) -> Vec<u8> {
        join_with(w, None, ts)
    }
    fn join_with(w: &W, invite: Option<Vec<u8>>, ts: u64) -> Vec<u8> {
        sign(w, MessageType::ChannelJoin, rmp_serde::to_vec_named(&ChannelJoinPayload { channel_id: CID, invite }).unwrap(), ts)
    }
    fn leave(w: &W, ts: u64) -> Vec<u8> {
        sign(w, MessageType::ChannelLeave, rmp_serde::to_vec_named(&ChannelLeavePayload { channel_id: CID }).unwrap(), ts)
    }
    fn kick(c: &W, target: &str, ts: u64) -> Vec<u8> {
        sign(c, MessageType::ChannelKick, rmp_serde::to_vec_named(&ChannelKickPayload { channel_id: CID, target_user: target.into(), reason: None }).unwrap(), ts)
    }
    fn ban(c: &W, target: &str, ts: u64) -> Vec<u8> {
        sign(c, MessageType::ChannelBan, rmp_serde::to_vec_named(&ChannelBanPayload { channel_id: CID, target_user: target.into(), reason: Some("x".into()), duration_secs: 0 }).unwrap(), ts)
    }
    fn unban(c: &W, target: &str, ts: u64) -> Vec<u8> {
        sign(c, MessageType::ChannelUnban, rmp_serde::to_vec_named(&ChannelUnbanPayload { channel_id: CID, target_user: target.into() }).unwrap(), ts)
    }
    fn add_mod(c: &W, target: &str, ts: u64) -> Vec<u8> {
        let permissions = ModeratorPermissions {
            can_mute: true,
            can_kick: true,
            can_ban: true,
            can_pin: true,
            can_edit_info: true,
            can_delete_msgs: true,
        };
        sign(c, MessageType::ChannelAddModerator, rmp_serde::to_vec_named(&ChannelAddModeratorPayload { channel_id: CID, target_user: target.into(), permissions }).unwrap(), ts)
    }
    fn remove_mod(c: &W, target: &str, ts: u64) -> Vec<u8> {
        sign(c, MessageType::ChannelRemoveModerator, rmp_serde::to_vec_named(&ChannelRemoveModeratorPayload { channel_id: CID, target_user: target.into() }).unwrap(), ts)
    }
    fn invite(by: &W, target: &str, ts: u64) -> Vec<u8> {
        let p = ChannelInvitePayload {
            channel_id: CID,
            target_user: target.into(),
            anchor_node: None,
            expires_at: None,
            inviter_grant: None,
        };
        sign(by, MessageType::ChannelInvite, rmp_serde::to_vec_named(&p).unwrap(), ts)
    }
    fn update_name(by: &W, name: &str, ts: u64) -> Vec<u8> {
        #[derive(serde::Serialize)]
        struct U<'a> { channel_id: u64, display_name: Option<&'a str> }
        sign(by, MessageType::ChannelUpdate, rmp_serde::to_vec_named(&U { channel_id: CID, display_name: Some(name) }).unwrap(), ts)
    }
    fn chat(w: &W, ts: u64) -> Vec<u8> {
        #[derive(serde::Serialize)]
        struct C { channel_id: u64, content: String }
        sign(w, MessageType::ChatMessage, rmp_serde::to_vec_named(&C { channel_id: CID, content: "hi".into() }).unwrap(), ts)
    }

    fn feed(r: &MessageRouter, raw: &[u8]) {
        let res = r.process_synced_message(raw);
        assert!(matches!(res, RouteResult::Accepted { .. }), "responder fixture rejected: {res:?}");
    }

    fn rows(s: &Storage, cf: &str) -> Vec<Vec<u8>> {
        s.prefix_iter_cf(cf, &CID.to_be_bytes(), 1_000_000).unwrap().into_iter().map(|(k, _)| k).collect()
    }
    fn rows_kv(s: &Storage, cf: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
        s.prefix_iter_cf(cf, &CID.to_be_bytes(), 1_000_000).unwrap()
    }
    fn display_name(s: &Storage) -> Option<String> {
        let row = s.get_cf(schema::cf::CHANNELS, &CID.to_be_bytes()).unwrap()?;
        serde_json::from_slice::<serde_json::Value>(&row).ok()?
            .get("display_name")?.as_str().map(String::from)
    }

    /// The requester ends with the SAME members, bans, removal/demotion
    /// watermarks and moderator set as the responder.
    fn assert_converged(rs: &Storage, qs: &Storage) {
        assert_eq!(rows(qs, schema::cf::CHANNEL_MEMBERS), rows(rs, schema::cf::CHANNEL_MEMBERS), "members");
        assert_eq!(rows(qs, schema::cf::CHANNEL_BANS), rows(rs, schema::cf::CHANNEL_BANS), "bans");
        assert_eq!(rows_kv(qs, schema::cf::CHANNEL_ROLE_WATERMARKS), rows_kv(rs, schema::cf::CHANNEL_ROLE_WATERMARKS), "watermarks");
        assert_eq!(rows(qs, schema::cf::CHANNEL_MODERATORS), rows(rs, schema::cf::CHANNEL_MODERATORS), "moderators");
    }

    struct SyncRun {
        pages: usize,
        last: NextStep,
        /// msg_ids served on METADATA pages, in order.
        meta_served: Vec<[u8; 32]>,
    }

    /// Drive the requester loop to the end, exactly like the network loop.
    fn sync(resp_store: &Storage, requester: &MessageRouter, req_store: &Storage, wallet: &str, paging: bool) -> SyncRun {
        sync_with(resp_store, requester, req_store, wallet, paging, |_| {})
    }

    /// `sync`, with `tamper` applied to every response before the
    /// requester sees it (a hostile responder). Records the in-sync
    /// evidence exactly like the network loop (`record_evidence` before
    /// `advance`; a `Duplicate` counts only when byte-verified).
    fn sync_with(
        resp_store: &Storage,
        requester: &MessageRouter,
        req_store: &Storage,
        wallet: &str,
        paging: bool,
        tamper: impl Fn(&mut PrivateChannelSyncResponse),
    ) -> SyncRun {
        let mut req = PrivateChannelSyncRequest {
            channel_id: CID,
            wallet: wallet.into(),
            requester_pubkey: vec![0; 32],
            timestamp: 0,
            signature: vec![0; 64],
            max_age_secs: u64::MAX,
            cursor: None,
            wallet_claim: None,
            meta_paging: paging,
            meta_cursor: None,
            meta_done: false,
            revision: 0,
        };
        let mut session = SyncSession::default();
        let mut meta_served = Vec::new();
        for page in 1..=2000 {
            let mut resp = build_response(resp_store, &req, MAX_ENVELOPES_PER_RESPONSE, T0 / 1000 + 10_000_000, u64::MAX);
            assert!(resp.envelopes.len() <= MAX_ENVELOPES_PER_RESPONSE);
            tamper(&mut resp);
            let (mut admitted, mut accepted, mut verified_dups, mut tainted) = (0, 0, 0, false);
            session.envelopes_seen += resp.envelopes.len();
            for env in &resp.envelopes {
                if resp.meta_phase {
                    if let Ok(e) = rmp_serde::from_slice::<Envelope>(env) {
                        meta_served.push(e.msg_id);
                    }
                }
                match requester.process_synced_message(env) {
                    RouteResult::Accepted { .. } => {
                        admitted += 1;
                        accepted += 1;
                    }
                    RouteResult::Duplicate => {
                        admitted += 1;
                        if crate::network::duplicate_is_verified(req_store, env) {
                            verified_dups += 1;
                        } else {
                            tainted = true;
                        }
                    }
                    // l2-node 0.156.0: a post-quantum refusal is neutral.
                    RouteResult::Rejected(ref r) if crate::messages::router::is_pq_neutral_refusal(r) => {}
                    _ => tainted = true,
                }
            }
            session.record_evidence(verified_dups, tainted);
            let step = session.advance(&resp, admitted, accepted);
            match step.clone() {
                NextStep::MetaPage(c) => req.meta_cursor = Some(c),
                NextStep::StartChat => {
                    req.meta_done = true;
                    req.meta_cursor = None;
                }
                NextStep::ChatPage(c) => req.cursor = Some(c),
                NextStep::Finish { .. } => return SyncRun { pages: page, last: step, meta_served },
            }
        }
        panic!("sync did not finish");
    }

    /// Every metadata row is served exactly once over the metadata pages.
    fn assert_exactly_once(rs: &Storage, run: &SyncRun) {
        let set: HashSet<[u8; 32]> = run.meta_served.iter().copied().collect();
        assert_eq!(set.len(), run.meta_served.len(), "a metadata row was served twice");
        let all: HashSet<[u8; 32]> = rows(rs, schema::cf::CHANNEL_META_MSGS)
            .iter()
            .map(|k| {
                let mut id = [0u8; 32];
                id.copy_from_slice(&k[17..49]);
                id
            })
            .collect();
        assert_eq!(set, all, "every indexed metadata row must be served");
    }

    // ---------------------------------------------------------------
    // (h) The auditor's earlier probe.
    // ---------------------------------------------------------------
    #[test]
    fn auditor_probe_everything_is_eventually_served() {
        // 1 creator + 100 joins + 20 leaves + 1 ban + 70 kicks + 5 chat.
        let (resp, rs, _d1) = node();
        let (reqr, qs, _d2) = node();
        let c = wallet();
        setup_channel(&rs, &c.addr);
        setup_channel(&qs, &c.addr);
        let ws: Vec<W> = (0..100).map(|_| wallet()).collect();
        for (i, w) in ws.iter().enumerate() {
            feed(&resp, &join(w, T0 + i as u64));
        }
        for w in &ws[0..20] {
            feed(&resp, &leave(w, T0 + 1_000));
        }
        feed(&resp, &ban(&c, &ws[20].addr, T0 + 2_000));
        for (i, w) in ws[21..91].iter().enumerate() {
            feed(&resp, &kick(&c, &w.addr, T0 + 3_000 + i as u64));
        }
        for i in 0..5 {
            feed(&resp, &chat(&c, T0 + 5_000 + i));
        }
        let run = sync(&rs, &reqr, &qs, &c.addr, true);
        assert_eq!(run.last, NextStep::Finish { complete: true, in_sync: false });
        assert_eq!(run.pages, 2, "one metadata page (191 rows) + one chat page");
        assert_eq!(run.meta_served.len(), 191);
        assert_exactly_once(&rs, &run);
        assert_converged(&rs, &qs);
        assert_eq!(rows(&qs, schema::cf::CHANNEL_MSGS).len(), 5);
        assert_eq!(rows(&qs, schema::cf::CHANNEL_MEMBERS).len(), 1 + 100 - 20 - 1 - 70);
    }

    // ---------------------------------------------------------------
    // (a) Moderator re-grant history (audit B1).
    // ---------------------------------------------------------------
    fn moderator_history(regrant_after_demotion: bool) {
        let (resp, rs, _d1) = node();
        let (reqr, qs, _d2) = node();
        let c = wallet();
        let m = wallet();
        let (x, y) = (wallet(), wallet());
        setup_channel(&rs, &c.addr);
        setup_channel(&qs, &c.addr);
        register(&rs, &m.addr);
        register(&qs, &m.addr);
        feed(&resp, &add_mod(&c, &m.addr, T0 + 1));
        feed(&resp, &join(&x, T0 + 2));
        feed(&resp, &join(&y, T0 + 2));
        feed(&resp, &ban(&m, &x.addr, T0 + 3));
        feed(&resp, &kick(&m, &y.addr, T0 + 3));
        if regrant_after_demotion {
            feed(&resp, &remove_mod(&c, &m.addr, T0 + 4));
            feed(&resp, &add_mod(&c, &m.addr, T0 + 5));
        } else {
            feed(&resp, &add_mod(&c, &m.addr, T0 + 4));
        }
        assert_eq!(rows(&rs, schema::cf::CHANNEL_BANS).len(), 1);
        let run = sync(&rs, &reqr, &qs, &c.addr, true);
        assert_eq!(run.last, NextStep::Finish { complete: true, in_sync: false });
        assert_exactly_once(&rs, &run);
        assert_converged(&rs, &qs);
        assert_eq!(rows(&qs, schema::cf::CHANNEL_BANS).len(), 1, "the re-granted moderator's ban survives");
        assert_eq!(rows(&qs, schema::cf::CHANNEL_MEMBERS).len(), 1, "X banned + Y kicked: only the creator remains");
        // Two REMOVED watermarks (X, Y) — plus MODERATOR_REMOVED for M in
        // the demotion variant.
        let expected_wm = if regrant_after_demotion { 3 } else { 2 };
        assert_eq!(rows(&qs, schema::cf::CHANNEL_ROLE_WATERMARKS).len(), expected_wm);
    }

    #[test]
    fn moderator_regrant_keeps_the_moderators_earlier_actions() {
        moderator_history(false);
    }

    #[test]
    fn moderator_demoted_then_regranted_keeps_the_earlier_actions() {
        moderator_history(true);
    }

    // ---------------------------------------------------------------
    // (g) A moderator's Unban, Update and moderator-invited Join.
    // ---------------------------------------------------------------
    #[test]
    fn moderator_unban_update_and_invited_join_survive() {
        // Activation 0: every private join needs a real invite, so the
        // moderator-invited join only verifies on the requester if M's
        // grant replayed BEFORE it.
        let (resp, rs, _d1) = node_with(0);
        let (reqr, qs, _d2) = node_with(0);
        let c = wallet();
        let m = wallet();
        let x = wallet();
        let z = wallet();
        setup_channel(&rs, &c.addr);
        setup_channel(&qs, &c.addr);
        register(&rs, &m.addr);
        register(&qs, &m.addr);
        feed(&resp, &add_mod(&c, &m.addr, T0 + 1));
        feed(&resp, &ban(&m, &x.addr, T0 + 2));
        feed(&resp, &unban(&m, &x.addr, T0 + 3));
        feed(&resp, &update_name(&m, "renamed by moderator", T0 + 4));
        let inv = invite(&m, &z.addr, T0 + 5);
        feed(&resp, &join_with(&z, Some(inv), T0 + 6));
        assert_eq!(rows(&rs, schema::cf::CHANNEL_MEMBERS).len(), 2);
        let run = sync(&rs, &reqr, &qs, &c.addr, true);
        assert_eq!(run.last, NextStep::Finish { complete: true, in_sync: false });
        assert_exactly_once(&rs, &run);
        assert_converged(&rs, &qs);
        assert!(rows(&qs, schema::cf::CHANNEL_BANS).is_empty(), "the moderator's unban survived");
        assert_eq!(display_name(&qs).as_deref(), Some("renamed by moderator"), "the moderator's update survived");
        assert!(
            qs.exists_cf(schema::cf::CHANNEL_MEMBERS, &schema::encode_channel_member_key(CID, &z.addr)).unwrap(),
            "the moderator-invited join survived"
        );
    }

    // ---------------------------------------------------------------
    // (c) 5 members + 10,050 junk Leaves from a non-member.
    // ---------------------------------------------------------------
    #[test]
    fn junk_leave_flood_is_not_indexed_and_members_converge() {
        let (resp, rs, _d1) = node();
        let (reqr, qs, _d2) = node();
        let c = wallet();
        setup_channel(&rs, &c.addr);
        setup_channel(&qs, &c.addr);
        let members: Vec<W> = (0..5).map(|_| wallet()).collect();
        for (i, w) in members.iter().enumerate() {
            feed(&resp, &join(w, T0 + 10 + i as u64));
        }
        let junk = wallet(); // unregistered, never joined
        for i in 0..10_050u64 {
            feed(&resp, &leave(&junk, T0 + 100 + i));
        }
        assert_eq!(
            rows(&rs, schema::cf::CHANNEL_META_MSGS).len(),
            5,
            "the index holds the 5 joins only — no junk leave was indexed"
        );
        let run = sync(&rs, &reqr, &qs, &c.addr, true);
        assert_eq!(run.last, NextStep::Finish { complete: true, in_sync: false });
        assert_exactly_once(&rs, &run);
        assert_converged(&rs, &qs);
        assert_eq!(rows(&qs, schema::cf::CHANNEL_MEMBERS).len(), 6);
        assert!(run.pages <= 3, "one metadata page, one empty chat page");
    }

    /// Out-of-order delivery on the RESPONDER: a member's leave arrives
    /// before its own join (and a second wallet's rejoin before the kick it
    /// follows). Neither event is lost from the index, the responder's own
    /// state is right, and a requester converges to it.
    #[test]
    fn out_of_order_membership_events_are_not_lost() {
        let (resp, rs, _d1) = node();
        let (reqr, qs, _d2) = node();
        let c = wallet();
        setup_channel(&rs, &c.addr);
        setup_channel(&qs, &c.addr);
        let a = wallet();
        let b = wallet();
        // a: join@10, leave@20 — delivered leave first.
        feed(&resp, &leave(&a, T0 + 20));
        feed(&resp, &join(&a, T0 + 10));
        assert!(
            !rs.exists_cf(schema::cf::CHANNEL_MEMBERS, &schema::encode_channel_member_key(CID, &a.addr)).unwrap(),
            "a leave that overtook its join wins"
        );
        // b: join@10, kick@20, join@30 — delivered join, join, kick.
        feed(&resp, &join(&b, T0 + 10));
        feed(&resp, &join(&b, T0 + 30));
        feed(&resp, &kick(&c, &b.addr, T0 + 20));
        assert_eq!(rows(&rs, schema::cf::CHANNEL_META_MSGS).len(), 2 + 3, "a: join+leave, b: join, kick, rejoin");
        sync(&rs, &reqr, &qs, &c.addr, true);
        // The requester replays in true order: a left; b rejoined after
        // the kick. (The responder applied b's rejoin before the kick it
        // follows — a pre-existing apply-order limitation, recorded — so
        // only a's outcome is compared to the responder.)
        assert!(!qs.exists_cf(schema::cf::CHANNEL_MEMBERS, &schema::encode_channel_member_key(CID, &a.addr)).unwrap());
        assert!(qs.exists_cf(schema::cf::CHANNEL_MEMBERS, &schema::encode_channel_member_key(CID, &b.addr)).unwrap());
    }

    // ---------------------------------------------------------------
    // (d) 1000 kicks over many targets + an old ban.
    // ---------------------------------------------------------------
    #[test]
    fn thousand_kicks_over_many_targets_and_an_old_ban_all_arrive() {
        let (resp, rs, _d1) = node();
        let (reqr, qs, _d2) = node();
        let c = wallet();
        setup_channel(&rs, &c.addr);
        setup_channel(&qs, &c.addr);
        let banned = wallet();
        feed(&resp, &ban(&c, &banned.addr, T0)); // oldest event of all
        for i in 0..1000u64 {
            feed(&resp, &kick(&c, &format!("klv1target{i:05}"), T0 + 10 + i));
        }
        let run = sync(&rs, &reqr, &qs, &c.addr, true);
        assert_eq!(run.last, NextStep::Finish { complete: true, in_sync: false });
        assert_exactly_once(&rs, &run);
        assert_eq!(rows(&qs, schema::cf::CHANNEL_ROLE_WATERMARKS).len(), 1001);
        assert_eq!(rows(&qs, schema::cf::CHANNEL_BANS).len(), 1, "a ban is never starved by kicks");
        assert_converged(&rs, &qs);
    }

    // ---------------------------------------------------------------
    // (e) Exactly-once across pages, including EQUAL timestamps.
    // ---------------------------------------------------------------
    #[test]
    fn exactly_once_across_pages_with_equal_timestamps() {
        let (resp, rs, _d1) = node();
        let (reqr, qs, _d2) = node();
        let c = wallet();
        setup_channel(&rs, &c.addr);
        setup_channel(&qs, &c.addr);
        // 650 rows, all at ONE timestamp, across three types — every page
        // boundary falls inside a run of equal `ts`.
        for i in 0..450u64 {
            feed(&resp, &kick(&c, &format!("klv1same{i:04}"), T0 + 7));
        }
        for i in 0..100u64 {
            feed(&resp, &ban(&c, &format!("klv1bann{i:04}"), T0 + 7));
        }
        for _ in 0..100 {
            feed(&resp, &join(&wallet(), T0 + 7));
        }
        assert_eq!(rows(&rs, schema::cf::CHANNEL_META_MSGS).len(), 650);
        let run = sync(&rs, &reqr, &qs, &c.addr, true);
        assert_eq!(run.meta_served.len(), 650, "650 rows over 4 pages, none twice, none skipped");
        assert_exactly_once(&rs, &run);
        assert_converged(&rs, &qs);
        // Served order is replay order: (tier, ts, msg_id) ascending.
        let ids = run.meta_served.clone();
        let mut sorted = ids.clone();
        sorted.sort();
        assert_eq!(ids, sorted, "equal-ts rows are served in msg_id order");
    }

    // ---------------------------------------------------------------
    // (f) A tampered / garbled cursor is cheap and safe.
    // ---------------------------------------------------------------
    #[test]
    fn tampered_meta_cursor_is_cheap_and_safe() {
        let (resp, rs, _d1) = node();
        let c = wallet();
        setup_channel(&rs, &c.addr);
        for i in 0..500u64 {
            feed(&resp, &kick(&c, &format!("klv1t{i:04}"), T0 + i));
        }
        let req = |cursor: Option<MetaCursor>| PrivateChannelSyncRequest {
            channel_id: CID,
            wallet: c.addr.clone(),
            requester_pubkey: vec![0; 32],
            timestamp: 0,
            signature: vec![0; 64],
            max_age_secs: u64::MAX,
            cursor: None,
            wallet_claim: None,
            meta_paging: true,
            meta_cursor: cursor,
            meta_done: false,
            revision: 0,
        };
        // Past the end (tier 255): empty, finished, ONE unit of work.
        let (r, work) = build_response_metered(&rs, &req(Some(MetaCursor { tier: 255, ts: u64::MAX, msg_id: [0xFF; 32] })), MAX_ENVELOPES_PER_RESPONSE, T0 / 1000, u64::MAX);
        assert!(r.meta_phase && r.envelopes.is_empty() && !r.meta_has_more && r.meta_next_cursor.is_none());
        assert!(work <= 4, "a past-the-end cursor must cost O(1), got {work}");
        assert!(reconcile::budget_charge(r.envelopes.len(), work) >= 1, "never free");
        // Tier 1 at ts MAX: seeks only (one per type), empty, finished.
        let (r, work) = build_response_metered(&rs, &req(Some(MetaCursor { tier: 1, ts: u64::MAX, msg_id: [0xFF; 32] })), MAX_ENVELOPES_PER_RESPONSE, T0 / 1000, u64::MAX);
        assert!(r.envelopes.is_empty() && !r.meta_has_more);
        assert!(work <= 2 + 2 * 9, "an at-the-end cursor costs a seek per type, got {work}");
        // A garbled msg_id mid-history: a normal page from that position,
        // bounded by the page cap, never a rescan.
        let (r, work) = build_response_metered(&rs, &req(Some(MetaCursor { tier: 1, ts: T0 + 100, msg_id: [0xAB; 32] })), MAX_ENVELOPES_PER_RESPONSE, T0 / 1000, u64::MAX);
        assert_eq!(r.envelopes.len(), MAX_ENVELOPES_PER_RESPONSE);
        assert!(r.meta_has_more);
        assert!(work <= 3 * MAX_ENVELOPES_PER_RESPONSE as u64 + 40, "page work is O(page + types), got {work}");
        let first: Envelope = rmp_serde::from_slice(&r.envelopes[0]).unwrap();
        assert!(first.timestamp > T0 + 100 || (first.timestamp == T0 + 100 && first.msg_id > [0xAB; 32]), "strictly after the cursor");
    }

    #[test]
    fn deep_pages_cost_the_same_as_the_first() {
        let (resp, rs, _d1) = node();
        let c = wallet();
        setup_channel(&rs, &c.addr);
        for i in 0..1_200u64 {
            feed(&resp, &kick(&c, &format!("klv1d{i:05}"), T0 + i));
        }
        let mut cursor = None;
        let mut works = Vec::new();
        loop {
            let page = crate::network::reconcile::channel_meta_page(&rs, CID, cursor.as_ref(), MAX_ENVELOPES_PER_RESPONSE);
            works.push(page.work);
            if !page.has_more {
                break;
            }
            cursor = page.next_cursor;
        }
        assert_eq!(works.len(), 6);
        let (min, max) = (works.iter().min().unwrap(), works.iter().max().unwrap());
        assert!(max - min <= 20, "per-page work must not grow with depth: {works:?}");
    }

    // ---------------------------------------------------------------
    // Requester state machine.
    // ---------------------------------------------------------------
    fn meta_resp(has_more: bool, cursor: Option<MetaCursor>) -> PrivateChannelSyncResponse {
        PrivateChannelSyncResponse {
            channel_id: CID,
            envelopes: vec![],
            has_more: true,
            next_cursor: None,
            server_capped: false,
            auth_failed: false,
            meta_phase: true,
            meta_has_more: has_more,
            meta_next_cursor: cursor,
        }
    }
    fn chat_resp(has_more: bool, cursor: Option<PrivateChannelSyncCursor>) -> PrivateChannelSyncResponse {
        PrivateChannelSyncResponse {
            meta_phase: false,
            meta_has_more: false,
            has_more,
            next_cursor: cursor,
            ..meta_resp(false, None)
        }
    }
    fn mc(ts: u64) -> MetaCursor {
        MetaCursor { tier: 1, ts, msg_id: [1; 32] }
    }
    fn cc(ts: u64) -> PrivateChannelSyncCursor {
        PrivateChannelSyncCursor { after_lamport_ts: ts, after_msg_id: [2; 32] }
    }

    #[test]
    fn completion_only_after_both_phases() {
        let mut s = SyncSession::default();
        // A metadata page never finishes the session, even with Accepted.
        assert_eq!(s.advance(&meta_resp(true, Some(mc(5))), 3, 3), NextStep::MetaPage(mc(5)));
        assert_eq!(s.advance(&meta_resp(false, None), 3, 3), NextStep::StartChat);
        assert_eq!(s.advance(&chat_resp(true, Some(cc(1))), 1, 0), NextStep::ChatPage(cc(1)));
        assert_eq!(s.advance(&chat_resp(false, None), 1, 0), NextStep::Finish { complete: true, in_sync: false });
        // Nothing Accepted in the whole session → not complete.
        let mut s = SyncSession::default();
        s.advance(&meta_resp(false, None), 0, 0);
        assert_eq!(s.advance(&chat_resp(false, None), 0, 0), NextStep::Finish { complete: false, in_sync: false });
        // Duplicates alone never complete.
        let mut s = SyncSession::default();
        s.advance(&meta_resp(false, None), 50, 0);
        assert_eq!(s.advance(&chat_resp(false, None), 9, 0), NextStep::Finish { complete: false, in_sync: false });
    }

    #[test]
    fn hostile_responder_cannot_loop_rewind_or_switch_phase() {
        // Non-advancing metadata cursor → incomplete stop.
        let mut s = SyncSession::default();
        assert_eq!(s.advance(&meta_resp(true, Some(mc(5))), 1, 1), NextStep::MetaPage(mc(5)));
        assert_eq!(s.advance(&meta_resp(true, Some(mc(5))), 1, 1), NextStep::Finish { complete: false, in_sync: false });
        let mut s = SyncSession::default();
        s.advance(&meta_resp(true, Some(mc(5))), 1, 1);
        assert_eq!(s.advance(&meta_resp(true, Some(mc(4))), 1, 1), NextStep::Finish { complete: false, in_sync: false });
        // `meta_has_more` without a cursor → incomplete stop.
        let mut s = SyncSession::default();
        assert_eq!(s.advance(&meta_resp(true, None), 1, 1), NextStep::Finish { complete: false, in_sync: false });
        // A metadata page once chat started → incomplete stop.
        let mut s = SyncSession::default();
        s.advance(&meta_resp(false, None), 1, 1);
        assert_eq!(s.advance(&meta_resp(true, Some(mc(9))), 1, 1), NextStep::Finish { complete: false, in_sync: false });
        // Non-advancing chat cursor → incomplete stop.
        let mut s = SyncSession::default();
        s.advance(&chat_resp(true, Some(cc(3))), 1, 1);
        assert_eq!(s.advance(&chat_resp(true, Some(cc(3))), 1, 1), NextStep::Finish { complete: false, in_sync: false });
        // Metadata page budget.
        let mut s = SyncSession::default();
        let mut last = NextStep::StartChat;
        for i in 1..=MAX_META_PAGES_PER_SESSION as u64 {
            last = s.advance(&meta_resp(true, Some(mc(i))), 1, 1);
            if last == (NextStep::Finish { complete: false, in_sync: false }) {
                break;
            }
        }
        assert_eq!(last, NextStep::Finish { complete: false, in_sync: false });
        assert_eq!(s.meta_pages, MAX_META_PAGES_PER_SESSION);
        // Chat backstop: unproductive pages.
        let mut s = SyncSession::default();
        let mut last = NextStep::StartChat;
        for i in 1..=10 {
            last = s.advance(&chat_resp(true, Some(cc(i))), 0, 0);
            if matches!(last, NextStep::Finish { .. }) {
                break;
            }
        }
        assert_eq!(last, NextStep::Finish { complete: false, in_sync: false });
        assert_eq!(s.chat_pages, crate::network::MAX_CONSECUTIVE_UNPRODUCTIVE_PAGES);
    }

    #[test]
    fn continuation_classification() {
        let sk = crate::crypto::generate_keypair();
        let mut r = sign_request(&sk, "testnet", "peer", "klv1w", CID, 1, u64::MAX, None, None);
        r.meta_paging = true;
        assert!(!r.is_continuation(), "first metadata page starts a session");
        r.meta_paging = false;
        assert!(!r.is_continuation(), "legacy first page starts a session");
        r.meta_cursor = Some(mc(1));
        assert!(r.is_continuation());
        r.meta_cursor = None;
        r.meta_done = true;
        assert!(r.is_continuation(), "first chat page after the metadata phase");
        r.meta_done = false;
        r.cursor = Some(cc(1));
        assert!(r.is_continuation());
    }

    /// Round-5 C-N7: a FINAL page that lands exactly on a backstop moves on
    /// (metadata → chat) or finishes normally instead of ending incomplete.
    #[test]
    fn final_page_on_a_backstop_is_not_cut_off() {
        // Metadata: 499 continuation pages, then the 500th is the last.
        let mut s = SyncSession::default();
        for i in 1..MAX_META_PAGES_PER_SESSION as u64 {
            assert_eq!(s.advance(&meta_resp(true, Some(mc(i))), 1, 1), NextStep::MetaPage(mc(i)));
        }
        assert_eq!(s.advance(&meta_resp(false, None), 1, 1), NextStep::StartChat);
        assert_eq!(s.meta_pages, MAX_META_PAGES_PER_SESSION);
        // ...but a 500th page that still has more is cut off.
        let mut s = SyncSession::default();
        for i in 1..MAX_META_PAGES_PER_SESSION as u64 {
            s.advance(&meta_resp(true, Some(mc(i))), 1, 1);
        }
        assert_eq!(
            s.advance(&meta_resp(true, Some(mc(10_000))), 1, 1),
            NextStep::Finish { complete: false, in_sync: false }
        );
        // Chat: the MAX_PAGES_PER_SESSION-th page is the final one.
        let max = crate::network::MAX_PAGES_PER_SESSION;
        let mut s = SyncSession::default();
        for i in 1..max as u64 {
            assert_eq!(s.advance(&chat_resp(true, Some(cc(i))), 1, 1), NextStep::ChatPage(cc(i)));
        }
        assert_eq!(s.advance(&chat_resp(false, None), 1, 1), NextStep::Finish { complete: true, in_sync: false });
        // ...and one that still has more is cut off.
        let mut s = SyncSession::default();
        for i in 1..max as u64 {
            s.advance(&chat_resp(true, Some(cc(i))), 1, 1);
        }
        assert_eq!(
            s.advance(&chat_resp(true, Some(cc(1_000_000))), 1, 1),
            NextStep::Finish { complete: false, in_sync: false }
        );
        // Unproductive backstop reached on the final page: finishes by the
        // session's own merit (an earlier Accepted → complete).
        let unprod = crate::network::MAX_CONSECUTIVE_UNPRODUCTIVE_PAGES;
        let mut s = SyncSession::default();
        s.advance(&meta_resp(false, None), 1, 1);
        for i in 1..unprod as u64 {
            assert_eq!(s.advance(&chat_resp(true, Some(cc(i))), 0, 0), NextStep::ChatPage(cc(i)));
        }
        assert_eq!(s.advance(&chat_resp(false, None), 0, 0), NextStep::Finish { complete: true, in_sync: false });
    }

    #[test]
    fn all_duplicate_metadata_pages_are_not_unproductive() {
        // A re-sync: the requester already has everything, so every
        // metadata row comes back Duplicate. Hundreds of such pages must
        // walk to the chat phase, never trip the unproductive backstop.
        let mut s = SyncSession::default();
        for i in 1..=50 {
            assert_eq!(s.advance(&meta_resp(true, Some(mc(i))), 0, 0), NextStep::MetaPage(mc(i)));
        }
        assert_eq!(s.advance(&meta_resp(false, None), 0, 0), NextStep::StartChat);
        // And end-to-end: a second sync of an already-synced requester.
        let (resp, rs, _d1) = node();
        let (reqr, qs, _d2) = node();
        let c = wallet();
        setup_channel(&rs, &c.addr);
        setup_channel(&qs, &c.addr);
        for i in 0..1_100u64 {
            feed(&resp, &kick(&c, &format!("klv1r{i:05}"), T0 + i));
        }
        assert_eq!(sync(&rs, &reqr, &qs, &c.addr, true).last, NextStep::Finish { complete: true, in_sync: false });
        let again = sync(&rs, &reqr, &qs, &c.addr, true);
        assert_eq!(again.meta_served.len(), 1_100, "all 6 duplicate metadata pages walked");
        assert_eq!(
            again.last,
            NextStep::Finish { complete: false, in_sync: true },
            "nothing new: not re-marked complete, but verified in sync (a throttle state)"
        );
        assert_converged(&rs, &qs);
    }

    // ---------------------------------------------------------------
    // In-sync evidence (l2-node 0.141.0): a throttle state, never COMPLETE.
    // ---------------------------------------------------------------
    const IN_SYNC: NextStep = NextStep::Finish { complete: false, in_sync: true };
    const NOT_IN_SYNC: NextStep = NextStep::Finish { complete: false, in_sync: false };

    /// A clean walk: one metadata page and one final chat page, every
    /// envelope a byte-verified duplicate.
    fn clean_walk(s: &mut SyncSession, final_chat: &PrivateChannelSyncResponse) -> NextStep {
        s.record_evidence(4, false);
        assert_eq!(s.advance(&meta_resp(false, None), 4, 0), NextStep::StartChat);
        s.record_evidence(2, false);
        s.advance(final_chat, 2, 0)
    }

    #[test]
    fn clean_all_duplicate_walk_is_in_sync() {
        let mut s = SyncSession::default();
        assert_eq!(clean_walk(&mut s, &chat_resp(false, None)), IN_SYNC);
        // Also over several chat pages, and with an EMPTY final chat page.
        let mut s = SyncSession::default();
        s.record_evidence(4, false);
        s.advance(&meta_resp(false, None), 4, 0);
        s.record_evidence(3, false);
        assert_eq!(s.advance(&chat_resp(true, Some(cc(1))), 3, 0), NextStep::ChatPage(cc(1)));
        s.record_evidence(0, false);
        assert_eq!(s.advance(&chat_resp(false, None), 0, 0), IN_SYNC);
    }

    #[test]
    fn in_sync_negative_controls() {
        // Forged duplicate (same msg_id, different bytes) on any page.
        let mut s = SyncSession::default();
        s.record_evidence(3, true);
        s.advance(&meta_resp(false, None), 4, 0);
        s.record_evidence(2, false);
        assert_eq!(s.advance(&chat_resp(false, None), 2, 0), NOT_IN_SYNC, "forged duplicate");
        // A dropped / rejected envelope on the final page.
        let mut s = SyncSession::default();
        s.record_evidence(4, false);
        s.advance(&meta_resp(false, None), 4, 0);
        s.record_evidence(1, true);
        assert_eq!(s.advance(&chat_resp(false, None), 1, 0), NOT_IN_SYNC, "dropped/rejected");
        // Backstop end (unproductive chat pages) — never in sync.
        let mut s = SyncSession::default();
        s.record_evidence(4, false);
        s.advance(&meta_resp(false, None), 4, 0);
        let mut last = NextStep::StartChat;
        for i in 1..=10 {
            s.record_evidence(0, false);
            last = s.advance(&chat_resp(true, Some(cc(i))), 0, 0);
            if matches!(last, NextStep::Finish { .. }) {
                break;
            }
        }
        assert_eq!(last, NOT_IN_SYNC, "backstop end");
        // A non-advancing chat cursor — never in sync.
        let mut s = SyncSession::default();
        s.record_evidence(4, false);
        s.advance(&meta_resp(false, None), 4, 0);
        s.advance(&chat_resp(true, Some(cc(3))), 1, 0);
        assert_eq!(s.advance(&chat_resp(true, Some(cc(3))), 1, 0), NOT_IN_SYNC, "cursor violation");
        // `has_more` without a cursor ends the session, but not in sync.
        let mut s = SyncSession::default();
        assert_eq!(clean_walk(&mut s, &chat_resp(true, None)), NOT_IN_SYNC, "has_more without cursor");
        // Empty session: no verified duplicate at all.
        let mut s = SyncSession::default();
        s.advance(&meta_resp(false, None), 0, 0);
        assert_eq!(s.advance(&chat_resp(false, None), 0, 0), NOT_IN_SYNC, "empty session");
        // Legacy responder: no metadata page.
        let mut s = SyncSession::default();
        s.record_evidence(5, false);
        assert_eq!(s.advance(&chat_resp(false, None), 5, 0), NOT_IN_SYNC, "legacy responder");
        // Accepted content wins over taint: COMPLETE, never in sync.
        let mut s = SyncSession::default();
        s.record_evidence(1, true);
        s.advance(&meta_resp(false, None), 2, 1);
        assert_eq!(
            s.advance(&chat_resp(false, None), 0, 0),
            NextStep::Finish { complete: true, in_sync: false },
            "Accepted + taint is still COMPLETE"
        );
    }

    #[test]
    fn only_the_first_empty_response_short_circuits() {
        let empty_final = chat_resp(false, None);
        assert!(is_empty_first_response(&empty_final, &SyncSession::default()));
        // After an all-duplicate metadata page (nothing accepted) the empty
        // final chat page must reach `advance` (→ IN_SYNC), not end early.
        let mut s = SyncSession::default();
        s.record_evidence(3, false);
        s.advance(&meta_resp(false, None), 3, 0);
        assert!(!is_empty_first_response(&empty_final, &s));
        assert_eq!(s.advance(&empty_final, 0, 0), IN_SYNC);
        // A non-empty or has_more first response is never short-circuited.
        assert!(!is_empty_first_response(&chat_resp(true, Some(cc(1))), &SyncSession::default()));
        let mut one = chat_resp(false, None);
        one.envelopes.push(vec![1]);
        assert!(!is_empty_first_response(&one, &SyncSession::default()));
    }

    #[test]
    fn hostile_responder_serving_forged_duplicates_is_neither_complete_nor_in_sync() {
        let (resp, rs, _d1) = node();
        let (reqr, qs, _d2) = node();
        let c = wallet();
        setup_channel(&rs, &c.addr);
        setup_channel(&qs, &c.addr);
        for i in 0..20u64 {
            feed(&resp, &kick(&c, &format!("klv1f{i:04}"), T0 + i));
        }
        for i in 0..5 {
            feed(&resp, &chat(&c, T0 + 1_000 + i));
        }
        assert_eq!(sync(&rs, &reqr, &qs, &c.addr, true).last.clone(), NextStep::Finish { complete: true, in_sync: false });
        // Positive control: an honest re-walk is verified in sync.
        assert_eq!(sync(&rs, &reqr, &qs, &c.addr, true).last, IN_SYNC);
        // Hostile: every envelope keeps its msg_id (so the router answers
        // `Duplicate` before any signature check) but its bytes differ.
        let forge = |r: &mut PrivateChannelSyncResponse| {
            for env in r.envelopes.iter_mut() {
                let mut e: Envelope = rmp_serde::from_slice(env).unwrap();
                e.signature = vec![0xAB; 64];
                *env = rmp_serde::to_vec_named(&e).unwrap();
            }
        };
        let run = sync_with(&rs, &reqr, &qs, &c.addr, true, forge);
        assert_eq!(run.last, NOT_IN_SYNC, "forged duplicates prove nothing");
        // A legacy (non-paging) walk of the same in-sync channel: no
        // metadata phase → never in sync.
        assert_eq!(sync(&rs, &reqr, &qs, &c.addr, false).last, NOT_IN_SYNC);
    }

    #[test]
    fn metadata_only_channel_completes_after_empty_chat_phase() {
        let (resp, rs, _d1) = node();
        let (reqr, qs, _d2) = node();
        let c = wallet();
        setup_channel(&rs, &c.addr);
        setup_channel(&qs, &c.addr);
        feed(&resp, &join(&wallet(), T0));
        assert_eq!(sync(&rs, &reqr, &qs, &c.addr, true).last, NextStep::Finish { complete: true, in_sync: false });
    }

    #[test]
    fn old_peer_without_cursor_gets_the_legacy_first_page() {
        let (resp, rs, _d1) = node();
        let c = wallet();
        setup_channel(&rs, &c.addr);
        for i in 0..300u64 {
            feed(&resp, &kick(&c, &format!("klv1t{i:04}"), T0 + i));
        }
        for i in 0..10 {
            feed(&resp, &chat(&c, T0 + 1_000 + i));
        }
        let req = PrivateChannelSyncRequest {
            channel_id: CID,
            wallet: c.addr.clone(),
            requester_pubkey: vec![0; 32],
            timestamp: 0,
            signature: vec![0; 64],
            max_age_secs: u64::MAX,
            cursor: None,
            wallet_claim: None,
            meta_paging: false,
            meta_cursor: None,
            meta_done: false,
            revision: 0,
        };
        let r = build_response(&rs, &req, MAX_ENVELOPES_PER_RESPONSE, T0 / 1000 + 10_000_000, u64::MAX);
        assert!(!r.meta_phase && r.meta_next_cursor.is_none());
        assert_eq!(r.envelopes.len(), MAX_ENVELOPES_PER_RESPONSE, "meta fills the room chat left");
        // A pre-0.140 request (no new fields at all) decodes to the same thing.
        #[derive(serde::Serialize)]
        struct Old {
            channel_id: u64,
            wallet: String,
            requester_pubkey: Vec<u8>,
            timestamp: u64,
            signature: Vec<u8>,
            max_age_secs: u64,
            cursor: Option<PrivateChannelSyncCursor>,
        }
        let bytes = serde_json::to_vec(&Old {
            channel_id: CID, wallet: "w".into(), requester_pubkey: vec![], timestamp: 0,
            signature: vec![], max_age_secs: 0, cursor: None,
        })
        .unwrap();
        let decoded: PrivateChannelSyncRequest = serde_json::from_slice(&bytes).unwrap();
        assert!(!decoded.meta_paging && !decoded.meta_done && decoded.meta_cursor.is_none());
        // And a new requester reading a legacy response treats it as chat.
        let mut s = SyncSession::default();
        assert_eq!(s.advance(&r, 1, 1), NextStep::Finish { complete: true, in_sync: false });
    }

    // ---------------------------------------------------------------
    // Persisted resume cursor (l2-node 0.149.0, plan §6 / §9).
    // ---------------------------------------------------------------

    /// "Now" for row validation: ten days after the fixtures.
    const NOW: u64 = T0 + 10 * 24 * 3_600_000;
    const HOUR: u64 = 3_600_000;

    struct ResumeRun {
        start: ResumeStart,
        /// `None` = the responder's budget ran out (`server_capped`).
        last: Option<NextStep>,
        /// Cursor of the first CHAT request of this session.
        first_chat_cursor: Option<Option<PrivateChannelSyncCursor>>,
    }

    /// ONE requester session, driven like the network loop with the resume
    /// cursor: plan from the stored row (`peer` connected or not), seed the
    /// session, then page until it finishes or the responder's `budget`
    /// (units, charged like the real responder) runs out — a refused page
    /// writes nothing. The row is rewritten after every applied page.
    #[allow(clippy::too_many_arguments)]
    fn resume_session(
        rs: &Storage,
        requester: &MessageRouter,
        qs: &Storage,
        wallet: &str,
        peer: libp2p::PeerId,
        connected: bool,
        row: &mut Option<Vec<u8>>,
        budget: &mut u64,
        overlap_hours: u64,
    ) -> ResumeRun {
        resume_session_floored(rs, requester, qs, wallet, peer, connected, row, budget, overlap_hours, None)
    }

    /// `resume_session` with a ForwardOnly chat floor applied to fanout
    /// starts, as the requester does for a current member.
    #[allow(clippy::too_many_arguments)]
    fn resume_session_floored(
        rs: &Storage,
        requester: &MessageRouter,
        qs: &Storage,
        wallet: &str,
        peer: libp2p::PeerId,
        connected: bool,
        row: &mut Option<Vec<u8>>,
        budget: &mut u64,
        overlap_hours: u64,
        floor: Option<PrivateChannelSyncCursor>,
    ) -> ResumeRun {
        let decoded = row.as_deref().and_then(|r| decode_resume_row(r, NOW));
        let (start, seed) = plan_resume(decoded.as_ref(), NOW, 72, overlap_hours, |p| connected && *p == peer);
        let mut session = match &start {
            ResumeStart::Fresh => SyncSession::default(),
            ResumeStart::Resume { session, .. } | ResumeStart::CatchUp { session } => session.clone(),
        };
        if let Some(f) = floor {
            if !matches!(start, ResumeStart::Resume { .. }) {
                apply_chat_floor(&mut session, f);
            }
        }
        let (cursor, meta_cursor, meta_done) = session.request_cursors();
        let mut req = PrivateChannelSyncRequest {
            channel_id: CID,
            wallet: wallet.into(),
            requester_pubkey: vec![0; 32],
            timestamp: 0,
            signature: vec![0; 64],
            max_age_secs: u64::MAX,
            cursor,
            wallet_claim: None,
            meta_paging: true,
            meta_cursor,
            meta_done,
            revision: 0,
        };
        let mut first_chat_cursor = meta_done.then(|| req.cursor.clone());
        for _ in 0..2000 {
            if *budget == 0 {
                return ResumeRun { start, last: None, first_chat_cursor };
            }
            let (resp, work) = build_response_metered(rs, &req, MAX_ENVELOPES_PER_RESPONSE, NOW / 1000, u64::MAX);
            *budget = budget.saturating_sub(reconcile::budget_charge(resp.envelopes.len(), work));
            let (mut admitted, mut accepted, mut verified_dups, mut tainted) = (0, 0, 0, false);
            for env in &resp.envelopes {
                match requester.process_synced_message(env) {
                    RouteResult::Accepted { .. } => {
                        admitted += 1;
                        accepted += 1;
                        session.record_verified(resp.meta_phase, env);
                    }
                    RouteResult::Duplicate => {
                        admitted += 1;
                        if crate::network::duplicate_is_verified(qs, env) {
                            verified_dups += 1;
                            session.record_verified(resp.meta_phase, env);
                        } else {
                            tainted = true;
                        }
                    }
                    // l2-node 0.156.0: a post-quantum refusal is neutral.
                    RouteResult::Rejected(ref r) if crate::messages::router::is_pq_neutral_refusal(r) => {}
                    _ => tainted = true,
                }
            }
            session.record_evidence(verified_dups, tainted);
            let step = session.advance(&resp, admitted, accepted);
            let new_row = resume_row_after_page(&session, &step, &resp, &seed, &peer, NOW);
            *row = Some(serde_json::to_vec(&new_row).unwrap());
            match step.clone() {
                NextStep::MetaPage(c) => req.meta_cursor = Some(c),
                NextStep::StartChat => {
                    let (cursor, meta_cursor, meta_done) = session.request_cursors();
                    req.cursor = cursor;
                    req.meta_cursor = meta_cursor;
                    req.meta_done = meta_done;
                    first_chat_cursor.get_or_insert(req.cursor.clone());
                }
                NextStep::ChatPage(c) => req.cursor = Some(c),
                NextStep::Finish { .. } => return ResumeRun { start, last: Some(step), first_chat_cursor },
            }
        }
        panic!("session did not finish");
    }

    fn decoded(row: &Option<Vec<u8>>) -> ResumeRow {
        decode_resume_row(row.as_deref().unwrap(), NOW).expect("stored row validates")
    }

    /// A channel with 250 extra members (two metadata pages) and `chats`
    /// chat messages at `T0 + i` on the responder; the creator requests.
    fn big_channel(chats: u64) -> (MessageRouter, Storage, TempDir, MessageRouter, Storage, TempDir, W) {
        let (resp, rs, d1) = node();
        let (reqr, qs, d2) = node();
        let c = wallet();
        setup_channel(&rs, &c.addr);
        setup_channel(&qs, &c.addr);
        for i in 0..250u64 {
            feed(&resp, &join(&wallet(), T0 + i));
        }
        for i in 0..chats {
            feed(&resp, &chat(&c, T0 + 1_000 + i));
        }
        (resp, rs, d1, reqr, qs, d2, c)
    }

    /// Plan §9: a walk that costs more than the responder's burst completes
    /// across budget refills (scaled down: a 450-unit burst/refill against a
    /// ~1,500-unit walk — the same shape as 20k burst + 5k/h against a
    /// larger channel), and without the resume cursor it never does.
    #[test]
    fn a_walk_larger_than_the_burst_completes_across_refills() {
        let (_resp, rs, _d1, reqr, qs, _d2, c) = big_channel(1_000);
        let peer = libp2p::PeerId::random();
        // Control: no persisted row (pre-0.149 behaviour) — every session
        // restarts at the first page and hits the same wall.
        {
            let (_r2, qs2, _d3) = node();
            setup_channel(&qs2, &c.addr);
            let reqr2 = {
                let identity = crate::storage::identity::IdentityResolver::new(qs2.clone());
                MessageRouter::new(
                    qs2.clone(), identity, None, "testnet".into(), usize::MAX,
                    std::sync::Arc::new(crate::metrics::counters::NetworkCounters::new()),
                    crate::config::RateLimitsConfig::default(),
                )
                .with_channel_verify_config(crate::config::ChannelVerifyConfig {
                    private_join_proof_activation_ms: u64::MAX / 2,
                    ..Default::default()
                })
            };
            for _ in 0..10 {
                let mut row = None;
                let mut budget = 450;
                let run = resume_session(&rs, &reqr2, &qs2, &c.addr, peer, true, &mut row, &mut budget, 24);
                assert_eq!(run.last, None, "without a resume cursor the walk never gets past the burst");
            }
        }
        let mut row = None;
        let mut sessions = 0;
        let last = loop {
            sessions += 1;
            assert!(sessions <= 20, "walk did not complete");
            let mut budget = 450; // one refill per session
            let run = resume_session(&rs, &reqr, &qs, &c.addr, peer, true, &mut row, &mut budget, 24);
            if sessions > 1 {
                // Same peer while it is connected, a fanout continuation from
                // our own verified position after `MAX_SAME_PEER_SESSIONS`.
                assert!(
                    matches!(run.start, ResumeStart::Resume { .. } | ResumeStart::CatchUp { .. }),
                    "a continuation, never a fresh restart"
                );
            }
            if let Some(step) = run.last {
                break step;
            }
            let r = decoded(&row);
            assert!(r.phase.is_some(), "an unfinished walk keeps its position");
            assert_eq!(r.peer, peer.to_string());
        };
        assert!(sessions > 2, "needed several refills ({sessions})");
        assert_eq!(last, NextStep::Finish { complete: true, in_sync: false });
        assert_eq!(rows(&qs, schema::cf::CHANNEL_MSGS).len(), 1_000, "every chat row arrived exactly once");
        assert_converged(&rs, &qs);
        let r = decoded(&row);
        assert_eq!(r.phase, None, "finished: progress cleared");
        assert_eq!(r.accepted_total, 0);
        assert_eq!(r.sessions, sessions);
        let hw = r.hw.expect("high-water mark recorded");
        // The mark is the newest envelope THIS node verified and stored
        // (never a responder cursor).
        assert_eq!(hw.chat.map(|c| c.after_lamport_ts), Some(T0 + 1_000 + 999), "hw = newest verified chat");
        assert!(hw.meta.is_some());
    }

    /// Plan §9: a catch-up starts at the high-water mark minus the overlap —
    /// it picks up new rows and late rows inside the overlap, re-reads no
    /// more than that, and never lowers the mark.
    #[test]
    fn a_catch_up_resumes_from_the_high_water_mark_minus_the_overlap() {
        let (resp, rs, _d1, reqr, qs, _d2, c) = big_channel(450);
        let peer = libp2p::PeerId::random();
        let mut row = None;
        let mut budget = u64::MAX;
        let run = resume_session(&rs, &reqr, &qs, &c.addr, peer, true, &mut row, &mut budget, 24);
        assert_eq!(run.start, ResumeStart::Fresh);
        assert_eq!(run.last, Some(NextStep::Finish { complete: true, in_sync: false }));
        let hw = decoded(&row).hw.unwrap().chat.unwrap().after_lamport_ts;
        assert_eq!(hw, T0 + 1_000 + 449, "newest chat this node verified and stored");
        // New history on the responder: a new row, a late row inside the
        // 24 h overlap, and a late row older than the overlap.
        let newer = T0 + 5 * HOUR;
        feed(&resp, &chat(&c, newer));
        feed(&resp, &chat(&c, hw - 2 * HOUR));
        feed(&resp, &chat(&c, hw - 48 * HOUR));
        // Any peer (the issuing one is gone): the mark is our own record.
        let other = libp2p::PeerId::random();
        let mut budget = u64::MAX;
        let run = resume_session(&rs, &reqr, &qs, &c.addr, other, false, &mut row, &mut budget, 24);
        assert!(matches!(run.start, ResumeStart::CatchUp { .. }));
        assert_eq!(
            run.first_chat_cursor,
            Some(Some(PrivateChannelSyncCursor { after_lamport_ts: hw - 24 * HOUR, after_msg_id: [0; 32] })),
            "chat restarts exactly overlap before the mark"
        );
        assert_eq!(run.last, Some(NextStep::Finish { complete: true, in_sync: false }));
        let have = |ts: u64| {
            rows(&qs, schema::cf::CHANNEL_MSGS).iter().any(|k| u64::from_be_bytes(k[8..16].try_into().unwrap()) == ts)
        };
        assert!(have(newer) && have(hw - 2 * HOUR), "new and in-overlap rows fetched");
        assert!(!have(hw - 48 * HOUR), "rows older than the overlap are not re-walked");
        let r = decoded(&row);
        assert!(r.hw.clone().unwrap().chat.unwrap().after_lamport_ts >= hw, "mark never lowered by the overlap re-read");
        assert_eq!(r.sessions, 2);
        let mark = r.hw.unwrap().chat.unwrap().after_lamport_ts;
        // A catch-up with nothing new is verified in sync and keeps the mark.
        let mut budget = u64::MAX;
        let run = resume_session(&rs, &reqr, &qs, &c.addr, other, false, &mut row, &mut budget, 24);
        assert_eq!(run.last, Some(NextStep::Finish { complete: false, in_sync: true }));
        assert_eq!(decoded(&row).hw.unwrap().chat.unwrap().after_lamport_ts, mark, "never lowered");
    }

    fn progress_row(peer: &libp2p::PeerId) -> ResumeRow {
        ResumeRow {
            v: RESUME_ROW_VERSION,
            phase: Some(ResumePhase::Chat),
            meta_cursor: Some(MetaCursor { tier: 1, ts: T0 + 5, msg_id: [7; 32] }),
            chat_cursor: Some(PrivateChannelSyncCursor { after_lamport_ts: T0 + 500, after_msg_id: [9; 32] }),
            meta_done: true,
            accepted_total: 4_000,
            sessions: 3,
            peer: peer.to_string(),
            updated_at: NOW - HOUR,
            hw: None,
            walk_hw: None,
            stalls: 0,
            fresh_walk_at: NOW - HOUR,
            same_peer_sessions: 0,
        }
    }

    #[test]
    fn a_cursor_is_only_ever_used_with_the_peer_that_issued_it() {
        let issuer = libp2p::PeerId::random();
        let other = libp2p::PeerId::random();
        let row = progress_row(&issuer);
        // Issuer connected → one-peer continuation seeded from the row.
        let (start, seed) = plan_resume(Some(&row), NOW, 72, 24, |p| *p == issuer);
        let ResumeStart::Resume { peer, session } = start else { panic!("expected a continuation") };
        assert_eq!(peer, issuer);
        assert_eq!(session.request_cursors(), (row.chat_cursor.clone(), None, true));
        assert_eq!(session.accepted_total, 4_000, "cumulative count carried");
        assert_eq!(seed.sessions, 4);
        // Issuer gone (only another peer connected) → a FANOUT continuation
        // from this node's own verified position (none yet: the first chat
        // page), never the issuer's cursor.
        let (start, seed) = plan_resume(Some(&row), NOW, 72, 24, |p| *p == other);
        let ResumeStart::CatchUp { session } = start else { panic!("expected a fanout continuation") };
        assert_eq!(session.request_cursors(), (None, None, true), "no peer cursor");
        assert_eq!(session.accepted_total, 4_000, "the walk's count carried");
        assert_eq!((seed.same_peer_sessions, seed.start_accepted), (0, 4_000));
        // With a verified position the continuation starts right after it.
        let mine = PrivateChannelSyncCursor { after_lamport_ts: T0 + 400, after_msg_id: [4; 32] };
        let walked = ResumeRow {
            walk_hw: Some(ResumeHighWater { meta: None, chat: Some(mine.clone()) }),
            ..progress_row(&issuer)
        };
        let ResumeStart::CatchUp { session } = plan_resume(Some(&walked), NOW, 72, 24, |p| *p == other).0 else {
            panic!("expected a fanout continuation")
        };
        assert_eq!(session.request_cursors(), (Some(mine), None, true));
        // A FINISHED walk with a high-water mark: a catch-up from the MARK.
        let hw = ResumeHighWater {
            meta: Some(MetaCursor { tier: 1, ts: T0 + 100 * HOUR, msg_id: [1; 32] }),
            chat: Some(PrivateChannelSyncCursor { after_lamport_ts: T0 + 100 * HOUR, after_msg_id: [1; 32] }),
        };
        let row = ResumeRow { hw: Some(hw), phase: None, ..progress_row(&issuer) };
        let (start, _) = plan_resume(Some(&row), NOW, 72, 24, |p| *p == other);
        let ResumeStart::CatchUp { session } = start else { panic!("expected a catch-up") };
        assert_eq!(session.accepted_total, 0);
        assert_eq!(
            session.request_cursors(),
            (None, Some(MetaCursor { tier: 1, ts: T0 + 76 * HOUR, msg_id: [0; 32] }), false)
        );
        assert_eq!(session.last_chat_cursor.unwrap().after_lamport_ts, T0 + 76 * HOUR);
        // The first responder of the fallback becomes the new resume peer.
        let resp = PrivateChannelSyncResponse { has_more: true, ..capped_response(CID) };
        let resp = PrivateChannelSyncResponse { server_capped: false, ..resp };
        let s = SyncSession { in_chat: true, ..SyncSession::default() };
        let written = resume_row_after_page(&s, &NextStep::StartChat, &resp, &ResumeSeed { sessions: 1, ..ResumeSeed::default() }, &other, NOW);
        assert_eq!(written.peer, other.to_string());
    }

    #[test]
    fn an_expired_row_or_one_at_the_session_cap_starts_fresh() {
        let issuer = libp2p::PeerId::random();
        let on = |p: &libp2p::PeerId| *p == issuer;
        let at = |age: u64| ResumeRow { updated_at: NOW - age, ..progress_row(&issuer) };
        assert!(matches!(plan_resume(Some(&at(71 * HOUR)), NOW, 72, 24, on).0, ResumeStart::Resume { .. }));
        assert_eq!(plan_resume(Some(&at(72 * HOUR)), NOW, 72, 24, on).0, ResumeStart::Fresh, "TTL expired");
        assert_eq!(plan_resume(Some(&at(0)), NOW, 0, 24, on).0, ResumeStart::Fresh, "resume off");
        let capped = |n| ResumeRow { sessions: n, ..progress_row(&issuer) };
        assert!(matches!(plan_resume(Some(&capped(49)), NOW, 72, 24, on).0, ResumeStart::Resume { .. }));
        let (start, seed) = plan_resume(Some(&capped(MAX_RESUME_SESSIONS)), NOW, 72, 24, on);
        assert_eq!(start, ResumeStart::Fresh, "session cap reached");
        assert_eq!(seed.sessions, 1, "a fresh walk starts a new chain");
        assert_eq!(plan_resume(None, NOW, 72, 24, on).0, ResumeStart::Fresh);
    }

    #[test]
    fn corrupt_rows_are_treated_as_absent() {
        let issuer = libp2p::PeerId::random();
        let good = progress_row(&issuer);
        let enc = |r: &ResumeRow| serde_json::to_vec(r).unwrap();
        assert_eq!(decode_resume_row(&enc(&good), NOW), Some(good.clone()), "positive control");
        let future = NOW + MAX_TIMESTAMP_DRIFT_MS + 1;
        let bad: Vec<Vec<u8>> = vec![
            b"not json".to_vec(),
            b"{}".to_vec(),
            vec![b' '; MAX_RESUME_ROW_BYTES + 1],
            enc(&ResumeRow { v: RESUME_ROW_VERSION + 1, ..good.clone() }),
            enc(&ResumeRow { peer: "not-a-peer".into(), ..good.clone() }),
            enc(&ResumeRow { updated_at: future, ..good.clone() }),
            enc(&ResumeRow {
                chat_cursor: Some(PrivateChannelSyncCursor { after_lamport_ts: future, after_msg_id: [0; 32] }),
                ..good.clone()
            }),
            enc(&ResumeRow {
                hw: Some(ResumeHighWater {
                    meta: Some(MetaCursor { tier: 1, ts: future, msg_id: [0; 32] }),
                    chat: None,
                }),
                ..good.clone()
            }),
            enc(&ResumeRow {
                walk_hw: Some(ResumeHighWater {
                    meta: None,
                    chat: Some(PrivateChannelSyncCursor { after_lamport_ts: future, after_msg_id: [0; 32] }),
                }),
                ..good.clone()
            }),
            enc(&ResumeRow { stalls: MAX_RESUME_STALLS + 1, ..good.clone() }),
            enc(&ResumeRow { same_peer_sessions: MAX_SAME_PEER_SESSIONS + 1, ..good.clone() }),
            enc(&ResumeRow { fresh_walk_at: future, ..good.clone() }),
            enc(&ResumeRow { phase: Some(ResumePhase::Meta), meta_done: false, meta_cursor: None, ..good.clone() }),
            enc(&ResumeRow { phase: Some(ResumePhase::Meta), ..good.clone() }),
            enc(&ResumeRow { phase: Some(ResumePhase::Chat), meta_done: false, ..good.clone() }),
        ];
        for (i, raw) in bad.iter().enumerate() {
            assert_eq!(decode_resume_row(raw, NOW), None, "case {i}");
        }
        // A corrupt row never yields a cursor: the session starts fresh.
        let row = decode_resume_row(&bad[4], NOW);
        assert_eq!(plan_resume(row.as_ref(), NOW, 72, 24, |_| true).0, ResumeStart::Fresh);
    }

    /// Audit S1: the high-water mark moves only to envelopes THIS node
    /// verified and stored. A hostile responder that ends the walk with an
    /// empty final page claiming a position at `now` moves nothing; an
    /// honest accepted envelope does.
    #[test]
    fn a_responder_cursor_never_moves_the_high_water_mark() {
        let peer = libp2p::PeerId::random();
        let old = ResumeHighWater {
            meta: Some(MetaCursor { tier: 1, ts: T0 + 3, msg_id: [3; 32] }),
            chat: Some(PrivateChannelSyncCursor { after_lamport_ts: T0 + 10, after_msg_id: [3; 32] }),
        };
        let seed = ResumeSeed { sessions: 2, hw: Some(old.clone()), ..ResumeSeed::default() };
        let at_now = PrivateChannelSyncCursor { after_lamport_ts: NOW, after_msg_id: [0xFF; 32] };
        let hostile_final = PrivateChannelSyncResponse {
            server_capped: false,
            next_cursor: Some(at_now.clone()),
            ..capped_response(CID)
        };
        // A walk whose carried-over count makes the end COMPLETE, and which
        // even FOLLOWED hostile cursors up to `now`.
        let mut s = SyncSession {
            in_chat: true,
            meta_pages: 1,
            accepted_total: 7,
            last_meta_cursor: Some(MetaCursor { tier: 1, ts: NOW, msg_id: [0xFF; 32] }),
            last_chat_cursor: Some(at_now),
            ..SyncSession::default()
        };
        let step = s.advance(&hostile_final, 0, 0);
        assert_eq!(step, NextStep::Finish { complete: true, in_sync: false });
        let row = resume_row_after_page(&s, &step, &hostile_final, &seed, &peer, NOW);
        assert_eq!(row.phase, None);
        assert_eq!(row.hw, Some(old.clone()), "responder cursors never move the mark");
        // Honest: one accepted chat and one accepted metadata envelope.
        let c = wallet();
        let mut s = SyncSession { in_chat: false, accepted_total: 7, ..SyncSession::default() };
        s.record_verified(true, &join(&c, T0 + 50));
        s.record_verified(true, &chat(&c, T0 + 99)); // not a metadata type: ignored
        s.record_verified(false, &chat(&c, T0 + 60));
        s.record_verified(false, &join(&c, T0 + 70)); // not a chat row: ignored
        s.record_verified(false, b"garbage");
        let honest_final = PrivateChannelSyncResponse { server_capped: false, ..capped_response(CID) };
        s.in_chat = true;
        s.meta_pages = 1;
        let step = s.advance(&honest_final, 1, 1);
        let row = resume_row_after_page(&s, &step, &honest_final, &seed, &peer, NOW);
        let hw = row.hw.unwrap();
        assert_eq!(hw.chat.map(|c| c.after_lamport_ts), Some(T0 + 60));
        assert_eq!(hw.meta.map(|c| (c.tier, c.ts)), Some((1, T0 + 50)));
        // A verified envelope inside the future drift window is clamped.
        let mut s = SyncSession { in_chat: true, meta_pages: 1, accepted_total: 1, ..SyncSession::default() };
        s.record_verified(false, &chat(&c, NOW + 1_000));
        let step = s.advance(&honest_final, 1, 1);
        let row = resume_row_after_page(&s, &step, &honest_final, &seed, &peer, NOW);
        assert_eq!(row.hw.unwrap().chat.map(|c| c.after_lamport_ts), Some(NOW));
        // An unfinished walk carries its verified positions, and a session
        // resumed from that row continues from them.
        let mut s = SyncSession { in_chat: true, ..SyncSession::default() };
        s.record_verified(false, &chat(&c, T0 + 80));
        let more = PrivateChannelSyncResponse {
            server_capped: false,
            has_more: true,
            next_cursor: Some(PrivateChannelSyncCursor { after_lamport_ts: T0 + 80, after_msg_id: [1; 32] }),
            ..capped_response(CID)
        };
        let step = s.advance(&more, 1, 1);
        let row = resume_row_after_page(&s, &step, &more, &seed, &peer, NOW);
        assert_eq!(row.walk_hw.as_ref().and_then(|w| w.chat.as_ref()).map(|c| c.after_lamport_ts), Some(T0 + 80));
        assert_eq!(row.hw, Some(old), "the mark itself moves only at a finish");
        let (start, _) = plan_resume(Some(&row), NOW, 72, 24, |p| *p == peer);
        let ResumeStart::Resume { session, .. } = start else { panic!("expected a continuation") };
        assert_eq!(session.verified_chat_hw.map(|c| c.after_lamport_ts), Some(T0 + 80));
    }

    /// Round-2 audit: a same-peer walk survives refusals while the peer's
    /// budget refills; only `MAX_RESUME_STALLS` CONSECUTIVE stalls abandon
    /// it, and any cursor progress — even over pages that admitted nothing
    /// new (ForwardOnly-skipped or duplicate rows) — resets the count.
    #[test]
    fn stalls_abandon_only_after_the_cap_and_verified_progress_resets_them() {
        let issuer = libp2p::PeerId::random();
        let on = |p: &libp2p::PeerId| *p == issuer;
        let mut row = ResumeRow { hw: Some(ResumeHighWater::default()), ..progress_row(&issuer) };
        for n in 1..MAX_RESUME_STALLS {
            row = resume_row_after_stall(&row, NOW);
            assert_eq!(row.stalls, n);
            assert!(row.phase.is_some() && row.chat_cursor.is_some(), "walk kept");
            assert_eq!(row.updated_at, NOW - HOUR, "a stall never refreshes the TTL");
            assert!(decode_resume_row(&serde_json::to_vec(&row).unwrap(), NOW).is_some());
            assert!(matches!(plan_resume(Some(&row), NOW, 72, 24, on).0, ResumeStart::Resume { .. }));
        }
        let abandoned = resume_row_after_stall(&row, NOW);
        assert_eq!((abandoned.phase, abandoned.stalls), (None, 0), "third stall → fanout");
        assert!(!matches!(plan_resume(Some(&abandoned), NOW, 72, 24, on).0, ResumeStart::Resume { .. }));

        // A resumed session over skipped rows: an empty page whose cursor
        // advances is progress — the count resets and the walk continues.
        let stalled = ResumeRow { stalls: MAX_RESUME_STALLS - 1, ..progress_row(&issuer) };
        let (start, seed) = plan_resume(Some(&stalled), NOW, 72, 24, on);
        let ResumeStart::Resume { mut session, .. } = start else { panic!("expected a continuation") };
        assert_eq!(seed.stalls, MAX_RESUME_STALLS - 1);
        let skipped = PrivateChannelSyncResponse {
            server_capped: false,
            has_more: true,
            next_cursor: Some(PrivateChannelSyncCursor { after_lamport_ts: T0 + 900, after_msg_id: [9; 32] }),
            ..capped_response(CID)
        };
        let step = session.advance(&skipped, 0, 0);
        assert!(matches!(step, NextStep::ChatPage(_)));
        let after = resume_row_after_page(&session, &step, &skipped, &seed, &issuer, NOW);
        assert_eq!(after.stalls, MAX_RESUME_STALLS - 1, "a zero-envelope cursor move is neutral");
        assert_eq!(resume_session_outcome(&session, &seed), SessionOutcome::Neutral);
        assert!(after.phase.is_some());
        // A page with one verified envelope is progress: the count resets.
        let mut verified = session.clone();
        verified.envelopes_seen = 1;
        verified.verified_dups = 1;
        assert_eq!(resume_session_outcome(&verified, &seed), SessionOutcome::Progress);
        let reset = resume_row_after_page(&verified, &step, &skipped, &seed, &issuer, NOW);
        assert_eq!(reset.stalls, 0);
        // Envelopes received but none verifiable: a stall.
        let mut junk = session.clone();
        junk.envelopes_seen = 3;
        assert_eq!(resume_session_outcome(&junk, &seed), SessionOutcome::Stall);
        // A page that does NOT move the cursor keeps the count.
        let (_, seed) = plan_resume(Some(&stalled), NOW, 72, 24, on);
        let unchanged = session_from_row(&stalled);
        let same = resume_row_after_page(&unchanged, &NextStep::Finish { complete: false, in_sync: false }, &skipped, &seed, &issuer, NOW);
        assert_eq!(same.stalls, MAX_RESUME_STALLS - 1);
    }

    /// Security round 2 W-A(b): zero-envelope cursor nudges (neutral for the
    /// stall count) cannot hold a walk with one peer beyond
    /// `MAX_SAME_PEER_SESSIONS`; after that it fans out from this node's own
    /// verified position, never the peer's cursor.
    #[test]
    fn same_peer_continuations_are_capped() {
        let issuer = libp2p::PeerId::random();
        let on = |p: &libp2p::PeerId| *p == issuer;
        let mut row = progress_row(&issuer);
        let mut ts = T0 + 500;
        for n in 1..=MAX_SAME_PEER_SESSIONS {
            let (start, seed) = plan_resume(Some(&row), NOW, 72, 24, on);
            let ResumeStart::Resume { mut session, .. } = start else { panic!("session {n}: expected a continuation") };
            assert_eq!(seed.same_peer_sessions, n);
            ts += 1;
            let nudge = PrivateChannelSyncResponse {
                server_capped: false,
                has_more: true,
                next_cursor: Some(PrivateChannelSyncCursor { after_lamport_ts: ts, after_msg_id: [0xEE; 32] }),
                ..capped_response(CID)
            };
            let step = session.advance(&nudge, 0, 0);
            row = resume_row_after_page(&session, &step, &nudge, &seed, &issuer, NOW);
            assert_eq!(row.stalls, 0, "neutral");
            assert_eq!(row.same_peer_sessions, n);
        }
        let (start, seed) = plan_resume(Some(&row), NOW, 72, 24, on);
        let ResumeStart::CatchUp { session } = start else { panic!("expected the fanout fallback") };
        assert_eq!(session.request_cursors(), (None, None, true), "not the peer's nudged cursor");
        assert_eq!(seed.same_peer_sessions, 0);
        // The fanout session's rows reset the counter.
        let page = PrivateChannelSyncResponse { server_capped: false, has_more: true, ..capped_response(CID) };
        let mut s = session.clone();
        let step = s.advance(&page, 0, 0);
        assert_eq!(resume_row_after_page(&s, &step, &page, &seed, &libp2p::PeerId::random(), NOW).same_peer_sessions, 0);
    }

    /// Security round 2 W-B: a catch-up or fanout continuation becomes a
    /// FRESH walk once the last fresh walk started more than the TTL ago
    /// (or is unknown); a fresh start records `fresh_walk_at`, catch-ups
    /// and resumes carry it unchanged.
    #[test]
    fn a_stale_fresh_walk_forces_a_full_re_walk() {
        let issuer = libp2p::PeerId::random();
        let hw = ResumeHighWater {
            meta: None,
            chat: Some(PrivateChannelSyncCursor { after_lamport_ts: T0 + 100 * HOUR, after_msg_id: [1; 32] }),
        };
        let done = |fresh_walk_at| ResumeRow { phase: None, hw: Some(hw.clone()), fresh_walk_at, ..progress_row(&issuer) };
        let off = |_: &libp2p::PeerId| false;
        assert!(matches!(plan_resume(Some(&done(NOW - HOUR)), NOW, 72, 24, off).0, ResumeStart::CatchUp { .. }));
        let (start, seed) = plan_resume(Some(&done(NOW - 73 * HOUR)), NOW, 72, 24, off);
        assert_eq!(start, ResumeStart::Fresh, "last fresh walk older than the TTL");
        assert_eq!(seed.fresh_walk_at, NOW, "a fresh start records its time");
        assert_eq!(plan_resume(Some(&done(0)), NOW, 72, 24, off).0, ResumeStart::Fresh, "unknown → fresh");
        // An UNFINISHED walk older than the TTL (but recently updated) is
        // never reset: it continues by fanout from its own verified position.
        let mine = PrivateChannelSyncCursor { after_lamport_ts: T0 + 400, after_msg_id: [4; 32] };
        let long = ResumeRow {
            fresh_walk_at: NOW - 100 * HOUR,
            walk_hw: Some(ResumeHighWater { meta: None, chat: Some(mine.clone()) }),
            ..progress_row(&issuer)
        };
        let (start, seed) = plan_resume(Some(&long), NOW, 72, 24, off);
        let ResumeStart::CatchUp { mut session } = start else { panic!("expected the fanout continuation") };
        assert_eq!(session.request_cursors(), (Some(mine), None, true));
        // ... and completes: its final page finishes the walk naturally, and
        // only then does the stale fresh start force the next walk fresh.
        let last = PrivateChannelSyncResponse { server_capped: false, ..capped_response(CID) };
        let step = session.advance(&last, 0, 0);
        assert_eq!(step, NextStep::Finish { complete: true, in_sync: false }, "the walk's carried count completes it");
        let done_row = resume_row_after_page(&session, &step, &last, &seed, &issuer, NOW);
        assert_eq!(done_row.phase, None);
        assert_eq!(plan_resume(Some(&done_row), NOW, 72, 24, off).0, ResumeStart::Fresh, "now the TTL applies");
        // A catch-up carries the original fresh start.
        let (_, seed) = plan_resume(Some(&done(NOW - HOUR)), NOW, 72, 24, off);
        assert_eq!(seed.fresh_walk_at, NOW - HOUR);
        let page = PrivateChannelSyncResponse { server_capped: false, ..capped_response(CID) };
        let s = SyncSession { in_chat: true, meta_pages: 1, ..SyncSession::default() };
        let written = resume_row_after_page(&s, &NextStep::Finish { complete: false, in_sync: false }, &page, &seed, &issuer, NOW);
        assert_eq!(written.fresh_walk_at, NOW - HOUR, "not refreshed by a catch-up");
    }

    /// Round 4 W3: a ForwardOnly member who joined after a long pre-join
    /// stretch (rows the responder only skips for it) completes within one
    /// budget when its chat phase starts at its own join floor; without the
    /// floor the same budget is spent skipping and the walk does not end.
    #[test]
    fn a_forward_only_member_after_a_long_pre_join_stretch_completes() {
        let (resp, rs, _d1) = node();
        let (reqr, qs, _d2) = node();
        let c = wallet();
        let j = wallet();
        for s in [&rs, &qs] {
            setup_channel(s, &c.addr);
            let mut meta: serde_json::Value =
                serde_json::from_slice(&s.get_cf(schema::cf::CHANNELS, &CID.to_be_bytes()).unwrap().unwrap()).unwrap();
            meta["history_visibility"] = serde_json::json!(0); // ForwardOnly
            s.put_cf(schema::cf::CHANNELS, &CID.to_be_bytes(), &serde_json::to_vec(&meta).unwrap()).unwrap();
        }
        for i in 0..2_000u64 {
            feed(&resp, &chat(&c, T0 + i));
        }
        let joined = T0 + 10_000;
        rs.add_channel_member(CID, &j.addr, joined, "member").unwrap();
        qs.add_channel_member(CID, &j.addr, joined, "member").unwrap();
        for i in 0..20u64 {
            feed(&resp, &chat(&c, joined + 1_000 + i));
        }
        let peer = libp2p::PeerId::random();
        // Control: no floor — the budget is spent skipping pre-join rows.
        {
            let (_r2, qs2, _d3) = node();
            setup_channel(&qs2, &c.addr);
            let reqr2 = {
                let identity = crate::storage::identity::IdentityResolver::new(qs2.clone());
                MessageRouter::new(
                    qs2.clone(), identity, None, "testnet".into(), usize::MAX,
                    std::sync::Arc::new(crate::metrics::counters::NetworkCounters::new()),
                    crate::config::RateLimitsConfig::default(),
                )
                .with_channel_verify_config(crate::config::ChannelVerifyConfig {
                    private_join_proof_activation_ms: u64::MAX / 2,
                    ..Default::default()
                })
            };
            let mut row = None;
            let mut budget = 450;
            let run = resume_session(&rs, &reqr2, &qs2, &j.addr, peer, true, &mut row, &mut budget, 24);
            assert_eq!(run.last, None, "without the floor one budget does not get past the pre-join stretch");
        }
        let floor = PrivateChannelSyncCursor { after_lamport_ts: joined - 1_000, after_msg_id: [0; 32] };
        let mut row = None;
        let mut budget = 450;
        let run = resume_session_floored(&rs, &reqr, &qs, &j.addr, peer, true, &mut row, &mut budget, 24, Some(floor.clone()));
        assert_eq!(run.first_chat_cursor, Some(Some(floor)), "chat starts at the floor");
        assert_eq!(run.last, Some(NextStep::Finish { complete: true, in_sync: false }));
        assert_eq!(rows(&qs, schema::cf::CHANNEL_MSGS).len(), 20, "every post-join row arrived");
        // The floor never moved the verified marks beyond what was stored.
        let hw = decoded(&row).hw.unwrap();
        assert_eq!(hw.chat.map(|c| c.after_lamport_ts), Some(joined + 1_000 + 19));
    }

    #[test]
    fn the_chat_floor_only_raises_the_request_cursor() {
        let low = PrivateChannelSyncCursor { after_lamport_ts: T0 + 5, after_msg_id: [0; 32] };
        let high = PrivateChannelSyncCursor { after_lamport_ts: T0 + 50, after_msg_id: [0; 32] };
        let mut s = SyncSession::default();
        apply_chat_floor(&mut s, low.clone());
        assert_eq!(s.last_chat_cursor, Some(low.clone()));
        apply_chat_floor(&mut s, high.clone());
        assert_eq!(s.last_chat_cursor, Some(high.clone()));
        apply_chat_floor(&mut s, low);
        assert_eq!(s.last_chat_cursor, Some(high), "never lowered");
        assert_eq!((s.verified_chat_hw, s.verified_meta_hw), (None, None), "no verified mark from a floor");
    }

    /// Audit S2: abandoning a stalled same-peer walk clears its position
    /// (the next trigger fans out) but keeps the mark and the session count.
    #[test]
    fn abandoning_a_walk_keeps_the_mark_and_falls_back_to_fanout() {
        let issuer = libp2p::PeerId::random();
        let hw = ResumeHighWater {
            meta: None,
            chat: Some(PrivateChannelSyncCursor { after_lamport_ts: T0 + 100 * HOUR, after_msg_id: [1; 32] }),
        };
        let row = ResumeRow { hw: Some(hw.clone()), ..progress_row(&issuer) };
        let abandoned = resume_row_abandon_walk(&row, NOW);
        assert_eq!(abandoned.phase, None);
        assert_eq!((abandoned.meta_cursor.clone(), abandoned.chat_cursor.clone()), (None, None));
        assert_eq!(abandoned.accepted_total, 0);
        assert_eq!(abandoned.hw, Some(hw));
        assert_eq!(abandoned.sessions, row.sessions);
        assert!(decode_resume_row(&serde_json::to_vec(&abandoned).unwrap(), NOW).is_some());
        // Even with the issuer connected, the next session is a catch-up
        // (fanout), never another single request to it.
        let (start, _) = plan_resume(Some(&abandoned), NOW, 72, 24, |p| *p == issuer);
        assert!(matches!(start, ResumeStart::CatchUp { .. }));
        // No mark: a fresh walk.
        let bare = resume_row_abandon_walk(&progress_row(&issuer), NOW);
        assert_eq!(plan_resume(Some(&bare), NOW, 72, 24, |p| *p == issuer).0, ResumeStart::Fresh);
        // A row without an unfinished walk is left as it is.
        assert_eq!(resume_row_abandon_walk(&abandoned, NOW + 5), abandoned);
    }
}

#[cfg(test)]
mod device_claim_tests {
    //! Device-signed pchansync claims (l2-node 0.142.0): the pure verifier,
    //! the storage-backed delegation-proof lookup and client-claim
    //! resolution, and the responder-side revocation check.
    use super::*;
    use crate::messages::envelope::{Envelope, PROTOCOL_VERSION};
    use crate::messages::types::{DelegationPermissions, DeviceDelegationPayload, MessageType};
    use ed25519_dalek::SigningKey;
    use tempfile::TempDir;

    const NET: &str = "testnet";

    struct K {
        sk: SigningKey,
        addr: String,
    }

    fn wallet(seed: u8) -> K {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let addr = crate::crypto::pubkey_to_address(&sk.verifying_key()).unwrap();
        K { sk, addr }
    }

    fn device(seed: u8) -> K {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let addr = crate::crypto::device_pubkey_to_address(&sk.verifying_key()).unwrap();
        K { sk, addr }
    }

    fn hex_pub(k: &K) -> String {
        hex::encode(k.sk.verifying_key().to_bytes())
    }

    fn now() -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
    }

    fn node_id() -> String {
        crate::crypto::compute_node_id(&SigningKey::from_bytes(&[200u8; 32]).verifying_key())
    }

    fn storage() -> (TempDir, Storage) {
        let dir = TempDir::new().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        (dir, s)
    }

    fn device_sig(dev: &K, w: &K, node: &str, ts: u64) -> Vec<u8> {
        let msg = build_device_auth_claim(NET, node, &w.addr, &hex_pub(dev), ts);
        signing::sign_klever_message(&dev.sk, msg.as_bytes()).to_bytes().to_vec()
    }

    fn proof(dev: &K, signer: &K, wallet: &K, dts: u64) -> DeviceAuthProof {
        let msg = device_delegation_claim_string(NET, &hex_pub(dev), &wallet.addr, dts);
        DeviceAuthProof {
            device_pubkey: dev.sk.verifying_key().to_bytes().to_vec(),
            delegation_timestamp: dts,
            delegation_signature: signing::sign_klever_message(&signer.sk, msg.as_bytes()).to_bytes().to_vec(),
        }
    }

    /// Store a genuine dual-signed DeviceDelegation envelope the way the
    /// router does (MESSAGES + IDENTITY_ENVELOPES).
    fn store_delegation(s: &Storage, w: &K, dev: &K, ts: u64) {
        let claim = device_delegation_claim_string(NET, &hex_pub(dev), &w.addr, ts);
        let payload = rmp_serde::to_vec_named(&DeviceDelegationPayload {
            device_pub_key: hex_pub(dev),
            permissions: DelegationPermissions {
                can_send_messages: true,
                can_create_channels: true,
                can_update_profile: true,
            },
            expires_at: None,
            device_signature: hex::encode(signing::sign_klever_message(&dev.sk, claim.as_bytes()).to_bytes()),
        })
        .unwrap();
        let msg_id = crate::crypto::compute_msg_id(NET, &w.sk.verifying_key().to_bytes(), &payload, ts);
        let env = Envelope {
            version: PROTOCOL_VERSION,
            msg_type: MessageType::DeviceDelegation,
            msg_id,
            author: w.addr.clone(),
            timestamp: ts,
            lamport_ts: 0,
            payload,
            signature: signing::sign_klever_message(&w.sk, claim.as_bytes()).to_bytes().to_vec(),
            relay_path: vec![],
            sig_alg: None,
            signer_pk: None,
        };
        s.store_message(&msg_id, &rmp_serde::to_vec_named(&env).unwrap()).unwrap();
        s.put_cf(
            schema::cf::IDENTITY_ENVELOPES,
            &schema::encode_identity_envelope_key(&w.addr, MessageType::DeviceDelegation as u8, ts, &msg_id),
            &[],
        )
        .unwrap();
    }

    #[test]
    fn device_claim_verifies_and_every_binding_is_enforced() {
        let (w, d, x) = (wallet(1), device(2), wallet(3));
        let node = node_id();
        let ts = now();
        let good = WalletAuthClaim {
            timestamp: ts,
            signature: device_sig(&d, &w, &node, ts),
            device: Some(proof(&d, &w, &w, ts - 10_000)),
        };
        assert!(verify_wallet_claim(&good, NET, &node, &w.addr, ts));
        // Bound to the node.
        assert!(!verify_wallet_claim(&good, NET, "otherNode", &w.addr, ts));
        // Bound to the network.
        assert!(!verify_wallet_claim(&good, "mainnet", &node, &w.addr, ts));
        // Bound to the wallet.
        assert!(!verify_wallet_claim(&good, NET, &node, &x.addr, ts));
        // Fresh only.
        assert!(!verify_wallet_claim(&good, NET, &node, &w.addr, ts + 301_000));
        // A delegation dated beyond the drift window would outlast every
        // revoke (`device_claim_unrevoked`), so it is refused; at the edge
        // of the window it is still accepted.
        let edge = WalletAuthClaim { device: Some(proof(&d, &w, &w, ts + MAX_TIMESTAMP_DRIFT_MS)), ..good.clone() };
        assert!(verify_wallet_claim(&edge, NET, &node, &w.addr, ts));
        let future = WalletAuthClaim { device: Some(proof(&d, &w, &w, ts + MAX_TIMESTAMP_DRIFT_MS + 1)), ..good.clone() };
        assert!(!verify_wallet_claim(&future, NET, &node, &w.addr, ts));
        // Delegation signed by someone else (forged).
        let forged = WalletAuthClaim { device: Some(proof(&d, &x, &w, ts - 10_000)), ..good.clone() };
        assert!(!verify_wallet_claim(&forged, NET, &node, &w.addr, ts));
        // Another device's key in the proof.
        let swapped = WalletAuthClaim { device: Some(proof(&device(9), &w, &w, ts - 10_000)), ..good.clone() };
        assert!(!verify_wallet_claim(&swapped, NET, &node, &w.addr, ts));
        // A device signature is not a wallet-direct claim, and vice versa.
        let as_direct = WalletAuthClaim { device: None, ..good.clone() };
        assert!(!verify_wallet_claim(&as_direct, NET, &node, &w.addr, ts));
        let wmsg = build_wallet_auth_claim(NET, &node, &w.addr, ts);
        let wsig = signing::sign_klever_message(&w.sk, wmsg.as_bytes()).to_bytes().to_vec();
        let direct_with_device = WalletAuthClaim { signature: wsig, ..good.clone() };
        assert!(!verify_wallet_claim(&direct_with_device, NET, &node, &w.addr, ts));
        // Malformed lengths.
        let mut short = good.clone();
        short.device.as_mut().unwrap().device_pubkey.truncate(31);
        assert!(!verify_wallet_claim(&short, NET, &node, &w.addr, ts));
        // The wallet "delegating" to itself is refused.
        let selfdel = WalletAuthClaim {
            timestamp: ts,
            signature: {
                let msg = build_device_auth_claim(NET, &node, &w.addr, &hex_pub(&w), ts);
                signing::sign_klever_message(&w.sk, msg.as_bytes()).to_bytes().to_vec()
            },
            device: Some(proof(&w, &w, &w, ts)),
        };
        assert!(!verify_wallet_claim(&selfdel, NET, &node, &w.addr, ts));
    }

    #[test]
    fn old_shape_claims_decode_with_no_device() {
        #[derive(serde::Serialize)]
        struct Old {
            timestamp: u64,
            signature: Vec<u8>,
        }
        let bytes = serde_json::to_vec(&Old { timestamp: 5, signature: vec![1; 64] }).unwrap();
        let c: WalletAuthClaim = serde_json::from_slice(&bytes).unwrap();
        assert!(c.device.is_none());
    }

    #[test]
    fn resolve_client_claim_wallet_direct_and_device_forms() {
        let (_dir, s) = storage();
        let (w, d) = (wallet(11), device(12));
        let node = node_id();
        let ts = now();
        // Wallet-direct.
        let wmsg = build_wallet_auth_claim(NET, &node, &w.addr, ts);
        let wsig = signing::sign_klever_message(&w.sk, wmsg.as_bytes()).to_bytes().to_vec();
        assert!(matches!(
            resolve_client_claim(&s, NET, &node, &w.addr, &w.addr, ts, wsig, ts),
            ClientClaimOutcome::Verified(WalletAuthClaim { device: None, .. })
        ));
        // Device-signed without any stored delegation → NoDelegationProof.
        let dsig = device_sig(&d, &w, &node, ts);
        assert_eq!(
            resolve_client_claim(&s, NET, &node, &w.addr, &d.addr, ts, dsig.clone(), ts),
            ClientClaimOutcome::NoDelegationProof
        );
        // A device signature over the wrong node → Invalid (cheap reject).
        let bad = device_sig(&d, &w, "otherNode", ts);
        assert_eq!(
            resolve_client_claim(&s, NET, &node, &w.addr, &d.addr, ts, bad, ts),
            ClientClaimOutcome::Invalid
        );
        // With a stored dual-signed delegation → Verified with the proof.
        store_delegation(&s, &w, &d, ts - 60_000);
        match resolve_client_claim(&s, NET, &node, &w.addr, &d.addr, ts, dsig.clone(), ts) {
            ClientClaimOutcome::Verified(c) => {
                let p = c.device.as_ref().expect("device proof attached");
                assert_eq!(p.delegation_timestamp, ts - 60_000);
                assert!(device_claim_unrevoked(&s, &w.addr, Some(&c)));
            }
            other => panic!("expected Verified, got {other:?}"),
        }
        // Revoked at/after the delegation → no proof any more.
        s.put_cf(schema::cf::DEVICE_REVOCATIONS, d.addr.as_bytes(), &(ts - 60_000).to_be_bytes()).unwrap();
        assert_eq!(
            resolve_client_claim(&s, NET, &node, &w.addr, &d.addr, ts, dsig, ts),
            ClientClaimOutcome::NoDelegationProof
        );
    }

    #[test]
    fn registration_rows_count_only_with_a_wallet_signature() {
        let (_dir, s) = storage();
        let (w, d) = (wallet(21), device(22));
        let ts = now();
        let claim = device_delegation_claim_string(NET, &hex_pub(&d), &w.addr, ts);
        // K5 fallback: the DEVICE signed the claim — not a wallet proof.
        let mut row = crate::storage::rocks::DeviceClaim {
            device_address: d.addr.clone(),
            wallet_address: w.addr.clone(),
            device_pubkey_hex: hex_pub(&d),
            wallet_signature: hex::encode(signing::sign_klever_message(&d.sk, claim.as_bytes()).to_bytes()),
            registered_at: ts,
        };
        s.register_device(&row).unwrap();
        assert!(lookup_device_delegation_proof(&s, NET, &d.addr, &w.addr).is_none());
        // Gossip-applied rows carry an empty signature.
        row.wallet_signature = String::new();
        s.register_device(&row).unwrap();
        assert!(lookup_device_delegation_proof(&s, NET, &d.addr, &w.addr).is_none());
        // A genuine wallet-signed registration counts.
        row.wallet_signature = hex::encode(signing::sign_klever_message(&w.sk, claim.as_bytes()).to_bytes());
        s.register_device(&row).unwrap();
        let p = lookup_device_delegation_proof(&s, NET, &d.addr, &w.addr).expect("wallet-signed row");
        assert_eq!(p.delegation_timestamp, ts);
        // Never for a wallet address or for another wallet.
        assert!(lookup_device_delegation_proof(&s, NET, &w.addr, &w.addr).is_none());
        assert!(lookup_device_delegation_proof(&s, NET, &d.addr, &wallet(23).addr).is_none());
    }

    #[test]
    fn freshest_claim_keeps_the_newer() {
        let c = |ts| WalletAuthClaim { timestamp: ts, signature: vec![0; 64], device: None };
        assert_eq!(freshest_claim(Some(c(1)), Some(c(2))).unwrap().timestamp, 2);
        assert_eq!(freshest_claim(Some(c(3)), Some(c(2))).unwrap().timestamp, 3);
        assert_eq!(freshest_claim(None, Some(c(2))).unwrap().timestamp, 2);
        assert!(freshest_claim(None, None).is_none());
    }

    #[test]
    fn responder_revocation_boundary() {
        let (_dir, s) = storage();
        let (w, d) = (wallet(31), device(32));
        let dts = 1_000_000u64;
        let claim = WalletAuthClaim { timestamp: dts, signature: vec![0; 64], device: Some(proof(&d, &w, &w, dts)) };
        assert!(device_claim_unrevoked(&s, &w.addr, Some(&claim)), "no tombstone");
        assert!(device_claim_unrevoked(&s, &w.addr, None), "no claim");
        let direct = WalletAuthClaim { device: None, ..claim.clone() };
        let tomb = |at: u64| s.put_cf(schema::cf::DEVICE_REVOCATIONS, d.addr.as_bytes(), &at.to_be_bytes()).unwrap();
        tomb(dts - 1);
        assert!(device_claim_unrevoked(&s, &w.addr, Some(&claim)), "revoked before the delegation (re-delegated)");
        tomb(dts);
        assert!(!device_claim_unrevoked(&s, &w.addr, Some(&claim)), "revoked AT the delegation ts");
        tomb(dts + 1);
        assert!(!device_claim_unrevoked(&s, &w.addr, Some(&claim)), "revoked after the delegation");
        assert!(device_claim_unrevoked(&s, &w.addr, Some(&direct)), "wallet-direct claims are unaffected");
    }

    #[test]
    fn pop_delegations_require_both_signatures() {
        let (_dir, s) = storage();
        let (w, d, x) = (wallet(41), device(42), wallet(43));
        let ts = now();
        let store = |wallet_signer: &SigningKey, device_signer: &SigningKey, at: u64| {
            let claim = device_delegation_claim_string(NET, &hex_pub(&d), &w.addr, at);
            let payload = rmp_serde::to_vec_named(&DeviceDelegationPayload {
                device_pub_key: hex_pub(&d),
                permissions: DelegationPermissions {
                    can_send_messages: true,
                    can_create_channels: true,
                    can_update_profile: true,
                },
                expires_at: None,
                device_signature: hex::encode(signing::sign_klever_message(device_signer, claim.as_bytes()).to_bytes()),
            })
            .unwrap();
            let msg_id = crate::crypto::compute_msg_id(NET, &w.sk.verifying_key().to_bytes(), &payload, at);
            let env = Envelope {
                version: PROTOCOL_VERSION,
                msg_type: MessageType::DeviceDelegation,
                msg_id,
                author: w.addr.clone(),
                timestamp: at,
                lamport_ts: 0,
                payload,
                signature: signing::sign_klever_message(wallet_signer, claim.as_bytes()).to_bytes().to_vec(),
                relay_path: vec![],
                sig_alg: None,
                signer_pk: None,
            };
            s.store_message(&msg_id, &rmp_serde::to_vec_named(&env).unwrap()).unwrap();
            s.put_cf(
                schema::cf::IDENTITY_ENVELOPES,
                &schema::encode_identity_envelope_key(&w.addr, MessageType::DeviceDelegation as u8, at, &msg_id),
                &[],
            )
            .unwrap();
        };
        // Bad DEVICE signature (signed by another key) → excluded.
        store(&w.sk, &x.sk, ts - 3);
        // Bad WALLET signature → excluded.
        store(&x.sk, &d.sk, ts - 2);
        assert!(lookup_pop_delegations(&s, NET, &d.addr, &w.addr).is_empty());
        assert!(lookup_device_delegation_proof(&s, NET, &d.addr, &w.addr).is_none());
        assert!(has_stored_delegation_envelope(&s, &w.addr, &hex_pub(&d)), "existence only, for the purge");
        // Control: both genuine → included.
        store(&w.sk, &d.sk, ts - 1);
        let got = lookup_pop_delegations(&s, NET, &d.addr, &w.addr);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].timestamp, ts - 1);
    }

    #[test]
    fn resolve_client_claim_final_recheck_rejects_a_self_delegation() {
        // The device key IS the wallet key (ogd1 form of the same key): its
        // own signature and a "delegation" both verify individually and the
        // proof lookup succeeds, but the final `verify_wallet_claim` re-check
        // refuses a wallet delegating to itself.
        let (_dir, s) = storage();
        let w = wallet(51);
        let d = K {
            sk: SigningKey::from_bytes(&[51; 32]),
            addr: crate::crypto::device_pubkey_to_address(&w.sk.verifying_key()).unwrap(),
        };
        let node = node_id();
        let ts = now();
        let claim = device_delegation_claim_string(NET, &hex_pub(&d), &w.addr, ts - 1_000);
        s.register_device(&crate::storage::rocks::DeviceClaim {
            device_address: d.addr.clone(),
            wallet_address: w.addr.clone(),
            device_pubkey_hex: hex_pub(&d),
            wallet_signature: hex::encode(signing::sign_klever_message(&w.sk, claim.as_bytes()).to_bytes()),
            registered_at: ts - 1_000,
        })
        .unwrap();
        assert!(lookup_device_delegation_proof(&s, NET, &d.addr, &w.addr).is_some(), "lookup alone accepts");
        let sig = device_sig(&d, &w, &node, ts);
        assert_eq!(
            resolve_client_claim(&s, NET, &node, &w.addr, &d.addr, ts, sig, ts),
            ClientClaimOutcome::Invalid
        );
    }
}
