//! Top-level node orchestration.
//!
//! Manages the lifecycle of all node components: storage, networking,
//! chain scanner, IPFS client, API server, and notification engine.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{Context, Result};
use ed25519_dalek::SigningKey;
use secrecy::ExposeSecret;
use tracing::{debug, error, info, warn};

use crate::config::Config;
use crate::crypto;
use crate::storage::rocks::Storage;
use crate::storage::schema::state_keys;

/// Notification retention reaper (audit final pre-mainnet W31): max rows
/// actually DELETED per sweep. Mirrors the DM retention reaper's (W11)
/// `DM_REAP_BATCH_LIMIT`.
const NOTIFICATION_REAP_BATCH_LIMIT: usize = 2_000;
/// Notification retention reaper: max rows FETCHED/examined per sweep —
/// bounds wall-clock cost even when a sweep's batch is dominated by rows
/// that aren't expired yet. Mirrors `DM_REAP_MAX_ROWS_EXAMINED`.
const NOTIFICATION_REAP_MAX_ROWS_EXAMINED: usize = 20_000;

/// Device-enc-key tombstone reaper (audit final pre-mainnet W15): max rows
/// actually DELETED per sweep. Same magnitude as the notification reaper —
/// this CF is expected to grow far more slowly (rare, rate-limited event),
/// so the cap is a wall-clock/backlog-drain safety net, not a routinely-hit
/// limit.
const DEVICE_ENC_REAP_BATCH_LIMIT: usize = 2_000;
/// Device-enc-key tombstone reaper: max rows FETCHED/examined per sweep.
const DEVICE_ENC_REAP_MAX_ROWS_EXAMINED: usize = 20_000;

/// Pure planning step for the notification retention reaper (audit final
/// pre-mainnet W31): given a batch of `NOTIFICATIONS` rows (keyed
/// `address(variable, ≤70 bytes) ++ 0xFF ++ !timestamp_be(8) ++
/// notification_id(32)`) and a cutoff, returns the keys to delete
/// (capped at `batch_limit`) and the next cursor to resume from (`None`
/// means the batch was empty — wrap to the start of the CF). No I/O —
/// factored out purely so the cutoff/key-parsing logic is unit-testable
/// without a live `Storage` (same workaround shape as the W11 DM reaper's
/// `plan_dm_msg_shaped_reap`/`plan_dm_conversations_reap`).
///
/// The address prefix is variable-width — `target_address` comes from
/// `NotificationEngine::deliver`, a delegation-resolved klv1 wallet
/// address (`encode_notification_key`, schema.rs), not attacker-supplied
/// raw text, but its exact length still isn't fixed the way a hash is —
/// so, consistent with the W11 lesson, the address length is derived
/// from the END of the key (`key.len() - 41`, the trailing
/// `0xFF(1)+!timestamp(8)+notification_id(32)` is always fixed-width),
/// never a hardcoded start offset.
fn plan_notification_reap(
    rows: &[(Vec<u8>, Vec<u8>)],
    cutoff_ms: u64,
    batch_limit: usize,
) -> (Vec<Vec<u8>>, Option<Vec<u8>>) {
    if rows.is_empty() {
        return (Vec::new(), None);
    }
    let mut to_delete = Vec::new();
    let mut last_key: &[u8] = &rows[0].0;
    for (key, _) in rows {
        // See the W11 lesson (feedback_backend_rust_patterns): only
        // advance `last_key` for rows actually examined this iteration —
        // advancing it before the batch-limit check would let the cursor
        // skip past a row whose expiry was never evaluated.
        if to_delete.len() >= batch_limit {
            break;
        }
        last_key = key;
        if key.len() <= 41 {
            continue; // defensive — malformed key
        }
        let suffix_start = key.len() - 41;
        let neg_ts =
            u64::from_be_bytes(key[suffix_start + 1..suffix_start + 9].try_into().unwrap());
        let ts = !neg_ts; // key stores the bitwise complement of the timestamp
        if ts >= cutoff_ms {
            continue; // not expired yet
        }
        to_delete.push(key.clone());
    }
    let mut next_cursor = last_key.to_vec();
    next_cursor.push(0); // sorts immediately after `last_key` itself
    (to_delete, Some(next_cursor))
}

/// Notification retention reaper (audit final pre-mainnet W31, l2-node
/// 0.104.0+): sweeps `NOTIFICATIONS` for rows older than
/// `[notifications] retention_days`, deleting them. Before this,
/// nothing ever enforced the "30-day TTL" the schema comment has long
/// documented as policy (the old per-address `cleanup_old_notifications`
/// helper had zero callers and was removed in 0.145.0).
///
/// Batch-capped (mirrors the DM retention reaper, W11) with a persisted
/// cursor so a large post-upgrade backlog drains incrementally across
/// ticks instead of blocking. `retention_days == 0` means "unlimited" —
/// disables the sweep, matching the `[dm]` config's identical semantic.
/// A free function (not a `Node` method) so it can be called from a
/// spawned task holding only a cloned `Storage`, not a borrow of `Node`.
fn reap_expired_notifications(storage: &Storage, retention_days: u64) {
    if retention_days == 0 {
        return;
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let cutoff_ms = now_ms.saturating_sub(retention_days.saturating_mul(24 * 3600 * 1000));
    let cursor = storage
        .get_cf(
            crate::storage::schema::cf::NODE_STATE,
            state_keys::NOTIFICATION_REAP_CURSOR,
        )
        .ok()
        .flatten()
        .unwrap_or_default();
    let rows = match storage.iter_cf_from(
        crate::storage::schema::cf::NOTIFICATIONS,
        &cursor,
        &[],
        NOTIFICATION_REAP_MAX_ROWS_EXAMINED,
    ) {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, "reap_expired_notifications: scan failed");
            return;
        }
    };
    let (to_delete, next_cursor) =
        plan_notification_reap(&rows, cutoff_ms, NOTIFICATION_REAP_BATCH_LIMIT);
    for key in &to_delete {
        let _ = storage.delete_cf(crate::storage::schema::cf::NOTIFICATIONS, key);
    }
    match next_cursor {
        Some(nc) => {
            let _ = storage.put_cf(
                crate::storage::schema::cf::NODE_STATE,
                state_keys::NOTIFICATION_REAP_CURSOR,
                &nc,
            );
        }
        None => {
            let _ = storage.delete_cf(
                crate::storage::schema::cf::NODE_STATE,
                state_keys::NOTIFICATION_REAP_CURSOR,
            );
        }
    }
}

/// Rows examined per page by `purge_unauthorized_device_registrations`.
const DEVICE_PURGE_PAGE: usize = 5_000;

/// Every claim string a `/devices/register` signature may have been made
/// over, across protocol history: the current network-bound form
/// (`ogmara-device-claim:{network}:{hex}:{wallet}:{ts}`, 0.86.0+) and the
/// older form without `{network}`, each with the lowercase hex (0.52.1+),
/// the ALL-UPPERCASE hex, and the hex exactly as stored. Before 0.52.1 the
/// node verified the claim over the client's original-case hex but STORED
/// it lowercased, so the original case is lost: uppercase covers clients
/// that sent uppercase; a MIXED-case original cannot be reconstructed —
/// such rows verify neither way and are kept (and counted) by the purge.
fn historical_device_claim_strings(network: &str, hex: &str, wallet: &str, ts: u64) -> Vec<String> {
    let mut hexes = vec![hex.to_ascii_lowercase(), hex.to_ascii_uppercase()];
    if !hexes.iter().any(|h| h == hex) {
        hexes.push(hex.to_string());
    }
    let mut out = Vec::with_capacity(hexes.len() * 2);
    for h in &hexes {
        out.push(format!("ogmara-device-claim:{network}:{h}:{wallet}:{ts}"));
        out.push(format!("ogmara-device-claim:{h}:{wallet}:{ts}"));
    }
    out
}

/// One-time migration (l2-node 0.142.0, B1): purge device→wallet mappings
/// that only the removed K5 fallback of `POST /devices/register` could have
/// created. That fallback accepted a claim signed by the DEVICE itself, so
/// any fresh key could map itself to any wallet and then authenticate as it.
///
/// Deliberately NARROW (round-2 B1-R2-1): a row is purged ONLY when its
/// stored `wallet_signature` POSITIVELY verifies as the DEVICE key signing
/// its own claim — in any historical claim format
/// (`historical_device_claim_strings`) — AND it does not also verify as the
/// wallet in any format, AND the device has no unrevoked stored
/// `DeviceDelegation` (0x31) envelope from the wallet and no active full
/// on-chain delegation. (Until 0.158.0 any on-chain row kept it, even a
/// limited or revoked one; the purge runs once more for those. A row kept for
/// such a delegation loses its signature and any later time.) A row that verifies neither way
/// (an unknown/older format) is KEPT: a purge must never delete a mapping
/// it cannot prove came from the fallback. Rows with an empty signature
/// (gossip/chain) and non-`DeviceClaim` (JSON chain) rows are left alone.
///
/// The reverse row is deleted by the key actually iterated; the forward
/// `DEVICE_WALLET_MAP` entry only while it still points at that wallet.
/// Runs in `Node::init` after the `IDENTITY_ENVELOPES` backfill and before
/// any `IdentityResolver` (and its cache) exists. Returns the number of
/// purged rows and sets the sentinel once the whole CF was walked.
pub(crate) fn purge_unauthorized_device_registrations(storage: &Storage, network: &str) -> Result<usize> {
    use crate::storage::link_evidence::WalletLinkEvidence;
    use crate::storage::rocks::DeviceClaim;
    use crate::storage::schema::cf;
    let verifies = |vk: &ed25519_dalek::VerifyingKey, sig: &ed25519_dalek::Signature, msgs: &[String]| {
        msgs.iter().any(|m| crypto::signing::verify_klever_message(vk, m.as_bytes(), sig).is_ok())
    };
    let mut purge: Vec<(Vec<u8>, DeviceClaim, Option<u64>)> = Vec::new();
    let mut evidence: Option<WalletLinkEvidence> = None;
    // Rows whose signature verifies NEITHER as the device nor as the
    // wallet in any known format (e.g. a pre-0.52.1 mixed-case claim):
    // kept, but counted so the residual is visible in the boot log.
    let mut unprovable = 0usize;
    let mut after: Option<Vec<u8>> = None;
    loop {
        let page = match &after {
            None => storage.prefix_iter_cf(cf::WALLET_DEVICES, &[], DEVICE_PURGE_PAGE)?,
            Some(k) => storage.prefix_iter_cf_after(cf::WALLET_DEVICES, k, &[], DEVICE_PURGE_PAGE)?,
        };
        let done = page.len() < DEVICE_PURGE_PAGE;
        for (key, value) in &page {
            let Ok(claim) = rmp_serde::from_slice::<DeviceClaim>(value) else {
                continue; // JSON chain-scanner row or undecodable: leave alone
            };
            if claim.wallet_signature.is_empty() {
                continue; // gossip/chain-applied: no client signature to judge
            }
            let Some(sig) = hex::decode(&claim.wallet_signature)
                .ok()
                .and_then(|b| ed25519_dalek::Signature::from_slice(&b).ok())
            else {
                continue; // malformed: cannot PROVE it is device-signed — keep
            };
            let msgs = historical_device_claim_strings(
                network,
                &claim.device_pubkey_hex,
                &claim.wallet_address,
                claim.registered_at,
            );
            let device_signed = crypto::address_to_verifying_key(&claim.device_address)
                .is_ok_and(|vk| verifies(&vk, &sig, &msgs));
            let wallet_signed = crypto::address_to_verifying_key(&claim.wallet_address)
                .is_ok_and(|vk| verifies(&vk, &sig, &msgs));
            if !device_signed && !wallet_signed {
                unprovable += 1;
                continue;
            }
            if !device_signed || wallet_signed {
                continue;
            }
            let revoked_at = storage.get_device_revoked_at_for(&claim.device_address, &claim.wallet_address)?;
            let evidence = WalletLinkEvidence::cached(&mut evidence, storage, &claim.wallet_address)?;
            if let Some(linked_at) = evidence.linked_at(&claim.device_pubkey_hex, revoked_at, None) {
                // The link stands, but not because of this row: drop what the
                // device chose itself. Its signature would later pass for the
                // wallet's, a too late time would shield it from a revocation.
                let stripped = DeviceClaim {
                    wallet_signature: String::new(),
                    registered_at: claim.registered_at.min(linked_at),
                    ..claim
                };
                storage.put_cf(cf::WALLET_DEVICES, key, &rmp_serde::to_vec(&stripped)?)?;
                continue;
            }
            let chain_revoked_at = evidence.chain_revoked_at(&claim.device_pubkey_hex);
            purge.push((key.clone(), claim, chain_revoked_at));
        }
        if done {
            break;
        }
        after = page.last().map(|(k, _)| k.clone());
    }
    for (key, claim, chain_revoked_at) in &purge {
        let (device, wallet) = (&claim.device_address, &claim.wallet_address);
        // See `IdentityResolver::drop_unauthorized_mapping`.
        if let Some(at) = chain_revoked_at {
            storage.put_scoped_device_revocation(device, wallet, *at)?;
        }
        if storage.resolve_wallet(device)?.as_deref() == Some(wallet.as_str()) {
            storage.delete_cf(cf::DEVICE_WALLET_MAP, device.as_bytes())?;
        }
        storage.delete_cf(cf::WALLET_DEVICES, key)?;
        warn!(%device, %wallet, "purged device mapping registered by a device-signed claim (removed K5 fallback)");
    }
    if unprovable > 0 {
        warn!(
            unprovable,
            "device-registration purge: rows whose signature verifies in no known claim format were KEPT \
             (e.g. pre-0.52.1 mixed-case hex); they cannot be proven fallback-created"
        );
    }
    storage.put_cf(cf::NODE_STATE, state_keys::DEVICE_REGISTRATIONS_PURGED_V2, &1u64.to_be_bytes())?;
    Ok(purge.len())
}

/// One-time cleanup (l2-node 0.158.0): undo links made by `DeviceDelegation`s
/// that a DEVICE authored. Earlier versions accepted them, so a linked device
/// could link others without the wallet. Each such envelope is taken out of the
/// identity index (no longer served to peers), and the device it names is
/// unlinked unless the wallet authorised it
/// (`IdentityResolver::drop_unauthorized_mapping`). Runs before the node's own
/// resolver exists. Returns the number of unlinked devices.
pub(crate) fn purge_device_authored_delegations(storage: &Storage) -> Result<usize> {
    use crate::messages::types::DeviceDelegationPayload;
    use crate::storage::schema::cf;
    // First what to unlink, then the unlinking wallet by wallet, so that each
    // wallet's evidence is read once whatever order the envelopes are in; and
    // only then the index rows, so that a failure is retried on the next start.
    let mut linked: std::collections::BTreeMap<(String, String), String> = Default::default();
    for_each_device_authored_delegation(storage, |_, env| {
        let Ok(p) = rmp_serde::from_slice::<DeviceDelegationPayload>(&env.payload) else { return Ok(()) };
        let Some(device) = crate::storage::identity::device_address_from_hex_key(&p.device_pub_key) else {
            return Ok(());
        };
        if let Some(wallet) = storage.get_cf(cf::DEVICE_WALLET_MAP, device.as_bytes())? {
            if let Ok(wallet) = String::from_utf8(wallet) {
                linked.insert((wallet, p.device_pub_key.to_ascii_lowercase()), env.author);
            }
        }
        Ok(())
    })?;
    let identity = crate::storage::identity::IdentityResolver::new(storage.clone());
    let mut evidence = None;
    let mut purged = 0;
    for ((wallet, device_key), linked_by) in &linked {
        if identity.drop_unauthorized_mapping(device_key, wallet, None, &mut evidence)? {
            purged += 1;
            warn!(%wallet, %device_key, %linked_by, "unlinked a device that another device had linked without the wallet");
        }
    }
    for_each_device_authored_delegation(storage, |key, _| storage.delete_cf(cf::IDENTITY_ENVELOPES, key))?;
    storage.put_cf(cf::NODE_STATE, state_keys::DEVICE_AUTHORED_DELEGATIONS_PURGED_V1, &1u64.to_be_bytes())?;
    Ok(purged)
}

/// One-time cleanup (l2-node 0.164.0): nodes before it stored every envelope of a
/// `DeviceDelegation` claim, and anybody can make more of them
/// (`MessageRouter::delegation_claim_stored`). Keeps one per claim (wallet,
/// device, timestamp) in the identity index, so that this node no longer serves
/// the others and they no longer hide a later revocation. The envelopes stay in
/// `MESSAGES`. Returns the number of removed index rows.
///
/// Kept is the first one that peers accept (`router::is_valid_delegation`), if
/// possible one within the size limits. Without a good one nothing is removed:
/// readers check the envelopes themselves.
pub(crate) fn drop_delegation_copies(storage: &Storage, network: &str) -> Result<usize> {
    use crate::messages::types::MessageType;
    use crate::storage::schema::cf;
    let mut after: Option<Vec<u8>> = None;
    // Index keys of the current (wallet, timestamp); they are next to each other.
    let mut group: Vec<Vec<u8>> = Vec::new();
    let mut dropped = 0;
    loop {
        let page = match &after {
            None => storage.prefix_iter_cf(cf::IDENTITY_ENVELOPES, &[], DEVICE_PURGE_PAGE)?,
            Some(k) => storage.prefix_iter_cf_after(cf::IDENTITY_ENVELOPES, k, &[], DEVICE_PURGE_PAGE)?,
        };
        let last_page = page.len() < DEVICE_PURGE_PAGE;
        after = page.last().map(|(k, _)| k.clone());
        for (key, _) in page {
            // Key: wallet ++ 0xFF ++ msg_type ++ ts(8) ++ msg_id(32).
            let Some(type_at) = key.len().checked_sub(41) else { continue };
            if key[type_at] != MessageType::DeviceDelegation as u8 {
                continue;
            }
            if group.first().is_some_and(|k| k[..k.len() - 32] != key[..key.len() - 32]) {
                dropped += drop_copies_in(storage, network, &std::mem::take(&mut group))?;
            }
            group.push(key);
        }
        if last_page {
            break;
        }
    }
    dropped += drop_copies_in(storage, network, &group)?;
    storage.put_cf(cf::NODE_STATE, state_keys::DELEGATION_COPIES_DROPPED_V1, &1u64.to_be_bytes())?;
    Ok(dropped)
}

/// [`drop_delegation_copies`] for the delegations of one wallet and timestamp.
fn drop_copies_in(storage: &Storage, network: &str, keys: &[Vec<u8>]) -> Result<usize> {
    use crate::messages::{router, validation};
    use crate::storage::schema::cf;
    if keys.len() < 2 {
        return Ok(0);
    }
    // Per author and device the row to keep, and whether it is within the size limits.
    let mut kept: std::collections::HashMap<(String, String), (&[u8], bool)> = Default::default();
    let mut dropped = 0;
    for key in keys {
        let Ok(msg_id) = <[u8; 32]>::try_from(&key[key.len() - 32..]) else { continue };
        let Some(raw) = storage.get_message(&msg_id)? else { continue };
        let Ok(env) = rmp_serde::from_slice::<crate::messages::envelope::Envelope>(&raw) else { continue };
        let Some(device) = router::delegation_device(&env) else { continue };
        let claim = (env.author.clone(), device);
        let fits = !validation::is_oversized(&validation::without_padding(&raw));
        let copy = match kept.get(&claim) {
            // Whether it verifies or not: a good one of this claim is kept.
            Some((_, true)) => key.as_slice(),
            Some((_, false)) if !fits => key.as_slice(),
            other => {
                if !router::is_valid_delegation(network, &env) {
                    continue;
                }
                let previous = other.map(|(k, _)| *k);
                kept.insert(claim, (key.as_slice(), fits));
                let Some(previous) = previous else { continue };
                previous
            }
        };
        storage.delete_cf(cf::IDENTITY_ENVELOPES, copy)?;
        dropped += 1;
    }
    Ok(dropped)
}

/// Calls `each` with the index key and envelope of every stored
/// `DeviceDelegation` authored by a device.
fn for_each_device_authored_delegation(
    storage: &Storage,
    mut each: impl FnMut(&[u8], crate::messages::envelope::Envelope) -> Result<()>,
) -> Result<()> {
    use crate::messages::types::MessageType;
    use crate::storage::schema::cf;
    let mut after: Option<Vec<u8>> = None;
    loop {
        let page = match &after {
            None => storage.prefix_iter_cf(cf::IDENTITY_ENVELOPES, &[], DEVICE_PURGE_PAGE)?,
            Some(k) => storage.prefix_iter_cf_after(cf::IDENTITY_ENVELOPES, k, &[], DEVICE_PURGE_PAGE)?,
        };
        for (key, _) in &page {
            // Key: wallet ++ 0xFF ++ msg_type ++ ts(8) ++ msg_id(32).
            let Some(type_at) = key.len().checked_sub(41) else { continue };
            if key[type_at] != MessageType::DeviceDelegation as u8 {
                continue;
            }
            let Ok(msg_id) = <[u8; 32]>::try_from(&key[key.len() - 32..]) else { continue };
            let Some(raw) = storage.get_message(&msg_id)? else { continue };
            let Ok(env) = rmp_serde::from_slice::<crate::messages::envelope::Envelope>(&raw) else { continue };
            if crypto::is_device_address(&env.author) {
                each(key, env)?;
            }
        }
        if page.len() < DEVICE_PURGE_PAGE {
            return Ok(());
        }
        after = page.last().map(|(k, _)| k.clone());
    }
}

/// Startup check of the on-chain delegations (l2-node 0.158.0). Earlier
/// versions linked devices whose delegation has limited permissions or an
/// expiry, with the wallet's full identity; unlink them unless the wallet
/// authorised the device another way
/// (`IdentityResolver::drop_unauthorized_mapping`).
///
/// First, live delegations the anchored mirror has and the `DELEGATIONS` rows
/// lack or hold in an older state are applied: the repair sweep of 0.148-0.157
/// recorded delegations the scanner had missed only in the mirror. Revokes the
/// mirror holds are recorded and applied (l2-node 0.158.1,
/// `IdentityResolver::settle_chain_revoke`).
///
/// Runs in `Node::init` before the node's own `IdentityResolver` (and its
/// cache) exists. On EVERY start, not once: a node that went back to an older
/// version for a while links such devices again. Cheap: one pass over each of
/// the two tables (every row is a paid contract call), and further lookups only
/// for limited ones that are still linked. A row that fails is logged and
/// skipped, so it cannot shield the others. Returns `(checked, failed)`.
pub(crate) fn check_chain_delegations(storage: &Storage) -> Result<(usize, usize)> {
    use crate::chain::types::{delegation_grants_full_identity, DelegationRecord};
    use crate::storage::anchored_state::{AnchoredDelegation, DELEGATION_PREFIX};
    use crate::storage::schema::cf;
    let identity = crate::storage::identity::IdentityResolver::new(storage.clone());
    let revoke_evidence = std::cell::RefCell::new(None);
    let from_mirror = |value: &[u8]| -> Result<()> {
        let Ok(m) = serde_json::from_slice::<AnchoredDelegation>(value) else { return Ok(()) };
        if m.revoked_at != 0 {
            let at = m.revoked_at.saturating_mul(1000);
            if identity.settle_chain_revoke(&m.device_key, &m.user, at, &mut revoke_evidence.borrow_mut())? {
                warn!(wallet = %m.user, device_key = %m.device_key, "unlinked a device whose on-chain revoke this node had not applied");
            }
            return Ok(());
        }
        let key = crate::storage::schema::encode_delegation_key(&m.user, &m.device_key);
        let known = storage
            .get_cf(cf::DELEGATIONS, &key)?
            .and_then(|b| serde_json::from_slice::<DelegationRecord>(&b).ok())
            .is_some_and(|d| d.created_at >= m.created_at);
        if known {
            return Ok(());
        }
        identity.apply_chain_delegation(&m.user, &m.device_key, m.permissions, m.expires_at, m.created_at)?;
        let row = DelegationRecord {
            user_address: m.user,
            device_pub_key: m.device_key,
            permissions: m.permissions,
            expires_at: m.expires_at,
            created_at: m.created_at,
            active: true,
        };
        // The wallet's evidence just changed; read it again for its next row.
        *revoke_evidence.borrow_mut() = None;
        storage.put_cf(cf::DELEGATIONS, &key, &serde_json::to_vec(&row)?)
    };
    // Rows are ordered by wallet, so each wallet's evidence is read once.
    let evidence = std::cell::RefCell::new(None);
    let end_limited = |value: &[u8]| -> Result<()> {
        let Ok(d) = serde_json::from_slice::<DelegationRecord>(value) else { return Ok(()) };
        if d.active
            && !delegation_grants_full_identity(d.permissions, d.expires_at)
            && identity.drop_unauthorized_mapping(
                &d.device_pub_key,
                &d.user_address,
                Some(&d.device_pub_key),
                &mut evidence.borrow_mut(),
            )?
        {
            warn!(
                wallet = %d.user_address, device_key = %d.device_pub_key,
                permissions = d.permissions, expires_at = d.expires_at,
                "unlinked the device of a limited on-chain delegation; link the device again to use it"
            );
        }
        Ok(())
    };
    let (mut checked, mut failed) = (0, 0);
    let mut each = |table: &str, prefix: &[u8], check: &dyn Fn(&[u8]) -> Result<()>| -> Result<()> {
        let mut after: Option<Vec<u8>> = None;
        loop {
            let page = match &after {
                None => storage.prefix_iter_cf(table, prefix, DEVICE_PURGE_PAGE)?,
                Some(k) => storage.prefix_iter_cf_after(table, k, prefix, DEVICE_PURGE_PAGE)?,
            };
            for (key, value) in &page {
                checked += 1;
                if let Err(e) = check(value) {
                    failed += 1;
                    warn!(error = %e, key = %hex::encode(key), "could not check an on-chain delegation; will retry next start");
                }
            }
            if page.len() < DEVICE_PURGE_PAGE {
                return Ok(());
            }
            after = page.last().map(|(k, _)| k.clone());
        }
    };
    each(cf::ANCHORED_STATE, &[DELEGATION_PREFIX], &from_mirror)?;
    each(cf::DELEGATIONS, &[], &end_limited)?;
    Ok((checked, failed))
}

/// Bindings the directory rebuild re-applies per wallet: its NEWEST by
/// `(ts, msg_id)` index order (security audit round 1, finding 3: a hostile wallet seeded
/// with many back-dated bindings must not stall the rebuild).
pub(crate) const REBUILD_BINDINGS_PER_WALLET: usize = 2048;

/// How long the rebuild holds `Storage::enc_key_lock` before letting live
/// 0x36/0x37 writers in (auditor round 2, W3; security audit round 2, W2: a
/// hostile wallet's ~3k envelopes under one take stalled them for seconds,
/// and a count-based batch of a heavy wallet still held it ~300 ms).
/// Splitting is safe: each apply commits atomically and the directory does
/// not depend on order.
const REBUILD_LOCK_SLICE: std::time::Duration = std::time::Duration::from_millis(20);

/// One-time rebuild of the device enc-key directory (l2-node 0.156.0,
/// `messages::enc_keys`). Before 0.156.0 the tombstone reaper deleted a
/// revoke's row after 7 days, a revoke lost last-write-wins to a NEWER
/// binding of the same key (so a client re-publishing its revoked key got it
/// active again, superseding the device's newer key on the way), and rows
/// carried no `claim_id`. The signed envelopes are kept
/// (`IDENTITY_ENVELOPES` → `MESSAGES`), so per wallet, under
/// `Storage::enc_key_lock` (released every [`REBUILD_LOCK_SLICE`]):
/// 1. its earliest `MAX_ENC_REVOKED_PER_WALLET` `DeviceEncRevoke`s are
///    re-applied (absorbing; moves the old in-CF revoke rows to
///    `DEVICE_ENC_REVOKED`);
/// 2. its newest [`REBUILD_BINDINGS_PER_WALLET`] `DeviceEncBinding`s are
///    re-applied: fills in each row's own binding (`claim_id`, signature,
///    history) and recomputes every device — undoing supersedes by bindings
///    signed after their key's revoke.
///
/// Pre-0.156 supersede tombstones (no `claim_id`, `ts` borrowed from the
/// successor) need no pass of their own: `enc_keys` never lets one win a
/// device until its own binding is re-applied.
///
/// Every envelope's wallet claim is re-verified first (security audit round
/// 1, finding 2): a pre-0.156 node ignored unknown payload fields, so it may
/// hold a v1 claim with KEM fields a third party appended. One that fails is
/// skipped and dropped from `IDENTITY_ENVELOPES`, so this node stops serving
/// it (the envelope itself stays in `MESSAGES`). So is a re-encoded copy of
/// a claim already recorded in `DEVICE_ENC_CLAIMS` (security audit round 2,
/// W1); the first envelope seen for a claim is recorded there.
///
/// Runs on its own thread after start (the directory stays usable meanwhile:
/// legacy revoke rows still count as revoked); resumes after the last
/// finished wallet (`ENC_KEY_DIRECTORY_REBUILD_CURSOR`); sets the sentinel
/// once the whole index was walked. Idempotent. Returns `(revokes, bindings)`
/// re-applied.
pub(crate) fn rebuild_enc_key_directory(storage: &Storage, network: &str) -> Result<(usize, usize)> {
    use crate::messages::types::MessageType;
    use crate::storage::schema::cf;
    // Key tail after the wallet: 0xFF, msg_type, ts (8 B), msg_id (32 B).
    const TAIL: usize = 1 + 1 + 8 + 32;
    let mut totals = (0usize, 0usize);
    // Resume after the last finished wallet: `wallet ‖ 0xFF ‖ 0xFF` sorts
    // after every identity key of that wallet.
    let mut after: Option<Vec<u8>> = storage.get_cf(cf::NODE_STATE, state_keys::ENC_KEY_DIRECTORY_REBUILD_CURSOR)?.map(|mut w| {
        w.extend_from_slice(&[0xFF, 0xFF]);
        w
    });
    let mut current = RebuildWallet::default();
    loop {
        let page = match &after {
            None => storage.prefix_iter_cf(cf::IDENTITY_ENVELOPES, &[], DEVICE_PURGE_PAGE)?,
            Some(k) => storage.prefix_iter_cf_after(cf::IDENTITY_ENVELOPES, k, &[], DEVICE_PURGE_PAGE)?,
        };
        let done = page.len() < DEVICE_PURGE_PAGE;
        for (key, _) in &page {
            if key.len() <= TAIL || key[key.len() - TAIL] != 0xFF {
                continue;
            }
            let w = key.len() - TAIL;
            let Ok(wallet) = std::str::from_utf8(&key[..w]) else { continue };
            if current.wallet.as_deref() != Some(wallet) {
                let n = current.finish(storage, network)?;
                totals = (totals.0 + n.0, totals.1 + n.1);
                current = RebuildWallet { wallet: Some(wallet.to_string()), ..Default::default() };
            }
            let t = key[w + 1];
            let ts = u64::from_be_bytes(key[w + 2..w + 10].try_into().unwrap_or_default());
            let Ok(msg_id) = <[u8; 32]>::try_from(&key[w + 10..]) else { continue };
            if t == MessageType::DeviceEncRevoke as u8 {
                // Earliest first (index order); the earliest revoke decides.
                if current.revokes.len() < crate::messages::enc_keys::MAX_ENC_REVOKED_PER_WALLET {
                    current.revokes.push((ts, msg_id));
                }
            } else if t == MessageType::DeviceEncBinding as u8 {
                // Index order is ascending: keep the newest window.
                current.bindings.push_back((ts, msg_id));
                if current.bindings.len() > REBUILD_BINDINGS_PER_WALLET {
                    current.bindings.pop_front();
                }
            }
        }
        if done {
            break;
        }
        after = page.last().map(|(k, _)| k.clone());
    }
    let n = current.finish(storage, network)?;
    totals = (totals.0 + n.0, totals.1 + n.1);
    storage.put_cf(cf::NODE_STATE, state_keys::ENC_KEY_DIRECTORY_REBUILT_V1, &1u64.to_be_bytes())?;
    storage.delete_cf(cf::NODE_STATE, state_keys::ENC_KEY_DIRECTORY_REBUILD_CURSOR)?;
    Ok(totals)
}

/// One wallet's enc-key envelopes collected by [`rebuild_enc_key_directory`]
/// (index keys only, bounded by the per-wallet caps).
#[derive(Default)]
struct RebuildWallet {
    wallet: Option<String>,
    revokes: Vec<(u64, [u8; 32])>,
    bindings: std::collections::VecDeque<(u64, [u8; 32])>,
}

impl RebuildWallet {
    /// Re-verify and re-apply this wallet's envelopes, then persist the
    /// resume cursor. A wallet with no enc-key envelopes costs nothing.
    fn finish(self, storage: &Storage, network: &str) -> Result<(usize, usize)> {
        use crate::messages::enc_keys;
        use crate::messages::envelope::Envelope;
        use crate::messages::types::{DeviceEncBindingPayload, DeviceEncRevokePayload, MessageType, KEM_ALG_XWING768};
        use crate::storage::schema::cf;
        let Some(wallet) = self.wallet else { return Ok((0, 0)) };
        if self.revokes.is_empty() && self.bindings.is_empty() {
            return Ok((0, 0));
        }
        let mut guard = storage.enc_key_lock();
        let mut taken = std::time::Instant::now();
        // Load + re-verify (claim signature, wallet-authored). A failing
        // envelope is dropped from the identity index, and so is a re-encoded
        // copy of a recorded claim. Returns the envelope and its claim id.
        let load = |msg_type: MessageType, ts: u64, msg_id: &[u8; 32]| -> Result<Option<(Envelope, [u8; 32])>> {
            let Some(raw) = storage.get_message(msg_id)? else { return Ok(None) };
            let env = rmp_serde::from_slice::<Envelope>(&raw).ok();
            let ok = env.as_ref().is_some_and(|e| {
                e.msg_type == msg_type
                    && e.author == wallet
                    && crate::messages::router::verify_enc_claim(network, e).is_ok()
            });
            let drop_index = || storage.delete_cf(cf::IDENTITY_ENVELOPES, &crate::storage::schema::encode_identity_envelope_key(&wallet, msg_type as u8, ts, msg_id));
            if !ok {
                warn!(%wallet, msg_id = %hex::encode(msg_id), "enc-key rebuild: stored envelope fails verification; no longer served");
                drop_index()?;
                return Ok(None);
            }
            let Some(claim_id) = env.as_ref().and_then(|e| crate::messages::router::enc_op_claim_id(network, e)) else {
                return Ok(None);
            };
            if enc_keys::claim_envelope(storage, &wallet, &claim_id)?.is_some_and(|first| first != *msg_id) {
                debug!(%wallet, msg_id = %hex::encode(msg_id), "enc-key rebuild: re-encoded copy of a recorded claim; no longer served");
                drop_index()?;
                return Ok(None);
            }
            // `apply_*` records the claim in the same batch as its change.
            Ok(env.map(|e| (e, claim_id)))
        };
        let mut revokes = 0;
        for (ts, id) in &self.revokes {
            if taken.elapsed() >= REBUILD_LOCK_SLICE {
                drop(guard);
                guard = storage.enc_key_lock();
                taken = std::time::Instant::now();
            }
            let Some((env, claim_id)) = load(MessageType::DeviceEncRevoke, *ts, id)? else { continue };
            if let Ok(p) = rmp_serde::from_slice::<DeviceEncRevokePayload>(&env.payload) {
                enc_keys::apply_revoke(storage, &wallet, &p.enc_pub, env.timestamp, &claim_id, &env.msg_id)?;
                revokes += 1;
            }
        }
        let mut bindings: Vec<_> = self.bindings.into_iter().collect();
        bindings.sort();
        let mut applied = 0;
        for (ts, id) in &bindings {
            if taken.elapsed() >= REBUILD_LOCK_SLICE {
                drop(guard);
                guard = storage.enc_key_lock();
                taken = std::time::Instant::now();
            }
            let Some((env, claim_id)) = load(MessageType::DeviceEncBinding, *ts, id)? else { continue };
            let Ok(p) = rmp_serde::from_slice::<DeviceEncBindingPayload>(&env.payload) else { continue };
            if p.kem_alg.is_some_and(|a| a != KEM_ALG_XWING768) {
                continue; // unknown KEM algorithm: refused live too
            }
            let (enc_pub, device_id) = (p.enc_pub.to_ascii_lowercase(), p.device_id.to_ascii_lowercase());
            let kem_pub = p.kem_pub.as_deref().map(str::to_ascii_lowercase);
            let b = enc_keys::Binding {
                enc_pub: &enc_pub,
                device_id: &device_id,
                ts: env.timestamp,
                claim_id,
                msg_id: env.msg_id,
                signature: &env.signature,
                kem: p.kem_alg.zip(kem_pub.as_deref()),
            };
            enc_keys::apply_binding(storage, &wallet, &b, crate::messages::router::MAX_ENC_KEYS_PER_WALLET)?;
            applied += 1;
        }
        drop(guard);
        storage.put_cf(cf::NODE_STATE, state_keys::ENC_KEY_DIRECTORY_REBUILD_CURSOR, wallet.as_bytes())?;
        Ok((revokes, applied))
    }
}

#[cfg(test)]
mod device_purge_tests {
    use super::*;
    use crate::storage::rocks::DeviceClaim;
    use crate::storage::schema::cf;

    struct K {
        sk: ed25519_dalek::SigningKey,
        wallet: String,
        device: String,
        hex: String,
    }

    fn key(seed: u8) -> K {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        K {
            wallet: crypto::pubkey_to_address(&sk.verifying_key()).unwrap(),
            device: crypto::device_pubkey_to_address(&sk.verifying_key()).unwrap(),
            hex: hex::encode(sk.verifying_key().to_bytes()),
            sk,
        }
    }

    /// A row for device `d` under wallet `w`, signed by `signer` over `msg`.
    fn row(d: &K, w: &K, signer: &ed25519_dalek::SigningKey, msg: &str, hex: &str) -> DeviceClaim {
        DeviceClaim {
            device_address: d.device.clone(),
            wallet_address: w.wallet.clone(),
            device_pubkey_hex: hex.to_string(),
            wallet_signature: hex::encode(crypto::signing::sign_klever_message(signer, msg.as_bytes()).to_bytes()),
            registered_at: 1000,
        }
    }

    fn current(d: &K, w: &K) -> String {
        format!("ogmara-device-claim:testnet:{}:{}:1000", d.hex, w.wallet)
    }

    fn old(d: &K, w: &K) -> String {
        format!("ogmara-device-claim:{}:{}:1000", d.hex, w.wallet)
    }

    fn mapped(s: &Storage, d: &K) -> Option<String> {
        s.resolve_wallet(&d.device).unwrap()
    }

    #[test]
    fn purges_only_rows_provably_signed_by_the_device_itself() {
        let dir = tempfile::TempDir::new().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let w = key(1);
        let devs: Vec<K> = (2..=10).map(key).collect();
        // Kept: wallet-signed, current format.
        s.register_device(&row(&devs[0], &w, &w.sk, &current(&devs[0], &w), &devs[0].hex)).unwrap();
        // Kept: wallet-signed, OLD no-network format (pre-0.86.0).
        s.register_device(&row(&devs[1], &w, &w.sk, &old(&devs[1], &w), &devs[1].hex)).unwrap();
        // Kept: pre-0.52.1 state — the wallet signed over UPPERCASE hex but
        // the node stored the hex lowercased.
        let upper = devs[2].hex.to_ascii_uppercase();
        let old_upper = format!("ogmara-device-claim:{upper}:{}:1000", w.wallet);
        s.register_device(&row(&devs[2], &w, &w.sk, &old_upper, &devs[2].hex)).unwrap();
        // Purged: device-signed, current format.
        s.register_device(&row(&devs[3], &w, &devs[3].sk, &current(&devs[3], &w), &devs[3].hex)).unwrap();
        // Purged: device-signed, old format.
        s.register_device(&row(&devs[4], &w, &devs[4].sk, &old(&devs[4], &w), &devs[4].hex)).unwrap();
        // Kept: unknown signature (verifies neither way).
        s.register_device(&row(&devs[5], &w, &key(99).sk, &current(&devs[5], &w), &devs[5].hex)).unwrap();
        // Kept: gossip row (empty signature).
        let mut g = row(&devs[6], &w, &devs[6].sk, &current(&devs[6], &w), &devs[6].hex);
        g.wallet_signature.clear();
        s.register_device(&g).unwrap();
        // Kept: device-signed but a full on-chain delegation exists.
        s.register_device(&row(&devs[7], &w, &devs[7].sk, &current(&devs[7], &w), &devs[7].hex)).unwrap();
        chain_row(&s, &w, &devs[7], 7, 0, true);
        // Kept: device-signed but a stored DeviceDelegation envelope exists.
        s.register_device(&row(&devs[8], &w, &devs[8].sk, &current(&devs[8], &w), &devs[8].hex)).unwrap();
        let payload = rmp_serde::to_vec_named(&crate::messages::types::DeviceDelegationPayload {
            device_pub_key: devs[8].hex.clone(),
            permissions: crate::messages::types::DelegationPermissions {
                can_send_messages: true,
                can_create_channels: true,
                can_update_profile: true,
            },
            expires_at: None,
            device_signature: String::new(),
        })
        .unwrap();
        let msg_id = crypto::compute_msg_id("testnet", &w.sk.verifying_key().to_bytes(), &payload, 900);
        let env = crate::messages::envelope::Envelope {
            version: 2,
            msg_type: crate::messages::types::MessageType::DeviceDelegation,
            msg_id,
            author: w.wallet.clone(),
            timestamp: 900,
            lamport_ts: 0,
            payload,
            signature: vec![0; 64],
            relay_path: vec![],
            sig_alg: None,
            signer_pk: None,
        };
        s.store_message(&msg_id, &rmp_serde::to_vec_named(&env).unwrap()).unwrap();
        s.put_cf(
            cf::IDENTITY_ENVELOPES,
            &crate::storage::schema::encode_identity_envelope_key(&w.wallet, 0x31, 900, &msg_id),
            &[],
        )
        .unwrap();

        assert_eq!(purge_unauthorized_device_registrations(&s, "testnet").unwrap(), 2);
        for (i, d) in devs.iter().enumerate().take(9) {
            let want = if i == 3 || i == 4 { None } else { Some(w.wallet.clone()) };
            assert_eq!(mapped(&s, d), want, "device {i}");
        }
        assert_eq!(s.list_devices(&w.wallet).unwrap().len(), 7);
        assert!(s.get_stat(state_keys::DEVICE_REGISTRATIONS_PURGED_V2).unwrap() > 0, "sentinel set");
    }

    #[test]
    fn uppercase_pre_0_52_1_rows_are_judged_and_mixed_case_rows_are_kept() {
        let dir = tempfile::TempDir::new().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let (w, d1, d2) = (key(1), key(2), key(3));
        // Device-signed over UPPERCASE hex, stored lowercase → purged.
        let up = d1.hex.to_ascii_uppercase();
        s.register_device(&row(&d1, &w, &d1.sk, &format!("ogmara-device-claim:{up}:{}:1000", w.wallet), &d1.hex))
            .unwrap();
        // Wallet-signed over MIXED-case hex, stored lowercase → unprovable
        // (original case lost), KEPT.
        let mixed: String = d2
            .hex
            .chars()
            .enumerate()
            .map(|(i, c)| if i % 2 == 0 { c.to_ascii_uppercase() } else { c })
            .collect();
        s.register_device(&row(&d2, &w, &w.sk, &format!("ogmara-device-claim:{mixed}:{}:1000", w.wallet), &d2.hex))
            .unwrap();
        assert_eq!(purge_unauthorized_device_registrations(&s, "testnet").unwrap(), 1);
        assert_eq!(mapped(&s, &d1), None);
        assert_eq!(mapped(&s, &d2), Some(w.wallet.clone()));
    }

    /// Store a wallet-authored `DeviceDelegation` of `d` at `ts`, indexed as
    /// the router would.
    fn store_l2_delegation(s: &Storage, w: &K, d: &K, ts: u64) {
        store_delegation_by(s, w, &w.wallet, d, ts);
    }

    /// The same with any `author`, indexed under `w`.
    fn store_delegation_by(s: &Storage, w: &K, author: &str, d: &K, ts: u64) {
        let payload = rmp_serde::to_vec_named(&crate::messages::types::DeviceDelegationPayload {
            device_pub_key: d.hex.clone(),
            permissions: crate::messages::types::DelegationPermissions {
                can_send_messages: true,
                can_create_channels: true,
                can_update_profile: true,
            },
            expires_at: None,
            device_signature: String::new(),
        })
        .unwrap();
        let msg_id = crypto::compute_msg_id("testnet", &w.sk.verifying_key().to_bytes(), &payload, ts);
        let env = crate::messages::envelope::Envelope {
            version: 2,
            msg_type: crate::messages::types::MessageType::DeviceDelegation,
            msg_id,
            author: author.to_string(),
            timestamp: ts,
            lamport_ts: 0,
            payload,
            signature: vec![0; 64],
            relay_path: vec![],
            sig_alg: None,
            signer_pk: None,
        };
        s.store_message(&msg_id, &rmp_serde::to_vec_named(&env).unwrap()).unwrap();
        let key = crate::storage::schema::encode_identity_envelope_key(&w.wallet, 0x31, ts, &msg_id);
        s.put_cf(cf::IDENTITY_ENVELOPES, &key, &[]).unwrap();
    }

    fn chain_row(s: &Storage, w: &K, d: &K, permissions: u8, expires_at: u64, active: bool) {
        let r = crate::chain::types::DelegationRecord {
            user_address: w.wallet.clone(),
            device_pub_key: d.hex.clone(),
            permissions,
            expires_at,
            created_at: 1,
            active,
        };
        let key = crate::storage::schema::encode_delegation_key(&w.wallet, &d.hex);
        s.put_cf(cf::DELEGATIONS, &key, &serde_json::to_vec(&r).unwrap()).unwrap();
    }

    /// A stored link row; without a signature it is what the scanner writes.
    fn chain_claim(w: &K, d: &K, registered_at: u64, wallet_signature: &str) -> DeviceClaim {
        DeviceClaim {
            device_address: d.device.clone(),
            wallet_address: w.wallet.clone(),
            device_pubkey_hex: d.hex.clone(),
            wallet_signature: wallet_signature.into(),
            registered_at,
        }
    }

    #[test]
    fn limited_chain_delegations_lose_only_their_own_mapping() {
        let dir = tempfile::TempDir::new().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let (w, other) = (key(1), key(50));
        let d: Vec<K> = (2..=12).map(key).collect();
        let keep = |i: usize| s.resolve_wallet(&d[i].device).unwrap().is_some();
        // 0: full delegation - kept.
        chain_row(&s, &w, &d[0], 7, 0, true);
        s.register_device(&chain_claim(&w, &d[0], 1000, "")).unwrap();
        // 1: limited permissions, 2: expiry - removed.
        chain_row(&s, &w, &d[1], 1, 0, true);
        s.register_device(&chain_claim(&w, &d[1], 1000, "")).unwrap();
        chain_row(&s, &w, &d[2], 7, 99, true);
        s.register_device(&chain_claim(&w, &d[2], 1000, "")).unwrap();
        // 3: limited, but the wallet registered the device itself - kept.
        chain_row(&s, &w, &d[3], 1, 0, true);
        s.register_device(&chain_claim(&w, &d[3], 1000, "ab")).unwrap();
        // 4: limited, newer gossip row with its wallet envelope - kept.
        chain_row(&s, &w, &d[4], 1, 0, true);
        store_l2_delegation(&s, &w, &d[4], 5555);
        s.register_device(&chain_claim(&w, &d[4], 5555, "")).unwrap();
        // 5: chain row replaced an older L2 delegation that still stands - kept.
        chain_row(&s, &w, &d[5], 1, 0, true);
        s.register_device(&chain_claim(&w, &d[5], 1000, "")).unwrap();
        store_l2_delegation(&s, &w, &d[5], 900);
        // 6: same, but that L2 delegation was revoked - removed.
        chain_row(&s, &w, &d[6], 1, 0, true);
        store_l2_delegation(&s, &w, &d[6], 900);
        s.revoke_device(&d[6].device, &w.wallet, 900).unwrap();
        s.register_device(&chain_claim(&w, &d[6], 1000, "")).unwrap();
        // 7: JSON row of the old backfill - removed.
        chain_row(&s, &w, &d[7], 1, 0, true);
        s.put_cf(cf::DEVICE_WALLET_MAP, d[7].device.as_bytes(), w.wallet.as_bytes()).unwrap();
        let wd = crate::storage::schema::encode_wallet_device_key(&w.wallet, &d[7].device);
        let json = serde_json::json!({"device_address": d[7].device, "wallet_address": w.wallet, "created_at": 1});
        s.put_cf(cf::WALLET_DEVICES, &wd, &serde_json::to_vec(&json).unwrap()).unwrap();
        // 8: the device belongs to another wallet - kept there.
        chain_row(&s, &w, &d[8], 1, 0, true);
        s.register_device(&chain_claim(&other, &d[8], 1000, "")).unwrap();
        // 9: revoked limited delegation, mapping from elsewhere - not judged.
        chain_row(&s, &w, &d[9], 1, 0, false);
        s.register_device(&chain_claim(&w, &d[9], 1000, "")).unwrap();

        check_chain_delegations(&s).unwrap();
        for (i, want) in [true, false, false, true, true, true, false, false, true, true].into_iter().enumerate() {
            assert_eq!(keep(i), want, "device {i}");
        }
        assert!(s.get_cf(cf::WALLET_DEVICES, &wd).unwrap().is_none(), "reverse row removed too");
        assert_eq!(s.get_device_revoked_at_for(&d[1].device, &w.wallet).unwrap(), None, "no tombstone");
        // The snapshot/boot backfill must not bring them back.
        s.backfill_delegation_map().unwrap();
        assert!(!keep(1) && !keep(2) && !keep(7));
        // ...but still maps a full delegation.
        chain_row(&s, &w, &d[10], 7, 0, true);
        s.backfill_delegation_map().unwrap();
        assert!(keep(10));
    }

    // Audit round 1: evidence that must keep a device linked.
    #[test]
    fn a_limited_delegation_never_unlinks_a_device_linked_another_way() {
        let dir = tempfile::TempDir::new().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let w = key(1);
        let d: Vec<K> = (2..=6).map(key).collect();
        // 0: its L2 delegation is older than 300 delegations of other devices.
        chain_row(&s, &w, &d[0], 1, 0, true);
        s.register_device(&chain_claim(&w, &d[0], 1000, "")).unwrap();
        store_l2_delegation(&s, &w, &d[0], 900);
        for i in 0..300 {
            store_l2_delegation(&s, &w, &key(60 + (i % 5) as u8), 2000 + i);
        }
        // 1: active full delegation; the limited one spells the key in uppercase.
        chain_row(&s, &w, &d[1], 7, 0, true);
        let upper = d[1].hex.to_ascii_uppercase();
        let r = crate::chain::types::DelegationRecord {
            user_address: w.wallet.clone(),
            device_pub_key: upper.clone(),
            permissions: 1,
            expires_at: 0,
            created_at: 2,
            active: true,
        };
        let limited_key = crate::storage::schema::encode_delegation_key(&w.wallet, &upper);
        s.put_cf(cf::DELEGATIONS, &limited_key, &serde_json::to_vec(&r).unwrap()).unwrap();
        s.register_device(&chain_claim(&w, &d[1], 2000, "")).unwrap();
        // 2: also registered by the wallet (signature kept).
        chain_row(&s, &w, &d[2], 1, 0, true);
        s.register_device(&chain_claim(&w, &d[2], 5, "ab")).unwrap();
        // 3: a registration the ogd1 migration rewrote.
        let mut old = chain_claim(&w, &d[3], 777, &"ab".repeat(64));
        old.device_address = crypto::pubkey_to_address(&d[3].sk.verifying_key()).unwrap();
        s.register_device(&old).unwrap();
        s.migrate_device_hrp().unwrap();
        chain_row(&s, &w, &d[3], 1, 0, true);
        check_chain_delegations(&s).unwrap();
        for (i, k) in d.iter().enumerate().take(4) {
            assert_eq!(mapped(&s, k), Some(w.wallet.clone()), "device {i}");
        }
        // 1 again: once the full delegation is revoked, nothing keeps it.
        chain_row(&s, &w, &d[1], 7, 0, false);
        check_chain_delegations(&s).unwrap();
        assert_eq!(mapped(&s, &d[1]), None);
    }

    // Security audit: neither a corrupt mapping nor a record only the mirror
    // holds may leave a limited device linked.
    #[test]
    fn the_startup_check_survives_corrupt_rows_and_follows_the_mirror() {
        let dir = tempfile::TempDir::new().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let w = key(1);
        let d: Vec<K> = (2..=8).map(key).collect();
        for k in &d[..3] {
            chain_row(&s, &w, k, 1, 0, true);
            s.register_device(&chain_claim(&w, k, 1000, "")).unwrap();
        }
        s.put_cf(cf::DEVICE_WALLET_MAP, d[1].device.as_bytes(), &[0xFF, 0xFE]).unwrap();
        // 3: local row still full, mirror already limited; 4: the reverse.
        let mirror = |k: &K, permissions| {
            s.anchored_delegate(&crate::storage::anchored_state::AnchoredDelegation {
                created_at: 9,
                device_key: k.hex.clone(),
                expires_at: 0,
                permissions,
                revoked_at: 0,
                user: w.wallet.clone(),
            })
            .unwrap()
        };
        chain_row(&s, &w, &d[3], 7, 0, true);
        s.register_device(&chain_claim(&w, &d[3], 1000, "")).unwrap();
        mirror(&d[3], 1);
        chain_row(&s, &w, &d[4], 1, 0, true);
        mirror(&d[4], 7);
        // 5: only the mirror knows it; 6: likewise, but revoked over L2 since.
        mirror(&d[5], 7);
        mirror(&d[6], 7);
        s.revoke_device(&d[6].device, &w.wallet, 9_001).unwrap();
        // 4 mirror rows, then 5 local ones and the 2 the mirror added.
        assert_eq!(check_chain_delegations(&s).unwrap(), (11, 0));
        assert_eq!(mapped(&s, &d[5]), Some(w.wallet.clone()));
        assert_eq!(mapped(&s, &d[6]), None);
        for i in [0, 2, 3] {
            assert_eq!(mapped(&s, &d[i]), None, "device {i}");
        }
        assert_eq!(mapped(&s, &d[4]), Some(w.wallet.clone()));
    }

    // Code audit round 2: a full chain delegation older than the wallet's L2
    // revocation (which leaves the row active) does not keep a link.
    #[test]
    fn a_chain_delegation_older_than_the_revocation_keeps_nothing() {
        for (revoked_at, kept) in [(5_000, false), (1_000, true)] {
            let dir = tempfile::TempDir::new().unwrap();
            let s = Storage::open(dir.path()).unwrap();
            let (w, linked, signed) = (key(1), key(2), key(3));
            for d in [&linked, &signed] {
                s.revoke_device(&d.device, &w.wallet, revoked_at).unwrap();
            }
            // `linked`: linked again by another device after the revocation;
            // `signed`: a registration row the device signed itself.
            s.register_device(&chain_claim(&w, &linked, 6_000, "")).unwrap();
            s.register_device(&row(&signed, &w, &signed.sk, &current(&signed, &w), &signed.hex)).unwrap();
            for d in [&linked, &signed] {
                chain_row(&s, &w, d, 7, 0, true);
            }
            let identity = crate::storage::identity::IdentityResolver::new(s.clone());
            assert_eq!(identity.drop_unauthorized_mapping(&linked.hex, &w.wallet, None, &mut None).unwrap(), !kept);
            purge_unauthorized_device_registrations(&s, "testnet").unwrap();
            for d in [&linked, &signed] {
                assert_eq!(mapped(&s, d).is_some(), kept, "revoked at {revoked_at}");
            }
        }
    }

    // Security audit round 2, F1: a device-signed row kept for a full chain
    // delegation is not the wallet's signature once that delegation ends.
    #[test]
    fn a_kept_device_signed_row_loses_its_signature() {
        let dir = tempfile::TempDir::new().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let (w, d) = (key(1), key(2));
        s.register_device(&row(&d, &w, &d.sk, &current(&d, &w), &d.hex)).unwrap();
        chain_row(&s, &w, &d, 7, 0, true);
        s.anchored_delegate(&crate::storage::anchored_state::AnchoredDelegation {
            created_at: 9,
            device_key: d.hex.clone(),
            expires_at: 0,
            permissions: 1,
            revoked_at: 0,
            user: w.wallet.clone(),
        })
        .unwrap();
        assert_eq!(purge_unauthorized_device_registrations(&s, "testnet").unwrap(), 0);
        assert_eq!(mapped(&s, &d), Some(w.wallet.clone()));
        check_chain_delegations(&s).unwrap();
        assert_eq!(mapped(&s, &d), None);
    }

    // Audit round 3: a kept link cannot outlive a chain revoke because the
    // device had chosen a later time for its row.
    #[test]
    fn a_kept_row_takes_the_time_of_the_wallets_delegation() {
        let dir = tempfile::TempDir::new().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let (w, unsigned, signed) = (key(1), key(2), key(3));
        s.register_device(&chain_claim(&w, &unsigned, 9_000_000, "")).unwrap();
        let claim = format!("ogmara-device-claim:testnet:{}:{}:9000000", signed.hex, w.wallet);
        let device_signed = row(&signed, &w, &signed.sk, &claim, &signed.hex);
        s.register_device(&DeviceClaim { registered_at: 9_000_000, ..device_signed }).unwrap();
        for d in [&unsigned, &signed] {
            chain_row(&s, &w, d, 7, 0, true);
        }
        let identity = crate::storage::identity::IdentityResolver::new(s.clone());
        assert!(!identity.drop_unauthorized_mapping(&unsigned.hex, &w.wallet, None, &mut None).unwrap());
        assert_eq!(purge_unauthorized_device_registrations(&s, "testnet").unwrap(), 0);
        for d in [&unsigned, &signed] {
            assert_eq!(mapped(&s, d), Some(w.wallet.clone()));
            let raw = s.get_cf(cf::WALLET_DEVICES, &crate::storage::schema::encode_wallet_device_key(&w.wallet, &d.device));
            let kept: DeviceClaim = rmp_serde::from_slice(&raw.unwrap().unwrap()).unwrap();
            assert_eq!((kept.registered_at, kept.wallet_signature.as_str()), (1_000, ""));
            assert!(identity.revoke_device_from_chain(&d.device, &w.wallet, 2_000).unwrap());
            assert_eq!(mapped(&s, d), None);
        }
    }

    // Security audit round 2, F2: an on-chain revoke that was skipped because
    // the device had written itself a newer row left no tombstone.
    #[test]
    fn a_skipped_chain_revoke_ends_the_older_envelope() {
        // `recorded`: whether the node that skipped the revoke left a
        // tombstone (from 0.158.1) or not.
        for (signed_at, kept, recorded) in
            [(3_000, false, true), (5_500, true, true), (3_000, false, false), (5_500, true, false)]
        {
            let dir = tempfile::TempDir::new().unwrap();
            let s = Storage::open(dir.path()).unwrap();
            let (w, d) = (key(1), key(2));
            store_l2_delegation(&s, &w, &d, signed_at);
            s.register_device(&chain_claim(&w, &d, 9_000, "")).unwrap();
            s.anchored_delegate(&crate::storage::anchored_state::AnchoredDelegation {
                created_at: 1,
                device_key: d.hex.to_ascii_uppercase(),
                expires_at: 0,
                permissions: 7,
                revoked_at: 0,
                user: w.wallet.clone(),
            })
            .unwrap();
            s.anchored_revoke(&w.wallet, &d.hex.to_ascii_uppercase(), 5).unwrap();
            let identity = crate::storage::identity::IdentityResolver::new(s.clone());
            if recorded {
                assert!(!identity.revoke_device_from_chain(&d.device, &w.wallet, 5_000).unwrap(), "row is newer");
            }
            assert_eq!(identity.drop_unauthorized_mapping(&d.hex, &w.wallet, None, &mut None).unwrap(), !kept);
            // Dropped: the skipped revoke now blocks the older envelope for good.
            let tombstone = s.get_device_revoked_at_for(&d.device, &w.wallet).unwrap();
            assert_eq!(tombstone, (recorded || !kept).then_some(5_000));
            assert_eq!(identity.register_device(&chain_claim(&w, &d, signed_at, "")).is_err(), !kept);
        }
    }

    // l2-node 0.158.1: a skipped on-chain revoke is not forgotten when a
    // limited on-chain delegation of the device follows and overwrites the
    // mirror row, whether this version skipped it or an older one did.
    #[test]
    fn a_skipped_chain_revoke_survives_a_later_delegation() {
        for (signed_at, by_older_version) in [(3_000, false), (3_000, true), (5_500, false), (5_500, true)] {
            let dir = tempfile::TempDir::new().unwrap();
            let s = Storage::open(dir.path()).unwrap();
            let (w, d) = (key(1), key(2));
            let mirror = |permissions, created_at| crate::storage::anchored_state::AnchoredDelegation {
                created_at,
                device_key: d.hex.clone(),
                expires_at: 0,
                permissions,
                revoked_at: 0,
                user: w.wallet.clone(),
            };
            store_l2_delegation(&s, &w, &d, signed_at);
            s.register_device(&chain_claim(&w, &d, 9_000, "")).unwrap();
            let identity = crate::storage::identity::IdentityResolver::new(s.clone());
            s.anchored_delegate(&mirror(7, 1)).unwrap();
            s.anchored_revoke(&w.wallet, &d.hex, 5).unwrap();
            if by_older_version {
                check_chain_delegations(&s).unwrap();
            } else {
                assert!(!identity.revoke_device_from_chain(&d.device, &w.wallet, 5_000).unwrap());
            }
            assert_eq!(mapped(&s, &d), Some(w.wallet.clone()), "the newer link itself stays");
            s.anchored_delegate(&mirror(1, 20)).unwrap();
            identity.apply_chain_delegation(&w.wallet, &d.hex, 1, 0, 20).unwrap();
            let kept = signed_at > 5_000;
            assert_eq!(mapped(&s, &d).is_some(), kept, "signed at {signed_at}, older version: {by_older_version}");
        }
    }

    // l2-node 0.158.1: the startup check ends a link older than a revoke only
    // the mirror knows (snapshot bootstrap), and nothing else.
    #[test]
    fn the_startup_check_applies_revokes_from_the_mirror() {
        let dir = tempfile::TempDir::new().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let (w, other) = (key(1), key(9));
        let d: Vec<K> = (10..17).map(key).collect();
        for k in &d {
            s.anchored_delegate(&crate::storage::anchored_state::AnchoredDelegation {
                created_at: 1,
                device_key: k.hex.clone(),
                expires_at: 0,
                permissions: 7,
                revoked_at: 0,
                user: w.wallet.clone(),
            })
            .unwrap();
            s.anchored_revoke(&w.wallet, &k.hex, 5).unwrap();
        }
        // 0: older link; 1: older, wallet-signed; 2: newer; 3: same second;
        // 4: another wallet's; 5: older row, delegated again in uppercase; 6: no time.
        for (i, at, sig) in [(0, 1_000, ""), (1, 1_000, "ab"), (2, 5_001, ""), (3, 5_000, ""), (5, 1_000, "ab")] {
            s.register_device(&chain_claim(&w, &d[i], at, sig)).unwrap();
        }
        s.register_device(&chain_claim(&other, &d[4], 1_000, "")).unwrap();
        let upper = d[5].hex.to_ascii_uppercase();
        let again = crate::chain::types::DelegationRecord {
            user_address: w.wallet.clone(),
            device_pub_key: upper.clone(),
            permissions: 7,
            expires_at: 0,
            created_at: 6,
            active: true,
        };
        let again_key = crate::storage::schema::encode_delegation_key(&w.wallet, &upper);
        s.put_cf(cf::DELEGATIONS, &again_key, &serde_json::to_vec(&again).unwrap()).unwrap();
        s.put_cf(cf::DEVICE_WALLET_MAP, d[6].device.as_bytes(), w.wallet.as_bytes()).unwrap();
        for _ in 0..2 {
            assert_eq!(check_chain_delegations(&s).unwrap().1, 0);
            for (i, want) in [None, None, Some(&w), Some(&w), Some(&other), Some(&w), Some(&w)].into_iter().enumerate() {
                assert_eq!(mapped(&s, &d[i]), want.map(|k| k.wallet.clone()), "device {i}");
            }
        }
        for k in &d {
            assert_eq!(s.get_device_revoked_at_for(&k.device, &w.wallet).unwrap(), Some(5_000));
            assert_eq!(s.get_device_revoked_at_for(&k.device, &other.wallet).unwrap(), None, "never another wallet's");
        }
    }

    // l2-node 0.158.1: envelopes naming devices of two wallets in turn must not
    // make the cleanup read a wallet's evidence more than once.
    #[test]
    fn the_device_authored_purge_reads_each_wallet_once() {
        let dir = tempfile::TempDir::new().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let (a, b, author) = (key(1), key(2), key(3));
        let d: Vec<K> = (10..14).map(key).collect();
        for (i, k) in d.iter().enumerate() {
            s.register_device(&chain_claim(if i % 2 == 0 { &a } else { &b }, k, 1_000, "")).unwrap();
        }
        // 0 and 1 are also linked by their wallets, 2 and 3 are not.
        store_l2_delegation(&s, &a, &d[0], 500);
        store_l2_delegation(&s, &b, &d[1], 500);
        for i in 0..40u64 {
            store_delegation_by(&s, &a, &author.device, &d[i as usize % 4], 2_000 + i);
        }
        let loads = || crate::storage::link_evidence::LOADS.get();
        let before = loads();
        assert_eq!(purge_device_authored_delegations(&s).unwrap(), 2);
        assert_eq!(loads() - before, 2);
        for (k, want) in d.iter().zip([Some(&a), Some(&b), None, None]) {
            assert_eq!(mapped(&s, k), want.map(|w| w.wallet.clone()));
        }
        let left = s.prefix_iter_cf(cf::IDENTITY_ENVELOPES, &[], 100).unwrap();
        assert_eq!(left.len(), 2, "only the wallets' own delegations are still served");
        assert_eq!(s.get_stat(state_keys::DEVICE_AUTHORED_DELEGATIONS_PURGED_V1).unwrap(), 1);
        // Interrupted while removing index rows: the retry finishes the rest.
        store_delegation_by(&s, &a, &author.device, &d[2], 3_000);
        assert_eq!(purge_device_authored_delegations(&s).unwrap(), 0);
        assert_eq!(s.prefix_iter_cf(cf::IDENTITY_ENVELOPES, &[], 100).unwrap().len(), 2);
    }

    // Security audit: a pre-0.142.0 registration signed by the device itself
    // is not kept because of a limited or revoked on-chain delegation.
    #[test]
    fn a_limited_or_revoked_chain_row_does_not_keep_a_device_signed_registration() {
        let dir = tempfile::TempDir::new().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let (w, d1, d2, d3) = (key(1), key(2), key(3), key(4));
        for d in [&d1, &d2, &d3] {
            s.register_device(&row(d, &w, &d.sk, &current(d, &w), &d.hex)).unwrap();
        }
        chain_row(&s, &w, &d1, 1, 0, true);
        chain_row(&s, &w, &d2, 7, 0, false);
        chain_row(&s, &w, &d3, 7, 0, true);
        s.anchored_delegate(&crate::storage::anchored_state::AnchoredDelegation {
            created_at: 1,
            device_key: d2.hex.clone(),
            expires_at: 0,
            permissions: 7,
            revoked_at: 0,
            user: w.wallet.clone(),
        })
        .unwrap();
        s.anchored_revoke(&w.wallet, &d2.hex, 5).unwrap();
        assert_eq!(purge_unauthorized_device_registrations(&s, "testnet").unwrap(), 2);
        assert_eq!((mapped(&s, &d1), mapped(&s, &d2)), (None, None));
        let tombstone = |d: &K| s.get_device_revoked_at_for(&d.device, &w.wallet).unwrap();
        assert_eq!((tombstone(&d1), tombstone(&d2)), (None, Some(5_000)));
        assert_eq!(mapped(&s, &d3), Some(w.wallet.clone()));
    }

    #[test]
    fn forward_map_is_deleted_only_when_it_points_at_the_same_wallet() {
        let dir = tempfile::TempDir::new().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let (w, other, d) = (key(1), key(2), key(3));
        s.register_device(&row(&d, &w, &d.sk, &current(&d, &w), &d.hex)).unwrap();
        // The forward map has since moved to another wallet (stale reverse row).
        s.put_cf(cf::DEVICE_WALLET_MAP, d.device.as_bytes(), other.wallet.as_bytes()).unwrap();
        assert_eq!(purge_unauthorized_device_registrations(&s, "testnet").unwrap(), 1);
        assert_eq!(mapped(&s, &d), Some(other.wallet.clone()), "other wallet's mapping untouched");
        assert!(s.list_devices(&w.wallet).unwrap().is_empty(), "stale reverse row deleted by its own key");
    }
}

/// Pure planning step for the device-enc-key tombstone reaper (audit final
/// pre-mainnet W15): given a batch of `DEVICE_ENC_KEYS` rows and a cutoff,
/// returns the keys to delete (capped at `batch_limit`) and the next cursor
/// to resume from. No I/O — same factoring rationale as the DM/notification
/// reapers' planner functions.
///
/// Unlike those two, `DEVICE_ENC_KEYS` keys embed NO timestamp (they're
/// `wallet ++ 0xFF ++ enc_pub_hex`) — the timestamp is value-only, in the
/// stored JSON's `"ts"` field. So this planner must decode each row's value
/// rather than parse timestamp bytes out of the key, and there's no useful
/// key ordering to exploit for a "skip whole non-expired group" shortcut
/// the way the DM reaper's Pass A has — every row in the batch is decoded
/// and checked individually.
///
/// Only SUPERSEDE tombstones (a device rotated to a new key) expire. An
/// explicit revoke tombstone is kept forever since l2-node 0.156.0: once it
/// was reaped, the next re-binding of that (possibly compromised) key made it
/// active again.
///
/// **Critical invariant**: only a row with `"revoked": true` may EVER be
/// deleted, regardless of `"ts"`. A row with `"revoked": false` (or the
/// field absent/malformed) is an ACTIVE device encryption key — it has no
/// TTL, and deleting one would break real E2E encryption for that device.
/// Getting this backwards is the one way this reaper could cause an actual
/// security regression rather than just a missed cleanup.
/// Whether a `DEVICE_ENC_KEYS` row may be reaped at `cutoff_ms` — evaluated
/// at planning AND again under `Storage::enc_key_lock` right before the
/// delete (security audit round 1, finding 4: a concurrent recompute can
/// reactivate a planned row).
///
/// Only a SUPERSEDE row expires, aged by when it was superseded
/// (`revoked_at`; since l2-node 0.156.0 a row's `ts` is its OWN binding time,
/// which can be far older). Never: an active key; a pre-0.156 explicit
/// revoke row (it keeps the key revoked until the startup rebuild moves it);
/// a row with KEM history (`kem_seen`) — a later explicit revoke of that
/// `enc_pub` must still be able to retire its KEM keys.
fn device_enc_row_reapable(record: &serde_json::Value, cutoff_ms: u64) -> bool {
    if !record.get("revoked").and_then(|v| v.as_bool()).unwrap_or(false) {
        return false;
    }
    if record.as_object().and_then(crate::messages::enc_keys::legacy_revoked_at).is_some() {
        return false;
    }
    if record.get("kem_seen").and_then(|k| k.as_array()).is_some_and(|a| !a.is_empty()) {
        return false;
    }
    record
        .get("revoked_at")
        .or_else(|| record.get("ts"))
        .and_then(|v| v.as_u64())
        .is_some_and(|t| t < cutoff_ms)
}

fn plan_device_enc_tombstone_reap(
    rows: &[(Vec<u8>, Vec<u8>)],
    cutoff_ms: u64,
    batch_limit: usize,
) -> (Vec<Vec<u8>>, Option<Vec<u8>>) {
    if rows.is_empty() {
        return (Vec::new(), None);
    }
    let mut to_delete = Vec::new();
    let mut last_key: &[u8] = &rows[0].0;
    for (key, value) in rows {
        // See the W11/W31 lesson (feedback_backend_rust_patterns): only
        // advance `last_key` for rows actually examined this iteration.
        if to_delete.len() >= batch_limit {
            break;
        }
        last_key = key;
        let Ok(record) = serde_json::from_slice::<serde_json::Value>(value) else {
            continue; // malformed value — not this reaper's job to fix
        };
        if device_enc_row_reapable(&record, cutoff_ms) {
            to_delete.push(key.clone());
        }
    }
    let mut next_cursor = last_key.to_vec();
    next_cursor.push(0); // sorts immediately after `last_key` itself
    (to_delete, Some(next_cursor))
}

/// Device-enc-key tombstone reaper (audit final pre-mainnet W15, l2-node
/// 0.105.0+): sweeps `DEVICE_ENC_KEYS` for tombstoned (`"revoked": true`)
/// rows older than `[device_enc] tombstone_retention_days`, deleting them.
/// Before this, every accepted `DeviceEncBinding`/`DeviceEncRevoke` wrote a
/// permanent row — active or immediately superseded/revoked — and nothing
/// ever pruned an old tombstone. Combined with the `DeviceEnc` rate
/// category (`messages/router.rs`), this closes the finding from both the
/// ingest side (rate limit) and the storage side (this reaper).
///
/// Batch-capped with a persisted cursor, same shape as the DM/notification
/// reapers. `tombstone_retention_days == 0` means "unlimited" — disables
/// the sweep.
fn reap_device_enc_tombstones(storage: &Storage, tombstone_retention_days: u64) {
    if tombstone_retention_days == 0 {
        return;
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let cutoff_ms =
        now_ms.saturating_sub(tombstone_retention_days.saturating_mul(24 * 3600 * 1000));
    let cursor = storage
        .get_cf(
            crate::storage::schema::cf::NODE_STATE,
            state_keys::DEVICE_ENC_TOMBSTONE_REAP_CURSOR,
        )
        .ok()
        .flatten()
        .unwrap_or_default();
    let rows = match storage.iter_cf_from(
        crate::storage::schema::cf::DEVICE_ENC_KEYS,
        &cursor,
        &[],
        DEVICE_ENC_REAP_MAX_ROWS_EXAMINED,
    ) {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, "reap_device_enc_tombstones: scan failed");
            return;
        }
    };
    let (to_delete, next_cursor) =
        plan_device_enc_tombstone_reap(&rows, cutoff_ms, DEVICE_ENC_REAP_BATCH_LIMIT);
    for key in &to_delete {
        let _guard = storage.enc_key_lock();
        let still = storage
            .get_cf(crate::storage::schema::cf::DEVICE_ENC_KEYS, key)
            .ok()
            .flatten()
            .and_then(|v| serde_json::from_slice::<serde_json::Value>(&v).ok())
            .is_some_and(|r| device_enc_row_reapable(&r, cutoff_ms));
        if still {
            let _ = storage.delete_cf(crate::storage::schema::cf::DEVICE_ENC_KEYS, key);
        }
    }
    match next_cursor {
        Some(nc) => {
            let _ = storage.put_cf(
                crate::storage::schema::cf::NODE_STATE,
                state_keys::DEVICE_ENC_TOMBSTONE_REAP_CURSOR,
                &nc,
            );
        }
        None => {
            let _ = storage.delete_cf(
                crate::storage::schema::cf::NODE_STATE,
                state_keys::DEVICE_ENC_TOMBSTONE_REAP_CURSOR,
            );
        }
    }
}

/// Pending-channel-delete-claim reaper (audit final pre-mainnet W14): max
/// rows actually DELETED per sweep. Same magnitude as the device-enc
/// reaper — `ChannelDelete` is verified-identity-gated and rate-limited
/// (30/hour, `ChannelAdmin`), so this CF grows slowly; the cap is a
/// wall-clock/backlog-drain safety net, not a routinely-hit limit.
const CHANNEL_DELETE_CLAIM_REAP_BATCH_LIMIT: usize = 2_000;
/// Pending-channel-delete-claim reaper: max rows FETCHED/examined per sweep.
const CHANNEL_DELETE_CLAIM_REAP_MAX_ROWS_EXAMINED: usize = 20_000;

/// Pure planning step for the pending-channel-delete-claim reaper (audit
/// final pre-mainnet W14): given a batch of `PENDING_CHANNEL_DELETES` rows
/// (keyed `channel_id_be8`, valued `{"claimant","requested_at"}` JSON) and a
/// cutoff, returns the keys to delete (capped at `batch_limit`) and the next
/// cursor to resume from. No I/O — same factoring rationale as the other
/// reapers this session. Unlike the device-enc reaper, there's no
/// never-delete invariant to protect here: an expired, still-unclaimed
/// pending row is just a claim that never got consumed by a matching
/// `ChannelCreate` — dropping it only means a legitimately-late create (past
/// `[channel_delete] pending_retention_hours`) resurrects the channel
/// instead of converging to deleted, at which point the creator can simply
/// re-issue the delete (the channel exists locally by then, so it applies
/// immediately via the normal, non-deferred path).
fn plan_channel_delete_claim_reap(
    rows: &[(Vec<u8>, Vec<u8>)],
    cutoff_ms: u64,
    batch_limit: usize,
) -> (Vec<Vec<u8>>, Option<Vec<u8>>) {
    if rows.is_empty() {
        return (Vec::new(), None);
    }
    let mut to_delete = Vec::new();
    let mut last_key: &[u8] = &rows[0].0;
    for (key, value) in rows {
        // See the W11/W31/W15 lesson (feedback_backend_rust_patterns): only
        // advance `last_key` for rows actually examined this iteration.
        if to_delete.len() >= batch_limit {
            break;
        }
        last_key = key;
        let Ok(record) = serde_json::from_slice::<serde_json::Value>(value) else {
            continue; // malformed value — not this reaper's job to fix
        };
        let requested_at = record.get("requested_at").and_then(|v| v.as_u64());
        match requested_at {
            Some(ts) if ts < cutoff_ms => to_delete.push(key.clone()),
            _ => {} // no timestamp, or not expired yet — leave it
        }
    }
    let mut next_cursor = last_key.to_vec();
    next_cursor.push(0); // sorts immediately after `last_key` itself
    (to_delete, Some(next_cursor))
}

/// Pending-channel-delete-claim reaper (audit final pre-mainnet W14,
/// l2-node 0.106.0+): sweeps `PENDING_CHANNEL_DELETES` for claims older
/// than `[channel_delete] pending_retention_hours`, deleting them. A claim
/// is recorded when a signed `ChannelDelete` arrives for a `channel_id`
/// this node doesn't know about yet (out-of-order gossip / chain-scan lag)
/// — normally consumed the moment the channel is actually created (see
/// `messages::router::channel_delete_claim_matches` and its two call
/// sites); this reaper only cleans up claims that were never consumed
/// because no matching create ever arrived (a fake/never-used channel_id,
/// or one that genuinely never got created).
///
/// Batch-capped with a persisted cursor, same shape as the other reapers
/// this session. `pending_retention_hours == 0` means "unlimited" —
/// disables the sweep.
fn reap_channel_delete_claims(storage: &Storage, pending_retention_hours: u64) {
    if pending_retention_hours == 0 {
        return;
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let cutoff_ms = now_ms.saturating_sub(pending_retention_hours.saturating_mul(3_600_000));
    let cursor = storage
        .get_cf(
            crate::storage::schema::cf::NODE_STATE,
            state_keys::CHANNEL_DELETE_CLAIM_REAP_CURSOR,
        )
        .ok()
        .flatten()
        .unwrap_or_default();
    let rows = match storage.iter_cf_from(
        crate::storage::schema::cf::PENDING_CHANNEL_DELETES,
        &cursor,
        &[],
        CHANNEL_DELETE_CLAIM_REAP_MAX_ROWS_EXAMINED,
    ) {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, "reap_channel_delete_claims: scan failed");
            return;
        }
    };
    let (to_delete, next_cursor) =
        plan_channel_delete_claim_reap(&rows, cutoff_ms, CHANNEL_DELETE_CLAIM_REAP_BATCH_LIMIT);
    for key in &to_delete {
        let _ = storage.delete_cf(crate::storage::schema::cf::PENDING_CHANNEL_DELETES, key);
    }
    match next_cursor {
        Some(nc) => {
            let _ = storage.put_cf(
                crate::storage::schema::cf::NODE_STATE,
                state_keys::CHANNEL_DELETE_CLAIM_REAP_CURSOR,
                &nc,
            );
        }
        None => {
            let _ = storage.delete_cf(
                crate::storage::schema::cf::NODE_STATE,
                state_keys::CHANNEL_DELETE_CLAIM_REAP_CURSOR,
            );
        }
    }
}

/// One pass of the private-channel purge reaper (l2-node 0.149.0,
/// `storage::channel_purge`): start due purges and delete up to
/// `batch_rows` rows, then account the pass in the
/// `private_channels_purged_total` / `private_channel_purge_rows_total`
/// metrics. Never fatal: a failed pass resumes from the persisted cursor
/// on the next tick.
fn run_private_channel_purge(
    storage: &Storage,
    batch_rows: u64,
    counters: &crate::metrics::counters::NetworkCounters,
) {
    match storage.run_private_channel_purge_pass(crate::util::now_ms(), batch_rows) {
        Ok(r) => {
            counters.add_private_channel_purge(r.completed as u64, r.rows);
            if r != crate::storage::channel_purge::PurgePassReport::default() {
                info!(
                    started = r.started,
                    cancelled = r.cancelled,
                    aborted = r.aborted,
                    completed = r.completed,
                    rows = r.rows,
                    "Private-channel purge pass"
                );
            }
        }
        Err(e) => warn!(error = %e, "Private-channel purge pass failed; retried next tick"),
    }
}

/// Pending-channel-member-removal-claim reaper batch cap (W18 residual) —
/// same numbers as `CHANNEL_DELETE_CLAIM_REAP_BATCH_LIMIT`/`_MAX_ROWS_EXAMINED`,
/// same rationale (`ChannelKick`/`Ban`/`Leave` also require on-chain-verified
/// identity and sit in low-frequency rate categories, so this CF also grows
/// slowly; the cap is a backlog-drain safety net, not a routinely-hit limit).
const CHANNEL_MEMBER_REMOVAL_REAP_BATCH_LIMIT: usize = 2_000;
const CHANNEL_MEMBER_REMOVAL_REAP_MAX_ROWS_EXAMINED: usize = 20_000;

/// Pure planning step for the pending-channel-member-removal-claim reaper
/// (W18 residual, found + fixed 2026-08-19). Structurally identical to
/// `plan_channel_delete_claim_reap` but the value is a raw 8-byte BE
/// `requested_at` (no JSON — see `PENDING_CHANNEL_MEMBER_REMOVALS`'s schema
/// doc comment), not a JSON record. Same "no never-delete invariant" shape:
/// an expired, still-unclaimed pending row just means a legitimately-late
/// `ChannelCreate` won't have this removal replayed against it — acceptable
/// same as the sibling reaper's own reasoning.
fn plan_channel_member_removal_reap(
    rows: &[(Vec<u8>, Vec<u8>)],
    cutoff_ms: u64,
    batch_limit: usize,
) -> (Vec<Vec<u8>>, Option<Vec<u8>>) {
    if rows.is_empty() {
        return (Vec::new(), None);
    }
    let mut to_delete = Vec::new();
    let mut last_key: &[u8] = &rows[0].0;
    for (key, value) in rows {
        // Only advance `last_key` for rows actually examined this iteration
        // (feedback_backend_rust_patterns cursor-correctness lesson).
        if to_delete.len() >= batch_limit {
            break;
        }
        last_key = key;
        let Ok(ts_bytes) = <[u8; 8]>::try_from(value.as_slice()) else {
            continue; // malformed value — not this reaper's job to fix
        };
        let requested_at = u64::from_be_bytes(ts_bytes);
        if requested_at < cutoff_ms {
            to_delete.push(key.clone());
        }
    }
    let mut next_cursor = last_key.to_vec();
    next_cursor.push(0); // sorts immediately after `last_key` itself
    (to_delete, Some(next_cursor))
}

/// Pending-channel-member-removal-claim reaper (W18 residual, l2-node
/// 0.108.0+): sweeps `PENDING_CHANNEL_MEMBER_REMOVALS` for claims older than
/// `[channel_member_removal] pending_retention_hours`, deleting them. A claim
/// is recorded when a `ChannelKick`/`Ban`/`Leave` arrives for a `channel_id`
/// this node doesn't know about yet — normally consumed the moment the
/// channel is actually created (see
/// `Storage::take_pending_channel_member_removals` and its two call sites);
/// this reaper only cleans up claims that were never consumed because no
/// matching create ever arrived.
fn reap_channel_member_removal_claims(storage: &Storage, pending_retention_hours: u64) {
    if pending_retention_hours == 0 {
        return;
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let cutoff_ms = now_ms.saturating_sub(pending_retention_hours.saturating_mul(3_600_000));
    let cursor = storage
        .get_cf(
            crate::storage::schema::cf::NODE_STATE,
            state_keys::CHANNEL_MEMBER_REMOVAL_REAP_CURSOR,
        )
        .ok()
        .flatten()
        .unwrap_or_default();
    let rows = match storage.iter_cf_from(
        crate::storage::schema::cf::PENDING_CHANNEL_MEMBER_REMOVALS,
        &cursor,
        &[],
        CHANNEL_MEMBER_REMOVAL_REAP_MAX_ROWS_EXAMINED,
    ) {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, "reap_channel_member_removal_claims: scan failed");
            return;
        }
    };
    let (to_delete, next_cursor) = plan_channel_member_removal_reap(
        &rows,
        cutoff_ms,
        CHANNEL_MEMBER_REMOVAL_REAP_BATCH_LIMIT,
    );
    for key in &to_delete {
        let _ = storage.delete_cf(crate::storage::schema::cf::PENDING_CHANNEL_MEMBER_REMOVALS, key);
    }
    match next_cursor {
        Some(nc) => {
            let _ = storage.put_cf(
                crate::storage::schema::cf::NODE_STATE,
                state_keys::CHANNEL_MEMBER_REMOVAL_REAP_CURSOR,
                &nc,
            );
        }
        None => {
            let _ = storage.delete_cf(
                crate::storage::schema::cf::NODE_STATE,
                state_keys::CHANNEL_MEMBER_REMOVAL_REAP_CURSOR,
            );
        }
    }
}

/// How often the node looks whether a device was newly linked.
const DEVICE_MEMBERSHIP_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);
/// Full pass without a new link.
const DEVICE_MEMBERSHIP_FULL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(3600);

/// One full pass of `Storage::settle_device_bans`. `false` when it stopped early.
async fn settle_device_bans(state: &std::sync::Arc<crate::api::state::AppState>) -> bool {
    let mut cursor = Vec::new();
    let mut removed = 0usize;
    loop {
        let storage = state.storage.clone();
        let page = tokio::task::spawn_blocking(move || {
            storage.settle_device_bans(&cursor, crate::storage::device_members::SETTLE_PAGE)
        })
        .await;
        let page = match page {
            Ok(Ok(p)) => p,
            Ok(Err(e)) => {
                warn!(error = %e, "device bans: pass stopped");
                return false;
            }
            Err(e) => {
                warn!(error = %e, "device bans: pass failed");
                return false;
            }
        };
        removed += page.removed.len();
        if let Some(engine) = &state.notification_engine {
            for (i, (channel_id, wallet)) in page.removed.iter().enumerate() {
                // Never a burst that overruns the WebSocket queues.
                if i % 50 == 49 {
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                }
                engine.channel_bots_invalidate(*channel_id).await;
                engine.broadcast_channel_membership_change(*channel_id, "ban", wallet);
            }
        }
        match page.next {
            Some(next) => cursor = next,
            None => break,
        }
    }
    if removed > 0 {
        info!(removed, "removed wallets from channels their device is banned from");
    }
    true
}

/// One full pass of `Storage::settle_device_memberships`. Announces every
/// wallet that became a member as a join, so that members' apps pass it the
/// channel key. An error ends the pass (`false`); the next one starts over.
async fn settle_device_memberships(state: &std::sync::Arc<crate::api::state::AppState>) -> bool {
    // Bans first: a banned device must not make its wallet a member.
    if !settle_device_bans(state).await {
        return false;
    }
    let mut cursor = Vec::new();
    let (mut moved, mut dropped, mut complete) = (0usize, 0usize, false);
    loop {
        let storage = state.storage.clone();
        let page = tokio::task::spawn_blocking(move || {
            storage.settle_device_memberships(&cursor, crate::storage::device_members::SETTLE_PAGE)
        })
        .await;
        let page = match page {
            Ok(Ok(p)) => p,
            Ok(Err(e)) => {
                warn!(error = %e, "device memberships: pass stopped");
                break;
            }
            Err(e) => {
                warn!(error = %e, "device memberships: pass failed");
                break;
            }
        };
        moved += page.joined.len();
        dropped += page.dropped.len();
        if let Some(engine) = &state.notification_engine {
            for channel_id in &page.dropped {
                engine.channel_bots_invalidate(*channel_id).await;
            }
            for (i, (channel_id, wallet)) in page.joined.iter().enumerate() {
                // Never a burst that overruns the WebSocket queues.
                if i % 50 == 49 {
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                }
                engine.channel_bots_invalidate(*channel_id).await;
                engine.broadcast_channel_membership_change(*channel_id, "join", wallet);
            }
        }
        match page.next {
            Some(next) => cursor = next,
            None => {
                complete = true;
                break;
            }
        }
    }
    if moved + dropped > 0 {
        info!(moved, dropped, "settled channel memberships of newly linked devices");
    }
    complete
}

/// Spawns `fut`, plus a lightweight second task that awaits its completion
/// purely to surface a genuine panic through structured logging (audit
/// final pre-mainnet W17). tokio's default panic hook only prints to raw
/// stderr, invisible to anything consuming `tracing` output — so a panic in
/// a non-critical background subsystem (alert engine, sc_discovery, etc.)
/// previously left no trace in logs at all. This is visibility-only, NOT
/// fail-fast: unlike the three CRITICAL tasks (network/chain/api, handled
/// directly in `Node::run`'s shutdown select), a panic here is logged but
/// does not bring down the node — losing one of these degrades a specific
/// feature, it doesn't make the node non-functional.
///
/// Returns an `AbortHandle` (not the full `JoinHandle`, which the watcher
/// task owns) so callers that need to abort this task at shutdown still
/// can — `AbortHandle::abort()` works independently of who, if anyone, is
/// awaiting the underlying `JoinHandle`.
fn spawn_supervised<F>(name: &'static str, fut: F) -> tokio::task::AbortHandle
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    supervise_handle(name, tokio::spawn(fut))
}

/// Like `spawn_supervised`, but for a task that was already spawned
/// elsewhere and has returned its `JoinHandle` (e.g.
/// `MediaLimiter::spawn_sweep_task`, which calls `tokio::spawn` internally)
/// rather than being spawned directly by the caller.
fn supervise_handle(
    name: &'static str,
    handle: tokio::task::JoinHandle<()>,
) -> tokio::task::AbortHandle {
    let abort_handle = handle.abort_handle();
    tokio::spawn(async move {
        if let Err(e) = handle.await {
            // Don't misreport an INTENTIONAL abort (shutdown cleanup calls
            // .abort() on every task) as a panic — JoinError::is_cancelled()
            // distinguishes the two cleanly.
            if !e.is_cancelled() {
                tracing::error!(task = name, error = %e, "background task panicked");
            }
        }
    });
    abort_handle
}

/// Max `MESSAGES` rows the key-commit migration's `msg_id` back-fill scans
/// per boot (l2-node 0.143.0); larger databases resume on the next start.
const KEY_COMMITS_MIGRATION_BUDGET: usize = 5_000_000;

/// Max `MESSAGES` rows the deletion-request re-index (l2-node 0.151.0,
/// `Storage::backfill_deletion_requests`) examines per boot; larger
/// databases resume on the next start. Same order as the key-commit
/// migration — one top-level envelope decode per row.
const DELETION_REQUESTS_INDEX_BUDGET_PER_BOOT: usize = 5_000_000;

/// Max `MESSAGES` rows EACH of the l2-node 0.152.0 (G6) indexing
/// migrations (`Storage::backfill_channel_meta_v4`,
/// `Storage::backfill_chat_reaction_index`, and since 0.153.0
/// `Storage::backfill_dm_sync_v11`) examines per boot; larger
/// databases resume on the next start. Same order as the other
/// `MESSAGES`-scan migrations.
const G6_INDEX_BUDGET_PER_BOOT: usize = 5_000_000;

/// Pending GDPR deletion-request reaper cadence and per-pass bound (l2-node
/// 0.151.0, audit W1).
const PENDING_DELETION_REAP_INTERVAL_SECS: u64 = 900;
const PENDING_DELETION_REAP_BATCH: usize = 5_000;

/// Max `CHANNELS` ids queued for subscription after a snapshot bootstrap
/// (G8) — the same 100k bound `subscribe_stored_channels` uses at startup.
const SNAPSHOT_SUBSCRIBE_CAP: usize = 100_000;

/// Send every `CHANNELS` id (at most `cap`, in key order) through the
/// channel-subscribe sender — the path chain discovery uses, handled by
/// `NetworkService::handle_channel_subscribe_request` (which respects the
/// private-channel lifecycle and is idempotent). Used after a successful
/// snapshot bootstrap (G8, l2-node 0.151.0). Returns how many were queued;
/// a storage error queues nothing (logged) and a closed receiver stops early.
fn enqueue_channel_subscriptions(
    storage: &Storage,
    tx: &tokio::sync::mpsc::UnboundedSender<u64>,
    cap: usize,
) -> usize {
    let rows = match storage.prefix_iter_cf(crate::storage::schema::cf::CHANNELS, &[], cap) {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, "Failed to list channels for post-snapshot subscription");
            return 0;
        }
    };
    let mut queued = 0usize;
    for (key, _) in &rows {
        let Ok(id) = <[u8; 8]>::try_from(key.as_slice()) else { continue };
        if tx.send(u64::from_be_bytes(id)).is_err() {
            break;
        }
        queued += 1;
    }
    queued
}

/// The running L2 node instance.
pub struct Node {
    /// Node configuration.
    pub config: Config,
    /// Persistent storage (RocksDB).
    pub storage: Storage,
    /// Node's Ed25519 signing key (for node-to-node communication).
    pub signing_key: SigningKey,
    /// Node ID: Base58(SHA-256(public_key)[:20]).
    pub node_id: String,
    /// Local Lamport clock counter (atomic for concurrent access).
    pub lamport_counter: Arc<AtomicU64>,
    /// Shutdown signal sender.
    shutdown_tx: tokio::sync::broadcast::Sender<()>,
}

impl Node {
    /// Initialize a new node from configuration.
    ///
    /// Opens storage, loads or generates the node identity key,
    /// and prepares all components for startup.
    pub async fn init(config: Config) -> Result<Self> {
        // Ensure data directory exists with restrictive permissions
        let data_dir = &config.node.data_dir;
        std::fs::create_dir_all(data_dir)
            .with_context(|| format!("creating data directory: {}", data_dir.display()))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o700);
            std::fs::set_permissions(data_dir, perms)
                .with_context(|| "setting data directory permissions")?;
        }

        // Open storage
        let db_path = data_dir.join("db");
        // Before the open: it would create an empty database if a rollback
        // was interrupted while `db` was moved aside.
        finish_interrupted_rollback(&db_path)?;
        let storage =
            Storage::open(&db_path).with_context(|| "opening RocksDB storage")?;

        // Phase 2 snapshot bootstrap crash recovery — detect a half-applied
        // snapshot and restore from the rollback checkpoint before we touch
        // the DB further. The window is: rollback dir persisted, destructive
        // apply ops began, but the SNAPSHOT_APPLIED_AT_HEIGHT sentinel was
        // never written. See spec 11-snapshot-sync.md §5a.6.
        let storage = check_snapshot_apply_recovery(storage, &db_path)?;

        // Refuse to run a data directory against another network's chain
        // before anything (scanner, gossip, migrations) writes to it.
        check_chain_binding(&storage, &config)?;

        // Load or generate node identity key
        let signing_key = load_or_generate_key(&storage)?;
        let node_id = crypto::compute_node_id(&signing_key.verifying_key());

        // Rebuild stat counters if they're zero but data exists
        // (handles first upgrade from pre-stats versions)
        let has_v2_counters = storage.get_stat(state_keys::COUNTERS_V2)? > 0;
        if !has_v2_counters {
            if let Err(e) = storage.rebuild_stat_counters() {
                warn!(error = %e, "Failed to rebuild stat counters");
            }
        }

        // The user and channel counters are recounted at every start (up to a
        // row limit), so a wrong value, e.g. from a snapshot import before
        // 0.158.2, repairs itself.
        if let Err(e) = storage.recount_users_and_channels_at_start() {
            warn!(error = %e, "Failed to recount users and channels");
        }
        // Likewise the direct-message inboxes: a lost slot would be lost for good.
        match storage.dm_recount(crate::storage::rocks::MAX_STARTUP_RECOUNT_ROWS as usize) {
            Ok(true) => {}
            Ok(false) => info!("Too many direct messages to recount; keeping the stored counters"),
            Err(e) => warn!(error = %e, "Failed to recount direct-message inboxes"),
        }

        // Normalize channel_type values from string to u8 (one-time migration)
        let ct_normalized = storage.get_stat(state_keys::CHANNEL_TYPE_NORMALIZED)? > 0;
        if !ct_normalized {
            if let Err(e) = storage.normalize_channel_types() {
                warn!(error = %e, "Failed to normalize channel_type values");
            }
        }

        // Backfill DEVICE_WALLET_MAP from DELEGATIONS (one-time migration)
        let dm_backfilled = storage.get_stat(state_keys::DELEGATION_MAP_BACKFILLED)? > 0;
        if !dm_backfilled {
            if let Err(e) = storage.backfill_delegation_map() {
                warn!(error = %e, "Failed to backfill delegation map");
            }
        }

        // Migrate device addresses from klv1... to ogd1... prefix (one-time migration)
        let hrp_migrated = storage.get_stat(state_keys::DEVICE_HRP_MIGRATED)? > 0;
        if !hrp_migrated {
            if let Err(e) = storage.migrate_device_hrp() {
                warn!(error = %e, "Failed to migrate device address HRP");
            }
        }

        // Rebuild reaction-count CFs with the v2 length-prefixed key format
        // (audit 2026-06-07 C3). Recounts from the per-reaction CFs (source of
        // truth), so old unframed count keys are cleared. One-time migration.
        let reaction_counts_v2 = storage.get_stat(state_keys::REACTION_COUNT_KEYV2)? > 0;
        if !reaction_counts_v2 {
            if let Err(e) = storage.migrate_reaction_count_keys() {
                warn!(error = %e, "Failed to rebuild reaction-count keys (v2)");
            }
        }

        // Backfill USERS_BY_NAME prefix index from USERS (one-time migration).
        // Required so the v0.32.0 mention-autocomplete endpoint returns
        // pre-existing users immediately, not just users who update their
        // profile after the upgrade.
        let users_by_name_backfilled = storage.get_stat(state_keys::USERS_BY_NAME_BACKFILLED)? > 0;
        if !users_by_name_backfilled {
            if let Err(e) = storage.backfill_users_by_name() {
                warn!(error = %e, "Failed to backfill USERS_BY_NAME index");
            }
        }

        // Backfill IDENTITY_ENVELOPES from MESSAGES (one-time, P-1 identity-sync).
        // Runs after the delegation-map backfill above so device-authored
        // profile/follow envelopes resolve to their wallet. Lets a node upgraded
        // with history serve pre-existing delegations/profiles/follows.
        let identity_envelopes_indexed =
            storage.get_stat(state_keys::IDENTITY_ENVELOPES_INDEXED)? > 0;
        if !identity_envelopes_indexed {
            if let Err(e) = storage.backfill_identity_envelopes() {
                warn!(error = %e, "Failed to backfill IDENTITY_ENVELOPES index");
            }
        }

        // l2-node 0.142.0 (B1): purge device mappings only the removed K5
        // device-signed registration fallback could have created. Runs
        // after the IDENTITY_ENVELOPES backfill (its dual-signed envelopes keep a row)
        // and before any IdentityResolver exists (no cache to invalidate).
        // Skipped (sentinel NOT set) until the IDENTITY_ENVELOPES index
        // exists — its envelopes are one of the purge's keep-reasons.
        if storage.get_stat(state_keys::DEVICE_REGISTRATIONS_PURGED_V2)? == 0
            && storage.get_stat(state_keys::IDENTITY_ENVELOPES_INDEXED)? > 0
        {
            match purge_unauthorized_device_registrations(&storage, config.network_id()) {
                Ok(n) => info!(purged = n, "Device-registration purge (removed K5 fallback) complete"),
                Err(e) => warn!(error = %e, "Device-registration purge failed; will retry next start"),
            }
        }

        // l2-node 0.158.0: unlink devices the wallet never authorised — linked
        // by another device, or by a limited on-chain delegation. Both need
        // the IDENTITY_ENVELOPES index (their keep-evidence) and run after the
        // purge above, which removes device-signed registration rows.
        if storage.get_stat(state_keys::IDENTITY_ENVELOPES_INDEXED)? > 0 {
            if storage.get_stat(state_keys::DEVICE_AUTHORED_DELEGATIONS_PURGED_V1)? == 0 {
                match purge_device_authored_delegations(&storage) {
                    Ok(n) => info!(unlinked = n, "Device-authored delegation purge complete"),
                    Err(e) => warn!(error = %e, "Device-authored delegation purge failed; will retry next start"),
                }
            }
            // l2-node 0.164.0: one stored envelope per delegation claim.
            if storage.get_stat(state_keys::DELEGATION_COPIES_DROPPED_V1)? == 0 {
                match drop_delegation_copies(&storage, config.network_id()) {
                    Ok(n) => info!(dropped = n, "Cleanup of delegation copies complete"),
                    Err(e) => warn!(error = %e, "Cleanup of delegation copies failed; will retry next start"),
                }
            }
            match check_chain_delegations(&storage) {
                Ok((checked, 0)) => debug!(checked, "On-chain delegations checked"),
                Ok((checked, failed)) => warn!(checked, failed, "Some on-chain delegations could not be checked"),
                Err(e) => warn!(error = %e, "On-chain delegation check failed; will retry next start"),
            }
        }

        // l2-node 0.156.0: rebuild the enc-key directory from the stored
        // signed envelopes (revokes the old reaper deleted, keys re-bound
        // after their revoke, supersedes they caused, missing msg_ids). Needs
        // the IDENTITY_ENVELOPES index, like the purge above.
        // Off the boot path (security audit round 1, finding 3): its own
        // thread, per-wallet locking and a resume cursor.
        if storage.get_stat(state_keys::ENC_KEY_DIRECTORY_REBUILT_V1)? == 0
            && storage.get_stat(state_keys::IDENTITY_ENVELOPES_INDEXED)? > 0
        {
            let (rebuild_storage, network) = (storage.clone(), config.network_id().to_string());
            let spawned = std::thread::Builder::new().name("enc-key-rebuild".into()).spawn(move || {
                info!("Enc-key directory rebuild started");
                match rebuild_enc_key_directory(&rebuild_storage, &network) {
                    Ok((revokes, bindings)) => info!(revokes, bindings, "Enc-key directory rebuild complete"),
                    Err(e) => warn!(error = %e, "Enc-key directory rebuild failed; resumes on the next start"),
                }
            });
            if let Err(e) = spawned {
                warn!(error = %e, "Enc-key directory rebuild could not start; retries on the next start");
            }
        }


        // Key-epoch arbitration migration (l2-node 0.143.0): `legacy` commit
        // rows for pre-existing channel key epochs + msg_id back-fill into
        // CHANNEL_KEYS records. NEVER fatal: every error is logged and boot
        // continues (Step 7h detects legacy epochs lazily, so correctness does
        // not depend on it); the sentinel is set only on full success, and a
        // budget-capped pass resumes from its cursor on the next start.
        match storage.get_stat(state_keys::KEY_COMMITS_MIGRATED_V1) {
            Ok(0) => {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                if let Err(e) = storage.migrate_channel_key_commits(KEY_COMMITS_MIGRATION_BUDGET, now_ms) {
                    warn!(error = %e, "Key-commit migration failed; will retry next start (node continues)");
                }
            }
            Ok(_) => {}
            Err(e) => warn!(error = %e, "Key-commit migration: sentinel read failed; skipping this start"),
        }

        // Backfill CHANNEL_META_MSGS from MESSAGES (one-time, P-3b channel
        // metadata) so the channel-history reconcile can serve channel
        // name/logo/membership to nodes that chain-discovered the channel.
        //
        // Security-audit finding (2026-10-01, round 3): `CHANNEL_META_INDEXED`
        // (no suffix) is already set on every node that has ever booted a
        // prior version — gating on it made the round-3 decode fix inside
        // `backfill_channel_meta` (array-encoded sdk-rust payloads were
        // silently never indexed) permanently unreachable, since the
        // migration would never run again. `_V2` re-runs it once more on
        // upgrade; the old key is left in place (harmless, nothing else
        // reads it) rather than reused, so this migration's history stays
        // legible.
        //
        // l2-node 0.140.0 (moderator propagation): bumped to `_V3` so the
        // widened type set (ChannelAddModerator/ChannelRemoveModerator)
        // also gets backfilled for envelopes already on disk.
        let channel_meta_indexed = storage.get_stat(state_keys::CHANNEL_META_INDEXED_V3)? > 0;
        if !channel_meta_indexed {
            if let Err(e) = storage.backfill_channel_meta() {
                warn!(error = %e, "Failed to backfill CHANNEL_META_MSGS index (v3)");
            }
        }

        // One-time purge of the retired CHANNEL_INVITES CF (private-channel
        // join gate, l2-node 0.140.0, B4): nothing writes or reads it any
        // more, and its rows were never pruned. Capped per boot so a huge
        // legacy CF can't stall startup; the sentinel is only written once
        // a pass finds less than a full batch (i.e. it has drained).
        match storage.run_channel_invites_purge(50_000) {
            Ok(0) => {}
            Ok(n) => info!(purged = n, "Purged retired CHANNEL_INVITES rows"),
            Err(e) => warn!(error = %e, "Failed to purge retired CHANNEL_INVITES rows"),
        }

        // Index "channels of a wallet" (l2-node 0.169.0). Must finish before
        // the API answers, or users would miss channels.
        match storage.rebuild_channels_by_member() {
            Ok((0, 0)) => {}
            Ok((added, removed)) => info!(added, removed, "Index of channels by member updated"),
            Err(e) => warn!(error = %e, "Updating the index of channels by member failed; channel lists may be incomplete until the next start"),
        }

        // Private-channel lifecycle (l2-node 0.149.0). Never fatal — every
        // failure only means "schedule nothing / keep everything":
        // 1. policy (grace + pinned set) before any membership write;
        // 2. one-time seeding of LOCAL_CHANNEL_HOMES (budget-capped per boot,
        //    resumable; scheduling stays off until it completes);
        // 3. re-seed from LOCAL_CHANNEL_FED (every boot — covers federations
        //    made while an older binary ran);
        // 4. rebuild of the LOCAL_CHANNEL_HOMES_BY_WALLET index (every boot,
        //    budget-capped and resumable — adds missing entries, removes
        //    orphans; l2-node 0.150.0, Phase E);
        // 5. downgrade re-arm + re-evaluation of pending rows.
        storage.set_private_channel_policy(
            crate::storage::channel_lifecycle::PrivateChannelPolicy::new(
                config.private_channels.purge_grace_hours,
                config.storage.pinned_channels.iter().copied(),
            ),
        );
        {
            let now_ms = crate::util::now_ms();
            match storage.run_private_channel_homes_seeding(
                crate::storage::channel_lifecycle::HOMES_SEED_BUDGET_PER_BOOT,
                now_ms,
            ) {
                Ok((n, true)) => {
                    if n > 0 {
                        info!(seeded = n, "Private-channel local-member evidence seeded");
                    }
                }
                Ok((n, false)) => info!(
                    seeded = n,
                    "Private-channel local-member seeding paused at its per-boot budget; resumes next start (no channel is scheduled for cleanup until it completes)"
                ),
                Err(e) => warn!(error = %e, "Private-channel local-member seeding failed; will retry next start"),
            }
            match storage.seed_local_channel_homes_from_fed(now_ms) {
                Ok(0) => {}
                Ok(n) => info!(seeded = n, "Private-channel local-member evidence re-seeded from federations"),
                Err(e) => warn!(error = %e, "Re-seeding local-member evidence from federations failed"),
            }
            match storage.rebuild_local_channel_homes_wallet_index(
                crate::storage::channel_lifecycle::HOMES_SEED_BUDGET_PER_BOOT,
            ) {
                Ok(r) => {
                    if r.added > 0 || r.orphans_removed > 0 || !r.done {
                        info!(
                            added = r.added,
                            orphans_removed = r.orphans_removed,
                            done = r.done,
                            "Private-channel local-homes wallet index rebuilt"
                        );
                    }
                }
                Err(e) => warn!(error = %e, "Rebuilding the local-homes wallet index failed; private-sync backfill for local-only members may be incomplete until next start"),
            }
            match storage.prepare_private_channel_lifecycle(now_ms) {
                Ok(r) => {
                    if r.rearmed {
                        warn!(
                            updated = r.updated,
                            "Another node binary advanced the chain since this release last ran; re-armed every pending private-channel cleanup deadline"
                        );
                    }
                    if r.cancelled > 0 {
                        info!(cancelled = r.cancelled, "Pending private-channel cleanups cancelled at startup (local member present)");
                    }
                }
                Err(e) => warn!(error = %e, "Private-channel lifecycle preparation failed"),
            }
        }

        // Backfill CHANNEL_EDIT_DELETE_MSGS/DM_EDIT_DELETE_MSGS/NEWS_EDIT_DELETE
        // from MESSAGES (one-time, audit final pre-mainnet W6) so edits/deletes
        // that predate this migration also propagate via reconcile/dm-sync/
        // news-sync backfill instead of being permanently unerasable on any
        // fresh/cold-joining node.
        let edit_delete_markers_indexed =
            storage.get_stat(state_keys::EDIT_DELETE_MARKERS_INDEXED)? > 0;
        if !edit_delete_markers_indexed {
            if let Err(e) = storage.backfill_edit_delete_markers() {
                warn!(error = %e, "Failed to backfill edit/delete marker indexes");
            }
        }

        // Re-index stored GDPR DeletionRequests (l2-node 0.151.0, G5): verified
        // DELETION_REQUESTS records (responders stop serving erased originals,
        // D4) plus the request in its target's edit/delete side-index so the
        // backfill ride-alongs carry it. Budget-capped per boot and resumable
        // (cursor in NODE_STATE); the sentinel is written once the MESSAGES
        // scan reaches the end.
        if storage.get_stat(state_keys::DELETION_REQUESTS_INDEXED)? == 0 {
            match storage.backfill_deletion_requests(DELETION_REQUESTS_INDEX_BUDGET_PER_BOOT) {
                Ok((n, true)) => {
                    if n > 0 {
                        info!(indexed = n, "Indexed stored deletion requests");
                    }
                }
                Ok((n, false)) => info!(
                    indexed = n,
                    "Deletion-request indexing paused at its per-boot budget; resumes next start"
                ),
                Err(e) => warn!(error = %e, "Failed to index stored deletion requests; will retry next start"),
            }
        }

        // Index stored pins / mutes into CHANNEL_META_MSGS and stored chat
        // reactions into CHAT_REACTION_MSGS (l2-node 0.152.0, G6) so the
        // metadata and reaction backfill ride-alongs also carry what predates
        // the upgrade. Each is budget-capped per boot and resumable (cursor in
        // NODE_STATE); its sentinel is written once its MESSAGES scan reaches
        // the end. Never fatal.
        if storage.get_stat(state_keys::CHANNEL_META_INDEXED_V4)? == 0 {
            match storage.backfill_channel_meta_v4(G6_INDEX_BUDGET_PER_BOOT) {
                Ok((n, true)) => {
                    if n > 0 {
                        info!(indexed = n, "Indexed stored pin/mute envelopes into CHANNEL_META_MSGS (v4)");
                    }
                }
                Ok((n, false)) => info!(
                    indexed = n,
                    "Pin/mute metadata indexing paused at its per-boot budget; resumes next start"
                ),
                Err(e) => warn!(error = %e, "Failed to index stored pin/mute envelopes; will retry next start"),
            }
        }
        if storage.get_stat(state_keys::CHAT_REACTIONS_INDEXED)? == 0 {
            match storage.backfill_chat_reaction_index(G6_INDEX_BUDGET_PER_BOOT) {
                Ok((n, true)) => {
                    if n > 0 {
                        info!(indexed = n, "Indexed stored chat reactions into CHAT_REACTION_MSGS");
                    }
                }
                Ok((n, false)) => info!(
                    indexed = n,
                    "Chat-reaction indexing paused at its per-boot budget; resumes next start"
                ),
                Err(e) => warn!(error = %e, "Failed to index stored chat reactions; will retry next start"),
            }
        }

        // dm-sync revision 1 (l2-node 0.153.0, G4): index stored DM reactions
        // into DM_REACTION_MSGS and record the producing envelope of every
        // current settings / key-vault row, so dm-sync can serve what predates
        // the upgrade. Budget-capped per boot, resumable, never fatal.
        if storage.get_stat(state_keys::DM_SYNC_V11_INDEXED)? == 0 {
            match storage.backfill_dm_sync_v11(G6_INDEX_BUDGET_PER_BOOT) {
                Ok((n, true)) => {
                    if n > 0 {
                        info!(updated = n, "Indexed stored DM reactions and settings/key-vault origins for dm-sync");
                    }
                }
                Ok((n, false)) => info!(
                    updated = n,
                    "dm-sync revision-1 indexing paused at its per-boot budget; resumes next start"
                ),
                Err(e) => warn!(error = %e, "Failed to index DM reactions / settings origins; will retry next start"),
            }
        }

        // Backfill NEWS_REACTION_MSGS from MESSAGES (one-time) so reactions that
        // predate the index also ride along on news-sync backfill. Reactions are
        // the one news type absent from NEWS_FEED, so before this they reached a
        // syncing peer by no mechanism at all.
        if let Err(e) = storage.backfill_news_reaction_index() {
            warn!(error = %e, "Failed to backfill news reaction index");
        }

        // Rebuild USERS from stored ProfileUpdate envelopes. USERS is a derived
        // index with no rebuild path, so losing it lost every display name and
        // avatar while the signed envelopes were still on disk. Only fills in
        // addresses that have no record — never overwrites live data.
        if let Err(e) = storage.rebuild_users_from_profile_updates() {
            warn!(error = %e, "Failed to rebuild USERS from ProfileUpdate envelopes");
        }

        // Re-key CHANNEL_MSGS from lamport_ts (always 0) to wall-clock timestamp
        // so the channel index is chronological + the unread fast-skip works.
        let channel_msgs_ts_reindexed =
            storage.get_stat(state_keys::CHANNEL_MSGS_TS_REINDEXED)? > 0;
        if !channel_msgs_ts_reindexed {
            if let Err(e) = storage.reindex_channel_msgs_by_timestamp() {
                warn!(error = %e, "Failed to re-index CHANNEL_MSGS by timestamp");
            }
        }

        // Load Lamport counter from storage
        let lamport_value = storage.get_lamport_counter()?;
        let lamport_counter = Arc::new(AtomicU64::new(lamport_value));

        let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);

        let wallet_address = crate::crypto::pubkey_to_address(&signing_key.verifying_key())
            .unwrap_or_else(|_| "unknown".to_string());
        info!(
            node_id = %node_id,
            address = %wallet_address,
            data_dir = %data_dir.display(),
            "Node initialized — this wallet address is your node's identity. \
             Back up your key with: ogmara-node export-key"
        );

        Ok(Self {
            config,
            storage,
            signing_key,
            node_id,
            lamport_counter,
            shutdown_tx,
        })
    }

    /// Get the node's public key.
    pub fn public_key(&self) -> ed25519_dalek::VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Get the node's Klever address.
    pub fn address(&self) -> Result<String> {
        crypto::pubkey_to_address(&self.public_key())
            .map_err(|e| anyhow::anyhow!("computing node address: {}", e))
    }

    /// Get a receiver for the shutdown signal.
    pub fn shutdown_rx(&self) -> tokio::sync::broadcast::Receiver<()> {
        self.shutdown_tx.subscribe()
    }

    /// Signal all components to shut down.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(());
    }

    /// Convert the node's Ed25519 signing key to a libp2p identity keypair.
    pub fn libp2p_keypair(&self) -> Result<libp2p::identity::Keypair> {
        // audit 2026-06-07 (W23): the intermediate buffers hold raw secret-key
        // material. Bind them so we can scrub them after the keypair is built
        // (mirrors the anchorer-key zeroize pattern with `.fill(0)` below in
        // this file). `try_from_bytes` takes `&mut` but does not guarantee it
        // zeroes the slice, and our `secret_bytes` copy is separate, so we
        // clear both explicitly even on the error path.
        let mut secret_bytes = self.signing_key.to_bytes();
        let mut keypair_bytes =
            [secret_bytes, *self.signing_key.verifying_key().as_bytes()].concat();
        let result = libp2p::identity::ed25519::Keypair::try_from_bytes(&mut keypair_bytes)
            .context("converting Ed25519 key to libp2p keypair");
        // Scrub the secret material regardless of success/failure.
        secret_bytes.fill(0);
        keypair_bytes.fill(0);
        Ok(libp2p::identity::Keypair::from(result?))
    }

    /// Run the node until shutdown is signaled.
    ///
    /// Starts the network layer, message router, and all background tasks.
    pub async fn run(&self) -> Result<()> {
        info!(node_id = %self.node_id, "Starting Ogmara L2 node");

        // audit 2026-06-07 (W22): the snapshot anchor re-verification is a
        // security control. If an operator left the experimental bypass on,
        // make it impossible to miss in the boot logs — not just buried in
        // the snapshot-bootstrap path that only fires on a fresh node.
        if self.config.snapshot.experimental_skip_anchor_verify {
            warn!(
                "SECURITY: snapshot.experimental_skip_anchor_verify = true — \
                 Klever anchor re-verification of snapshots is DISABLED. \
                 A dishonest snapshot producer cannot be detected. \
                 Use only on fully-controlled networks; set to false for production."
            );
        }

        // Initialize identity resolver (device → wallet mapping cache)
        let identity = crate::storage::identity::IdentityResolver::new(self.storage.clone());
        match identity.warm_cache() {
            Ok(count) if count > 0 => info!(count, "Identity cache warmed"),
            Ok(_) => {}
            Err(e) => warn!(error = %e, "Failed to warm identity cache"),
        }

        // Create shared broadcast channel (used by WS layer, notification engine, etc.)
        let (ws_broadcast, _) =
            tokio::sync::broadcast::channel::<Arc<crate::api::state::WsOutbound>>(1024);

        // Initialize notification engine before the network service so gossip
        // messages can be fed to it immediately.
        let notification_engine = if self.config.push_gateway.enabled
            && !self.config.push_gateway.url.is_empty()
        {
            let mut engine = crate::notifications::engine::NotificationEngine::new(
                ws_broadcast.clone(),
                Some(self.config.push_gateway.url.clone()),
                if self.config.push_gateway.auth_token.is_empty() {
                    None
                } else {
                    Some(self.config.push_gateway.auth_token.clone())
                },
                self.config.notifications.max_stored_per_address,
            );
            engine.set_storage(self.storage.clone());
            info!(
                url = %self.config.push_gateway.url,
                "Notification engine initialized with push gateway"
            );
            Some(Arc::new(engine))
        } else {
            // Even without push gateway, create the engine for WS-only notifications
            let mut engine = crate::notifications::engine::NotificationEngine::new(
                ws_broadcast.clone(),
                None,
                None,
                self.config.notifications.max_stored_per_address,
            );
            engine.set_storage(self.storage.clone());
            info!("Notification engine initialized (WS-only, no push gateway)");
            Some(Arc::new(engine))
        };

        // Shared peer counter (updated by network layer, read by API health endpoint)
        let peer_count = Arc::new(std::sync::atomic::AtomicU32::new(0));

        // Shared network counters for metrics (spec 10-dashboard.md §6.2)
        let network_counters = Arc::new(crate::metrics::counters::NetworkCounters::new());

        // Shared connected-peers map (updated by network layer on Identify, read by API /network/nodes)
        let connected_peers = Arc::new(std::sync::RwLock::new(std::collections::HashMap::new()));

        // Shared snapshot cache — populated by the background cache builder
        // (spec 11-snapshot-sync.md §1). `None` until the first build completes.
        let snapshot_cache: crate::network::snapshot::SharedSnapshotCache =
            Arc::new(std::sync::RwLock::new(None));

        // Channel for snapshot-client commands (Phase 2). The bootstrap
        // orchestrator (if enabled) uses this channel to dispatch outbound
        // snapshot requests via NetworkService.
        let (snapshot_client_tx, snapshot_client_rx) =
            tokio::sync::mpsc::unbounded_channel::<crate::network::SnapshotClientCommand>();

        // Spec 13 §4.3 stall-trigger signal — bumped by NetworkService
        // on every successful Ogmara Identify, read once by sc_discovery
        // at +60s post-startup. Cloned BEFORE NetworkService::new so the
        // sc_discovery handle below shares the same counter.
        let identify_success_count = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        // Spec 13 §4.1 discovery-source classifier — sc_discovery
        // pushes PeerIds it persists, NetworkService reads at
        // Identify::Received time to tag the connected peer with `sc`
        // tier. Owned outside both tasks; both get cloned Arcs.
        let sc_added_peer_ids = std::sync::Arc::new(std::sync::RwLock::new(
            std::collections::HashSet::<libp2p::PeerId>::new(),
        ));

        // Spec 10 §9.2 (l2-node 0.46.6+) — B4 instrumentation. Both
        // shared between `NetworkService` (writer) and `AppState`
        // (reader for the `/admin/network/mesh-stats` endpoint).
        let mesh_stats_handle = crate::network::mesh_stats::shared_empty();
        let publish_failure_counters =
            crate::network::mesh_stats::PublishFailureCounters::default();

        // Pre-allocate the alert event channel so `NetworkService`
        // (the `publish_failed_insufficient_peers` alert firer) and
        // the rest of the task graph share the same handle. Receiver
        // is consumed by `AlertEngine` later in this method. Channel
        // allocation is cheap; the senders are cloned per-task and
        // gated on `[alerts] enabled`.
        let (alert_event_tx, alert_event_rx) =
            crate::notifications::alerts::AlertEngine::event_channel();

        // Phase 8 (governance-dashboard-plan.md) — pre-allocate the
        // test-alert request channel the same way. The sender half
        // (`Option`-wrapped below, `None` when alerts are disabled)
        // goes into `AppState` for `POST /admin/alerts/test`; the
        // receiver is consumed by `AlertEngine::new` further down.
        let (alert_test_tx, alert_test_rx) =
            crate::notifications::alerts::AlertEngine::test_alert_channel();

        // Start the network service
        let keypair = self.libp2p_keypair()?;
        let mut network = crate::network::NetworkService::new(
            &self.config,
            self.storage.clone(),
            identity.clone(),
            keypair,
            notification_engine.clone(),
            peer_count.clone(),
            self.signing_key.clone(),
            self.node_id.clone(),
            connected_peers.clone(),
            network_counters.clone(),
            snapshot_cache.clone(),
            snapshot_client_rx,
            identify_success_count.clone(),
            sc_added_peer_ids.clone(),
            publish_failure_counters.clone(),
            mesh_stats_handle.clone(),
            // Alert sender — gated on `[alerts] enabled` so the network
            // task does not hold a live channel half against a missing
            // engine. The same gate is used elsewhere in this method
            // (sc_discovery, metadata reconciler).
            if self.config.alerts.enabled {
                Some(alert_event_tx.clone())
            } else {
                None
            },
            // Spec 1 §channel-history-reconciliation (l2-node 0.47.0+) —
            // cloned snapshot used both for the cold-join trigger
            // (subscribe_channel) and the responder-side rate limits.
            self.config.backfill.clone(),
            // Spec 3 §dm-offline-store-and-forward (l2-node 0.69.0+) —
            // persistent DM-subscription cap/LRU + dm-sync backfill window.
            self.config.dm.clone(),
            // Design doc "Closing the Identity-Sync Coverage Gap" —
            // broadened observed-author trigger + periodic USERS
            // staleness sweep.
            self.config.identity_resync.clone(),
            // Closes the F2 private-channel backfill gap (l2-node
            // 0.138.0+) — see `network::private_channel_sync`.
            self.config.private_channel_sync.clone(),
        )
        .await
        .context("starting network service")?;

        let network_peer_id = network.local_peer_id().to_string();
        // Capture a shared handle to the presence manager before
        // `network` is moved into the spawn (spec 13 §10, l2-node
        // 0.48.0+). `None` when `[network.presence] enabled = false`.
        // The handle is cloned into AppState so the REST handlers can
        // serve the cache; the manager's background sweep runs as a
        // separate task below.
        let presence_manager_handle = network.presence_manager();
        // Spec 3 §3.9 — shared Hot Topics aggregator handle. Cloned into
        // AppState (endpoint reads) and used below to spawn the hourly
        // eviction sweep, the one-shot startup bootstrap, and (when Klever is
        // wired) the periodic trusted-node refresh.
        let hot_topics_agg = network.hot_topics();
        info!(
            peer_id = %network_peer_id,
            "Network service started"
        );

        // Spawn the presence-cache TTL sweep task (spec 13 §10.4).
        // Only when the operator opted in.
        if let Some(ref mgr) = presence_manager_handle {
            let sweep_mgr = mgr.clone();
            let sweep_shutdown_rx = self.shutdown_rx();
            spawn_supervised("presence_sweep", async move {
                sweep_mgr.run_sweep(sweep_shutdown_rx).await;
            });
        }

        // Hot Topics maintenance (spec 3 §3.9, l2-node 0.124.0+).
        if self.config.hot_topics.enabled {
            // (a) One-shot bootstrap: rebuild the local per-(tag,hour)
            // sketches from the last window of NEWS_FEED if HOT_TOPICS_LOCAL
            // is empty (the upgrade path).
            {
                let boot_agg = hot_topics_agg.clone();
                spawn_supervised("hot_topics_bootstrap", async move {
                    let n = tokio::task::spawn_blocking(move || {
                        boot_agg.bootstrap_local_from_news_feed(
                            crate::network::hot_topics::now_ms(),
                        )
                    })
                    .await;
                    match n {
                        Ok(Ok(0)) => {}
                        Ok(Ok(scanned)) => {
                            info!(scanned, "hot-topics: rebuilt local sketches from NEWS_FEED")
                        }
                        Ok(Err(e)) => warn!(error = %e, "hot-topics bootstrap failed"),
                        Err(e) => warn!(error = %e, "hot-topics bootstrap task join failed"),
                    }
                });
            }

            // (b) Hourly eviction of buckets older than the window + slack,
            // from both HOT_TOPICS_LOCAL and HOT_TOPICS_MERGED.
            {
                let evict_agg = hot_topics_agg.clone();
                let mut evict_shutdown_rx = self.shutdown_rx();
                spawn_supervised("hot_topics_evict", async move {
                    let mut iv = tokio::time::interval(std::time::Duration::from_secs(3600));
                    iv.tick().await;
                    loop {
                        tokio::select! {
                            _ = iv.tick() => {
                                let a = evict_agg.clone();
                                match tokio::task::spawn_blocking(move || {
                                    a.evict_stale(crate::network::hot_topics::now_ms())
                                }).await {
                                    Ok(Ok(n)) if n > 0 => debug!(removed = n, "hot-topics: evicted stale buckets"),
                                    Ok(Ok(_)) => {}
                                    Ok(Err(e)) => warn!(error = %e, "hot-topics eviction failed"),
                                    Err(e) => warn!(error = %e, "hot-topics eviction task join failed"),
                                }
                            }
                            _ = evict_shutdown_rx.recv() => break,
                        }
                    }
                });
            }

            // (c) Trusted-PEER refresh (Code+Security Audit C1). The digest
            // sender-identity gate folds only digests whose libp2p `peer_id`
            // (bound to the signature + matched to the gossip source) belongs
            // to an SC-registered active node. We derive that PeerId set from
            // `getActiveNodes` × each node's on-chain published multiaddrs
            // (`/p2p/<peer_id>`). Runs only when Klever + mesh + the gate are
            // all configured; otherwise the aggregator has no trusted set and
            // folds nothing (serving its own local view).
            let klever_ready = !self.config.klever.node_url.is_empty()
                && !self.config.klever.contract_address.is_empty();
            if self.config.hot_topics.mesh_enabled
                && self.config.hot_topics.require_sc_registered_sender
                && klever_ready
            {
                let tr_agg = hot_topics_agg.clone();
                let tr_url = self.config.klever.node_url.clone();
                let tr_contract = self.config.klever.contract_address.clone();
                let tr_every = std::time::Duration::from_secs(
                    self.config.hot_topics.active_set_refresh_secs.max(60),
                );
                let mut tr_shutdown_rx = self.shutdown_rx();
                spawn_supervised("hot_topics_trusted_refresh", async move {
                    use std::str::FromStr;
                    let http = reqwest::Client::builder()
                        .timeout(std::time::Duration::from_secs(20))
                        .build()
                        .unwrap_or_default();
                    let mut iv = tokio::time::interval(tr_every);
                    // Fire the first refresh ~15s in, once RPC is likely up.
                    tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                    loop {
                        // 1. The full list. Part of it must NOT be installed
                        // (Code Audit W4), so any failure skips this round.
                        let listed = crate::chain::sc_views::list_active_nodes(
                            &http, &tr_url, &tr_contract, 0,
                        )
                        .await;
                        let mut clean = listed.is_ok();
                        let nodes = listed.unwrap_or_else(|e| {
                            debug!(error = %e, "hot-topics: getActiveNodes refresh failed; keeping the previous trusted set");
                            Vec::new()
                        });
                        let node_count = nodes.len();
                        // 2. Resolve each node's published multiaddrs → PeerId.
                        let mut peers: std::collections::HashSet<libp2p::PeerId> =
                            std::collections::HashSet::new();
                        let read = crate::chain::sc_views::get_metadata_of(
                            &http,
                            &tr_url,
                            &tr_contract,
                            nodes,
                            std::time::Instant::now() + std::time::Duration::from_secs(300),
                        )
                        .await;
                        for (node, addrs) in read {
                            match addrs {
                                Ok(mas) => peers.extend(
                                    mas.iter()
                                        .filter_map(|ma| libp2p::Multiaddr::from_str(ma).ok())
                                        .flat_map(|m| {
                                            m.iter()
                                                .filter_map(|p| match p {
                                                    libp2p::multiaddr::Protocol::P2p(id) => Some(id),
                                                    _ => None,
                                                })
                                                .collect::<Vec<_>>()
                                        }),
                                ),
                                Err(e) => {
                                    debug!(node = %node.address, error = %e, "hot-topics: getNodeMetadata failed; skipping this round");
                                    clean = false;
                                    break;
                                }
                            }
                        }
                        if clean {
                            debug!(
                                nodes = node_count,
                                peers = peers.len(),
                                "hot-topics: refreshed trusted-peer set"
                            );
                            tr_agg.set_trusted_peers(peers);
                        }
                        tokio::select! {
                            _ = iv.tick() => {}
                            _ = tr_shutdown_rx.recv() => break,
                        }
                    }
                });
            }
        }

        // Channel for chain scanner → network layer topic subscriptions. Cloned for
        // AppState so the `/channels/{id}/federate` endpoint can subscribe to a
        // private channel's topic on demand (F1 federation) via the same path.
        let (channel_tx, channel_rx) = tokio::sync::mpsc::unbounded_channel::<u64>();
        let channel_subscribe_tx = channel_tx.clone();

        // Channel for API layer → network layer GossipSub publishing
        let (gossip_tx, gossip_rx) =
            tokio::sync::mpsc::unbounded_channel::<crate::network::GossipPublish>();

        // Channel for API/router → network: lazy per-wallet identity-sync pulls
        // (P-1, l2-node 0.50.0+).
        let (identity_sync_tx, identity_sync_rx) =
            tokio::sync::mpsc::unbounded_channel::<crate::network::IdentitySyncCommand>();

        // Channel for API/WS → network: subscribe a wallet's DM gossip topic on WS
        // connect so this node receives that user's cross-node DMs (0.60.0),
        // optionally carrying a wallet-signed dm-sync backfill authorization
        // for this node (audit W5).
        let (dm_subscribe_tx, dm_subscribe_rx) =
            tokio::sync::mpsc::unbounded_channel::<crate::network::DmSubscribeEvent>();

        // Channel for API → network: a wallet federated a private channel
        // to this node (`federate_channel`), asking us to backfill its
        // missed history (closes the F2 backfill gap, l2-node 0.138.0+).
        let (private_channel_sync_tx, private_channel_sync_rx) =
            tokio::sync::mpsc::unbounded_channel::<crate::network::PrivateChannelSyncTrigger>();

        // Subscribe to all existing channels from storage so the node
        // participates in GossipSub for channels it already knows about —
        // except private channels pending local cleanup (no local member
        // left, l2-node 0.149.0) — then to every pinned channel.
        let count = network.subscribe_stored_channels(&self.config.storage.pinned_channels);
        if count > 0 {
            info!(count, "Subscribed to existing channel topics");
        }

        // Persist Lamport counter periodically
        let storage = self.storage.clone();
        let lamport = self.lamport_counter.clone();
        let mut lamport_shutdown_rx = self.shutdown_rx();

        let lamport_task = spawn_supervised("lamport_persist", async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(10));
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let val = lamport.load(Ordering::SeqCst);
                        if let Err(e) = storage.set_lamport_counter(val) {
                            warn!(error = %e, "Failed to persist Lamport counter");
                        }
                    }
                    _ = lamport_shutdown_rx.recv() => break,
                }
            }
        });

        // v0.44.0: cross-task channel between sc_discovery (sender,
        // spawned later once alert_event_tx and node_address are in
        // scope) and NetworkService::run (receiver, attached here).
        // The receiver is consumed by `network.run` to trigger out-of-
        // cycle `dial_persisted_peers` calls when sc_discovery
        // persists fresh entries. Capacity 4 is plenty — bursts
        // coalesce because all we care about is "redial recently".
        let (sc_reconnect_tx, sc_reconnect_rx) = tokio::sync::mpsc::channel::<()>(4);

        // Run network event loop in a task
        let network_shutdown_rx = self.shutdown_rx();
        let mut network_task = tokio::spawn(async move {
            network
                .run(network_shutdown_rx, channel_rx, gossip_rx, sc_reconnect_rx, identity_sync_rx, dm_subscribe_rx, private_channel_sync_rx)
                .await;
        });

        // Phase 2 snapshot bootstrap (opt-in). Blocks startup so the chain
        // scanner reads the post-apply cursor. Falls back to scan on any
        // failure path. Spec 11-snapshot-sync.md §5 (Phase 2).
        if self.config.snapshot.bootstrap_enabled {
            let cursor = self.storage.get_chain_cursor().unwrap_or(0);
            // "Fresh" is strict — cursor == 0. The earlier formulation
            // `cursor < start_block` was fragile: an operator who sets
            // `start_block` HIGH (e.g. 9_100_000 for testnet) on an
            // existing healthy node with cursor=9_000_000 would have seen
            // is_fresh=true and the apply would clobber their state.
            // (Audit finding Phase 2 Sec W1.)
            let is_fresh = cursor == 0;
            if !is_fresh && self.config.snapshot.bootstrap_only_if_fresh {
                info!(
                    cursor,
                    start_block = self.config.klever.start_block,
                    "Snapshot bootstrap enabled but node is NOT FRESH (chain_cursor > 0) — skipping. \
                     To force a fresh bootstrap on this node: stop it, delete the data_dir's `db/` \
                     subdirectory, restart. Alternatively set `bootstrap_only_if_fresh = false` in \
                     ogmara.toml under [snapshot] (will overwrite ALL existing local L2 state with \
                     the snapshot — only do this if you understand the implications)."
                );
            } else if !is_fresh && !self.config.snapshot.allow_apply_over_existing {
                warn!(
                    cursor,
                    "Snapshot bootstrap requested over non-fresh node but allow_apply_over_existing=false — skipping"
                );
            } else {
                let handle = crate::network::snapshot_client::ClientHandle::new(
                    snapshot_client_tx.clone(),
                    &self.config.snapshot,
                );
                let storage_arc = Arc::new(self.storage.clone());
                let snap_config = self.config.snapshot.clone();
                let network_id = self.config.network_id().to_string();
                let klever_node_url = self.config.klever.node_url.clone();
                let contract_address = self.config.klever.contract_address.clone();
                let data_dir = self.config.node.data_dir.clone();
                info!("Snapshot bootstrap starting (anchor-verified)");
                match crate::network::snapshot_client::run_bootstrap(
                    &handle,
                    storage_arc,
                    &snap_config,
                    &network_id,
                    &klever_node_url,
                    &contract_address,
                    &data_dir,
                )
                .await
                {
                    Ok(Some(outcome)) => {
                        info!(
                            applied_at = outcome.applied_at,
                            new_cursor = outcome.new_cursor,
                            rollback_dir = %outcome.rollback_dir.display(),
                            "Snapshot bootstrap succeeded — chain scanner will resume from new cursor"
                        );
                        // G8 (l2-node 0.151.0): `subscribe_stored_channels`
                        // ran before the bootstrap, and the scanner cursor
                        // now jumps past every derived channel's
                        // `ChannelCreated` event — so nothing would subscribe
                        // their gossip topics until a restart. Route every
                        // CHANNELS id through the scanner's subscribe channel
                        // (`handle_channel_subscribe_request` keeps the
                        // private-channel lifecycle rules).
                        let queued = enqueue_channel_subscriptions(
                            &self.storage,
                            &channel_tx,
                            SNAPSHOT_SUBSCRIBE_CAP,
                        );
                        info!(queued, "Snapshot bootstrap: queued gossip subscriptions for derived channels");
                    }
                    Ok(None) => {
                        warn!("Snapshot bootstrap skipped — falling back to chain scan");
                    }
                    Err(e) => {
                        warn!(error = %e, "Snapshot bootstrap failed — falling back to chain scan");
                    }
                }
            }
        }

        // Audit final pre-mainnet W35: shared millis-since-epoch of the last
        // successful Klever RPC call, written by ChainScanner/StateAnchorer/
        // MetadataReconciler/ScDiscovery, read by MetricsCollector into
        // MetricsSnapshot::klever_rpc_last_success_ms for the
        // KleverDisconnected alert. `0` (never succeeded) is a meaningful
        // initial value — the alert fires from cold start until the first
        // success, same as the existing `ipfs_connected` check's own
        // "not yet confirmed = unreachable" default. Declared here (before
        // the chain scanner spawn below) since it's the first of the 4
        // Klever-calling tasks to start.
        let klever_health = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));

        // Start chain scanner
        let chain_config = self.config.klever.clone();
        let chain_storage = self.storage.clone();
        let chain_shutdown_rx = self.shutdown_rx();
        let chain_klever_health = klever_health.clone();
        let chain_channel_verify_config = self.config.channel_verify.clone();
        let chain_anchor_interval_blocks = self.config.anchoring.interval_blocks();
        // The node's shared device→wallet resolver: an on-chain revoke must
        // evict the mapping for the API and router too.
        let chain_identity = identity.clone();
        // Other nodes' sealed mirrors, fetched over the snapshot protocol,
        // propose records for the anchored-state repair sweep.
        let chain_repair_peers = crate::chain::anchored_repair::PeerSource {
            handle: crate::network::snapshot_client::ClientHandle::new(
                snapshot_client_tx.clone(),
                &self.config.snapshot,
            ),
            network_id: self.config.network_id().to_string(),
            chunk_retries: self.config.snapshot.chunk_retries,
        };
        info!(
            interval_hours = self.config.anchoring.interval_hours(),
            interval_blocks = chain_anchor_interval_blocks,
            configured_seconds = self.config.anchoring.interval_seconds,
            "Anchor boundaries: every multiple of interval_blocks (interval rounded to a divisor of 24 h)"
        );
        let mut chain_task = tokio::spawn(async move {
            match crate::chain::scanner::ChainScanner::new(
                chain_config,
                chain_storage,
                channel_tx,
                chain_klever_health,
                chain_channel_verify_config,
                chain_anchor_interval_blocks,
                Some(chain_repair_peers),
                chain_identity,
            ) {
                Ok(mut scanner) => scanner.run(chain_shutdown_rx).await,
                Err(e) => warn!(error = %e, "Failed to start chain scanner"),
            }
        });

        // Snapshot cache builder — periodically rebuilds the served snapshot
        // from current storage state (spec 11-snapshot-sync.md §1).
        // Phase 1: serve-only. The cache lives in `snapshot_cache` (shared
        // with NetworkService); rebuild cadence is configurable.
        if self.config.snapshot.serve_enabled {
            let snap_storage = self.storage.clone();
            let snap_signing_key = self.signing_key.clone();
            let snap_node_id = self.node_id.clone();
            let snap_network_id = self.config.network_id().to_string();
            let snap_cache = snapshot_cache.clone();
            let snap_config = self.config.snapshot.clone();
            let mut snap_shutdown_rx = self.shutdown_rx();
            let _snapshot_task = spawn_supervised("snapshot_cache_rebuild", async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(
                    snap_config.serve_rebuild_interval_secs.max(60),
                ));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                // First tick fires immediately — consume it.
                tick.tick().await;

                // Deferred-start: 60s warm-up so node boot isn't blocked by a
                // full CF scan on every restart. Exit immediately on shutdown
                // — don't make Ctrl-C wait a full minute.
                tokio::select! {
                    _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => {}
                    _ = snap_shutdown_rx.recv() => {
                        info!("Snapshot cache builder shutting down (during warm-up)");
                        return;
                    }
                }

                loop {
                    let storage_for_build = snap_storage.clone();
                    let signing_for_build = snap_signing_key.clone();
                    let node_id_for_build = snap_node_id.clone();
                    let network_id_for_build = snap_network_id.clone();
                    let chunk_size = snap_config.chunk_size_bytes;

                    let build = tokio::task::spawn_blocking(move || {
                        crate::network::snapshot::build_cache(
                            &storage_for_build,
                            &network_id_for_build,
                            &node_id_for_build,
                            &signing_for_build,
                            chunk_size,
                            crate::storage::schema::snapshot::codec::ZSTD,
                        )
                    })
                    .await;

                    match build {
                        Ok(Ok(cache)) => {
                            let height = cache.manifest.block_height;
                            let root_hex = hex::encode(cache.manifest.snapshot_root);
                            let bytes = cache.compressed_total_bytes;
                            let chunks = cache.chunks.len();
                            // Swap the new cache in, then drop the old one
                            // OUTSIDE the write-lock so freeing the multi-MiB
                            // chunk vecs doesn't block readers/serve handlers.
                            let prev = match snap_cache.write() {
                                Ok(mut guard) => guard.replace(cache),
                                Err(e) => {
                                    warn!(error = %e, "snapshot cache lock poisoned");
                                    None
                                }
                            };
                            drop(prev);
                            crate::network::snapshot::record_serve_height(&snap_storage, height);
                            info!(
                                block_height = height,
                                snapshot_root = %root_hex,
                                chunks,
                                compressed_bytes = bytes,
                                "Snapshot cache rebuilt"
                            );
                        }
                        Ok(Err(e)) => {
                            warn!(error = %e, "Snapshot cache build failed");
                        }
                        Err(e) => {
                            warn!(error = %e, "Snapshot cache build task panicked");
                        }
                    }

                    tokio::select! {
                        _ = tick.tick() => {}
                        _ = snap_shutdown_rx.recv() => {
                            info!("Snapshot cache builder shutting down");
                            break;
                        }
                    }
                }
            });
        }

        // Shared anchor-divergence + canonical counters. Written by
        // `StateAnchorer::check_divergence`, read by `MetricsCollector`
        // (for the `anchor_divergence` alert) and by `AppState` (for
        // the `/admin/node/registration` admin endpoint). Spec 12 §6.1
        // — process-local counters; reset across node restarts is
        // intentional and documented.
        let anchor_divergence_counter =
            std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let anchor_canonical_counter =
            std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));

        // Anchorer-side alert handle: cloned per-task. The channel
        // itself was pre-allocated above (before `NetworkService::new`)
        // so the network task could also receive a sender. None when
        // alerts disabled — tasks suppress event firing in that case.
        let anchor_alert_tx: Option<crate::notifications::alerts::AlertEventSender> =
            if self.config.alerts.enabled {
                Some(alert_event_tx.clone())
            } else {
                None
            };

        // Start state anchorer (if enabled).
        // `anchor_task` is awaited explicitly on shutdown so a graceful
        // pauseNode (when `pause_on_shutdown = true`) has time to
        // broadcast before the rest of the node tears down. None when
        // anchoring is disabled.
        let mut anchor_task: Option<tokio::task::JoinHandle<()>> = None;
        let (anchor_trigger_tx, governance_submit_tx, anchor_wallet_address, anchor_wallet_link) = if self.config.anchoring.enabled {
            let anchor_klever = self.config.klever.clone();
            let anchor_config = self.config.anchoring.clone();
            let anchor_storage = self.storage.clone();
            let anchor_node_id = self.node_id.clone();
            let anchor_divergence_for_task = anchor_divergence_counter.clone();
            let anchor_canonical_for_task = anchor_canonical_counter.clone();
            let anchor_klever_health = klever_health.clone();

            // Resolve wallet key: env var > config file > node identity key.
            // Both candidate sources are wrapped in `SecretString` so the
            // hex source zeroizes on drop when this scope exits — no
            // manual zeroize dance, no `unsafe` (v0.46.0 Phase C / plan C1
            // replaces the v0.45.0 manual zeroize hot-loop).
            let wallet_key_secret: Option<secrecy::SecretString> =
                std::env::var("OGMARA_ANCHOR_WALLET_KEY")
                    .ok()
                    .filter(|s| !s.is_empty())
                    .map(secrecy::SecretString::from)
                    .or_else(|| anchor_config.wallet_key.clone());

            let anchor_key = match wallet_key_secret.as_ref() {
                None => {
                    info!("State anchoring using node identity key");
                    self.signing_key.clone()
                }
                Some(secret) => {
                    let hex_str = secret.expose_secret();
                    let mut bytes = hex::decode(hex_str)
                        .context("decoding anchor wallet key hex")?;
                    // Security Audit NOTE-2 fix (same gap independently
                    // flagged in `alert_channel.rs::load_alert_signing_key`):
                    // check the length BEFORE building `key_bytes`, zeroizing
                    // `bytes` on EITHER exit path. `try_into().map_err(...)?`
                    // used to return on a length mismatch before reaching the
                    // `fill(0)` below, leaving decoded secret bytes
                    // unzeroized in the `Vec` its `Drop` then just frees as-is.
                    if bytes.len() != 32 {
                        let len = bytes.len();
                        bytes.fill(0);
                        anyhow::bail!("anchor wallet key must be 32 bytes, got {len}");
                    }
                    let mut key_bytes: [u8; 32] =
                        bytes.as_slice().try_into().expect("length checked above");
                    let key = SigningKey::from_bytes(&key_bytes);
                    // Zeroize BOTH the decoded `bytes` Vec AND the
                    // intermediate `[u8; 32]` array — neither is wrapped
                    // by secrecy, both currently hold the raw private
                    // key. SigningKey itself ZeroizeOnDrop per
                    // ed25519-dalek (default `zeroize` feature), so `key`'s residence is bounded
                    // by its own scope. The hex source drops + zeroizes
                    // when `wallet_key_secret` falls out at the end of
                    // this block (Phase C Security Audit N2).
                    bytes.fill(0);
                    key_bytes.fill(0);
                    info!("State anchoring using separate wallet key");
                    key
                }
            };
            // Governance actions (governance-dashboard-plan.md Phase 6)
            // are signed with this SAME anchor key, so the address the
            // dashboard shows as "the wallet voting on your behalf"
            // must be computed here, before `anchor_key` moves into the
            // spawned task below — it can legitimately differ from
            // `self.address()` (the node's own identity key) when a
            // separate `[anchoring] wallet_key` is configured.
            let anchor_wallet_address_computed =
                crate::crypto::pubkey_to_address(&anchor_key.verifying_key())
                    .context("computing anchor wallet address for governance display")?;
            // Spec 12 §4.5: the wallet signs its link to this node here, once.
            let anchor_wallet_link = crate::crypto::anchor_link::AnchorWalletLink::new(
                &self.signing_key,
                &anchor_key,
                self.config.network_id(),
            )
            .context("signing the link between node and anchor wallet")?
            .map(Arc::new);
            // Explicit drop is documentation-of-intent — `wallet_key_secret`
            // would naturally scope-exit at the next `}`, but making the
            // zeroize boundary visible at the line a reviewer looks for
            // is worth the line (Phase C Code Audit N).
            drop(wallet_key_secret);
            let anchor_shutdown_rx = self.shutdown_rx();
            let (trigger_tx, trigger_rx) = tokio::sync::mpsc::channel(1);
            // Governance-submit channel (Phase 6) — capacity 4, not 1:
            // unlike the periodic anchor trigger (naturally rate-limited
            // by "how often does a human click Trigger Anchor"), a
            // single admin operator may click create/vote/execute in
            // quick succession across a few open browser tabs.
            let (gov_tx, gov_rx) = tokio::sync::mpsc::channel::<
                crate::chain::anchoring::GovernanceSubmitRequest,
            >(4);
            let anchor_alert_for_task = anchor_alert_tx.clone();
            // Capture the JoinHandle so the main loop can `await` the
            // anchor task on shutdown — when `pause_on_shutdown = true`
            // we need its `submit_pause_for_shutdown()` call to finish
            // broadcasting before we abort the rest of the node.
            let handle = tokio::spawn(async move {
                match crate::chain::anchoring::StateAnchorer::new(
                    anchor_klever,
                    anchor_config,
                    anchor_storage,
                    anchor_key,
                    anchor_node_id,
                    anchor_divergence_for_task,
                    anchor_canonical_for_task,
                    anchor_alert_for_task,
                    anchor_klever_health,
                ) {
                    Ok(mut anchorer) => anchorer.run(anchor_shutdown_rx, trigger_rx, gov_rx).await,
                    Err(e) => warn!(error = %e, "Failed to start state anchorer"),
                }
            });
            anchor_task = Some(handle);

            // Governance auto-executor (l2-node 0.134.0) — reuses the
            // SAME `gov_tx` sender the HTTP Execute button uses (cloned
            // here before the tuple below moves the original), so no
            // second signing path exists. Gated on `auto_execute` (see
            // `GovernanceConfig` doc) in addition to `anchoring.enabled`
            // above, since the task is a no-op without a signing
            // channel regardless.
            if self.config.governance.auto_execute {
                let ge_klever_url = self.config.klever.node_url.clone();
                let ge_contract = self.config.klever.contract_address.clone();
                let ge_wallet_address = anchor_wallet_address_computed.clone();
                let ge_storage = self.storage.clone();
                let ge_gov_tx = gov_tx.clone();
                let ge_alert_tx = anchor_alert_tx.clone();
                let ge_check_interval =
                    std::time::Duration::from_secs(self.config.governance.check_interval_secs);
                let ge_funds_retry_interval = std::time::Duration::from_secs(
                    self.config.governance.funds_retry_interval_secs,
                );
                let ge_shutdown_rx = self.shutdown_rx();
                spawn_supervised("governance_autoexec", async move {
                    match crate::chain::governance_autoexec::GovernanceAutoExecutor::new(
                        ge_klever_url,
                        ge_contract,
                        ge_wallet_address,
                        ge_storage,
                        ge_gov_tx,
                        ge_alert_tx,
                        ge_check_interval,
                        ge_funds_retry_interval,
                    ) {
                        Ok(executor) => executor.run(ge_shutdown_rx).await,
                        Err(e) => warn!(error = %e, "Failed to start governance_autoexec"),
                    }
                });
            }

            (Some(trigger_tx), Some(gov_tx), Some(anchor_wallet_address_computed), anchor_wallet_link)
        } else {
            (None, None, None, None)
        };

        // IPFS client (stored for API media endpoints)
        let ipfs_client = match crate::ipfs::client::IpfsClient::new(&self.config.ipfs) {
            Ok(ipfs) => {
                match ipfs.health_check().await {
                    Ok(true) => {
                        info!("IPFS node connected");
                        Some(ipfs)
                    }
                    Ok(false) => {
                        warn!("IPFS node not reachable at {}", self.config.ipfs.api_url);
                        Some(ipfs) // keep client — node may come online later
                    }
                    Err(e) => {
                        warn!(error = %e, "IPFS health check failed");
                        Some(ipfs)
                    }
                }
            }
            Err(e) => {
                warn!(error = %e, "Failed to create IPFS client");
                None
            }
        };

        // Initialize PoW anti-spam manager
        let pow_manager = if self.config.api.pow.enabled {
            let mgr = Arc::new(crate::pow::PowManager::new(
                self.config.api.pow.clone(),
                self.storage.clone(),
            ));
            info!(
                difficulty = self.config.api.pow.difficulty,
                ttl = self.config.api.pow.challenge_ttl_seconds,
                "PoW anti-spam enabled"
            );
            Some(mgr)
        } else {
            info!("PoW anti-spam disabled");
            None
        };

        // Use the authoritative network_id from config (set during migration/validation).
        // This is the single source of truth — also used by libp2p protocol IDs and topics.
        let klever_network = self.config.network_id().to_string();

        // Start REST/WS API server
        let api_router = crate::messages::router::MessageRouter::new(
            self.storage.clone(),
            identity.clone(),
            pow_manager.clone(),
            klever_network.clone(),
            self.config.dm.max_stored_messages_per_recipient,
            network_counters.clone(),
            self.config.api.rate_limits.clone(),
        )
        .with_dm_config(&self.config.dm)
        .with_hot_topics_config(self.config.hot_topics.clone())
        .with_channel_verify_config(self.config.channel_verify.clone());

        // Start metrics collector (spec 10-dashboard.md §6)
        // The wallet that is registered, anchors and pays, so the one whose
        // registration, metadata, pause and balance matter. It differs from the
        // identity address when a separate `[anchoring] wallet_key` is set.
        let node_address = match &anchor_wallet_address {
            Some(wallet) => wallet.clone(),
            None => self.address().unwrap_or_default(),
        };
        let metrics_collector = crate::metrics::MetricsCollector::new(
            self.config.metrics.clone(),
            self.storage.clone(),
            ipfs_client.clone(),
            peer_count.clone(),
            network_counters.clone(),
            &self.config.node.data_dir.to_string_lossy(),
            self.node_id.clone(),
            self.config.klever.api_url.clone(),
            node_address.clone(),
            anchor_divergence_counter.clone(),
            self.config.storage.max_db_size_gb,
            klever_health.clone(),
        );
        let metrics_latest = metrics_collector.latest_handle();
        let metrics_history = metrics_collector.history_handle();

        if self.config.metrics.enabled {
            let metrics_shutdown_rx = self.shutdown_rx();
            spawn_supervised("metrics_collector", async move {
                metrics_collector.run(metrics_shutdown_rx).await;
            });
            info!("Metrics collector started");
        }

        // Create shared alert history (readable by dashboard, writable by alert engine)
        let alert_history: crate::notifications::alerts::SharedAlertHistory =
            std::sync::Arc::new(std::sync::RwLock::new(std::collections::VecDeque::new()));

        // Start alert engine (if enabled, spec 10-dashboard.md §9).
        // The events_rx half of the cross-task event channel was
        // allocated upstream (see `alert_event_tx` block). When alerts
        // are disabled we drop `alert_event_rx` here; the matching
        // `anchor_alert_tx`/`sc_alert_tx` handles passed to background
        // tasks were already gated to `None`, so they no-op cleanly.
        // Phase 8 — the engine-construction block's value becomes the
        // `Option<TestAlertSender>` threaded into `AppState`: `Some`
        // (holding the sender allocated above) when the engine actually
        // spawns, `None` (with the receiver explicitly dropped) when
        // alerts are disabled — mirrors the `anchor_trigger_tx`/
        // `governance_submit_tx` tuple-from-if/else pattern used for
        // the anchoring task above.
        let alert_test_tx: Option<crate::notifications::alerts::TestAlertSender> = if self.config.alerts.enabled {
            // Audit final pre-mainnet W34: build the Ogmara-channel alert
            // dispatcher when configured. Every failure mode here degrades
            // gracefully to `None` (alert dispatch just skips this one
            // channel) rather than failing node startup — same tolerance
            // as anchoring/IPFS misconfiguration elsewhere in this function.
            let channel_dispatcher = if self.config.alerts.ogmara_channel.enabled {
                match crate::notifications::alert_channel::load_alert_signing_key(
                    &self.config.alerts.ogmara_channel,
                ) {
                    Ok(Some(key)) => {
                        match crate::crypto::pubkey_to_address(&key.verifying_key()) {
                            Ok(derived_address)
                                if derived_address == self.config.alerts.ogmara_channel.wallet_address =>
                            {
                                Some(crate::notifications::alert_channel::AlertChannelDispatcher::new(
                                    self.storage.clone(),
                                    identity.clone(),
                                    gossip_tx.clone(),
                                    klever_network.clone(),
                                    key,
                                    derived_address,
                                    self.config.alerts.ogmara_channel.channel_id,
                                    network_counters.clone(),
                                )
                                .with_channel_verify_config(self.config.channel_verify.clone()))
                            }
                            Ok(derived_address) => {
                                warn!(
                                    configured = %self.config.alerts.ogmara_channel.wallet_address,
                                    derived = %derived_address,
                                    "ogmara_channel alert signing key's derived address does not \
                                     match configured wallet_address — disabling this dispatch \
                                     channel rather than posting as the wrong identity"
                                );
                                None
                            }
                            Err(e) => {
                                warn!(error = %e, "failed to derive address from ogmara_channel alert signing key");
                                None
                            }
                        }
                    }
                    Ok(None) => {
                        warn!(
                            "alerts.ogmara_channel.enabled = true but no signing key configured \
                             (set OGMARA_ALERT_SIGNING_KEY or signing_key_path) — disabling this \
                             dispatch channel"
                        );
                        None
                    }
                    Err(e) => {
                        warn!(error = %e, "failed to load ogmara_channel alert signing key — disabling this dispatch channel");
                        None
                    }
                }
            } else {
                None
            };

            // Code Audit WARNING #4: same "Klever configured" predicate
            // `ChainScanner::run` already uses to no-op an unconfigured
            // isolated-subnet node — gates `KleverDisconnected` so it can't
            // permanently false-positive on a node that never makes a
            // Klever RPC call in the first place.
            let klever_configured = !self.config.klever.node_url.is_empty()
                && !self.config.klever.api_url.is_empty()
                && !self.config.klever.contract_address.is_empty();
            let mut alert_engine =
                crate::notifications::alerts::AlertEngine::new(
                    self.config.alerts.clone(),
                    self.node_id.clone(),
                    alert_event_rx,
                    alert_test_rx,
                    // The effective interval (rounded to a divisor of 24 h).
                    self.config.anchoring.interval_hours() * 3600,
                    channel_dispatcher,
                    klever_configured,
                );
            alert_engine.set_history(alert_history.clone());
            let alert_metrics = metrics_latest.clone();
            let alert_shutdown_rx = self.shutdown_rx();
            spawn_supervised("alert_engine", async move {
                alert_engine.run(alert_metrics, alert_shutdown_rx).await;
            });
            info!("Alert engine started");
            Some(alert_test_tx)
        } else {
            // Explicit drop of the unused receivers so reviewers don't
            // wonder why they're unused. Channel sender clones already
            // gated on alerts.enabled => None upstream.
            drop(alert_event_rx);
            drop(alert_test_rx);
            None
        };
        // Suppress unused-warning on the always-allocated sender until
        // sc_discovery wiring lands later in this method.
        // SC peer-discovery background task (spec 13 §4.3 tier 3,
        // promoted to primary boot path in 0.46.5 per spec 13 §4.2).
        // Runs an immediate cold-start fan-out if the peer book is
        // below threshold, then a 1h-cadence steady-state refresh. In
        // pure-SC mode (`bootstrap_nodes = []`) the cold-start fan-out
        // retries every `retry_interval_secs` until a peer is found.
        //
        // Disabled cleanly when:
        //   - `[network.sc_discovery] enabled = false` (isolated subnet
        //     mode — operator opt-out; the config validator already
        //     rejects the both-empty case, so this implies non-empty
        //     `bootstrap_nodes`).
        //   - `klever.node_url` or `contract_address` are unset (no
        //     way to query the SC — the task warns and idles internally).
        //
        // Sender side of the reconnect channel is consumed here; the
        // matching receiver was attached to `network.run` earlier so
        // out-of-cycle dial-persisted-peers triggers fire within
        // seconds of a fresh persist.
        if !self.config.network.sc_discovery.enabled {
            // Isolated-subnet mode (spec 13 §4.2). Audit invariant:
            // no Klever API call paths for peer discovery in this
            // mode — log loudly so the operator sees confirmation.
            tracing::info!(
                bootstrap_nodes_count = self.config.network.bootstrap_nodes.len(),
                "sc_discovery: disabled by config (isolated subnet mode — \
                 the on-chain registry will NOT be queried for peer discovery)"
            );
        } else {
            let sc_disc_klever_url = self.config.klever.node_url.clone();
            let sc_disc_contract = self.config.klever.contract_address.clone();
            let sc_disc_storage = self.storage.clone();
            let sc_disc_self_addr = node_address.clone();
            let sc_disc_alert_tx = if self.config.alerts.enabled {
                Some(alert_event_tx.clone())
            } else {
                None
            };
            let sc_disc_shutdown_rx = self.shutdown_rx();
            let sc_disc_reconnect_tx = sc_reconnect_tx.clone();
            // Capture the staleness cutoff before the spawn so the async
            // block doesn't need `self`.
            let sc_disc_staleness_secs = (self.config.network.discovery.max_peer_staleness_days
                as u64)
                .saturating_mul(24 * 3600);
            let sc_disc_retry_interval = std::time::Duration::from_secs(
                self.config.network.sc_discovery.retry_interval_secs,
            );
            let sc_disc_bootstrap_empty = self.config.network.bootstrap_nodes.is_empty();
            let sc_disc_max_candidates =
                self.config.network.sc_discovery.max_candidates as usize;
            let sc_disc_klever_health = klever_health.clone();
            spawn_supervised("sc_discovery", async move {
                match crate::network::sc_discovery::ScDiscovery::new(
                    sc_disc_klever_url,
                    sc_disc_contract,
                    sc_disc_storage,
                    sc_disc_self_addr,
                    sc_disc_reconnect_tx,
                    sc_disc_alert_tx,
                    identify_success_count,
                    sc_added_peer_ids,
                    // Same staleness cutoff that `bootstrap-candidates`
                    // uses — spec 13 §7 mandates a single config-driven
                    // value across both consumers.
                    sc_disc_staleness_secs,
                    sc_disc_retry_interval,
                    sc_disc_bootstrap_empty,
                    sc_disc_max_candidates,
                    sc_disc_klever_health,
                ) {
                    Ok(disc) => disc.run(sc_disc_shutdown_rx).await,
                    Err(e) => warn!(error = %e, "Failed to start sc_discovery"),
                }
            });
        }
        // Suppress unused-warning on the original sender — we only
        // need the clone we passed to the task; the parent's copy
        // would just sit idle.
        drop(sc_reconnect_tx);
        let _ = &alert_event_tx;

        // Shared metadata-drift snapshot (spec 13 §6.1). Always
        // allocated so the `node_metadata` admin endpoint can read
        // unconditionally even when the reconciler is not spawned
        // (anchoring disabled or `[anchoring.metadata] publish =
        // false`). Reconciler — when spawned — is the sole writer.
        let metadata_drift_handle =
            crate::chain::metadata_reconcile::shared_metadata_drift();
        if self.config.anchoring.enabled && self.config.anchoring.metadata.publish {
            let recon_klever_url = self.config.klever.node_url.clone();
            let recon_contract = self.config.klever.contract_address.clone();
            let recon_node_addr = node_address.clone();
            let recon_metadata_cfg = self.config.anchoring.metadata.clone();
            let recon_listen_port = self.config.network.listen_port;
            let recon_peer_id = network_peer_id.clone();
            let recon_public_url = self.config.api.public_url.clone();
            let recon_tor_cfg = self.config.network.tor.clone();
            let recon_drift = metadata_drift_handle.clone();
            let recon_alert_tx = if self.config.alerts.enabled {
                Some(alert_event_tx.clone())
            } else {
                None
            };
            let recon_shutdown_rx = self.shutdown_rx();
            let recon_klever_health = klever_health.clone();
            spawn_supervised("metadata_reconciler", async move {
                match crate::chain::metadata_reconcile::MetadataReconciler::new(
                    recon_klever_url,
                    recon_contract,
                    recon_node_addr,
                    recon_metadata_cfg,
                    recon_listen_port,
                    recon_peer_id,
                    recon_public_url,
                    recon_tor_cfg,
                    recon_drift,
                    recon_alert_tx,
                    recon_klever_health,
                ) {
                    Ok(recon) => recon.run(recon_shutdown_rx).await,
                    Err(e) => warn!(error = %e, "Failed to start metadata_reconcile"),
                }
            });
        } else {
            debug!(
                anchoring_enabled = self.config.anchoring.enabled,
                publish_enabled = self.config.anchoring.metadata.publish,
                "metadata_reconcile not spawned (anchoring or publish disabled)"
            );
        }

        // Resolve media-handler tuning from IpfsConfig. Anything the
        // operator left at default in ogmara.toml falls through to
        // `default_media_*` (see `config.rs`). Conversion to bytes is
        // saturating to guard against absurd config; values are also
        // validated at config-load time (`Config::validate`) so this
        // is double protection.
        //
        // `usize::try_from` is the 32-bit-correct cast (audit warning
        // W-3 security). On 64-bit targets it's a no-op; on 32-bit it
        // saturates at usize::MAX rather than silently truncating the
        // high bits to zero.
        let media_tuning = crate::api::state::MediaTuning {
            cache_total_bytes: self
                .config
                .ipfs
                .media_cache_total_mb
                .saturating_mul(1024 * 1024),
            cache_item_bytes: usize::try_from(self.config.ipfs.media_cache_item_mb)
                .unwrap_or(usize::MAX)
                .saturating_mul(1024 * 1024),
            handler_permits: self.config.ipfs.media_handler_permits,
            per_ip_permits: self.config.ipfs.media_per_ip_permits,
            max_tracked_ips: self.config.ipfs.media_max_tracked_ips,
        };
        // Build trusted-proxy set (v0.42). Config-load already
        // validated parseability; `expect` is safe because the
        // validate() pass would have aborted startup on any bad entry.
        let trusted_proxies = Arc::new(
            crate::trusted_proxies::TrustedProxies::from_strings(
                &self.config.api.trusted_proxies,
            )
            .expect("trusted_proxies validated at config load"),
        );
        let app_state = Arc::new(crate::api::state::AppState::with_broadcast(
            self.storage.clone(),
            api_router,
            self.node_id.clone(),
            klever_network,
            self.config.klever.node_url.clone(),
            self.config.klever.contract_address.clone(),
            ipfs_client,
            identity.clone(),
            self.config.api.public_url.clone(),
            notification_engine.clone(),
            ws_broadcast,
            anchor_trigger_tx,
            peer_count,
            gossip_tx,
            identity_sync_tx,
            dm_subscribe_tx,
            private_channel_sync_tx,
            channel_subscribe_tx,
            connected_peers,
            network_counters,
            metrics_latest,
            metrics_history,
            alert_history,
            pow_manager.clone(),
            node_address.clone(),
            snapshot_cache.clone(),
            media_tuning,
            trusted_proxies,
            anchor_divergence_counter,
            anchor_canonical_counter,
            self.config.network.listen_port,
            network_peer_id,
            self.config.anchoring.metadata.clone(),
            self.config.anchoring.pause_on_shutdown,
            // True if a key is configured either in the config file
            // (legacy / non-recommended) or via the env var (preferred,
            // per AnchoringConfig.wallet_key doc). Read-only check —
            // the key itself never lands on AppState. Uses
            // `wallet_key_hex().is_some()` which returns true iff the
            // SecretString-wrapped field deserialized to non-empty
            // (custom deserializer normalises empty string to None).
            self.config.anchoring.wallet_key_hex().is_some()
                || std::env::var("OGMARA_ANCHOR_WALLET_KEY")
                    .map(|v| !v.is_empty())
                    .unwrap_or(false),
            // [network.discovery] max_peer_staleness_days converted to
            // seconds. Saturating mul guards against an absurd operator
            // config (e.g. u32::MAX days). Default 7 days = 604_800s.
            (self.config.network.discovery.max_peer_staleness_days as u64)
                .saturating_mul(24 * 3600),
            // [network] bootstrap_nodes — feeds the tier-2 source in
            // bootstrap-candidates union (spec 13 §4.5). Cloned once;
            // operators restart to change.
            self.config.network.bootstrap_nodes.clone(),
            // [network.sc_discovery] enabled — when false (isolated
            // subnet mode, spec 13 §4.2), the bootstrap-candidates
            // handler skips tier-3 entirely so no Klever SC views
            // are called from the discovery path. Audit invariant
            // for the politically-resilient operator profile.
            self.config.network.sc_discovery.enabled,
            // Shared drift snapshot — written by the
            // `metadata_reconcile` task (when spawned), read by the
            // `node_metadata` admin endpoint. Always allocated even
            // when the reconciler is not spawned so the admin
            // endpoint can read unconditionally.
            metadata_drift_handle.clone(),
            // Spec 10 §9.2 — B4 instrumentation surface. Shared with
            // `NetworkService`; written every 30s by the network task,
            // read by the `/admin/network/mesh-stats` endpoint.
            mesh_stats_handle.clone(),
            publish_failure_counters.clone(),
            // Spec 3 §media-fetch (l2-node 0.46.7+) — peer-fallback
            // state. Built only when both Klever wiring is set AND
            // the operator enabled `[media] peer_fallback_enabled`.
            // The state owns its own reqwest::Client (separate
            // timeouts and policy from the rest of the node) and a
            // global concurrent-fanout semaphore.
            if self.config.media.peer_fallback_enabled
                && !self.config.klever.node_url.is_empty()
                && !self.config.klever.contract_address.is_empty()
            {
                let staleness_secs = (self
                    .config
                    .network
                    .discovery
                    .max_peer_staleness_days as u64)
                    .saturating_mul(24 * 3600);
                match crate::api::media_fallback::MediaFallbackState::new(
                    self.config.media.clone(),
                    node_address.clone(),
                    self.config.klever.node_url.clone(),
                    self.config.klever.contract_address.clone(),
                    staleness_secs,
                ) {
                    Ok(s) => Some(s),
                    Err(e) => {
                        warn!(
                            error = %e,
                            "media-fallback init failed; disabling fallback"
                        );
                        None
                    }
                }
            } else {
                None
            },
            // Spec 13 §6.4 — onion-transport config snapshot. Cloned
            // into AppState so the `node_metadata` admin endpoint can
            // append the onion multiaddr to the desired list when
            // `advertise_onion_in_metadata = true`.
            self.config.network.tor.clone(),
            // Spec 13 §10 — presence-gossip manager handle. `Some`
            // iff `[network.presence] enabled = true`. Drives the
            // `/api/v1/network/presence*` REST surface.
            presence_manager_handle.clone(),
            // [network] network_id snapshot — exposed via
            // /api/v1/network/identity (spec 03 §4.1).
            self.config.network_id().to_string(),
            // governance-dashboard-plan.md Phase 6 — channel to submit
            // arbitrary governance SC-invoke calldata for server-side
            // signing by the anchoring task's wallet. `None` when
            // anchoring is disabled (no signing key loaded).
            governance_submit_tx,
            // The klv1... address that will actually sign governance
            // TXs. The same as `node_address`, but `None` when anchoring
            // is disabled.
            anchor_wallet_address,
            // Spec 12 §4.5 — `Some` only with a separate anchor wallet.
            anchor_wallet_link,
            // governance-dashboard-plan.md Phase 8 — snapshot of
            // `[alerts]` config (drives `GET /admin/alerts/config`) and
            // the test-alert request sender (`None` when alerts are
            // disabled).
            self.config.alerts.clone(),
            // Spec 3 §4.1 — bounds for GET /api/v1/channels/{id}/bots.
            self.config.bots.clone(),
            alert_test_tx,
            // Spec 3 §3.9 — Hot Topics mesh aggregator, shared with the
            // network task so `GET /api/v1/news/hot-topics` reads the same
            // merged view inbound digests are folded into.
            Some(hot_topics_agg.clone()),
        ));
        // Background sweep: drop zero-counter entries from the per-IP
        // media limiter (v0.41). Without this, the DashMap accumulates
        // an entry per IP that ever hit the media endpoint — under an
        // IP-rotating attacker this grows unboundedly. Runs every 5
        // minutes; that's slow enough to be negligible CPU but fast
        // enough to keep memory bounded under sustained attack.
        // JoinHandle dropped immediately — the spawned task lives via
        // its own tokio task slot and exits on shutdown_rx signal.
        // No need to await it during graceful shutdown; the sweep
        // doesn't hold any resources that must be flushed.
        let _ = supervise_handle(
            "media_limiter_sweep",
            app_state
                .media_limiter
                .clone()
                .spawn_sweep_task(std::time::Duration::from_secs(300), self.shutdown_rx()),
        );
        let _ = supervise_handle(
            "stream_limiter_sweep",
            app_state
                .stream_limiter
                .clone()
                .spawn_sweep_task(std::time::Duration::from_secs(300), self.shutdown_rx()),
        );
        let _ = supervise_handle(
            "upload_limiter_sweep",
            app_state
                .upload_budget
                .per_ip
                .clone()
                .spawn_sweep_task(std::time::Duration::from_secs(300), self.shutdown_rx()),
        );

        // Periodic cleanup task: evict stale rate limit entries and expired PoW challenges.
        // Runs every 5 minutes to prevent unbounded memory growth.
        let cleanup_state = app_state.clone();
        let mut cleanup_shutdown_rx = self.shutdown_rx();
        let cleanup_task = spawn_supervised("periodic_cleanup", async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(300));
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        // Clean up stale per-user rate limit entries
                        cleanup_state.router.cleanup_rate_limits();
                        // Clean up expired PoW challenges
                        if let Some(ref pow) = cleanup_state.pow {
                            pow.cleanup_expired_challenges();
                        }
                    }
                    _ = cleanup_shutdown_rx.recv() => break,
                }
            }
        });

        // Memberships of devices that joined a channel before they were linked
        // to their wallet (l2-node 0.160.0, `storage::device_members`): at the
        // start, soon after a new link, and hourly for links written past the
        // resolver (snapshot import).
        let settle_state = app_state.clone();
        let mut settle_shutdown_rx = self.shutdown_rx();
        spawn_supervised("device_membership_settle", async move {
            let mut interval = tokio::time::interval(DEVICE_MEMBERSHIP_CHECK_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut last_pass: Option<std::time::Instant> = None;
            // True until a pass went through; a failed one is tried again.
            let mut pending = true;
            // Linking devices steadily must not keep the node scanning: at most
            // about 5 % of the time goes into passes, however long one takes.
            let mut not_before = std::time::Instant::now();
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        pending |= settle_state.identity.take_new_links()
                            || last_pass.is_some_and(|t| t.elapsed() >= DEVICE_MEMBERSHIP_FULL_INTERVAL);
                        let started = std::time::Instant::now();
                        if pending && started >= not_before {
                            pending = !settle_device_memberships(&settle_state).await;
                            last_pass = Some(std::time::Instant::now());
                            not_before = std::time::Instant::now() + started.elapsed() * 20;
                        }
                    }
                    _ = settle_shutdown_rx.recv() => break,
                }
            }
        });

        // Notification retention reaper (audit final pre-mainnet W31):
        // own interval, not folded into the cleanup task above — that
        // one only touches cheap in-memory maps, this does real batched
        // RocksDB deletion work (same reasoning as the DM reaper, W11).
        let notification_reap_storage = self.storage.clone();
        let notification_retention_days = self.config.notifications.retention_days;
        let notification_reap_interval_secs = self.config.notifications.reap_interval_secs;
        let mut notification_reap_shutdown_rx = self.shutdown_rx();
        spawn_supervised("notification_reaper", async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(
                notification_reap_interval_secs.max(1),
            ));
            interval.tick().await; // skip immediate tick
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        reap_expired_notifications(&notification_reap_storage, notification_retention_days);
                    }
                    _ = notification_reap_shutdown_rx.recv() => break,
                }
            }
        });

        // Device-enc-key tombstone reaper (audit final pre-mainnet W15):
        // own interval, same reasoning as the notification reaper above.
        let device_enc_reap_storage = self.storage.clone();
        let device_enc_tombstone_retention_days =
            self.config.device_enc.tombstone_retention_days;
        let device_enc_reap_interval_secs = self.config.device_enc.reap_interval_secs;
        let mut device_enc_reap_shutdown_rx = self.shutdown_rx();
        spawn_supervised("device_enc_tombstone_reaper", async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(
                device_enc_reap_interval_secs.max(1),
            ));
            interval.tick().await; // skip immediate tick
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        reap_device_enc_tombstones(&device_enc_reap_storage, device_enc_tombstone_retention_days);
                    }
                    _ = device_enc_reap_shutdown_rx.recv() => break,
                }
            }
        });

        // Pending GDPR deletion-request reaper (l2-node 0.151.0, audit W1):
        // drops pending requests (and their request envelopes) older than
        // `PENDING_DELETION_TTL_MS`, oldest first, bounded per pass.
        let pending_deletion_reap_storage = self.storage.clone();
        let mut pending_deletion_reap_shutdown_rx = self.shutdown_rx();
        spawn_supervised("pending_deletion_reaper", async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(PENDING_DELETION_REAP_INTERVAL_SECS));
            interval.tick().await; // skip immediate tick
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let cutoff = crate::util::now_ms()
                            .saturating_sub(crate::storage::rocks::PENDING_DELETION_TTL_MS);
                        match pending_deletion_reap_storage.reap_pending_deletions(cutoff, PENDING_DELETION_REAP_BATCH) {
                            Ok(0) => {}
                            Ok(n) => debug!(reaped = n, "Reaped expired pending deletion requests"),
                            Err(e) => warn!(error = %e, "reap_pending_deletions failed"),
                        }
                    }
                    _ = pending_deletion_reap_shutdown_rx.recv() => break,
                }
            }
        });

        // Pending-channel-delete-claim reaper (audit final pre-mainnet W14):
        // own interval, same reasoning as the reapers above.
        let channel_delete_reap_storage = self.storage.clone();
        let channel_delete_pending_retention_hours =
            self.config.channel_delete.pending_retention_hours;
        let channel_delete_reap_interval_secs = self.config.channel_delete.reap_interval_secs;
        let mut channel_delete_reap_shutdown_rx = self.shutdown_rx();
        spawn_supervised("channel_delete_claim_reaper", async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(
                channel_delete_reap_interval_secs.max(1),
            ));
            interval.tick().await; // skip immediate tick
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        reap_channel_delete_claims(&channel_delete_reap_storage, channel_delete_pending_retention_hours);
                    }
                    _ = channel_delete_reap_shutdown_rx.recv() => break,
                }
            }
        });

        // Pending-channel-member-removal-claim reaper (W18 residual, found +
        // fixed 2026-08-19): own interval, same reasoning as the reapers above.
        let channel_member_removal_reap_storage = self.storage.clone();
        let channel_member_removal_pending_retention_hours =
            self.config.channel_member_removal.pending_retention_hours;
        let channel_member_removal_reap_interval_secs =
            self.config.channel_member_removal.reap_interval_secs;
        let mut channel_member_removal_reap_shutdown_rx = self.shutdown_rx();
        spawn_supervised("channel_member_removal_claim_reaper", async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(
                channel_member_removal_reap_interval_secs.max(1),
            ));
            interval.tick().await; // skip immediate tick
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        reap_channel_member_removal_claims(
                            &channel_member_removal_reap_storage,
                            channel_member_removal_pending_retention_hours,
                        );
                    }
                    _ = channel_member_removal_reap_shutdown_rx.recv() => break,
                }
            }
        });

        // Private-channel purge reaper (l2-node 0.149.0, plan §4): deletes
        // the local data of private channels whose cleanup is due, batch-
        // capped per pass with its progress persisted in the lifecycle row
        // (restart-safe). Storage-only; the RocksDB work runs on the
        // blocking pool so a large batch never stalls an async worker.
        let purge_storage = self.storage.clone();
        let purge_counters = app_state.counters.clone();
        let purge_interval_secs = self.config.private_channels.purge_interval_secs;
        let purge_batch_rows = self.config.private_channels.purge_batch_rows;
        let mut purge_shutdown_rx = self.shutdown_rx();
        spawn_supervised("private_channel_purge_reaper", async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(
                purge_interval_secs.max(1),
            ));
            interval.tick().await; // skip immediate tick
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let storage = purge_storage.clone();
                        let counters = purge_counters.clone();
                        let pass = tokio::task::spawn_blocking(move || {
                            run_private_channel_purge(&storage, purge_batch_rows, &counters)
                        });
                        if let Err(e) = pass.await {
                            warn!(error = %e, "private-channel purge pass panicked or was cancelled");
                        }
                    }
                    _ = purge_shutdown_rx.recv() => break,
                }
            }
        });

        let api_config = self.config.clone();
        let api_shutdown_rx = self.shutdown_rx();
        let mut api_task = tokio::spawn(async move {
            if let Err(e) = crate::api::start_api_server(&api_config, app_state, api_shutdown_rx).await {
                tracing::error!(error = %e, "API server error");
            }
        });

        // Wait for shutdown signal — SIGINT (Ctrl+C) or, on Unix,
        // SIGTERM (systemd / docker stop). Both flow through the same
        // shutdown_tx broadcast so every task observes the same
        // shutdown event. The dedicated SIGTERM arm matters for
        // v0.45.0's `pause_on_shutdown` flow because systemd sends
        // SIGTERM (not SIGINT) by default.
        let mut shutdown_rx = self.shutdown_rx();
        #[cfg(unix)]
        let mut sigterm = tokio::signal::unix::signal(
            tokio::signal::unix::SignalKind::terminate(),
        )
        .context("registering SIGTERM handler")?;
        // Spec Compliance follow-up (W17): set on a critical-task fail-fast
        // branch below, checked at the end of this function. Falling
        // through the SAME cleanup sequence as a normal shutdown but then
        // returning `Err` (rather than `Ok(())`) is what makes `main.rs`'s
        // `#[tokio::main] async fn main() -> Result<()>` exit non-zero —
        // required for `systemd`'s `Restart=on-failure` to actually
        // restart the node. A first cut of this fix logged the failure but
        // still returned `Ok(())`, meaning the process exited 0 — clean-
        // shutdown-shaped, so `Restart=on-failure` would NOT have
        // restarted it (that directive only fires on non-zero exit / an
        // abnormal signal), silently defeating this entire fix's premise
        // on the systemd deployment (Docker's `restart: unless-stopped`
        // restarts regardless of exit code, so that path was unaffected).
        let mut critical_task_failure: Option<String> = None;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("Received SIGINT (Ctrl+C), shutting down...");
            }
            _ = async {
                #[cfg(unix)]
                {
                    let _ = sigterm.recv().await;
                }
                #[cfg(not(unix))]
                {
                    std::future::pending::<()>().await;
                }
            } => {
                info!("Received SIGTERM, shutting down...");
            }
            _ = shutdown_rx.recv() => {
                info!("Shutdown signal received");
            }
            // W17 (audit final pre-mainnet, l2-node 0.102.0+): fail fast if
            // a CRITICAL subsystem task exits unexpectedly — panic or an
            // early return that isn't the normal shutdown path. Without
            // this, e.g. a panic inside `NetworkService::run` silently
            // killed gossip/federation/backfill while REST/`/health` kept
            // reporting "ok" and `peer_count` (written only by that task)
            // froze — a "zombie node" invisible to monitoring on an
            // unattended mainnet deployment. Falling through into the same
            // unconditional shutdown/cleanup sequence below (rather than a
            // separate code path) relies on both fleet deployment modes
            // (systemd, Docker) restarting on process exit — a hard exit
            // is also a strictly stronger signal (connection refused) than
            // a `/health` flag a monitor might not be checking. Recording
            // into `critical_task_failure` (checked at the end of this
            // function) is what actually makes that exit non-zero.
            // `&mut task` (not consuming the handle) matters: the existing
            // `.abort()` calls below still run on whichever handle DIDN'T
            // fire this branch, and calling `.abort()` on the one that DID
            // is a harmless no-op on an already-completed task.
            result = &mut network_task => {
                let reason = match result {
                    Ok(()) => "network task exited unexpectedly (not via shutdown)".to_string(),
                    Err(e) => format!("network task panicked: {e}"),
                };
                error!(%reason, "shutting down");
                critical_task_failure = Some(reason);
            }
            result = &mut chain_task => {
                let reason = match result {
                    Ok(()) => "chain scanner task exited unexpectedly (not via shutdown)".to_string(),
                    Err(e) => format!("chain scanner task panicked: {e}"),
                };
                error!(%reason, "shutting down");
                critical_task_failure = Some(reason);
            }
            result = &mut api_task => {
                let reason = match result {
                    Ok(()) => "API server task exited unexpectedly (not via shutdown)".to_string(),
                    Err(e) => format!("API server task panicked: {e}"),
                };
                error!(%reason, "shutting down");
                critical_task_failure = Some(reason);
            }
        }

        self.shutdown();

        // Persist final Lamport counter
        let val = self.lamport_counter.load(Ordering::SeqCst);
        // Never skip the final flush below because of this write (round-4
        // audit N3): log and continue.
        if let Err(e) = self.storage.set_lamport_counter(val) {
            warn!(error = %e, "Failed to persist the Lamport counter on shutdown");
        }

        // Give the anchor task a bounded window to broadcast its
        // graceful `pauseNode` (v0.45.0 spec 13 §6.3) before we abort.
        // 45s covers the worst-case 4-step Klever RPC chain (nonce +
        // send + decode + broadcast) — each call has its own 15s
        // reqwest timeout, so the chain can take up to 60s, but the
        // SIGTERM-pause is best-effort and overflow is acceptable.
        // Widened from 20s after Security Audit W4 flagged the
        // 20s/15s-per-call inconsistency.
        if let Some(handle) = anchor_task.take() {
            match tokio::time::timeout(std::time::Duration::from_secs(45), handle).await {
                Ok(Ok(())) => debug!("Anchor task finished cleanly on shutdown"),
                Ok(Err(e)) => warn!(error = %e, "Anchor task panicked on shutdown"),
                Err(elapsed) => {
                    // The handle was moved into timeout(); on timeout
                    // it's dropped, NOT aborted. Drop alone doesn't
                    // cancel a tokio task. So we can't abort from
                    // here — log truthfully instead (Code Audit W2).
                    warn!(
                        elapsed = ?elapsed,
                        "Anchor task did not finish within 45s; continuing shutdown — \
                         task may still be in flight, will be killed when the process exits"
                    );
                }
            }
        }

        lamport_task.abort();
        cleanup_task.abort();
        network_task.abort();
        chain_task.abort();
        api_task.abort();

        // Leave no state that exists only in the WAL (round-3 audit B1): a
        // later offline tool or an older binary opening this DB with other
        // per-CF options could not replay it. Best effort — on failure the
        // WAL is still there for this binary's next start.
        if let Err(e) = self.storage.flush_all() {
            warn!(error = %e, "Failed to flush the database on shutdown (WAL replay recovers it on the next start)");
        }

        info!("Node stopped");
        // W17: an unexpected critical-task death must produce a non-zero
        // process exit (`main.rs`'s `#[tokio::main] async fn main() ->
        // Result<()>` turns a returned `Err` into exit code 1) — a clean
        // `Ok(())` here would be indistinguishable from a normal SIGINT/
        // SIGTERM shutdown to `systemd`'s `Restart=on-failure`, which does
        // NOT restart on exit code 0. See the comment on
        // `critical_task_failure`'s declaration above.
        match critical_task_failure {
            Some(reason) => anyhow::bail!("critical subsystem task failed: {reason}"),
            None => Ok(()),
        }
    }
}

/// Load the node's Ed25519 signing key from storage, or generate a new one.
fn load_or_generate_key(storage: &Storage) -> Result<SigningKey> {
    match storage.get_cf(
        crate::storage::schema::cf::NODE_STATE,
        state_keys::NODE_PRIVATE_KEY,
    )? {
        Some(mut bytes) if bytes.len() == 32 => {
            let mut key_bytes = [0u8; 32];
            key_bytes.copy_from_slice(&bytes);
            let key = SigningKey::from_bytes(&key_bytes);
            // Zeroize both copies of the raw private key — the storage
            // Vec and the intermediate stack array. `SigningKey` itself
            // is ZeroizeOnDrop per ed25519-dalek, default `zeroize` feature (Phase C Security
            // Audit N2 sibling-site fix).
            bytes.fill(0);
            key_bytes.fill(0);
            info!("Loaded existing node identity key");
            Ok(key)
        }
        _ => {
            let key = crypto::generate_keypair();
            storage.put_cf(
                crate::storage::schema::cf::NODE_STATE,
                state_keys::NODE_PRIVATE_KEY,
                key.as_bytes(),
            )?;
            info!("Generated new node identity key");
            Ok(key)
        }
    }
}

/// Bind the data directory to one chain (l2-node 0.155.0).
///
/// The store does not otherwise record which network or contract its
/// state came from, and the scanner resumes from the stored cursor
/// whatever `[klever]` now says. Since 0.155.0 a regenerated config (e.g.
/// a Docker container recreated without a mounted `ogmara.toml`) points at
/// mainnet, so a testnet data directory would silently start taking
/// mainnet events on top of testnet history. This refuses that:
///
/// - With no contract configured the scanner is off; nothing is checked
///   or written.
/// - A stored binding must equal `"{network_id}|{contract}"`.
/// - No binding yet but a non-zero chain cursor (a directory from before
///   0.155.0): on the official mainnet contract, a cursor below
///   `MAINNET_DEFAULT_START_BLOCK` cannot be mainnet data — mainnet
///   nodes start there and nothing Ogmara-related happened before it —
///   so it is refused. Anything else is bound to the current config.
/// - A fresh directory is bound to the current config.
fn check_chain_binding(storage: &Storage, config: &Config) -> Result<()> {
    use crate::config::{MAINNET_CONTRACT_ADDRESS, MAINNET_DEFAULT_START_BLOCK};
    use crate::storage::schema::cf;

    let contract = config.klever.contract_address.trim();
    if contract.is_empty() {
        return Ok(());
    }
    let want = format!("{}|{}", config.network_id(), contract);
    let wipe_hint = "If the config is wrong, restore the [klever] / network_id the \
                     node ran with before. If this data directory really is from the \
                     other network, use a fresh data_dir — but FIRST back up the node \
                     identity, which lives in this data directory: `ogmara-node -c \
                     <config> export-key -o <file OUTSIDE the data directory>`, then \
                     `import-key -i <file>` with the new data_dir (on systemd hosts run \
                     both as the service user: `sudo -u ogmara ...`). Otherwise the node \
                     gets a new node_id and loses its on-chain registration.";
    if let Some(have) = storage.get_cf(cf::NODE_STATE, state_keys::CHAIN_BINDING)? {
        let have = String::from_utf8_lossy(&have);
        if have != want {
            anyhow::bail!(
                "data directory belongs to {have} (network|contract) but the config \
                 says {want}. Refusing to mix two chains in one store. {wipe_hint} \
                 If the network and contract really did not change (e.g. a corrected \
                 network_id on a self-hosted setup), run `ogmara-node db rebind` with \
                 the node stopped."
            );
        }
        return Ok(());
    }
    let cursor = storage.get_chain_cursor()?;
    if cursor > 0 && contract == MAINNET_CONTRACT_ADDRESS && cursor < MAINNET_DEFAULT_START_BLOCK {
        anyhow::bail!(
            "config is for the mainnet contract but the data directory's chain cursor \
             is {cursor}, below the mainnet start block {MAINNET_DEFAULT_START_BLOCK}: \
             it holds another network's data (most likely testnet). {wipe_hint} \
             (A mainnet node that was still syncing from genesis loses nothing by \
             starting fresh: there is no Ogmara data before that block.)"
        );
    }
    storage.put_cf(cf::NODE_STATE, state_keys::CHAIN_BINDING, want.as_bytes())?;
    info!(binding = %want, cursor, "Bound data directory to chain");
    Ok(())
}

/// Finish a rollback that stopped between the two renames of
/// [`check_snapshot_apply_recovery`]: `db` is already moved to
/// `db_failed_apply_<ts>`, but the checkpoint is not in its place yet.
///
/// Must run before `Storage::open(db_path)`, which would create an empty
/// database there, with a new node identity, while the real data sits unused
/// in the rollback directory.
///
/// The newest `db_failed_apply_*` names its checkpoint in
/// `SNAPSHOT_ROLLBACK_DIR`. If that checkpoint is gone, the rollback finished
/// long ago and `db` was deleted on purpose: nothing to do.
pub(crate) fn finish_interrupted_rollback(db_path: &std::path::Path) -> Result<()> {
    use crate::storage::schema::{cf, state_keys};

    if db_path.try_exists().with_context(|| format!("checking {}", db_path.display()))? {
        return Ok(());
    }
    let Some(parent) = db_path.parent() else { return Ok(()) };
    if !parent.try_exists().with_context(|| format!("checking {}", parent.display()))? {
        return Ok(());
    }
    let mut newest: Option<(u128, std::path::PathBuf)> = None;
    for entry in std::fs::read_dir(parent).with_context(|| format!("reading {}", parent.display()))? {
        let entry = entry.with_context(|| format!("reading {}", parent.display()))?;
        let ts = entry
            .file_name()
            .to_str()
            .and_then(|n| n.strip_prefix("db_failed_apply_"))
            .and_then(|ts| ts.parse::<u128>().ok());
        if let Some(ts) = ts {
            if newest.as_ref().map_or(true, |(n, _)| ts > *n) {
                newest = Some((ts, entry.path()));
            }
        }
    }
    let Some((_, failed_path)) = newest else { return Ok(()) };

    let marker = {
        let failed = Storage::open(&failed_path).with_context(|| {
            format!(
                "{} is missing and {} cannot be read to find its rollback checkpoint",
                db_path.display(),
                failed_path.display()
            )
        })?;
        failed
            .get_cf(cf::NODE_STATE, state_keys::SNAPSHOT_ROLLBACK_DIR)
            .context("reading SNAPSHOT_ROLLBACK_DIR")?
    };
    let Some(marker) = marker.filter(|m| !m.is_empty()) else { return Ok(()) };
    let rollback_path = std::path::PathBuf::from(
        String::from_utf8(marker).context("SNAPSHOT_ROLLBACK_DIR is not valid UTF-8")?,
    );
    if !rollback_path
        .try_exists()
        .with_context(|| format!("checking {}", rollback_path.display()))?
    {
        return Ok(());
    }

    warn!(
        rollback_dir = %rollback_path.display(),
        "Interrupted snapshot rollback detected — moving the rollback checkpoint into place"
    );
    std::fs::rename(&rollback_path, db_path).with_context(|| {
        format!(
            "promoting rollback checkpoint {} to {}",
            rollback_path.display(),
            db_path.display()
        )
    })
}

/// Detect and recover from a half-applied snapshot bootstrap (Phase 2).
///
/// On boot, if `SNAPSHOT_ROLLBACK_DIR` is set in NODE_STATE but
/// `SNAPSHOT_APPLIED_AT_HEIGHT` is absent, the previous apply crashed
/// between starting the destructive ops and writing the success
/// sentinel. We restore by:
///   1. Closing the current Storage handle.
///   2. Renaming `data/db` → `data/db_failed_apply_<ts>` (preserves
///      forensics; operator can rm later).
///   3. Renaming the rollback dir → `data/db`.
///   4. Reopening Storage from the restored dir.
///   5. Clearing `SNAPSHOT_ROLLBACK_DIR` so the next boot is clean.
///
/// If the process stops between 2 and 3, [`finish_interrupted_rollback`]
/// does step 3 at the next start.
///
/// If the rollback dir doesn't exist on disk (operator deleted it,
/// disk failure, etc.) we refuse to boot with a clear error rather
/// than silently start with a corrupt DB.
///
/// Returns the (possibly recovered) Storage handle.
pub(crate) fn check_snapshot_apply_recovery(storage: Storage, db_path: &std::path::Path) -> Result<Storage> {
    use crate::storage::schema::{cf, state_keys};

    let rollback_raw = storage
        .get_cf(cf::NODE_STATE, state_keys::SNAPSHOT_ROLLBACK_DIR)
        .context("reading SNAPSHOT_ROLLBACK_DIR")?;
    let Some(rollback_bytes) = rollback_raw else {
        return Ok(storage); // No rollback marker — nothing to do.
    };
    if rollback_bytes.is_empty() {
        return Ok(storage); // Cleared marker.
    }

    let sentinel_present = storage
        .get_cf(cf::NODE_STATE, state_keys::SNAPSHOT_APPLIED_AT_HEIGHT)
        .context("reading SNAPSHOT_APPLIED_AT_HEIGHT")?
        .is_some();

    if sentinel_present {
        // Apply completed successfully; the rollback dir is just lingering.
        // Clear the marker. The scanner's GC finds the dir through it, so the
        // dir now stays on disk until the operator deletes it.
        warn!(
            "Found lingering SNAPSHOT_ROLLBACK_DIR with sentinel present — clearing marker (apply was successful)"
        );
        storage
            .delete_cf(cf::NODE_STATE, state_keys::SNAPSHOT_ROLLBACK_DIR)
            .context("clearing stale SNAPSHOT_ROLLBACK_DIR marker")?;
        return Ok(storage);
    }

    // CRASHED APPLY — perform restore.
    let rollback_path_str = String::from_utf8(rollback_bytes)
        .context("SNAPSHOT_ROLLBACK_DIR is not valid UTF-8")?;
    let rollback_path = std::path::PathBuf::from(&rollback_path_str);
    if !rollback_path.exists() {
        anyhow::bail!(
            "Crashed snapshot apply detected (SNAPSHOT_ROLLBACK_DIR={} but \
             sentinel absent) AND rollback directory no longer exists. \
             Manual recovery required. See tests/integration/SNAPSHOT_BOOTSTRAP.md.",
            rollback_path.display()
        );
    }

    warn!(
        rollback_dir = %rollback_path.display(),
        "Crashed snapshot apply detected — restoring from rollback checkpoint"
    );

    // 1. Close the current DB handle.
    drop(storage);

    // 2. Move the (corrupt) DB aside for forensics.
    let ts_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let corrupt_path = db_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("db_path has no parent"))?
        .join(format!("db_failed_apply_{}", ts_ms));
    std::fs::rename(db_path, &corrupt_path)
        .with_context(|| format!("moving corrupt db to {}", corrupt_path.display()))?;

    // 3. Promote the rollback checkpoint to the live DB location.
    std::fs::rename(&rollback_path, db_path).with_context(|| {
        format!(
            "promoting rollback checkpoint {} to {}",
            rollback_path.display(),
            db_path.display()
        )
    })?;

    // 4. Reopen Storage from the restored dir.
    let storage = Storage::open(db_path).context("reopening RocksDB after rollback restore")?;

    // 5. Clear the marker.
    storage
        .delete_cf(cf::NODE_STATE, state_keys::SNAPSHOT_ROLLBACK_DIR)
        .context("clearing SNAPSHOT_ROLLBACK_DIR after restore")?;

    info!(
        forensics_dir = %corrupt_path.display(),
        "Snapshot apply rollback complete — corrupt DB preserved for inspection (safe to delete after review)"
    );

    Ok(storage)
}

#[cfg(test)]
mod supervised_task_tests {
    //! Audit final pre-mainnet W17. `spawn_supervised`/`supervise_handle`'s
    //! entire correctness rests on `JoinError::is_cancelled()` correctly
    //! distinguishing an intentional `.abort()` (must NOT be logged as a
    //! panic — every task is `.abort()`'d during normal shutdown) from a
    //! genuine panic (must be logged). Prove that distinction directly
    //! against real tokio tasks, rather than assuming library behavior.
    use super::*;

    #[tokio::test]
    async fn genuine_panic_is_not_reported_as_cancelled() {
        let handle = tokio::spawn(async {
            panic!("boom");
        });
        let err = handle.await.expect_err("a panicking task must yield Err(JoinError)");
        assert!(!err.is_cancelled(), "a genuine panic must not be classified as a cancellation");
    }

    #[tokio::test]
    async fn intentional_abort_is_reported_as_cancelled() {
        let handle = tokio::spawn(async {
            std::future::pending::<()>().await;
        });
        handle.abort();
        let err = handle.await.expect_err("an aborted task must yield Err(JoinError)");
        assert!(err.is_cancelled(), "an intentional .abort() must be classified as a cancellation, never logged as a panic");
    }

    #[tokio::test]
    async fn spawn_supervised_abort_handle_can_still_abort_the_task() {
        // Confirms the AbortHandle returned by spawn_supervised (not the
        // JoinHandle, which the internal watcher task owns) genuinely
        // controls the underlying task — this is the property
        // `lamport_task.abort()`/`cleanup_task.abort()` at shutdown rely on.
        let ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ran2 = ran.clone();
        let abort_handle = spawn_supervised("test_task", async move {
            std::future::pending::<()>().await;
            // Unreachable unless the abort fails to take effect.
            ran2.store(true, std::sync::atomic::Ordering::SeqCst);
        });
        abort_handle.abort();
        // Give the runtime a moment to actually process the abort.
        tokio::task::yield_now().await;
        assert!(!ran.load(std::sync::atomic::Ordering::SeqCst));
        assert!(abort_handle.is_finished());
    }
}

#[cfg(test)]
mod notification_reaper_tests {
    //! Audit final pre-mainnet W31. Covers the pure planning logic
    //! factored out of `reap_expired_notifications` — see the note on
    //! `plan_notification_reap` for why the I/O shell itself isn't
    //! tested directly here (same swarm/live-Storage testing gap as the
    //! W11 DM reaper).
    use super::*;

    fn notification_row(address: &str, ts: u64, id: [u8; 32]) -> (Vec<u8>, Vec<u8>) {
        (
            crate::storage::schema::encode_notification_key(address, ts, &id),
            Vec::new(),
        )
    }

    #[test]
    fn deletes_only_expired_rows() {
        let rows = vec![
            notification_row("klv1alice", 100, [1u8; 32]), // expired
            notification_row("klv1alice", 200, [2u8; 32]), // not expired
            notification_row("klv1bob", 50, [3u8; 32]),    // expired
        ];
        let (to_delete, next_cursor) = plan_notification_reap(&rows, 150, 100);
        assert_eq!(to_delete.len(), 2);
        assert!(to_delete.contains(&rows[0].0));
        assert!(to_delete.contains(&rows[2].0));
        assert!(!to_delete.contains(&rows[1].0));
        assert!(next_cursor.is_some());
    }

    #[test]
    fn respects_batch_limit_and_cursor_never_skips_an_unexamined_row() {
        // Regression for the exact class of bug the W11 DM reaper's
        // post-fix Code Audit caught: the cursor must resume from the
        // LAST EXAMINED row, never an unexamined one skipped by the
        // batch-limit break.
        let rows: Vec<_> = (0..10)
            .map(|i| notification_row("klv1alice", 0, [i as u8; 32])) // all expired
            .collect();
        let (to_delete, next_cursor) = plan_notification_reap(&rows, 1000, 3);
        assert_eq!(to_delete.len(), 3);
        let expected_cursor = {
            let mut c = rows[2].0.clone();
            c.push(0);
            c
        };
        assert_eq!(next_cursor, Some(expected_cursor));
    }

    #[test]
    fn handles_variable_length_addresses() {
        // Klever addresses are a fixed-format bech32 string in practice,
        // but the key encoding doesn't assume a fixed length (W11
        // lesson) — prove both a short and a long address parse
        // correctly via the same 0xFF-delimited, length-derived-from-end
        // logic.
        let rows = vec![
            notification_row("klv1short", 100, [1u8; 32]),
            notification_row(&format!("klv1{}", "a".repeat(58)), 100, [2u8; 32]),
        ];
        let (to_delete, _) = plan_notification_reap(&rows, 150, 100);
        assert_eq!(to_delete.len(), 2, "both address lengths must be reaped correctly");
    }

    #[test]
    fn empty_batch_returns_none_cursor() {
        let (to_delete, next_cursor) = plan_notification_reap(&[], 1000, 100);
        assert!(to_delete.is_empty());
        assert!(next_cursor.is_none());
    }

    #[test]
    fn cursor_advances_even_when_nothing_deleted() {
        let rows = vec![notification_row("klv1alice", 999_999, [9u8; 32])]; // not expired
        let (to_delete, next_cursor) = plan_notification_reap(&rows, 100, 100);
        assert!(to_delete.is_empty());
        let cursor = next_cursor.expect("cursor must still advance to make forward progress");
        assert!(cursor > rows[0].0);
    }
}

#[cfg(test)]
mod device_enc_tombstone_reaper_tests {
    //! Audit final pre-mainnet W15. Covers the pure planning logic
    //! factored out of `reap_device_enc_tombstones`. The single most
    //! important property tested here: an ACTIVE key (`"revoked": false`)
    //! must NEVER be deleted, regardless of age — unlike the DM/
    //! notification reapers, a bug here would be a real security
    //! regression (breaking device encryption), not just a missed
    //! cleanup.
    use super::*;

    fn row(wallet: &str, enc_pub: &str, value: serde_json::Value) -> (Vec<u8>, Vec<u8>) {
        (
            crate::storage::schema::encode_device_enc_key(wallet, enc_pub),
            serde_json::to_vec(&value).unwrap(),
        )
    }

    fn active(ts: u64) -> serde_json::Value {
        serde_json::json!({"ts": ts, "revoked": false})
    }
    /// A SUPERSEDE tombstone (the device rotated to another key): the
    /// only kind of revoked row that expires since l2-node 0.156.0.
    fn revoked(ts: u64) -> serde_json::Value {
        serde_json::json!({"ts": ts, "revoked": true, "superseded_by": "enc9"})
    }

    /// Security audit round 1, finding 4: a supersede row ages from when it
    /// was superseded (`revoked_at`), not from its own (older) binding, and a
    /// row with KEM history is kept for a later explicit revoke.
    #[test]
    fn reaps_by_supersede_time_and_keeps_kem_history() {
        let rows = vec![
            row("klv1alice", "enc1", serde_json::json!({"ts": 10, "revoked": true, "superseded": true, "revoked_at": 500})),
            row("klv1alice", "enc2", serde_json::json!({"ts": 10, "revoked": true, "superseded": true, "revoked_at": 50})),
            row("klv1alice", "enc3", serde_json::json!({"ts": 10, "revoked": true, "superseded": true, "revoked_at": 50, "kem_seen": [[5, "00"]]})),
        ];
        let (to_delete, _) = plan_device_enc_tombstone_reap(&rows, 100, 100);
        assert_eq!(to_delete, vec![rows[1].0.clone()]);
    }

    #[test]
    fn never_deletes_an_explicit_revoke() {
        // l2-node 0.156.0: an explicit revoke row is what refuses a later
        // re-binding of the key. Both the flagged form and the pre-0.156.0
        // form (no supersede marker) are kept, however old.
        let rows = vec![
            row("klv1alice", "enc1", serde_json::json!({"ts": 0, "revoked": true, "revoked_at": 0, "revoked_explicit": true})),
            row("klv1alice", "enc2", serde_json::json!({"ts": 0, "revoked": true, "revoked_at": 0})),
            row("klv1alice", "enc3", serde_json::json!({"ts": 0, "revoked": true, "superseded": true})),
        ];
        let (to_delete, _) = plan_device_enc_tombstone_reap(&rows, u64::MAX, 100);
        assert_eq!(to_delete, vec![rows[2].0.clone()], "only the supersede tombstone expires");
    }

    #[test]
    fn deletes_only_revoked_and_expired_rows() {
        let rows = vec![
            row("klv1alice", "enc1", revoked(100)), // revoked + expired
            row("klv1alice", "enc2", revoked(200)), // revoked, not expired
            row("klv1alice", "enc3", active(50)),   // active + "expired" ts, must survive
        ];
        let (to_delete, _) = plan_device_enc_tombstone_reap(&rows, 150, 100);
        assert_eq!(to_delete.len(), 1);
        assert_eq!(to_delete[0], rows[0].0);
    }

    #[test]
    fn never_deletes_an_active_key_regardless_of_age() {
        // The one property this reaper must never get wrong: an active
        // binding has no TTL, full stop.
        let rows = vec![row("klv1alice", "enc1", active(0))]; // ts=0, oldest possible
        let (to_delete, _) = plan_device_enc_tombstone_reap(&rows, u64::MAX, 100);
        assert!(to_delete.is_empty(), "an active key must never be reaped, no matter how old");
    }

    #[test]
    fn missing_or_malformed_revoked_field_defaults_to_never_delete() {
        // Absent/malformed "revoked" must be treated as "not revoked" (fail
        // safe toward NOT deleting), not as revoked.
        let rows = vec![
            (
                crate::storage::schema::encode_device_enc_key("klv1alice", "enc1"),
                serde_json::to_vec(&serde_json::json!({"ts": 0})).unwrap(), // no "revoked" key
            ),
        ];
        let (to_delete, _) = plan_device_enc_tombstone_reap(&rows, u64::MAX, 100);
        assert!(to_delete.is_empty());
    }

    #[test]
    fn respects_batch_limit_and_cursor_never_skips_an_unexamined_row() {
        let rows: Vec<_> = (0..10)
            .map(|i| row("klv1alice", &format!("enc{i}"), revoked(0))) // all revoked+expired
            .collect();
        let (to_delete, next_cursor) = plan_device_enc_tombstone_reap(&rows, 1000, 3);
        assert_eq!(to_delete.len(), 3);
        let expected_cursor = {
            let mut c = rows[2].0.clone();
            c.push(0);
            c
        };
        assert_eq!(next_cursor, Some(expected_cursor));
    }

    #[test]
    fn empty_batch_returns_none_cursor() {
        let (to_delete, next_cursor) = plan_device_enc_tombstone_reap(&[], 1000, 100);
        assert!(to_delete.is_empty());
        assert!(next_cursor.is_none());
    }

    #[test]
    fn cursor_advances_even_when_nothing_deleted() {
        let rows = vec![row("klv1alice", "enc1", active(999_999))];
        let (to_delete, next_cursor) = plan_device_enc_tombstone_reap(&rows, 100, 100);
        assert!(to_delete.is_empty());
        let cursor = next_cursor.expect("cursor must still advance to make forward progress");
        assert!(cursor > rows[0].0);
    }
}

#[cfg(test)]
mod channel_delete_claim_reaper_tests {
    //! Audit final pre-mainnet W14. Covers the pure planning logic factored
    //! out of `reap_channel_delete_claims`. Unlike the device-enc reaper,
    //! there's no never-delete invariant here — an expired unclaimed
    //! pending row is safe to drop unconditionally.
    use super::*;

    fn row(channel_id: u64, claimant: &str, requested_at: u64) -> (Vec<u8>, Vec<u8>) {
        (
            channel_id.to_be_bytes().to_vec(),
            serde_json::to_vec(&serde_json::json!({
                "claimant": claimant,
                "requested_at": requested_at,
            }))
            .unwrap(),
        )
    }

    #[test]
    fn deletes_only_expired_rows() {
        let rows = vec![
            row(1, "klv1alice", 100), // expired
            row(2, "klv1bob", 200),   // not expired
        ];
        let (to_delete, _) = plan_channel_delete_claim_reap(&rows, 150, 100);
        assert_eq!(to_delete.len(), 1);
        assert_eq!(to_delete[0], rows[0].0);
    }

    #[test]
    fn missing_or_malformed_requested_at_defaults_to_never_delete() {
        let rows = vec![(
            1u64.to_be_bytes().to_vec(),
            serde_json::to_vec(&serde_json::json!({"claimant": "klv1alice"})).unwrap(),
        )];
        let (to_delete, _) = plan_channel_delete_claim_reap(&rows, u64::MAX, 100);
        assert!(to_delete.is_empty());
    }

    #[test]
    fn respects_batch_limit_and_cursor_never_skips_an_unexamined_row() {
        let rows: Vec<_> = (0..10u64).map(|i| row(i, "klv1alice", 0)).collect();
        let (to_delete, next_cursor) = plan_channel_delete_claim_reap(&rows, 1000, 3);
        assert_eq!(to_delete.len(), 3);
        let expected_cursor = {
            let mut c = rows[2].0.clone();
            c.push(0);
            c
        };
        assert_eq!(next_cursor, Some(expected_cursor));
    }

    #[test]
    fn empty_batch_returns_none_cursor() {
        let (to_delete, next_cursor) = plan_channel_delete_claim_reap(&[], 1000, 100);
        assert!(to_delete.is_empty());
        assert!(next_cursor.is_none());
    }

    #[test]
    fn cursor_advances_even_when_nothing_deleted() {
        let rows = vec![row(1, "klv1alice", 999_999)];
        let (to_delete, next_cursor) = plan_channel_delete_claim_reap(&rows, 100, 100);
        assert!(to_delete.is_empty());
        let cursor = next_cursor.expect("cursor must still advance to make forward progress");
        assert!(cursor > rows[0].0);
    }
}

#[cfg(test)]
mod channel_member_removal_reaper_tests {
    //! W18 residual, found + fixed 2026-08-19. Covers the pure planning
    //! logic factored out of `reap_channel_member_removal_claims`. Same
    //! shape as `channel_delete_claim_reaper_tests`, except the value is a
    //! raw 8-byte BE timestamp (no JSON) — see
    //! `PENDING_CHANNEL_MEMBER_REMOVALS`'s schema doc comment.
    use super::*;

    fn row(channel_id: u64, address: &str, requested_at: u64) -> (Vec<u8>, Vec<u8>) {
        (
            crate::storage::schema::encode_channel_member_key(channel_id, address),
            requested_at.to_be_bytes().to_vec(),
        )
    }

    #[test]
    fn deletes_only_expired_rows() {
        let rows = vec![
            row(1, "klv1alice", 100), // expired
            row(1, "klv1bob", 200),   // not expired
        ];
        let (to_delete, _) = plan_channel_member_removal_reap(&rows, 150, 100);
        assert_eq!(to_delete.len(), 1);
        assert_eq!(to_delete[0], rows[0].0);
    }

    #[test]
    fn malformed_value_is_skipped_never_deleted() {
        let rows = vec![(
            crate::storage::schema::encode_channel_member_key(1, "klv1alice"),
            b"not-8-bytes".to_vec(),
        )];
        let (to_delete, _) = plan_channel_member_removal_reap(&rows, u64::MAX, 100);
        assert!(to_delete.is_empty());
    }

    #[test]
    fn respects_batch_limit_and_cursor_never_skips_an_unexamined_row() {
        let rows: Vec<_> = (0..10u64)
            .map(|i| row(1, &format!("klv1addr{i}"), 0))
            .collect();
        let (to_delete, next_cursor) = plan_channel_member_removal_reap(&rows, 1000, 3);
        assert_eq!(to_delete.len(), 3);
        let expected_cursor = {
            let mut c = rows[2].0.clone();
            c.push(0);
            c
        };
        assert_eq!(next_cursor, Some(expected_cursor));
    }

    #[test]
    fn empty_batch_returns_none_cursor() {
        let (to_delete, next_cursor) = plan_channel_member_removal_reap(&[], 1000, 100);
        assert!(to_delete.is_empty());
        assert!(next_cursor.is_none());
    }
}

#[cfg(test)]
mod snapshot_subscribe_tests {
    //! G8 (l2-node 0.151.0): after a snapshot bootstrap derives CHANNELS
    //! rows, every derived channel is sent to the network task's subscribe
    //! channel (the scanner cursor has already jumped past their
    //! `ChannelCreated` events).
    use super::*;
    use crate::storage::schema::cf;

    #[test]
    fn derived_channels_are_queued_for_subscription() {
        let dir = tempfile::TempDir::new().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        // The rows a bootstrap derives from ANCHORED_STATE (shape irrelevant
        // here — only the 8-byte keys are read), plus one malformed key.
        for id in [7u64, 42, 1_000_000] {
            storage.put_cf(cf::CHANNELS, &id.to_be_bytes(), b"{}").unwrap();
        }
        storage.put_cf(cf::CHANNELS, b"bogus", b"{}").unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<u64>();
        assert_eq!(enqueue_channel_subscriptions(&storage, &tx, SNAPSHOT_SUBSCRIBE_CAP), 3);
        let mut got = Vec::new();
        while let Ok(id) = rx.try_recv() {
            got.push(id);
        }
        assert_eq!(got, vec![7, 42, 1_000_000]);
        // Bounded by `cap`.
        assert_eq!(enqueue_channel_subscriptions(&storage, &tx, 1), 1);
        // A closed receiver stops early instead of erroring.
        drop(rx);
        assert_eq!(enqueue_channel_subscriptions(&storage, &tx, SNAPSHOT_SUBSCRIBE_CAP), 0);
    }
}

#[cfg(test)]
mod chain_binding_tests {
    //! l2-node 0.155.0: a data directory is bound to one network+contract.
    use super::*;
    use crate::config::{MAINNET_CONTRACT_ADDRESS, MAINNET_DEFAULT_START_BLOCK, TESTNET_CONTRACT_ADDRESS};

    fn cfg(net: &str, contract: &str) -> Config {
        let mut c: Config = toml::from_str(&Config::default_toml()).unwrap();
        c.network.network_id = Some(net.into());
        c.klever.contract_address = contract.into();
        c
    }

    #[test]
    fn fresh_dir_binds_and_rejects_other_chain() {
        let dir = tempfile::TempDir::new().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        check_chain_binding(&s, &cfg("testnet", TESTNET_CONTRACT_ADDRESS)).unwrap();
        // Same pair again: fine.
        check_chain_binding(&s, &cfg("testnet", TESTNET_CONTRACT_ADDRESS)).unwrap();
        // A regenerated mainnet config on the testnet directory: refused.
        assert!(check_chain_binding(&s, &cfg("mainnet", MAINNET_CONTRACT_ADDRESS)).is_err());
        // Scanner off (no contract): no check, no write.
        check_chain_binding(&s, &cfg("mainnet", "")).unwrap();
    }

    #[test]
    fn legacy_dir_below_mainnet_start_is_refused_on_mainnet() {
        let dir = tempfile::TempDir::new().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        s.set_chain_cursor(14_126_400).unwrap(); // a testnet-height cursor, no binding
        assert!(check_chain_binding(&s, &cfg("mainnet", MAINNET_CONTRACT_ADDRESS)).is_err());
        // Nothing was bound by the refused attempt; the testnet config still binds.
        check_chain_binding(&s, &cfg("testnet", TESTNET_CONTRACT_ADDRESS)).unwrap();
    }

    #[test]
    fn legacy_dir_at_exact_mainnet_start_binds() {
        let dir = tempfile::TempDir::new().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        s.set_chain_cursor(MAINNET_DEFAULT_START_BLOCK).unwrap();
        check_chain_binding(&s, &cfg("mainnet", MAINNET_CONTRACT_ADDRESS)).unwrap();
    }

    #[test]
    fn legacy_mainnet_dir_binds() {
        let dir = tempfile::TempDir::new().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        s.set_chain_cursor(MAINNET_DEFAULT_START_BLOCK + 50_000).unwrap();
        check_chain_binding(&s, &cfg("mainnet", MAINNET_CONTRACT_ADDRESS)).unwrap();
        assert!(check_chain_binding(&s, &cfg("testnet", TESTNET_CONTRACT_ADDRESS)).is_err());
    }
}
