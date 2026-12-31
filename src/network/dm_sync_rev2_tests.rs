//! l2-node 0.156.0 (post-quantum plan Phase 3B): the key vault v2 (0x3A)
//! and dm-sync revision 2 — the multi-page head, what a revision-1
//! requester is withheld, the requester's head checks and the session
//! outcome that `GET /api/v1/key-vault-v2` reports.
//!
//! Reuses the dm-sync revision-1 fixtures (`backfill_0153_tests`).

use super::backfill_0153_tests::{
    delegation, device, dm, dm_key, dm_req, feed, router, session, settings, signed, test_service, types_of, vault,
    wallet, config, W, DAY_MS,
};
use super::*;
use crate::crypto;
use crate::messages::types::{key_scope_kind, ChannelKeyEnvelopePayload, KeyVaultSyncV2Payload, MessageType};
use crate::storage::rocks::DmSyncHeadState;

fn vault_v2(w: &W, tag: u8, updated_at: u64, ts: u64, len: usize) -> (Vec<u8>, [u8; 32]) {
    let p = KeyVaultSyncV2Payload {
        header: vec![tag; 64],
        nonce: [tag; 24],
        encrypted_vault: vec![tag; len],
        format_version: 2,
        updated_at,
    };
    signed(w, MessageType::KeyVaultSyncV2, &p, ts)
}

/// A hybrid (`wrap_alg = 1`) DM-scope key envelope from `author` for
/// `target`'s device `dev` in the conversation `(author, peer)`.
fn hybrid_dm_key(author: &W, peer: &str, target: &str, dev: u8, epoch: u64, ts: u64) -> (Vec<u8>, [u8; 32]) {
    let p = ChannelKeyEnvelopePayload {
        key_scope: crypto::compute_conversation_id(&author.addr, peer),
        scope_kind: key_scope_kind::DM,
        epoch,
        target: target.to_string(),
        device_id: hex::encode([dev; 32]),
        peer: Some(peer.to_string()),
        channel_id: None,
        eph_pub: [0; 32],
        nonce: [3; 24],
        wrapped: vec![dev; 48],
        key_commitment: None,
        key_ts: Some(ts),
        wrap_alg: Some(1),
        kem_ct: Some(vec![dev; 1120]),
    };
    signed(author, MessageType::ChannelKeyEnvelope, &p, ts)
}

fn is_hybrid(raw: &[u8]) -> bool {
    let env = rmp_serde::from_slice::<Envelope>(raw).unwrap();
    env.msg_type == MessageType::ChannelKeyEnvelope
        && rmp_serde::from_slice::<ChannelKeyEnvelopePayload>(&env.payload).unwrap().wrap_alg.is_some()
}

fn first_page(s: &Storage, wallet: &str, revision: u8) -> dm_sync::DmSyncResponse {
    dm_sync::build_response(s, wallet, &dm_req(wallet, revision, None), 200, crate::util::now_ms(), u64::MAX).0
}

/// A fresh node restores the vault v2 from a revision-2 session, first in
/// the head and next to the v1 vault (which is still served), and leaves the
/// v1 row alone.
#[test]
fn fresh_node_restores_vault_v2_first() {
    let (w, p) = (wallet(), wallet());
    let t = crate::util::now_ms() - DAY_MS;
    let (r, s, _d) = router();
    feed(&r, &vault_v2(&w, 3, t, t, 96).0);
    feed(&r, &vault(&w, 1, t, t, 64).0);
    feed(&r, &settings(&w, 2, t, t, 32).0);
    feed(&r, &dm(&p, &w.addr, t, 16).0);
    assert!(s.get_key_vault_v2_origin(&w.addr).unwrap().is_some());

    let page = first_page(&s, &w.addr, dm_sync::DM_SYNC_REVISION);
    assert_eq!(page.revision, dm_sync::DM_SYNC_REVISION_2);
    assert_eq!(
        types_of(&page.envelopes),
        vec![MessageType::KeyVaultSyncV2, MessageType::KeyVaultSync, MessageType::SettingsSync, MessageType::DirectMessage]
    );

    let (r2, s2, _d2) = router();
    let (tally, _) = session(&s, &r2, &s2, &w.addr, dm_sync::DM_SYNC_REVISION);
    assert_eq!(tally.admitted, 4);
    assert_eq!(s2.get_key_vault_v2(&w.addr).unwrap(), s.get_key_vault_v2(&w.addr).unwrap());
    assert_eq!(s2.get_key_vault(&w.addr).unwrap(), s.get_key_vault(&w.addr).unwrap());

    // The v2 record never writes the v1 row.
    let (r3, s3, _d3) = router();
    feed(&r3, &vault_v2(&w, 3, t, t, 96).0);
    assert!(s3.get_key_vault(&w.addr).unwrap().is_none());
}

/// A responder serves the revision it is asked for and never more, and says
/// which one it served.
#[test]
fn responder_echoes_the_revision_it_served() {
    let w = wallet();
    let t = crate::util::now_ms() - DAY_MS;
    let (r, s, _d) = router();
    feed(&r, &vault_v2(&w, 3, t, t, 96).0);
    feed(&r, &vault(&w, 1, t, t, 64).0);
    for (asked, served, types) in [
        (0, 0, vec![]),
        (1, 1, vec![MessageType::KeyVaultSync]),
        (2, 2, vec![MessageType::KeyVaultSyncV2, MessageType::KeyVaultSync]),
        (9, 2, vec![MessageType::KeyVaultSyncV2, MessageType::KeyVaultSync]),
    ] {
        let page = first_page(&s, &w.addr, asked);
        assert_eq!(page.revision, served, "asked {asked}");
        assert_eq!(types_of(&page.envelopes), types, "asked {asked}");
    }
}

/// A revision-1 (0.153–0.155) requester never gets the vault v2 or a hybrid
/// wrap, and withheld wraps do not use up its per-device share: it still
/// gets the older classic wraps a revision-2 requester does not see.
#[test]
fn revision_1_request_is_withheld_hybrid_wraps_and_vault_v2() {
    let (w, p) = (wallet(), wallet());
    let t = crate::util::now_ms() - DAY_MS;
    let (r, s, _d) = router();
    feed(&r, &vault_v2(&w, 3, t, t, 96).0);
    feed(&r, &dm(&p, &w.addr, t, 16).0);
    for epoch in 1..=3 {
        feed(&r, &dm_key(&p, &w.addr, &w.addr, 1, epoch, t + epoch, None).0);
    }
    for epoch in 4..=(3 + dm_sync::DM_KEYS_PER_DEVICE as u64) {
        feed(&r, &hybrid_dm_key(&p, &w.addr, &w.addr, 1, epoch, t + epoch).0);
    }

    let v1 = first_page(&s, &w.addr, dm_sync::DM_SYNC_REVISION_1);
    let keys: Vec<&Vec<u8>> = v1
        .envelopes
        .iter()
        .filter(|e| rmp_serde::from_slice::<Envelope>(e).unwrap().msg_type == MessageType::ChannelKeyEnvelope)
        .collect();
    assert_eq!(keys.len(), 3, "the three classic wraps");
    assert!(keys.iter().all(|e| !is_hybrid(e)));
    assert!(!types_of(&v1.envelopes).contains(&MessageType::KeyVaultSyncV2));

    let v2 = first_page(&s, &w.addr, dm_sync::DM_SYNC_REVISION_2);
    let hybrid = v2.envelopes.iter().filter(|e| {
        rmp_serde::from_slice::<Envelope>(e).unwrap().msg_type == MessageType::ChannelKeyEnvelope && is_hybrid(e)
    });
    assert_eq!(hybrid.count(), dm_sync::DM_KEYS_PER_DEVICE, "the device's newest epochs, served as stored");
}

/// Store an own wrap that sorts first, by a device that is not the wallet's any
/// more: a requester refuses it.
fn foreign_wrap(s: &Storage, w: &W, peer: &str, ts: u64) {
    let sk = crate::crypto::generate_keypair();
    let addr = crate::crypto::device_pubkey_to_address(&sk.verifying_key()).unwrap();
    let (raw, id) = dm_key(&W { sk, addr }, peer, &w.addr, 9, 1, ts, None);
    s.store_message(&id, &raw).unwrap();
    let scope = crate::crypto::compute_conversation_id(&w.addr, peer);
    let row = serde_json::json!({"scope_kind": crate::messages::types::key_scope_kind::DM, "msg_id": hex::encode(id)});
    s.put_channel_key_envelope_fww(&scope, &w.addr, &w.addr, &hex::encode([9; 32]), 1, row.to_string().as_bytes(), 100)
        .unwrap();
}

/// l2-node 0.168.0: strangers that send the wallet many wraps do not keep a new
/// node from learning whom the wallet knows.
#[test]
fn a_new_node_learns_the_contacts_despite_a_flood_of_wraps() {
    let (w, friend) = (wallet(), wallet());
    let t = crate::util::now_ms() - DAY_MS;
    let (r, s, _d) = router();
    feed(&r, &dm(&friend, &w.addr, t, 16).0);
    feed(&r, &dm_key(&w, &friend.addr, &w.addr, 1, 1, t, None).0);
    let scope = crate::crypto::compute_conversation_id(&w.addr, &friend.addr);
    foreign_wrap(&s, &w, &friend.addr, t);
    for i in 0..33u64 {
        let stranger = wallet();
        feed(&r, &dm(&stranger, &w.addr, t + 1000 + i, 16).0);
        for n in 0..32u64 {
            feed(&r, &dm_key(&stranger, &w.addr, &w.addr, (n / 8) as u8 + 1, n % 8 + 1, t + 1000 + n, None).0);
        }
    }
    let page = first_page(&s, &w.addr, dm_sync::DM_SYNC_REVISION_2);
    let ids: std::collections::HashSet<_> =
        page.envelopes.iter().map(|e| rmp_serde::from_slice::<Envelope>(e).unwrap().msg_id).collect();
    assert_eq!(ids.len(), page.envelopes.len(), "nothing is served twice");
    let keys = types_of(&page.envelopes).iter().filter(|m| **m == MessageType::ChannelKeyEnvelope).count();
    assert_eq!(keys, dm_sync::DM_KEY_ENVELOPE_CAP);

    let (r2, s2, _d2) = router();
    session(&s, &r2, &s2, &w.addr, dm_sync::DM_SYNC_REVISION);
    assert!(s2.dm_knows(&scope, &w.addr, &friend.addr).unwrap());
}

/// Nor do the wallet's own many wraps, with no counterpart's to replace.
#[test]
fn a_new_node_learns_the_contacts_of_a_wallet_with_many_devices() {
    let w = wallet();
    let friends: Vec<W> = (0..40).map(|_| wallet()).collect();
    let t = crate::util::now_ms() - DAY_MS;
    let (r, s, _d) = router();
    for (i, friend) in friends.iter().enumerate() {
        feed(&r, &dm(friend, &w.addr, t + i as u64, 16).0);
        foreign_wrap(&s, &w, &friend.addr, t);
        for n in 0..32u64 {
            feed(&r, &dm_key(&w, &friend.addr, &w.addr, (n / 8) as u8 + 1, n % 8 + 1, t + n, None).0);
        }
    }
    let page = first_page(&s, &w.addr, dm_sync::DM_SYNC_REVISION_2);
    let keys = types_of(&page.envelopes).iter().filter(|m| **m == MessageType::ChannelKeyEnvelope).count();
    assert_eq!(keys, dm_sync::DM_KEY_ENVELOPE_CAP);
    let (r2, s2, _d2) = router();
    session(&s, &r2, &s2, &w.addr, dm_sync::DM_SYNC_REVISION);
    for friend in &friends {
        let scope = crate::crypto::compute_conversation_id(&w.addr, &friend.addr);
        assert!(s2.dm_knows(&scope, &w.addr, &friend.addr).unwrap());
    }
}

/// Rows that cannot be served must not make a page expensive: anybody can
/// create them for a wallet of their own.
#[test]
fn unusable_wraps_do_not_make_the_key_unit_expensive() {
    let w = wallet();
    let (_r, s, _d) = router();
    let device = {
        let sk = crate::crypto::generate_keypair();
        let addr = crate::crypto::device_pubkey_to_address(&sk.verifying_key()).unwrap();
        W { sk, addr }
    };
    let kind = crate::messages::types::key_scope_kind::DM;
    let put = |scope: &[u8; 32], epoch: u64, id: &[u8; 32]| {
        let row = serde_json::json!({"scope_kind": kind, "msg_id": hex::encode(id)}).to_string();
        s.put_channel_key_envelope_fww(scope, &w.addr, &w.addr, &hex::encode([9; 32]), epoch, row.as_bytes(), 100)
            .unwrap();
    };
    // By a device that is not the wallet's; one envelope is enough for all rows.
    let (raw, id) = dm_key(&device, &w.addr, &w.addr, 9, 1, 1, None);
    s.store_message(&id, &raw).unwrap();
    let convs: Vec<([u8; 32], Option<String>)> = (0..600u32)
        .map(|n| {
            let mut scope = [0; 32];
            scope[..4].copy_from_slice(&n.to_be_bytes());
            (scope, None)
        })
        .collect();
    for (scope, _) in &convs {
        (1..=40).for_each(|epoch| put(scope, epoch, &id));
    }
    let unit = dm_sync::head_unit(&s, &w.addr, &convs, dm_sync::HEAD_STAGE_KEYS);
    // Scan and allowance: 4,000 rows each, at most 4 units a row; and one row
    // of each conversation, at most 6 units.
    let bound = 2 * 4 * dm_sync::DM_KEY_SCAN_CAP + 6 * convs.len();
    assert!(unit.work <= bound as u64, "{} > {bound}", unit.work);
}

/// Withheld rows count toward the per-author scan cap: behind exactly
/// `DM_KEY_SCAN_PER_AUTHOR` hybrid wraps a revision-1 requester gets no
/// classic wrap; one fewer and it gets the newest classic one.
#[test]
fn withheld_rows_count_toward_the_scan_cap() {
    let (w, p) = (wallet(), wallet());
    let t = crate::util::now_ms() - 2 * DAY_MS;
    let classic_served = |hybrids: u64| {
        let (r, s, _d) = router();
        feed(&r, &dm(&p, &w.addr, t, 16).0);
        feed(&r, &dm_key(&p, &w.addr, &w.addr, 1, 1, t + 1, None).0);
        feed(&r, &dm_key(&p, &w.addr, &w.addr, 1, 2, t + 2, None).0);
        for epoch in 3..3 + hybrids {
            feed(&r, &hybrid_dm_key(&p, &w.addr, &w.addr, 1, epoch, t + epoch).0);
        }
        let page = first_page(&s, &w.addr, dm_sync::DM_SYNC_REVISION_1);
        types_of(&page.envelopes).iter().filter(|m| **m == MessageType::ChannelKeyEnvelope).count()
    };
    let cap = dm_sync::DM_KEY_SCAN_PER_AUTHOR as u64;
    assert_eq!(classic_served(cap), 0);
    assert_eq!(classic_served(cap - 1), 1);
}

/// At the node caps the head does not fit one page: whole units are
/// deferred (never skipped or split), head pages carry no DMs, and the page
/// that serves the last unit continues with the DMs.
#[test]
fn head_spans_pages_and_defers_whole_units() {
    let (w, p) = (wallet(), wallet());
    let t = crate::util::now_ms() - DAY_MS;
    let (r, s, _d) = router();
    let max = crate::messages::validation::MAX_KEY_VAULT_SIZE;
    feed(&r, &vault_v2(&w, 3, t, t, max).0);
    feed(&r, &vault(&w, 1, t, t, max).0);
    feed(&r, &settings(&w, 2, t, t, crate::messages::validation::MAX_SETTINGS_SIZE).0);
    feed(&r, &dm(&p, &w.addr, t, 16).0);

    let req = |cursor| dm_req(&w.addr, dm_sync::DM_SYNC_REVISION, cursor);
    let now = crate::util::now_ms();
    // Page 1: the vault v2 alone (0x3A + 0x38 would exceed 8 MiB).
    let (p1, _, _) = dm_sync::build_response(&s, &w.addr, &req(None), 200, now, u64::MAX);
    assert_eq!(types_of(&p1.envelopes), vec![MessageType::KeyVaultSyncV2]);
    assert!(p1.has_more);
    let c1 = p1.next_cursor.clone().unwrap();
    assert_eq!(c1.head, Some(dm_sync::DmHeadCursor { stage: dm_sync::HEAD_STAGE_VAULT }));
    assert_eq!((c1.conversation_id, c1.after_timestamp, c1.after_msg_id), ([0; 32], 0, [0; 32]));
    // Page 2: 0x38 + 0x33, the (empty) key unit, then the DMs.
    let (p2, _, _) = dm_sync::build_response(&s, &w.addr, &req(Some(c1)), 200, now, u64::MAX);
    assert_eq!(
        types_of(&p2.envelopes),
        vec![MessageType::KeyVaultSync, MessageType::SettingsSync, MessageType::DirectMessage]
    );
    assert!(!p2.has_more);

    // The requester walks it and gets everything.
    let (r2, s2, _d2) = router();
    let (tally, _) = session(&s, &r2, &s2, &w.addr, dm_sync::DM_SYNC_REVISION);
    assert_eq!(tally.admitted, 4);
    assert!(s2.get_key_vault_v2(&w.addr).unwrap().is_some());
    assert!(s2.get_settings(&w.addr).unwrap().is_some());
}

/// A wallet with no conversation still gets every head unit, and a head
/// page that defers returns its cursor from the no-conversation path
/// (L2 spec "Revision 2", implementation note 1).
#[test]
fn head_pages_without_conversations() {
    let w = wallet();
    let t = crate::util::now_ms() - DAY_MS;
    let (r, s, _d) = router();
    let max = crate::messages::validation::MAX_KEY_VAULT_SIZE;
    feed(&r, &vault_v2(&w, 3, t, t, max).0);
    feed(&r, &vault(&w, 1, t, t, max).0);
    let p1 = first_page(&s, &w.addr, dm_sync::DM_SYNC_REVISION);
    assert!(p1.has_more);
    assert_eq!(p1.next_cursor.as_ref().and_then(|c| c.head).map(|h| h.stage), Some(dm_sync::HEAD_STAGE_VAULT));
    let (r2, s2, _d2) = router();
    let (tally, envs) = session(&s, &r2, &s2, &w.addr, dm_sync::DM_SYNC_REVISION);
    assert_eq!(types_of(&envs), vec![MessageType::KeyVaultSyncV2, MessageType::KeyVaultSync]);
    assert_eq!(tally.admitted, 2);
}

/// A device-signed vault v2 travels with its delegation (one unit); the
/// head allowance covers three such units plus the key envelopes.
#[test]
fn device_signed_vault_v2_carries_its_delegation() {
    let w = wallet();
    let dev = device();
    let t = crate::util::now_ms() - DAY_MS;
    let (r, s, _d) = router();
    feed(&r, &delegation(&w, &dev, t));
    feed(&r, &vault_v2(&dev, 3, t + 1, t + 1, 96).0);
    feed(&r, &vault(&dev, 1, t + 1, t + 1, 64).0);
    let page = first_page(&s, &w.addr, dm_sync::DM_SYNC_REVISION);
    assert_eq!(
        types_of(&page.envelopes),
        vec![
            MessageType::DeviceDelegation,
            MessageType::KeyVaultSyncV2,
            MessageType::DeviceDelegation,
            MessageType::KeyVaultSync,
        ]
    );
    let (r2, s2, _d2) = router();
    session(&s, &r2, &s2, &w.addr, dm_sync::DM_SYNC_REVISION);
    assert!(s2.get_key_vault_v2(&w.addr).unwrap().is_some());
}

/// The receiver binds 0x3A to the session's wallet like 0x38, and counts it
/// against the head allowance.
#[test]
fn vault_v2_is_bound_to_the_wallet_and_counted_as_head() {
    let (w, x) = (wallet(), wallet());
    let t = crate::util::now_ms() - DAY_MS;
    let (r2, s2, _d2) = router();
    let foreign = vault_v2(&x, 3, t, t, 96).0;
    assert_eq!(dm_sync::dm_envelope_fit(&s2, &w.addr, &foreign), dm_sync::DmSyncFit::Foreign);
    let own = vault_v2(&w, 3, t, t, 96).0;
    assert_eq!(dm_sync::dm_envelope_fit(&s2, &w.addr, &own), dm_sync::DmSyncFit::Fits);
    let out = tally_dm_sync_envelopes(&r2, &s2, &w.addr, vec![own, foreign], 0, true, &PeerId::random());
    assert_eq!((out.admitted, out.dropped, out.head), (1, 1, 2));
}

/// 0x3A is last-write-wins exactly like 0x38: older `updated_at` loses,
/// equal `updated_at` goes to the later-signed envelope whatever the
/// arrival order, `updated_at` beyond the drift window is refused, and an
/// account-deletion tombstone stops an old envelope coming back.
#[test]
fn vault_v2_lww_drift_and_tombstone_match_v1() {
    let w = wallet();
    let now = crate::util::now_ms();
    let t = now - DAY_MS;
    let tag = |s: &Storage| {
        s.get_key_vault_v2(&w.addr)
            .unwrap()
            .map(|b| serde_json::from_slice::<serde_json::Value>(&b).unwrap()["nonce"][0].as_u64().unwrap())
    };
    let (r, s, _d) = router();
    feed(&r, &vault_v2(&w, 5, t + 10, t + 10, 64).0);
    assert!(matches!(r.process_synced_message(&vault_v2(&w, 4, t, t, 64).0), RouteResult::Accepted { .. }));
    assert_eq!(tag(&s), Some(5), "older updated_at does not replace newer");

    // Same updated_at, two envelopes: the later-signed one wins, both orders.
    let a = vault_v2(&w, 6, t + 20, t + 20, 64).0;
    let b = vault_v2(&w, 7, t + 20, t + 21, 64).0;
    for order in [[&a, &b], [&b, &a]] {
        let (r, s, _d) = router();
        for raw in order {
            feed(&r, raw);
        }
        assert_eq!(tag(&s), Some(7));
    }

    // Drift: updated_at beyond the envelope time + the vault window.
    let ahead = vault_v2(&w, 8, t + crate::messages::validation::KEY_VAULT_UPDATED_AT_MAX_AHEAD_MS + 1, t, 64).0;
    assert!(matches!(r.process_synced_message(&ahead), RouteResult::Rejected(m) if m.contains("updated_at")));

    // Tombstone: the vault reads absent, the old envelope never returns.
    s.tombstone_synced_blobs(&w.addr, t + 30).unwrap();
    assert_eq!(tag(&s), None);
    assert!(s.get_key_vault_v2_origin(&w.addr).unwrap().is_none());
    r.process_synced_message(&vault_v2(&w, 9, t + 30, t + 30, 64).0);
    assert_eq!(tag(&s), None, "signed at the deletion: stays deleted");
    feed(&r, &vault_v2(&w, 10, t + 31, t + 31, 64).0);
    assert_eq!(tag(&s), Some(10), "a newer upload is kept");
}

/// The requester's head-cursor checks (protocol §8.5.5a).
#[test]
fn head_step_checks() {
    use dm_sync::{DmCursor, DmSyncResponse, HeadAsk, HeadStep};
    let resp = |revision: u8, has_more: bool, head: Option<u8>| DmSyncResponse {
        envelopes: vec![],
        has_more,
        next_cursor: Some(match head {
            Some(stage) => DmCursor::head_at(stage),
            None => DmCursor { conversation_id: [1; 32], after_timestamp: 1, after_msg_id: [1; 32], head: None },
        }),
        server_capped: false,
        auth_failed: false,
        revision,
        head_withheld: false,
    };
    use dm_sync::head_step as step;
    assert_eq!(step(HeadAsk::First, &resp(2, true, None)), HeadStep::Complete);
    assert_eq!(step(HeadAsk::First, &resp(2, false, None)), HeadStep::Complete);
    assert_eq!(step(HeadAsk::First, &resp(1, true, None)), HeadStep::V1Only);
    assert_eq!(step(HeadAsk::First, &resp(0, false, None)), HeadStep::V1Only);
    assert_eq!(step(HeadAsk::First, &resp(2, true, Some(0))), HeadStep::Invalid, "the first page always serves unit 0");
    assert_eq!(step(HeadAsk::First, &resp(2, true, Some(1))), HeadStep::Next(1));
    assert_eq!(step(HeadAsk::Stage(1), &resp(2, true, Some(2))), HeadStep::Next(2));
    assert_eq!(step(HeadAsk::Stage(1), &resp(2, true, Some(1))), HeadStep::Invalid, "repeats");
    assert_eq!(step(HeadAsk::Stage(2), &resp(2, true, Some(1))), HeadStep::Invalid, "lowers");
    assert_eq!(step(HeadAsk::Stage(2), &resp(2, true, Some(4))), HeadStep::Invalid, "unknown stage");
    assert_eq!(step(HeadAsk::First, &resp(1, true, Some(1))), HeadStep::Invalid, "head from a revision-1 page");
    assert_eq!(step(HeadAsk::Stage(2), &resp(2, true, None)), HeadStep::Complete);
    assert_eq!(step(HeadAsk::Stage(2), &resp(1, false, None)), HeadStep::Invalid, "revision dropped mid-head");
    assert_eq!(step(HeadAsk::Stage(2), &resp(2, false, Some(3))), HeadStep::Complete, "has_more = false ends it");
    assert_eq!(step(HeadAsk::Done, &resp(2, true, None)), HeadStep::AlreadyDone);
    assert_eq!(step(HeadAsk::Done, &resp(2, true, Some(3))), HeadStep::Invalid, "head after a head-less cursor");
    let mut broken = resp(2, true, None);
    broken.next_cursor = None;
    assert_eq!(step(HeadAsk::First, &broken), HeadStep::Invalid, "has_more without a cursor");
    assert_eq!(step(HeadAsk::Done, &broken), HeadStep::AlreadyDone);
}

#[test]
fn agent_versions_that_speak_revision_2() {
    use dm_sync::agent_speaks_revision_2 as ok;
    assert!(ok("ogmara-node/0.156.0"));
    assert!(ok("ogmara-node/0.156.0-beta"));
    assert!(ok("ogmara-node/0.1000.0"));
    assert!(ok("ogmara-node/1.0.0"));
    assert!(!ok("ogmara-node/0.155.9"));
    assert!(!ok("ogmara-node/0.15.600"));
    assert!(!ok("ogmara-node/x.y"));
    assert!(!ok("other/0.200.0"));
    assert!(!ok(""));
}

#[test]
fn head_backoff_doubles_to_six_hours() {
    let min = 60_000;
    assert_eq!(dm_head_backoff_ms(1), 10 * min);
    assert_eq!(dm_head_backoff_ms(2), 20 * min);
    assert_eq!(dm_head_backoff_ms(5), 160 * min);
    assert_eq!(dm_head_backoff_ms(6), 320 * min);
    assert_eq!(dm_head_backoff_ms(7), 360 * min);
    assert_eq!(dm_head_backoff_ms(u32::MAX), 360 * min);
}

/// The session outcome: what the 404 reports and whether the next
/// authentication re-runs the backfill (L2 spec "Session outcome and
/// re-run").
#[tokio::test]
async fn head_outcomes_set_status_mark_and_backoff() {
    let dir = tempfile::TempDir::new().unwrap();
    let storage = Storage::open(dir.path()).unwrap();
    let mut svc = test_service(&config(), storage.clone()).await;
    let w = "klv1outcome";
    let mark = |svc: &mut NetworkService| svc.dm_backfill_triggered.insert(w.to_string());

    mark(&mut svc);
    svc.record_dm_head_outcome(w, DmHeadOutcome::Incomplete);
    assert_eq!(storage.dm_sync_head(w), Some(DmSyncHeadState::Incomplete));
    assert!(!svc.dm_backfill_triggered.contains(w), "an incomplete head re-runs");
    let first = svc.dm_head_backoff[w];
    assert_eq!(first.consecutive, 1);
    assert!(first.not_before_ms >= crate::util::now_ms() + DM_HEAD_BACKOFF_BASE_MS - 1_000);
    svc.record_dm_head_outcome(w, DmHeadOutcome::Incomplete);
    assert_eq!(svc.dm_head_backoff[w].consecutive, 2);

    // No 0.156+ peer connected: a v1-only head is not re-run.
    mark(&mut svc);
    svc.record_dm_head_outcome(w, DmHeadOutcome::V1Only);
    assert!(svc.dm_backfill_triggered.contains(w));
    assert_eq!(storage.dm_sync_head(w), Some(DmSyncHeadState::Incomplete));
    // ...and is once one is.
    svc.connected_peers.write().unwrap().insert(
        "node-a".into(),
        crate::api::state::ConnectedPeerInfo {
            agent_version: "ogmara-node/0.156.0".into(),
            source: crate::api::state::DiscoverySource::Runtime,
            peer_id: PeerId::random().to_base58(),
        },
    );
    svc.record_dm_head_outcome(w, DmHeadOutcome::V1Only);
    assert!(!svc.dm_backfill_triggered.contains(w));

    mark(&mut svc);
    svc.record_dm_head_outcome(w, DmHeadOutcome::NoWinner { retry: false });
    assert!(svc.dm_backfill_triggered.contains(w), "peers answered: nothing to fetch");
    svc.record_dm_head_outcome(w, DmHeadOutcome::NoWinner { retry: true });
    assert!(!svc.dm_backfill_triggered.contains(w));

    mark(&mut svc);
    svc.record_dm_head_outcome(w, DmHeadOutcome::Complete);
    assert_eq!(storage.dm_sync_head(w), Some(DmSyncHeadState::Complete));
    assert!(svc.dm_backfill_triggered.contains(w));
    assert!(!svc.dm_head_backoff.contains_key(w), "a complete head resets the backoff");
}

/// "No winner" is decided when the fan-out's last first request ends, and
/// is retried only when every one failed transiently; a continuation of the
/// winning session that ends with the head open makes it incomplete.
#[tokio::test]
async fn request_ends_decide_no_winner_and_incomplete() {
    let dir = tempfile::TempDir::new().unwrap();
    let storage = Storage::open(dir.path()).unwrap();
    let mut svc = test_service(&config(), storage.clone()).await;
    let pending = |wallet: &str, pages_fetched: u32, head: dm_sync::HeadAsk| DmSyncPending {
        peer_id: PeerId::random(),
        wallet: wallet.to_string(),
        pages_fetched,
        consecutive_unproductive_pages: 0,
        head,
        head_used: 0,
        head_suspect: false,
    };
    for (transient, rerun) in [([true, true], true), ([true, false], false)] {
        let w = "klv1fanout";
        svc.dm_backfill_triggered.insert(w.to_string());
        svc.dm_head_backoff.clear();
        svc.dm_sync_fanouts.insert(w.to_string(), DmFanout { size: 2, outstanding: 2, only_transient: true, confirmations: 0, vetoed: false, winner: DmWinner::Racing });
        svc.dm_sync_request_ended(&pending(w, 0, dm_sync::HeadAsk::First), transient[0]);
        assert!(svc.dm_backfill_triggered.contains(w), "one request still outstanding");
        svc.dm_sync_request_ended(&pending(w, 0, dm_sync::HeadAsk::First), transient[1]);
        assert!(!svc.dm_sync_fanouts.contains_key(w));
        assert_eq!(!svc.dm_backfill_triggered.contains(w), rerun, "transient {transient:?}");
        assert_eq!(storage.dm_sync_head(w), Some(DmSyncHeadState::Incomplete));
    }

    let w = "klv1session";
    svc.dm_backfill_triggered.insert(w.to_string());
    svc.dm_sync_request_ended(&pending(w, 3, dm_sync::HeadAsk::Done), true);
    assert!(svc.dm_backfill_triggered.contains(w), "head already decided");
    svc.dm_sync_request_ended(&pending(w, 1, dm_sync::HeadAsk::Stage(2)), true);
    assert!(!svc.dm_backfill_triggered.contains(w));
    assert_eq!(storage.dm_sync_head(w), Some(DmSyncHeadState::Incomplete));
}

/// A responder that holds the wallet's vault v2 but cannot serve it says so
/// (`head_withheld`), here because the original envelope is gone.
#[test]
fn responder_flags_a_withheld_vault_v2() {
    let w = wallet();
    let t = crate::util::now_ms() - DAY_MS;
    let (r, s, _d) = router();
    let (raw, id) = vault_v2(&w, 3, t, t, 96);
    feed(&r, &raw);
    assert!(!first_page(&s, &w.addr, dm_sync::DM_SYNC_REVISION).head_withheld);
    s.delete_cf(schema::cf::MESSAGES, &id).unwrap();
    let page = first_page(&s, &w.addr, dm_sync::DM_SYNC_REVISION);
    assert!(page.head_withheld);
    assert!(page.envelopes.is_empty());
}

// --- The requester's page handler, end to end (code audit W1) ---

/// A requester `NetworkService` with a fan-out of `peers` first requests
/// for `wallet` already in flight.
async fn requester(storage: &Storage, wallet: &str, peers: usize) -> NetworkService {
    let mut svc = test_service(&config(), storage.clone()).await;
    svc.dm_sync_fanouts.insert(wallet.to_string(), DmFanout::new(peers));
    svc.dm_backfill_triggered.insert(wallet.to_string());
    // What `maybe_trigger_dm_backfill` sets while the fan-out runs.
    storage.set_dm_sync_head(wallet, DmSyncHeadState::Incomplete);
    svc
}

fn first_pending(wallet: &str, peer: PeerId) -> DmSyncPending {
    DmSyncPending {
        peer_id: peer,
        wallet: wallet.to_string(),
        pages_fetched: 0,
        consecutive_unproductive_pages: 0,
        head: dm_sync::HeadAsk::First,
        head_used: 0,
        head_suspect: false,
    }
}

/// Walk one session against responder storage `rs` through
/// `on_dm_sync_page`; returns the number of pages.
fn walk(svc: &mut NetworkService, rs: &Storage, wallet: &str, peer: PeerId) -> usize {
    let now = crate::util::now_ms();
    let mut pending = first_pending(wallet, peer);
    let mut cursor = None;
    for pages in 1..=20 {
        let (resp, _, _) =
            dm_sync::build_response(rs, wallet, &dm_req(wallet, dm_sync::DM_SYNC_REVISION, cursor), 200, now, u64::MAX);
        match svc.on_dm_sync_page(peer, pending, resp) {
            Some((c, next)) => {
                cursor = Some(c);
                pending = next;
            }
            None => return pages,
        }
    }
    panic!("session did not end");
}

fn empty_final(revision: u8, head_withheld: bool) -> dm_sync::DmSyncResponse {
    dm_sync::DmSyncResponse {
        envelopes: vec![],
        has_more: false,
        next_cursor: None,
        server_capped: false,
        auth_failed: false,
        revision,
        head_withheld,
    }
}

/// A clean multi-page revision-2 head is reported complete only once a
/// second peer confirms it; the vault lands and the mark stays.
#[tokio::test]
async fn multi_page_head_completes_after_a_second_peer_confirms() {
    let (w, p) = (wallet(), wallet());
    let t = crate::util::now_ms() - DAY_MS;
    let (r, rs, _d) = router();
    let max = crate::messages::validation::MAX_KEY_VAULT_SIZE;
    feed(&r, &vault_v2(&w, 3, t, t, max).0);
    feed(&r, &vault(&w, 1, t, t, max).0);
    feed(&r, &dm(&p, &w.addr, t, 16).0);
    let dir = tempfile::TempDir::new().unwrap();
    let storage = Storage::open(dir.path()).unwrap();
    let mut svc = requester(&storage, &w.addr, 2).await;

    assert_eq!(walk(&mut svc, &rs, &w.addr, PeerId::random()), 2, "the head takes two pages");
    assert!(storage.get_key_vault_v2(&w.addr).unwrap().is_some());
    assert_eq!(storage.dm_sync_head(&w.addr), Some(DmSyncHeadState::Incomplete), "one peer is not enough");
    // The cancelled sibling's first page (vault v2 again) confirms.
    let sibling = first_page(&rs, &w.addr, dm_sync::DM_SYNC_REVISION);
    svc.on_dm_sync_sibling_page(&PeerId::random(), &w.addr, sibling);
    assert_eq!(storage.dm_sync_head(&w.addr), Some(DmSyncHeadState::Complete));
    assert!(svc.dm_backfill_triggered.contains(&w.addr));
    assert!(!svc.dm_sync_fanouts.contains_key(&w.addr));
}

/// One responder alone — however it answers — never yields `complete`
/// (security audit W1): the fan-out ends `Unconfirmed`.
#[tokio::test]
async fn a_single_peer_cannot_claim_complete() {
    let w = wallet();
    let dir = tempfile::TempDir::new().unwrap();
    let storage = Storage::open(dir.path()).unwrap();
    let mut svc = requester(&storage, &w.addr, 1).await;
    // A "revision 2, nothing more" page carrying one junk envelope.
    let mut lie = empty_final(2, false);
    lie.envelopes.push(vec![0xC0]);
    assert!(svc.on_dm_sync_page(PeerId::random(), first_pending(&w.addr, PeerId::random()), lie).is_none());
    assert_eq!(storage.dm_sync_head(&w.addr), Some(DmSyncHeadState::Incomplete));
    assert!(!svc.dm_sync_fanouts.contains_key(&w.addr), "decided: unconfirmed");
}

/// A vault v2 that arrives but is not applied (here: not the session's
/// wallet), or one the responder withheld, keeps the head incomplete even
/// with every peer confirming (security audit W2).
#[tokio::test]
async fn unapplied_or_withheld_vault_v2_is_never_complete() {
    let (w, x) = (wallet(), wallet());
    let t = crate::util::now_ms() - DAY_MS;
    for withheld in [false, true] {
        let dir = tempfile::TempDir::new().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let mut svc = requester(&storage, &w.addr, 3).await;
        let mut page = empty_final(2, withheld);
        if !withheld {
            page.envelopes.push(vault_v2(&x, 3, t, t, 96).0);
        } else {
            page.envelopes.push(vault(&w, 1, t, t, 64).0);
        }
        svc.on_dm_sync_page(PeerId::random(), first_pending(&w.addr, PeerId::random()), page);
        assert_eq!(storage.dm_sync_head(&w.addr), Some(DmSyncHeadState::Incomplete), "withheld {withheld}");
        assert!(!svc.dm_backfill_triggered.contains(&w.addr), "re-run");
        // Siblings confirming afterwards change nothing.
        svc.on_dm_sync_sibling_page(&PeerId::random(), &w.addr, empty_final(2, false));
        svc.on_dm_sync_sibling_page(&PeerId::random(), &w.addr, empty_final(2, false));
        assert_eq!(storage.dm_sync_head(&w.addr), Some(DmSyncHeadState::Incomplete));
        assert!(!svc.dm_sync_fanouts.contains_key(&w.addr));
    }
}

/// Every peer answering "nothing for this wallet" with a clean revision-2
/// page is complete (code audit W2); one of them flagging a withheld vault is
/// not, and re-runs (the vault exists); one answering revision 1 is not,
/// and does not.
#[tokio::test]
async fn all_empty_revision_2_answers_are_complete() {
    let w = wallet();
    for (pages, want, rerun) in [
        ([empty_final(2, false), empty_final(2, false)], DmSyncHeadState::Complete, false),
        ([empty_final(2, false), empty_final(2, true)], DmSyncHeadState::Incomplete, true),
        ([empty_final(2, false), empty_final(1, false)], DmSyncHeadState::Incomplete, false),
    ] {
        let dir = tempfile::TempDir::new().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let mut svc = requester(&storage, &w.addr, 2).await;
        for page in pages {
            assert!(svc.on_dm_sync_page(PeerId::random(), first_pending(&w.addr, PeerId::random()), page).is_none());
        }
        assert_eq!(storage.dm_sync_head(&w.addr), Some(want));
        assert_eq!(!svc.dm_backfill_triggered.contains(&w.addr), rerun);
    }
}

/// A head cursor that does not advance ends the session as incomplete, and
/// padding a head page past its own bound uses up the head allowance.
#[tokio::test]
async fn non_advancing_head_cursor_and_allowance_padding() {
    let w = wallet();
    let dir = tempfile::TempDir::new().unwrap();
    let storage = Storage::open(dir.path()).unwrap();
    let mut svc = requester(&storage, &w.addr, 1).await;
    let mut page = empty_final(2, false);
    page.has_more = true;
    page.envelopes = vec![vec![0xC0]; dm_sync::MAX_ENVELOPES_PER_RESPONSE + 50];
    page.next_cursor = Some(dm_sync::DmCursor::head_at(dm_sync::HEAD_STAGE_SETTINGS));
    let (_, next) = svc.on_dm_sync_page(PeerId::random(), first_pending(&w.addr, PeerId::random()), page.clone()).unwrap();
    assert_eq!(next.head, dm_sync::HeadAsk::Stage(dm_sync::HEAD_STAGE_SETTINGS));
    assert_eq!(next.head_used, 50, "the 50 envelopes beyond the page bound");
    // The same stage again: not an advance.
    assert!(svc.on_dm_sync_page(next.peer_id, next, page).is_none());
    assert_eq!(storage.dm_sync_head(&w.addr), Some(DmSyncHeadState::Incomplete));
    assert!(!svc.dm_backfill_triggered.contains(&w.addr));
}

/// A slow sibling that shows the wallet HAS a vault v2 this node lacks
/// (withheld, or a 0x3A that did not apply) vetoes `complete`, even after two
/// other peers confirmed — and nothing is reported before every first page
/// is in (auditor C1/W1).
#[tokio::test]
async fn a_late_sibling_with_the_vault_vetoes_complete() {
    let (w, x) = (wallet(), wallet());
    let t = crate::util::now_ms() - DAY_MS;
    let unapplied = {
        let mut p = empty_final(2, false);
        p.envelopes.push(vault_v2(&x, 3, t, t, 96).0);
        p
    };
    for (last, want) in [
        (empty_final(2, false), DmSyncHeadState::Complete),
        (empty_final(2, true), DmSyncHeadState::Incomplete),
        (unapplied, DmSyncHeadState::Incomplete),
    ] {
        let dir = tempfile::TempDir::new().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let mut svc = requester(&storage, &w.addr, 3).await;
        let mut win = empty_final(2, false);
        win.envelopes.push(vec![0xC0]);
        assert!(svc.on_dm_sync_page(PeerId::random(), first_pending(&w.addr, PeerId::random()), win).is_none());
        svc.on_dm_sync_sibling_page(&PeerId::random(), &w.addr, empty_final(2, false));
        assert_eq!(
            storage.dm_sync_head(&w.addr),
            Some(DmSyncHeadState::Incomplete),
            "one first page still out"
        );
        svc.on_dm_sync_sibling_page(&PeerId::random(), &w.addr, last);
        assert_eq!(storage.dm_sync_head(&w.addr), Some(want));
        assert_eq!(svc.dm_backfill_triggered.contains(&w.addr), want == DmSyncHeadState::Complete, "a veto re-runs");
        assert!(!svc.dm_sync_fanouts.contains_key(&w.addr));
    }
}

/// An oversized first page does not win the race (auditor N4): the fan-out
/// keeps racing for the other peers.
#[tokio::test]
async fn an_oversized_first_page_does_not_win() {
    let w = wallet();
    let dir = tempfile::TempDir::new().unwrap();
    let storage = Storage::open(dir.path()).unwrap();
    let mut svc = requester(&storage, &w.addr, 2).await;
    let mut page = empty_final(2, false);
    page.envelopes = vec![vec![0xC0]; dm_sync::max_page_envelopes(dm_sync::DM_HEAD_CAP_V2, true) + 1];
    assert!(svc.on_dm_sync_page(PeerId::random(), first_pending(&w.addr, PeerId::random()), page).is_none());
    let f = svc.dm_sync_fanouts[&w.addr];
    assert_eq!((f.winner, f.outstanding, f.confirmations, f.vetoed), (DmWinner::Racing, 1, 0, true));
    // The other peer's clean "nothing" cannot complete a vetoed fan-out; it
    // re-runs (code audit r2 W1).
    svc.on_dm_sync_page(PeerId::random(), first_pending(&w.addr, PeerId::random()), empty_final(2, false));
    assert_eq!(storage.dm_sync_head(&w.addr), Some(DmSyncHeadState::Incomplete));
    assert!(!svc.dm_backfill_triggered.contains(&w.addr));
}

/// Sibling ends that carry no page: a refused (`auth_failed` /
/// `server_capped`) or failed sibling still settles the fan-out; an
/// oversized sibling page or a sibling that could not be remembered vetoes.
#[tokio::test]
async fn sibling_ends_settle_and_veto() {
    let w = wallet();
    let winner = || {
        let mut p = empty_final(2, false);
        p.envelopes.push(vec![0xC0]);
        p
    };
    let oversized = || {
        let mut p = empty_final(2, false);
        p.envelopes = vec![vec![0xC0]; dm_sync::max_page_envelopes(dm_sync::DM_HEAD_CAP_V2, true) + 1];
        p
    };
    type End = fn(&mut NetworkService, &str);
    let cases: [(End, DmSyncHeadState, bool); 4] = [
        (|svc, w| svc.on_dm_sync_sibling_page(&PeerId::random(), w, empty_final(2, false)), DmSyncHeadState::Complete, false),
        (
            |svc, w| {
                let mut r = empty_final(0, false);
                r.auth_failed = true;
                svc.on_dm_sync_sibling_page(&PeerId::random(), w, r)
            },
            DmSyncHeadState::Incomplete,
            false,
        ),
        (|svc, w| svc.dm_sibling_ended(w, false), DmSyncHeadState::Incomplete, false),
        (|svc, w| svc.dm_sibling_ended(w, true), DmSyncHeadState::Incomplete, true),
    ];
    for (i, (end, want, rerun)) in cases.into_iter().enumerate() {
        let dir = tempfile::TempDir::new().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let mut svc = requester(&storage, &w.addr, 2).await;
        svc.on_dm_sync_page(PeerId::random(), first_pending(&w.addr, PeerId::random()), winner());
        assert!(svc.dm_sync_fanouts.contains_key(&w.addr), "case {i}: waits for the sibling");
        end(&mut svc, &w.addr);
        assert!(!svc.dm_sync_fanouts.contains_key(&w.addr), "case {i}: settled");
        assert_eq!(storage.dm_sync_head(&w.addr), Some(want), "case {i}");
        assert_eq!(!svc.dm_backfill_triggered.contains(&w.addr), rerun, "case {i}");
    }
    // An oversized sibling page vetoes too.
    let dir = tempfile::TempDir::new().unwrap();
    let storage = Storage::open(dir.path()).unwrap();
    let mut svc = requester(&storage, &w.addr, 3).await;
    svc.on_dm_sync_page(PeerId::random(), first_pending(&w.addr, PeerId::random()), winner());
    svc.on_dm_sync_sibling_page(&PeerId::random(), &w.addr, empty_final(2, false));
    svc.on_dm_sync_sibling_page(&PeerId::random(), &w.addr, oversized());
    assert_eq!(storage.dm_sync_head(&w.addr), Some(DmSyncHeadState::Incomplete));
    assert!(!svc.dm_backfill_triggered.contains(&w.addr));
}

/// A winner decided early (here revision 1: v1 only) keeps the fan-out until
/// its siblings are in, then the entry goes without a second outcome.
#[tokio::test]
async fn a_decided_winner_waits_for_its_siblings() {
    let w = wallet();
    let dir = tempfile::TempDir::new().unwrap();
    let storage = Storage::open(dir.path()).unwrap();
    let mut svc = requester(&storage, &w.addr, 2).await;
    let mut v1 = empty_final(1, false);
    v1.envelopes.push(vec![0xC0]);
    svc.on_dm_sync_page(PeerId::random(), first_pending(&w.addr, PeerId::random()), v1);
    assert_eq!(svc.dm_sync_fanouts[&w.addr].winner, DmWinner::Decided);
    assert!(svc.dm_backfill_triggered.contains(&w.addr), "v1 only, no revision-2 peer connected");
    svc.on_dm_sync_sibling_page(&PeerId::random(), &w.addr, empty_final(2, false));
    assert!(!svc.dm_sync_fanouts.contains_key(&w.addr));
    assert_eq!(storage.dm_sync_head(&w.addr), Some(DmSyncHeadState::Incomplete), "no second outcome");
}

/// No winner but one clean revision-2 "nothing here" is `Unconfirmed`: it
/// re-runs once two 0.156+ peers are connected (code audit r2 N2), where a
/// plain no-winner fan-out would not.
#[tokio::test]
async fn one_clean_empty_answer_is_unconfirmed() {
    let w = wallet();
    let dir = tempfile::TempDir::new().unwrap();
    let storage = Storage::open(dir.path()).unwrap();
    let mut svc = requester(&storage, &w.addr, 2).await;
    for node in ["node-a", "node-b"] {
        svc.connected_peers.write().unwrap().insert(
            node.into(),
            crate::api::state::ConnectedPeerInfo {
                agent_version: "ogmara-node/0.156.0".into(),
                source: crate::api::state::DiscoverySource::Runtime,
                peer_id: PeerId::random().to_base58(),
            },
        );
    }
    svc.on_dm_sync_page(PeerId::random(), first_pending(&w.addr, PeerId::random()), empty_final(2, false));
    svc.on_dm_sync_page(PeerId::random(), first_pending(&w.addr, PeerId::random()), empty_final(1, false));
    assert_eq!(storage.dm_sync_head(&w.addr), Some(DmSyncHeadState::Incomplete));
    assert!(!svc.dm_backfill_triggered.contains(&w.addr), "re-run: more revision-2 peers can confirm");
}

/// A fan-out peer that ends without a page (timeout, capped, `auth_failed`)
/// is no evidence that the wallet has no vault v2: two clean answers out of
/// three are not `complete` (security audit r2 B1).
#[tokio::test]
async fn a_peer_without_a_page_blocks_complete() {
    let w = wallet();
    let dir = tempfile::TempDir::new().unwrap();
    let storage = Storage::open(dir.path()).unwrap();
    let mut svc = requester(&storage, &w.addr, 3).await;
    svc.on_dm_sync_page(PeerId::random(), first_pending(&w.addr, PeerId::random()), empty_final(2, false));
    svc.on_dm_sync_page(PeerId::random(), first_pending(&w.addr, PeerId::random()), empty_final(2, false));
    let mut capped = empty_final(0, false);
    capped.server_capped = true;
    svc.on_dm_sync_page(PeerId::random(), first_pending(&w.addr, PeerId::random()), capped);
    assert_eq!(storage.dm_sync_head(&w.addr), Some(DmSyncHeadState::Incomplete));
    assert!(!svc.dm_sync_fanouts.contains_key(&w.addr));
    assert!(svc.dm_backfill_triggered.contains(&w.addr), "unconfirmed, not vetoed: no re-run without revision-2 peers");
}

/// The every-peer rule on the WINNER path (code audit r3 W1): a winner's
/// clean head plus one clean sibling is not `complete` while the third peer
/// — possibly the vault holder — ended without a page.
#[tokio::test]
async fn a_winner_and_one_sibling_are_not_enough_of_three() {
    let w = wallet();
    let dir = tempfile::TempDir::new().unwrap();
    let storage = Storage::open(dir.path()).unwrap();
    let mut svc = requester(&storage, &w.addr, 3).await;
    let mut win = empty_final(2, false);
    win.envelopes.push(vec![0xC0]);
    svc.on_dm_sync_page(PeerId::random(), first_pending(&w.addr, PeerId::random()), win);
    svc.on_dm_sync_sibling_page(&PeerId::random(), &w.addr, empty_final(2, false));
    svc.dm_sibling_ended(&w.addr, false);
    assert_eq!(storage.dm_sync_head(&w.addr), Some(DmSyncHeadState::Incomplete));
    assert!(!svc.dm_sync_fanouts.contains_key(&w.addr));
    assert!(svc.dm_backfill_triggered.contains(&w.addr), "unconfirmed: no revision-2 peers connected");
}

#[test]
fn fan_out_and_claim_freshness() {
    let f = DmFanout::new(3);
    assert_eq!((f.size, f.outstanding, f.confirmations, f.vetoed, f.winner), (3, 3, 0, false, DmWinner::Racing));
    let now = 10_000_000;
    let limit = dm_sync::WALLET_AUTH_MAX_AGE_SECS * 1000 - 60_000;
    assert!(dm_claim_fresh(now - limit, now));
    assert!(!dm_claim_fresh(now - limit - 1, now));
    assert!(dm_claim_fresh(now + limit, now), "skew in either direction");
    assert!(!dm_claim_fresh(now + limit + 1, now));
}

// --- Signature agility (plan 3C, protocol §4.1.7) ---

/// An envelope with an unknown `sig_alg` is refused as
/// `unsupported_sig_alg` — gossip Ignore, sync neutral — and never cached
/// by `msg_id`: the genuine algorithm-0 envelope with the SAME `msg_id`
/// is accepted right after. `sig_alg = 0` and a stray `signer_pk` get the
/// same neutral refusal (gossip Ignore); an explicit nil is accepted.
#[test]
fn unknown_sig_alg_is_refused_and_never_cached() {
    let w = wallet();
    let t = crate::util::now_ms() - DAY_MS;
    let (r, s, _d) = router();
    let (genuine, id) = vault_v2(&w, 3, t, t, 96);
    let variant = |f: &dyn Fn(&mut Envelope)| {
        let mut e: Envelope = rmp_serde::from_slice(&genuine).unwrap();
        f(&mut e);
        rmp_serde::to_vec_named(&e).unwrap()
    };
    let unknown = variant(&|e| {
        e.sig_alg = Some(9);
        e.signer_pk = Some(vec![5; 1312]);
        e.signature = vec![6; 2420];
    });
    for res in [r.process_message(&unknown), r.process_synced_message(&unknown)] {
        let RouteResult::Rejected(reason) = &res else { panic!("{res:?}") };
        assert_eq!(
            crate::messages::router::parse_key_envelope_rejection(reason).map(|(c, _)| c),
            Some(crate::messages::router::UNSUPPORTED_SIG_ALG_CODE)
        );
        assert!(crate::messages::router::is_neutral_sync_refusal(reason));
        assert!(dm_sync::is_neutral_dm_sync_refusal(&s, &unknown, reason));
        assert_eq!(gossip_acceptance_for(&res), libp2p::gossipsub::MessageAcceptance::Ignore);
    }
    assert!(!s.message_exists(&id).unwrap());
    feed(&r, &genuine);
    assert!(s.get_key_vault_v2(&w.addr).unwrap().is_some());

    // A message above the size limits is neutral, too (l2-node 0.163.0).
    let padded = variant(&|e| e.relay_path = vec!["x".repeat(20_000)]);
    let (fresh, fresh_s, _fresh_d) = router();
    let RouteResult::Rejected(reason) = fresh.process_message(&padded) else { panic!("not refused") };
    assert!(dm_sync::is_neutral_dm_sync_refusal(&fresh_s, &padded, &reason), "{reason}");
    // One that is only padded is served, and accepted, without the padding.
    feed(&fresh, &padded);
    let stored = fresh_s.get_message(&id).unwrap().unwrap();
    fresh_s.put_cf(crate::storage::schema::cf::MESSAGES, &id, &padded).unwrap();
    let unit = dm_sync::head_unit(&fresh_s, &w.addr, &[], dm_sync::HEAD_STAGE_VAULT_V2);
    assert_eq!((unit.envelopes, unit.withheld), (vec![stored], false));

    // Shapes a pre-0.156 node accepts (it ignores these fields) are never
    // Invalid here — a gossip Reject would score an honest older relayer
    // down (security audit 3C S1): `sig_alg = 0` and a stray `signer_pk` are
    // the neutral refusal, an explicit nil is the genuine envelope.
    let (r2, s2, _d2) = router();
    for odd in [variant(&|e| e.sig_alg = Some(0)), variant(&|e| e.signer_pk = Some(vec![1; 32]))] {
        let res = r2.process_message(&odd);
        assert!(matches!(&res, RouteResult::Rejected(r) if crate::messages::router::is_pq_neutral_refusal(r)), "{res:?}");
        assert_eq!(gossip_acceptance_for(&res), libp2p::gossipsub::MessageAcceptance::Ignore);
    }
    let mut nil = genuine.clone();
    assert_eq!(nil[0] & 0xF0, 0x80, "map form");
    nil[0] += 1;
    nil.extend_from_slice(&[0xA7]);
    nil.extend_from_slice(b"sig_alg");
    nil.push(0xC0);
    assert!(matches!(r2.process_synced_message(&nil), RouteResult::Accepted { .. }));
    assert!(s2.get_key_vault_v2(&w.addr).unwrap().is_some());
}
