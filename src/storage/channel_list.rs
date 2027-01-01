//! Which channels a caller sees, at any number of channels (l2-node 0.169.0).
//!
//! `CHANNELS` is keyed by id: public channels first (small sequential ids),
//! then every private channel the node stores, most of them foreign to the
//! caller. Reading "the first N rows" therefore loses a caller's own private
//! channels first. Here the caller's channels come from `CHANNELS_BY_MEMBER`
//! and the public ones from a cursor over the public id range, so no request
//! walks the private range.
//!
//! `CHANNELS_BY_MEMBER` (`wallet ‖ 0xFF ‖ cid_be8` → empty) is a candidate
//! set only: every hit is checked against `CHANNEL_MEMBERS`, so an orphan
//! (left by a channel purge or an older binary) grants nothing. Every writer
//! that ADDS a member row must add the entry; the rebuild at every start
//! repairs both directions.

use std::collections::HashSet;

use anyhow::{Context, Result};
use rocksdb::WriteBatch;
use serde_json::Value;

use super::rocks::Storage;
use super::schema::{self, cf};
use crate::messages::types::PRIVATE_CHANNEL_ID_FLOOR;

/// Most channels of one wallet read per request. Joining costs the wallet
/// proof of work, so only a wallet that inflates its own list gets here.
pub const OWN_CHANNELS_CAP: usize = 2_000;
/// Most public rows one list or search request examines; `next_after` lets
/// the client continue.
pub const PUBLIC_SCAN_BUDGET: usize = 5_000;
/// Furthest row reachable with the older `page` parameter.
pub const PAGE_OFFSET_CAP: usize = 10_000;
/// Most channels one unread request looks at.
pub const UNREAD_CHANNELS_CAP: usize = 1_000;
/// Public channels that count as unread although the caller never opened or
/// joined them (the behaviour before 0.169.0).
const UNREAD_PUBLIC_HEAD: usize = 100;
/// Rows per chunk of the index rebuild (one lock hold each).
const REBUILD_BATCH: usize = 1_000;

/// One page of public channels in id order.
#[derive(Debug, Default)]
pub struct PublicPage {
    pub channels: Vec<Value>,
    /// Pass as `after` to continue; `None` at the end.
    pub next_after: Option<u64>,
}

fn is_private(meta: &Value) -> bool {
    match meta.get("channel_type") {
        Some(Value::Number(n)) => n.as_u64() == Some(2),
        Some(Value::String(s)) => s == "Private",
        // Unknown is not proof of public.
        _ => true,
    }
}

/// Case-insensitive match on slug and display name. `needle` is lower-case.
pub fn channel_matches(meta: &Value, needle: &str) -> bool {
    ["slug", "display_name"]
        .iter()
        .filter_map(|k| meta.get(k).and_then(Value::as_str))
        .any(|v| v.to_lowercase().contains(needle))
}

impl Storage {
    /// Ids of the channels `wallet` is a member of, private ones first, at
    /// most `cap`.
    pub fn member_channel_ids(&self, wallet: &str, cap: usize) -> Result<Vec<u64>> {
        let mut prefix = wallet.as_bytes().to_vec();
        prefix.push(0xFF);
        // Backwards: private ids are the high ones and must survive the cap.
        let mut iter = self.raw_iter_cf(cf::CHANNELS_BY_MEMBER)?;
        iter.seek_for_prev(schema::encode_wallet_channel_key(wallet.as_bytes(), u64::MAX));
        let mut ids = Vec::new();
        // Orphans cost a lookup each, so they are bounded as well.
        let mut examined = 0;
        while ids.len() < cap && examined < cap.saturating_mul(2) {
            let Some(key) = iter.key().filter(|k| k.starts_with(&prefix)) else { break };
            examined += 1;
            if let Some((_, cid)) = schema::decode_wallet_channel_key(key) {
                if self.exists_cf(cf::CHANNEL_MEMBERS, &schema::encode_channel_member_key(cid, wallet))? {
                    ids.push(cid);
                }
            }
            iter.prev();
        }
        iter.status().context("reading the channels of a wallet")?;
        Ok(ids)
    }

    /// Stored metadata of one channel; `None` if unknown or unreadable.
    pub fn channel_meta(&self, channel_id: u64) -> Result<Option<Value>> {
        Ok(self
            .get_cf(cf::CHANNELS, &channel_id.to_be_bytes())?
            .and_then(|raw| serde_json::from_slice(&raw).ok()))
    }

    /// Up to `limit` public channels with an id above `after`, skipping the
    /// first `skip` matches. Examines at most `budget` rows and never reads
    /// the private id range.
    pub fn public_channels_page(
        &self,
        after: u64,
        skip: usize,
        limit: usize,
        budget: usize,
        accept: impl Fn(&Value) -> bool,
    ) -> Result<PublicPage> {
        let mut iter = self.raw_iter_cf(cf::CHANNELS)?;
        iter.seek(after.saturating_add(1).to_be_bytes());
        let mut page = PublicPage::default();
        let (mut skipped, mut examined, mut last) = (0, 0, after);
        loop {
            let Some((key, value)) = iter.key().zip(iter.value()) else { break };
            let Some(id) = <[u8; 8]>::try_from(key).ok().map(u64::from_be_bytes) else {
                iter.next();
                continue;
            };
            if id >= PRIVATE_CHANNEL_ID_FLOOR {
                break;
            }
            // Only now is it known that there is more to read.
            if page.channels.len() >= limit || examined >= budget {
                page.next_after = Some(last);
                break;
            }
            examined += 1;
            last = id;
            if let Ok(meta) = serde_json::from_slice::<Value>(value) {
                if !is_private(&meta) && accept(&meta) {
                    if skipped < skip {
                        skipped += 1;
                    } else {
                        page.channels.push(meta);
                    }
                }
            }
            iter.next();
        }
        // An iterator also ends on a read error: never pass that off as the end.
        iter.status().context("reading public channels")?;
        Ok(page)
    }

    /// The first page of the channel list (`first`) or a later one, for an
    /// optional authenticated `caller`: public channels, and on the first page
    /// also every channel the caller is a member of. `needle` (lower-case)
    /// filters both.
    pub fn channels_for_caller(
        &self,
        caller: Option<&str>,
        first: bool,
        after: u64,
        skip: usize,
        limit: usize,
        needle: Option<&str>,
    ) -> Result<PublicPage> {
        let accept = |meta: &Value| needle.is_none_or(|q| channel_matches(meta, q));
        let budget = PUBLIC_SCAN_BUDGET.saturating_add(skip);
        let mut page = self.public_channels_page(after, skip, limit, budget, accept)?;
        if let Some(wallet) = caller.filter(|_| first) {
            let listed: HashSet<u64> = page.channels.iter().filter_map(|m| m.get("channel_id")?.as_u64()).collect();
            for id in self.member_channel_ids(wallet, OWN_CHANNELS_CAP)? {
                if !listed.contains(&id) {
                    page.channels.extend(self.channel_meta(id)?.filter(|m| accept(m)));
                }
            }
        }
        Ok(page)
    }

    /// The public channel registered on chain under `slug`: found in the chain
    /// mirror, so neither a private channel nor an unconfirmed row can answer.
    pub fn public_channel_by_slug(&self, slug: &str) -> Result<Option<Value>> {
        let mut iter = self.raw_iter_cf(cf::ANCHORED_STATE)?;
        let prefix = [super::anchored_state::CHANNEL_PREFIX];
        iter.seek(prefix);
        while let Some((_, value)) = iter.item().filter(|(k, _)| k.starts_with(&prefix)) {
            if let Ok(c) = serde_json::from_slice::<super::anchored_state::AnchoredChannel>(value) {
                if c.slug == slug {
                    return Ok(self.channel_meta(c.channel_id)?.filter(|m| !is_private(m)));
                }
            }
            iter.next();
        }
        iter.status().context("reading the chain's channels")?;
        Ok(None)
    }

    /// Channels whose unread messages are counted for `wallet`: its own, then
    /// those it has opened, then the first public ones. No duplicates. The
    /// caller still has to check access.
    pub fn unread_channel_ids(&self, wallet: &str) -> Result<Vec<u64>> {
        let mut ids = self.member_channel_ids(wallet, UNREAD_CHANNELS_CAP)?;
        let mut prefix = wallet.as_bytes().to_vec();
        prefix.push(0xFF);
        for (key, _) in self.prefix_iter_cf(cf::CHANNEL_READ_STATE, &prefix, UNREAD_CHANNELS_CAP)? {
            if let Some((_, cid)) = schema::decode_wallet_channel_key(&key) {
                ids.push(cid);
            }
        }
        let head = self.public_channels_page(0, 0, UNREAD_PUBLIC_HEAD, UNREAD_PUBLIC_HEAD, |_| true)?;
        // The head goes in before the cap, or read markers could push out the
        // default channel.
        let head: Vec<u64> = head.channels.iter().filter_map(|m| m.get("channel_id")?.as_u64()).collect();
        let mut seen = HashSet::new();
        ids.retain(|id| seen.insert(*id));
        ids.truncate(UNREAD_CHANNELS_CAP);
        ids.extend(head.into_iter().filter(|id| seen.insert(*id)));
        Ok(ids)
    }

    /// Up to `REBUILD_BATCH` keys after `cursor`. Unlike `prefix_iter_cf` it
    /// does not take a read error for the end of the table.
    fn keys_after(&self, cf_name: &str, cursor: &[u8]) -> Result<Vec<Vec<u8>>> {
        let mut iter = self.raw_iter_cf(cf_name)?;
        iter.seek(cursor);
        if !cursor.is_empty() && iter.key() == Some(cursor) {
            iter.next();
        }
        let mut keys = Vec::new();
        while let Some(key) = iter.key().filter(|_| keys.len() < REBUILD_BATCH) {
            keys.push(key.to_vec());
            iter.next();
        }
        iter.status().with_context(|| format!("reading {cf_name}"))?;
        Ok(keys)
    }

    /// Repair `CHANNELS_BY_MEMBER` from `CHANNEL_MEMBERS`: add what is
    /// missing, then remove what has no member row. Runs at every start before
    /// the API answers: an older binary may have added members without entries
    /// (about 3 s for 500,000 members). Each chunk is decided and written under
    /// `channel_membership_lock`. Idempotent. Returns `(added, removed)`.
    pub fn rebuild_channels_by_member(&self) -> Result<(usize, usize)> {
        let (mut added, mut removed) = (0, 0);
        for adding in [true, false] {
            let source = if adding { cf::CHANNEL_MEMBERS } else { cf::CHANNELS_BY_MEMBER };
            let mut cursor: Vec<u8> = Vec::new();
            loop {
                let keys = self.keys_after(source, &cursor)?;
                let Some(last) = keys.last() else { break };
                cursor = last.clone();
                let changed = self.with_channel_membership_lock(|| -> Result<usize> {
                    let mut batch = WriteBatch::default();
                    let index = self.cf_handle(cf::CHANNELS_BY_MEMBER)?;
                    let mut n = 0;
                    for key in &keys {
                        if adding {
                            let Some((cid, wallet)) = key.split_first_chunk::<8>().filter(|(_, w)| !w.is_empty()) else {
                                continue;
                            };
                            let entry = schema::encode_wallet_channel_key(wallet, u64::from_be_bytes(*cid));
                            if !self.exists_cf(cf::CHANNELS_BY_MEMBER, &entry)? && self.exists_cf(cf::CHANNEL_MEMBERS, key)? {
                                batch.put_cf(&index, entry, []);
                                n += 1;
                            }
                        } else {
                            let backed = match schema::decode_wallet_channel_key(key) {
                                Some((wallet, cid)) => {
                                    let mut member = cid.to_be_bytes().to_vec();
                                    member.extend_from_slice(wallet);
                                    self.exists_cf(cf::CHANNEL_MEMBERS, &member)?
                                }
                                None => false,
                            };
                            if !backed {
                                batch.delete_cf(&index, key);
                                n += 1;
                            }
                        }
                    }
                    drop(index);
                    if n > 0 {
                        self.write_batch(batch)?;
                    }
                    Ok(n)
                })?;
                if adding { added += changed } else { removed += changed }
            }
        }
        Ok((added, removed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const W: &str = "klv1wallet";
    const P: u64 = PRIVATE_CHANNEL_ID_FLOOR + 1_000;

    fn open() -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        (Storage::open(dir.path()).unwrap(), dir)
    }
    fn channel(s: &Storage, id: u64, kind: u64, slug: &str) {
        let row = serde_json::json!({"channel_id": id, "channel_type": kind, "slug": slug, "creator": "klv1c", "member_count": 0});
        s.put_cf(cf::CHANNELS, &id.to_be_bytes(), &serde_json::to_vec(&row).unwrap()).unwrap();
    }
    fn ids(page: &PublicPage) -> Vec<u64> {
        page.channels.iter().map(|m| m["channel_id"].as_u64().unwrap()).collect()
    }

    #[test]
    fn own_private_channels_are_found_behind_any_number_of_others() {
        let (s, _d) = open();
        for i in 1..=300 {
            channel(&s, i, 0, &format!("pub-{i}"));
            channel(&s, P + i, 2, &format!("foreign-{i}"));
        }
        channel(&s, P + 9_000, 2, "mine");
        s.add_channel_member(P + 9_000, W, 1, "member").unwrap();
        s.add_channel_member(7, W, 1, "member").unwrap();
        assert_eq!(s.member_channel_ids(W, 10).unwrap(), vec![P + 9_000, 7]);
        assert_eq!(s.member_channel_ids(W, 1).unwrap(), vec![P + 9_000], "the cap keeps private ones");
        assert!(s.member_channel_ids("klv1walle", 10).unwrap().is_empty(), "a prefix of an address is another wallet");
        let unread = s.unread_channel_ids(W).unwrap();
        assert!(unread.contains(&(P + 9_000)) && unread.contains(&1) && !unread.contains(&(P + 1)));
    }

    #[test]
    fn leaving_and_deleting_remove_the_channel_from_the_list() {
        let (s, _d) = open();
        for id in [P, P + 1] {
            channel(&s, id, 2, "x");
            s.add_channel_member(id, W, 1, "member").unwrap();
        }
        s.remove_channel_member_and_raise_epoch_floor(P, W).unwrap();
        s.tombstone_channel(P + 1, 5, None).unwrap();
        assert!(s.member_channel_ids(W, 10).unwrap().is_empty());
        assert!(s.prefix_iter_cf(cf::CHANNELS_BY_MEMBER, &[], 10).unwrap().is_empty(), "no orphans");
    }

    #[test]
    fn an_orphan_entry_grants_nothing() {
        let (s, _d) = open();
        channel(&s, P, 2, "secret");
        s.put_cf(cf::CHANNELS_BY_MEMBER, &schema::encode_wallet_channel_key(W.as_bytes(), P), &[]).unwrap();
        assert!(s.member_channel_ids(W, 10).unwrap().is_empty());
    }

    #[test]
    fn rebuild_adds_missing_and_removes_orphaned_entries() {
        let (s, _d) = open();
        channel(&s, 1, 0, "a");
        // As written by an older binary: no index entry.
        for i in 0..2_500 {
            s.put_cf(cf::CHANNEL_MEMBERS, &schema::encode_channel_member_key(1, &format!("klv1m{i:05}")), b"{}").unwrap();
        }
        s.put_cf(cf::CHANNELS_BY_MEMBER, &schema::encode_wallet_channel_key(b"klv1gone", 1), &[]).unwrap();
        s.put_cf(cf::CHANNELS_BY_MEMBER, b"junk", &[]).unwrap();
        assert_eq!(s.rebuild_channels_by_member().unwrap(), (2_500, 2));
        assert_eq!(s.member_channel_ids("klv1m02499", 10).unwrap(), vec![1]);
        assert_eq!(s.rebuild_channels_by_member().unwrap(), (0, 0));
    }

    #[test]
    fn public_pages_cover_everything_once_and_never_show_private_rows() {
        let (s, _d) = open();
        for i in 1..=25 {
            // A private row below the floor, as very old nodes could store.
            channel(&s, i, if i == 13 { 2 } else { i % 2 }, &format!("c-{i}"));
        }
        channel(&s, P, 2, "secret");
        let (mut seen, mut after) = (Vec::new(), 0);
        loop {
            let page = s.public_channels_page(after, 0, 10, 1_000, |_| true).unwrap();
            seen.extend(ids(&page));
            match page.next_after { Some(n) => after = n, None => break }
        }
        assert_eq!(seen, (1..=25).filter(|i| *i != 13).collect::<Vec<_>>());
        assert_eq!(ids(&s.public_channels_page(0, 10, 3, 1_000, |_| true).unwrap()), vec![11, 12, 14]);
        // Exactly full at the end: no empty page to follow.
        assert_eq!(s.public_channels_page(15, 0, 10, 1_000, |_| true).unwrap().next_after, None);
    }

    #[test]
    fn a_search_stops_at_its_budget_and_can_be_continued() {
        let (s, _d) = open();
        for i in 1..=30 {
            channel(&s, i, 0, if i == 28 { "needle" } else { "hay" });
        }
        let hit = |m: &Value| channel_matches(m, "need");
        let first = s.public_channels_page(0, 0, 10, 20, hit).unwrap();
        assert!(first.channels.is_empty());
        assert_eq!(first.next_after, Some(20));
        let second = s.public_channels_page(20, 0, 10, 20, hit).unwrap();
        assert_eq!((ids(&second), second.next_after), (vec![28], None));
    }

    #[test]
    fn a_slug_belongs_to_the_channel_registered_on_chain() {
        let (s, _d) = open();
        channel(&s, 4, 0, "news");
        channel(&s, P, 2, "news");
        assert!(s.public_channel_by_slug("news").unwrap().is_none(), "not confirmed by the chain");
        channel(&s, 5, 0, "news");
        s.anchored_create_channel(5, "news", "klv1c").unwrap();
        assert_eq!(s.public_channel_by_slug("news").unwrap().unwrap()["channel_id"], 5);
        assert!(s.public_channel_by_slug("new").unwrap().is_none());
    }

    #[test]
    fn the_list_shows_private_channels_to_their_members_only() {
        let (s, _d) = open();
        channel(&s, 1, 0, "ogmara");
        channel(&s, 2, 0, "joined");
        channel(&s, P, 2, "mine");
        channel(&s, P + 1, 2, "foreign");
        s.add_channel_member(P, W, 1, "member").unwrap();
        s.add_channel_member(2, W, 1, "member").unwrap();
        s.add_channel_member(P + 1, "klv1other", 1, "member").unwrap();
        let list = |caller, first, after, q| ids(&s.channels_for_caller(caller, first, after, 0, 10, q).unwrap());
        assert_eq!(list(None, true, 0, None), vec![1, 2]);
        assert_eq!(list(Some("klv1stranger"), true, 0, None), vec![1, 2]);
        assert_eq!(list(Some(W), true, 0, None), vec![1, 2, P], "own ones on top, none twice");
        assert_eq!(list(Some(W), false, 1, None), vec![2], "later pages are public only");
        assert_eq!(list(Some(W), true, 0, Some("min")), vec![P]);
        assert!(list(Some(W), true, 0, Some("foreign")).is_empty());
        assert!(list(None, true, 0, Some("mine")).is_empty());
        // The limit never cuts own channels.
        assert_eq!(ids(&s.channels_for_caller(Some(W), true, 0, 0, 1, None).unwrap()), vec![1, P, 2]);
    }

    #[test]
    fn a_member_hidden_by_an_older_binary_is_back_after_the_rebuild() {
        let (s, _d) = open();
        channel(&s, P, 2, "mine");
        s.put_cf(cf::CHANNEL_MEMBERS, &schema::encode_channel_member_key(P, W), b"{}").unwrap();
        assert!(s.member_channel_ids(W, 10).unwrap().is_empty());
        s.rebuild_channels_by_member().unwrap();
        assert_eq!(s.member_channel_ids(W, 10).unwrap(), vec![P]);
    }

    #[test]
    fn many_read_markers_do_not_push_out_own_or_first_channels() {
        let (s, _d) = open();
        channel(&s, 1, 0, "ogmara");
        channel(&s, P, 2, "mine");
        s.add_channel_member(P, W, 1, "member").unwrap();
        for i in 0..1_500u64 {
            s.put_cf(cf::CHANNEL_READ_STATE, &schema::encode_channel_read_key(W, 10_000 + i), &1u64.to_be_bytes()).unwrap();
        }
        let ids = s.unread_channel_ids(W).unwrap();
        assert!(ids.contains(&P) && ids.contains(&1));
        assert!(ids.len() <= UNREAD_CHANNELS_CAP + UNREAD_PUBLIC_HEAD);
    }
}
