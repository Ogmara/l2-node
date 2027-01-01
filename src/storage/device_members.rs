//! Channel memberships left behind by a device that was linked to its wallet
//! only AFTER it had joined (l2-node 0.160.0).
//!
//! Until a device key is linked, everything it signs is stored under its own
//! `ogd1…` address, a `ChannelJoin` included. Once the link exists the device
//! resolves to its wallet, so that member row belongs to nobody: the wallet is
//! not a member (nobody wraps the channel key to it), and clients see a member
//! whose device keys never verify ("needs an app update").
//!
//! [`Storage::settle_device_memberships`] moves such rows to the wallet. It
//! also repairs rows that already exist, and every order in which the join and
//! the link can reach a node, so it needs no migration of its own. The node
//! runs it at the start, shortly after a new link, and once an hour
//! (`node.rs`, `device_membership_settle`).
//!
//! A ban or mute of a device address counts for the wallet as long as the
//! device is linked to it (l2-node 0.162.0): the row stays where it is and is
//! looked up through the link ([`Storage::moderated_through_device`]), so
//! neither the link nor its removal lifts it from the device, and every node
//! ends up the same whatever arrived first. An unban or unmute of the wallet
//! also ends the older ones of its devices (`UNBANNED` / `UNMUTED` watermark).
//! [`Storage::settle_device_bans`] takes a wallet out of a channel its device
//! is banned from; it runs before the memberships.

use anyhow::{Context, Result};
use rocksdb::WriteBatch;

use super::rocks::Storage;
use super::schema::{self, cf};

/// Member rows read per [`Storage::settle_device_memberships`] call.
pub const SETTLE_PAGE: usize = 1_000;

/// One page's result.
#[derive(Debug, Default)]
pub struct SettledMemberships {
    /// `(channel_id, wallet)` for every wallet that BECAME a member.
    pub joined: Vec<(u64, String)>,
    /// Channels of device rows removed because the wallet already is a member,
    /// or left or was removed after the device joined.
    pub dropped: Vec<u64>,
    /// Where the next page starts; `None` after the last one.
    pub next: Option<Vec<u8>>,
}

/// The two kinds of moderation rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModerationRow {
    Ban,
    Mute,
}

impl ModerationRow {
    fn cf(self) -> &'static str {
        match self {
            Self::Ban => cf::CHANNEL_BANS,
            Self::Mute => cf::CHANNEL_MUTES,
        }
    }

    fn key(self, channel_id: u64, address: &str) -> Vec<u8> {
        match self {
            Self::Ban => schema::encode_channel_ban_key(channel_id, address),
            Self::Mute => schema::encode_channel_mute_key(channel_id, address),
        }
    }

    /// The watermark an unban / unmute raises.
    fn lifted(self) -> u8 {
        match self {
            Self::Ban => schema::role_watermark_kind::UNBANNED,
            Self::Mute => schema::role_watermark_kind::UNMUTED,
        }
    }

    /// When the row was made, in ms (0 when unreadable).
    fn made_at(self, row: &[u8]) -> u64 {
        let v: serde_json::Value = serde_json::from_slice(row).unwrap_or_default();
        let field = match self {
            Self::Ban => "banned_at",
            Self::Mute => "muted_at",
        };
        v.get(field).and_then(|t| t.as_u64()).unwrap_or(0)
    }

    /// Whether the row still counts. An unreadable one does, as it always did.
    fn active(self, row: &[u8]) -> bool {
        let v: serde_json::Value = serde_json::from_slice(row).unwrap_or_default();
        match v.get("duration_secs").and_then(|d| d.as_u64()).unwrap_or(0) {
            0 => true,
            secs => crate::util::now_ms().saturating_sub(self.made_at(row)) / 1000 < secs,
        }
    }
}

/// One page of [`Storage::settle_device_bans`].
#[derive(Debug, Default)]
pub struct SettledBans {
    /// `(channel_id, wallet)` for every wallet taken out of a channel.
    pub removed: Vec<(u64, String)>,
    /// Where the next page starts; `None` after the last one.
    pub next: Option<Vec<u8>>,
}

/// What happened to one device row.
enum Settled {
    Kept,
    Dropped,
    Joined,
}

impl Storage {
    /// Is `address` banned / muted in the channel: under its own address, or
    /// through a device linked to it? An expired own row is deleted.
    pub(super) fn is_moderated(&self, kind: ModerationRow, channel_id: u64, address: &str) -> Result<bool> {
        let key = kind.key(channel_id, address);
        if let Some(row) = self.get_cf(kind.cf(), &key)? {
            if kind.active(&row) {
                return Ok(true);
            }
            let _ = self.delete_cf(kind.cf(), &key);
        }
        self.moderated_through_device(kind, channel_id, address)
    }

    /// Does the ban / mute of a device linked to `wallet` count for it? Not
    /// for the channel's creator, and not when the wallet was unbanned since.
    fn moderated_through_device(&self, kind: ModerationRow, channel_id: u64, wallet: &str) -> Result<bool> {
        // Asked for every message: nearly always there is no such row at all.
        if crate::crypto::is_device_address(wallet)
            || self.prefix_iter_cf(kind.cf(), &kind.key(channel_id, "ogd1"), 1)?.is_empty()
        {
            return Ok(false);
        }
        let lifted = self.channel_role_watermark(channel_id, kind.lifted(), wallet)?;
        for d in self.list_devices(wallet)? {
            let key = kind.key(channel_id, &d.device_address);
            let Some(row) = self.get_cf(kind.cf(), &key)? else { continue };
            if !kind.active(&row) {
                let _ = self.delete_cf(kind.cf(), &key);
                continue;
            }
            if lifted.is_none_or(|t| t < kind.made_at(&row))
                && self.resolve_wallet(&d.device_address)?.as_deref() == Some(wallet)
            {
                return Ok(!self.is_creator(channel_id, wallet)?);
            }
        }
        Ok(false)
    }

    fn is_creator(&self, channel_id: u64, address: &str) -> Result<bool> {
        let row = self.get_cf(cf::CHANNELS, &channel_id.to_be_bytes())?.unwrap_or_default();
        let meta: serde_json::Value = serde_json::from_slice(&row).unwrap_or_default();
        Ok(meta.get("creator").and_then(|v| v.as_str()) == Some(address))
    }

    /// Store a ban or mute of `target`, unless a newer one or an unban /
    /// unmute of the same address made since is known already: the messages can
    /// arrive in any order.
    pub fn put_channel_moderation(&self, kind: ModerationRow, channel_id: u64, target: &str, row: &[u8]) -> Result<()> {
        self.with_channel_membership_lock(|| {
            let (key, at) = (kind.key(channel_id, target), kind.made_at(row));
            let lifted = self.channel_role_watermark(channel_id, kind.lifted(), target)?;
            if lifted.is_some_and(|t| t >= at) || self.get_cf(kind.cf(), &key)?.is_some_and(|held| kind.made_at(&held) > at) {
                return Ok(());
            }
            self.put_cf(kind.cf(), &key, row)
        })
    }

    /// An unban or unmute of `target` made at `at`. One of a wallet also ends
    /// the older ones of its devices for it, whether their links are known
    /// here yet or not; one of a device ends only that device's.
    pub fn lift_channel_moderation(&self, kind: ModerationRow, channel_id: u64, target: &str, at: u64) -> Result<()> {
        self.with_channel_membership_lock(|| {
            self.raise_channel_role_watermark_locked(channel_id, kind.lifted(), target, at)?;
            let key = kind.key(channel_id, target);
            match self.get_cf(kind.cf(), &key)? {
                Some(held) if kind.made_at(&held) <= at => self.delete_cf(kind.cf(), &key),
                _ => Ok(()),
            }
        })
    }

    /// One page of device addresses in `CHANNEL_BANS`: see [`Self::settle_device_ban`].
    pub fn settle_device_bans(&self, cursor: &[u8], limit: usize) -> Result<SettledBans> {
        let rows = self.prefix_iter_cf_after(cf::CHANNEL_BANS, cursor, &[], limit)?;
        let mut out = SettledBans::default();
        if rows.len() == limit {
            out.next = rows.last().map(|(k, _)| k.clone());
        }
        for (key, _) in &rows {
            let Some((id, addr)) = key.split_first_chunk::<8>() else { continue };
            let Ok(device) = std::str::from_utf8(addr) else { continue };
            let channel_id = u64::from_be_bytes(*id);
            // One bad row must not keep the others from being settled.
            match self.settle_device_ban(channel_id, device) {
                Ok(Some(wallet)) => out.removed.push((channel_id, wallet)),
                Ok(None) => {}
                Err(e) => tracing::warn!(channel_id, %device, error = %e, "device ban not settled"),
            }
        }
        Ok(out)
    }

    /// Take the wallet `device` is linked to out of a channel the device is
    /// banned from, as a ban of the wallet does (the ban itself counts without
    /// this). Returns the wallet if it was a member.
    pub fn settle_device_ban(&self, channel_id: u64, device: &str) -> Result<Option<String>> {
        // Cheap exits before the lock.
        if !crate::crypto::is_device_address(device) || self.resolve_wallet(device)?.is_none() {
            return Ok(None);
        }
        self.with_channel_membership_lock(|| {
            let Some(wallet) = self.resolve_wallet(device)?.filter(|w| w != device) else { return Ok(None) };
            let Some(row) = self.get_cf(cf::CHANNEL_BANS, &schema::encode_channel_ban_key(channel_id, device))? else {
                return Ok(None);
            };
            if !self.moderated_through_device(ModerationRow::Ban, channel_id, &wallet)? {
                return Ok(None);
            }
            let banned_at = ModerationRow::Ban.made_at(&row).min(crate::util::now_ms());
            self.raise_channel_role_watermark_locked(channel_id, schema::role_watermark_kind::REMOVED, &wallet, banned_at)?;
            // The ban of the device raised a private channel's key floor
            // already; another raise is due only if somebody leaves now.
            if !self.exists_cf(cf::CHANNEL_MEMBERS, &schema::encode_channel_member_key(channel_id, &wallet))? {
                return Ok(None);
            }
            self.remove_channel_member_and_raise_epoch_floor_locked(channel_id, &wallet)?;
            Ok(Some(wallet))
        })
    }

    /// Settle the device rows in one page of `CHANNEL_MEMBERS`, starting after
    /// `cursor` (empty = from the beginning).
    ///
    /// Public and broadcast channels only. A private channel's join is bound
    /// to an invite for one address, so its membership is never carried over
    /// to another one; such a row grants nothing (a linked device is resolved
    /// to its wallet before every membership check).
    pub fn settle_device_memberships(&self, cursor: &[u8], limit: usize) -> Result<SettledMemberships> {
        let rows = self.prefix_iter_cf_after(cf::CHANNEL_MEMBERS, cursor, &[], limit)?;
        let mut out = SettledMemberships::default();
        if rows.len() == limit {
            out.next = rows.last().map(|(k, _)| k.clone());
        }
        for (key, _) in &rows {
            let Some((id, addr)) = key.split_first_chunk::<8>() else { continue };
            let Ok(device) = std::str::from_utf8(addr) else { continue };
            if !crate::crypto::is_device_address(device) {
                continue;
            }
            let channel_id = u64::from_be_bytes(*id);
            // One bad row must not keep the others from being settled.
            match self.settle_device_membership(channel_id, device) {
                Ok((Settled::Joined, wallet)) => out.joined.push((channel_id, wallet)),
                Ok((Settled::Dropped, _)) => out.dropped.push(channel_id),
                Ok((Settled::Kept, _)) => {}
                Err(e) => tracing::warn!(channel_id, %device, error = %e, "device membership not settled"),
            }
        }
        Ok(out)
    }

    /// Settle one row, reading everything again under the membership lock.
    fn settle_device_membership(&self, channel_id: u64, device: &str) -> Result<(Settled, String)> {
        let kept = || Ok((Settled::Kept, String::new()));
        // Cheap exit for a device that is not linked (yet), before the lock.
        if self.resolve_wallet(device)?.is_none() {
            return kept();
        }
        self.with_channel_membership_lock(|| self.settle_locked(channel_id, device))
    }

    /// The caller holds the (non-reentrant) membership lock.
    fn settle_locked(&self, channel_id: u64, device: &str) -> Result<(Settled, String)> {
        let kept = || Ok((Settled::Kept, String::new()));
        let Some(wallet) = self.resolve_wallet(device)?.filter(|w| w != device) else { return kept() };
        let device_key = schema::encode_channel_member_key(channel_id, device);
        let Some(row) = self.get_cf(cf::CHANNEL_MEMBERS, &device_key)? else { return kept() };
        let Some(channel) = self.get_cf(cf::CHANNELS, &channel_id.to_be_bytes())? else { return kept() };
        let mut meta: serde_json::Value = serde_json::from_slice(&channel).context("channel row")?;
        // Positively Public (0) or ReadPublic (1), else hands off.
        if !matches!(meta.get("channel_type").and_then(|v| v.as_u64()), Some(0 | 1)) {
            return kept();
        }
        let member: serde_json::Value = serde_json::from_slice(&row).context("member row")?;
        if member.get("role").and_then(|v| v.as_str()) != Some("member") {
            return kept();
        }
        let joined_at = member.get("joined_at").and_then(|v| v.as_u64()).unwrap_or(0);

        let wallet_key = schema::encode_channel_member_key(channel_id, &wallet);
        let is_member = self.exists_cf(cf::CHANNEL_MEMBERS, &wallet_key)?;
        // The wallet's own newer decision wins over the device's older join.
        let left_at = self
            .membership_index_state(channel_id, &wallet)?
            .and_then(|s| s.last_leave.max(s.held_leave.map(|(ts, _)| ts)));
        let ended_at = left_at.max(self.channel_removal_cutoff(channel_id, &wallet)?);
        let joins = !is_member
            && ended_at.is_none_or(|t| t < joined_at)
            && !self.is_channel_banned(channel_id, &wallet)?;

        let members_cf = self.cf_handle(cf::CHANNEL_MEMBERS)?;
        let channels_cf = self.cf_handle(cf::CHANNELS)?;
        let mut batch = WriteBatch::default();
        batch.delete_cf(&members_cf, &device_key);
        let index = self.cf_handle(cf::CHANNELS_BY_MEMBER)?;
        batch.delete_cf(&index, schema::encode_wallet_channel_key(device.as_bytes(), channel_id));
        if joins {
            batch.put_cf(&members_cf, &wallet_key, &row);
            batch.put_cf(&index, schema::encode_wallet_channel_key(wallet.as_bytes(), channel_id), []);
        } else if let Some(obj) = meta.as_object_mut() {
            // One row fewer; a moved row leaves the count as it is.
            let count = obj.get("member_count").and_then(|v| v.as_u64()).unwrap_or(0);
            obj.insert("member_count".into(), serde_json::json!(count.saturating_sub(1)));
            batch.put_cf(&channels_cf, channel_id.to_be_bytes(), serde_json::to_vec(&meta)?);
        }
        drop(index);
        drop(members_cf);
        drop(channels_cf);
        self.write_batch(batch)?;
        Ok((if joins { Settled::Joined } else { Settled::Dropped }, wallet))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::rocks::{DeviceClaim, MembershipEvent};
    use tempfile::TempDir;

    const CID: u64 = 2;
    const D: &str = "ogd1device";
    const W: &str = "klv1wallet";

    fn setup(channel_type: u64) -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        let s = Storage::open(dir.path()).unwrap();
        let row = serde_json::json!({"channel_id": CID, "channel_type": channel_type, "creator": "klv1c", "member_count": 0});
        s.put_cf(cf::CHANNELS, &CID.to_be_bytes(), &serde_json::to_vec(&row).unwrap()).unwrap();
        assert!(s.add_channel_member(CID, "klv1c", 1, "creator").unwrap());
        assert!(s.add_channel_member(CID, D, 100, "member").unwrap());
        (s, dir)
    }
    fn link(s: &Storage) {
        s.register_device(&DeviceClaim {
            device_address: D.into(),
            wallet_address: W.into(),
            device_pubkey_hex: "ab".repeat(32),
            wallet_signature: "cd".repeat(64),
            registered_at: 200,
        })
        .unwrap();
    }
    fn has(s: &Storage, a: &str) -> bool {
        s.exists_cf(cf::CHANNEL_MEMBERS, &schema::encode_channel_member_key(CID, a)).unwrap()
    }
    fn count(s: &Storage) -> u64 {
        let raw = s.get_cf(cf::CHANNELS, &CID.to_be_bytes()).unwrap().unwrap();
        serde_json::from_slice::<serde_json::Value>(&raw).unwrap()["member_count"].as_u64().unwrap()
    }
    fn settle(s: &Storage) -> SettledMemberships {
        s.settle_device_memberships(&[], SETTLE_PAGE).unwrap()
    }

    #[test]
    fn a_linked_device_hands_its_membership_to_the_wallet() {
        let (s, _d) = setup(0);
        assert!(settle(&s).joined.is_empty(), "not linked yet");
        assert!(has(&s, D));
        link(&s);
        let r = settle(&s);
        assert_eq!(r.joined, vec![(CID, W.to_string())]);
        assert!(has(&s, W) && !has(&s, D));
        assert_eq!(count(&s), 2, "moved, not added");
        let r = settle(&s);
        assert!(r.joined.is_empty() && r.dropped.is_empty(), "idempotent");
    }

    /// Some device rows are JSON (`backfill_delegation_map`). One such row made
    /// the whole list fail, and with it the ban check (l2-node 0.162.1).
    #[test]
    fn a_json_or_damaged_device_row_hides_neither_the_other_devices_nor_a_ban() {
        let (s, _d) = setup(0);
        link(&s);
        let pubkey = [7u8; 32];
        let vk = ed25519_dalek::SigningKey::from_bytes(&pubkey).verifying_key();
        let old = crate::crypto::device_pubkey_to_address(&vk).unwrap();
        let put = |device: &str, value: &[u8]| {
            s.put_cf(cf::WALLET_DEVICES, &schema::encode_wallet_device_key(W, device), value).unwrap();
        };
        let chain = serde_json::json!({"device_address": "klv1other", "wallet_address": "klv1else", "created_at": 1_775_000_000u64});
        put(&old, &serde_json::to_vec(&chain).unwrap());
        put("ogd1migrated", br#"{"device_address":"ogd1migrated","registered_at":1775000000123,"wallet_signature":"ef"}"#);
        put("ogd1damaged", &[0xc1, 0x00]);
        put("ogd1empty", b"");

        let list = s.list_devices(W).unwrap();
        assert_eq!(list.len(), 5);
        let get = |a: &str| list.iter().find(|c| c.device_address == a).unwrap();
        assert!(list.iter().all(|c| c.wallet_address == W), "wallet and device come from the key");
        assert_eq!(get(D).registered_at, 200);
        assert_eq!(get(&old).registered_at, 1_775_000_000_000, "seconds become milliseconds");
        assert_eq!(get(&old).device_pubkey_hex, hex::encode(vk.as_bytes()));
        assert_eq!(get("ogd1migrated").registered_at, 1_775_000_000_123);
        assert_eq!(get("ogd1migrated").wallet_signature, "ef");
        assert_eq!(get("ogd1damaged").registered_at, 0);
        assert_eq!(get("ogd1empty").registered_at, 0);

        // The ban of the linked device still counts for the wallet.
        let ban = serde_json::to_vec(&serde_json::json!({"banned_at": 300u64, "timestamp": 300u64})).unwrap();
        s.put_channel_moderation(ModerationRow::Ban, CID, D, &ban).unwrap();
        assert!(s.is_moderated(ModerationRow::Ban, CID, W).unwrap());
    }

    #[test]
    fn a_wallet_that_already_joined_only_loses_the_double() {
        let (s, _d) = setup(1);
        link(&s);
        assert!(s.add_channel_member(CID, W, 300, "member").unwrap());
        assert_eq!(count(&s), 3);
        let r = settle(&s);
        assert!(r.joined.is_empty());
        assert_eq!(r.dropped, vec![CID]);
        assert!(has(&s, W) && !has(&s, D));
        assert_eq!(count(&s), 2);
    }

    #[test]
    fn a_later_leave_kick_or_ban_of_the_wallet_is_kept() {
        for case in 0..3 {
            let (s, _d) = setup(0);
            link(&s);
            match case {
                // A leave without an indexed join is only held back.
                0 => drop(s.index_membership_event(CID, W, MembershipEvent::Leave, 250, &[1; 32]).unwrap()),
                1 => s
                    .raise_channel_role_watermark(CID, schema::role_watermark_kind::REMOVED, W, 250)
                    .unwrap(),
                _ => s.put_cf(cf::CHANNEL_BANS, &schema::encode_channel_ban_key(CID, W), b"{}").unwrap(),
            }
            let r = settle(&s);
            assert!(r.joined.is_empty(), "case {case}");
            assert_eq!(r.dropped, vec![CID], "case {case}");
            assert!(!has(&s, W) && !has(&s, D), "case {case}");
        }
    }

    #[test]
    fn a_private_channel_is_left_alone() {
        let (s, _d) = setup(2);
        link(&s);
        let r = settle(&s);
        assert!(r.joined.is_empty() && r.dropped.is_empty());
        assert!(has(&s, D) && !has(&s, W));
    }

    #[test]
    fn small_pages_reach_every_row() {
        let (s, _d) = setup(0);
        link(&s);
        let (mut cursor, mut joined, mut pages) = (Vec::new(), 0, 0);
        loop {
            let r = s.settle_device_memberships(&cursor, 1).unwrap();
            joined += r.joined.len();
            pages += 1;
            assert!(pages < 10);
            match r.next {
                Some(n) => cursor = n,
                None => break,
            }
        }
        assert_eq!(joined, 1);
    }

    fn row(s: &Storage, kind: ModerationRow, a: &str, at: u64, secs: u64) {
        let v = serde_json::json!({"banned_at": at, "muted_at": at, "duration_secs": secs, "reason": "x"});
        s.put_cf(kind.cf(), &kind.key(CID, a), &serde_json::to_vec(&v).unwrap()).unwrap();
    }
    fn hit(s: &Storage, kind: ModerationRow, a: &str) -> bool {
        s.is_moderated(kind, CID, a).unwrap()
    }
    const BOTH: [ModerationRow; 2] = [ModerationRow::Ban, ModerationRow::Mute];

    #[test]
    fn a_ban_of_a_device_counts_for_its_wallet_while_it_is_linked() {
        for kind in BOTH {
            let (s, _d) = setup(0);
            row(&s, kind, D, 150, 0);
            assert!(hit(&s, kind, D) && !hit(&s, kind, W), "not linked yet");
            link(&s);
            assert!(hit(&s, kind, D) && hit(&s, kind, W) && !hit(&s, kind, "klv1other"));
            // Unlinking frees the wallet, never the device.
            s.revoke_device(D, W, 300).unwrap();
            assert!(hit(&s, kind, D) && !hit(&s, kind, W));
        }
    }

    #[test]
    fn an_unban_of_the_wallet_or_the_device_ends_it_in_any_order() {
        for kind in BOTH {
            // Before the link is known (a fresh node), or after.
            for early in [true, false] {
                let (s, _d) = setup(0);
                row(&s, kind, D, 150, 0);
                if !early {
                    link(&s);
                }
                s.lift_channel_moderation(kind, CID, W, 160).unwrap();
                if early {
                    link(&s);
                }
                assert!(!hit(&s, kind, W), "{kind:?} {early}");
                // A newer one counts again; the device's own unban ends it.
                row(&s, kind, D, 170, 0);
                assert!(hit(&s, kind, W));
                s.lift_channel_moderation(kind, CID, D, 180).unwrap();
                assert!(!hit(&s, kind, D) && !hit(&s, kind, W));
            }
            // The wallet's own ban is not lifted by an unban of its device.
            let (s, _d) = setup(0);
            link(&s);
            row(&s, kind, W, 150, 0);
            s.lift_channel_moderation(kind, CID, D, 160).unwrap();
            assert!(hit(&s, kind, W));
        }
    }

    #[test]
    fn a_ban_that_arrives_late_does_not_undo_a_newer_unban_or_ban() {
        for kind in BOTH {
            for a in [D, W] {
                let (s, _d) = setup(0);
                link(&s);
                let put = |at: u64, secs: u64| {
                    let v = serde_json::json!({"banned_at": at, "muted_at": at, "duration_secs": secs});
                    s.put_channel_moderation(kind, CID, a, &serde_json::to_vec(&v).unwrap()).unwrap();
                };
                s.lift_channel_moderation(kind, CID, a, 160).unwrap();
                put(150, 0);
                assert!(!hit(&s, kind, a) && !hit(&s, kind, W), "{kind:?} {a}");
                put(170, 0);
                // Neither an older, expired ban nor an older unban touches it.
                put(165, 1);
                s.lift_channel_moderation(kind, CID, a, 168).unwrap();
                assert!(hit(&s, kind, a) && hit(&s, kind, W));
            }
        }
    }

    #[test]
    fn an_expired_ban_and_the_channels_creator() {
        for kind in BOTH {
            let (s, _d) = setup(0);
            link(&s);
            row(&s, kind, D, 1_000, 5);
            row(&s, kind, W, 1_000, 5);
            assert!(!hit(&s, kind, W) && !hit(&s, kind, D));
            // The wallet's own expired one does not hide its device's.
            row(&s, kind, W, 1_000, 5);
            row(&s, kind, D, crate::util::now_ms(), 500);
            assert!(hit(&s, kind, W));
            let meta = serde_json::json!({"channel_id": CID, "channel_type": 0, "creator": W, "member_count": 1});
            s.put_cf(cf::CHANNELS, &CID.to_be_bytes(), &serde_json::to_vec(&meta).unwrap()).unwrap();
            assert!(!hit(&s, kind, W), "a creator can be neither banned nor muted");
        }
    }

    #[test]
    fn a_banned_devices_wallet_leaves_the_channel_and_does_not_join() {
        let (s, _d) = setup(0);
        row(&s, ModerationRow::Ban, D, 150, 0);
        assert!(s.add_channel_member(CID, W, 100, "member").unwrap());
        assert!(s.settle_device_bans(&[], 10).unwrap().removed.is_empty(), "not linked yet");
        link(&s);
        assert_eq!(s.settle_device_bans(&[], 10).unwrap().removed, vec![(CID, W.to_string())]);
        assert!(!has(&s, W));
        assert!(s.settle_device_bans(&[], 10).unwrap().removed.is_empty(), "idempotent");
        assert!(settle(&s).joined.is_empty(), "the device's own join is not handed on");
        assert!(!has(&s, W) && !has(&s, D));
        // Unbanned since: a later join stays.
        s.lift_channel_moderation(ModerationRow::Ban, CID, W, 160).unwrap();
        assert!(s.add_channel_member(CID, W, 170, "member").unwrap());
        assert!(s.settle_device_bans(&[], 10).unwrap().removed.is_empty());
        assert!(has(&s, W));
    }
}
