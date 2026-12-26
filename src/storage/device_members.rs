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

/// What happened to one device row.
enum Settled {
    Kept,
    Dropped,
    Joined,
}

impl Storage {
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
        if joins {
            batch.put_cf(&members_cf, &wallet_key, &row);
        } else if let Some(obj) = meta.as_object_mut() {
            // One row fewer; a moved row leaves the count as it is.
            let count = obj.get("member_count").and_then(|v| v.as_u64()).unwrap_or(0);
            obj.insert("member_count".into(), serde_json::json!(count.saturating_sub(1)));
            batch.put_cf(&channels_cf, channel_id.to_be_bytes(), serde_json::to_vec(&meta)?);
        }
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
}
