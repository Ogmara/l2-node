//! Who fills a recipient's direct-message inbox (l2-node 0.168.0).
//!
//! An inbox holds a limited number of messages, and free identities could fill
//! another wallet's inbox and so block its real contacts. Therefore **strangers
//! share only part of it**. A sender is a stranger until the recipient has made
//! a key in their conversation or invited the sender to a private channel,
//! unless the sender is registered.
//!
//! The key is the evidence because nobody can write without one: conversation
//! keys belong to their sender (protocol §8.2.1). It is signed, it is kept, and
//! its copies for the recipient's own devices also reach the other nodes the
//! recipient uses, which the reply itself does not.
//!
//! Everything lives in `DM_RECIPIENT_MSG_COUNTS`, next to the total per
//! recipient (key = the address, which always starts with `klv1`). The other
//! rows start with a zero byte, so they cannot collide with an address. No new
//! column family: an older node can still open the database.
//!
//! | Key                               | Value                                 |
//! |-----------------------------------|---------------------------------------|
//! | `0 S recipient`                   | messages held from strangers          |
//! | `0 H conversation_id recipient`   | the same, of one conversation         |
//! | `0 M msg_id`                      | what one message counts toward        |
//! | `0 I conversation_id wallet`      | the wallet invited the other side     |
//!
//! Every change runs under one lock in `Storage`, shared by the API's router,
//! the network's router and the retention cleanup. [`Storage::dm_recount`]
//! repairs the counters at every start.

use std::collections::{HashMap, HashSet};

use anyhow::Result;
use rocksdb::WriteBatch;

use super::rocks::Storage;
use super::schema::cf;
use crate::messages::envelope::Envelope;
use crate::messages::types::DirectMessagePayload;

const COUNTS: &str = cf::DM_RECIPIENT_MSG_COUNTS;

/// Why a direct message got no slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmSlotRefusal {
    /// The recipient holds as many messages as one wallet may.
    Full,
    /// The share for strangers is used up.
    StrangerShare,
}

/// One message that wants a slot.
pub struct DmArrival<'a> {
    pub msg_id: &'a [u8; 32],
    pub conversation_id: &'a [u8; 32],
    /// The sender's wallet.
    pub sender: &'a str,
    pub recipient: &'a str,
    pub sender_registered: bool,
}

fn stranger_key(recipient: &[u8]) -> Vec<u8> {
    [b"\0S", recipient].concat()
}

fn held_key(conversation_id: &[u8], recipient: &[u8]) -> Vec<u8> {
    [b"\0H", conversation_id, recipient].concat()
}

fn invited_key(conversation_id: &[u8], wallet: &str) -> Vec<u8> {
    [b"\0I", conversation_id, wallet.as_bytes()].concat()
}

fn message_key(msg_id: &[u8]) -> Vec<u8> {
    [b"\0M", msg_id].concat()
}

/// The value of a `0 M` row: `held(1) conversation_id(32) recipient 0xFF sender`.
struct Record {
    /// Counted as a stranger's when it arrived.
    held: bool,
    conversation_id: [u8; 32],
    recipient: String,
    sender: String,
}

impl Record {
    fn encode(&self) -> Vec<u8> {
        let parts: [&[u8]; 5] = [
            &[u8::from(self.held)],
            &self.conversation_id,
            self.recipient.as_bytes(),
            &[0xFF],
            self.sender.as_bytes(),
        ];
        parts.concat()
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let mut names = bytes.get(33..)?.splitn(2, |b| *b == 0xFF);
        let mut name = || String::from_utf8(names.next()?.to_vec()).ok();
        Some(Self {
            held: *bytes.first()? == 1,
            conversation_id: bytes.get(1..33)?.try_into().ok()?,
            recipient: name()?,
            sender: name()?,
        })
    }
}

impl Storage {
    fn dm_number(&self, key: &[u8]) -> Result<u64> {
        Ok(self.get_cf(COUNTS, key)?.and_then(|b| b.as_slice().try_into().ok()).map_or(0, u64::from_be_bytes))
    }

    /// A counter at zero has no row.
    fn dm_set_number(&self, batch: &mut WriteBatch, key: Vec<u8>, value: u64) -> Result<()> {
        let cf = self.cf_handle(COUNTS)?;
        if value == 0 {
            batch.delete_cf(&cf, key);
        } else {
            batch.put_cf(&cf, key, value.to_be_bytes());
        }
        Ok(())
    }

    fn dm_record(&self, msg_id: &[u8]) -> Result<Option<Record>> {
        Ok(self.get_cf(COUNTS, &message_key(msg_id))?.and_then(|b| Record::decode(&b)))
    }

    /// Messages a recipient holds from strangers.
    #[cfg(test)]
    pub fn dm_stranger_count(&self, recipient: &str) -> Result<u64> {
        self.dm_number(&stranger_key(recipient.as_bytes()))
    }

    /// Whether `wallet` knows `peer`: it has made a key in their conversation,
    /// for a device of its own or of the peer, or it has invited the peer.
    pub fn dm_knows(&self, conversation_id: &[u8; 32], wallet: &str, peer: &str) -> Result<bool> {
        Ok(self.exists_cf(COUNTS, &invited_key(conversation_id, wallet))?
            || self.max_channel_key_epoch_for(conversation_id, wallet, wallet, 1)?.is_some()
            || self.max_channel_key_epoch_for(conversation_id, peer, wallet, 1)?.is_some())
    }

    /// Whether a new direct message would get a slot, and then whether it would
    /// count as a stranger's. Takes nothing. A cap of 0 is off.
    pub fn dm_check_slot(
        &self,
        arrival: &DmArrival,
        total_cap: usize,
        stranger_cap: usize,
    ) -> Result<std::result::Result<bool, DmSlotRefusal>> {
        let recipient = arrival.recipient.as_bytes();
        if total_cap > 0 && self.dm_number(recipient)? >= total_cap as u64 {
            return Ok(Err(DmSlotRefusal::Full));
        }
        let held = !arrival.sender_registered
            && !self.dm_knows(arrival.conversation_id, arrival.recipient, arrival.sender)?;
        if held && stranger_cap > 0 && self.dm_number(&stranger_key(recipient))? >= stranger_cap as u64 {
            return Ok(Err(DmSlotRefusal::StrangerShare));
        }
        Ok(Ok(held))
    }

    /// Give a new direct message its slot, or say why not. A cap of 0 is off.
    pub fn dm_reserve_slot(
        &self,
        arrival: &DmArrival,
        total_cap: usize,
        stranger_cap: usize,
    ) -> Result<std::result::Result<(), DmSlotRefusal>> {
        let _lock = self.dm_inbox_lock();
        // The same message on two paths at once takes one slot.
        if self.exists_cf(COUNTS, &message_key(arrival.msg_id))? {
            return Ok(Ok(()));
        }
        let held = match self.dm_check_slot(arrival, total_cap, stranger_cap)? {
            Ok(held) => held,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let recipient = arrival.recipient.as_bytes();
        let mut keys = vec![recipient.to_vec()];
        if held {
            keys.push(stranger_key(recipient));
            keys.push(held_key(arrival.conversation_id, recipient));
        }
        let mut batch = WriteBatch::default();
        for key in keys {
            let next = self.dm_number(&key)? + 1;
            self.dm_set_number(&mut batch, key, next)?;
        }
        let record = Record {
            held,
            conversation_id: *arrival.conversation_id,
            recipient: arrival.recipient.to_owned(),
            sender: arrival.sender.to_owned(),
        };
        batch.put_cf(&self.cf_handle(COUNTS)?, message_key(arrival.msg_id), record.encode());
        self.write_batch(batch)?;
        Ok(Ok(()))
    }

    /// Free the slot of a message that is gone. A message counted before
    /// 0.168.0 has no record; `recipient_of` then finds out whose it was.
    pub fn dm_release_slot(&self, msg_id: &[u8], recipient_of: impl FnOnce() -> Option<String>) -> Result<()> {
        let _lock = self.dm_inbox_lock();
        let mut batch = WriteBatch::default();
        let recipient = match self.dm_record(msg_id)? {
            Some(record) => {
                batch.delete_cf(&self.cf_handle(COUNTS)?, message_key(msg_id));
                let key = held_key(&record.conversation_id, record.recipient.as_bytes());
                let of_conversation = self.dm_number(&key)?;
                if record.held && of_conversation > 0 {
                    let strangers = stranger_key(record.recipient.as_bytes());
                    let left = self.dm_number(&strangers)?.saturating_sub(1);
                    self.dm_set_number(&mut batch, strangers, left)?;
                    self.dm_set_number(&mut batch, key, of_conversation - 1)?;
                }
                record.recipient.into_bytes()
            }
            None => match recipient_of() {
                Some(recipient) => recipient.into_bytes(),
                None => return Ok(()),
            },
        };
        let total = self.dm_number(&recipient)?.saturating_sub(1);
        self.dm_set_number(&mut batch, recipient, total)?;
        self.write_batch(batch)
    }

    /// `wallet` now knows the other side of this conversation: the messages it
    /// holds there are no longer a stranger's. Call after the key is stored, and
    /// only if it was.
    pub fn dm_note_answered(&self, conversation_id: &[u8; 32], wallet: &str) -> Result<()> {
        let _lock = self.dm_inbox_lock();
        let key = held_key(conversation_id, wallet.as_bytes());
        let of_conversation = self.dm_number(&key)?;
        if of_conversation == 0 {
            return Ok(());
        }
        let strangers = stranger_key(wallet.as_bytes());
        let left = self.dm_number(&strangers)?.saturating_sub(of_conversation);
        let mut batch = WriteBatch::default();
        self.dm_set_number(&mut batch, strangers, left)?;
        self.dm_set_number(&mut batch, key, 0)?;
        self.write_batch(batch)
    }

    /// `wallet` has signed an invitation of `peer` to a private channel: `peer`
    /// is no stranger to it. Never the other way round, or a flooder could make
    /// itself known by inviting its target.
    pub fn dm_note_invited(&self, wallet: &str, peer: &str) -> Result<()> {
        let conversation_id = crate::crypto::compute_conversation_id(wallet, peer);
        self.put_cf(COUNTS, &invited_key(&conversation_id, wallet), &[])?;
        self.dm_note_answered(&conversation_id, wallet)
    }

    /// Rebuild all counters from the stored messages and keys. Runs at every
    /// start, so a crash between two writes, or a while on an older node, which
    /// knows only the totals, never leaves slots taken for good. With more than
    /// `max_rows` messages, or after a read error, the stored counters are
    /// kept. Returns whether it ran.
    pub fn dm_recount(&self, max_rows: usize) -> Result<bool> {
        let _lock = self.dm_inbox_lock();
        let mut numbers: HashMap<Vec<u8>, u64> = HashMap::new();
        let mut records: HashSet<Vec<u8>> = HashSet::new();
        // By held key: whether the recipient knows the sender by now.
        let mut known: HashMap<Vec<u8>, bool> = HashMap::new();
        let mut rows_read = 0;
        let complete = self.dm_each_row(cf::DM_MESSAGES, &[], None, |key, _| {
            rows_read += 1;
            if rows_read > max_rows {
                return Ok(false);
            }
            // conversation_id(32) ++ timestamp(8) ++ msg_id(32)
            let Some(msg_id) = key.get(40..72) else { return Ok(true) };
            let recipient = match self.dm_record(msg_id)? {
                Some(record) => {
                    records.insert(message_key(msg_id));
                    if record.held {
                        let key = held_key(&record.conversation_id, record.recipient.as_bytes());
                        let knows = match known.get(&key) {
                            Some(knows) => *knows,
                            None => {
                                let knows =
                                    self.dm_knows(&record.conversation_id, &record.recipient, &record.sender)?;
                                known.insert(key.clone(), knows);
                                knows
                            }
                        };
                        if !knows {
                            *numbers.entry(key).or_default() += 1;
                            *numbers.entry(stranger_key(record.recipient.as_bytes())).or_default() += 1;
                        }
                    }
                    record.recipient
                }
                None => match self.dm_stored_recipient(msg_id)? {
                    Some(recipient) => recipient,
                    None => return Ok(true),
                },
            };
            *numbers.entry(recipient.into_bytes()).or_default() += 1;
            Ok(true)
        })?;
        if !complete {
            return Ok(false);
        }
        // One batch, and only what differs. The invitations (`0 I`) are no
        // counters: skipped without reading them.
        let cf = self.cf_handle(COUNTS)?;
        let mut batch = WriteBatch::default();
        for (from, until) in [(&b""[..], Some(&b"\0I"[..])), (&b"\0J"[..], None)] {
            self.dm_each_row(COUNTS, from, until, |key, value| {
                if key.starts_with(b"\0M") {
                    if !records.contains(key) {
                        batch.delete_cf(&cf, key);
                    }
                } else {
                    match numbers.remove(key) {
                        Some(number) if number.to_be_bytes() == value => {}
                        Some(number) => batch.put_cf(&cf, key, number.to_be_bytes()),
                        None => batch.delete_cf(&cf, key),
                    }
                }
                Ok(true)
            })?;
        }
        for (key, number) in numbers {
            batch.put_cf(&cf, key, number.to_be_bytes());
        }
        self.write_batch(batch)?;
        Ok(true)
    }

    /// Visit the rows from `from` up to (not including) `until`, as long as
    /// `visit` returns true. Returns whether it got to the end. A read error is
    /// an error here, never the end of the table.
    fn dm_each_row(
        &self,
        cf_name: &str,
        from: &[u8],
        until: Option<&[u8]>,
        mut visit: impl FnMut(&[u8], &[u8]) -> Result<bool>,
    ) -> Result<bool> {
        let mut iter = self.raw_iter_cf(cf_name)?;
        iter.seek(from);
        while let Some((key, value)) = iter.item() {
            if until.is_some_and(|until| key >= until) {
                return Ok(true);
            }
            if !visit(key, value)? {
                return Ok(false);
            }
            iter.next();
        }
        iter.status()?;
        Ok(true)
    }

    /// Whom a stored direct message is for, from the message itself.
    pub fn dm_stored_recipient(&self, msg_id: &[u8]) -> Result<Option<String>> {
        Ok(self
            .get_cf(cf::MESSAGES, msg_id)?
            .and_then(|raw| rmp_serde::from_slice::<Envelope>(&raw).ok())
            .and_then(|envelope| rmp_serde::from_slice::<DirectMessagePayload>(&envelope.payload).ok())
            .map(|payload| payload.recipient))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::schema::encode_dm_msg_key;
    use tempfile::TempDir;

    const VICTIM: &str = "klv1victim";

    fn open() -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        (Storage::open(dir.path()).unwrap(), dir)
    }

    /// One conversation per sender: its ID is the sender's number.
    fn arrive(s: &Storage, id: u8, sender: u8, registered: bool) -> std::result::Result<(), DmSlotRefusal> {
        let arrival = DmArrival {
            msg_id: &[id; 32],
            conversation_id: &[sender; 32],
            sender: &format!("klv1s{sender}"),
            recipient: VICTIM,
            sender_registered: registered,
        };
        let res = s.dm_reserve_slot(&arrival, 5, 2).unwrap();
        if res.is_ok() {
            s.put_cf(cf::DM_MESSAGES, &encode_dm_msg_key(&[sender; 32], 1, &[id; 32]), &[]).unwrap();
        }
        res
    }

    fn answer(s: &Storage, sender: u8) {
        // As on another node of the victim: only the copy for its own device.
        s.put_channel_key_envelope_fww(&[sender; 32], VICTIM, VICTIM, &"aa".repeat(32), 1, b"k", 10).unwrap();
        s.dm_note_answered(&[sender; 32], VICTIM).unwrap();
    }

    fn reap(s: &Storage, id: u8, sender: u8) {
        s.delete_cf(cf::DM_MESSAGES, &encode_dm_msg_key(&[sender; 32], 1, &[id; 32])).unwrap();
        s.dm_release_slot(&[id; 32], || None).unwrap();
    }

    fn counts(s: &Storage) -> (u64, u64) {
        (s.get_dm_recipient_count(VICTIM.as_bytes()).unwrap(), s.dm_stranger_count(VICTIM).unwrap())
    }

    #[test]
    fn strangers_cannot_crowd_out_contacts() {
        let (s, _dir) = open();
        answer(&s, 9);
        assert_eq!(arrive(&s, 1, 1, false), Ok(()));
        assert_eq!(arrive(&s, 2, 2, false), Ok(()));
        assert_eq!(arrive(&s, 3, 3, false), Err(DmSlotRefusal::StrangerShare));
        assert_eq!(arrive(&s, 4, 9, false), Ok(()));
        assert_eq!(arrive(&s, 5, 4, true), Ok(()), "registered");
        assert_eq!(arrive(&s, 6, 9, false), Ok(()));
        assert_eq!(arrive(&s, 7, 9, false), Err(DmSlotRefusal::Full));
        assert_eq!(counts(&s), (5, 2));
    }

    #[test]
    fn an_answer_takes_the_conversation_out_of_the_share() {
        let (s, _dir) = open();
        arrive(&s, 1, 1, false).unwrap();
        arrive(&s, 1, 1, false).unwrap();
        arrive(&s, 2, 1, false).unwrap();
        assert_eq!(counts(&s), (2, 2), "one message, one slot");
        answer(&s, 1);
        assert_eq!(counts(&s), (2, 0));
        arrive(&s, 3, 2, false).unwrap();
        reap(&s, 1, 1);
        assert_eq!(counts(&s), (2, 1), "a released message is not the other stranger's");
        reap(&s, 3, 2);
        reap(&s, 3, 2);
        assert_eq!(counts(&s), (1, 0), "freed once");
    }

    #[test]
    fn a_recount_repairs_what_an_older_node_left() {
        let (s, _dir) = open();
        arrive(&s, 1, 1, false).unwrap();
        arrive(&s, 2, 2, false).unwrap();
        arrive(&s, 3, 9, true).unwrap();
        assert!(s.dm_recount(100).unwrap());
        assert_eq!(counts(&s), (3, 2), "right counters stay");
        // An older node reaps a stranger's message: it knows only the total.
        s.delete_cf(cf::DM_MESSAGES, &encode_dm_msg_key(&[1; 32], 1, &[1; 32])).unwrap();
        s.decrement_dm_recipient_count(VICTIM.as_bytes()).unwrap();
        assert_eq!(counts(&s), (2, 2));
        assert!(!s.dm_recount(1).unwrap(), "too many rows");
        assert!(s.dm_recount(100).unwrap());
        assert_eq!(counts(&s), (2, 1));
        answer(&s, 2);
        assert!(s.dm_recount(100).unwrap());
        assert_eq!(counts(&s), (2, 0), "an answer survives the recount");
        // The node stopped, or was an older one, between the key and the note.
        arrive(&s, 4, 4, false).unwrap();
        s.put_channel_key_envelope_fww(&[4; 32], VICTIM, VICTIM, &"aa".repeat(32), 1, b"k", 10).unwrap();
        assert_eq!(counts(&s), (3, 1));
        assert!(s.dm_recount(100).unwrap());
        assert_eq!(counts(&s), (3, 0), "the recount makes up for a missed answer");
        reap(&s, 4, 4);
        s.dm_note_invited(VICTIM, "klv1guest").unwrap();
        assert!(s.dm_recount(100).unwrap());
        let guest = crate::crypto::compute_conversation_id(VICTIM, "klv1guest");
        assert!(s.dm_knows(&guest, VICTIM, "klv1guest").unwrap(), "so does an invitation");
        s.delete_cf(COUNTS, &invited_key(&guest, VICTIM)).unwrap();
        reap(&s, 2, 2);
        reap(&s, 3, 9);
        assert!(s.iter_cf_from(COUNTS, &[], &[], 10).unwrap().is_empty(), "nothing is left behind");
    }
}
