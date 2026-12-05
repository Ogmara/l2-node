//! Device encryption-key directory (protocol §2.4), l2-node 0.156.0.
//!
//! Five column families, all keyed `wallet ‖ 0xFF ‖ …`:
//!
//! - `DEVICE_ENC_KEYS` (`… ‖ enc_pub`): one row per bound key that is NOT
//!   explicitly revoked. Active (`revoked: false`) or superseded by a newer
//!   key of its device (`revoked: true, superseded: true`). Every row keeps
//!   its OWN binding — the classic last-write-wins winner by `(ts, claim_id)`
//!   — so superseding is recomputed (`recompute_device`), never destructive.
//!   `claim_id` = Keccak-256 of the binding's canonical claim string: the
//!   wallet signs exactly that string, so unlike the envelope `msg_id` (hex
//!   case, msgpack form) nobody but the wallet can mint a new one.
//! - `DEVICE_ENC_REVOKED` (`… ‖ enc_pub`): explicit revokes. Absorbing, never
//!   reaped, at most [`MAX_ENC_REVOKED_PER_WALLET`] per wallet.
//! - `DEVICE_ENC_RETIRED_KEM` (`… ‖ keccak256(kem_pub) ‖ enc_pub`): derived
//!   from the revoke records — the KEM keys a revoke retired (§2.4: revoking
//!   an `enc_pub` retires its KEM key wallet-wide).
//! - `DEVICE_ENC_REVOKED_BOUND` (`… ‖ device_id ‖ 0xFF ‖ enc_pub`): derived
//!   from the revoke records — each revoked key's legitimate binding order,
//!   by device, for the per-device supersede recompute.
//! - `DEVICE_ENC_CLAIMS` (`… ‖ claim_id`): the first envelope accepted per
//!   binding / revoke claim; a re-encoded copy of a recorded claim is a
//!   Duplicate at router Step 5a (`claim_envelope`); written by `apply_*` in
//!   the same batch as the directory change.
//!
//! **Convergence.** The stored state depends only on the SET of accepted
//! envelopes, never on their arrival order:
//! - a row's binding fields are the maximum `(ts, claim_id)` binding of its key;
//!   its KEM fields the maximum v2 binding (decision D6);
//! - `hist` keeps the [`HIST_CAP`] newest binding orders of a key (with their
//!   device) and `kem_seen` the [`HIST_CAP`] oldest KEM keys, so a revoke can
//!   always tell which bindings were legitimate (signed at or before it);
//! - a revoke record keeps the EARLIEST revoke time; its legitimate binding is
//!   the newest `hist` entry at or before that time; the KEM keys it retires
//!   are the `kem_seen` entries at or before it;
//! - for each device the ACTIVE key is the non-revoked key whose binding order
//!   is the device's maximum over all its keys, revoked keys' legitimate
//!   bindings included; every other key of the device is superseded.
//!
//! A binding signed after its key's revoke is refused at ingest (router Step
//! 5a) and ignored at apply, so it leaves nothing behind. Every operation runs
//! under the process-wide `Storage::enc_key_lock` and commits as ONE
//! `WriteBatch`.
//!
//! Residuals (documented in protocol §2.4): more than [`HIST_CAP`] bindings of
//! one key signed after its revoke and arriving before it, or more than
//! [`HIST_CAP`] distinct KEM keys bound to one `enc_pub` (clients MUST NOT),
//! can make nodes differ for that key; the per-wallet caps
//! ([`MAX_ENC_REVOKED_PER_WALLET`], [`MAX_ENC_ROWS_PER_WALLET`],
//! `MAX_ENC_KEYS_PER_WALLET`) are checked against local state, and an evicted
//! superseded row forgets its KEM history, so only a wallet exceeding them
//! can see nodes differ.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use anyhow::Result;
use serde_json::{json, Map, Value};

use crate::crypto;
use crate::storage::rocks::Storage;
use crate::storage::schema::{self, cf};

/// Explicit revoke records kept per wallet. A revoke that would create a
/// new record beyond it is refused (`enc_key_revocations_full`). Honest
/// wallets revoke a handful of keys in their lifetime; the cap bounds the
/// scans `recompute_device` and the record count of a wallet spamming
/// revokes (10/hour by the DeviceEnc rate limit).
pub const MAX_ENC_REVOKED_PER_WALLET: usize = 1024;
/// Rows a wallet may hold in `DEVICE_ENC_KEYS` (active + superseded). A new
/// key beyond it evicts the wallet's lowest-order SUPERSEDED rows, so the
/// kept set is the newest rows by binding order whatever the arrival order
/// (security audit round 1, finding 3: every directory operation scans the
/// wallet's rows, and sync paths bypass the rate limit). Below the 256 rows
/// `GET /users/{addr}/enc-keys` reads.
pub const MAX_ENC_ROWS_PER_WALLET: usize = 128;
/// Stored rows read by a wallet scan: the cap, the row being added, and one
/// more so eviction sees a wallet that is over the cap.
const ENC_ROW_SCAN_CAP: usize = MAX_ENC_ROWS_PER_WALLET + 2;
/// Entries kept in a row's / revoke record's `hist` and `kem_seen`.
pub const HIST_CAP: usize = 8;

/// `(ts, claim_id)` — the last-write-wins order (protocol §2.4).
pub type Order = (u64, [u8; 32]);

/// A verified `DeviceEncBinding` (wallet claim checked at Step 4b).
pub struct Binding<'a> {
    /// Lowercase hex.
    pub enc_pub: &'a str,
    /// Lowercase hex (may be empty: never superseded).
    pub device_id: &'a str,
    pub ts: u64,
    /// Keccak-256 of the canonical claim string (`router::enc_bind_claim_id`).
    pub claim_id: [u8; 32],
    /// The envelope's `msg_id`, recorded as the claim's first envelope.
    pub msg_id: [u8; 32],
    /// The wallet's signature over the binding claim (envelope signature).
    pub signature: &'a [u8],
    /// `(kem_alg, kem_pub lowercase hex)` of a v2 binding.
    pub kem: Option<(u8, &'a str)>,
}

/// What `apply_binding` did.
#[derive(Debug, PartialEq, Eq)]
pub enum BindOutcome {
    /// The key's row was written (active or superseded, per its device).
    Applied,
    /// The key is explicitly revoked; the binding (signed at or before the
    /// revoke) only updated the revoke record's history.
    Revoked,
    /// Signed after the key's revoke, or over the per-wallet active cap.
    Ignored,
}

/// Keccak-256 of a hex `kem_pub`'s decoded bytes (what a v2 claim signs).
pub fn kem_hash(kem_pub_hex: &str) -> Option<[u8; 32]> {
    hex::decode(kem_pub_hex).ok().map(|b| crypto::keccak256(&b))
}

fn wallet_prefix(wallet: &str) -> Vec<u8> {
    let mut p = wallet.as_bytes().to_vec();
    p.push(0xFF);
    p
}

fn id32(v: Option<&Value>) -> [u8; 32] {
    v.and_then(|v| v.as_str())
        .and_then(|h| hex::decode(h).ok())
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .unwrap_or([0u8; 32])
}

/// A pre-0.156 supersede tombstone: no `claim_id` (its own binding was never
/// recorded) and its `ts` is the SUCCESSOR's time, not its own binding's.
fn is_legacy_superseded(rec: &Map<String, Value>) -> bool {
    rec.get("claim_id").is_none() && (rec.get("superseded").is_some() || rec.get("superseded_by").is_some())
}

/// A row's own binding order (`ts`, `claim_id`). A pre-0.156 ACTIVE row
/// without `claim_id` sorts as zeros within its timestamp until its binding
/// is re-applied. A pre-0.156 supersede tombstone has NO order (auditor
/// round 2, W1: its borrowed `ts` equals its successor's, so it would tie
/// with it): it never wins a device and stays superseded until its own
/// binding is re-applied.
fn row_order(rec: &Map<String, Value>) -> Option<Order> {
    if is_legacy_superseded(rec) {
        return None;
    }
    Some((rec.get("ts")?.as_u64()?, id32(rec.get("claim_id"))))
}

fn kem_order(rec: &Map<String, Value>) -> Option<Order> {
    rec.get("kem_pub")?;
    Some((rec.get("kem_ts")?.as_u64()?, id32(rec.get("kem_claim_id"))))
}

/// `hist` entry: a binding's order and its device.
type HistEntry = (Order, String);

fn read_hist(rec: &Map<String, Value>) -> Vec<HistEntry> {
    rec.get("hist")
        .and_then(|h| h.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|e| {
                    let e = e.as_array()?;
                    let ts = e.first()?.as_u64()?;
                    let id = id32(e.get(1));
                    let dev = e.get(2)?.as_str()?.to_string();
                    Some(((ts, id), dev))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Union, dedup by order, keep the `HIST_CAP` NEWEST (a function of the set).
///
/// A zero-id entry (a pre-0.156 binding recorded without its claim) is
/// dropped once the same `(ts, device)` binding is known with its real id.
fn merge_hist(mut a: Vec<HistEntry>, b: impl IntoIterator<Item = HistEntry>) -> Vec<HistEntry> {
    a.extend(b);
    let real: std::collections::HashSet<(u64, String)> =
        a.iter().filter(|((_, id), _)| *id != [0u8; 32]).map(|((ts, _), d)| (*ts, d.clone())).collect();
    a.retain(|((ts, id), d)| *id != [0u8; 32] || !real.contains(&(*ts, d.clone())));
    a.sort_by(|x, y| y.0.cmp(&x.0).then_with(|| x.1.cmp(&y.1)));
    a.dedup_by(|x, y| x.0 == y.0);
    a.truncate(HIST_CAP);
    a
}

fn write_hist(rec: &mut Map<String, Value>, hist: &[HistEntry]) {
    let arr: Vec<Value> = hist.iter().map(|((ts, id), dev)| json!([ts, hex::encode(id), dev])).collect();
    rec.insert("hist".into(), Value::Array(arr));
}

/// `kem_seen` entry: `(kem_ts, keccak256(kem_pub))`.
type SeenEntry = (u64, [u8; 32]);

fn read_seen(rec: &Map<String, Value>) -> Vec<SeenEntry> {
    rec.get("kem_seen")
        .and_then(|h| h.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|e| {
                    let e = e.as_array()?;
                    Some((e.first()?.as_u64()?, id32(e.get(1))))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Union, dedup by hash keeping its earliest time, keep the `HIST_CAP`
/// OLDEST — a KEM key bound before a revoke always outranks one bound after.
fn merge_seen(mut a: Vec<SeenEntry>, b: impl IntoIterator<Item = SeenEntry>) -> Vec<SeenEntry> {
    a.extend(b);
    a.sort();
    let mut seen = std::collections::HashSet::new();
    a.retain(|e| seen.insert(e.1));
    a.truncate(HIST_CAP);
    a
}

fn write_seen(rec: &mut Map<String, Value>, seen: &[SeenEntry]) {
    let arr: Vec<Value> = seen.iter().map(|(ts, h)| json!([ts, hex::encode(h)])).collect();
    rec.insert("kem_seen".into(), Value::Array(arr));
}

/// `Some(revoked_at)` when a `DEVICE_ENC_KEYS` row is a PRE-0.156 explicit
/// revoke (before 0.156.0 explicit revokes lived in this CF). The revoke arm
/// was then the only writer of a revoked row WITHOUT a `superseded` /
/// `superseded_by` marker. The startup rebuild moves such rows to
/// `DEVICE_ENC_REVOKED`; until then they still count as revoked.
pub fn legacy_revoked_at(rec: &Map<String, Value>) -> Option<u64> {
    if !rec.get("revoked").and_then(|b| b.as_bool()).unwrap_or(false) {
        return None;
    }
    if rec.get("superseded").is_some() || rec.get("superseded_by").is_some() {
        return None;
    }
    rec.get("revoked_at").or_else(|| rec.get("ts")).and_then(|t| t.as_u64())
}

// ---------------------------------------------------------------------------
// Overlay: reads see this operation's pending writes; commit = one WriteBatch.
// ---------------------------------------------------------------------------

/// A parsed `DEVICE_ENC_KEYS` row, shared between reads of one operation.
type Row = Rc<Map<String, Value>>;
/// A wallet's parsed `DEVICE_ENC_KEYS` rows, keyed by row key.
type ParsedRows = BTreeMap<Vec<u8>, Row>;

struct Overlay<'s> {
    storage: &'s Storage,
    pending: BTreeMap<(&'static str, Vec<u8>), Option<Vec<u8>>>,
    /// The STORED rows of one wallet, read and parsed once per operation
    /// (security audit round 2, W2: an apply scanned and parsed up to 129
    /// rows three or four times — ~5 ms per binding for a heavy wallet).
    rows: RefCell<Option<(Vec<u8>, Rc<ParsedRows>)>>,
}

fn parse_obj(v: &[u8]) -> Option<Map<String, Value>> {
    match serde_json::from_slice::<Value>(v) {
        Ok(Value::Object(m)) => Some(m),
        _ => None,
    }
}

impl<'s> Overlay<'s> {
    fn new(storage: &'s Storage) -> Self {
        Self { storage, pending: BTreeMap::new(), rows: RefCell::new(None) }
    }

    /// The wallet's `DEVICE_ENC_KEYS` rows (at most `ENC_ROW_SCAN_CAP` stored
    /// rows, undecodable ones skipped) with this operation's pending writes
    /// applied. Storage is read and parsed once per operation.
    fn wallet_rows(&self, wallet: &str) -> Result<Vec<(Vec<u8>, Row)>> {
        let prefix = wallet_prefix(wallet);
        let base = {
            let mut cache = self.rows.borrow_mut();
            match cache.as_ref() {
                Some((p, rows)) if *p == prefix => rows.clone(),
                _ => {
                    let rows: ParsedRows = self
                        .storage
                        .prefix_iter_cf(cf::DEVICE_ENC_KEYS, &prefix, ENC_ROW_SCAN_CAP)?
                        .into_iter()
                        .filter_map(|(k, v)| parse_obj(&v).map(|m| (k, Rc::new(m))))
                        .collect();
                    let rows = Rc::new(rows);
                    *cache = Some((prefix.clone(), rows.clone()));
                    rows
                }
            }
        };
        let mut rows = (*base).clone();
        for ((c, k), v) in &self.pending {
            if *c == cf::DEVICE_ENC_KEYS && k.starts_with(&prefix) {
                match v.as_deref().and_then(parse_obj) {
                    Some(m) => rows.insert(k.clone(), Rc::new(m)),
                    None => rows.remove(k),
                };
            }
        }
        Ok(rows.into_iter().collect())
    }

    fn get(&self, cf_name: &'static str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        match self.pending.get(&(cf_name, key.to_vec())) {
            Some(v) => Ok(v.clone()),
            None => self.storage.get_cf(cf_name, key),
        }
    }

    fn get_obj(&self, cf_name: &'static str, key: &[u8]) -> Result<Option<Map<String, Value>>> {
        Ok(self.get(cf_name, key)?.and_then(|v| parse_obj(&v)))
    }

    fn put(&mut self, cf_name: &'static str, key: &[u8], value: Vec<u8>) {
        self.pending.insert((cf_name, key.to_vec()), Some(value));
    }

    fn put_obj(&mut self, cf_name: &'static str, key: &[u8], rec: &Map<String, Value>) {
        self.put(cf_name, key, Value::Object(rec.clone()).to_string().into_bytes());
    }

    fn delete(&mut self, cf_name: &'static str, key: &[u8]) {
        self.pending.insert((cf_name, key.to_vec()), None);
    }

    /// Prefix scan (at most `limit` stored rows) with pending writes applied.
    fn scan(&self, cf_name: &'static str, prefix: &[u8], limit: usize) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut rows: BTreeMap<Vec<u8>, Vec<u8>> = self.storage.prefix_iter_cf(cf_name, prefix, limit)?.into_iter().collect();
        for ((c, k), v) in &self.pending {
            if *c == cf_name && k.starts_with(prefix) {
                match v {
                    Some(v) => rows.insert(k.clone(), v.clone()),
                    None => rows.remove(k),
                };
            }
        }
        Ok(rows.into_iter().collect())
    }

    fn commit(self) -> Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let mut batch = rocksdb::WriteBatch::default();
        for ((c, k), v) in &self.pending {
            let handle = self.storage.cf_handle(c)?;
            match v {
                Some(v) => batch.put_cf(&handle, k, v),
                None => batch.delete_cf(&handle, k),
            }
        }
        self.storage.write_batch(batch)
    }
}

// ---------------------------------------------------------------------------
// Revoke records and the retired-KEM index
// ---------------------------------------------------------------------------

fn revoked_obj(ov: &Overlay<'_>, key: &[u8]) -> Result<Option<Map<String, Value>>> {
    if let Some(r) = ov.get_obj(cf::DEVICE_ENC_REVOKED, key)? {
        return Ok(Some(r));
    }
    // A pre-0.156 explicit revoke still in DEVICE_ENC_KEYS.
    Ok(ov.get_obj(cf::DEVICE_ENC_KEYS, key)?.and_then(|r| {
        let at = legacy_revoked_at(&r)?;
        let mut m = Map::new();
        m.insert("enc_pub".into(), r.get("enc_pub").cloned().unwrap_or(Value::Null));
        m.insert("revoked_at".into(), json!(at));
        if let (Some(dev), Some(bt)) = (r.get("device_id").and_then(|d| d.as_str()), r.get("bound_ts").and_then(|t| t.as_u64())) {
            write_hist(&mut m, &[((bt, [0u8; 32]), dev.to_string())]);
        }
        Some(m)
    }))
}

fn record_revoked_at(rec: &Map<String, Value>) -> Option<u64> {
    rec.get("revoked_at").and_then(|t| t.as_u64())
}

/// The legitimate binding of a revoked key: its newest binding signed at or
/// before the revoke.
fn legit_bound(rec: &Map<String, Value>) -> Option<HistEntry> {
    let at = record_revoked_at(rec)?;
    read_hist(rec).into_iter().filter(|((ts, _), _)| *ts <= at).max_by(|a, b| a.0.cmp(&b.0))
}

/// The KEM keys a revoke record retires: those bound at or before it.
fn retired_by(rec: &Map<String, Value>) -> Vec<[u8; 32]> {
    let Some(at) = record_revoked_at(rec) else { return Vec::new() };
    read_seen(rec).into_iter().filter(|(ts, _)| *ts <= at).map(|(_, h)| h).collect()
}

fn retired_key(wallet: &str, hash: &[u8; 32], enc_pub: &str) -> Vec<u8> {
    let mut k = wallet_prefix(wallet);
    k.extend_from_slice(hash);
    k.extend_from_slice(enc_pub.as_bytes());
    k
}

fn bound_key(wallet: &str, device_id: &str, enc_pub: &str) -> Vec<u8> {
    let mut k = wallet_prefix(wallet);
    k.extend_from_slice(device_id.as_bytes());
    k.push(0xFF);
    k.extend_from_slice(enc_pub.as_bytes());
    k
}

/// Write a revoke record and keep the derived indexes (retired KEM keys,
/// legitimate binding by device) in step with it.
fn write_revoked(ov: &mut Overlay<'_>, wallet: &str, enc_pub: &str, old: Option<&Map<String, Value>>, new: &Map<String, Value>) {
    let key = schema::encode_device_enc_key(wallet, enc_pub);
    let old_bound = old.and_then(legit_bound);
    let new_bound = legit_bound(new);
    if let Some((_, d)) = &old_bound {
        if new_bound.as_ref().is_none_or(|(_, nd)| nd != d) && !d.is_empty() {
            ov.delete(cf::DEVICE_ENC_REVOKED_BOUND, &bound_key(wallet, d, enc_pub));
        }
    }
    if let Some(((ts, id), d)) = &new_bound {
        if !d.is_empty() {
            let mut v = ts.to_be_bytes().to_vec();
            v.extend_from_slice(id);
            ov.put(cf::DEVICE_ENC_REVOKED_BOUND, &bound_key(wallet, d, enc_pub), v);
        }
    }
    let before = old.map(retired_by).unwrap_or_default();
    let after = retired_by(new);
    let at = record_revoked_at(new).unwrap_or(u64::MAX);
    for h in &before {
        if !after.contains(h) {
            ov.delete(cf::DEVICE_ENC_RETIRED_KEM, &retired_key(wallet, h, enc_pub));
        }
    }
    for h in &after {
        ov.put(cf::DEVICE_ENC_RETIRED_KEM, &retired_key(wallet, h, enc_pub), at.to_be_bytes().to_vec());
    }
    ov.put_obj(cf::DEVICE_ENC_REVOKED, &key, new);
}

/// `Some(revoked_at)` when `(wallet, enc_pub)` is explicitly revoked.
pub fn revoked_at(storage: &Storage, wallet: &str, enc_pub: &str) -> Result<Option<u64>> {
    let ov = Overlay::new(storage);
    let key = schema::encode_device_enc_key(wallet, &enc_pub.to_ascii_lowercase());
    Ok(revoked_obj(&ov, &key)?.as_ref().and_then(record_revoked_at))
}

/// The earliest revoke that retired the KEM key with this hash, if any.
pub fn kem_retired_at(storage: &Storage, wallet: &str, hash: &[u8; 32]) -> Result<Option<u64>> {
    let mut prefix = wallet_prefix(wallet);
    prefix.extend_from_slice(hash);
    Ok(storage
        .prefix_iter_cf(cf::DEVICE_ENC_RETIRED_KEM, &prefix, MAX_ENC_REVOKED_PER_WALLET)?
        .into_iter()
        .filter_map(|(_, v)| <[u8; 8]>::try_from(v.as_slice()).ok().map(u64::from_be_bytes))
        .min())
}

fn claim_key(wallet: &str, claim_id: &[u8; 32]) -> Vec<u8> {
    let mut k = wallet_prefix(wallet);
    k.extend_from_slice(claim_id);
    k
}

/// The `msg_id` of the first envelope accepted for this binding / revoke
/// claim (`DEVICE_ENC_CLAIMS`), if any.
pub fn claim_envelope(storage: &Storage, wallet: &str, claim_id: &[u8; 32]) -> Result<Option<[u8; 32]>> {
    Ok(storage
        .get_cf(cf::DEVICE_ENC_CLAIMS, &claim_key(wallet, claim_id))?
        .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok()))
}

/// Record `msg_id` as the envelope of this claim unless one already is
/// (first write wins), in the operation's batch: the claim row commits
/// atomically with the directory change (Auditor round 2, N-a). The router
/// stores the envelope (Step 8) before this apply (Step 8b); a crash between
/// the two leaves the envelope stored but neither applied nor recorded,
/// which heals when the client re-publishes its unlisted key.
fn put_claim(ov: &mut Overlay<'_>, wallet: &str, claim_id: &[u8; 32], msg_id: &[u8; 32]) -> Result<()> {
    let key = claim_key(wallet, claim_id);
    if ov.get(cf::DEVICE_ENC_CLAIMS, &key)?.is_none() {
        ov.put(cf::DEVICE_ENC_CLAIMS, &key, msg_id.to_vec());
    }
    Ok(())
}

/// `true` when the wallet already holds `MAX_ENC_REVOKED_PER_WALLET` revoke
/// records (a revoke creating a new one is then refused).
pub fn revoked_full(storage: &Storage, wallet: &str) -> Result<bool> {
    Ok(storage.prefix_iter_cf(cf::DEVICE_ENC_REVOKED, &wallet_prefix(wallet), MAX_ENC_REVOKED_PER_WALLET)?.len()
        >= MAX_ENC_REVOKED_PER_WALLET)
}

// ---------------------------------------------------------------------------
// Supersede: one active key per device, recomputed from the stored state
// ---------------------------------------------------------------------------

/// Recompute which key of `device_id` is active (protocol §2.4: one active
/// `enc_pub` per `(wallet, device_id)`): the non-revoked key whose binding
/// order is the device's maximum, revoked keys' legitimate bindings included.
/// An empty `device_id` is never superseded.
fn recompute_device(ov: &mut Overlay<'_>, wallet: &str, device_id: &str) -> Result<()> {
    if device_id.is_empty() {
        return Ok(());
    }
    let prefix = wallet_prefix(wallet);
    let mut rows: Vec<(Vec<u8>, Row, Order)> = Vec::new();
    for (k, r) in ov.wallet_rows(wallet)? {
        if legacy_revoked_at(&r).is_some() {
            continue;
        }
        if r.get("device_id").and_then(|d| d.as_str()) != Some(device_id) {
            continue;
        }
        let Some(o) = row_order(&r) else { continue };
        rows.push((k, r, o));
    }
    // The winner is the maximum `(order, enc_pub)`: unique even if two keys
    // share an order (auditor round 2, W1: two equal orders made BOTH rows
    // active).
    let enc_of = |r: &Map<String, Value>| r.get("enc_pub").and_then(|e| e.as_str()).unwrap_or_default().to_string();
    let mut max: Option<(Order, String)> = rows.iter().map(|(_, r, o)| (*o, enc_of(r))).max();
    let mut dev_prefix = prefix.clone();
    dev_prefix.extend_from_slice(device_id.as_bytes());
    dev_prefix.push(0xFF);
    for (k, v) in ov.scan(cf::DEVICE_ENC_REVOKED_BOUND, &dev_prefix, MAX_ENC_REVOKED_PER_WALLET)? {
        if v.len() != 40 {
            continue;
        }
        let ts = u64::from_be_bytes(v[..8].try_into().unwrap_or_default());
        let id = <[u8; 32]>::try_from(&v[8..]).unwrap_or([0u8; 32]);
        let cand = ((ts, id), String::from_utf8_lossy(&k[dev_prefix.len()..]).into_owned());
        if max.as_ref().is_none_or(|m| cand > *m) {
            max = Some(cand);
        }
    }
    let Some((max_order, winner)) = max else { return Ok(()) };
    for (k, r, o) in rows {
        let active = o == max_order && enc_of(&r) == winner;
        let is_active = !r.get("revoked").and_then(|b| b.as_bool()).unwrap_or(false);
        let target_by = (!active).then(|| winner.clone());
        let same_by = r.get("superseded_by").and_then(|s| s.as_str()) == target_by.as_deref();
        if active == is_active && (active || same_by) {
            continue;
        }
        let mut r = (*r).clone();
        if active {
            r.insert("revoked".into(), json!(false));
            r.remove("superseded");
            r.remove("superseded_by");
            r.remove("revoked_at");
        } else {
            r.insert("revoked".into(), json!(true));
            r.insert("superseded".into(), json!(true));
            r.insert("superseded_by".into(), json!(winner));
            // A pre-0.156 ACTIVE row (no `claim_id`, its `ts` its own) keeps
            // its order `(ts, 0)` once superseded; without the explicit zero
            // id it would read as a legacy tombstone and lose its order for
            // good (code audit round 2, W1: a later revoke of the superseding
            // key then left the device with no active key).
            r.entry("claim_id").or_insert_with(|| json!(hex::encode([0u8; 32])));
            r.insert("revoked_at".into(), json!(max_order.0));
        }
        ov.put_obj(cf::DEVICE_ENC_KEYS, &k, &r);
    }
    Ok(())
}

/// Keep the wallet at `MAX_ENC_ROWS_PER_WALLET` rows: evict its lowest-order
/// SUPERSEDED rows (never an active one). The kept set is the newest rows by
/// binding order, a function of the rows seen, not of their arrival order.
fn evict_superseded_over_cap(ov: &mut Overlay<'_>, wallet: &str) -> Result<()> {
    let rows = ov.wallet_rows(wallet)?;
    let Some(over) = rows.len().checked_sub(MAX_ENC_ROWS_PER_WALLET).filter(|n| *n > 0) else {
        return Ok(());
    };
    // Supersede rows only: a pre-0.156 explicit-revoke row (no supersede
    // marker) is never evicted — it is what keeps that key revoked. Rows
    // without KEM history go first: a later revoke of a row's `enc_pub`
    // still retires the KEM keys it remembers (security audit round 2, N4).
    let mut superseded: Vec<(bool, Order, Vec<u8>)> = rows
        .into_iter()
        .filter(|(_, r)| r.get("superseded").is_some() || r.get("superseded_by").is_some())
        .map(|(k, r)| (!read_seen(&r).is_empty(), row_order(&r).unwrap_or((0, [0u8; 32])), k))
        .collect();
    superseded.sort();
    for (_, _, k) in superseded.into_iter().take(over) {
        ov.delete(cf::DEVICE_ENC_KEYS, &k);
    }
    Ok(())
}

fn active_count_excluding_device(ov: &Overlay<'_>, wallet: &str, device_id: &str) -> Result<usize> {
    Ok(ov
        .wallet_rows(wallet)?
        .into_iter()
        .filter(|(_, r)| {
            !r.get("revoked").and_then(|b| b.as_bool()).unwrap_or(false)
                && (device_id.is_empty() || r.get("device_id").and_then(|d| d.as_str()) != Some(device_id))
        })
        .count())
}

// ---------------------------------------------------------------------------
// Apply
// ---------------------------------------------------------------------------

/// Apply a verified `DeviceEncBinding` of `wallet`. `active_cap` bounds the
/// wallet's active keys (`MAX_ENC_KEYS_PER_WALLET`; another device's key
/// never counts against the key replacing it).
pub fn apply_binding(storage: &Storage, wallet: &str, b: &Binding<'_>, active_cap: usize) -> Result<BindOutcome> {
    let mut ov = Overlay::new(storage);
    let key = schema::encode_device_enc_key(wallet, b.enc_pub);
    let order: Order = (b.ts, b.claim_id);
    let seen_entry = b.kem.and_then(|(_, kp)| kem_hash(kp)).map(|h| (b.ts, h));
    let hist_entry = (order, b.device_id.to_string());
    put_claim(&mut ov, wallet, &b.claim_id, &b.msg_id)?;

    if let Some(old) = revoked_obj(&ov, &key)? {
        let at = record_revoked_at(&old).unwrap_or(0);
        if b.ts > at {
            ov.commit()?;
            return Ok(BindOutcome::Ignored);
        }
        // Signed at or before the revoke: it still proves the device held
        // this key from `ts` on (its older keys are superseded), and its KEM
        // key is one the revoke retires.
        let mut new = old.clone();
        let prev_bound = legit_bound(&old).map(|(_, d)| d);
        write_hist(&mut new, &merge_hist(read_hist(&old), [hist_entry]));
        write_seen(&mut new, &merge_seen(read_seen(&old), seen_entry));
        new.insert("revoked_explicit".into(), json!(true));
        write_revoked(&mut ov, wallet, b.enc_pub, Some(&old), &new);
        // A legacy row moves to the revoke CF on first touch.
        if ov.get_obj(cf::DEVICE_ENC_KEYS, &key)?.is_some() {
            ov.delete(cf::DEVICE_ENC_KEYS, &key);
        }
        recompute_device(&mut ov, wallet, b.device_id)?;
        if let Some(d) = prev_bound.filter(|d| d != b.device_id) {
            recompute_device(&mut ov, wallet, &d)?;
        }
        ov.commit()?;
        return Ok(BindOutcome::Revoked);
    }

    let existing = ov.get_obj(cf::DEVICE_ENC_KEYS, &key)?;
    let mut rec = match existing.clone() {
        Some(r) => r,
        None => {
            if active_count_excluding_device(&ov, wallet, b.device_id)? >= active_cap {
                ov.commit()?;
                return Ok(BindOutcome::Ignored);
            }
            let mut m = Map::new();
            m.insert("enc_pub".into(), json!(b.enc_pub));
            m.insert("revoked".into(), json!(false));
            m
        }
    };
    let old_device = existing.as_ref().and_then(|r| r.get("device_id")).and_then(|d| d.as_str()).map(str::to_string);
    // Classic last-write-wins by (ts, claim_id).
    if existing.as_ref().and_then(row_order).is_none_or(|cur| order > cur) {
        rec.insert("device_id".into(), json!(b.device_id));
        rec.insert("created_at".into(), json!(b.ts));
        rec.insert("ts".into(), json!(b.ts));
        rec.insert("claim_id".into(), json!(hex::encode(b.claim_id)));
        // l2-node 0.142.0: the wallet's binding signature, served so clients
        // verify the key is wallet-bound without trusting this node.
        // `claim_version` says which claim string it signs (2 = v2, whose KEM
        // fields are then exactly this row's, D6).
        rec.insert(
            "wallet_signature".into(),
            json!(base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b.signature)),
        );
        rec.insert("claim_version".into(), json!(if b.kem.is_some() { 2 } else { 1 }));
    }
    // D6 KEM merge: the v2 binding with the highest (ts, claim_id); a v1
    // binding never clears it.
    if let Some((alg, kem_pub)) = b.kem {
        if kem_order(&rec).is_none_or(|cur| order > cur) {
            rec.insert("kem_alg".into(), json!(alg));
            rec.insert("kem_pub".into(), json!(kem_pub));
            rec.insert("kem_ts".into(), json!(b.ts));
            rec.insert("kem_claim_id".into(), json!(hex::encode(b.claim_id)));
            rec.insert(
                "kem_wallet_signature".into(),
                json!(base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b.signature)),
            );
            rec.insert("kem_device_id".into(), json!(b.device_id));
        }
    }
    let hist = merge_hist(read_hist(&rec), [hist_entry]);
    write_hist(&mut rec, &hist);
    let seen = merge_seen(read_seen(&rec), seen_entry);
    write_seen(&mut rec, &seen);
    ov.put_obj(cf::DEVICE_ENC_KEYS, &key, &rec);
    let device = rec.get("device_id").and_then(|d| d.as_str()).unwrap_or_default().to_string();
    if device.is_empty() {
        // Never superseded: always active (a legacy row may still carry
        // supersede markers; eviction must not see it as superseded).
        rec.insert("revoked".into(), json!(false));
        rec.remove("superseded");
        rec.remove("superseded_by");
        rec.remove("revoked_at");
        ov.put_obj(cf::DEVICE_ENC_KEYS, &key, &rec);
    }
    recompute_device(&mut ov, wallet, &device)?;
    if let Some(d) = old_device.filter(|d| *d != device) {
        recompute_device(&mut ov, wallet, &d)?;
    }
    if existing.is_none() {
        evict_superseded_over_cap(&mut ov, wallet)?;
    }
    ov.commit()?;
    Ok(BindOutcome::Applied)
}

/// Apply a verified `DeviceEncRevoke` of `(wallet, enc_pub)` at `ts`. The
/// revoke is ABSORBING: whatever its arrival order against the key's
/// bindings, the key ends revoked, its record keeps the EARLIEST revoke time,
/// and the device's active key is recomputed — which also undoes a supersede
/// caused by a binding signed after the revoke (it is no longer counted).
/// `claim_id` / `msg_id`: the revoke claim and its envelope (`put_claim`).
pub fn apply_revoke(storage: &Storage, wallet: &str, enc_pub: &str, ts: u64, claim_id: &[u8; 32], msg_id: &[u8; 32]) -> Result<()> {
    let mut ov = Overlay::new(storage);
    put_claim(&mut ov, wallet, claim_id, msg_id)?;
    let enc_pub = enc_pub.to_ascii_lowercase();
    let key = schema::encode_device_enc_key(wallet, &enc_pub);
    let old = revoked_obj(&ov, &key)?;
    let row = ov
        .get_obj(cf::DEVICE_ENC_KEYS, &key)?
        .filter(|r| legacy_revoked_at(r).is_none());
    let legacy_row = old.is_some() && ov.get_obj(cf::DEVICE_ENC_KEYS, &key)?.is_some() && row.is_none();
    let old_at = old.as_ref().and_then(record_revoked_at);
    if old_at.is_some_and(|at| ts >= at) && row.is_none() && !legacy_row {
        return ov.commit(); // already revoked at least as early; nothing to absorb
    }
    let at = old_at.map_or(ts, |a| a.min(ts));
    let mut new = old.clone().unwrap_or_default();
    new.insert("enc_pub".into(), json!(enc_pub));
    new.insert("revoked_at".into(), json!(at));
    new.insert("revoked_explicit".into(), json!(true));
    let mut hist = old.as_ref().map(read_hist).unwrap_or_default();
    let mut seen = old.as_ref().map(read_seen).unwrap_or_default();
    let mut devices: Vec<String> = Vec::new();
    if let Some(prev) = old.as_ref().and_then(legit_bound) {
        devices.push(prev.1);
    }
    if let Some(r) = &row {
        // The row's own binding counts as legitimate too: a pre-0.156 active
        // row has no `hist` yet (Auditor round 2, N-b: without it the revoke
        // recorded no legitimate binding and an older key of the device came
        // back).
        let own = row_order(r).zip(r.get("device_id").and_then(|d| d.as_str()).map(str::to_string));
        hist = merge_hist(hist, read_hist(r).into_iter().chain(own));
        seen = merge_seen(seen, read_seen(r));
        if let Some(d) = r.get("device_id").and_then(|d| d.as_str()) {
            devices.push(d.to_string());
        }
    }
    write_hist(&mut new, &hist);
    write_seen(&mut new, &seen);
    if let Some(b) = legit_bound(&new) {
        devices.push(b.1);
    }
    write_revoked(&mut ov, wallet, &enc_pub, old.as_ref(), &new);
    if row.is_some() || legacy_row {
        ov.delete(cf::DEVICE_ENC_KEYS, &key);
    }
    devices.sort();
    devices.dedup();
    for d in devices {
        recompute_device(&mut ov, wallet, &d)?;
    }
    ov.commit()
}

/// The legitimate binding of a revoked key (test support).
#[cfg(test)]
pub fn revoked_bound(storage: &Storage, wallet: &str, enc_pub: &str) -> Result<Option<(Order, String)>> {
    let key = schema::encode_device_enc_key(wallet, &enc_pub.to_ascii_lowercase());
    Ok(revoked_obj(&Overlay::new(storage), &key)?.as_ref().and_then(legit_bound))
}

/// Active keys of the wallet.
#[cfg(test)]
pub fn count_active(storage: &Storage, wallet: &str) -> Result<usize> {
    active_count_excluding_device(&Overlay::new(storage), wallet, "")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn store() -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        (Storage::open(dir.path()).unwrap(), dir)
    }

    fn bind<'a>(enc: &'a str, dev: &'a str, ts: u64, id: u8, kem: Option<&'a str>) -> Binding<'a> {
        Binding { enc_pub: enc, device_id: dev, ts, claim_id: [id; 32], msg_id: [id; 32], signature: &[7; 64], kem: kem.map(|k| (1, k)) }
    }

    fn row(s: &Storage, w: &str, enc: &str) -> Option<Value> {
        s.get_cf(cf::DEVICE_ENC_KEYS, &schema::encode_device_enc_key(w, enc)).unwrap().map(|v| serde_json::from_slice(&v).unwrap())
    }

    fn active(s: &Storage, w: &str, enc: &str) -> Option<bool> {
        row(s, w, enc).map(|r| r["revoked"] == json!(false))
    }

    const W: &str = "klv1wallet";

    #[test]
    fn newer_key_supersedes_the_device_older_key_and_other_devices_stay() {
        let (s, _d) = store();
        apply_binding(&s, W, &bind("aa", "dev1", 100, 1, None), 10).unwrap();
        apply_binding(&s, W, &bind("cc", "dev2", 100, 2, None), 10).unwrap();
        apply_binding(&s, W, &bind("bb", "dev1", 200, 3, None), 10).unwrap();
        assert_eq!(active(&s, W, "aa"), Some(false));
        assert_eq!(row(&s, W, "aa").unwrap()["superseded_by"], json!("bb"));
        assert_eq!(active(&s, W, "bb"), Some(true));
        assert_eq!(active(&s, W, "cc"), Some(true));
        // A stale replay of an older key loses on arrival.
        apply_binding(&s, W, &bind("zz", "dev1", 50, 4, None), 10).unwrap();
        assert_eq!(active(&s, W, "zz"), Some(false));
        assert_eq!(active(&s, W, "bb"), Some(true));
    }

    #[test]
    fn equal_timestamps_are_decided_by_claim_id() {
        let (s, _d) = store();
        apply_binding(&s, W, &bind("bb", "dev1", 100, 9, None), 10).unwrap();
        apply_binding(&s, W, &bind("aa", "dev1", 100, 1, None), 10).unwrap();
        assert_eq!(active(&s, W, "bb"), Some(true), "higher claim_id wins the tie");
        assert_eq!(active(&s, W, "aa"), Some(false));
    }

    #[test]
    fn empty_device_id_is_never_superseded() {
        let (s, _d) = store();
        apply_binding(&s, W, &bind("aa", "", 100, 1, None), 10).unwrap();
        apply_binding(&s, W, &bind("bb", "", 200, 2, None), 10).unwrap();
        assert_eq!((active(&s, W, "aa"), active(&s, W, "bb")), (Some(true), Some(true)));
    }

    #[test]
    fn active_cap_ignores_a_new_key_but_never_a_device_rotation() {
        let (s, _d) = store();
        apply_binding(&s, W, &bind("aa", "dev1", 100, 1, None), 1).unwrap();
        assert_eq!(apply_binding(&s, W, &bind("bb", "dev2", 200, 2, None), 1).unwrap(), BindOutcome::Ignored);
        assert_eq!(apply_binding(&s, W, &bind("cc", "dev1", 300, 3, None), 1).unwrap(), BindOutcome::Applied);
        assert_eq!(active(&s, W, "cc"), Some(true));
        assert_eq!(count_active(&s, W).unwrap(), 1);
    }

    #[test]
    fn revoke_moves_the_row_and_indexes_its_retired_kem_key() {
        let (s, _d) = store();
        let kp = "ab".repeat(8);
        apply_binding(&s, W, &bind("aa", "dev1", 100, 1, Some(&kp)), 10).unwrap();
        apply_revoke(&s, W, "aa", 150, &[9; 32], &[9; 32]).unwrap();
        assert!(row(&s, W, "aa").is_none(), "an explicit revoke leaves DEVICE_ENC_KEYS");
        assert_eq!(revoked_at(&s, W, "aa").unwrap(), Some(150));
        assert_eq!(kem_retired_at(&s, W, &kem_hash(&kp).unwrap()).unwrap(), Some(150));
        // An earlier revoke lowers revoked_at and re-indexes.
        apply_revoke(&s, W, "aa", 120, &[9; 32], &[9; 32]).unwrap();
        assert_eq!(revoked_at(&s, W, "aa").unwrap(), Some(120));
        assert_eq!(kem_retired_at(&s, W, &kem_hash(&kp).unwrap()).unwrap(), Some(120));
        // A revoke earlier than the KEM binding un-retires it.
        apply_revoke(&s, W, "aa", 90, &[9; 32], &[9; 32]).unwrap();
        assert_eq!(kem_retired_at(&s, W, &kem_hash(&kp).unwrap()).unwrap(), None);
    }

    /// Security audit round 1, finding 3: a wallet keeps at most
    /// `MAX_ENC_ROWS_PER_WALLET` rows; the oldest superseded rows go first,
    /// whatever the arrival order, and the active key is never evicted.
    #[test]
    fn row_cap_keeps_superseded_rows_with_kem_history() {
        // Security audit round 2, N4: the oldest row carries a KEM key; past
        // the cap a newer row WITHOUT KEM history is evicted instead.
        let n = MAX_ENC_ROWS_PER_WALLET as u64 + 1;
        let keys: Vec<String> = (0..n).map(|i| format!("{i:064x}")).collect();
        let (s, _d) = store();
        let kem = "ab".repeat(4);
        for i in 0..n {
            let k = (i == 0).then_some(kem.as_str());
            apply_binding(&s, W, &bind(&keys[i as usize], "dev1", 1000 + i, i as u8, k), 10).unwrap();
        }
        assert!(row(&s, W, &keys[0]).is_some(), "the row with KEM history is kept");
        assert!(row(&s, W, &keys[1]).is_none(), "the oldest row without it is evicted");
    }

    #[test]
    fn row_cap_evicts_the_oldest_superseded_rows_in_any_order() {
        let n = MAX_ENC_ROWS_PER_WALLET as u64 + 5;
        let keys: Vec<String> = (0..n).map(|i| format!("{i:064x}")).collect();
        let mut kept: Option<Vec<String>> = None;
        for reverse in [false, true] {
            let (s, _d) = store();
            let order: Vec<u64> = if reverse { (0..n).rev().collect() } else { (0..n).collect() };
            for i in order {
                apply_binding(&s, W, &bind(&keys[i as usize], "dev1", 1000 + i, i as u8, None), 10).unwrap();
            }
            let rows: Vec<String> = s
                .prefix_iter_cf(cf::DEVICE_ENC_KEYS, &wallet_prefix(W), 1000)
                .unwrap()
                .into_iter()
                .map(|(k, _)| String::from_utf8_lossy(&k[wallet_prefix(W).len()..]).into_owned())
                .collect();
            assert_eq!(rows.len(), MAX_ENC_ROWS_PER_WALLET);
            assert_eq!(active(&s, W, &keys[n as usize - 1]), Some(true), "the newest key is active");
            assert!(row(&s, W, &keys[0]).is_none(), "the oldest superseded row was evicted");
            match &kept {
                None => kept = Some(rows),
                Some(k) => assert_eq!(k, &rows, "same kept set in both orders"),
            }
        }
    }

    /// The per-device recompute reads revoked keys' legitimate bindings from
    /// the device index: a revoked newest key keeps its device's older key
    /// superseded, and moving the revoke earlier than that binding frees it.
    #[test]
    fn revoked_bound_index_follows_the_revoke_time() {
        let (s, _d) = store();
        apply_binding(&s, W, &bind("aa", "dev1", 100, 1, None), 10).unwrap();
        apply_binding(&s, W, &bind("bb", "dev1", 200, 2, None), 10).unwrap();
        apply_revoke(&s, W, "bb", 300, &[9; 32], &[9; 32]).unwrap();
        assert_eq!(active(&s, W, "aa"), Some(false), "bb's legitimate binding still supersedes aa");
        apply_revoke(&s, W, "bb", 150, &[9; 32], &[9; 32]).unwrap();
        assert_eq!(active(&s, W, "aa"), Some(true), "bb was bound after its (earlier) revoke");
        assert!(s.prefix_iter_cf(cf::DEVICE_ENC_REVOKED_BOUND, &[], 10).unwrap().is_empty());
    }

    #[test]
    fn legacy_explicit_rows_count_as_revoked_and_move_on_touch() {
        let (s, _d) = store();
        let k = schema::encode_device_enc_key(W, "aa");
        s.put_cf(cf::DEVICE_ENC_KEYS, &k, json!({"enc_pub": "aa", "ts": 50, "revoked": true, "revoked_at": 50}).to_string().as_bytes())
            .unwrap();
        assert_eq!(revoked_at(&s, W, "aa").unwrap(), Some(50));
        assert_eq!(apply_binding(&s, W, &bind("aa", "dev1", 60, 1, None), 10).unwrap(), BindOutcome::Ignored);
        assert_eq!(apply_binding(&s, W, &bind("aa", "dev1", 40, 2, None), 10).unwrap(), BindOutcome::Revoked);
        assert!(row(&s, W, "aa").is_none(), "moved to the revoke CF");
        assert_eq!(revoked_at(&s, W, "aa").unwrap(), Some(50));
    }

    fn put_raw(s: &Storage, enc: &str, v: Value) {
        s.put_cf(cf::DEVICE_ENC_KEYS, &schema::encode_device_enc_key(W, enc), v.to_string().as_bytes()).unwrap();
    }

    /// Auditor round 2, W1: a pre-0.156 tombstone borrows its successor's
    /// `ts`; replaying its own (older) binding before the rebuild reaches the
    /// wallet must leave exactly one active key.
    #[test]
    fn legacy_tombstone_replay_keeps_one_active_key() {
        let (s, _d) = store();
        // The tombstone's `enc_pub` sorts ABOVE its successor's, so the
        // equal-order tie-break alone would pick the wrong key.
        put_raw(&s, "k2", json!({"enc_pub": "k2", "device_id": "dev1", "ts": 200, "revoked": true, "revoked_at": 200, "superseded_by": "k1"}));
        put_raw(&s, "k1", json!({"enc_pub": "k1", "device_id": "dev1", "ts": 200, "revoked": false}));
        apply_binding(&s, W, &bind("k2", "dev1", 100, 1, None), 10).unwrap();
        assert_eq!(active(&s, W, "k2"), Some(false));
        assert_eq!(row(&s, W, "k2").unwrap()["superseded_by"], "k1");
        assert_eq!(active(&s, W, "k1"), Some(true));
        assert_eq!(count_active(&s, W).unwrap(), 1);
    }

    /// A tombstone whose own binding was never re-applied never wins its
    /// device, whatever its borrowed `ts`.
    #[test]
    fn legacy_tombstone_never_wins_without_its_binding() {
        let (s, _d) = store();
        put_raw(&s, "k1", json!({"enc_pub": "k1", "device_id": "dev1", "ts": 900, "revoked": true, "revoked_at": 900, "superseded_by": "k2"}));
        apply_binding(&s, W, &bind("k3", "dev1", 100, 1, None), 10).unwrap();
        assert_eq!(active(&s, W, "k1"), Some(false));
        assert_eq!(active(&s, W, "k3"), Some(true));
    }

    /// Code audit round 2, W1: a pre-0.156 ACTIVE row (no `claim_id`) that a
    /// binding signed after its key's revoke supersedes keeps its own order,
    /// so the device ends with that row active in both arrival orders.
    #[test]
    fn superseded_legacy_active_row_keeps_its_order() {
        for revoke_first in [true, false] {
            let (s, _d) = store();
            put_raw(&s, "aa", json!({"enc_pub": "aa", "device_id": "dev1", "ts": 10, "revoked": false}));
            if revoke_first {
                apply_revoke(&s, W, "bb", 15, &[9; 32], &[9; 32]).unwrap();
                apply_binding(&s, W, &bind("bb", "dev1", 20, 1, None), 10).unwrap();
            } else {
                apply_binding(&s, W, &bind("bb", "dev1", 20, 1, None), 10).unwrap();
                assert_eq!(active(&s, W, "aa"), Some(false), "superseded meanwhile");
                apply_revoke(&s, W, "bb", 15, &[9; 32], &[9; 32]).unwrap();
            }
            assert_eq!(active(&s, W, "aa"), Some(true), "revoke_first={revoke_first}");
        }
    }

    /// Auditor round 2, N-b: revoking a pre-0.156 ACTIVE row (no `hist`)
    /// keeps its own binding as the legitimate one, so the device's older
    /// key does not come back.
    #[test]
    fn revoking_a_legacy_active_row_keeps_its_binding() {
        let (s, _d) = store();
        put_raw(&s, "aa", json!({"enc_pub": "aa", "device_id": "dev1", "ts": 200, "revoked": false}));
        apply_binding(&s, W, &bind("bb", "dev1", 100, 1, None), 10).unwrap();
        assert_eq!(active(&s, W, "bb"), Some(false));
        apply_revoke(&s, W, "aa", 300, &[9; 32], &[9; 32]).unwrap();
        assert_eq!(active(&s, W, "bb"), Some(false), "the revoked key's binding still supersedes it");
        assert_eq!(revoked_bound(&s, W, "aa").unwrap().map(|(o, d)| (o.0, d)), Some((200, "dev1".to_string())));
    }

    /// Auditor round 2, N-a: the claim is recorded in the operation's batch,
    /// also when the binding is Ignored (active cap) or the revoke absorbs nothing.
    #[test]
    fn claims_are_recorded_by_every_apply() {
        let (s, _d) = store();
        for i in 0..2u8 {
            apply_binding(&s, W, &bind(&format!("k{i}"), &format!("d{i}"), 100, i + 1, None), 1).unwrap();
        }
        assert_eq!(count_active(&s, W).unwrap(), 1, "the second key hit the active cap");
        assert!(row(&s, W, "k1").is_none(), "an Ignored apply commits only its claim");
        for i in 0..2u8 {
            assert_eq!(claim_envelope(&s, W, &[i + 1; 32]).unwrap(), Some([i + 1; 32]), "claim {i}");
        }
        apply_revoke(&s, W, "k0", 300, &[20; 32], &[21; 32]).unwrap();
        apply_revoke(&s, W, "k0", 400, &[30; 32], &[31; 32]).unwrap(); // later: absorbs nothing
        assert_eq!(claim_envelope(&s, W, &[30; 32]).unwrap(), Some([31; 32]));
        assert_eq!(claim_envelope(&s, W, &[20; 32]).unwrap(), Some([21; 32]));
        // Signed after the revoke: Ignored, claim recorded, the key stays revoked.
        assert_eq!(apply_binding(&s, W, &bind("k0", "d0", 350, 40, None), 10).unwrap(), BindOutcome::Ignored);
        assert_eq!(claim_envelope(&s, W, &[40; 32]).unwrap(), Some([40; 32]));
        assert_eq!(revoked_at(&s, W, "k0").unwrap(), Some(300));
        assert!(row(&s, W, "k0").is_none());
    }

    /// Code audit round 2, N3: a legacy revoke's zero-id binding and the same
    /// binding replayed with its real claim id are ONE `hist` entry.
    #[test]
    fn replayed_legacy_binding_replaces_its_zero_id_hist_entry() {
        let (s, _d) = store();
        put_raw(&s, "aa", json!({"enc_pub": "aa", "device_id": "dev1", "bound_ts": 40, "ts": 50, "revoked": true, "revoked_at": 50}));
        apply_binding(&s, W, &bind("aa", "dev1", 40, 3, None), 10).unwrap();
        let key = schema::encode_device_enc_key(W, "aa");
        let rec: Value = serde_json::from_slice(&s.get_cf(cf::DEVICE_ENC_REVOKED, &key).unwrap().unwrap()).unwrap();
        let hist = rec["hist"].as_array().unwrap();
        assert_eq!(hist.len(), 1, "{rec}");
        assert_eq!(hist[0][1], hex::encode([3u8; 32]));
    }

    /// Two keys of one device with the same order: exactly one wins (the
    /// higher `enc_pub`), never both.
    #[test]
    fn equal_orders_have_a_single_winner() {
        let (s, _d) = store();
        put_raw(&s, "k1", json!({"enc_pub": "k1", "device_id": "dev1", "ts": 200, "revoked": false}));
        put_raw(&s, "k2", json!({"enc_pub": "k2", "device_id": "dev1", "ts": 200, "revoked": false}));
        apply_binding(&s, W, &bind("k3", "dev1", 100, 1, None), 10).unwrap();
        assert_eq!(active(&s, W, "k2"), Some(true));
        assert_eq!(active(&s, W, "k1"), Some(false));
        assert_eq!(active(&s, W, "k3"), Some(false));
        assert_eq!(count_active(&s, W).unwrap(), 1);
    }

    /// Re-delivering one claim (same `claim_id`) never grows `hist`.
    #[test]
    fn same_claim_is_one_hist_entry() {
        let (s, _d) = store();
        for _ in 0..3 {
            apply_binding(&s, W, &bind("aa", "dev1", 100, 1, None), 10).unwrap();
        }
        assert_eq!(row(&s, W, "aa").unwrap()["hist"].as_array().unwrap().len(), 1);
    }

    /// Auditor round 2, N5: an empty-`device_id` row is active and loses any
    /// legacy supersede marker on touch (eviction must not see it as superseded).
    #[test]
    fn empty_device_row_drops_legacy_supersede_markers() {
        let (s, _d) = store();
        put_raw(&s, "aa", json!({"enc_pub": "aa", "device_id": "", "ts": 50, "claim_id": hex::encode([1u8; 32]), "revoked": true, "superseded": true, "superseded_by": "bb"}));
        apply_binding(&s, W, &bind("aa", "", 60, 2, None), 10).unwrap();
        let r = row(&s, W, "aa").unwrap();
        assert_eq!(r["revoked"], false);
        assert!(r.get("superseded").is_none() && r.get("superseded_by").is_none(), "{r}");
    }
}
