//! Device-to-wallet identity resolver with in-memory caching.
//!
//! Provides fast device_address → wallet_address resolution using a DashMap
//! cache backed by RocksDB. Cache misses read through to the DEVICE_WALLET_MAP
//! column family and populate the cache for subsequent lookups.

use anyhow::Result;
use dashmap::DashMap;
use tracing::warn;

use super::link_evidence::WalletLinkEvidence;
use super::rocks::{DeviceClaim, Storage};

/// Maximum number of cached device→wallet mappings.
/// Only positive mappings (registered devices) are cached. Negative lookups
/// (no mapping) are not cached to prevent memory exhaustion from random addresses.
const MAX_CACHE_ENTRIES: usize = 50_000;

/// Resolves device addresses to wallet addresses with caching.
///
/// The resolver maintains an in-memory cache (DashMap) for O(1) lookups
/// on hot paths (auth middleware, message routing). Cache entries are
/// populated on first lookup and invalidated on registration/revocation.
///
/// Only positive results (device has a wallet mapping) are cached. Negative
/// results read through to RocksDB every time, which prevents cache exhaustion
/// from queries with random/non-existent device addresses.
///
/// Fallback behavior: if no mapping exists, the device address IS the
/// wallet address (built-in wallet mode). The `resolve` method returns
/// the device address itself in this case — callers never need to handle
/// `None`.
#[derive(Clone)]
pub struct IdentityResolver {
    /// In-memory cache: device_address → wallet_address (positive mappings
    /// only). Shared by every clone (`Arc`): the API, router, network and
    /// chain scanner hold clones of one resolver, and a revoke through any of
    /// them must evict the mapping for all — a per-clone copy kept a revoked
    /// device authenticating elsewhere until restart (l2-node 0.148.0).
    cache: std::sync::Arc<DashMap<String, String>>,
    /// See [`Self::lock_writes`]. Shared by every clone, like the cache.
    write_lock: std::sync::Arc<std::sync::Mutex<()>>,
    /// See [`Self::take_new_links`]. Shared by every clone.
    new_links: std::sync::Arc<std::sync::atomic::AtomicBool>,
    storage: Storage,
}

/// The device address of a hex-encoded Ed25519 device public key (as the SC
/// stores delegation keys), or `None` if it is not a valid key.
pub fn device_address_from_hex_key(device_key: &str) -> Option<String> {
    let bytes = hex::decode(device_key).ok()?;
    let pk = <[u8; 32]>::try_from(bytes.as_slice()).ok()?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk).ok()?;
    crate::crypto::device_pubkey_to_address(&vk).ok()
}

impl IdentityResolver {
    /// Create a new identity resolver backed by the given storage.
    pub fn new(storage: Storage) -> Self {
        Self {
            cache: std::sync::Arc::new(DashMap::new()),
            write_lock: Default::default(),
            new_links: Default::default(),
            storage,
        }
    }

    /// Resolve a device address to its wallet address.
    ///
    /// Returns the wallet address if a mapping exists, or the device
    /// address itself as fallback (built-in wallet mode).
    ///
    /// Positive results are cached for fast repeated lookups.
    pub fn resolve(&self, device_address: &str) -> Result<String> {
        // Fast path: check cache (only contains positive mappings)
        if let Some(entry) = self.cache.get(device_address) {
            return Ok(entry.value().clone());
        }

        // Slow path: read through to RocksDB
        let wallet = self.storage.resolve_wallet(device_address)?;

        match wallet {
            Some(wallet_addr) => {
                // Cache positive result (bounded by MAX_CACHE_ENTRIES)
                if self.cache.len() < MAX_CACHE_ENTRIES {
                    self.cache.insert(device_address.to_string(), wallet_addr.clone());
                    // The mapping may have been removed between the read and
                    // the insert; the remover's eviction then came too early
                    // and the removed device would resolve until restart
                    // (l2-node 0.158.0). Re-read after inserting.
                    let current = self.storage.resolve_wallet(device_address);
                    if !matches!(&current, Ok(Some(w)) if *w == wallet_addr) {
                        self.cache.remove(device_address);
                        return Ok(current?.unwrap_or_else(|| device_address.to_string()));
                    }
                }
                Ok(wallet_addr)
            }
            // No mapping — return device address as-is (built-in wallet mode).
            // Not cached to prevent memory exhaustion from random addresses.
            None => Ok(device_address.to_string()),
        }
    }

    /// Register a device and update the cache.
    ///
    /// **Cross-wallet hijack defense (Security Audit C1, 0.46.8).**
    /// Before writing, we look up the current forward-map entry for
    /// `claim.device_address`. If the device is already mapped to a
    /// DIFFERENT wallet, the registration is refused with an
    /// `Err`. The legitimate path to re-assign a device to a new
    /// wallet is: the old wallet publishes a `DeviceRevocation`
    /// envelope (which removes the forward-map entry), then the new
    /// wallet publishes a `DeviceDelegation`. Without this check, a
    /// wallet B publishing a `DeviceDelegation` envelope that names
    /// a device key D currently registered under wallet A would
    /// silently overwrite the forward map and "steal" device D
    /// across the entire mesh — `DeviceDelegationPayload` does not
    /// carry a proof-of-possession of the device's private key, so
    /// the wallet's signature on the envelope is not by itself
    /// authorisation to claim an arbitrary device pubkey. Closing
    /// the hijack vector at the storage boundary protects both the
    /// local `register_device` HTTP path AND the cross-node
    /// `update_indexes` apply arm with a single guard.
    ///
    /// Same-wallet re-registrations (legitimate claim refresh) and
    /// fresh registrations into an unmapped device address both
    /// proceed normally.
    ///
    /// Also refused: a claim not newer than a revocation of the device by
    /// this wallet. Callers check that first for a precise answer; repeating
    /// it under the lock closes the gap in which a revoke could land between
    /// their check and this write (l2-node 0.158.0).
    pub fn register_device(&self, claim: &DeviceClaim) -> Result<()> {
        let _guard = self.lock_writes();
        if let Some(revoked_at) =
            self.storage.get_device_revoked_at_for(&claim.device_address, &claim.wallet_address)?
        {
            if claim.registered_at <= revoked_at {
                anyhow::bail!("device {} was revoked at or after this claim", claim.device_address);
            }
        }
        self.register_locked(claim)
    }

    /// [`Self::register_device`] with the write lock held and the revocation
    /// checked by the caller.
    fn register_locked(&self, claim: &DeviceClaim) -> Result<()> {
        // Resolve directly against storage (not the cache) to avoid
        // racing with concurrent revocations that may have just
        // invalidated a cached entry.
        let existing = self.storage.resolve_wallet(&claim.device_address)?;
        let is_new = existing.is_none();
        if let Some(existing_wallet) = existing {
            if existing_wallet != claim.wallet_address {
                anyhow::bail!(
                    "device {} is already mapped to wallet {}; refuse to \
                     reassign to {} without an explicit revocation first \
                     (cross-wallet device-hijack defense)",
                    claim.device_address,
                    existing_wallet,
                    claim.wallet_address,
                );
            }
        }
        self.storage.register_device(claim)?;
        if is_new {
            self.new_links.store(true, std::sync::atomic::Ordering::Release);
        }
        // Update cache — always insert for existing keys (update), but respect
        // MAX_CACHE_ENTRIES for new entries to bound memory growth.
        if self.cache.contains_key(&claim.device_address)
            || self.cache.len() < MAX_CACHE_ENTRIES
        {
            self.cache.insert(
                claim.device_address.clone(),
                claim.wallet_address.clone(),
            );
        }
        Ok(())
    }

    /// Whether a device was linked to a wallet since the last call. Such a
    /// device may have joined channels under its own address before
    /// (`Storage::settle_device_memberships`).
    pub fn take_new_links(&self) -> bool {
        self.new_links.swap(false, std::sync::atomic::Ordering::AcqRel)
    }

    /// Revoke a device registration and invalidate the cache. `revoked_at` is
    /// the revocation timestamp written to the P-2 tombstone so later stale
    /// delegations are rejected.
    ///
    /// Returns `true` if the device was registered and is now revoked.
    pub fn revoke_device(
        &self,
        device_address: &str,
        wallet_address: &str,
        revoked_at: u64,
    ) -> Result<bool> {
        let _guard = self.lock_writes();
        self.revoke_locked(device_address, wallet_address, revoked_at)
    }

    fn revoke_locked(&self, device_address: &str, wallet_address: &str, revoked_at: u64) -> Result<bool> {
        let revoked = self
            .storage
            .revoke_device(device_address, wallet_address, revoked_at)?;
        if revoked {
            // Remove from cache so next resolve falls back to device address
            self.cache.remove(device_address);
        }
        Ok(revoked)
    }

    /// An on-chain revoke (`revokeDevice`, from the chain scanner or the
    /// anchored-state repair sweep) at `revoked_at` (ms). Last writer wins,
    /// as for L2 revokes: a mapping registered AFTER the revoke (an L2
    /// `DeviceDelegation` or `/devices/register` re-mapping the device later)
    /// is newer than the chain event and is kept — otherwise replaying an old
    /// on-chain revoke, or a node filling its mirror on upgrade, would lock
    /// the user out of a legitimately re-registered device. The revoke is then
    /// still recorded as a tombstone (l2-node 0.158.1): it ends everything
    /// older than itself, and the anchored mirror forgets it as soon as the
    /// device is delegated on-chain again. Returns whether the mapping was
    /// removed.
    pub fn revoke_device_from_chain(&self, device_address: &str, wallet_address: &str, revoked_at: u64) -> Result<bool> {
        let _guard = self.lock_writes();
        let claim_key = super::schema::encode_wallet_device_key(wallet_address, device_address);
        if let Some(raw) = self.storage.get_cf(super::schema::cf::WALLET_DEVICES, &claim_key)? {
            // A claim dated beyond the drift window (synced before l2-node
            // 0.148.1 bounded it) is not "newer": it would outlast every revoke.
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            let latest_ok = now_ms.saturating_add(crate::messages::envelope::MAX_TIMESTAMP_DRIFT_MS);
            if rmp_serde::from_slice::<DeviceClaim>(&raw)
                .is_ok_and(|c| c.registered_at > revoked_at && c.registered_at <= latest_ok)
            {
                self.storage.put_scoped_device_revocation(device_address, wallet_address, revoked_at)?;
                return Ok(false);
            }
        }
        self.revoke_locked(device_address, wallet_address, revoked_at)
    }

    /// Apply a live on-chain delegation of `device_key` (exact spelling) made
    /// at `created_at_secs`: from the chain scanner, the anchored-state repair
    /// sweep, or the startup reconciliation.
    ///
    /// Full (`delegation_grants_full_identity`): maps the device, unless a
    /// STRICTLY newer tombstone applies (a revoke and a re-delegation in the
    /// same block apply in order; chain time is seconds, tombstones are
    /// milliseconds) or the existing same-wallet row is wallet-signed or at
    /// least as new (lowering its `registered_at` would let a replayed older
    /// revoke unmap it). The cross-wallet hijack guard applies. The row
    /// carries no signature: it is never a portable delegation proof.
    ///
    /// Limited (l2-node 0.158.0): maps nothing, and unlinks the device unless
    /// the wallet linked it another way
    /// ([`Self::drop_unauthorized_mapping`]).
    pub fn apply_chain_delegation(
        &self,
        user: &str,
        device_key: &str,
        permissions: u8,
        expires_at: u64,
        created_at_secs: u64,
    ) -> Result<()> {
        let Some(device_address) = device_address_from_hex_key(device_key) else { return Ok(()) };
        if !crate::chain::types::delegation_grants_full_identity(permissions, expires_at) {
            let unlinked = self.drop_unauthorized_mapping(device_key, user, Some(device_key), &mut None)?;
            warn!(
                user, device = %device_address, permissions, expires_at, unlinked,
                "on-chain delegation with limited permissions or an expiry grants no L2 identity"
            );
            return Ok(());
        }
        let _guard = self.lock_writes();
        let ts_ms = created_at_secs.saturating_mul(1000);
        if self.storage.get_device_revoked_at_for(&device_address, user)?.is_some_and(|r| r > ts_ms) {
            warn!(user, device = %device_address, "on-chain delegation predates a revocation; mapping not written");
            return Ok(());
        }
        let claim_key = super::schema::encode_wallet_device_key(user, &device_address);
        let keep_existing = self.is_mapped_to(&device_address, user)?
            && self
                .storage
                .get_cf(super::schema::cf::WALLET_DEVICES, &claim_key)?
                .and_then(|b| rmp_serde::from_slice::<DeviceClaim>(&b).ok())
                .is_some_and(|c| {
                    c.wallet_address == user && (!c.wallet_signature.is_empty() || c.registered_at >= ts_ms)
                });
        if keep_existing {
            return Ok(());
        }
        let claim = DeviceClaim {
            device_address,
            wallet_address: user.to_string(),
            device_pubkey_hex: device_key.to_ascii_lowercase(),
            wallet_signature: String::new(),
            registered_at: ts_ms,
        };
        // Refused (mapped to another wallet) or a corrupt local mapping: must
        // not fail the chain event, which would retry forever.
        if let Err(e) = self.register_locked(&claim) {
            warn!(user, device = %claim.device_address, error = %e, "on-chain delegation mapping refused");
        }
        Ok(())
    }

    /// Unlink a device from `wallet_address` unless there is evidence that the
    /// WALLET authorised the link (l2-node 0.158.0). Called for devices whose
    /// link is in doubt: a limited on-chain delegation, or a delegation
    /// envelope a device signed for the wallet.
    ///
    /// Evidence, any one of:
    /// * a `/devices/register` row with its signature (device-signed ones are
    ///   removed or stripped first, `node::purge_unauthorized_device_registrations`),
    ///   or one `Storage::migrate_device_hrp` rewrote as JSON (chain-made JSON
    ///   rows always carry `created_at`, those never do);
    /// * the wallet's own unrevoked delegation, on-chain or as an envelope
    ///   ([`WalletLinkEvidence::linked_at`]). `ended` is the exact spelling
    ///   whose on-chain delegation is known to be limited or replaced (the
    ///   contract compares key text).
    ///
    /// The row's time or an empty signature proves nothing: before 0.158.0 a
    /// linked device could write such a row itself.
    ///
    /// `evidence` lets a startup pass reuse what was read for the same wallet;
    /// everyone else passes `&mut None`.
    ///
    /// This is no revocation: the wallet may link the device over L2 at any
    /// time. Only an on-chain revocation the node had skipped (the link row was
    /// newer) gets its missing tombstone, for this wallet, so that an older
    /// `DeviceDelegation` a peer still serves cannot link the device again.
    /// Storage errors are returned before anything is removed. Returns whether
    /// a mapping was removed.
    pub fn drop_unauthorized_mapping(
        &self,
        device_key: &str,
        wallet_address: &str,
        ended: Option<&str>,
        evidence: &mut Option<WalletLinkEvidence>,
    ) -> Result<bool> {
        use super::schema::{self, cf};
        let Some(device_address) = device_address_from_hex_key(device_key) else { return Ok(false) };
        let _guard = self.lock_writes();
        if !self.is_mapped_to(&device_address, wallet_address)? {
            return Ok(false);
        }
        let claim_key = schema::encode_wallet_device_key(wallet_address, &device_address);
        let mut unsigned_row = None;
        if let Some(raw) = self.storage.get_cf(cf::WALLET_DEVICES, &claim_key)? {
            let registered_by_wallet = match rmp_serde::from_slice::<DeviceClaim>(&raw) {
                Ok(c) if c.wallet_signature.is_empty() => {
                    unsigned_row = Some(c);
                    false
                }
                Ok(_) => true,
                Err(_) => serde_json::from_slice::<serde_json::Value>(&raw)
                    .is_ok_and(|v| v.is_object() && v.get("created_at").is_none()),
            };
            if registered_by_wallet {
                return Ok(false);
            }
        }
        let revoked_at = self.storage.get_device_revoked_at_for(&device_address, wallet_address)?;
        let evidence = WalletLinkEvidence::cached(evidence, &self.storage, wallet_address)?;
        if let Some(linked_at) = evidence.linked_at(device_key, revoked_at, ended) {
            // The device may have written the row's time itself: one later than
            // the wallet's own delegation would shield it from a revocation.
            if let Some(row) = unsigned_row.filter(|r| r.registered_at > linked_at) {
                let row = DeviceClaim { registered_at: linked_at, ..row };
                self.storage.put_cf(cf::WALLET_DEVICES, &claim_key, &rmp_serde::to_vec(&row)?)?;
            }
            return Ok(false);
        }
        if let Some(at) = evidence.chain_revoked_at(device_key) {
            self.storage.put_scoped_device_revocation(&device_address, wallet_address, at)?;
        }
        self.storage.delete_device_mapping(&device_address, wallet_address)?;
        self.cache.remove(&device_address);
        Ok(true)
    }

    /// Startup: record an on-chain revoke (`revoked_at` in ms) the anchored
    /// mirror holds, and end a link that is older than it. Such a link exists
    /// where the node never processed the revoke itself (snapshot bootstrap
    /// before l2-node 0.158.1). Stricter than [`Self::revoke_device_from_chain`]
    /// because it runs on every start: a row without a readable time, one of
    /// the same second, and a device the wallet delegated again since (in any
    /// key spelling) are left alone. Returns whether a link was ended.
    pub fn settle_chain_revoke(
        &self,
        device_key: &str,
        wallet_address: &str,
        revoked_at: u64,
        evidence: &mut Option<WalletLinkEvidence>,
    ) -> Result<bool> {
        use super::schema::{self, cf};
        let Some(device_address) = device_address_from_hex_key(device_key) else { return Ok(false) };
        let _guard = self.lock_writes();
        let known = self.storage.get_device_revoked_at_for(&device_address, wallet_address)?;
        if known.is_none_or(|t| t < revoked_at) {
            self.storage.put_scoped_device_revocation(&device_address, wallet_address, revoked_at)?;
        }
        let claim_key = schema::encode_wallet_device_key(wallet_address, &device_address);
        let older = self.is_mapped_to(&device_address, wallet_address)?
            && self
                .storage
                .get_cf(cf::WALLET_DEVICES, &claim_key)?
                .and_then(|raw| rmp_serde::from_slice::<DeviceClaim>(&raw).ok())
                .is_some_and(|c| c.registered_at < revoked_at);
        if !older {
            return Ok(false);
        }
        let revoked = known.max(Some(revoked_at));
        let evidence = WalletLinkEvidence::cached(evidence, &self.storage, wallet_address)?;
        if evidence.linked_at(device_key, revoked, None).is_some() {
            return Ok(false);
        }
        self.storage.delete_device_mapping(&device_address, wallet_address)?;
        self.cache.remove(&device_address);
        Ok(true)
    }

    /// Whether the stored mapping of `device_address` names `wallet_address`.
    /// Compares raw bytes: a corrupt value is "no", only I/O errors fail.
    fn is_mapped_to(&self, device_address: &str, wallet_address: &str) -> Result<bool> {
        Ok(self
            .storage
            .get_cf(super::schema::cf::DEVICE_WALLET_MAP, device_address.as_bytes())?
            .is_some_and(|w| w == wallet_address.as_bytes()))
    }

    /// Serialize mapping writes (register / revoke / drop) of every clone, so
    /// a check and the write it allows are one step.
    fn lock_writes(&self) -> std::sync::MutexGuard<'_, ()> {
        self.write_lock.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Revocation tombstone applying to `wallet_address`'s delegation of
    /// `device_address` (global or wallet-scoped, l2-node 0.153.0; see
    /// `Storage::get_device_revoked_at_for`).
    pub fn get_device_revoked_at_for(&self, device_address: &str, wallet_address: &str) -> Result<Option<u64>> {
        self.storage.get_device_revoked_at_for(device_address, wallet_address)
    }

    /// Global revocation-tombstone timestamp for a device, if any (P-2).
    /// Production paths use [`Self::get_device_revoked_at_for`] (l2-node
    /// 0.153.0); kept for tests.
    #[cfg(test)]
    pub fn get_device_revoked_at(&self, device_address: &str) -> Result<Option<u64>> {
        self.storage.get_device_revoked_at(device_address)
    }

    /// List all devices registered to a wallet.
    pub fn list_devices(&self, wallet_address: &str) -> Result<Vec<DeviceClaim>> {
        self.storage.list_devices(wallet_address)
    }

    /// Warm the cache by loading all device mappings from RocksDB.
    ///
    /// Call once at startup to avoid cold-cache latency on the first
    /// batch of requests. Loads up to `MAX_CACHE_ENTRIES` mappings.
    pub fn warm_cache(&self) -> Result<usize> {
        let entries = self.storage.prefix_iter_cf(
            super::schema::cf::DEVICE_WALLET_MAP,
            &[],
            MAX_CACHE_ENTRIES,
        )?;

        let count = entries.len();
        if count >= MAX_CACHE_ENTRIES {
            warn!(
                limit = MAX_CACHE_ENTRIES,
                "identity cache warm limit reached — some device mappings not cached"
            );
        }

        for (key, value) in entries {
            let device = match String::from_utf8(key) {
                Ok(s) => s,
                Err(e) => {
                    warn!(error = %e, "corrupt device address in DEVICE_WALLET_MAP — skipping");
                    continue;
                }
            };
            let wallet = match String::from_utf8(value) {
                Ok(s) => s,
                Err(e) => {
                    warn!(device = %device, error = %e, "corrupt wallet address in DEVICE_WALLET_MAP — skipping");
                    continue;
                }
            };
            self.cache.insert(device, wallet);
        }

        Ok(count)
    }

    /// Number of cached entries (for diagnostics).
    #[cfg(test)]
    pub fn cache_size(&self) -> usize {
        self.cache.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn test_storage() -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        (storage, dir)
    }

    fn test_claim(device: &str, wallet: &str) -> DeviceClaim {
        DeviceClaim {
            device_address: device.to_string(),
            wallet_address: wallet.to_string(),
            device_pubkey_hex: "ab".repeat(32),
            wallet_signature: "cd".repeat(64),
            registered_at: 1_700_000_000_000,
        }
    }

    // A revoke through one clone must evict the mapping for every clone:
    // the API, router, network and chain scanner each hold one.
    #[test]
    fn a_revoke_through_one_clone_evicts_the_mapping_everywhere() {
        let (storage, _dir) = test_storage();
        let api = IdentityResolver::new(storage);
        let scanner = api.clone();
        api.register_device(&test_claim("klv1device999", "klv1wallet999")).unwrap();
        // Cached in the shared cache via the API clone.
        assert_eq!(api.resolve("klv1device999").unwrap(), "klv1wallet999");
        assert!(scanner.revoke_device("klv1device999", "klv1wallet999", 5_000).unwrap());
        assert_eq!(api.resolve("klv1device999").unwrap(), "klv1device999");
    }

    // Round-7 W1: an on-chain revoke never removes a mapping registered
    // after it (last writer wins), but does remove an older one.
    #[test]
    fn a_chain_revoke_keeps_a_newer_mapping() {
        let (storage, _dir) = test_storage();
        let r = IdentityResolver::new(storage);
        let mut newer = test_claim("klv1deviceN", "klv1walletN");
        newer.registered_at = 2_000;
        r.register_device(&newer).unwrap();
        assert!(!r.revoke_device_from_chain("klv1deviceN", "klv1walletN", 1_000).unwrap());
        assert_eq!(r.resolve("klv1deviceN").unwrap(), "klv1walletN");

        let mut older = test_claim("klv1deviceO", "klv1walletO");
        older.registered_at = 500;
        r.register_device(&older).unwrap();
        assert!(r.revoke_device_from_chain("klv1deviceO", "klv1walletO", 1_000).unwrap());
        assert_eq!(r.resolve("klv1deviceO").unwrap(), "klv1deviceO");
    }

    #[test]
    fn device_addresses_derive_from_hex_keys() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]).verifying_key();
        let addr = device_address_from_hex_key(&hex::encode(key.as_bytes())).unwrap();
        assert_eq!(addr, crate::crypto::device_pubkey_to_address(&key).unwrap());
        assert!(device_address_from_hex_key("zz").is_none());
        assert!(device_address_from_hex_key("ab").is_none());
    }

    #[test]
    fn resolve_returns_device_when_no_mapping() {
        let (storage, _dir) = test_storage();
        let resolver = IdentityResolver::new(storage);

        let result = resolver.resolve("klv1device111").unwrap();
        assert_eq!(result, "klv1device111");
    }

    #[test]
    fn register_and_resolve() {
        let (storage, _dir) = test_storage();
        let resolver = IdentityResolver::new(storage);

        let claim = test_claim("klv1device222", "klv1wallet222");
        resolver.register_device(&claim).unwrap();

        let result = resolver.resolve("klv1device222").unwrap();
        assert_eq!(result, "klv1wallet222");
    }

    #[test]
    fn revoke_clears_mapping() {
        let (storage, _dir) = test_storage();
        let resolver = IdentityResolver::new(storage);

        let claim = test_claim("klv1device333", "klv1wallet333");
        resolver.register_device(&claim).unwrap();

        let revoked = resolver
            .revoke_device("klv1device333", "klv1wallet333", 1000)
            .unwrap();
        assert!(revoked);
        // P-2: tombstone now blocks a stale re-delegation (ts <= revoked_at)
        // and allows a genuine newer one.
        assert_eq!(resolver.get_device_revoked_at("klv1device333").unwrap(), Some(1000));

        let result = resolver.resolve("klv1device333").unwrap();
        assert_eq!(result, "klv1device333"); // falls back to device address
    }

    #[test]
    fn register_same_wallet_again_is_idempotent_update() {
        // Re-registering the same (wallet, device) tuple just updates
        // the claim row — this is the legitimate refresh path, e.g.
        // when a wallet rotates the claim signature with a fresher
        // timestamp.
        let (storage, _dir) = test_storage();
        let resolver = IdentityResolver::new(storage);
        let claim1 = test_claim("klv1deviceREFRESH", "klv1walletREFRESH");
        resolver.register_device(&claim1).unwrap();
        let mut claim2 = claim1.clone();
        claim2.registered_at = claim1.registered_at + 1000;
        resolver
            .register_device(&claim2)
            .expect("same-wallet refresh must succeed");
        assert_eq!(
            resolver.resolve("klv1deviceREFRESH").unwrap(),
            "klv1walletREFRESH"
        );
    }

    #[test]
    fn register_blocks_cross_wallet_overwrite() {
        // Security Audit C1 (0.46.8): a second wallet cannot
        // overwrite the forward map for a device already owned by
        // the first wallet, regardless of timestamp. The legitimate
        // path to reassign is: original wallet revokes, then new
        // wallet registers.
        let (storage, _dir) = test_storage();
        let resolver = IdentityResolver::new(storage);

        let claim_a = test_claim("klv1deviceHIJACK", "klv1walletA");
        resolver.register_device(&claim_a).unwrap();

        let claim_b = test_claim("klv1deviceHIJACK", "klv1walletB");
        let err = resolver
            .register_device(&claim_b)
            .expect_err("cross-wallet overwrite must be refused");
        let msg = format!("{err}");
        assert!(msg.contains("already mapped"), "error must explain: {msg}");
        assert!(msg.contains("hijack"), "error must reference hijack: {msg}");

        // Forward map is intact.
        assert_eq!(
            resolver.resolve("klv1deviceHIJACK").unwrap(),
            "klv1walletA"
        );
    }

    #[test]
    fn register_after_revoke_allows_new_wallet() {
        // Sanity: the cross-wallet defense allows reassignment after
        // an explicit revocation — the legitimate operator path.
        let (storage, _dir) = test_storage();
        let resolver = IdentityResolver::new(storage);

        let claim_a = test_claim("klv1deviceREVOKED", "klv1walletA");
        resolver.register_device(&claim_a).unwrap();
        let revoked = resolver
            .revoke_device("klv1deviceREVOKED", "klv1walletA", 1000)
            .unwrap();
        assert!(revoked);

        let claim_b = test_claim("klv1deviceREVOKED", "klv1walletB");
        resolver
            .register_device(&claim_b)
            .expect("post-revocation registration must succeed");
        assert_eq!(
            resolver.resolve("klv1deviceREVOKED").unwrap(),
            "klv1walletB"
        );
    }

    #[test]
    fn revoke_wrong_wallet_returns_false() {
        let (storage, _dir) = test_storage();
        let resolver = IdentityResolver::new(storage);

        let claim = test_claim("klv1device444", "klv1wallet444");
        resolver.register_device(&claim).unwrap();

        let revoked = resolver
            .revoke_device("klv1device444", "klv1wrongwallet", 1000)
            .unwrap();
        assert!(!revoked);

        // Mapping still intact
        let result = resolver.resolve("klv1device444").unwrap();
        assert_eq!(result, "klv1wallet444");
    }

    #[test]
    fn list_devices_for_wallet() {
        let (storage, _dir) = test_storage();
        let resolver = IdentityResolver::new(storage);

        let claim1 = test_claim("klv1deviceA", "klv1wallet555");
        let claim2 = test_claim("klv1deviceB", "klv1wallet555");
        resolver.register_device(&claim1).unwrap();
        resolver.register_device(&claim2).unwrap();

        let devices = resolver.list_devices("klv1wallet555").unwrap();
        assert_eq!(devices.len(), 2);

        let addrs: Vec<&str> = devices.iter().map(|c| c.device_address.as_str()).collect();
        assert!(addrs.contains(&"klv1deviceA"));
        assert!(addrs.contains(&"klv1deviceB"));
    }

    #[test]
    fn warm_cache_loads_existing_mappings() {
        let (storage, _dir) = test_storage();

        // Register directly via storage (simulating pre-existing data)
        let claim = test_claim("klv1device666", "klv1wallet666");
        storage.register_device(&claim).unwrap();

        // New resolver with cold cache
        let resolver = IdentityResolver::new(storage);
        assert_eq!(resolver.cache_size(), 0);

        let warmed = resolver.warm_cache().unwrap();
        assert_eq!(warmed, 1);
        assert_eq!(resolver.cache_size(), 1);

        // Should resolve from cache without DB hit
        let result = resolver.resolve("klv1device666").unwrap();
        assert_eq!(result, "klv1wallet666");
    }

    #[test]
    fn idempotent_registration() {
        let (storage, _dir) = test_storage();
        let resolver = IdentityResolver::new(storage);

        let claim = test_claim("klv1device777", "klv1wallet777");
        resolver.register_device(&claim).unwrap();
        resolver.register_device(&claim).unwrap(); // same again

        let devices = resolver.list_devices("klv1wallet777").unwrap();
        assert_eq!(devices.len(), 1);
    }

    // A claim stored with a far-future time (synced before 0.148.1 bounded
    // it) must not outlast an on-chain revoke.
    #[test]
    fn a_far_future_claim_does_not_outlast_an_on_chain_revoke() {
        let (storage, _dir) = test_storage();
        let r = IdentityResolver::new(storage);
        let mut claim = test_claim("klv1devicefuture", "klv1walletfuture");
        claim.registered_at = 4_000_000_000_000;
        r.register_device(&claim).unwrap();
        assert!(r.revoke_device_from_chain("klv1devicefuture", "klv1walletfuture", 1_700_000_000_000).unwrap());
    }

    // A legitimate live claim is at most `MAX_TIMESTAMP_DRIFT_MS` ahead and
    // still wins against an older on-chain revoke.
    #[test]
    fn a_claim_inside_the_drift_window_outlasts_an_older_on_chain_revoke() {
        let (storage, _dir) = test_storage();
        let r = IdentityResolver::new(storage);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
        let mut claim = test_claim("klv1deviceedge", "klv1walletedge");
        claim.registered_at = now + crate::messages::envelope::MAX_TIMESTAMP_DRIFT_MS - 60_000;
        r.register_device(&claim).unwrap();
        assert!(!r.revoke_device_from_chain("klv1deviceedge", "klv1walletedge", now - 1_000).unwrap());
    }
}
