//! What shows that a wallet itself linked a device (l2-node 0.158.0).

use std::collections::HashMap;

use anyhow::Result;

use super::rocks::Storage;
use super::schema::{self, cf};

/// Envelope index rows read per page, and at most counted per wallet.
const ENVELOPE_PAGE: usize = 256;
const MAX_WALLET_DELEGATIONS: usize = 10_000;

/// One wallet's own delegations and on-chain revocations, read once so that a
/// startup pass over many of its devices stays linear.
///
/// A reason to KEEP a link only: signatures are not re-checked (older claim
/// formats would fail today's verification). It relies on a router invariant:
/// a `DeviceDelegation` is stored and indexed only after both its signatures
/// were verified. Wherever the result must itself prove a delegation, use
/// `private_channel_sync::lookup_pop_delegations`.
///
/// Keys are lowercase hex device keys, times are milliseconds.
pub struct WalletLinkEvidence {
    wallet: String,
    /// Active full on-chain delegations: exact spelling and creation time.
    chain: HashMap<String, Vec<(String, u64)>>,
    /// Latest on-chain revocation, from the anchored mirror. A revoke the node
    /// ignored because the link row was newer left no tombstone.
    chain_revoked: HashMap<String, u64>,
    /// Newest stored `DeviceDelegation` authored by the wallet itself.
    signed: HashMap<String, u64>,
}

#[cfg(test)]
thread_local! {
    /// How often this test thread read a wallet's evidence from storage.
    pub(crate) static LOADS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl WalletLinkEvidence {
    /// The evidence for `wallet`, from `cache` if that is the wallet it holds.
    /// Valid while the wallet's delegations do not change.
    pub fn cached<'a>(cache: &'a mut Option<Self>, storage: &Storage, wallet: &str) -> Result<&'a Self> {
        let evidence = match cache.take() {
            Some(e) if e.wallet == wallet => e,
            _ => Self::load(storage, wallet)?,
        };
        Ok(cache.insert(evidence))
    }

    fn load(storage: &Storage, wallet: &str) -> Result<Self> {
        use crate::storage::anchored_state::{delegation_key, AnchoredDelegation};
        #[cfg(test)]
        LOADS.set(LOADS.get() + 1);
        let mut chain: HashMap<String, Vec<(String, u64)>> = HashMap::new();
        let prefix = schema::encode_delegation_key(wallet, "");
        for (_, raw) in storage.prefix_iter_cf(cf::DELEGATIONS, &prefix, usize::MAX)? {
            let Ok(d) = serde_json::from_slice::<crate::chain::types::DelegationRecord>(&raw) else { continue };
            if d.active && crate::chain::types::delegation_grants_full_identity(d.permissions, d.expires_at) {
                let at = d.created_at.saturating_mul(1000);
                chain.entry(d.device_pub_key.to_ascii_lowercase()).or_default().push((d.device_pub_key, at));
            }
        }
        let mut chain_revoked: HashMap<String, u64> = HashMap::new();
        for (_, raw) in storage.prefix_iter_cf(cf::ANCHORED_STATE, &delegation_key(wallet, ""), usize::MAX)? {
            let Ok(d) = serde_json::from_slice::<AnchoredDelegation>(&raw) else { continue };
            if d.revoked_at != 0 {
                let at = chain_revoked.entry(d.device_key.to_ascii_lowercase()).or_default();
                *at = (*at).max(d.revoked_at.saturating_mul(1000));
            }
        }
        Ok(Self { wallet: wallet.to_string(), chain, chain_revoked, signed: Self::load_signed(storage, wallet)? })
    }

    /// Bounded: past [`MAX_WALLET_DELEGATIONS`] the newest ones are not seen
    /// (no honest wallet links devices that often). Device-authored ones, which
    /// older versions accepted, are skipped and not counted, so they cannot
    /// push out the wallet's own.
    fn load_signed(storage: &Storage, wallet: &str) -> Result<HashMap<String, u64>> {
        use crate::messages::types::{DeviceDelegationPayload, MessageType};
        let mut signed: HashMap<String, u64> = HashMap::new();
        let mut prefix = schema::identity_envelope_prefix(wallet);
        prefix.push(MessageType::DeviceDelegation as u8);
        let mut cursor = prefix.clone();
        let mut counted = 0;
        loop {
            let rows = storage.prefix_iter_cf_after(cf::IDENTITY_ENVELOPES, &cursor, &prefix, ENVELOPE_PAGE)?;
            for (key, _) in &rows {
                let Some(msg_id) = key.len().checked_sub(32).and_then(|at| <[u8; 32]>::try_from(&key[at..]).ok())
                else {
                    continue;
                };
                let Some(raw) = storage.get_message(&msg_id)? else { continue };
                let Ok(env) = rmp_serde::from_slice::<crate::messages::envelope::Envelope>(&raw) else { continue };
                if env.msg_type != MessageType::DeviceDelegation || env.author != wallet {
                    continue;
                }
                counted += 1;
                if let Ok(p) = rmp_serde::from_slice::<DeviceDelegationPayload>(&env.payload) {
                    let at = signed.entry(p.device_pub_key.to_ascii_lowercase()).or_default();
                    *at = (*at).max(env.timestamp);
                }
            }
            if counted >= MAX_WALLET_DELEGATIONS {
                tracing::warn!(wallet, "more stored device delegations than are searched; the newest are ignored");
                return Ok(signed);
            }
            match rows.last() {
                Some((key, _)) if rows.len() == ENVELOPE_PAGE => cursor = key.clone(),
                _ => return Ok(signed),
            }
        }
    }

    /// The wallet's latest on-chain revocation of `device_hex` (any spelling).
    pub fn chain_revoked_at(&self, device_hex: &str) -> Option<u64> {
        self.chain_revoked.get(&device_hex.to_ascii_lowercase()).copied()
    }

    /// When the wallet last linked `device_hex` (any spelling) by a delegation
    /// that neither `tombstone` (`Storage::get_device_revoked_at_for`) nor an
    /// on-chain revocation ends; `None` if there is no such delegation.
    ///
    /// An on-chain delegation in the same second as the revocation counts as a
    /// re-delegation, like in `IdentityResolver::apply_chain_delegation`. The
    /// one spelled exactly `ended` is ignored.
    pub fn linked_at(&self, device_hex: &str, tombstone: Option<u64>, ended: Option<&str>) -> Option<u64> {
        let device = device_hex.to_ascii_lowercase();
        // `None` sorts below every time.
        let revoked = tombstone.max(self.chain_revoked.get(&device).copied());
        let signed = self.signed.get(&device).copied().filter(|at| Some(*at) > revoked);
        let chain = self.chain.get(&device).into_iter().flatten();
        let chain = chain.filter(|(key, at)| Some(key.as_str()) != ended && Some(*at) >= revoked).map(|(_, at)| *at);
        signed.max(chain.max())
    }
}
