//! Proof that a node and its separate anchoring wallet belong together
//! (spec 12 §4.5).
//!
//! The registry lists the wallet that anchors. A node that anchors with its
//! identity key can be checked against it, because its `node_id` is computed
//! from that key. With a separate `[anchoring] wallet_key` the registry does
//! not reveal the `node_id`, so the node states the link and both keys sign:
//!
//! - the **wallet** signs once at the start; its key is not kept for this;
//! - the **node** signs each answer together with the time. Without that, a
//!   wallet that was replaced, also after a theft, could present the old
//!   statement for ever and collect logins that are valid at the node.

use ed25519_dalek::SigningKey;
#[cfg(test)]
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

use super::signing::sign_klever_message;
#[cfg(test)]
use super::{address_to_verifying_key, signing::verify_klever_message};
use super::{compute_node_id, pubkey_to_address, CryptoError};

/// A node signature older than this, or this far in the future, proves nothing.
#[cfg(test)]
pub const MAX_AGE_MS: u64 = 10 * 60 * 1000;

/// What the wallet signs (Klever message format).
fn wallet_text(network: &str, node_id: &str, wallet: &str) -> String {
    format!("ogmara-anchor-wallet:v1:{network}:{node_id}:{wallet}")
}

/// What the node signs (Klever message format).
fn node_text(network: &str, node_id: &str, wallet: &str, timestamp: u64) -> String {
    format!("ogmara-anchor-node:v1:{network}:{node_id}:{wallet}:{timestamp}")
}

/// The statement as served in `GET /api/v1/network/identity`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnchorWalletProof {
    /// The `klv1…` address that is registered and anchors.
    pub wallet: String,
    /// The ID the node reports in `/health`.
    pub node_id: String,
    /// The node's identity key (hex); `node_id` is computed from it.
    pub node_public_key: String,
    /// When the node signed (Unix ms).
    pub timestamp: u64,
    /// Signature of the wallet (hex).
    pub wallet_signature: String,
    /// Signature of the node's identity key (hex).
    pub node_signature: String,
}

/// Makes [`AnchorWalletProof`]s. Holds the node's identity key, never the
/// wallet's.
pub struct AnchorWalletLink {
    node_key: SigningKey,
    network: String,
    node_id: String,
    wallet: String,
    wallet_signature: String,
}

impl AnchorWalletLink {
    /// `None` when both keys are the same: the registry then proves the ID.
    pub fn new(
        node_key: &SigningKey,
        wallet_key: &SigningKey,
        network: &str,
    ) -> Result<Option<Self>, CryptoError> {
        if node_key.verifying_key() == wallet_key.verifying_key() {
            return Ok(None);
        }
        let node_id = compute_node_id(&node_key.verifying_key());
        let wallet = pubkey_to_address(&wallet_key.verifying_key())?;
        let text = wallet_text(network, &node_id, &wallet);
        let wallet_signature =
            hex::encode(sign_klever_message(wallet_key, text.as_bytes()).to_bytes());
        Ok(Some(Self {
            node_key: node_key.clone(),
            network: network.to_string(),
            node_id,
            wallet,
            wallet_signature,
        }))
    }

    /// The statement, signed by the node for the time `now_ms`.
    pub fn proof(&self, now_ms: u64) -> AnchorWalletProof {
        let text = node_text(&self.network, &self.node_id, &self.wallet, now_ms);
        AnchorWalletProof {
            wallet: self.wallet.clone(),
            node_id: self.node_id.clone(),
            node_public_key: hex::encode(self.node_key.verifying_key().as_bytes()),
            timestamp: now_ms,
            wallet_signature: self.wallet_signature.clone(),
            node_signature: hex::encode(
                sign_klever_message(&self.node_key, text.as_bytes()).to_bytes(),
            ),
        }
    }
}

/// Only clients check the proof; here it serves the tests.
#[cfg(test)]
impl AnchorWalletProof {
    /// Whether both keys signed this link for `network` and the node did so
    /// recently. This is the reference for clients, which MUST also check that
    /// `wallet` is registered with the host they reached the node under, and
    /// that `node_id` is the one from `/health`.
    pub fn verify(&self, network: &str, now_ms: u64) -> Result<(), CryptoError> {
        if self.timestamp.abs_diff(now_ms) > MAX_AGE_MS {
            return Err(CryptoError::InvalidSignature);
        }
        let node_key = decode_key(&self.node_public_key)?;
        if compute_node_id(&node_key) != self.node_id {
            return Err(CryptoError::InvalidSignature);
        }
        // Only the wallet spelling: `ogd1…` addresses decode as well.
        let wallet_key = address_to_verifying_key(&self.wallet)?;
        if pubkey_to_address(&wallet_key)? != self.wallet {
            return Err(CryptoError::InvalidAddress(self.wallet.clone()));
        }
        verify_klever_message(
            &wallet_key,
            wallet_text(network, &self.node_id, &self.wallet).as_bytes(),
            &decode_signature(&self.wallet_signature)?,
        )?;
        verify_klever_message(
            &node_key,
            node_text(network, &self.node_id, &self.wallet, self.timestamp).as_bytes(),
            &decode_signature(&self.node_signature)?,
        )
    }
}

#[cfg(test)]
fn decode_key(hex_key: &str) -> Result<VerifyingKey, CryptoError> {
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(hex_key, &mut bytes)
        .map_err(|e| CryptoError::InvalidPublicKey(e.to_string()))?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| CryptoError::InvalidPublicKey(e.to_string()))
}

#[cfg(test)]
fn decode_signature(hex_signature: &str) -> Result<Signature, CryptoError> {
    let mut bytes = [0u8; 64];
    hex::decode_to_slice(hex_signature, &mut bytes).map_err(|_| CryptoError::InvalidSignature)?;
    Ok(Signature::from_bytes(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_798_500_000_000;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn proof(node: u8, wallet: u8) -> AnchorWalletProof {
        AnchorWalletLink::new(&key(node), &key(wallet), "testnet").unwrap().unwrap().proof(NOW)
    }

    #[test]
    fn a_genuine_link_verifies() {
        let p = proof(1, 2);
        assert_eq!(p.node_id, compute_node_id(&key(1).verifying_key()));
        assert_eq!(p.wallet, pubkey_to_address(&key(2).verifying_key()).unwrap());
        p.verify("testnet", NOW).unwrap();
        p.verify("testnet", NOW + MAX_AGE_MS).unwrap();
    }

    #[test]
    fn no_link_when_the_identity_key_anchors() {
        assert!(AnchorWalletLink::new(&key(1), &key(1), "testnet").unwrap().is_none());
    }

    #[test]
    fn bound_to_network_and_time() {
        let p = proof(1, 2);
        assert!(p.verify("mainnet", NOW).is_err());
        assert!(p.verify("testnet", NOW + MAX_AGE_MS + 1).is_err());
        assert!(p.verify("testnet", NOW - MAX_AGE_MS - 1).is_err());
        // An old statement can't be given a new time.
        let later = NOW + 10 * MAX_AGE_MS;
        assert!(AnchorWalletProof { timestamp: later, ..p }.verify("testnet", later).is_err());
    }

    /// A registered operator must not get logins for somebody else's node, and
    /// a node must not claim somebody else's wallet.
    #[test]
    fn neither_side_can_claim_the_other_alone() {
        let victim = proof(1, 2);
        let hostile = proof(3, 4);
        // Wallet 4 claims node 1.
        let claims_node = AnchorWalletProof {
            node_id: victim.node_id.clone(),
            node_public_key: victim.node_public_key.clone(),
            ..hostile.clone()
        };
        assert!(claims_node.verify("testnet", NOW).is_err());
        // The same with the node's genuine signature for its own wallet.
        let copied = AnchorWalletProof { node_signature: victim.node_signature.clone(), ..claims_node };
        assert!(copied.verify("testnet", NOW).is_err());
        // Node 3 claims wallet 2.
        let claims_wallet = AnchorWalletProof {
            wallet: victim.wallet.clone(),
            wallet_signature: victim.wallet_signature.clone(),
            ..hostile.clone()
        };
        assert!(claims_wallet.verify("testnet", NOW).is_err());
        // Another ID next to a genuine key.
        let other_id = AnchorWalletProof { node_id: victim.node_id, ..hostile };
        assert!(other_id.verify("testnet", NOW).is_err());
    }

    #[test]
    fn malformed_fields_are_refused() {
        let p = proof(1, 2);
        let device = super::super::device_pubkey_to_address(&key(2).verifying_key()).unwrap();
        for bad in [
            AnchorWalletProof { wallet: device, ..p.clone() },
            AnchorWalletProof { wallet: String::new(), ..p.clone() },
            AnchorWalletProof { node_public_key: "zz".into(), ..p.clone() },
            AnchorWalletProof { wallet_signature: "00".into(), ..p.clone() },
            AnchorWalletProof { node_signature: "00".repeat(64), ..p.clone() },
        ] {
            assert!(bad.verify("testnet", NOW).is_err());
        }
    }
}
