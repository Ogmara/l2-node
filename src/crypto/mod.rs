//! Cryptographic primitives for the Ogmara protocol.
//!
//! Implements Ed25519 signing/verification in all three formats:
//! - Klever message signing (wallet UI, auth headers)
//! - Klever transaction signing (on-chain operations)
//! - Ogmara protocol signing (node-to-node L2 messages)
//!
//! Also provides Keccak-256 hashing, bech32 address encoding, and
//! X25519 key derivation for DM encryption.

pub mod anchor_link;
pub mod merkle;
pub mod signing;

use ed25519_dalek::{SigningKey, VerifyingKey};
use sha3::{Digest, Keccak256};
use thiserror::Error;

/// Bech32 human-readable prefix for Klever wallet addresses (klv1...).
pub const WALLET_HRP: &str = "klv";

/// Bech32 human-readable prefix for Ogmara device key addresses (ogd1...).
/// Device keys are ephemeral Ed25519 keys delegated by a wallet.
/// Using a distinct prefix prevents confusion with wallet addresses.
pub const DEVICE_HRP: &str = "ogd";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid signature")]
    InvalidSignature,
    #[error("invalid public key: {0}")]
    InvalidPublicKey(String),
    #[error("invalid address: {0}")]
    InvalidAddress(String),
    #[error("invalid key length: expected {expected}, got {got}")]
    InvalidKeyLength { expected: usize, got: usize },
    #[error("bech32 encoding error: {0}")]
    Bech32Error(String),
    /// A signature algorithm this node does not admit (protocol §4.1.7).
    #[error("unsupported signature algorithm")]
    UnsupportedSigAlg,
}

/// Compute Keccak-256 hash of the given data.
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(data);
    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    hash
}

/// Derive a Klever wallet address (klv1...) from an Ed25519 public key.
pub fn pubkey_to_address(pubkey: &VerifyingKey) -> Result<String, CryptoError> {
    address_from_bytes(pubkey.as_bytes())
}

/// Encode the 32 bytes of an on-chain address as `klv1...`. They need not be
/// a valid Ed25519 key: contracts have addresses too.
pub fn address_from_bytes(bytes: &[u8; 32]) -> Result<String, CryptoError> {
    let hrp = bech32::Hrp::parse(WALLET_HRP).expect("valid hrp");
    bech32::encode::<bech32::Bech32>(hrp, bytes)
        .map_err(|e| CryptoError::Bech32Error(e.to_string()))
}

/// Derive an Ogmara device address (ogd1...) from an Ed25519 public key.
///
/// Device keys are ephemeral keys delegated by a wallet. The distinct `ogd`
/// prefix makes them visually distinguishable from wallet addresses (`klv1`).
pub fn device_pubkey_to_address(pubkey: &VerifyingKey) -> Result<String, CryptoError> {
    let hrp = bech32::Hrp::parse(DEVICE_HRP).expect("valid hrp");
    bech32::encode::<bech32::Bech32>(hrp, pubkey.as_bytes())
        .map_err(|e| CryptoError::Bech32Error(e.to_string()))
}

/// Decode a bech32 address (klv1... or ogd1...) to raw 32-byte public key bytes.
///
/// Accepts both Klever wallet addresses and Ogmara device addresses.
pub fn address_to_pubkey_bytes(address: &str) -> Result<[u8; 32], CryptoError> {
    let (hrp, data) = bech32::decode(address)
        .map_err(|e| CryptoError::InvalidAddress(e.to_string()))?;

    let hrp_str = hrp.as_str();
    if hrp_str != WALLET_HRP && hrp_str != DEVICE_HRP {
        return Err(CryptoError::InvalidAddress(format!(
            "expected '{}' or '{}' prefix, got '{}'",
            WALLET_HRP, DEVICE_HRP, hrp_str
        )));
    }

    if data.len() != 32 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 32,
            got: data.len(),
        });
    }

    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&data);
    Ok(bytes)
}

/// Decode a bech32 address (klv1... or ogd1...) to a VerifyingKey.
pub fn address_to_verifying_key(address: &str) -> Result<VerifyingKey, CryptoError> {
    let bytes = address_to_pubkey_bytes(address)?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|e| CryptoError::InvalidPublicKey(e.to_string()))
}

/// Check whether an address uses the device HRP (ogd1...).
pub fn is_device_address(address: &str) -> bool {
    address.starts_with("ogd1")
}

/// Compute the Ogmara `node_id` (`Base58(SHA-256(pubkey)[:20])`) directly
/// from a `VerifyingKey`. Moved here from `node.rs` (was private,
/// `&SigningKey`-only) so callers that only ever hold a `VerifyingKey`
/// reconstructed from wire bytes — e.g. `network::dm_sync`'s W5
/// wallet-claim verification, which never has a private key — can compute
/// the same `node_id` a client learns from `GET /api/v1/health`.
pub fn compute_node_id(pubkey: &VerifyingKey) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(pubkey.as_bytes());
    bs58::encode(&hash[..20]).into_string()
}

/// Derive the Ogmara `node_id` (Base58-encoded SHA-256[..20] of the
/// 32-byte raw public key) from a bech32 wallet/device address. This
/// matches the derivation used by `NodeAnnouncement` (verifying that
/// `payload.node_id == derived(author)` in
/// [`crate::messages::router`]), the snapshot envelope authorship
/// path, and the on-startup `node_id` computation in
/// [`crate::node`]. Centralised in one helper so callers don't drift.
///
/// Used by the v0.46.7 media peer-fallback path: SC `getActiveNodes`
/// returns klv1 wallet addresses; the local `PEER_DIRECTORY` (where
/// `NodeAnnouncement` REST-endpoint records live) is keyed by
/// `node_id`. This helper bridges the two ID spaces deterministically
/// without any round-trip.
pub fn address_to_node_id(address: &str) -> Result<String, CryptoError> {
    let pubkey_bytes = address_to_pubkey_bytes(address)?;
    let vk = VerifyingKey::from_bytes(&pubkey_bytes)
        .map_err(|e| CryptoError::InvalidPublicKey(e.to_string()))?;
    Ok(compute_node_id(&vk))
}

/// Generate a new random Ed25519 key pair (node identity, tests).
///
/// 32 bytes from the operating system's CSPRNG as the secret key — exactly
/// what `SigningKey::generate` does. ed25519-dalek 3.x (l2-node 0.156.0)
/// takes a rand_core 0.10 RNG, while the node's `rand` stays on 0.8; filling
/// the bytes here keeps one key-generation path for both.
pub fn generate_keypair() -> SigningKey {
    use rand::RngCore;
    let mut secret = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut secret);
    let key = SigningKey::from_bytes(&secret);
    // The key holds its own copy (ZeroizeOnDrop); clear the stack one, like
    // the other key-handling sites (code audit 3C N2).
    secret.fill(0);
    std::hint::black_box(&secret);
    key
}

/// Compute a deterministic DM conversation ID from two Klever addresses.
///
/// Sorts the addresses lexicographically and hashes them with Keccak-256.
/// Both the Rust and TypeScript implementations must produce identical output.
pub fn compute_conversation_id(addr_a: &str, addr_b: &str) -> [u8; 32] {
    let (first, second) = if addr_a <= addr_b {
        (addr_a, addr_b)
    } else {
        (addr_b, addr_a)
    };
    let mut data = Vec::with_capacity(first.len() + second.len());
    data.extend_from_slice(first.as_bytes());
    data.extend_from_slice(second.as_bytes());
    keccak256(&data)
}

/// Compute a deterministic 32-byte key scope for an encrypted channel (P2 OECK).
///
/// `keccak256("ogmara-channel-scope-v1" || channel_id_be8)`. The domain prefix
/// keeps it disjoint from DM `conversation_id` scopes (which hash bech32 address
/// strings) so the two key spaces can never collide. Both the Rust and TypeScript
/// implementations must produce identical output.
pub fn compute_channel_scope(channel_id: u64) -> [u8; 32] {
    const DOMAIN: &[u8] = b"ogmara-channel-scope-v1";
    let mut data = Vec::with_capacity(DOMAIN.len() + 8);
    data.extend_from_slice(DOMAIN);
    data.extend_from_slice(&channel_id.to_be_bytes());
    keccak256(&data)
}

/// Compute the message ID (protocol v2, audit 2026-08-16 C1):
/// `Keccak-256(network_id_len(1) + network_id + author_pubkey + payload_bytes + timestamp_bytes)`.
///
/// Folding `network_id` ("testnet"/"mainnet") in here means a msg_id computed
/// on one network can never equal the msg_id the same bytes would produce on
/// another — a replayed envelope fails `verify_msg_id` before signature
/// verification is even attempted, independent of the domain-separated
/// signing preimage (`signing::ogmara_signed_bytes`) also binding the network.
pub fn compute_msg_id(
    network_id: &str,
    author_pubkey: &[u8; 32],
    payload_bytes: &[u8],
    timestamp: u64,
) -> [u8; 32] {
    let network_bytes = network_id.as_bytes();
    let mut data =
        Vec::with_capacity(1 + network_bytes.len() + 32 + payload_bytes.len() + 8);
    data.push(network_bytes.len() as u8);
    data.extend_from_slice(network_bytes);
    data.extend_from_slice(author_pubkey);
    data.extend_from_slice(payload_bytes);
    data.extend_from_slice(&timestamp.to_be_bytes());
    keccak256(&data)
}

#[cfg(test)]
mod channel_scope_tests {
    use super::*;

    #[test]
    fn channel_scope_is_deterministic() {
        assert_eq!(compute_channel_scope(42), compute_channel_scope(42));
    }

    #[test]
    fn channel_scope_differs_per_channel() {
        assert_ne!(compute_channel_scope(1), compute_channel_scope(2));
    }

    #[test]
    fn channel_scope_domain_separated_from_dm() {
        // A DM conversation_id hashes bech32 address strings; a channel scope hashes
        // a domain tag + u64. They must never collide for any plausible input.
        let dm = compute_conversation_id("klv1aaaa", "klv1bbbb");
        assert_ne!(dm, compute_channel_scope(0));
        assert_ne!(dm, compute_channel_scope(1));
    }

    #[test]
    fn channel_scope_known_answer() {
        // Lock the wire format: keccak256("ogmara-channel-scope-v1" || 1u64_be).
        use sha3::{Digest, Keccak256};
        let mut h = Keccak256::new();
        h.update(b"ogmara-channel-scope-v1");
        h.update(1u64.to_be_bytes());
        let expected: [u8; 32] = h.finalize().into();
        assert_eq!(compute_channel_scope(1), expected);
    }
}

#[cfg(test)]
mod node_id_tests {
    use super::*;

    #[test]
    fn compute_node_id_matches_address_to_node_id() {
        // Locks the two derivations together (audit W5): `dm_sync` computes
        // node_id from a `VerifyingKey` it only ever has as wire bytes,
        // while other callers derive it from a bech32 address — they must
        // never drift apart.
        let sk = generate_keypair();
        let vk = sk.verifying_key();
        let address = pubkey_to_address(&vk).unwrap();
        assert_eq!(compute_node_id(&vk), address_to_node_id(&address).unwrap());
    }
}
