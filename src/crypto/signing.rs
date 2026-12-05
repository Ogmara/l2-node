//! Ed25519 signature creation and verification in all Ogmara signing formats.
//!
//! Three formats (see protocol spec 4.1):
//! - Klever message: prefix + length + message → Keccak-256 → Ed25519
//! - Klever transaction: Ed25519 sign raw tx_hash directly
//! - Ogmara protocol: domain separator + envelope fields → Keccak-256 → Ed25519

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use super::{keccak256, CryptoError};

/// The Klever message signing prefix (from kos-rs).
/// `\x17` is 23 in decimal, matching the byte length of "Klever Signed Message:\n".
const KLEVER_MSG_PREFIX: &[u8] = b"\x17Klever Signed Message:\n";

/// The Ogmara protocol domain separator.
const OGMARA_DOMAIN_SEP: &[u8] = b"ogmara-msg:";

// --- Klever Message Signing (4.1.1) ---

/// Prepare a message for Klever message signing: prefix + length + message → Keccak-256.
pub fn klever_message_hash(message: &[u8]) -> [u8; 32] {
    let length_str = message.len().to_string();
    let mut data = Vec::with_capacity(KLEVER_MSG_PREFIX.len() + length_str.len() + message.len());
    data.extend_from_slice(KLEVER_MSG_PREFIX);
    data.extend_from_slice(length_str.as_bytes());
    data.extend_from_slice(message);
    keccak256(&data)
}

/// Sign a message using the Klever message signing format.
pub fn sign_klever_message(signing_key: &SigningKey, message: &[u8]) -> Signature {
    let hash = klever_message_hash(message);
    signing_key.sign(&hash)
}

/// Verify a Klever message signature (Ed25519; through the single
/// dispatch point [`verify_author_signature`]).
pub fn verify_klever_message(
    verifying_key: &VerifyingKey,
    message: &[u8],
    signature: &Signature,
) -> Result<(), CryptoError> {
    verify_author_signature(
        None,
        verifying_key.as_bytes(),
        None,
        AuthorPreimage::KleverMessage(message),
        &signature.to_bytes(),
    )
}

// --- Ogmara Protocol Signing (4.1.3) ---

/// Build the signed bytes for an Ogmara protocol message.
///
/// Format (protocol v2, audit 2026-08-16 C1): "ogmara-msg:" + network_id_len(1) +
/// network_id + version(1) + msg_type(1) + msg_id(32) + timestamp(8) + payload.
/// `network_id` ("testnet"/"mainnet") binds the signature to a single Klever
/// network so a captured envelope from one network cannot be replayed as
/// valid on another — the two networks share the same wallet keys.
pub fn ogmara_signed_bytes(
    network_id: &str,
    version: u8,
    msg_type: u8,
    msg_id: &[u8; 32],
    timestamp: u64,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let network_bytes = network_id.as_bytes();
    let mut data = Vec::with_capacity(
        OGMARA_DOMAIN_SEP.len() + 1 + network_bytes.len() + 1 + 1 + 32 + 8 + payload_bytes.len(),
    );
    data.extend_from_slice(OGMARA_DOMAIN_SEP);
    data.push(network_bytes.len() as u8);
    data.extend_from_slice(network_bytes);
    data.push(version);
    data.push(msg_type);
    data.extend_from_slice(msg_id);
    data.extend_from_slice(&timestamp.to_be_bytes());
    data.extend_from_slice(payload_bytes);
    data
}

/// Sign an Ogmara protocol message.
pub fn sign_ogmara_message(
    signing_key: &SigningKey,
    network_id: &str,
    version: u8,
    msg_type: u8,
    msg_id: &[u8; 32],
    timestamp: u64,
    payload_bytes: &[u8],
) -> Signature {
    let signed_bytes =
        ogmara_signed_bytes(network_id, version, msg_type, msg_id, timestamp, payload_bytes);
    let hash = keccak256(&signed_bytes);
    signing_key.sign(&hash)
}

/// Verify an Ogmara protocol message signature (Ed25519; through
/// [`verify_author_signature`], which the router calls directly with the
/// envelope's `sig_alg`).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn verify_ogmara_message(
    verifying_key: &VerifyingKey,
    network_id: &str,
    version: u8,
    msg_type: u8,
    msg_id: &[u8; 32],
    timestamp: u64,
    payload_bytes: &[u8],
    signature: &Signature,
) -> Result<(), CryptoError> {
    let signed_bytes =
        ogmara_signed_bytes(network_id, version, msg_type, msg_id, timestamp, payload_bytes);
    verify_author_signature(
        None,
        verifying_key.as_bytes(),
        None,
        AuthorPreimage::Ogmara(&signed_bytes),
        &signature.to_bytes(),
    )
}

// --- Signature agility (protocol §4.1.7) ---

/// What an account key signed (protocol §4.1.1 / §4.1.3).
#[derive(Debug, Clone, Copy)]
pub enum AuthorPreimage<'a> {
    /// Ogmara protocol format: `Keccak-256(bytes)` is signed, `bytes` being
    /// [`ogmara_signed_bytes`] (device / built-in wallet keys).
    Ogmara(&'a [u8]),
    /// Klever message format: prefix + length + bytes → Keccak-256 (wallet
    /// `signMessage`: claims, auth headers, wallet-signed envelopes).
    KleverMessage(&'a [u8]),
}

/// The single dispatch point for every signature made by an ACCOUNT key — a
/// wallet (`klv1…`) or a delegated device (`ogd1…`), given as its 32 key
/// bytes (the decoded address; protocol §4.1.7 rule 3), so admitting an
/// algorithm later is one change.
///
/// Only Ed25519 is admitted: `sig_alg` absent, `signer_pk` absent,
/// `author_key` is the Ed25519 key, `signature` is 64 bytes. Any
/// `sig_alg` or `signer_pk` returns [`CryptoError::UnsupportedSigAlg`]
/// before any signature work. Behaviour for Ed25519 is exactly the per-format
/// verifiers' (`verify_ogmara_message`, `verify_klever_message`).
///
/// The per-format helpers ([`verify_klever_message`], [`verify_auth_header`],
/// and the test-only `verify_ogmara_message`) are thin Ed25519
/// wrappers over [`verify_author_signature`], so every claim, auth
/// header and node-request signature in the node passes this one point;
/// only the envelope check (`MessageRouter::verify_signature`) carries a
/// real `sig_alg`. Outside it: records signed by a libp2p node identity
/// (presence, hot topics — `libp2p::identity::PublicKey::verify`) and the
/// snapshot manifest (`verify_strict`); their agility follows libp2p.
pub fn verify_author_signature(
    sig_alg: Option<u16>,
    author_key: &[u8; 32],
    signer_pk: Option<&[u8]>,
    preimage: AuthorPreimage<'_>,
    signature: &[u8],
) -> Result<(), CryptoError> {
    // Any agility field is "unsupported", never "invalid" (protocol
    // §4.1.7 rule 1): an older node accepts such bytes, so this must stay a
    // neutral refusal even if a caller ever reaches here first.
    if sig_alg.is_some() || signer_pk.is_some() {
        return Err(CryptoError::UnsupportedSigAlg);
    }
    let verifying_key =
        VerifyingKey::from_bytes(author_key).map_err(|e| CryptoError::InvalidPublicKey(e.to_string()))?;
    let signature = Signature::from_slice(signature).map_err(|_| CryptoError::InvalidSignature)?;
    let hash = match preimage {
        AuthorPreimage::Ogmara(bytes) => keccak256(bytes),
        AuthorPreimage::KleverMessage(message) => klever_message_hash(message),
    };
    verifying_key
        .verify(&hash, &signature)
        .map_err(|_| CryptoError::InvalidSignature)
}

// --- Klever Transaction Signing (4.1.2) ---

/// Sign a raw transaction hash (no prefix, no Keccak wrapper).
pub fn sign_tx_hash(signing_key: &SigningKey, tx_hash: &[u8; 32]) -> Signature {
    signing_key.sign(tx_hash)
}

/// Verify a transaction hash signature.
#[cfg(test)]
pub fn verify_tx_hash(
    verifying_key: &VerifyingKey,
    tx_hash: &[u8; 32],
    signature: &Signature,
) -> Result<(), CryptoError> {
    verifying_key
        .verify(tx_hash, signature)
        .map_err(|_| CryptoError::InvalidSignature)
}

// --- Auth Header Signing (L2 node spec 4.2) ---

/// Build the auth string for REST/WS API authentication.
///
/// Format (v2, audit 2026-06-07 host-binding):
///   "ogmara-auth:" + network + ":" + node_id + ":" + nonce + ":"
///                  + timestamp + ":" + method + ":" + path
///
/// Binding `network` + `node_id` defeats cross-node replay: a signature
/// captured for one node fails verification on any other node (different
/// node_id) or network. The client-chosen single-use `nonce` (tracked by
/// the verifier for the freshness window) defeats same-node replay.
pub fn build_auth_string(
    network: &str,
    node_id: &str,
    nonce: &str,
    timestamp: u64,
    method: &str,
    path: &str,
) -> String {
    format!("ogmara-auth:{network}:{node_id}:{nonce}:{timestamp}:{method}:{path}")
}

/// Sign an auth header using Klever message format (clients do this;
/// the node only verifies, so this is the tests' counterpart).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn sign_auth_header(
    signing_key: &SigningKey,
    network: &str,
    node_id: &str,
    nonce: &str,
    timestamp: u64,
    method: &str,
    path: &str,
) -> Signature {
    let auth_string = build_auth_string(network, node_id, nonce, timestamp, method, path);
    sign_klever_message(signing_key, auth_string.as_bytes())
}

/// Verify an auth header signature.
#[allow(clippy::too_many_arguments)]
pub fn verify_auth_header(
    verifying_key: &VerifyingKey,
    network: &str,
    node_id: &str,
    nonce: &str,
    timestamp: u64,
    method: &str,
    path: &str,
    signature: &Signature,
) -> Result<(), CryptoError> {
    let auth_string = build_auth_string(network, node_id, nonce, timestamp, method, path);
    verify_klever_message(verifying_key, auth_string.as_bytes(), signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    /// Two generated keys differ (code audit 3C N6: a constant key would
    /// pass every other test).
    #[test]
    fn generated_keys_differ() {
        assert_ne!(test_keypair().to_bytes(), test_keypair().to_bytes());
    }

    /// The single dispatch point (protocol §4.1.7): any `sig_alg` is refused
    /// before signature work, a stray `signer_pk` is invalid, and Ed25519
    /// verifies exactly as the per-format helpers do.
    #[test]
    fn author_signature_dispatch() {
        let sk = test_keypair();
        let key = sk.verifying_key().to_bytes();
        let msg = b"ogmara-claim:test";
        let sig = sign_klever_message(&sk, msg).to_bytes();
        let klever = AuthorPreimage::KleverMessage(msg);
        assert!(verify_author_signature(None, &key, None, klever, &sig).is_ok());
        assert!(matches!(
            verify_author_signature(Some(1), &[0; 32], None, klever, &[]),
            Err(CryptoError::UnsupportedSigAlg)
        ));
        assert!(matches!(
            verify_author_signature(Some(0), &key, None, klever, &sig),
            Err(CryptoError::UnsupportedSigAlg)
        ));
        assert!(matches!(
            verify_author_signature(None, &key, Some(&[1; 32]), klever, &sig),
            Err(CryptoError::UnsupportedSigAlg)
        ));
        // The two preimage formats are not interchangeable.
        assert!(verify_author_signature(None, &key, None, AuthorPreimage::Ogmara(msg), &sig).is_err());
        let hash_signed = sk.sign(&keccak256(msg)).to_bytes();
        assert!(verify_author_signature(None, &key, None, AuthorPreimage::Ogmara(msg), &hash_signed).is_ok());
        assert!(verify_author_signature(None, &key, None, klever, &sig[..63]).is_err());
    }

    fn test_keypair() -> SigningKey {
        crate::crypto::generate_keypair()
    }

    #[test]
    fn test_klever_message_sign_verify() {
        let key = test_keypair();
        let message = b"Hello Ogmara";
        let sig = sign_klever_message(&key, message);
        assert!(verify_klever_message(&key.verifying_key(), message, &sig).is_ok());
    }

    #[test]
    fn test_klever_message_wrong_key_fails() {
        let key1 = test_keypair();
        let key2 = test_keypair();
        let message = b"Hello Ogmara";
        let sig = sign_klever_message(&key1, message);
        assert!(verify_klever_message(&key2.verifying_key(), message, &sig).is_err());
    }

    #[test]
    fn test_ogmara_protocol_sign_verify() {
        let key = test_keypair();
        let msg_id = [42u8; 32];
        let timestamp = 1234567890u64;
        let payload = b"test payload";

        let sig = sign_ogmara_message(&key, "testnet", 1, 0x01, &msg_id, timestamp, payload);
        assert!(verify_ogmara_message(
            &key.verifying_key(),
            "testnet",
            1,
            0x01,
            &msg_id,
            timestamp,
            payload,
            &sig
        )
        .is_ok());
    }

    #[test]
    fn test_ogmara_protocol_tampered_payload_fails() {
        let key = test_keypair();
        let msg_id = [42u8; 32];
        let timestamp = 1234567890u64;
        let payload = b"test payload";

        let sig = sign_ogmara_message(&key, "testnet", 1, 0x01, &msg_id, timestamp, payload);
        assert!(verify_ogmara_message(
            &key.verifying_key(),
            "testnet",
            1,
            0x01,
            &msg_id,
            timestamp,
            b"tampered",
            &sig,
        )
        .is_err());
    }

    #[test]
    fn test_ogmara_protocol_cross_network_replay_fails() {
        // C1 regression: a signature produced for "testnet" must not verify
        // against the same fields interpreted on "mainnet".
        let key = test_keypair();
        let msg_id = [42u8; 32];
        let timestamp = 1234567890u64;
        let payload = b"test payload";

        let sig = sign_ogmara_message(&key, "testnet", 1, 0x01, &msg_id, timestamp, payload);
        assert!(verify_ogmara_message(
            &key.verifying_key(),
            "mainnet",
            1,
            0x01,
            &msg_id,
            timestamp,
            payload,
            &sig,
        )
        .is_err());
    }

    #[test]
    fn test_auth_header_sign_verify() {
        let key = test_keypair();
        let timestamp = 1234567890u64;
        let sig = sign_auth_header(
            &key, "testnet", "node-abc", "nonce123", timestamp, "GET", "/api/v1/health",
        );
        assert!(verify_auth_header(
            &key.verifying_key(),
            "testnet",
            "node-abc",
            "nonce123",
            timestamp,
            "GET",
            "/api/v1/health",
            &sig,
        )
        .is_ok());
    }

    #[test]
    fn test_auth_header_wrong_node_id_fails() {
        // REGRESSION (audit 2026-06-07 host-binding): a signature made for
        // one node_id must NOT verify against another node_id — this is
        // what stops cross-node replay.
        let key = test_keypair();
        let timestamp = 1234567890u64;
        let sig = sign_auth_header(
            &key, "testnet", "node-A", "n1", timestamp, "GET", "/api/v1/health",
        );
        assert!(verify_auth_header(
            &key.verifying_key(),
            "testnet",
            "node-B", // different node
            "n1",
            timestamp,
            "GET",
            "/api/v1/health",
            &sig,
        )
        .is_err());
    }

    #[test]
    fn test_tx_hash_sign_verify() {
        let key = test_keypair();
        let tx_hash = [99u8; 32];
        let sig = sign_tx_hash(&key, &tx_hash);
        assert!(verify_tx_hash(&key.verifying_key(), &tx_hash, &sig).is_ok());
    }
}
