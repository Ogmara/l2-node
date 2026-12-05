//! Message envelope — the universal wrapper for all Ogmara protocol messages.
//!
//! Every piece of data in the network is wrapped in an Envelope (spec 3.1).
//! Provides uniform structure for routing, verification, and storage.

use serde::{Deserialize, Serialize};

use super::types::MessageType;

/// The standard message envelope (spec 3.1).
///
/// All messages in the Ogmara network are wrapped in this structure.
/// The payload is stored as raw MessagePack bytes — deserialized to a
/// typed payload based on `msg_type` when needed.
///
/// `Deserialize` is written by hand (l2-node 0.156.0, [`EnvelopeVisitor`]):
/// the nine pre-0.156 fields decode exactly as the derived decoder of a
/// 0.155 node does, and the agility fields can never make a decode fail.
#[derive(Debug, Clone, Serialize)]
pub struct Envelope {
    /// Protocol version (currently 2, see `PROTOCOL_VERSION`).
    pub version: u8,
    /// Message type identifier.
    pub msg_type: MessageType,
    /// Keccak-256(network_id_len + network_id + author_pubkey_bytes + payload_bytes + timestamp_bytes).
    pub msg_id: [u8; 32],
    /// Sender's Klever address (klv1...).
    pub author: String,
    /// Unix timestamp in milliseconds.
    pub timestamp: u64,
    /// Lamport clock for causal ordering (spec 7.2).
    pub lamport_ts: u64,
    /// MessagePack-serialized payload bytes.
    pub payload: Vec<u8>,
    /// Ed25519 signature (must be exactly 64 bytes).
    pub signature: Vec<u8>,
    /// Nodes that relayed this message (not signed, appended during relay).
    #[serde(default)]
    pub relay_path: Vec<String>,
    /// Signature algorithm (protocol §4.1.7, l2-node 0.156.0). Absent (or an
    /// explicit `nil` in the map form) = Ed25519 (algorithm 0), the only one
    /// admitted; ANY other value — including `0`, a value of the wrong type
    /// or a repeated key, decoded as [`SIG_ALG_MALFORMED`] — is refused as
    /// `unsupported_sig_alg`. Outside
    /// the `msg_id` preimage. Trailing and omitted when absent, so an
    /// algorithm-0 envelope encodes byte for byte as before (both
    /// MessagePack forms).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sig_alg: Option<u16>,
    /// The signer's public key for an algorithm whose key is not the author
    /// address (protocol §4.1.7, keyId rule). Absent (or `nil`) for Ed25519;
    /// any present value refuses the envelope as `unsupported_sig_alg`.
    /// Encoding note: in the ARRAY form, `signer_pk` without `sig_alg` would
    /// land in position 9; the node never re-encodes an envelope carrying
    /// agility fields (it refuses them before storing or relaying), and the
    /// admitting release must write `sig_alg` whenever `signer_pk` is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer_pk: Option<Vec<u8>>,
}

/// The decoder of [`Envelope`] (l2-node 0.156.0, security audits 3C S1 and
/// round 2 C1/C2/W1). A pre-0.156 node decodes the nine fields it knows with
/// a derived decoder and ignores every other map key; it rejects extra array
/// elements. If this node failed to decode bytes that node accepts, it would
/// answer Invalid → gossip `Reject` and score an honest older relayer down.
/// So:
/// * the nine core fields decode exactly as the derived decoder does — keys
///   by name (string or bytes) or by index 0–8, a repeated core key and a
///   missing required field are errors, `relay_path` defaults;
/// * `sig_alg` / `signer_pk` (by name or index 9 / 10) can never fail: any
///   value of any type (ext included) is consumed; `nil` reads as absent
///   (map form only); a repeated key reads as present;
/// * other keys are ignored;
/// * in the array form, ANY element after the ninth — `nil` included —
///   marks the agility fields present, because a pre-0.156 node rejects that
///   shape: it must be refused here (neutrally, never relayed), not accepted.
///
/// "Present" means [`Envelope::validate_structure`] refuses the envelope as
/// `unsupported_sig_alg`.
struct EnvelopeVisitor;

/// Field names in wire order (the derived encoder's order).
const ENVELOPE_FIELDS: &[&str] = &[
    "version", "msg_type", "msg_id", "author", "timestamp", "lamport_ts", "payload", "signature", "relay_path",
    "sig_alg", "signer_pk",
];

/// Index of the first agility field in [`ENVELOPE_FIELDS`].
const AGILITY_INDEX: usize = 9;

impl<'de> Deserialize<'de> for Envelope {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_struct("Envelope", ENVELOPE_FIELDS, EnvelopeVisitor)
    }
}

/// A map key of an envelope: a known field by index, or anything else.
enum Key {
    Field(usize),
    Unknown,
}

impl<'de> Deserialize<'de> for Key {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_identifier(KeyVisitor)
    }
}

/// The derived field-identifier visitor's behaviour: a name (string or
/// bytes) or an index; any other key type is an error, as there.
struct KeyVisitor;

impl<'de> serde::de::Visitor<'de> for KeyVisitor {
    type Value = Key;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("field identifier")
    }
    fn visit_u64<E>(self, v: u64) -> Result<Key, E> {
        Ok(usize::try_from(v).ok().filter(|&i| i < ENVELOPE_FIELDS.len()).map_or(Key::Unknown, Key::Field))
    }
    fn visit_str<E>(self, v: &str) -> Result<Key, E> {
        Ok(ENVELOPE_FIELDS.iter().position(|f| *f == v).map_or(Key::Unknown, Key::Field))
    }
    fn visit_bytes<E>(self, v: &[u8]) -> Result<Key, E> {
        Ok(ENVELOPE_FIELDS.iter().position(|f| f.as_bytes() == v).map_or(Key::Unknown, Key::Field))
    }
}

/// Decodes one value of any type, never failing on its type.
struct AnySeed;

impl<'de> serde::de::DeserializeSeed<'de> for AnySeed {
    type Value = Seen;

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Seen, D::Error> {
        deserializer.deserialize_any(AnyValue)
    }
}

/// Fold one more occurrence of an agility value into the field (`None` =
/// not seen yet). A repeated key is present whatever it holds.
fn merge_sig_alg(current: Option<Option<u16>>, seen: Seen) -> Option<Option<u16>> {
    Some(match (current, seen) {
        (Some(_), _) => Some(SIG_ALG_MALFORMED),
        (None, Seen::Nil) => None,
        (None, Seen::Uint(v)) => Some(u16::try_from(v).unwrap_or(SIG_ALG_MALFORMED)),
        (None, Seen::Bytes(_) | Seen::Other) => Some(SIG_ALG_MALFORMED),
    })
}

/// See [`merge_sig_alg`].
fn merge_signer_pk(current: Option<Option<Vec<u8>>>, seen: Seen) -> Option<Option<Vec<u8>>> {
    Some(match (current, seen) {
        (Some(_), _) => Some(Vec::new()),
        (None, Seen::Nil) => None,
        (None, Seen::Bytes(b)) => Some(b),
        (None, Seen::Uint(_) | Seen::Other) => Some(Vec::new()),
    })
}

impl<'de> serde::de::Visitor<'de> for EnvelopeVisitor {
    type Value = Envelope;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("struct Envelope")
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Envelope, A::Error> {
        use serde::de::Error;
        let missing = |i| A::Error::invalid_length(i, &"struct Envelope with 9 elements");
        let version = seq.next_element()?.ok_or_else(|| missing(0))?;
        let msg_type = seq.next_element()?.ok_or_else(|| missing(1))?;
        let msg_id = seq.next_element()?.ok_or_else(|| missing(2))?;
        let author = seq.next_element()?.ok_or_else(|| missing(3))?;
        let timestamp = seq.next_element()?.ok_or_else(|| missing(4))?;
        let lamport_ts = seq.next_element()?.ok_or_else(|| missing(5))?;
        let payload = seq.next_element()?.ok_or_else(|| missing(6))?;
        let signature = seq.next_element()?.ok_or_else(|| missing(7))?;
        let relay_path = seq.next_element()?.unwrap_or_default();
        // Any further element — even `nil` — is present (a pre-0.156 node
        // rejects arrays longer than nine).
        let mut sig_alg = None;
        let mut signer_pk = None;
        if let Some(seen) = seq.next_element_seed(AnySeed)? {
            sig_alg = Some(match seen {
                Seen::Uint(v) => u16::try_from(v).unwrap_or(SIG_ALG_MALFORMED),
                _ => SIG_ALG_MALFORMED,
            });
            if let Some(seen) = seq.next_element_seed(AnySeed)? {
                signer_pk = Some(match seen {
                    Seen::Bytes(b) => b,
                    _ => Vec::new(),
                });
            }
            while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
        }
        Ok(Envelope {
            version,
            msg_type,
            msg_id,
            author,
            timestamp,
            lamport_ts,
            payload,
            signature,
            relay_path,
            sig_alg,
            signer_pk,
        })
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Envelope, A::Error> {
        use serde::de::Error;
        let mut version = None;
        let mut msg_type = None;
        let mut msg_id = None;
        let mut author = None;
        let mut timestamp = None;
        let mut lamport_ts = None;
        let mut payload = None;
        let mut signature = None;
        let mut relay_path = None;
        let mut sig_alg: Option<Option<u16>> = None;
        let mut signer_pk: Option<Option<Vec<u8>>> = None;
        // One core field: a repeat is an error, as in the derived decoder.
        macro_rules! core {
            ($slot:ident, $name:literal) => {{
                if $slot.is_some() {
                    return Err(A::Error::duplicate_field($name));
                }
                $slot = Some(map.next_value()?);
            }};
        }
        while let Some(key) = map.next_key::<Key>()? {
            match key {
                Key::Field(0) => core!(version, "version"),
                Key::Field(1) => core!(msg_type, "msg_type"),
                Key::Field(2) => core!(msg_id, "msg_id"),
                Key::Field(3) => core!(author, "author"),
                Key::Field(4) => core!(timestamp, "timestamp"),
                Key::Field(5) => core!(lamport_ts, "lamport_ts"),
                Key::Field(6) => core!(payload, "payload"),
                Key::Field(7) => core!(signature, "signature"),
                Key::Field(8) => core!(relay_path, "relay_path"),
                Key::Field(AGILITY_INDEX) => sig_alg = merge_sig_alg(sig_alg, map.next_value_seed(AnySeed)?),
                Key::Field(_) => signer_pk = merge_signer_pk(signer_pk, map.next_value_seed(AnySeed)?),
                Key::Unknown => {
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
        }
        Ok(Envelope {
            version: version.ok_or_else(|| A::Error::missing_field("version"))?,
            msg_type: msg_type.ok_or_else(|| A::Error::missing_field("msg_type"))?,
            msg_id: msg_id.ok_or_else(|| A::Error::missing_field("msg_id"))?,
            author: author.ok_or_else(|| A::Error::missing_field("author"))?,
            timestamp: timestamp.ok_or_else(|| A::Error::missing_field("timestamp"))?,
            lamport_ts: lamport_ts.ok_or_else(|| A::Error::missing_field("lamport_ts"))?,
            payload: payload.ok_or_else(|| A::Error::missing_field("payload"))?,
            signature: signature.ok_or_else(|| A::Error::missing_field("signature"))?,
            relay_path: relay_path.unwrap_or_default(),
            sig_alg: sig_alg.flatten(),
            signer_pk: signer_pk.flatten(),
        })
    }
}

/// `sig_alg` value standing for a present value that is not a single `u16`
/// (wrong type, out of range, repeated key, array-form extra element).
/// Like every other present value it is refused as `unsupported_sig_alg`.
pub const SIG_ALG_MALFORMED: u16 = u16::MAX;

/// What one agility value held.
enum Seen {
    Nil,
    Uint(u64),
    Bytes(Vec<u8>),
    Other,
}

/// Accepts any MessagePack value — ext types (`visit_newtype_struct`) and
/// nested arrays / maps included — consuming it fully.
struct AnyValue;

impl<'de> serde::de::Visitor<'de> for AnyValue {
    type Value = Seen;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("any value")
    }
    fn visit_unit<E>(self) -> Result<Seen, E> {
        Ok(Seen::Nil)
    }
    fn visit_none<E>(self) -> Result<Seen, E> {
        Ok(Seen::Nil)
    }
    fn visit_u64<E>(self, v: u64) -> Result<Seen, E> {
        Ok(Seen::Uint(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Seen, E> {
        Ok(u64::try_from(v).map_or(Seen::Other, Seen::Uint))
    }
    fn visit_bool<E>(self, _: bool) -> Result<Seen, E> {
        Ok(Seen::Other)
    }
    fn visit_f64<E>(self, _: f64) -> Result<Seen, E> {
        Ok(Seen::Other)
    }
    fn visit_str<E>(self, _: &str) -> Result<Seen, E> {
        Ok(Seen::Other)
    }
    fn visit_bytes<E>(self, v: &[u8]) -> Result<Seen, E> {
        Ok(Seen::Bytes(v.to_vec()))
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Seen, A::Error> {
        while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
        Ok(Seen::Other)
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Seen, A::Error> {
        while map.next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?.is_some() {}
        Ok(Seen::Other)
    }
    fn visit_newtype_struct<D: serde::Deserializer<'de>>(self, d: D) -> Result<Seen, D::Error> {
        // rmp_serde hands MessagePack ext types here (round-2 audit C1).
        serde::de::IgnoredAny::deserialize(d)?;
        Ok(Seen::Other)
    }
    fn visit_enum<A: serde::de::EnumAccess<'de>>(self, data: A) -> Result<Seen, A::Error> {
        use serde::de::VariantAccess;
        let (_, variant) = data.variant::<serde::de::IgnoredAny>()?;
        variant.newtype_variant::<serde::de::IgnoredAny>()?;
        Ok(Seen::Other)
    }
}

/// Current protocol version.
///
/// Bumped 1 -> 2 for the audit 2026-08-16 C1 fix: the signed preimage and
/// msg_id now fold in `network_id` ("testnet"/"mainnet") so an envelope
/// captured on one Klever network can never verify as valid on the other
/// (both share the same wallet keys). This is a hard cutover, not a
/// negotiated upgrade — `validate_structure` rejects any other version.
pub const PROTOCOL_VERSION: u8 = 2;

/// `validate_structure` reason for a well-formed, size-bounded envelope
/// whose `sig_alg` this node does not admit (protocol §4.1.7): refused as
/// `unsupported_sig_alg` (API 400, gossip Ignore, sync neutral), not as
/// malformed — a newer node may legitimately relay it.
pub const UNSUPPORTED_SIG_ALG_REASON: &str = "unsupported sig_alg";

/// Signature size bound for an envelope with agility fields to count as
/// well-formed (protocol §4.1.7: per-algorithm sizes are reserved and filled
/// in when an algorithm is admitted). Generous: the largest standardised
/// post-quantum signatures (SLH-DSA) are about 50 KB. An empty or larger
/// signature is malformed here AND on a pre-0.156 node (not 64 bytes), so
/// the Invalid verdict is the same on both.
pub const MAX_UNKNOWN_SIG_LEN: usize = 65_536;

/// Maximum allowed clock drift for message timestamps (±5 minutes in ms).
pub const MAX_TIMESTAMP_DRIFT_MS: u64 = 5 * 60 * 1000;

impl Envelope {
    /// Serialize this envelope to MessagePack bytes for storage or transmission.
    pub fn to_bytes(&self) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec(self)
    }

    /// Deserialize an envelope from MessagePack bytes.
    pub fn from_bytes(data: &[u8]) -> Result<Self, rmp_serde::decode::Error> {
        rmp_serde::from_slice(data)
    }

    /// Check if the timestamp is within acceptable drift of the given reference time.
    pub fn is_timestamp_valid(&self, reference_time_ms: u64) -> bool {
        let diff = if self.timestamp > reference_time_ms {
            self.timestamp - reference_time_ms
        } else {
            reference_time_ms - self.timestamp
        };
        diff <= MAX_TIMESTAMP_DRIFT_MS
    }

    /// Get the message type as a u8 for signature computation.
    pub fn msg_type_u8(&self) -> u8 {
        self.msg_type as u8
    }

    /// Validate basic envelope structure (signature algorithm and length,
    /// version, relay_path).
    ///
    /// Signature agility (protocol §4.1.7, l2-node 0.156.0): with neither
    /// agility field present → Ed25519, `signature` exactly 64 bytes. With
    /// either present (`sig_alg` of any value, `0` included, or `signer_pk`)
    /// the envelope returns [`UNSUPPORTED_SIG_ALG_REASON`] — a neutral
    /// refusal, never Invalid, because a pre-0.156 node ignores these fields
    /// and accepts the same bytes (security audit 3C S1) — unless its
    /// signature is empty or over [`MAX_UNKNOWN_SIG_LEN`], which an older
    /// node rejects too. Checked before any signature work and before any
    /// `msg_id`-keyed cache.
    pub fn validate_structure(&self) -> Result<(), &'static str> {
        let agility = self.sig_alg.is_some() || self.signer_pk.is_some();
        if !agility && self.signature.len() != 64 {
            return Err("signature must be exactly 64 bytes");
        }
        if agility && (self.signature.is_empty() || self.signature.len() > MAX_UNKNOWN_SIG_LEN) {
            return Err("signature out of bounds");
        }
        // Exact match, not just non-zero: the v1 -> v2 bump (audit 2026-08-16
        // C1) is a hard cutover — v1's signing preimage has no network_id, so
        // silently accepting it would defeat the whole fix. Reject with a
        // clear reason rather than letting v1 envelopes fail signature
        // verification for an unrelated-looking cause.
        if self.version != PROTOCOL_VERSION {
            return Err("unsupported protocol version");
        }
        // Limit relay path to prevent amplification
        if self.relay_path.len() > 64 {
            return Err("relay_path exceeds maximum length");
        }
        if agility {
            return Err(UNSUPPORTED_SIG_ALG_REASON);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    //! Signature agility (l2-node 0.156.0, protocol §4.1.7): the trailing
    //! `sig_alg` / `signer_pk` fields must not change a single byte of an
    //! algorithm-0 envelope, and the structure rules.
    use super::*;

    /// The envelope exactly as it was before 0.156.0.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    struct LegacyEnvelope {
        version: u8,
        msg_type: MessageType,
        msg_id: [u8; 32],
        author: String,
        timestamp: u64,
        lamport_ts: u64,
        payload: Vec<u8>,
        signature: Vec<u8>,
        #[serde(default)]
        relay_path: Vec<String>,
    }

    fn corpus() -> Vec<(Envelope, LegacyEnvelope)> {
        let mut out = Vec::new();
        for (i, (t, relay)) in [
            (MessageType::ChatMessage, vec![]),
            (MessageType::DirectMessage, vec!["node-a".to_string()]),
            (MessageType::KeyVaultSyncV2, vec!["n1".into(), "n2".into()]),
            (MessageType::ChannelKeyEnvelope, vec![]),
        ]
        .into_iter()
        .enumerate()
        {
            let i = i as u8;
            let new = Envelope {
                version: PROTOCOL_VERSION,
                msg_type: t,
                msg_id: [i; 32],
                author: format!("klv1author{i}"),
                timestamp: 1_700_000_000_000 + u64::from(i),
                lamport_ts: u64::from(i) * 7,
                payload: vec![0xA0 | i; 40 + usize::from(i)],
                signature: vec![i; 64],
                relay_path: relay.clone(),
                sig_alg: None,
                signer_pk: None,
            };
            let old = LegacyEnvelope {
                version: new.version,
                msg_type: new.msg_type,
                msg_id: new.msg_id,
                author: new.author.clone(),
                timestamp: new.timestamp,
                lamport_ts: new.lamport_ts,
                payload: new.payload.clone(),
                signature: new.signature.clone(),
                relay_path: relay,
            };
            out.push((new, old));
        }
        out
    }

    /// Byte identity in both MessagePack forms, and a pre-0.156 node decodes
    /// a new algorithm-0 envelope (and the other way round).
    #[test]
    fn algorithm_0_envelopes_are_byte_identical() {
        for (new, old) in corpus() {
            let (new_arr, old_arr) = (rmp_serde::to_vec(&new).unwrap(), rmp_serde::to_vec(&old).unwrap());
            assert_eq!(new_arr, old_arr, "array form");
            let (new_map, old_map) = (rmp_serde::to_vec_named(&new).unwrap(), rmp_serde::to_vec_named(&old).unwrap());
            assert_eq!(new_map, old_map, "map form");
            assert_eq!(rmp_serde::from_slice::<LegacyEnvelope>(&new_arr).unwrap(), old);
            assert_eq!(rmp_serde::from_slice::<LegacyEnvelope>(&new_map).unwrap(), old);
            let back: Envelope = rmp_serde::from_slice(&old_arr).unwrap();
            assert_eq!((back.sig_alg, back.signer_pk.as_ref()), (None, None));
            assert_eq!(rmp_serde::to_vec(&back).unwrap(), old_arr);
        }
    }

    /// What a pre-0.156 node does with an envelope that CARRIES `sig_alg`
    /// (documented in protocol §3.1 and the L2 spec deploy notes): the map form decodes with
    /// the unknown keys ignored (its 64-byte check or signature check then
    /// refuses it); the array form has trailing elements the legacy struct
    /// does not consume, which rmp_serde rejects.
    #[test]
    fn legacy_decode_of_an_envelope_with_sig_alg() {
        let (mut new, _) = corpus().remove(0);
        new.sig_alg = Some(7);
        new.signer_pk = Some(vec![1; 32]);
        assert!(rmp_serde::from_slice::<LegacyEnvelope>(&rmp_serde::to_vec_named(&new).unwrap()).is_ok());
        assert!(rmp_serde::from_slice::<LegacyEnvelope>(&rmp_serde::to_vec(&new).unwrap()).is_err());
    }

    /// Tolerant decoding (security audit 3C S1): an explicit `nil` reads as
    /// absent, a wrong-typed or out-of-range `sig_alg` as
    /// [`SIG_ALG_MALFORMED`], a wrong-typed `signer_pk` as present — none of
    /// them fails to decode, because a pre-0.156 node accepts them all.
    #[test]
    fn agility_fields_decode_tolerantly() {
        let (_, old) = corpus().remove(0);
        let map = rmp_serde::to_vec_named(&old).unwrap();
        assert_eq!(map[0], 0x89, "fixmap, 9 entries");
        let with_field = |key: &str, value: &[u8]| {
            let mut m = map.clone();
            m[0] = 0x8A;
            m.push(0xA0 | key.len() as u8);
            m.extend_from_slice(key.as_bytes());
            m.extend_from_slice(value);
            rmp_serde::from_slice::<Envelope>(&m).unwrap()
        };
        let nil = with_field("sig_alg", &[0xC0]);
        assert_eq!((nil.sig_alg, nil.validate_structure()), (None, Ok(())));
        // A repeated key is present even when both values are nil.
        let mut twice = map.clone();
        twice[0] = 0x8B;
        for _ in 0..2 {
            twice.extend_from_slice(&[0xA7]);
            twice.extend_from_slice(b"sig_alg");
            twice.push(0xC0);
        }
        assert_eq!(rmp_serde::from_slice::<Envelope>(&twice).unwrap().sig_alg, Some(SIG_ALG_MALFORMED));
        assert_eq!(with_field("signer_pk", &[0xC0]).signer_pk, None);
        assert_eq!(with_field("sig_alg", &[0x05]).sig_alg, Some(5));
        assert_eq!(with_field("sig_alg", &[0xCE, 0, 1, 0, 0]).sig_alg, Some(SIG_ALG_MALFORMED), "u32");
        assert_eq!(with_field("sig_alg", &[0xA1, b'x']).sig_alg, Some(SIG_ALG_MALFORMED), "string");
        assert_eq!(with_field("sig_alg", &[0x92, 0x01, 0x02]).sig_alg, Some(SIG_ALG_MALFORMED), "array");
        assert_eq!(with_field("sig_alg", &[0xFF]).sig_alg, Some(SIG_ALG_MALFORMED), "negative");
        assert_eq!(with_field("signer_pk", &[0xC4, 2, 7, 7]).signer_pk, Some(vec![7, 7]));
        assert_eq!(with_field("signer_pk", &[0x07]).signer_pk, Some(vec![]), "wrong type = present");
        // Array form: a trailing element — nil included — is PRESENT (a
        // pre-0.156 node rejects that shape; round-2 audit W1).
        let mut arr = rmp_serde::to_vec(&old).unwrap();
        assert_eq!(arr[0], 0x99, "fixarray, 9 elements");
        arr[0] = 0x9A;
        arr.push(0xC0);
        let e = rmp_serde::from_slice::<Envelope>(&arr).unwrap();
        assert_eq!(e.sig_alg, Some(SIG_ALG_MALFORMED));
        assert_eq!(e.validate_structure(), Err(UNSUPPORTED_SIG_ALG_REASON));
    }

    /// The decoder never treats bytes a pre-0.156 node accepts as
    /// undecodable, and never ACCEPTS as plain Ed25519 bytes that node
    /// rejects (security audit 3C S1, round 2 C1/C2/W1): for every input,
    /// legacy Ok ⇒ 0.156 Ok; 0.156 Ok without agility fields ⇒ legacy Ok
    /// with the same core fields.
    #[test]
    fn decoding_never_diverges_from_a_pre_0156_node() {
        let (_, old) = corpus().remove(0);
        let map = rmp_serde::to_vec_named(&old).unwrap();
        let arr = rmp_serde::to_vec(&old).unwrap();
        let str_key = |k: &str| {
            let mut v = vec![0xA0 | k.len() as u8];
            v.extend_from_slice(k.as_bytes());
            v
        };
        let bin_key = |k: &str| {
            let mut v = vec![0xC4, k.len() as u8];
            v.extend_from_slice(k.as_bytes());
            v
        };
        let values: Vec<Vec<u8>> = vec![
            vec![0xC0],                         // nil
            vec![0x00],                         // 0
            vec![0x05],                         // 5
            vec![0xCE, 0, 1, 0, 0],             // u32
            vec![0xFF],                         // -1
            vec![0xC3],                         // true
            vec![0xCB, 0, 0, 0, 0, 0, 0, 0, 0], // f64
            vec![0xA1, b'x'],                   // str
            vec![0xA1, 0xFF],                   // invalid utf-8 str
            vec![0xC4, 2, 7, 7],                // bin
            vec![0x92, 0x01, 0xD4, 1, 0],       // array with an ext
            vec![0x81, 0x01, 0x91, 0xC0],       // nested map
            vec![0xD4, 1, 0],                   // fixext1
            vec![0xD8, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], // fixext16
            vec![0xC7, 3, 1, 1, 2, 3],          // ext8
            vec![0xC9, 0, 0, 0, 0, 1],          // ext32, len 0
        ];
        let keys: Vec<Vec<u8>> = vec![
            str_key("sig_alg"),
            str_key("signer_pk"),
            bin_key("sig_alg"),
            vec![0x09],
            vec![0x0A],
            str_key("zzz"),
            vec![0x63], // index 99
        ];
        let with_entries = |entries: &[(Vec<u8>, Vec<u8>)]| {
            let mut m = map.clone();
            m[0] = 0x89 + entries.len() as u8;
            for (k, v) in entries {
                m.extend_from_slice(k);
                m.extend_from_slice(v);
            }
            m
        };
        let with_elements = |elements: &[Vec<u8>]| {
            let mut a = arr.clone();
            a[0] = 0x99 + elements.len() as u8;
            for e in elements {
                a.extend_from_slice(e);
            }
            a
        };
        let mut inputs = vec![map.clone(), arr.clone()];
        for k in &keys {
            for v in &values {
                inputs.push(with_entries(&[(k.clone(), v.clone())]));
                // The key repeated, and followed by another key.
                inputs.push(with_entries(&[(k.clone(), v.clone()), (k.clone(), v.clone())]));
                inputs.push(with_entries(&[(k.clone(), v.clone()), (str_key("zzz"), vec![0x01])]));
            }
        }
        // `sig_alg` by name AND by index; a repeated CORE field; odd key types.
        inputs.push(with_entries(&[(str_key("sig_alg"), vec![0x01]), (vec![0x09], vec![0x01])]));
        inputs.push(with_entries(&[(str_key("version"), vec![0x02])]));
        inputs.push(with_entries(&[(vec![0xC3], vec![0x01])]));
        inputs.push(with_entries(&[(vec![0xC0], vec![0x01])]));
        inputs.push(with_entries(&[(vec![0xD4, 1, 0], vec![0x01])]));
        for v in &values {
            inputs.push(with_elements(std::slice::from_ref(v)));
            inputs.push(with_elements(&[v.clone(), v.clone()]));
            inputs.push(with_elements(&[v.clone(), v.clone(), vec![0xC0]]));
        }
        assert!(inputs.len() > 300);
        for (i, input) in inputs.iter().enumerate() {
            let legacy = rmp_serde::from_slice::<LegacyEnvelope>(input);
            let new = rmp_serde::from_slice::<Envelope>(input);
            match (&legacy, &new) {
                (Ok(l), Ok(n)) => {
                    assert_eq!((&n.author, n.timestamp, &n.signature), (&l.author, l.timestamp, &l.signature), "#{i}");
                }
                (Ok(_), Err(e)) => panic!("#{i} {input:02x?}: a pre-0.156 node decodes it, this one fails: {e}"),
                (Err(_), Ok(n)) => assert!(
                    n.sig_alg.is_some() || n.signer_pk.is_some(),
                    "#{i} {input:02x?}: accepted as plain bytes a pre-0.156 node rejects"
                ),
                (Err(_), Err(_)) => {}
            }
        }
    }

    #[test]
    fn signature_algorithm_structure_rules() {
        let (base, _) = corpus().remove(0);
        assert_eq!(base.validate_structure(), Ok(()));
        let with = |f: &dyn Fn(&mut Envelope)| {
            let mut e = base.clone();
            f(&mut e);
            e.validate_structure()
        };
        assert!(with(&|e| e.signature.truncate(63)).is_err(), "Ed25519 needs exactly 64 bytes");
        // Any present agility field is the neutral refusal — `0`, a stray
        // `signer_pk`, a malformed value, an unknown id — with a signature
        // a pre-0.156 node would also accept (64 bytes) or up to the bound.
        for f in [
            (|e: &mut Envelope| e.sig_alg = Some(0)) as fn(&mut Envelope),
            |e| e.signer_pk = Some(vec![1; 32]),
            |e| e.sig_alg = Some(SIG_ALG_MALFORMED),
            |e| e.sig_alg = Some(2),
            |e| {
                e.sig_alg = Some(2);
                e.signature = vec![1; MAX_UNKNOWN_SIG_LEN];
                e.signer_pk = Some(vec![1; 100_000]);
            },
        ] {
            assert_eq!(with(&f), Err(UNSUPPORTED_SIG_ALG_REASON));
        }
        // Malformed on every node version: empty / oversized signature, bad
        // version.
        let malformed: [fn(&mut Envelope); 3] = [
            |e| {
                e.sig_alg = Some(2);
                e.signature = vec![1; MAX_UNKNOWN_SIG_LEN + 1];
            },
            |e| {
                e.sig_alg = Some(2);
                e.signature.clear();
            },
            |e| {
                e.sig_alg = Some(2);
                e.version = 1;
            },
        ];
        for f in malformed {
            let r = with(&f);
            assert!(r.is_err() && r != Err(UNSUPPORTED_SIG_ALG_REASON), "{r:?}");
        }
    }
}
