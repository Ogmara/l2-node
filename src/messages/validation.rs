//! Payload validation rules for each message type.
//!
//! Enforces field constraints per the protocol spec (section 3).

use std::borrow::Cow;

use super::envelope::Envelope;
use super::types::*;

/// Maximum content length for chat messages (4096 chars).
pub const MAX_CHAT_CONTENT: usize = 4096;
/// Maximum ciphertext length for an ENCRYPTED chat message (8 KiB, spec §3.3).
/// The encrypted blob holds the message `text` (≤ `MAX_CHAT_CONTENT`) plus an
/// optional reply preview and AEAD overhead — metadata (mentions/reply_to/…) stays
/// plaintext, so this only needs to bound the text, not the whole payload.
pub const MAX_CHAT_CIPHERTEXT: usize = 8192;
/// Maximum title length for news posts (256 chars).
pub const MAX_NEWS_TITLE: usize = 256;
/// Maximum content length for news posts (65536 chars).
pub const MAX_NEWS_CONTENT: usize = 65536;
/// Maximum tags per news post.
pub const MAX_NEWS_TAGS: usize = 10;
/// Maximum display name length (64 chars).
pub const MAX_DISPLAY_NAME: usize = 64;
/// Maximum bio length (256 chars).
pub const MAX_BIO: usize = 256;
/// Max commands a bot may advertise (spec 01 §3.11).
pub const MAX_BOT_COMMANDS: usize = 32;
/// Max bytes of a bot command name.
pub const MAX_BOT_COMMAND_NAME: usize = 32;
/// Max bytes of a bot command description.
pub const MAX_BOT_COMMAND_DESC: usize = 128;
/// Max bytes of a bot command's argument hint.
pub const MAX_BOT_ARGS_HINT: usize = 64;
/// Bot handle length bounds (inclusive).
pub const MIN_BOT_HANDLE: usize = 3;
/// Max bytes of a bot handle.
pub const MAX_BOT_HANDLE: usize = 32;
/// Hard ceiling on a `ProfileUpdate` envelope payload, checked on the RAW BYTES
/// **before** deserialization on every ingestion path (spec 01 §3.11).
///
/// `ProfileUpdatePayload` gained a variable-length array (`bot.commands`), and
/// without a pre-deserialization bound the only ceiling is the transport's own —
/// 10 MiB on the HTTP path (`DefaultBodyLimit`) and 256 KiB on the wire. Bounding
/// the value itself rather than only its effects is the l2-node 0.97.0 / W16
/// lesson applied before it bites. A worst-case legitimate descriptor is ~7.2 KB.
pub const MAX_PROFILE_PAYLOAD_BYTES: usize = 16 * 1024;
/// Maximum channel slug length (64 chars).
pub const MAX_SLUG: usize = 64;
/// Maximum channel description length (256 chars).
pub const MAX_DESCRIPTION: usize = 256;
/// Maximum moderation rules length (1024 chars).
pub const MAX_RULES: usize = 1024;
/// Maximum report details length (256 chars).
pub const MAX_REPORT_DETAILS: usize = 256;
/// Maximum emoji length (32 bytes).
pub const MAX_EMOJI_BYTES: usize = 32;
/// Maximum tag length (64 chars).
pub const MAX_TAG_LENGTH: usize = 64;
/// Maximum mentions per message.
pub const MAX_MENTIONS: usize = 50;
/// Maximum attachments per message.
pub const MAX_ATTACHMENTS: usize = 20;
/// Max button rows per message (spec 01 §3.3).
pub const MAX_BUTTON_ROWS: usize = 10;
/// Max buttons within a single row.
pub const MAX_BUTTONS_PER_ROW: usize = 8;
/// Max buttons across ALL rows combined, independent of row/column
/// distribution — the binding constraint for worst-case payload size, not
/// the row×column product (a bot may legitimately ship any layout inside
/// this bound, e.g. 4 columns × 3 rows).
pub const MAX_BUTTONS_TOTAL: usize = 40;
/// Max bytes of a button's label.
pub const MAX_BUTTON_LABEL: usize = 24;
/// Max bytes of a button's command string.
pub const MAX_BUTTON_COMMAND: usize = 256;
// NOTE: there is deliberately no separate "total buttons payload bytes" cap.
// MAX_BUTTONS_TOTAL * (MAX_BUTTON_LABEL + MAX_BUTTON_COMMAND) = 40 * (24 +
// 256) = 11.2 KB is already the hard worst case implied by the four caps
// above — any additional byte-sum ceiling at or above that figure would be
// unreachable dead validation, and anything below it would just be a
// disguised re-statement of one of the caps already enforced per-field. The
// real protection against a huge malicious payload is `MAX_CHAT_PAYLOAD_BYTES`
// below, checked on the RAW bytes BEFORE any of these per-field checks run.
/// Hard ceiling on a `ChatMessage`/`ChatEdit` envelope payload, checked on
/// the RAW BYTES **before** deserialization on every ingestion path (spec 01
/// §3.3), mirroring `MAX_PROFILE_PAYLOAD_BYTES` below.
///
/// Before `buttons` this payload had no overall byte ceiling of its own —
/// only per-field/count caps enforced AFTER a successful decode (too late to
/// bound the decode itself), with the only pre-deserialization limit being
/// the transport's (10 MiB HTTP `DefaultBodyLimit`, 256 KiB gossipsub). This
/// bounds the PAYLOAD decode specifically — the enclosing `Envelope` (whose
/// `payload: Vec<u8>` this constant checks the length of) is itself decoded
/// from the raw HTTP/gossip body BEFORE this check ever runs, so a full
/// 10 MiB body still reaches that outer decode; this is the same shape of
/// residual gap `MAX_PROFILE_PAYLOAD_BYTES` below already has, not something
/// specific to buttons, and is not closed here. Sized generously above the
/// legitimate worst case (~8 KiB encrypted content + ~9 KiB attachments
/// metadata + ~3 KiB mentions + ~11.2 KiB buttons + msgpack framing ≈ 32 KiB)
/// to leave headroom without approaching the
/// transport ceiling.
pub const MAX_CHAT_PAYLOAD_BYTES: usize = 64 * 1024;
/// The same ceiling for `NewsPost` and `NewsEdit` (spec 01 §3.1.1). The largest
/// legitimate one has 64 KiB of content, a title, tags and 20 attachments with
/// long file names: about 86 KiB.
pub const MAX_NEWS_PAYLOAD_BYTES: usize = 96 * 1024;
/// The same ceiling for all types without their own (spec 01 §3.1.1).
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024;
/// Most bytes of an envelope besides its payload (spec 01 §3.1.1). Real ones need
/// about 300. Small enough that nobody can pad somebody else's join or kick above
/// `member_proofs::MAX_EVIDENCE_BYTES`.
pub const MAX_ENVELOPE_OVERHEAD: usize = 4 * 1024;

/// Ceiling on the raw payload of an incoming message, checked by
/// [`validate_size`]. Deliberately not part of
/// `deserialize_payload`, which also reads stored messages: a padded kick stored
/// before 0.163.0 must stay readable, or its target counts as a member again.
///
/// The per-field checks do not bound every string, and the decoder skips fields
/// it does not know, so without this a payload could have any size up to the
/// transport's limit and was stored.
///
/// Binary fields may arrive as arrays of integers, up to two bytes per byte.
pub fn max_payload_bytes(msg_type: MessageType) -> usize {
    match msg_type {
        MessageType::NewsPost | MessageType::NewsEdit => MAX_NEWS_PAYLOAD_BYTES,
        MessageType::ChatMessage | MessageType::ChatEdit => MAX_CHAT_PAYLOAD_BYTES,
        MessageType::ProfileUpdate => MAX_PROFILE_PAYLOAD_BYTES,
        MessageType::SettingsSync => 2 * MAX_SETTINGS_SIZE + MAX_PAYLOAD_BYTES,
        MessageType::KeyVaultSync => 2 * MAX_KEY_VAULT_SIZE + MAX_PAYLOAD_BYTES,
        MessageType::KeyVaultSyncV2 => 2 * (MAX_KEY_VAULT_V2_SIZE + MAX_KEY_VAULT_V2_HEADER) + MAX_PAYLOAD_BYTES,
        // An address and a key for each of up to 500 members.
        MessageType::PrivateChannelKeyDistribution => {
            MAX_KEY_DISTRIBUTION_MEMBERS * (2 * MAX_ENCRYPTED_KEY_SIZE + MAX_KLEVER_ADDRESS_LEN + 16) + MAX_PAYLOAD_BYTES
        }
        // The wallet's signature covers only the claim, not the whole payload, so
        // anybody can pad a delegation. A real one has about 400 bytes.
        MessageType::DeviceDelegation => 4 * 1024,
        // Up to 2.8 KB with a post-quantum key.
        MessageType::DeviceEncBinding | MessageType::DeviceEncRevoke => 16 * 1024,
        // Lists the node's channels; gossip carries at most this.
        MessageType::NodeAnnouncement => 256 * 1024,
        _ => MAX_PAYLOAD_BYTES,
    }
}

/// Check the size of a payload and of its whole stored envelope.
///
/// The signature covers neither unknown envelope fields nor `relay_path` nor
/// bytes after the envelope, so anybody can pad somebody else's message there.
pub fn validate_size(msg_type: MessageType, payload_len: usize, raw_len: usize) -> Result<(), String> {
    let max = max_payload_bytes(msg_type);
    if payload_len > max {
        return Err(format!("{msg_type:?} payload has {payload_len} bytes (max {max})"));
    }
    // The payload itself may also arrive as an array of integers.
    let max = 2 * payload_len + MAX_ENVELOPE_OVERHEAD;
    if raw_len > max {
        return Err(format!("envelope has {raw_len} bytes (max {max} for its payload)"));
    }
    Ok(())
}

/// `true` if the payload is a MessagePack map, so its fields have names (spec 01
/// §4.3). Looks only at the first byte: fixmap, map16 or map32.
pub fn is_named_payload(payload: &[u8]) -> bool {
    matches!(payload.first(), Some(0x80..=0x8f | 0xde | 0xdf))
}

/// `true` for an encoded envelope above the limits of [`validate_size`].
pub fn is_oversized(raw: &[u8]) -> bool {
    // Anything this small is within every limit.
    raw.len() > MAX_ENVELOPE_OVERHEAD
        && rmp_serde::from_slice::<Envelope>(raw)
            .is_ok_and(|env| validate_size(env.msg_type, env.payload.len(), raw.len()).is_err())
}

/// The envelope without padding: an oversized one is encoded again without
/// `relay_path`, unknown fields and bytes after it. The signature covers none of
/// them, so it stays valid. Returned as it is if within the limits, or if the
/// payload itself is too large.
///
/// For the sync paths: nodes before 0.163.0 stored padded copies, and skipping
/// one would hide a kick or a revocation from the node that syncs.
pub fn without_padding(raw: &[u8]) -> Cow<'_, [u8]> {
    if !is_oversized(raw) {
        return Cow::Borrowed(raw);
    }
    let clean = rmp_serde::from_slice::<Envelope>(raw).ok().and_then(|mut env| {
        env.relay_path.clear();
        rmp_serde::to_vec_named(&env).ok()
    });
    match clean {
        Some(clean) if !is_oversized(&clean) => Cow::Owned(clean),
        _ => Cow::Borrowed(raw),
    }
}

/// Maximum reason length for kicks/bans (256 chars).
pub const MAX_REASON: usize = 256;
/// Maximum repost comment length (512 chars).
pub const MAX_REPOST_COMMENT: usize = 512;
/// Maximum website URL length (256 chars).
pub const MAX_WEBSITE_URL: usize = 256;
/// Maximum channel tags.
pub const MAX_CHANNEL_TAGS: usize = 5;
/// Maximum pinned messages per channel.
pub const MAX_PINS_PER_CHANNEL: usize = 10;

/// Validation error with a human-readable message.
#[derive(Debug, Clone)]
pub struct ValidationError(pub String);

impl std::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "validation error: {}", self.0)
    }
}

impl std::error::Error for ValidationError {}

/// Validate a message's button rows (spec 01 §3.3).
///
/// PLAINTEXT-always metadata (like `mentions`/`attachments`) — `buttons` is
/// validated once, before `validate_chat_message` branches on
/// plaintext-vs-encrypted, so the same caps apply regardless of which path
/// the message takes. Every violation rejects the WHOLE envelope —
/// same "never silently truncate" rule as `validate_bot_descriptor`. Does
/// NOT check `command`'s leading character — a leading `/` is a
/// `parseCommand()`-compatibility convention for bot authors, not a
/// node-enforced rule (spec §3.3).
fn validate_buttons(rows: &[ButtonRow]) -> Result<(), ValidationError> {
    if rows.len() > MAX_BUTTON_ROWS {
        return Err(ValidationError("too many button rows".into()));
    }
    let mut total = 0usize;
    for row in rows {
        if row.buttons.is_empty() {
            return Err(ValidationError("button row must not be empty".into()));
        }
        if row.buttons.len() > MAX_BUTTONS_PER_ROW {
            return Err(ValidationError("too many buttons in a row".into()));
        }
        for button in &row.buttons {
            total += 1;
            if button.label.is_empty() || button.label.len() > MAX_BUTTON_LABEL {
                return Err(ValidationError("button label length out of range".into()));
            }
            if button.label.chars().any(is_forbidden_descriptor_char) {
                return Err(ValidationError(
                    "button label contains a control or bidi codepoint".into(),
                ));
            }
            if button.command.is_empty() || button.command.len() > MAX_BUTTON_COMMAND {
                return Err(ValidationError("button command length out of range".into()));
            }
            if button.command.chars().any(is_forbidden_descriptor_char) {
                return Err(ValidationError(
                    "button command contains a control or bidi codepoint".into(),
                ));
            }
        }
    }
    if total > MAX_BUTTONS_TOTAL {
        return Err(ValidationError("too many buttons".into()));
    }
    Ok(())
}

/// Validate a chat message payload.
pub fn validate_chat_message(p: &ChatMessagePayload) -> Result<(), ValidationError> {
    if p.channel_id == 0 {
        return Err(ValidationError("channel_id must be > 0".into()));
    }
    validate_buttons(&p.buttons)?;

    // P2 OECK: an ENCRYPTED chat message carries only its TEXT as ciphertext in
    // `enc_content` (the plaintext `content` String is then empty and the node skips
    // UTF-8). Per spec §3.3 the routing/index/notification metadata — `mentions`,
    // `reply_to`, `thread_root`, `content_rating` — deliberately STAYS PLAINTEXT so
    // the node keeps serving mention notifications, thread pagination, ordering, and
    // rating filters unchanged; only the message text is hidden. So those fields are
    // validated by the SAME bounds as a plaintext message, not forced empty.
    if let Some(ct) = p.enc_content.as_ref() {
        if ct.is_empty() {
            return Err(ValidationError("enc_content must not be empty".into()));
        }
        if ct.len() > MAX_CHAT_CIPHERTEXT {
            return Err(ValidationError(format!(
                "enc_content too long: {} > {}",
                ct.len(),
                MAX_CHAT_CIPHERTEXT
            )));
        }
        if p.enc_nonce.is_none() {
            return Err(ValidationError(
                "encrypted chat message requires enc_nonce".into(),
            ));
        }
        match p.key_epoch {
            Some(e) if e >= 1 => {}
            _ => {
                return Err(ValidationError(
                    "encrypted chat message requires key_epoch >= 1".into(),
                ))
            }
        }
        // The encrypted text lives in `enc_content`; the plaintext text field is unused.
        if !p.content.is_empty() {
            return Err(ValidationError(
                "encrypted chat message must not carry plaintext content".into(),
            ));
        }
        // Plaintext metadata stays node-visible (spec §3.3) — same caps as plaintext.
        if p.mentions.len() > MAX_MENTIONS {
            return Err(ValidationError("too many mentions".into()));
        }
        if p.attachments.len() > MAX_ATTACHMENTS {
            return Err(ValidationError("too many attachments".into()));
        }
        return Ok(());
    }

    // Plaintext (public / read-public) path — unchanged.
    if p.content.is_empty() && p.attachments.is_empty() {
        return Err(ValidationError("content or attachments required".into()));
    }
    if p.content.len() > MAX_CHAT_CONTENT {
        return Err(ValidationError(format!(
            "content too long: {} > {}",
            p.content.len(),
            MAX_CHAT_CONTENT
        )));
    }
    if p.mentions.len() > MAX_MENTIONS {
        return Err(ValidationError("too many mentions".into()));
    }
    if p.attachments.len() > MAX_ATTACHMENTS {
        return Err(ValidationError("too many attachments".into()));
    }
    Ok(())
}

/// Validate a news post payload.
pub fn validate_news_post(p: &NewsPostPayload) -> Result<(), ValidationError> {
    if p.title.len() > MAX_NEWS_TITLE {
        return Err(ValidationError("title too long".into()));
    }
    if p.content.is_empty() {
        return Err(ValidationError("content must not be empty".into()));
    }
    if p.content.len() > MAX_NEWS_CONTENT {
        return Err(ValidationError("content too long".into()));
    }
    if p.tags.len() > MAX_NEWS_TAGS {
        return Err(ValidationError("too many tags".into()));
    }
    for tag in &p.tags {
        if tag.len() > MAX_TAG_LENGTH {
            return Err(ValidationError("tag too long".into()));
        }
    }
    if p.attachments.len() > MAX_ATTACHMENTS {
        return Err(ValidationError("too many attachments".into()));
    }
    Ok(())
}

/// Validate a news comment payload.
pub fn validate_news_comment(p: &NewsCommentPayload) -> Result<(), ValidationError> {
    if p.content.is_empty() && p.attachments.is_empty() {
        return Err(ValidationError("content or attachments required".into()));
    }
    if p.content.len() > MAX_CHAT_CONTENT {
        return Err(ValidationError("content too long".into()));
    }
    if p.mentions.len() > MAX_MENTIONS {
        return Err(ValidationError("too many mentions".into()));
    }
    if p.attachments.len() > MAX_ATTACHMENTS {
        return Err(ValidationError("too many attachments".into()));
    }
    Ok(())
}

/// Validate a channel create payload. `resolved_author` is the envelope
/// signer's resolved WALLET address (never a device key — see
/// `verify_private_channel_id_derivation`'s doc comment for why that
/// matters), needed to check a private channel's `id_derivation_ts`.
pub fn validate_channel_create(
    resolved_author: &str,
    p: &ChannelCreatePayload,
) -> Result<(), ValidationError> {
    if p.slug.is_empty() || p.slug.len() > MAX_SLUG {
        return Err(ValidationError("invalid slug length".into()));
    }
    // Validate slug format: lowercase alphanumeric + hyphens
    for ch in p.slug.chars() {
        if !ch.is_ascii_lowercase() && !ch.is_ascii_digit() && ch != '-' {
            return Err(ValidationError(
                "slug must be lowercase alphanumeric and hyphens only".into(),
            ));
        }
    }
    if p.slug.starts_with('-') || p.slug.ends_with('-') {
        return Err(ValidationError("slug cannot start or end with hyphen".into()));
    }
    if let Some(ref name) = p.display_name {
        if name.len() > MAX_DISPLAY_NAME {
            return Err(ValidationError("display_name too long".into()));
        }
    }
    if let Some(ref desc) = p.description {
        if desc.len() > MAX_DESCRIPTION {
            return Err(ValidationError("description too long".into()));
        }
    }
    if let Some(ref rules) = p.moderation.rules {
        if rules.len() > MAX_RULES {
            return Err(ValidationError("moderation rules too long".into()));
        }
    }
    // Round-4 security audit finding: `channel_id` has no upper bound
    // anywhere else in the codebase, so the "a Private channel_id
    // colliding with a real on-chain channel is effectively unreachable"
    // reasoning (see CHANGELOG's Known limitations) rested entirely on
    // well-behaved CLIENT derivation (a wide-domain hash,
    // `docs/specs/05-clients.md` §private-channel-creation) that this
    // node never verifies. A floor makes that provably true instead of
    // merely likely: the on-chain sequential space (`channel_count`) will
    // not reach this floor for a very long time at any realistic growth
    // rate, so a genuinely client-hashed private id — which lands here
    // with overwhelming probability already — is essentially never
    // rejected, while a deliberately low, attacker-chosen id aimed at an
    // existing on-chain channel now can't even reach the row-write path.
    use crate::messages::types::PRIVATE_CHANNEL_ID_FLOOR;
    if p.channel_type == ChannelType::Private && p.channel_id <= PRIVATE_CHANNEL_ID_FLOOR {
        return Err(ValidationError(
            "private channel_id too low — must be a properly-derived hash, not a small/sequential value".into(),
        ));
    }
    // Round-6 audit finding (both a code and a security auditor,
    // independently): `messages::router`'s `PUBLIC_CHANNEL_ID_MARGIN`
    // check bounds a Public/ReadPublic `channel_id` relative to the
    // cached on-chain `channel_count` — but that cache is `0` (treated
    // as "unknown," fails OPEN) on a fresh node before its first sweep
    // tick, or whenever `[channel_verify]` is disabled, leaving the
    // FULL `u64` range reachable during that window. This absolute
    // backstop needs no cache and can never fail open: the SC's
    // sequential id space will not reach `PRIVATE_CHANNEL_ID_FLOOR` for
    // a very long time at any realistic growth rate (the same argument
    // that floor already rests on for Private ids), so rejecting any
    // Public/ReadPublic claim at or above it bounds the margin check's
    // fail-open blast radius from "any u64" down to "somewhere under
    // 2^32" — narrower, not a full fix for that gap on its own, but a
    // cheap, always-on complement to it.
    if p.channel_type != ChannelType::Private && p.channel_id >= PRIVATE_CHANNEL_ID_FLOOR {
        return Err(ValidationError(
            "public/read-public channel_id impossibly high for the SC's sequential id space".into(),
        ));
    }
    // Security fix (2026-10-06): the floor above only enforces NAMESPACE
    // separation (a private id can't collide with the SC's sequential
    // space) — it says nothing about WHO chose the id. Closes the
    // "federate_channel first-sight-trust" residual (l2-node 0.138.0's
    // CHANGELOG): a node's first-ever encounter with a given private
    // channel_id used to trust whichever `ChannelCreate` it saw first,
    // with no way to tell a genuine creator's envelope from an
    // attacker's self-signed one claiming the same id. The spec
    // (`docs/specs/05-clients.md` §private-channel-creation) already
    // defines `channel_id` as `Keccak-256(creator_wallet + slug + ts)` —
    // verifying it here makes creatorship self-certifying: the id itself
    // is the proof, checkable with no registry and no prior knowledge.
    // Only checked when PRESENT — absence policy (whether an old/legacy
    // channel without this field is still acceptable) needs storage
    // access this pure function doesn't have, so that decision lives in
    // `MessageRouter::require_private_id_derivation` instead.
    if p.channel_type == ChannelType::Private {
        if let Some(ts) = p.id_derivation_ts {
            verify_private_channel_id_derivation(resolved_author, &p.slug, ts, p.channel_id)?;
        }
    }
    Ok(())
}

/// Recompute the private-channel `channel_id` derivation
/// (`Keccak-256(creator_wallet + slug + id_derivation_ts) % (2^53-1)`,
/// `docs/specs/05-clients.md` §private-channel-creation) and compare
/// against the claimed `channel_id`. Pure — no storage, no I/O.
///
/// `creator_wallet` MUST be the resolved WALLET address (`klv1...`), never
/// a device key (`ogd1...`) — the client-side hash always uses the
/// wallet, even when the envelope is signed by a delegated device key
/// (`sdk-js`'s `signer.walletAddress ?? signer.address`). The caller
/// (`validate_channel_create`, called with `resolved_author` from
/// `MessageRouter::validate_payload`) is safe to pass the envelope's
/// resolved author directly here WITHOUT a separate "is this actually a
/// wallet, not an unresolved device address" check: `ChannelCreate` is in
/// `requires_verified_identity()`, so step 4d already rejects any
/// `ChannelCreate` whose resolved author isn't an on-chain-registered
/// wallet before payload validation (this function) ever runs — an
/// unmapped `ogd1...` device address can never reach here.
///
/// The modulus is `Number.MAX_SAFE_INTEGER` (`2^53 - 1`), NOT a naive
/// 8-byte truncation — the client applies this exact modulus to stay
/// within a JS-safe integer, so replicating "truncated to u64" (an
/// earlier, imprecise reading of the spec text) would reject every
/// legitimately-derived channel_id.
pub fn verify_private_channel_id_derivation(
    creator_wallet: &str,
    slug: &str,
    id_derivation_ts: u64,
    channel_id: u64,
) -> Result<(), ValidationError> {
    const JS_SAFE_INTEGER_MODULUS: u64 = (1u64 << 53) - 1;
    let preimage = format!("{creator_wallet}{slug}{id_derivation_ts}");
    let hash = crate::crypto::keccak256(preimage.as_bytes());
    let raw = u64::from_be_bytes([
        hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
    ]);
    let expected = raw % JS_SAFE_INTEGER_MODULUS;
    if expected != channel_id {
        return Err(ValidationError(
            "private channel_id does not match its Keccak-256(wallet+slug+ts) derivation — \
             forged or buggy client"
                .into(),
        ));
    }
    Ok(())
}

/// Validate a channel update payload.
pub fn validate_channel_update(p: &ChannelUpdatePayload) -> Result<(), ValidationError> {
    if let Some(ref name) = p.display_name {
        if name.len() > MAX_DISPLAY_NAME {
            return Err(ValidationError("display_name too long".into()));
        }
    }
    if let Some(ref desc) = p.description {
        if desc.len() > MAX_DESCRIPTION {
            return Err(ValidationError("description too long".into()));
        }
    }
    if let Some(ref url) = p.website_url {
        if url.len() > MAX_WEBSITE_URL {
            return Err(ValidationError("website_url too long".into()));
        }
    }
    if let Some(ref tags) = p.tags {
        if tags.len() > MAX_CHANNEL_TAGS {
            return Err(ValidationError("too many channel tags (max 5)".into()));
        }
        for tag in tags {
            if tag.len() > MAX_TAG_LENGTH {
                return Err(ValidationError("channel tag too long".into()));
            }
        }
    }
    // Reject the whole envelope when the runtime channel_type flip targets
    // Private. Switching to or from Private is not supported post-creation
    // (different storage, discovery, and key-distribution model). Failing the
    // entire payload here gives atomic semantics: clients see a clear
    // rejection instead of "some fields applied, the type flip didn't".
    // See protocol spec §3.6 — L2-mutable channel_type only flips Public ⇄ ReadPublic.
    if let Some(new_type) = p.channel_type {
        if new_type == ChannelType::Private {
            return Err(ValidationError(
                "channel_type cannot be flipped to Private post-creation".into(),
            ));
        }
    }
    Ok(())
}

/// Validate a profile update payload.
pub fn validate_profile_update(p: &ProfileUpdatePayload) -> Result<(), ValidationError> {
    if let Some(ref name) = p.display_name {
        if name.len() > MAX_DISPLAY_NAME {
            return Err(ValidationError("display_name too long".into()));
        }
    }
    if let Some(ref bio) = p.bio {
        if bio.len() > MAX_BIO {
            return Err(ValidationError("bio too long".into()));
        }
    }
    if let Some(ref bot) = p.bot {
        validate_bot_descriptor(bot)?;
    }
    Ok(())
}

/// Reject a codepoint that would let a descriptor string tamper with how a
/// client renders the command picker.
///
/// This is a **control- and bidi-codepoint rejection, NOT an ASCII allowlist**.
/// Command descriptions are user-authored prose and MUST keep the full Unicode
/// range so a Chinese or Japanese bot author's text renders correctly; narrowing
/// this to ASCII is the plausible mis-implementation and would silently break
/// them. Only characters that are invisible or that reorder surrounding text are
/// refused. Clients additionally `stripBidi()` at render time, because the node
/// serving them may predate this check.
fn is_forbidden_descriptor_char(c: char) -> bool {
    matches!(c,
        '\u{0}'..='\u{1F}'          // C0 controls
        | '\u{7F}'                   // DEL
        | '\u{80}'..='\u{9F}'       // C1 controls
        | '\u{61C}'                  // ARABIC LETTER MARK (bidi)
        | '\u{200B}'                 // ZERO WIDTH SPACE
        | '\u{200E}' | '\u{200F}'  // LTR / RTL MARK
        | '\u{2028}' | '\u{2029}'  // line / paragraph separator
        | '\u{202A}'..='\u{202E}'   // bidi embedding / override
        | '\u{2060}'..='\u{2064}'   // word joiner, invisible operators
        | '\u{2066}'..='\u{2069}'   // bidi isolates
        | '\u{FEFF}'                 // ZWNBSP / BOM
        | '\u{FFF9}'..='\u{FFFB}'   // interlinear annotation
        | '\u{E0000}'..='\u{E007F}' // TAG characters — the standard carrier for
                                     // invisible text smuggled into a rendered string
    )
    // DELIBERATELY NOT rejected, despite sitting inside the U+200B..U+200F block
    // a naive range would sweep up:
    //   U+200C ZERO WIDTH NON-JOINER — REQUIRED for correct Persian/Farsi and
    //     Indic orthography.
    //   U+200D ZERO WIDTH JOINER — REQUIRED for emoji ZWJ sequences; without it
    //     "👩‍💻" and "👨‍👩‍👧" cannot be written at all.
    // Rejecting these would be a silent functional break for exactly the users
    // the "not an ASCII allowlist" rule exists to protect. They are formatting
    // characters, not reordering ones: neither can change the visual order of
    // surrounding text, which is the attack this function defends against.
}

/// Validate a self-declared bot descriptor (spec 01 §3.11).
///
/// Every violation rejects the WHOLE envelope — a node must never silently
/// truncate a descriptor, because a truncated command list is indistinguishable
/// to a client from the bot having advertised exactly that.
pub fn validate_bot_descriptor(b: &BotDescriptor) -> Result<(), ValidationError> {
    if let Some(ref handle) = b.handle {
        if handle.len() < MIN_BOT_HANDLE || handle.len() > MAX_BOT_HANDLE {
            return Err(ValidationError("bot handle length out of range".into()));
        }
        if !handle.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(ValidationError(
                "bot handle must match ^[A-Za-z0-9_]+$".into(),
            ));
        }
    }

    if let Some(ref commands) = b.commands {
        if commands.len() > MAX_BOT_COMMANDS {
            return Err(ValidationError("too many bot commands".into()));
        }
        for cmd in commands {
            if cmd.name.is_empty() || cmd.name.len() > MAX_BOT_COMMAND_NAME {
                return Err(ValidationError("bot command name length out of range".into()));
            }
            // Lowercase on the wire. Consumers match case-insensitively, but a
            // bot cannot DECLARE `/Dom`, which removes the `/Dom` vs `/dom`
            // confusion surface and keeps dedup and collision detection trivial.
            if !cmd
                .name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            {
                return Err(ValidationError(
                    "bot command name must match ^[a-z0-9_]+$".into(),
                ));
            }
            if cmd.description.is_empty() || cmd.description.len() > MAX_BOT_COMMAND_DESC {
                return Err(ValidationError(
                    "bot command description length out of range".into(),
                ));
            }
            if cmd.description.chars().any(is_forbidden_descriptor_char) {
                return Err(ValidationError(
                    "bot command description contains a control or bidi codepoint".into(),
                ));
            }
            if let Some(ref hint) = cmd.args_hint {
                if hint.len() > MAX_BOT_ARGS_HINT {
                    return Err(ValidationError("bot command args_hint too long".into()));
                }
                if hint.chars().any(is_forbidden_descriptor_char) {
                    return Err(ValidationError(
                        "bot command args_hint contains a control or bidi codepoint".into(),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Validate an edit payload (generic — applies to all edit types).
///
/// Only the router's per-type validators (`validate_chat_edit`,
/// `validate_dm_edit`, `validate_news_edit`) are reached during normal
/// dispatch; this remains as a defensive fallback for unforeseen msg_types.
/// Treats title/tags/attachments under the **news** caps, since that is the
/// most permissive of the three (chat/dm forbid them entirely).
pub fn validate_edit(p: &EditPayload) -> Result<(), ValidationError> {
    if p.content.is_empty() {
        return Err(ValidationError("content must not be empty".into()));
    }
    if p.content.len() > MAX_NEWS_CONTENT {
        return Err(ValidationError("content too long".into()));
    }
    if let Some(ref title) = p.title {
        if title.len() > MAX_NEWS_TITLE {
            return Err(ValidationError("title too long".into()));
        }
    }
    if let Some(ref tags) = p.tags {
        if tags.len() > MAX_NEWS_TAGS {
            return Err(ValidationError("too many tags".into()));
        }
        for tag in tags {
            if tag.len() > MAX_TAG_LENGTH {
                return Err(ValidationError("tag too long".into()));
            }
        }
    }
    if let Some(ref atts) = p.attachments {
        if atts.len() > MAX_ATTACHMENTS {
            return Err(ValidationError("too many attachments".into()));
        }
    }
    // Defensive fallback treats buttons like the (unreachable in normal
    // dispatch) news case: not allowed, since this generic path can't know
    // whether the real target is actually a chat message.
    if p.buttons.is_some() {
        return Err(ValidationError("buttons not allowed here".into()));
    }
    Ok(())
}

/// Validate a chat edit payload — within chat length limits, with create-path parity.
///
/// `validate_chat_message` permits an empty content string when the
/// message carries at least one attachment ("photo with no caption"). The
/// edit validator must mirror that asymmetry, otherwise the user can
/// upload an attach-only chat but then can't edit the text away without
/// also removing the file. Empty content is rejected only when no
/// non-empty attachment list is supplied.
pub fn validate_chat_edit(p: &EditPayload) -> Result<(), ValidationError> {
    // Chat edits cannot change title/tags (those fields don't exist on
    // ChatMessagePayload). Reject explicit attempts so the client can't
    // silently set values that the projection will ignore — easier debugging.
    if p.title.is_some() {
        return Err(ValidationError("title not allowed on chat edit".into()));
    }
    if p.tags.is_some() {
        return Err(ValidationError("tags not allowed on chat edit".into()));
    }
    if let Some(ref atts) = p.attachments {
        if atts.len() > MAX_ATTACHMENTS {
            return Err(ValidationError("too many attachments".into()));
        }
    }
    // `Some([])` clears the button row (spec §3.7's button lifecycle
    // mechanism); `None` leaves it unchanged. Either way, a non-empty
    // replacement gets the identical caps as a fresh chat message.
    if let Some(ref rows) = p.buttons {
        validate_buttons(rows)?;
    }

    // Encrypted branch, mirroring `validate_chat_message`'s own plaintext-or-
    // encrypted split (and `validate_dm_edit`'s equivalent for DMs): an edit
    // to an ENCRYPTED channel message carries its new text as ciphertext in
    // `enc_content`, sealed under the channel's epoch key, never as the
    // plaintext `content` String — see `project_edited_payload` (api/routes.rs)
    // for how this replaces the original message's `enc_content`/`enc_nonce`/
    // `key_epoch` at read time, identical to how a DM edit already does.
    if let Some(ct) = p.enc_content.as_ref() {
        if ct.is_empty() {
            return Err(ValidationError("enc_content must not be empty".into()));
        }
        if ct.len() > MAX_CHAT_CIPHERTEXT {
            return Err(ValidationError(format!(
                "enc_content too long: {} > {}",
                ct.len(),
                MAX_CHAT_CIPHERTEXT
            )));
        }
        if p.enc_nonce.is_none() {
            return Err(ValidationError(
                "encrypted chat edit requires enc_nonce".into(),
            ));
        }
        match p.key_epoch {
            Some(e) if e >= 1 => {}
            _ => {
                return Err(ValidationError(
                    "encrypted chat edit requires key_epoch >= 1".into(),
                ))
            }
        }
        // The encrypted text lives in `enc_content`; the plaintext content
        // field is unused and must stay empty — same rule
        // `validate_chat_message` enforces for a fresh encrypted message, so
        // there is exactly one way to carry encrypted text at either point
        // in a message's lifecycle, not two.
        if !p.content.is_empty() {
            return Err(ValidationError(
                "encrypted chat edit must not carry plaintext content".into(),
            ));
        }
        return Ok(());
    }

    // Plaintext path — unchanged.
    let has_attachments = matches!(p.attachments, Some(ref a) if !a.is_empty());
    if p.content.is_empty() && !has_attachments {
        return Err(ValidationError("content or attachments required".into()));
    }
    if p.content.len() > MAX_CHAT_CONTENT {
        return Err(ValidationError(format!(
            "content too long: {} > {}",
            p.content.len(),
            MAX_CHAT_CONTENT
        )));
    }
    Ok(())
}

/// Validate a chat delete payload — target_id must not be zero.
pub fn validate_chat_delete(p: &DeletePayload) -> Result<(), ValidationError> {
    if p.target_id == [0u8; 32] {
        return Err(ValidationError("target_id must not be zero".into()));
    }
    Ok(())
}

/// Validate a DM edit payload — content not empty, within chat length limits.
pub fn validate_dm_edit(p: &EditPayload) -> Result<(), ValidationError> {
    // DMs are end-to-end encrypted: the new content rides as ciphertext in
    // `enc_content` (sealed under the conv_key), never as the plaintext
    // `content` String — which is an unused placeholder for DM edits.
    let ct = p.enc_content.as_ref().ok_or_else(|| {
        ValidationError("DM edit requires encrypted content (enc_content)".into())
    })?;
    if ct.is_empty() {
        return Err(ValidationError("enc_content must not be empty".into()));
    }
    if ct.len() > MAX_DM_CONTENT {
        return Err(ValidationError(format!(
            "enc_content too long: {} > {}",
            ct.len(),
            MAX_DM_CONTENT
        )));
    }
    if p.enc_nonce.is_none() {
        return Err(ValidationError("DM edit requires enc_nonce".into()));
    }
    // Encrypted conversations start at epoch 1; epoch 0 is the legacy plaintext
    // MVP and must never be used for an encrypted edit.
    match p.key_epoch {
        Some(e) if e >= 1 => {}
        _ => return Err(ValidationError("DM edit requires key_epoch >= 1".into())),
    }
    // The plaintext `content` String is an unused placeholder for DM edits — it
    // must be empty so a future code path that ever surfaces the raw edit envelope
    // can never leak plaintext the user intended to encrypt.
    if !p.content.is_empty() {
        return Err(ValidationError(
            "DM edit must not carry plaintext content".into(),
        ));
    }
    // Field-level overrides have no meaning for an encrypted DM. Reject attempts.
    // `buttons` is chat-only (spec §3.7 override table) — DMs have no channel
    // context for a press to target, so reject an explicit value rather than
    // silently ignore it.
    if p.title.is_some() || p.tags.is_some() || p.attachments.is_some() || p.buttons.is_some() {
        return Err(ValidationError(
            "field overrides not allowed on DM edit".into(),
        ));
    }
    Ok(())
}

/// Validate a DM delete payload — target_id must not be zero.
pub fn validate_dm_delete(p: &DeletePayload) -> Result<(), ValidationError> {
    if p.target_id == [0u8; 32] {
        return Err(ValidationError("target_id must not be zero".into()));
    }
    Ok(())
}

/// Validate a news edit payload — content not empty, within news length limits.
///
/// Field-level overrides (title/tags/attachments) — when present — must
/// satisfy the same caps as `validate_news_post`. When absent the original
/// post's value is preserved at read-time projection.
pub fn validate_news_edit(p: &EditPayload) -> Result<(), ValidationError> {
    if p.content.is_empty() {
        return Err(ValidationError("content must not be empty".into()));
    }
    if p.content.len() > MAX_NEWS_CONTENT {
        return Err(ValidationError("content too long".into()));
    }
    if let Some(ref title) = p.title {
        if title.len() > MAX_NEWS_TITLE {
            return Err(ValidationError("title too long".into()));
        }
    }
    if let Some(ref tags) = p.tags {
        if tags.len() > MAX_NEWS_TAGS {
            return Err(ValidationError("too many tags".into()));
        }
        for tag in tags {
            if tag.len() > MAX_TAG_LENGTH {
                return Err(ValidationError("tag too long".into()));
            }
        }
    }
    if let Some(ref atts) = p.attachments {
        if atts.len() > MAX_ATTACHMENTS {
            return Err(ValidationError("too many attachments".into()));
        }
    }
    // `buttons` is chat-only (spec §3.7 override table) — reject an explicit
    // value on a news edit rather than silently ignore it.
    if p.buttons.is_some() {
        return Err(ValidationError("buttons not allowed on news edit".into()));
    }
    Ok(())
}

/// Validate a news delete payload — target_id must not be zero.
pub fn validate_news_delete(p: &DeletePayload) -> Result<(), ValidationError> {
    if p.target_id == [0u8; 32] {
        return Err(ValidationError("target_id must not be zero".into()));
    }
    Ok(())
}

/// Maximum number of code points in a reaction emoji. A single emoji grapheme —
/// including ZWJ family sequences (👨‍👩‍👧‍👦 = 7), skin-tone modifiers, and flags —
/// is well under this; the cap rejects a long run of combining marks
/// masquerading as one "emoji". (The 32-byte cap already bounds this, but the
/// explicit code-point cap documents intent.)
pub const MAX_EMOJI_CHARS: usize = 12;

/// Validate a reaction emoji (audit 2026-06-07 C3). Must be non-empty, within
/// the byte + code-point caps, and free of control / bidi / separator / BOM
/// format characters — these have no place in an emoji, can spoof how the
/// (signed) reaction is rendered, and would otherwise be persisted verbatim in
/// the reaction-count key suffix. ZWJ (U+200D) and variation selectors are
/// allowed since they legitimately compose emoji sequences.
pub fn validate_emoji(emoji: &str) -> Result<(), ValidationError> {
    if emoji.is_empty() {
        return Err(ValidationError("emoji must not be empty".into()));
    }
    if emoji.len() > MAX_EMOJI_BYTES {
        return Err(ValidationError("emoji too long".into()));
    }
    if emoji.chars().count() > MAX_EMOJI_CHARS {
        return Err(ValidationError("emoji has too many code points".into()));
    }
    for c in emoji.chars() {
        let cp = c as u32;
        let disallowed = c.is_control()                  // C0/C1 incl. \n \t \r
            || matches!(cp, 0x2028 | 0x2029)             // line / paragraph separator
            || matches!(cp, 0x202A..=0x202E)             // bidi embeddings/overrides
            || matches!(cp, 0x2066..=0x2069)             // bidi isolates
            || cp == 0xFEFF; // zero-width no-break space / BOM
        if disallowed {
            return Err(ValidationError(
                "emoji contains a disallowed control/format character".into(),
            ));
        }
    }
    Ok(())
}

/// Validate a reaction payload.
pub fn validate_reaction(p: &ReactionPayload) -> Result<(), ValidationError> {
    validate_emoji(&p.emoji)
}

/// Validate a report payload.
pub fn validate_report(p: &ReportPayload) -> Result<(), ValidationError> {
    if let Some(ref details) = p.details {
        if details.len() > MAX_REPORT_DETAILS {
            return Err(ValidationError("report details too long".into()));
        }
    }
    Ok(())
}

/// Validate a device delegation payload.
pub fn validate_device_delegation(p: &DeviceDelegationPayload) -> Result<(), ValidationError> {
    // 32-byte Ed25519 public key, hex-encoded = 64 chars
    if p.device_pub_key.len() != 64 {
        return Err(ValidationError("device_pub_key must be 64 hex chars".into()));
    }
    if hex::decode(&p.device_pub_key).is_err() {
        return Err(ValidationError("device_pub_key must be valid hex".into()));
    }
    if !p.permissions.can_send_messages
        && !p.permissions.can_create_channels
        && !p.permissions.can_update_profile
    {
        return Err(ValidationError("at least one permission must be granted".into()));
    }
    Ok(())
}

/// Validate a follow payload.
pub fn validate_follow(author: &str, p: &FollowPayload) -> Result<(), ValidationError> {
    if p.target.is_empty() {
        return Err(ValidationError("target must not be empty".into()));
    }
    if author == p.target {
        return Err(ValidationError("cannot follow yourself".into()));
    }
    if !p.target.starts_with("klv1") {
        return Err(ValidationError("target must be a valid Klever address".into()));
    }
    Ok(())
}

/// Validate an unfollow payload.
pub fn validate_unfollow(author: &str, p: &UnfollowPayload) -> Result<(), ValidationError> {
    if p.target.is_empty() {
        return Err(ValidationError("target must not be empty".into()));
    }
    if author == p.target {
        return Err(ValidationError("cannot unfollow yourself".into()));
    }
    if !p.target.starts_with("klv1") {
        return Err(ValidationError("target must be a valid Klever address".into()));
    }
    Ok(())
}

// --- Channel Administration validation ---

/// Validate a channel add moderator payload.
pub fn validate_channel_add_moderator(p: &ChannelAddModeratorPayload) -> Result<(), ValidationError> {
    if p.channel_id == 0 {
        return Err(ValidationError("channel_id must be > 0".into()));
    }
    if p.target_user.is_empty() || !p.target_user.starts_with("klv1") {
        return Err(ValidationError("target_user must be a valid Klever address".into()));
    }
    Ok(())
}

/// Validate a channel remove moderator payload.
pub fn validate_channel_remove_moderator(p: &ChannelRemoveModeratorPayload) -> Result<(), ValidationError> {
    if p.channel_id == 0 {
        return Err(ValidationError("channel_id must be > 0".into()));
    }
    if p.target_user.is_empty() || !p.target_user.starts_with("klv1") {
        return Err(ValidationError("target_user must be a valid Klever address".into()));
    }
    Ok(())
}

/// Whom a kick, ban or mute (and its reversal) may name: a wallet, or the
/// device address somebody writes under who never linked it (l2-node 0.162.0;
/// before that nobody could act against such a member).
fn is_moderation_target(address: &str) -> bool {
    is_bounded_klever_address(address)
        || (crate::crypto::is_device_address(address)
            && address.len() <= MAX_KLEVER_ADDRESS_LEN
            && crate::crypto::address_to_pubkey_bytes(address).is_ok())
}

/// Validate a channel kick payload.
pub fn validate_channel_kick(p: &ChannelKickPayload) -> Result<(), ValidationError> {
    if p.channel_id == 0 {
        return Err(ValidationError("channel_id must be > 0".into()));
    }
    if !is_moderation_target(&p.target_user) {
        return Err(ValidationError("target_user must be a valid Klever address".into()));
    }
    if let Some(ref reason) = p.reason {
        if reason.len() > MAX_REASON {
            return Err(ValidationError("reason too long".into()));
        }
    }
    Ok(())
}

/// Validate a channel ban payload.
pub fn validate_channel_ban(p: &ChannelBanPayload) -> Result<(), ValidationError> {
    if p.channel_id == 0 {
        return Err(ValidationError("channel_id must be > 0".into()));
    }
    if !is_moderation_target(&p.target_user) {
        return Err(ValidationError("target_user must be a valid Klever address".into()));
    }
    // Ban reason is required per spec section 2.6
    match p.reason {
        None => return Err(ValidationError("ban reason is required".into())),
        Some(ref reason) if reason.is_empty() => {
            return Err(ValidationError("ban reason must not be empty".into()));
        }
        Some(ref reason) if reason.len() > MAX_REASON => {
            return Err(ValidationError("reason too long".into()));
        }
        _ => {}
    }
    Ok(())
}

/// Validate a channel unban payload.
pub fn validate_channel_unban(p: &ChannelUnbanPayload) -> Result<(), ValidationError> {
    if p.channel_id == 0 {
        return Err(ValidationError("channel_id must be > 0".into()));
    }
    if !is_moderation_target(&p.target_user) {
        return Err(ValidationError("target_user must be a valid Klever address".into()));
    }
    Ok(())
}

/// Validate a channel pin message payload.
pub fn validate_channel_pin(p: &ChannelPinMessagePayload) -> Result<(), ValidationError> {
    if p.channel_id == 0 {
        return Err(ValidationError("channel_id must be > 0".into()));
    }
    Ok(())
}

/// Validate a channel unpin message payload.
pub fn validate_channel_unpin(p: &ChannelUnpinMessagePayload) -> Result<(), ValidationError> {
    if p.channel_id == 0 {
        return Err(ValidationError("channel_id must be > 0".into()));
    }
    Ok(())
}

/// Maximum anchor_node URL length.
pub const MAX_ANCHOR_NODE_URL: usize = 256;

/// Validate a channel invite payload.
pub fn validate_channel_invite(p: &ChannelInvitePayload) -> Result<(), ValidationError> {
    if p.channel_id == 0 {
        return Err(ValidationError("channel_id must be > 0".into()));
    }
    if p.target_user.is_empty() || !p.target_user.starts_with("klv1") {
        return Err(ValidationError("target_user must be a valid Klever address".into()));
    }
    // Validate anchor_node URL if present (mandatory for private channels,
    // validated in router; here we just check format safety)
    if let Some(ref url) = p.anchor_node {
        if url.len() > MAX_ANCHOR_NODE_URL {
            return Err(ValidationError("anchor_node URL too long".into()));
        }
        if !url.starts_with("https://") && !url.starts_with("http://") {
            return Err(ValidationError(
                "anchor_node must be a valid HTTP(S) URL".into(),
            ));
        }
        // Reject private/internal IP ranges to prevent SSRF
        let host_part = url.trim_start_matches("https://").trim_start_matches("http://");
        let host = host_part.split('/').next().unwrap_or("");
        let host = host.split(':').next().unwrap_or(""); // strip port
        if host == "localhost"
            || host == "127.0.0.1"
            || host == "0.0.0.0"
            || host == "[::1]"
            || host.starts_with("10.")
            || host.starts_with("172.16.")
            || host.starts_with("172.17.")
            || host.starts_with("172.18.")
            || host.starts_with("172.19.")
            || host.starts_with("172.20.")
            || host.starts_with("172.21.")
            || host.starts_with("172.22.")
            || host.starts_with("172.23.")
            || host.starts_with("172.24.")
            || host.starts_with("172.25.")
            || host.starts_with("172.26.")
            || host.starts_with("172.27.")
            || host.starts_with("172.28.")
            || host.starts_with("172.29.")
            || host.starts_with("172.30.")
            || host.starts_with("172.31.")
            || host.starts_with("192.168.")
            || host.starts_with("169.254.")
        {
            return Err(ValidationError(
                "anchor_node must not point to private/internal addresses".into(),
            ));
        }
    }
    if let Some(ref grant) = p.inviter_grant {
        if grant.is_empty() || grant.len() > MAX_INVITER_GRANT_BYTES {
            return Err(ValidationError(format!(
                "inviter_grant must be 1..={} bytes",
                MAX_INVITER_GRANT_BYTES
            )));
        }
    }
    Ok(())
}

// --- Private-channel join gate (l2-node 0.140.0) ---

/// Default lifetime of a `ChannelInvite` that carries no `expires_at`
/// (7 days, ms). Protocol constant `DEFAULT_INVITE_TTL`.
pub const DEFAULT_INVITE_TTL_MS: u64 = 7 * 24 * 3600 * 1000;
/// Hard upper bound on an invite's lifetime (14 days, ms). Protocol
/// constant `MAX_INVITE_TTL`. An `expires_at` further out is rejected.
pub const MAX_INVITE_TTL_MS: u64 = 14 * 24 * 3600 * 1000;
/// Cap on `ChannelJoinPayload::invite` (the embedded raw `ChannelInvite`
/// envelope). Bounds the extra decode/verify work an untrusted join can
/// force — this caps the untrusted INPUT, never any stored list.
pub const MAX_JOIN_INVITE_BYTES: usize = 2048;
/// Cap on `ChannelInvitePayload::inviter_grant` (the embedded raw
/// creator-signed `ChannelAddModerator` envelope).
pub const MAX_INVITER_GRANT_BYTES: usize = 1024;

/// Effective expiry of an invite signed at `invite_ts` (unix ms):
/// `expires_at`, or `invite_ts + DEFAULT_INVITE_TTL_MS` when absent.
pub fn effective_invite_expiry(p: &ChannelInvitePayload, invite_ts: u64) -> u64 {
    p.expires_at
        .unwrap_or_else(|| invite_ts.saturating_add(DEFAULT_INVITE_TTL_MS))
}

/// Validate an invite's `expires_at` against its own signed envelope
/// timestamp: `invite_ts < expires_at <= invite_ts + MAX_INVITE_TTL_MS`.
/// An absent `expires_at` is always valid (it defaults to
/// `DEFAULT_INVITE_TTL_MS`, which is inside the bound).
pub fn validate_channel_invite_expiry(
    p: &ChannelInvitePayload,
    invite_ts: u64,
) -> Result<(), ValidationError> {
    if let Some(exp) = p.expires_at {
        if exp <= invite_ts {
            return Err(ValidationError(
                "expires_at must be after the invite's timestamp".into(),
            ));
        }
        if exp > invite_ts.saturating_add(MAX_INVITE_TTL_MS) {
            return Err(ValidationError(
                "expires_at exceeds the maximum invite lifetime (14 days)".into(),
            ));
        }
    }
    Ok(())
}

/// Validate a channel join payload: `channel_id > 0`, and the optional
/// embedded invite proof is non-empty and within `MAX_JOIN_INVITE_BYTES`.
/// Applies to every channel type (a public join's proof is ignored, but
/// still capped — see `ChannelJoinPayload::invite`).
pub fn validate_channel_join(p: &ChannelJoinPayload) -> Result<(), ValidationError> {
    if p.channel_id == 0 {
        return Err(ValidationError("channel_id must be > 0".into()));
    }
    if let Some(ref inv) = p.invite {
        if inv.is_empty() || inv.len() > MAX_JOIN_INVITE_BYTES {
            return Err(ValidationError(format!(
                "invite proof must be 1..={} bytes",
                MAX_JOIN_INVITE_BYTES
            )));
        }
    }
    Ok(())
}

// --- Moderation validation ---

/// Maximum mute duration: 1 year in seconds.
pub const MAX_MUTE_DURATION_SECS: u64 = 365 * 24 * 3600;

/// Validate a counter-vote payload.
pub fn validate_counter_vote(p: &CounterVotePayload) -> Result<(), ValidationError> {
    if p.target_id == [0u8; 32] {
        return Err(ValidationError("target_id must not be zero".into()));
    }
    Ok(())
}

/// Validate a channel mute payload.
pub fn validate_channel_mute(p: &ChannelMutePayload) -> Result<(), ValidationError> {
    if p.channel_id == 0 {
        return Err(ValidationError("channel_id must be > 0".into()));
    }
    if !is_moderation_target(&p.target_user) {
        return Err(ValidationError(
            "target_user must be a valid Klever address".into(),
        ));
    }
    // duration_secs == 0 means permanent, otherwise cap at 1 year
    if p.duration_secs > MAX_MUTE_DURATION_SECS {
        return Err(ValidationError(format!(
            "mute duration too long: {} > {} seconds",
            p.duration_secs, MAX_MUTE_DURATION_SECS
        )));
    }
    if let Some(ref reason) = p.reason {
        if reason.len() > MAX_REASON {
            return Err(ValidationError("reason too long".into()));
        }
    }
    Ok(())
}

/// Validate a channel unmute payload (audit W30 — reverses `ChannelMute`).
pub fn validate_channel_unmute(p: &ChannelUnmutePayload) -> Result<(), ValidationError> {
    if p.channel_id == 0 {
        return Err(ValidationError("channel_id must be > 0".into()));
    }
    if !is_moderation_target(&p.target_user) {
        return Err(ValidationError(
            "target_user must be a valid Klever address".into(),
        ));
    }
    Ok(())
}

// --- Account/Device Message validation ---

/// Maximum encrypted settings size: 1 MB.
pub const MAX_SETTINGS_SIZE: usize = 1_048_576;

/// Validate a settings sync payload.
pub fn validate_settings_sync(p: &SettingsSyncPayload) -> Result<(), ValidationError> {
    if p.encrypted_settings.is_empty() {
        return Err(ValidationError("encrypted_settings must not be empty".into()));
    }
    if p.encrypted_settings.len() > MAX_SETTINGS_SIZE {
        return Err(ValidationError(format!(
            "encrypted_settings too large: {} > {} bytes",
            p.encrypted_settings.len(),
            MAX_SETTINGS_SIZE
        )));
    }
    Ok(())
}

/// How far a `KeyVaultSync`'s cleartext `updated_at` may lie beyond its
/// envelope timestamp (l2-node 0.153.0): the drift window. The vault is
/// sealed and published by one device, so its `updated_at` is that
/// device's clock.
pub const KEY_VAULT_UPDATED_AT_MAX_AHEAD_MS: u64 = crate::messages::envelope::MAX_TIMESTAMP_DRIFT_MS;
/// How far a `SettingsSync`'s `updated_at` may lie beyond its envelope
/// timestamp (l2-node 0.153.0 round-2 audit W1): TWICE the drift window.
/// Settings `updated_at` is the max `updatedAt` across items merged from
/// several devices, so it can carry another device's clock skew on top of
/// the publishing device's.
pub const SETTINGS_UPDATED_AT_MAX_AHEAD_MS: u64 = 2 * crate::messages::envelope::MAX_TIMESTAMP_DRIFT_MS;

/// Reject a `SettingsSync` / `KeyVaultSync` whose cleartext `updated_at` (the
/// node's last-write-wins key) lies more than `max_ahead_ms` beyond the
/// envelope's own signed timestamp (l2-node 0.153.0; pass
/// [`SETTINGS_UPDATED_AT_MAX_AHEAD_MS`] / [`KEY_VAULT_UPDATED_AT_MAX_AHEAD_MS`]).
/// Without it a stolen-but-not-yet-revoked device, or a client with a broken
/// clock, could sign `updated_at = u64::MAX` and pin the wallet's row forever
/// on every node — and dm-sync would now spread it to fresh nodes too.
/// Applied on every ingress path (local, gossip, sync); `0` (older clients)
/// always passes.
pub fn validate_synced_updated_at(updated_at: u64, envelope_ts: u64, max_ahead_ms: u64) -> Result<(), ValidationError> {
    let bound = envelope_ts.saturating_add(max_ahead_ms);
    if updated_at > bound {
        return Err(ValidationError(format!(
            "updated_at {updated_at} is beyond the envelope timestamp plus {max_ahead_ms} ms ({bound})"
        )));
    }
    Ok(())
}

/// Maximum encrypted key-vault size: 2 MB. The vault holds one symmetric key per
/// (channel, epoch) and per DM conversation; 2 MB accommodates tens of thousands of
/// keys (~48 bytes each pre-encryption) while bounding storage/DoS amplification.
pub const MAX_KEY_VAULT_SIZE: usize = 2 * 1_048_576;

/// Validate a key-vault sync payload (E2E P3). The node never decrypts the blob;
/// it only enforces size + nonce + format bounds and stores the latest copy.
pub fn validate_key_vault_sync(p: &KeyVaultSyncPayload) -> Result<(), ValidationError> {
    if p.encrypted_vault.is_empty() {
        return Err(ValidationError("encrypted_vault must not be empty".into()));
    }
    if p.encrypted_vault.len() > MAX_KEY_VAULT_SIZE {
        return Err(ValidationError(format!(
            "encrypted_vault too large: {} > {} bytes",
            p.encrypted_vault.len(),
            MAX_KEY_VAULT_SIZE
        )));
    }
    // XChaCha20-Poly1305 ciphertext must at least carry the 16-byte Poly1305 tag;
    // `nonce` is fixed-width ([u8; 24]) by the type, so it needs no length check.
    if p.encrypted_vault.len() < 16 {
        return Err(ValidationError("encrypted_vault too small to be valid AEAD".into()));
    }
    if p.format_version == 0 {
        return Err(ValidationError("key-vault format_version must be >= 1".into()));
    }
    Ok(())
}

/// Maximum key-vault v2 body (`encrypted_vault`) size (l2-node 0.156.0, L2
/// spec `MAX_KEY_VAULT_V2_SIZE`): the same 2 MiB as v1, so the v2 record
/// costs the node what the v1 record does.
pub const MAX_KEY_VAULT_V2_SIZE: usize = MAX_KEY_VAULT_SIZE;
/// Maximum key-vault v2 `header` size (l2-node 0.156.0, L2 spec
/// `MAX_KEY_VAULT_V2_HEADER`): 16 slots of ~100 bytes need far less.
pub const MAX_KEY_VAULT_V2_HEADER: usize = 64 * 1024;

/// Validate a key-vault v2 payload (0x3A, l2-node 0.156.0, protocol §2.5.1).
/// Structure only, exactly like [`validate_key_vault_sync`]: the node never
/// parses `header` nor decrypts the body. `nonce` is fixed-width by the type.
pub fn validate_key_vault_sync_v2(p: &KeyVaultSyncV2Payload) -> Result<(), ValidationError> {
    if p.header.is_empty() {
        return Err(ValidationError("key-vault v2 header must not be empty".into()));
    }
    if p.header.len() > MAX_KEY_VAULT_V2_HEADER {
        return Err(ValidationError(format!(
            "key-vault v2 header too large: {} > {} bytes",
            p.header.len(),
            MAX_KEY_VAULT_V2_HEADER
        )));
    }
    if p.encrypted_vault.is_empty() {
        return Err(ValidationError("encrypted_vault must not be empty".into()));
    }
    if p.encrypted_vault.len() > MAX_KEY_VAULT_V2_SIZE {
        return Err(ValidationError(format!(
            "encrypted_vault too large: {} > {} bytes",
            p.encrypted_vault.len(),
            MAX_KEY_VAULT_V2_SIZE
        )));
    }
    if p.encrypted_vault.len() < 16 {
        return Err(ValidationError("encrypted_vault too small to be valid AEAD".into()));
    }
    if p.format_version < 2 {
        return Err(ValidationError("key-vault v2 format_version must be >= 2".into()));
    }
    Ok(())
}

/// Validate a device revocation payload.
pub fn validate_device_revocation(p: &DeviceRevocationPayload) -> Result<(), ValidationError> {
    // 32-byte Ed25519 public key, hex-encoded = 64 chars
    if p.device_pub_key.len() != 64 {
        return Err(ValidationError("device_pub_key must be 64 hex chars".into()));
    }
    if hex::decode(&p.device_pub_key).is_err() {
        return Err(ValidationError("device_pub_key must be valid hex".into()));
    }
    Ok(())
}

/// Validate a deletion request payload.
pub fn validate_deletion_request(p: &DeletionRequestPayload) -> Result<(), ValidationError> {
    match p.delete_type {
        DeletionType::SingleMessage => {
            match p.target_id {
                None => return Err(ValidationError(
                    "target_id is required for SingleMessage deletion".into(),
                )),
                Some(id) if id == [0u8; 32] => return Err(ValidationError(
                    "target_id must not be zero".into(),
                )),
                _ => {}
            }
        }
        DeletionType::AllUserContent => {
            if p.target_id.is_some() {
                return Err(ValidationError(
                    "target_id must be None for AllUserContent deletion".into(),
                ));
            }
        }
    }
    Ok(())
}

// --- Direct Message validation ---

/// Maximum DM content length (10,000 bytes).
pub const MAX_DM_CONTENT: usize = 10_000;

/// Validate a direct message payload.
pub fn validate_direct_message(
    author: &str,
    p: &DirectMessagePayload,
) -> Result<(), ValidationError> {
    if p.recipient.is_empty() || !p.recipient.starts_with("klv1") {
        return Err(ValidationError(
            "recipient must be a valid Klever address".into(),
        ));
    }
    if author == p.recipient {
        return Err(ValidationError("cannot send a DM to yourself".into()));
    }
    if p.content.is_empty() {
        return Err(ValidationError("content must not be empty".into()));
    }
    if p.content.len() > MAX_DM_CONTENT {
        return Err(ValidationError(format!(
            "content too long: {} > {}",
            p.content.len(),
            MAX_DM_CONTENT
        )));
    }
    // Verify conversation_id matches the expected value
    let expected = crate::crypto::compute_conversation_id(author, &p.recipient);
    if p.conversation_id != expected {
        return Err(ValidationError(
            "conversation_id does not match sender/recipient".into(),
        ));
    }
    // Same cap as channel messages/comments/news posts (attachments is now the
    // stripped Attachment shape, not the pre-P5 EncryptedAttachment).
    if p.attachments.len() > MAX_ATTACHMENTS {
        return Err(ValidationError("too many attachments".into()));
    }
    Ok(())
}

// --- News Engagement validation ---

/// Maximum members in a single key distribution (per spec: private channels are small groups).
pub const MAX_KEY_DISTRIBUTION_MEMBERS: usize = 500;
/// Maximum encrypted key blob size per member (nonce + ciphertext).
pub const MAX_ENCRYPTED_KEY_SIZE: usize = 256;

/// Validate a private channel key distribution payload.
pub fn validate_private_channel_key_distribution(
    p: &PrivateChannelKeyDistributionPayload,
) -> Result<(), ValidationError> {
    if p.channel_id == 0 {
        return Err(ValidationError("channel_id must be > 0".into()));
    }
    if p.member_keys.is_empty() {
        return Err(ValidationError("member_keys must not be empty".into()));
    }
    if p.member_keys.len() > MAX_KEY_DISTRIBUTION_MEMBERS {
        return Err(ValidationError(format!(
            "too many members: {} > {}",
            p.member_keys.len(),
            MAX_KEY_DISTRIBUTION_MEMBERS
        )));
    }
    for (address, key_blob) in &p.member_keys {
        if !address.starts_with("klv1") {
            return Err(ValidationError(format!(
                "invalid member address: {}",
                address
            )));
        }
        if key_blob.is_empty() {
            return Err(ValidationError("encrypted key blob must not be empty".into()));
        }
        if key_blob.len() > MAX_ENCRYPTED_KEY_SIZE {
            return Err(ValidationError("encrypted key blob too large".into()));
        }
    }
    Ok(())
}

/// Exact wrapped-key length: 32-byte key + 16-byte Poly1305 tag (spec §8.1).
pub const WRAPPED_KEY_LEN: usize = 48;

/// Upper bound on a Klever bech32 address length (`klv1…` is 62 chars). Caps the
/// `target`/`peer` fields that flow into `channel_keys` RocksDB keys, closing a
/// storage-amplification path (audit 2026-06-11 Code-W1).
pub const MAX_KLEVER_ADDRESS_LEN: usize = 70;

/// Whether `s` is a syntactically plausible, length-bounded Klever address.
fn is_bounded_klever_address(s: &str) -> bool {
    s.starts_with("klv1") && s.len() <= MAX_KLEVER_ADDRESS_LEN
}

/// Validate a per-device channel key envelope (spec 8.1.1 / 8.2). Structural only —
/// participant-binding (DM) / membership (channel) authorization is enforced in the
/// router's `authorize_channel_action`.
pub fn validate_channel_key_envelope(
    p: &super::types::ChannelKeyEnvelopePayload,
) -> Result<(), ValidationError> {
    use super::types::key_scope_kind;
    if p.scope_kind != key_scope_kind::DM && p.scope_kind != key_scope_kind::CHANNEL {
        return Err(ValidationError(format!("invalid scope_kind: {}", p.scope_kind)));
    }
    if !is_bounded_klever_address(&p.target) {
        return Err(ValidationError("target must be a valid Klever address".into()));
    }
    // device_id is the hex of an Ed25519 signing pubkey: 64 lowercase hex chars.
    if p.device_id.len() != 64 || !p.device_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ValidationError("device_id must be 64 hex chars".into()));
    }
    // A classic (v1) wrap never has an all-zero ephemeral key; a hybrid
    // one (`wrap_alg`, l2-node 0.156.0) always does — its shape is checked
    // at router Step 4b2.
    if p.wrap_alg.is_none() && p.eph_pub.iter().all(|&b| b == 0) {
        return Err(ValidationError("eph_pub must not be all-zero".into()));
    }
    if p.wrapped.len() != WRAPPED_KEY_LEN {
        return Err(ValidationError(format!(
            "wrapped key must be {} bytes, got {}",
            WRAPPED_KEY_LEN,
            p.wrapped.len()
        )));
    }
    match p.scope_kind {
        key_scope_kind::DM => {
            // DM scope: a peer (the other participant) is required for the router's
            // `key_scope == conversation_id(author, peer)` authorization check.
            match &p.peer {
                Some(peer) if is_bounded_klever_address(peer) => {}
                _ => return Err(ValidationError("DM key envelope requires a valid peer".into())),
            }
        }
        key_scope_kind::CHANNEL => {
            if p.channel_id.unwrap_or(0) == 0 {
                return Err(ValidationError("channel key envelope requires channel_id > 0".into()));
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}

/// Validate a news repost payload.
pub fn validate_news_repost(author: &str, p: &NewsRepostPayload) -> Result<(), ValidationError> {
    if p.original_author.is_empty() || !p.original_author.starts_with("klv1") {
        return Err(ValidationError("original_author must be a valid Klever address".into()));
    }
    if author == p.original_author {
        return Err(ValidationError("cannot repost your own post".into()));
    }
    if let Some(ref comment) = p.comment {
        if comment.len() > MAX_REPOST_COMMENT {
            return Err(ValidationError("repost comment too long (max 512)".into()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serialize;

    /// Every branch of `validate_key_vault_sync_v2` (l2-node 0.156.0).
    #[test]
    fn key_vault_v2_structure_checks() {
        let ok = KeyVaultSyncV2Payload {
            header: vec![1; MAX_KEY_VAULT_V2_HEADER],
            nonce: [0; 24],
            encrypted_vault: vec![2; 16],
            format_version: 2,
            updated_at: 1,
        };
        assert!(validate_key_vault_sync_v2(&ok).is_ok());
        assert!(validate_key_vault_sync_v2(&KeyVaultSyncV2Payload { format_version: 3, ..ok.clone() }).is_ok());
        assert!(validate_key_vault_sync_v2(&KeyVaultSyncV2Payload {
            encrypted_vault: vec![2; MAX_KEY_VAULT_V2_SIZE],
            ..ok.clone()
        })
        .is_ok());
        let bad = [
            KeyVaultSyncV2Payload { header: vec![], ..ok.clone() },
            KeyVaultSyncV2Payload { header: vec![1; MAX_KEY_VAULT_V2_HEADER + 1], ..ok.clone() },
            KeyVaultSyncV2Payload { encrypted_vault: vec![], ..ok.clone() },
            KeyVaultSyncV2Payload { encrypted_vault: vec![2; 15], ..ok.clone() },
            KeyVaultSyncV2Payload { encrypted_vault: vec![2; MAX_KEY_VAULT_V2_SIZE + 1], ..ok.clone() },
            KeyVaultSyncV2Payload { format_version: 1, ..ok.clone() },
            KeyVaultSyncV2Payload { format_version: 0, ..ok.clone() },
        ];
        for (i, p) in bad.iter().enumerate() {
            assert!(validate_key_vault_sync_v2(p).is_err(), "case {i}");
        }
        assert_eq!(MAX_KEY_VAULT_V2_SIZE, 2 * 1_048_576);
        assert_eq!(MAX_KEY_VAULT_V2_HEADER, 65_536);
    }

    fn dm_key_envelope() -> super::super::types::ChannelKeyEnvelopePayload {
        super::super::types::ChannelKeyEnvelopePayload {
            key_scope: [1u8; 32],
            scope_kind: super::super::types::key_scope_kind::DM,
            epoch: 1,
            target: "klv1target".into(),
            device_id: "ab".repeat(32),
            peer: Some("klv1peer".into()),
            channel_id: None,
            eph_pub: [2u8; 32],
            nonce: [3u8; 24],
            wrapped: vec![0u8; WRAPPED_KEY_LEN],
            key_commitment: None,
            key_ts: None,
            wrap_alg: None,
            kem_ct: None,
        }
    }

    #[test]
    fn validate_channel_key_envelope_accepts_good_dm() {
        assert!(validate_channel_key_envelope(&dm_key_envelope()).is_ok());
    }

    #[test]
    fn validate_channel_key_envelope_rejects_bad() {
        // wrong wrapped length
        let mut p = dm_key_envelope();
        p.wrapped = vec![0u8; 32];
        assert!(validate_channel_key_envelope(&p).is_err());
        // all-zero eph_pub
        let mut p = dm_key_envelope();
        p.eph_pub = [0u8; 32];
        assert!(validate_channel_key_envelope(&p).is_err());
        // bad device_id (not 64 hex)
        let mut p = dm_key_envelope();
        p.device_id = "zz".into();
        assert!(validate_channel_key_envelope(&p).is_err());
        // DM scope without a peer
        let mut p = dm_key_envelope();
        p.peer = None;
        assert!(validate_channel_key_envelope(&p).is_err());
        // unknown scope_kind
        let mut p = dm_key_envelope();
        p.scope_kind = 9;
        assert!(validate_channel_key_envelope(&p).is_err());
        // over-long target (storage-key amplification guard, Code-W1)
        let mut p = dm_key_envelope();
        p.target = format!("klv1{}", "a".repeat(MAX_KLEVER_ADDRESS_LEN));
        assert!(validate_channel_key_envelope(&p).is_err());
        // over-long peer
        let mut p = dm_key_envelope();
        p.peer = Some(format!("klv1{}", "a".repeat(MAX_KLEVER_ADDRESS_LEN)));
        assert!(validate_channel_key_envelope(&p).is_err());
    }

    #[test]
    fn validate_emoji_accepts_real_emoji_incl_zwj_sequences() {
        assert!(validate_emoji("👍").is_ok());
        assert!(validate_emoji("❤️").is_ok()); // emoji + variation selector
        assert!(validate_emoji("👨‍👩‍👧‍👦").is_ok()); // ZWJ family sequence (7 code points)
        assert!(validate_emoji("🇬🇧").is_ok()); // regional-indicator flag
    }

    #[test]
    fn validate_emoji_rejects_empty_and_oversize() {
        assert!(validate_emoji("").is_err());
        assert!(validate_emoji(&"a".repeat(MAX_EMOJI_BYTES + 1)).is_err());
    }

    #[test]
    fn validate_emoji_rejects_control_and_format_chars() {
        // audit C3: control / bidi / separator / BOM must be rejected so they
        // can't be persisted in the signed reaction-count key suffix.
        assert!(validate_emoji("👍\n").is_err()); // newline (control)
        assert!(validate_emoji("a\tb").is_err()); // tab (control)
        assert!(validate_emoji("\u{202E}x").is_err()); // RLO bidi override
        assert!(validate_emoji("\u{2066}x").is_err()); // LRI bidi isolate
        assert!(validate_emoji("\u{2028}").is_err()); // line separator
        assert!(validate_emoji("\u{FEFF}").is_err()); // BOM / ZWNBSP
    }

    fn empty_update(channel_id: u64) -> ChannelUpdatePayload {
        ChannelUpdatePayload {
            channel_id,
            display_name: None,
            description: None,
            content_rating: None,
            moderation: None,
            logo_cid: None,
            banner_cid: None,
            website_url: None,
            tags: None,
            channel_type: None,
            threads_enabled: None,
        }
    }

    #[test]
    fn channel_update_accepts_no_type_change() {
        let p = empty_update(1);
        assert!(validate_channel_update(&p).is_ok());
    }

    #[test]
    fn channel_update_accepts_flip_to_public() {
        let mut p = empty_update(1);
        p.channel_type = Some(ChannelType::Public);
        assert!(validate_channel_update(&p).is_ok());
    }

    #[test]
    fn channel_update_accepts_flip_to_readpublic() {
        let mut p = empty_update(1);
        p.channel_type = Some(ChannelType::ReadPublic);
        assert!(validate_channel_update(&p).is_ok());
    }

    #[test]
    fn channel_update_rejects_flip_to_private() {
        let mut p = empty_update(1);
        p.channel_type = Some(ChannelType::Private);
        let err = validate_channel_update(&p)
            .expect_err("flip to Private must be rejected at validation");
        assert!(
            err.0.contains("Private"),
            "error message should mention Private, got: {}",
            err.0
        );
    }

    #[test]
    fn channel_update_rejects_private_flip_atomically() {
        // The whole envelope is rejected — sibling fields don't get partial-applied
        // because the validation step short-circuits the entire payload.
        let mut p = empty_update(1);
        p.display_name = Some("New Name".into());
        p.description = Some("New Description".into());
        p.channel_type = Some(ChannelType::Private);
        assert!(
            validate_channel_update(&p).is_err(),
            "Private flip in any combination must reject the whole payload"
        );
    }

    #[test]
    fn channel_update_accepts_threads_enabled_toggle() {
        let mut p = empty_update(1);
        p.threads_enabled = Some(true);
        assert!(validate_channel_update(&p).is_ok());
        p.threads_enabled = Some(false);
        assert!(validate_channel_update(&p).is_ok());
    }

    // --- Edit-payload field-override tests (spec 3.7 extension) ---

    fn base_edit() -> EditPayload {
        EditPayload {
            target_id: [1u8; 32],
            channel_id: None,
            content: "updated".into(),
            edited_at: 1_700_000_000_000,
            title: None,
            tags: None,
            attachments: None,
            buttons: None,
            enc_content: None,
            enc_nonce: None,
            key_epoch: None,
        }
    }

    #[test]
    fn news_edit_accepts_optional_overrides() {
        let mut p = base_edit();
        p.title = Some("New Title".into());
        p.tags = Some(vec!["a".into(), "b".into()]);
        p.attachments = Some(vec![]);
        assert!(validate_news_edit(&p).is_ok());
    }

    #[test]
    fn news_edit_rejects_oversize_title() {
        let mut p = base_edit();
        p.title = Some("x".repeat(MAX_NEWS_TITLE + 1));
        assert!(validate_news_edit(&p).is_err());
    }

    #[test]
    fn news_edit_rejects_too_many_tags() {
        let mut p = base_edit();
        p.tags = Some(vec!["t".into(); MAX_NEWS_TAGS + 1]);
        assert!(validate_news_edit(&p).is_err());
    }

    #[test]
    fn news_edit_rejects_oversize_tag() {
        let mut p = base_edit();
        p.tags = Some(vec!["x".repeat(MAX_TAG_LENGTH + 1)]);
        assert!(validate_news_edit(&p).is_err());
    }

    #[test]
    fn news_edit_rejects_too_many_attachments() {
        let mut p = base_edit();
        p.attachments = Some(vec![
            Attachment {
                cid: "Qm".into(),
                mime_type: "image/png".into(),
                size_bytes: 0,
                filename: None,
                thumbnail_cid: None,
            };
            MAX_ATTACHMENTS + 1
        ]);
        assert!(validate_news_edit(&p).is_err());
    }

    #[test]
    fn chat_edit_rejects_title_or_tags() {
        let mut p = base_edit();
        p.content = "c".into();
        p.title = Some("nope".into());
        assert!(validate_chat_edit(&p).is_err());
        p.title = None;
        p.tags = Some(vec!["nope".into()]);
        assert!(validate_chat_edit(&p).is_err());
    }

    #[test]
    fn chat_edit_accepts_attachments_within_cap() {
        let mut p = base_edit();
        p.content = "c".into();
        p.attachments = Some(vec![]);
        assert!(validate_chat_edit(&p).is_ok());
    }

    #[test]
    fn chat_edit_accepts_empty_content_with_attachments() {
        // Parity with `validate_chat_message`: attach-only messages are
        // legal at create time, so the same must hold at edit time.
        let mut p = base_edit();
        p.content = "".into();
        p.attachments = Some(vec![Attachment {
            cid: "Qm".into(),
            mime_type: "image/png".into(),
            size_bytes: 100,
            filename: None,
            thumbnail_cid: None,
        }]);
        assert!(validate_chat_edit(&p).is_ok());
    }

    #[test]
    fn chat_edit_rejects_empty_content_and_no_attachments() {
        let mut p = base_edit();
        p.content = "".into();
        p.attachments = None;
        assert!(validate_chat_edit(&p).is_err());
        p.attachments = Some(vec![]);
        assert!(validate_chat_edit(&p).is_err());
    }

    // -- Encrypted ChatEdit (channel messages) — mirrors the dm_edit_* suite below --

    #[test]
    fn chat_edit_accepts_encrypted_content() {
        let mut p = base_edit();
        p.content = "".into();
        p.enc_content = Some(vec![1, 2, 3]);
        p.enc_nonce = Some([9u8; 24]);
        p.key_epoch = Some(1);
        assert!(validate_chat_edit(&p).is_ok());
    }

    #[test]
    fn chat_edit_rejects_missing_enc_content_paired_with_nonce_alone() {
        // enc_nonce/key_epoch present but enc_content absent must still fall
        // through to the plaintext path (empty content, no attachments) and
        // fail there — not be treated as "encrypted enough".
        let mut p = base_edit();
        p.content = "".into();
        p.enc_nonce = Some([9u8; 24]);
        p.key_epoch = Some(1);
        assert!(validate_chat_edit(&p).is_err());
    }

    #[test]
    fn chat_edit_rejects_encrypted_content_missing_nonce() {
        let mut p = base_edit();
        p.content = "".into();
        p.enc_content = Some(vec![1, 2, 3]);
        p.key_epoch = Some(1);
        assert!(validate_chat_edit(&p).is_err());
    }

    #[test]
    fn chat_edit_rejects_encrypted_content_epoch_zero() {
        let mut p = base_edit();
        p.content = "".into();
        p.enc_content = Some(vec![1, 2, 3]);
        p.enc_nonce = Some([9u8; 24]);
        p.key_epoch = Some(0);
        assert!(validate_chat_edit(&p).is_err());
        p.key_epoch = None;
        assert!(validate_chat_edit(&p).is_err());
    }

    #[test]
    fn chat_edit_rejects_encrypted_content_with_empty_ciphertext() {
        let mut p = base_edit();
        p.content = "".into();
        p.enc_content = Some(vec![]);
        p.enc_nonce = Some([9u8; 24]);
        p.key_epoch = Some(1);
        assert!(validate_chat_edit(&p).is_err());
    }

    #[test]
    fn chat_edit_rejects_encrypted_content_alongside_plaintext_content() {
        // Same rule `validate_chat_message` enforces for a fresh encrypted
        // message: exactly one way to carry text, never both at once.
        let mut p = base_edit();
        p.content = "still here".into();
        p.enc_content = Some(vec![1, 2, 3]);
        p.enc_nonce = Some([9u8; 24]);
        p.key_epoch = Some(1);
        assert!(validate_chat_edit(&p).is_err());
    }

    #[test]
    fn chat_edit_rejects_oversize_ciphertext() {
        let mut p = base_edit();
        p.content = "".into();
        p.enc_content = Some(vec![0u8; MAX_CHAT_CIPHERTEXT + 1]);
        p.enc_nonce = Some([9u8; 24]);
        p.key_epoch = Some(1);
        assert!(validate_chat_edit(&p).is_err());
    }

    #[test]
    fn chat_edit_encrypted_content_still_honors_button_caps() {
        // The button-row check runs before the plaintext/encrypted branch —
        // confirm an encrypted edit doesn't accidentally skip it.
        let mut p = base_edit();
        p.content = "".into();
        p.enc_content = Some(vec![1, 2, 3]);
        p.enc_nonce = Some([9u8; 24]);
        p.key_epoch = Some(1);
        p.buttons = Some(vec![ButtonRow {
            buttons: (0..(MAX_BUTTONS_PER_ROW + 1))
                .map(|i| MessageButton { label: format!("b{i}"), command: "/x".into() })
                .collect(),
        }]);
        assert!(validate_chat_edit(&p).is_err());
    }

    /// `DirectMessagePayload::attachments` was `Vec<EncryptedAttachment>`
    /// (pre-P5 shape: cid + encrypted_meta + nonce), but every client sends
    /// the stripped P5 `Attachment` shape for DM media too — same as
    /// `ChatMessagePayload` — so every DM containing media was rejected with
    /// "missing field encrypted_meta". Regression test: a stripped Attachment
    /// (opaque octet-stream, filename hidden) must deserialize onto
    /// `DirectMessagePayload` and pass validation.
    #[test]
    fn direct_message_accepts_p5_stripped_attachment() {
        let author = "klv1sender0000000000000000000000000000000000000000000000000000";
        let recipient = "klv1recipient00000000000000000000000000000000000000000000000000";
        let p = DirectMessagePayload {
            recipient: recipient.into(),
            conversation_id: crate::crypto::compute_conversation_id(author, recipient),
            content: vec![1, 2, 3], // opaque ciphertext — node never decrypts
            nonce: [4u8; 24],
            key_epoch: 1,
            reply_to: None,
            attachments: vec![Attachment {
                cid: "bafkreitest".into(),
                mime_type: "application/octet-stream".into(),
                size_bytes: 1024,
                filename: None,
                thumbnail_cid: None,
            }],
        };
        // Round-trip through msgpack, exactly like a real envelope payload,
        // so this also proves the wire format actually deserializes (the
        // reported bug was a deserialization failure, not a validation one).
        let bytes = rmp_serde::to_vec_named(&p).expect("encode");
        let decoded: DirectMessagePayload = rmp_serde::from_slice(&bytes).expect("decode");
        assert_eq!(decoded.attachments.len(), 1);
        assert_eq!(decoded.attachments[0].filename, None);
        assert_eq!(decoded.attachments[0].mime_type, "application/octet-stream");
        assert!(validate_direct_message(author, &decoded).is_ok());
    }

    #[test]
    fn direct_message_rejects_too_many_attachments() {
        let author = "klv1sender0000000000000000000000000000000000000000000000000000";
        let recipient = "klv1recipient00000000000000000000000000000000000000000000000000";
        let p = DirectMessagePayload {
            recipient: recipient.into(),
            conversation_id: crate::crypto::compute_conversation_id(author, recipient),
            content: vec![1, 2, 3],
            nonce: [4u8; 24],
            key_epoch: 1,
            reply_to: None,
            attachments: vec![
                Attachment {
                    cid: "bafkreitest".into(),
                    mime_type: "application/octet-stream".into(),
                    size_bytes: 1024,
                    filename: None,
                    thumbnail_cid: None,
                };
                MAX_ATTACHMENTS + 1
            ],
        };
        assert!(validate_direct_message(author, &p).is_err());
    }

    /// A well-formed encrypted DM edit: ciphertext + 24-byte nonce + epoch ≥ 1.
    fn encrypted_dm_edit() -> EditPayload {
        let mut p = base_edit();
        p.content = String::new(); // unused placeholder for DM edits
        p.enc_content = Some(vec![0xAB; 48]);
        p.enc_nonce = Some([0u8; 24]);
        p.key_epoch = Some(1);
        p
    }

    #[test]
    fn dm_edit_accepts_encrypted_content() {
        assert!(validate_dm_edit(&encrypted_dm_edit()).is_ok());
    }

    #[test]
    fn dm_edit_rejects_missing_enc_content() {
        // The legacy plaintext shape (no enc_content) must be rejected outright.
        let p = base_edit();
        assert!(validate_dm_edit(&p).is_err());
    }

    #[test]
    fn dm_edit_rejects_epoch_zero() {
        let mut p = encrypted_dm_edit();
        p.key_epoch = Some(0);
        assert!(validate_dm_edit(&p).is_err());
    }

    #[test]
    fn dm_edit_rejects_missing_nonce() {
        let mut p = encrypted_dm_edit();
        p.enc_nonce = None;
        assert!(validate_dm_edit(&p).is_err());
    }

    #[test]
    fn dm_edit_rejects_any_override() {
        let mut p = encrypted_dm_edit();
        p.attachments = Some(vec![]);
        assert!(validate_dm_edit(&p).is_err());
    }

    /// Wire-format compatibility: an old 4-element edit envelope must still
    /// decode after the struct gains optional fields. This guards against an
    /// accidental field reordering or removal of `#[serde(default)]`.
    #[test]
    fn edit_payload_decodes_legacy_four_field_msgpack() {
        // Manually craft a 4-element msgpack array matching the pre-extension
        // wire format: [target_id, channel_id, content, edited_at].
        let legacy = EditPayloadLegacy {
            target_id: [7u8; 32],
            channel_id: Some(42),
            content: "legacy".into(),
            edited_at: 1_000,
        };
        let bytes = rmp_serde::to_vec(&legacy).expect("encode legacy");
        let decoded: EditPayload = rmp_serde::from_slice(&bytes).expect("decode new struct");
        assert_eq!(decoded.target_id, [7u8; 32]);
        assert_eq!(decoded.channel_id, Some(42));
        assert_eq!(decoded.content, "legacy");
        assert_eq!(decoded.edited_at, 1_000);
        assert!(decoded.title.is_none());
        assert!(decoded.tags.is_none());
        assert!(decoded.attachments.is_none());
    }

    // Replica of the pre-extension struct shape — used only by the test above
    // to produce a wire-format we no longer write from production code.
    #[derive(Serialize)]
    struct EditPayloadLegacy {
        target_id: [u8; 32],
        channel_id: Option<u64>,
        content: String,
        edited_at: u64,
    }

    // --- P2 encrypted (private-channel) chat message validation ---

    fn plaintext_chat() -> ChatMessagePayload {
        ChatMessagePayload {
            channel_id: 1,
            content: "hello".into(),
            content_rating: ContentRating::General,
            reply_to: None,
            mentions: vec![],
            attachments: vec![],
            enc_content: None,
            enc_nonce: None,
            key_epoch: None,
            buttons: vec![],
            via_button: false,
        }
    }

    fn encrypted_chat() -> ChatMessagePayload {
        let mut p = plaintext_chat();
        p.content = String::new(); // empty placeholder for encrypted messages
        p.enc_content = Some(vec![0xAB; 64]);
        p.enc_nonce = Some([0u8; 24]);
        p.key_epoch = Some(1);
        p
    }

    #[test]
    fn chat_plaintext_still_validates() {
        assert!(validate_chat_message(&plaintext_chat()).is_ok());
    }

    #[test]
    fn chat_encrypted_accepts_well_formed() {
        assert!(validate_chat_message(&encrypted_chat()).is_ok());
    }

    #[test]
    fn chat_encrypted_rejects_oversize_ciphertext() {
        let mut p = encrypted_chat();
        p.enc_content = Some(vec![0u8; MAX_CHAT_CIPHERTEXT + 1]);
        assert!(validate_chat_message(&p).is_err());
    }

    #[test]
    fn chat_encrypted_rejects_missing_nonce() {
        let mut p = encrypted_chat();
        p.enc_nonce = None;
        assert!(validate_chat_message(&p).is_err());
    }

    #[test]
    fn chat_encrypted_rejects_epoch_zero() {
        let mut p = encrypted_chat();
        p.key_epoch = Some(0);
        assert!(validate_chat_message(&p).is_err());
    }

    #[test]
    fn chat_encrypted_rejects_plaintext_content_leak() {
        let mut p = encrypted_chat();
        p.content = "leak".into();
        assert!(validate_chat_message(&p).is_err());
    }

    #[test]
    fn chat_encrypted_allows_plaintext_metadata() {
        // Per spec §3.3 mentions/reply_to stay PLAINTEXT for encrypted channels so
        // the node keeps doing notifications + threading — only the text is hidden.
        let mut p = encrypted_chat();
        p.mentions = vec!["klv1someone".into()];
        p.reply_to = Some([1u8; 32]);
        assert!(validate_chat_message(&p).is_ok());
    }

    #[test]
    fn chat_encrypted_rejects_too_many_mentions() {
        let mut p = encrypted_chat();
        p.mentions = vec!["klv1x".into(); MAX_MENTIONS + 1];
        assert!(validate_chat_message(&p).is_err());
    }
}

// --- Bot descriptor (spec 01 §3.11) ---

#[cfg(test)]
mod bot_descriptor_tests {
    use super::*;
    use crate::messages::types::{deserialize_payload, MessageType};

    fn cmd(name: &str, desc: &str) -> BotCommand {
        BotCommand {
            name: name.into(),
            description: desc.into(),
            args_hint: None,
        }
    }

    fn descriptor(commands: Vec<BotCommand>) -> BotDescriptor {
        BotDescriptor {
            is_bot: true,
            handle: Some("CoinTrendz".into()),
            commands: Some(commands),
        }
    }

    #[test]
    fn accepts_a_well_formed_descriptor() {
        assert!(validate_bot_descriptor(&descriptor(vec![cmd("c", "Chart for a symbol")])).is_ok());
    }

    #[test]
    fn command_count_boundary() {
        let at_cap = descriptor(vec![cmd("c", "d"); MAX_BOT_COMMANDS]);
        assert!(validate_bot_descriptor(&at_cap).is_ok(), "exactly at cap must pass");
        let over = descriptor(vec![cmd("c", "d"); MAX_BOT_COMMANDS + 1]);
        assert!(validate_bot_descriptor(&over).is_err(), "one over cap must fail");
    }

    #[test]
    fn field_length_boundaries() {
        assert!(validate_bot_descriptor(&descriptor(vec![cmd(
            &"a".repeat(MAX_BOT_COMMAND_NAME),
            "d"
        )]))
        .is_ok());
        assert!(validate_bot_descriptor(&descriptor(vec![cmd(
            &"a".repeat(MAX_BOT_COMMAND_NAME + 1),
            "d"
        )]))
        .is_err());
        assert!(validate_bot_descriptor(&descriptor(vec![cmd(
            "c",
            &"d".repeat(MAX_BOT_COMMAND_DESC)
        )]))
        .is_ok());
        assert!(validate_bot_descriptor(&descriptor(vec![cmd(
            "c",
            &"d".repeat(MAX_BOT_COMMAND_DESC + 1)
        )]))
        .is_err());
    }

    #[test]
    fn empty_name_or_description_is_rejected() {
        assert!(validate_bot_descriptor(&descriptor(vec![cmd("", "d")])).is_err());
        assert!(validate_bot_descriptor(&descriptor(vec![cmd("c", "")])).is_err());
    }

    #[test]
    fn command_names_are_lowercase_only_on_the_wire() {
        // A bot cannot DECLARE `/Dom`; consumers match case-insensitively, which
        // is what keeps `/Dom` vs `/dom` from being two different commands.
        assert!(validate_bot_descriptor(&descriptor(vec![cmd("Dom", "d")])).is_err());
        assert!(validate_bot_descriptor(&descriptor(vec![cmd("dom", "d")])).is_ok());
        assert!(validate_bot_descriptor(&descriptor(vec![cmd("do_m2", "d")])).is_ok());
        assert!(validate_bot_descriptor(&descriptor(vec![cmd("do-m", "d")])).is_err());
        assert!(validate_bot_descriptor(&descriptor(vec![cmd("/dom", "d")])).is_err());
    }

    #[test]
    fn descriptions_keep_full_unicode() {
        // THE regression test for this feature. The charset rule is a control-
        // and bidi-codepoint REJECTION, not an ASCII allowlist; narrowing it to
        // ASCII is the plausible mis-implementation and would silently break
        // every CJK, Cyrillic or emoji description.
        for desc in ["图表查询", "チャートを表示", "График по символу", "Chart 📈"] {
            assert!(
                validate_bot_descriptor(&descriptor(vec![cmd("c", desc)])).is_ok(),
                "must accept non-ASCII description: {desc}"
            );
        }
    }

    #[test]
    fn zwj_and_zwnj_survive() {
        // These sit inside the U+200B..U+200F block a naive range sweeps up, and
        // rejecting them silently breaks emoji ZWJ sequences and Persian/Indic
        // orthography — the exact functional break the "not an ASCII allowlist"
        // rule exists to prevent. A single-codepoint emoji test does NOT catch it.
        for ok in [
            "Run as 👩\u{200D}💻",      // ZWJ emoji sequence
            "👨\u{200D}👩\u{200D}👧",  // multi-ZWJ family sequence
            "می\u{200C}خواهم",          // Persian ZWNJ
        ] {
            assert!(
                validate_bot_descriptor(&descriptor(vec![cmd("c", ok)])).is_ok(),
                "must accept {ok:?}"
            );
        }
    }

    #[test]
    fn rejects_control_and_bidi_codepoints() {
        for bad in [
            "a\u{0}b",       // NUL
            "a\nb",          // C0
            "a\u{7F}b",      // DEL
            "a\u{85}b",      // C1
            "a\u{200B}b",    // zero-width space
            "a\u{202E}b",    // right-to-left override
            "a\u{2066}b",    // bidi isolate
            "a\u{2028}b",    // line separator
            "a\u{61C}b",     // Arabic letter mark (bidi)
            "a\u{FEFF}b",    // ZWNBSP / BOM
            "a\u{2060}b",    // word joiner
            "a\u{FFF9}b",    // interlinear annotation anchor
            "a\u{E0041}b",   // TAG character — invisible text smuggling
        ] {
            assert!(
                validate_bot_descriptor(&descriptor(vec![cmd("c", bad)])).is_err(),
                "must reject {bad:?}"
            );
        }
    }

    #[test]
    fn args_hint_is_bounded_and_sanitized() {
        let mut d = descriptor(vec![cmd("c", "d")]);
        if let Some(ref mut cmds) = d.commands {
            cmds[0].args_hint = Some("a".repeat(MAX_BOT_ARGS_HINT));
        }
        assert!(validate_bot_descriptor(&d).is_ok());
        if let Some(ref mut cmds) = d.commands {
            cmds[0].args_hint = Some("a".repeat(MAX_BOT_ARGS_HINT + 1));
        }
        assert!(validate_bot_descriptor(&d).is_err());
        if let Some(ref mut cmds) = d.commands {
            cmds[0].args_hint = Some("a\u{202E}b".into());
        }
        assert!(validate_bot_descriptor(&d).is_err());
    }

    #[test]
    fn handle_is_ascii_and_length_bounded() {
        let mut d = descriptor(vec![]);
        d.handle = Some("ab".into()); // below MIN_BOT_HANDLE
        assert!(validate_bot_descriptor(&d).is_err());
        d.handle = Some("abc".into());
        assert!(validate_bot_descriptor(&d).is_ok());
        d.handle = Some("a".repeat(MAX_BOT_HANDLE));
        assert!(validate_bot_descriptor(&d).is_ok());
        d.handle = Some("a".repeat(MAX_BOT_HANDLE + 1));
        assert!(validate_bot_descriptor(&d).is_err());
        // ASCII-only is what removes homograph impersonation from the handle
        // namespace clients disambiguate on (`/cmd@handle`).
        d.handle = Some("Соin".into()); // Cyrillic С
        assert!(validate_bot_descriptor(&d).is_err());
        d.handle = Some("bad-handle".into());
        assert!(validate_bot_descriptor(&d).is_err());
    }

    #[test]
    fn commands_none_and_empty_are_different_requests() {
        // `None` = leave the stored list alone; `Some([])` = clear it. Both are
        // valid; collapsing them would make "clear my commands" impossible.
        let mut d = descriptor(vec![]);
        d.commands = None;
        assert!(validate_bot_descriptor(&d).is_ok());
        d.commands = Some(vec![]);
        assert!(validate_bot_descriptor(&d).is_ok());
    }

    #[test]
    fn profile_payload_size_is_checked_before_deserialization() {
        // The per-field caps run only AFTER a successful decode, which is too
        // late — `bot.commands` is variable-length, so the raw bytes need their
        // own ceiling on every ingestion path.
        let oversized = vec![0u8; MAX_PROFILE_PAYLOAD_BYTES + 1];
        let err = deserialize_payload(MessageType::ProfileUpdate, &oversized)
            .expect_err("oversized ProfileUpdate payload must be refused");
        assert!(
            err.to_string().contains("too large"),
            "expected a size refusal, got: {err}"
        );
    }

    #[test]
    fn profile_update_round_trips_as_a_named_msgpack_map() {
        // `to_vec_named` (map encoding), not `to_vec` (array) — a JS client reads
        // `.field`, and the array form silently breaks every such read.
        let payload = ProfileUpdatePayload {
            display_name: Some("Chart Bot".into()),
            avatar_cid: None,
            bio: None,
            bot: Some(descriptor(vec![cmd("c", "Chart for a symbol")])),
        };
        let bytes = rmp_serde::to_vec_named(&payload).unwrap();
        assert!(
            bytes[0] & 0xF0 == 0x80 || bytes[0] == 0xDE || bytes[0] == 0xDF,
            "payload must encode as a msgpack MAP, got first byte {:#04x}",
            bytes[0]
        );
        let decoded = match deserialize_payload(MessageType::ProfileUpdate, &bytes).unwrap() {
            crate::messages::types::DeserializedPayload::ProfileUpdate(p) => p,
            other => panic!("wrong variant: {other:?}"),
        };
        assert_eq!(decoded.bot, payload.bot);
        assert!(validate_profile_update(&decoded).is_ok());
    }

    #[test]
    fn a_profile_update_without_bot_still_decodes() {
        // Wire-compat: a client that predates bots omits the field entirely.
        #[derive(serde::Serialize)]
        struct OldPayload {
            display_name: Option<String>,
            avatar_cid: Option<String>,
            bio: Option<String>,
        }
        let bytes = rmp_serde::to_vec_named(&OldPayload {
            display_name: Some("Alice".into()),
            avatar_cid: None,
            bio: None,
        })
        .unwrap();
        let decoded = match deserialize_payload(MessageType::ProfileUpdate, &bytes).unwrap() {
            crate::messages::types::DeserializedPayload::ProfileUpdate(p) => p,
            other => panic!("wrong variant: {other:?}"),
        };
        assert!(decoded.bot.is_none(), "absent bot must mean UNCHANGED, not cleared");
    }

    #[test]
    fn an_explicit_null_bot_means_unchanged_not_cleared() {
        // THE case that actually happens in production, and it is NOT the same
        // serde path as an absent key. `sdk-js`'s `profileUpdatePayload` emits
        // every field with `?? null`, so an ordinary display-name edit sends
        // `bot: nil` (msgpack 0xc0) with the KEY PRESENT.
        //
        // If that deserialized to anything but `None`, every unrelated profile
        // edit from any client would wipe that wallet's published command list.
        // The sibling test covers the key being absent; this covers present-null.
        #[derive(serde::Serialize)]
        struct SdkShape {
            display_name: Option<String>,
            avatar_cid: Option<String>,
            bio: Option<String>,
            bot: Option<BotDescriptor>,
        }
        let bytes = rmp_serde::to_vec_named(&SdkShape {
            display_name: Some("Alice".into()),
            avatar_cid: None,
            bio: None,
            bot: None,
        })
        .unwrap();
        // Sanity: the key really is present and nil, not omitted. msgpack nil is
        // 0xC0, and `to_vec_named` writes the key as a str before it.
        assert!(
            bytes.windows(4).any(|w| w == b"\x03bot") || bytes.windows(3).any(|w| w == b"bot"),
            "fixture must actually contain the `bot` key"
        );
        assert!(
            bytes.contains(&0xC0),
            "fixture must send bot as an explicit msgpack nil (0xC0)"
        );

        let decoded = match deserialize_payload(MessageType::ProfileUpdate, &bytes).unwrap() {
            crate::messages::types::DeserializedPayload::ProfileUpdate(p) => p,
            other => panic!("wrong variant: {other:?}"),
        };
        assert!(
            decoded.bot.is_none(),
            "an explicit null bot must mean UNCHANGED — anything else wipes command lists"
        );
    }

    #[test]
    fn decodes_a_positional_array_descriptor_from_sdk_rust() {
        // sdk-rust's `build_envelope` uses `rmp_serde::to_vec` — the POSITIONAL
        // array encoding — while sdk-js sends msgpack MAPS. The node must decode
        // both, and the array form makes FIELD ORDER load-bearing: a mismatch
        // silently lands a bio in the avatar CID.
        //
        // Pins the array shapes sdk-rust actually emits, so a reorder or an
        // added field on either side fails here rather than corrupting profiles.
        // A 2-element BotCommand (older sdk-rust, which skipped a None
        // args_hint) must still decode via the trailing `#[serde(default)]`.
        use rmp_serde::to_vec as to_vec_positional;

        #[derive(serde::Serialize)]
        struct CmdThree<'a>(&'a str, &'a str, Option<&'a str>);
        #[derive(serde::Serialize)]
        struct CmdTwo<'a>(&'a str, &'a str);
        #[derive(serde::Serialize)]
        struct Desc<'a, C: serde::Serialize>(bool, Option<&'a str>, Option<Vec<C>>);
        #[derive(serde::Serialize)]
        struct Profile<'a, C: serde::Serialize>(
            Option<&'a str>,
            Option<&'a str>,
            Option<&'a str>,
            Option<Desc<'a, C>>,
        );

        // Current sdk-rust: 3-slot command, args_hint always present.
        let bytes = to_vec_positional(&Profile(
            Some("Chart Bot"),
            None,
            None,
            Some(Desc(true, Some("CoinTrendz"), Some(vec![CmdThree("c", "Chart", None)]))),
        ))
        .unwrap();
        let decoded = match deserialize_payload(MessageType::ProfileUpdate, &bytes).unwrap() {
            crate::messages::types::DeserializedPayload::ProfileUpdate(p) => p,
            other => panic!("wrong variant: {other:?}"),
        };
        assert_eq!(decoded.display_name.as_deref(), Some("Chart Bot"));
        let bot = decoded.bot.expect("descriptor must decode");
        assert!(bot.is_bot);
        assert_eq!(bot.handle.as_deref(), Some("CoinTrendz"));
        let cmds = bot.commands.expect("commands must decode");
        assert_eq!(cmds[0].name, "c");
        assert_eq!(cmds[0].description, "Chart");
        assert_eq!(cmds[0].args_hint, None);

        // Older sdk-rust: 2-slot command (args_hint skipped) must still decode.
        let bytes = to_vec_positional(&Profile(
            None,
            None,
            None,
            Some(Desc(true, None, Some(vec![CmdTwo("c", "Chart")]))),
        ))
        .unwrap();
        let decoded = match deserialize_payload(MessageType::ProfileUpdate, &bytes).unwrap() {
            crate::messages::types::DeserializedPayload::ProfileUpdate(p) => p,
            other => panic!("wrong variant: {other:?}"),
        };
        let cmds = decoded.bot.unwrap().commands.unwrap();
        assert_eq!(cmds[0].args_hint, None, "a skipped trailing field must default");
    }

    #[test]
    fn oversized_descriptor_is_rejected_through_validate_profile_update() {
        let p = ProfileUpdatePayload {
            display_name: None,
            avatar_cid: None,
            bio: None,
            bot: Some(descriptor(vec![cmd("c", "d"); MAX_BOT_COMMANDS + 1])),
        };
        assert!(validate_profile_update(&p).is_err());
    }
}

// --- Message buttons (spec 01 §3.3, l2-node 0.131+) ---

#[cfg(test)]
mod message_button_tests {
    use super::*;
    use crate::messages::types::{deserialize_payload, DeserializedPayload, MessageType};
    use serde::Serialize;

    fn button(label: &str, command: &str) -> MessageButton {
        MessageButton {
            label: label.into(),
            command: command.into(),
        }
    }

    fn row(buttons: Vec<MessageButton>) -> ButtonRow {
        ButtonRow { buttons }
    }

    fn plaintext_chat() -> ChatMessagePayload {
        ChatMessagePayload {
            channel_id: 1,
            content: "price card".into(),
            content_rating: ContentRating::General,
            reply_to: None,
            mentions: vec!["klv1bot".into()],
            attachments: vec![],
            enc_content: None,
            enc_nonce: None,
            key_epoch: None,
            buttons: vec![],
            via_button: false,
        }
    }

    fn chat_edit(target: [u8; 32]) -> EditPayload {
        EditPayload {
            target_id: target,
            channel_id: Some(1),
            content: "price card".into(),
            edited_at: 1,
            title: None,
            tags: None,
            attachments: None,
            buttons: None,
            enc_content: None,
            enc_nonce: None,
            key_epoch: None,
        }
    }

    // --- validate_chat_message: buttons accepted on both encryption paths ---

    #[test]
    fn accepts_a_well_formed_button_row() {
        let mut p = plaintext_chat();
        p.buttons = vec![row(vec![button("15m", "/c BTC 15m"), button("1h", "/c BTC 1h")])];
        assert!(validate_chat_message(&p).is_ok());
    }

    #[test]
    fn accepts_absent_and_empty_buttons() {
        let mut p = plaintext_chat();
        p.buttons = vec![];
        assert!(validate_chat_message(&p).is_ok());
    }

    #[test]
    fn accepts_buttons_on_an_encrypted_message() {
        // buttons stays PLAINTEXT even when content is ciphertext (spec §3.3,
        // §8 Metadata row) — same treatment as mentions/attachments.
        let mut p = plaintext_chat();
        p.content = String::new();
        p.enc_content = Some(vec![0xAB; 64]);
        p.enc_nonce = Some([0u8; 24]);
        p.key_epoch = Some(1);
        p.buttons = vec![row(vec![button("Buy", "/buy KLV")])];
        assert!(validate_chat_message(&p).is_ok());
    }

    #[test]
    fn rejects_empty_row() {
        let mut p = plaintext_chat();
        p.buttons = vec![row(vec![])];
        assert!(validate_chat_message(&p).is_err());
    }

    #[test]
    fn rejects_too_many_rows() {
        let mut p = plaintext_chat();
        p.buttons = vec![row(vec![button("x", "/x")]); MAX_BUTTON_ROWS + 1];
        assert!(validate_chat_message(&p).is_err());
    }

    #[test]
    fn accepts_exactly_max_rows() {
        let mut p = plaintext_chat();
        p.buttons = vec![row(vec![button("x", "/x")]); MAX_BUTTON_ROWS];
        assert!(validate_chat_message(&p).is_ok());
    }

    #[test]
    fn rejects_too_many_buttons_in_a_row() {
        let mut p = plaintext_chat();
        p.buttons = vec![row(vec![
            button("x", "/x");
            MAX_BUTTONS_PER_ROW + 1
        ])];
        assert!(validate_chat_message(&p).is_err());
    }

    #[test]
    fn accepts_exactly_max_buttons_per_row() {
        let mut p = plaintext_chat();
        p.buttons = vec![row(vec![button("x", "/x"); MAX_BUTTONS_PER_ROW])];
        assert!(validate_chat_message(&p).is_ok());
    }

    #[test]
    fn rejects_more_than_max_buttons_total_even_within_row_and_per_row_caps() {
        // MAX_BUTTONS_TOTAL is the binding constraint, independent of
        // row/column distribution: MAX_BUTTON_ROWS * MAX_BUTTONS_PER_ROW
        // (10 * 8 = 80) exceeds MAX_BUTTONS_TOTAL (40), so a message using
        // the maximum of BOTH individual caps must still be rejected on the
        // combined total — neither cap alone catches this.
        assert!(
            MAX_BUTTON_ROWS * MAX_BUTTONS_PER_ROW > MAX_BUTTONS_TOTAL,
            "test assumption: row cap * per-row cap must exceed the total cap"
        );
        let mut p = plaintext_chat();
        p.buttons = vec![row(vec![button("x", "/x"); MAX_BUTTONS_PER_ROW]); MAX_BUTTON_ROWS];
        assert!(validate_chat_message(&p).is_err());
    }

    #[test]
    fn rejects_oversize_label() {
        let mut p = plaintext_chat();
        p.buttons = vec![row(vec![button(&"x".repeat(MAX_BUTTON_LABEL + 1), "/x")])];
        assert!(validate_chat_message(&p).is_err());
    }

    #[test]
    fn accepts_exactly_max_label_bytes() {
        let mut p = plaintext_chat();
        p.buttons = vec![row(vec![button(&"x".repeat(MAX_BUTTON_LABEL), "/x")])];
        assert!(validate_chat_message(&p).is_ok());
    }

    #[test]
    fn rejects_empty_label() {
        let mut p = plaintext_chat();
        p.buttons = vec![row(vec![button("", "/x")])];
        assert!(validate_chat_message(&p).is_err());
    }

    #[test]
    fn rejects_oversize_command() {
        let mut p = plaintext_chat();
        p.buttons = vec![row(vec![button("x", &"/".repeat(MAX_BUTTON_COMMAND + 1))])];
        assert!(validate_chat_message(&p).is_err());
    }

    #[test]
    fn accepts_exactly_max_command_bytes() {
        let mut p = plaintext_chat();
        // one leading '/' + filler to hit the cap exactly
        let cmd = format!("/{}", "x".repeat(MAX_BUTTON_COMMAND - 1));
        assert_eq!(cmd.len(), MAX_BUTTON_COMMAND);
        p.buttons = vec![row(vec![button("x", &cmd)])];
        assert!(validate_chat_message(&p).is_ok());
    }

    #[test]
    fn rejects_empty_command() {
        let mut p = plaintext_chat();
        p.buttons = vec![row(vec![button("x", "")])];
        assert!(validate_chat_message(&p).is_err());
    }

    #[test]
    fn rejects_control_and_bidi_codepoints_in_label_and_command() {
        let mut p = plaintext_chat();
        p.buttons = vec![row(vec![button("15m\u{202E}", "/c BTC 15m")])];
        assert!(validate_chat_message(&p).is_err());

        let mut p = plaintext_chat();
        p.buttons = vec![row(vec![button("15m", "/c\u{200B}BTC")])];
        assert!(validate_chat_message(&p).is_err());
    }

    #[test]
    fn accepts_full_unicode_label_and_command() {
        // Full Unicode MUST be accepted (never narrowed to ASCII) — a
        // Chinese or Japanese bot author's button labels render correctly.
        let mut p = plaintext_chat();
        p.buttons = vec![row(vec![button("查看图表", "/图表 BTC")])];
        assert!(validate_chat_message(&p).is_ok());
    }

    #[test]
    fn accepts_the_true_worst_case_at_every_cap_simultaneously() {
        // Max total buttons, each at max label+command length, packed within
        // the row/per-row caps: this IS the legitimate worst case (~11.2 KB
        // of label+command text) and must be accepted, not silently
        // rejected by some other hidden constraint layered on top of the
        // four enforced caps (row count, per-row count, total count,
        // per-field length) — there is deliberately no separate byte-sum
        // ceiling, since MAX_BUTTONS_TOTAL * (MAX_BUTTON_LABEL +
        // MAX_BUTTON_COMMAND) already IS that bound.
        let per_row = MAX_BUTTONS_PER_ROW;
        let rows = MAX_BUTTON_ROWS.min(MAX_BUTTONS_TOTAL / per_row);
        assert_eq!(rows * per_row, MAX_BUTTONS_TOTAL, "test assumption: caps divide evenly");
        let big_label = "x".repeat(MAX_BUTTON_LABEL);
        let big_cmd = format!("/{}", "y".repeat(MAX_BUTTON_COMMAND - 1));
        let mut p = plaintext_chat();
        p.buttons = vec![row(vec![button(&big_label, &big_cmd); per_row]); rows];
        assert!(validate_chat_message(&p).is_ok());
    }

    // --- validate_chat_edit: the button lifecycle mechanism (spec §3.7) ---

    #[test]
    fn chat_edit_accepts_none_buttons_as_unchanged() {
        let p = chat_edit([1u8; 32]);
        assert!(p.buttons.is_none());
        assert!(validate_chat_edit(&p).is_ok());
    }

    #[test]
    fn chat_edit_accepts_empty_vec_as_explicit_clear() {
        let mut p = chat_edit([1u8; 32]);
        p.buttons = Some(vec![]);
        assert!(validate_chat_edit(&p).is_ok());
    }

    #[test]
    fn chat_edit_accepts_a_replacement_row() {
        let mut p = chat_edit([1u8; 32]);
        p.buttons = Some(vec![row(vec![button("4h", "/c BTC 4h")])]);
        assert!(validate_chat_edit(&p).is_ok());
    }

    #[test]
    fn chat_edit_rejects_an_oversize_replacement() {
        let mut p = chat_edit([1u8; 32]);
        p.buttons = Some(vec![row(vec![button("x", "/x")]); MAX_BUTTON_ROWS + 1]);
        assert!(validate_chat_edit(&p).is_err());
    }

    // --- DM/news edits: buttons is chat-only (spec §3.7 override table) ---

    #[test]
    fn dm_edit_rejects_explicit_buttons() {
        let mut p = EditPayload {
            target_id: [1u8; 32],
            channel_id: None,
            content: String::new(),
            edited_at: 1,
            title: None,
            tags: None,
            attachments: None,
            buttons: Some(vec![row(vec![button("x", "/x")])]),
            enc_content: Some(vec![0xAB; 16]),
            enc_nonce: Some([0u8; 24]),
            key_epoch: Some(1),
        };
        assert!(validate_dm_edit(&p).is_err());
        p.buttons = None;
        assert!(validate_dm_edit(&p).is_ok());
    }

    #[test]
    fn news_edit_rejects_explicit_buttons() {
        let mut p = EditPayload {
            target_id: [1u8; 32],
            channel_id: None,
            content: "updated".into(),
            edited_at: 1,
            title: None,
            tags: None,
            attachments: None,
            buttons: Some(vec![row(vec![button("x", "/x")])]),
            enc_content: None,
            enc_nonce: None,
            key_epoch: None,
        };
        assert!(validate_news_edit(&p).is_err());
        p.buttons = None;
        assert!(validate_news_edit(&p).is_ok());
    }

    // --- Wire round-trip: via_button and buttons survive deserialize_payload ---

    #[test]
    fn via_button_and_buttons_round_trip_through_deserialize_payload() {
        let mut p = plaintext_chat();
        p.via_button = true;
        p.buttons = vec![row(vec![button("1h", "/c BTC 1h")])];
        let bytes = rmp_serde::to_vec_named(&p).unwrap();
        let decoded = match deserialize_payload(MessageType::ChatMessage, &bytes).unwrap() {
            DeserializedPayload::ChatMessage(p) => p,
            other => panic!("wrong variant: {other:?}"),
        };
        assert!(decoded.via_button);
        assert_eq!(decoded.buttons.len(), 1);
        assert_eq!(decoded.buttons[0].buttons[0].command, "/c BTC 1h");
    }

    #[test]
    fn old_client_payload_without_buttons_fields_still_decodes() {
        // Pre-0.131 clients never sent `buttons`/`via_button` — the trailing
        // #[serde(default)] fields must default cleanly, not fail to decode.
        #[derive(Serialize)]
        struct OldChatMessagePayload {
            channel_id: u64,
            content: String,
            content_rating: ContentRating,
            reply_to: Option<[u8; 32]>,
            mentions: Vec<String>,
            attachments: Vec<Attachment>,
            enc_content: Option<Vec<u8>>,
            enc_nonce: Option<[u8; 24]>,
            key_epoch: Option<u64>,
        }
        let old = OldChatMessagePayload {
            channel_id: 1,
            content: "hi".into(),
            content_rating: ContentRating::General,
            reply_to: None,
            mentions: vec![],
            attachments: vec![],
            enc_content: None,
            enc_nonce: None,
            key_epoch: None,
        };
        let bytes = rmp_serde::to_vec_named(&old).unwrap();
        let decoded = match deserialize_payload(MessageType::ChatMessage, &bytes).unwrap() {
            DeserializedPayload::ChatMessage(p) => p,
            other => panic!("wrong variant: {other:?}"),
        };
        assert!(decoded.buttons.is_empty());
        assert!(!decoded.via_button);
    }

    // --- Pre-deserialization payload-size bound (mirrors ProfileUpdate) ---

    #[test]
    fn oversize_raw_chat_message_payload_is_rejected_before_deserialization() {
        let oversized = vec![0u8; MAX_CHAT_PAYLOAD_BYTES + 1];
        let err = deserialize_payload(MessageType::ChatMessage, &oversized)
            .expect_err("oversized raw payload must be rejected");
        assert!(format!("{err}").contains("too large"));
    }

    #[test]
    fn oversize_raw_chat_edit_payload_is_rejected_before_deserialization() {
        let oversized = vec![0u8; MAX_CHAT_PAYLOAD_BYTES + 1];
        let err = deserialize_payload(MessageType::ChatEdit, &oversized)
            .expect_err("oversized raw payload must be rejected");
        assert!(format!("{err}").contains("too large"));
    }

    /// The largest news payloads the per-field checks allow, with file names of
    /// 255 three-byte characters.
    fn largest_attachments() -> Vec<serde_json::Value> {
        vec![
            serde_json::json!({
                "cid": "b".repeat(64), "mime_type": "m".repeat(80), "size_bytes": u64::MAX,
                "filename": "\u{6587}".repeat(255), "thumbnail_cid": "b".repeat(64),
            });
            MAX_ATTACHMENTS
        ]
    }

    fn largest_news_payloads() -> [(MessageType, serde_json::Value); 3] {
        let attachments = largest_attachments();
        let (title, tags) = ("t".repeat(MAX_NEWS_TITLE), vec!["g".repeat(MAX_TAG_LENGTH); MAX_NEWS_TAGS]);
        let content = "c".repeat(MAX_NEWS_CONTENT);
        [
            (
                MessageType::NewsPost,
                serde_json::json!({
                    "title": title, "content": content, "content_rating": "Explicit", "tags": tags,
                    "attachments": attachments, "visibility": "Followers",
                }),
            ),
            (
                MessageType::NewsEdit,
                serde_json::json!({
                    "target_id": vec![255u8; 32], "channel_id": null, "content": content, "edited_at": u64::MAX,
                    "title": title, "tags": tags, "attachments": attachments,
                }),
            ),
            (
                MessageType::NewsComment,
                serde_json::json!({
                    "post_id": vec![255u8; 32], "content": "c".repeat(MAX_CHAT_CONTENT), "reply_to": vec![255u8; 32],
                    "mentions": vec!["k".repeat(MAX_KLEVER_ADDRESS_LEN); MAX_MENTIONS], "attachments": attachments,
                }),
            ),
        ]
    }

    #[test]
    fn the_largest_news_payloads_are_accepted() {
        for (msg_type, payload) in largest_news_payloads() {
            let bytes = rmp_serde::to_vec_named(&payload).unwrap();
            let result = match deserialize_payload(msg_type, &bytes) {
                Ok(DeserializedPayload::NewsPost(p)) => validate_news_post(&p),
                Ok(DeserializedPayload::Edit(p)) => validate_news_edit(&p),
                Ok(DeserializedPayload::NewsComment(p)) => validate_news_comment(&p),
                other => panic!("{msg_type:?}, {} bytes: {:?}", bytes.len(), other.map(|_| ())),
            };
            assert!(result.is_ok(), "{msg_type:?}: {result:?}");
            let size = validate_size(msg_type, bytes.len(), 2 * bytes.len() + 300);
            assert!(size.is_ok(), "{size:?}");
        }
    }

    /// The table of protocol spec §3.1.1, in numbers.
    #[test]
    fn the_limits_are_those_of_the_spec() {
        for msg_type in (0..=u8::MAX).filter_map(MessageType::from_u8) {
            let expected = match msg_type {
                MessageType::NewsPost | MessageType::NewsEdit => 98_304,
                MessageType::ProfileUpdate => 16_384,
                MessageType::DeviceDelegation => 4_096,
                MessageType::DeviceEncBinding | MessageType::DeviceEncRevoke => 16_384,
                MessageType::SettingsSync => 2_162_688,
                MessageType::KeyVaultSync => 4_259_840,
                MessageType::KeyVaultSyncV2 => 4_390_912,
                MessageType::PrivateChannelKeyDistribution => 364_536,
                MessageType::NodeAnnouncement => 262_144,
                _ => 65_536,
            };
            assert_eq!(max_payload_bytes(msg_type), expected, "{msg_type:?}");
        }
        assert_eq!(MAX_ENVELOPE_OVERHEAD, 4_096);
    }

    #[test]
    fn named_payloads_are_recognised_by_their_first_byte() {
        use std::collections::BTreeMap;
        // fixmap, map16, map32
        for n in [0u32, 1, 15, 16, 70_000] {
            let map: BTreeMap<u32, u8> = (0..n).map(|i| (i, 0)).collect();
            assert!(is_named_payload(&rmp_serde::to_vec(&map).unwrap()), "{n} fields");
        }
        for n in [0usize, 1, 15, 16, 70_000] {
            assert!(!is_named_payload(&rmp_serde::to_vec(&vec![0u8; n]).unwrap()), "{n} entries");
        }
        assert!(!is_named_payload(&[]));
        assert!(!is_named_payload(&rmp_serde::to_vec(&"text").unwrap()));
    }

    #[test]
    fn payloads_of_every_type_are_limited_to_the_byte() {
        for msg_type in (0..=u8::MAX).filter_map(MessageType::from_u8) {
            let max = max_payload_bytes(msg_type);
            assert!(validate_size(msg_type, max, 2 * max + MAX_ENVELOPE_OVERHEAD).is_ok());
            assert!(validate_size(msg_type, max, 2 * max + MAX_ENVELOPE_OVERHEAD + 1).is_err());
            assert!(validate_size(msg_type, max + 1, max + 200).is_err());
        }
    }

    /// The largest vaults and key distributions, with binary fields as arrays.
    #[test]
    fn the_largest_binary_payloads_are_accepted() {
        let bytes = |n: usize| serde_json::json!(vec![255u8; n]);
        let attachments = largest_attachments();
        let button = serde_json::json!({ "label": "l".repeat(MAX_BUTTON_LABEL), "command": "c".repeat(MAX_BUTTON_COMMAND) });
        let row = serde_json::json!({ "buttons": vec![button; MAX_BUTTONS_TOTAL / MAX_BUTTON_ROWS] });
        let buttons = vec![row; MAX_BUTTON_ROWS];
        let member_keys: serde_json::Map<String, serde_json::Value> = (0..MAX_KEY_DISTRIBUTION_MEMBERS)
            .map(|i| (format!("klv1{i:0>58}"), bytes(MAX_ENCRYPTED_KEY_SIZE)))
            .collect();
        for (msg_type, payload) in [
            (
                MessageType::SettingsSync,
                serde_json::json!({
                    "encrypted_settings": bytes(MAX_SETTINGS_SIZE), "nonce": bytes(12), "key_epoch": u64::MAX,
                    "updated_at": u64::MAX,
                }),
            ),
            (
                MessageType::KeyVaultSync,
                serde_json::json!({
                    "encrypted_vault": bytes(MAX_KEY_VAULT_SIZE), "nonce": bytes(24), "format_version": 1,
                    "updated_at": u64::MAX,
                }),
            ),
            (
                MessageType::KeyVaultSyncV2,
                serde_json::json!({
                    "header": bytes(MAX_KEY_VAULT_V2_HEADER), "encrypted_vault": bytes(MAX_KEY_VAULT_V2_SIZE),
                    "nonce": bytes(24), "format_version": 2, "updated_at": u64::MAX,
                }),
            ),
            (
                MessageType::PrivateChannelKeyDistribution,
                serde_json::json!({ "channel_id": u64::MAX, "epoch": u64::MAX, "member_keys": member_keys }),
            ),
            (
                MessageType::DirectMessage,
                serde_json::json!({
                    "recipient": "k".repeat(MAX_KLEVER_ADDRESS_LEN), "conversation_id": bytes(32),
                    "content": bytes(MAX_DM_CONTENT), "nonce": bytes(24), "key_epoch": u64::MAX,
                    "reply_to": bytes(32), "attachments": attachments,
                }),
            ),
            (
                MessageType::ChatMessage,
                serde_json::json!({
                    "channel_id": u64::MAX, "content": "", "content_rating": "Explicit", "reply_to": bytes(32),
                    "mentions": vec!["k".repeat(MAX_KLEVER_ADDRESS_LEN); MAX_MENTIONS], "attachments": attachments,
                    "enc_content": bytes(MAX_CHAT_CIPHERTEXT), "enc_nonce": bytes(24), "key_epoch": u64::MAX,
                    "buttons": buttons, "via_button": true,
                }),
            ),
            (
                MessageType::ChannelJoin,
                serde_json::json!({ "channel_id": u64::MAX, "invite": bytes(MAX_JOIN_INVITE_BYTES) }),
            ),
            (
                MessageType::DeviceEncBinding,
                serde_json::json!({
                    "device_id": "f".repeat(64), "enc_pub": "f".repeat(64), "kem_alg": 1, "kem_pub": "f".repeat(2432),
                }),
            ),
            (
                MessageType::DeviceDelegation,
                serde_json::json!({
                    "device_pub_key": "f".repeat(64), "expires_at": u64::MAX, "device_signature": "f".repeat(128),
                    "permissions": {
                        "can_send_messages": true, "can_create_channels": true, "can_update_profile": true,
                    },
                }),
            ),
        ] {
            let raw = rmp_serde::to_vec_named(&payload).unwrap();
            assert!(deserialize_payload(msg_type, &raw).is_ok(), "{msg_type:?}");
            let size = validate_size(msg_type, raw.len(), 2 * raw.len() + 300);
            assert!(size.is_ok(), "{size:?}");
            // Nobody can pad somebody's join out of the membership proofs.
            if msg_type == MessageType::ChannelJoin {
                assert!(2 * raw.len() + MAX_ENVELOPE_OVERHEAD <= crate::api::member_proofs::MAX_EVIDENCE_BYTES);
            }
        }
    }

    /// Fields the node does not know pass the decoder and all per-field checks.
    #[test]
    fn news_payloads_padded_with_an_unknown_field_are_rejected() {
        for (msg_type, mut payload) in largest_news_payloads() {
            payload["x"] = "x".repeat(max_payload_bytes(msg_type)).into();
            let bytes = rmp_serde::to_vec_named(&payload).unwrap();
            assert!(deserialize_payload(msg_type, &bytes).is_ok());
            assert!(validate_size(msg_type, bytes.len(), bytes.len() + 300).is_err(), "{msg_type:?}");
        }
    }
}

// --- validate_channel_create: Private channel_id floor (round-4 security
// audit) ---

#[cfg(test)]
mod channel_create_private_id_floor_tests {
    use super::*;

    const AUTHOR: &str = "klv1author";

    fn base_payload(channel_id: u64, channel_type: ChannelType) -> ChannelCreatePayload {
        ChannelCreatePayload {
            channel_id,
            slug: "test-channel".to_string(),
            channel_type,
            display_name: None,
            description: None,
            content_rating: Default::default(),
            moderation: ModerationPolicy { admins: vec![], rules: None },
            encryption_enabled: None,
            history_visibility: None,
            id_derivation_ts: None,
        }
    }

    #[test]
    fn private_channel_id_at_or_below_floor_is_rejected() {
        let p = base_payload(1 << 32, ChannelType::Private);
        assert!(validate_channel_create(AUTHOR, &p).is_err());
        let p = base_payload(4245, ChannelType::Private);
        assert!(validate_channel_create(AUTHOR, &p).is_err());
    }

    #[test]
    fn private_channel_id_above_floor_is_accepted() {
        let p = base_payload((1 << 32) + 1, ChannelType::Private);
        assert!(validate_channel_create(AUTHOR, &p).is_ok());
    }

    #[test]
    fn public_and_readpublic_low_ids_are_unaffected_by_the_private_floor() {
        // The floor exists specifically because the SC's own sequential
        // id space is small — a real Public/ReadPublic channel_id being
        // low is the EXPECTED case, not a signal to reject.
        let p = base_payload(1, ChannelType::Public);
        assert!(validate_channel_create(AUTHOR, &p).is_ok());
        let p = base_payload(2, ChannelType::ReadPublic);
        assert!(validate_channel_create(AUTHOR, &p).is_ok());
    }
}

// --- channel_id identity-binding derivation (security fix, 2026-10-06,
// closing the federate_channel first-sight-trust residual) ---

#[cfg(test)]
mod channel_create_private_id_derivation_tests {
    use super::*;

    const AUTHOR: &str = "klv1author";
    const SLUG: &str = "test-channel";
    const TS: u64 = 1_700_000_000_000;

    /// Fixed vector, independently pinned on BOTH sides (sdk-js's
    /// `channelId.test.ts` has the identical hardcoded expectation). If
    /// this ever fails, the two implementations have drifted — DO NOT
    /// "fix" by just updating one side's expected value without first
    /// understanding why they disagree; a silent drift here means Phase
    /// 3 enforcement bricks private-channel creation network-wide.
    #[test]
    fn matches_the_sdk_js_kat_cross_impl_lock() {
        let address = "klv1testvector0000000000000000000000000000000000000000000000";
        let slug = "cross-impl-lock";
        let ts = 1_700_000_000_000u64;
        assert!(
            verify_private_channel_id_derivation(address, slug, ts, 1_746_962_510_838_664).is_ok(),
            "must match sdk-js's independently-computed expectation for the same inputs"
        );
    }

    /// Compute a genuinely-valid channel_id for (AUTHOR, SLUG, TS), the
    /// same way a compliant client would, so tests don't hardcode a
    /// value that silently drifts from the real formula.
    fn valid_id(author: &str, slug: &str, ts: u64) -> u64 {
        const JS_SAFE_INTEGER_MODULUS: u64 = (1u64 << 53) - 1;
        let preimage = format!("{author}{slug}{ts}");
        let hash = crate::crypto::keccak256(preimage.as_bytes());
        let raw = u64::from_be_bytes([
            hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
        ]);
        raw % JS_SAFE_INTEGER_MODULUS
    }

    #[test]
    fn valid_derivation_is_accepted() {
        let id = valid_id(AUTHOR, SLUG, TS);
        assert!(verify_private_channel_id_derivation(AUTHOR, SLUG, TS, id).is_ok());
    }

    #[test]
    fn wrong_address_is_rejected() {
        let id = valid_id(AUTHOR, SLUG, TS);
        assert!(verify_private_channel_id_derivation("klv1someoneelse", SLUG, TS, id).is_err());
    }

    #[test]
    fn wrong_slug_is_rejected() {
        let id = valid_id(AUTHOR, SLUG, TS);
        assert!(verify_private_channel_id_derivation(AUTHOR, "different-slug", TS, id).is_err());
    }

    #[test]
    fn wrong_timestamp_is_rejected() {
        let id = valid_id(AUTHOR, SLUG, TS);
        assert!(verify_private_channel_id_derivation(AUTHOR, SLUG, TS + 1, id).is_err());
    }

    #[test]
    fn off_by_one_channel_id_is_rejected() {
        let id = valid_id(AUTHOR, SLUG, TS);
        assert!(verify_private_channel_id_derivation(AUTHOR, SLUG, TS, id + 1).is_err());
    }

    #[test]
    fn modulus_is_applied_not_a_naive_truncation() {
        // Pick a (slug, ts) pair whose raw 8-byte hash value is known to
        // exceed 2^53-1, so a correct implementation MUST apply the `%`
        // (a naive truncation would produce a different, wrong value and
        // this test would fail against the real function).
        let mut ts = TS;
        let raw = loop {
            let preimage = format!("{AUTHOR}{SLUG}{ts}");
            let hash = crate::crypto::keccak256(preimage.as_bytes());
            let raw = u64::from_be_bytes([
                hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
            ]);
            if raw > (1u64 << 53) - 1 {
                break raw;
            }
            ts += 1;
        };
        let expected = raw % ((1u64 << 53) - 1);
        assert!(verify_private_channel_id_derivation(AUTHOR, SLUG, ts, expected).is_ok());
        assert!(
            verify_private_channel_id_derivation(AUTHOR, SLUG, ts, raw).is_err(),
            "the raw pre-modulus value must NOT verify — proves the function applies % and isn't \
             accidentally matching on the untruncated hash"
        );
    }

    #[test]
    fn validate_channel_create_checks_derivation_only_when_present() {
        let mut p = ChannelCreatePayload {
            channel_id: valid_id(AUTHOR, SLUG, TS),
            slug: SLUG.to_string(),
            channel_type: ChannelType::Private,
            display_name: None,
            description: None,
            content_rating: Default::default(),
            moderation: ModerationPolicy { admins: vec![], rules: None },
            encryption_enabled: None,
            history_visibility: None,
            id_derivation_ts: Some(TS),
        };
        assert!(validate_channel_create(AUTHOR, &p).is_ok(), "valid derivation must pass");

        p.id_derivation_ts = Some(TS + 1);
        assert!(
            validate_channel_create(AUTHOR, &p).is_err(),
            "mismatched derivation must fail even though the floor/format checks all pass"
        );

        p.id_derivation_ts = None;
        assert!(
            validate_channel_create(AUTHOR, &p).is_ok(),
            "absence is NOT this function's call — validate_channel_create stays permissive; \
             the absence POLICY lives in MessageRouter::require_private_id_derivation"
        );
    }

    #[test]
    fn non_private_channel_type_ignores_a_present_derivation_field() {
        // SC-assigned ids are never derived — a stray id_derivation_ts on
        // a Public/ReadPublic create must be ignored, not rejected.
        let p = ChannelCreatePayload {
            channel_id: 1,
            slug: SLUG.to_string(),
            channel_type: ChannelType::Public,
            display_name: None,
            description: None,
            content_rating: Default::default(),
            moderation: ModerationPolicy { admins: vec![], rules: None },
            encryption_enabled: None,
            history_visibility: None,
            id_derivation_ts: Some(TS), // deliberately bogus/unrelated to channel_id=1
        };
        assert!(validate_channel_create(AUTHOR, &p).is_ok());
    }
}
