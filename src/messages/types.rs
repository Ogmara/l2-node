//! All Ogmara protocol message types and payload definitions.
//!
//! Defines the 25+ MessageType enum and all payload structs per protocol spec 3.2–3.12.
//! All payloads are serialized with MessagePack (rmp-serde).

use serde::{Deserialize, Serialize};

/// Protocol message type identifiers (spec 3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum MessageType {
    // Chat (channels)
    ChatMessage = 0x01,
    ChatEdit = 0x02,
    ChatDelete = 0x03,
    ChatReaction = 0x04,

    // Direct Messages
    DirectMessage = 0x05,
    DirectMessageEdit = 0x06,
    DirectMessageDelete = 0x07,
    DirectMessageReaction = 0x08,

    // Channels
    ChannelCreate = 0x10,
    ChannelUpdate = 0x11,
    ChannelJoin = 0x12,
    ChannelLeave = 0x13,

    // Channel Administration
    ChannelAddModerator = 0x14,
    ChannelRemoveModerator = 0x15,
    ChannelKick = 0x16,
    ChannelBan = 0x17,
    ChannelUnban = 0x18,
    ChannelPinMessage = 0x19,
    ChannelUnpinMessage = 0x1A,
    ChannelInvite = 0x1B,
    ChannelDelete = 0x1C,

    // News / Posts
    NewsPost = 0x20,
    NewsEdit = 0x21,
    NewsDelete = 0x22,
    NewsComment = 0x23,

    // News Engagement
    NewsReaction = 0x24,
    NewsRepost = 0x25,

    // Profile & Identity
    ProfileUpdate = 0x30,
    DeviceDelegation = 0x31,
    DeviceRevocation = 0x32,
    SettingsSync = 0x33,
    Follow = 0x34,
    Unfollow = 0x35,
    DeviceEncBinding = 0x36,
    DeviceEncRevoke = 0x37,
    KeyVaultSync = 0x38,
    /// Key vault v2 (l2-node 0.156.0, protocol §2.5.1): random vault root key
    /// sealed in slots, so restore no longer needs a deterministic signature.
    KeyVaultSyncV2 = 0x3A,
    // 0x39 = BotDescriptor — RESERVED, deliberately NOT a variant and NOT routed.
    // A bot's identity + command list ship inside ProfileUpdate (0x30) as
    // `ProfileUpdatePayload.bot`; see spec 01 §3.11 and `BotDescriptor` below.
    // Take this number only if per-channel or per-language command scopes ever
    // outgrow the profile record. Kept as a comment rather than an unroutable
    // variant so nobody wires it by accident.

    // Moderation
    Report = 0x40,
    CounterVote = 0x41,
    ChannelMute = 0x42,
    ChannelUnmute = 0x43,

    // Account Management
    DeletionRequest = 0x50,

    // Private Channel Management
    PrivateChannelKeyDistribution = 0x60,

    // E2E key delivery (per-device, all channel types + DMs) — spec 8.1.1 / 8.2
    ChannelKeyEnvelope = 0x61,

    // Network
    NodeAnnouncement = 0xE0,
    /// Node-to-node rolling trending-hashtag digest (spec 3 §3.9, protocol
    /// §3.15). Envelope-framed, node-libp2p-key-signed, published on the
    /// `/network` topic. Handled entirely by the network layer's
    /// `hot_topics` aggregator — never enters the message router pipeline.
    HotTopicsDigest = 0xE1,
    Ping = 0xF0,
    Pong = 0xF1,
    StateRoot = 0xF2,
    SyncRequest = 0xF3,
    SyncResponse = 0xF4,
}

impl MessageType {
    /// Convert a u8 to a MessageType.
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x01 => Some(Self::ChatMessage),
            0x02 => Some(Self::ChatEdit),
            0x03 => Some(Self::ChatDelete),
            0x04 => Some(Self::ChatReaction),
            0x05 => Some(Self::DirectMessage),
            0x06 => Some(Self::DirectMessageEdit),
            0x07 => Some(Self::DirectMessageDelete),
            0x08 => Some(Self::DirectMessageReaction),
            0x10 => Some(Self::ChannelCreate),
            0x11 => Some(Self::ChannelUpdate),
            0x12 => Some(Self::ChannelJoin),
            0x13 => Some(Self::ChannelLeave),
            0x14 => Some(Self::ChannelAddModerator),
            0x15 => Some(Self::ChannelRemoveModerator),
            0x16 => Some(Self::ChannelKick),
            0x17 => Some(Self::ChannelBan),
            0x18 => Some(Self::ChannelUnban),
            0x19 => Some(Self::ChannelPinMessage),
            0x1A => Some(Self::ChannelUnpinMessage),
            0x1B => Some(Self::ChannelInvite),
            0x1C => Some(Self::ChannelDelete),
            0x20 => Some(Self::NewsPost),
            0x21 => Some(Self::NewsEdit),
            0x22 => Some(Self::NewsDelete),
            0x23 => Some(Self::NewsComment),
            0x24 => Some(Self::NewsReaction),
            0x25 => Some(Self::NewsRepost),
            0x30 => Some(Self::ProfileUpdate),
            0x31 => Some(Self::DeviceDelegation),
            0x32 => Some(Self::DeviceRevocation),
            0x33 => Some(Self::SettingsSync),
            0x34 => Some(Self::Follow),
            0x35 => Some(Self::Unfollow),
            0x36 => Some(Self::DeviceEncBinding),
            0x37 => Some(Self::DeviceEncRevoke),
            0x38 => Some(Self::KeyVaultSync),
            0x3A => Some(Self::KeyVaultSyncV2),
            0x40 => Some(Self::Report),
            0x41 => Some(Self::CounterVote),
            0x42 => Some(Self::ChannelMute),
            0x43 => Some(Self::ChannelUnmute),
            0x50 => Some(Self::DeletionRequest),
            0x60 => Some(Self::PrivateChannelKeyDistribution),
            0x61 => Some(Self::ChannelKeyEnvelope),
            0xE0 => Some(Self::NodeAnnouncement),
            0xE1 => Some(Self::HotTopicsDigest),
            0xF0 => Some(Self::Ping),
            0xF1 => Some(Self::Pong),
            0xF2 => Some(Self::StateRoot),
            0xF3 => Some(Self::SyncRequest),
            0xF4 => Some(Self::SyncResponse),
            _ => None,
        }
    }

    /// Whether this message type is a network-level message (not user content).
    pub fn is_network(&self) -> bool {
        (*self as u8) >= 0xE0
    }

    /// Whether this message type requires the sender to have any identity
    /// (either on-chain registration or a USERS record from ProfileUpdate).
    /// Basic content messages (chat, news posts, reactions, follows, etc.)
    /// are allowed for unverified users — they only need a valid signature.
    pub fn requires_registration(&self) -> bool {
        !self.is_network()
    }

    /// Whether this message type requires a *verified* (on-chain registered)
    /// identity. Advanced features like channel creation, message editing,
    /// moderation, and private channels require on-chain registration.
    /// Unverified wallets can only use basic features (chat, news, reactions).
    ///
    /// NOTE (audit 2026-06-07 W11): `DeviceEncBinding`/`DeviceEncRevoke` are
    /// deliberately NOT here. E2E device-key publishing must work for UNVERIFIED
    /// wallets (registration is optional — see the registration-economics model
    /// + E2E plan D2), so gating it on on-chain registration would break E2E for
    /// them. It is instead PoW-gated for unknown wallets via
    /// `requires_registration()` (true for all non-network types) at the
    /// proof-of-work step — PoW is enabled by default in prod. Do NOT add the
    /// DeviceEnc types here.
    pub fn requires_verified_identity(&self) -> bool {
        matches!(
            self,
            // Edits & deletes — trust feature
            Self::ChatEdit
            | Self::ChatDelete
            | Self::DirectMessageEdit
            | Self::DirectMessageDelete
            | Self::NewsEdit
            | Self::NewsDelete
            // Channel management — all require verification
            | Self::ChannelCreate
            | Self::ChannelUpdate
            | Self::ChannelAddModerator
            | Self::ChannelRemoveModerator
            | Self::ChannelKick
            | Self::ChannelBan
            | Self::ChannelUnban
            | Self::ChannelPinMessage
            | Self::ChannelUnpinMessage
            | Self::ChannelInvite
            | Self::ChannelDelete
            // Moderation — spec 07 §2.2 requires registration for reports
            | Self::Report
            | Self::CounterVote
            | Self::ChannelMute
            | Self::ChannelUnmute
            // Account management
            | Self::DeletionRequest
            // Private channels
            | Self::PrivateChannelKeyDistribution
        )
    }
}

// --- Content Rating (spec 3.3) ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ContentRating {
    General = 0x00,
    Teen = 0x01,
    Mature = 0x02,
    Explicit = 0x03,
}

impl Default for ContentRating {
    fn default() -> Self {
        Self::General
    }
}

// --- Attachment (spec 3.3) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attachment {
    /// IPFS content identifier (CIDv1, base32).
    pub cid: String,
    /// MIME type (e.g., "image/png").
    pub mime_type: String,
    /// File size in bytes.
    pub size_bytes: u64,
    /// Original filename.
    pub filename: Option<String>,
    /// Thumbnail CID for images/videos.
    pub thumbnail_cid: Option<String>,
}

// --- Message Buttons (spec 3.3, l2-node 0.131+) ---
//
// A message MAY attach up to MAX_BUTTON_ROWS rows of up to MAX_BUTTONS_PER_ROW
// buttons each (validation.rs), capped overall at MAX_BUTTONS_TOTAL regardless
// of row/column distribution. Any wallet may attach buttons, not only wallets
// whose profile declares `is_bot` — see spec §3.3, "Any wallet may attach
// buttons to its own message".

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageButton {
    /// 1..=24 UTF-8 bytes. Same control/bidi-codepoint rejection as
    /// `BotCommand::description` (spec §3.11.1); full Unicode, never ASCII-only.
    pub label: String,
    /// 1..=256 UTF-8 bytes. Sent VERBATIM as `content` when the button is
    /// pressed (spec §3.3 "Pressing a button..."). Convention, not
    /// node-enforced: SHOULD start with '/' to be `parseCommand()`-compatible
    /// — the node validates only length and charset, exactly as it does for
    /// `content` itself.
    pub command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ButtonRow {
    /// <= MAX_BUTTONS_PER_ROW.
    pub buttons: Vec<MessageButton>,
}

// --- Chat Message Payload (spec 3.3) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessagePayload {
    /// Target channel (SC-assigned sequential u64 ID).
    pub channel_id: u64,
    /// UTF-8 text content, max 4096 chars.
    pub content: String,
    /// Voluntary content rating.
    #[serde(default)]
    pub content_rating: ContentRating,
    /// msg_id of parent message (for replies).
    pub reply_to: Option<[u8; 32]>,
    /// Mentioned user addresses (for notifications).
    #[serde(default)]
    pub mentions: Vec<String>,
    /// Media references.
    #[serde(default)]
    pub attachments: Vec<Attachment>,
    // --- P2 OECK encrypted-channel carrier (trailing, serde-default → wire-compat
    // with plaintext public-channel messages). ---
    /// XChaCha20-Poly1305 ciphertext of the message body under the channel epoch
    /// key. Present iff this is an encrypted (private-channel) message — `content`
    /// is then empty. **Only the text itself is sealed** — `mentions`/`reply_to`/
    /// `content_rating`/`attachments`/`buttons`/`via_button` all stay PLAINTEXT
    /// even here (spec §3.3, §8 Metadata row; `validate_chat_message` applies the
    /// identical bounds to both branches), which is how the node keeps serving
    /// mention notifications, threading, rating filters, and unread-count
    /// button-press suppression in encrypted channels too. This comment
    /// previously (and incorrectly) said `mentions`/`reply_to`/`content_rating`
    /// ride inside the ciphertext — they never have, in spec or code.
    /// `enc_content` itself is opaque to the node.
    #[serde(default)]
    pub enc_content: Option<Vec<u8>>,
    /// P2: 24-byte AEAD nonce for `enc_content`.
    #[serde(default)]
    pub enc_nonce: Option<[u8; 24]>,
    /// P2: which `channel_key` epoch `enc_content` was sealed under (≥1).
    #[serde(default)]
    pub key_epoch: Option<u64>,
    // --- Message buttons (spec 3.3, l2-node 0.131+), trailing + serde-default
    // for wire-compat with clients that predate this field. PLAINTEXT always —
    // same treatment as `mentions`/`attachments`, even when the channel is
    // encrypted (spec §8, Metadata row). ---
    /// <= MAX_BUTTON_ROWS. `[]` / absent = no buttons.
    #[serde(default)]
    pub buttons: Vec<ButtonRow>,
    /// Client-rendering hint ONLY, never a security boundary (spec §3.3): a
    /// compliant client suppresses a `true` message from the default chat
    /// feed. The node MUST NOT special-case this field beyond storing and
    /// relaying it like any other — no provenance check against `reply_to`.
    #[serde(default)]
    pub via_button: bool,
}

// --- Direct Message Payload (spec 3.4) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectMessagePayload {
    /// The other party's Klever address.
    pub recipient: String,
    /// Deterministic: Keccak-256(sorted(sender, recipient)).
    pub conversation_id: [u8; 32],
    /// XChaCha20-Poly1305 ciphertext under the conversation key (`conv_key`).
    /// Opaque to the node — it relays bytes it cannot decrypt.
    pub content: Vec<u8>,
    /// XChaCha20-Poly1305 nonce, 24 bytes, unique per message (spec 3.4 / 8.2).
    pub nonce: [u8; 24],
    /// Which `conv_key` epoch was used (§8.2). New encrypted conversations start
    /// at epoch 1; the legacy plaintext MVP used 0.
    pub key_epoch: u64,
    /// msg_id of parent message.
    pub reply_to: Option<[u8; 32]>,
    /// Media references (P5, spec 04 §9): the node only ever sees the stripped,
    /// non-sensitive shape — same as `ChatMessagePayload::attachments`. The
    /// per-file encryption key, real mime type, and real filename all ride
    /// inside `content` (the sealed message body) instead; a P5 `encrypted`
    /// upload already replaces the filename with `None` and the mime type
    /// with `application/octet-stream` at the IPFS layer, so nothing
    /// attachment-identifying reaches the node even in plaintext form here.
    #[serde(default)]
    pub attachments: Vec<Attachment>,
}

// --- News Post Payload (spec 3.5) ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Visibility {
    Public = 0x00,
    Followers = 0x01,
}

impl Default for Visibility {
    fn default() -> Self {
        Self::Public
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewsPostPayload {
    /// Post title, max 256 chars.
    pub title: String,
    /// Markdown content, max 65536 chars.
    pub content: String,
    /// Content rating.
    #[serde(default)]
    pub content_rating: ContentRating,
    /// Topic tags, max 10.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Media references.
    #[serde(default)]
    pub attachments: Vec<Attachment>,
    /// Public or followers-only.
    #[serde(default)]
    pub visibility: Visibility,
}

// --- Channel Payloads (spec 3.6) ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ChannelType {
    /// Anyone can read and write.
    Public = 0x00,
    /// Anyone can read, members can write.
    ReadPublic = 0x01,
    /// Invite-only, encrypted (L2 only, not on SC).
    Private = 0x02,
}

/// Namespace split point for `channel_id`: `validate_channel_create`
/// enforces `channel_id > PRIVATE_CHANNEL_ID_FLOOR` for `Private` and
/// `channel_id < PRIVATE_CHANNEL_ID_FLOOR` for every other type
/// (`validation.rs`), so for any ID that actually passed validation this
/// is an exact, storage-free test for "is this a private channel" — used
/// by every "don't leak private channel ids" filter (REST `network_nodes`,
/// gossip `publish_node_announcement`) instead of each duplicating the
/// constant. NOT exact for a legacy row written before this floor
/// existed (`chain::scanner`'s pre-floor-collision handling) — those can
/// still read as "public" here despite being `Private`-typed in storage.
pub const PRIVATE_CHANNEL_ID_FLOOR: u64 = 1 << 32;

/// See `PRIVATE_CHANNEL_ID_FLOOR`'s doc comment for the exactness caveat.
pub fn is_public_channel_id(channel_id: u64) -> bool {
    channel_id <= PRIVATE_CHANNEL_ID_FLOOR
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModerationPolicy {
    /// Addresses with mod powers.
    pub admins: Vec<String>,
    /// Human-readable rules, max 1024 chars.
    pub rules: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelCreatePayload {
    /// SC-assigned sequential ID (from channelCreated event).
    pub channel_id: u64,
    /// Unique slug (matches SC), max 64 chars.
    pub slug: String,
    /// Channel type.
    pub channel_type: ChannelType,
    /// Human-readable name, max 64 chars (L2 only).
    pub display_name: Option<String>,
    /// Max 256 chars (L2 only).
    pub description: Option<String>,
    /// Default content rating for messages.
    #[serde(default)]
    pub content_rating: ContentRating,
    /// Moderation policy.
    pub moderation: ModerationPolicy,
    /// P4 OECK: whether message content is E2E-encrypted in this channel (§8.1).
    /// `None` = client omitted it (legacy client) → the node defaults it: Private
    /// channels are always encrypted; new Public/ReadPublic channels from updated
    /// clients send `Some(true)` (encryption is forced on, no user toggle). Legacy
    /// public channels (field absent) stay plaintext (v1) — dual-read on clients.
    /// Immutable once set (you cannot retroactively un-encrypt a channel).
    #[serde(default)]
    pub encryption_enabled: Option<bool>,
    /// P4 D3 history visibility: `0` = ForwardOnly (joiner gets only the current
    /// epoch key), `1` = FullHistory (joiner gets all retained epoch keys). `None`
    /// defaults by type: Private → ForwardOnly, Public/ReadPublic → FullHistory.
    #[serde(default)]
    pub history_visibility: Option<u8>,
    /// Millisecond timestamp used as the THIRD input of the private-channel
    /// `channel_id` derivation: `Keccak-256(wallet_address + slug +
    /// id_derivation_ts) % (2^53-1)` (`docs/specs/05-clients.md`
    /// §private-channel-creation). Deliberately distinct from
    /// `Envelope.timestamp` — the two are captured at different points
    /// client-side (this one BEFORE signing begins, so it can feed the hash;
    /// `Envelope.timestamp` is set later inside `buildEnvelope`, after a
    /// possibly-slow signer round trip) and must never be conflated or
    /// approximated from one another. `None` for a Public/ReadPublic
    /// channel (SC-assigned `channel_id`, nothing to verify) or for a
    /// private channel created before this field existed — see
    /// `MessageRouter::require_private_id_derivation` for how absence is
    /// handled (never silently treated as "verified").
    #[serde(default)]
    pub id_derivation_ts: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelUpdatePayload {
    /// Must be channel admin/creator or mod with can_edit_info.
    pub channel_id: u64,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub content_rating: Option<ContentRating>,
    pub moderation: Option<ModerationPolicy>,
    /// Channel avatar/logo IPFS CID.
    pub logo_cid: Option<String>,
    /// Channel banner image IPFS CID.
    pub banner_cid: Option<String>,
    /// External website URL, max 256 chars.
    pub website_url: Option<String>,
    /// Channel topic tags, max 5.
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    /// L2-mutable runtime channel type. Allows flipping a channel between
    /// `Public` and `ReadPublic` at runtime (broadcast mode toggle). Switching
    /// to or from `Private` is rejected — Private channels have a different
    /// storage and discovery model and cannot be retrofitted post-creation.
    /// See protocol spec §3.6 for the full L2-mutable channel type semantics.
    #[serde(default)]
    pub channel_type: Option<ChannelType>,
    /// Toggle between single-post and threaded posting mode. Default `None`
    /// (no change). Affects rendering and pagination only — past messages
    /// remain readable in either mode. See protocol spec §3.6.
    #[serde(default)]
    pub threads_enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelJoinPayload {
    pub channel_id: u64,
    /// Private-channel join gate (l2-node 0.140.0): the raw, signed
    /// `ChannelInvite` (0x1B) envelope bytes, exactly as the inviter
    /// signed them, proving the joiner was invited. Required for a join
    /// to a Private channel whose `ChannelJoin` timestamp is at or after
    /// `[channel_verify] private_join_proof_activation_ms` (see
    /// `MessageRouter::verify_private_join`). Ignored (but still
    /// size-capped) for public channels. Omitted from the wire when absent
    /// (`skip_serializing_if`, safe only because it is the LAST field) so a
    /// proofless join encodes exactly like the pre-0.140.0 form, and a
    /// 1-element positional array (sdk-rust) still decodes via
    /// `#[serde(default)]`. Capped at `validation::MAX_JOIN_INVITE_BYTES`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelLeavePayload {
    pub channel_id: u64,
}

// --- Channel Administration Payloads (spec 3.9) ---

/// Permissions granted to a channel moderator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModeratorPermissions {
    pub can_mute: bool,
    pub can_kick: bool,
    pub can_ban: bool,
    pub can_pin: bool,
    pub can_edit_info: bool,
    pub can_delete_msgs: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelAddModeratorPayload {
    pub channel_id: u64,
    /// User to promote.
    pub target_user: String,
    pub permissions: ModeratorPermissions,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelRemoveModeratorPayload {
    pub channel_id: u64,
    /// User to demote.
    pub target_user: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelKickPayload {
    pub channel_id: u64,
    pub target_user: String,
    /// Max 256 chars.
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelBanPayload {
    pub channel_id: u64,
    pub target_user: String,
    /// Max 256 chars.
    pub reason: Option<String>,
    /// 0 = permanent.
    pub duration_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelUnbanPayload {
    pub channel_id: u64,
    pub target_user: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelPinMessagePayload {
    pub channel_id: u64,
    pub msg_id: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelUnpinMessagePayload {
    pub channel_id: u64,
    pub msg_id: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelInvitePayload {
    pub channel_id: u64,
    /// User to invite.
    pub target_user: String,
    /// Anchor node API endpoint (mandatory for private channels, None for public/read-public).
    /// Tells the invited user's home node where this private channel is hosted.
    #[serde(default)]
    pub anchor_node: Option<String>,
    /// Private-channel join gate (l2-node 0.140.0): unix-ms expiry of this
    /// invite. Absent = `envelope.timestamp + DEFAULT_INVITE_TTL_MS` (7d).
    /// When present it must satisfy `ts < expires_at <= ts +
    /// MAX_INVITE_TTL_MS` (14d) — enforced at ingest
    /// (`validation::validate_channel_invite_expiry`) and again when the
    /// invite is presented inside a `ChannelJoin`. Covered by the invite
    /// envelope's signature (it is part of the signed payload bytes).
    /// Deliberately NOT `skip_serializing_if`: it is a MIDDLE field, and
    /// skipping it in the positional-array wire form would shift
    /// `inviter_grant` into this slot. Clients (map form) omit it.
    #[serde(default)]
    pub expires_at: Option<u64>,
    /// Private-channel join gate (l2-node 0.140.0): the raw, creator-signed
    /// `ChannelAddModerator` (0x14) envelope that names the inviter as a
    /// moderator of `channel_id`. Lets a node that has never learned the
    /// inviter's moderator status verify a moderator-issued invite.
    /// Omitted when the inviter is the channel creator. Capped at
    /// `validation::MAX_INVITER_GRANT_BYTES`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inviter_grant: Option<Vec<u8>>,
}

/// Delete a channel (creator only). Signed + gossiped so every node that
/// discovered the channel (via chain scan or snapshot) tombstones it, rather
/// than the deletion staying local to the node that served the request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelDeletePayload {
    pub channel_id: u64,
}

// --- News Engagement Payloads ---

/// Repost of a news post (with optional quote comment).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewsRepostPayload {
    /// msg_id of the original news post.
    pub original_id: [u8; 32],
    /// Author of the original post.
    pub original_author: String,
    /// Optional "quote repost" comment, max 512 chars.
    pub comment: Option<String>,
}

// --- Edit, Delete, Reaction Payloads (spec 3.7) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EditPayload {
    /// msg_id of the message to edit.
    pub target_id: [u8; 32],
    /// Channel context (None for DMs/news).
    pub channel_id: Option<u64>,
    /// New content (full replacement).
    pub content: String,
    /// Timestamp of the edit.
    pub edited_at: u64,
    // -- Optional field-level overrides (spec 3.7, added in L2 v0.37; the
    // enc_content/enc_nonce/key_epoch trio was DM-only through L2 v0.37,
    // extended to cover encrypted ChatEdit too in a later release). --
    // When `None`, the corresponding field on the original payload is preserved
    // (this is what fixes the "edit drops title/tags/attachments" bug). When
    // `Some(_)`, the original field is replaced wholesale during read-time
    // projection in `enrich_message_json`/`project_edited_payload` (api/routes.rs).
    // Per-type semantics:
    //   - NewsEdit:        title, tags, attachments all applicable
    //   - ChatEdit:        attachments/buttons applicable; title/tags ignored.
    //     `enc_content`/`enc_nonce`/`key_epoch` apply ONLY when the ORIGINAL
    //     message was itself encrypted (`ChatMessagePayload::enc_content` was
    //     `Some`) — `project_edited_payload` rejects a mismatch either way
    //     (an encrypted edit targeting a plaintext original, or vice versa)
    //     rather than silently producing a message in an inconsistent shape.
    //   - DirectMessageEdit: title/tags/attachments ignored; the new content
    //     ALWAYS rides as ciphertext in `enc_content`/`enc_nonce`/`key_epoch`
    //     below (the plaintext `content` String is an unused placeholder for
    //     DM edits — DMs have no plaintext form to fall back to).
    // Trailing position + `#[serde(default)]` keeps msgpack wire-compat: old
    // 4-element edit envelopes still decode into the new struct.
    /// Optional new title (news posts only).
    #[serde(default)]
    pub title: Option<String>,
    /// Optional new tags (news posts only).
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    /// Optional new attachments (news posts + chat messages).
    #[serde(default)]
    pub attachments: Option<Vec<Attachment>>,
    /// Optional new buttons (chat messages only). `Some([])` clears the
    /// button row; `None` leaves it unchanged. This is the button lifecycle
    /// mechanism (spec §3.7) — a bot disables/replaces/clears buttons, or
    /// builds an in-place sub-menu, by editing its own message.
    #[serde(default)]
    pub buttons: Option<Vec<ButtonRow>>,
    /// XChaCha20-Poly1305 ciphertext of the new content, sealed under the
    /// conversation/channel key (`conv_key`/channel epoch key as applicable).
    /// Opaque to the node — it relays bytes it cannot read, identically to
    /// `DirectMessagePayload::content`/`ChatMessagePayload::enc_content`.
    /// Present iff this is an encrypted `DirectMessageEdit`, or a `ChatEdit`
    /// targeting an originally-encrypted channel message.
    #[serde(default)]
    pub enc_content: Option<Vec<u8>>,
    /// 24-byte AEAD nonce for `enc_content` (matches `DirectMessagePayload::nonce`/
    /// `ChatMessagePayload::enc_nonce`).
    #[serde(default)]
    pub enc_nonce: Option<[u8; 24]>,
    /// Which key epoch `enc_content` was sealed under (§8.2) — the DM
    /// `conv_key`'s epoch, or the channel's epoch key, as applicable.
    #[serde(default)]
    pub key_epoch: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeletePayload {
    /// msg_id of the message to delete.
    pub target_id: [u8; 32],
    /// Channel context (None for DMs/news).
    pub channel_id: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReactionPayload {
    /// msg_id of the message to react to.
    pub target_id: [u8; 32],
    /// Channel context (None for DMs).
    pub channel_id: Option<u64>,
    /// Unicode emoji, max 32 bytes.
    pub emoji: String,
    /// true = remove reaction, false = add.
    pub remove: bool,
}

// --- News Comment Payload (spec 3.8) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewsCommentPayload {
    /// msg_id of the parent NewsPost.
    pub post_id: [u8; 32],
    /// UTF-8 text, max 4096 chars.
    pub content: String,
    /// msg_id of parent comment (for threading).
    pub reply_to: Option<[u8; 32]>,
    /// Mentioned users.
    #[serde(default)]
    pub mentions: Vec<String>,
    /// Media references.
    #[serde(default)]
    pub attachments: Vec<Attachment>,
}

// --- Profile and Identity Payloads (spec 3.9) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileUpdatePayload {
    /// Max 64 UTF-8 chars.
    pub display_name: Option<String>,
    /// IPFS CID for avatar image.
    pub avatar_cid: Option<String>,
    /// Max 256 UTF-8 chars.
    pub bio: Option<String>,
    /// Self-declared bot identity + advertised command list (spec 01 §3.11).
    ///
    /// Trailing position + `#[serde(default)]` keeps msgpack wire-compat: a
    /// ProfileUpdate from a client that predates bots still decodes.
    ///
    /// `None` means "unchanged" — never "clear". Clearing is explicit, via
    /// `is_bot: false`.
    #[serde(default)]
    pub bot: Option<BotDescriptor>,
}

/// A wallet's self-declared bot identity (spec 01 §3.11).
///
/// This is a **hint for clients, never an authorization**: anyone may set it and
/// no node grants any capability on the strength of it. It rides inside
/// `ProfileUpdate` (0x30) rather than carrying its own message type so that it
/// inherits profile-topic gossip, the `profile_updated_at` LWW watermark, and
/// identity-sync backfill unchanged. `MessageType::BotDescriptor` (0x39) is
/// reserved for the day per-channel or per-language command scopes outgrow this.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotDescriptor {
    /// When `false`, the stored descriptor is cleared entirely.
    pub is_bot: bool,
    /// Display convenience for `/cmd@handle` disambiguation — NOT identity, NOT
    /// unique, NOT enforced. ASCII-only by construction, which removes homograph
    /// impersonation from the namespace clients disambiguate on.
    #[serde(default)]
    pub handle: Option<String>,
    /// Advertised commands. `None` leaves the stored list unchanged; an empty
    /// `Vec` clears it.
    #[serde(default)]
    pub commands: Option<Vec<BotCommand>>,
}

/// One advertised bot command (spec 01 §3.11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotCommand {
    /// Lowercase on the wire (`^[a-z0-9_]+$`), no leading `/`. Consumers match
    /// case-insensitively — mobile keyboards autocapitalise an empty composer.
    pub name: String,
    /// Human-readable, full Unicode (CJK included). Only control and
    /// bidirectional codepoints are rejected — this is NOT an ASCII allowlist.
    pub description: String,
    /// e.g. `"<symbol> [days]"`.
    #[serde(default)]
    pub args_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceDelegationPayload {
    /// 32-byte Ed25519 public key (hex-encoded).
    pub device_pub_key: String,
    /// Permission flags.
    pub permissions: DelegationPermissions,
    /// Optional expiry timestamp.
    pub expires_at: Option<u64>,
    /// **Device proof-of-possession** (l2-node 0.49.0+, P-0 dual-signed
    /// delegation). Hex-encoded Ed25519 signature by the DEVICE key over the
    /// canonical claim string
    /// `ogmara-device-claim:{network}:{device_pub_key_lowercase}:{author_wallet}:{timestamp}`
    /// (Klever message format). The envelope's own `signature` is the WALLET's
    /// signature over the SAME claim string. Verifying BOTH (wallet authorizes
    /// + device proves it holds the key) makes a delegation unforgeable:
    /// impersonating a wallet needs the wallet key; hijacking a device needs
    /// the device key. Empty/absent on legacy envelopes → rejected at
    /// `verify_signature`. See spec 1 §device-delegation.
    #[serde(default)]
    pub device_signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegationPermissions {
    pub can_send_messages: bool,
    pub can_create_channels: bool,
    pub can_update_profile: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRevocationPayload {
    /// 32-byte Ed25519 public key (hex-encoded).
    pub device_pub_key: String,
}

/// Device encryption-key binding (P0 E2E, l2-node 0.59.0+). Binds a per-device
/// X25519 encryption public key to the wallet so senders can wrap message keys
/// to each of a wallet's devices (protocol §2.4, §8.1). The envelope is authored
/// by the WALLET and its `signature` is the wallet's Klever-message signature over
/// the canonical binding string
/// `ogmara-enc-bind:{network}:{enc_pub_lowercase}:{device_id_lowercase}:{wallet}:{timestamp}`.
/// There is no device co-signature: an X25519 key cannot produce a signature, and
/// the wallet signature is the sole authority (binding a key the wallet does not
/// control only harms that wallet). Verified at `verify_signature`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceEncBindingPayload {
    /// Device signing-key ID — 32-byte Ed25519 public key (hex-encoded).
    pub device_id: String,
    /// Device X25519 encryption public key — 32 bytes (hex-encoded).
    pub enc_pub: String,
    /// Device KEM algorithm (l2-node 0.156.0+, protocol §2.4): 1 =
    /// X-Wing-768. Present together with `kem_pub` or not at all; with them
    /// the wallet signs the v2 claim
    /// `ogmara-enc-bind-v2:{network}:{enc_pub}:{device_id}:{kem_alg}:{keccak256(kem_pub) hex}:{wallet}:{timestamp}`.
    /// Appended LAST with `default` + `skip_serializing_if`, so the
    /// positional (array) form of a v1 binding still decodes and a v1
    /// binding re-encodes byte-identically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_alg: Option<u8>,
    /// Device KEM public key, hex (1216 bytes = 2432 chars for X-Wing-768).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_pub: Option<String>,
}

/// `kem_alg` value of X-Wing-768 (ML-KEM-768 + X25519), protocol §8.1.
pub const KEM_ALG_XWING768: u8 = 1;
/// Decoded `kem_pub` length of X-Wing-768.
pub const XWING768_PUB_LEN: usize = 1216;
/// Largest decoded `kem_pub` of an UNKNOWN `kem_alg` that is refused as
/// unsupported (`unsupported_kem_alg`) rather than as malformed (§8.1.6).
pub const KEM_PUB_MAX_UNKNOWN_LEN: usize = 4096;

/// Revoke a previously-bound device encryption key (protocol §2.4). Wallet-authored;
/// `signature` is the wallet's Klever-message signature over the canonical string
/// `ogmara-enc-revoke:{network}:{enc_pub_lowercase}:{wallet}:{timestamp}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceEncRevokePayload {
    /// Device X25519 encryption public key to revoke — 32 bytes (hex-encoded).
    pub enc_pub: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingsSyncPayload {
    /// AES-256-GCM ciphertext.
    pub encrypted_settings: Vec<u8>,
    /// AES-GCM nonce.
    pub nonce: [u8; 12],
    /// Encryption key epoch.
    pub key_epoch: u64,
    /// Client-asserted "content last-edited at" (ms epoch), cleartext.
    ///
    /// The blob itself is opaque to the node, so this is the only ordering key
    /// the node has for last-writer-wins when the same wallet's blob arrives
    /// from two devices (via `POST /api/v1/messages` on one node and the
    /// `topic_profile` gossip relay on another). It is the max `updatedAt` the
    /// client tracks across its synced objects — NOT the envelope build time —
    /// so a device re-uploading an OLD copy to seed a fresh node cannot clobber
    /// newer content elsewhere. `0` (an older client that doesn't send it) means
    /// "fall back to the envelope timestamp".
    #[serde(default)]
    pub updated_at: u64,
}

/// Wallet-encrypted E2E key-recovery vault (protocol §2.5 / E2E plan D4 / P3).
///
/// Holds the user's symmetric content keys — DM `conv_key`s and channel epoch
/// `channel_key`s — sealed under a backup key derived deterministically from the
/// wallet's `signMessage("ogmara-keyvault-v1")`, so a fresh device can restore full
/// message history without ever exposing the wallet private key. The blob is
/// **opaque to the node** (XChaCha20-Poly1305; the node never holds the backup key).
/// Stored per-wallet in the `key_vault` CF, parallel to `settings_sync`; never
/// gossiped, never in snapshots. Last-write-wins on the owner's own record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyVaultSyncPayload {
    /// XChaCha20-Poly1305 ciphertext of `msgpack(keyring)`.
    pub encrypted_vault: Vec<u8>,
    /// XChaCha20-Poly1305 nonce (24 bytes).
    pub nonce: [u8; 24],
    /// Vault payload format version (currently 1) — lets clients evolve the
    /// inner keyring schema without a new message type.
    pub format_version: u8,
    /// Client-asserted write time (ms epoch), cleartext — the LWW ordering key
    /// for the same-wallet blob arriving from two devices / via gossip relay.
    /// `0` (older client) means "fall back to the envelope timestamp".
    #[serde(default)]
    pub updated_at: u64,
}

/// Key vault v2 (l2-node 0.156.0, protocol §2.5.1, MessageType 0x3A).
///
/// The keyring is sealed under a random vault root key (VRK); `header` carries
/// the VRK wrapped in up to 16 slots (signature, recovery code, …) as
/// MessagePack. Both are **opaque to the node**: it checks sizes and
/// `format_version` only and never parses `header`. Stored per wallet in the
/// `key_vault_v2` CF with exactly the `key_vault` (0x38) rules — last-write-wins
/// on `updated_at` bounded by the envelope timestamp plus the drift window,
/// profile-topic gossip, dm-sync revision 2, never in snapshots or
/// identity-sync. Field order is the wire order of the array form.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyVaultSyncV2Payload {
    /// MessagePack `VaultV2Header` (slots), ≤ 64 KiB, carried verbatim.
    pub header: Vec<u8>,
    /// XChaCha20-Poly1305 nonce of the body (24 bytes).
    pub nonce: [u8; 24],
    /// XChaCha20-Poly1305 ciphertext of `msgpack(keyring)` under the body key.
    pub encrypted_vault: Vec<u8>,
    /// Vault format version, `>= 2`.
    pub format_version: u8,
    /// Client-asserted write time (ms epoch), the LWW key exactly as for
    /// [`KeyVaultSyncPayload::updated_at`]; `0` falls back to the envelope
    /// timestamp.
    #[serde(default)]
    pub updated_at: u64,
}

// --- Social Payloads (Follow/Unfollow) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FollowPayload {
    /// Klever address of the user to follow.
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnfollowPayload {
    /// Klever address of the user to unfollow.
    pub target: String,
}

// --- Moderation Payloads (spec 3.10) ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ReportTarget {
    Message = 0x01,
    User = 0x02,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ReportReason {
    Spam = 0x01,
    Scam = 0x02,
    Harassment = 0x03,
    IllegalContent = 0x04,
    Impersonation = 0x05,
    MisratedContent = 0x06,
    Other = 0xFF,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportPayload {
    pub target_type: ReportTarget,
    /// msg_id or Keccak-256(user_address).
    pub target_id: [u8; 32],
    pub reason: ReportReason,
    /// Max 256 chars.
    pub details: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CounterVotePayload {
    /// msg_id being counter-voted.
    pub target_id: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelMutePayload {
    pub channel_id: u64,
    pub target_user: String,
    /// 0 = permanent.
    pub duration_secs: u64,
    pub reason: Option<String>,
}

/// Reverse a `ChannelMute` (audit W30 — `ChannelMute` had no way back;
/// `duration_secs: 0` "permanent" mutes were literally irrevocable).
/// Mirrors `ChannelUnbanPayload`: minimal, just enough to key the delete.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelUnmutePayload {
    pub channel_id: u64,
    pub target_user: String,
}

// --- Account Management (spec 3.11) ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum DeletionType {
    SingleMessage = 0x01,
    AllUserContent = 0x02,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeletionRequestPayload {
    pub delete_type: DeletionType,
    /// msg_id for single message, None for account deletion.
    pub target_id: Option<[u8; 32]>,
}

// --- Node Announcement (spec 3.12) ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Capability {
    Chat = 0x01,
    News = 0x02,
    Sync = 0x03,
    StateRoot = 0x04,
    PushGateway = 0x05,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeAnnouncementPayload {
    /// Base58(SHA-256(public_key)[:20]).
    pub node_id: String,
    /// Channel IDs this node serves.
    pub channels: Vec<u64>,
    /// Approximate local users.
    pub user_count: u32,
    /// Node capabilities.
    pub capabilities: Vec<Capability>,
    /// Public REST API URL (if exposed).
    pub api_endpoint: Option<String>,
    /// Announcement validity in seconds (default: 600 = 10 min).
    pub ttl_seconds: u32,
    /// **v0.34+**: block height of this node's most recent cached snapshot.
    /// `None` if `snapshot.serve_enabled = false` or the first cache build
    /// hasn't completed yet. Used by Phase 2 clients during quorum sampling
    /// (spec 11-snapshot-sync.md §3.1). Older nodes that don't know this
    /// field deserialize it as `None` via `#[serde(default)]`.
    #[serde(default)]
    pub snapshot_height: Option<u64>,
    /// **v0.34+**: snapshot Merkle root at `snapshot_height`. Receivers
    /// compare across peers during quorum agreement; mismatch is a red flag.
    /// Hex-encoded as 64 chars (32 bytes) when present.
    #[serde(default)]
    pub snapshot_root: Option<String>,
}

// --- Private Channel Key Distribution (spec 8.1.1) ---

/// Encrypted group key material for a private channel epoch.
///
/// The creator's client generates the group key and encrypts it per-member
/// using X25519 ECDH + HKDF + AES-256-GCM. The anchor node stores this
/// opaque blob — it cannot decrypt the group key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateChannelKeyDistributionPayload {
    pub channel_id: u64,
    /// Key rotation epoch (monotonically increasing).
    pub epoch: u64,
    /// Per-member encrypted group key: address → (nonce + encrypted_group_key).
    pub member_keys: std::collections::HashMap<String, Vec<u8>>,
}

// --- Channel Key Envelope (spec 8.1.1 / 8.2) ---

/// Scope kind for a [`ChannelKeyEnvelopePayload`].
pub mod key_scope_kind {
    /// `key_scope` is a DM `conversation_id`.
    pub const DM: u8 = 0;
    /// `key_scope` is a channel scope (P2).
    pub const CHANNEL: u8 = 1;
}

/// Per-device wrapped epoch key (spec 8.1.1 / 8.2). One envelope delivers a single
/// `conv_key`/`channel_key` to ONE recipient device, ECIES-wrapped to that device's
/// X25519 enc pubkey. The node stores opaque blobs in the `channel_keys` CF and
/// cannot decrypt them. Generalized over a 32-byte `key_scope`:
///
/// - **DM** (`scope_kind = 0`): `key_scope = conversation_id`, `peer` = the other
///   participant. The node authorizes by checking `key_scope ==
///   compute_conversation_id(author, peer)` (proves the author is a participant)
///   and `target ∈ {author, peer}` — `conversation_id` is one-way, so the explicit
///   `peer` is what makes participant-binding verifiable.
/// - **Channel** (`scope_kind = 1`): `key_scope` is a derived channel scope and
///   `channel_id` is set; authorized by membership (P2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelKeyEnvelopePayload {
    /// 32-byte key scope: `conversation_id` (DM) or derived channel scope (channel).
    pub key_scope: [u8; 32],
    /// Scope discriminant — see [`key_scope_kind`].
    pub scope_kind: u8,
    /// Key rotation epoch this envelope carries.
    pub epoch: u64,
    /// Recipient wallet (`klv1…`) this key is wrapped for.
    pub target: String,
    /// Recipient device id — hex of the device Ed25519 signing pubkey (§2.4).
    pub device_id: String,
    /// DM only: the other participant, for participant-binding authorization.
    #[serde(default)]
    pub peer: Option<String>,
    /// Channel only: the channel id, for membership authorization + scope binding (P2).
    #[serde(default)]
    pub channel_id: Option<u64>,
    /// ECIES ephemeral X25519 public key.
    pub eph_pub: [u8; 32],
    /// AEAD nonce (24 bytes).
    pub nonce: [u8; 24],
    /// ECIES-wrapped key bytes (`KEY_LEN + tag` = 48 bytes), opaque to the node.
    pub wrapped: Vec<u8>,
    /// Channel scope only (l2-node 0.143.0, key-epoch arbitration):
    /// `keccak256("ogmara-chankey-commit-v1" || key_scope || epoch_be8 ||
    /// key_ts_be8 || channel_key)`, computed by the establishing client.
    /// `key_ts` is bound into the hash so a pair cannot be re-ranked by
    /// editing `key_ts` alone (audit B2). The node never sees the key; it
    /// arbitrates competing keys for one `(scope, epoch)` by the PAIR
    /// `(key_ts, key_commitment)` (lowest wins). Must be present together
    /// with `key_ts` and non-zero; ignored for DM scope.
    ///
    /// Appended at the END of the struct (with `key_ts`) so the positional
    /// (array) wire form of a pre-0.143 envelope still decodes — missing
    /// trailing elements fall back to `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_commitment: Option<[u8; 32]>,
    /// Channel scope only: per-key constant ms timestamp chosen by the
    /// establisher (first half of the arbitration rank). `0 < key_ts <=
    /// envelope.timestamp`. DM scope (l2-node 0.156.0): optional, same
    /// bound, never arbitrated; required on a hybrid (`wrap_alg`) DM wrap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_ts: Option<u64>,
    /// Hybrid wrap v2 (l2-node 0.156.0+, protocol §8.1 / §8.1.6): 1 =
    /// X-Wing (ML-KEM-768 + X25519). Both scopes. Present together with
    /// `kem_ct` or not at all; with it `eph_pub` is 32 × 0x00 and the AEAD
    /// key comes from the X-Wing shared secret. Appended after `key_ts`
    /// with the same attributes (a payload carrying a field after an absent
    /// optional must be map-encoded; the node never re-encodes a payload).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrap_alg: Option<u8>,
    /// X-Wing ciphertext (1120 bytes for `wrap_alg == 1`), opaque to the
    /// node; decoded exactly like `wrapped`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_ct: Option<Vec<u8>>,
}

/// `wrap_alg` of X-Wing (ML-KEM-768 + X25519), protocol §8.1.
pub const WRAP_ALG_XWING: u8 = 1;
/// X-Wing ciphertext length (`ct_M || ct_X`).
pub const XWING_CT_LEN: usize = 1120;
/// Largest `kem_ct` of an UNKNOWN `wrap_alg` refused as unsupported rather
/// than as malformed (§8.1.6).
pub const KEM_CT_MAX_UNKNOWN_LEN: usize = 4096;

// Audit final pre-mainnet W8: this used to be a "Content Request/Response
// (spec 5.5.2)" block (`ContentRequestType`/`ContentRequest`/
// `PrivateContentRequest`/`PrivateChannelSubscribe`) — the never-fully-wired
// design for spec 5.5.5's "anchor node model". Confirmed dead: no apply arm
// (`MessageType::SyncRequest` fell to the generic `Raw` catchall even before
// this removal), `PrivateContentRequest`/`PrivateChannelSubscribe` were never
// even referenced outside their own definitions, and no client anywhere in
// the org ever constructed any of these. Removed rather than left as
// misleadingly-"real-looking" dead scaffolding. Private-channel key delivery
// actually works via `PrivateChannelKeyDistribution` (0x60) gossip instead.

/// Deserialize a payload from MessagePack bytes based on the message type.
///
/// The `msg_type` field from the Envelope determines which payload struct
/// to deserialize into. This avoids the ambiguity problems of serde's
/// `#[serde(untagged)]` enum when payload structs share similar shapes.
pub fn deserialize_payload(
    msg_type: MessageType,
    payload_bytes: &[u8],
) -> Result<DeserializedPayload, rmp_serde::decode::Error> {
    match msg_type {
        MessageType::ChatMessage => {
            // Bound the RAW BYTES before deserializing (spec 01 §3.3), mirroring
            // ProfileUpdate below. Before `buttons` this payload had no overall
            // byte ceiling of its own — see `MAX_CHAT_PAYLOAD_BYTES`'s doc comment
            // in validation.rs. Sits here, the single choke point every
            // ingestion path (gossip, history backfill/reconcile,
            // `POST /api/v1/messages`) funnels through, so no path can acquire
            // the gap back by being added later.
            if payload_bytes.len() > crate::messages::validation::MAX_CHAT_PAYLOAD_BYTES {
                return Err(rmp_serde::decode::Error::Uncategorized(format!(
                    "ChatMessage payload too large: {} bytes (max {})",
                    payload_bytes.len(),
                    crate::messages::validation::MAX_CHAT_PAYLOAD_BYTES
                )));
            }
            Ok(DeserializedPayload::ChatMessage(rmp_serde::from_slice(payload_bytes)?))
        }
        MessageType::ChatEdit => {
            // Same pre-deserialization bound as ChatMessage above — a ChatEdit
            // can carry the identical `buttons` array. DirectMessageEdit/NewsEdit
            // never gain `buttons` (spec §3.7 override table), so they are not
            // bounded here.
            if payload_bytes.len() > crate::messages::validation::MAX_CHAT_PAYLOAD_BYTES {
                return Err(rmp_serde::decode::Error::Uncategorized(format!(
                    "ChatEdit payload too large: {} bytes (max {})",
                    payload_bytes.len(),
                    crate::messages::validation::MAX_CHAT_PAYLOAD_BYTES
                )));
            }
            Ok(DeserializedPayload::Edit(rmp_serde::from_slice(payload_bytes)?))
        }
        MessageType::DirectMessageEdit | MessageType::NewsEdit => {
            Ok(DeserializedPayload::Edit(rmp_serde::from_slice(payload_bytes)?))
        }
        MessageType::ChatDelete | MessageType::DirectMessageDelete | MessageType::NewsDelete => {
            Ok(DeserializedPayload::Delete(rmp_serde::from_slice(payload_bytes)?))
        }
        MessageType::ChatReaction | MessageType::DirectMessageReaction | MessageType::NewsReaction => {
            Ok(DeserializedPayload::Reaction(rmp_serde::from_slice(payload_bytes)?))
        }
        MessageType::DirectMessage => Ok(DeserializedPayload::DirectMessage(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::ChannelCreate => Ok(DeserializedPayload::ChannelCreate(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::ChannelUpdate => Ok(DeserializedPayload::ChannelUpdate(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::ChannelJoin => Ok(DeserializedPayload::ChannelJoin(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::ChannelLeave => Ok(DeserializedPayload::ChannelLeave(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::ChannelAddModerator => Ok(DeserializedPayload::ChannelAddModerator(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::ChannelRemoveModerator => Ok(DeserializedPayload::ChannelRemoveModerator(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::ChannelKick => Ok(DeserializedPayload::ChannelKick(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::ChannelBan => Ok(DeserializedPayload::ChannelBan(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::ChannelUnban => Ok(DeserializedPayload::ChannelUnban(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::ChannelPinMessage => Ok(DeserializedPayload::ChannelPinMessage(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::ChannelUnpinMessage => Ok(DeserializedPayload::ChannelUnpinMessage(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::ChannelInvite => Ok(DeserializedPayload::ChannelInvite(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::ChannelDelete => Ok(DeserializedPayload::ChannelDelete(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::NewsRepost => Ok(DeserializedPayload::NewsRepost(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::NewsPost => Ok(DeserializedPayload::NewsPost(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::NewsComment => Ok(DeserializedPayload::NewsComment(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::ProfileUpdate => {
            // Bound the RAW BYTES before deserializing (spec 01 §3.11).
            //
            // `ProfileUpdatePayload` carries a variable-length array
            // (`bot.commands`); without this the only ceiling on what reaches
            // the msgpack decoder is the transport's — 10 MiB via
            // `DefaultBodyLimit` on the HTTP path, 256 KiB on the wire. The
            // per-field caps in `validate_profile_update` run only AFTER a
            // successful decode, which is too late to matter.
            //
            // This sits in `deserialize_payload` rather than at each call site
            // deliberately: it is the single choke point every ingestion path
            // (gossip, identity-sync, `PUT /api/v1/profile`,
            // `POST /api/v1/messages`) funnels through, so no path can acquire
            // the gap back by being added later.
            if payload_bytes.len() > crate::messages::validation::MAX_PROFILE_PAYLOAD_BYTES {
                return Err(rmp_serde::decode::Error::Uncategorized(format!(
                    "ProfileUpdate payload too large: {} bytes (max {})",
                    payload_bytes.len(),
                    crate::messages::validation::MAX_PROFILE_PAYLOAD_BYTES
                )));
            }
            Ok(DeserializedPayload::ProfileUpdate(rmp_serde::from_slice(payload_bytes)?))
        }
        MessageType::DeviceDelegation => Ok(DeserializedPayload::DeviceDelegation(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::DeviceRevocation => Ok(DeserializedPayload::DeviceRevocation(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::SettingsSync => Ok(DeserializedPayload::SettingsSync(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::Follow => Ok(DeserializedPayload::Follow(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::Unfollow => Ok(DeserializedPayload::Unfollow(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::DeviceEncBinding => Ok(DeserializedPayload::DeviceEncBinding(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::DeviceEncRevoke => Ok(DeserializedPayload::DeviceEncRevoke(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::KeyVaultSync => Ok(DeserializedPayload::KeyVaultSync(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::KeyVaultSyncV2 => Ok(DeserializedPayload::KeyVaultSyncV2(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::Report => Ok(DeserializedPayload::Report(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::CounterVote => Ok(DeserializedPayload::CounterVote(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::ChannelMute => Ok(DeserializedPayload::ChannelMute(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::ChannelUnmute => Ok(DeserializedPayload::ChannelUnmute(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::DeletionRequest => Ok(DeserializedPayload::DeletionRequest(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::PrivateChannelKeyDistribution => Ok(DeserializedPayload::PrivateChannelKeyDistribution(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::ChannelKeyEnvelope => Ok(DeserializedPayload::ChannelKeyEnvelope(rmp_serde::from_slice(payload_bytes)?)),
        MessageType::NodeAnnouncement => Ok(DeserializedPayload::NodeAnnouncement(rmp_serde::from_slice(payload_bytes)?)),
        // Ping, Pong, StateRoot, SyncRequest, SyncResponse carry opaque bytes.
        // Audit final pre-mainnet W8: SyncRequest previously special-cased into
        // ContentRequest — that type + its validation + PrivateContentRequest/
        // PrivateChannelSubscribe (spec 5.5.5's never-fully-wired anchor-node
        // model) were confirmed unreachable (no apply arm, no client anywhere
        // ever constructs one) and removed. The libp2p request-response
        // `network::sync::SyncRequest`/`SyncResponse` (a different, actually-used
        // mechanism with an unfortunate identical name) is unaffected.
        _ => Ok(DeserializedPayload::Raw(payload_bytes.to_vec())),
    }
}

/// Typed payload after msg_type-driven deserialization.
#[derive(Debug, Clone)]
pub enum DeserializedPayload {
    ChatMessage(ChatMessagePayload),
    DirectMessage(DirectMessagePayload),
    NewsPost(NewsPostPayload),
    NewsComment(NewsCommentPayload),
    NewsRepost(NewsRepostPayload),
    ChannelCreate(ChannelCreatePayload),
    ChannelUpdate(ChannelUpdatePayload),
    ChannelJoin(ChannelJoinPayload),
    ChannelLeave(ChannelLeavePayload),
    ChannelAddModerator(ChannelAddModeratorPayload),
    ChannelRemoveModerator(ChannelRemoveModeratorPayload),
    ChannelKick(ChannelKickPayload),
    ChannelBan(ChannelBanPayload),
    ChannelUnban(ChannelUnbanPayload),
    ChannelPinMessage(ChannelPinMessagePayload),
    ChannelUnpinMessage(ChannelUnpinMessagePayload),
    ChannelInvite(ChannelInvitePayload),
    ChannelDelete(ChannelDeletePayload),
    Edit(EditPayload),
    Delete(DeletePayload),
    Reaction(ReactionPayload),
    ProfileUpdate(ProfileUpdatePayload),
    DeviceDelegation(DeviceDelegationPayload),
    DeviceRevocation(DeviceRevocationPayload),
    SettingsSync(SettingsSyncPayload),
    KeyVaultSync(KeyVaultSyncPayload),
    KeyVaultSyncV2(KeyVaultSyncV2Payload),
    Follow(FollowPayload),
    Unfollow(UnfollowPayload),
    // Decoded only so malformed payloads are rejected; the router
    // re-reads these types itself and never inspects the decoded value.
    #[allow(dead_code, reason = "decoded for well-formedness only")]
    DeviceEncBinding(DeviceEncBindingPayload),
    #[allow(dead_code, reason = "decoded for well-formedness only")]
    DeviceEncRevoke(DeviceEncRevokePayload),
    Report(ReportPayload),
    CounterVote(CounterVotePayload),
    ChannelMute(ChannelMutePayload),
    ChannelUnmute(ChannelUnmutePayload),
    DeletionRequest(DeletionRequestPayload),
    PrivateChannelKeyDistribution(PrivateChannelKeyDistributionPayload),
    ChannelKeyEnvelope(ChannelKeyEnvelopePayload),
    #[allow(dead_code, reason = "decoded for well-formedness only")]
    NodeAnnouncement(NodeAnnouncementPayload),
    #[allow(dead_code, reason = "opaque payload, never inspected")]
    Raw(Vec<u8>),
}
