//! Public and authenticated REST endpoint handlers.
//!
//! Public endpoints (spec 4.1): health, stats, channels, news, users.
//! Authenticated endpoints (spec 4.2): messages, profile, DMs, notifications.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Extension, Multipart, Path, Query};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use bytes::Bytes;
use serde::{Deserialize, Serialize};


use crate::storage::schema::{cf, decode_users_by_name_key, encode_channel_msg_key, encode_dm_msg_key, message_key_upper_bound, state_keys};

use super::auth::AuthUser;
use super::state::{AppState, CachedMedia};

/// Build a 429 response with a PoW challenge for the given wallet address.
///
/// Called when the router returns `RouteResult::PowRequired`. The client
/// must solve the challenge and submit it to `/api/v1/pow/verify` before
/// retrying the original request.
fn pow_required_response(state: &AppState, address: &str) -> axum::response::Response {
    if let Some(ref pow) = state.pow {
        match pow.generate_challenge(address) {
            Some(challenge) => (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({
                    "error": "pow_required",
                    "message": "Proof-of-work required for new wallets",
                    "challenge": challenge,
                    "address": address,
                })),
            )
                .into_response(),
            None => (
                StatusCode::SERVICE_UNAVAILABLE,
                "too many pending challenges, try again later",
            )
                .into_response(),
        }
    } else {
        // PoW disabled but router returned PowRequired — shouldn't happen, treat as internal error
        (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
    }
}

// --- PoW anti-spam endpoints (public, no auth required) ---

/// POST /api/v1/pow/challenge — request a PoW challenge for a wallet address.
///
/// Body: `{ "address": "klv1..." }` or `{ "address": "ogd1..." }`
pub async fn pow_challenge(
    Extension(state): Extension<Arc<AppState>>,
    Json(body): Json<PowChallengeRequest>,
) -> impl IntoResponse {
    // Validate address format
    if (!body.address.starts_with("klv1") && !body.address.starts_with("ogd1"))
        || body.address.len() < 10
        || body.address.len() > 100
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid address format" })),
        )
            .into_response();
    }

    match &state.pow {
        Some(pow) => {
            if pow.is_wallet_known(&body.address) {
                return (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "known": true,
                        "message": "Wallet already verified"
                    })),
                )
                    .into_response();
            }
            match pow.generate_challenge(&body.address) {
                Some(challenge) => {
                    (StatusCode::OK, Json(serde_json::json!({ "challenge": challenge }))).into_response()
                }
                None => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({
                        "error": "too many pending challenges, try again later"
                    })),
                )
                    .into_response(),
            }
        }
        None => (
            StatusCode::OK,
            Json(serde_json::json!({
                "known": true,
                "message": "PoW not required on this node"
            })),
        )
            .into_response(),
    }
}

/// POST /api/v1/pow/verify — submit a PoW solution.
///
/// Body: `{ "challenge_id": "...", "address": "klv1...", "nonce": 123456 }`
pub async fn pow_verify(
    Extension(state): Extension<Arc<AppState>>,
    Json(solution): Json<crate::pow::PowSolution>,
) -> impl IntoResponse {
    match &state.pow {
        Some(pow) => match pow.verify_solution(&solution) {
            Ok(()) => (
                StatusCode::OK,
                Json(serde_json::json!({ "ok": true, "message": "Wallet verified" })),
            )
                .into_response(),
            Err(reason) => (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": reason })),
            )
                .into_response(),
        },
        None => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "message": "PoW not required" })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
pub struct PowChallengeRequest {
    pub address: String,
}

/// Convert an Envelope's byte-array fields (msg_id, payload, signature) to hex strings
/// in the JSON representation. serde serializes [u8; 32] and Vec<u8> as number arrays,
/// but the API should return hex strings for client consumption.
/// Convert an envelope to JSON, resolving the author to the wallet address.
///
/// The envelope stores the signing key (device key) as `author`, but clients
/// should always see the wallet address. The identity resolver maps device keys
/// to wallet addresses; for built-in wallets the address is unchanged.
fn envelope_to_json(
    envelope: &crate::messages::envelope::Envelope,
    identity: &crate::storage::identity::IdentityResolver,
) -> serde_json::Value {
    let mut val = serde_json::to_value(envelope).unwrap_or_default();
    if let serde_json::Value::Object(ref mut map) = val {
        // Convert msg_id from byte array to hex string
        if let Some(serde_json::Value::Array(bytes)) = map.get("msg_id") {
            let hex: String = bytes
                .iter()
                .filter_map(|b| b.as_u64().map(|n| format!("{:02x}", n as u8)))
                .collect();
            map.insert("msg_id".into(), serde_json::Value::String(hex));
        }
        // Resolve device key → wallet address
        match identity.resolve(&envelope.author) {
            Ok(wallet) => { map.insert("author".into(), serde_json::Value::String(wallet)); }
            Err(e) => { tracing::warn!(author = %envelope.author, error = %e, "Identity resolution failed in API response"); }
        }
    }
    val
}

/// Whether a news item is visible to `caller` (audit W37 fix). `NewsPost`
/// checks its own `visibility` field. `NewsComment`/`NewsRepost` carry no
/// `visibility` of their own but reference a parent/original post by
/// msg_id — checked recursively against THAT post's visibility (Code Audit
/// follow-up: the original fix only gated `NewsPost` itself, leaving a
/// comment's or repost's own content, which can quote/describe a
/// Followers-only post, fully visible in `list_news` regardless). Anything
/// else (or an undecodable payload/reference) is never gated. `resolved_author`
/// must already be the identity-resolved wallet (not the raw
/// device-delegated `envelope.author`), matching what
/// `Storage::apply_follow_edge`/`is_following` key on.
fn news_item_visible(
    storage: &crate::storage::rocks::Storage,
    identity: &crate::storage::identity::IdentityResolver,
    envelope: &crate::messages::envelope::Envelope,
    resolved_author: &str,
    caller: Option<&str>,
) -> bool {
    use crate::messages::types::MessageType;
    match envelope.msg_type {
        MessageType::NewsPost => {
            news_post_payload_visible(storage, resolved_author, caller, &envelope.payload)
        }
        MessageType::NewsComment => {
            let Ok(payload) = rmp_serde::from_slice::<
                crate::messages::types::NewsCommentPayload,
            >(&envelope.payload) else {
                return true;
            };
            news_referenced_post_visible(storage, identity, &payload.post_id, caller)
        }
        MessageType::NewsRepost => {
            let Ok(payload) = rmp_serde::from_slice::<
                crate::messages::types::NewsRepostPayload,
            >(&envelope.payload) else {
                return true;
            };
            news_referenced_post_visible(storage, identity, &payload.original_id, caller)
        }
        _ => true,
    }
}

/// Core `NewsPost` visibility check, shared by `news_item_visible`'s direct
/// `NewsPost` arm and `news_referenced_post_visible`'s lookup of a
/// comment/repost's target.
fn news_post_payload_visible(
    storage: &crate::storage::rocks::Storage,
    resolved_author: &str,
    caller: Option<&str>,
    payload_bytes: &[u8],
) -> bool {
    let Ok(payload) =
        rmp_serde::from_slice::<crate::messages::types::NewsPostPayload>(payload_bytes)
    else {
        return true; // undecodable — not this check's job to hide it
    };
    if payload.visibility != crate::messages::types::Visibility::Followers {
        return true;
    }
    storage.news_followers_post_visible_to(resolved_author, caller)
}

/// Look up `target_id` (a comment's `post_id` or a repost's `original_id`)
/// and check ITS visibility. A missing/undecodable/non-`NewsPost` target is
/// treated as visible — not this check's job to hide a dangling reference.
fn news_referenced_post_visible(
    storage: &crate::storage::rocks::Storage,
    identity: &crate::storage::identity::IdentityResolver,
    target_id: &[u8; 32],
    caller: Option<&str>,
) -> bool {
    let Ok(Some(raw)) = storage.get_cf(cf::MESSAGES, target_id) else {
        return true;
    };
    let Ok(target_env) =
        rmp_serde::from_slice::<crate::messages::envelope::Envelope>(&raw)
    else {
        return true;
    };
    if target_env.msg_type != crate::messages::types::MessageType::NewsPost {
        return true;
    }
    let target_author = identity
        .resolve(&target_env.author)
        .unwrap_or_else(|_| target_env.author.clone());
    news_post_payload_visible(storage, &target_author, caller, &target_env.payload)
}

/// `news_item_visible`, but looks the envelope up by `msg_id` first (Code
/// Audit follow-up: `get_news_reactions`/`get_news_reposts` take a `msg_id`
/// directly, not an already-decoded `Envelope`). A genuinely-missing
/// `msg_id` returns `true` (visible) — existence-checking is each caller's
/// own pre-existing job; this only ever HIDES a target that both exists AND
/// fails the same visibility check `list_news`/`get_news_post` apply. Takes
/// `storage`/`identity` directly (not `&AppState`) so it's unit-testable
/// without constructing the full app state.
fn target_news_item_visible(
    storage: &crate::storage::rocks::Storage,
    identity: &crate::storage::identity::IdentityResolver,
    msg_id: &[u8; 32],
    caller: Option<&str>,
) -> bool {
    let Ok(Some(raw)) = storage.get_cf(cf::MESSAGES, msg_id) else {
        return true;
    };
    let Ok(envelope) = rmp_serde::from_slice::<crate::messages::envelope::Envelope>(&raw) else {
        return true;
    };
    let resolved_author = identity
        .resolve(&envelope.author)
        .unwrap_or_else(|_| envelope.author.clone());
    news_item_visible(storage, identity, &envelope, &resolved_author, caller)
}

/// Apply the latest edit envelope on top of the original message's payload
/// and return the merged payload as fresh msgpack bytes. Returns `None` on
/// any decode failure, when the original message is missing, or when the
/// `msg_type` is one without a defined edit-merge rule — the caller treats
/// `None` as "unrecoverable edit" and blanks the response's `payload` to
/// avoid leaking pre-edit content (privacy fail-safe).
///
/// Per-type merge semantics (spec §3.7):
///   - `NewsPost`     — content always; title/tags/attachments when `Some(_)`.
///   - `ChatMessage`  — PLAINTEXT original: content always; attachments/buttons
///                      when `Some(_)`. ENCRYPTED original (original payload's
///                      own `enc_content` is `Some`): the edit's `enc_content`/
///                      `enc_nonce`/`key_epoch` replace the original's wholesale
///                      instead — `validate_chat_edit` (messages/validation.rs)
///                      requires an encrypted edit's plaintext `content` to be
///                      empty, so a plaintext assignment there is a no-op. The
///                      edit's own encrypted-or-plaintext shape SHOULD match the
///                      original's; `authorize_edit_delete` rejects any NEW edit
///                      where it doesn't, but a row written before that check
///                      existed (v0.133.0) can still carry a plaintext edit
///                      against an encrypted original — that legacy direction
///                      still applies the edit's `attachments`/`buttons`
///                      overrides exactly like any other edit (those were
///                      never gated on ciphertext shape, even before this
///                      version), but leaves `content`/`enc_content`/
///                      `enc_nonce`/`key_epoch` untouched, matching what
///                      every prior node already served for that row — NOT
///                      a blank; only the other, edit-encrypted-vs-plaintext-
///                      original direction (which no client could construct
///                      before this version, so has no legacy rows) still fails
///                      closed to `None` — see the branch below. Mentions stay
///                      untouched by edits either way (re-triggering
///                      @-notifications from an edit would invite spam).
///   - `DirectMessage`— rejected at validation (encrypted ciphertext blobs
///                      have no field-level shape from the server's view);
///                      returns `None` if it ever gets here.
///   - Anything else  — including hypothetical comment-edits, returns `None`
///                      until a corresponding `MessageType` variant and
///                      router dispatch exist.
fn project_edited_payload(
    original_msg_id: &[u8; 32],
    edit_msg_id: &[u8; 32],
    storage: &crate::storage::rocks::Storage,
) -> Option<Vec<u8>> {
    use crate::messages::envelope::Envelope;
    use crate::messages::types::{
        ChatMessagePayload, DirectMessagePayload, EditPayload, MessageType, NewsPostPayload,
    };

    // Helper: turn each decode/IO failure into a tracing warn so storage
    // corruption is observable instead of presenting as "the edit just
    // didn't apply". Using a closure for the trace tag avoids repeating
    // the msg_ids in every log call.
    let warn_decode = |stage: &'static str, err: &dyn std::fmt::Display| {
        tracing::warn!(
            stage = stage,
            original = %hex::encode(original_msg_id),
            edit = %hex::encode(edit_msg_id),
            error = %err,
            "edit projection failed",
        );
    };

    // Pull both envelopes from storage. A failure at any step bails out —
    // the caller treats `None` as "unrecoverable edit" and blanks the
    // payload (so a redacting edit never reveals the pre-edit content).
    let orig_bytes = match storage.get_message(original_msg_id) {
        Ok(Some(b)) => b,
        Ok(None) => { warn_decode("original_missing", &"not in storage"); return None; }
        Err(e) => { warn_decode("original_read", &e); return None; }
    };
    let orig_env = match Envelope::from_bytes(&orig_bytes) {
        Ok(e) => e,
        Err(e) => { warn_decode("original_envelope_decode", &e); return None; }
    };

    let edit_bytes = match storage.get_message(edit_msg_id) {
        Ok(Some(b)) => b,
        Ok(None) => { warn_decode("edit_missing", &"not in storage"); return None; }
        Err(e) => { warn_decode("edit_read", &e); return None; }
    };
    let edit_env = match Envelope::from_bytes(&edit_bytes) {
        Ok(e) => e,
        Err(e) => { warn_decode("edit_envelope_decode", &e); return None; }
    };
    let edit: EditPayload = match rmp_serde::from_slice(&edit_env.payload) {
        Ok(e) => e,
        Err(e) => { warn_decode("edit_payload_decode", &e); return None; }
    };

    // Only message types whose Rust struct EditPayload can target are
    // handled. There is no `NewsCommentEdit` message type today (router
    // dispatches only ChatEdit / DirectMessageEdit / NewsEdit), so comments
    // return None and the caller blanks the payload (consistent privacy
    // fail-safe). DM edits ARE handled: the edit carries fresh ciphertext
    // (`enc_content`/`enc_nonce`/`key_epoch`) which replaces the original DM
    // body so the projected payload decrypts exactly like a never-edited DM.
    // Re-encode with `to_vec_named` (struct → msgpack MAP), not `to_vec`
    // (struct → msgpack ARRAY). JS clients (`@msgpack/msgpack`) decode the
    // payload by field name — an array-encoded merge result deserializes as
    // a positional JS array, so `.title`, `.content`, `.tags`, `.attachments`
    // all read `undefined` and every edited post renders blank. The original
    // posts arrive map-encoded because they're authored by the SDK, which
    // emits maps; for parity we must re-emit maps here too. (Rust clients
    // accept both forms, so existing rmp_serde::from_slice callers stay
    // happy.) Same fix applies to ChatMessage edits below.
    match orig_env.msg_type {
        MessageType::NewsPost => {
            let mut p: NewsPostPayload = match rmp_serde::from_slice(&orig_env.payload) {
                Ok(v) => v,
                Err(e) => { warn_decode("news_post_decode", &e); return None; }
            };
            p.content = edit.content;
            if let Some(t) = edit.title { p.title = t; }
            if let Some(t) = edit.tags { p.tags = t; }
            if let Some(a) = edit.attachments { p.attachments = a; }
            rmp_serde::to_vec_named(&p)
                .map_err(|e| warn_decode("news_post_reencode", &e))
                .ok()
        }
        MessageType::ChatMessage => {
            let mut p: ChatMessagePayload = match rmp_serde::from_slice(&orig_env.payload) {
                Ok(v) => v,
                Err(e) => { warn_decode("chat_decode", &e); return None; }
            };
            // Encrypted branch, mirroring the DirectMessage branch below: an
            // edit to an ENCRYPTED channel message carries its new text as
            // fresh ciphertext (`enc_content`/`enc_nonce`/`key_epoch`), which
            // REPLACES the original message's encrypted fields wholesale.
            // `validate_chat_edit` (messages/validation.rs) requires the
            // plaintext `content` to be empty AND `key_epoch >= 1` on an
            // encrypted edit (matching `validate_dm_edit`'s identical rule
            // for DMs) — so `edit.key_epoch` is always `Some` by the time a
            // stored, validated edit reaches this read-time projection; the
            // `if let` below is defensive symmetry with the DM branch's
            // identical pattern, not a real "omit to mean unchanged" path.
            //
            // The edit's own encrypted-or-plaintext shape must match the
            // ORIGINAL message's — `validate_chat_edit` only ever sees the
            // edit payload in isolation, so this is the first point that can
            // cross-check it against the message it actually targets. A
            // genuine edit (from this SDK, or any correctly-implemented
            // client) always mirrors the original's own shape; a mismatch
            // means either a malformed/crafted edit or one racing a
            // concurrent edit that changed the shape, and either way the
            // safe response is the same fail-safe already used for a
            // missing/unrecoverable DM edit body: return `None` and let the
            // caller blank the payload, rather than silently wiping a
            // plaintext message's content to empty (which is what naively
            // assigning `edit.content` — validated empty for an encrypted
            // edit — would otherwise do here) or leaving stale ciphertext in
            // place under a `content` field an encrypted original never uses.
            let orig_encrypted = p.enc_content.is_some();
            let edit_encrypted = edit.enc_content.is_some();
            if edit_encrypted && !orig_encrypted {
                // No legacy case to preserve here: no client before v0.133.0
                // could construct `enc_content` on a `ChatEdit` at all (no
                // SDK exposed it), so a plaintext original can only ever
                // face an encrypted edit here if it was deliberately crafted
                // (or raced a concurrent edit that flipped the original's
                // own shape). The blanking fail-safe remains correct and
                // necessary for that case — unlike the other direction
                // below, there is no historical row whose rendering this
                // would change.
                warn_decode(
                    "chat_edit_shape_mismatch",
                    &"edit's enc_content presence disagrees with the original message's",
                );
                return None;
            }
            if orig_encrypted && edit_encrypted {
                let ct = match edit.enc_content {
                    Some(c) => c,
                    None => { warn_decode("chat_edit_no_ct", &"missing enc_content"); return None; }
                };
                let nonce = match edit.enc_nonce {
                    Some(n) => n,
                    None => { warn_decode("chat_edit_no_nonce", &"missing enc_nonce"); return None; }
                };
                p.enc_content = Some(ct);
                p.enc_nonce = Some(nonce);
                if let Some(e) = edit.key_epoch { p.key_epoch = Some(e); }
                // Set directly rather than from `edit.content` — validation
                // already guarantees that's empty for an encrypted edit, but
                // this way the encrypted arm stays correct on its OWN terms,
                // independent of that invariant continuing to hold (e.g.
                // against a future sync/federation/backfill path that writes
                // envelopes without going through `validate_chat_edit`).
                p.content = String::new();
            } else if orig_encrypted {
                // LEGACY COMPATIBILITY, not a fail-safe: `orig_encrypted &&
                // !edit_encrypted` — every node before v0.133.0 accepted a
                // plaintext `ChatEdit` against an encrypted original (there
                // was no shape check at all), and its `EDIT_HISTORY` row is
                // permanent — it cannot be un-submitted. The pre-existing
                // projection for that row did `p.content = edit.content`
                // (a no-op: every compliant client prefers `enc_content`
                // over `content` whenever the former is present, so the
                // text never actually changed) while STILL applying the
                // edit's `attachments`/`buttons` overrides below exactly as
                // for any other edit — those two fields are plaintext-even-
                // when-encrypted (spec §3.7) and were never gated on
                // `enc_content` shape by the pre-v0.133.0 code. So leave
                // `p.content`/`enc_content`/`enc_nonce`/`key_epoch` alone
                // here (skip only the text substitution) and fall through
                // to the shared attachments/buttons handling below — a
                // version that dropped those too would silently UNDO a
                // legacy edit's real effect on deploy: restoring an
                // attachment the user had deleted, or re-arming a bot's
                // button row it had deliberately cleared (security audit,
                // round 3: an earlier version of this branch early-returned
                // before reaching the attachments/buttons code, which broke
                // exactly this). Since v0.133.0's own write-time check
                // (`authorize_edit_delete`) now rejects this shape
                // combination for every NEW edit (proven by router.rs's
                // `plaintext_edit_against_encrypted_original_is_rejected`),
                // this branch can only be reached by a row that predates
                // this version.
            } else {
                p.content = edit.content;
            }
            if let Some(a) = edit.attachments { p.attachments = a; }
            // `Some([])` clears the button row; `None` leaves it unchanged —
            // this IS the button lifecycle mechanism (spec §3.7): a bot
            // disables/replaces buttons, or swaps in a sub-menu, by editing
            // its own message rather than any protocol-level expiry.
            if let Some(b) = edit.buttons { p.buttons = b; }
            rmp_serde::to_vec_named(&p)
                .map_err(|e| warn_decode("chat_reencode", &e))
                .ok()
        }
        MessageType::DirectMessage => {
            let mut p: DirectMessagePayload = match rmp_serde::from_slice(&orig_env.payload) {
                Ok(v) => v,
                Err(e) => { warn_decode("dm_decode", &e); return None; }
            };
            // The encrypted edit replaces the DM body wholesale: new ciphertext,
            // new nonce, and (if the conversation re-keyed) new epoch. Absent
            // ciphertext means an unrecoverable edit → None → caller blanks the
            // payload (a redacting edit must never reveal the pre-edit content).
            let ct = match edit.enc_content {
                Some(c) => c,
                None => { warn_decode("dm_edit_no_ct", &"missing enc_content"); return None; }
            };
            let nonce = match edit.enc_nonce {
                Some(n) => n,
                None => { warn_decode("dm_edit_no_nonce", &"missing enc_nonce"); return None; }
            };
            p.content = ct;
            p.nonce = nonce;
            if let Some(e) = edit.key_epoch { p.key_epoch = e; }
            rmp_serde::to_vec_named(&p)
                .map_err(|e| warn_decode("dm_reencode", &e))
                .ok()
        }
        _ => None,
    }
}

/// Enrich a message JSON value with deletion and edit status from storage.
///
/// Checks the storage layer for soft-deletion markers and edit history,
/// adding `deleted`, `deleted_at`, `edited`, and `last_edited_at` fields
/// as appropriate. Deleted messages have their `payload` field blanked.
fn enrich_message_json(msg: &mut serde_json::Value, storage: &crate::storage::rocks::Storage) {
    let msg_id_bytes: Option<[u8; 32]> = msg
        .get("msg_id")
        .and_then(|v| v.as_str())
        .and_then(|hex_str| {
            let bytes = hex::decode(hex_str).ok()?;
            if bytes.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                Some(arr)
            } else {
                None
            }
        });

    let msg_id = match msg_id_bytes {
        Some(id) => id,
        None => return,
    };

    // Check deletion status
    if let Ok(true) = storage.is_deleted(&msg_id) {
        if let serde_json::Value::Object(ref mut map) = msg {
            map.insert("deleted".into(), serde_json::json!(true));
            // Try to extract deleted_at timestamp from the marker
            if let Ok(Some(marker_bytes)) = storage.get_cf(cf::DELETION_MARKERS, &msg_id) {
                if let Ok(marker) = serde_json::from_slice::<serde_json::Value>(&marker_bytes) {
                    if let Some(ts) = marker.get("deleted_at").and_then(|v| v.as_u64()) {
                        map.insert("deleted_at".into(), serde_json::json!(ts));
                    }
                }
            }
            // Blank the payload — content is hidden but metadata remains
            map.insert("payload".into(), serde_json::Value::Null);
        }
    }

    // Check edit status and apply the latest edit on top of the original
    // payload. Pre-0.37 this branch overwrote `payload` with just the edit's
    // content string, which destroyed title/tags/attachments/mentions and
    // forced every client to handle two payload shapes. The new behavior
    // keeps `payload` as msgpack bytes (a JSON array of u8 in transit) and
    // merges field-level overrides — see `project_edited_payload`.
    //
    // CRITICAL: must SKIP this branch entirely when the message is soft-
    // deleted. The deletion branch above explicitly blanks `payload` to
    // hide content. Without this guard, an edited-then-deleted message
    // would have its payload re-populated here with the merged edit
    // contents — exposing data the user intended to redact.
    let is_deleted = storage.is_deleted(&msg_id).unwrap_or(false);
    if !is_deleted {
        if let Ok(true) = storage.is_edited(&msg_id) {
            if let serde_json::Value::Object(ref mut map) = msg {
                map.insert("edited".into(), serde_json::json!(true));
                // `get_latest_edit` seeks the newest entry directly rather than
                // scanning `get_edit_history`'s capped-at-100, oldest-first list
                // and taking `.last()` — past 100 edits that pattern silently
                // returns the 100th-OLDEST edit instead of the newest, freezing
                // the projection (see `get_latest_edit`'s doc comment).
                if let Ok(Some((last_ts, edit_msg_id))) = storage.get_latest_edit(&msg_id) {
                    map.insert("last_edited_at".into(), serde_json::json!(last_ts));
                    match project_edited_payload(&msg_id, &edit_msg_id, storage) {
                        Some(merged) => {
                            // Bytes form keeps the wire contract identical to a
                            // never-edited message — clients msgpack-decode the
                            // payload exactly the same way in both cases.
                            map.insert("payload".into(), serde_json::json!(merged));
                        }
                        None => {
                            // Privacy guard: an `edited` marker without a
                            // recoverable edit envelope (orphaned index row,
                            // corrupted bytes, etc.) would otherwise display
                            // the PRE-edit content as if it were current. A
                            // user who edited to redact ("never mind, here's
                            // the correct statement") would see the original.
                            // Blank the payload like the deletion path so
                            // unrecoverable edits fail safe.
                            tracing::warn!(
                                msg_id = %hex::encode(msg_id),
                                edit_msg_id = %hex::encode(edit_msg_id),
                                "edit projection returned None — blanking payload to avoid pre-edit leak",
                            );
                            map.insert("payload".into(), serde_json::Value::Null);
                        }
                    }
                }
            }
        }
    }

    // Enrich with chat reaction counts
    if let Ok(reactions) = storage.get_chat_reactions(&msg_id) {
        if !reactions.is_empty() {
            let reaction_map: serde_json::Map<String, serde_json::Value> = reactions
                .into_iter()
                .map(|(emoji, count)| (emoji, serde_json::json!(count)))
                .collect();
            if let serde_json::Value::Object(ref mut map) = msg {
                map.insert("reactions".into(), serde_json::json!(reaction_map));
            }
        }
    }
}

/// Enrich a `NewsRepost` item with a preview of the original post it
/// references — the repost's own payload only carries `original_id` /
/// `original_author` / an optional quote `comment`, none of which is a
/// title or body, so without this a repost card has nothing to render but
/// its header and action row (empty-looking, no link back to what was
/// reposted). Mirrors the `NewsComment` "parent context" enrichment in
/// `list_news` below. A missing, undecodable, deleted, or no-longer-visible
/// original degrades to `original_available: false` rather than leaking
/// content the caller shouldn't see or panicking on a dangling reference.
fn enrich_repost_json(
    map: &mut serde_json::Map<String, serde_json::Value>,
    envelope: &crate::messages::envelope::Envelope,
    state: &AppState,
    caller: Option<&str>,
) {
    let Ok(payload) = rmp_serde::from_slice::<crate::messages::types::NewsRepostPayload>(&envelope.payload) else {
        return;
    };
    map.insert("original_id".into(), serde_json::json!(hex::encode(payload.original_id)));
    if let Some(comment) = &payload.comment {
        map.insert("repost_comment".into(), serde_json::json!(comment));
    }

    let Ok(Some(orig_bytes)) = state.storage.get_message(&payload.original_id) else {
        map.insert("original_available".into(), serde_json::json!(false));
        return;
    };
    let Ok(orig_env) = rmp_serde::from_slice::<crate::messages::envelope::Envelope>(&orig_bytes) else {
        map.insert("original_available".into(), serde_json::json!(false));
        return;
    };
    let orig_author = state
        .identity
        .resolve(&orig_env.author)
        .unwrap_or_else(|_| orig_env.author.clone());
    if !news_item_visible(&state.storage, &state.identity, &orig_env, &orig_author, caller) {
        map.insert("original_available".into(), serde_json::json!(false));
        return;
    }

    map.insert("original_available".into(), serde_json::json!(true));
    map.insert("original_author".into(), serde_json::json!(orig_author));
    if state.storage.is_deleted(&payload.original_id).unwrap_or(false) {
        map.insert("original_deleted".into(), serde_json::json!(true));
        return;
    }
    if let Ok(orig_payload) =
        rmp_serde::from_slice::<crate::messages::types::NewsPostPayload>(&orig_env.payload)
    {
        if !orig_payload.title.is_empty() {
            map.insert("original_title".into(), serde_json::json!(orig_payload.title));
        }
        map.insert("original_content".into(), serde_json::json!(orig_payload.content));
        if let Some(att) = orig_payload.attachments.first() {
            map.insert(
                "original_attachment".into(),
                serde_json::json!({
                    "cid": att.cid,
                    "mime_type": att.mime_type,
                    "thumbnail_cid": att.thumbnail_cid,
                }),
            );
        }
    }
}

// --- Query parameters ---

#[derive(Debug, Deserialize)]
pub struct PaginationParams {
    pub page: Option<u32>,
    pub limit: Option<u32>,
    /// Hex-encoded `msg_id` cursor: return items strictly OLDER than this one
    /// (news/personal feeds only — other paginated handlers ignore it). The
    /// personal feed also still accepts a bare integer here as the legacy
    /// wall-clock-timestamp cursor.
    pub before: Option<String>,
    /// Hex-encoded `msg_id` cursor: return items strictly NEWER than this one
    /// (news/personal feeds only). If both `before` and `after` are supplied,
    /// `after` wins — same precedence as `MessageParams`.
    pub after: Option<String>,
    /// `GET /api/v1/news` only (l2-node 0.124.0+): restrict the feed to posts
    /// carrying this hashtag. Normalized to canonical form (protocol §3.5)
    /// before lookup. Ignored by every other paginated handler.
    #[serde(default)]
    pub tag: Option<String>,
    /// `GET /api/v1/news` only: comma-separated hashtags — the feed is the
    /// union of posts carrying ANY of them (each normalized, blanks/dupes
    /// dropped, capped at 50). Wins over `tag` if both are given.
    #[serde(default)]
    pub tags: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct MessageParams {
    pub before: Option<String>,
    /// Hex-encoded msg_id cursor: return messages strictly after this message.
    /// Mutually exclusive with `before`; if both provided, `after` takes precedence.
    pub after: Option<String>,
    pub limit: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub struct NotificationParams {
    pub since: Option<u64>,
    pub limit: Option<u32>,
    /// Filter to one notification type (e.g. `channel_invite`). Optional —
    /// without it, the endpoint mixes every type together, which starves a
    /// low-volume type (an invite) out of a busy wallet's page when
    /// higher-volume types (mentions in particular — every command
    /// invocation is also a mention) fill it first.
    #[serde(rename = "type")]
    pub notification_type: Option<String>,
}

#[cfg(test)]
mod notification_params_tests {
    //! `axum::extract::Query` deserializes via `serde_urlencoded` under the
    //! hood, not `serde_json` — this pins that the `#[serde(rename = "type")]`
    //! actually round-trips through THAT deserializer for a real `?type=...`
    //! query string, the one thing a unit test against the field directly
    //! (constructing a `NotificationParams` in Rust) could never catch, since
    //! it would never exercise the rename attribute or the URL-encoded form
    //! at all.
    use super::NotificationParams;

    #[test]
    fn type_param_deserializes_from_the_wire_query_string() {
        let params: NotificationParams =
            serde_urlencoded::from_str("since=100&limit=50&type=channel_invite").unwrap();
        assert_eq!(params.since, Some(100));
        assert_eq!(params.limit, Some(50));
        assert_eq!(params.notification_type.as_deref(), Some("channel_invite"));
    }

    #[test]
    fn type_param_is_optional() {
        let params: NotificationParams = serde_urlencoded::from_str("since=100").unwrap();
        assert_eq!(params.notification_type, None);
    }
}

#[derive(Debug, Deserialize)]
pub struct ModerationReportParams {
    pub target: String,
}

// --- Response types ---

#[derive(Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub version: &'static str,
    pub peers: u32,
    /// Whether this node can currently accept media uploads and serve
    /// media — i.e., an IPFS backend is configured AND reachable. A node
    /// can be configured-but-offline (the Kubo daemon isn't running), so
    /// this is a live capability signal, not a static config flag.
    /// Clients use it to disable the attach/upload UI and tell the user
    /// to switch to a media-capable node instead of failing on upload or
    /// rendering broken image placeholders. Older nodes omit this field;
    /// clients should treat its absence as "unknown" → assume available
    /// (preserves prior behavior).
    pub media_uploads: bool,
    /// This node's Ogmara `node_id` (anchorer identity). Exposed here so
    /// SDK clients can bind their auth signatures to this specific node
    /// (audit 2026-06-07 host-binding) from a single lightweight fetch.
    pub node_id: String,
    /// Klever network name ("testnet" / "mainnet"). The other half of the
    /// auth binding — a signature is valid only for this network + node_id.
    pub network: String,
    /// Protocol capabilities this node implements (l2-node 0.143.0+).
    /// `"key_commitment_v1"` = node-side key-epoch arbitration
    /// (`key_commitment`/`key_ts`, 409 conflicts, `GET
    /// /channels/{id}/key-commitment`, `GET /keys/{scope}?proof=1`).
    /// Clients refuse to establish private-channel epochs on nodes without it.
    /// `"pq_kem_v1"` (l2-node 0.156.0) = v2 device bindings with an X-Wing
    /// KEM key, hybrid wraps (`wrap_alg`/`kem_ct`), the activation cutover
    /// and dm-sync revision 2 (protocol §2.4, §8.1, §8.1.6, §8.5.5a).
    /// `"key_vault_v2"` (l2-node 0.156.0) = `KeyVaultSyncV2` (0x3A) and
    /// `GET /api/v1/key-vault-v2` (protocol §2.5.1).
    pub features: &'static [&'static str],
    /// This node's compiled `PQ_KEM_ACTIVATION_MS` (l2-node 0.156.0,
    /// diagnostic only; clients never adopt it). Omitted while the
    /// network's value is not set yet (testnet before plan Phase 7):
    /// `u64::MAX` would not survive a JSON number in JavaScript.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_kem_activation_ms: Option<u64>,
    // NOTE: the node operator's Klever wallet is deliberately NOT exposed
    // here. It lives on `GET /api/v1/registration/info` as `operator_address`,
    // which is the endpoint a client actually calls before registering.
    // `/health` is polled continuously by load balancers, uptime monitors and
    // status pages, so putting a funded wallet address on it would scatter it
    // through third-party logs that have no use for it — and for a node with
    // anchoring enabled but not yet registered on-chain, it would disclose an
    // address↔endpoint link that does not otherwise exist.
}

#[derive(Serialize)]
pub struct StatsResponse {
    pub node_id: String,
    pub network: String,
    pub contract_address: String,
    pub peers: u32,
    pub total_messages: u64,
    pub total_news_messages: u64,
    pub total_channel_messages: u64,
    pub total_channels: u64,
    pub total_users: u64,
    pub uptime_seconds: u64,
    pub protocol_version: u8,
    pub anchor_status: crate::storage::rocks::SelfAnchorStatus,
}

#[derive(Serialize)]
struct NodeEntry {
    node_id: String,
    /// libp2p PeerId (`12D3KooW...`) in base58. Populated for the
    /// local node (always) and for currently-connected discovered
    /// peers (from `ConnectedPeerInfo.peer_id`, set at Identify
    /// time). `None` for peers known only via cached PEER_DIRECTORY
    /// announcements where the libp2p binding isn't currently held.
    /// Consumers (website, SDK) use this to dedup against gossip
    /// records that key by libp2p PeerId rather than Ogmara node_id.
    #[serde(skip_serializing_if = "Option::is_none")]
    peer_id: Option<String>,
    api_endpoint: Option<String>,
    channels: Vec<u64>,
    user_count: u32,
    last_seen: u64,
    anchor_status: crate::storage::rocks::AnchorStatus,
}

#[derive(Serialize)]
pub struct MessageResponse {
    pub msg_id: String,
    /// Real-time GossipSub delivery outcome for endpoints that publish
    /// (B4 fix proper, l2-node 0.48.4). `"propagated"` = handed to the
    /// mesh; `"degraded"` = no mesh peer right now (message is stored
    /// and will reach peers via backfill/reconciliation); `"pending"` =
    /// outcome unknown (network task slow or unavailable). Omitted
    /// entirely for endpoints that don't gossip, so existing clients
    /// see no change. Advisory only — the message is always persisted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery: Option<&'static str>,
    /// Channel-scope `ChannelKeyEnvelope` only (l2-node 0.143.0):
    /// `"stored"` = the wrap was stored for its `(target, device, epoch)`;
    /// `"already_present"` = that slot already held the epoch's winning key
    /// (kept, first-write-wins). Omitted for every other message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_status: Option<&'static str>,
}

#[derive(Serialize)]
pub struct OkResponse {
    pub ok: bool,
}

// --- Public endpoint handlers ---

/// Feature flags advertised on `/health` (see `HealthResponse::features`).
// `pq_kem_v1` includes dm-sync revision 2, which withholds hybrid DM wraps
// and 0x3A from revision-1 (0.153–0.155) peers that would count them as
// Invalid; `key_vault_v2` = 0x3A + `GET /api/v1/key-vault-v2` (l2-node 0.156.0).
pub const NODE_FEATURES: &[&str] = &["key_commitment_v1", "pq_kem_v1", "key_vault_v2", "key_max_epoch_v1"];

/// GET /api/v1/health
pub async fn health(Extension(state): Extension<Arc<AppState>>) -> Json<HealthResponse> {
    // Live media capability: configured AND the Kubo daemon answers.
    // `is_available()` is cached (15s TTL) so polling /health stays cheap.
    let media_uploads = match &state.ipfs {
        Some(c) => c.is_available().await,
        None => false,
    };
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        peers: state.peer_count(),
        media_uploads,
        node_id: state.node_id.clone(),
        network: state.klever_network.clone(),
        features: NODE_FEATURES,
        pq_kem_activation_ms: Some(state.router.pq_activation_ms())
            .filter(|ms| *ms != u64::MAX),
    })
}

/// GET /api/v1/registration/info
///
/// Everything a client needs to build a `register` transaction: the live fee,
/// the split, and which address to credit. One call instead of making every
/// client hand-roll SC queries.
///
/// Public and unauthenticated — none of it is secret, and a client needs it
/// BEFORE it has an identity to authenticate with. Backed by a 60-second
/// cache so client polling cannot amplify into Klever RPC load.
///
/// `registration_fee` of 0 means registration is currently free, which is the
/// state of a deployed contract until its owner switches the fee on. A client
/// must still read this rather than assuming: the fee is governance-controlled
/// and changes with no client release.
pub async fn registration_info(
    Extension(state): Extension<Arc<AppState>>,
) -> impl IntoResponse {
    // Positive TTL. Registration parameters change only by governance vote, so
    // a minute-old answer is authoritative in practice.
    const CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(60);
    // Shorter negative TTL so the node recovers quickly once the RPC returns.
    // Without this, a failing upstream is never cached and every request pays
    // the full RPC timeout while holding the single-flight lock — turning an
    // outage into a serialized queue on a PUBLIC endpoint. Same guard, same
    // reason, as `network_bootstrap_candidates` below.
    const NEGATIVE_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(15);
    // Outer bound on a refresh, so a pathological RPC cannot pin the
    // single-flight lock for the full per-request timeout budget.
    const REFRESH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

    // Advertise the REMAINING freshness, not the full TTL. Emitting a flat
    // max-age on a cache hit that is already 59s old would let a downstream
    // cache hold it another 60s, doubling real client-visible staleness.
    fn header_for(age: std::time::Duration, ttl: std::time::Duration) -> String {
        let remaining = ttl.saturating_sub(age).as_secs();
        format!("public, max-age={}", remaining)
    }

    let contract = state.contract_address.clone();
    let url = state.klever_node_url.clone();

    // No contract configured on this node. Answered BEFORE the single-flight
    // lock: it needs no RPC, so serializing these requests would be waste.
    //
    // The fee is reported as `null`, NOT `"0"`. A client that pins its own
    // `contract_address` (which clients are required to do) may well be
    // talking to a contract that DOES charge a fee, so answering "0" here
    // would be read as "free" and produce a zero-value transaction that is
    // rejected on chain. `null` + `contract_configured: false` says the only
    // true thing: this node cannot tell you.
    if url.is_empty() || contract.is_empty() {
        let payload = serde_json::json!({
            "registration_fee": serde_json::Value::Null,
            "registration_fee_klv": serde_json::Value::Null,
            "node_fee_share_bps": serde_json::Value::Null,
            "operator_address": serde_json::Value::Null,
            "contract_address": serde_json::Value::Null,
            "network": state.klever_network,
            "contract_configured": false,
        });
        return (
            [(header::CACHE_CONTROL, header_for(
                std::time::Duration::ZERO, CACHE_TTL))],
            Json(payload),
        )
            .into_response();
    }

    // Fast path: cache hit under a read lock, so concurrent readers never
    // serialize behind each other.
    {
        let read = state.registration_info_cache.read().await;
        if let Some(cached) = read.as_ref() {
            let age = cached.generated_at.elapsed();
            let ttl = if cached.is_negative { NEGATIVE_CACHE_TTL } else { CACHE_TTL };
            if age < ttl {
                let status = if cached.is_negative {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::OK
                };
                return (
                    status,
                    [(header::CACHE_CONTROL, header_for(age, ttl))],
                    Json(cached.payload.clone()),
                )
                    .into_response();
            }
        }
    }

    // Single-flight: only one refresher runs the SC calls; the rest re-check
    // the cache after acquiring and reuse whatever it produced.
    let _guard = state.registration_info_refresh.lock().await;
    let stale = {
        let read = state.registration_info_cache.read().await;
        if let Some(cached) = read.as_ref() {
            let age = cached.generated_at.elapsed();
            let ttl = if cached.is_negative { NEGATIVE_CACHE_TTL } else { CACHE_TTL };
            if age < ttl {
                let status = if cached.is_negative {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::OK
                };
                return (
                    status,
                    [(header::CACHE_CONTROL, header_for(age, ttl))],
                    Json(cached.payload.clone()),
                )
                    .into_response();
            }
        }
        // Keep the last GOOD payload around — if the refresh below fails we
        // would rather serve a slightly stale but correct answer than 503 a
        // working registration flow over a transient RPC blip.
        read.as_ref()
            .filter(|c| !c.is_negative)
            .map(|c| c.payload.clone())
    };

    let http = &state.klever_view_http;
    let refresh = async {
        tokio::join!(
            crate::chain::sc_views::get_registration_fee(http, &url, &contract),
            crate::chain::sc_views::get_node_fee_share_bps(http, &url, &contract),
        )
    };

    let joined = tokio::time::timeout(REFRESH_TIMEOUT, refresh).await;

    // Both readers already map a contract-level `require` failure (including
    // an endpoint an older contract lacks) to 0. A TRANSPORT error is
    // different and must NOT be served as "registration is free" — a client
    // would then build a zero-value transaction and have it rejected on chain.
    let (fee, bps) = match joined {
        Ok((Ok(f), Ok(b))) => (f, b),
        Ok((Err(_), _)) | Ok((_, Err(_))) | Err(_) => {
            // Prefer a stale-but-real answer over an error. Registration
            // parameters change only by governance vote, so a slightly old
            // value is authoritative in practice and far better than 503-ing
            // a working registration flow over a transient blip.
            if let Some(payload) = stale {
                // Re-stamp the entry. Without this the cached value stays
                // permanently past its TTL, so EVERY subsequent request
                // re-acquires the single-flight lock and pays another full
                // refresh attempt — precisely the serialized-queue pathology
                // the negative cache exists to prevent, just on the stale
                // branch instead of the cold one. Held for the negative TTL:
                // long enough to stop the stampede, short enough to pick the
                // real value back up quickly once the RPC recovers.
                {
                    let mut write = state.registration_info_cache.write().await;
                    *write = Some(crate::api::state::CachedRegistrationInfo {
                        payload: payload.clone(),
                        generated_at: std::time::Instant::now(),
                        // NOT negative: this payload is real data, and must
                        // keep being served with 200 rather than 503.
                        is_negative: false,
                    });
                }
                return (
                    [(header::CACHE_CONTROL, header_for(
                        std::time::Duration::ZERO, NEGATIVE_CACHE_TTL))],
                    Json(payload),
                )
                    .into_response();
            }
            // Nothing usable cached — negative-cache the failure so a
            // continuing outage costs one RPC attempt per NEGATIVE_CACHE_TTL
            // rather than one per request.
            let payload = serde_json::json!({
                "error": "could not read registration parameters from the contract",
            });
            {
                let mut write = state.registration_info_cache.write().await;
                *write = Some(crate::api::state::CachedRegistrationInfo {
                    payload: payload.clone(),
                    generated_at: std::time::Instant::now(),
                    is_negative: true,
                });
            }
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::CACHE_CONTROL, header_for(
                    std::time::Duration::ZERO, NEGATIVE_CACHE_TTL))],
                Json(payload),
            )
                .into_response();
        }
    };

    let payload = serde_json::json!({
        "registration_fee": fee.to_string(),
        "registration_fee_klv": crate::util::format_klv_amount(fee),
        "node_fee_share_bps": bps,
        "operator_address": state.anchor_wallet_address,
        "contract_address": contract,
        "network": state.klever_network,
        "contract_configured": true,
    });

    {
        let mut write = state.registration_info_cache.write().await;
        *write = Some(crate::api::state::CachedRegistrationInfo {
            payload: payload.clone(),
            generated_at: std::time::Instant::now(),
            is_negative: false,
        });
    }

    (
        [(header::CACHE_CONTROL, header_for(std::time::Duration::ZERO, CACHE_TTL))],
        Json(payload),
    )
        .into_response()
}

/// GET /api/v1/network/stats
pub async fn network_stats(Extension(state): Extension<Arc<AppState>>) -> Json<StatsResponse> {
    let uptime = state.started_at.elapsed().as_secs();
    let anchor_status = state.storage.get_self_anchor_status(&state.node_id).unwrap_or_else(|_| {
        crate::storage::rocks::SelfAnchorStatus {
            is_anchorer: false,
            last_anchor_height: None,
            last_anchor_age_seconds: None,
            total_anchors: 0,
            anchoring_since: None,
        }
    });
    let total_messages = state.storage.get_stat(state_keys::TOTAL_MESSAGES).unwrap_or(0);
    let total_news_messages = state.storage.get_stat(state_keys::TOTAL_NEWS_MESSAGES).unwrap_or(0);
    let total_channel_messages = state.storage.get_stat(state_keys::TOTAL_CHANNEL_MESSAGES).unwrap_or(0);
    let total_users = state.storage.get_stat(state_keys::TOTAL_USERS).unwrap_or(0);
    let total_channels = state.storage.get_stat(state_keys::TOTAL_CHANNELS).unwrap_or(0);

    Json(StatsResponse {
        node_id: state.node_id.clone(),
        network: state.klever_network.clone(),
        contract_address: state.contract_address.clone(),
        peers: state.peer_count(),
        total_messages,
        total_news_messages,
        total_channel_messages,
        total_channels,
        total_users,
        uptime_seconds: uptime,
        protocol_version: crate::messages::envelope::PROTOCOL_VERSION,
        anchor_status,
    })
}

/// GET /api/v1/network/nodes
pub async fn network_nodes(
    Extension(state): Extension<Arc<AppState>>,
    Query(params): Query<PaginationParams>,
) -> impl IntoResponse {
    let limit = params.limit.unwrap_or(100).min(500) as usize;

    // Build self entry — this node always appears first
    let self_user_count = state.storage.get_stat(state_keys::TOTAL_USERS).unwrap_or(0) as u32;
    // Security-audit finding (2026-10-06): this is a NO-AUTH endpoint, and
    // private channel ids used to be listed here unfiltered — trivially
    // enumerable (every key > `PRIVATE_CHANNEL_ID_FLOOR`, which is itself
    // public knowledge), which meaningfully weakens the private-channel
    // identity-binding fix: an attacker who can enumerate N real private
    // ids searches a single Keccak stream against all of them at once,
    // cutting the expected cost of forging a hit from ~2^53 to ~2^53/N.
    // `list_channels`/`get_channel` already correctly restrict private
    // channels to members — this endpoint just never applied the same
    // rule. Filtering by raw id value (not a second per-row metadata
    // read) is exact and cheap for any row `validate_channel_create` has
    // ever validated — it enforces the INVERSE bound for every non-
    // Private channel, so "id is above the floor" and "channel_type ==
    // Private" are equivalent there. NOT exact for a legacy row written
    // before the floor existed (`chain::scanner`'s pre-floor-collision
    // handling): a pre-floor Private channel's id can still read as
    // "public" here and leak. Honest client derivation lands above the
    // floor with overwhelming probability, so the residual exposure is
    // small, but it is real — see `types::PRIVATE_CHANNEL_ID_FLOOR`'s doc.
    let self_channels: Vec<u64> = state
        .storage
        .prefix_iter_cf(cf::CHANNELS, &[], 10_000)
        .unwrap_or_default()
        .iter()
        .filter_map(|(key, _)| {
            if key.len() >= 8 {
                Some(u64::from_be_bytes(key[..8].try_into().ok()?))
            } else {
                None
            }
        })
        .filter(|id| crate::messages::types::is_public_channel_id(*id))
        .collect();
    let self_anchor_status = state.storage.compute_anchor_status(&state.node_id).unwrap_or_else(|_| {
        crate::storage::rocks::AnchorStatus {
            verified: false,
            level: "none".to_string(),
            last_anchor_age_seconds: None,
            anchoring_since: None,
            total_anchors: 0,
        }
    });
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    // Build a node_id → libp2p peer_id lookup from the currently-
    // connected peers map. This binding is known at Identify time
    // (see network/mod.rs); we use it to attach a `peer_id` to each
    // NodeEntry so consumers can dedup against presence-gossip rows
    // (which key by libp2p PeerId). PEER_DIRECTORY entries whose
    // peer is not currently connected get `peer_id: None`.
    let peer_id_by_node_id: std::collections::HashMap<String, String> =
        state.connected_peers.read()
            .map(|m| m.iter().map(|(k, v)| (k.clone(), v.peer_id.clone())).collect())
            .unwrap_or_default();

    let self_entry = NodeEntry {
        node_id: state.node_id.clone(),
        peer_id: Some(state.network_peer_id.clone()),
        api_endpoint: state.public_url.clone(),
        channels: self_channels,
        user_count: self_user_count,
        last_seen: now_ms,
        anchor_status: self_anchor_status,
    };

    // Presence-gossip fallback for `api_endpoint` (audit follow-up 2026-06-09).
    // The modern presence layer carries each peer's `public_url` and propagates
    // reliably, whereas the legacy `NodeAnnouncement` → PEER_DIRECTORY path may
    // lag (or a peer may be known only as a bare libp2p connection). Build a
    // `peer_id -> public_url` map so peers always surface a usable endpoint for
    // clients, instead of `null`. Keyed by base58 libp2p PeerId.
    let presence_endpoints: std::collections::HashMap<String, String> =
        if let Some(mgr) = state.presence_manager.clone() {
            mgr.cache()
                .snapshot()
                .await
                .into_iter()
                .filter_map(|c| {
                    c.record
                        .public_url
                        .filter(|u| !u.is_empty())
                        .map(|u| (c.record.peer_id, u))
                })
                .collect()
        } else {
            std::collections::HashMap::new()
        };

    match state.storage.prefix_iter_cf(cf::PEER_DIRECTORY, &[], limit) {
        Ok(entries) => {
            let mut nodes: Vec<NodeEntry> = Vec::with_capacity(entries.len() + 1);
            nodes.push(self_entry);

            for (_, v) in entries {
                let entry = (|| {
                    let ann: serde_json::Value = serde_json::from_slice(&v).ok()?;
                    let node_id = ann.get("node_id")?.as_str()?.to_string();
                    // Skip if this is our own node (avoid duplicate)
                    if node_id == state.node_id {
                        return None;
                    }
                    let last_seen = ann.get("last_seen").and_then(|v| v.as_u64()).unwrap_or(0);
                    let ttl_seconds = ann.get("ttl_seconds").and_then(|v| v.as_u64()).unwrap_or(600);
                    // Filter stale entries (last_seen + TTL exceeded)
                    if now_ms > last_seen + ttl_seconds * 1000 {
                        return None;
                    }
                    let api_endpoint = ann.get("api_endpoint").and_then(|v| v.as_str()).map(String::from);
                    // Defense-in-depth (2026-10-06): the sender is now
                    // fixed to never announce a private channel_id
                    // (`NetworkService::publish_node_announcement`), but
                    // never trust a gossiped peer's own claim about what
                    // it's omitted — filter here too, same as `self_channels`
                    // above.
                    let channels: Vec<u64> = ann.get("channels")
                        .and_then(|v| v.as_array())
                        .map(|arr| arr.iter()
                            .filter_map(|v| v.as_u64())
                            .filter(|id| crate::messages::types::is_public_channel_id(*id))
                            .collect())
                        .unwrap_or_default();
                    let user_count = ann.get("user_count").and_then(|v| v.as_u64()).unwrap_or(0) as u32;

                    let anchor_status = state.storage.compute_anchor_status(&node_id).unwrap_or_else(|_| {
                        crate::storage::rocks::AnchorStatus {
                            verified: false,
                            level: "none".to_string(),
                            last_anchor_age_seconds: None,
                            anchoring_since: None,
                            total_anchors: 0,
                        }
                    });

                    let peer_id = peer_id_by_node_id.get(&node_id).cloned();
                    // Fall back to the presence-gossip public_url when the
                    // NodeAnnouncement carried no api_endpoint (audit 2026-06-09).
                    let api_endpoint = api_endpoint.or_else(|| {
                        peer_id.as_ref().and_then(|p| presence_endpoints.get(p).cloned())
                    });

                    Some(NodeEntry {
                        node_id,
                        peer_id,
                        api_endpoint,
                        channels,
                        user_count,
                        last_seen,
                        anchor_status,
                    })
                })();
                if let Some(entry) = entry {
                    nodes.push(entry);
                }
            }

            // Include connected Ogmara peers that aren't in the PEER_DIRECTORY yet
            // (e.g. peers whose NodeAnnouncement hasn't arrived via GossipSub)
            // Note: do not hold this lock across .await points
            if let Ok(connected) = state.connected_peers.read() {
                let known_ids: std::collections::HashSet<String> =
                    nodes.iter().map(|n| n.node_id.clone()).collect();
                for (node_id, info) in connected.iter() {
                    if known_ids.contains(node_id) {
                        continue;
                    }
                    nodes.push(NodeEntry {
                        node_id: node_id.clone(),
                        peer_id: Some(info.peer_id.clone()),
                        // Presence-gossip endpoint (audit 2026-06-09): a peer
                        // known only as a bare libp2p connection still has a
                        // usable public_url from presence — surface it instead
                        // of null so clients can use this node.
                        api_endpoint: presence_endpoints.get(&info.peer_id).cloned(),
                        channels: vec![],
                        user_count: 0,
                        last_seen: now_ms,
                        anchor_status: state.storage.compute_anchor_status(node_id).unwrap_or_else(|_| {
                            crate::storage::rocks::AnchorStatus {
                                verified: false,
                                level: "none".to_string(),
                                last_anchor_age_seconds: None,
                                anchoring_since: None,
                                total_anchors: 0,
                            }
                        }),
                    });
                }
            }

            let total = nodes.len();
            Json(serde_json::json!({
                "nodes": nodes,
                "total": total,
                "page": params.page.unwrap_or(1),
            })).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "Storage error listing nodes");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// 5-minute positive TTL per spec 13 §4.5. Constant rather than
/// configurable because the spec ties it to client behaviour
/// (clients are told 300s in the response body); changing it
/// without a coordinated client update would just produce
/// stale-cache mismatches.
const BOOTSTRAP_CANDIDATES_TTL: std::time::Duration = std::time::Duration::from_secs(300);

/// GET /api/v1/network/discovery/bootstrap-candidates
///
/// Public, no auth (spec 13 §4.5). Returns the node's union of known
/// bootstrap candidates across three tiers:
///   - **tier 1 — peer book** (`PEER_DIRECTORY` CF, persisted peers
///     dialed in prior sessions). `last_anchor_at` is null — the book
///     doesn't track anchor recency.
///   - **tier 2 — config** (`[network] bootstrap_nodes`). Same null
///     `last_anchor_at` semantics.
///   - **tier 3 — SC registry** (`getActiveNodes` + `getNodeMetadata`).
///     `last_anchor_at` is the on-chain timestamp.
///
/// Dedupes by exact multiaddr string. Collisions across tiers resolved
/// by: highest `last_anchor_at` wins (null treated as 0); on tie,
/// SC > book > config (locked v0.46.0 plan OPEN 4 resolution,
/// 2026-05-17). The winning entry's source label is reported.
/// Different multiaddrs sharing the same peer_id (TCP + QUIC variants)
/// are intentionally preserved as separate entries — SDK consumers
/// want both transports to dial.
///
/// Response cached for 5 minutes (spec 13 §4.5). Concurrent
/// regenerations serialized via async Mutex so a thundering herd
/// doesn't trigger N parallel SC RPC bursts.
///
/// Filters per spec 13 §7 (tier 3 only):
///   - Skip entries whose `last_anchor_at` is older than
///     `[network.discovery] max_peer_staleness_days`.
///   - Skip the node's own registration (the caller already knows
///     about us).
///   - Skip entries whose `getNodeMetadata` is empty (privacy profile
///     — operator opted out of publication; spec 13 §6).
///
/// Sort: entries with non-null `last_anchor_at` first (desc); then
/// null entries by source order [book, config]. Capped at 256 total.
///
/// When SC is unconfigured or the RPC fan-out fails / times out, tier
/// 1+2 entries are still emitted with a `source_note` describing the
/// SC condition; cache TTL drops to 60s for fast recovery.
pub async fn network_bootstrap_candidates(
    Extension(state): Extension<Arc<AppState>>,
) -> impl IntoResponse {
    const CACHE_TTL: std::time::Duration = BOOTSTRAP_CANDIDATES_TTL;
    // Shorter negative TTL — when the upstream is unhealthy and we
    // serve an empty body, we want to recover quickly after the RPC
    // comes back online (Security Audit N3 / Code Audit W1 follow-up).
    const NEGATIVE_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(60);
    // Outer timeout around the whole refresh — a pathological Klever
    // RPC can otherwise keep the refresh task running for ~64 min
    // (256 metadata calls × 15s each). Surfaces as the negative-TTL
    // empty payload.
    const REFRESH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
    let max_age_header = format!("public, max-age={}", CACHE_TTL.as_secs());

    // Fast path: cache hit under a read lock. Concurrent hits never
    // serialize (Code Audit W1 + Security Audit W2 fix).
    {
        let read = state.bootstrap_candidates_cache.read().await;
        if let Some(cached) = read.as_ref() {
            if cached.generated_at.elapsed() < CACHE_TTL {
                return (
                    [(header::CACHE_CONTROL, max_age_header.clone())],
                    Json(cached.payload.clone()),
                )
                    .into_response();
            }
        }
    }

    // Cache miss / stale — try to win the refresh slot. Single-flight
    // gate: many readers can wait here, but only one actually runs
    // the SC RPC fan-out.
    let _refresh_guard = state.bootstrap_candidates_refresh.lock().await;
    // Re-check the cache after acquiring — a sibling refresh may
    // have just populated it. (This is the standard double-checked
    // locking pattern for async caches and the reason we serialize
    // only refreshers, never readers.)
    {
        let read = state.bootstrap_candidates_cache.read().await;
        if let Some(cached) = read.as_ref() {
            if cached.generated_at.elapsed() < CACHE_TTL {
                return (
                    [(header::CACHE_CONTROL, max_age_header.clone())],
                    Json(cached.payload.clone()),
                )
                    .into_response();
            }
        }
    }

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    // Helper closure to record a payload into the cache and return
    // the response — used by every termination branch below.
    async fn cache_and_respond(
        state: &Arc<AppState>,
        payload: serde_json::Value,
        ttl_for_freshness: std::time::Duration,
        max_age_header: String,
        sc_peers: Option<ScPeersRead>,
    ) -> axum::response::Response {
        // The "freshness duration" is used to set the Instant such
        // that elapsed-since-write < TTL behaves correctly for both
        // the positive (5min) and negative (60s) cache cases. We
        // backdate `generated_at` by (CACHE_TTL - ttl_for_freshness)
        // to achieve the effective shorter TTL while keeping a
        // single comparison on the read side.
        let backdate = CACHE_TTL.checked_sub(ttl_for_freshness).unwrap_or_default();
        let mut write = state.bootstrap_candidates_cache.write().await;
        // A failed read says nothing about who is registered.
        let old = write.take().map(|old| old.sc_peers).unwrap_or_default();
        let sc_peers = match sc_peers {
            Some(read) => read.over(old),
            None => old,
        };
        *write = Some(crate::api::state::CachedBootstrapCandidates {
            sc_peers,
            payload: payload.clone(),
            generated_at: std::time::Instant::now()
                .checked_sub(backdate)
                .unwrap_or_else(std::time::Instant::now),
        });
        drop(write);
        (
            [(header::CACHE_CONTROL, max_age_header)],
            Json(payload),
        )
            .into_response()
    }

    // Gather tier 1 (peer book) and tier 2 (config) synchronously —
    // both are local reads (RocksDB prefix iter, in-memory Vec) and
    // never need a network RPC. Doing this OUTSIDE the SC timeout
    // means we always have a useful response even when the on-chain
    // registry is unreachable (spec 13 §4.5 union requirement).
    let book = gather_book_candidates(&state);
    let config = gather_config_candidates(&state);

    // Tier 3 (SC) — wrapped in an outer timeout so a wedged Klever
    // RPC can't pin the refresh slot for the worst-case ~64 minutes
    // (256 metadata calls × 15s each; Code Audit W1 + Security Audit
    // W2 fix). On unconfigured / failure / timeout we still serve
    // tier 1+2 with a `source_note` describing the SC condition.
    //
    // Isolated-subnet mode (l2-node 0.46.5+, spec 13 §4.2): when
    // `[network.sc_discovery] enabled = false`, skip the SC call
    // path entirely so this handler does not generate any Klever
    // RPC traffic from the discovery surface. Audit invariant for
    // operators in regions where Klever endpoints must not be
    // queried.
    let (sc, sc_failure_note) = if !state.sc_discovery_enabled {
        (
            ScView::default(),
            Some(
                "sc_discovery disabled (isolated-subnet mode — the on-chain \
                 registry is not queried by this node)"
                    .to_string(),
            ),
        )
    } else if state.klever_node_url.is_empty() || state.contract_address.is_empty() {
        (
            ScView::default(),
            Some("this node is not configured to query the on-chain registry".to_string()),
        )
    } else {
        match tokio::time::timeout(REFRESH_TIMEOUT, gather_sc_candidates(&state)).await {
            Ok(Ok(view)) => (view, None),
            Ok(Err(reason)) => {
                tracing::debug!(reason = %reason, "bootstrap-candidates: SC fan-out failed");
                (ScView::default(), Some(reason))
            }
            Err(_elapsed) => {
                tracing::warn!(
                    timeout_secs = REFRESH_TIMEOUT.as_secs(),
                    "bootstrap-candidates: SC fan-out timed out"
                );
                (ScView::default(), Some("refresh budget exceeded".to_string()))
            }
        }
    };

    // The list was readable, but no address of any node on it.
    let sc_failure_note = sc_failure_note.or_else(|| {
        (!sc.peers.0.is_empty() && sc.peers.0.values().all(Option::is_none))
            .then(|| "on-chain registry temporarily unavailable".to_string())
    });
    let sc_peers = sc_failure_note.is_none().then_some(sc.peers);
    let candidates = merge_candidates(book, config, sc.candidates);

    // Positive TTL when SC contributed; negative TTL when SC was
    // unavailable so we re-poll soon. Tier 1+2 are stable within
    // either window — the shorter TTL just speeds SC recovery.
    let ttl = if sc_failure_note.is_some() {
        NEGATIVE_CACHE_TTL
    } else {
        CACHE_TTL
    };
    let mut payload = serde_json::json!({
        "candidates": candidates,
        "generated_at": now_unix,
        "cache_ttl_seconds": ttl.as_secs(),
    });
    if let Some(note) = sc_failure_note {
        payload["source_note"] = serde_json::Value::String(note);
    }
    cache_and_respond(&state, payload, ttl, max_age_header, sc_peers).await
}

/// Internal candidate type carried through the merge pipeline. Built
/// per-tier by the `gather_*_candidates` helpers and turned into JSON
/// by `merge_candidates` after dedupe + sort + cap.
#[derive(Debug, Clone)]
struct CandidateEntry {
    multiaddr: String,
    peer_id: Option<String>,
    last_anchor_at: Option<u64>,
    /// Tier label — `"book"`, `"config"`, or `"sc"`.
    source: &'static str,
    paused: bool,
    /// Set only for SC-tier entries (the on-chain wallet that
    /// published the multiaddr). `None` for book/config — those
    /// tiers carry no wallet binding.
    owner_address: Option<String>,
    /// Coarse transport tag derived from the multiaddr's protocol
    /// stack (spec 13 §4.5, l2-node 0.46.5+). One of `"clearnet"`,
    /// `"onion"`, `"i2p"`, `"unknown"`. SDK consumers use this to
    /// filter peer candidates by reachability profile without
    /// re-parsing the multiaddr; dashboards surface a "high-
    /// resilience mode available" indicator when at least one peer
    /// reports `"onion"`.
    transport: &'static str,
}

impl CandidateEntry {
    fn into_json(self) -> serde_json::Value {
        let mut v = serde_json::json!({
            "multiaddr": self.multiaddr,
            "peer_id": self.peer_id,
            "last_anchor_at": self.last_anchor_at,
            "source": self.source,
            "paused": self.paused,
            "transport": self.transport,
        });
        if let Some(owner) = self.owner_address {
            v["owner_address"] = serde_json::Value::String(owner);
        }
        v
    }
}

/// Reject multiaddr strings that exceed 256 bytes or contain any
/// non-printable-ASCII byte. Applied uniformly across all three tiers
/// — defense against a future SC bug or hostile chain returning
/// oversized payloads, AND against operator-config typos that smuggle
/// control characters into the response.
///
/// The full byte filter (`0x20..=0x7e` only) is intentionally narrower
/// than just stripping ASCII controls: real libp2p multiaddrs are
/// ASCII per spec (DNS names use Punycode for IDN, /p2p/ payloads
/// are base58, /onion3/ is lowercase base32). Permitting bytes ≥ 0x80
/// would let a hostile SC publish multiaddrs containing bidi-override
/// / zero-width / RTL marks that render deceptively in operator
/// dashboards or terminals (Phase A Security Audit N2 v0.46.0).
fn sanitize_multiaddr_str(s: &str) -> bool {
    const MAX_MULTIADDR_LEN: usize = 256;
    s.len() <= MAX_MULTIADDR_LEN && s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// Extract the `/p2p/<peer_id>` suffix from a multiaddr string, if
/// parseable. Returns `None` for malformed multiaddrs or those without
/// a `/p2p/` component (legal but unhelpful for the dedupe key).
fn extract_peer_id(multiaddr_str: &str) -> Option<String> {
    multiaddr_str
        .parse::<libp2p::Multiaddr>()
        .ok()
        .and_then(|m| {
            m.iter().find_map(|p| {
                if let libp2p::multiaddr::Protocol::P2p(id) = p {
                    Some(id.to_string())
                } else {
                    None
                }
            })
        })
}

/// Tier 1 — read `PEER_DIRECTORY` (key `pa:<peer_id>` → multiaddr).
/// Capped at the same 256 as the persistence cap (`network/mod.rs`
/// `persist_peer_addr`). `last_anchor_at` is always `None` — the book
/// does not track anchor recency.
fn gather_book_candidates(state: &Arc<AppState>) -> Vec<CandidateEntry> {
    const PEER_ADDR_PREFIX: &[u8] = b"pa:";
    const MAX_BOOK_ENTRIES: usize = 256;
    let rows = match state.storage.prefix_iter_cf(
        crate::storage::schema::cf::PEER_DIRECTORY,
        PEER_ADDR_PREFIX,
        MAX_BOOK_ENTRIES,
    ) {
        Ok(r) => r,
        Err(e) => {
            tracing::debug!(error = %e, "bootstrap-candidates: peer-book read failed");
            return Vec::new();
        }
    };
    let mut out = Vec::with_capacity(rows.len());
    for (key, value) in rows {
        // Key shape: `pa:<peer_id_str>`. Strip prefix AND require
        // the suffix decodes as UTF-8 — both are guaranteed by the
        // writer (`network/mod.rs::persist_peer_addr`), so a failure
        // means a corrupt row. Skip entirely rather than emit with
        // `peer_id: None`, which would silently break the dedupe
        // contract that callers rely on (Phase A Code Audit W2).
        let Some(peer_id) = key
            .strip_prefix(PEER_ADDR_PREFIX)
            .and_then(|suffix| std::str::from_utf8(suffix).ok())
            .map(|s| s.to_string())
        else {
            continue;
        };
        let multiaddr_str = match std::str::from_utf8(&value) {
            Ok(s) => s.to_string(),
            Err(_) => continue,
        };
        if !sanitize_multiaddr_str(&multiaddr_str) {
            continue;
        }
        let transport =
            crate::chain::sc_views::classify_transport(&multiaddr_str).as_str();
        out.push(CandidateEntry {
            multiaddr: multiaddr_str,
            peer_id: Some(peer_id),
            last_anchor_at: None,
            source: "book",
            paused: false,
            owner_address: None,
            transport,
        });
    }
    out
}

/// Tier 2 — convert `[network] bootstrap_nodes` (snapshotted into
/// `AppState` at startup) to candidate entries. Multiaddrs without
/// a parseable `/p2p/` are still emitted so libp2p clients can dial
/// them; `peer_id` is then `None` (which also disables cross-tier
/// dedupe for that entry — acceptable because dedupe is by multiaddr
/// string, not by peer_id).
///
/// Capped at 256 entries to mirror the tier-1 cap. Defense against an
/// operator-misconfig that pastes a 100k-entry list, which would
/// otherwise push 100k allocations through `merge_candidates` before
/// the final 256-truncate (Phase A Security Audit W1).
fn gather_config_candidates(state: &Arc<AppState>) -> Vec<CandidateEntry> {
    const MAX_CONFIG_ENTRIES: usize = 256;
    let take = state.bootstrap_nodes.len().min(MAX_CONFIG_ENTRIES);
    let mut out = Vec::with_capacity(take);
    for raw in state.bootstrap_nodes.iter().take(MAX_CONFIG_ENTRIES) {
        if !sanitize_multiaddr_str(raw) {
            continue;
        }
        let transport = crate::chain::sc_views::classify_transport(raw).as_str();
        out.push(CandidateEntry {
            multiaddr: raw.clone(),
            peer_id: extract_peer_id(raw),
            last_anchor_at: None,
            source: "config",
            paused: false,
            owner_address: None,
            transport,
        });
    }
    out
}

/// What one read of the on-chain registry gave.
#[derive(Default)]
struct ScView {
    /// Peers to dial; this node is left out.
    candidates: Vec<CandidateEntry>,
    /// PeerIds the registered nodes publish; this node is included.
    peers: ScPeersRead,
}

/// PeerIds by the wallet that published them. `None`: registered, but its
/// addresses could not be read.
#[derive(Default)]
struct ScPeersRead(std::collections::HashMap<String, Option<Vec<String>>>);

impl ScPeersRead {
    /// Replace what was known before. A wallet whose addresses could not be
    /// read keeps its old entry with the old time; one that is no longer
    /// registered is dropped.
    fn over(
        self,
        mut old: std::collections::HashMap<String, crate::api::state::ScPeerIds>,
    ) -> std::collections::HashMap<String, crate::api::state::ScPeerIds> {
        let read_at = std::time::Instant::now();
        self.0
            .into_iter()
            .filter_map(|(owner, ids)| {
                let entry = match ids {
                    Some(ids) => crate::api::state::ScPeerIds { ids, read_at },
                    None => old.remove(&owner)?,
                };
                Some((owner, entry))
            })
            .collect()
    }
}

impl ScView {
    /// Take in the published addresses of one registered node.
    fn add(&mut self, owner: &str, last_anchor_at: u64, multiaddrs: Vec<String>, is_self: bool) {
        let mut ids = Vec::new();
        for multiaddr in multiaddrs {
            if !sanitize_multiaddr_str(&multiaddr) {
                continue;
            }
            let peer_id = extract_peer_id(&multiaddr);
            ids.extend(peer_id.clone());
            if is_self {
                continue;
            }
            let transport = crate::chain::sc_views::classify_transport(&multiaddr).as_str();
            self.candidates.push(CandidateEntry {
                peer_id,
                multiaddr,
                last_anchor_at: Some(last_anchor_at),
                source: "sc",
                // getActiveNodes excludes paused entries server-side
                // (spec 12 §2.10), so we surface a hard false rather
                // than recheck isNodePaused per candidate.
                paused: false,
                owner_address: Some(owner.to_string()),
                transport,
            });
        }
        self.peers.0.insert(owner.to_string(), Some(ids));
    }
}

/// Tier 3 — page `getActiveNodes`, fetch metadata per candidate,
/// build entries. Returns `Err(reason)` on hard SC failure so the
/// handler can surface it as `source_note` while still serving tier
/// 1+2.
async fn gather_sc_candidates(
    state: &Arc<AppState>,
) -> Result<ScView, String> {
    // Leaves the caller's timeout some room, so that what was read counts.
    const READ_TIME: std::time::Duration = std::time::Duration::from_secs(25);
    let deadline = std::time::Instant::now() + READ_TIME;

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let staleness_cutoff = now_unix.saturating_sub(state.max_peer_staleness_secs);

    // Stale entries are left out before their addresses are read.
    let mut nodes = crate::chain::sc_views::list_active_nodes(
        &state.klever_view_http,
        &state.klever_node_url,
        &state.contract_address,
        staleness_cutoff.max(1),
    )
    .await
    .map_err(|e| {
        tracing::debug!(error = %e, "bootstrap-candidates: getActiveNodes failed");
        "on-chain registry temporarily unavailable".to_string()
    })?;
    // If the time is too short for all, each read covers others, and the
    // rest keep what is known about them (`ScPeersRead::over`).
    {
        use rand::seq::SliceRandom;
        nodes.shuffle(&mut rand::thread_rng());
    }

    let mut view = ScView::default();
    let read = crate::chain::sc_views::get_metadata_of(
        &state.klever_view_http,
        &state.klever_node_url,
        &state.contract_address,
        nodes,
        deadline,
    )
    .await;
    for (cand, multiaddrs) in read {
        let multiaddrs = match multiaddrs {
            Ok(addrs) => addrs,
            // Not a failure of the whole read: one operator with unreadable
            // addresses must not block all others.
            Err(e) => {
                tracing::debug!(error = %e, "bootstrap-candidates: getNodeMetadata failed");
                view.peers.0.insert(cand.address, None);
                continue;
            }
        };
        // Empty: privacy profile — operator chose not to publish (§6).
        let is_self = cand.address == state.node_address;
        view.add(&cand.address, cand.last_anchor_at, multiaddrs, is_self);
    }

    Ok(view)
}

/// Source ranking for tie-break when two entries share an identical
/// multiaddr AND identical `last_anchor_at` (including both being
/// `None`/0). Higher rank wins. Locked v0.46.0 plan OPEN 4 resolution
/// (2026-05-17): SC > book > config.
fn source_rank(s: &str) -> u8 {
    match s {
        "sc" => 2,
        "book" => 1,
        "config" => 0,
        _ => 0,
    }
}

/// Merge tier 1/2/3 candidate vectors into the final JSON list.
///
/// Dedupe key is the **exact multiaddr string** — a stronger key than
/// the spec 13 §4.5 model wording "by `(peer_id, transport)`". The
/// multiaddr embeds both the peer_id (`/p2p/<id>`) and the transport
/// (`/tcp/<port>` vs `/udp/<port>/quic-v1`), so the full-string key
/// entails the `(peer_id, transport)` model: TCP+QUIC variants of the
/// same peer have distinct multiaddrs and survive dedupe, while two
/// identical multiaddrs collapse. Collisions across tiers resolved
/// by: higher `last_anchor_at` wins (`None` treated as 0); on tie,
/// `source_rank` decides (SC > book > config).
///
/// Sort: entries with non-null `last_anchor_at` first, descending;
/// then null entries by `source_rank` descending (book before config)
/// for a stable, predictable dial order. Capped at 256.
fn merge_candidates(
    book: Vec<CandidateEntry>,
    config: Vec<CandidateEntry>,
    sc: Vec<CandidateEntry>,
) -> Vec<serde_json::Value> {
    const MAX_TOTAL_ENTRIES: usize = 256;
    use std::collections::HashMap;
    let mut by_multiaddr: HashMap<String, CandidateEntry> = HashMap::new();
    for entry in sc.into_iter().chain(book.into_iter()).chain(config.into_iter()) {
        match by_multiaddr.get(&entry.multiaddr) {
            None => {
                by_multiaddr.insert(entry.multiaddr.clone(), entry);
            }
            Some(existing) => {
                let existing_anchor = existing.last_anchor_at.unwrap_or(0);
                let new_anchor = entry.last_anchor_at.unwrap_or(0);
                let new_wins = new_anchor > existing_anchor
                    || (new_anchor == existing_anchor
                        && source_rank(entry.source) > source_rank(existing.source));
                if new_wins {
                    by_multiaddr.insert(entry.multiaddr.clone(), entry);
                }
            }
        }
    }

    let mut merged: Vec<CandidateEntry> = by_multiaddr.into_values().collect();
    merged.sort_by(|a, b| match (a.last_anchor_at, b.last_anchor_at) {
        (Some(ta), Some(tb)) => tb.cmp(&ta),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => source_rank(b.source).cmp(&source_rank(a.source)),
    });
    merged.truncate(MAX_TOTAL_ENTRIES);
    merged.into_iter().map(CandidateEntry::into_json).collect()
}

/// GET /api/v1/channels
///
/// Returns public/read-public channels for everyone. Private channels (type 2)
/// are only included for authenticated users who are a member of that channel.
pub async fn list_channels(
    Extension(state): Extension<Arc<AppState>>,
    auth_user: Option<Extension<AuthUser>>,
    Query(params): Query<PaginationParams>,
) -> impl IntoResponse {
    let limit = params.limit.unwrap_or(20).min(100) as usize;

    match state
        .storage
        .prefix_iter_cf(cf::CHANNELS, &[], limit)
    {
        Ok(entries) => {
            let caller = auth_user.as_ref().map(|u| u.address.as_str());

            let channels: Vec<serde_json::Value> = entries
                .iter()
                .filter_map(|(_, v)| serde_json::from_slice::<serde_json::Value>(v).ok())
                .filter(|ch| {
                    if !is_private_channel(ch) {
                        return true;
                    }
                    // Private: only show if caller is a member
                    let Some(addr) = caller else { return false };
                    let Some(id) = ch.get("channel_id").and_then(|v| v.as_u64()) else { return false };
                    let member_key = crate::storage::schema::encode_channel_member_key(id, addr);
                    state.storage.exists_cf(cf::CHANNEL_MEMBERS, &member_key).unwrap_or(false)
                })
                .map(strip_channel_verification_fields)
                .collect();
            let total = channels.len();
            Json(serde_json::json!({
                "channels": channels,
                "total": total,
                "page": params.page.unwrap_or(1),
            }))
            .into_response()
        }
        Err(e) => {
            {
                tracing::error!(error = %e, "Storage error in API handler");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
            }
        }
    }
}

/// Check if a channel's metadata indicates it is private (type 2).
/// Handles both integer and legacy string representations.
/// Determine the GossipSub topic for a message envelope based on its type and payload.
///
/// Returns None if the message type doesn't map to a GossipSub topic.
/// Minimal extractors for gossip routing. We MUST NOT deserialize a payload
/// into `serde_json::Value` to read a routing key: `serde_json::Value` cannot
/// represent a msgpack `bin`, and several payloads carry a `[u8;32]` field
/// (`reply_to` on a reply, `target_id` on a reaction/edit/delete, `msg_id` on a
/// pin) or `Vec<u8>` (DM ciphertext) that encode as bins — so the deser failed
/// and the message was silently NOT gossiped (replies, reactions, edits,
/// deletes, DMs never reached other nodes). A typed struct that names only the
/// routing key deserializes the map and ignores every other field, bins
/// included.
///
/// For channel-scoped and invite payloads the routing key is read through
/// `deserialize_payload` (the real, complete structs) instead of a narrower
/// probe struct (security audit W7, recurring bug shape #20): a narrower
/// struct fails with `LengthMismatch` on the positional-array wire form —
/// e.g. a 2-element `[channel_id, invite]` `ChannelJoin` or a 5-element
/// `ChannelInvite` — and the message would silently never gossip.
fn gossip_channel_id(envelope: &crate::messages::envelope::Envelope) -> Option<u64> {
    use crate::messages::types::{deserialize_payload, DeserializedPayload as D};
    match deserialize_payload(envelope.msg_type, &envelope.payload).ok()? {
        D::ChatMessage(p) => Some(p.channel_id),
        D::Edit(p) => p.channel_id,
        D::Delete(p) => p.channel_id,
        D::Reaction(p) => p.channel_id,
        D::ChannelPinMessage(p) => Some(p.channel_id),
        D::ChannelUnpinMessage(p) => Some(p.channel_id),
        D::ChannelJoin(p) => Some(p.channel_id),
        D::ChannelLeave(p) => Some(p.channel_id),
        D::ChannelKick(p) => Some(p.channel_id),
        D::ChannelBan(p) => Some(p.channel_id),
        D::ChannelAddModerator(p) => Some(p.channel_id),
        D::ChannelRemoveModerator(p) => Some(p.channel_id),
        D::ChannelUnban(p) => Some(p.channel_id),
        D::ChannelMute(p) => Some(p.channel_id),
        D::ChannelUnmute(p) => Some(p.channel_id),
        D::ChannelDelete(p) => Some(p.channel_id),
        D::ChannelUpdate(p) => Some(p.channel_id),
        _ => None,
    }
}

#[derive(serde::Deserialize)]
struct RecipientExtract {
    recipient: String,
}


/// `pub(crate)` (audit final pre-mainnet W34) so the Ogmara-channel alert
/// dispatcher (`notifications::alerts`) can reuse the exact same topic
/// selection as every other envelope-gossiping path, rather than
/// re-deriving channel-topic logic in a second place.
pub(crate) fn gossip_topic_for_envelope(
    envelope: &crate::messages::envelope::Envelope,
    network_id: &str,
) -> Option<String> {
    use crate::messages::types::MessageType;
    use crate::network::gossip;

    match envelope.msg_type {
        MessageType::ChatMessage | MessageType::ChatEdit | MessageType::ChatDelete
        | MessageType::ChatReaction | MessageType::ChannelPinMessage
        | MessageType::ChannelUnpinMessage | MessageType::ChannelJoin
        | MessageType::ChannelLeave
        // Kick/Ban MUST gossip so a removed member is dropped on every member's
        // node (federation) — not just the host. authorize_channel_action gates
        // them to mods on every ingest path, so a relayed kick/ban can't be forged.
        | MessageType::ChannelKick | MessageType::ChannelBan
        // AddModerator/RemoveModerator/Unban (audit final pre-mainnet W25):
        // these had NO bridge arm at all, so moderator grants and unbans
        // stayed host-node-local — a mod added on one node wasn't recognized
        // as a mod on any other, an unbanned user stayed banned everywhere
        // else. Both are re-authorized independently on every ingest node
        // (`authorize_channel_action`: creator-only for AddModerator/
        // RemoveModerator, mod-with-can_ban for Unban) and idempotent under
        // duplicate relay (keyed put/delete on (channel_id, target_user), so
        // a re-delivery overwrites with the same value or no-ops).
        // (ChannelInvite moved to its own arm below, routed to the
        // INVITEE's dm_topic rather than the channel topic — see that arm's
        // comment.)
        | MessageType::ChannelAddModerator | MessageType::ChannelRemoveModerator
        | MessageType::ChannelUnban
        // ChannelMute/ChannelUnmute (audit W30): ChannelMute had NO bridge
        // arm at all, so a mute never propagated off the host node via ANY
        // path (there's no dedicated mute REST endpoint — it went through
        // the generic POST /api/v1/messages, which falls through to
        // `_ => None` for it). ChannelUnmute is new (0x43), added alongside
        // to make a mute reversible network-wide, not just on the host — a
        // permanent mute (duration_secs: 0) was previously irrevocable.
        // Both re-authorize independently on every ingest node
        // (`authorize_channel_action`: mod-with-can_mute; ChannelMute
        // additionally blocks muting the creator) and are idempotent under
        // duplicate relay (keyed put/delete on (channel_id, target_user),
        // same key scheme as ChannelBan/ChannelUnban).
        | MessageType::ChannelMute | MessageType::ChannelUnmute
        // ChannelDelete MUST gossip so the deletion (tombstone) reaches every node
        // that discovered the channel via chain scan/snapshot — otherwise the
        // channel resurrects on nodes that never saw the delete. Creator-only,
        // re-checked by authorize_channel_action on every ingest path.
        | MessageType::ChannelDelete
        // ChannelUpdate carries channel metadata (display_name, description,
        // logo_cid, banner_cid, …). It was previously NOT gossiped, so a
        // channel's logo/metadata only ever existed on the node where it was
        // set — other nodes (which discover the channel via the chain scanner,
        // which does NOT carry these L2-only fields) showed no logo. Gossiping
        // it to the channel topic propagates metadata to subscribed nodes.
        // Safe: `authorize_channel_action` (process_message_inner step 302)
        // runs on every ingest path and rejects a ChannelUpdate whose author
        // isn't the channel creator or a mod with `can_edit_info`, so a relayed
        // update can't be forged. The creator is known on every node (set by
        // the chain scanner).
        | MessageType::ChannelUpdate => {
            // Typed decode (NOT serde_json::Value — it can't decode the bin
            // fields these payloads carry), through the complete structs so
            // both wire forms route (see `gossip_channel_id`).
            Some(gossip::channel_topic(network_id, gossip_channel_id(envelope)?))
        }
        MessageType::NewsPost => {
            Some(gossip::topic_news_global(network_id))
        }
        // NewsReaction MUST gossip network-wide (audit final pre-mainnet
        // W28): it propagated by NO mechanism (no bridge arm, and excluded
        // from news_sync's `is_news_type` backfill filter), so reaction
        // counts on every OTHER node stayed permanently 0. The local apply
        // arm (`toggle_news_reaction`) already worked correctly — this was
        // a pure propagation gap. Safe to relay: idempotent (checks
        // existence before add/remove, so a duplicate relay can't
        // double-count) and keyed by `resolved_author` (the envelope's
        // verified signer, never the payload).
        MessageType::NewsReaction => {
            Some(gossip::topic_news_global(network_id))
        }
        // NewsEdit/NewsDelete/NewsComment/NewsRepost MUST gossip network-wide
        // (audit final pre-mainnet W29): the bridge only ever gossiped
        // NewsPost — edits/comments/reposts made after a node had already
        // synced a post's history never arrived on any other node (only the
        // ONE-SHOT news_sync backfill, run when NEWS_FEED is empty, could
        // ever surface them, and only for nodes still cold-joining). Safe to
        // relay: NewsEdit/NewsDelete re-verify authorship against the
        // ORIGINAL message's author on every node independently (a forger
        // can't edit/delete someone else's post via a relayed envelope);
        // NewsComment/NewsRepost are simple msg_id-keyed index writes,
        // idempotent under a duplicate relay.
        MessageType::NewsEdit
        | MessageType::NewsDelete
        | MessageType::NewsComment
        | MessageType::NewsRepost => {
            Some(gossip::topic_news_global(network_id))
        }
        // Follow/Unfollow MUST gossip network-wide (audit final pre-mainnet
        // W24, spec CCS#1): 0x30 (ProfileUpdate) got a bridge arm in
        // 0.82.6 but 0x34/0x35 didn't, so cross-node follower graphs went
        // permanently stale after the one-shot identity_sync pull. Safe to
        // relay: the apply arm keys purely off `resolved_author` (the
        // envelope's verified signer, never the payload) with LWW-by-
        // signed-timestamp semantics, so a relayed/replayed Follow can only
        // ever affect the SENDER's own follow graph.
        MessageType::ProfileUpdate | MessageType::Follow | MessageType::Unfollow => {
            Some(gossip::topic_profile(network_id))
        }
        MessageType::DirectMessage => {
            // DMs go to the recipient's topic. Minimal struct — the DM payload's
            // `content: Vec<u8>` ciphertext is a bin that serde_json::Value
            // can't decode, which previously dropped DMs from gossip too.
            let p: RecipientExtract = rmp_serde::from_slice(&envelope.payload).ok()?;
            Some(gossip::dm_topic(network_id, &p.recipient))
        }
        // ChannelInvite goes to the INVITEE's dm_topic, not the channel
        // topic (cross-node private-channel invite fix): its only real
        // consumer is the one invited wallet, wherever their home node is —
        // routing it to `channel_topic` meant a node had to ALREADY be
        // subscribed (i.e. have already federated the channel) to ever see
        // it, which is never true for a brand-new private channel a node
        // has never heard of. `dm_topic` is the existing "reach a wallet
        // regardless of prior state" mechanism (every node subscribes to it
        // for any wallet that has authenticated there — `register_local_dm_user`)
        // and needs no new infrastructure. `authorize_channel_action`'s
        // `ChannelInvite` arm now defers (rather than hard-rejects) when the
        // channel is unknown locally, mirroring `ChannelDelete`'s
        // `channel_creator_check` precedent — see that arm's comment.
        MessageType::ChannelInvite => {
            match crate::messages::types::deserialize_payload(envelope.msg_type, &envelope.payload) {
                Ok(crate::messages::types::DeserializedPayload::ChannelInvite(p)) => {
                    Some(gossip::dm_topic(network_id, &p.target_user))
                }
                _ => None,
            }
        }
        MessageType::DirectMessageEdit | MessageType::DirectMessageDelete
        | MessageType::DirectMessageReaction => {
            // DM edits/deletes/reactions go to the recipient's DM topic, exactly
            // like the DM content (above). Without this they fell through to
            // `_ => None` and were NEVER gossiped — so an edit/delete/reaction
            // only ever showed on the sender's node and never reached the
            // recipient. The payload carries `recipient` (sent by the client
            // alongside `target_id`). DirectMessageReaction added for audit W27
            // — `ReactionPayload.emoji`/`target_id` are plain fields (same as
            // ChatReaction), not encrypted, so this is safe to relay exactly
            // like the other reaction types.
            let p: RecipientExtract = rmp_serde::from_slice(&envelope.payload).ok()?;
            Some(gossip::dm_topic(network_id, &p.recipient))
        }
        MessageType::ChannelKeyEnvelope => {
            // Per-device wrapped epoch key (spec 8.1.1 / 8.2) — MUST reach the
            // recipient's node so a cross-node DM/channel member can fetch + unwrap
            // it. DM scope → the target's DM topic (same place the DM content goes);
            // channel scope (P2) → the channel topic.
            // Full payload decode (l2-node 0.143.0): a narrow 2-field probe
            // struct cannot decode the positional (array) wire form, which
            // left array-encoded key envelopes un-gossiped.
            let p: crate::messages::types::ChannelKeyEnvelopePayload =
                rmp_serde::from_slice(&envelope.payload).ok()?;
            match p.channel_id {
                Some(cid) => Some(gossip::channel_topic(network_id, cid)),
                None => Some(gossip::dm_topic(network_id, &p.target)),
            }
        }
        MessageType::NodeAnnouncement
        | MessageType::DeviceDelegation
        | MessageType::DeviceEncBinding
        | MessageType::DeviceEncRevoke => {
            // Device enc-key bindings propagate network-wide so a sender's node can
            // resolve a recipient's encryption keys (protocol §2.4).
            Some(gossip::topic_network(network_id))
        }
        // DeviceRevocation MUST gossip network-wide, mirroring DeviceDelegation
        // (audit final pre-mainnet C3): register_device already propagates for
        // free (no on-chain TX); before this fix, revoking left every OTHER
        // node still trusting the revoked device until its own on-chain scan
        // caught up or a once-per-process identity_sync pull happened to run —
        // a stolen/compromised device stayed valid network-wide in the
        // meantime. `revoked` is a permanent tombstone (identity::revoke_device
        // is idempotent), so relaying it can never regress a wallet's state.
        MessageType::DeviceRevocation => Some(gossip::topic_network(network_id)),
        // Report/CounterVote MUST gossip network-wide (spec 07-moderation
        // §3.1/§3.2: "Reports are L2 messages propagated via the
        // /ogmara/{network}/v1/network topic" + distributed scoring requires
        // every node to see every report/counter-vote). Before this fix each
        // node only ever tallied its OWN locally-received reports — a
        // distributed moderation score was structurally impossible (audit
        // final pre-mainnet W22). Both are `requires_verified_identity()`
        // gated at ingest on every node, so a relayed report/vote can't be
        // forged by an unregistered relayer.
        MessageType::Report | MessageType::CounterVote => Some(gossip::topic_network(network_id)),
        // DeletionRequest MUST gossip network-wide (spec 08-compliance §3.5:
        // "a signed deletion signal propagates through the network... nodes
        // delete the content and forward the signal"). Author-scoped, not
        // channel/DM-scoped (apply arm keys purely off `resolved_author`), so
        // the global topic is correct regardless of where the deleted content
        // lives. Before this fix, right-to-erasure only ever reached the
        // home node — every other node kept serving the "deleted" content
        // indefinitely (audit final pre-mainnet W23, GDPR/compliance
        // blocker). Gated by `requires_verified_identity()` at ingest, and
        // the apply arm only ever deletes `resolved_author`'s OWN content, so
        // a relayed request can't be used to delete someone else's data.
        MessageType::DeletionRequest => Some(gossip::topic_network(network_id)),
        // SettingsSync / KeyVaultSync MUST gossip so a wallet's cross-device
        // settings blob and E2E key-recovery vault exist on EVERY node, not just
        // the one that received the upload. Before this, a second device on a
        // different node than the one that wrote never saw the settings (and a
        // fresh device could not restore its key vault) — "connected to another
        // node" silently meant "different settings". Both blobs are opaque to
        // the node (E2E-encrypted / wallet-sealed), so relaying them leaks
        // nothing; the apply arm is per-wallet last-writer-wins by the client's
        // cleartext `updated_at`, keyed off `resolved_author` (the verified
        // signer, never the payload), so a relayed/replayed copy can only ever
        // affect the SENDER's own record and can't roll newer content back.
        // Rides `topic_profile` alongside ProfileUpdate / Follow / Unfollow —
        // the same per-wallet-user-state channel every node already subscribes.
        // KeyVaultSyncV2 (0x3A, l2-node 0.156.0) rides the same topic under
        // the same rule (protocol §2.5.1).
        MessageType::SettingsSync | MessageType::KeyVaultSync | MessageType::KeyVaultSyncV2 => {
            Some(gossip::topic_profile(network_id))
        }
        _ => None,
    }
}

/// If `envelope` should cause this node to (re)subscribe to a channel's
/// GossipSub topic, return that channel_id.
///
/// `ChannelCreate` covers the primary case: a host that just created a
/// private channel must join its own topic or it's deaf to a federated
/// member's gossiped `ChannelJoin` (host `CHANNEL_MEMBERS` never grows past
/// the creator, `coverChannelMembers` never runs, the joiner waits on the key
/// forever). `ChannelJoin` is belt-and-suspenders for a same-node member
/// joining a channel created before this fix was deployed, where the host
/// still never subscribed. `subscribe_channel` de-dupes, so firing this for
/// every join is harmless.
fn channel_id_for_resubscribe(envelope: &crate::messages::envelope::Envelope) -> Option<u64> {
    use crate::messages::types::{ChannelCreatePayload, ChannelJoinPayload, MessageType};
    match envelope.msg_type {
        MessageType::ChannelCreate => {
            rmp_serde::from_slice::<ChannelCreatePayload>(&envelope.payload)
                .ok()
                .map(|p| p.channel_id)
        }
        MessageType::ChannelJoin => {
            rmp_serde::from_slice::<ChannelJoinPayload>(&envelope.payload)
                .ok()
                .map(|p| p.channel_id)
        }
        _ => None,
    }
}

/// Strip node-internal channel-creator-verification bookkeeping
/// (`creator_verified_at`, `creator_verification_failed`) before a raw
/// CHANNELS row reaches an API response (audit 2026-09-29). Not specified
/// anywhere, tri-states confusingly on the public read path (a legitimate
/// private channel and a caught squat both read `creator_verified_at:
/// null`), and its presence would let an attacker watch in real time
/// whether their squat attempt has been detected yet. Node-internal state
/// only — call this at every response-construction site that echoes a raw
/// CHANNELS value back to a client, not at internal/authz-only reads
/// (`check_channel_access`, `require_channel_access` never echo the value
/// they read, so they don't need this).
fn strip_channel_verification_fields(mut channel: serde_json::Value) -> serde_json::Value {
    if let Some(obj) = channel.as_object_mut() {
        obj.remove("creator_verified_at");
        obj.remove("creator_verification_failed");
    }
    channel
}

/// Record that the authenticated `wallet` uses this node for the private
/// channel `channel_id` (private-channel lifecycle, l2-node 0.149.0 —
/// `Storage::record_local_channel_home`). When that cancels a pending
/// cleanup, the network task re-subscribes on the storage notifier and this
/// asks it to backfill the gap (`private_channel_sync_tx`; the federate
/// path sends its own trigger and passes `trigger_sync = false`). Never
/// fails the request: a storage error only means no evidence was recorded
/// (the lazy touch retries later).
fn record_local_channel_home_for(state: &AppState, channel_id: u64, wallet: &str, trigger_sync: bool) {
    if crate::messages::types::is_public_channel_id(channel_id) {
        return;
    }
    match state
        .storage
        .record_local_channel_home(channel_id, wallet, crate::util::now_ms())
    {
        Ok(outcome) => {
            if outcome.cancelled && trigger_sync {
                let _ = state.private_channel_sync_tx.send(crate::network::PrivateChannelSyncTrigger {
                    channel_id: Some(channel_id),
                    wallet: wallet.to_string(),
                    wallet_claim: None,
                });
            }
        }
        Err(e) => {
            tracing::warn!(channel_id, error = %e, "private-channel lifecycle: recording local member evidence failed");
        }
    }
}

/// Private-channel lifecycle hook for an envelope a LOCAL client just
/// submitted and the router `Accepted` (l2-node 0.149.0, plan §1): a
/// `ChannelCreate`, `ChannelJoin`, `ChatMessage`, `ChatEdit` or
/// `ChatReaction` whose resolved `author` IS the authenticated caller marks
/// that wallet as a local member of the (private) channel. Lives in the API
/// layer, not the router, because the submit paths do not require the
/// envelope author to be the caller — evidence taken from someone else's
/// replayed envelope would let anyone pin a channel on this node.
/// `record_local_channel_home` itself requires private-channel membership.
pub(crate) fn note_local_channel_activity(
    state: &AppState,
    raw_bytes: &[u8],
    author: &str,
    auth_wallet: &str,
) {
    use crate::messages::types::MessageType;
    if author.is_empty() || author != auth_wallet {
        return;
    }
    let Ok(envelope) = rmp_serde::from_slice::<crate::messages::envelope::Envelope>(raw_bytes) else {
        return;
    };
    let channel_id = match envelope.msg_type {
        MessageType::ChannelCreate => channel_id_for_resubscribe(&envelope),
        MessageType::ChannelJoin
        | MessageType::ChatMessage
        | MessageType::ChatEdit
        | MessageType::ChatReaction => gossip_channel_id(&envelope),
        _ => None,
    };
    if let Some(cid) = channel_id {
        record_local_channel_home_for(state, cid, auth_wallet, true);
    }
}

/// Lazy touch (plan §1): a member reading a private channel through this
/// node is a local member. Throttled per `(channel, wallet)` by
/// `AppState::channel_home_touch`. Only ever called with the AUTHENTICATED
/// caller after its membership was confirmed.
fn touch_local_channel_home(state: &AppState, channel_id: u64, wallet: &str) {
    use super::state::{CHANNEL_HOME_TOUCH_INTERVAL_MS, CHANNEL_HOME_TOUCH_MAX_ENTRIES};
    if crate::messages::types::is_public_channel_id(channel_id) {
        return;
    }
    let now = crate::util::now_ms();
    {
        let mut seen = state
            .channel_home_touch
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let key = (channel_id, wallet.to_string());
        if seen
            .get(&key)
            .is_some_and(|&t| now.saturating_sub(t) < CHANNEL_HOME_TOUCH_INTERVAL_MS)
        {
            return;
        }
        if seen.len() >= CHANNEL_HOME_TOUCH_MAX_ENTRIES {
            seen.clear();
        }
        seen.insert(key, now);
    }
    record_local_channel_home_for(state, channel_id, wallet, true);
}

fn is_private_channel(channel_meta: &serde_json::Value) -> bool {
    match channel_meta.get("channel_type") {
        Some(serde_json::Value::Number(n)) => n.as_u64() == Some(2),
        Some(serde_json::Value::String(s)) => s == "Private",
        _ => false,
    }
}

/// Check if the caller has access to a private channel.
/// Returns true if the channel is public/read-public, or if the caller is a member.
fn check_channel_access(
    state: &AppState,
    channel_meta: &serde_json::Value,
    channel_id: u64,
    caller: Option<&str>,
) -> bool {
    if !is_private_channel(channel_meta) {
        return true; // public or read-public
    }
    let Some(addr) = caller else { return false };
    let member_key = crate::storage::schema::encode_channel_member_key(channel_id, addr);
    let is_member = state.storage.exists_cf(cf::CHANNEL_MEMBERS, &member_key).unwrap_or(false);
    if is_member {
        // Private-channel lifecycle (l2-node 0.149.0): `caller` is always
        // the authenticated wallet here, so a member reading through this
        // node is evidence it is a local member (safety net for legacy
        // users and any missed hook; cancels a pending cleanup).
        touch_local_channel_home(state, channel_id, addr);
    }
    is_member
}

/// Fetch channel metadata and check private channel access in one step.
/// Returns Ok(()) if access is allowed, Err(Response) if denied or not found.
fn require_channel_access(
    state: &AppState,
    channel_id: u64,
    caller: Option<&str>,
) -> Result<(), axum::response::Response> {
    match state.storage.get_cf(cf::CHANNELS, &channel_id.to_be_bytes()) {
        Ok(Some(data)) => {
            // Fail CLOSED on a corrupt channel record (audit 2026-06-07 N-1): an
            // access gate must not grant access when it can't evaluate the
            // policy, or a corrupt private-channel record would leak.
            match serde_json::from_slice::<serde_json::Value>(&data) {
                Ok(meta) if check_channel_access(state, &meta, channel_id, caller) => Ok(()),
                Ok(_) => Err((StatusCode::NOT_FOUND, "channel not found").into_response()),
                Err(_) => {
                    Err((StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response())
                }
            }
        }
        Ok(None) => Err((StatusCode::NOT_FOUND, "channel not found").into_response()),
        Err(_) => Err((StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()),
    }
}

/// GET /api/v1/channels/by-slug/:slug — resolve a channel by its slug (public).
///
/// Lets a browser learn a freshly-created channel's SC-assigned `channel_id`
/// WITHOUT calling Klever's RPC directly (CORS-blocked). The chain scanner
/// records the channel (slug + channel_id) once it sees the on-chain creation,
/// so the client polls this until it resolves. Scans the bounded CHANNELS set
/// for a matching slug and returns the channel metadata (incl. `channel_id`),
/// or 404 if not yet known.
pub async fn channel_by_slug(
    Extension(state): Extension<Arc<AppState>>,
    auth_user: Option<Extension<AuthUser>>,
    Path(slug): Path<String>,
) -> impl IntoResponse {
    let rows = match state.storage.prefix_iter_cf(cf::CHANNELS, &[], 100_000) {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "channel_by_slug: CHANNELS iteration failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
                .into_response();
        }
    };
    let caller = auth_user.as_ref().map(|u| u.address.as_str());
    for (_key, value) in rows {
        if let Ok(meta) = serde_json::from_slice::<serde_json::Value>(&value) {
            if meta.get("slug").and_then(|s| s.as_str()) == Some(slug.as_str()) {
                let channel_id = meta
                    .get("channel_id")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                // Respect private-channel access (same rule as get_channel):
                // don't leak a private channel's metadata to non-members. 404
                // looks identical to "unknown slug", so existence isn't leaked.
                if !check_channel_access(&state, &meta, channel_id, caller) {
                    return (StatusCode::NOT_FOUND, "channel not found").into_response();
                }
                return Json(strip_channel_verification_fields(meta)).into_response();
            }
        }
    }
    (StatusCode::NOT_FOUND, "channel not found").into_response()
}

/// GET /api/v1/channels/:channel_id — extended response with moderators, pins, member_count
pub async fn get_channel(
    Extension(state): Extension<Arc<AppState>>,
    auth_user: Option<Extension<AuthUser>>,
    Path(channel_id): Path<u64>,
) -> impl IntoResponse {
    match state
        .storage
        .get_cf(cf::CHANNELS, &channel_id.to_be_bytes())
    {
        Ok(Some(data)) => match serde_json::from_slice::<serde_json::Value>(&data) {
            Ok(channel) => {
                let caller = auth_user.as_ref().map(|u| u.address.as_str());
                if !check_channel_access(&state, &channel, channel_id, caller) {
                    // Private channel, caller not a member — return limited info
                    // so join/invite pages can display the channel name and type.
                    let prefix = channel_id.to_be_bytes();
                    let member_count = state.storage
                        .prefix_iter_cf(cf::CHANNEL_MEMBERS, &prefix, 10000)
                        .map(|e| e.len() as u64)
                        .unwrap_or(0);
                    let mut limited = serde_json::json!({
                        "channel_type": channel.get("channel_type").cloned().unwrap_or(serde_json::json!(2)),
                        "channel_id": channel_id,
                    });
                    // Include safe display fields (logo/banner are public branding,
                    // not sensitive — needed so a federating member's node can show
                    // the channel's icon). `creator` is needed so a federating node
                    // can recognize the creator as a channel member locally (see
                    // federate_channel) — without it, every ChannelKeyEnvelope
                    // authored by the creator/mod covering a new joiner fails the
                    // author-is-member authorization check on every federated node,
                    // since ChannelCreate is L2-only and never gossips the creator's
                    // CHANNEL_MEMBERS entry there. A single wallet address is a much
                    // narrower exposure than the full member list (never sent here).
                    for key in [
                        "display_name", "slug", "description", "logo_cid", "banner_cid",
                        "encryption_enabled", "history_visibility", "creator",
                    ] {
                        if let Some(v) = channel.get(key) {
                            limited[key] = v.clone();
                        }
                    }
                    // Security-audit finding (2026-10-05): `federate_channel`
                    // used to trust this JSON summary's `creator`/
                    // `history_visibility`/`encryption_enabled` directly —
                    // discloses nothing new (every field above is already
                    // unsigned-trusted here), but now also carries the
                    // ORIGINAL signed envelope(s) so a federating caller can
                    // independently verify them via `process_synced_message`
                    // instead of trusting this JSON. See
                    // `reconcile::channel_bootstrap_envelopes`'s doc comment.
                    let (create_env, update_envs) =
                        crate::network::reconcile::channel_bootstrap_envelopes(&state.storage, channel_id);
                    use base64::Engine;
                    let b64 = base64::engine::general_purpose::STANDARD;
                    return Json(serde_json::json!({
                        "channel": limited,
                        "member_count": member_count,
                        "restricted": true,
                        "channel_create_envelope": create_env.map(|b| b64.encode(b)),
                        // Plural + ts-ascending: a ChannelUpdate is a
                        // partial patch (all its fields are `Option`),
                        // not a full snapshot — bootstrapping from only
                        // the latest one silently drops fields set by an
                        // earlier update and never touched since.
                        "channel_update_envelopes": update_envs.into_iter().map(|b| b64.encode(b)).collect::<Vec<_>>(),
                    })).into_response();
                }
                // Fetch moderator list
                let prefix = channel_id.to_be_bytes();
                let moderators: Vec<String> = state.storage
                    .prefix_iter_cf(cf::CHANNEL_MODERATORS, &prefix, 100)
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|(key, _)| {
                        if key.len() > 8 {
                            String::from_utf8(key[8..].to_vec()).ok()
                        } else {
                            None
                        }
                    })
                    .collect();

                // Fetch pinned messages
                let pinned: Vec<serde_json::Value> = state.storage
                    .prefix_iter_cf(cf::CHANNEL_PINS, &prefix, 10)
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|(key, _)| {
                        if key.len() >= 44 {
                            let msg_id: [u8; 32] = key[12..44].try_into().ok()?;
                            let bytes = state.storage.get_message(&msg_id).ok()??;
                            let env = rmp_serde::from_slice::<crate::messages::envelope::Envelope>(&bytes).ok()?;
                            serde_json::to_value(&env).ok()
                        } else {
                            None
                        }
                    })
                    .collect();

                // Fetch member count
                let member_count = state.storage
                    .prefix_iter_cf(cf::CHANNEL_MEMBERS, &prefix, 10000)
                    .map(|e| e.len() as u64)
                    .unwrap_or(0);

                Json(serde_json::json!({
                    "channel": strip_channel_verification_fields(channel),
                    "moderators": moderators,
                    "pinned_messages": pinned,
                    "member_count": member_count,
                    "moderator_count": moderators.len(),
                })).into_response()
            }
            Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "corrupt channel data").into_response(),
        },
        Ok(None) => (StatusCode::NOT_FOUND, "channel not found").into_response(),
        Err(e) => {
            {
                tracing::error!(error = %e, "Storage error in API handler");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
            }
        }
    }
}

/// Query parameters of `GET /api/v1/channels/:channel_id/messages`
/// (separate from [`MessageParams`], which the DM endpoint keeps unchanged —
/// DMs have no `around`, l2-node 0.150.0 decision P6).
///
/// Cursor precedence: `around` > `after` > `before`. Every cursor is a hex
/// `msg_id` resolved WITHIN this channel's index; a malformed, unknown or
/// other-channel id is "unresolved" and yields the newest page.
#[derive(Debug, Deserialize)]
pub struct ChannelMessageParams {
    /// Return messages strictly older than this message.
    pub before: Option<String>,
    /// Return messages strictly newer than this message (wins over `before`).
    pub after: Option<String>,
    /// Return a window centred on this message, the message included (wins
    /// over `after` and `before`; message permalinks, l2-node 0.150.0).
    pub around: Option<String>,
    /// Page size: 0..=100 (default 50) for the newest page / `before` /
    /// `after`; clamped to 1..=100 in `around` mode.
    pub limit: Option<u32>,
}

/// Access gate of `GET /api/v1/channels/:channel_id/messages` (l2-node
/// 0.150.0, security fix): like [`require_channel_access`], but a channel
/// with NO `CHANNELS` row is still served when — and only when — it is a
/// public channel id with no tombstone (`DELETED_CHANNELS`) and no private-
/// channel lifecycle row (unchanged pre-0.150 behaviour for public chat a
/// node holds before its metadata). A missing row of a deleted, purging or
/// private-range channel is a 404 (its leftover index rows must never be
/// served); a corrupt row or a storage error is a 500 (fail closed).
fn require_channel_messages_access(
    state: &AppState,
    channel_id: u64,
    caller: Option<&str>,
) -> Result<(), axum::response::Response> {
    let key = channel_id.to_be_bytes();
    match state.storage.get_cf(cf::CHANNELS, &key) {
        Ok(Some(_)) => require_channel_access(state, channel_id, caller),
        Ok(None) => {
            let tombstoned = state.storage.exists_cf(cf::DELETED_CHANNELS, &key);
            let lifecycle = state.storage.has_private_channel_lifecycle_row(channel_id);
            match (tombstoned, lifecycle) {
                (Ok(false), Ok(false))
                    if crate::messages::types::is_public_channel_id(channel_id) =>
                {
                    Ok(())
                }
                (Ok(_), Ok(_)) => Err((StatusCode::NOT_FOUND, "channel not found").into_response()),
                (Err(e), _) | (_, Err(e)) => {
                    tracing::error!(error = %e, "Storage error in channel messages access check");
                    Err((StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response())
                }
            }
        }
        Err(e) => {
            tracing::error!(error = %e, "Storage error in channel messages access check");
            Err((StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response())
        }
    }
}

/// Resolve a hex `msg_id` cursor to its `CHANNEL_MSGS` key in THIS channel.
/// `None` for malformed hex, an unknown id, an undecodable envelope, a
/// storage error, or an id that is not indexed under `channel_id` — the
/// mandatory `exists_cf(CHANNEL_MSGS, key)` check is the cross-channel
/// oracle guard: "in another channel" and "unknown" must answer alike.
fn resolve_channel_cursor(state: &AppState, channel_id: u64, msg_id_hex: &str) -> Option<Vec<u8>> {
    let msg_id: [u8; 32] = hex::decode(msg_id_hex).ok()?.try_into().ok()?;
    let envelope_bytes = state.storage.get_message(&msg_id).ok()??;
    let envelope =
        rmp_serde::from_slice::<crate::messages::envelope::Envelope>(&envelope_bytes).ok()?;
    // CHANNEL_MSGS is keyed by wall-clock timestamp (0.58.0), matching the
    // writer (router.rs) and the re-index migration. Must NOT use
    // lamport_ts here (always 0) or the cursor key won't exist and
    // pagination silently resets to the first page.
    let key = encode_channel_msg_key(channel_id, envelope.timestamp, &msg_id);
    if !state.storage.exists_cf(cf::CHANNEL_MSGS, &key).unwrap_or(false) {
        return None;
    }
    Some(key)
}

/// One page of `CHANNEL_MSGS` keys (ascending) plus its paging flags.
struct ChannelPage {
    keys: Vec<Vec<u8>>,
    /// Legacy flag: `true` when the page is full (per direction scanned).
    has_more: bool,
    /// Exact: an older indexed message exists before the first key.
    has_more_before: bool,
    /// Exact: a newer indexed message exists after the last key.
    has_more_after: bool,
}

/// The newest `limit` keys of a channel (fetching one extra key to make
/// `has_more_before` exact; `has_more` keeps its legacy "page is full"
/// meaning, byte-identical to pre-0.150 responses).
fn newest_channel_page(state: &AppState, prefix: &[u8], limit: usize) -> anyhow::Result<ChannelPage> {
    let mut rows = state.storage.reverse_iter_cf(
        cf::CHANNEL_MSGS,
        &message_key_upper_bound(prefix),
        prefix,
        limit.saturating_add(1),
    )?;
    let more = rows.len() > limit;
    rows.truncate(limit);
    rows.reverse();
    Ok(ChannelPage {
        has_more: rows.len() == limit,
        keys: rows.into_iter().map(|(k, _)| k).collect(),
        has_more_before: more,
        has_more_after: false,
    })
}

/// GET /api/v1/channels/:channel_id/messages
///
/// Modes (precedence `around` > `after` > `before`, else the newest page);
/// messages are always returned oldest-first. `around` (l2-node 0.150.0,
/// message permalinks) returns `ceil((L-1)/2)` older rows, the target and
/// `floor((L-1)/2)` newer rows for `L = clamp(limit, 1, 100)`, and
/// `target_found`. An unresolvable cursor in any mode yields the newest
/// page (and `target_found: false` for `around`), identically for
/// malformed, unknown and other-channel ids.
pub async fn get_channel_messages(
    Extension(state): Extension<Arc<AppState>>,
    auth_user: Option<Extension<AuthUser>>,
    Path(channel_id): Path<u64>,
    Query(params): Query<ChannelMessageParams>,
) -> impl IntoResponse {
    // Block access to private / deleted / purging channel messages for
    // anyone not entitled to them; fail closed (l2-node 0.150.0). Runs
    // before any cursor logic.
    let caller = auth_user.as_ref().map(|u| u.address.as_str());
    if let Err(resp) = require_channel_messages_access(&state, channel_id, caller) {
        return resp;
    }

    // Clamped to 100, matching the convention every other message-listing
    // endpoint in this file uses (get_dm_messages below, news list, etc.) —
    // `Envelope.payload` renders as a JSON array of numbers (32 bytes per
    // byte with this serde_json build), so `limit=500` at the post-buttons
    // realistic per-message ceiling (~34 KiB) is ~545 MiB resident per
    // request. 100 keeps the same worst case in the ~100 MiB range, in line
    // with every other paginated read here.
    let requested = params.limit.unwrap_or(50);
    let limit = requested.min(100) as usize;
    let prefix = channel_id.to_be_bytes();

    // Look up the authenticated user's read cursor for unread divider support
    let last_read_ts: Option<u64> = auth_user.as_ref().and_then(|u| {
        let read_key = crate::storage::schema::encode_channel_read_key(&u.address, channel_id);
        match state.storage.get_cf(cf::CHANNEL_READ_STATE, &read_key) {
            Ok(Some(bytes)) if bytes.len() == 8 => {
                Some(u64::from_be_bytes(bytes.try_into().unwrap_or([0u8; 8])))
            }
            _ => None,
        }
    });

    // Resolve the cursor and fetch the page. No cursor at all (a fresh
    // conversation open) returns the NEWEST `limit` messages. Every mode
    // fetches one key beyond the page so `has_more_before` /
    // `has_more_after` are exact, then trims, so the legacy `has_more`
    // ("the page is full", in the direction scanned) is unchanged.
    let mut target_found: Option<bool> = None;
    let page = (|| -> anyhow::Result<ChannelPage> {
        if let Some(around_hex) = &params.around {
            let l = requested.clamp(1, 100) as usize;
            let Some(target) = resolve_channel_cursor(&state, channel_id, around_hex) else {
                target_found = Some(false);
                return newest_channel_page(&state, &prefix, l);
            };
            target_found = Some(true);
            // The target counts toward L: never more than `limit` rows.
            let rest = l - 1;
            let older_n = rest.div_ceil(2);
            let newer_n = rest / 2;
            let mut older =
                state.storage.reverse_iter_cf_before(cf::CHANNEL_MSGS, &target, &prefix, older_n + 1)?;
            let mut newer =
                state.storage.prefix_iter_cf_after(cf::CHANNEL_MSGS, &target, &prefix, newer_n + 1)?;
            let has_more_before = older.len() > older_n;
            let has_more_after = newer.len() > newer_n;
            older.truncate(older_n);
            newer.truncate(newer_n);
            let mut keys = Vec::with_capacity(older.len() + 1 + newer.len());
            keys.extend(older.into_iter().rev().map(|(k, _)| k));
            keys.push(target);
            keys.extend(newer.into_iter().map(|(k, _)| k));
            return Ok(ChannelPage { keys, has_more: has_more_before, has_more_before, has_more_after });
        }
        if let Some(after_hex) = &params.after {
            // Cursor not found or not in this channel — the newest page.
            let Some(seek_key) = resolve_channel_cursor(&state, channel_id, after_hex) else {
                return newest_channel_page(&state, &prefix, limit);
            };
            let mut rows = state.storage.prefix_iter_cf_after(
                cf::CHANNEL_MSGS, &seek_key, &prefix, limit.saturating_add(1),
            )?;
            let more = rows.len() > limit;
            rows.truncate(limit);
            return Ok(ChannelPage {
                has_more: rows.len() == limit,
                keys: rows.into_iter().map(|(k, _)| k).collect(),
                // The cursor row itself is older than this page.
                has_more_before: true,
                has_more_after: more,
            });
        }
        if let Some(before_hex) = &params.before {
            // Cursor not found or not in this channel — the newest page.
            // Currently unreachable in normal "load older" scroll-up use:
            // message deletion is a soft tombstone (content hidden,
            // key/entry untouched — see docs/specs/03-l2-node.md), so a
            // `before` cursor that was valid when handed to a client stays
            // resolvable until the channel itself is purged.
            let Some(seek_key) = resolve_channel_cursor(&state, channel_id, before_hex) else {
                return newest_channel_page(&state, &prefix, limit);
            };
            let mut rows = state.storage.reverse_iter_cf_before(
                cf::CHANNEL_MSGS, &seek_key, &prefix, limit.saturating_add(1),
            )?;
            let more = rows.len() > limit;
            rows.truncate(limit);
            rows.reverse();
            return Ok(ChannelPage {
                has_more: rows.len() == limit,
                keys: rows.into_iter().map(|(k, _)| k).collect(),
                has_more_before: more,
                // The cursor row itself is newer than this page.
                has_more_after: true,
            });
        }
        newest_channel_page(&state, &prefix, limit)
    })();

    match page {
        Ok(page) => {
            let mut messages = Vec::with_capacity(page.keys.len());
            for key in &page.keys {
                if key.len() >= 48 {
                    let msg_id: [u8; 32] = key[16..48].try_into().unwrap_or([0u8; 32]);
                    if let Ok(Some(envelope_bytes)) = state.storage.get_message(&msg_id) {
                        if let Ok(envelope) = rmp_serde::from_slice::<
                            crate::messages::envelope::Envelope,
                        >(&envelope_bytes)
                        {
                            let mut msg = envelope_to_json(&envelope, &state.identity);
                            enrich_message_json(&mut msg, &state.storage);
                            // Check if the message author is muted in this channel
                            if let Some(author) = msg.get("author").and_then(|v| v.as_str()) {
                                if state.storage.is_channel_muted(channel_id, author).unwrap_or(false) {
                                    if let serde_json::Value::Object(ref mut map) = msg {
                                        map.insert("muted".into(), serde_json::json!(true));
                                    }
                                }
                            }
                            messages.push(msg);
                        }
                    }
                }
            }
            let mut resp = serde_json::json!({
                "messages": messages,
                "has_more": page.has_more,
                "has_more_before": page.has_more_before,
                "has_more_after": page.has_more_after,
            });
            if let Some(found) = target_found {
                resp["target_found"] = serde_json::json!(found);
            }
            // Include the read cursor so clients can render an unread divider
            if let Some(ts) = last_read_ts {
                resp["last_read_ts"] = serde_json::json!(ts);
            }
            Json(resp).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "Storage error in API handler");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// Query parameters for `GET /api/v1/users/search`.
#[derive(Debug, Deserialize)]
pub struct UserSearchQuery {
    /// Prefix to match against display_name (case-insensitive). Required, 1..=64 chars.
    pub q: String,
    /// Max results, clamped to 1..=50. Default 20.
    #[serde(default)]
    pub limit: Option<u32>,
}

/// GET /api/v1/users/search
///
/// Case-insensitive prefix search on `display_name` for client-side
/// `@`-mention autocomplete. Backed by the USERS_BY_NAME prefix index
/// (maintained on every ProfileUpdate, backfilled from USERS on first
/// startup after v0.32.0).
///
/// Address-prefix matches: if `q` looks like a klv1-style prefix
/// (`klv1...`), results also include exact/prefix matches against the
/// USERS column family by address.
///
/// No authentication required — display names are public profile
/// information already exposed via `GET /users/{address}`.
///
/// Spec: 03-l2-node §4.1, 06-frontend §6.1.1.
pub async fn search_users(
    Extension(state): Extension<Arc<AppState>>,
    Query(params): Query<UserSearchQuery>,
) -> impl IntoResponse {
    // Validate query
    let q_trimmed = params.q.trim();
    if q_trimmed.is_empty() {
        return (StatusCode::BAD_REQUEST, "query parameter `q` is required").into_response();
    }
    if q_trimmed.len() > 64 {
        return (StatusCode::BAD_REQUEST, "query too long (max 64 chars)").into_response();
    }
    let limit = params.limit.unwrap_or(20).clamp(1, 50) as usize;

    let q_lower = q_trimmed.to_lowercase();
    let mut results: Vec<serde_json::Value> = Vec::new();
    let mut seen_addresses: std::collections::HashSet<String> = std::collections::HashSet::new();

    // 1. Prefix scan on USERS_BY_NAME for display-name matches.
    //    The index key is `lowercase(name) + 0x00 + address` so a prefix
    //    scan with the lowercased query bytes returns every row whose name
    //    starts with that query.
    if let Ok(entries) = state
        .storage
        .prefix_iter_cf(cf::USERS_BY_NAME, q_lower.as_bytes(), limit * 4)
    {
        for (key, _) in &entries {
            if results.len() >= limit {
                break;
            }
            let (_name_lower, address) = match decode_users_by_name_key(key) {
                Some(parts) => parts,
                None => continue,
            };
            if seen_addresses.contains(address) {
                continue;
            }
            if let Some(entry) = build_search_result(&state, address) {
                seen_addresses.insert(address.to_string());
                results.push(entry);
            }
        }
    }

    // 2. Address-prefix matches: if the query looks like a klv1 prefix,
    //    fall through to USERS to find any address starting with that
    //    prefix. This lets users complete `@klv1abc` even when no display
    //    name is set.
    if results.len() < limit && q_trimmed.starts_with("klv1") {
        if let Ok(entries) = state
            .storage
            .prefix_iter_cf(cf::USERS, q_trimmed.as_bytes(), limit * 2)
        {
            for (key, _) in &entries {
                if results.len() >= limit {
                    break;
                }
                let address = match std::str::from_utf8(key) {
                    Ok(s) if s.starts_with("klv1") => s,
                    _ => continue,
                };
                if seen_addresses.contains(address) {
                    continue;
                }
                if let Some(entry) = build_search_result(&state, address) {
                    seen_addresses.insert(address.to_string());
                    results.push(entry);
                }
            }
        }
    }

    Json(serde_json::json!({ "users": results })).into_response()
}

/// Build a single search-result entry for `address` from the USERS row.
/// Returns `None` if the user record is missing or unparseable.
fn build_search_result(state: &Arc<AppState>, address: &str) -> Option<serde_json::Value> {
    let bytes = state
        .storage
        .get_cf(cf::USERS, address.as_bytes())
        .ok()
        .flatten()?;
    let user: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let display_name = user.get("display_name").and_then(|v| v.as_str()).map(String::from);
    let avatar_cid = user.get("avatar_cid").and_then(|v| v.as_str()).map(String::from);
    // `verified` reflects on-chain registration: definition is
    // "USERS record exists AND `registered_at` is present AND > 0". The
    // chain scanner sets a real timestamp on UserRegistered events; L2-only
    // ProfileUpdate creates records with `registered_at: 0` (router.rs).
    // Missing field falls through to `false` — defensive against malformed
    // records but should never happen in normal flow because the
    // ProfileUpdate / UserRegistered handlers always populate the field.
    let verified = user
        .get("registered_at")
        .and_then(|v| v.as_u64())
        .map(|ts| ts > 0)
        .unwrap_or(false);
    // `is_bot` / `bot_handle` are part of the projection because this endpoint
    // feeds the `@`-mention popover, which renders the Bot badge (spec 6 §6.2).
    // This response is an explicit field list, NOT a passthrough of the users
    // record — a field omitted here is simply unavailable to that UI.
    //
    // The two signals stay orthogonal and must never be merged into one glyph:
    // `verified` means "paid to register on-chain"; `is_bot` means "this account
    // says it is automated", which is free, self-declared and cosmetic. The badge
    // is shown for EVERY self-declared bot, verified or not — an unverified bot
    // is precisely the one a user most needs labelled.
    let is_bot = user.get("is_bot").and_then(|v| v.as_bool()).unwrap_or(false);
    let bot_handle = user.get("bot_handle").and_then(|v| v.as_str()).map(String::from);
    Some(serde_json::json!({
        "address": address,
        "display_name": display_name,
        "avatar_cid": avatar_cid,
        "verified": verified,
        "is_bot": is_bot,
        "bot_handle": bot_handle,
    }))
}

/// GET /api/v1/users/:address
pub async fn get_user(
    Extension(state): Extension<Arc<AppState>>,
    Path(address): Path<String>,
) -> impl IntoResponse {
    // Resolve device key → wallet address so lookups by device key find the right profile
    let resolved = state.identity.resolve(&address).unwrap_or_else(|_| address.clone());
    match state.storage.get_cf(cf::USERS, resolved.as_bytes()) {
        Ok(Some(data)) => match serde_json::from_slice::<serde_json::Value>(&data) {
            Ok(mut user) => {
                // Enrich with follower/following counts
                let (following_count, follower_count) = state
                    .storage
                    .get_follower_counts(&resolved)
                    .unwrap_or((0, 0));
                if let serde_json::Value::Object(ref mut map) = user {
                    map.insert("follower_count".into(), serde_json::json!(follower_count));
                    map.insert("following_count".into(), serde_json::json!(following_count));
                }
                Json(serde_json::json!({ "user": user })).into_response()
            }
            Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "corrupt user data").into_response(),
        },
        Ok(None) => {
            // Return an empty profile instead of 404 — the address is valid,
            // the user just hasn't set a profile yet. This avoids noisy 404s
            // in the browser console for users who have posted but never
            // configured a display name or avatar.
            let (following_count, follower_count) = state
                .storage
                .get_follower_counts(&resolved)
                .unwrap_or((0, 0));
            Json(serde_json::json!({
                "user": {
                    "address": resolved,
                    "follower_count": follower_count,
                    "following_count": following_count,
                }
            })).into_response()
        }
        Err(e) => {
            {
                tracing::error!(error = %e, "Storage error in API handler");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
            }
        }
    }
}

/// GET /api/v1/users/:address/enc-keys — device encryption key directory (protocol §2.4).
///
/// Returns all active (non-revoked) X25519 device encryption public keys bound to
/// the wallet. This is public key material (not secret): any authenticated user may
/// fetch a recipient's keys to wrap message keys to each of the recipient's devices
/// (multi-device E2E). Wrapped key material itself lives in the `channel_keys` CF,
/// never here.
///
/// l2-node 0.142.0: every served key carries `"bound"`. `true` = the row
/// holds the wallet's `wallet_signature` (std base64, 64 bytes) over
/// `ogmara-enc-bind:{network}:{enc_pub}:{device_id}:{wallet}:{ts}` (Klever
/// message format) — verifiable by any client without trusting this node.
/// `false` = a binding stored before 0.142.0 (no signature retained); still
/// served, clients decide how far to trust it until the device re-binds.
pub async fn get_enc_keys(
    Extension(state): Extension<Arc<AppState>>,
    Path(address): Path<String>,
) -> impl IntoResponse {
    // Resolve device key → wallet so a lookup by device address still finds the owner.
    let wallet = state.identity.resolve(&address).unwrap_or_else(|_| address.clone());
    let mut prefix = wallet.as_bytes().to_vec();
    prefix.push(0xFF);
    match state
        .storage
        .prefix_iter_cf(cf::DEVICE_ENC_KEYS, &prefix, 256)
    {
        Ok(entries) => {
            // Return only active keys — superseded rows (`revoked: true`) stay in
            // the CF for the device's history but must not be served to senders;
            // explicit revokes live in their own CF since l2-node 0.156.0.
            let active: Vec<serde_json::Value> = entries
                .into_iter()
                .filter_map(|(_, v)| serde_json::from_slice::<serde_json::Value>(&v).ok())
                .filter(|r| !r.get("revoked").and_then(|b| b.as_bool()).unwrap_or(false))
                .collect();
            // l2-node 0.156.0: revoking an enc_pub retires its KEM key
            // (protocol §2.4) — never serve it, on any row. One point lookup
            // per served KEM key in the derived retired-KEM index.
            let mut retired: std::collections::HashSet<String> = std::collections::HashSet::new();
            for r in &active {
                if let Some(kp) = r.get("kem_pub").and_then(|k| k.as_str()) {
                    let hit = crate::messages::enc_keys::kem_hash(kp)
                        .map(|h| crate::messages::enc_keys::kem_retired_at(&state.storage, &wallet, &h))
                        .transpose();
                    match hit {
                        Ok(Some(Some(_))) => {
                            retired.insert(kp.to_ascii_lowercase());
                        }
                        Ok(_) => {}
                        Err(e) => {
                            tracing::error!(error = %e, "retired-kem lookup failed");
                            return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
                        }
                    }
                }
            }
            let keys: Vec<serde_json::Value> = active.into_iter().map(|r| mark_enc_key_binding(r, &retired)).collect();
            // G1 (l2-node 0.151.0): an empty directory on this node may only
            // mean the wallet bound its keys before this node joined (the
            // bindings are gossip-only otherwise). Ask peers for the wallet's
            // identity bundle — SCOPE_ALL, which includes the enc-key entries
            // (SCOPE_ENC_KEYS): the network task dedups pulls per wallet per
            // session regardless of scope, so a narrower first pull would
            // suppress a later full one (e.g. at that wallet's auth here) and
            // leave its delegations/follows unpulled. Unauthenticated
            // route: only plausible addresses, behind a per-wallet dedup and
            // a node-wide per-window budget (`EncKeysPullGate`). The pull is
            // asynchronous — this response stays empty; a retry after the
            // pull lands sees the keys.
            if keys.is_empty()
                && crate::network::identity_sync::is_plausible_subject(&wallet)
                && crate::crypto::address_to_pubkey_bytes(&wallet).is_ok()
            {
                let admitted = state
                    .enc_keys_pull_gate
                    .lock()
                    .map(|mut g| g.try_admit(&wallet, std::time::Instant::now()))
                    .unwrap_or(false);
                if admitted {
                    let _ = state.identity_sync_tx.send(crate::network::IdentitySyncCommand {
                        wallet: wallet.clone(),
                        scopes: crate::network::identity_sync::SCOPE_ALL,
                    });
                }
            }
            Json(serde_json::json!({ "address": wallet, "keys": keys })).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "enc-keys lookup failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// Annotate one served enc-key row with `"bound"` (l2-node 0.142.0): `true`
/// iff it carries a well-formed `wallet_signature` (std base64 of 64 bytes).
/// A malformed signature field is dropped and the row served unbound.
fn mark_enc_key_binding(mut row: serde_json::Value, retired_kem: &std::collections::HashSet<String>) -> serde_json::Value {
    let sig64 = |field: &str, row: &serde_json::Value| {
        row.get(field)
            .and_then(|v| v.as_str())
            .and_then(|s| base64::Engine::decode(&base64::engine::general_purpose::STANDARD, s).ok())
            .is_some_and(|b| b.len() == 64)
    };
    let mut bound = sig64("wallet_signature", &row);
    // l2-node 0.156.0 (protocol §2.4, D26): the KEM key is served with the
    // signature of the v2 binding that set it. `kem_bound` = that binding
    // was for THIS row's device_id, so the v2 claim rebuilt from the served
    // fields is exactly the string the node verified at ingest (no crypto
    // at serve time). Clients verify it themselves before wrapping.
    let kem_pub = row.get("kem_pub").and_then(|k| k.as_str()).map(str::to_ascii_lowercase);
    let has_kem = kem_pub.as_ref().is_some_and(|k| !retired_kem.contains(k));
    let kem_bound = has_kem
        && sig64("kem_wallet_signature", &row)
        && row.get("kem_device_id").and_then(|d| d.as_str()) == row.get("device_id").and_then(|d| d.as_str());
    // A v2 classic winner signs the v2 claim, which needs the KEM fields; once
    // its KEM key is retired (withheld) clients cannot rebuild that claim, so
    // the row is served unbound (security audit round 1, finding 6).
    if !has_kem && row.get("claim_version").and_then(|v| v.as_u64()) == Some(2) {
        bound = false;
    }
    if let serde_json::Value::Object(ref mut map) = row {
        if !bound {
            map.remove("wallet_signature");
        }
        map.insert("bound".into(), serde_json::json!(bound));
        if !has_kem {
            for f in ["kem_alg", "kem_pub", "kem_ts", "kem_wallet_signature"] {
                map.remove(f);
            }
        }
        map.insert("kem_bound".into(), serde_json::json!(kem_bound));
        // Rows written before 0.156.0 were all v1 bindings.
        map.entry("claim_version").or_insert(serde_json::json!(1));
        for f in ["claim_id", "kem_claim_id", "kem_device_id", "hist", "kem_seen"] {
            map.remove(f);
        }
    }
    row
}

/// Load, visibility-check (audit W37) and engagement-enrich a single news
/// feed entry by `msg_id`. Returns `None` when the message is missing,
/// undecodable, or not visible to `caller`.
///
/// Extracted so the global feed (`list_news` over `NEWS_FEED`) and the
/// tag-filtered feed (`tag_filtered_news_ids` over `NEWS_BY_TAG`) share one
/// enrichment path and cannot drift — the `users/{address}/posts` `total`
/// bug shape.
fn enrich_news_msg_id(
    msg_id: &[u8; 32],
    state: &AppState,
    caller: Option<&str>,
) -> Option<serde_json::Value> {
    let envelope_bytes = state.storage.get_message(msg_id).ok()??;
    let envelope =
        rmp_serde::from_slice::<crate::messages::envelope::Envelope>(&envelope_bytes).ok()?;
    let resolved_author = state
        .identity
        .resolve(&envelope.author)
        .unwrap_or_else(|_| envelope.author.clone());
    if !news_item_visible(&state.storage, &state.identity, &envelope, &resolved_author, caller) {
        return None;
    }
    let mut post = envelope_to_json(&envelope, &state.identity);
    if let serde_json::Value::Object(ref mut map) = post {
        let is_comment = map
            .get("msg_type")
            .and_then(|v| v.as_str())
            .map(|s| s == "NewsComment")
            .unwrap_or(false);
        let is_repost = map
            .get("msg_type")
            .and_then(|v| v.as_str())
            .map(|s| s == "NewsRepost")
            .unwrap_or(false);

        let reactions = state.storage.get_news_reactions(msg_id).unwrap_or_default();
        let reaction_counts: serde_json::Map<String, serde_json::Value> = reactions
            .into_iter()
            .map(|(e, c)| (e, serde_json::json!(c)))
            .collect();
        map.insert("reaction_counts".into(), serde_json::json!(reaction_counts));
        map.insert(
            "repost_count".into(),
            serde_json::json!(state.storage.get_repost_count(msg_id).unwrap_or(0)),
        );
        map.insert(
            "comment_count".into(),
            serde_json::json!(state.storage.get_comment_count(msg_id).unwrap_or(0)),
        );

        if is_comment {
            if let Ok(payload) = rmp_serde::from_slice::<
                crate::messages::types::NewsCommentPayload,
            >(&envelope.payload)
            {
                map.insert(
                    "parent_post_id".into(),
                    serde_json::json!(hex::encode(payload.post_id)),
                );
                if let Ok(Some(parent_bytes)) = state.storage.get_message(&payload.post_id) {
                    if let Ok(parent_env) = rmp_serde::from_slice::<
                        crate::messages::envelope::Envelope,
                    >(&parent_bytes)
                    {
                        let parent_author = state
                            .identity
                            .resolve(&parent_env.author)
                            .unwrap_or_else(|_| parent_env.author.clone());
                        if news_item_visible(
                            &state.storage,
                            &state.identity,
                            &parent_env,
                            &parent_author,
                            caller,
                        ) {
                            map.insert(
                                "parent_author".into(),
                                serde_json::json!(parent_author),
                            );
                            if let Ok(parent_payload) = rmp_serde::from_slice::<
                                crate::messages::types::NewsPostPayload,
                            >(&parent_env.payload)
                            {
                                if !parent_payload.title.is_empty() {
                                    map.insert(
                                        "parent_title".into(),
                                        serde_json::json!(parent_payload.title),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        if is_repost {
            enrich_repost_json(map, &envelope, state, caller);
        }
    }
    enrich_message_json(&mut post, &state.storage);
    Some(post)
}

/// Resolve `?tag=` / `?tags=` into an ordered, de-duplicated `Vec<[u8; 32]>`
/// of news `msg_id`s (newest-first) plus a conservative `has_more`, by
/// scanning the `NEWS_BY_TAG` index rather than the global `NEWS_FEED`.
///
/// `tags` is an OR-set: a post carrying any of the tags is included, counted
/// once. Cursor (`before` = older, `after` = newer) is honoured as a
/// `(timestamp, msg_id)` threshold, resolved the same anti-oracle way as the
/// global feed (an unknown / invisible cursor falls back to the newest
/// page). `has_more` is true when any single-tag sub-scan filled `limit`, or
/// the merged candidate set (pre-truncation) exceeded it — measured before
/// the visibility filter in `enrich_news_msg_id`, matching the global feed.
fn tag_filtered_news_ids(
    state: &AppState,
    tags: &[String],
    params: &PaginationParams,
    limit: usize,
    caller: Option<&str>,
) -> Result<(Vec<[u8; 32]>, bool), anyhow::Error> {
    use crate::storage::schema;

    // Resolve a hex msg_id cursor to (timestamp, msg_id). None => newest page.
    // Same visibility gate as the global feed's `cursor_seek`: an invisible or
    // unknown cursor is indistinguishable, so it can't be used as an
    // existence/timestamp oracle for a Followers-only post.
    let resolve_cursor = |hex_id: &str| -> Option<(u64, [u8; 32])> {
        let msg_id: [u8; 32] = hex::decode(hex_id).ok()?.try_into().ok()?;
        let env_bytes = state.storage.get_message(&msg_id).ok()??;
        let env =
            rmp_serde::from_slice::<crate::messages::envelope::Envelope>(&env_bytes).ok()?;
        let feed_key = schema::encode_news_key(env.timestamp, &msg_id);
        if !state.storage.exists_cf(cf::NEWS_FEED, &feed_key).unwrap_or(false) {
            return None;
        }
        let resolved_author = state
            .identity
            .resolve(&env.author)
            .unwrap_or_else(|_| env.author.clone());
        if !news_item_visible(&state.storage, &state.identity, &env, &resolved_author, caller) {
            return None;
        }
        Some((env.timestamp, msg_id))
    };

    // "newer" (after) vs "older" (before) vs newest page.
    enum Dir {
        Newest,
        Older(u64, [u8; 32]),
        Newer(u64, [u8; 32]),
    }
    let dir = if let Some(a) = &params.after {
        match resolve_cursor(a) {
            Some((ts, id)) => Dir::Newer(ts, id),
            None => Dir::Newest,
        }
    } else if let Some(b) = &params.before {
        match resolve_cursor(b) {
            Some((ts, id)) => Dir::Older(ts, id),
            None => Dir::Newest,
        }
    } else {
        Dir::Newest
    };

    let mut any_subscan_full = false;
    // Dedup by msg_id, remembering the post timestamp for the merge sort.
    let mut seen: std::collections::HashMap<[u8; 32], u64> = std::collections::HashMap::new();

    for tag in tags {
        let prefix = schema::news_by_tag_prefix(tag);
        let rows = match &dir {
            Dir::Newest => state.storage.prefix_iter_cf(cf::NEWS_BY_TAG, &prefix, limit)?,
            Dir::Older(ts, id) => {
                let start = schema::encode_news_by_tag_key(tag, *ts, id);
                state
                    .storage
                    .prefix_iter_cf_after(cf::NEWS_BY_TAG, &start, &prefix, limit)?
            }
            Dir::Newer(ts, id) => {
                let start = schema::encode_news_by_tag_key(tag, *ts, id);
                state
                    .storage
                    .reverse_iter_cf_before(cf::NEWS_BY_TAG, &start, &prefix, limit)?
            }
        };
        if rows.len() == limit {
            any_subscan_full = true;
        }
        for (key, _) in rows {
            if let Some((post_ts, mid)) = schema::decode_news_by_tag_key(&key) {
                seen.entry(mid).or_insert(post_ts);
            }
        }
    }

    let mut merged: Vec<([u8; 32], u64)> = seen.into_iter().collect();
    // Newest-first; msg_id as a stable tie-break.
    merged.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    // For the "newer" page we want the entries CLOSEST to the cursor (the
    // oldest of the newer set), matching the global feed's
    // reverse_iter_cf_before semantics — take from the tail, then flip.
    let has_more = any_subscan_full || merged.len() > limit;
    let ordered: Vec<[u8; 32]> = if matches!(dir, Dir::Newer(..)) {
        let mut tail: Vec<[u8; 32]> =
            merged.iter().rev().take(limit).map(|(id, _)| *id).collect();
        tail.reverse();
        tail
    } else {
        merged.into_iter().take(limit).map(|(id, _)| id).collect()
    };

    Ok((ordered, has_more))
}

/// GET /api/v1/news
///
/// Public feed, but a `Followers`-only post (audit W37) is only included for
/// an authenticated caller who follows its author (or the author themselves)
/// — same filter-after-fetch approximation `list_channels` already uses for
/// private channels (may return fewer than `limit` even when more visible
/// posts exist further back).
///
/// Pagination is cursor-based (l2-node 0.123.0+): `?before=<hex msg_id>`
/// returns the page of posts strictly OLDER than that post, `?after=<hex
/// msg_id>` the page strictly NEWER. `NEWS_FEED` is keyed by `!timestamp`
/// (newest-first), so "older" walks forward from the cursor and "newer" walks
/// backward — mirroring `get_channel_messages`. An unresolvable cursor falls
/// back to the newest page (same as the channel handler). The response carries
/// `has_more` (true when the raw index scan filled `limit`, i.e. before the
/// W37 visibility filter — so it can be conservatively true on the final page
/// if that page was all filtered out).
pub async fn list_news(
    Extension(state): Extension<Arc<AppState>>,
    auth_user: Option<Extension<AuthUser>>,
    Query(params): Query<PaginationParams>,
) -> impl IntoResponse {
    let limit = params.limit.unwrap_or(20).min(100) as usize;
    let caller = auth_user.as_ref().map(|u| u.address.as_str());

    // --- Tag filter (l2-node 0.124.0+). `?tags=` (OR-set, cap 50) wins over
    // `?tag=`. Every tag is normalized to canonical form (protocol §3.5)
    // before lookup, so `?tag=Klever` matches indexed `klever`. When a filter
    // is present the feed is scanned from `NEWS_BY_TAG` instead of
    // `NEWS_FEED`; everything else (cursor, has_more, W37 visibility,
    // enrichment) is identical because both paths share `enrich_news_msg_id`.
    let tag_filter: Vec<String> = if let Some(raw) = params.tags.as_deref() {
        crate::util::normalize_tags_dedup(raw.split(','))
            .into_iter()
            .take(50)
            .collect()
    } else if let Some(raw) = params.tag.as_deref() {
        crate::util::normalize_tag(raw).into_iter().collect()
    } else {
        Vec::new()
    };
    let tag_requested = params.tags.is_some() || params.tag.is_some();

    if tag_requested {
        // A tag filter that normalizes to nothing (all entries invalid) is an
        // explicit empty result — NOT a silent fall-through to the global feed.
        if tag_filter.is_empty() {
            return Json(serde_json::json!({
                "posts": [],
                "total": 0,
                "page": params.page.unwrap_or(1),
                "has_more": false,
            }))
            .into_response();
        }
        return match tag_filtered_news_ids(&state, &tag_filter, &params, limit, caller) {
            Ok((ordered_ids, has_more)) => {
                let posts: Vec<serde_json::Value> = ordered_ids
                    .iter()
                    .filter_map(|id| enrich_news_msg_id(id, &state, caller))
                    .collect();
                let total = posts.len();
                Json(serde_json::json!({
                    "posts": posts,
                    "total": total,
                    "page": params.page.unwrap_or(1),
                    "has_more": has_more,
                }))
                .into_response()
            }
            Err(e) => {
                tracing::error!(error = %e, "Storage error in list_news tag filter");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
            }
        };
    }

    // Resolve a hex `msg_id` cursor to its `NEWS_FEED` key. `None` => not a
    // valid/known/visible post => fall back to the newest page.
    //
    // The visibility gate here is load-bearing, not just tidiness: without it a
    // caller who holds the `msg_id` of a `Followers`-only post they can't see
    // (audit W37) could hand it in as `before=`/`after=` and, by observing
    // whether pagination "took", confirm the post exists and bracket its
    // timestamp between two visible posts — an oracle the row-level filter
    // below doesn't close because it never runs for a cursor. Returning `None`
    // for an invisible cursor makes it byte-for-byte indistinguishable from an
    // unknown one. Mirrors `get_channel_messages`'s cross-channel cursor guard.
    let cursor_seek = |hex_id: &str| -> Option<Vec<u8>> {
        let msg_id: [u8; 32] = hex::decode(hex_id).ok()?.try_into().ok()?;
        let env_bytes = state.storage.get_message(&msg_id).ok()??;
        let env =
            rmp_serde::from_slice::<crate::messages::envelope::Envelope>(&env_bytes).ok()?;
        let key = crate::storage::schema::encode_news_key(env.timestamp, &msg_id);
        if !state.storage.exists_cf(cf::NEWS_FEED, &key).unwrap_or(false) {
            return None;
        }
        let resolved_author = state
            .identity
            .resolve(&env.author)
            .unwrap_or_else(|_| env.author.clone());
        if !news_item_visible(&state.storage, &state.identity, &env, &resolved_author, caller) {
            return None;
        }
        Some(key)
    };

    // `reverse_order` tracks whether the iterator returned newest-last (the
    // `after` / newer-page case) and needs flipping to the newest-first order
    // the response always uses.
    let (entries_result, reverse_order) = if let Some(after_hex) = &params.after {
        match cursor_seek(after_hex) {
            Some(seek) => (
                state
                    .storage
                    .reverse_iter_cf_before(cf::NEWS_FEED, &seek, &[], limit),
                true,
            ),
            None => (state.storage.prefix_iter_cf(cf::NEWS_FEED, &[], limit), false),
        }
    } else if let Some(before_hex) = &params.before {
        match cursor_seek(before_hex) {
            Some(seek) => (
                state
                    .storage
                    .prefix_iter_cf_after(cf::NEWS_FEED, &seek, &[], limit),
                false,
            ),
            None => (state.storage.prefix_iter_cf(cf::NEWS_FEED, &[], limit), false),
        }
    } else {
        (state.storage.prefix_iter_cf(cf::NEWS_FEED, &[], limit), false)
    };

    match entries_result {
        Ok(mut entries) => {
            if reverse_order {
                entries.reverse();
            }
            // `has_more` is measured on the raw index scan, before the W37
            // visibility filter below can drop entries.
            let has_more = entries.len() == limit;
            let mut posts = Vec::with_capacity(entries.len());
            for (key, _) in &entries {
                // Key: (!timestamp:8, msg_id:32)
                if key.len() >= 40 {
                    let msg_id: [u8; 32] = key[8..40].try_into().unwrap_or([0u8; 32]);
                    if let Some(post) = enrich_news_msg_id(&msg_id, &state, caller) {
                        posts.push(post);
                    }
                }
            }
            let total = posts.len();
            Json(serde_json::json!({
                "posts": posts,
                "total": total,
                "page": params.page.unwrap_or(1),
                "has_more": has_more,
            }))
            .into_response()
        }
        Err(e) => {
            {
                tracing::error!(error = %e, "Storage error in API handler");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
            }
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct HotTopicsParams {
    /// Only `"24h"` is supported in this version; any other value → 400.
    pub window: Option<String>,
    pub limit: Option<u32>,
}

/// GET /api/v1/news/hot-topics — trending news hashtags over a rolling 24h
/// window, aggregated network-wide from peer digests (spec 3 §3.9).
///
/// `{ "scope": "network" | "local", "topics": [ { "hashtag", "count" } ] }`,
/// sorted by count desc (ties by hashtag asc). `count` is a network-wide
/// distinct-`NewsPost` estimate (HyperLogLog, ~±2%) after the median trim.
/// Served from a `[hot_topics] cache_ttl_secs` server-side cache.
pub async fn hot_topics(
    Extension(state): Extension<Arc<AppState>>,
    Query(params): Query<HotTopicsParams>,
) -> impl IntoResponse {
    if let Some(w) = params.window.as_deref() {
        if w != "24h" {
            return (
                StatusCode::BAD_REQUEST,
                "window: only \"24h\" is supported",
            )
                .into_response();
        }
    }
    let Some(agg) = state.hot_topics.as_ref() else {
        // Storage-less test state / subsystem never constructed.
        return Json(serde_json::json!({ "scope": "local", "topics": [] }))
            .into_response();
    };
    let cfg = agg.config();
    if !cfg.enabled {
        return Json(serde_json::json!({ "scope": "local", "topics": [] }))
            .into_response();
    }
    let limit = params
        .limit
        .map(|l| l as usize)
        .unwrap_or(cfg.limit_default)
        .min(cfg.limit_cap.min(100))
        .max(1);
    // The query does a bounded-but-real RocksDB window scan + HLL merges;
    // keep it off the async reactor (Code+Security Audit W2). `query` is
    // itself single-flighted, so concurrent misses don't stack.
    let agg = agg.clone();
    let res = match tokio::task::spawn_blocking(move || {
        agg.query(limit, crate::network::hot_topics::now_ms())
    })
    .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "hot-topics query task join failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
        }
    };
    Json(serde_json::json!({
        "scope": res.scope.as_str(),
        "topics": res.topics,
    }))
    .into_response()
}

/// GET /api/v1/news/{msg_id} — single news post with comments.
///
/// A `Followers`-only post (audit W37) 404s for anyone who isn't the author
/// or an authenticated follower — same no-existence-leakage precedent as
/// `get_channel`'s private-channel handling.
pub async fn get_news_post(
    Extension(state): Extension<Arc<AppState>>,
    auth_user: Option<Extension<AuthUser>>,
    Path(msg_id_hex): Path<String>,
) -> impl IntoResponse {
    let msg_id = match hex::decode(&msg_id_hex) {
        Ok(bytes) if bytes.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            arr
        }
        _ => return (StatusCode::BAD_REQUEST, "invalid msg_id").into_response(),
    };

    // Fetch the post envelope
    let envelope_bytes = match state.storage.get_message(&msg_id) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return (StatusCode::NOT_FOUND, "post not found").into_response(),
        Err(e) => {
            tracing::error!(error = %e, "Storage error fetching news post");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
        }
    };

    let envelope = match rmp_serde::from_slice::<crate::messages::envelope::Envelope>(&envelope_bytes) {
        Ok(env) => env,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "corrupt envelope").into_response(),
    };

    let resolved_author = state
        .identity
        .resolve(&envelope.author)
        .unwrap_or_else(|_| envelope.author.clone());
    let caller = auth_user.as_ref().map(|u| u.address.as_str());
    if !news_item_visible(&state.storage, &state.identity, &envelope, &resolved_author, caller) {
        return (StatusCode::NOT_FOUND, "post not found").into_response();
    }

    let mut post = envelope_to_json(&envelope, &state.identity);

    // Enrich with engagement counts
    if let serde_json::Value::Object(ref mut map) = post {
        let reactions = state.storage.get_news_reactions(&msg_id).unwrap_or_default();
        let reaction_counts: serde_json::Map<String, serde_json::Value> = reactions
            .into_iter()
            .map(|(e, c)| (e, serde_json::json!(c)))
            .collect();
        map.insert("reaction_counts".into(), serde_json::json!(reaction_counts));
        map.insert(
            "repost_count".into(),
            serde_json::json!(state.storage.get_repost_count(&msg_id).unwrap_or(0)),
        );
        map.insert(
            "comment_count".into(),
            serde_json::json!(state.storage.get_comment_count(&msg_id).unwrap_or(0)),
        );

        let is_repost = map.get("msg_type")
            .and_then(|v| v.as_str())
            .map(|s| s == "NewsRepost")
            .unwrap_or(false);
        if is_repost {
            enrich_repost_json(map, &envelope, &state, caller);
        }
    }
    enrich_message_json(&mut post, &state.storage);

    // Fetch comments (prefix scan NEWS_COMMENTS by post_id)
    let comments = match state.storage.prefix_iter_cf(cf::NEWS_COMMENTS, &msg_id, 200) {
        Ok(entries) => {
            let mut result = Vec::with_capacity(entries.len());
            for (key, _) in &entries {
                // Key: (post_id[32], timestamp[8], msg_id[32])
                if key.len() >= 72 {
                    let comment_id: [u8; 32] = key[40..72].try_into().unwrap_or([0u8; 32]);
                    if let Ok(Some(comment_bytes)) = state.storage.get_message(&comment_id) {
                        if let Ok(comment_env) = rmp_serde::from_slice::<
                            crate::messages::envelope::Envelope,
                        >(&comment_bytes)
                        {
                            let mut comment = envelope_to_json(&comment_env, &state.identity);
                            enrich_message_json(&mut comment, &state.storage);
                            result.push(comment);
                        }
                    }
                }
            }
            result
        }
        Err(_) => Vec::new(),
    };

    Json(serde_json::json!({
        "post": post,
        "comments": comments,
    }))
    .into_response()
}

// --- Social endpoints (public) ---

/// GET /api/v1/users/:address/followers
pub async fn get_followers(
    Extension(state): Extension<Arc<AppState>>,
    Path(address): Path<String>,
    Query(params): Query<PaginationParams>,
) -> impl IntoResponse {
    let limit = params.limit.unwrap_or(50).min(200) as usize;
    match state.storage.get_followers(&address, limit) {
        Ok(followers) => {
            let (_, follower_count) = state.storage.get_follower_counts(&address).unwrap_or((0, 0));
            Json(serde_json::json!({
                "followers": followers,
                "total": follower_count,
                "page": params.page.unwrap_or(1),
            }))
            .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "Storage error in API handler");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// GET /api/v1/users/:address/following
pub async fn get_following(
    Extension(state): Extension<Arc<AppState>>,
    Path(address): Path<String>,
    Query(params): Query<PaginationParams>,
) -> impl IntoResponse {
    let limit = params.limit.unwrap_or(50).min(200) as usize;
    match state.storage.get_following(&address, limit) {
        Ok(following) => {
            let (following_count, _) = state.storage.get_follower_counts(&address).unwrap_or((0, 0));
            Json(serde_json::json!({
                "following": following,
                "total": following_count,
                "page": params.page.unwrap_or(1),
            }))
            .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "Storage error in API handler");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

// --- Authenticated endpoint handlers ---

/// POST /api/v1/messages — submit a signed message envelope
pub async fn post_message(
    Extension(state): Extension<Arc<AppState>>,
    Extension(_auth_user): Extension<AuthUser>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    use crate::messages::router::RouteResult;

    // Track incoming bytes for dashboard metrics
    state.counters.add_bytes_in(body.len() as u64);
    state.counters.inc_messages_received();

    match state.router.process_message(&body) {
        RouteResult::Accepted {
            msg_id,
            raw_bytes,
            msg_type: _,
            // The caller authenticated to submit this (self-authored)
            // message, so `api/auth.rs`'s existing one-shot identity-sync
            // trigger already covers this exact wallet before this handler
            // ever runs — the broadened observed-author trigger only wires
            // into the live-gossip path (`handle_gossip_message`), where no
            // such auth-time trigger exists for a message's author.
            author,
            bot_commands_changed,
            key_status,
            erased_on_arrival,
        } => {
            state.counters.inc_messages_stored();
            // Private-channel lifecycle (l2-node 0.149.0): local evidence
            // only when the caller authored the envelope itself.
            note_local_channel_activity(&state, &raw_bytes, &author, &_auth_user.address);

            // Real-time GossipSub delivery outcome (B4 fix proper,
            // 0.48.4). `None` for messages with no gossip topic; set to
            // the publish outcome otherwise. The message is already
            // persisted above, so this is purely an advisory hint.
            let mut delivery: Option<&'static str> = None;

            // Publish to GossipSub so other nodes receive the message
            if let Ok(envelope) =
                rmp_serde::from_slice::<crate::messages::envelope::Envelope>(&raw_bytes)
            {
                // An already-present key wrap was not stored, so it is not
                // relayed either (round-4 audit W1b).
                // A message erased on arrival by a pending GDPR deletion
                // request (l2-node 0.151.0) is stored hidden, never relayed.
                let relay = key_status != Some(crate::messages::router::KeyStatus::AlreadyPresent)
                    && !erased_on_arrival;
                if let Some(topic) = gossip_topic_for_envelope(&envelope, &state.klever_network).filter(|_| relay) {
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    let sent = state
                        .gossip_tx
                        .send(crate::network::GossipPublish {
                            topic,
                            data: raw_bytes.clone(),
                            respond_to: Some(tx),
                        })
                        .is_ok();
                    delivery = if !sent {
                        // Network task gone — message is stored, will
                        // propagate via backfill once a node serves it.
                        Some("pending")
                    } else {
                        // Bounded wait: the network task answers in
                        // microseconds in steady state. A timeout means
                        // it's busy, not that the publish failed — the
                        // message is stored regardless.
                        match tokio::time::timeout(
                            std::time::Duration::from_millis(1500),
                            rx,
                        )
                        .await
                        {
                            Ok(Ok(crate::network::PublishOutcome::Propagated)) => {
                                Some("propagated")
                            }
                            Ok(Ok(crate::network::PublishOutcome::Degraded)) => {
                                Some("degraded")
                            }
                            Ok(Err(_)) | Err(_) => Some("pending"),
                        }
                    };
                }

                // Belt-and-suspenders channel-topic subscribe (mirrors create_channel
                // above): a ChannelCreate submitted through this generic path (rather
                // than the dedicated /channels endpoint) must also subscribe the host
                // to its own channel's gossip topic. A local member's ChannelJoin also
                // re-fires it, covering channels created before this fix was deployed
                // (host never subscribed at creation, so it's still deaf until this
                // no-op-if-already-subscribed catches it here). subscribe_channel is
                // idempotent, so redundant sends across both paths are harmless.
                if let Some(cid) = channel_id_for_resubscribe(&envelope) {
                    if state.channel_subscribe_tx.send(cid).is_err() {
                        tracing::warn!(channel_id = cid, "post_message: channel subscribe channel closed");
                    }
                }

                // Feed to notification engine for mention detection — never for
                // a message erased on arrival (l2-node 0.151.0, audit W-A).
                if let Some(engine) = state.notification_engine.as_ref().filter(|_| !erased_on_arrival) {
                    let engine = engine.clone();
                    // Only fires when the router's content comparison saw a REAL
                    // descriptor change — a no-op republish (every bot restart)
                    // reaches here as `None`.
                    let bot_wallet = bot_commands_changed.clone();
                    tokio::spawn(async move {
                        engine.process(&envelope).await;
                        if let Some(wallet) = bot_wallet {
                            engine.broadcast_bot_commands_changed(&wallet).await;
                        }
                    });
                }
            }

            Json(MessageResponse {
                msg_id: hex::encode(msg_id),
                delivery,
                key_status: key_status.map(|k| k.as_str()),
            })
            .into_response()
        }
        RouteResult::Duplicate => {
            (StatusCode::CONFLICT, "message already exists").into_response()
        }
        RouteResult::KeyConflict(info) => {
            state.counters.inc_failed_validations();
            key_conflict_response(&info)
        }
        RouteResult::PowRequired { address } => {
            state.counters.inc_pow_required();
            state.counters.record_rejection("PoW required", &address);
            pow_required_response(&state, &address)
        }
        RouteResult::Rejected(reason) | RouteResult::Invalid(reason) => {
            state.counters.inc_failed_validations();
            state.counters.record_rejection(&reason, &_auth_user.address);
            rejection_response(reason)
        }
    }
}

/// POST /api/v1/channels — create a channel via a ChannelCreate envelope.
///
/// Processes the message like `post_message` but also extracts the
/// `channel_id` from the `ChannelCreatePayload` so the response includes
/// it alongside the `msg_id`.
pub async fn create_channel(
    Extension(state): Extension<Arc<AppState>>,
    Extension(_auth_user): Extension<AuthUser>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    use crate::messages::envelope::Envelope;
    use crate::messages::router::RouteResult;

    match state.router.process_message(&body) {
        RouteResult::Accepted { msg_id, author, .. } => {
            // Private-channel lifecycle (l2-node 0.149.0): the creator
            // creating through this node is a local member.
            note_local_channel_activity(&state, &body, &author, &_auth_user.address);
            // Try to extract channel_id from the envelope payload
            let channel_id = rmp_serde::from_slice::<Envelope>(&body)
                .ok()
                .and_then(|env| channel_id_for_resubscribe(&env));

            // Subscribe the host to its own new channel's gossip topic (mirrors
            // the subscribe federate already does for the joiner, routes.rs
            // federate_channel). Without this, a creator's node never joins the
            // topic until its next restart (only startup + federate subscribe),
            // so it's deaf to a federated member's gossiped ChannelJoin — the
            // member never reaches CHANNEL_MEMBERS, coverChannelMembers has no
            // target, and the joiner waits on the key forever. Idempotent
            // (subscribe_channel de-dupes).
            if let Some(cid) = channel_id {
                if state.channel_subscribe_tx.send(cid).is_err() {
                    tracing::warn!(channel_id = cid, "create_channel: channel subscribe channel closed");
                }
            }

            Json(serde_json::json!({
                "ok": true,
                "msg_id": hex::encode(msg_id),
                "channel_id": channel_id,
            }))
            .into_response()
        }
        RouteResult::Duplicate => {
            (StatusCode::CONFLICT, "message already exists").into_response()
        }
        RouteResult::PowRequired { address } => pow_required_response(&state, &address),
        RouteResult::KeyConflict(info) => key_conflict_response(&info),
        RouteResult::Rejected(reason) | RouteResult::Invalid(reason) => {
            rejection_response(reason)
        }
    }
}

/// DELETE /api/v1/channels/:channel_id — delete a channel (creator only).
///
/// Removes channel metadata, all members, bans, pins, and invites.
/// Messages remain in storage but the channel is no longer discoverable.
pub async fn delete_channel(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
    Path(channel_id): Path<u64>,
) -> impl IntoResponse {
    // Verify the requester is the channel creator
    let channel_key = channel_id.to_be_bytes();
    match state.storage.get_cf(cf::CHANNELS, &channel_key) {
        Ok(Some(data)) => {
            if let Ok(meta) = serde_json::from_slice::<serde_json::Value>(&data) {
                let creator = meta.get("creator").and_then(|v| v.as_str()).unwrap_or("");
                if creator != auth_user.address {
                    return (StatusCode::FORBIDDEN, "only the channel creator can delete").into_response();
                }
            } else {
                return (StatusCode::INTERNAL_SERVER_ERROR, "corrupt channel data").into_response();
            }
        }
        Ok(None) => return (StatusCode::NOT_FOUND, "channel not found").into_response(),
        Err(e) => {
            tracing::error!(error = %e, "Storage error deleting channel");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response();
        }
    }

    // Atomically tombstone + delete channel metadata + clean up membership/admin
    // state. NOTE: this REST path is LOCAL-ONLY — it does not propagate the deletion
    // to other nodes. Clients should send a signed `ChannelDelete` message
    // (gossiped + reconcile-indexed) so the deletion reaches every node that
    // discovered the channel; this endpoint is kept for backward compatibility.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    if let Err(e) = state.storage.tombstone_channel(channel_id, now, Some(&auth_user.address)) {
        tracing::error!(channel_id, error = %e, "Failed to tombstone channel");
        return (StatusCode::INTERNAL_SERVER_ERROR, "deletion failed").into_response();
    }
    // Round-6 audit REVERTED the round-5 "admin delete" exemption here
    // (`Storage::mark_tombstone_as_admin_delete`) — both a code and a
    // security auditor independently found it completely nullified
    // tombstone-poisoning detection. This route is plain Klever-wallet
    // auth (`api/mod.rs`'s `auth_routes`, NOT `admin_auth_middleware`),
    // and its ONLY authorization check, just above, is
    // `creator == auth_user.address` against the LOCAL, unverified
    // CHANNELS row — the exact forgeable claim C1 is about. Any wallet
    // that forges a `ChannelCreate` naming itself creator is thereby
    // ALSO authorized to call this endpoint and get the exemption
    // stamped, which is cheaper and quieter than the signed-envelope
    // `ChannelDelete` path it was meant to be safe alongside. The
    // exemption's premise was factually wrong on top of being
    // exploitable: for a genuine on-chain channel this route's own
    // creator check already guarantees `deleted_by == real_creator` (the
    // scanner always writes the on-chain creator into the row), so the
    // "false alert on routine admin deletes" false-positive this was
    // built to prevent does not occur for the legitimate case in the
    // first place — the one case that WOULD mismatch (a stale local
    // creator after an on-chain transfer lost to a scan gap) is a real
    // signal worth keeping. No replacement exemption is needed.

    tracing::info!(channel_id, creator = %auth_user.address, "Channel deleted (local REST path)");
    Json(OkResponse { ok: true }).into_response()
}

/// PUT /api/v1/profile — submit a signed profile update
pub async fn update_profile(
    Extension(state): Extension<Arc<AppState>>,
    Extension(_auth_user): Extension<AuthUser>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    use crate::messages::router::RouteResult;

    match state.router.process_message(&body) {
        RouteResult::Accepted {
            raw_bytes,
            bot_commands_changed,
            ..
        } => {
            // A descriptor change submitted HERE must notify this node's own
            // clients. Gossip does not loop a publish back to its origin, so
            // without this the one node a bot publishes through is the only node
            // that never tells its users — precisely inverted from what you want,
            // since those are the bot's own users. (Every other node gets it via
            // the gossip receive path in `network/mod.rs`.)
            if let Some(wallet) = bot_commands_changed {
                if let Some(ref engine) = state.notification_engine {
                    let engine = engine.clone();
                    tokio::spawn(async move {
                        engine.broadcast_bot_commands_changed(&wallet).await;
                    });
                }
            }

            // Publish to GossipSub so other nodes learn the new display_name.
            // Without this the ProfileUpdate was only ever stored locally on
            // the node it was submitted to — other nodes (which discover the
            // wallet via the chain scanner or an authored message, neither of
            // which carries display_name) never saw the name at all.
            if let Ok(envelope) =
                rmp_serde::from_slice::<crate::messages::envelope::Envelope>(&raw_bytes)
            {
                if let Some(topic) = gossip_topic_for_envelope(&envelope, &state.klever_network) {
                    // raw_bytes isn't needed again after this, so move rather than clone.
                    let sent = state
                        .gossip_tx
                        .send(crate::network::GossipPublish {
                            topic,
                            data: raw_bytes,
                            respond_to: None,
                        })
                        .is_ok();
                    if !sent {
                        tracing::warn!("update_profile: gossip network task gone, ProfileUpdate stored locally only");
                    }
                }
            }
            Json(OkResponse { ok: true }).into_response()
        }
        RouteResult::Duplicate => {
            (StatusCode::CONFLICT, "already processed").into_response()
        }
        RouteResult::PowRequired { address } => pow_required_response(&state, &address),
        RouteResult::KeyConflict(info) => key_conflict_response(&info),
        RouteResult::Rejected(reason) | RouteResult::Invalid(reason) => {
            rejection_response(reason)
        }
    }
}

#[derive(serde::Deserialize)]
pub struct FederateRequest {
    /// The host node URL the private channel lives on (from the invite link).
    pub host_url: String,
    /// Private-channel join gate (l2-node 0.140.0): standard base64 of the
    /// caller's raw signed `ChannelInvite` envelope — the same bytes its
    /// `ChannelJoin` carries. Omitted when the caller is already a member.
    #[serde(default)]
    pub invite: Option<String>,
}

/// Confusion/replay guard for `federate_channel`'s bootstrap envelope:
/// true iff `raw` decodes to a `ChannelCreate` whose payload claims
/// `expected_channel_id` AND `channel_type == Private`. Same class of
/// check as `network::envelope_targets_channel` — a host that genuinely
/// owns some OTHER private channel could otherwise return a validly-
/// signed envelope for THAT channel and have it mistaken for proof about
/// the one actually being federated.
fn envelope_is_channel_create_for(raw: &[u8], expected_channel_id: u64) -> bool {
    use crate::messages::envelope::Envelope;
    use crate::messages::types::{deserialize_payload, ChannelType, DeserializedPayload, MessageType};
    let Ok(envelope) = rmp_serde::from_slice::<Envelope>(raw) else { return false };
    if envelope.msg_type != MessageType::ChannelCreate {
        return false;
    }
    match deserialize_payload(envelope.msg_type, &envelope.payload) {
        Ok(DeserializedPayload::ChannelCreate(p)) => {
            p.channel_id == expected_channel_id && p.channel_type == ChannelType::Private
        }
        _ => false,
    }
}

/// Same check as [`envelope_is_channel_create_for`], for `ChannelUpdate`.
/// `ChannelUpdatePayload` has no `channel_type` field (a channel's type
/// is immutable post-creation — only `ChannelCreate` carries it), so this
/// only confirms the targeted `channel_id` matches.
fn envelope_is_channel_update_for(raw: &[u8], expected_channel_id: u64) -> bool {
    use crate::messages::envelope::Envelope;
    use crate::messages::types::{deserialize_payload, DeserializedPayload, MessageType};
    let Ok(envelope) = rmp_serde::from_slice::<Envelope>(raw) else { return false };
    if envelope.msg_type != MessageType::ChannelUpdate {
        return false;
    }
    matches!(
        deserialize_payload(envelope.msg_type, &envelope.payload),
        Ok(DeserializedPayload::ChannelUpdate(p)) if p.channel_id == expected_channel_id
    )
}

#[cfg(test)]
mod federate_channel_envelope_guard_tests {
    //! `envelope_is_channel_create_for`/`envelope_is_channel_update_for`
    //! are the confusion/replay guard for `federate_channel`'s verifiable
    //! bootstrap (security-audit fix, 2026-10-05): a host that genuinely
    //! owns some OTHER private channel must not be able to have its
    //! validly-signed envelope mistaken for proof about the channel
    //! actually being federated. These don't check the signature
    //! (`process_synced_message` does that separately) — only that the
    //! content matches what was asked for.
    use super::*;
    use crate::messages::envelope::Envelope;
    use crate::messages::types::{
        ChannelCreatePayload, ChannelType, ChannelUpdatePayload, ContentRating, ModerationPolicy,
    };

    fn unsigned_create(channel_id: u64, channel_type: ChannelType) -> Vec<u8> {
        let payload = ChannelCreatePayload {
            channel_id,
            slug: "test-channel".to_string(),
            channel_type,
            display_name: None,
            description: None,
            content_rating: ContentRating::default(),
            moderation: ModerationPolicy { admins: vec![], rules: None },
            encryption_enabled: None,
            history_visibility: None,
            id_derivation_ts: None,
        };
        let env = Envelope {
            version: crate::messages::envelope::PROTOCOL_VERSION,
            msg_type: crate::messages::types::MessageType::ChannelCreate,
            msg_id: [1u8; 32],
            author: "klv1author".to_string(),
            timestamp: 1_000,
            lamport_ts: 0,
            payload: rmp_serde::to_vec_named(&payload).unwrap(),
            signature: vec![],
            relay_path: vec![],
            sig_alg: None,
            signer_pk: None,
        };
        rmp_serde::to_vec_named(&env).unwrap()
    }

    fn unsigned_update(channel_id: u64) -> Vec<u8> {
        let payload = ChannelUpdatePayload {
            channel_id,
            display_name: Some("new name".to_string()),
            description: None,
            content_rating: None,
            moderation: None,
            logo_cid: None,
            banner_cid: None,
            website_url: None,
            tags: None,
            channel_type: None,
            threads_enabled: None,
        };
        let env = Envelope {
            version: crate::messages::envelope::PROTOCOL_VERSION,
            msg_type: crate::messages::types::MessageType::ChannelUpdate,
            msg_id: [2u8; 32],
            author: "klv1author".to_string(),
            timestamp: 2_000,
            lamport_ts: 0,
            payload: rmp_serde::to_vec_named(&payload).unwrap(),
            signature: vec![],
            relay_path: vec![],
            sig_alg: None,
            signer_pk: None,
        };
        rmp_serde::to_vec_named(&env).unwrap()
    }

    #[test]
    fn create_matching_channel_id_and_private_type_passes() {
        assert!(envelope_is_channel_create_for(&unsigned_create(42, ChannelType::Private), 42));
    }

    #[test]
    fn create_rejects_mismatched_channel_id() {
        // The confusion attack this guard exists to stop: a host that
        // legitimately owns channel 99 returns ITS OWN validly-signed
        // ChannelCreate when asked about channel 42.
        assert!(!envelope_is_channel_create_for(&unsigned_create(99, ChannelType::Private), 42));
    }

    #[test]
    fn create_rejects_non_private_channel_type() {
        assert!(!envelope_is_channel_create_for(&unsigned_create(42, ChannelType::Public), 42));
    }

    #[test]
    fn create_rejects_garbage_bytes() {
        assert!(!envelope_is_channel_create_for(b"not a valid envelope", 42));
    }

    #[test]
    fn create_rejects_wrong_msg_type() {
        // An envelope that decodes fine but is some OTHER message type
        // entirely must not be mistaken for a ChannelCreate.
        assert!(!envelope_is_channel_create_for(&unsigned_update(42), 42));
    }

    #[test]
    fn update_matching_channel_id_passes() {
        assert!(envelope_is_channel_update_for(&unsigned_update(42), 42));
    }

    #[test]
    fn update_rejects_mismatched_channel_id() {
        assert!(!envelope_is_channel_update_for(&unsigned_update(99), 42));
    }

    #[test]
    fn update_rejects_wrong_msg_type() {
        assert!(!envelope_is_channel_update_for(&unsigned_create(42, ChannelType::Private), 42));
    }
}

/// Client response for a router rejection (round-3 audit N5, round 4). A
/// rejection caused by a local infrastructure failure carries exactly
/// `router::INTERNAL_ERROR_REASON` (the router logs the detail and never
/// puts RocksDB/anyhow text in a reason): answer a generic 500. Matched
/// EXACTLY — a substring match let any policy reason that merely mentioned
/// the phrase become a 500. Every other reason is a policy/validation
/// verdict and is returned as-is with 400 (clients match on some of these,
/// e.g. the private-join reason).
///
/// Two key-envelope reasons get JSON bodies (l2-node 0.143.0): a
/// `KeyEnvelope` rate-limit rejection → `429 {"error":"rate_limited",
/// "retry_after_ms":N}` (every other category stays a plain-text 400), and a
/// Step-7h arbitration rejection → `400 {"error":"<code>","message":…}`
/// (`key_commitment_required`, `key_commitment_invalid`, `key_ts_stale`,
/// `key_epoch_below_floor`, `key_epoch_evicted`, `key_epoch_too_far`,
/// `key_scope_full`, `key_sync_not_winner`). Both the per-wallet (240/min)
/// and the per-(wallet, scope) (60/min) key-envelope budgets answer 429.
fn rejection_response(reason: String) -> axum::response::Response {
    use crate::messages::router as r;
    if reason == r::INTERNAL_ERROR_REASON {
        tracing::error!("router rejected a message on an internal error (detail logged by the router)");
        return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
    }
    if let Some(retry_after_ms) = r::parse_key_envelope_retry_after(&reason) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": "rate_limited", "retry_after_ms": retry_after_ms })),
        )
            .into_response();
    }
    if let Some((code, message)) = r::parse_key_envelope_rejection(&reason) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": code, "message": message })),
        )
            .into_response();
    }
    (StatusCode::BAD_REQUEST, reason).into_response()
}

/// JSON body of a key-epoch arbitration conflict (l2-node 0.143.0).
/// Deliberately distinct from the plain-text duplicate 409 ("message
/// already exists"): a duplicate means the envelope IS stored; this means
/// it was NOT, because a different key holds the epoch.
pub(crate) fn key_conflict_body(info: &crate::messages::router::KeyConflictInfo) -> serde_json::Value {
    let w = &info.winner;
    serde_json::json!({
        "error": "key_commitment_conflict",
        "channel_id": info.channel_id,
        "epoch": info.epoch,
        "state": info.state,
        "winner": {
            "key_commitment": hex::encode(w.key_commitment),
            "key_ts": w.key_ts,
            "author": w.author,
            "msg_id": w.msg_id.map(hex::encode),
            "final": w.is_final,
        },
    })
}

/// `409` + [`key_conflict_body`].
fn key_conflict_response(info: &crate::messages::router::KeyConflictInfo) -> axum::response::Response {
    (StatusCode::CONFLICT, Json(key_conflict_body(info))).into_response()
}

/// Current unix time in ms (0 if the clock is before the epoch).
fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Per-wallet outbound federation fetches allowed per `FED_WALLET_WINDOW`
/// (round-2 audit B-1: counted only on the real outbound-fetch path).
const FED_WALLET_MAX_ATTEMPTS: u32 = 30;
const FED_WALLET_WINDOW: std::time::Duration = std::time::Duration::from_secs(10 * 60);
/// Max wallets tracked by the per-wallet limiter, keeping memory bounded.
/// When full, expired windows are pruned and, if still full, the OLDEST
/// entry is evicted (round-3 audit W-2) — new wallets are never refused.
const FED_MAX_TRACKED_WALLETS: usize = 10_000;
/// Max concurrent outbound federation fetches (DNS + HTTP) node-wide.
/// Worst case one permit is held ≈ 15 s (5 s DNS + 10 s request/body).
const FED_MAX_CONCURRENT_FETCHES: usize = 8;
/// Max of those permits one client IP (trusted-proxy resolved) may hold
/// at once (round-3 audit R3-2), so a single IP cannot occupy all 8.
const FED_MAX_CONCURRENT_FETCHES_PER_IP: usize = 2;

/// Per-client-IP count of held federation fetch permits.
#[derive(Default)]
struct IpFetchSlots {
    held: std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>,
}

/// RAII: releases one per-IP slot on drop.
struct IpFetchSlot {
    slots: &'static IpFetchSlots,
    ip: std::net::IpAddr,
}

impl Drop for IpFetchSlot {
    fn drop(&mut self) {
        let mut held = self.slots.held.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = held.get_mut(&self.ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                held.remove(&self.ip);
            }
        }
    }
}

impl IpFetchSlots {
    /// Take one slot for `ip`, or `None` if it already holds the maximum.
    /// The map only ever contains IPs currently holding a permit, so it is
    /// bounded by `FED_MAX_CONCURRENT_FETCHES`.
    fn try_take(&'static self, ip: std::net::IpAddr) -> Option<IpFetchSlot> {
        let mut held = self.held.lock().unwrap_or_else(|p| p.into_inner());
        let n = held.entry(ip).or_insert(0);
        if *n >= FED_MAX_CONCURRENT_FETCHES_PER_IP {
            return None;
        }
        *n += 1;
        Some(IpFetchSlot { slots: self, ip })
    }
}

fn federate_ip_slots() -> &'static IpFetchSlots {
    static SLOTS: std::sync::OnceLock<IpFetchSlots> = std::sync::OnceLock::new();
    SLOTS.get_or_init(Default::default)
}

/// Everything held for one outbound federation fetch; dropping it
/// releases the node-wide permit and the per-IP slot.
struct OutboundFetchAdmission {
    _permit: tokio::sync::OwnedSemaphorePermit,
    _ip_slot: IpFetchSlot,
}
/// Bound on the host DNS lookup (a slow attacker resolver must not pin a
/// fetch permit).
const FED_DNS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// Bound on the whole outbound request + body read.
const FED_FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Run `fut` for at most `dur`; `None` on timeout. The future (and anything
/// it owns) is dropped on timeout, so no permit or socket outlives it.
async fn timed<F: std::future::Future>(dur: std::time::Duration, fut: F) -> Option<F::Output> {
    tokio::time::timeout(dur, fut).await.ok()
}

/// Per-wallet fixed-window limiter for `federate_channel`'s OUTBOUND fetch
/// (security audit W1, round-2 B-1). Monotonic (`Instant`) windows; only
/// calls that actually reach the outbound fetch are counted — local
/// refreshes, hosted-here calls, rejected-early calls and 503s are free.
/// No global bucket (it let many wallets starve everyone). In-memory,
/// node-local (a restart resets it). Requires no registered identity;
/// IP-level flooding is additionally bounded by the API's per-IP governor.
#[derive(Default)]
struct FederateLimiter {
    per_wallet: std::collections::HashMap<String, (std::time::Instant, u32)>,
}

impl FederateLimiter {
    /// Count one outbound fetch by `wallet` at `now`; `false` = over the
    /// limit (a refused call is not counted). When the map is full, expired
    /// windows are pruned and, if still full, the OLDEST entry is evicted
    /// (round-3 audit W-2) — refusing every new wallet instead let a Sybil
    /// set renew a node-wide 429 indefinitely. Eviction can at worst give
    /// the evicted (oldest) wallet a fresh window; the per-IP governor and
    /// the fetch permits still bound total outbound work.
    fn check(&mut self, wallet: &str, now: std::time::Instant) -> bool {
        if !self.per_wallet.contains_key(wallet) && self.per_wallet.len() >= FED_MAX_TRACKED_WALLETS {
            self.per_wallet
                .retain(|_, (start, _)| now.saturating_duration_since(*start) < FED_WALLET_WINDOW);
            if self.per_wallet.len() >= FED_MAX_TRACKED_WALLETS {
                if let Some(oldest) = self
                    .per_wallet
                    .iter()
                    .min_by_key(|(_, (start, _))| *start)
                    .map(|(k, _)| k.clone())
                {
                    self.per_wallet.remove(&oldest);
                }
            }
        }
        let entry = self.per_wallet.entry(wallet.to_string()).or_insert((now, 0));
        if now.saturating_duration_since(entry.0) >= FED_WALLET_WINDOW {
            *entry = (now, 0);
        }
        if entry.1 >= FED_WALLET_MAX_ATTEMPTS {
            return false;
        }
        entry.1 += 1;
        true
    }
}

fn federate_limiter() -> &'static std::sync::Mutex<FederateLimiter> {
    static LIMITER: std::sync::OnceLock<std::sync::Mutex<FederateLimiter>> =
        std::sync::OnceLock::new();
    LIMITER.get_or_init(Default::default)
}

/// Why an outbound federation fetch was not admitted.
#[derive(Debug, PartialEq, Eq)]
enum FetchAdmission {
    /// No fetch permit free (503). Consumes NO limiter budget.
    Busy,
    /// The wallet's window is spent (429).
    RateLimited,
}

/// Admission for a REAL outbound federation fetch: take a permit first
/// (so a 503 never costs the caller budget), then count the attempt
/// against the wallet's window. The permit is held by the caller until
/// the host response has been read (or the bounded fetch timed out).
fn admit_outbound_fetch(
    permits: &Arc<tokio::sync::Semaphore>,
    ip_slots: &'static IpFetchSlots,
    limiter: &std::sync::Mutex<FederateLimiter>,
    client_ip: std::net::IpAddr,
    wallet: &str,
    now: std::time::Instant,
) -> Result<OutboundFetchAdmission, FetchAdmission> {
    let permit = permits.clone().try_acquire_owned().map_err(|_| FetchAdmission::Busy)?;
    let ip_slot = ip_slots.try_take(client_ip).ok_or(FetchAdmission::Busy)?;
    if !limiter.lock().unwrap_or_else(|p| p.into_inner()).check(wallet, now) {
        return Err(FetchAdmission::RateLimited);
    }
    Ok(OutboundFetchAdmission { _permit: permit, _ip_slot: ip_slot })
}

/// `federate_channel`'s local routing decision, made before ANY outbound
/// work (no DNS, no permit, no limiter budget for the non-`Fetch` cases).
#[derive(Debug, PartialEq, Eq)]
enum FederateFetch {
    /// Known locally and NOT private — or unknown with an id at or below
    /// `PRIVATE_CHANNEL_ID_FLOOR`, which can never be a (validly created)
    /// private channel (round-4 audit 9c: refused locally instead of after
    /// an outbound host fetch): 400 "only private channels need
    /// federation".
    KnownPublic,
    /// Known locally and private (hosted here OR federated earlier): a
    /// purely LOCAL join/refresh — no outbound fetch, no `federated_from`
    /// rewrite, no host-chosen `ChannelUpdate` replay, no creator re-add
    /// (round-3 audit R3-2 (2)). The pre-fetch gate already ran the full
    /// rules 4-8 for a non-member; the membership gate + in-lock insert
    /// below decide the rest. Metadata reaches this node via channel-topic
    /// gossip and private-channel-sync backfill.
    KnownLocal,
    /// Unknown here: outbound bootstrap fetch (verify-then-apply).
    Fetch,
}

fn federate_fetch_decision(channel_id: u64, local_row: Option<&serde_json::Value>) -> FederateFetch {
    match local_row {
        // `validate_channel_create` only admits Private ids ABOVE the floor,
        // and the bootstrap path re-validates the host's `ChannelCreate`, so
        // fetching an unknown id at/below it could only ever end in a 400 —
        // after spending the caller's limiter budget, a fetch permit and a
        // DNS lookup. (A legacy pre-floor private row is only federatable
        // where it is already known locally.)
        None if channel_id <= crate::messages::types::PRIVATE_CHANNEL_ID_FLOOR => {
            FederateFetch::KnownPublic
        }
        None => FederateFetch::Fetch,
        Some(row) if row.get("channel_type").and_then(|v| v.as_u64()) == Some(2) => {
            FederateFetch::KnownLocal
        }
        Some(_) => FederateFetch::KnownPublic,
    }
}

fn federate_fetch_permits() -> Arc<tokio::sync::Semaphore> {
    static PERMITS: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    PERMITS
        .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(FED_MAX_CONCURRENT_FETCHES)))
        .clone()
}

/// The single response for every host-side federation failure (security
/// audit W1: distinct texts were a host-liveness / internal-DNS oracle).
fn federate_host_error() -> axum::response::Response {
    (StatusCode::BAD_GATEWAY, "could not federate channel from host").into_response()
}

/// Map a join-gate rejection reason to a FIXED client-facing response
/// (security audit N1): never echo internal/storage text. Storage errors
/// become a generic 500.
fn federate_denial_response(reason: &str) -> axum::response::Response {
    const PROOF: &str = "private channel: invite proof required";
    const INVITER: &str = "private channel: inviter is not creator or moderator";
    let msg = if reason == crate::messages::router::INTERNAL_ERROR_REASON {
        return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
    } else if reason == PROOF {
        PROOF
    } else if reason == INVITER {
        INVITER
    } else if reason.contains("is banned from channel") {
        "banned"
    } else if reason.contains("predates the joiner's removal") {
        "removed from channel"
    } else {
        "private channel: invite rejected"
    };
    (StatusCode::FORBIDDEN, msg).into_response()
}

/// `federate_channel`'s local preflight, in its fixed order (round-3 audit
/// N-4): (1) invite base64/size → 400; (2) pre-fetch invite gate → 403 /
/// 500; (2b) private-channel purge in progress → 503, only for a caller
/// authorized to join (anyone else continues as for an unknown channel id,
/// l2-node 0.149.0); (3) per-wallet federation-slot cap → 429; (4) local
/// channel row →
/// decision, a known NON-private channel → 400. None of these does any
/// outbound work or touches the fetch permits/limiter. Returns the decoded
/// invite and whether an outbound bootstrap fetch is needed.
// The error side is the client response itself (an axum `Response`), the
// same type every handler returns — boxing it would buy nothing.
#[allow(clippy::result_large_err)]
fn federate_preflight(
    router: &crate::messages::router::MessageRouter,
    storage: &crate::storage::rocks::Storage,
    channel_id: u64,
    caller: &str,
    invite_b64: Option<&str>,
    now_ms: u64,
) -> Result<(Option<Vec<u8>>, bool), axum::response::Response> {
    use crate::storage::schema as sch;
    /// Cap on how many channels ONE wallet may federate to this node — bounds the
    /// gossip-topic subscriptions a single user can drive (DoS guard).
    const MAX_FEDERATED_PER_WALLET: usize = 256;
    // --- Private-channel join gate, pre-fetch (l2-node 0.140.0) ---
    // Cheap decision BEFORE any outbound DNS/HTTP work — see
    // `MessageRouter::federate_prefetch_gate` for exactly what it can and
    // cannot establish (full rules 4-8 for a KNOWN channel; for an UNKNOWN
    // one only rules 4-7, so a self-signed invite passes it there). No
    // activation-timestamp exemption: federation is always a live action.
    let invite_bytes: Option<Vec<u8>> = match invite_b64 {
        None => None,
        Some(b64s) => {
            use base64::Engine as _;
            // Bound the encoded input before decoding (4/3 expansion + slack).
            if b64s.len() > crate::messages::validation::MAX_JOIN_INVITE_BYTES * 4 / 3 + 8 {
                return Err((StatusCode::BAD_REQUEST, "invite too large").into_response());
            }
            match base64::engine::general_purpose::STANDARD.decode(b64s) {
                Ok(b)
                    if !b.is_empty()
                        && b.len() <= crate::messages::validation::MAX_JOIN_INVITE_BYTES =>
                {
                    Some(b)
                }
                Ok(_) => return Err((StatusCode::BAD_REQUEST, "invite too large").into_response()),
                Err(_) => return Err((StatusCode::BAD_REQUEST, "invite is not valid base64").into_response()),
            }
        }
    };
    if let Err(reason) = router.federate_prefetch_gate(
        channel_id,
        caller,
        now_ms,
        invite_bytes.as_deref(),
    ) {
        tracing::debug!(channel_id, address = %caller, %reason, "federate: pre-fetch invite gate rejected");
        return Err(federate_denial_response(&reason));
    }

    // --- Private-channel purge in progress (l2-node 0.149.0) ---
    // This node is deleting the channel's local data (its last local member
    // left, or its creator deleted it). Re-federating now would race the
    // remaining purge steps, so an AUTHORIZED joiner (the captured creator
    // or wallets, or a valid invite against the captured creator) gets a
    // transient 503; once the purge has finished the channel federates
    // afresh. Anyone else falls through to exactly the path of any other
    // UNKNOWN channel id (the purge already deleted the `CHANNELS` row): the
    // bootstrap gate rejects a non-creator without an invite before
    // anything is stored, and re-creation mid-purge is refused under the
    // lock — so the endpoint is no oracle for an ongoing purge (security
    // rounds 2/4, N1/W1). A read error falls through the same way.
    if let Ok(Some(purging)) = storage.purging_lifecycle_row(channel_id) {
        if router.federate_purging_caller_authorized(
            channel_id,
            caller,
            now_ms,
            invite_bytes.as_deref(),
            purging.creator.as_deref(),
            &purging.wallets,
        ) {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "channel cleanup in progress, retry later",
            )
                .into_response());
        }
    }

    // --- Per-wallet federation-slot cap (cheap, local) ---
    let already_fed = storage
        .get_cf(cf::LOCAL_CHANNEL_FED, &sch::encode_local_channel_fed_key(caller, channel_id))
        .ok()
        .flatten()
        .is_some();
    if !already_fed {
        let count = storage
            .prefix_iter_cf(
                cf::LOCAL_CHANNEL_FED,
                &sch::encode_local_channel_fed_prefix(caller),
                MAX_FEDERATED_PER_WALLET + 1,
            )
            .map(|e| e.len())
            .unwrap_or(0);
        if count >= MAX_FEDERATED_PER_WALLET {
            return Err((StatusCode::TOO_MANY_REQUESTS, "federated-channel limit reached").into_response());
        }
    }

    // --- Local decision: no DNS, no limiter budget, no fetch permit ---
    // (round-2 B-1, round-3 R3-2). A channel this node already KNOWS is
    // never fetched from the host: a public one is answered with the
    // specified 400; a private one is a purely local join/refresh (the
    // pre-fetch gate above already ran the full invite rules for a
    // non-member). Only an UNKNOWN channel is fetched (verify-then-apply).
    let local_row: Option<serde_json::Value> =
        match storage.get_cf(cf::CHANNELS, &channel_id.to_be_bytes()) {
            Ok(None) => None,
            Ok(Some(b)) => match serde_json::from_slice::<serde_json::Value>(&b) {
                Ok(v) => Some(v),
                Err(_) => {
                    // A corrupt row must not be mistaken for "unknown"
                    // (that would route a known channel through the
                    // first-sight bootstrap path).
                    tracing::error!(channel_id, "federate: unparseable channel row");
                    return Err((StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response());
                }
            },
            Err(e) => {
                tracing::error!(channel_id, error = %e, "federate: storage error reading channel");
                return Err((StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response());
            }
        };
    let needs_fetch = match federate_fetch_decision(channel_id, local_row.as_ref()) {
        FederateFetch::KnownPublic => {
            return Err((StatusCode::BAD_REQUEST, "only private channels need federation").into_response());
        }
        FederateFetch::KnownLocal => false,
        FederateFetch::Fetch => true,
    };
    Ok((invite_bytes, needs_fetch))
}

/// POST /api/v1/channels/:channel_id/federate — federate a PRIVATE channel hosted
/// on another node to THIS (the caller's home) node (F1 federation).
///
/// Private channels are host-node-scoped; rather than make the member switch their
/// whole app to the host node, the member's home node fetches the channel record
/// from the host, records local membership, and subscribes to the channel's gossip
/// topic — so the channel's encrypted messages + key envelopes flow here live (they
/// already gossip to `channel_topic(channel_id)`) and the member never leaves their
/// node. The node learns only ciphertext + membership/timing, never content.
/// Idempotent for an existing member (refresh). Gated by the private-
/// channel join gate (l2-node 0.140.0) — see the inline steps.
pub async fn federate_channel(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
    axum::extract::ConnectInfo(peer_addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    Path(channel_id): Path<u64>,
    headers: axum::http::HeaderMap,
    Json(req): Json<FederateRequest>,
) -> impl IntoResponse {
    use crate::storage::schema as sch;
    let caller = auth_user.address;

    let (invite_bytes, needs_fetch) = match federate_preflight(
        &state.router,
        &state.storage,
        channel_id,
        &caller,
        req.invite.as_deref(),
        now_unix_ms(),
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };


    // --- Fetch + verify-then-store the channel record from the host ---
    if needs_fetch {
        // SSRF-safe host validation. `classify_api_endpoint` rejects bad
        // schemes / onion / IP-LITERAL non-routable ranges. Then resolve the
        // host and verify EVERY resolved IP is publicly routable (defeats
        // DNS→internal names + odd IP encodings the string check misses),
        // and fetch with a NO-REDIRECT client PINNED to the validated
        // addresses (`resolve_to_addrs`, closes the DNS-rebinding TOCTOU).
        // Every host-side failure answers with ONE generic message (W1:
        // distinct texts were a host-liveness / internal-DNS oracle).
        let parsed = match crate::api::media_fallback::classify_api_endpoint(
            req.host_url.trim_end_matches('/'),
        ) {
            Ok(u) => u,
            Err(_) => return (StatusCode::BAD_REQUEST, "host_url rejected").into_response(),
        };
        if parsed.scheme() != "https" {
            return (StatusCode::BAD_REQUEST, "host_url must be https").into_response();
        }
        let host_str = parsed.host_str().unwrap_or("").to_string();
        let port = parsed.port_or_known_default().unwrap_or(443);
        // Bound concurrent outbound federation work node-wide. Taken
        // BEFORE the limiter so a 503 never consumes a wallet's budget;
        // held until the host response has been fully read.
        // Per-wallet attempt limit — counted ONLY here, on the real
        // outbound-fetch path (B-1), and only once a permit was obtained.
        let client_ip = resolve_client_ip(peer_addr, &headers, &state.trusted_proxies);
        let _fetch_permit = match admit_outbound_fetch(
            &federate_fetch_permits(),
            federate_ip_slots(),
            federate_limiter(),
            client_ip,
            &caller,
            std::time::Instant::now(),
        ) {
            Ok(p) => p,
            Err(FetchAdmission::Busy) => {
                return (StatusCode::SERVICE_UNAVAILABLE, "federation busy, retry later").into_response();
            }
            Err(FetchAdmission::RateLimited) => {
                return (StatusCode::TOO_MANY_REQUESTS, "too many federation attempts").into_response();
            }
        };
        // Slow attacker DNS must not pin a permit: bounded lookup.
        let validated_addrs: Vec<std::net::SocketAddr> = match timed(
            FED_DNS_TIMEOUT,
            tokio::net::lookup_host((host_str.as_str(), port)),
        )
        .await
        {
            Some(Ok(addrs)) => addrs.collect(),
            _ => return federate_host_error(),
        };
        if validated_addrs.is_empty()
            || validated_addrs
                .iter()
                .any(|a| !crate::api::media_fallback::ip_is_routable(a.ip()))
        {
            return federate_host_error();
        }
        let base = match parsed.port() {
            Some(p) => format!("https://{}:{}", host_str, p),
            None => format!("https://{}", host_str),
        };
        let http = match reqwest::Client::builder()
            .timeout(FED_FETCH_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .resolve_to_addrs(&host_str, &validated_addrs)
            .build()
        {
            Ok(c) => c,
            Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response(),
        };
        let url = format!("{}/api/v1/channels/{}", base, channel_id);
        // Security-audit finding (2026-10-05): no body-size cap let any
        // authenticated caller point `host_url` at a server streaming an
        // unbounded response, buffered in full by `resp.json()` — a memory
        // DoS. A channel-detail response needs at most a few hundred KB;
        // cap generously at 4 MiB and abort the read the moment it's
        // exceeded (a `Content-Length` header can be absent or lied about,
        // so this bounds the READ itself). The whole request + body read is
        // also bounded in TIME (round-2 audit B-1), so a slow host cannot
        // hold one of the few fetch permits.
        const MAX_FEDERATE_HOST_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
        let fetch = async {
            let resp = match http.get(&url).send().await {
                Ok(r) if r.status().is_success() => r,
                _ => return None,
            };
            if resp.content_length().is_some_and(|len| len > MAX_FEDERATE_HOST_RESPONSE_BYTES as u64) {
                return None;
            }
            let mut body = Vec::new();
            use futures::StreamExt;
            let mut stream = resp.bytes_stream();
            while let Some(chunk) = stream.next().await {
                body.extend_from_slice(&chunk.ok()?);
                if body.len() > MAX_FEDERATE_HOST_RESPONSE_BYTES {
                    return None;
                }
            }
            Some(body)
        };
        let Some(Some(body)) = timed(FED_FETCH_TIMEOUT, fetch).await else {
            return federate_host_error();
        };
        let detail: serde_json::Value = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => return federate_host_error(),
        };
        let ch = detail.get("channel").cloned().unwrap_or(serde_json::Value::Null);
        let ctype = ch.get("channel_type").and_then(|v| v.as_u64()).unwrap_or(0);
        if ctype != 2 {
            return (StatusCode::BAD_REQUEST, "only private channels need federation").into_response();
        }

        // Security-audit finding (2026-10-05): this block used to build an
        // entirely new, unmerged `CHANNELS` row from this bespoke JSON
        // every single call (first-time AND every re-federation refresh),
        // trusting `creator`/`history_visibility`/`encryption_enabled`
        // from whatever the caller-supplied, SSRF-checked-but-otherwise-
        // arbitrary `host_url` returned — a repeatable local metadata/
        // creator-identity forgery primitive. Fixed by requiring the
        // host's response to carry the ORIGINAL signed `ChannelCreate`
        // envelope (`get_channel`'s `channel_create_envelope` field,
        // `reconcile::channel_bootstrap_envelopes`) and routing it
        // through `process_synced_message` — the same full signature-
        // verification + creator-match-gated-merge + immutable-encryption-
        // fields pipeline every other `ChannelCreate` ingest path already
        // uses. No new trust/merge logic is written here; this just stops
        // bypassing the logic that already exists. Fails CLOSED: a host
        // not yet upgraded to serve this field cannot federate (see this
        // feature's CHANGELOG entry for the compatibility note).
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let Some(create_raw) = detail
            .get("channel_create_envelope")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .and_then(|s| b64.decode(s).ok())
        else {
            return federate_host_error();
        };
        if !envelope_is_channel_create_for(&create_raw, channel_id) {
            return federate_host_error();
        }
        // Verify-then-apply for a channel this node has never seen
        // (l2-node 0.140.0): decide whether the caller may enter BEFORE
        // anything is stored — caller is the verified, derivation-checked
        // creator, or carries an invite passing rules 4-8 against that
        // creator. A rejection here leaves no channel row, no creator
        // member, no federation slot and no subscription (ordering, not
        // rollback).
        // Re-read (the pre-fetch read is a few awaits old); a storage error
        // is a 500, never "known" (round-2 audit N-a).
        let channel_known = match state.storage.exists_cf(cf::CHANNELS, &channel_id.to_be_bytes()) {
            Ok(k) => k,
            Err(e) => {
                tracing::error!(channel_id, error = %e, "federate: storage error checking channel");
                return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
            }
        };
        if !channel_known {
            let now = now_unix_ms();
            match state.router.federate_bootstrap_gate(
                &create_raw,
                channel_id,
                &caller,
                now,
                invite_bytes.as_deref(),
            ) {
                Ok(()) => {}
                Err(crate::messages::router::BootstrapGateError::BadBootstrap(reason)) => {
                    tracing::warn!(channel_id, %reason, "federate: host's ChannelCreate failed verification");
                    return federate_host_error();
                }
                Err(crate::messages::router::BootstrapGateError::Denied(reason)) => {
                    tracing::debug!(channel_id, address = %caller, %reason, "federate: bootstrap gate rejected");
                    return federate_denial_response(&reason);
                }
            }
        }
        match state.router.process_synced_message(&create_raw) {
            crate::messages::router::RouteResult::Accepted { .. }
            | crate::messages::router::RouteResult::Duplicate => {}
            other => {
                tracing::warn!(channel_id, ?other, "federate: host's ChannelCreate envelope was rejected");
                return federate_host_error();
            }
        }
        // Best-effort, applied in order: ChannelUpdate is a PARTIAL PATCH
        // (every field is `Option`, merged only when `Some`), not a full
        // snapshot, so every update must be replayed oldest-first to
        // reconstruct current state correctly — applying only the latest
        // would silently drop fields set by an earlier one and never
        // touched since. None of this is fatal to federation — the
        // ChannelCreate above already established a verified row.
        for update_val in detail
            .get("channel_update_envelopes")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            let Some(update_raw) = update_val
                .as_str()
                .filter(|s| !s.is_empty())
                .and_then(|s| b64.decode(s).ok())
            else {
                continue;
            };
            if !envelope_is_channel_update_for(&update_raw, channel_id) {
                continue;
            }
            if let crate::messages::router::RouteResult::Rejected(reason)
            | crate::messages::router::RouteResult::Invalid(reason) =
                state.router.process_synced_message(&update_raw)
            {
                tracing::debug!(channel_id, %reason, "federate: host's ChannelUpdate envelope not applied");
            }
        }

        // Security-audit finding (2026-10-05): `process_synced_message`
        // above can return `Accepted`/`Duplicate` without any `CHANNELS`
        // row ever existing — e.g. the channel is tombstoned
        // (`DELETED_CHANNELS`), whose apply path returns `Ok(false)`
        // without writing a row while `update_indexes`'s own failure is
        // only `warn!`-logged (never turns `Accepted` into a rejection).
        // Treating that as federation success would report `{"federated":
        // true}` having recorded no channel and no membership, consumed a
        // `LOCAL_CHANNEL_FED` slot, and subscribed a gossip topic for
        // nothing — and since the envelope is now deduped, this channel
        // could never be federated again on this node. Re-read the row
        // explicitly and fail closed if it's still missing.
        //
        // `federated_from` is node-local bookkeeping (which host this
        // node asked), not an authoritative channel property — it is
        // deliberately NOT part of the signed envelope above, so it's
        // patched on separately rather than routed through the trust
        // boundary. Drives this endpoint's own `hosted_here` check on any
        // future re-federation call.
        //
        // Security-audit finding (2026-10-05): this read-modify-write
        // used to run unlocked — the exact "unlocked CHANNELS-row RMW"
        // class `with_channel_membership_lock`'s own doc comment names as
        // a known-dangerous pattern (a concurrent `ChannelLeave`'s
        // `key_epoch_floor` raise, or a concurrent `ChannelUpdate` merge,
        // landing between this read and this write would be silently
        // reverted — the P2d forward-secrecy floor rollback this project
        // has prior regression tests for). Joins the same lock
        // `ChannelUpdate`'s own merge already uses.
        let verified_creator: Option<String> = state.storage.with_channel_membership_lock(|| {
            let Ok(Some(existing)) = state.storage.get_cf(cf::CHANNELS, &channel_id.to_be_bytes()) else {
                return None;
            };
            let Ok(mut meta) = serde_json::from_slice::<serde_json::Value>(&existing) else {
                return None;
            };
            if meta.get("channel_type").and_then(|v| v.as_u64()) != Some(2) {
                return None;
            }
            let creator = meta
                .get("creator")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            if let Some(obj) = meta.as_object_mut() {
                obj.insert("federated_from".into(), serde_json::json!(base));
            }
            let Ok(bytes) = serde_json::to_vec(&meta) else {
                return creator;
            };
            let _ = state.storage.put_cf(cf::CHANNELS, &channel_id.to_be_bytes(), &bytes);
            creator
        });
        let Some(creator) = verified_creator else {
            return federate_host_error();
        };
        // Defensive, idempotent re-add: the router's own `ChannelCreate`
        // handler already adds the creator as a member (role "creator")
        // on the new-row path, but NOT on the existing-row merge path or
        // on a `Duplicate` outcome — both reachable here (a second
        // federate call, or a channel already known from another path).
        // `add_channel_member` no-ops (`Ok(false)`) if already a member,
        // so this costs nothing on the common path and closes the one gap
        // where the deleted inline "add creator" block's own rationale
        // still applies: without it, every `ChannelKeyEnvelope` the real
        // creator authors fails the author-is-member check on this node.
        // Called OUTSIDE the lock above — `add_channel_member` takes the
        // same `channel_membership_lock` itself (not reentrant).
        let bootstrap_now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        if let Err(e) = state.storage.add_channel_member(channel_id, &creator, bootstrap_now_ms, "creator") {
            tracing::error!(channel_id, error = %e, "federate: storage error adding creator member");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
        }
    }

    // --- Record local membership + federation marker (surface storage errors) ---
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    // Private-channel join gate, post-bootstrap (l2-node 0.140.0): now that
    // the channel's creator is known from its verified ChannelCreate, run
    // the active-ban check (B2 — federation used to ignore CHANNEL_BANS),
    // the removal cutoff and the inviter-authority check, with live
    // semantics (`now` stands in for join.ts). Replaces the former
    // `invite_links_disabled` / `CHANNEL_INVITES` gate, which was always
    // open (the flag had no writer). Residual W3 (a late-federating node
    // fails open on removals it has not received yet) is documented on
    // `MessageRouter::federate_membership_gate`.
    let verified = match state.router.federate_membership_gate(
        channel_id,
        &caller,
        now_ms,
        invite_bytes.as_deref(),
    ) {
        Ok(v) => v,
        Err(reason) => {
            tracing::debug!(channel_id, address = %caller, %reason, "federate: membership gate rejected");
            return federate_denial_response(&reason);
        }
    };
    // Same lock-protected insert as a ChannelJoin apply, with the gate's
    // cheap re-check run INSIDE the lock (security audit W2), so a kick/
    // ban/demotion landing between the gate and the insert is honored.
    match state.router.federate_add_member(channel_id, &caller, now_ms, &verified) {
        Ok(true) => {}
        Ok(false) => {
            // Not added (W6): success only if the caller already IS a
            // member (an idempotent re-federate refresh); otherwise the
            // in-lock re-check or the removal cutoff refused, and nothing
            // further (federation slot, subscription, backfill) happens.
            match state.router.is_member(channel_id, &caller) {
                Ok(true) => {}
                Ok(false) => {
                    return (StatusCode::FORBIDDEN, "removed from channel").into_response();
                }
                Err(_) => {
                    return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
                }
            }
        }
        Err(e) => {
            tracing::error!(channel_id, error = %e, "federate: storage error adding member");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
        }
    }
    // NOTE: the creator no longer needs a separate add-as-member step
    // here. The bootstrap `ChannelCreate` envelope processed above (first
    // time this node ever sees `channel_id`) already runs the SAME
    // `add_channel_member(..., "creator")` call as part of the router's
    // normal new-channel handling (`router.rs`'s `MessageType::
    // ChannelCreate` arm) — the old justification for duplicating it here
    // ("ChannelCreate is L2-only and never gossips, so a federating node
    // never replays that step") no longer holds, since federation now
    // replays that exact envelope through `process_synced_message`.
    if let Err(e) = state.storage.put_cf(
        cf::LOCAL_CHANNEL_FED,
        &sch::encode_local_channel_fed_key(&caller, channel_id),
        &now_ms.to_be_bytes(),
    ) {
        tracing::error!(channel_id, error = %e, "federate: storage error recording federation slot");
        return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
    }
    // Private-channel lifecycle (l2-node 0.149.0): the federating wallet is
    // a local member (cancels a pending cleanup). Recorded BEFORE the
    // subscribe request below, so the network task sees no lifecycle row
    // and actually subscribes. The backfill trigger is sent further down.
    record_local_channel_home_for(&state, channel_id, &caller, false);

    // Subscribe to the channel's gossip topic (reuses the chain-scanner subscribe
    // path) so its messages + key envelopes flow here live.
    if state.channel_subscribe_tx.send(channel_id).is_err() {
        tracing::warn!(channel_id, "federate: channel subscribe channel closed");
    }

    // Closes the F2 backfill gap (l2-node 0.138.0+): lazily backfill this
    // channel's missed history now that we've federated it. Optional
    // wallet-signed private-channel-sync authorization, proving the
    // WALLET authorized THIS node to pull its private-channel history —
    // same shape as dm-sync's W5 self-verify in `auth.rs`. Absent/malformed
    // → no claim attached; this NEVER rejects the request itself, it only
    // gates whether the backfill can fire.
    // l2-node 0.142.0: wallet-direct OR device-signed (by the request's
    // own signing device, paired with a stored wallet delegation proof).
    let wallet_claim = match super::auth::pchansync_claim_from_headers(&headers) {
        None => None,
        Some(raw) => match crate::network::private_channel_sync::resolve_client_claim(
            &state.storage,
            &state.klever_network,
            &state.node_id,
            &caller,
            &auth_user.signing_address,
            raw.timestamp,
            raw.signature,
            now_ms,
        ) {
            crate::network::private_channel_sync::ClientClaimOutcome::Verified(c) => Some(c),
            outcome => {
                tracing::debug!(
                    address = %caller,
                    ?outcome,
                    "private-channel-sync claim present but not usable; ignoring"
                );
                None
            }
        },
    };
    let _ = state.private_channel_sync_tx.send(crate::network::PrivateChannelSyncTrigger {
        channel_id: Some(channel_id),
        wallet: caller.clone(),
        wallet_claim,
    });

    Json(serde_json::json!({ "federated": true, "channel_id": channel_id })).into_response()
}

/// POST /api/v1/dm/:address — send an encrypted DM
pub async fn send_dm(
    Extension(state): Extension<Arc<AppState>>,
    Extension(_auth_user): Extension<AuthUser>,
    Path(_address): Path<String>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    use crate::messages::router::RouteResult;

    match state.router.process_message(&body) {
        RouteResult::Accepted { msg_id, raw_bytes, erased_on_arrival, .. } => {
            // Publish the DM to the recipient's gossip topic so the recipient's
            // node receives and indexes it (it subscribes to its users' DM topics
            // on WS connect, 0.60.0). Without this, the DM was only stored locally
            // on the sender's node — same-node DMs worked, cross-node never did.
            // Not for a DM erased on arrival by a pending GDPR deletion request
            // (l2-node 0.151.0, audit W-A): it is stored hidden, never relayed.
            let mut delivery: Option<&'static str> = None;
            if let Some(envelope) = rmp_serde::from_slice::<crate::messages::envelope::Envelope>(&raw_bytes)
                .ok()
                .filter(|_| !erased_on_arrival)
            {
                // Live WS delivery to both participants' sockets on THIS node
                // (l2-node 0.157.1) — DMs and DM edits/deletes, which share this
                // route. Gossip never loops back to the publisher, so before
                // this a DM between two users of the same node was never pushed
                // (clients only saw it on a poll or reopen). Spawned before the
                // bounded gossip wait below so it is not delayed by it.
                if let Some(engine) = state.notification_engine.as_ref() {
                    let engine = engine.clone();
                    let envelope = envelope.clone();
                    tokio::spawn(async move {
                        engine.process(&envelope).await;
                    });
                }
                if let Some(topic) = gossip_topic_for_envelope(&envelope, &state.klever_network) {
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    let sent = state
                        .gossip_tx
                        .send(crate::network::GossipPublish {
                            topic,
                            data: raw_bytes.clone(),
                            respond_to: Some(tx),
                        })
                        .is_ok();
                    delivery = if !sent {
                        Some("pending")
                    } else {
                        match tokio::time::timeout(std::time::Duration::from_millis(1500), rx).await {
                            Ok(Ok(crate::network::PublishOutcome::Propagated)) => Some("propagated"),
                            Ok(Ok(crate::network::PublishOutcome::Degraded)) => Some("degraded"),
                            Ok(Err(_)) | Err(_) => Some("pending"),
                        }
                    };
                }
            }
            Json(MessageResponse {
                msg_id: hex::encode(msg_id),
                delivery,
                key_status: None,
            })
            .into_response()
        }
        RouteResult::Duplicate => {
            (StatusCode::CONFLICT, "message already exists").into_response()
        }
        RouteResult::PowRequired { address } => pow_required_response(&state, &address),
        RouteResult::KeyConflict(info) => key_conflict_response(&info),
        RouteResult::Rejected(reason) | RouteResult::Invalid(reason) => {
            rejection_response(reason)
        }
    }
}

/// GET /api/v1/dm/conversations — list DM conversations for the authenticated user.
pub async fn get_dm_conversations(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
    Query(params): Query<PaginationParams>,
) -> impl IntoResponse {
    let page = params.page.unwrap_or(1).max(1) as usize;
    let limit = params.limit.unwrap_or(20).min(100) as usize;
    let offset = (page - 1) * limit;

    let prefix = auth_user.address.as_bytes().to_vec();
    // Fetch enough entries to cover duplicates (each message creates a new entry per conversation).
    // We fetch a generous amount and deduplicate before paginating.
    let max_raw_entries = 2000;

    match state
        .storage
        .prefix_iter_cf(cf::DM_CONVERSATIONS, &prefix, max_raw_entries)
    {
        Ok(entries) => {
            // Deduplicate first: keep only the newest entry per conversation_id
            // (entries are in reverse-chronological order due to !timestamp, so first seen = newest)
            let mut seen_conversations = std::collections::HashSet::new();
            let mut unique_entries = Vec::new();
            let addr_len = auth_user.address.len();

            for (key, value) in entries {
                if key.len() < addr_len + 8 + 32 {
                    continue;
                }
                let conversation_id: [u8; 32] =
                    key[addr_len + 8..addr_len + 40].try_into().unwrap_or([0u8; 32]);
                if seen_conversations.insert(conversation_id) {
                    unique_entries.push((key, value));
                }
            }

            let total = unique_entries.len();
            let page_entries: Vec<_> = unique_entries.into_iter().skip(offset).take(limit).collect();

            let mut conversations = Vec::with_capacity(page_entries.len());

            for (key, value) in &page_entries {
                // Key layout: (wallet_address:44, !timestamp:8, conversation_id:32)
                if key.len() < addr_len + 8 + 32 {
                    continue;
                }
                let negated_ts_bytes: [u8; 8] =
                    key[addr_len..addr_len + 8].try_into().unwrap_or([0u8; 8]);
                let last_activity_ts = !u64::from_be_bytes(negated_ts_bytes);
                let conversation_id: [u8; 32] =
                    key[addr_len + 8..addr_len + 40].try_into().unwrap_or([0u8; 32]);

                // Value stores the peer address
                let peer = String::from_utf8_lossy(value).to_string();

                // Fetch last message preview from DM_MESSAGES
                let mut last_message_preview = String::new();
                // Fetch enough messages to find the newest (prefix_iter returns ascending order)
                if let Ok(msgs) = state
                    .storage
                    .prefix_iter_cf(cf::DM_MESSAGES, &conversation_id, 500)
                {
                    if let Some((msg_key, _)) = msgs.last() {
                        if msg_key.len() >= 72 {
                            let msg_id: [u8; 32] =
                                msg_key[40..72].try_into().unwrap_or([0u8; 32]);
                            if let Ok(Some(env_bytes)) = state.storage.get_message(&msg_id) {
                                if let Ok(env) = rmp_serde::from_slice::<
                                    crate::messages::envelope::Envelope,
                                >(&env_bytes)
                                {
                                    // Try to extract content preview from payload
                                    if let Ok(payload) = rmp_serde::from_slice::<
                                        crate::messages::types::DirectMessagePayload,
                                    >(&env.payload)
                                    {
                                        // Only legacy plaintext DMs (key_epoch 0) have a
                                        // server-readable preview. Encrypted content
                                        // (key_epoch >= 1) is opaque ciphertext — never
                                        // `from_utf8_lossy` it (renders as mojibake); the
                                        // client builds the preview after decrypting.
                                        if payload.key_epoch == 0 {
                                            let text =
                                                String::from_utf8_lossy(&payload.content);
                                            // Truncate to 100 chars (char-safe boundary)
                                            last_message_preview = if text.chars().count() > 100 {
                                                let truncated: String = text.chars().take(97).collect();
                                                format!("{truncated}...")
                                            } else {
                                                text.to_string()
                                            };
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // Get unread count from DM_READ_STATE
                let read_key = crate::storage::schema::encode_dm_read_key(
                    &auth_user.address,
                    &conversation_id,
                );
                let last_read_ts =
                    match state.storage.get_cf(cf::DM_READ_STATE, &read_key) {
                        Ok(Some(bytes)) if bytes.len() == 8 => {
                            u64::from_be_bytes(bytes.try_into().unwrap_or([0u8; 8]))
                        }
                        _ => 0,
                    };

                let mut unread_count = 0u64;
                if let Ok(msgs) =
                    state
                        .storage
                        .prefix_iter_cf(cf::DM_MESSAGES, &conversation_id, 100)
                {
                    for (msg_key, _) in &msgs {
                        if msg_key.len() >= 40 {
                            let ts_bytes: [u8; 8] =
                                msg_key[32..40].try_into().unwrap_or([0u8; 8]);
                            let msg_ts = u64::from_be_bytes(ts_bytes);
                            if msg_ts > last_read_ts {
                                unread_count += 1;
                            }
                        }
                    }
                }

                conversations.push(serde_json::json!({
                    "conversation_id": hex::encode(conversation_id),
                    "peer": peer,
                    "last_message_at": last_activity_ts,
                    "last_message_preview": last_message_preview,
                    "unread_count": unread_count.min(99),
                }));
            }

            Json(serde_json::json!({
                "conversations": conversations,
                "total": total,
            }))
            .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "Failed to list DM conversations");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
        }
    }
}

/// GET /api/v1/dm/:address/messages — retrieve DM messages with a specific user.
pub async fn get_dm_messages(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
    Path(address): Path<String>,
    Query(params): Query<MessageParams>,
) -> impl IntoResponse {
    if !address.starts_with("klv1") || address.len() < 44 {
        return (StatusCode::BAD_REQUEST, "invalid Klever address").into_response();
    }
    // See the identical clamp + rationale on get_channel_messages above —
    // same JSON-array-of-numbers payload-inflation exposure applies to DM
    // history.
    let limit = params.limit.unwrap_or(50).min(100) as usize;

    // Compute conversation_id from auth user + path address
    let conversation_id =
        crate::crypto::compute_conversation_id(&auth_user.address, &address);

    // Resolve `after`/`before` cursors for DM fetching. No cursor at all (a
    // fresh conversation open) must return the NEWEST `limit` messages, not
    // the oldest — see the identical comment in `get_channel_messages` above.
    let (entries_result, reverse_order) = if let Some(after_hex) = &params.after {
        // Verify the cursor message belongs to this conversation (prevents cross-conversation oracle)
        let after_key = (|| -> Option<Vec<u8>> {
            let msg_id_bytes = hex::decode(after_hex).ok()?;
            let msg_id: [u8; 32] = msg_id_bytes.try_into().ok()?;
            let envelope_bytes = state.storage.get_message(&msg_id).ok()??;
            let envelope = rmp_serde::from_slice::<crate::messages::envelope::Envelope>(
                &envelope_bytes,
            ).ok()?;
            let key = encode_dm_msg_key(&conversation_id, envelope.timestamp, &msg_id);
            // Verify this msg_id is indexed under this conversation
            if !state.storage.exists_cf(cf::DM_MESSAGES, &key).unwrap_or(false) {
                return None;
            }
            Some(key)
        })();
        match after_key {
            Some(seek_key) => (
                state.storage.prefix_iter_cf_after(cf::DM_MESSAGES, &seek_key, &conversation_id, limit),
                false,
            ),
            // Cursor not found or not in this conversation — fall back to the newest page.
            None => (
                state.storage.reverse_iter_cf(
                    cf::DM_MESSAGES, &message_key_upper_bound(&conversation_id), &conversation_id, limit,
                ),
                true,
            ),
        }
    } else if let Some(before_hex) = &params.before {
        // Same resolve/verify pattern as `after`, for "load older" pagination.
        let before_key = (|| -> Option<Vec<u8>> {
            let msg_id_bytes = hex::decode(before_hex).ok()?;
            let msg_id: [u8; 32] = msg_id_bytes.try_into().ok()?;
            let envelope_bytes = state.storage.get_message(&msg_id).ok()??;
            let envelope = rmp_serde::from_slice::<crate::messages::envelope::Envelope>(
                &envelope_bytes,
            ).ok()?;
            let key = encode_dm_msg_key(&conversation_id, envelope.timestamp, &msg_id);
            if !state.storage.exists_cf(cf::DM_MESSAGES, &key).unwrap_or(false) {
                return None;
            }
            Some(key)
        })();
        match before_key {
            Some(seek_key) => (
                state.storage.reverse_iter_cf_before(cf::DM_MESSAGES, &seek_key, &conversation_id, limit),
                true,
            ),
            // Cursor not found or not in this conversation — fall back to the newest page.
            // Currently unreachable in normal "load older" scroll-up use: message
            // deletion is a soft tombstone (content hidden, key/entry untouched —
            // see docs/specs/03-l2-node.md), so a `before` cursor that was valid
            // when handed to a client stays resolvable indefinitely. If that ever
            // changes (hard delete), reconsider returning an explicit error here
            // instead of silently teleporting a mid-scroll client to the bottom.
            None => (
                state.storage.reverse_iter_cf(
                    cf::DM_MESSAGES, &message_key_upper_bound(&conversation_id), &conversation_id, limit,
                ),
                true,
            ),
        }
    } else {
        (
            state.storage.reverse_iter_cf(
                cf::DM_MESSAGES, &message_key_upper_bound(&conversation_id), &conversation_id, limit,
            ),
            true,
        )
    };

    match entries_result {
        Ok(mut entries) => {
            if reverse_order {
                entries.reverse();
            }
            let mut messages = Vec::with_capacity(entries.len());
            for (key, _) in &entries {
                // Key: (conversation_id:32, timestamp:8, msg_id:32)
                if key.len() >= 72 {
                    let msg_id: [u8; 32] = key[40..72].try_into().unwrap_or([0u8; 32]);
                    if let Ok(Some(envelope_bytes)) = state.storage.get_message(&msg_id) {
                        if let Ok(envelope) = rmp_serde::from_slice::<
                            crate::messages::envelope::Envelope,
                        >(&envelope_bytes)
                        {
                            let mut msg = envelope_to_json(&envelope, &state.identity);
                            enrich_message_json(&mut msg, &state.storage);
                            messages.push(msg);
                        }
                    }
                }
            }
            let has_more = entries.len() == limit;
            Json(serde_json::json!({
                "messages": messages,
                "has_more": has_more,
            }))
            .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "Failed to get DM messages");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
        }
    }
}

/// POST /api/v1/dm/:address/read — mark a DM conversation as read.
pub async fn mark_dm_read(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
    Path(address): Path<String>,
) -> impl IntoResponse {
    if !address.starts_with("klv1") || address.len() < 44 {
        return (StatusCode::BAD_REQUEST, "invalid Klever address").into_response();
    }
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let conversation_id =
        crate::crypto::compute_conversation_id(&auth_user.address, &address);
    let key = crate::storage::schema::encode_dm_read_key(
        &auth_user.address,
        &conversation_id,
    );

    match state
        .storage
        .put_cf(cf::DM_READ_STATE, &key, &now_ms.to_be_bytes())
    {
        Ok(()) => Json(OkResponse { ok: true }).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "Failed to mark DM read");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
        }
    }
}

/// GET /api/v1/dm/unread — get unread DM counts per conversation.
pub async fn get_dm_unread_counts(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
) -> impl IntoResponse {
    // Get all conversations for this user
    let prefix = auth_user.address.as_bytes().to_vec();
    let conversations = match state
        .storage
        .prefix_iter_cf(cf::DM_CONVERSATIONS, &prefix, 200)
    {
        Ok(entries) => entries,
        Err(e) => {
            tracing::error!(error = %e, "Failed to list DM conversations for unread");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response();
        }
    };

    let mut unread: serde_json::Map<String, serde_json::Value> = serde_json::Map::new();
    let mut seen_conversations = std::collections::HashSet::new();
    let addr_len = auth_user.address.len();

    for (key, _) in &conversations {
        if key.len() < addr_len + 8 + 32 {
            continue;
        }
        let conversation_id: [u8; 32] =
            key[addr_len + 8..addr_len + 40].try_into().unwrap_or([0u8; 32]);

        if !seen_conversations.insert(conversation_id) {
            continue;
        }

        // Get read cursor
        let read_key = crate::storage::schema::encode_dm_read_key(
            &auth_user.address,
            &conversation_id,
        );
        let last_read_ts = match state.storage.get_cf(cf::DM_READ_STATE, &read_key) {
            Ok(Some(bytes)) if bytes.len() == 8 => {
                u64::from_be_bytes(bytes.try_into().unwrap_or([0u8; 8]))
            }
            _ => 0,
        };

        // Count unread messages, excluding own
        if let Ok(msgs) = state
            .storage
            .prefix_iter_cf(cf::DM_MESSAGES, &conversation_id, 100)
        {
            let mut count = 0u64;
            for (msg_key, _) in &msgs {
                if msg_key.len() >= 72 {
                    let ts_bytes: [u8; 8] =
                        msg_key[32..40].try_into().unwrap_or([0u8; 8]);
                    let msg_ts = u64::from_be_bytes(ts_bytes);
                    if msg_ts > last_read_ts {
                        // Fetch envelope to check author
                        let msg_id: [u8; 32] = msg_key[40..72].try_into().unwrap_or([0u8; 32]);
                        if let Ok(Some(env_bytes)) = state.storage.get_message(&msg_id) {
                            if let Ok(env) = rmp_serde::from_slice::<crate::messages::envelope::Envelope>(&env_bytes) {
                                let resolved = state.identity.resolve(&env.author)
                                    .unwrap_or_else(|_| env.author.clone());
                                if resolved != auth_user.address {
                                    count += 1;
                                }
                            }
                        }
                    }
                }
            }
            if count > 0 {
                unread.insert(
                    hex::encode(conversation_id),
                    serde_json::json!(count.min(99)),
                );
            }
        }
    }

    Json(serde_json::json!({ "unread": unread })).into_response()
}

/// POST /api/v1/users/:address/follow — follow a user (signed envelope)
pub async fn follow_user(
    Extension(state): Extension<Arc<AppState>>,
    Extension(_auth_user): Extension<AuthUser>,
    Path(_address): Path<String>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    use crate::messages::router::RouteResult;

    match state.router.process_message(&body) {
        RouteResult::Accepted { raw_bytes, erased_on_arrival, .. } => {
            // Never relay or notify a message erased on arrival by a pending
            // GDPR deletion request (l2-node 0.151.0, audit W-A).
            if !erased_on_arrival {
                gossip_if_applicable(&state, &raw_bytes).await;
                notify_if_applicable(&state, &raw_bytes);
            }
            Json(OkResponse { ok: true }).into_response()
        }
        RouteResult::Duplicate => Json(OkResponse { ok: true }).into_response(),
        RouteResult::PowRequired { address } => pow_required_response(&state, &address),
        RouteResult::KeyConflict(info) => key_conflict_response(&info),
        RouteResult::Rejected(reason) | RouteResult::Invalid(reason) => {
            rejection_response(reason)
        }
    }
}

/// DELETE /api/v1/users/:address/follow — unfollow a user (signed envelope)
pub async fn unfollow_user(
    Extension(state): Extension<Arc<AppState>>,
    Extension(_auth_user): Extension<AuthUser>,
    Path(_address): Path<String>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    use crate::messages::router::RouteResult;

    match state.router.process_message(&body) {
        RouteResult::Accepted { raw_bytes, erased_on_arrival, .. } => {
            // Never relay or notify a message erased on arrival by a pending
            // GDPR deletion request (l2-node 0.151.0, audit W-A).
            if !erased_on_arrival {
                gossip_if_applicable(&state, &raw_bytes).await;
                notify_if_applicable(&state, &raw_bytes);
            }
            Json(OkResponse { ok: true }).into_response()
        }
        RouteResult::Duplicate => Json(OkResponse { ok: true }).into_response(),
        RouteResult::PowRequired { address } => pow_required_response(&state, &address),
        RouteResult::KeyConflict(info) => key_conflict_response(&info),
        RouteResult::Rejected(reason) | RouteResult::Invalid(reason) => {
            rejection_response(reason)
        }
    }
}

// --- News Engagement endpoints ---

/// GET /api/v1/news/:msg_id/reactions
/// Supports optional auth header to include `user_reacted` per spec.
///
/// Code Audit follow-up (W37): a `Followers`-only post's reaction counts
/// were still readable by anyone who already had its `msg_id`, even though
/// the post itself now 404s. 404s the same way `get_news_post` does if the
/// target isn't visible to the caller.
pub async fn get_news_reactions(
    Extension(state): Extension<Arc<AppState>>,
    auth_user: Option<Extension<AuthUser>>,
    Path(msg_id_hex): Path<String>,
) -> impl IntoResponse {
    let msg_id = match hex::decode(&msg_id_hex) {
        Ok(bytes) if bytes.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            arr
        }
        _ => return (StatusCode::BAD_REQUEST, "invalid msg_id").into_response(),
    };

    let caller_address = auth_user.map(|a| a.0.address.clone());
    let caller = caller_address.as_deref();
    if !target_news_item_visible(&state.storage, &state.identity, &msg_id, caller) {
        return (StatusCode::NOT_FOUND, "post not found").into_response();
    }

    match state.storage.get_news_reactions(&msg_id) {
        Ok(reactions) => {
            let map: serde_json::Map<String, serde_json::Value> = reactions
                .into_iter()
                .map(|(emoji, count)| {
                    let mut entry = serde_json::json!({ "count": count });
                    if let Some(ref addr) = caller_address {
                        let reacted = state.storage
                            .has_user_reacted(&msg_id, &emoji, addr)
                            .unwrap_or(false);
                        entry["user_reacted"] = serde_json::json!(reacted);
                    }
                    (emoji, entry)
                })
                .collect();
            Json(serde_json::json!({ "reactions": map })).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "Storage error in get_news_reactions");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// POST /api/v1/news/:msg_id/react — react to a news post (authenticated)
pub async fn react_to_news(
    Extension(state): Extension<Arc<AppState>>,
    Extension(_auth_user): Extension<AuthUser>,
    Path(_msg_id_hex): Path<String>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    use crate::messages::router::RouteResult;

    match state.router.process_message(&body) {
        RouteResult::Accepted { raw_bytes, erased_on_arrival, .. } => {
            // Never relay or notify a message erased on arrival by a pending
            // GDPR deletion request (l2-node 0.151.0, audit W-A).
            if !erased_on_arrival {
                gossip_if_applicable(&state, &raw_bytes).await;
                notify_if_applicable(&state, &raw_bytes);
            }
            Json(OkResponse { ok: true }).into_response()
        }
        RouteResult::Duplicate => Json(OkResponse { ok: true }).into_response(),
        RouteResult::PowRequired { address } => pow_required_response(&state, &address),
        RouteResult::KeyConflict(info) => key_conflict_response(&info),
        RouteResult::Rejected(reason) | RouteResult::Invalid(reason) => {
            rejection_response(reason)
        }
    }
}

/// POST /api/v1/news/:msg_id/repost — repost a news post (authenticated)
pub async fn repost_news(
    Extension(state): Extension<Arc<AppState>>,
    Extension(_auth_user): Extension<AuthUser>,
    Path(_msg_id_hex): Path<String>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    use crate::messages::router::RouteResult;

    match state.router.process_message(&body) {
        RouteResult::Accepted { msg_id, raw_bytes, erased_on_arrival, .. } => {
            // A repost never federated at all: unlike every other news write this
            // handler dropped the accepted envelope on the floor instead of
            // publishing it, so a repost stayed on the node it was made on and
            // was invisible to the rest of the network.
            // Never relay or notify a message erased on arrival (audit W-A).
            if !erased_on_arrival {
                gossip_if_applicable(&state, &raw_bytes).await;
                notify_if_applicable(&state, &raw_bytes);
            }
            Json(MessageResponse {
                msg_id: hex::encode(msg_id),
                delivery: None,
                key_status: None,
            })
            .into_response()
        }
        RouteResult::Duplicate => {
            (StatusCode::CONFLICT, "already reposted").into_response()
        }
        RouteResult::PowRequired { address } => pow_required_response(&state, &address),
        RouteResult::KeyConflict(info) => key_conflict_response(&info),
        RouteResult::Rejected(reason) | RouteResult::Invalid(reason) => {
            rejection_response(reason)
        }
    }
}

/// GET /api/v1/news/:msg_id/reposts
///
/// Code Audit follow-up (W37): mirrors `get_news_reactions`'s visibility
/// gate — a `Followers`-only post's reposter list was still readable by
/// anyone who already had its `msg_id`.
pub async fn get_news_reposts(
    Extension(state): Extension<Arc<AppState>>,
    auth_user: Option<Extension<AuthUser>>,
    Path(msg_id_hex): Path<String>,
    Query(params): Query<PaginationParams>,
) -> impl IntoResponse {
    let msg_id = match hex::decode(&msg_id_hex) {
        Ok(bytes) if bytes.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            arr
        }
        _ => return (StatusCode::BAD_REQUEST, "invalid msg_id").into_response(),
    };

    let caller = auth_user.as_ref().map(|u| u.address.as_str());
    if !target_news_item_visible(&state.storage, &state.identity, &msg_id, caller) {
        return (StatusCode::NOT_FOUND, "post not found").into_response();
    }

    let limit = params.limit.unwrap_or(20).min(100) as usize;
    let prefix = msg_id.to_vec();

    match state
        .storage
        .prefix_iter_cf(cf::REPOSTS, &prefix, limit)
    {
        Ok(entries) => {
            let reposters: Vec<String> = entries
                .into_iter()
                .filter_map(|(key, _)| {
                    if key.len() > 32 {
                        String::from_utf8(key[32..].to_vec()).ok()
                    } else {
                        None
                    }
                })
                .collect();
            let total = state.storage.get_repost_count(&msg_id).unwrap_or(0);
            Json(serde_json::json!({
                "reposters": reposters,
                "total": total,
            }))
            .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "Storage error in get_news_reposts");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

// --- Bookmark endpoints ---

/// GET /api/v1/bookmarks — list bookmarked posts (authenticated)
pub async fn list_bookmarks(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
    Query(params): Query<PaginationParams>,
) -> impl IntoResponse {
    let limit = params.limit.unwrap_or(20).min(100) as usize;

    match state.storage.list_bookmarks(&auth_user.address, limit) {
        Ok(msg_ids) => {
            let mut bookmarks = Vec::with_capacity(msg_ids.len());
            for msg_id in &msg_ids {
                if let Ok(Some(envelope_bytes)) = state.storage.get_message(msg_id) {
                    if let Ok(envelope) = rmp_serde::from_slice::<
                        crate::messages::envelope::Envelope,
                    >(&envelope_bytes)
                    {
                        let mut bm = envelope_to_json(&envelope, &state.identity);
                        if let serde_json::Value::Object(ref mut map) = bm {
                            let is_repost = map.get("msg_type")
                                .and_then(|v| v.as_str())
                                .map(|s| s == "NewsRepost")
                                .unwrap_or(false);
                            if is_repost {
                                enrich_repost_json(map, &envelope, &state, Some(auth_user.address.as_str()));
                            }
                        }
                        enrich_message_json(&mut bm, &state.storage);
                        bookmarks.push(bm);
                    }
                }
            }
            let total = bookmarks.len();
            Json(serde_json::json!({
                "bookmarks": bookmarks,
                "total": total,
            }))
            .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "Storage error in list_bookmarks");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// POST /api/v1/bookmarks/:msg_id — save a post (authenticated)
pub async fn save_bookmark(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
    Path(msg_id_hex): Path<String>,
) -> impl IntoResponse {
    let msg_id = match hex::decode(&msg_id_hex) {
        Ok(bytes) if bytes.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            arr
        }
        _ => return (StatusCode::BAD_REQUEST, "invalid msg_id").into_response(),
    };

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    match state.storage.add_bookmark(&auth_user.address, &msg_id, now) {
        Ok(()) => Json(OkResponse { ok: true }).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "Storage error in save_bookmark");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// DELETE /api/v1/bookmarks/:msg_id — unsave a post (authenticated)
pub async fn remove_bookmark(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
    Path(msg_id_hex): Path<String>,
) -> impl IntoResponse {
    let msg_id = match hex::decode(&msg_id_hex) {
        Ok(bytes) if bytes.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            arr
        }
        _ => return (StatusCode::BAD_REQUEST, "invalid msg_id").into_response(),
    };

    match state.storage.remove_bookmark(&auth_user.address, &msg_id) {
        Ok(_) => Json(OkResponse { ok: true }).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "Storage error in remove_bookmark");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

// --- Channel Administration endpoints ---

/// GET /api/v1/channels/:channel_id/members?page=1&limit=50
///
/// Members in address order. `page` starts at 1 (0 counts as 1), `limit` is at
/// most 200. `total` counts the members of the channel, not of the page. Both
/// stop at [`crate::storage::rocks::MEMBER_LIST_CAP`] members: a page beyond it
/// is empty. Before l2-node 0.161.0 `page` was ignored and every page was the
/// first one.
pub async fn get_channel_members(
    Extension(state): Extension<Arc<AppState>>,
    auth_user: Option<Extension<AuthUser>>,
    Path(channel_id): Path<u64>,
    Query(params): Query<PaginationParams>,
) -> impl IntoResponse {
    let caller = auth_user.as_ref().map(|u| u.address.as_str());
    if let Err(resp) = require_channel_access(&state, channel_id, caller) {
        return resp;
    }

    let limit = params.limit.unwrap_or(50).min(200) as usize;
    let page = params.page.unwrap_or(1).max(1) as usize;
    let offset = (page - 1).saturating_mul(limit);

    match state.storage.channel_members_page(channel_id, offset, limit) {
        Ok((rows, total)) => {
            let members: Vec<serde_json::Value> = rows
                .into_iter()
                .map(|(address, value)| {
                    let record: serde_json::Value = serde_json::from_slice(&value).unwrap_or_default();
                    serde_json::json!({
                        "address": address,
                        "role": record.get("role").unwrap_or(&serde_json::json!("member")),
                        "joined_at": record.get("joined_at").unwrap_or(&serde_json::json!(0)),
                    })
                })
                .collect();
            Json(serde_json::json!({
                "members": members,
                "total": total,
            }))
            .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "Storage error in get_channel_members");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// GET /api/v1/channels/:channel_id/bots
///
/// Every member of the channel whose `users` record carries `is_bot = true`,
/// with the command list clients render in the `/`-autocomplete (spec 6 §6.1.2).
///
/// Access reuses `require_channel_access` exactly as `/members` and `/pins` do:
/// a non-member of a private channel gets 404, so the endpoint leaks no
/// existence. Public channels stay unauthenticated.
pub async fn get_channel_bots(
    Extension(state): Extension<Arc<AppState>>,
    auth_user: Option<Extension<AuthUser>>,
    Path(channel_id): Path<u64>,
) -> impl IntoResponse {
    let caller = auth_user.as_ref().map(|u| u.address.as_str());
    if let Err(resp) = require_channel_access(&state, channel_id, caller) {
        return resp;
    }

    let cfg = &state.bots_config;
    let ttl = std::time::Duration::from_secs(cfg.channel_bots_cache_ttl_secs);

    // The cache holds only WHICH members are bots. Commands, ban and mute state
    // are re-read on every request, so a descriptor change or a mute is visible
    // immediately and nothing needs invalidating for them. What the cache saves
    // is the expensive part: the up-to-5000-row CHANNEL_MEMBERS scan. Only a
    // membership change evicts an entry. See `NotificationEngine`'s field docs.
    //
    // With no engine wired (tests) every call rescans — correct, just uncached.
    let cached = match state.notification_engine {
        Some(ref engine) => engine.channel_bots_cached(channel_id, ttl).await,
        None => None,
    };

    // `scan_capped` travels WITH the cached list. It describes the scan that
    // produced the list, so recomputing it as `false` on a cache hit would report
    // a truncated channel as complete for the whole TTL.
    let scan_capped;
    let bot_addresses: std::sync::Arc<Vec<String>> = match cached {
        Some((capped, list)) => {
            scan_capped = capped;
            list
        }
        None => {
            let entries = match state.storage.prefix_iter_cf(
                cf::CHANNEL_MEMBERS,
                &channel_id.to_be_bytes(),
                cfg.channel_bots_max_members_scanned,
            ) {
                Ok(e) => e,
                Err(e) => {
                    tracing::error!(error = %e, "Storage error in get_channel_bots");
                    return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
                        .into_response();
                }
            };
            scan_capped = entries.len() >= cfg.channel_bots_max_members_scanned;

            let mut found = Vec::new();
            for (key, _) in entries {
                if key.len() <= 8 {
                    continue;
                }
                // Borrow first; only allocate for the members that are bots.
                let Ok(addr) = std::str::from_utf8(&key[8..]) else {
                    continue;
                };
                let Ok(Some(raw)) = state.storage.get_cf(cf::USERS, addr.as_bytes()) else {
                    continue;
                };
                let Ok(rec) = serde_json::from_slice::<serde_json::Value>(&raw) else {
                    continue;
                };
                if rec.get("is_bot").and_then(|v| v.as_bool()).unwrap_or(false) {
                    found.push(addr.to_string());
                }
            }
            let found = std::sync::Arc::new(found);
            if let Some(ref engine) = state.notification_engine {
                engine
                    .channel_bots_store(
                        channel_id,
                        scan_capped,
                        std::sync::Arc::clone(&found),
                        cfg.channel_bots_cache_max_entries,
                    )
                    .await;
            }
            found
        }
    };

    // Project from the CURRENT user records, and re-apply moderation on every
    // read so a mute, unmute, ban or unban takes effect at once.
    let mut bots: Vec<serde_json::Value> = Vec::new();
    for address in bot_addresses.iter() {
        // A bot banned or muted in THIS channel disappears from THIS channel's
        // picker, network-wide. Its descriptor and its commands elsewhere are
        // untouched — moderation is channel-scoped (spec 7 §5.3).
        //
        // `is_channel_banned`, not a bare `exists_cf`: a CHANNEL_BANS row
        // outlives its `duration_secs`, so an existence check would keep a
        // temp-banned bot out of the picker permanently even though it is free
        // to post again. This mirrors `is_channel_muted` below.
        //
        // Both FAIL CLOSED: a storage error hides the bot rather than showing a
        // possibly-banned one. A moderation filter must not default to permit.
        match state.storage.is_channel_banned(channel_id, address) {
            Ok(false) => {}
            Ok(true) => continue,
            Err(e) => {
                tracing::warn!(error = %e, %address, "ban lookup failed; omitting bot");
                continue;
            }
        }
        match state.storage.is_channel_muted(channel_id, address) {
            Ok(false) => {}
            Ok(true) => continue,
            Err(e) => {
                tracing::warn!(error = %e, %address, "mute lookup failed; omitting bot");
                continue;
            }
        }

        let Ok(Some(raw)) = state.storage.get_cf(cf::USERS, address.as_bytes()) else {
            continue;
        };
        let Ok(rec) = serde_json::from_slice::<serde_json::Value>(&raw) else {
            continue;
        };
        // Re-checked: a wallet may have un-declared since the list was cached.
        if !rec.get("is_bot").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        bots.push(serde_json::json!({
            "address": address,
            "display_name": rec.get("display_name").cloned().unwrap_or(serde_json::Value::Null),
            "avatar_cid": rec.get("avatar_cid").cloned().unwrap_or(serde_json::Value::Null),
            "verified": rec.get("registered_at").and_then(|v| v.as_u64()).unwrap_or(0) > 0,
            "bot_handle": rec.get("bot_handle").cloned().unwrap_or(serde_json::Value::Null),
            "commands": rec.get("bot_commands").cloned().unwrap_or(serde_json::json!([])),
        }));
    }

    // SORT BEFORE TRUNCATING. Capping during the scan would make the surviving
    // set depend on CHANNEL_MEMBERS key order — i.e. on bech32 address bytes — so
    // an attacker could grind an address that sorts early, guarantee inclusion,
    // and push legitimate bots out of the picker entirely before declaring their
    // handle. That is the same squatter's ladder the ordering rule rejects, just
    // reached through truncation instead of ranking. The candidate set is already
    // bounded by the scan cap, so sorting first costs nothing new.
    bots.sort_by(|a, b| {
        let av = a.get("verified").and_then(|v| v.as_bool()).unwrap_or(false);
        let bv = b.get("verified").and_then(|v| v.as_bool()).unwrap_or(false);
        bv.cmp(&av).then_with(|| {
            a.get("address")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .cmp(b.get("address").and_then(|v| v.as_str()).unwrap_or(""))
        })
    });
    let result_capped = bots.len() > cfg.channel_bots_max_returned;
    bots.truncate(cfg.channel_bots_max_returned);

    // `total` is the number of entries in THIS response — not a channel-wide bot
    // count (unlike `total` of `/members`, l2-node 0.161.0).
    Json(serde_json::json!({
        "bots": &bots,
        "total": bots.len(),
        "scan_capped": scan_capped,
        "result_capped": result_capped,
    }))
    .into_response()
}

/// GET /api/v1/channels/:channel_id/pins
pub async fn get_channel_pins(
    Extension(state): Extension<Arc<AppState>>,
    auth_user: Option<Extension<AuthUser>>,
    Path(channel_id): Path<u64>,
) -> impl IntoResponse {
    let caller = auth_user.as_ref().map(|u| u.address.as_str());
    if let Err(resp) = require_channel_access(&state, channel_id, caller) {
        return resp;
    }

    let prefix = channel_id.to_be_bytes();

    match state
        .storage
        .prefix_iter_cf(cf::CHANNEL_PINS, &prefix, 10)
    {
        Ok(entries) => {
            let mut pinned_messages = Vec::with_capacity(entries.len());
            for (key, _) in &entries {
                // Key: channel_id(8) + pin_order(4) + msg_id(32)
                if key.len() >= 44 {
                    let msg_id: [u8; 32] = key[12..44].try_into().unwrap_or([0u8; 32]);
                    if let Ok(Some(envelope_bytes)) = state.storage.get_message(&msg_id) {
                        if let Ok(envelope) = rmp_serde::from_slice::<
                            crate::messages::envelope::Envelope,
                        >(&envelope_bytes)
                        {
                            let mut pin = envelope_to_json(&envelope, &state.identity);
                            enrich_message_json(&mut pin, &state.storage);
                            pinned_messages.push(pin);
                        }
                    }
                }
            }
            Json(serde_json::json!({
                "pinned_messages": pinned_messages,
            }))
            .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "Storage error in get_channel_pins");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// GET /api/v1/channels/:channel_id/bans
pub async fn get_channel_bans(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
    Path(channel_id): Path<u64>,
) -> impl IntoResponse {
    // W3 (audit 2026-06-07): the ban list reveals member addresses, so a private
    // channel's list must not leak to a non-member. Gate on channel access (the
    // same rule as `get_channel`); a private channel returns 404 to outsiders,
    // not leaking its existence.
    if let Err(resp) = require_channel_access(&state, channel_id, Some(&auth_user.address)) {
        return resp;
    }

    let prefix = channel_id.to_be_bytes();

    match state
        .storage
        .prefix_iter_cf(cf::CHANNEL_BANS, &prefix, 200)
    {
        Ok(entries) => {
            let bans: Vec<serde_json::Value> = entries
                .into_iter()
                .filter_map(|(key, value)| {
                    if key.len() > 8 {
                        let address = String::from_utf8(key[8..].to_vec()).ok()?;
                        let record: serde_json::Value =
                            serde_json::from_slice(&value).unwrap_or_default();
                        Some(serde_json::json!({
                            "address": address,
                            "reason": record.get("reason"),
                            "duration_secs": record.get("duration_secs"),
                            "banned_at": record.get("banned_at"),
                            "banned_by": record.get("banned_by"),
                        }))
                    } else {
                        None
                    }
                })
                .collect();
            Json(serde_json::json!({ "bans": bans })).into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "Storage error in get_channel_bans");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// Gossip an `Accepted` envelope's raw bytes if it has a topic — the same
/// publish step `post_message` already does. Used by the dedicated
/// moderation REST endpoints below (audit final pre-mainnet W25): the
/// bridge already HAS arms for Kick/Ban/Pin/Unpin, so the identical signed
/// envelope federated correctly if POSTed to `/api/v1/messages` — but
/// stayed host-local via these dedicated endpoints, silently making which
/// endpoint a client happened to call decide whether a moderation action
/// was network-wide or not. Fire-and-forget (no `respond_to`): these
/// endpoints' response contract doesn't report delivery status, and the
/// message is already durably stored before this runs regardless of
/// whether the publish itself succeeds.
///
/// `pub(crate)` so `websocket.rs` can reuse it too (audit W26): WS
/// `Message`/`Dm` frames go through the identical `process_message` +
/// `Accepted { raw_bytes }` shape but previously never called this.
/// Feed an accepted envelope to the notification engine, which is what pushes it
/// to connected WebSocket clients (and raises mention notifications).
///
/// The gossip-receive path in `network::mod` already does this for every
/// envelope that arrives from a peer, but the dedicated REST endpoints did not:
/// only `post_message` called the engine. So an action taken through one of
/// those endpoints appeared live on every OTHER node — which received it by
/// gossip and ran it through the engine — while the node it was performed on
/// pushed nothing, and its own clients saw the change only after a manual
/// refetch. Reacting to a news post was the visible case.
pub(crate) fn notify_if_applicable(state: &AppState, raw_bytes: &[u8]) {
    let Some(engine) = state.notification_engine.clone() else {
        return;
    };
    let Ok(envelope) = rmp_serde::from_slice::<crate::messages::envelope::Envelope>(raw_bytes)
    else {
        return;
    };
    tokio::spawn(async move {
        engine.process(&envelope).await;
    });
}

pub(crate) async fn gossip_if_applicable(state: &AppState, raw_bytes: &[u8]) {
    let Ok(envelope) = rmp_serde::from_slice::<crate::messages::envelope::Envelope>(raw_bytes)
    else {
        return;
    };
    if let Some(topic) = gossip_topic_for_envelope(&envelope, &state.klever_network) {
        let _ = state.gossip_tx.send(crate::network::GossipPublish {
            topic,
            data: raw_bytes.to_vec(),
            respond_to: None,
        });
    }
}

/// POST /api/v1/channels/:channel_id/moderators — add moderator (authenticated, creator only)
pub async fn add_moderator(
    Extension(state): Extension<Arc<AppState>>,
    Extension(_auth_user): Extension<AuthUser>,
    Path(_channel_id): Path<u64>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    use crate::messages::router::RouteResult;

    match state.router.process_message(&body) {
        RouteResult::Accepted { raw_bytes, erased_on_arrival, .. } => {
            // Never relay or notify a message erased on arrival by a pending
            // GDPR deletion request (l2-node 0.151.0, audit W-A).
            if !erased_on_arrival {
                gossip_if_applicable(&state, &raw_bytes).await;
                notify_if_applicable(&state, &raw_bytes);
            }
            Json(OkResponse { ok: true }).into_response()
        }
        RouteResult::Duplicate => Json(OkResponse { ok: true }).into_response(),
        RouteResult::PowRequired { address } => pow_required_response(&state, &address),
        RouteResult::KeyConflict(info) => key_conflict_response(&info),
        RouteResult::Rejected(reason) | RouteResult::Invalid(reason) => {
            rejection_response(reason)
        }
    }
}

/// Raw stored grant envelope behind `address`'s CURRENT moderator record
/// for `channel_id`, or `None` when there is no record, the record has no
/// `grant_msg_id` (written before l2-node 0.140.0), the envelope is gone,
/// exceeds `MAX_INVITER_GRANT_BYTES`, or no longer decodes as a
/// `ChannelAddModerator` for exactly this (channel, address).
pub(crate) fn lookup_moderator_grant(
    storage: &crate::storage::rocks::Storage,
    channel_id: u64,
    address: &str,
) -> anyhow::Result<Option<Vec<u8>>> {
    use crate::messages::envelope::Envelope;
    use crate::messages::types::{deserialize_payload, DeserializedPayload, MessageType};
    let key = crate::storage::schema::encode_channel_moderator_key(channel_id, address);
    let Some(record) = storage.get_cf(cf::CHANNEL_MODERATORS, &key)? else {
        return Ok(None);
    };
    let Some(msg_id) = serde_json::from_slice::<serde_json::Value>(&record)
        .ok()
        .and_then(|v| v.get("grant_msg_id").and_then(|g| g.as_str()).map(String::from))
        .and_then(|h| hex::decode(h).ok())
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
    else {
        return Ok(None);
    };
    let Some(raw) = storage.get_message(&msg_id)? else {
        return Ok(None);
    };
    if raw.len() > crate::messages::validation::MAX_INVITER_GRANT_BYTES {
        return Ok(None);
    }
    let matches = rmp_serde::from_slice::<Envelope>(&raw)
        .ok()
        .filter(|e| e.msg_type == MessageType::ChannelAddModerator)
        .and_then(|e| deserialize_payload(e.msg_type, &e.payload).ok())
        .is_some_and(|p| {
            matches!(p, DeserializedPayload::ChannelAddModerator(ref g)
                if g.channel_id == channel_id && g.target_user == address)
        });
    Ok(if matches { Some(raw) } else { None })
}

/// GET /api/v1/channels/{channel_id}/moderators/{address}/grant — the
/// creator-signed `ChannelAddModerator` envelope behind `{address}`'s
/// moderator record (moderator propagation, l2-node 0.140.0; spec 03).
///
/// Authenticated; the caller's RESOLVED wallet (a delegated device key
/// resolves to its wallet in `auth_middleware`) must equal `{address}` —
/// 403 otherwise. 404 when `{address}` is not currently a moderator, the
/// record predates `grant_msg_id`, or the referenced envelope is gone /
/// no longer matches. Response: `{ "grant_envelope": "<std base64>" }`,
/// the raw stored bytes (never re-serialized — the joining node verifies
/// msg_id and signature over exactly these bytes).
pub async fn get_moderator_grant(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
    Path((channel_id, address)): Path<(u64, String)>,
) -> impl IntoResponse {
    use base64::Engine as _;
    if auth_user.address != address {
        return (StatusCode::FORBIDDEN, "may only fetch your own moderator grant").into_response();
    }
    let raw = match lookup_moderator_grant(&state.storage, channel_id, &address) {
        Ok(Some(raw)) => raw,
        Ok(None) => return (StatusCode::NOT_FOUND, "no moderator grant").into_response(),
        Err(e) => {
            tracing::error!(error = %e, "Storage error in get_moderator_grant");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
        }
    };
    Json(serde_json::json!({
        "grant_envelope": base64::engine::general_purpose::STANDARD.encode(&raw),
    }))
    .into_response()
}

/// DELETE /api/v1/channels/:channel_id/moderators/:address — remove moderator (authenticated)
pub async fn remove_moderator(
    Extension(state): Extension<Arc<AppState>>,
    Extension(_auth_user): Extension<AuthUser>,
    Path((_channel_id, _address)): Path<(u64, String)>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    use crate::messages::router::RouteResult;

    match state.router.process_message(&body) {
        RouteResult::Accepted { raw_bytes, erased_on_arrival, .. } => {
            // Never relay or notify a message erased on arrival by a pending
            // GDPR deletion request (l2-node 0.151.0, audit W-A).
            if !erased_on_arrival {
                gossip_if_applicable(&state, &raw_bytes).await;
                notify_if_applicable(&state, &raw_bytes);
            }
            Json(OkResponse { ok: true }).into_response()
        }
        RouteResult::Duplicate => Json(OkResponse { ok: true }).into_response(),
        RouteResult::PowRequired { address } => pow_required_response(&state, &address),
        RouteResult::KeyConflict(info) => key_conflict_response(&info),
        RouteResult::Rejected(reason) | RouteResult::Invalid(reason) => {
            rejection_response(reason)
        }
    }
}

/// POST /api/v1/channels/:channel_id/kick/:address — kick user (authenticated)
pub async fn kick_user(
    Extension(state): Extension<Arc<AppState>>,
    Extension(_auth_user): Extension<AuthUser>,
    Path((_channel_id, _address)): Path<(u64, String)>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    use crate::messages::router::RouteResult;

    match state.router.process_message(&body) {
        RouteResult::Accepted { raw_bytes, erased_on_arrival, .. } => {
            // Never relay or notify a message erased on arrival by a pending
            // GDPR deletion request (l2-node 0.151.0, audit W-A).
            if !erased_on_arrival {
                gossip_if_applicable(&state, &raw_bytes).await;
                notify_if_applicable(&state, &raw_bytes);
            }
            Json(OkResponse { ok: true }).into_response()
        }
        RouteResult::PowRequired { address } => pow_required_response(&state, &address),
        RouteResult::KeyConflict(info) => key_conflict_response(&info),
        RouteResult::Rejected(reason) | RouteResult::Invalid(reason) => {
            rejection_response(reason)
        }
        RouteResult::Duplicate => Json(OkResponse { ok: true }).into_response(),
    }
}

/// POST /api/v1/channels/:channel_id/ban/:address — ban user (authenticated)
pub async fn ban_user(
    Extension(state): Extension<Arc<AppState>>,
    Extension(_auth_user): Extension<AuthUser>,
    Path((_channel_id, _address)): Path<(u64, String)>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    use crate::messages::router::RouteResult;

    match state.router.process_message(&body) {
        RouteResult::Accepted { raw_bytes, erased_on_arrival, .. } => {
            // Never relay or notify a message erased on arrival by a pending
            // GDPR deletion request (l2-node 0.151.0, audit W-A).
            if !erased_on_arrival {
                gossip_if_applicable(&state, &raw_bytes).await;
                notify_if_applicable(&state, &raw_bytes);
            }
            Json(OkResponse { ok: true }).into_response()
        }
        RouteResult::PowRequired { address } => pow_required_response(&state, &address),
        RouteResult::KeyConflict(info) => key_conflict_response(&info),
        RouteResult::Rejected(reason) | RouteResult::Invalid(reason) => {
            rejection_response(reason)
        }
        RouteResult::Duplicate => Json(OkResponse { ok: true }).into_response(),
    }
}

/// DELETE /api/v1/channels/:channel_id/ban/:address — unban user (authenticated)
pub async fn unban_user(
    Extension(state): Extension<Arc<AppState>>,
    Extension(_auth_user): Extension<AuthUser>,
    Path((_channel_id, _address)): Path<(u64, String)>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    use crate::messages::router::RouteResult;

    match state.router.process_message(&body) {
        RouteResult::Accepted { raw_bytes, erased_on_arrival, .. } => {
            // Never relay or notify a message erased on arrival by a pending
            // GDPR deletion request (l2-node 0.151.0, audit W-A).
            if !erased_on_arrival {
                gossip_if_applicable(&state, &raw_bytes).await;
                notify_if_applicable(&state, &raw_bytes);
            }
            Json(OkResponse { ok: true }).into_response()
        }
        RouteResult::PowRequired { address } => pow_required_response(&state, &address),
        RouteResult::KeyConflict(info) => key_conflict_response(&info),
        RouteResult::Rejected(reason) | RouteResult::Invalid(reason) => {
            rejection_response(reason)
        }
        RouteResult::Duplicate => Json(OkResponse { ok: true }).into_response(),
    }
}

/// POST /api/v1/channels/:channel_id/mute/:address — mute user (authenticated)
///
/// Audit W30: mute previously had no dedicated endpoint (unlike every other
/// moderation action in this file) — clients built a `ChannelMute` envelope
/// and posted it to the generic `/api/v1/messages` route. That still works
/// (the generic path already runs the same `gossip_topic_for_envelope`
/// lookup inline), this dedicated pair just brings mute/unmute to parity
/// with kick/ban/pin/invite's endpoint shape and closes a pre-existing
/// spec-vs-code drift (`docs/specs/03-l2-node.md` already documented this
/// endpoint before it existed).
pub async fn mute_user(
    Extension(state): Extension<Arc<AppState>>,
    Extension(_auth_user): Extension<AuthUser>,
    Path((_channel_id, _address)): Path<(u64, String)>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    use crate::messages::router::RouteResult;

    match state.router.process_message(&body) {
        RouteResult::Accepted { raw_bytes, erased_on_arrival, .. } => {
            // Never relay or notify a message erased on arrival by a pending
            // GDPR deletion request (l2-node 0.151.0, audit W-A).
            if !erased_on_arrival {
                gossip_if_applicable(&state, &raw_bytes).await;
                notify_if_applicable(&state, &raw_bytes);
            }
            Json(OkResponse { ok: true }).into_response()
        }
        RouteResult::PowRequired { address } => pow_required_response(&state, &address),
        RouteResult::KeyConflict(info) => key_conflict_response(&info),
        RouteResult::Rejected(reason) | RouteResult::Invalid(reason) => {
            rejection_response(reason)
        }
        RouteResult::Duplicate => Json(OkResponse { ok: true }).into_response(),
    }
}

/// DELETE /api/v1/channels/:channel_id/mute/:address — unmute user (authenticated)
///
/// Audit W30: `ChannelUnmute` (new) reverses `ChannelMute` — see the
/// apply arm in `messages/router.rs` for why this closes the finding (a
/// permanent mute, `duration_secs: 0`, was previously irrevocable).
pub async fn unmute_user(
    Extension(state): Extension<Arc<AppState>>,
    Extension(_auth_user): Extension<AuthUser>,
    Path((_channel_id, _address)): Path<(u64, String)>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    use crate::messages::router::RouteResult;

    match state.router.process_message(&body) {
        RouteResult::Accepted { raw_bytes, erased_on_arrival, .. } => {
            // Never relay or notify a message erased on arrival by a pending
            // GDPR deletion request (l2-node 0.151.0, audit W-A).
            if !erased_on_arrival {
                gossip_if_applicable(&state, &raw_bytes).await;
                notify_if_applicable(&state, &raw_bytes);
            }
            Json(OkResponse { ok: true }).into_response()
        }
        RouteResult::PowRequired { address } => pow_required_response(&state, &address),
        RouteResult::KeyConflict(info) => key_conflict_response(&info),
        RouteResult::Rejected(reason) | RouteResult::Invalid(reason) => {
            rejection_response(reason)
        }
        RouteResult::Duplicate => Json(OkResponse { ok: true }).into_response(),
    }
}

/// POST /api/v1/channels/:channel_id/pin/:msg_id — pin message (authenticated)
pub async fn pin_message(
    Extension(state): Extension<Arc<AppState>>,
    Extension(_auth_user): Extension<AuthUser>,
    Path((_channel_id, _msg_id)): Path<(u64, String)>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    use crate::messages::router::RouteResult;

    match state.router.process_message(&body) {
        RouteResult::Accepted { raw_bytes, erased_on_arrival, .. } => {
            // Never relay or notify a message erased on arrival by a pending
            // GDPR deletion request (l2-node 0.151.0, audit W-A).
            if !erased_on_arrival {
                gossip_if_applicable(&state, &raw_bytes).await;
                notify_if_applicable(&state, &raw_bytes);
            }
            Json(OkResponse { ok: true }).into_response()
        }
        RouteResult::PowRequired { address } => pow_required_response(&state, &address),
        RouteResult::KeyConflict(info) => key_conflict_response(&info),
        RouteResult::Rejected(reason) | RouteResult::Invalid(reason) => {
            rejection_response(reason)
        }
        RouteResult::Duplicate => Json(OkResponse { ok: true }).into_response(),
    }
}

/// DELETE /api/v1/channels/:channel_id/pin/:msg_id — unpin message (authenticated)
pub async fn unpin_message(
    Extension(state): Extension<Arc<AppState>>,
    Extension(_auth_user): Extension<AuthUser>,
    Path((_channel_id, _msg_id)): Path<(u64, String)>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    use crate::messages::router::RouteResult;

    match state.router.process_message(&body) {
        RouteResult::Accepted { raw_bytes, erased_on_arrival, .. } => {
            // Never relay or notify a message erased on arrival by a pending
            // GDPR deletion request (l2-node 0.151.0, audit W-A).
            if !erased_on_arrival {
                gossip_if_applicable(&state, &raw_bytes).await;
                notify_if_applicable(&state, &raw_bytes);
            }
            Json(OkResponse { ok: true }).into_response()
        }
        RouteResult::PowRequired { address } => pow_required_response(&state, &address),
        RouteResult::KeyConflict(info) => key_conflict_response(&info),
        RouteResult::Rejected(reason) | RouteResult::Invalid(reason) => {
            rejection_response(reason)
        }
        RouteResult::Duplicate => Json(OkResponse { ok: true }).into_response(),
    }
}

/// POST /api/v1/channels/:channel_id/invite/:address — invite user (authenticated)
pub async fn invite_user(
    Extension(state): Extension<Arc<AppState>>,
    Extension(_auth_user): Extension<AuthUser>,
    Path((_channel_id, _address)): Path<(u64, String)>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    use crate::messages::router::RouteResult;

    match state.router.process_message(&body) {
        RouteResult::Accepted { raw_bytes, erased_on_arrival, .. } => {
            // Never relay or notify a message erased on arrival by a pending
            // GDPR deletion request (l2-node 0.151.0, audit W-A).
            if !erased_on_arrival {
                gossip_if_applicable(&state, &raw_bytes).await;
                notify_if_applicable(&state, &raw_bytes);
            }
            Json(OkResponse { ok: true }).into_response()
        }
        RouteResult::PowRequired { address } => pow_required_response(&state, &address),
        RouteResult::KeyConflict(info) => key_conflict_response(&info),
        RouteResult::Rejected(reason) | RouteResult::Invalid(reason) => {
            rejection_response(reason)
        }
        RouteResult::Duplicate => Json(OkResponse { ok: true }).into_response(),
    }
}

/// GET /api/v1/feed — personal news feed (posts from followed users).
///
/// Cursor pagination (l2-node 0.123.0+): `?before=<hex msg_id>` / `?after=<hex
/// msg_id>` page OLDER / NEWER than that post, merged across every followed
/// author by `(timestamp, msg_id)`. `after` wins if both are given. An
/// unresolvable cursor falls back to the newest page. (Releases before 0.123.0
/// accepted a `before=<timestamp>` query but silently ignored it, so there is
/// no prior behaviour to preserve.)
pub async fn personal_feed(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
    Query(params): Query<PaginationParams>,
) -> impl IntoResponse {
    let limit = params.limit.unwrap_or(20).min(100) as usize;
    // One extra row per author so `has_more` stays correct even when a single
    // prolific author fills the merged page on its own.
    let scan = limit + 1;

    // Cap following fan-out to 200 to prevent O(N*M) DDoS (audit W1/W6)
    let following = match state.storage.get_following(&auth_user.address, 200) {
        Ok(f) => f,
        Err(e) => {
            tracing::error!(error = %e, "Storage error in feed handler");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
        }
    };

    if following.is_empty() {
        return Json(serde_json::json!({
            "posts": [],
            "total": 0,
            "page": params.page.unwrap_or(1),
            "has_more": false,
        }))
        .into_response();
    }

    // Resolve a hex `msg_id` cursor to `(timestamp, msg_id)` for merge
    // comparison and per-author seek-key construction. Gated on visibility
    // (same reasoning as `list_news`'s `cursor_seek`): a cursor pointing at a
    // post the caller can't see resolves to `None` → newest-page fallback,
    // indistinguishable from an unknown id.
    let caller_addr = auth_user.address.as_str();
    let resolve_cursor = |hex_id: &str| -> Option<(u64, [u8; 32])> {
        let msg_id: [u8; 32] = hex::decode(hex_id).ok()?.try_into().ok()?;
        let env_bytes = state.storage.get_message(&msg_id).ok()??;
        let env =
            rmp_serde::from_slice::<crate::messages::envelope::Envelope>(&env_bytes).ok()?;
        let resolved_author = state
            .identity
            .resolve(&env.author)
            .unwrap_or_else(|_| env.author.clone());
        if !news_item_visible(
            &state.storage,
            &state.identity,
            &env,
            &resolved_author,
            Some(caller_addr),
        ) {
            return None;
        }
        Some((env.timestamp, msg_id))
    };
    // `Some((cursor, true))` => want NEWER than cursor; `after` beats `before`.
    let cursor: Option<((u64, [u8; 32]), bool)> = params
        .after
        .as_deref()
        .and_then(|h| resolve_cursor(h).map(|c| (c, true)))
        .or_else(|| {
            params
                .before
                .as_deref()
                .and_then(|h| resolve_cursor(h).map(|c| (c, false)))
        });

    // Collect (timestamp, msg_id, env_bytes) from each followed user. With a
    // cursor, use a per-author SEEKED scan so deep pagination stays exact
    // instead of always re-reading each author's newest page.
    let mut all_posts: Vec<(u64, [u8; 32], Vec<u8>)> = Vec::new();
    for author in &following {
        let mut author_prefix = Vec::with_capacity(author.len() + 1);
        author_prefix.extend_from_slice(author.as_bytes());
        author_prefix.push(0xFF);
        let suffix_start = author.len() + 1;

        let entries = match &cursor {
            Some(((cts, cid), is_after)) => {
                let seek =
                    crate::storage::schema::encode_news_by_author_key(author, *cts, cid);
                if *is_after {
                    state.storage.reverse_iter_cf_before(
                        crate::storage::schema::cf::NEWS_BY_AUTHOR,
                        &seek,
                        &author_prefix,
                        scan,
                    )
                } else {
                    state.storage.prefix_iter_cf_after(
                        crate::storage::schema::cf::NEWS_BY_AUTHOR,
                        &seek,
                        &author_prefix,
                        scan,
                    )
                }
            }
            None => state.storage.prefix_iter_cf(
                crate::storage::schema::cf::NEWS_BY_AUTHOR,
                &author_prefix,
                scan,
            ),
        };

        if let Ok(entries) = entries {
            for (key, _) in entries {
                if key.len() >= suffix_start + 40 {
                    let msg_id: [u8; 32] =
                        key[suffix_start + 8..suffix_start + 40].try_into().unwrap_or([0u8; 32]);
                    let neg_ts: [u8; 8] =
                        key[suffix_start..suffix_start + 8].try_into().unwrap_or([0u8; 8]);
                    let timestamp = !u64::from_be_bytes(neg_ts);
                    if let Ok(Some(env_bytes)) = state.storage.get_message(&msg_id) {
                        all_posts.push((timestamp, msg_id, env_bytes));
                    }
                }
            }
        }
    }

    // For an `after` (newer) page we want the `limit` entries CLOSEST to the
    // cursor — the oldest of the newer set — so sort ascending, take `limit`,
    // then flip back to the newest-first order the response always uses.
    let want_closest_newer = matches!(&cursor, Some((_, true)));
    if want_closest_newer {
        all_posts.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    } else {
        all_posts.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    }
    // De-dup defensively (an author can't appear twice in `following`, but the
    // seeked scans overlapping at the cursor boundary shouldn't double-count).
    all_posts.dedup_by(|a, b| a.1 == b.1);
    let has_more = all_posts.len() > limit;
    all_posts.truncate(limit);
    if want_closest_newer {
        all_posts.reverse();
    }

    let posts: Vec<serde_json::Value> = all_posts
        .iter()
        .filter_map(|(_, _, bytes)| {
            rmp_serde::from_slice::<crate::messages::envelope::Envelope>(bytes)
                .ok()
                .map(|env| {
                    let mut post = envelope_to_json(&env, &state.identity);
                    enrich_message_json(&mut post, &state.storage);
                    post
                })
        })
        .collect();

    Json(serde_json::json!({
        "posts": posts,
        "total": posts.len(),
        "page": params.page.unwrap_or(1),
        "has_more": has_more,
    }))
    .into_response()
}

// --- Media endpoints ---

/// POST /api/v1/media/upload — upload a file to IPFS (authenticated).
pub async fn upload_media(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
    mut multipart: Multipart,
) -> impl IntoResponse {
    let ipfs = match &state.ipfs {
        Some(c) => c,
        None => return (StatusCode::SERVICE_UNAVAILABLE, "IPFS not configured").into_response(),
    };

    // Walk the multipart form. The `file` field carries the bytes; an optional
    // `encrypted` field (`"1"`/`"true"`) marks an opaque E2E-encrypted blob
    // (P5 / spec 04 §9.4) that bypasses the MIME allowlist. Field order is not
    // guaranteed, so collect both before deciding.
    let mut filename: Option<String> = None;
    let mut content_type = "application/octet-stream".to_string();
    let mut data: Option<Vec<u8>> = None;
    let mut encrypted = false;

    loop {
        let field = match multipart.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                tracing::warn!(error = %e, "multipart parse error");
                return (StatusCode::BAD_REQUEST, "invalid multipart data").into_response();
            }
        };

        match field.name() {
            Some("encrypted") => {
                let v = field.text().await.unwrap_or_default();
                encrypted = matches!(v.trim(), "1" | "true" | "yes");
            }
            // Treat the first file-bearing field (or `file`) as the payload.
            _ if data.is_none() => {
                filename = field.file_name().map(|s| s.to_string());
                content_type = field
                    .content_type()
                    .unwrap_or("application/octet-stream")
                    .to_string();
                match field.bytes().await {
                    Ok(b) => data = Some(b.to_vec()),
                    Err(e) => {
                        tracing::warn!(error = %e, "failed to read upload body");
                        return (StatusCode::BAD_REQUEST, "failed to read file data")
                            .into_response();
                    }
                }
            }
            // Ignore any further fields once we have the file bytes.
            _ => {}
        }
    }

    let data = match data {
        Some(d) => d,
        None => return (StatusCode::BAD_REQUEST, "no file in request").into_response(),
    };

    let upload = if encrypted {
        ipfs.upload_encrypted(data, filename).await
    } else {
        ipfs.upload(data, filename, &content_type).await
    };

    match upload {
        Ok(result) => {
            tracing::info!(cid = %result.cid, user = %auth_user.address, size = result.size, "Media uploaded");
            Json(serde_json::json!({
                "cid": result.cid,
                "size": result.size,
                "mime_type": result.mime_type,
            }))
            .into_response()
        }
        Err(e) => {
            tracing::error!(user = %auth_user.address, error = %e, "IPFS upload failed");
            // Distinguish "storage backend offline" (Kubo not running /
            // unreachable — the node is configured for media but the
            // daemon is down, e.g. a text-only deployment) from a genuine
            // upload error. The former gets a 503 + actionable message so
            // the client tells the user to switch nodes rather than
            // surfacing a confusing generic 500.
            //
            // Uses the CACHED `is_available()` (≤15s stale), not a fresh
            // probe: `upload_media` has no per-IP limiter (only the global
            // governor), so a fresh probe on every failed upload would let
            // an authenticated client amplify uncapped 5s outbound probes
            // against a slow/blackholed Kubo. A 15s-stale liveness signal
            // is more than adequate to pick an error message. (Security
            // audit, v0.48.7.)
            if !ipfs.is_available().await {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "media uploads unavailable on this node (storage backend offline) — switch to a node with media support",
                )
                    .into_response();
            }
            (StatusCode::INTERNAL_SERVER_ERROR, "upload failed").into_response()
        }
    }
}

/// Bound on the last-resort online IPFS fetch in [`get_media`]. When the blob
/// isn't local and the HTTP peer-fallback can't satisfy it, we ask the local
/// Kubo to fetch+pin the CID from the IPFS network (DHT + bitswap). For content
/// whose provider is reachable (e.g. a peer node's Kubo) this resolves in well
/// under a second via bitswap; the cap only bites for genuinely-unreachable
/// CIDs, where we'd otherwise hang the request indefinitely.
const MEDIA_IPFS_FETCH_TIMEOUT_SECS: u64 = 8;

/// GET / HEAD `/api/v1/media/:cid` — retrieve media from IPFS (public).
///
/// Same handler serves both methods; HEAD elides the body but emits
/// identical headers (RFC 9110 §9.3.2). Architecture (v0.39, audit-revised):
///
///   1. **`If-None-Match` 304 short-circuit runs BEFORE semaphore
///      acquisition.** Cache lookup is free; for cache misses,
///      existence is probed via `exists_local` (Kubo `files/stat?
///      offline=true`) so an attacker can't weaponize the existence
///      oracle into a DHT-walk amplification vector.
///   2. **Body-fetch path bounded by `media_semaphore`** (32 permits),
///      preventing memory-amplification DoS.
///   3. **`media_cache` (moka LRU) stores `(bytes, content_type)`
///      tuples.** Cache hits skip both the IPFS fetch AND the
///      content-type re-sniff. Coalesced fills via `try_get_with`
///      prevent thundering-herd on cold cache.
///   4. **Range requests on uncached large files** use
///      `IpfsClient::get_range`; only the requested bytes leave IPFS.
///   5. **`Content-Disposition` policy: `inline` for an explicit
///      allowlist of media MIME prefixes; everything else is
///      `attachment`.** Inverts the pre-audit blacklist that would
///      auto-inline any new MIME type a future detector might add.
///   6. **HEAD responses use the (status, headers) IntoResponse form**
///      (no body in tuple), so the user-set `Content-Length` is the
///      only one emitted — no double-header / smuggling risk.
pub async fn get_media(
    Extension(state): Extension<Arc<AppState>>,
    axum::extract::ConnectInfo(peer_addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    Path(cid): Path<String>,
    method: axum::http::Method,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    let is_head = method == axum::http::Method::HEAD;
    let ipfs = match &state.ipfs {
        Some(c) => c,
        None => {
            return (StatusCode::SERVICE_UNAVAILABLE, "IPFS not configured")
                .into_response();
        }
    };

    let etag = format!("\"{}\"", cid);
    let cache_control = "public, max-age=31536000, immutable";

    // ----- If-None-Match short-circuit (NO permit yet) --------------
    // Audit warning W-1 (code) + W-3 (security): both held the permit
    // through a `get_size` call that could hit the DHT for unknown
    // CIDs. We now check the cache (free) and then `exists_local`
    // (offline-only) before paying the permit cost. The 304 path
    // is also the busiest in CDN-fronted deployments — every
    // periodic revalidator hits it.
    if let Some(if_none_match) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty())
    {
        if if_none_match == "*" || if_none_match == etag {
            let cache_hit = state.media_cache.get(&cid).await.is_some();
            let exists = cache_hit
                || ipfs.exists_local(&cid).await.unwrap_or(false);
            if exists {
                return build_304(etag, cache_control);
            }
            return (StatusCode::NOT_FOUND, "media not found").into_response();
        }
    }

    // ----- Per-IP + global limiter (v0.41, v0.42 trust model) ------
    // Resolve the real client IP, then acquire one per-IP slot AND
    // one global slot. Per-IP cap exhaustion returns 429 fast (no
    // global queue cost paid); global exhaustion queues FIFO;
    // tracked-IP-map overflow returns 503 (v0.42).
    //
    // IP resolution rules (v0.42 — see `crate::trusted_proxies`):
    //   * TCP peer is loopback OR in `api.trusted_proxies` →
    //     consult `Forwarded` / `X-Forwarded-For` headers, walking
    //     the forwarding chain right-to-left and skipping trusted
    //     entries. The first untrusted address is the real client.
    //   * Otherwise → use the peer directly; headers are
    //     attacker-controlled and ignored.
    let client_ip = resolve_client_ip(peer_addr, &headers, &state.trusted_proxies);
    let _permit = match state.media_limiter.acquire(client_ip).await {
        Ok(p) => p,
        Err(crate::api::media_limiter::RejectReason::PerIpExceeded) => {
            // 429 + Retry-After. The retry value is a best-effort
            // hint — there's no way to know exactly when a permit
            // will free; 5 seconds is "long enough that an honest
            // burst client backs off, short enough that a real
            // browser tab regains responsiveness quickly".
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [
                    (header::RETRY_AFTER, "5".to_string()),
                    (
                        header::CONTENT_TYPE,
                        "text/plain; charset=utf-8".to_string(),
                    ),
                ],
                "too many concurrent media requests from this client; retry shortly",
            )
                .into_response();
        }
        Err(crate::api::media_limiter::RejectReason::Shutdown) => {
            return (StatusCode::SERVICE_UNAVAILABLE, "shutting down")
                .into_response();
        }
        Err(crate::api::media_limiter::RejectReason::CapacityExceeded) => {
            // v0.42: the per-IP tracking map hit its hard cap and the
            // inline sweep couldn't free a slot. Tell the client to
            // back off — Retry-After is set to the background sweep
            // interval (5 min) so an honest client polling on this
            // CID resumes after the next cleanup. The 503 also tells
            // CDNs not to cache this response. Operationally this
            // path only fires under an adversarial /24-rotation flood.
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [
                    (header::RETRY_AFTER, "300".to_string()),
                    (
                        header::CONTENT_TYPE,
                        "text/plain; charset=utf-8".to_string(),
                    ),
                ],
                "media subsystem at capacity; retry shortly",
            )
                .into_response();
        }
    };

    // ----- Cache hit fast path --------------------------------------
    if let Some(cached) = state.media_cache.get(&cid).await {
        return serve_from_cached(
            is_head,
            cached,
            etag,
            cache_control,
            &cid,
            &headers,
        );
    }

    // ----- Cache miss: actual size first ----------------------------
    // `get_size` (v0.39.0) now uses `files/stat?offline=true` and
    // returns the ACTUAL file size (not `CumulativeSize`), so the
    // `total` we report in Content-Range matches what `get_range`
    // can deliver. Audit warning W-2 (security) / #3 (code).
    //
    // Local-miss: try cross-node peer fallback BEFORE 404-ing (spec
    // 3 §media-fetch, l2-node 0.46.7+). The fallback may pin a
    // verified copy into the local Kubo, so we re-stat after success
    // to pick up the now-present blob via the normal path. Disabled
    // cleanly if [media] peer_fallback_enabled = false or Klever is
    // unconfigured — `state.media_fallback` is None in that case.
    let total = match ipfs.get_size(&cid).await {
        Ok(s) => s,
        Err(e) => {
            tracing::debug!(cid = %cid, error = %e, "IPFS stat failed (local miss)");
            // Peer fallback attempt. Returns `Some(bytes)` only when
            // a peer returned 200 AND the IPFS add+verify succeeded.
            // Bytes are already pinned locally as a side effect.
            let fallback_bytes = match state.media_fallback.as_ref() {
                Some(fb) => {
                    crate::api::media_fallback::fetch_via_peers(
                        fb,
                        &state.storage,
                        ipfs,
                        &cid,
                        ipfs.max_upload_bytes(),
                    )
                    .await
                }
                None => None,
            };
            match fallback_bytes {
                Some(bytes) => {
                    // Bytes are now pinned locally. Build a cached
                    // response directly instead of round-tripping
                    // back through Kubo for size: we already have
                    // the bytes in hand.
                    let content_type = detect_content_type(&bytes).to_string();
                    let cached = CachedMedia {
                        bytes,
                        content_type,
                        last_modified: std::time::SystemTime::now(),
                    };
                    // Insert into the LRU for subsequent requests
                    // (small files only — large files stream from
                    // the now-pinned local copy on the next request).
                    if (cached.bytes.len() as u64) <= state.media_cache_item_bytes as u64 {
                        state.media_cache.insert(cid.clone(), cached.clone()).await;
                    }
                    return serve_from_cached(
                        is_head,
                        cached,
                        etag,
                        cache_control,
                        &cid,
                        &headers,
                    );
                }
                None => {
                    // Last resort: ask our own Kubo to fetch the CID from the
                    // IPFS network (DHT + bitswap) and pin it, bounded by a
                    // timeout. This is the SAME IPFS mechanism that serves any
                    // other CID once its bytes are local — and unlike the peer
                    // fallback it does NOT depend on the SC peer registry, so it
                    // works even when this node is isolated or its Klever RPC is
                    // throttled, as long as a provider for the CID is reachable
                    // on IPFS. On success the blob is now local, so we re-stat
                    // and fall through to the normal (range-capable) path.
                    //
                    // SIZE CAP: `pin/add` would otherwise fetch+pin an
                    // arbitrarily large DAG (disk-fill DoS — an attacker picks
                    // the CID and hosts the bytes). So we online-stat the
                    // declared size FIRST and refuse anything over the upload
                    // cap before pinning. The UnixFS size is content-addressed,
                    // so the CID can't understate it. Mirrors the peer-fallback's
                    // `max_upload_bytes` guard.
                    let max = ipfs.max_upload_bytes();
                    let outcome = tokio::time::timeout(
                        std::time::Duration::from_secs(MEDIA_IPFS_FETCH_TIMEOUT_SECS),
                        async {
                            let size = ipfs.size_online(&cid).await.map_err(|_| ())?;
                            if size > max {
                                return Err(());
                            }
                            ipfs.pin(&cid).await.map_err(|_| ())?;
                            Ok::<(), ()>(())
                        },
                    )
                    .await;
                    match outcome {
                        Ok(Ok(())) => match ipfs.get_size(&cid).await {
                            Ok(s) => s,
                            Err(_) => {
                                tracing::warn!(
                                    cid = %cid,
                                    "media: IPFS pin reported success but blob still not local"
                                );
                                return (StatusCode::NOT_FOUND, "media not found")
                                    .into_response();
                            }
                        },
                        _ => {
                            tracing::warn!(
                                cid = %cid,
                                "media not found locally; peer fallback + IPFS network fetch both failed"
                            );
                            return (StatusCode::NOT_FOUND, "media not found").into_response();
                        }
                    }
                }
            }
        }
    };

    // Stream-range path: large file + Range. No full buffer. The
    // streamed path has no stored `last_modified` (we don't store
    // anything for uncached blobs), so `If-Range` is matched by
    // ETag only — an `If-Range: <date>` against the streamed path
    // never matches and the Range is dropped, which then falls
    // through to the full-fetch cacheable path below (or the file
    // is too large to cache and we serve a 200 of the whole thing).
    let range_value = determine_range(&headers, &etag, None);
    if let Some(ref range_str) = range_value {
        if total > state.media_cache_item_bytes as u64 {
            return serve_range_streamed(
                is_head, ipfs, &cid, range_str, total, etag, cache_control,
            )
            .await;
        }
    }

    // Cacheable path (small file, any request) OR large file + no
    // Range. For cacheable files we use `try_get_with` so concurrent
    // requests for the same cold CID coalesce into a single IPFS
    // fetch (audit note N-4 security). For large files we go direct
    // — caching them would evict 16× more useful small items.
    let cached: CachedMedia = if total <= state.media_cache_item_bytes as u64 {
        // Closure captures `ipfs` and `cid` by reference. The future
        // is constructed each time but only the FIRST waiter's
        // future runs; subsequent waiters skip the IPFS round-trip.
        let cid_for_fetch = cid.clone();
        let init = async {
            let bytes = ipfs.get(&cid_for_fetch).await?;
            let content_type = detect_content_type(&bytes).to_string();
            Ok::<_, anyhow::Error>(CachedMedia {
                bytes,
                content_type,
                last_modified: std::time::SystemTime::now(),
            })
        };
        match state
            .media_cache
            .try_get_with(cid.clone(), init)
            .await
        {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(cid = %cid, error = %*e, "IPFS retrieval failed");
                return (StatusCode::NOT_FOUND, "media not found").into_response();
            }
        }
    } else {
        // Too large to cache. Direct fetch — no coalesce, no insert.
        match ipfs.get(&cid).await {
            Ok(bytes) => {
                let content_type = detect_content_type(&bytes).to_string();
                CachedMedia {
                    bytes,
                    content_type,
                    last_modified: std::time::SystemTime::now(),
                }
            }
            Err(e) => {
                tracing::warn!(cid = %cid, error = %e, "IPFS retrieval failed");
                return (StatusCode::NOT_FOUND, "media not found").into_response();
            }
        }
    };

    serve_from_cached(
        is_head,
        cached,
        etag,
        cache_control,
        &cid,
        &headers,
    )
}

/// Build the `Content-Disposition` header value for a media response.
///
/// **Inline allowlist** (post-audit revision): only the EXACT MIME
/// types below are rendered inline; everything else is downloaded as
/// an attachment. Audit warning W-4 (security).
///
/// The list is an EXACT enumeration (not a prefix match) so that
/// dangerous subtypes are excluded by default. Notably:
///
///   - **`image/svg+xml` is NOT inline.** SVG can contain `<script>`
///     elements and is a stored-XSS vector at the media origin. A
///     prefix-match on `image/` would have admitted SVG; the exact
///     enumeration excludes it.
///   - **`text/*` is never inline.** Even `text/plain` can be sniffed
///     by old browsers into `text/html` under some legacy paths;
///     forcing `attachment` removes the entire XSS class.
///   - **`application/*` is inline only for `application/pdf`**, where
///     modern browsers sandbox the renderer heavily.
///
/// Any future detector addition (e.g. `image/heic`) requires an
/// explicit code change here, with the security review that comes
/// with it.
fn media_content_disposition(content_type: &str, cid: &str) -> String {
    // Keep this list in lockstep with `detect_content_type`. Sniffable
    // types that ARE safe to render inline live here; everything else
    // is forced to `attachment`.
    const INLINE_ALLOWED: &[&str] = &[
        // Raster images — no script execution.
        "image/png",
        "image/jpeg",
        "image/gif",
        "image/webp",
        // Video containers — `<video>` decoder, no JS surface.
        "video/mp4",
        "video/webm",
        "video/ogg",
        "video/x-msvideo",
        // Audio — `<audio>` decoder.
        "audio/mpeg",
        "audio/wav",
        "audio/flac",
        // PDF — modern browsers sandbox the renderer.
        "application/pdf",
    ];
    let inline = INLINE_ALLOWED.iter().any(|t| *t == content_type);
    if inline {
        format!("inline; filename=\"{}\"", cid)
    } else {
        format!("attachment; filename=\"{}\"", cid)
    }
}

/// Resolve the real client IP for the per-IP media limiter.
///
/// v0.41 introduced loopback-only XFF trust; v0.42 generalizes this
/// to configurable trusted_proxies + RFC 7239 Forwarded support +
/// rightmost-untrusted-walk for chain resolution. See
/// `crate::trusted_proxies` for the security rationale.
fn resolve_client_ip(
    peer: std::net::SocketAddr,
    headers: &axum::http::HeaderMap,
    trusted_proxies: &crate::trusted_proxies::TrustedProxies,
) -> std::net::IpAddr {
    crate::trusted_proxies::resolve_client_ip_from_headers(peer, headers, trusted_proxies)
}

/// 304 Not Modified response. Used by the If-None-Match short-circuit.
fn build_304(etag: String, cache_control: &'static str) -> axum::response::Response {
    (
        StatusCode::NOT_MODIFIED,
        [
            (header::ETAG, etag),
            (header::ACCEPT_RANGES, "bytes".to_string()),
            (header::CACHE_CONTROL, cache_control.to_string()),
        ],
    )
        .into_response()
}

/// 416 Range Not Satisfiable response.
fn build_416(total: u64) -> axum::response::Response {
    (
        StatusCode::RANGE_NOT_SATISFIABLE,
        [
            (header::ACCEPT_RANGES, "bytes".to_string()),
            (header::CONTENT_RANGE, format!("bytes */{}", total)),
        ],
    )
        .into_response()
}

/// Serve a media body from a fully-buffered `CachedMedia` (cache hit
/// OR just-fetched small file). Handles 200 / 206 / 416 selection
/// based on the Range header; elides the body for HEAD requests.
///
/// `If-Range` matching is performed here (v0.42) because the cache
/// owns `last_modified`, which the HTTP-date form of `If-Range`
/// needs to compare against.
fn serve_from_cached(
    is_head: bool,
    cached: CachedMedia,
    etag: String,
    cache_control: &'static str,
    cid: &str,
    headers_in: &axum::http::HeaderMap,
) -> axum::response::Response {
    let CachedMedia { bytes, content_type, last_modified } = cached;
    let total = bytes.len() as u64;
    let disposition = media_content_disposition(&content_type, cid);
    // RFC 7231 §7.1.1.2: Last-Modified is HTTP-date format.
    let last_modified_str = httpdate::fmt_http_date(last_modified);

    // If-Range matching uses the cached `last_modified` so the
    // HTTP-date form is honored — see `match_if_range` for the
    // ETag-first, date-fallback semantics.
    let range_value = determine_range(headers_in, &etag, Some(last_modified));
    let range_str = match range_value {
        None => {
            // 200 OK. HEAD uses the `(status, headers)` tuple form
            // (NO body) — that's the only way to guarantee axum
            // doesn't emit a body-derived `Content-Length: 0`
            // alongside our user-set `Content-Length: <total>`
            // (audit warning W-5 security).
            let headers = [
                (header::CONTENT_TYPE, content_type),
                (header::ACCEPT_RANGES, "bytes".to_string()),
                // NB: do NOT add `Vary: Range`. Range is not a cache-key
                // dimension — HTTP caches handle ranges natively via
                // Accept-Ranges/206. Sending `Vary: Range` makes browsers treat
                // the entry as unmatchable and re-fetch/revalidate on every
                // load, defeating the `immutable` directive below — that was
                // reloading channel logos on every page refresh (2026-06-11).
                (header::ETAG, etag),
                (header::LAST_MODIFIED, last_modified_str),
                (header::CACHE_CONTROL, cache_control.to_string()),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
                (header::CONTENT_DISPOSITION, disposition),
                (header::CONTENT_LENGTH, total.to_string()),
            ];
            return if is_head {
                (StatusCode::OK, headers).into_response()
            } else {
                (StatusCode::OK, headers, bytes).into_response()
            };
        }
        Some(s) => s,
    };

    let (start, end) = match parse_byte_range(&range_str, total) {
        Some(r) => r,
        None => return build_416(total),
    };
    let start_usize = match usize::try_from(start) {
        Ok(v) => v,
        Err(_) => return build_416(total),
    };
    let end_usize = match usize::try_from(end) {
        Ok(v) => v,
        Err(_) => return build_416(total),
    };
    // Zero-copy slice — Bytes holds a refcount + view, doesn't copy
    // the underlying buffer.
    let slice: Bytes = bytes.slice(start_usize..=end_usize);
    let content_length = slice.len() as u64;
    let headers = [
        (header::CONTENT_TYPE, content_type),
        (header::ACCEPT_RANGES, "bytes".to_string()),
        // No `Vary: Range` — it defeats immutable caching (see the 200 path).
        (header::ETAG, etag),
        (header::LAST_MODIFIED, last_modified_str),
        (header::CACHE_CONTROL, cache_control.to_string()),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
        (header::CONTENT_DISPOSITION, disposition),
        (
            header::CONTENT_RANGE,
            format!("bytes {}-{}/{}", start, end, total),
        ),
        (header::CONTENT_LENGTH, content_length.to_string()),
    ];
    if is_head {
        (StatusCode::PARTIAL_CONTENT, headers).into_response()
    } else {
        (StatusCode::PARTIAL_CONTENT, headers, slice).into_response()
    }
}

/// Check whether a request's `If-Range` header (if any) authorizes
/// serving a 206 partial response. Per RFC 7233 §3.2:
///
///   * **No `If-Range`** → unconditionally honor any `Range`.
///   * **`If-Range: "<etag>"`** → match against the resource ETag;
///     on match honor Range, otherwise serve full 200.
///   * **`If-Range: <HTTP-date>`** → match against the resource's
///     `Last-Modified` (if any) with second-level resolution; same
///     on/off semantics.
///
/// `last_modified` is `None` when the caller is on a path that has
/// no stored timestamp (the stream-range path for uncached large
/// files). In that case the date form is treated as "no match" —
/// safe default, the client just won't get a 206 from a date-form
/// `If-Range` for uncached streams. They WILL still get a 206 from
/// an ETag-form `If-Range` because CIDs are immutable.
fn match_if_range(
    headers: &axum::http::HeaderMap,
    etag: &str,
    last_modified: Option<std::time::SystemTime>,
) -> bool {
    let value = match headers.get(header::IF_RANGE).and_then(|v| v.to_str().ok()) {
        Some(v) if !v.is_empty() => v,
        _ => return true, // No If-Range → Range honored unconditionally.
    };
    // ETag form: literal comparison against our ETag. RFC 7233
    // §3.2 requires *strong* comparison for If-Range; our ETag is
    // always strong (no `W/` prefix — see `etag` construction in
    // `get_media`), so bitwise equality IS the strong form. A
    // client that sends `If-Range: W/"<cid>"` (e.g. a CDN that
    // rewrites strong to weak) will correctly fail to match here
    // and fall back to a full 200 — RFC-compliant.
    if value == etag {
        return true;
    }
    // HTTP-date form: parse and compare against last_modified at
    // second resolution. RFC 7233 requires an *exact* validator
    // match (no "newer-than" semantics here).
    if let Some(lm) = last_modified {
        if let Ok(parsed) = httpdate::parse_http_date(value) {
            let lm_secs = lm.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs());
            let in_secs = parsed.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs());
            return lm_secs.is_some() && lm_secs == in_secs;
        }
    }
    false
}

/// Determine the effective `Range` header value after applying any
/// `If-Range` precondition. Returns `Some(range)` when the Range
/// should be honored, `None` when it should be ignored (either
/// because no Range was sent, or because If-Range invalidated it).
fn determine_range(
    headers: &axum::http::HeaderMap,
    etag: &str,
    last_modified: Option<std::time::SystemTime>,
) -> Option<String> {
    if !match_if_range(headers, etag, last_modified) {
        return None;
    }
    headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_string())
}

/// Stream-range path: large uncached file + Range request. Fetches
/// only the requested bytes from IPFS + a 16-byte prefix for
/// content-type sniffing. Never buffers the full blob.
async fn serve_range_streamed(
    is_head: bool,
    ipfs: &crate::ipfs::client::IpfsClient,
    cid: &str,
    range_str: &str,
    total: u64,
    etag: String,
    cache_control: &'static str,
) -> axum::response::Response {
    let (start, end) = match parse_byte_range(range_str, total) {
        Some(r) => r,
        None => return build_416(total),
    };
    let length = end - start + 1;

    // Fetch just the requested range from IPFS.
    let slice = match ipfs.get_range(cid, start, length).await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(cid = %cid, error = %e, "IPFS range fetch failed");
            return (StatusCode::BAD_GATEWAY, "range fetch failed").into_response();
        }
    };

    // Defense against a malicious / misbehaving Kubo that reports an
    // inflated size but truncates the actual response. Without this
    // check we'd emit `Content-Range: bytes start-end/total` where
    // `end - start + 1` doesn't equal the body length we're sending.
    // Audit critical C-1 (security).
    if slice.len() as u64 != length {
        tracing::warn!(
            cid = %cid,
            expected = length,
            actual = slice.len(),
            "IPFS range returned wrong length"
        );
        return (StatusCode::BAD_GATEWAY, "range length mismatch").into_response();
    }

    // For content-type sniffing we need bytes from the start of the
    // file, not the requested range. If we're already serving the
    // start, reuse those bytes; otherwise do a 16-byte prefix fetch.
    // Surface a sniff-fetch failure as 502 rather than silently
    // flipping the disposition to `attachment` (audit warning W-2).
    let content_type = if start == 0 {
        detect_content_type(&slice)
    } else {
        match ipfs.get_range(cid, 0, 16).await {
            Ok(head) => detect_content_type(&head),
            Err(e) => {
                tracing::warn!(cid = %cid, error = %e, "sniff prefix fetch failed");
                return (StatusCode::BAD_GATEWAY, "sniff fetch failed").into_response();
            }
        }
    };
    let disposition = media_content_disposition(&content_type, cid);
    let content_length = slice.len() as u64;
    let headers = [
        (header::CONTENT_TYPE, content_type),
        (header::ACCEPT_RANGES, "bytes".to_string()),
        // No `Vary: Range` — it defeats immutable caching (see the 200 path).
        (header::ETAG, etag),
        (header::CACHE_CONTROL, cache_control.to_string()),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
        (header::CONTENT_DISPOSITION, disposition),
        (
            header::CONTENT_RANGE,
            format!("bytes {}-{}/{}", start, end, total),
        ),
        (header::CONTENT_LENGTH, content_length.to_string()),
    ];
    if is_head {
        (StatusCode::PARTIAL_CONTENT, headers).into_response()
    } else {
        (StatusCode::PARTIAL_CONTENT, headers, slice).into_response()
    }
}

// --- Device Registration Endpoints ---

/// Maximum allowed clock skew for device claim timestamps (5 minutes).
const MAX_CLAIM_AGE_MS: u64 = 300_000;

/// Maximum devices per wallet (prevents abuse).
const MAX_DEVICES_PER_WALLET: usize = 10;

/// Request body for device registration.
#[derive(Debug, Deserialize)]
pub struct RegisterDeviceRequest {
    /// Hex-encoded device Ed25519 public key (64 hex chars = 32 bytes).
    pub device_pubkey_hex: String,
    /// Wallet address that authorized this device (klv1...).
    pub wallet_address: String,
    /// Wallet signature over the claim string (hex-encoded, 128 hex chars = 64 bytes).
    pub wallet_signature: String,
    /// Unix timestamp (ms) from the claim string.
    pub timestamp: u64,
    /// **Required unless the device itself signs the request** (l2-node
    /// 0.161.0; introduced in 0.49.0, P-0 dual-signed delegation):
    /// hex-encoded Ed25519 signature by the DEVICE key over the SAME
    /// canonical claim string the wallet signed
    /// (`ogmara-device-claim:{network}:{device_pubkey_hex}:{wallet_address}:{timestamp}`,
    /// Klever message format). This is the device's **proof-of-possession**.
    ///
    /// When BOTH the wallet signature (`wallet_signature`) and this device
    /// signature are present and valid, the node constructs a dual-signed
    /// `DeviceDelegation` envelope and gossips it to peers, so every node
    /// learns the device→wallet mapping for **free** (no on-chain TX). Peers
    /// re-verify both signatures (see `router::verify_delegation_claim_with`),
    /// so a relaying node is never trusted: impersonating a wallet needs the
    /// wallet key, hijacking a device needs the device key.
    ///
    /// Without this field a registration sent by the device is **local-only**
    /// (back-compat with pre-0.49 clients) — peers learn the mapping later via
    /// identity-sync backfill (P-1) or never.
    #[serde(default)]
    pub device_signature: Option<String>,
}

/// `true` when `POST /api/v1/devices/register` must refuse a claim of
/// `device` by `wallet` at `ts` (l2-node 0.153.0, round-3 audit B1): the
/// device's revocation tombstone applying to that wallet — global, or
/// scoped to the wallet (a revocation processed before the device was
/// mapped) — is at or after `ts`. A newer claim is a legitimate
/// re-registration.
pub(crate) fn device_registration_revoked(
    storage: &crate::storage::rocks::Storage,
    device: &str,
    wallet: &str,
    ts: u64,
) -> anyhow::Result<bool> {
    Ok(storage.get_device_revoked_at_for(device, wallet)?.is_some_and(|r| ts <= r))
}

/// `true` when `signature_hex` is the device key's signature over `claim`.
fn device_signed_claim(device: &ed25519_dalek::VerifyingKey, claim: &str, signature_hex: Option<&str>) -> bool {
    signature_hex
        .and_then(|h| hex::decode(h).ok())
        .and_then(|b| ed25519_dalek::Signature::from_slice(&b).ok())
        .is_some_and(|sig| crate::crypto::signing::verify_klever_message(device, claim.as_bytes(), &sig).is_ok())
}

/// POST /api/v1/devices/register — register a device key under a wallet.
///
/// The device must sign the request itself, or co-sign the claim
/// (`device_signature`). Verifies the wallet-signed claim:
///   claim = "ogmara-device-claim:{network}:{device_pubkey_hex}:{wallet_address}:{timestamp}"
///   signed by wallet key using Klever message signing format.
pub async fn register_device(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
    Json(body): Json<RegisterDeviceRequest>,
) -> impl IntoResponse {
    // Normalize hex to lowercase for canonical storage
    let device_pubkey_hex = body.device_pubkey_hex.to_ascii_lowercase();

    // Validate device pubkey hex format (must be 64 hex chars = 32 bytes)
    if device_pubkey_hex.len() != 64 {
        return (StatusCode::BAD_REQUEST, "device_pubkey_hex must be 64 hex characters").into_response();
    }
    let device_pubkey_bytes = match hex::decode(&device_pubkey_hex) {
        Ok(b) if b.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&b);
            arr
        }
        _ => return (StatusCode::BAD_REQUEST, "invalid device_pubkey_hex").into_response(),
    };

    // Derive the device's ogd1... address from the public key
    let device_verifying_key = match ed25519_dalek::VerifyingKey::from_bytes(&device_pubkey_bytes) {
        Ok(k) => k,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid Ed25519 public key").into_response(),
    };
    let device_address = match crate::crypto::device_pubkey_to_address(&device_verifying_key) {
        Ok(a) => a,
        Err(_) => return (StatusCode::BAD_REQUEST, "failed to derive device address").into_response(),
    };

    // Validate wallet address format — must be a klv1 wallet address, not a device address
    if !body.wallet_address.starts_with("klv1") {
        return (StatusCode::BAD_REQUEST, "wallet_address must be a klv1 wallet address").into_response();
    }
    if crate::crypto::address_to_verifying_key(&body.wallet_address).is_err() {
        return (StatusCode::BAD_REQUEST, "invalid wallet_address").into_response();
    }

    // Caller must be either the device being registered or the owning wallet.
    // This prevents relaying intercepted signed claims.
    if auth_user.signing_address != device_address && auth_user.address != body.wallet_address {
        return (StatusCode::FORBIDDEN, "caller must be the device or owning wallet").into_response();
    }

    // Check timestamp freshness
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let age = now_ms.abs_diff(body.timestamp);
    if age > MAX_CLAIM_AGE_MS {
        return (StatusCode::BAD_REQUEST, "claim timestamp expired or too far in future").into_response();
    }

    // Build the claim string for signature verification.
    // Uses the original (non-normalized) hex from the request, since the signer
    // signed this exact string.
    // Canonical claim uses the LOWERCASE device pubkey (matches the SDK's
    // buildDeviceClaim and the gossip-side verify in
    // router::verify_delegation_claim_with). Using the lowercased local var
    // here keeps local-verify, gossip-build, and gossip-verify byte-identical,
    // so a non-lowercase client fails consistently (closed) instead of
    // registering locally but silently failing to propagate.
    let claim_string = format!(
        "ogmara-device-claim:{}:{}:{}:{}",
        state.klever_network, device_pubkey_hex, body.wallet_address, body.timestamp
    );

    let sig_bytes = match hex::decode(&body.wallet_signature) {
        Ok(b) if b.len() == 64 => b,
        _ => return (StatusCode::BAD_REQUEST, "invalid wallet_signature hex").into_response(),
    };
    let signature = match ed25519_dalek::Signature::from_slice(&sig_bytes) {
        Ok(s) => s,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid signature bytes").into_response(),
    };

    // Try wallet signature first (desktop Klever Extension flow)
    let wallet_verifying_key = match crate::crypto::address_to_verifying_key(&body.wallet_address) {
        Ok(k) => k,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid wallet_address").into_response(),
    };

    let wallet_sig_valid = crate::crypto::signing::verify_klever_message(
        &wallet_verifying_key,
        claim_string.as_bytes(),
        &signature,
    ).is_ok();

    if !wallet_sig_valid {
        // A device-signed claim is NOT accepted (removed in 0.142.0): the
        // device key is exactly what is being authorised, so its own
        // signature proves nothing about the wallet. Accepting it let any
        // fresh device key map itself to ANY wallet and then be resolved
        // as that wallet on every authenticated request.
        tracing::warn!(
            device = %device_address,
            wallet = %body.wallet_address,
            "Device registration failed: wallet signature invalid"
        );
        return (StatusCode::UNAUTHORIZED, "wallet signature verification failed").into_response();
    }

    // The device must agree too (l2-node 0.161.0). A request signed by the
    // device key itself shows that; anyone else (the wallet, or another of its
    // devices) must supply the device's signature over the same claim.
    // Otherwise a wallet could claim a stranger's device key that is not
    // linked yet: its messages and memberships would count as the wallet's,
    // and its owner could no longer link it.
    if auth_user.signing_address != device_address
        && !device_signed_claim(&device_verifying_key, &claim_string, body.device_signature.as_deref())
    {
        tracing::warn!(
            device = %device_address,
            wallet = %body.wallet_address,
            "Device registration failed: no valid device signature"
        );
        return (StatusCode::UNAUTHORIZED, "device_signature required: the device must sign the claim too")
            .into_response();
    }

    // Check device limit per wallet.
    // A storage error is logged and does not block the registration. Entries in
    // another format or damaged ones are no error (l2-node 0.162.1).
    match state.identity.list_devices(&body.wallet_address) {
        Ok(existing) => {
            let is_update = existing.iter().any(|c| c.device_address == device_address);
            if !is_update && existing.len() >= MAX_DEVICES_PER_WALLET {
                return (
                    StatusCode::CONFLICT,
                    "maximum devices per wallet reached",
                ).into_response();
            }
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                wallet = %body.wallet_address,
                "Failed to list devices, proceeding with registration"
            );
            // Continue — the new device claim will be written regardless
        }
    }

    // Store the claim (with normalized lowercase hex for consistency)
    let claim = crate::storage::rocks::DeviceClaim {
        device_address: device_address.clone(),
        wallet_address: body.wallet_address.clone(),
        device_pubkey_hex: device_pubkey_hex.clone(),
        wallet_signature: body.wallet_signature.clone(),
        registered_at: body.timestamp,
    };

    // l2-node 0.153.0 (round-3 audit B1): never re-map a device whose
    // revocation tombstone — global, or scoped to THIS wallet (a revocation
    // processed before the device was mapped) — is at or after the claim.
    // A newer claim is a legitimate re-registration.
    match device_registration_revoked(&state.storage, &device_address, &body.wallet_address, body.timestamp) {
        Ok(true) => {
            return (StatusCode::CONFLICT, "device revoked at or after this registration timestamp").into_response();
        }
        Ok(false) => {}
        Err(e) => {
            tracing::warn!(error = %e, "Device registration: revocation lookup failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "storage error").into_response();
        }
    }

    // If this device key is already linked to a DIFFERENT wallet, refuse with
    // 409 Conflict (not an opaque 500) so the client knows to mint a FRESH
    // device key for the new wallet. Device keys are ephemeral and per-wallet:
    // reassigning one across wallets is intentionally refused (cross-wallet
    // hijack defense + it would re-attribute the old wallet's history). The
    // correct resolution is a new device key, not reusing this one.
    if let Ok(Some(existing_wallet)) = state.storage.resolve_wallet(&device_address) {
        if existing_wallet != body.wallet_address {
            return (
                StatusCode::CONFLICT,
                "device already linked to another wallet; register a fresh device key",
            )
                .into_response();
        }
    }

    match state.identity.register_device(&claim) {
        Ok(()) => {
            // Migrate read state from device address to wallet address.
            // If the user was using a device key before registering, their
            // channel/DM read cursors are stored under the device address.
            if device_address != body.wallet_address {
                let device_prefix = device_address.as_bytes();
                // Channel read state
                if let Ok(entries) = state.storage.prefix_iter_cf(cf::CHANNEL_READ_STATE, device_prefix, 500) {
                    for (old_key, value) in &entries {
                        // Extract channel_id from old key: (device_addr, 0xFF, channel_id:8)
                        let sep_pos = device_address.len();
                        if old_key.len() >= sep_pos + 1 + 8 && old_key[sep_pos] == 0xFF {
                            let channel_id_bytes: [u8; 8] = old_key[sep_pos + 1..sep_pos + 9].try_into().unwrap_or([0u8; 8]);
                            let channel_id = u64::from_be_bytes(channel_id_bytes);
                            let new_key = crate::storage::schema::encode_channel_read_key(&body.wallet_address, channel_id);
                            // Only migrate if wallet doesn't already have a cursor for this channel
                            if let Ok(None) = state.storage.get_cf(cf::CHANNEL_READ_STATE, &new_key) {
                                let _ = state.storage.put_cf(cf::CHANNEL_READ_STATE, &new_key, value);
                            }
                        }
                    }
                }
                // DM read state
                if let Ok(entries) = state.storage.prefix_iter_cf(cf::DM_READ_STATE, device_prefix, 500) {
                    for (old_key, value) in &entries {
                        let sep_pos = device_address.len();
                        if old_key.len() >= sep_pos + 1 + 32 && old_key[sep_pos] == 0xFF {
                            let mut conv_id = [0u8; 32];
                            conv_id.copy_from_slice(&old_key[sep_pos + 1..sep_pos + 33]);
                            let new_key = crate::storage::schema::encode_dm_read_key(&body.wallet_address, &conv_id);
                            if let Ok(None) = state.storage.get_cf(cf::DM_READ_STATE, &new_key) {
                                let _ = state.storage.put_cf(cf::DM_READ_STATE, &new_key, value);
                            }
                        }
                    }
                }
            }

            // B2 propagation (spec 1 §device-delegation, l2-node
            // 0.46.8+): if the client supplied a wallet-signed
            // DeviceDelegation envelope, route it through the message
            // router and publish on the network gossip topic so peer
            // nodes update their device→wallet maps. The router-side
            // apply arm is what makes the propagated envelope durable
            // on receivers (`messages/router.rs::update_indexes`).
            //
            // Failures here DO NOT fail the request — local registration
            // already succeeded, and a malformed envelope from a buggy
            // client should not undo that. We log loudly so operator
            // metrics surface the drift.
            // P-0 (0.49.0): free, dual-signed delegation gossip. Propagate
            // ONLY when the wallet authorized the claim (verified above) AND a
            // device_signature is supplied. The device proof-of-possession is
            // verified by the router during gossip-build below
            // (verify_delegation_claim_with), which is the authoritative gate
            // — an invalid device_signature yields propagated=false, never a
            // bad envelope. The node constructs the dual-signed envelope from
            // the two claim signatures it holds; peers re-verify both, so no
            // relaying node is trusted and no on-chain TX is needed.
            let mut propagated = false;
            if wallet_sig_valid {
                if let Some(device_sig_hex) = body.device_signature.as_deref() {
                    propagated = build_and_gossip_dual_delegation(
                        &state,
                        &device_pubkey_hex,
                        &body.wallet_address,
                        body.timestamp,
                        &body.wallet_signature,
                        device_sig_hex,
                    )
                    .await;
                }
            }

            tracing::info!(
                device = %device_address,
                wallet = %body.wallet_address,
                registered_by = %auth_user.signing_address,
                propagated,
                "Device registered"
            );
            Json(serde_json::json!({
                "ok": true,
                "device_address": device_address,
                "wallet_address": body.wallet_address,
                "propagated": propagated,
            }))
            .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "Failed to register device");
            (StatusCode::INTERNAL_SERVER_ERROR, "registration failed").into_response()
        }
    }
}

/// Construct a **dual-signed** `DeviceDelegation` envelope from the two claim
/// signatures collected at registration, route it through the standard router
/// pipeline (which re-verifies both signatures), and publish it on the
/// network-coordination gossip topic. Returns `true` iff the router accepted
/// the envelope AND a gossip publish was queued (P-0, l2-node 0.49.0+).
///
/// The propagated artifact is the wallet-signed claim plus the device's
/// proof-of-possession over the SAME claim — so any receiving node verifies
/// the binding itself (see `router::verify_delegation_claim_with`) and never
/// trusts this node. This is the FREE, permissionless delegation path: no
/// on-chain transaction, just two signatures the clients already produce.
///
/// Local registration is intentionally NOT undone on any failure here —
/// operators see `propagated = false` on the response plus a structured log.
/// `device_pubkey_hex` MUST already be lowercase (canonical claim form).
async fn build_and_gossip_dual_delegation(
    state: &Arc<AppState>,
    device_pubkey_hex: &str,
    wallet_address: &str,
    timestamp: u64,
    wallet_signature_hex: &str,
    device_signature_hex: &str,
) -> bool {
    use crate::messages::envelope::Envelope;
    use crate::messages::router::RouteResult;
    use crate::messages::types::{DelegationPermissions, DeviceDelegationPayload, MessageType};

    // Decode the wallet's claim signature → becomes the envelope signature.
    let wallet_sig = match hex::decode(wallet_signature_hex) {
        Ok(b) if b.len() == 64 => b,
        _ => {
            tracing::info!(wallet = %wallet_address,
                "wallet_signature is not 64-byte hex; skipping delegation gossip");
            return false;
        }
    };

    // The device proof-of-possession travels in the payload; the router
    // re-verifies it against `device_pub_key` over the canonical claim.
    let payload = DeviceDelegationPayload {
        device_pub_key: device_pubkey_hex.to_string(),
        permissions: DelegationPermissions {
            can_send_messages: true,
            can_create_channels: true,
            can_update_profile: true,
        },
        expires_at: None,
        device_signature: device_signature_hex.to_string(),
    };
    let payload_bytes = match rmp_serde::to_vec_named(&payload) {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(error = %e, wallet = %wallet_address,
                "Failed to serialize DeviceDelegation payload; skipping gossip");
            return false;
        }
    };

    // msg_id = Keccak-256(network_id + wallet_pubkey + payload + timestamp) —
    // matches `verify_msg_id` on every receiver (network-bound, audit C1).
    let wallet_pubkey = match crate::crypto::address_to_pubkey_bytes(wallet_address) {
        Ok(p) => p,
        Err(_) => return false,
    };
    let msg_id = crate::crypto::compute_msg_id(
        &state.klever_network,
        &wallet_pubkey,
        &payload_bytes,
        timestamp,
    );

    let envelope = Envelope {
        version: crate::messages::envelope::PROTOCOL_VERSION,
        msg_type: MessageType::DeviceDelegation,
        msg_id,
        author: wallet_address.to_string(),
        timestamp,
        // Delegations are ordered by claim timestamp (registered_at), not by
        // the Lamport clock, so 0 is correct and avoids minting clock values
        // for a wallet-authored envelope the node merely relays.
        lamport_ts: 0,
        payload: payload_bytes,
        signature: wallet_sig,
        relay_path: Vec::new(),
        sig_alg: None,
        signer_pk: None,
    };
    let envelope_bytes = match envelope.to_bytes() {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(error = %e, wallet = %wallet_address,
                "Failed to serialize DeviceDelegation envelope; skipping gossip");
            return false;
        }
    };

    // Route through the full pipeline (re-verifies BOTH signatures via
    // verify_delegation_claim_with, stores, applies). On Accepted/Duplicate
    // the mapping is durable network-wide; publish to gossip.
    match state.router.process_message(&envelope_bytes) {
        RouteResult::Accepted { raw_bytes, .. } => {
            let topic = crate::network::gossip::topic_network(&state.klever_network);
            if let Err(e) = state.gossip_tx.send(crate::network::GossipPublish {
                topic,
                data: raw_bytes,
                respond_to: None,
            }) {
                tracing::warn!(error = %e, wallet = %wallet_address,
                    "Failed to enqueue DeviceDelegation envelope for gossip publish");
                return false;
            }
            true
        }
        RouteResult::Duplicate => {
            tracing::debug!(wallet = %wallet_address,
                "DeviceDelegation already known; treating as propagated");
            true
        }
        RouteResult::Rejected(reason) | RouteResult::Invalid(reason) => {
            tracing::warn!(reason = %reason, wallet = %wallet_address,
                "Router rejected constructed DeviceDelegation; not propagating");
            false
        }
        RouteResult::KeyConflict(_) => false,
        RouteResult::PowRequired { .. } => {
            tracing::warn!(wallet = %wallet_address,
                "DeviceDelegation unexpectedly required PoW; not propagating");
            false
        }
    }
}

/// DELETE /api/v1/devices/{device_address} — revoke a device registration.
///
/// Only the owning wallet can revoke a device. The authenticated user's
/// resolved wallet address must match the device's registered wallet.
///
/// By design, any device registered to the wallet can revoke sibling devices
/// (since auth resolves device → wallet). This enables device management from
/// any active device without requiring the wallet key directly.
///
/// **LOCAL-ONLY — does not propagate (audit final pre-mainnet C3).** This
/// endpoint authorizes purely via host-bound REST auth headers; it never
/// builds or verifies a wallet-signed `DeviceRevocation` envelope, so the
/// node cannot gossip it (there is no signature another node could verify).
/// A revocation made through THIS endpoint stays valid only on this node
/// until every other node independently learns about it via a slower path
/// (on-chain `revokeDevice` chain-scan, or a once-per-process identity_sync
/// pull) — a revoked/stolen device keeps working network-wide in the
/// meantime. Prefer submitting a signed `DeviceRevocation` (0x32) envelope
/// via `POST /api/v1/messages` instead (now gossips network-wide, see
/// `gossip_topic_for_envelope`) — sdk-js's `OgmaraClient.revokeDevice()`
/// does this. Kept for backward compatibility / direct API callers.
pub async fn revoke_device(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
    Path(device_address): Path<String>,
) -> impl IntoResponse {
    // Validate device address format
    if crate::crypto::address_to_verifying_key(&device_address).is_err() {
        return (StatusCode::BAD_REQUEST, "invalid device address").into_response();
    }

    // The authenticated wallet must own this device. Tombstone with the
    // current time (P-2) so a later stale delegation can't resurrect it.
    let revoked_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    match state.identity.revoke_device(&device_address, &auth_user.address, revoked_at) {
        Ok(true) => {
            tracing::info!(
                device = %device_address,
                wallet = %auth_user.address,
                "Device revoked"
            );
            Json(serde_json::json!({ "ok": true, "device_address": device_address })).into_response()
        }
        Ok(false) => {
            (StatusCode::NOT_FOUND, "device not registered to this wallet").into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "Failed to revoke device");
            (StatusCode::INTERNAL_SERVER_ERROR, "revocation failed").into_response()
        }
    }
}

/// GET /api/v1/devices — list devices registered to the authenticated wallet.
pub async fn list_devices(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
) -> impl IntoResponse {
    match state.identity.list_devices(&auth_user.address) {
        Ok(devices) => {
            let device_list: Vec<serde_json::Value> = devices
                .iter()
                .map(|d| {
                    serde_json::json!({
                        "device_address": d.device_address,
                        "device_pubkey_hex": d.device_pubkey_hex,
                        "registered_at": d.registered_at,
                    })
                })
                .collect();
            Json(serde_json::json!({
                "wallet_address": auth_user.address,
                "devices": device_list,
                "total": device_list.len(),
            }))
            .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "Failed to list devices");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
        }
    }
}

// --- Channel Read State ---

/// POST /api/v1/channels/{channel_id}/read — mark a channel as read.
///
/// Stores the current wall-clock timestamp as the read cursor.
/// The unread counter compares message lamport_ts (which mirrors wall clock)
/// against this cursor.
pub async fn mark_channel_read(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
    Path(channel_id): Path<u64>,
) -> impl IntoResponse {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let key = crate::storage::schema::encode_channel_read_key(&auth_user.address, channel_id);
    match state.storage.put_cf(cf::CHANNEL_READ_STATE, &key, &now_ms.to_be_bytes()) {
        Ok(()) => Json(OkResponse { ok: true }).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "Failed to mark channel read");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
        }
    }
}

/// Named fields deliberately, not two positional `bool`s — the audit that
/// reviewed this fix flagged that a same-typed positional pair compiles,
/// passes clippy, and passes both unit tests below even with the two
/// arguments transposed, silently inverting the decision. This shape makes
/// that call-site swap impossible to write.
struct UnreadDecisionInput {
    via_button: bool,
    viewer_is_mentioned: bool,
}

/// Whether an unread message should increment the GENERIC per-channel unread
/// count (`06-frontend.md` §6.1.3): a button press (`via_button: true`) must
/// not, for anyone except the wallet it actually addresses — that viewer
/// still needs the badge to know a command is waiting for their bot. Every
/// ordinary (non-press) message counts unconditionally, unchanged from
/// before this field existed.
fn counts_toward_generic_unread(input: UnreadDecisionInput) -> bool {
    !input.via_button || input.viewer_is_mentioned
}

/// GET /api/v1/channels/unread — get unread message counts for all channels.
///
/// For each channel, compares the user's read cursor (last_read_ts) against
/// the latest messages in that channel. Also reports a per-channel count of
/// unread messages where the viewer was @-mentioned (capped at 99).
pub async fn get_unread_counts(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
) -> impl IntoResponse {
    // Get all channels
    let channels = match state.storage.prefix_iter_cf(cf::CHANNELS, &[], 100) {
        Ok(entries) => entries,
        Err(e) => {
            tracing::error!(error = %e, "Failed to list channels for unread");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response();
        }
    };

    let mut unread: serde_json::Map<String, serde_json::Value> = serde_json::Map::new();
    let mut mentions: serde_json::Map<String, serde_json::Value> = serde_json::Map::new();

    for (key, value) in &channels {
        // Channel keys are channel_id as u64 BE bytes
        if key.len() < 8 { continue; }
        let channel_id = u64::from_be_bytes(key[..8].try_into().unwrap_or([0u8; 8]));

        // Skip private channels the user isn't a member of. Fail CLOSED: if the
        // channel record won't parse, skip it entirely rather than counting its
        // unread (a corrupt private-channel record must not leak activity to a
        // non-member). Matches the WS broadcast privacy guard.
        match serde_json::from_slice::<serde_json::Value>(value) {
            Ok(meta) => {
                if !check_channel_access(&state, &meta, channel_id, Some(&auth_user.address)) {
                    continue;
                }
            }
            Err(_) => continue,
        }

        // Get the user's read cursor for this channel
        let read_key = crate::storage::schema::encode_channel_read_key(&auth_user.address, channel_id);
        let last_read_ts = match state.storage.get_cf(cf::CHANNEL_READ_STATE, &read_key) {
            Ok(Some(bytes)) if bytes.len() == 8 => {
                u64::from_be_bytes(bytes.try_into().unwrap_or([0u8; 8]))
            }
            _ => 0, // Never read — everything is unread
        };

        // Count messages newer than last_read_ts, excluding the user's own messages.
        // Within those, count how many @-mention the viewer (after device→wallet resolution).
        //
        // Hot-path optimization: the channel-message index key embeds the
        // wall-clock timestamp at bytes 8..16 (0.58.0). Decode that first and
        // skip the RocksDB point lookup + envelope decode + payload decode
        // entirely when the message is already-read. Also short-circuit once
        // both counters hit 99 — that's the
        // display cap, so any further decoding is wasted work.
        let prefix = channel_id.to_be_bytes();
        // Seek straight to the read cursor and scan FORWARD: unread messages are
        // those keyed with timestamp > last_read_ts, and the index is ordered by
        // timestamp (0.58.0). Scanning from the channel start would only see the
        // 100 OLDEST rows and report 0 unread on channels with >100 messages.
        // msg_id [0;32] sorts before any real (hashed) msg_id, so the seek lands
        // at-or-just-before the first message at exactly last_read_ts; the
        // `key_ts <= last_read_ts` skip below drops that boundary.
        let seek_key = crate::storage::schema::encode_channel_msg_key(
            channel_id,
            last_read_ts,
            &[0u8; 32],
        );
        if let Ok(msgs) =
            state
                .storage
                .prefix_iter_cf_after(cf::CHANNEL_MSGS, &seek_key, &prefix, 100)
        {
            let mut count = 0u64;
            let mut mention_count = 0u64;
            for (msg_key, _) in &msgs {
                if count >= 99 && mention_count >= 99 { break; }
                // Key: (channel_id:8, timestamp_ms:8, msg_id:32). As of 0.58.0
                // the middle field is the message's signed wall-clock timestamp
                // (legacy lamport_ts=0 rows re-keyed by the
                // CHANNEL_MSGS_TS_REINDEXED migration), so it's a valid read
                // cursor: skip already-read messages without fetching the
                // envelope. `env.timestamp` below is the authoritative recheck.
                if msg_key.len() < 48 { continue; }
                let key_ts = u64::from_be_bytes(msg_key[8..16].try_into().unwrap_or([0u8; 8]));
                if key_ts <= last_read_ts { continue; }
                let msg_id: [u8; 32] = msg_key[16..48].try_into().unwrap_or([0u8; 32]);
                let env_bytes = match state.storage.get_message(&msg_id) {
                    Ok(Some(b)) => b,
                    _ => continue,
                };
                let env = match rmp_serde::from_slice::<crate::messages::envelope::Envelope>(&env_bytes) {
                    Ok(e) => e,
                    Err(_) => continue,
                };
                // Authoritative recheck against the envelope's own timestamp
                // (the index key carries the same value, but this guards any
                // legacy row the re-key migration hasn't touched yet).
                if env.timestamp <= last_read_ts { continue; }
                let resolved = state.identity.resolve(&env.author)
                    .unwrap_or_else(|_| env.author.clone());
                if resolved == auth_user.address { continue; }
                // Message buttons (protocol §3.3, l2-node 0.131+): a press is an
                // ordinary ChatMessage the sender's own client hides from ITS
                // feed via `via_button`, but every other member's unread count
                // would otherwise still increment on it — which is exactly the
                // generic-badge noise `06-frontend.md` §6.1.3 says a compliant
                // client must not show. The node can't hide the message itself
                // (that's not the flag's job — see protocol §3.3, no server-side
                // authority), but it CAN stop counting it toward the generic
                // unread badge for anyone except the addressed recipient, so the
                // decode now always runs (not gated on `mention_count < 99`) —
                // a press must still count for the one channel member it's
                // actually meant for even after that cap.
                if let Ok(payload) = rmp_serde::from_slice::<crate::messages::types::ChatMessagePayload>(&env.payload) {
                    let mentioned = payload.mentions.iter().any(|m| {
                        let resolved_m = state.identity.resolve(m)
                            .unwrap_or_else(|_| m.clone());
                        resolved_m == auth_user.address
                    });
                    if mentioned && mention_count < 99 {
                        mention_count += 1;
                    }
                    if !counts_toward_generic_unread(UnreadDecisionInput {
                        via_button: payload.via_button,
                        viewer_is_mentioned: mentioned,
                    }) {
                        continue;
                    }
                }
                // Undecodable payload: fail open on the generic count (matches
                // pre-existing behavior for any other undecodable message) — the
                // via_button-aware skip above only applies when decode succeeds.
                count += 1;
            }
            if count > 0 {
                unread.insert(channel_id.to_string(), serde_json::json!(count.min(99)));
            }
            if mention_count > 0 {
                mentions.insert(channel_id.to_string(), serde_json::json!(mention_count.min(99)));
            }
        }
    }

    Json(serde_json::json!({ "unread": unread, "mentions": mentions })).into_response()
}

#[cfg(test)]
mod unread_button_press_tests {
    use super::*;

    fn input(via_button: bool, viewer_is_mentioned: bool) -> UnreadDecisionInput {
        UnreadDecisionInput { via_button, viewer_is_mentioned }
    }

    #[test]
    fn ordinary_message_always_counts() {
        assert!(counts_toward_generic_unread(input(false, false)));
        assert!(counts_toward_generic_unread(input(false, true)));
    }

    #[test]
    fn button_press_counts_only_for_the_addressed_wallet() {
        assert!(
            !counts_toward_generic_unread(input(true, false)),
            "a press must NOT bump the generic badge for an uninvolved member"
        );
        assert!(
            counts_toward_generic_unread(input(true, true)),
            "a press MUST still bump the badge for the wallet it mentions \
             (the bot) — it needs to know a command is waiting"
        );
    }
}

/// GET /api/v1/settings — retrieve synced settings (authenticated)
pub async fn get_settings(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
) -> impl IntoResponse {
    match state.storage.get_settings(&auth_user.address) {
        Ok(Some(data)) => {
            // Data is stored as JSON string by the SettingsSync handler
            match serde_json::from_slice::<serde_json::Value>(&data) {
                Ok(json) => Json(json).into_response(),
                Err(_) => {
                    // Legacy format (raw bytes) — return hex-encoded for backwards compat
                    Json(serde_json::json!({
                        "encrypted_settings": data,
                        "nonce": [],
                        "key_epoch": 0,
                    })).into_response()
                }
            }
        }
        Ok(None) => (StatusCode::NOT_FOUND, "no settings found").into_response(),
        Err(e) => {
            tracing::error!(error = %e, "Failed to get settings");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
        }
    }
}

/// GET /api/v1/key-vault — retrieve the caller's encrypted E2E key-recovery vault
/// (authenticated, host-bound). The blob is opaque to the node; only the owner can
/// decrypt it with their wallet-derived backup key. (E2E P3 / protocol §2.5)
pub async fn get_key_vault(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
) -> impl IntoResponse {
    match state.storage.get_key_vault(&auth_user.address) {
        Ok(Some(data)) => match serde_json::from_slice::<serde_json::Value>(&data) {
            Ok(json) => Json(json).into_response(),
            Err(e) => {
                tracing::error!(error = %e, "Stored key vault is not valid JSON");
                (StatusCode::INTERNAL_SERVER_ERROR, "corrupt vault").into_response()
            }
        },
        Ok(None) => (StatusCode::NOT_FOUND, "no key vault found").into_response(),
        Err(e) => {
            tracing::error!(error = %e, "Failed to get key vault");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
        }
    }
}

/// GET /api/v1/key-vault-v2 — the caller's key vault v2 (l2-node 0.156.0,
/// protocol §2.5.1; authenticated, host-bound, own wallet only). Same rules as
/// [`get_key_vault`]; publishing flows through 0x3A message ingestion.
///
/// The 404 body is JSON `{"error":"not_found","dm_sync_head":…}`: whether
/// THIS process finished a dm-sync revision-2 head for the wallet
/// (`complete`), started or finished one without it (`incomplete`), or ran
/// none (`unknown`). Advisory only: clients never decide a mint on it
/// (protocol §2.5.1, decision D34); nothing about it is stored.
pub async fn get_key_vault_v2(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
) -> impl IntoResponse {
    match state.storage.get_key_vault_v2(&auth_user.address) {
        Ok(Some(data)) => match serde_json::from_slice::<serde_json::Value>(&data) {
            Ok(json) => Json(json).into_response(),
            Err(e) => {
                tracing::error!(error = %e, "Stored key vault v2 is not valid JSON");
                (StatusCode::INTERNAL_SERVER_ERROR, "corrupt vault").into_response()
            }
        },
        Ok(None) => {
            let head = state
                .storage
                .dm_sync_head(&auth_user.address)
                .map_or("unknown", crate::storage::rocks::DmSyncHeadState::as_str);
            (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "not_found", "dm_sync_head": head })),
            )
                .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "Failed to get key vault v2");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
        }
    }
}

/// GET /api/v1/account/export — download all user data as a text file (authenticated)
pub async fn export_account(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
) -> impl IntoResponse {
    let address = &auth_user.address;
    let now = {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let secs = ts.as_secs();
        let days_since_epoch = secs / 86400;
        let time_of_day = secs % 86400;
        let hours = time_of_day / 3600;
        let minutes = (time_of_day % 3600) / 60;
        let seconds = time_of_day % 60;
        let (year, month, day) = days_to_ymd(days_since_epoch as i64);
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            year, month, day, hours, minutes, seconds
        )
    };
    let date_short = &now[..10]; // YYYY-MM-DD

    let mut out = String::with_capacity(64 * 1024);
    out.push_str("=== OGMARA ACCOUNT EXPORT ===\n");
    out.push_str(&format!("Date: {}\n", now));
    out.push_str(&format!("Wallet: {}\n", address));

    // --- Profile ---
    out.push_str("\n=== PROFILE ===\n");
    match state.storage.get_cf(cf::USERS, address.as_bytes()) {
        Ok(Some(data)) => match serde_json::from_slice::<serde_json::Value>(&data) {
            Ok(profile) => {
                out.push_str(&serde_json::to_string_pretty(&profile).unwrap_or_default());
                out.push('\n');
            }
            Err(_) => out.push_str("[corrupt data]\n"),
        },
        Ok(None) => out.push_str("[no profile]\n"),
        Err(e) => out.push_str(&format!("[error: {}]\n", e)),
    }

    // --- News Posts ---
    let news_limit = 10_000;
    let mut news_prefix = Vec::with_capacity(address.len() + 1);
    news_prefix.extend_from_slice(address.as_bytes());
    news_prefix.push(0xFF);

    let news_entries = state
        .storage
        .prefix_iter_cf(cf::NEWS_BY_AUTHOR, &news_prefix, news_limit)
        .unwrap_or_default();
    out.push_str(&format!("\n=== NEWS POSTS ({}) ===\n", news_entries.len()));
    for (key, _) in &news_entries {
        // Key: (author, 0xFF, !timestamp:8, msg_id:32)
        if key.len() >= news_prefix.len() + 8 + 32 {
            let msg_id: [u8; 32] = match key[key.len() - 32..].try_into() {
                Ok(id) => id,
                Err(_) => continue,
            };
            if let Ok(Some(envelope_bytes)) = state.storage.get_message(&msg_id) {
                if let Ok(envelope) = rmp_serde::from_slice::<
                    crate::messages::envelope::Envelope,
                >(&envelope_bytes)
                {
                    let json = envelope_to_json(&envelope, &state.identity);
                    out.push_str(&serde_json::to_string(&json).unwrap_or_default());
                    out.push('\n');
                }
            }
        }
    }

    // --- Channel Memberships ---
    let channels = state
        .storage
        .prefix_iter_cf(cf::CHANNELS, &[], 10_000)
        .unwrap_or_default();
    let mut memberships = Vec::new();
    for (key, value) in &channels {
        if key.len() < 8 {
            continue;
        }
        let channel_id = u64::from_be_bytes(key[..8].try_into().unwrap_or([0u8; 8]));
        let member_key =
            crate::storage::schema::encode_channel_member_key(channel_id, address);
        if state
            .storage
            .exists_cf(cf::CHANNEL_MEMBERS, &member_key)
            .unwrap_or(false)
        {
            let slug = serde_json::from_slice::<serde_json::Value>(value)
                .ok()
                .and_then(|v| v.get("slug").and_then(|s| s.as_str()).map(String::from))
                .unwrap_or_default();

            let (role, joined_at) = state
                .storage
                .get_cf(cf::CHANNEL_MEMBERS, &member_key)
                .ok()
                .flatten()
                .and_then(|data| serde_json::from_slice::<serde_json::Value>(&data).ok())
                .map(|v| {
                    let role = v
                        .get("role")
                        .and_then(|r| r.as_str())
                        .unwrap_or("member")
                        .to_string();
                    let joined = v
                        .get("joined_at")
                        .and_then(|j| j.as_u64())
                        .unwrap_or(0);
                    (role, joined)
                })
                .unwrap_or_else(|| ("member".to_string(), 0));

            memberships.push(format!(
                "channel_id={}, slug={}, role={}, joined_at={}",
                channel_id, slug, role, joined_at
            ));
        }
    }
    out.push_str(&format!(
        "\n=== CHANNEL MEMBERSHIPS ({}) ===\n",
        memberships.len()
    ));
    for m in &memberships {
        out.push_str(m);
        out.push('\n');
    }

    // --- Bookmarks ---
    let bookmarks = state
        .storage
        .list_bookmarks(address, 10_000)
        .unwrap_or_default();
    out.push_str(&format!("\n=== BOOKMARKS ({}) ===\n", bookmarks.len()));
    for msg_id in &bookmarks {
        out.push_str(&hex::encode(msg_id));
        out.push('\n');
    }

    // --- DM Conversations ---
    let dm_prefix = address.as_bytes().to_vec();
    let dm_entries = state
        .storage
        .prefix_iter_cf(cf::DM_CONVERSATIONS, &dm_prefix, 2000)
        .unwrap_or_default();

    let addr_len = address.len();
    let mut seen_convos = std::collections::HashSet::new();
    let mut dm_lines = Vec::new();

    for (key, value) in &dm_entries {
        if key.len() < addr_len + 8 + 32 {
            continue;
        }
        let conversation_id: [u8; 32] =
            match key[addr_len + 8..addr_len + 40].try_into() {
                Ok(id) => id,
                Err(_) => continue,
            };
        if !seen_convos.insert(conversation_id) {
            continue;
        }

        let conv_id_hex = hex::encode(conversation_id);
        let peer = serde_json::from_slice::<serde_json::Value>(value)
            .ok()
            .and_then(|v| v.get("peer").and_then(|p| p.as_str()).map(String::from))
            .unwrap_or_else(|| "unknown".to_string());

        let msg_count = state
            .storage
            .prefix_iter_cf(cf::DM_MESSAGES, &conversation_id, 1000)
            .map(|entries| entries.len())
            .unwrap_or(0);

        dm_lines.push(format!(
            "conversation_id={}, peer={}, message_count={}",
            conv_id_hex, peer, msg_count
        ));
    }

    out.push_str(&format!(
        "\n=== DM CONVERSATIONS ({}) ===\n",
        dm_lines.len()
    ));
    for line in &dm_lines {
        out.push_str(line);
        out.push('\n');
    }
    out.push_str("Note: DM content is encrypted and exported as ciphertext.\n");

    // --- Following ---
    let following = state
        .storage
        .get_following(address, 10_000)
        .unwrap_or_default();
    out.push_str(&format!("\n=== FOLLOWING ({}) ===\n", following.len()));
    for addr in &following {
        out.push_str(addr);
        out.push('\n');
    }

    // --- Followers ---
    let followers = state
        .storage
        .get_followers(address, 10_000)
        .unwrap_or_default();
    out.push_str(&format!("\n=== FOLLOWERS ({}) ===\n", followers.len()));
    for addr in &followers {
        out.push_str(addr);
        out.push('\n');
    }

    // --- Settings (encrypted) ---
    out.push_str("\n=== SETTINGS (encrypted) ===\n");
    match state.storage.get_settings(address) {
        Ok(Some(blob)) => {
            out.push_str(&hex::encode(&blob));
            out.push('\n');
        }
        Ok(None) => out.push_str("[no settings]\n"),
        Err(e) => out.push_str(&format!("[error: {}]\n", e)),
    }

    out.push_str("\n=== END OF EXPORT ===\n");

    // Build address short form for filename (first 10 chars + last 4)
    let addr_short = if address.len() > 14 {
        format!(
            "{}..{}",
            &address[..10],
            &address[address.len() - 4..]
        )
    } else {
        address.clone()
    };

    let filename = format!("ogmara-export-{}-{}.txt", addr_short, date_short);

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{}\"", filename),
            ),
        ],
        out,
    )
        .into_response()
}

/// Convert days since Unix epoch to (year, month, day).
fn days_to_ymd(days: i64) -> (i64, i64, i64) {
    // Algorithm from http://howardhinnant.github.io/date_algorithms.html
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

/// Basic content type detection from file magic bytes.
fn detect_content_type(data: &[u8]) -> String {
    // Images
    if data.starts_with(b"\x89PNG") {
        "image/png".to_string()
    } else if data.starts_with(b"\xFF\xD8\xFF") {
        "image/jpeg".to_string()
    } else if data.starts_with(b"GIF8") {
        "image/gif".to_string()
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        "image/webp".to_string()
    }
    // Documents
    else if data.starts_with(b"%PDF") {
        "application/pdf".to_string()
    }
    // Video / audio containers — these are the critical adds for inline
    // playback. WebKit's `<video>` codec dispatch reads Content-Type
    // before it touches the bitstream; an `application/octet-stream`
    // response makes it bail with "format not supported" even when the
    // file is perfectly playable MP4.
    //
    // MP4 / MOV / 3GP / M4V — all `ftyp`-prefixed ISO Base Media files.
    // We return `video/mp4` uniformly: the spec-correct alternatives
    // (`audio/mp4` for M4A, `video/quicktime` for MOV) are mostly
    // distinguished by major_brand bytes 8-11, but browsers accept
    // `video/mp4` for all of them inside `<video>` and `<audio>`, and
    // splitting would just create more failure paths for callers that
    // hardcode the MIME type.
    else if data.len() >= 8 && &data[4..8] == b"ftyp" {
        "video/mp4".to_string()
    }
    // WebM (and MKV — same EBML signature). Browsers play WebM inline
    // in `<video>`; MKV is an out-of-scope edge case but the MIME is
    // still useful for download dispatch.
    else if data.starts_with(b"\x1A\x45\xDF\xA3") {
        "video/webm".to_string()
    }
    // Ogg container (Theora video, Vorbis/Opus audio). Returning
    // `video/ogg` works for both — `<audio>` accepts it as well.
    else if data.starts_with(b"OggS") {
        "video/ogg".to_string()
    }
    // AVI (RIFF AVI ).
    else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"AVI " {
        "video/x-msvideo".to_string()
    }
    // MP3 — either ID3v2-tagged or raw frames with MPEG audio sync
    // word (0xFFE0+). The latter check matches the first 11 bits of an
    // MPEG-1/2/2.5 frame header, which is the universal "this is mp3"
    // signal in untagged files.
    else if data.starts_with(b"ID3")
        || (data.len() >= 2 && data[0] == 0xFF && (data[1] & 0xE0) == 0xE0)
    {
        "audio/mpeg".to_string()
    }
    // WAV (RIFF WAVE).
    else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WAVE" {
        "audio/wav".to_string()
    }
    // FLAC.
    else if data.starts_with(b"fLaC") {
        "audio/flac".to_string()
    }
    // Fallback: opaque blob. Browsers will offer a download instead of
    // attempting to render.
    else {
        "application/octet-stream".to_string()
    }
}

/// Parse the value of a `Range:` request header into an inclusive
/// `(start, end)` byte tuple given the total resource size.
///
/// Supported forms:
///   - `bytes=START-END`  — explicit range
///   - `bytes=START-`     — open-ended ("from START to EOF")
///   - `bytes=-SUFFIX`    — suffix length ("last SUFFIX bytes")
///
/// Multi-range (`bytes=0-99,200-299`) and any malformed input return
/// `None`; the caller falls back to a full-body response.
///
/// Returns `Some((start, end))` only when the range is fully inside
/// the resource: `start <= end < total`. Out-of-range, zero-size, or
/// inverted ranges return `None` — caller can choose 416 vs 200.
fn parse_byte_range(value: &str, total: u64) -> Option<(u64, u64)> {
    let s = value.trim().strip_prefix("bytes=")?;
    if s.contains(',') {
        // Multi-range — we don't emit multipart/byteranges responses;
        // ignore and let caller decide on full body or 416.
        return None;
    }
    let (start_str, end_str) = s.split_once('-')?;
    if total == 0 {
        return None;
    }
    let (start, end) = if start_str.is_empty() {
        // Suffix-length form: `bytes=-N` means "last N bytes".
        let suffix: u64 = end_str.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let clamped = suffix.min(total);
        (total - clamped, total - 1)
    } else if end_str.is_empty() {
        // Open-ended form: `bytes=N-` means "from N to EOF".
        let start: u64 = start_str.parse().ok()?;
        (start, total - 1)
    } else {
        let start: u64 = start_str.parse().ok()?;
        let end: u64 = end_str.parse().ok()?;
        (start, end)
    };
    if start > end || end >= total {
        return None;
    }
    Some((start, end))
}

// ---------------------------------------------------------------------------
// User posts, notifications, and moderation endpoints
// ---------------------------------------------------------------------------

/// GET /api/v1/users/{address}/posts — list news posts by a specific author.
///
/// Public endpoint. Returns paginated posts in reverse-chronological order,
/// enriched with reaction counts, comment count, repost count, and
/// edit/deletion status — mirroring the `list_news` enrichment pattern. A
/// `Followers`-only post (audit W37) is only included for an authenticated
/// caller who follows `address` (or is `address` themselves).
pub async fn get_user_posts(
    Extension(state): Extension<Arc<AppState>>,
    auth_user: Option<Extension<AuthUser>>,
    Path(address): Path<String>,
    Query(params): Query<PaginationParams>,
) -> impl IntoResponse {
    // Validate klv1 address format
    if !address.starts_with("klv1") || address.len() < 44 {
        return (StatusCode::BAD_REQUEST, "invalid klv1 address").into_response();
    }

    let limit = params.limit.unwrap_or(20).min(100) as usize;
    let page = params.page.unwrap_or(1);
    let caller = auth_user.as_ref().map(|u| u.address.as_str());

    // Resolve to wallet address for consistent lookup
    let resolved = state.identity.resolve(&address).unwrap_or_else(|_| address.clone());

    // Prefix scan NEWS_BY_AUTHOR: key = author + 0xFF + !timestamp + msg_id
    let mut prefix = Vec::with_capacity(resolved.len() + 1);
    prefix.extend_from_slice(resolved.as_bytes());
    prefix.push(0xFF);

    // Skip entries for pagination (page-based offset)
    let skip = ((page.saturating_sub(1)) as usize) * limit;

    // `total` must reflect every visible post the author has, not just the
    // requested page. Deletion is a marker in a separate CF (DELETION_MARKERS)
    // rather than a removal from MESSAGES or NEWS_BY_AUTHOR — per spec, a
    // deleted post still counts and still appears in the page, just as a
    // `{ deleted: true }` placeholder (`enrich_message_json` blanks the
    // payload) — so deleted posts are *supposed* to be included here, same as
    // the page below. The one real exclusion is Followers-only posts hidden
    // from a non-follower caller (`news_item_visible`), which does require a
    // decode to evaluate. So: walk the full prefix (capped like the
    // codebase's other full-author scans, e.g. the AllUserContent deletion
    // `PAGE = 10_000`), resolving+decoding every entry to know if it's really
    // visible, but only pay the expensive per-post enrichment (reactions/
    // repost/comment counts) for the entries that land in the requested page.
    const TOTAL_SCAN_CAP: usize = 10_000;

    match state.storage.prefix_iter_cf(cf::NEWS_BY_AUTHOR, &prefix, TOTAL_SCAN_CAP) {
        Ok(entries) => {
            let mut posts = Vec::with_capacity(limit);
            let mut visible_count: usize = 0;
            for (key, _) in entries.into_iter() {
                // Key layout: author_bytes + 0xFF + !timestamp(8) + msg_id(32)
                if key.len() < prefix.len() + 8 + 32 {
                    continue;
                }
                let msg_id_start = key.len() - 32;
                let msg_id: [u8; 32] = match key[msg_id_start..].try_into() {
                    Ok(id) => id,
                    Err(_) => continue,
                };

                // Fetch envelope — missing means a genuinely absent/corrupt
                // entry, not a deletion (deletions are markers, handled below
                // via enrich_message_json, and still count/display).
                let envelope_bytes = match state.storage.get_message(&msg_id) {
                    Ok(Some(bytes)) => bytes,
                    _ => continue,
                };
                let envelope = match rmp_serde::from_slice::<
                    crate::messages::envelope::Envelope,
                >(&envelope_bytes) {
                    Ok(env) => env,
                    Err(_) => continue,
                };
                if !news_item_visible(&state.storage, &state.identity, &envelope, &resolved, caller) {
                    continue;
                }

                let index = visible_count;
                visible_count += 1;
                if index < skip || index >= skip + limit {
                    continue;
                }

                let mut post = envelope_to_json(&envelope, &state.identity);
                enrich_message_json(&mut post, &state.storage);
                if let serde_json::Value::Object(ref mut map) = post {
                    // Enrich with engagement counts
                    let reactions = state.storage.get_news_reactions(&msg_id).unwrap_or_default();
                    let reaction_counts: serde_json::Map<String, serde_json::Value> = reactions
                        .into_iter()
                        .map(|(e, c)| (e, serde_json::json!(c)))
                        .collect();
                    map.insert("reaction_counts".into(), serde_json::json!(reaction_counts));
                    map.insert(
                        "repost_count".into(),
                        serde_json::json!(state.storage.get_repost_count(&msg_id).unwrap_or(0)),
                    );
                    map.insert(
                        "comment_count".into(),
                        serde_json::json!(state.storage.get_comment_count(&msg_id).unwrap_or(0)),
                    );

                    let is_repost = map.get("msg_type")
                        .and_then(|v| v.as_str())
                        .map(|s| s == "NewsRepost")
                        .unwrap_or(false);
                    if is_repost {
                        enrich_repost_json(map, &envelope, &state, caller);
                    }
                }
                posts.push(post);
            }

            Json(serde_json::json!({
                "posts": posts,
                "total": visible_count,
                "page": page,
            }))
            .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "Storage error in get_user_posts");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// Private-channel join gate (l2-node 0.140.0, spec 03 §3.7): for a
/// `channel_invite` notification, attach at READ time `invite_envelope`
/// (standard base64 of the raw stored `ChannelInvite` envelope bytes —
/// never re-serialized, its msg_id/signature are verified over exactly
/// these bytes) and `invite_expires_at` (effective expiry, unix ms). Both
/// keys are OMITTED — never `null` — when the envelope is gone or does not
/// decode as a `ChannelInvite`, or exceeds the join-proof cap (it could not
/// be used as proof anyway). Unverified hints: the node that ingests the
/// join verifies. Only on this authenticated per-wallet read path — never
/// on the WS broadcast frame or the push payload.
fn attach_invite_proof(storage: &crate::storage::rocks::Storage, n: &mut serde_json::Value) {
    use base64::Engine as _;
    use crate::messages::envelope::Envelope;
    use crate::messages::types::{deserialize_payload, DeserializedPayload, MessageType};
    if n.get("type").and_then(|v| v.as_str()) != Some("channel_invite") {
        return;
    }
    let Some(msg_id) = n
        .get("msg_id")
        .and_then(|v| v.as_str())
        .and_then(|h| hex::decode(h).ok())
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
    else {
        return;
    };
    let Ok(Some(raw)) = storage.get_message(&msg_id) else { return };
    if raw.len() > crate::messages::validation::MAX_JOIN_INVITE_BYTES {
        return;
    }
    let Ok(env) = rmp_serde::from_slice::<Envelope>(&raw) else { return };
    if env.msg_type != MessageType::ChannelInvite {
        return;
    }
    let Ok(DeserializedPayload::ChannelInvite(p)) = deserialize_payload(env.msg_type, &env.payload)
    else {
        return;
    };
    let expires_at = crate::messages::validation::effective_invite_expiry(&p, env.timestamp);
    if let Some(obj) = n.as_object_mut() {
        obj.insert(
            "invite_envelope".into(),
            serde_json::json!(base64::engine::general_purpose::STANDARD.encode(&raw)),
        );
        obj.insert("invite_expires_at".into(), serde_json::json!(expires_at));
    }
}

/// GET /api/v1/notifications — list notifications for the authenticated user.
///
/// Authenticated endpoint. Returns notifications in reverse-chronological
/// order, optionally filtered by a `since` timestamp.
pub async fn get_notifications(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
    Query(params): Query<NotificationParams>,
) -> impl IntoResponse {
    let limit = params.limit.unwrap_or(50).min(200) as usize;
    let since = params.since;

    match state.storage.get_notifications(
        &auth_user.address,
        since,
        limit,
        params.notification_type.as_deref(),
    ) {
        Ok(mut notifications) => {
            for n in notifications.iter_mut() {
                attach_invite_proof(&state.storage, n);
            }
            let total = notifications.len();
            Json(serde_json::json!({
                "notifications": notifications,
                "total": total,
            }))
            .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "Storage error in get_notifications");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// GET /api/v1/moderation/reports — view reports and counter-votes for a target.
///
/// Public endpoint for transparency. Requires `?target=<msg_id_hex>`.
/// Returns reports, counter-vote count, and a simplified moderation score.
pub async fn get_moderation_reports(
    Extension(state): Extension<Arc<AppState>>,
    Query(params): Query<ModerationReportParams>,
) -> impl IntoResponse {
    // Decode the target msg_id from hex
    let target_id = match hex::decode(&params.target) {
        Ok(bytes) if bytes.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            arr
        }
        _ => return (StatusCode::BAD_REQUEST, "invalid target msg_id hex").into_response(),
    };

    // Fetch reports
    let reports = match state.storage.get_reports(&target_id) {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "Storage error in get_moderation_reports");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
        }
    };

    // Fetch counter-vote count
    let counter_votes = state.storage.get_counter_vote_count(&target_id).unwrap_or(0);

    // Compute simplified moderation score:
    // reports weigh negative, counter-votes weigh positive
    let report_count = reports.len() as i64;
    let score = report_count * -1 + counter_votes as i64;

    Json(serde_json::json!({
        "target": params.target,
        "reports": reports,
        "counter_votes": counter_votes,
        "score": score,
    }))
    .into_response()
}

/// GET /api/v1/moderation/user/{address} — user moderation reputation summary.
///
/// Public endpoint. Returns a reputation profile including report counts,
/// counter-vote counts, account age, and a computed trust score.
pub async fn get_user_moderation(
    Extension(state): Extension<Arc<AppState>>,
    Path(address): Path<String>,
) -> impl IntoResponse {
    // Validate klv1 address format
    if !address.starts_with("klv1") || address.len() < 44 {
        return (StatusCode::BAD_REQUEST, "invalid klv1 address").into_response();
    }

    let resolved = state.identity.resolve(&address).unwrap_or_else(|_| address.clone());

    // Account age: look up user profile for registration timestamp
    let account_age_days = match state.storage.get_cf(cf::USERS, resolved.as_bytes()) {
        Ok(Some(data)) => {
            if let Ok(profile) = serde_json::from_slice::<serde_json::Value>(&data) {
                let registered_at = profile
                    .get("registered_at")
                    .and_then(|v| v.as_u64())
                    .or_else(|| profile.get("created_at").and_then(|v| v.as_u64()))
                    .unwrap_or(0);
                // Below the threshold = registered, time unknown (a row
                // derived from a snapshot's anchored mirror): no age credit.
                if registered_at >= crate::storage::anchored_state::REGISTERED_AT_KNOWN_MIN {
                    let now_secs = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    // registered_at is unix SECONDS (the chain scanner writes
                    // the tx timestamp). Treating it as milliseconds made
                    // every registered account ~56 years old.
                    now_secs.saturating_sub(registered_at) / (60 * 60 * 24)
                } else {
                    0
                }
            } else {
                0
            }
        }
        _ => 0,
    };

    // Scan REPORTS to count reports filed BY this user and AGAINST this user's content.
    // REPORTS key: (target_id:32, reporter_address) → ReportRecord JSON
    // We need to scan all reports — this is expensive but bounded by total report count.
    let all_reports = state.storage.prefix_iter_cf(cf::REPORTS, &[], 10_000).unwrap_or_default();

    let mut total_reports_filed: u64 = 0;
    let mut total_reports_received: u64 = 0;
    let mut targets_with_reports: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();

    for (key, value) in &all_reports {
        if key.len() <= 32 {
            continue;
        }
        let target_id: [u8; 32] = match key[..32].try_into() {
            Ok(id) => id,
            Err(_) => continue,
        };
        let reporter_address = String::from_utf8_lossy(&key[32..]);

        // Count reports filed by this user
        if reporter_address == resolved {
            total_reports_filed += 1;
        }

        // Check if the report target is authored by this user
        if let Ok(record) = serde_json::from_slice::<serde_json::Value>(value) {
            // The report record may contain the target author, but more reliably
            // we check the target message's envelope
            if !targets_with_reports.contains(&target_id) {
                if let Ok(Some(env_bytes)) = state.storage.get_message(&target_id) {
                    if let Ok(env) = rmp_serde::from_slice::<crate::messages::envelope::Envelope>(&env_bytes) {
                        let msg_author = state.identity.resolve(&env.author).unwrap_or_else(|_| env.author.clone());
                        if msg_author == resolved {
                            targets_with_reports.insert(target_id);
                        }
                    }
                }
            }
            // If we already know this target belongs to the user, count this report
            if targets_with_reports.contains(&target_id) {
                total_reports_received += 1;
                let _ = record; // suppress unused warning
            }
        }
    }

    // Count counter-votes on reports targeting this user's content
    let mut counter_votes_received: u64 = 0;
    for target_id in &targets_with_reports {
        counter_votes_received += state.storage.get_counter_vote_count(target_id).unwrap_or(0);
    }

    // Compute trust score:
    // - account_age component: min(1.0, age_days / 365) * 0.3
    // - report ratio component: (1.0 - reports_received_ratio) * 0.4
    //   where ratio = reports_received / max(1, total content by user) — approximate with reports_received / max(1, reports_received + 10)
    // - counter-vote component: counter_votes / max(1, reports_received) capped at 1.0, * 0.3
    let age_component = (account_age_days as f64 / 365.0).min(1.0) * 0.3;
    let reports_ratio = total_reports_received as f64 / (total_reports_received as f64 + 10.0).max(1.0);
    let report_component = (1.0 - reports_ratio) * 0.4;
    let cv_ratio = if total_reports_received > 0 {
        (counter_votes_received as f64 / total_reports_received as f64).min(1.0)
    } else {
        1.0 // no reports = full counter-vote score
    };
    let cv_component = cv_ratio * 0.3;
    let trust_score = (age_component + report_component + cv_component).min(1.0);

    Json(serde_json::json!({
        "address": resolved,
        "reputation": {
            "account_age_days": account_age_days,
            "trust_score": (trust_score * 1000.0).round() / 1000.0,
            "total_reports_filed": total_reports_filed,
            "total_reports_received": total_reports_received,
            "counter_votes_received": counter_votes_received,
        },
    }))
    .into_response()
}

// --- Private Channel Key Distribution Endpoints ---

/// GET /api/v1/channels/:channel_id/keys — get encrypted group key material (authenticated)
///
/// Returns the latest (or specified epoch) key distribution for a private channel.
/// Only accessible to channel members. Returns 404 for non-members (no channel existence leakage).
pub async fn get_channel_keys(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
    Path(channel_id): Path<u64>,
    Query(params): Query<KeyParams>,
) -> impl IntoResponse {
    // Verify the channel exists and is private
    let channel_key = channel_id.to_be_bytes();
    let meta = match state.storage.get_cf(cf::CHANNELS, &channel_key) {
        Ok(Some(bytes)) => match serde_json::from_slice::<serde_json::Value>(&bytes) {
            Ok(m) => m,
            Err(_) => return (StatusCode::NOT_FOUND, "not found").into_response(),
        },
        _ => return (StatusCode::NOT_FOUND, "not found").into_response(),
    };

    let channel_type = meta.get("channel_type").and_then(|v| v.as_u64()).unwrap_or(0);
    if channel_type != 2 {
        // Return 404 to avoid leaking whether the channel exists or its type
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }

    // Verify the user is a member
    let member_key = crate::storage::schema::encode_channel_member_key(channel_id, &auth_user.address);
    match state.storage.exists_cf(cf::CHANNEL_MEMBERS, &member_key) {
        Ok(true) => {}
        _ => return (StatusCode::NOT_FOUND, "not found").into_response(),
    }

    // Fetch key material
    let result = if let Some(epoch) = params.epoch {
        state.storage.get_private_channel_keys(channel_id, epoch)
            .map(|opt| opt.map(|data| (epoch, data)))
    } else {
        state.storage.get_private_channel_keys_latest(channel_id)
    };

    match result {
        Ok(Some((epoch, key_data))) => {
            // key_data is JSON: { epoch, member_keys, distributed_by, timestamp }
            // Only return the requesting member's encrypted key blob — not the full
            // member_keys map — to avoid leaking the membership list to individual members.
            match serde_json::from_slice::<serde_json::Value>(&key_data) {
                Ok(data) => {
                    let my_key = data.get("member_keys")
                        .and_then(|m| m.get(&auth_user.address));
                    Json(serde_json::json!({
                        "channel_id": channel_id,
                        "epoch": epoch,
                        "encrypted_key": my_key,
                        "timestamp": data.get("timestamp"),
                    })).into_response()
                }
                Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "corrupt key data").into_response(),
            }
        }
        Ok(None) => Json(serde_json::json!({
            "channel_id": channel_id,
            "epoch": null,
            "encrypted_key": null,
        })).into_response(),
        Err(e) => {
            tracing::error!(error = %e, channel_id, "Failed to fetch channel keys");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// Query params for the per-device key-envelope retrieval endpoint.
#[derive(Debug, serde::Deserialize)]
pub struct KeyEnvelopeParams {
    /// Specific epoch; if omitted, returns the latest.
    pub epoch: Option<u64>,
    /// Requesting device id — hex of the device Ed25519 signing pubkey (§2.4).
    pub device_id: String,
    /// The key's author (the wallet whose sending key to fetch). Per-sender keys
    /// (§8.2): to decrypt a message from author X, fetch X's key. Defaults to the
    /// caller's own wallet (fetch your own sending key).
    pub author: Option<String>,
    /// `1`/`true` (l2-node 0.143.0): also return the ORIGINAL signed envelope
    /// (`signed_envelope`, base64 of the raw `MESSAGES` bytes) and — when it
    /// was signed by a delegated device — that device's `device_claim`, so
    /// the client can verify WHO published the wrap instead of trusting the
    /// node's derived record.
    pub proof: Option<String>,
}

/// Attach `signed_envelope` / `device_claim` to a key-envelope record
/// (`GET /keys/{scope}?proof=1`, l2-node 0.143.0). Both are `null` when the
/// record carries no `msg_id` (rows stored before 0.143.0 whose migration
/// back-fill found no match) or the stored envelope does not match it.
fn attach_key_envelope_proof(state: &AppState, data: &mut serde_json::Value) {
    use base64::Engine as _;
    use crate::messages::envelope::Envelope;
    use crate::messages::types::MessageType;
    let mut signed: Option<String> = None;
    let mut claim = serde_json::Value::Null;
    let msg_id = data
        .get("msg_id")
        .and_then(|v| v.as_str())
        .and_then(|h| hex::decode(h).ok())
        .and_then(|b| <[u8; 32]>::try_from(b).ok());
    let wallet = data.get("author").and_then(|v| v.as_str()).map(str::to_string);
    if let (Some(id), Some(wallet)) = (msg_id, wallet) {
        if let Ok(Some(raw)) = state.storage.get_message(&id) {
            if let Ok(env) = rmp_serde::from_slice::<Envelope>(&raw) {
                if env.msg_type == MessageType::ChannelKeyEnvelope && env.msg_id == id {
                    signed = Some(base64::engine::general_purpose::STANDARD.encode(&raw));
                    if env.author != wallet {
                        // Device-signed: serve the dual-signed delegation
                        // evidence binding the device to the wallet.
                        if let Ok(Some(c)) = super::member_proofs::device_claim_json(
                            &state.storage,
                            &state.klever_network,
                            &env.author,
                            &wallet,
                        ) {
                            claim = c;
                        }
                    }
                }
            }
        }
    }
    if let Some(obj) = data.as_object_mut() {
        obj.insert("signed_envelope".into(), serde_json::json!(signed));
        obj.insert("device_claim".into(), claim);
    }
}

/// Query params for `GET /api/v1/channels/{id}/key-commitment`.
#[derive(Debug, serde::Deserialize)]
pub struct KeyCommitmentParams {
    /// Epoch to report; omitted = the highest epoch known for the channel.
    pub epoch: Option<u64>,
}

/// GET /api/v1/channels/{channel_id}/key-commitment?epoch=N (l2-node
/// 0.143.0) — this node's key-epoch arbitration state for one channel epoch.
/// Authenticated, member-only: 404 for a missing channel or a non-member
/// (no existence leak, like `get_channel_keys`).
///
/// Body: `{channel_id, epoch, state: "none"|"legacy"|"arbitrated",
/// key_commitment, key_ts, author, msg_id, recorded_at, final,
/// finality_ms}`. `final` = the winner can no longer be superseded on this
/// node (always `true` for `legacy`, `false` for `none`).
pub async fn get_key_commitment(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
    Path(channel_id): Path<u64>,
    Query(params): Query<KeyCommitmentParams>,
) -> impl IntoResponse {
    use crate::storage::key_commits::{KEY_FINALITY_MS, STATE_ARBITRATED, STATE_LEGACY};
    match state.storage.exists_cf(cf::CHANNELS, &channel_id.to_be_bytes()) {
        Ok(true) => {}
        _ => return (StatusCode::NOT_FOUND, "not found").into_response(),
    }
    let member_key = crate::storage::schema::encode_channel_member_key(channel_id, &auth_user.address);
    match state.storage.exists_cf(cf::CHANNEL_MEMBERS, &member_key) {
        Ok(true) => {}
        _ => return (StatusCode::NOT_FOUND, "not found").into_response(),
    }
    let scope = crate::crypto::compute_channel_scope(channel_id);
    let epoch = match params.epoch {
        Some(e) => e,
        None => match state.storage.max_known_key_epoch(&scope) {
            Ok(e) => e,
            Err(e) => {
                tracing::error!(error = %e, channel_id, "key-commitment: max epoch lookup failed");
                return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
            }
        },
    };
    let view = match state.storage.key_commit_view(&scope, epoch) {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = %e, channel_id, epoch, "key-commitment: lookup failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response();
        }
    };
    let now = now_unix_ms();
    let rec = view.record.as_ref();
    let is_final = match view.state {
        s if s == STATE_ARBITRATED => rec.map(|r| r.is_final(now)).unwrap_or(false),
        s if s == STATE_LEGACY => true,
        _ => false,
    };
    Json(serde_json::json!({
        "channel_id": channel_id,
        "epoch": epoch,
        "state": view.state,
        "key_commitment": rec.and_then(|r| r.c.clone()),
        "key_ts": rec.and_then(|r| r.key_ts),
        "author": rec.and_then(|r| r.author.clone()),
        "msg_id": rec.and_then(|r| r.msg_id.clone()),
        "recorded_at": rec.map(|r| r.recorded_at),
        "final": is_final,
        "finality_ms": KEY_FINALITY_MS,
    }))
    .into_response()
}

/// GET /api/v1/keys/:key_scope — fetch THIS wallet's per-device wrapped key
/// envelope for a scope (a DM `conversation_id` or a channel scope, spec 8.1.1 /
/// 8.2). Authenticated; the lookup is always scoped to the caller's own wallet
/// (`auth_user.address`), so a caller can only ever retrieve envelopes wrapped for
/// itself — and even then the blob is ECIES-sealed to a device enc key it must
/// hold to unwrap. `key_scope` is 32-byte hex.
pub async fn get_key_envelope(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
    Path(key_scope_hex): Path<String>,
    Query(params): Query<KeyEnvelopeParams>,
) -> impl IntoResponse {
    let scope_bytes = match hex::decode(&key_scope_hex) {
        Ok(b) if b.len() == 32 => b,
        _ => return (StatusCode::BAD_REQUEST, "key_scope must be 32-byte hex").into_response(),
    };
    let mut key_scope = [0u8; 32];
    key_scope.copy_from_slice(&scope_bytes);
    if params.device_id.len() != 64 || !params.device_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return (StatusCode::BAD_REQUEST, "device_id must be 64 hex chars").into_response();
    }
    let target = &auth_user.address;
    // Per-sender keys: fetch author X's key (to decrypt X's messages). Defaults to
    // the caller's own wallet (your own sending key).
    let author = params.author.as_deref().unwrap_or(target.as_str());
    let result = if let Some(epoch) = params.epoch {
        state
            .storage
            .get_channel_key_envelope(&key_scope, target, author, &params.device_id, epoch)
            .map(|opt| opt.map(|data| (epoch, data)))
    } else {
        state
            .storage
            .get_channel_key_envelope_latest(&key_scope, target, author, &params.device_id)
    };
    match result {
        Ok(Some((epoch, record))) => match serde_json::from_slice::<serde_json::Value>(&record) {
            Ok(mut data) => {
                if matches!(params.proof.as_deref(), Some("1") | Some("true")) {
                    attach_key_envelope_proof(&state, &mut data);
                }
                Json(serde_json::json!({
                    "key_scope": key_scope_hex,
                    "epoch": epoch,
                    "envelope": data,
                }))
                .into_response()
            }
            Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "corrupt key data").into_response(),
        },
        Ok(None) => Json(serde_json::json!({
            "key_scope": key_scope_hex,
            "epoch": null,
            "envelope": null,
        }))
        .into_response(),
        Err(e) => {
            tracing::error!(error = %e, "Failed to fetch key envelope");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// Query for `GET /api/v1/keys/{key_scope}/max-epoch`.
#[derive(Debug, Deserialize)]
pub struct KeyMaxEpochParams {
    /// The key's author; absent or empty = the caller's own wallet.
    pub author: Option<String>,
}

/// GET /api/v1/keys/:key_scope/max-epoch (l2-node 0.157.0, feature
/// `key_max_epoch_v1`) — the highest epoch of `author`'s key wrapped to ANY of
/// the CALLER's devices in this scope, including revoked or no longer listed
/// devices (`max_epoch: null` = none). A client picks a fresh DM epoch above it,
/// so it never mints at an epoch one of its own devices already used, even one
/// the device directory no longer shows (protocol §8.2.3). Authenticated; only
/// rows targeting the caller are read, and only their keys (no wrapped blobs).
pub async fn get_key_max_epoch(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
    Path(key_scope_hex): Path<String>,
    Query(params): Query<KeyMaxEpochParams>,
) -> impl IntoResponse {
    let scope_bytes = match hex::decode(&key_scope_hex) {
        Ok(b) if b.len() == 32 => b,
        _ => return (StatusCode::BAD_REQUEST, "key_scope must be 32-byte hex").into_response(),
    };
    let mut key_scope = [0u8; 32];
    key_scope.copy_from_slice(&scope_bytes);
    let target = auth_user.address.as_str();
    let author = params.author.as_deref().filter(|a| !a.is_empty()).unwrap_or(target);
    if author.len() > 128 {
        return (StatusCode::BAD_REQUEST, "invalid author").into_response();
    }
    match state.storage.max_channel_key_epoch_for(
        &key_scope,
        target,
        author,
        crate::messages::router::MAX_CHANNEL_KEY_ENVELOPES_PER_SCOPE + 1,
    ) {
        Ok(max_epoch) => Json(serde_json::json!({
            "key_scope": key_scope_hex,
            "author": author,
            "max_epoch": max_epoch,
        }))
        .into_response(),
        Err(e) => {
            tracing::error!(error = %e, "Failed to read key max epoch");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

/// POST /api/v1/channels/:channel_id/keys — distribute group keys (authenticated)
///
/// Only the channel creator or admins can publish key distributions.
/// The node stores the encrypted key material but cannot decrypt it.
pub async fn distribute_channel_keys(
    Extension(state): Extension<Arc<AppState>>,
    Extension(auth_user): Extension<AuthUser>,
    Path(channel_id): Path<u64>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    use crate::messages::router::RouteResult;
    use crate::messages::types::PrivateChannelKeyDistributionPayload;

    // Defense-in-depth: verify the envelope's channel_id and author match expectations
    if let Ok(envelope) = rmp_serde::from_slice::<crate::messages::envelope::Envelope>(&body) {
        // Resolve envelope author to wallet address for comparison
        let envelope_wallet = state.identity
            .resolve(&envelope.author)
            .unwrap_or_else(|_| envelope.author.clone());
        if envelope_wallet != auth_user.address {
            return (
                StatusCode::BAD_REQUEST,
                "envelope author does not match authenticated user",
            )
                .into_response();
        }
        if let Ok(payload) =
            rmp_serde::from_slice::<PrivateChannelKeyDistributionPayload>(&envelope.payload)
        {
            if payload.channel_id != channel_id {
                return (
                    StatusCode::BAD_REQUEST,
                    "payload channel_id does not match URL path",
                )
                    .into_response();
            }
        }
    }

    match state.router.process_message(&body) {
        RouteResult::Accepted { msg_id, .. } => {
            // Fetch the latest epoch to confirm which epoch was accepted (per spec §4.2)
            let epoch = state.storage.get_private_channel_keys_latest(channel_id)
                .ok().flatten().map(|(e, _)| e);
            Json(serde_json::json!({
                "ok": true,
                "msg_id": hex::encode(msg_id),
                "epoch": epoch,
            })).into_response()
        }
        RouteResult::PowRequired { address } => pow_required_response(&state, &address),
        RouteResult::KeyConflict(info) => key_conflict_response(&info),
        RouteResult::Rejected(reason) | RouteResult::Invalid(reason) => {
            rejection_response(reason)
        }
        RouteResult::Duplicate => Json(OkResponse { ok: true }).into_response(),
    }
}

/// Query params for key distribution endpoint.
#[derive(Debug, Deserialize)]
pub struct KeyParams {
    /// Specific epoch to fetch. If omitted, returns the latest.
    pub epoch: Option<u64>,
}

// --- Presence-gossip REST surface (spec 03 §4.1, spec 13 §10.6) -----
//
// All three endpoints are public + read-only. Handlers consult
// `AppState.presence_manager`:
//   - `None`         → presence disabled — `/network/presence` returns
//                      an empty body (per spec 03 §4.1), the per-peer
//                      lookup returns 404, `/network/identity` reports
//                      `presence_broadcasting: false`.
//   - `Some(mgr)`    → serve cache snapshots, enriched with the
//                      SC-source `verified_on_chain` flag from the
//                      bootstrap-candidates cache when populated.

/// JSON row for `/network/presence` and `/network/presence/{peer_id}`.
#[derive(Serialize)]
struct PresenceRecordJson {
    peer_id: String,
    public_url: Option<String>,
    version: String,
    timestamp: u64,
    ttl_secs: u32,
    first_heard: u64,
    last_heard: u64,
    expires_at: u64,
    verified_on_chain: bool,
    anchored: bool,
    last_anchor_at: Option<u64>,
}

/// Build a single response row from a cached record. The SC-enrichment
/// fields (`verified_on_chain`, `anchored`, `last_anchor_at`) are
/// computed at response time from the PeerIds the contract named in the
/// last bootstrap-candidates refresh; richer per-anchor data (`anchored`,
/// `last_anchor_at`) is currently not surfaced and reports `false /
/// None` — Phase 2 will wire a per-PeerId index once the
/// `network/nodes` consolidation lands.
fn presence_row_from_cached(
    cached: &crate::network::presence::CachedPresenceRecord,
    now_unix: u64,
    sc_known_peer_ids: &std::collections::HashSet<String>,
) -> PresenceRecordJson {
    // Approximate `first_heard` / `last_heard` wall-clock unix by
    // computing the deltas from `Instant::now` — the cache stores
    // `Instant`s (monotonic, can't be wall-clock-converted directly),
    // so we map `Instant -> SystemTime` by computing the elapsed
    // duration and subtracting from `now_unix`. Worst-case skew is the
    // function-call latency (microseconds); the response timestamp
    // resolution is seconds, so the skew rounds out.
    let now_inst = std::time::Instant::now();
    let first_secs_ago = now_inst.duration_since(cached.first_heard).as_secs();
    let last_secs_ago = now_inst.duration_since(cached.last_heard).as_secs();
    let first_heard = now_unix.saturating_sub(first_secs_ago);
    let last_heard = now_unix.saturating_sub(last_secs_ago);
    let verified_on_chain = sc_known_peer_ids.contains(&cached.record.peer_id);
    PresenceRecordJson {
        peer_id: cached.record.peer_id.clone(),
        public_url: cached.record.public_url.clone(),
        version: cached.record.version.clone(),
        timestamp: cached.record.timestamp,
        ttl_secs: cached.record.ttl_secs,
        first_heard,
        last_heard,
        expires_at: cached.record.expires_at(),
        verified_on_chain,
        anchored: false,        // Phase 2 — see fn doc above.
        last_anchor_at: None,   // Phase 2 — see fn doc above.
    }
}

/// Older answers of the registry no longer confirm anything.
const SC_PEER_IDS_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(3600);

/// PeerIds the contract names (spec 03 §4.1 `verified_on_chain`), as last read
/// by the bootstrap-candidates refresh. Peers this node merely knows or has
/// configured are not in it. Empty when the registry was not read yet, not
/// within [`SC_PEER_IDS_MAX_AGE`], or is not used (isolated-subnet mode).
///
/// Never waits for the registry: an outdated answer is renewed in the
/// background, at the same rate as by the bootstrap-candidates endpoint.
async fn collect_sc_peer_ids(
    state: &std::sync::Arc<AppState>,
) -> std::collections::HashSet<String> {
    if !state.sc_discovery_enabled
        || state.klever_node_url.is_empty()
        || state.contract_address.is_empty()
    {
        return Default::default();
    }
    let (ids, outdated) = {
        let read = state.bootstrap_candidates_cache.read().await;
        let ids = read
            .iter()
            .flat_map(|c| c.sc_peers.values())
            .filter(|p| p.read_at.elapsed() < SC_PEER_IDS_MAX_AGE)
            .flat_map(|p| p.ids.iter().cloned())
            .collect();
        let outdated = read
            .as_ref()
            .is_none_or(|c| c.generated_at.elapsed() >= BOOTSTRAP_CANDIDATES_TTL);
        (ids, outdated)
    };
    // A taken lock means that a refresh is running.
    if outdated && state.bootstrap_candidates_refresh.try_lock().is_ok() {
        let state = state.clone();
        tokio::spawn(async move {
            let _ = network_bootstrap_candidates(Extension(state)).await;
        });
    }
    ids
}

/// GET /api/v1/network/identity
///
/// Lightweight self-description for consumer-side reachability probes
/// (spec 13 §10.9). The public Network page and SDK fetch this to
/// verify that a `public_url` advertised via presence gossip resolves
/// to the same `peer_id` that signed the gossip record.
pub async fn network_identity(
    Extension(state): Extension<std::sync::Arc<AppState>>,
) -> impl IntoResponse {
    let broadcasting = state
        .presence_manager
        .as_ref()
        .map(|m| m.broadcasting())
        .unwrap_or(false);
    // Spec 03 §4.1 / spec 13 §10.6: `peer_id` is the libp2p PeerId
    // (12D3KooW...), NOT the L2 anchorer `node_id` (sha256-truncated
    // Klever pubkey hash). Use the manager's view when broadcasting
    // (cheaper — it's already cached as a string), otherwise fall back
    // to `state.network_peer_id`, which the network layer wrote at
    // startup from `swarm.local_peer_id()`. The two are equal by
    // construction; the manager-first path keeps the hot path free of
    // an extra `.clone()` when presence is enabled.
    let peer_id = state
        .presence_manager
        .as_ref()
        .map(|m| m.self_peer_id().to_string())
        .unwrap_or_else(|| state.network_peer_id.clone());
    // `anchor_wallet` is only valid for minutes, so nothing may keep it.
    ([(header::CACHE_CONTROL, "no-store")], Json(serde_json::json!({
        "peer_id": peer_id,
        "network_id": state.network_id,
        "version": env!("CARGO_PKG_VERSION"),
        "public_url": state.public_url,
        "presence_broadcasting": broadcasting,
        // Spec 12 §4.5: null unless a separate wallet anchors.
        "anchor_wallet": state.anchor_wallet_link.as_ref().map(|link| {
            link.proof(chrono::Utc::now().timestamp_millis().max(0) as u64)
        }),
    })))
}

/// GET /api/v1/network/presence
///
/// Returns all cached presence records ranked by `last_heard` desc,
/// with SC-source enrichment. When presence is disabled returns an
/// empty `records` array (spec 03 §4.1).
pub async fn network_presence(
    Extension(state): Extension<std::sync::Arc<AppState>>,
) -> Json<serde_json::Value> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let Some(mgr) = state.presence_manager.clone() else {
        // Disabled-presence response shape per spec 03 §4.1. The
        // `self_peer_id` is the local libp2p PeerId — NOT the L2
        // anchorer `node_id`. See `network_identity` for the same
        // taxonomy fix.
        return Json(serde_json::json!({
            "self_peer_id": state.network_peer_id,
            "broadcasting": false,
            "cache_size": 0,
            "cache_cap": crate::network::presence::PRESENCE_CACHE_CAP,
            "records": Vec::<serde_json::Value>::new(),
        }));
    };
    let sc_peer_ids = collect_sc_peer_ids(&state).await;
    let cache = mgr.cache();
    let mut rows: Vec<crate::network::presence::CachedPresenceRecord> = cache.snapshot().await;
    // Rank by `last_heard` descending.
    rows.sort_by_key(|c| std::cmp::Reverse(c.last_heard));
    let records: Vec<PresenceRecordJson> = rows
        .iter()
        .map(|c| presence_row_from_cached(c, now_unix, &sc_peer_ids))
        .collect();
    Json(serde_json::json!({
        "self_peer_id": mgr.self_peer_id(),
        "broadcasting": mgr.broadcasting(),
        "cache_size": records.len(),
        "cache_cap": crate::network::presence::PRESENCE_CACHE_CAP,
        "records": records,
    }))
}

/// GET /api/v1/network/presence/:peer_id
///
/// Single presence record by libp2p PeerId. 404 if not in cache or
/// presence is disabled.
pub async fn network_presence_by_peer(
    Extension(state): Extension<std::sync::Arc<AppState>>,
    Path(peer_id_str): Path<String>,
) -> axum::response::Response {
    let Some(mgr) = state.presence_manager.clone() else {
        return (StatusCode::NOT_FOUND, "presence not enabled").into_response();
    };
    let peer_id: libp2p::PeerId = match peer_id_str.parse() {
        Ok(p) => p,
        Err(_) => {
            return (StatusCode::BAD_REQUEST, "invalid peer_id").into_response();
        }
    };
    let cache = mgr.cache();
    let Some(row) = cache.get(&peer_id).await else {
        return (StatusCode::NOT_FOUND, "peer_id not in presence cache").into_response();
    };
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let sc_peer_ids = collect_sc_peer_ids(&state).await;
    let json = presence_row_from_cached(&row, now_unix, &sc_peer_ids);
    Json(json).into_response()
}

#[cfg(test)]
mod media_tests {
    use super::{detect_content_type, parse_byte_range};

    // --- detect_content_type ---

    #[test]
    fn detects_png() {
        assert_eq!(detect_content_type(b"\x89PNG\r\n\x1a\n..."), "image/png");
    }

    #[test]
    fn detects_jpeg() {
        assert_eq!(detect_content_type(b"\xFF\xD8\xFF\xE0..."), "image/jpeg");
    }

    #[test]
    fn detects_mp4_via_ftyp_box() {
        // Real MP4 starts with size(4) + "ftyp" + brand(4) + minor(4).
        // The leading 4 bytes are the box size — opaque to our matcher.
        let data = b"\x00\x00\x00\x20ftypisom\x00\x00\x02\x00";
        assert_eq!(detect_content_type(data), "video/mp4");
    }

    #[test]
    fn detects_mp4_with_quicktime_brand() {
        // Different major_brand, same `ftyp` prefix → still video/mp4.
        let data = b"\x00\x00\x00\x14ftypqt  \x00\x00\x02\x00";
        assert_eq!(detect_content_type(data), "video/mp4");
    }

    #[test]
    fn detects_webm() {
        assert_eq!(
            detect_content_type(b"\x1A\x45\xDF\xA3..."),
            "video/webm"
        );
    }

    #[test]
    fn detects_ogg() {
        assert_eq!(detect_content_type(b"OggS\x00\x02..."), "video/ogg");
    }

    #[test]
    fn detects_mp3_id3v2() {
        assert_eq!(detect_content_type(b"ID3\x03..."), "audio/mpeg");
    }

    #[test]
    fn detects_mp3_raw_frame() {
        // 0xFF 0xFB = MPEG-1 Layer 3 frame sync.
        assert_eq!(detect_content_type(b"\xFF\xFB..."), "audio/mpeg");
    }

    #[test]
    fn detects_wav() {
        assert_eq!(
            detect_content_type(b"RIFF\x00\x00\x00\x00WAVEfmt "),
            "audio/wav"
        );
    }

    #[test]
    fn unknown_falls_back_to_octet_stream() {
        assert_eq!(
            detect_content_type(b"random garbage"),
            "application/octet-stream"
        );
    }

    #[test]
    fn riff_without_recognized_form_is_opaque() {
        // RIFF prefix with unknown form (e.g., "XYZ ") should NOT be
        // misclassified. Guards against false positives.
        assert_eq!(
            detect_content_type(b"RIFF\x00\x00\x00\x00XYZ \x00\x00\x00\x00"),
            "application/octet-stream"
        );
    }

    // --- parse_byte_range ---

    #[test]
    fn explicit_range() {
        assert_eq!(parse_byte_range("bytes=0-99", 1000), Some((0, 99)));
        assert_eq!(parse_byte_range("bytes=100-199", 1000), Some((100, 199)));
        assert_eq!(parse_byte_range("bytes=500-999", 1000), Some((500, 999)));
    }

    #[test]
    fn open_ended_range() {
        // `bytes=500-` means "from 500 to EOF".
        assert_eq!(parse_byte_range("bytes=500-", 1000), Some((500, 999)));
        assert_eq!(parse_byte_range("bytes=0-", 1000), Some((0, 999)));
    }

    #[test]
    fn suffix_length_range() {
        // `bytes=-N` means "last N bytes".
        assert_eq!(parse_byte_range("bytes=-100", 1000), Some((900, 999)));
        assert_eq!(parse_byte_range("bytes=-1", 1000), Some((999, 999)));
    }

    #[test]
    fn suffix_length_clamps_to_total() {
        // Suffix larger than file = "give me the whole thing".
        assert_eq!(parse_byte_range("bytes=-99999", 1000), Some((0, 999)));
    }

    #[test]
    fn whitespace_tolerant() {
        assert_eq!(parse_byte_range(" bytes=0-99 ", 1000), Some((0, 99)));
    }

    #[test]
    fn rejects_missing_bytes_prefix() {
        assert_eq!(parse_byte_range("0-99", 1000), None);
    }

    #[test]
    fn rejects_multi_range() {
        // RFC 7233 allows multi-range responses (multipart/byteranges)
        // but we deliberately don't emit them — return None so caller
        // falls back to 416 or full body.
        assert_eq!(parse_byte_range("bytes=0-99,200-299", 1000), None);
    }

    #[test]
    fn rejects_inverted_range() {
        assert_eq!(parse_byte_range("bytes=500-100", 1000), None);
    }

    #[test]
    fn rejects_out_of_bounds_end() {
        assert_eq!(parse_byte_range("bytes=0-1000", 1000), None);
        assert_eq!(parse_byte_range("bytes=500-99999", 1000), None);
    }

    #[test]
    fn rejects_zero_total() {
        assert_eq!(parse_byte_range("bytes=0-0", 0), None);
    }

    #[test]
    fn rejects_zero_suffix() {
        assert_eq!(parse_byte_range("bytes=-0", 1000), None);
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(parse_byte_range("bytes=abc-def", 1000), None);
        assert_eq!(parse_byte_range("bytes=", 1000), None);
        assert_eq!(parse_byte_range("", 1000), None);
    }

    // --- Audit-derived edge cases ---

    #[test]
    fn rejects_open_ended_on_empty_resource() {
        // `bytes=0-` on a zero-byte file must not underflow `total-1`.
        // The `total == 0` short-circuit catches this — locked here.
        assert_eq!(parse_byte_range("bytes=0-", 0), None);
    }

    #[test]
    fn rejects_open_ended_at_eof() {
        // `bytes=1000-` on a 1000-byte file: start == total → no bytes
        // available. Caller would compute (1000, 999) and the
        // `start > end` guard returns None.
        assert_eq!(parse_byte_range("bytes=1000-", 1000), None);
        assert_eq!(parse_byte_range("bytes=1001-", 1000), None);
    }

    #[test]
    fn rejects_dash_only() {
        // `bytes=-` is neither suffix-length nor explicit; parse fails.
        assert_eq!(parse_byte_range("bytes=-", 1000), None);
    }

    // --- Additional detector parity ---

    #[test]
    fn detects_gif() {
        assert_eq!(detect_content_type(b"GIF89a..."), "image/gif");
        assert_eq!(detect_content_type(b"GIF87a..."), "image/gif");
    }

    #[test]
    fn detects_webp() {
        assert_eq!(
            detect_content_type(b"RIFF\x00\x00\x00\x00WEBPVP8 "),
            "image/webp"
        );
    }

    #[test]
    fn detects_pdf() {
        assert_eq!(detect_content_type(b"%PDF-1.4..."), "application/pdf");
    }

    #[test]
    fn detects_avi() {
        assert_eq!(
            detect_content_type(b"RIFF\x00\x00\x00\x00AVI LIST"),
            "video/x-msvideo"
        );
    }

    #[test]
    fn detects_flac() {
        assert_eq!(detect_content_type(b"fLaC\x00\x00..."), "audio/flac");
    }

    #[test]
    fn empty_input_does_not_panic() {
        // Edge case: a deleted-but-still-pinned IPFS object could return
        // empty bytes. Detector must return octet-stream and not panic.
        assert_eq!(detect_content_type(b""), "application/octet-stream");
    }

    #[test]
    fn ftyp_at_exact_8_byte_boundary() {
        // Smallest possible ftyp prefix: 8 bytes total. The matcher
        // checks `data[4..8] == "ftyp"` which requires `len >= 8`.
        let data: &[u8] = b"\x00\x00\x00\x08ftyp";
        assert_eq!(detect_content_type(data), "video/mp4");
    }

    #[test]
    fn short_inputs_do_not_panic() {
        // None of the matchers should panic on a 1, 2, or 3-byte input.
        assert_eq!(detect_content_type(b"\x89"), "application/octet-stream");
        assert_eq!(detect_content_type(b"\xFF\xD8"), "application/octet-stream");
        assert_eq!(detect_content_type(b"GIF"), "application/octet-stream");
    }

    // --- media_content_disposition (v0.39 allowlist) ---
    //
    // The pre-audit policy was a BLACKLIST: anything not
    // `application/octet-stream` was returned `inline`. Audit warning
    // W-4 (security) — if a future detector added `text/html`,
    // `image/svg+xml`, or similar to the recognized list, the policy
    // would auto-flip them to `inline` and create stored-XSS surface
    // at the media origin. The v0.39 policy is an ALLOWLIST: only the
    // explicit media-rendering prefixes are inline; everything else
    // (including hypothetical future text/html, svg, xml) is forced
    // to `attachment`. These tests lock the allowlist.

    use super::media_content_disposition;

    #[test]
    fn disposition_image_is_inline() {
        let d = media_content_disposition("image/png", "bafy123");
        assert_eq!(d, "inline; filename=\"bafy123\"");
        let d = media_content_disposition("image/jpeg", "bafy123");
        assert!(d.starts_with("inline;"));
        let d = media_content_disposition("image/webp", "bafy123");
        assert!(d.starts_with("inline;"));
    }

    #[test]
    fn disposition_video_is_inline() {
        assert!(media_content_disposition("video/mp4", "bafy123").starts_with("inline;"));
        assert!(media_content_disposition("video/webm", "bafy123").starts_with("inline;"));
        assert!(media_content_disposition("video/ogg", "bafy123").starts_with("inline;"));
        assert!(
            media_content_disposition("video/x-msvideo", "bafy123").starts_with("inline;")
        );
    }

    #[test]
    fn disposition_audio_is_inline() {
        assert!(media_content_disposition("audio/mpeg", "bafy123").starts_with("inline;"));
        assert!(media_content_disposition("audio/wav", "bafy123").starts_with("inline;"));
        assert!(media_content_disposition("audio/flac", "bafy123").starts_with("inline;"));
    }

    #[test]
    fn disposition_pdf_is_inline() {
        assert!(
            media_content_disposition("application/pdf", "bafy123").starts_with("inline;")
        );
    }

    #[test]
    fn disposition_octet_stream_is_attachment() {
        let d = media_content_disposition("application/octet-stream", "bafy123");
        assert_eq!(d, "attachment; filename=\"bafy123\"");
    }

    #[test]
    fn disposition_unrecognized_is_attachment() {
        // The CORE security guarantee of the allowlist: any future
        // detector addition that isn't an explicit media type gets
        // `attachment` automatically. These all SHOULD be `attachment`,
        // not `inline`.
        assert!(
            media_content_disposition("text/html", "bafy123").starts_with("attachment;")
        );
        assert!(
            media_content_disposition("text/plain", "bafy123").starts_with("attachment;")
        );
        assert!(
            media_content_disposition("image/svg+xml", "bafy123").starts_with("attachment;")
        );
        assert!(
            media_content_disposition("application/xml", "bafy123").starts_with("attachment;")
        );
        assert!(
            media_content_disposition("application/javascript", "bafy123")
                .starts_with("attachment;")
        );
        assert!(
            media_content_disposition("application/zip", "bafy123").starts_with("attachment;")
        );
    }

    #[test]
    fn disposition_uses_cid_as_filename() {
        // The CID-as-filename is intentional — original upload
        // filenames are not stored at the IPFS layer. CIDs are
        // base32-alphanumeric per `validate_cid`, so embedding them
        // in a quoted-string is safe without escaping.
        let d = media_content_disposition("image/png", "bafkrei123abc");
        assert!(d.contains("filename=\"bafkrei123abc\""));
    }

    // --- HEAD tuple-form regression (v0.40) -------------------------
    //
    // Auditor v0.39 followup #5: lock the guarantee that HEAD
    // responses use the `(status, headers)` IntoResponse form (no
    // body in tuple). Without this guard a future contributor could
    // re-introduce the double-Content-Length bug by adding an empty
    // body to the HEAD branch. The test goes through `serve_from_cached`
    // with `is_head=true` and asserts:
    //   - exactly ONE `Content-Length` header is emitted
    //   - that header's value matches what we explicitly set
    //   - the response body is empty
    //
    // Same pattern applies to the Partial Content branch (Range +
    // HEAD) — locked separately below.

    use super::{match_if_range, serve_from_cached, CachedMedia};
    use axum::body::to_bytes;
    use bytes::Bytes;

    fn make_cached(payload: &[u8], ct: &str) -> CachedMedia {
        CachedMedia {
            bytes: Bytes::copy_from_slice(payload),
            content_type: ct.to_string(),
            // Use a fixed historical timestamp so the
            // httpdate-formatted Last-Modified is deterministic in
            // assertions (no flakes from `SystemTime::now`).
            last_modified: std::time::UNIX_EPOCH
                + std::time::Duration::from_secs(1_700_000_000),
        }
    }

    fn empty_headers() -> axum::http::HeaderMap {
        axum::http::HeaderMap::new()
    }

    fn headers_with_range(value: &str) -> axum::http::HeaderMap {
        let mut h = axum::http::HeaderMap::new();
        h.insert("range", value.parse().unwrap());
        h
    }

    #[tokio::test]
    async fn head_200_emits_single_content_length_and_no_body() {
        let cached = make_cached(b"hello world", "image/png");
        let resp = serve_from_cached(
            /* is_head */ true,
            cached,
            "\"cid123\"".to_string(),
            "public, max-age=31536000, immutable",
            "cid123",
            &empty_headers(),
        );
        assert_eq!(resp.status(), 200);
        let cl_count = resp
            .headers()
            .get_all(axum::http::header::CONTENT_LENGTH)
            .iter()
            .count();
        assert_eq!(cl_count, 1, "HEAD must emit exactly one Content-Length");
        let cl = resp
            .headers()
            .get(axum::http::header::CONTENT_LENGTH)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(cl, "11", "CL must reflect would-be GET body size");
        // v0.42: Last-Modified must be present.
        assert!(
            resp.headers().get(axum::http::header::LAST_MODIFIED).is_some(),
            "Last-Modified must be emitted on cached 200 responses",
        );
        // Body must be empty for HEAD.
        let body_bytes = to_bytes(resp.into_body(), 1024).await.unwrap();
        assert!(body_bytes.is_empty(), "HEAD response body must be empty");
    }

    #[tokio::test]
    async fn head_206_partial_emits_single_content_length_and_no_body() {
        let cached = make_cached(b"hello world", "image/png");
        let resp = serve_from_cached(
            /* is_head */ true,
            cached,
            "\"cid123\"".to_string(),
            "public, max-age=31536000, immutable",
            "cid123",
            &headers_with_range("bytes=0-4"),
        );
        assert_eq!(resp.status(), 206);
        let cl_count = resp
            .headers()
            .get_all(axum::http::header::CONTENT_LENGTH)
            .iter()
            .count();
        assert_eq!(
            cl_count, 1,
            "HEAD 206 must emit exactly one Content-Length"
        );
        let cl = resp
            .headers()
            .get(axum::http::header::CONTENT_LENGTH)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(cl, "5", "CL on HEAD 206 must reflect would-be slice size");
        // Content-Range must still be present even though body isn't —
        // that's the whole point of HEAD-vs-GET parity on metadata.
        let cr = resp
            .headers()
            .get(axum::http::header::CONTENT_RANGE)
            .expect("Content-Range required on HEAD 206")
            .to_str()
            .unwrap();
        assert_eq!(cr, "bytes 0-4/11");
        let body_bytes = to_bytes(resp.into_body(), 1024).await.unwrap();
        assert!(body_bytes.is_empty());
    }

    #[tokio::test]
    async fn get_200_includes_body_with_content_length() {
        let cached = make_cached(b"abcdef", "image/png");
        let resp = serve_from_cached(
            /* is_head */ false,
            cached,
            "\"cid\"".to_string(),
            "public, max-age=31536000, immutable",
            "cid",
            &empty_headers(),
        );
        assert_eq!(resp.status(), 200);
        let cl = resp
            .headers()
            .get(axum::http::header::CONTENT_LENGTH)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(cl, "6");
        let body_bytes = to_bytes(resp.into_body(), 1024).await.unwrap();
        assert_eq!(&body_bytes[..], b"abcdef");
    }

    #[tokio::test]
    async fn get_206_range_returns_slice() {
        let cached = make_cached(b"hello world", "image/png");
        let resp = serve_from_cached(
            false,
            cached,
            "\"cid\"".to_string(),
            "public, max-age=31536000, immutable",
            "cid",
            &headers_with_range("bytes=6-10"),
        );
        assert_eq!(resp.status(), 206);
        let cr = resp
            .headers()
            .get(axum::http::header::CONTENT_RANGE)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(cr, "bytes 6-10/11");
        let body_bytes = to_bytes(resp.into_body(), 1024).await.unwrap();
        assert_eq!(&body_bytes[..], b"world");
    }

    // --- v0.42: Last-Modified + If-Range HTTP-date -------------------

    #[tokio::test]
    async fn cached_200_emits_last_modified_in_http_date_format() {
        // The deterministic fixture timestamp is 2023-11-14 22:13:20 UTC.
        let cached = make_cached(b"hello", "image/png");
        let resp = serve_from_cached(
            false,
            cached,
            "\"cid\"".to_string(),
            "public, max-age=31536000, immutable",
            "cid",
            &empty_headers(),
        );
        let lm = resp
            .headers()
            .get(axum::http::header::LAST_MODIFIED)
            .expect("Last-Modified emitted on cached 200")
            .to_str()
            .unwrap();
        // RFC 7231 format: "Tue, 14 Nov 2023 22:13:20 GMT".
        assert!(lm.ends_with("GMT"), "HTTP-date format ends with GMT: {}", lm);
        assert!(lm.contains("2023"), "year present in fixture: {}", lm);
    }

    #[tokio::test]
    async fn if_range_matching_etag_honors_range() {
        let cached = make_cached(b"hello world", "image/png");
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("range", "bytes=0-4".parse().unwrap());
        headers.insert("if-range", "\"cid\"".parse().unwrap());
        let resp = serve_from_cached(
            false,
            cached,
            "\"cid\"".to_string(),
            "public, max-age=31536000, immutable",
            "cid",
            &headers,
        );
        // ETag matches → 206.
        assert_eq!(resp.status(), 206);
    }

    #[tokio::test]
    async fn if_range_mismatching_etag_drops_range_and_serves_full() {
        let cached = make_cached(b"hello world", "image/png");
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("range", "bytes=0-4".parse().unwrap());
        headers.insert("if-range", "\"different-cid\"".parse().unwrap());
        let resp = serve_from_cached(
            false,
            cached,
            "\"cid\"".to_string(),
            "public, max-age=31536000, immutable",
            "cid",
            &headers,
        );
        // ETag doesn't match → fall back to 200 full body.
        assert_eq!(resp.status(), 200);
    }

    #[tokio::test]
    async fn if_range_matching_http_date_honors_range() {
        // Fixture last_modified = epoch + 1_700_000_000 secs.
        let cached = make_cached(b"hello world", "image/png");
        let date_str = httpdate::fmt_http_date(
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
        );
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("range", "bytes=0-4".parse().unwrap());
        headers.insert("if-range", date_str.parse().unwrap());
        let resp = serve_from_cached(
            false,
            cached,
            "\"cid\"".to_string(),
            "public, max-age=31536000, immutable",
            "cid",
            &headers,
        );
        assert_eq!(resp.status(), 206, "matching If-Range date honors Range");
    }

    #[tokio::test]
    async fn if_range_mismatching_http_date_drops_range() {
        let cached = make_cached(b"hello world", "image/png");
        // Date one hour earlier than the fixture's last_modified.
        let date_str = httpdate::fmt_http_date(
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000 - 3600),
        );
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("range", "bytes=0-4".parse().unwrap());
        headers.insert("if-range", date_str.parse().unwrap());
        let resp = serve_from_cached(
            false,
            cached,
            "\"cid\"".to_string(),
            "public, max-age=31536000, immutable",
            "cid",
            &headers,
        );
        assert_eq!(resp.status(), 200, "stale date drops Range, serves full body");
    }

    #[test]
    fn match_if_range_no_header_returns_true() {
        // Baseline: absent If-Range means Range is unconditionally honored.
        let headers = axum::http::HeaderMap::new();
        assert!(match_if_range(&headers, "\"cid\"", None));
    }

    #[test]
    fn match_if_range_etag_succeeds_without_last_modified() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("if-range", "\"cid\"".parse().unwrap());
        // Streamed path: no last_modified available; ETag-form still works.
        assert!(match_if_range(&headers, "\"cid\"", None));
    }

    #[test]
    fn match_if_range_http_date_returns_false_without_last_modified() {
        // Streamed path: no last_modified → date-form If-Range can't match.
        let mut headers = axum::http::HeaderMap::new();
        let date_str = httpdate::fmt_http_date(std::time::UNIX_EPOCH);
        headers.insert("if-range", date_str.parse().unwrap());
        assert!(!match_if_range(&headers, "\"cid\"", None));
    }

    #[test]
    fn match_if_range_garbage_value_returns_false() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("if-range", "not-an-etag-or-date".parse().unwrap());
        // Neither matches our ETag nor parses as a date → fail closed.
        let lm = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        assert!(!match_if_range(&headers, "\"cid\"", Some(lm)));
    }

    // --- resolve_client_ip (v0.42 trusted_proxies integration) ------
    //
    // Smoke tests at the routes.rs wrapper level — the underlying
    // algorithm has exhaustive coverage in
    // `crate::trusted_proxies::tests`. Tests here verify the wrapper
    // correctly extracts the `Forwarded` + `X-Forwarded-For` headers
    // and forwards them to the resolver with the right argument
    // shape.

    use super::resolve_client_ip;
    use crate::trusted_proxies::TrustedProxies;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn sock(ip: &str, port: u16) -> SocketAddr {
        SocketAddr::new(ip.parse().unwrap(), port)
    }

    fn headers_with_xff(value: &str) -> axum::http::HeaderMap {
        let mut h = axum::http::HeaderMap::new();
        h.insert("x-forwarded-for", value.parse().unwrap());
        h
    }

    fn empty_proxies() -> TrustedProxies {
        TrustedProxies::default()
    }

    #[test]
    fn resolve_ip_uses_xff_when_peer_is_loopback() {
        let peer = sock("127.0.0.1", 50000);
        let headers = headers_with_xff("203.0.113.5");
        assert_eq!(
            resolve_client_ip(peer, &headers, &empty_proxies()),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))
        );
    }

    #[test]
    fn resolve_ip_multi_hop_returns_rightmost_untrusted() {
        // v0.42 behaviour change: with no extra trusted_proxies, the
        // walk stops at the rightmost untrusted entry (10.0.0.1 is
        // NOT in the trust set by default — only loopback is). The
        // earlier leftmost-trust behavior was unsafe in multi-proxy
        // setups where intermediates could forge the leftmost entry.
        // To recover the leftmost-original-client behavior, the
        // operator adds the intermediate proxies to trusted_proxies.
        let peer = sock("127.0.0.1", 50000);
        let headers = headers_with_xff("198.51.100.7, 203.0.113.1, 10.0.0.1");
        assert_eq!(
            resolve_client_ip(peer, &headers, &empty_proxies()),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            "without trusted_proxies, the closest hop is the safest answer",
        );
    }

    #[test]
    fn resolve_ip_multi_hop_with_trusted_intermediates_returns_client() {
        // With every intermediate proxy in trusted_proxies, the walk
        // converges on the original leftmost client.
        let peer = sock("127.0.0.1", 50000);
        let headers = headers_with_xff("198.51.100.7, 203.0.113.1, 10.0.0.1");
        let trusted = TrustedProxies::from_strings(&[
            "10.0.0.0/8".to_string(),
            "203.0.113.0/24".to_string(),
        ])
        .unwrap();
        assert_eq!(
            resolve_client_ip(peer, &headers, &trusted),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))
        );
    }

    #[test]
    fn resolve_ip_ignores_xff_when_peer_is_remote() {
        // CRITICAL SECURITY: a non-loopback, non-trusted peer's XFF
        // header is attacker-controlled and must be ignored.
        let peer = sock("203.0.113.99", 50000);
        let headers = headers_with_xff("1.2.3.4");
        assert_eq!(
            resolve_client_ip(peer, &headers, &empty_proxies()),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)),
            "XFF from non-loopback, non-trusted peer must be ignored",
        );
    }

    #[test]
    fn resolve_ip_falls_back_to_peer_when_no_xff() {
        let peer = sock("127.0.0.1", 50000);
        let headers = axum::http::HeaderMap::new();
        assert_eq!(resolve_client_ip(peer, &headers, &empty_proxies()), peer.ip());
    }

    /// l2-node 0.140.0 (round-5 S-N1): an unparseable XFF fails closed to
    /// `::` — it used to fall back to the (loopback) peer.
    #[test]
    fn resolve_ip_fails_closed_on_unparseable_xff() {
        let peer = sock("127.0.0.1", 50000);
        let headers = headers_with_xff("not-an-ip");
        assert_eq!(
            resolve_client_ip(peer, &headers, &empty_proxies()),
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
        );
    }

    #[test]
    fn resolve_ip_handles_ipv4_mapped_ipv6_loopback() {
        // Dual-stack Linux listener delivers loopback as
        // `::ffff:127.0.0.1`. The wrapper must still trust XFF.
        let peer: SocketAddr = "[::ffff:127.0.0.1]:50000".parse().unwrap();
        let headers = headers_with_xff("203.0.113.5");
        assert_eq!(
            resolve_client_ip(peer, &headers, &empty_proxies()),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
        );
    }

    #[test]
    fn resolve_ip_with_disagreeing_forwarded_and_xff_fails_closed() {
        // 0.140.0: a client-sent `Forwarded` must not override the
        // `X-Forwarded-For` a proxy appended (or vice versa) — when both
        // carry a chain and disagree the result is `::`, never either
        // header's (possibly client-chosen) answer.
        let peer = sock("127.0.0.1", 50000);
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("forwarded", "for=4.4.4.4".parse().unwrap());
        headers.insert("x-forwarded-for", "9.9.9.9".parse().unwrap());
        assert_eq!(
            resolve_client_ip(peer, &headers, &empty_proxies()),
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
        );
    }
}

#[cfg(test)]
mod edit_projection_tests {
    //! Regression guards for the read-time edit projection in
    //! `project_edited_payload`. The bug they catch: re-emitting the merged
    //! payload with `rmp_serde::to_vec` (struct → msgpack ARRAY) instead of
    //! `rmp_serde::to_vec_named` (struct → msgpack MAP). JS clients decode
    //! by field name; the array form makes every field on an edited post
    //! read `undefined` and the post renders blank in the UI.
    use crate::messages::types::{
        Attachment, ChatMessagePayload, ContentRating, NewsPostPayload, Visibility,
    };

    fn sample_news() -> NewsPostPayload {
        NewsPostPayload {
            title: "T".into(),
            content: "C".into(),
            content_rating: ContentRating::General,
            tags: vec!["a".into()],
            attachments: vec![Attachment {
                cid: "Qm".into(),
                mime_type: "image/png".into(),
                size_bytes: 1,
                filename: Some("p.png".into()),
                thumbnail_cid: None,
            }],
            visibility: Visibility::default(),
        }
    }

    fn sample_chat() -> ChatMessagePayload {
        ChatMessagePayload {
            channel_id: 1,
            content: "C".into(),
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

    #[test]
    fn news_post_reencodes_as_msgpack_map_not_array() {
        let bytes = rmp_serde::to_vec_named(&sample_news()).expect("encode named");
        // 0x80-0x8f = fixmap, 0xde = map16, 0xdf = map32. NewsPostPayload
        // has ≤15 fields so fixmap is the expected prefix. Array would be
        // 0x90-0x9f and trigger the bug this test guards.
        assert!(
            (0x80..=0x8f).contains(&bytes[0]),
            "expected msgpack map (0x80..=0x8f), got 0x{:02x} (array would be 0x90..=0x9f)",
            bytes[0]
        );
    }

    #[test]
    fn news_post_named_roundtrip_preserves_every_field() {
        let p = sample_news();
        let bytes = rmp_serde::to_vec_named(&p).expect("encode named");
        let decoded: NewsPostPayload = rmp_serde::from_slice(&bytes).expect("decode");
        assert_eq!(decoded.title, p.title);
        assert_eq!(decoded.content, p.content);
        assert_eq!(decoded.tags, p.tags);
        assert_eq!(decoded.attachments.len(), p.attachments.len());
    }

    #[test]
    fn attachments_inner_struct_is_also_map_encoded() {
        // `to_vec_named` is recursive; the nested Attachment must serialize
        // with named fields too. A partial fix that only swapped the outer
        // call but kept arrays for nested values would still render blank
        // attachments client-side.
        let bytes = rmp_serde::to_vec_named(&sample_news()).expect("encode named");
        for needle in ["cid", "mime_type", "size_bytes", "filename", "thumbnail_cid"] {
            assert!(
                bytes.windows(needle.len()).any(|w| w == needle.as_bytes()),
                "attachment field name {:?} missing from named encoding",
                needle
            );
        }
    }

    #[test]
    fn chat_message_reencodes_as_msgpack_map_not_array() {
        // ChatMessagePayload is reached via the same projection branch in
        // `project_edited_payload`; same fix applies.
        let bytes = rmp_serde::to_vec_named(&sample_chat()).expect("encode named");
        assert!(
            (0x80..=0x8f).contains(&bytes[0]) || bytes[0] == 0xde || bytes[0] == 0xdf,
            "expected msgpack map, got 0x{:02x}",
            bytes[0]
        );
    }
}

#[cfg(test)]
mod encrypted_chat_edit_projection_tests {
    //! End-to-end coverage for `project_edited_payload`'s new encrypted-
    //! ChatMessage branch (channel edit support for encrypted channels —
    //! previously DM-only). Exercises the real function against a real
    //! `Storage`, unlike `edit_projection_tests` above (which only checks
    //! the re-encoding shape).
    use super::project_edited_payload;
    use crate::messages::envelope::{Envelope, PROTOCOL_VERSION};
    use crate::messages::types::{ChatMessagePayload, ContentRating, EditPayload, MessageType};
    use crate::storage::rocks::Storage;
    use tempfile::TempDir;

    fn db() -> (Storage, TempDir) {
        let dir = TempDir::new().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        (storage, dir)
    }

    fn plaintext_chat_envelope(msg_id: [u8; 32], content: &str) -> Envelope {
        let payload = ChatMessagePayload {
            channel_id: 42,
            content: content.into(),
            content_rating: ContentRating::General,
            reply_to: None,
            mentions: vec![],
            attachments: vec![],
            enc_content: None,
            enc_nonce: None,
            key_epoch: None,
            buttons: vec![],
            via_button: false,
        };
        Envelope {
            version: PROTOCOL_VERSION,
            msg_type: MessageType::ChatMessage,
            msg_id,
            author: "klv1author00000000000000000000000000000000000000000000000000000".into(),
            timestamp: 1_000,
            lamport_ts: 0,
            payload: rmp_serde::to_vec_named(&payload).unwrap(),
            signature: Vec::new(),
            relay_path: Vec::new(),
            sig_alg: None,
            signer_pk: None,
        }
    }

    fn encrypted_chat_envelope(
        msg_id: [u8; 32],
        enc_content: Vec<u8>,
        enc_nonce: [u8; 24],
        key_epoch: u64,
    ) -> Envelope {
        let payload = ChatMessagePayload {
            channel_id: 42,
            content: "".into(),
            content_rating: ContentRating::General,
            reply_to: None,
            mentions: vec![],
            attachments: vec![],
            enc_content: Some(enc_content),
            enc_nonce: Some(enc_nonce),
            key_epoch: Some(key_epoch),
            buttons: vec![],
            via_button: false,
        };
        Envelope {
            version: PROTOCOL_VERSION,
            msg_type: MessageType::ChatMessage,
            msg_id,
            author: "klv1author00000000000000000000000000000000000000000000000000000".into(),
            timestamp: 1_000,
            lamport_ts: 0,
            payload: rmp_serde::to_vec_named(&payload).unwrap(),
            signature: Vec::new(),
            relay_path: Vec::new(),
            sig_alg: None,
            signer_pk: None,
        }
    }

    fn edit_envelope(msg_id: [u8; 32], edit: EditPayload) -> Envelope {
        Envelope {
            version: PROTOCOL_VERSION,
            msg_type: MessageType::ChatEdit,
            msg_id,
            author: "klv1author00000000000000000000000000000000000000000000000000000".into(),
            timestamp: 2_000,
            lamport_ts: 0,
            payload: rmp_serde::to_vec_named(&edit).unwrap(),
            signature: Vec::new(),
            relay_path: Vec::new(),
            sig_alg: None,
            signer_pk: None,
        }
    }

    fn base_edit(target_id: [u8; 32]) -> EditPayload {
        EditPayload {
            target_id,
            channel_id: Some(42),
            content: "".into(),
            edited_at: 3_000,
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
    fn encrypted_edit_replaces_enc_content_wholesale() {
        let (s, _dir) = db();
        let orig_id = [1u8; 32];
        let edit_id = [2u8; 32];
        s.store_message(
            &orig_id,
            &rmp_serde::to_vec_named(&encrypted_chat_envelope(orig_id, vec![9, 9, 9], [1u8; 24], 1))
                .unwrap(),
        )
        .unwrap();
        let mut edit = base_edit(orig_id);
        edit.enc_content = Some(vec![7, 7, 7, 7]);
        edit.enc_nonce = Some([2u8; 24]);
        edit.key_epoch = Some(5);
        s.store_message(&edit_id, &rmp_serde::to_vec_named(&edit_envelope(edit_id, edit)).unwrap())
            .unwrap();

        let merged = project_edited_payload(&orig_id, &edit_id, &s).expect("projection succeeds");
        let p: ChatMessagePayload = rmp_serde::from_slice(&merged).unwrap();
        assert_eq!(p.enc_content, Some(vec![7, 7, 7, 7]));
        assert_eq!(p.enc_nonce, Some([2u8; 24]));
        assert_eq!(p.key_epoch, Some(5));
        assert_eq!(p.content, "", "plaintext content must stay empty on an encrypted message");
    }

    /// Defensive fail-safe test, NOT real "omit to mean unchanged" semantics
    /// (code audit: an earlier version of this test's name/comment implied
    /// the opposite). Per protocol §3.7, an encrypted `ChatEdit` requires
    /// `key_epoch` to always be `Some(_)` — `validate_chat_edit` rejects
    /// `None` outright, so `process_message` can never produce the payload
    /// this test constructs. This test reaches the state only by writing
    /// directly into `Storage`, bypassing validation entirely, to confirm
    /// `project_edited_payload` still degrades safely (falls back to the
    /// original's epoch rather than corrupting the merged payload) if some
    /// future write path — sync, federation, backfill, a bug — ever manages
    /// to store an edit envelope validation would have rejected.
    #[test]
    fn encrypted_edit_with_a_validation_bypassing_missing_key_epoch_falls_back_to_the_original() {
        let (s, _dir) = db();
        let orig_id = [1u8; 32];
        let edit_id = [2u8; 32];
        s.store_message(
            &orig_id,
            &rmp_serde::to_vec_named(&encrypted_chat_envelope(orig_id, vec![9, 9, 9], [1u8; 24], 3))
                .unwrap(),
        )
        .unwrap();
        let mut edit = base_edit(orig_id);
        edit.enc_content = Some(vec![7, 7, 7]);
        edit.enc_nonce = Some([2u8; 24]);
        edit.key_epoch = None; // only reachable by bypassing validate_chat_edit, see doc comment above
        s.store_message(&edit_id, &rmp_serde::to_vec_named(&edit_envelope(edit_id, edit)).unwrap())
            .unwrap();

        let merged = project_edited_payload(&orig_id, &edit_id, &s).expect("projection succeeds");
        let p: ChatMessagePayload = rmp_serde::from_slice(&merged).unwrap();
        assert_eq!(p.key_epoch, Some(3), "epoch must carry over from the original when the edit omits it");
    }

    #[test]
    fn encrypted_edit_against_a_plaintext_original_is_rejected() {
        let (s, _dir) = db();
        let orig_id = [1u8; 32];
        let edit_id = [2u8; 32];
        s.store_message(
            &orig_id,
            &rmp_serde::to_vec_named(&plaintext_chat_envelope(orig_id, "hello")).unwrap(),
        )
        .unwrap();
        let mut edit = base_edit(orig_id);
        edit.enc_content = Some(vec![7, 7, 7]);
        edit.enc_nonce = Some([2u8; 24]);
        edit.key_epoch = Some(1);
        s.store_message(&edit_id, &rmp_serde::to_vec_named(&edit_envelope(edit_id, edit)).unwrap())
            .unwrap();

        // Must fail closed (None → caller blanks the payload), never silently
        // wipe the plaintext original's content to empty without ever
        // applying any real encryption.
        assert!(project_edited_payload(&orig_id, &edit_id, &s).is_none());
    }

    /// LEGACY COMPATIBILITY, not a fail-safe: every node before v0.133.0
    /// accepted a plaintext `ChatEdit` against an encrypted original with no
    /// shape check at all, and that `EDIT_HISTORY` row is permanent. Every
    /// node before this version projected it by leaving `content`/
    /// `enc_content` untouched (a no-op — every compliant client prefers
    /// `enc_content` when present) while STILL applying the edit's
    /// `attachments`/`buttons` overrides, exactly like any other edit — those
    /// two fields are plaintext-even-when-encrypted (spec §3.7) and were
    /// never gated on ciphertext shape. Since `authorize_edit_delete` now
    /// rejects this shape combination for every NEW edit, this projection
    /// path can only be reached by a row that predates v0.133.0 — so it must
    /// keep reproducing that exact historical behavior. Two things this test
    /// guards against, both found by the security audit (round 2 and round
    /// 3 respectively): (a) BLOCKING — naively returning `None` here would
    /// newly and permanently blank every such legacy message, network-wide,
    /// the instant this version is deployed; (b) an early-return that skips
    /// content ONLY WITHOUT falling through to the attachments/buttons
    /// overrides would silently UNDO a legacy edit's real effect — restoring
    /// an attachment the user had deleted, or re-arming a bot's button row
    /// it had deliberately cleared.
    #[test]
    fn plaintext_edit_against_an_encrypted_original_is_a_legacy_noop_not_a_blank() {
        let (s, _dir) = db();
        let orig_id = [1u8; 32];
        let edit_id = [2u8; 32];
        s.store_message(
            &orig_id,
            &rmp_serde::to_vec_named(&encrypted_chat_envelope(orig_id, vec![9, 9, 9], [1u8; 24], 1))
                .unwrap(),
        )
        .unwrap();
        let mut edit = base_edit(orig_id);
        edit.content = "surprise plaintext".into();
        // Even a legacy shape-mismatched edit applied its attachments/buttons
        // overrides on every pre-v0.133.0 node — this must still happen.
        edit.attachments = Some(vec![]); // clears whatever the original had
        edit.buttons = Some(vec![crate::messages::types::ButtonRow {
            buttons: vec![crate::messages::types::MessageButton {
                label: "1h".into(),
                command: "/c BTC 1h".into(),
            }],
        }]);
        s.store_message(&edit_id, &rmp_serde::to_vec_named(&edit_envelope(edit_id, edit)).unwrap())
            .unwrap();

        let merged = project_edited_payload(&orig_id, &edit_id, &s)
            .expect("legacy plaintext-edit-vs-encrypted-original must project as a no-op, not blank");
        let p: ChatMessagePayload = rmp_serde::from_slice(&merged).unwrap();
        assert_eq!(p.enc_content, Some(vec![9, 9, 9]), "original ciphertext must survive untouched");
        assert!(p.attachments.is_empty(), "attachments override must still apply for a legacy edit");
        assert_eq!(p.buttons.len(), 1, "buttons override must still apply for a legacy edit");
        assert_eq!(p.buttons[0].buttons[0].label, "1h");
        assert_eq!(p.enc_nonce, Some([1u8; 24]));
        assert_eq!(p.key_epoch, Some(1));
        assert_eq!(p.content, "", "the legacy edit's plaintext content must never be applied");
    }

    #[test]
    fn plaintext_edit_against_a_plaintext_original_is_unaffected_by_the_new_branch() {
        // Regression guard: the mismatch check must not fire for the
        // ordinary, already-shipped plaintext-edits-plaintext case.
        let (s, _dir) = db();
        let orig_id = [1u8; 32];
        let edit_id = [2u8; 32];
        s.store_message(
            &orig_id,
            &rmp_serde::to_vec_named(&plaintext_chat_envelope(orig_id, "hello")).unwrap(),
        )
        .unwrap();
        let mut edit = base_edit(orig_id);
        edit.content = "hello, edited".into();
        s.store_message(&edit_id, &rmp_serde::to_vec_named(&edit_envelope(edit_id, edit)).unwrap())
            .unwrap();

        let merged = project_edited_payload(&orig_id, &edit_id, &s).expect("projection succeeds");
        let p: ChatMessagePayload = rmp_serde::from_slice(&merged).unwrap();
        assert_eq!(p.content, "hello, edited");
        assert_eq!(p.enc_content, None);
    }
}

#[cfg(test)]
mod bootstrap_candidates_tests {
    use super::{
        extract_peer_id, merge_candidates, sanitize_multiaddr_str, source_rank, CandidateEntry,
    };

    // Real-shaped peer_id (the production default in `default_bootstrap_nodes()`).
    const REAL_PEER_ID: &str = "12D3KooWNx9TnsmVQux3fMm6sUUe5tFdeXjECUSyDqYtYfsbt3Mo";

    fn entry(multiaddr: &str, last: Option<u64>, source: &'static str) -> CandidateEntry {
        let transport = crate::chain::sc_views::classify_transport(multiaddr).as_str();
        CandidateEntry {
            multiaddr: multiaddr.to_string(),
            peer_id: extract_peer_id(multiaddr),
            last_anchor_at: last,
            source,
            paused: false,
            owner_address: if source == "sc" {
                Some("klv1testowner".to_string())
            } else {
                None
            },
            transport,
        }
    }

    #[test]
    fn merge_unions_book_config_sc() {
        let book = vec![entry(
            &format!("/dns4/a.org/tcp/41720/p2p/{}", REAL_PEER_ID),
            None,
            "book",
        )];
        let config = vec![entry(
            &format!("/dns4/b.org/tcp/41720/p2p/{}", REAL_PEER_ID),
            None,
            "config",
        )];
        let sc = vec![entry(
            &format!("/dns4/c.org/tcp/41720/p2p/{}", REAL_PEER_ID),
            Some(1000),
            "sc",
        )];
        let out = merge_candidates(book, config, sc);
        assert_eq!(out.len(), 3);
        // SC has the only non-null last_anchor_at; appears first.
        assert_eq!(out[0]["source"], "sc");
    }

    #[test]
    fn merge_dedupes_by_peer_id_prefers_freshest() {
        // Same multiaddr in book and SC — collapses to one entry.
        // SC has the higher `last_anchor_at` so it wins.
        let addr = format!("/dns4/x.org/tcp/41720/p2p/{}", REAL_PEER_ID);
        let book = vec![entry(&addr, None, "book")];
        let sc = vec![entry(&addr, Some(2000), "sc")];
        let out = merge_candidates(book, Vec::new(), sc);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["source"], "sc");
        assert_eq!(out[0]["last_anchor_at"], 2000);
    }

    #[test]
    fn merge_tie_breaks_on_source_rank_sc_over_book() {
        // Same multiaddr, both with last_anchor_at = 0 (book is None,
        // SC has Some(0) which normalises to 0). SC wins by source rank.
        let addr = format!("/dns4/y.org/tcp/41720/p2p/{}", REAL_PEER_ID);
        let book = vec![entry(&addr, None, "book")];
        let sc = vec![entry(&addr, Some(0), "sc")];
        let out = merge_candidates(book, Vec::new(), sc);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["source"], "sc");
    }

    #[test]
    fn merge_preserves_tcp_and_quic_for_same_peer_id() {
        // Same peer_id, different transports — both retained because
        // SDK consumers want to dial either.
        let tcp = format!("/dns4/z.org/tcp/41720/p2p/{}", REAL_PEER_ID);
        let quic = format!("/dns4/z.org/udp/41720/quic-v1/p2p/{}", REAL_PEER_ID);
        let sc = vec![entry(&tcp, Some(1000), "sc"), entry(&quic, Some(1000), "sc")];
        let out = merge_candidates(Vec::new(), Vec::new(), sc);
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn merge_caps_at_256() {
        let sc: Vec<CandidateEntry> = (0..300)
            .map(|i| CandidateEntry {
                // Multiaddrs are distinct strings — peer_id parsing
                // can fail (test fixture); dedupe is by multiaddr
                // string so distinctness is what matters.
                multiaddr: format!("/dns4/host{}.org/tcp/41720", i),
                peer_id: None,
                last_anchor_at: Some(1000 + i as u64),
                source: "sc",
                paused: false,
                owner_address: Some("klv1testowner".to_string()),
                transport: "clearnet",
            })
            .collect();
        let out = merge_candidates(Vec::new(), Vec::new(), sc);
        assert_eq!(out.len(), 256);
        // After sort, the highest last_anchor_at (1299) is first.
        assert_eq!(out[0]["last_anchor_at"], 1299);
    }

    #[test]
    fn merge_orders_nulls_after_timestamps_book_before_config() {
        let book = vec![CandidateEntry {
            multiaddr: "/dns4/book.org/tcp/41720".to_string(),
            peer_id: None,
            last_anchor_at: None,
            source: "book",
            paused: false,
            owner_address: None,
            transport: "clearnet",
        }];
        let config = vec![CandidateEntry {
            multiaddr: "/dns4/cfg.org/tcp/41720".to_string(),
            peer_id: None,
            last_anchor_at: None,
            source: "config",
            paused: false,
            owner_address: None,
            transport: "clearnet",
        }];
        let sc = vec![CandidateEntry {
            multiaddr: "/dns4/sc.org/tcp/41720".to_string(),
            peer_id: None,
            last_anchor_at: Some(1000),
            source: "sc",
            paused: false,
            owner_address: Some("klv1testowner".to_string()),
            transport: "clearnet",
        }];
        let out = merge_candidates(book, config, sc);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0]["source"], "sc"); // non-null timestamp first
        assert_eq!(out[1]["source"], "book"); // then book (rank 1)
        assert_eq!(out[2]["source"], "config"); // then config (rank 0)
    }

    #[test]
    fn merge_emits_owner_address_only_for_sc_entries() {
        let book = vec![CandidateEntry {
            multiaddr: "/dns4/book.org/tcp/41720".to_string(),
            peer_id: None,
            last_anchor_at: None,
            source: "book",
            paused: false,
            owner_address: None,
            transport: "clearnet",
        }];
        let sc = vec![CandidateEntry {
            multiaddr: "/dns4/sc.org/tcp/41720".to_string(),
            peer_id: None,
            last_anchor_at: Some(1000),
            source: "sc",
            paused: false,
            owner_address: Some("klv1ownerxyz".to_string()),
            transport: "clearnet",
        }];
        let out = merge_candidates(book, Vec::new(), sc);
        // SC entry is first (non-null last_anchor_at).
        assert_eq!(out[0]["owner_address"], "klv1ownerxyz");
        // Book entry must NOT carry owner_address (absent, not null).
        assert!(out[1].get("owner_address").is_none());
    }

    #[test]
    fn sanitize_rejects_oversized_multiaddr() {
        let big = "x".repeat(257);
        assert!(!sanitize_multiaddr_str(&big));
    }

    #[test]
    fn sanitize_rejects_control_chars() {
        assert!(!sanitize_multiaddr_str("/dns4/x.org\n/tcp/41720"));
        assert!(!sanitize_multiaddr_str("/dns4/x.org\x00/tcp/41720"));
        assert!(!sanitize_multiaddr_str("/dns4/x.org\x7f/tcp/41720"));
    }

    #[test]
    fn sanitize_accepts_normal_multiaddr() {
        let addr = format!("/dns4/x.org/tcp/41720/p2p/{}", REAL_PEER_ID);
        assert!(sanitize_multiaddr_str(&addr));
    }

    #[test]
    fn extract_peer_id_returns_p2p_suffix() {
        let addr = format!("/dns4/x.org/tcp/41720/p2p/{}", REAL_PEER_ID);
        assert_eq!(extract_peer_id(&addr), Some(REAL_PEER_ID.to_string()));
    }

    #[test]
    fn extract_peer_id_returns_none_without_p2p() {
        assert_eq!(extract_peer_id("/dns4/x.org/tcp/41720"), None);
    }

    #[test]
    fn extract_peer_id_returns_none_for_malformed() {
        assert_eq!(extract_peer_id("not a multiaddr"), None);
    }

    #[test]
    fn source_rank_orders_sc_over_book_over_config() {
        assert!(source_rank("sc") > source_rank("book"));
        assert!(source_rank("book") > source_rank("config"));
    }
}

#[cfg(test)]
mod channel_resubscribe_tests {
    use super::channel_id_for_resubscribe;
    use crate::messages::envelope::Envelope;
    use crate::messages::types::{
        ChannelCreatePayload, ChannelJoinPayload, ChannelType, ContentRating, MessageType,
        ModerationPolicy,
    };

    fn envelope(msg_type: MessageType, payload: Vec<u8>) -> Envelope {
        Envelope {
            version: 1,
            msg_type,
            msg_id: [0u8; 32],
            author: "klv1test".to_string(),
            timestamp: 0,
            lamport_ts: 0,
            payload,
            signature: Vec::new(),
            relay_path: Vec::new(),
            sig_alg: None,
            signer_pk: None,
        }
    }

    #[test]
    fn channel_create_yields_its_channel_id() {
        let payload = ChannelCreatePayload {
            channel_id: 4242,
            slug: "test".to_string(),
            channel_type: ChannelType::Private,
            display_name: None,
            description: None,
            content_rating: ContentRating::General,
            moderation: ModerationPolicy { admins: Vec::new(), rules: None },
            encryption_enabled: Some(true),
            history_visibility: None,
            id_derivation_ts: None,
        };
        let env = envelope(MessageType::ChannelCreate, rmp_serde::to_vec(&payload).unwrap());
        assert_eq!(channel_id_for_resubscribe(&env), Some(4242));
    }

    #[test]
    fn channel_join_yields_its_channel_id() {
        let payload = ChannelJoinPayload { channel_id: 777, invite: None };
        let env = envelope(MessageType::ChannelJoin, rmp_serde::to_vec(&payload).unwrap());
        assert_eq!(channel_id_for_resubscribe(&env), Some(777));
    }

    #[test]
    fn unrelated_message_type_yields_none() {
        let env = envelope(MessageType::ChatMessage, Vec::new());
        assert_eq!(channel_id_for_resubscribe(&env), None);
    }

    #[test]
    fn channel_create_with_corrupt_payload_yields_none() {
        let env = envelope(MessageType::ChannelCreate, vec![0xff, 0x00, 0x01]);
        assert_eq!(channel_id_for_resubscribe(&env), None);
    }
}

#[cfg(test)]
mod gossip_bridge_tests {
    use super::gossip_topic_for_envelope;
    use crate::messages::envelope::Envelope;
    use crate::messages::types::{
        ChannelAddModeratorPayload, ChannelInvitePayload, ChannelMutePayload,
        ChannelRemoveModeratorPayload, ChannelUnbanPayload, ChannelUnmutePayload,
        CounterVotePayload, DeletePayload, DeletionRequestPayload, DeletionType,
        DeviceRevocationPayload, EditPayload, FollowPayload, MessageType,
        ModeratorPermissions, NewsCommentPayload, NewsRepostPayload, ReactionPayload,
        ReportPayload, ReportReason, ReportTarget, UnfollowPayload,
    };

    fn envelope(msg_type: MessageType, payload: Vec<u8>) -> Envelope {
        Envelope {
            version: crate::messages::envelope::PROTOCOL_VERSION,
            msg_type,
            msg_id: [0u8; 32],
            author: "klv1test".to_string(),
            timestamp: 0,
            lamport_ts: 0,
            payload,
            signature: Vec::new(),
            relay_path: Vec::new(),
            sig_alg: None,
            signer_pk: None,
        }
    }

    #[test]
    fn positional_array_join_with_invite_and_invite_route_correctly() {
        // Security audit W7 (recurring shape #20): a narrower probe struct
        // failed on these positional-array forms and the message never
        // gossiped.
        let cid: u64 = (1 << 40) + 9;
        let join = envelope(MessageType::ChannelJoin, rmp_serde::to_vec(&(cid, vec![1u8, 2, 3])).unwrap());
        assert_eq!(
            gossip_topic_for_envelope(&join, "testnet"),
            Some(crate::network::gossip::channel_topic("testnet", cid)),
        );
        let old_join = envelope(MessageType::ChannelJoin, rmp_serde::to_vec(&(cid,)).unwrap());
        assert_eq!(
            gossip_topic_for_envelope(&old_join, "testnet"),
            Some(crate::network::gossip::channel_topic("testnet", cid)),
        );
        let inv5 = (cid, "klv1invitee".to_string(), Option::<String>::None, Some(5u64), Some(vec![9u8]));
        let invite = envelope(MessageType::ChannelInvite, rmp_serde::to_vec(&inv5).unwrap());
        assert_eq!(
            gossip_topic_for_envelope(&invite, "testnet"),
            Some(crate::network::gossip::dm_topic("testnet", "klv1invitee")),
        );
    }

    #[test]
    fn news_reaction_gossips_on_news_global_topic() {
        // Regression (audit final pre-mainnet W28): NewsReaction propagated
        // by NO mechanism (no bridge arm, excluded from news_sync's
        // is_news_type), so reaction counts on every other node stayed
        // permanently 0.
        let payload = ReactionPayload {
            target_id: [3u8; 32],
            channel_id: None,
            emoji: "🔥".to_string(),
            remove: false,
        };
        let env = envelope(MessageType::NewsReaction, rmp_serde::to_vec(&payload).unwrap());
        assert_eq!(
            gossip_topic_for_envelope(&env, "testnet"),
            Some(crate::network::gossip::topic_news_global("testnet")),
        );
    }

    #[test]
    fn news_edit_delete_comment_repost_gossip_on_news_global_topic() {
        // Regression (audit final pre-mainnet W29): the bridge only ever
        // gossiped NewsPost — edits/comments/reposts made after a node had
        // already synced a post's history never arrived on any other node.
        let edit = EditPayload {
            target_id: [4u8; 32],
            channel_id: None,
            content: "edited".to_string(),
            edited_at: 1_700_000_000_000,
            title: None,
            tags: None,
            attachments: None,
            buttons: None,
            enc_content: None,
            enc_nonce: None,
            key_epoch: None,
        };
        let env = envelope(MessageType::NewsEdit, rmp_serde::to_vec(&edit).unwrap());
        assert_eq!(
            gossip_topic_for_envelope(&env, "testnet"),
            Some(crate::network::gossip::topic_news_global("testnet")),
        );

        let delete = DeletePayload { target_id: [5u8; 32], channel_id: None };
        let env = envelope(MessageType::NewsDelete, rmp_serde::to_vec(&delete).unwrap());
        assert_eq!(
            gossip_topic_for_envelope(&env, "testnet"),
            Some(crate::network::gossip::topic_news_global("testnet")),
        );

        let comment = NewsCommentPayload {
            post_id: [6u8; 32],
            content: "nice post".to_string(),
            reply_to: None,
            mentions: Vec::new(),
            attachments: Vec::new(),
        };
        let env = envelope(MessageType::NewsComment, rmp_serde::to_vec(&comment).unwrap());
        assert_eq!(
            gossip_topic_for_envelope(&env, "testnet"),
            Some(crate::network::gossip::topic_news_global("testnet")),
        );

        let repost = NewsRepostPayload {
            original_id: [7u8; 32],
            original_author: "klv1author".to_string(),
            comment: None,
        };
        let env = envelope(MessageType::NewsRepost, rmp_serde::to_vec(&repost).unwrap());
        assert_eq!(
            gossip_topic_for_envelope(&env, "testnet"),
            Some(crate::network::gossip::topic_news_global("testnet")),
        );
    }

    #[test]
    fn follow_and_unfollow_gossip_on_profile_topic() {
        // Regression (audit final pre-mainnet W24, spec CCS#1): 0x30
        // (ProfileUpdate) got a bridge arm in 0.82.6 but 0x34/0x35 didn't,
        // so cross-node follower graphs went permanently stale after the
        // one-shot identity_sync pull.
        let follow = FollowPayload { target: "klv1target".to_string() };
        let env = envelope(MessageType::Follow, rmp_serde::to_vec(&follow).unwrap());
        assert_eq!(
            gossip_topic_for_envelope(&env, "testnet"),
            Some(crate::network::gossip::topic_profile("testnet")),
        );

        let unfollow = UnfollowPayload { target: "klv1target".to_string() };
        let env = envelope(MessageType::Unfollow, rmp_serde::to_vec(&unfollow).unwrap());
        assert_eq!(
            gossip_topic_for_envelope(&env, "testnet"),
            Some(crate::network::gossip::topic_profile("testnet")),
        );
    }

    #[test]
    fn device_revocation_gossips_network_wide() {
        // Regression (audit final pre-mainnet C3): DeviceRevocation had no
        // bridge arm, so a revoked/stolen device stayed valid on every node
        // that hadn't independently caught up via chain-scan or a
        // once-per-process identity_sync pull. Must land on the same
        // network-wide topic as DeviceDelegation (register_device already
        // propagates for free — revoke must too).
        let payload = DeviceRevocationPayload {
            device_pub_key: "aa".repeat(32),
        };
        let env = envelope(MessageType::DeviceRevocation, rmp_serde::to_vec(&payload).unwrap());
        assert_eq!(
            gossip_topic_for_envelope(&env, "testnet"),
            Some(crate::network::gossip::topic_network("testnet")),
        );
    }

    #[test]
    fn report_and_counter_vote_gossip_network_wide() {
        // Regression (audit final pre-mainnet W22, spec 07-moderation §3.1/
        // §3.2): neither had a bridge arm, so distributed moderation scoring
        // was structurally impossible — each node only ever tallied its own
        // locally-received reports/votes.
        let report = ReportPayload {
            target_type: ReportTarget::Message,
            target_id: [1u8; 32],
            reason: ReportReason::Spam,
            details: None,
        };
        let env = envelope(MessageType::Report, rmp_serde::to_vec(&report).unwrap());
        assert_eq!(
            gossip_topic_for_envelope(&env, "testnet"),
            Some(crate::network::gossip::topic_network("testnet")),
        );

        let vote = CounterVotePayload { target_id: [2u8; 32] };
        let env = envelope(MessageType::CounterVote, rmp_serde::to_vec(&vote).unwrap());
        assert_eq!(
            gossip_topic_for_envelope(&env, "testnet"),
            Some(crate::network::gossip::topic_network("testnet")),
        );
    }

    #[test]
    fn deletion_request_gossips_network_wide() {
        // Regression (audit final pre-mainnet W23, spec 08-compliance §3.5):
        // no bridge arm meant right-to-erasure only ever reached the home
        // node — every other node kept serving "deleted" content forever.
        let payload = DeletionRequestPayload {
            delete_type: DeletionType::AllUserContent,
            target_id: None,
        };
        let env = envelope(MessageType::DeletionRequest, rmp_serde::to_vec(&payload).unwrap());
        assert_eq!(
            gossip_topic_for_envelope(&env, "testnet"),
            Some(crate::network::gossip::topic_network("testnet")),
        );
    }

    #[test]
    fn deletion_type_wire_encoding_is_variant_name_not_discriminant() {
        // Regression: rmp-serde's DEFAULT unit-enum encoding is the variant
        // NAME string, but it also silently ACCEPTS a plain integer on
        // decode — as the 0-based DECLARATION-ORDER index, NOT the
        // `#[repr(u8)]` explicit discriminant. `SingleMessage = 0x01` but
        // serde index 0; `AllUserContent = 0x02` but serde index 1. A client
        // that sent the numeric discriminant (1 for SingleMessage) would
        // silently decode as AllUserContent (wrong-content deleted). Locks
        // in that sdk-js's `buildDeletionRequest` MUST send the string name
        // (verified empirically before writing the client fix — see
        // audit-campaign memory).
        assert_eq!(
            rmp_serde::from_slice::<DeletionType>(&rmp_serde::to_vec(&0u8).unwrap()).unwrap(),
            DeletionType::SingleMessage,
            "numeric 0 (serde index) decodes to SingleMessage, NOT its discriminant 1",
        );
        assert_eq!(
            rmp_serde::from_slice::<DeletionType>(&rmp_serde::to_vec(&1u8).unwrap()).unwrap(),
            DeletionType::AllUserContent,
            "numeric 1 (serde index) decodes to AllUserContent, NOT SingleMessage's discriminant",
        );
        // The string name (what the SDK actually sends) round-trips unambiguously.
        assert_eq!(
            rmp_serde::from_slice::<DeletionType>(
                &rmp_serde::to_vec(&DeletionType::SingleMessage).unwrap()
            )
            .unwrap(),
            DeletionType::SingleMessage,
        );
    }

    #[test]
    fn moderator_and_unban_gossip_on_channel_topic() {
        // Regression (audit final pre-mainnet W25): AddModerator (0x14),
        // RemoveModerator (0x15), and Unban (0x18) had NO bridge arm at all
        // (unlike Kick/Ban/Pin/Unpin/Update in the same match block), so mod
        // grants and unbans stayed host-node-local — which node a client
        // happened to call decided whether the action was network-wide.
        // (Invite/0x1B moved to its own dm_topic test below — see
        // `channel_invite_gossips_on_invitee_dm_topic`.)
        let add_mod = ChannelAddModeratorPayload {
            channel_id: 42,
            target_user: "klv1target".to_string(),
            permissions: ModeratorPermissions {
                can_mute: true,
                can_kick: false,
                can_ban: false,
                can_pin: true,
                can_edit_info: false,
                can_delete_msgs: false,
            },
        };
        let env = envelope(
            MessageType::ChannelAddModerator,
            rmp_serde::to_vec_named(&add_mod).unwrap(),
        );
        assert_eq!(
            gossip_topic_for_envelope(&env, "testnet"),
            Some(crate::network::gossip::channel_topic("testnet", 42)),
        );

        let remove_mod = ChannelRemoveModeratorPayload {
            channel_id: 42,
            target_user: "klv1target".to_string(),
        };
        let env = envelope(
            MessageType::ChannelRemoveModerator,
            rmp_serde::to_vec_named(&remove_mod).unwrap(),
        );
        assert_eq!(
            gossip_topic_for_envelope(&env, "testnet"),
            Some(crate::network::gossip::channel_topic("testnet", 42)),
        );

        let unban = ChannelUnbanPayload {
            channel_id: 42,
            target_user: "klv1target".to_string(),
        };
        let env = envelope(MessageType::ChannelUnban, rmp_serde::to_vec_named(&unban).unwrap());
        assert_eq!(
            gossip_topic_for_envelope(&env, "testnet"),
            Some(crate::network::gossip::channel_topic("testnet", 42)),
        );

    }

    #[test]
    fn channel_invite_gossips_on_invitee_dm_topic() {
        // Cross-node private-channel invite fix: routing Invite to the
        // channel topic meant a node had to already be SUBSCRIBED (i.e.
        // have already federated the channel) to ever see it — never true
        // for a brand-new private channel. dm_topic reaches the invited
        // wallet's home node regardless of whether it knows the channel.
        let invite = ChannelInvitePayload {
            channel_id: 42,
            target_user: "klv1target".to_string(),
            anchor_node: Some("https://host.example".to_string()),
            expires_at: None,
            inviter_grant: None,
        };
        let env = envelope(MessageType::ChannelInvite, rmp_serde::to_vec_named(&invite).unwrap());
        assert_eq!(
            gossip_topic_for_envelope(&env, "testnet"),
            Some(crate::network::gossip::dm_topic("testnet", "klv1target")),
        );
    }

    #[test]
    fn dm_reaction_gossips_on_dm_topic() {
        // Regression (audit final pre-mainnet W27): DirectMessageReaction had
        // NO bridge arm — a DM reaction only ever reached the sender's own
        // node. Wire shape matches sdk-js's `dmReactionPayload` (target_id +
        // recipient + conversation_id + emoji + remove), decoded here with a
        // minimal struct since `ReactionPayload` itself has no `recipient`
        // field (that's carried alongside it on the wire, same as
        // DirectMessage/Edit/Delete's `RecipientExtract` pattern).
        #[derive(serde::Serialize)]
        struct WireDmReaction {
            target_id: [u8; 32],
            recipient: String,
            conversation_id: [u8; 32],
            emoji: String,
            remove: bool,
        }
        let payload = WireDmReaction {
            target_id: [9u8; 32],
            recipient: "klv1recipient".to_string(),
            conversation_id: [8u8; 32],
            emoji: "👍".to_string(),
            remove: false,
        };
        let env = envelope(
            MessageType::DirectMessageReaction,
            rmp_serde::to_vec_named(&payload).unwrap(),
        );
        assert_eq!(
            gossip_topic_for_envelope(&env, "testnet"),
            Some(crate::network::gossip::dm_topic("testnet", "klv1recipient")),
        );
    }

    #[test]
    fn channel_mute_and_unmute_gossip_on_channel_topic() {
        // Regression (audit W30): ChannelMute had NO bridge arm at all
        // (unlike Kick/Ban in the same match block) — a mute never
        // propagated off the host node via any path. ChannelUnmute is new
        // (0x43); must gossip identically so a reversal reaches every node
        // too, not just the one that received the unmute.
        let mute = ChannelMutePayload {
            channel_id: 42,
            target_user: "klv1target".to_string(),
            duration_secs: 0,
            reason: None,
        };
        let env = envelope(MessageType::ChannelMute, rmp_serde::to_vec_named(&mute).unwrap());
        assert_eq!(
            gossip_topic_for_envelope(&env, "testnet"),
            Some(crate::network::gossip::channel_topic("testnet", 42)),
        );

        let unmute = ChannelUnmutePayload {
            channel_id: 42,
            target_user: "klv1target".to_string(),
        };
        let env =
            envelope(MessageType::ChannelUnmute, rmp_serde::to_vec_named(&unmute).unwrap());
        assert_eq!(
            gossip_topic_for_envelope(&env, "testnet"),
            Some(crate::network::gossip::channel_topic("testnet", 42)),
        );
    }

    #[test]
    fn settings_sync_and_key_vault_sync_gossip_on_profile_topic() {
        // 0.125.0: both per-wallet opaque blobs now replicate across the mesh
        // (rides `topic_profile` with ProfileUpdate/Follow/Unfollow) so a device
        // on a different node than the writer still sees the same settings and
        // can restore its key vault from any node. Before this they fell through
        // to `_ => None` — stored only on the node that received the upload.
        use crate::messages::types::{KeyVaultSyncPayload, SettingsSyncPayload};

        let settings = SettingsSyncPayload {
            encrypted_settings: vec![1, 2, 3],
            nonce: [0u8; 12],
            key_epoch: 0,
            updated_at: 123,
        };
        let env = envelope(
            MessageType::SettingsSync,
            rmp_serde::to_vec_named(&settings).unwrap(),
        );
        assert_eq!(
            gossip_topic_for_envelope(&env, "testnet"),
            Some(crate::network::gossip::topic_profile("testnet")),
        );

        let vault = KeyVaultSyncPayload {
            encrypted_vault: vec![4, 5, 6],
            nonce: [0u8; 24],
            format_version: 1,
            updated_at: 456,
        };
        let env = envelope(
            MessageType::KeyVaultSync,
            rmp_serde::to_vec_named(&vault).unwrap(),
        );
        assert_eq!(
            gossip_topic_for_envelope(&env, "testnet"),
            Some(crate::network::gossip::topic_profile("testnet")),
        );

        // Vault v2 (0x3A, l2-node 0.156.0) rides the same topic.
        let v2 = crate::messages::types::KeyVaultSyncV2Payload {
            header: vec![1],
            nonce: [0u8; 24],
            encrypted_vault: vec![7; 16],
            format_version: 2,
            updated_at: 789,
        };
        let env = envelope(MessageType::KeyVaultSyncV2, rmp_serde::to_vec_named(&v2).unwrap());
        assert_eq!(
            gossip_topic_for_envelope(&env, "testnet"),
            Some(crate::network::gossip::topic_profile("testnet")),
        );
    }
}

#[cfg(test)]
mod w37_news_item_visible_tests {
    //! Audit W37: `news_item_visible` gates `list_news`/`get_news_post`/
    //! `get_user_posts`. Only exercises the pure predicate — the actual
    //! HTTP handlers are covered by the storage-level
    //! `news_followers_visibility_tests` (rocks.rs) plus the news-sync
    //! backfill tests (network::news_sync::w37_followers_visibility_tests).
    use super::news_item_visible;
    use crate::messages::envelope::Envelope;
    use crate::storage::schema::cf;
    use crate::messages::types::{
        MessageType, NewsCommentPayload, NewsPostPayload, NewsRepostPayload, Visibility,
    };
    use crate::storage::identity::IdentityResolver;
    use crate::storage::rocks::Storage;
    use tempfile::TempDir;

    fn news_envelope(author: &str, msg_id: [u8; 32], visibility: Visibility) -> Envelope {
        let payload = NewsPostPayload {
            title: "headline".to_string(),
            content: "body".to_string(),
            content_rating: Default::default(),
            tags: vec![],
            attachments: vec![],
            visibility,
        };
        Envelope {
            version: crate::messages::envelope::PROTOCOL_VERSION,
            msg_type: MessageType::NewsPost,
            msg_id,
            author: author.to_string(),
            timestamp: 1_000,
            lamport_ts: 0,
            payload: rmp_serde::to_vec_named(&payload).unwrap(),
            signature: Vec::new(),
            relay_path: Vec::new(),
            sig_alg: None,
            signer_pk: None,
        }
    }

    fn comment_envelope(author: &str, post_id: [u8; 32]) -> Envelope {
        let payload = NewsCommentPayload {
            post_id,
            content: "leaked comment content".to_string(),
            reply_to: None,
            mentions: vec![],
            attachments: vec![],
        };
        Envelope {
            version: crate::messages::envelope::PROTOCOL_VERSION,
            msg_type: MessageType::NewsComment,
            msg_id: [2u8; 32],
            author: author.to_string(),
            timestamp: 1_100,
            lamport_ts: 0,
            payload: rmp_serde::to_vec_named(&payload).unwrap(),
            signature: Vec::new(),
            relay_path: Vec::new(),
            sig_alg: None,
            signer_pk: None,
        }
    }

    fn repost_envelope(author: &str, original_id: [u8; 32], original_author: &str) -> Envelope {
        let payload = NewsRepostPayload {
            original_id,
            original_author: original_author.to_string(),
            comment: Some("leaked quote-repost content".to_string()),
        };
        Envelope {
            version: crate::messages::envelope::PROTOCOL_VERSION,
            msg_type: MessageType::NewsRepost,
            msg_id: [3u8; 32],
            author: author.to_string(),
            timestamp: 1_200,
            lamport_ts: 0,
            payload: rmp_serde::to_vec_named(&payload).unwrap(),
            signature: Vec::new(),
            relay_path: Vec::new(),
            sig_alg: None,
            signer_pk: None,
        }
    }

    fn db() -> (Storage, IdentityResolver, TempDir) {
        let dir = TempDir::new().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let identity = IdentityResolver::new(storage.clone());
        (storage, identity, dir)
    }

    #[test]
    fn public_post_visible_to_everyone() {
        let (s, id, _d) = db();
        let env = news_envelope("klv1author", [1u8; 32], Visibility::Public);
        assert!(news_item_visible(&s, &id, &env, "klv1author", None));
        assert!(news_item_visible(&s, &id, &env, "klv1author", Some("klv1stranger")));
    }

    #[test]
    fn followers_only_post_hidden_from_stranger_and_anonymous() {
        let (s, id, _d) = db();
        let env = news_envelope("klv1author", [1u8; 32], Visibility::Followers);
        assert!(!news_item_visible(&s, &id, &env, "klv1author", None));
        assert!(!news_item_visible(&s, &id, &env, "klv1author", Some("klv1stranger")));
    }

    #[test]
    fn followers_only_post_visible_to_author_and_follower() {
        let (s, id, _d) = db();
        s.apply_follow_edge("klv1fan", "klv1author", true, 500).unwrap();
        let env = news_envelope("klv1author", [1u8; 32], Visibility::Followers);
        assert!(news_item_visible(&s, &id, &env, "klv1author", Some("klv1author")));
        assert!(news_item_visible(&s, &id, &env, "klv1author", Some("klv1fan")));
    }

    /// Code Audit follow-up (CRITICAL, found post-fix): the original W37 fix
    /// only gated `NewsPost` itself — a `NewsComment` referencing a
    /// `Followers`-only post's `post_id` still passed through unfiltered,
    /// leaking the comment's own content (which can quote/describe the
    /// hidden post) to anyone. Must now resolve through to the parent's
    /// visibility.
    #[test]
    fn comment_on_a_followers_only_post_is_hidden_from_non_followers() {
        let (s, id, _d) = db();
        let post_id = [1u8; 32];
        let post = news_envelope("klv1author", post_id, Visibility::Followers);
        s.put_cf(cf::MESSAGES, &post_id, &rmp_serde::to_vec_named(&post).unwrap()).unwrap();

        let comment = comment_envelope("klv1commenter", post_id);
        assert!(!news_item_visible(&s, &id, &comment, "klv1commenter", None));
        assert!(!news_item_visible(&s, &id, &comment, "klv1commenter", Some("klv1stranger")));
    }

    #[test]
    fn comment_on_a_followers_only_post_is_visible_to_a_follower() {
        let (s, id, _d) = db();
        let post_id = [1u8; 32];
        let post = news_envelope("klv1author", post_id, Visibility::Followers);
        s.put_cf(cf::MESSAGES, &post_id, &rmp_serde::to_vec_named(&post).unwrap()).unwrap();
        s.apply_follow_edge("klv1fan", "klv1author", true, 500).unwrap();

        let comment = comment_envelope("klv1fan", post_id);
        assert!(news_item_visible(&s, &id, &comment, "klv1fan", Some("klv1fan")));
    }

    #[test]
    fn comment_on_a_public_post_is_unaffected() {
        let (s, id, _d) = db();
        let post_id = [1u8; 32];
        let post = news_envelope("klv1author", post_id, Visibility::Public);
        s.put_cf(cf::MESSAGES, &post_id, &rmp_serde::to_vec_named(&post).unwrap()).unwrap();

        let comment = comment_envelope("klv1commenter", post_id);
        assert!(news_item_visible(&s, &id, &comment, "klv1commenter", None));
    }

    /// Same leak class as the comment test above, for `NewsRepost`.
    #[test]
    fn repost_of_a_followers_only_post_is_hidden_from_non_followers() {
        let (s, id, _d) = db();
        let post_id = [1u8; 32];
        let post = news_envelope("klv1author", post_id, Visibility::Followers);
        s.put_cf(cf::MESSAGES, &post_id, &rmp_serde::to_vec_named(&post).unwrap()).unwrap();

        let repost = repost_envelope("klv1reposter", post_id, "klv1author");
        assert!(!news_item_visible(&s, &id, &repost, "klv1reposter", None));
        assert!(!news_item_visible(&s, &id, &repost, "klv1reposter", Some("klv1stranger")));
    }

    #[test]
    fn repost_of_a_public_post_is_unaffected() {
        let (s, id, _d) = db();
        let post_id = [1u8; 32];
        let post = news_envelope("klv1author", post_id, Visibility::Public);
        s.put_cf(cf::MESSAGES, &post_id, &rmp_serde::to_vec_named(&post).unwrap()).unwrap();

        let repost = repost_envelope("klv1reposter", post_id, "klv1author");
        assert!(news_item_visible(&s, &id, &repost, "klv1reposter", None));
    }

    #[test]
    fn comment_referencing_a_missing_post_is_not_hidden() {
        // Dangling reference (e.g. the original was pruned) — not this
        // check's job to hide it; matches the undecodable-payload default.
        let (s, id, _d) = db();
        let comment = comment_envelope("klv1commenter", [99u8; 32]);
        assert!(news_item_visible(&s, &id, &comment, "klv1commenter", None));
    }

    #[test]
    fn identity_never_used_directly_matches_router_resolution_convention() {
        // Sanity check that the identity resolver's own default (unresolved
        // → returns the input unchanged) composes correctly with the
        // visibility check when the caller passes an already-resolved
        // wallet address, matching how every call site resolves
        // `envelope.author` before calling `news_item_visible`.
        let (s, id, _d) = db();
        let resolved = id.resolve("klv1author").unwrap_or_else(|_| "klv1author".to_string());
        let env = news_envelope("klv1author", [1u8; 32], Visibility::Followers);
        assert!(!news_item_visible(&s, &id, &env, &resolved, Some("klv1stranger")));
    }
}

#[cfg(test)]
mod w37_target_news_item_visible_tests {
    //! Final-Auditor follow-up: `target_news_item_visible` gates
    //! `get_news_reactions`/`get_news_reposts` by `msg_id`, distinct from
    //! `news_item_visible`'s already-decoded-`Envelope` signature. Covers
    //! the two cases that must NOT be conflated: a genuinely-missing
    //! `msg_id` (pre-existing "empty result" behavior, must stay visible)
    //! vs. an existing-but-hidden target (new 404 behavior, must be
    //! excluded).
    use super::target_news_item_visible;
    use crate::messages::envelope::Envelope;
    use crate::messages::types::{MessageType, NewsPostPayload, Visibility};
    use crate::storage::identity::IdentityResolver;
    use crate::storage::rocks::Storage;
    use crate::storage::schema::cf;
    use tempfile::TempDir;

    fn db() -> (Storage, IdentityResolver, TempDir) {
        let dir = TempDir::new().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let identity = IdentityResolver::new(storage.clone());
        (storage, identity, dir)
    }

    fn store_news_post(storage: &Storage, msg_id: [u8; 32], author: &str, visibility: Visibility) {
        let payload = NewsPostPayload {
            title: "headline".to_string(),
            content: "body".to_string(),
            content_rating: Default::default(),
            tags: vec![],
            attachments: vec![],
            visibility,
        };
        let env = Envelope {
            version: crate::messages::envelope::PROTOCOL_VERSION,
            msg_type: MessageType::NewsPost,
            msg_id,
            author: author.to_string(),
            timestamp: 1_000,
            lamport_ts: 0,
            payload: rmp_serde::to_vec_named(&payload).unwrap(),
            signature: Vec::new(),
            relay_path: Vec::new(),
            sig_alg: None,
            signer_pk: None,
        };
        storage
            .put_cf(cf::MESSAGES, &msg_id, &rmp_serde::to_vec_named(&env).unwrap())
            .unwrap();
    }

    #[test]
    fn a_genuinely_missing_msg_id_is_visible() {
        // Preserves the pre-fix behavior of get_news_reactions/reposts:
        // an unknown msg_id must NOT 404 here — it falls through to those
        // endpoints' own existing "empty/zero result" handling, not this
        // check's job.
        let (s, id, _d) = db();
        assert!(target_news_item_visible(&s, &id, &[42u8; 32], None));
    }

    #[test]
    fn an_existing_public_post_is_visible() {
        let (s, id, _d) = db();
        let msg_id = [1u8; 32];
        store_news_post(&s, msg_id, "klv1author", Visibility::Public);
        assert!(target_news_item_visible(&s, &id, &msg_id, None));
    }

    #[test]
    fn an_existing_followers_only_post_is_hidden_from_non_followers() {
        let (s, id, _d) = db();
        let msg_id = [1u8; 32];
        store_news_post(&s, msg_id, "klv1author", Visibility::Followers);
        assert!(!target_news_item_visible(&s, &id, &msg_id, None));
        assert!(!target_news_item_visible(&s, &id, &msg_id, Some("klv1stranger")));
    }

    #[test]
    fn an_existing_followers_only_post_is_visible_to_a_follower() {
        let (s, id, _d) = db();
        let msg_id = [1u8; 32];
        store_news_post(&s, msg_id, "klv1author", Visibility::Followers);
        s.apply_follow_edge("klv1fan", "klv1author", true, 500).unwrap();
        assert!(target_news_item_visible(&s, &id, &msg_id, Some("klv1fan")));
        assert!(target_news_item_visible(&s, &id, &msg_id, Some("klv1author")));
    }
}

#[cfg(test)]
mod invite_proof_notification_tests {
    //! `attach_invite_proof` (private-channel join gate, l2-node 0.140.0,
    //! spec 03 §3.7): `invite_envelope`/`invite_expires_at` appear on a
    //! `channel_invite` entry whose envelope is stored, are OMITTED (never
    //! null) otherwise, and never touch other notification types.
    use super::*;
    use crate::messages::envelope::Envelope;
    use crate::messages::types::{ChannelInvitePayload, MessageType};
    use base64::Engine as _;

    fn store_invite(s: &crate::storage::rocks::Storage, expires_at: Option<u64>) -> ([u8; 32], Vec<u8>) {
        let p = ChannelInvitePayload {
            channel_id: 1 << 40,
            target_user: "klv1target".into(),
            anchor_node: None,
            expires_at,
            inviter_grant: None,
        };
        let env = Envelope {
            version: crate::messages::envelope::PROTOCOL_VERSION,
            msg_type: MessageType::ChannelInvite,
            msg_id: [9u8; 32],
            author: "klv1inviter".into(),
            timestamp: 1_000,
            lamport_ts: 0,
            payload: rmp_serde::to_vec_named(&p).unwrap(),
            signature: vec![0u8; 64],
            relay_path: vec![],
            sig_alg: None,
            signer_pk: None,
        };
        let raw = rmp_serde::to_vec_named(&env).unwrap();
        s.store_message(&env.msg_id, &raw).unwrap();
        (env.msg_id, raw)
    }

    #[test]
    fn channel_invite_gets_raw_envelope_and_expiry() {
        let dir = tempfile::TempDir::new().unwrap();
        let s = crate::storage::rocks::Storage::open(dir.path()).unwrap();
        let (id, raw) = store_invite(&s, None);
        let mut n = serde_json::json!({ "type": "channel_invite", "msg_id": hex::encode(id) });
        attach_invite_proof(&s, &mut n);
        assert_eq!(
            n["invite_envelope"].as_str().unwrap(),
            base64::engine::general_purpose::STANDARD.encode(&raw),
            "must be the raw stored bytes, not a re-serialization"
        );
        assert_eq!(
            n["invite_expires_at"].as_u64().unwrap(),
            1_000 + crate::messages::validation::DEFAULT_INVITE_TTL_MS
        );
    }

    #[test]
    fn explicit_expiry_is_reported() {
        let dir = tempfile::TempDir::new().unwrap();
        let s = crate::storage::rocks::Storage::open(dir.path()).unwrap();
        let (id, _) = store_invite(&s, Some(5_000));
        let mut n = serde_json::json!({ "type": "channel_invite", "msg_id": hex::encode(id) });
        attach_invite_proof(&s, &mut n);
        assert_eq!(n["invite_expires_at"].as_u64(), Some(5_000));
    }

    #[test]
    fn missing_envelope_and_other_types_omit_keys_never_null() {
        let dir = tempfile::TempDir::new().unwrap();
        let s = crate::storage::rocks::Storage::open(dir.path()).unwrap();
        let mut gone = serde_json::json!({ "type": "channel_invite", "msg_id": hex::encode([7u8; 32]) });
        attach_invite_proof(&s, &mut gone);
        assert!(gone.get("invite_envelope").is_none() && gone.get("invite_expires_at").is_none());
        let (id, _) = store_invite(&s, None);
        let mut mention = serde_json::json!({ "type": "mention", "msg_id": hex::encode(id) });
        attach_invite_proof(&s, &mut mention);
        assert!(mention.get("invite_envelope").is_none());
    }
}

#[cfg(test)]
mod federate_limiter_tests {
    //! Security audit W1 / round-2 B-1: per-wallet outbound-fetch limit
    //! with monotonic windows, timeouts that release permits, fixed-string
    //! responses.
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn per_wallet_limit_and_window_reset() {
        let mut l = FederateLimiter::default();
        let t0 = Instant::now();
        for _ in 0..FED_WALLET_MAX_ATTEMPTS {
            assert!(l.check("klv1a", t0));
        }
        assert!(!l.check("klv1a", t0 + Duration::from_secs(1)), "over the limit in the window");
        assert!(l.check("klv1b", t0), "another wallet is unaffected (no global bucket)");
        assert!(l.check("klv1a", t0 + FED_WALLET_WINDOW), "window reset");
    }

    #[test]
    fn many_wallets_are_not_globally_capped() {
        let mut l = FederateLimiter::default();
        let t0 = Instant::now();
        for i in 0..1_000 {
            assert!(l.check(&format!("klv1w{i}"), t0));
        }
    }

    #[test]
    fn tracked_wallet_map_is_bounded_evicts_oldest_and_prunes() {
        let mut l = FederateLimiter::default();
        let t0 = Instant::now();
        assert!(l.check("klv1oldest", t0));
        for i in 1..FED_MAX_TRACKED_WALLETS {
            assert!(l.check(&format!("klv1w{i}"), t0 + Duration::from_millis(1)));
        }
        // Full map: a NEW wallet is admitted (round-3 W-2), the oldest
        // entry is evicted, and the map stays bounded.
        assert!(l.check("klv1new", t0 + Duration::from_millis(2)));
        assert!(!l.per_wallet.contains_key("klv1oldest"));
        assert_eq!(l.per_wallet.len(), FED_MAX_TRACKED_WALLETS);
        // Expired windows are pruned first.
        assert!(l.check("klv1later", t0 + FED_WALLET_WINDOW + Duration::from_secs(1)));
        assert!(l.per_wallet.len() < 10);
    }

    fn preflight_node() -> (crate::messages::router::MessageRouter, crate::storage::rocks::Storage, tempfile::TempDir) {
        let dir = tempfile::TempDir::new().unwrap();
        let storage = crate::storage::rocks::Storage::open(dir.path()).unwrap();
        let identity = crate::storage::identity::IdentityResolver::new(storage.clone());
        let cfg = crate::config::ChannelVerifyConfig { private_join_proof_activation_ms: 0, ..Default::default() };
        let r = crate::messages::router::MessageRouter::new(
            storage.clone(), identity, None, "testnet".into(), usize::MAX,
            Arc::new(crate::metrics::counters::NetworkCounters::new()),
            crate::config::RateLimitsConfig::default(),
        )
        .with_channel_verify_config(cfg);
        (r, storage, dir)
    }

    fn put_row(s: &crate::storage::rocks::Storage, cid: u64, ctype: u8) {
        s.put_cf(cf::CHANNELS, &cid.to_be_bytes(),
            serde_json::json!({"channel_type": ctype, "creator": "klv1creator"}).to_string().as_bytes()).unwrap();
    }

    #[test]
    fn preflight_order_and_no_outbound_for_known_channels() {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let (r, s, _d) = preflight_node();
        let now = now_unix_ms();
        let cid_priv: u64 = (1 << 40) + 1;
        let cid_unknown: u64 = (1 << 40) + 2;
        let cid_pub: u64 = 77;
        put_row(&s, cid_priv, 2);
        put_row(&s, cid_pub, 0);
        let status = |res: Result<(Option<Vec<u8>>, bool), axum::response::Response>| match res {
            Ok((_, fetch)) => if fetch { 0 } else { 1 },
            Err(resp) => resp.status().as_u16(),
        };
        // (1) invite size/encoding first: 400 even where the gate would 403.
        let huge = b64.encode(vec![0u8; crate::messages::validation::MAX_JOIN_INVITE_BYTES + 1]);
        assert_eq!(status(federate_preflight(&r, &s, cid_priv, "klv1x", Some(&huge), now)), 400);
        assert_eq!(status(federate_preflight(&r, &s, cid_priv, "klv1x", Some("!!notb64"), now)), 400);
        // (2) pre-fetch gate: known private, non-member, no invite → 403.
        assert_eq!(status(federate_preflight(&r, &s, cid_priv, "klv1x", None, now)), 403);
        // (3) slot cap before the decision: a wallet with 256 federations → 429.
        for i in 0..256u64 {
            s.put_cf(cf::LOCAL_CHANNEL_FED, &crate::storage::schema::encode_local_channel_fed_key("klv1full", 10_000 + i), &[]).unwrap();
        }
        assert_eq!(status(federate_preflight(&r, &s, cid_unknown, "klv1full", None, now)), 429);
        // (4) known PUBLIC → 400, for a non-member with no invite (not 403).
        assert_eq!(status(federate_preflight(&r, &s, cid_pub, "klv1x", None, now)), 400);
        // Known private + member/creator → local only (no fetch).
        assert_eq!(status(federate_preflight(&r, &s, cid_priv, "klv1creator", None, now)), 1);
        // Unknown, no invite → fetch path (creator bootstrap decides later).
        assert_eq!(status(federate_preflight(&r, &s, cid_unknown, "klv1x", None, now)), 0);
        // Round-4 9c: an UNKNOWN id at/below the private floor is refused
        // locally with the specified 400 — never the outbound fetch path
        // (no limiter budget, no permit, no DNS) — for any caller.
        let floor = crate::messages::types::PRIVATE_CHANNEL_ID_FLOOR;
        for unknown_low in [floor, floor - 1, 12_345u64] {
            assert_eq!(status(federate_preflight(&r, &s, unknown_low, "klv1x", None, now)), 400);
        }
        assert_eq!(status(federate_preflight(&r, &s, floor + 1, "klv1x", None, now)), 0);
    }

    #[test]
    fn preflight_answers_503_while_the_channel_is_being_purged() {
        let (r, s, _d) = preflight_node();
        let now = now_unix_ms();
        let status = |res: Result<(Option<Vec<u8>>, bool), axum::response::Response>| match res {
            Ok((_, fetch)) => if fetch { 0 } else { 1 },
            Err(resp) => resp.status().as_u16(),
        };
        let cid: u64 = (1 << 40) + 9;
        let row = |state: &str| {
            format!(r#"{{"v":1,"state":"{state}","since_ms":1,"deadline_ms":1,"reason":"no_local_member","phase":1}}"#)
        };
        let purging = r#"{"v":1,"state":"purging","since_ms":1,"deadline_ms":1,"reason":"no_local_member","phase":1,"wallets":["klv1home"],"creator":"klv1creator"}"#;
        s.put_cf(cf::PRIVATE_CHANNEL_LIFECYCLE, &cid.to_be_bytes(), purging.as_bytes()).unwrap();
        let res = federate_preflight(&r, &s, cid, "klv1creator", None, now);
        assert_eq!(res.err().map(|e| e.status().as_u16()), Some(503), "even the creator waits");
        let res = federate_preflight(&r, &s, cid, "klv1home", None, now);
        assert_eq!(res.err().map(|e| e.status().as_u16()), Some(503), "a captured local member waits too");
        // Security rounds 2/4 (N1/W1): an outsider learns nothing about the
        // purge — exactly what the same caller gets for any other UNKNOWN id
        // (the fetch path, where the bootstrap gate decides before storing).
        let other_unknown: u64 = (1 << 40) + 10;
        let unknown = status(federate_preflight(&r, &s, other_unknown, "klv1stranger", None, now));
        assert_eq!(status(federate_preflight(&r, &s, cid, "klv1stranger", None, now)), unknown, "no purge oracle");
        assert_eq!(unknown, 0);
        // A pending (not yet purging) row does not block re-federation: the
        // federating member is exactly the "member returns" case.
        s.put_cf(cf::PRIVATE_CHANNEL_LIFECYCLE, &cid.to_be_bytes(), row("pending").as_bytes()).unwrap();
        assert!(federate_preflight(&r, &s, cid, "klv1creator", None, now).is_ok());
        // A forged purging row on a public id is ignored (400 as usual).
        s.put_cf(cf::PRIVATE_CHANNEL_LIFECYCLE, &77u64.to_be_bytes(), row("purging").as_bytes()).unwrap();
        put_row(&s, 77, 0);
        let res = federate_preflight(&r, &s, 77, "klv1x", None, now);
        assert_eq!(res.err().map(|e| e.status().as_u16()), Some(400));
    }

    #[test]
    fn known_channels_are_never_fetched() {
        let hosted_priv = serde_json::json!({"channel_type": 2, "creator": "klv1c"});
        let public = serde_json::json!({"channel_type": 0, "creator": "klv1c"});
        let read_public = serde_json::json!({"channel_type": 1, "creator": "klv1c"});
        let fed = serde_json::json!({"channel_type": 2, "creator": "klv1c", "federated_from": "https://h"});
        let hi = crate::messages::types::PRIVATE_CHANNEL_ID_FLOOR + 5;
        assert_eq!(federate_fetch_decision(hi, Some(&hosted_priv)), FederateFetch::KnownLocal);
        assert_eq!(federate_fetch_decision(hi, Some(&fed)), FederateFetch::KnownLocal);
        assert_eq!(federate_fetch_decision(hi, Some(&public)), FederateFetch::KnownPublic);
        assert_eq!(federate_fetch_decision(hi, Some(&read_public)), FederateFetch::KnownPublic);
        assert_eq!(federate_fetch_decision(hi, None), FederateFetch::Fetch);
        // A legacy pre-floor private row that IS known stays local.
        assert_eq!(federate_fetch_decision(5, Some(&hosted_priv)), FederateFetch::KnownLocal);
        assert_eq!(federate_fetch_decision(5, None), FederateFetch::KnownPublic);
    }

    fn leak_slots() -> &'static IpFetchSlots {
        Box::leak(Box::default())
    }

    #[test]
    fn busy_503_consumes_no_budget_and_only_real_fetches_count() {
        let t0 = Instant::now();
        let ip: std::net::IpAddr = "203.0.113.7".parse().unwrap();
        let slots = leak_slots();
        let limiter = std::sync::Mutex::new(FederateLimiter::default());
        let sem = Arc::new(tokio::sync::Semaphore::new(1));
        let held = admit_outbound_fetch(&sem, slots, &limiter, ip, "klv1a", t0).unwrap();
        // Busy: refused without touching the wallet's budget.
        for _ in 0..100 {
            assert_eq!(
                admit_outbound_fetch(&sem, slots, &limiter, ip, "klv1a", t0).err(),
                Some(FetchAdmission::Busy)
            );
        }
        assert_eq!(limiter.lock().unwrap().per_wallet["klv1a"].1, 1);
        drop(held);
        // Real fetches count until the window is spent.
        for _ in 1..FED_WALLET_MAX_ATTEMPTS {
            drop(admit_outbound_fetch(&sem, slots, &limiter, ip, "klv1a", t0).unwrap());
        }
        assert_eq!(
            admit_outbound_fetch(&sem, slots, &limiter, ip, "klv1a", t0).err(),
            Some(FetchAdmission::RateLimited)
        );
        // A rate-limited refusal released its permit and IP slot.
        assert_eq!(sem.available_permits(), 1);
        assert!(slots.held.lock().unwrap().is_empty());
    }

    #[test]
    fn one_ip_cannot_hold_all_fetch_permits() {
        let t0 = Instant::now();
        let slots = leak_slots();
        let limiter = std::sync::Mutex::new(FederateLimiter::default());
        let sem = Arc::new(tokio::sync::Semaphore::new(FED_MAX_CONCURRENT_FETCHES));
        let a: std::net::IpAddr = "198.51.100.1".parse().unwrap();
        let b: std::net::IpAddr = "198.51.100.2".parse().unwrap();
        let mut held = Vec::new();
        for i in 0..FED_MAX_CONCURRENT_FETCHES_PER_IP {
            held.push(admit_outbound_fetch(&sem, slots, &limiter, a, &format!("klv1x{i}"), t0).unwrap());
        }
        assert_eq!(
            admit_outbound_fetch(&sem, slots, &limiter, a, "klv1y", t0).err(),
            Some(FetchAdmission::Busy),
            "per-IP cap"
        );
        assert!(admit_outbound_fetch(&sem, slots, &limiter, b, "klv1z", t0).is_ok(), "other IPs unaffected");
        assert_eq!(
            sem.available_permits(),
            FED_MAX_CONCURRENT_FETCHES - FED_MAX_CONCURRENT_FETCHES_PER_IP,
            "the refused attempt and the dropped admission returned their global permits"
        );
        held.clear();
        assert!(admit_outbound_fetch(&sem, slots, &limiter, a, "klv1y", t0).is_ok(), "slots released on drop");
    }

    #[tokio::test(start_paused = true)]
    async fn dns_timeout_releases_the_fetch_permit() {
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        {
            let _permit = sem.clone().try_acquire_owned().unwrap();
            assert_eq!(sem.available_permits(), 0);
            // A resolver that never answers.
            // Outer guard so a broken `timed` fails the test instead of
            // hanging it (paused clock auto-advances when idle).
            let out = tokio::time::timeout(
                FED_DNS_TIMEOUT * 2,
                timed(FED_DNS_TIMEOUT, std::future::pending::<()>()),
            )
            .await
            .expect("timed() must return within its own bound");
            assert!(out.is_none(), "lookup must time out");
        }
        assert_eq!(sem.available_permits(), 1, "permit released after the timeout");
    }

    #[test]
    fn denial_responses_are_fixed_strings() {
        let st = |r: axum::response::Response| r.status();
        let internal = crate::messages::router::INTERNAL_ERROR_REASON;
        assert_eq!(st(federate_denial_response(internal)), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(st(federate_denial_response("user is banned from channel 5")), StatusCode::FORBIDDEN);
        assert_eq!(st(federate_host_error()), StatusCode::BAD_GATEWAY);
        // Round-3 N5 / round 4: a router rejection caused by OUR storage
        // carries exactly the fixed internal reason (no RocksDB text) and
        // becomes a generic 500; policy reasons come back verbatim as 400 —
        // classified by exact match, not by a substring that a policy
        // reason could contain.
        assert_eq!(st(rejection_response(internal.into())), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(st(rejection_response("unauthorized: private channel: invite proof required".into())), StatusCode::BAD_REQUEST);
        assert_eq!(
            st(rejection_response("payload validation failed: field mentions storage error".into())),
            StatusCode::BAD_REQUEST,
            "substring match must not turn a policy verdict into a 500"
        );
    }
}

#[cfg(test)]
mod enc_key_binding_tests {
    use super::mark_enc_key_binding;
    use base64::Engine as _;

    fn mark(row: serde_json::Value) -> serde_json::Value {
        mark_enc_key_binding(row, &Default::default())
    }

    #[test]
    fn rows_are_marked_bound_only_with_a_well_formed_signature() {
        let sig = base64::engine::general_purpose::STANDARD.encode([1u8; 64]);
        let bound = mark(serde_json::json!({ "enc_pub": "aa", "wallet_signature": sig }));
        assert_eq!(bound["bound"], true);
        assert_eq!(bound["wallet_signature"], sig);
        let legacy = mark(serde_json::json!({ "enc_pub": "aa" }));
        assert_eq!(legacy["bound"], false);
        assert_eq!(legacy["claim_version"], 1, "a pre-0.156 row is a v1 binding");
        let bad = mark(serde_json::json!({ "enc_pub": "aa", "wallet_signature": "AAAA" }));
        assert_eq!(bad["bound"], false);
        assert!(bad.get("wallet_signature").is_none(), "malformed signature dropped");
    }

    /// l2-node 0.156.0: KEM fields are served with `kem_bound` only when the
    /// KEM key was bound for the row's own device; a retired KEM key and the
    /// internal fields are never served.
    #[test]
    fn kem_fields_are_served_bound_per_device_and_never_when_retired() {
        let sig = base64::engine::general_purpose::STANDARD.encode([1u8; 64]);
        let row = |kem_dev: &str| {
            serde_json::json!({
                "enc_pub": "aa", "device_id": "d1", "wallet_signature": sig, "claim_version": 2, "claim_id": "00",
                "kem_alg": 1, "kem_pub": "AB", "kem_ts": 5, "kem_wallet_signature": sig,
                "kem_claim_id": "00", "kem_device_id": kem_dev,
            })
        };
        let served = mark(row("d1"));
        assert_eq!(served["kem_bound"], true);
        assert_eq!(served["kem_pub"], "AB");
        assert_eq!(served["claim_version"], 2);
        for internal in ["claim_id", "kem_claim_id", "kem_device_id"] {
            assert!(served.get(internal).is_none(), "{internal} is internal");
        }
        assert_eq!(mark(row("d2"))["kem_bound"], false, "bound for another device");
        let retired: std::collections::HashSet<String> = ["ab".to_string()].into();
        let stripped = mark_enc_key_binding(row("d1"), &retired);
        assert_eq!(stripped["kem_bound"], false);
        assert_eq!(stripped["bound"], false, "a v2 claim cannot be rebuilt without its KEM key");
        assert!(stripped.get("wallet_signature").is_none());
        for f in ["kem_alg", "kem_pub", "kem_ts", "kem_wallet_signature"] {
            assert!(stripped.get(f).is_none(), "retired KEM key: {f} not served");
        }
        let none = mark(serde_json::json!({ "enc_pub": "aa", "wallet_signature": sig }));
        assert_eq!(none["kem_bound"], false);
        assert!(none.get("kem_pub").is_none());
    }
}

#[cfg(test)]
mod local_channel_activity_tests {
    //! Private-channel lifecycle evidence from the API layer (l2-node 0.149.0).
    use super::*;
    use crate::messages::envelope::Envelope;
    use crate::messages::router::MessageRouter;
    use crate::messages::types::{ChannelJoinPayload, MessageType, PRIVATE_CHANNEL_ID_FLOOR};
    use crate::storage::identity::IdentityResolver;
    use crate::storage::rocks::Storage;
    use crate::storage::schema;
    use tempfile::TempDir;

    const CID: u64 = PRIVATE_CHANNEL_ID_FLOOR + 31;

    fn state() -> (AppState, TempDir) {
        let dir = TempDir::new().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let identity = IdentityResolver::new(storage.clone());
        let router = MessageRouter::new(
            storage.clone(),
            identity.clone(),
            None,
            "testnet".to_string(),
            usize::MAX,
            Arc::new(crate::metrics::counters::NetworkCounters::new()),
            crate::config::RateLimitsConfig::default(),
        );
        let s = AppState::new(
            storage, router, "n".into(), "testnet".into(), String::new(), String::new(), None, identity, None,
            None, None,
        );
        (s, dir)
    }

    fn join_bytes(cid: u64) -> Vec<u8> {
        let env = Envelope {
            version: crate::messages::envelope::PROTOCOL_VERSION,
            msg_type: MessageType::ChannelJoin,
            msg_id: [0u8; 32],
            author: "klv1member".to_string(),
            timestamp: 0,
            lamport_ts: 0,
            payload: rmp_serde::to_vec(&ChannelJoinPayload { channel_id: cid, invite: None }).unwrap(),
            signature: Vec::new(),
            relay_path: Vec::new(),
            sig_alg: None,
            signer_pk: None,
        };
        rmp_serde::to_vec(&env).unwrap()
    }

    fn setup(s: &AppState, cid: u64, ctype: u8) {
        let meta = serde_json::json!({ "channel_id": cid, "channel_type": ctype, "creator": "klv1c" });
        s.storage.put_cf(cf::CHANNELS, &cid.to_be_bytes(), meta.to_string().as_bytes()).unwrap();
        s.storage.add_channel_member(cid, "klv1member", 1, "member").unwrap();
    }

    fn has_home(s: &AppState, cid: u64) -> bool {
        s.storage
            .exists_cf(cf::LOCAL_CHANNEL_HOMES, &schema::encode_local_channel_home_key(cid, "klv1member"))
            .unwrap()
    }

    #[test]
    fn only_the_authenticated_author_counts_as_local_evidence() {
        let (s, _d) = state();
        setup(&s, CID, 2);
        // Someone else submitting (replaying) the member's envelope: nothing.
        note_local_channel_activity(&s, &join_bytes(CID), "klv1member", "klv1someoneelse");
        assert!(!has_home(&s, CID));
        note_local_channel_activity(&s, &join_bytes(CID), "klv1member", "klv1member");
        assert!(has_home(&s, CID));
    }

    #[test]
    fn public_channels_never_get_local_evidence() {
        let (s, _d) = state();
        setup(&s, 5, 2); // legacy pre-floor row typed private
        note_local_channel_activity(&s, &join_bytes(5), "klv1member", "klv1member");
        assert!(!has_home(&s, 5));
        touch_local_channel_home(&s, 5, "klv1member");
        assert!(!has_home(&s, 5));
    }

    #[test]
    fn lazy_touch_through_check_channel_access_cancels_and_triggers_a_backfill() {
        let (mut s, _d) = state();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        s.private_channel_sync_tx = tx;
        setup(&s, CID, 2);
        // A pending cleanup row from an earlier "no local member" decision.
        let row = br#"{"v":1,"state":"pending","since_ms":1,"deadline_ms":2,"reason":"no_local_member"}"#;
        s.storage.put_cf(cf::PRIVATE_CHANNEL_LIFECYCLE, &CID.to_be_bytes(), row).unwrap();
        let meta = serde_json::json!({ "channel_type": 2 });
        assert!(!check_channel_access(&s, &meta, CID, Some("klv1stranger")));
        assert!(s.storage.private_channel_lifecycle_row(CID).unwrap().is_some(), "a non-member never cancels");
        assert!(check_channel_access(&s, &meta, CID, Some("klv1member")));
        assert!(has_home(&s, CID));
        assert!(s.storage.private_channel_lifecycle_row(CID).unwrap().is_none(), "the member's read cancelled it");
        let trig = rx.try_recv().expect("gap backfill requested");
        assert_eq!((trig.channel_id, trig.wallet.as_str()), (Some(CID), "klv1member"));
    }
}

#[cfg(test)]
mod channel_messages_around_tests {
    //! `GET /api/v1/channels/:id/messages` (l2-node 0.150.0): the `around`
    //! window and its flags, cursor precedence, the anti-oracle rule and the
    //! fail-closed access gate for channels without a `CHANNELS` row.
    use super::*;
    use crate::messages::envelope::Envelope;
    use crate::messages::router::MessageRouter;
    use crate::messages::types::{MessageType, PRIVATE_CHANNEL_ID_FLOOR};
    use crate::storage::identity::IdentityResolver;
    use crate::storage::rocks::Storage;
    use tempfile::TempDir;

    const PUB: u64 = 7;
    const PRIV: u64 = PRIVATE_CHANNEL_ID_FLOOR + 77;
    const N: u8 = 120;

    fn state() -> (Arc<AppState>, TempDir) {
        let dir = TempDir::new().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let identity = IdentityResolver::new(storage.clone());
        let router = MessageRouter::new(
            storage.clone(),
            identity.clone(),
            None,
            "testnet".to_string(),
            usize::MAX,
            Arc::new(crate::metrics::counters::NetworkCounters::new()),
            crate::config::RateLimitsConfig::default(),
        );
        let s = AppState::new(
            storage, router, "n".into(), "testnet".into(), String::new(), String::new(), None, identity, None,
            None, None,
        );
        (Arc::new(s), dir)
    }

    fn mid(cid: u64, i: u8) -> [u8; 32] {
        let mut m = [0u8; 32];
        m[..8].copy_from_slice(&cid.to_be_bytes());
        m[8] = i;
        m[9] = 0xAB;
        m
    }

    fn put_msg(s: &AppState, cid: u64, i: u8, author: &str) {
        let id = mid(cid, i);
        let env = Envelope {
            version: crate::messages::envelope::PROTOCOL_VERSION,
            msg_type: MessageType::ChatMessage,
            msg_id: id,
            author: author.to_string(),
            timestamp: 1_000 + u64::from(i),
            lamport_ts: 0,
            payload: vec![1, 2, 3],
            signature: Vec::new(),
            relay_path: Vec::new(),
            sig_alg: None,
            signer_pk: None,
        };
        s.storage.put_cf(cf::MESSAGES, &id, &rmp_serde::to_vec(&env).unwrap()).unwrap();
        s.storage
            .put_cf(cf::CHANNEL_MSGS, &encode_channel_msg_key(cid, env.timestamp, &id), &[])
            .unwrap();
    }

    /// A channel with `n` messages (ids `mid(cid, 0..n)`, ascending).
    fn channel(s: &AppState, cid: u64, ctype: u8, n: u8) {
        let meta = serde_json::json!({ "channel_id": cid, "channel_type": ctype, "creator": "klv1c", "history_visibility": 1 });
        s.storage.put_cf(cf::CHANNELS, &cid.to_be_bytes(), meta.to_string().as_bytes()).unwrap();
        for i in 0..n {
            put_msg(s, cid, i, "klv1author");
        }
    }

    struct Q<'a> {
        before: Option<&'a str>,
        after: Option<&'a str>,
        around: Option<&'a str>,
        limit: Option<u32>,
    }
    const NONE: Q<'static> = Q { before: None, after: None, around: None, limit: None };

    async fn call(s: &Arc<AppState>, cid: u64, q: Q<'_>, caller: Option<&str>) -> (StatusCode, Vec<u8>) {
        let params = ChannelMessageParams {
            before: q.before.map(str::to_string),
            after: q.after.map(str::to_string),
            around: q.around.map(str::to_string),
            limit: q.limit,
        };
        let auth = caller.map(|a| Extension(AuthUser { address: a.to_string(), signing_address: a.to_string() }));
        let res = get_channel_messages(Extension(s.clone()), auth, Path(cid), Query(params))
            .await
            .into_response();
        let status = res.status();
        (status, axum::body::to_bytes(res.into_body(), 64 << 20).await.unwrap().to_vec())
    }

    async fn json(s: &Arc<AppState>, cid: u64, q: Q<'_>) -> serde_json::Value {
        let (st, body) = call(s, cid, q, None).await;
        assert_eq!(st, StatusCode::OK);
        serde_json::from_slice(&body).unwrap()
    }

    /// The `i` bytes (`mid(cid, i)[8]`) of the returned messages, in order.
    fn ids(v: &serde_json::Value) -> Vec<u8> {
        v["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| hex::decode(m["msg_id"].as_str().unwrap()).unwrap()[8])
            .collect()
    }

    fn flags(v: &serde_json::Value) -> (bool, bool, bool) {
        (
            v["has_more"].as_bool().unwrap(),
            v["has_more_before"].as_bool().unwrap(),
            v["has_more_after"].as_bool().unwrap(),
        )
    }

    fn h(cid: u64, i: u8) -> String {
        hex::encode(mid(cid, i))
    }

    #[tokio::test]
    async fn around_splits_the_limit_and_sets_exact_flags() {
        let (s, _d) = state();
        channel(&s, PUB, 0, N);
        let t = h(PUB, 60);
        // (limit, expected older, expected newer)
        for (limit, older, newer) in [(1u32, 0u8, 0u8), (2, 1, 0), (50, 25, 24), (51, 25, 25), (100, 50, 49), (500, 50, 49), (0, 0, 0)] {
            let v = json(&s, PUB, Q { around: Some(&t), limit: Some(limit), ..NONE }).await;
            let want: Vec<u8> = (60 - older..=60 + newer).collect();
            assert_eq!(ids(&v), want, "limit={limit}");
            assert_eq!(v["target_found"], serde_json::json!(true));
            let (hm, hb, ha) = flags(&v);
            assert_eq!((hb, ha), (true, true), "limit={limit}: history on both sides");
            assert_eq!(hm, hb, "around: has_more = has_more_before");
        }
        // Default limit 50.
        let v = json(&s, PUB, Q { around: Some(&t), ..NONE }).await;
        assert_eq!(ids(&v), (35..=84).collect::<Vec<u8>>());
    }

    #[tokio::test]
    async fn around_the_first_and_the_last_message() {
        let (s, _d) = state();
        channel(&s, PUB, 0, N);
        let first = json(&s, PUB, Q { around: Some(&h(PUB, 0)), limit: Some(5), ..NONE }).await;
        assert_eq!(ids(&first), vec![0, 1, 2]);
        assert_eq!(flags(&first), (false, false, true));
        let last = json(&s, PUB, Q { around: Some(&h(PUB, N - 1)), limit: Some(5), ..NONE }).await;
        assert_eq!(ids(&last), vec![N - 3, N - 2, N - 1]);
        assert_eq!(flags(&last), (true, true, false));
        // Exactly enough on each side: the +1 probe makes the flags false.
        let edge = json(&s, PUB, Q { around: Some(&h(PUB, 2)), limit: Some(5), ..NONE }).await;
        assert_eq!(ids(&edge), vec![0, 1, 2, 3, 4]);
        assert_eq!(flags(&edge), (false, false, true));
        let (s2, _d2) = state();
        channel(&s2, PUB, 0, 5);
        let all = json(&s2, PUB, Q { around: Some(&h(PUB, 2)), limit: Some(5), ..NONE }).await;
        assert_eq!(ids(&all), vec![0, 1, 2, 3, 4]);
        assert_eq!(flags(&all), (false, false, false));
    }

    #[tokio::test]
    async fn precedence_is_around_then_after_then_before() {
        let (s, _d) = state();
        channel(&s, PUB, 0, N);
        let (a, b, c) = (h(PUB, 60), h(PUB, 10), h(PUB, 100));
        let v = json(&s, PUB, Q { around: Some(&a), after: Some(&b), before: Some(&c), limit: Some(3) }).await;
        assert_eq!(ids(&v), vec![59, 60, 61]);
        let v = json(&s, PUB, Q { after: Some(&b), before: Some(&c), limit: Some(3), ..NONE }).await;
        assert_eq!(ids(&v), vec![11, 12, 13]);
        assert!(v.get("target_found").is_none(), "target_found only in around mode");
    }

    #[tokio::test]
    async fn unresolvable_targets_answer_with_the_newest_page_and_identical_bodies() {
        let (s, _d) = state();
        channel(&s, PUB, 0, N);
        channel(&s, 8, 0, 10); // another channel whose ids resolve globally
        let unknown = hex::encode([0x77u8; 32]);
        let foreign = h(8, 3);
        let (st_u, body_u) = call(&s, PUB, Q { around: Some(&unknown), limit: Some(4), ..NONE }, None).await;
        let (st_f, body_f) = call(&s, PUB, Q { around: Some(&foreign), limit: Some(4), ..NONE }, None).await;
        let (st_m, body_m) = call(&s, PUB, Q { around: Some("zz-not-hex"), limit: Some(4), ..NONE }, None).await;
        let (st_e, body_e) = call(&s, PUB, Q { around: Some(""), limit: Some(4), ..NONE }, None).await;
        assert_eq!((st_u, st_f, st_m, st_e), (StatusCode::OK, StatusCode::OK, StatusCode::OK, StatusCode::OK));
        assert_eq!(body_f, body_u, "other-channel id is indistinguishable from an unknown id");
        assert_eq!(body_m, body_u, "malformed = unknown");
        assert_eq!(body_e, body_u);
        let v: serde_json::Value = serde_json::from_slice(&body_u).unwrap();
        assert_eq!(v["target_found"], serde_json::json!(false));
        assert_eq!(ids(&v), vec![N - 4, N - 3, N - 2, N - 1]);
        assert_eq!(flags(&v), (true, true, false));
        // Same for the legacy cursors (no target_found there).
        let (_, a_u) = call(&s, PUB, Q { after: Some(&unknown), limit: Some(4), ..NONE }, None).await;
        let (_, a_f) = call(&s, PUB, Q { after: Some(&foreign), limit: Some(4), ..NONE }, None).await;
        assert_eq!(a_u, a_f);
    }

    #[tokio::test]
    async fn legacy_has_more_is_unchanged_and_new_flags_are_exact() {
        let (s, _d) = state();
        channel(&s, PUB, 0, 10);
        // Newest page.
        let v = json(&s, PUB, Q { limit: Some(4), ..NONE }).await;
        assert_eq!(ids(&v), vec![6, 7, 8, 9]);
        assert_eq!(flags(&v), (true, true, false));
        let v = json(&s, PUB, Q { limit: Some(10), ..NONE }).await;
        assert_eq!(flags(&v), (true, false, false), "legacy: a full page says has_more even at the very start");
        let v = json(&s, PUB, Q { limit: Some(20), ..NONE }).await;
        assert_eq!(flags(&v), (false, false, false));
        let v = json(&s, PUB, Q { limit: Some(0), ..NONE }).await;
        assert_eq!(ids(&v), Vec::<u8>::new());
        assert!(v["has_more"].as_bool().unwrap(), "legacy limit=0 quirk preserved");
        // `before`: the cursor row is newer → has_more_after is true.
        let c = h(PUB, 5);
        let v = json(&s, PUB, Q { before: Some(&c), limit: Some(3), ..NONE }).await;
        assert_eq!(ids(&v), vec![2, 3, 4]);
        assert_eq!(flags(&v), (true, true, true));
        let v = json(&s, PUB, Q { before: Some(&c), limit: Some(5), ..NONE }).await;
        assert_eq!(ids(&v), vec![0, 1, 2, 3, 4]);
        assert_eq!(flags(&v), (true, false, true));
        let v = json(&s, PUB, Q { before: Some(&c), limit: Some(9), ..NONE }).await;
        assert_eq!(flags(&v), (false, false, true));
        // `after`: legacy has_more means "more newer"; the cursor row is older.
        let v = json(&s, PUB, Q { after: Some(&c), limit: Some(3), ..NONE }).await;
        assert_eq!(ids(&v), vec![6, 7, 8]);
        assert_eq!(flags(&v), (true, true, true));
        let v = json(&s, PUB, Q { after: Some(&c), limit: Some(4), ..NONE }).await;
        assert_eq!(flags(&v), (true, true, false));
        let v = json(&s, PUB, Q { after: Some(&c), limit: Some(9), ..NONE }).await;
        assert_eq!(flags(&v), (false, true, false));
    }

    #[tokio::test]
    async fn deleted_edited_and_muted_targets() {
        let (s, _d) = state();
        channel(&s, PUB, 0, 10);
        put_msg(&s, PUB, 50, "klv1muted");
        s.storage.store_channel_mute(PUB, "klv1muted", "klv1c", 0, "", 1).unwrap();
        s.storage.store_deletion_marker(&mid(PUB, 3), "klv1author", 5).unwrap();
        // Edited, then deleted: stays a tombstone.
        s.storage.store_edit(&mid(PUB, 4), 2_000, &[0x99; 32]).unwrap();
        s.storage.store_deletion_marker(&mid(PUB, 4), "klv1author", 6).unwrap();
        let v = json(&s, PUB, Q { around: Some(&h(PUB, 3)), limit: Some(1), ..NONE }).await;
        assert_eq!(v["target_found"], serde_json::json!(true));
        assert_eq!(v["messages"][0]["deleted"], serde_json::json!(true));
        assert!(v["messages"][0]["payload"].is_null());
        let v = json(&s, PUB, Q { around: Some(&h(PUB, 4)), limit: Some(1), ..NONE }).await;
        let m = &v["messages"][0];
        assert_eq!(m["deleted"], serde_json::json!(true));
        assert!(m["payload"].is_null(), "edited-then-deleted never re-exposes content");
        assert!(m.get("edited").is_none());
        let v = json(&s, PUB, Q { around: Some(&h(PUB, 50)), limit: Some(1), ..NONE }).await;
        assert_eq!(v["messages"][0]["muted"], serde_json::json!(true));
    }

    #[tokio::test]
    async fn private_channels_need_membership_in_every_mode() {
        let (s, _d) = state();
        channel(&s, PRIV, 2, 10);
        s.storage.add_channel_member(PRIV, "klv1member", 1, "member").unwrap();
        let t = h(PRIV, 5);
        for q in [
            Q { around: Some(&t), ..NONE },
            Q { after: Some(&t), ..NONE },
            Q { before: Some(&t), ..NONE },
            NONE,
        ] {
            let around = q.around.is_some();
            let (st, _) = call(&s, PRIV, Q { ..q }, Some("klv1stranger")).await;
            assert_eq!(st, StatusCode::NOT_FOUND);
            let (st, _) = call(&s, PRIV, Q { around: around.then_some(t.as_str()), ..NONE }, None).await;
            assert_eq!(st, StatusCode::NOT_FOUND);
        }
        let (st, body) = call(&s, PRIV, Q { around: Some(&t), limit: Some(3), ..NONE }, Some("klv1member")).await;
        assert_eq!(st, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(ids(&v), vec![4, 5, 6]);
    }

    /// Security regression (l2-node 0.150.0): a channel whose `CHANNELS`
    /// row is gone (tombstoned, or mid-purge) must not serve its leftover
    /// index rows to anyone, in any mode.
    #[tokio::test]
    async fn tombstoned_and_purging_channels_are_404_in_every_mode() {
        let (s, _d) = state();
        let purging = PRIVATE_CHANNEL_ID_FLOOR + 78;
        let deleted_pub = 9u64;
        let rowless_priv = PRIVATE_CHANNEL_ID_FLOOR + 79;
        for cid in [PRIV, purging, deleted_pub, rowless_priv] {
            channel(&s, cid, if cid == deleted_pub { 0 } else { 2 }, 10);
            s.storage.add_channel_member(cid, "klv1member", 1, "member").unwrap();
        }
        s.storage.tombstone_channel(PRIV, 1, Some("klv1c")).unwrap();
        s.storage.tombstone_channel(deleted_pub, 1, Some("klv1c")).unwrap();
        // Mid-purge: CHANNELS gone, a purging lifecycle row, data left.
        s.storage.delete_cf(cf::CHANNELS, &purging.to_be_bytes()).unwrap();
        let row = br#"{"v":1,"state":"purging","since_ms":1,"deadline_ms":1,"reason":"no_local_member","phase":1}"#;
        s.storage.put_cf(cf::PRIVATE_CHANNEL_LIFECYCLE, &purging.to_be_bytes(), row).unwrap();
        // A private-range id whose row is missing with no tombstone at all.
        s.storage.delete_cf(cf::CHANNELS, &rowless_priv.to_be_bytes()).unwrap();
        for cid in [PRIV, purging, deleted_pub, rowless_priv] {
            assert!(s.storage.exists_cf(cf::CHANNEL_MSGS, &encode_channel_msg_key(cid, 1_005, &mid(cid, 5))).unwrap());
            let t = h(cid, 5);
            for q in [
                Q { around: Some(&t), ..NONE },
                Q { after: Some(&t), ..NONE },
                Q { before: Some(&t), ..NONE },
                NONE,
            ] {
                for caller in [None, Some("klv1member")] {
                    let (st, _) = call(&s, cid, Q { ..q }, caller).await;
                    assert_eq!(st, StatusCode::NOT_FOUND, "cid {cid} caller {caller:?}");
                }
            }
        }
        // A public id with no row and no tombstone keeps today's behaviour.
        let bare = 11u64;
        put_msg(&s, bare, 0, "klv1author");
        let v = json(&s, bare, NONE).await;
        assert_eq!(ids(&v), vec![0]);
    }

    #[tokio::test]
    async fn a_corrupt_channel_row_fails_closed() {
        let (s, _d) = state();
        channel(&s, PRIV, 2, 3);
        s.storage.put_cf(cf::CHANNELS, &PRIV.to_be_bytes(), b"{not json").unwrap();
        let (st, _) = call(&s, PRIV, Q { around: Some(&h(PRIV, 1)), ..NONE }, None).await;
        assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
        let (st, _) = call(&s, PRIV, NONE, Some("klv1member")).await;
        assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// Parity (decision P1): the REST endpoint applies no ForwardOnly join
    /// floor in any mode — a member that joined after the target still gets
    /// it (confidentiality comes from the epoch keys).
    #[tokio::test]
    async fn a_forward_only_pre_join_target_is_returned() {
        let (s, _d) = state();
        channel(&s, PRIV, 2, 10);
        let meta = serde_json::json!({ "channel_id": PRIV, "channel_type": 2, "creator": "klv1c", "history_visibility": 0 });
        s.storage.put_cf(cf::CHANNELS, &PRIV.to_be_bytes(), meta.to_string().as_bytes()).unwrap(); // 0 = ForwardOnly
        s.storage.add_channel_member(PRIV, "klv1late", 1_000_000, "member").unwrap();
        let (st, body) =
            call(&s, PRIV, Q { around: Some(&h(PRIV, 2)), limit: Some(1), ..NONE }, Some("klv1late")).await;
        assert_eq!(st, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["target_found"], serde_json::json!(true));
        assert_eq!(ids(&v), vec![2]);
    }
}

#[cfg(test)]
mod registry_peer_tests {
    //! `verified_on_chain` (spec 03 §4.1) and the anchor wallet link in
    //! `/network/identity` (spec 12 §4.5), l2-node 0.165.0.
    use super::*;
    use crate::api::state::{CachedBootstrapCandidates, ScPeerIds};
    use crate::crypto::anchor_link::{AnchorWalletLink, AnchorWalletProof};
    use crate::messages::router::MessageRouter;
    use crate::storage::identity::IdentityResolver;
    use crate::storage::rocks::Storage;
    use std::collections::HashMap;
    use std::time::{Duration, Instant};
    use tempfile::TempDir;

    const REGISTERED: &str = "12D3KooWNx9TnsmVQux3fMm6sUUe5tFdeXjECUSyDqYtYfsbt3Mo";
    const KNOWN_ONLY: &str = "12D3KooWEyoppNCUx8Yx66oV9fJnriXwCcXwDDUA2kj6vnc6iDEp";

    /// The registry is configured, but nothing answers there.
    fn state() -> (AppState, TempDir) {
        let dir = TempDir::new().unwrap();
        let storage = Storage::open(dir.path()).unwrap();
        let identity = IdentityResolver::new(storage.clone());
        let router = MessageRouter::new(
            storage.clone(),
            identity.clone(),
            None,
            "testnet".to_string(),
            usize::MAX,
            Arc::new(crate::metrics::counters::NetworkCounters::new()),
            crate::config::RateLimitsConfig::default(),
        );
        let s = AppState::new(
            storage, router, "n".into(), "testnet".into(), "http://127.0.0.1:1".into(), "klv1contract".into(),
            None, identity, None, None, None,
        );
        (s, dir)
    }

    /// The wallet that `mock_rpc` lists as registered.
    fn owner() -> String {
        let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]).verifying_key();
        crate::crypto::pubkey_to_address(&key).unwrap()
    }

    /// An RPC with one registered node. `metadata` answers `getNodeMetadata`;
    /// without `list` everything gets a rate-limit error.
    async fn mock_rpc(list: bool, metadata: &'static str) -> String {
        use base64::Engine;
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes();
        let now = (chrono::Utc::now().timestamp() as u32).to_be_bytes();
        let nodes = serde_json::json!({ "error": "", "data": { "data": {
            "returnCode": "Ok", "returnData": [b64(&key), b64(&now)] }}}).to_string();
        let app = axum::Router::new().route("/vm/query", axum::routing::post(
            move |Json(q): Json<serde_json::Value>| {
                let answer = match (list, q["funcName"] == "getActiveNodes") {
                    (false, _) => (StatusCode::TOO_MANY_REQUESTS, RATE_LIMITED.to_string()),
                    (true, true) => (StatusCode::OK, nodes.clone()),
                    (true, false) => (StatusCode::OK, metadata.to_string()),
                };
                async move { answer }
            },
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        url
    }

    const RATE_LIMITED: &str = r#"{"error":"too many requests"}"#;
    const NOTHING_PUBLISHED: &str = r#"{"error":"","data":{"data":{"returnCode":"Ok","returnData":[]}}}"#;

    /// Refresh over the set from `cached` and tell whether REGISTERED is still
    /// in it, and whether the read counted as failed.
    async fn after_refresh(list: bool, metadata: &'static str, age: Duration) -> (bool, bool) {
        let (mut s, _d) = state();
        s.klever_node_url = mock_rpc(list, metadata).await;
        let s = Arc::new(s);
        put(&s, cached(age)).await;
        let _ = network_bootstrap_candidates(Extension(s.clone())).await;
        let failed = {
            let read = s.bootstrap_candidates_cache.read().await;
            read.as_ref().unwrap().payload.get("source_note").is_some()
        };
        (collect_sc_peer_ids(&s).await.contains(REGISTERED), failed)
    }

    #[tokio::test]
    async fn an_rpc_that_refuses_does_not_count_as_an_empty_registry() {
        let age = BOOTSTRAP_CANDIDATES_TTL;
        assert_eq!(after_refresh(false, "", age).await, (true, true));
        for refused in [RATE_LIMITED, r#"{"message":"slow down"}"#, "<html>"] {
            assert_eq!(after_refresh(true, refused, age).await, (true, true), "{refused}");
            // It keeps its age.
            assert_eq!(after_refresh(true, refused, SC_PEER_IDS_MAX_AGE).await, (false, true));
        }
        // A real answer replaces it.
        assert_eq!(after_refresh(true, NOTHING_PUBLISHED, age).await, (false, false));
    }

    /// The dashboard must not offer a paid registration, or say that the node
    /// can't vote, because the RPC refused.
    #[tokio::test]
    async fn the_dashboard_says_unknown_when_the_rpc_refuses() {
        async fn body(r: impl IntoResponse) -> serde_json::Value {
            let body = axum::body::to_bytes(r.into_response().into_body(), 65_536).await.unwrap();
            serde_json::from_slice(&body).unwrap()
        }
        async fn ask(answer: &'static str) -> (serde_json::Value, serde_json::Value) {
            let app = axum::Router::new()
                .route("/vm/hex", axum::routing::post(move || async move { answer }));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (mut s, _d) = state();
            s.klever_node_url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            s.anchor_wallet_address = Some(owner());
            s.node_address = owner();
            let s = Arc::new(s);
            let query = Query(serde_json::from_str(r#"{"proposal_ids":"1"}"#).unwrap());
            (
                body(crate::api::admin::node_registration(Extension(s.clone())).await).await,
                body(crate::api::admin::governance_node_wallet_status(Extension(s), query).await).await,
            )
        }
        let (reg, gov) = ask(RATE_LIMITED).await;
        assert_eq!(reg["registration_source"], "unknown");
        assert!(reg["registered"].is_null() && reg["fee_klv_raw"].is_null());
        assert!(gov["is_registered_node"].is_null() && gov["is_active"].is_null());
        assert!(gov["votes"]["1"].is_null());
        // The contract itself says no.
        let (reg, gov) = ask(r#"{"error":"","data":{"data":""}}"#).await;
        assert_eq!(reg["registration_source"], "none");
        assert_eq!((&reg["registered"], &reg["fee_klv_raw"]), (&false.into(), &"0".into()));
        assert_eq!((&gov["is_registered_node"], &gov["is_active"]), (&false.into(), &false.into()));
        assert_eq!(gov["votes"]["1"], 0);
    }

    #[test]
    fn a_wallet_that_is_no_longer_registered_is_dropped() {
        let old = cached(Duration::ZERO).sc_peers;
        assert!(ScPeersRead::default().over(old.clone()).is_empty());
        let kept = ScPeersRead(HashMap::from([(owner(), None), ("klv1new".into(), None)])).over(old);
        assert_eq!(kept.keys().collect::<Vec<_>>(), [&owner()]);
    }

    fn addr(peer: &str) -> String {
        format!("/dns4/node.example.org/tcp/41720/p2p/{peer}")
    }

    /// A cache as after a good refresh: one registered peer, one that is only
    /// in the peer book.
    fn cached(age: Duration) -> CachedBootstrapCandidates {
        let at = Instant::now().checked_sub(age).unwrap();
        CachedBootstrapCandidates {
            payload: serde_json::json!({ "candidates": [
                { "peer_id": REGISTERED, "source": "sc" },
                { "peer_id": KNOWN_ONLY, "source": "book" },
            ]}),
            generated_at: at,
            sc_peers: HashMap::from([(owner(), ScPeerIds { ids: vec![REGISTERED.into()], read_at: at })]),
        }
    }

    async fn put(s: &AppState, c: CachedBootstrapCandidates) {
        *s.bootstrap_candidates_cache.write().await = Some(c);
    }

    #[tokio::test]
    async fn a_peer_that_is_only_known_is_not_verified() {
        let (s, _d) = state();
        let s = Arc::new(s);
        put(&s, cached(Duration::ZERO)).await;
        let ids = collect_sc_peer_ids(&s).await;
        assert!(ids.contains(REGISTERED));
        assert!(!ids.contains(KNOWN_ONLY));
    }

    #[test]
    fn registry_view_leaves_this_node_out_of_the_candidates_only() {
        let mut view = ScView::default();
        view.add("klv1other", 5, vec![addr(KNOWN_ONLY), "/dns4/no-peer.example.org/tcp/1".into()], false);
        view.add("klv1self", 6, vec![addr(REGISTERED), format!("{}\u{202e}", addr(REGISTERED))], true);
        assert_eq!(view.peers.0["klv1other"], Some(vec![KNOWN_ONLY.to_string()]));
        assert_eq!(view.peers.0["klv1self"], Some(vec![REGISTERED.to_string()]));
        assert_eq!(view.candidates.len(), 2);
        assert!(view.candidates.iter().all(|c| c.owner_address.as_deref() == Some("klv1other")));
    }

    #[tokio::test]
    async fn a_failed_read_keeps_the_last_good_answer_for_an_hour() {
        let (s, _d) = state();
        let s = Arc::new(s);
        put(&s, cached(BOOTSTRAP_CANDIDATES_TTL)).await;
        let _ = network_bootstrap_candidates(Extension(s.clone())).await;
        {
            let read = s.bootstrap_candidates_cache.read().await;
            assert!(read.as_ref().unwrap().payload.get("source_note").is_some(), "the read failed");
        }
        assert!(collect_sc_peer_ids(&s).await.contains(REGISTERED));
        put(&s, cached(SC_PEER_IDS_MAX_AGE)).await;
        assert!(collect_sc_peer_ids(&s).await.is_empty());
    }

    #[tokio::test]
    async fn an_unread_registry_is_read_in_the_background() {
        let (s, _d) = state();
        let s = Arc::new(s);
        assert!(collect_sc_peer_ids(&s).await.is_empty());
        for _ in 0..200 {
            if s.bootstrap_candidates_cache.read().await.is_some() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("no refresh was started");
    }

    #[tokio::test]
    async fn isolated_nodes_never_ask_the_registry() {
        let (mut s, _d) = state();
        s.sc_discovery_enabled = false;
        let s = Arc::new(s);
        put(&s, cached(BOOTSTRAP_CANDIDATES_TTL)).await;
        assert!(collect_sc_peer_ids(&s).await.is_empty());
        tokio::time::sleep(Duration::from_millis(50)).await;
        let read = s.bootstrap_candidates_cache.read().await;
        assert!(read.as_ref().unwrap().payload.get("source_note").is_none(), "no refresh ran");
    }

    async fn identity(s: AppState) -> serde_json::Value {
        let response = network_identity(Extension(Arc::new(s))).await.into_response();
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let body = axum::body::to_bytes(response.into_body(), 65_536).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn identity_shows_the_link_of_a_separate_anchor_wallet() {
        let (mut s, _d) = state();
        let key = |b: u8| ed25519_dalek::SigningKey::from_bytes(&[b; 32]);
        let link = AnchorWalletLink::new(&key(1), &key(2), "testnet").unwrap().unwrap();
        let body = identity(state().0).await;
        assert!(body["anchor_wallet"].is_null());
        s.anchor_wallet_link = Some(Arc::new(link));
        let body = identity(s).await;
        let proof: AnchorWalletProof = serde_json::from_value(body["anchor_wallet"].clone()).unwrap();
        proof.verify("testnet", chrono::Utc::now().timestamp_millis() as u64).unwrap();
    }
}
