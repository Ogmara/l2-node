//! Klever SC view-call clients for the v0.3.0+ Ogmara KApp surface.
//!
//! These are read-only `/vm/hex` queries against the Ogmara KApp: the
//! permissionless-registration and quorum-anchor view surface introduced
//! in spec 12, plus the user/channel/delegation views the anchored-state
//! repair sweep confirms records with.
//!
//! Encoding rules (see feedback memory "Klever SC Call Data Encoding
//! Patterns"): integer args are minimal big-endian even-length hex;
//! address args are 32 raw bytes hex-encoded; the SC's
//! `ManagedBuffer` returns are wire-encoded as raw bytes (NOT
//! hex-of-hex) — be careful, this is opposite to call-arg encoding.
//!
//! Each function gracefully treats `Anchor not found` / `Not registered`
//! style `require!` failures as `Ok(None)` / `Ok(false)`. Real
//! transport / decoding errors propagate as `Err`.

use anyhow::{Context, Result};
use tracing::warn;

/// Minimal big-endian even-length hex encoding of a u64. Mirrors the
/// anchor TX builder so all SC call paths produce identical wire bytes for
/// the same value. `0` → `"00"`, `1` → `"01"`, `256` → `"0100"`.
fn encode_u64_minimal_hex(v: u64) -> String {
    if v == 0 {
        return "00".to_string();
    }
    let trimmed = format!("{:016x}", v).trim_start_matches('0').to_string();
    if trimmed.len() % 2 != 0 {
        format!("0{}", trimmed)
    } else {
        trimmed
    }
}

/// Hex-encode a klv1... address as the 32 raw bytes the VM
/// expects on the wire. Returns `None` if the address fails bech32
/// decoding (caller should treat that as a programmer bug — wallet
/// addresses entering this module should already have been validated).
fn encode_address_hex(klv_address: &str) -> Option<String> {
    // Any address, not only valid keys: contracts can be registered too.
    crate::crypto::address_to_pubkey_bytes(klv_address).ok().map(hex::encode)
}

/// `Err` unless the contract itself answered, with a result or by refusing the
/// call (`require!`, unknown function). Rate limits, gateway errors and failures
/// of the VM say nothing about the state of the contract, so no caller may take
/// them for "no", "none" or 0. Checked live on both networks (2026-12-29): an
/// answer always has `data.data`, `null` after a refusal, and a refusal names
/// its kind first.
fn ensure_answered(func_name: &str, resp: &serde_json::Value) -> Result<()> {
    let error = match resp.get("error") {
        None | Some(serde_json::Value::Null) => "",
        Some(e) => e.as_str().unwrap_or("error"),
    };
    let from_contract = error.is_empty()
        || ["VMUserError", "VMFunctionNotFound"].iter().any(|kind| error.starts_with(kind));
    if from_contract && resp.pointer("/data/data").is_some() {
        return Ok(());
    }
    let shown: String = error.chars().take(200).collect();
    anyhow::bail!("{func_name}: no answer from the contract: {shown}")
}

/// Run a single `/vm/hex` query with the standard Klever JSON shape
/// and return the raw hex payload (or empty string on no-data).
async fn vm_hex_call(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    func_name: &str,
    args: &[String],
) -> Result<VmHexResponse> {
    let url = format!("{}/vm/hex", klever_node_url.trim_end_matches('/'));
    let body = serde_json::json!({
        "scAddress": contract_address,
        "funcName": func_name,
        "args": args,
    });
    let resp: serde_json::Value = http
        .post(&url)
        .json(&body)
        .send()
        .await
        .with_context(|| format!("POST /vm/hex for {}", func_name))?
        .json()
        .await
        .with_context(|| format!("decoding /vm/hex response for {}", func_name))?;
    ensure_answered(func_name, &resp)?;

    let error = resp
        .get("error")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let data = resp
        .pointer("/data/data")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    Ok(VmHexResponse { error, data })
}

/// Internal: separate the require!-failure case from real transport
/// errors so each caller can decide whether the failure is benign.
struct VmHexResponse {
    error: String,
    data: String,
}

impl VmHexResponse {
    /// True if the SC returned a `require!`-style failure rather than
    /// a transport / decoding error. Used to map known SC errors to
    /// `Ok(None)` / `Ok(false)` at the caller.
    fn is_require_failure(&self) -> bool {
        !self.error.is_empty()
    }
}

/// Like `vm_hex_call` but for views returning `MultiValueEncoded<...>`.
///
/// **Endpoint:** `/vm/query` (NOT `/vm/hex`). Discovered during the
/// SC v0.4.0 testnet bake-in: Klever's `/vm/hex` truncates multi-value
/// returns to the first emitted ManagedBuffer (it's only correct for
/// scalar single-value returns). `/vm/query` is the proper RPC for
/// arrays of return values.
///
/// **Response shape:** items live at `.data.data.returnData` as an
/// array of base64-encoded byte strings. Empty strings encode zero-
/// length values (e.g., a u64 of 0 has minimal-BE encoding `[]`).
/// For `MultiValueEncoded<MultiValue2<A, B>>` the SC flattens to
/// `[a0_b64, b0_b64, a1_b64, b1_b64, ...]` so callers consume in pairs
/// (or triplets, etc.) per their expected tuple shape.
///
/// **Error handling:** transport errors propagate as `Err`. SC-level
/// `require!` failures show up as a non-Ok `returnCode` in the inner
/// response — surfaced via the `error` field on the returned struct
/// so callers can map them to `Ok(empty)` like before.
async fn vm_query_multi(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    func_name: &str,
    args: &[String],
) -> Result<VmQueryMultiResponse> {
    let url = format!("{}/vm/query", klever_node_url.trim_end_matches('/'));
    let body = serde_json::json!({
        "scAddress": contract_address,
        "funcName": func_name,
        "args": args,
    });
    let resp: serde_json::Value = http
        .post(&url)
        .json(&body)
        .send()
        .await
        .with_context(|| format!("POST /vm/query for {}", func_name))?
        .json()
        .await
        .with_context(|| format!("decoding /vm/query response for {}", func_name))?;
    ensure_answered(func_name, &resp)?;

    // Two sources of error:
    //   1. Top-level `.error` (transport / endpoint failure)
    //   2. Inner `.data.data.returnCode` (SC require! / VMUserError)
    let top_error = resp
        .get("error")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let return_code = resp
        .pointer("/data/data/returnCode")
        .and_then(|v| v.as_str())
        .unwrap_or("Ok")
        .to_string();
    let return_message = resp
        .pointer("/data/data/returnMessage")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let error = if !top_error.is_empty() {
        top_error
    } else if return_code != "Ok" {
        // Surface the SC's returnMessage (e.g., "Not registered") so
        // callers can map known failures to benign `Ok(empty)`.
        if return_message.is_empty() {
            return_code
        } else {
            return_message
        }
    } else {
        String::new()
    };

    // Decode returnData (array of base64 strings) into raw byte vectors.
    // Empty string → empty Vec<u8> (legitimate for zero-value encodings).
    let items_b64: Vec<&str> = resp
        .pointer("/data/data/returnData")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();

    use base64::Engine;
    let b64_engine = base64::engine::general_purpose::STANDARD;
    let mut items: Vec<Vec<u8>> = Vec::with_capacity(items_b64.len());
    for b64 in items_b64 {
        let bytes = if b64.is_empty() {
            Vec::new()
        } else {
            b64_engine
                .decode(b64)
                .with_context(|| format!("base64-decoding {} returnData entry", func_name))?
        };
        items.push(bytes);
    }

    Ok(VmQueryMultiResponse { error, items })
}

struct VmQueryMultiResponse {
    error: String,
    /// Raw bytes for each return value, in order. Empty Vec = zero-
    /// length encoding (e.g., u64 of 0).
    items: Vec<Vec<u8>>,
}

impl VmQueryMultiResponse {
    fn is_require_failure(&self) -> bool {
        !self.error.is_empty()
    }
}

// ── Node registry views ─────────────────────────────────────────────

/// Returns true if the address is registered to anchor. Mirrors the
/// SC's `isNodeRegistered` view exactly — with SC ≥ 0.4.0 this is the
/// `registered_node` map only (the v0.3.x dual-OR with the legacy
/// `authorized_anchorer` allowlist was removed in spec 12 Phase 2).
///
/// Returns `Ok(false)` for any address not in the registry. Returns
/// `Err` only on transport / decoding failure (the caller should retry).
pub async fn is_node_registered(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    klv_address: &str,
) -> Result<bool> {
    let address_hex = encode_address_hex(klv_address)
        .with_context(|| format!("invalid klv address: {}", klv_address))?;
    let resp = vm_hex_call(
        http,
        klever_node_url,
        contract_address,
        "isNodeRegistered",
        &[address_hex],
    )
    .await?;

    if resp.is_require_failure() {
        // Bool views shouldn't `require!` — treat as "not registered".
        return Ok(false);
    }
    // bool encoding: empty payload = false, "01" = true.
    Ok(matches!(resp.data.as_str(), "01"))
}

/// Returns the count of permissionlessly-registered nodes. Equivalent
/// to `node_count` on the SC. (With SC ≥ 0.4.0 the legacy allowlist
/// is gone; this view is the only meaningful node-cardinality answer.)
pub async fn get_node_count(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
) -> Result<u64> {
    let resp = vm_hex_call(http, klever_node_url, contract_address, "getNodeCount", &[]).await?;
    if resp.is_require_failure() {
        return Ok(0);
    }
    Ok(decode_u64_be(&resp.data))
}

/// Returns the number of registered nodes that are NOT paused (SC 0.5.0+).
/// This — not [`get_node_count`] — is the denominator behind the hybrid
/// quorum escalation threshold (`max(4, active/2 + 1)`, spec 12 §2.8): a
/// paused node cannot anchor, so it does not count toward how many
/// agreeing anchorers a contested height needs. Surfaced separately from
/// `network_node_count` in the dashboard so "registered" and "active"
/// don't get conflated when some nodes are paused.
pub async fn get_active_node_count(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
) -> Result<u64> {
    let resp = vm_hex_call(
        http,
        klever_node_url,
        contract_address,
        "getActiveNodeCount",
        &[],
    )
    .await?;
    if resp.is_require_failure() {
        return Ok(0);
    }
    Ok(decode_u64_be(&resp.data))
}

/// Returns the registration fee in raw KLV units (1 KLV = 10^6).
/// Returns `Ok(0)` if the SC fee storage is empty (registration is free).
pub async fn get_node_registration_fee(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
) -> Result<u128> {
    let resp = vm_hex_call(
        http,
        klever_node_url,
        contract_address,
        "getNodeRegistrationFee",
        &[],
    )
    .await?;
    if resp.is_require_failure() {
        return Ok(0);
    }
    Ok(decode_u128_be(&resp.data))
}

/// Returns the USER registration fee in raw KLV units (1 KLV = 10^6).
///
/// `Ok(0)` means registration is currently free — which is the state of an
/// already-deployed contract until its owner switches the fee on, so it is
/// the expected reading, not an error. Clients MUST read this before
/// building a `register` transaction: the fee is node-governance controlled
/// and changes without any client release.
///
/// Added in SC 0.10.0. An older contract has no such endpoint, so the call
/// fails `require` and this returns `Ok(0)` — the same value as "free",
/// which is the correct fallback in both cases.
pub async fn get_registration_fee(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
) -> Result<u128> {
    let resp = vm_hex_call(
        http,
        klever_node_url,
        contract_address,
        "getRegistrationFee",
        &[],
    )
    .await?;
    if resp.is_require_failure() {
        return Ok(0);
    }
    Ok(decode_u128_be(&resp.data))
}

/// Returns the share of each user registration fee routed to the referring
/// node, in basis points (10_000 = 100%). `Ok(0)` = the whole fee goes to
/// the protocol treasury. Added in SC 0.10.0; capped on-chain at 8000.
pub async fn get_node_fee_share_bps(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
) -> Result<u64> {
    let resp = vm_hex_call(
        http,
        klever_node_url,
        contract_address,
        "getNodeFeeShareBps",
        &[],
    )
    .await?;
    if resp.is_require_failure() {
        return Ok(0);
    }
    Ok(decode_u64_be(&resp.data))
}

/// Returns the unclaimed KLV `klv_address` has accrued from users who
/// registered through its node. Claimed with the `claimNodeEarnings`
/// endpoint. `Ok(0)` for a non-node address or one with nothing owed.
///
/// Decoded as `u128`, not `u64`: this accumulates without bound until
/// claimed, so it must not silently truncate.
pub async fn get_node_earnings(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    klv_address: &str,
) -> Result<u128> {
    let address_hex = encode_address_hex(klv_address)
        .with_context(|| format!("invalid klv address: {}", klv_address))?;
    let resp = vm_hex_call(
        http,
        klever_node_url,
        contract_address,
        "getNodeEarnings",
        &[address_hex],
    )
    .await?;
    if resp.is_require_failure() {
        return Ok(0);
    }
    Ok(decode_u128_be(&resp.data))
}

/// Returns the total unclaimed node earnings across every operator — the
/// contract's outstanding liability to node operators. Added in SC 0.10.0.
pub async fn get_total_unclaimed_node_earnings(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
) -> Result<u128> {
    let resp = vm_hex_call(
        http,
        klever_node_url,
        contract_address,
        "getTotalUnclaimedNodeEarnings",
        &[],
    )
    .await?;
    if resp.is_require_failure() {
        return Ok(0);
    }
    Ok(decode_u128_be(&resp.data))
}

/// Returns the unix-second timestamp at which `address` registered as
/// a node, or `0` if not registered (or registered via legacy allowlist
/// which doesn't track a timestamp).
pub async fn get_node_registered_at(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    klv_address: &str,
) -> Result<u64> {
    let address_hex = encode_address_hex(klv_address)
        .with_context(|| format!("invalid klv address: {}", klv_address))?;
    let resp = vm_hex_call(
        http,
        klever_node_url,
        contract_address,
        "getNodeRegisteredAt",
        &[address_hex],
    )
    .await?;
    if resp.is_require_failure() {
        return Ok(0);
    }
    Ok(decode_u64_be(&resp.data))
}

// ── Quorum-verified anchor views ────────────────────────────────────

/// Returns the canonical (quorum-confirmed) state root at `block_height`,
/// or `None` if the height has not yet reached quorum (regardless of
/// whether legacy anchors exist there). For an escalated height this may
/// be the §2.9 tiebreak's provisional preview — use
/// [`get_final_canonical_anchor`] when the answer must be final.
pub async fn get_canonical_anchor(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    block_height: u64,
) -> Result<Option<String>> {
    let resp = vm_hex_call(
        http,
        klever_node_url,
        contract_address,
        "getCanonicalAnchor",
        &[encode_u64_minimal_hex(block_height)],
    )
    .await?;
    if resp.is_require_failure() {
        return Ok(None);
    }
    if resp.data.is_empty() {
        return Ok(None);
    }
    // ManagedBuffer return: the SC stores the 64-char ASCII hex root.
    // The /vm/hex layer hex-encodes those ASCII bytes for transport,
    // so we hex-decode once to recover the 64-char hex string.
    let ascii =
        hex::decode(&resp.data).context("hex-decoding getCanonicalAnchor data payload")?;
    let state_root = String::from_utf8(ascii)
        .context("getCanonicalAnchor payload is not valid UTF-8")?;
    if state_root.len() != 64 {
        anyhow::bail!(
            "getCanonicalAnchor returned unexpected length: got {}, expected 64",
            state_root.len()
        );
    }
    Ok(Some(state_root))
}

/// The SC's anchoring finality window (`ANCHOR_FINALITY_WINDOW_BLOCKS`,
/// smart-contract 0.12.0, spec 12 §2.8a): it refuses a `block_height` at or
/// below `tip - 21_600` unless that height's contest is open. Mirrored so
/// the scanner never seals a boundary the SC will refuse, and so the
/// divergence watcher knows when a height can no longer be contested.
pub const SC_FINALITY_WINDOW_BLOCKS: u64 = 21_600;

/// Verifiers trust anchored roots only at multiples of this (spec 03, spec
/// 12 §2.9a; l2-node 0.154.0): 21 600 blocks = 24 h, a boundary EVERY
/// anchoring interval (`interval_hours` ∈ divisors of 24) submits. At any
/// other boundary the honest fleet may not anchor at all — the testnet
/// fleet runs a 4 h grid — so a forged root there would go uncontested
/// (security audit 2026-11-22, round 4, C1).
pub const TRUST_BOUNDARY_BLOCKS: u64 = 21_600;

/// Share of ALL tenured votes at a height that a root must hold, as a
/// fraction `TRUSTED_TENURED_SHARE_NUM / TRUSTED_TENURED_SHARE_DEN` (2/3).
/// Three tenured colluders who front-run a height while one honest node is
/// offline cannot open a contest against the two honest tenured votes, but
/// those votes still count as dissent: 3 of 5 is below 2/3, so the root is
/// not trusted — a liveness loss instead of a forgery (round 6, W1).
/// Denying trust this way needs more than half as many tenured attackers
/// as honest tenured voters.
pub const TRUSTED_TENURED_SHARE_NUM: u64 = 2;
/// See [`TRUSTED_TENURED_SHARE_NUM`].
pub const TRUSTED_TENURED_SHARE_DEN: u64 = 3;

/// The verifiers' tenure rule in one place: at least
/// [`TRUSTED_TENURED_VOTES`] tenured votes for the root, holding at least
/// `TRUSTED_TENURED_SHARE_NUM / _DEN` of all `total` tenured votes at the
/// height. Shared by [`get_final_canonical_anchor`] and the divergence
/// watcher's trust check.
pub fn tenured_quorum_holds(tenured: u32, total: u32) -> bool {
    tenured >= TRUSTED_TENURED_VOTES
        && u64::from(tenured) * TRUSTED_TENURED_SHARE_DEN >= u64::from(total) * TRUSTED_TENURED_SHARE_NUM
}

/// Tenured agreeing votes a root needs before verifiers trust it — the same
/// ANCHOR_QUORUM_MIN the SC uses for base quorum, counted over
/// `getEligibleAgreementCount` (anchorers with 7 days of tenure). Roots
/// canonicalized only by fresh nodes, or written before SC 0.12.0 (no
/// tenure classification at all), never qualify (round 4, C1/C2).
pub const TRUSTED_TENURED_VOTES: u32 = 3;

/// Blocks a NON-escalated canonical root must have aged before
/// [`get_final_canonical_anchor`] trusts it (spec 03, spec 12 §2.9a):
/// 2 700 blocks ≈ 3 h at 4 s blocks. Front-running a live boundary is still
/// possible — colluders can submit at `nonce == H` while honest nodes wait
/// for confirmations — and until honest nodes reach base quorum on the real
/// root (escalating the height) the front-run root IS the canonical answer.
/// Honest nodes anchor a boundary within about an hour, so a root that has
/// stayed uncontested for 3 h has been checked by them.
pub const ANCHOR_SETTLE_BLOCKS: u64 = 2_700;

/// The FINAL canonical anchored root at `block_height`, or `None` when
/// there is none yet:
/// - a non-escalated height's `getCanonicalAnchor` answer, once it has
///   SETTLED: at least `ANCHOR_SETTLE_BLOCKS` behind the Klever node's own
///   chain tip (`/node/overview` nonce — not the SC's submission watermark,
///   which a pre-0.12.0 contract let anyone push past the tip);
/// - only for a daily trust boundary (`TRUST_BOUNDARY_BLOCKS`) at or below
///   the tip — any other height is refused outright (`None`);
/// - in every case only if at least `TRUSTED_TENURED_VOTES` tenured
///   anchorers agreed on that root (`getEligibleAgreementCount`) AND those
///   are at least two thirds of all tenured votes at the height
///   (`getTenuredVotesAt`); an older contract without the views errors →
///   fail closed;
/// - a non-escalated root only once it is `min_age` blocks behind the tip
///   (callers pass `ANCHOR_SETTLE_BLOCKS` to trust a settled root, or
///   `SC_FINALITY_WINDOW_BLOCKS` to require one that can no longer be
///   contested — snapshot bootstrap, which imports irreversibly);
/// - an escalated height's final resolution (`getEscalatedCanonical`) —
///   never the tiebreak's provisional preview, and `None` for a disputed
///   height (tied vote counts, SC 0.12.0), which has no root.
///
/// "Final" here means settled, not immutable: a non-escalated height can
/// still be contested until it is `SC_FINALITY_WINDOW_BLOCKS` old. Escalation
/// is re-checked after reading the root, so one that starts between the two
/// reads cannot slip a provisional root through. sdk-js 0.72.0
/// `getFinalCanonicalAnchor` applies the same rules. Errors propagate (fail
/// closed).
pub async fn get_final_canonical_anchor(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    block_height: u64,
    min_age: u64,
) -> Result<Option<String>> {
    if block_height == 0 || block_height % TRUST_BOUNDARY_BLOCKS != 0 {
        return Ok(None);
    }
    let tip = get_node_nonce(http, klever_node_url).await?;
    if block_height > tip {
        return Ok(None);
    }
    let root = if is_divergence_escalated(http, klever_node_url, contract_address, block_height).await? {
        get_escalated_canonical(http, klever_node_url, contract_address, block_height).await?
    } else {
        let Some(root) = get_canonical_anchor(http, klever_node_url, contract_address, block_height).await? else {
            return Ok(None);
        };
        if tip < block_height.saturating_add(min_age) {
            return Ok(None);
        }
        if is_divergence_escalated(http, klever_node_url, contract_address, block_height).await? {
            get_escalated_canonical(http, klever_node_url, contract_address, block_height).await?
        } else {
            Some(root)
        }
    };
    let Some(root) = root else {
        return Ok(None);
    };
    let tenured =
        get_eligible_agreement_count(http, klever_node_url, contract_address, block_height, &root).await?;
    if tenured < TRUSTED_TENURED_VOTES {
        return Ok(None);
    }
    let total = get_tenured_votes_at(http, klever_node_url, contract_address, block_height).await?;
    if !tenured_quorum_holds(tenured, total) {
        return Ok(None);
    }
    Ok(Some(root))
}

/// Every tenured vote at `block_height`, whatever its root
/// (`getTenuredVotesAt`, SC 0.12.0). Errors on a contract without the view.
pub async fn get_tenured_votes_at(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    block_height: u64,
) -> Result<u32> {
    let resp = vm_hex_call(
        http,
        klever_node_url,
        contract_address,
        "getTenuredVotesAt",
        &[encode_u64_minimal_hex(block_height)],
    )
    .await?;
    if resp.is_require_failure() {
        anyhow::bail!("getTenuredVotesAt refused: {}", resp.error);
    }
    // Parse strictly: `decode_u64_be` maps malformed or oversized data to 0,
    // which here would mean "no dissent" and let the share check pass.
    // Treat anything that is not a ≤ 8-byte hex number as maximal dissent.
    let data = resp.data.trim();
    let valid = data.len() <= 16 && data.len() % 2 == 0 && data.bytes().all(|b| b.is_ascii_hexdigit());
    if !valid {
        return Ok(u32::MAX);
    }
    Ok(u32::try_from(decode_u64_be(data)).unwrap_or(u32::MAX))
}

/// Tenured agreeing votes for (height, root) — `getEligibleAgreementCount`
/// (SC 0.12.0). `root` is the hex string the SC stores (as returned by
/// `getCanonicalAnchor`). Errors on a contract without the view.
pub async fn get_eligible_agreement_count(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    block_height: u64,
    root: &str,
) -> Result<u32> {
    let resp = vm_hex_call(
        http,
        klever_node_url,
        contract_address,
        "getEligibleAgreementCount",
        // Lowercase, as honest nodes submit it and as sdk-js queries it.
        &[encode_u64_minimal_hex(block_height), hex::encode(root.to_ascii_lowercase().as_bytes())],
    )
    .await?;
    if resp.is_require_failure() {
        anyhow::bail!("getEligibleAgreementCount refused: {}", resp.error);
    }
    // Fail closed on an impossible oversized value.
    Ok(u32::try_from(decode_u64_be(&resp.data)).unwrap_or(0))
}

/// Whether an escalated height's contest closed with tied top vote counts
/// (`isAnchorDisputed`, SC 0.12.0): it has no canonical root. Errors on a
/// contract without the view — callers treat that as "unknown".
pub async fn is_anchor_disputed(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    block_height: u64,
) -> Result<bool> {
    let resp = vm_hex_call(
        http,
        klever_node_url,
        contract_address,
        "isAnchorDisputed",
        &[encode_u64_minimal_hex(block_height)],
    )
    .await?;
    if resp.is_require_failure() {
        anyhow::bail!("isAnchorDisputed refused: {}", resp.error);
    }
    Ok(matches!(resp.data.as_str(), "01"))
}

/// Returns the FINAL escalated-mode resolution for a height, or `None`
/// while its contest is still open.
///
/// Distinct from [`get_canonical_anchor`]: for an escalated height,
/// `get_canonical_anchor` returns the §2.9 tiebreak's PROVISIONAL preview
/// (computed read-only) the instant escalation triggers — well before the
/// `TIEBREAK_GRACE_PERIOD_SECS` window closes, and that preview can still
/// change while the contest is open. The view returns the materialized
/// `escalated_canonical`, or — since SC 0.12.0 — the tiebreak winner once
/// the contest's 24 h grace has elapsed and the SC refuses further
/// submissions for the height (spec 12 §2.9a); while the contest is open it
/// returns nothing. So `None` here means "still provisional," never "not
/// escalated" — check `is_divergence_escalated` first. Once `Some`, the
/// value is final and always matches what `get_canonical_anchor` returns
/// for that height from then on.
///
/// Added in SC 0.7.0 specifically so the divergence-watcher (below) can
/// avoid treating a provisional preview as a settled resolution.
pub async fn get_escalated_canonical(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    block_height: u64,
) -> Result<Option<String>> {
    let resp = vm_hex_call(
        http,
        klever_node_url,
        contract_address,
        "getEscalatedCanonical",
        &[encode_u64_minimal_hex(block_height)],
    )
    .await?;
    if resp.is_require_failure() || resp.data.is_empty() {
        return Ok(None);
    }
    let ascii =
        hex::decode(&resp.data).context("hex-decoding getEscalatedCanonical data payload")?;
    let state_root = String::from_utf8(ascii)
        .context("getEscalatedCanonical payload is not valid UTF-8")?;
    if state_root.len() != 64 {
        anyhow::bail!(
            "getEscalatedCanonical returned unexpected length: got {}, expected 64",
            state_root.len()
        );
    }
    Ok(Some(state_root))
}

/// Returns the highest block height that has reached canonical
/// (quorum) status. Zero if none yet.
pub async fn get_latest_canonical_height(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
) -> Result<u64> {
    let resp = vm_hex_call(
        http,
        klever_node_url,
        contract_address,
        "getLatestCanonicalHeight",
        &[],
    )
    .await?;
    if resp.is_require_failure() {
        return Ok(0);
    }
    Ok(decode_u64_be(&resp.data))
}

// ── Hybrid quorum / divergence views (SC v0.4.0, spec 12 §2.8) ──────

/// Returns true if the SC has entered escalated mode for this height
/// (a second distinct root reached `ANCHOR_QUORUM_MIN`). Consumed by
/// the divergence-watcher in `chain::anchoring` to downgrade
/// `anchor_divergence` alerts from critical to info when our root
/// matches the escalated canonical (spec 12 §5.4).
pub async fn is_divergence_escalated(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    block_height: u64,
) -> Result<bool> {
    let resp = vm_hex_call(
        http,
        klever_node_url,
        contract_address,
        "isDivergenceEscalated",
        &[encode_u64_minimal_hex(block_height)],
    )
    .await?;
    if resp.is_require_failure() {
        return Ok(false);
    }
    Ok(matches!(resp.data.as_str(), "01"))
}

/// Returns the snapshotted escalated threshold for this height
/// (`max(ANCHOR_QUORUM_MIN + 1, active_node_count/2 + 1)`). Returns 0 if
/// the height never escalated. Diagnostic display only: since SC 0.12.0
/// the threshold no longer resolves a contest (spec 12 §2.9a).
pub async fn get_escalated_threshold(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    block_height: u64,
) -> Result<u32> {
    let resp = vm_hex_call(
        http,
        klever_node_url,
        contract_address,
        "getEscalatedThreshold",
        &[encode_u64_minimal_hex(block_height)],
    )
    .await?;
    if resp.is_require_failure() {
        return Ok(0);
    }
    // Threshold fits in u32 by construction (node_count is u64 but
    // realistic networks stay well under u32::MAX / 2).
    Ok(decode_u64_be(&resp.data) as u32)
}

// ── Node pause / metadata views (SC v0.4.0, spec 12 §2.10 + §2.11) ──

/// Returns true if the address is registered AND currently paused
/// (false for active OR unregistered addresses — callers needing to
/// distinguish should pair with `is_node_registered`).
pub async fn is_node_paused(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    klv_address: &str,
) -> Result<bool> {
    let address_hex = encode_address_hex(klv_address)
        .with_context(|| format!("invalid klv address: {}", klv_address))?;
    let resp = vm_hex_call(
        http,
        klever_node_url,
        contract_address,
        "isNodePaused",
        &[address_hex],
    )
    .await?;
    if resp.is_require_failure() {
        return Ok(false);
    }
    Ok(matches!(resp.data.as_str(), "01"))
}

/// Returns the published multiaddr list for `address`. `Err` when the RPC
/// did not ask the contract (e.g. a rate limit). Empty result
/// means the operator has not published (the registration may still
/// be active; this view answers `getNodeMetadata`, not "is registered").
///
/// Each entry is the raw multiaddr string the operator submitted —
/// caller parses (typically with libp2p::Multiaddr::from_str). The SC
/// stores them opaquely so transport additions (QUIC variants,
/// WebTransport, onion) ship without contract upgrades.
pub async fn get_node_metadata(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    klv_address: &str,
) -> Result<Vec<String>> {
    /// Consumer-side cap on `getNodeMetadata` returned entries —
    /// defense in depth against a future SC change or a hostile RPC
    /// returning oversized payloads. The SC enforces 8 entries
    /// server-side (spec 12 §2.10 `NODE_METADATA_MAX_ENTRIES`); we
    /// allow 2× headroom and reject larger as a protocol error.
    const MAX_RETURNED_ENTRIES: usize = 16;

    let address_hex = encode_address_hex(klv_address)
        .with_context(|| format!("invalid klv address: {}", klv_address))?;
    let resp = vm_query_multi(
        http,
        klever_node_url,
        contract_address,
        "getNodeMetadata",
        &[address_hex],
    )
    .await?;
    if resp.is_require_failure() {
        return Ok(Vec::new());
    }
    if resp.items.len() > MAX_RETURNED_ENTRIES {
        anyhow::bail!(
            "getNodeMetadata returned too many entries: {} > {}",
            resp.items.len(),
            MAX_RETURNED_ENTRIES
        );
    }
    // Each item is raw bytes of a ManagedBuffer. The SC stores
    // multiaddr strings as ASCII bytes, so each item IS the multiaddr
    // string in bytes.
    let mut out = Vec::with_capacity(resp.items.len());
    // The contract accepts any bytes. An entry that is no text is no address,
    // and must not count as a failed read: several callers discard a whole
    // round then, so one operator could stop them for good.
    out.extend(resp.items.into_iter().filter_map(|bytes| String::from_utf8(bytes).ok()));
    Ok(out)
}

/// One entry from `get_active_nodes` — a registered, non-paused node
/// with its last-anchor timestamp (unix seconds, 0 if never anchored).
#[derive(Debug, Clone)]
pub struct ActiveNode {
    /// The anchorer's klv1... address (bech32-encoded from on-chain
    /// 32-byte raw key).
    pub address: String,
    /// `block_timestamp` of the address's most recent successful
    /// `anchorState`. Zero if they have never anchored.
    pub last_anchor_at: u64,
}

/// Returns a paginated list of active nodes (registered + not paused)
/// from the SC. `limit` is hard-capped at 64 by the SC; passing > 64
/// will trigger a `require!` failure (treated as empty result here).
/// `Err` when the RPC did not ask the contract (e.g. a rate limit).
///
/// One page. Callers that need the registry use [`list_active_nodes`].
async fn get_active_nodes(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    offset: u32,
    limit: u32,
) -> Result<Vec<ActiveNode>> {
    let resp = vm_query_multi(
        http,
        klever_node_url,
        contract_address,
        "getActiveNodes",
        &[
            encode_u64_minimal_hex(offset as u64),
            encode_u64_minimal_hex(limit as u64),
        ],
    )
    .await?;
    if resp.is_require_failure() {
        return Ok(Vec::new());
    }

    // Layout: `MultiValueEncoded<MultiValue2<Address, u64>>` flattens
    // to [addr0_bytes, ts0_bytes, addr1_bytes, ts1_bytes, ...]. Each
    // address is 32 raw bytes; each u64 is minimal-BE bytes (possibly
    // empty for zero). Consume in pairs; an odd-length response is a
    // protocol mismatch and we surface it as an error.
    if resp.items.len() % 2 != 0 {
        anyhow::bail!(
            "getActiveNodes returned odd-length sequence: {} items",
            resp.items.len()
        );
    }

    let mut out = Vec::with_capacity(resp.items.len() / 2);
    for pair in resp.items.chunks_exact(2) {
        let address = decode_address_bytes("getActiveNodes", &pair[0])?;
        let last_anchor_at = decode_u64_be_bytes(&pair[1]);
        out.push(ActiveNode {
            address,
            last_anchor_at,
        });
    }
    Ok(out)
}

/// Page size of `getActiveNodes`; the contract's own maximum.
const ACTIVE_NODES_PAGE: u32 = 64;
/// Registered nodes looked at in one read of the registry, at most.
const ACTIVE_NODES_SCAN_MAX: u32 = 64 * 32;
/// `getNodeMetadata` calls in flight at a time.
const METADATA_CONCURRENCY: usize = 8;

/// All active nodes whose last anchor is not older than `min_anchor_at`
/// (0: all, also those that never anchored). `Err` if any page can't be read:
/// part of the list must not pass for all of it.
pub async fn list_active_nodes(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    min_anchor_at: u64,
) -> Result<Vec<ActiveNode>> {
    let mut out = Vec::new();
    let mut offset = 0;
    while offset < ACTIVE_NODES_SCAN_MAX {
        let page =
            get_active_nodes(http, klever_node_url, contract_address, offset, ACTIVE_NODES_PAGE)
                .await?;
        let last = (page.len() as u32) < ACTIVE_NODES_PAGE;
        out.extend(page.into_iter().filter(|n| n.last_anchor_at >= min_anchor_at));
        if last {
            break;
        }
        offset += ACTIVE_NODES_PAGE;
    }
    Ok(out)
}

/// The published addresses of `nodes`, in the same order, read several at a
/// time. Those not read before `deadline` are `Err`.
pub async fn get_metadata_of(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    nodes: Vec<ActiveNode>,
    deadline: std::time::Instant,
) -> Vec<(ActiveNode, Result<Vec<String>>)> {
    use futures::StreamExt;
    let deadline = tokio::time::Instant::from_std(deadline);
    futures::stream::iter(nodes)
        .map(|node| async move {
            // `timeout_at` polls the call first, so without this check every
            // late one would still send its request.
            let read = if tokio::time::Instant::now() >= deadline {
                Err(anyhow::anyhow!("no time left"))
            } else {
                let call = get_node_metadata(http, klever_node_url, contract_address, &node.address);
                tokio::time::timeout_at(deadline, call)
                    .await
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("no time left")))
            };
            (node, read)
        })
        .buffered(METADATA_CONCURRENCY)
        .collect()
        .await
}

// ── Governance views (governance-dashboard-plan.md Phase 5) ─────────
//
// Two independent tracks on the SC (user-gated `listProposals`/
// `getProposalTally`/`getUserVote`/`getProposalCount`, and the additive
// node-gated `listNodeProposals`/`getNodeProposalTally`/`getNodeVote`/
// `getNodeProposalCount`) share byte-identical wire shapes — same
// 13-field list-item layout, same 5-field tally, same single-`u8` vote
// status. DRY design: one private generic decode+fetch helper per
// shape, `func_name` is the only thing that differs between the two
// tracks' thin public wrappers below. This halves the decode-logic
// surface area that could drift or have an undetected bug in one track
// but not the other. `get_node_count`/`get_active_node_count` (above)
// are the node-track quorum denominator and need no new code here.

/// One row from `listProposals`/`listNodeProposals` — the flattened
/// 13-field `MultiValue13` tuple the SC's `query.rs` emits for both
/// tracks (id, proposer, description, param_key, param_value,
/// created_at, expires_at, executed, vote_count, oppose_count, quorum,
/// quorum_met, supermajority_met).
#[derive(Debug, Clone)]
pub struct ProposalSummary {
    pub id: u64,
    /// bech32 klv1... address, decoded via the same raw-bytes →
    /// `decode_address_bytes` path `get_active_nodes` uses.
    pub proposer: String,
    /// Attacker-influenced: any registered user/node can set this
    /// (up to 512 bytes, SC-enforced) via `createProposal`/
    /// `createNodeProposal`. Not sanitized at this layer by design —
    /// escape/sanitize at the render layer (dashboard, Phase 7), not here.
    pub description: String,
    /// Attacker-influenced — see `description`. Not sanitized here.
    pub param_key: String,
    /// Decimal string — the on-chain value is a `BigUint` which may
    /// exceed u64/u128, so this is never parsed into a fixed-width
    /// integer here. Phase 6's calldata builder will need the reverse
    /// (decimal string → bytes) conversion; share `bytes_be_to_decimal_string`
    /// with it rather than writing a second, untested one.
    pub param_value: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub executed: bool,
    pub vote_count: u64,
    pub oppose_count: u64,
    pub quorum: u64,
    pub quorum_met: bool,
    pub supermajority_met: bool,
}

/// The `MultiValue5<u64, u64, u64, bool, bool>` tally shape shared by
/// `getProposalTally`/`getNodeProposalTally` — also exactly the trailing
/// 5 fields of [`ProposalSummary`].
#[allow(dead_code, reason = "governance tally views: tested against the SC wire shape, no node caller yet")]
#[derive(Debug, Clone)]
pub struct ProposalTally {
    pub vote_count: u64,
    pub oppose_count: u64,
    pub quorum: u64,
    pub quorum_met: bool,
    pub supermajority_met: bool,
}

/// Flattened return-item count per proposal row — the 13-field tuple
/// both tracks' `listX` views share.
const PROPOSAL_SUMMARY_ITEM_COUNT: usize = 13;

/// Consumer-side cap on `listProposals`/`listNodeProposals` returned
/// items — defense in depth against a future SC change or a
/// hostile/compromised RPC endpoint returning an oversized payload,
/// same rationale as `get_node_metadata`'s `MAX_RETURNED_ENTRIES`
/// above. The SC enforces `limit <= LIST_PROPOSALS_MAX_LIMIT` (20)
/// server-side (`smart-contract/src/governance.rs`); this allows 2x
/// headroom (40 rows) and rejects larger as a protocol error, BEFORE
/// building any `ProposalSummary` — `vm_query_multi` itself has no
/// size bound, so without this check a malicious `klever_node_url`
/// could force unbounded base64-decode + allocation here.
const MAX_RETURNED_PROPOSAL_ROWS: usize = 40;

/// klever-sc bool wire encoding on a `/vm/query` multi-value item: empty
/// = false, non-empty (first byte nonzero) = true. This is the
/// multi-value counterpart to the `/vm/hex` scalar-bool convention
/// `is_node_registered`/`is_node_paused` already rely on (`"01"` = true,
/// empty = false).
fn decode_bool_bytes(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes[0] != 0
}

/// 32 raw bytes → bech32 klv1... address. Not checked to be an Ed25519 key:
/// a contract can register or propose as well, and its address often is none.
/// One such entry must not make the whole list unreadable.
fn decode_address_bytes(func_name: &str, bytes: &[u8]) -> Result<String> {
    if bytes.len() != 32 {
        anyhow::bail!(
            "{} address has wrong length: got {}, expected 32",
            func_name,
            bytes.len()
        );
    }
    let mut raw = [0u8; 32];
    raw.copy_from_slice(bytes);
    crate::crypto::address_from_bytes(&raw)
        .with_context(|| format!("encoding {} address as bech32", func_name))
}

/// Decode one flattened proposal-summary chunk (exactly
/// [`PROPOSAL_SUMMARY_ITEM_COUNT`] items) into a [`ProposalSummary`].
/// `func_name` is only used to make error messages point at the right
/// caller — the decode logic itself is track-agnostic.
fn decode_proposal_summary(func_name: &str, items: &[Vec<u8>]) -> Result<ProposalSummary> {
    if items.len() != PROPOSAL_SUMMARY_ITEM_COUNT {
        anyhow::bail!(
            "{} returned unexpected item count in one row: {} (expected {})",
            func_name,
            items.len(),
            PROPOSAL_SUMMARY_ITEM_COUNT
        );
    }
    Ok(ProposalSummary {
        id: decode_u64_be_bytes(&items[0]),
        proposer: decode_address_bytes(func_name, &items[1])?,
        description: String::from_utf8(items[2].clone())
            .with_context(|| format!("{} description is not valid UTF-8", func_name))?,
        param_key: String::from_utf8(items[3].clone())
            .with_context(|| format!("{} param_key is not valid UTF-8", func_name))?,
        param_value: bytes_be_to_decimal_string(&items[4]),
        created_at: decode_u64_be_bytes(&items[5]),
        expires_at: decode_u64_be_bytes(&items[6]),
        executed: decode_bool_bytes(&items[7]),
        vote_count: decode_u64_be_bytes(&items[8]),
        oppose_count: decode_u64_be_bytes(&items[9]),
        quorum: decode_u64_be_bytes(&items[10]),
        quorum_met: decode_bool_bytes(&items[11]),
        supermajority_met: decode_bool_bytes(&items[12]),
    })
}

/// Decode a 5-item `MultiValue5<u64, u64, u64, bool, bool>` tally.
#[allow(dead_code, reason = "governance tally views: tested against the SC wire shape, no node caller yet")]
fn decode_proposal_tally(func_name: &str, items: &[Vec<u8>]) -> Result<ProposalTally> {
    if items.len() != 5 {
        anyhow::bail!(
            "{} returned unexpected item count: {} (expected 5)",
            func_name,
            items.len()
        );
    }
    Ok(ProposalTally {
        vote_count: decode_u64_be_bytes(&items[0]),
        oppose_count: decode_u64_be_bytes(&items[1]),
        quorum: decode_u64_be_bytes(&items[2]),
        quorum_met: decode_bool_bytes(&items[3]),
        supermajority_met: decode_bool_bytes(&items[4]),
    })
}

/// Shared paginated-list fetch+decode. `func_name` is the only thing
/// that differs between `listProposals` (user track) and
/// `listNodeProposals` (node track).
async fn list_proposals_generic(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    func_name: &str,
    offset: u32,
    limit: u32,
) -> Result<Vec<ProposalSummary>> {
    let resp = vm_query_multi(
        http,
        klever_node_url,
        contract_address,
        func_name,
        &[
            encode_u64_minimal_hex(offset as u64),
            encode_u64_minimal_hex(limit as u64),
        ],
    )
    .await?;
    if resp.is_require_failure() {
        return Ok(Vec::new());
    }
    if resp.items.len() > MAX_RETURNED_PROPOSAL_ROWS * PROPOSAL_SUMMARY_ITEM_COUNT {
        anyhow::bail!(
            "{} returned too many items: {} > {} rows worth ({})",
            func_name,
            resp.items.len(),
            MAX_RETURNED_PROPOSAL_ROWS,
            MAX_RETURNED_PROPOSAL_ROWS * PROPOSAL_SUMMARY_ITEM_COUNT
        );
    }
    if resp.items.len() % PROPOSAL_SUMMARY_ITEM_COUNT != 0 {
        anyhow::bail!(
            "{} returned a length not a multiple of {}: {} items",
            func_name,
            PROPOSAL_SUMMARY_ITEM_COUNT,
            resp.items.len()
        );
    }
    // Decode leniently, per row — do NOT fail the whole page on one bad
    // row. `description`/`param_key` are attacker-influenced and, per
    // `ProposalSummary`'s own doc, validated only for LENGTH at create
    // time, never encoding (unlike `param_key`, which the node-track
    // additionally UTF-8-checks at create time — the user-track
    // `description` field has no such check on either track). A single
    // non-UTF-8 `description` used to fail `decode_proposal_summary` and
    // propagate through this function's old `collect::<Result<Vec<_>>>()`
    // as an `Err` for the ENTIRE page — and since a page must decode
    // before pagination can advance past it, one hostile proposal near
    // the start of the id space would permanently wedge every caller
    // that walks forward from offset 0, including `governance_autoexec`
    // (l2-node 0.134.0), which is now an automated, fee-spending
    // consumer of this exact path (Security Audit finding on that
    // feature). Skipping the row and logging is strictly safer than
    // failing the page: the caller sees one fewer row rather than none.
    let mut out = Vec::with_capacity(resp.items.len() / PROPOSAL_SUMMARY_ITEM_COUNT);
    for chunk in resp.items.chunks_exact(PROPOSAL_SUMMARY_ITEM_COUNT) {
        match decode_proposal_summary(func_name, chunk) {
            Ok(summary) => out.push(summary),
            Err(e) => {
                warn!(func_name, error = %e, "skipping undecodable proposal row");
            }
        }
    }
    Ok(out)
}

/// Shared proposal-count fetch+decode (plain scalar u64 via `/vm/hex`,
/// same pattern as `get_node_count`).
async fn get_proposal_count_generic(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    func_name: &str,
) -> Result<u64> {
    let resp = vm_hex_call(http, klever_node_url, contract_address, func_name, &[]).await?;
    if resp.is_require_failure() {
        return Ok(0);
    }
    Ok(decode_u64_be(&resp.data))
}

/// Shared tally fetch+decode. `Ok(None)` for a nonexistent proposal ID
/// (the SC's `require!(!proposal(id).is_empty(), "Proposal not
/// found")`) — a benign, expected case, not a transport error.
#[allow(dead_code, reason = "governance tally views: tested against the SC wire shape, no node caller yet")]
async fn get_proposal_tally_generic(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    func_name: &str,
    proposal_id: u64,
) -> Result<Option<ProposalTally>> {
    let resp = vm_query_multi(
        http,
        klever_node_url,
        contract_address,
        func_name,
        &[encode_u64_minimal_hex(proposal_id)],
    )
    .await?;
    if resp.is_require_failure() {
        return Ok(None);
    }
    Ok(Some(decode_proposal_tally(func_name, &resp.items)?))
}

/// Shared vote-status fetch+decode: 0 = has not voted, 1 = support, 2 =
/// oppose — mirrors the SC's `VOTE_SUPPORT`/`VOTE_OPPOSE` u8 markers
/// (`governance.rs`), reused as-is by the node track.
async fn get_vote_status_generic(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    func_name: &str,
    proposal_id: u64,
    voter_klv_address: &str,
) -> Result<u8> {
    let address_hex = encode_address_hex(voter_klv_address)
        .with_context(|| format!("invalid klv address: {}", voter_klv_address))?;
    let resp = vm_hex_call(
        http,
        klever_node_url,
        contract_address,
        func_name,
        &[encode_u64_minimal_hex(proposal_id), address_hex],
    )
    .await?;
    if resp.is_require_failure() || resp.data.is_empty() {
        return Ok(0);
    }
    let bytes = hex::decode(&resp.data)
        .with_context(|| format!("decoding {} u8 return as hex", func_name))?;
    Ok(bytes.first().copied().unwrap_or(0))
}

// --- User-track wrappers ---

pub async fn get_proposal_count(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
) -> Result<u64> {
    get_proposal_count_generic(http, klever_node_url, contract_address, "getProposalCount").await
}

pub async fn list_proposals(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    offset: u32,
    limit: u32,
) -> Result<Vec<ProposalSummary>> {
    list_proposals_generic(
        http,
        klever_node_url,
        contract_address,
        "listProposals",
        offset,
        limit,
    )
    .await
}

#[allow(dead_code, reason = "governance tally views: tested against the SC wire shape, no node caller yet")]
pub async fn get_proposal_tally(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    proposal_id: u64,
) -> Result<Option<ProposalTally>> {
    get_proposal_tally_generic(
        http,
        klever_node_url,
        contract_address,
        "getProposalTally",
        proposal_id,
    )
    .await
}

#[allow(dead_code, reason = "governance tally views: tested against the SC wire shape, no node caller yet")]
pub async fn get_user_vote(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    proposal_id: u64,
    voter_klv_address: &str,
) -> Result<u8> {
    get_vote_status_generic(
        http,
        klever_node_url,
        contract_address,
        "getUserVote",
        proposal_id,
        voter_klv_address,
    )
    .await
}

// --- Node-track wrappers (additive) ---

pub async fn get_node_proposal_count(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
) -> Result<u64> {
    get_proposal_count_generic(
        http,
        klever_node_url,
        contract_address,
        "getNodeProposalCount",
    )
    .await
}

pub async fn list_node_proposals(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    offset: u32,
    limit: u32,
) -> Result<Vec<ProposalSummary>> {
    list_proposals_generic(
        http,
        klever_node_url,
        contract_address,
        "listNodeProposals",
        offset,
        limit,
    )
    .await
}

#[allow(dead_code, reason = "governance tally views: tested against the SC wire shape, no node caller yet")]
pub async fn get_node_proposal_tally(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    proposal_id: u64,
) -> Result<Option<ProposalTally>> {
    get_proposal_tally_generic(
        http,
        klever_node_url,
        contract_address,
        "getNodeProposalTally",
        proposal_id,
    )
    .await
}

pub async fn get_node_vote(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    proposal_id: u64,
    voter_klv_address: &str,
) -> Result<u8> {
    get_vote_status_generic(
        http,
        klever_node_url,
        contract_address,
        "getNodeVote",
        proposal_id,
        voter_klv_address,
    )
    .await
}

// ── Transport classifier (spec 13 §4.5, l2-node 0.46.5+) ────────────

/// Coarse transport tag derived from a multiaddr's protocol stack.
/// Used to surface "high-resilience mode available" in dashboards and
/// to let SDK consumers filter peer candidates by reachability profile
/// without having to parse multiaddrs themselves (spec 13 §4.5).
///
/// Classification is client-side and intentionally permissive:
/// unrecognized protocol stacks degrade to [`TransportKind::Unknown`]
/// rather than triggering an error so a forward-compat SC change
/// (new transport string published via `setNodeMetadata`) does not
/// break older nodes — they just emit `unknown` until they're upgraded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportKind {
    /// Public-internet transport: `/ip4`, `/ip6`, `/dns4`, `/dns6`,
    /// `/dns` followed by `/tcp` or `/udp + /quic-v1`.
    Clearnet,
    /// Tor onion service: `/onion` or `/onion3`.
    Onion,
    /// I2P garlic routing: `/garlic` (reserved — no current
    /// implementation; emit if and when an operator publishes one).
    I2p,
    /// Anything else (loopback `/ip4/127.0.0.1`, future protocols,
    /// malformed payloads). Caller decides whether to dial these.
    Unknown,
}

impl TransportKind {
    /// Lowercase wire string used by REST responses and dashboards.
    /// Stable identifier — clients pin against these values, so any
    /// rename here is a breaking API change.
    pub fn as_str(self) -> &'static str {
        match self {
            TransportKind::Clearnet => "clearnet",
            TransportKind::Onion => "onion",
            TransportKind::I2p => "i2p",
            TransportKind::Unknown => "unknown",
        }
    }
}

/// Classify a multiaddr string by its outermost transport-meaningful
/// protocol prefix. Routable-clearnet detection parses the multiaddr's
/// IP component (when present) and rejects all non-routable ranges,
/// not just loopback — defense against a hostile node operator who
/// publishes a private-network or cloud-metadata multiaddr via
/// `setNodeMetadata` to trick SDK consumers into surfacing or dialing
/// internal targets (Security Audit W1, 0.46.5).
///
/// Rules (first match wins, scanned left-to-right):
/// - Starts with `/onion3/` or `/onion/` → [`TransportKind::Onion`]
/// - Starts with `/garlic` → [`TransportKind::I2p`]
/// - `/ip4/<addr>/...` or `/ip6/<addr>/...` with `<addr>` in any
///   non-routable range (loopback, RFC1918, link-local + AWS/Azure
///   metadata endpoint at 169.254.169.254, ULA, unspecified,
///   broadcast, CGNAT, IPv4-mapped IPv6, multicast) →
///   [`TransportKind::Unknown`]. The dial decision still belongs to
///   libp2p; we just refuse to *advertise* internal targets as
///   "clearnet" via the discovery API.
/// - `/dns4/`, `/dns6/`, `/dns/`, or routable `/ip4|6/` host + `/tcp/`
///   or (`/udp/` + `/quic`) → [`TransportKind::Clearnet`]
/// - Anything else → [`TransportKind::Unknown`]
///
/// NOTE: `/webrtc-direct/`, `/wss/`, `/ws/` and other browser-oriented
/// transports are intentionally not yet classified as `Clearnet` —
/// they degrade to `Unknown` until a future revision adds explicit
/// handling. SDK consumers filtering on `clearnet` therefore see only
/// TCP / QUIC, which is the v0.46.5 deployment surface.
pub fn classify_transport(multiaddr_str: &str) -> TransportKind {
    // Overlay addresses classify by their FIRST protocol only. A substring
    // match would let `/ip4/<private>/tcp/80/onion3/...` pass the SSRF
    // guard as "onion" and rely on every transport rejecting it.
    if multiaddr_str.starts_with("/onion3/") || multiaddr_str.starts_with("/onion/") {
        return TransportKind::Onion;
    }
    if multiaddr_str.starts_with("/garlic") {
        return TransportKind::I2p;
    }

    // For /ip4/ and /ip6/ multiaddrs, parse the IP literal and require
    // it to be in a publicly-routable range. Anything else (private,
    // link-local incl. metadata-endpoint 169.254.169.254, ULA,
    // loopback, multicast, unspecified, broadcast, IPv4-mapped IPv6,
    // CGNAT) classifies as Unknown rather than Clearnet (Security
    // Audit W1 0.46.5: prevents a hostile node operator from
    // publishing a private-network target as a discovery candidate
    // that dashboards / SDKs would surface as a normal-looking peer).
    let host_routable = if let Some(rest) = multiaddr_str.strip_prefix("/ip4/") {
        let lit = rest.split('/').next().unwrap_or("");
        match lit.parse::<std::net::Ipv4Addr>() {
            Ok(ip) => ipv4_is_publicly_routable(&ip),
            Err(_) => false,
        }
    } else if let Some(rest) = multiaddr_str.strip_prefix("/ip6/") {
        let lit = rest.split('/').next().unwrap_or("");
        match lit.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => ipv6_is_publicly_routable(&ip),
            Err(_) => false,
        }
    } else if multiaddr_str.starts_with("/dns4/")
        || multiaddr_str.starts_with("/dns6/")
        || multiaddr_str.starts_with("/dns/")
    {
        // DNS names: we don't resolve here (would leak to a DNS
        // provider and add latency to every classification). Treat
        // as routable for the transport tag; libp2p / the dialer is
        // still responsible for honouring SOCKS5 / refusing private
        // resolutions at dial time.
        true
    } else {
        false
    };
    let has_transport = multiaddr_str.contains("/tcp/")
        || (multiaddr_str.contains("/udp/") && multiaddr_str.contains("/quic"));
    if host_routable && has_transport {
        return TransportKind::Clearnet;
    }
    TransportKind::Unknown
}

/// True iff the IPv4 address is in a globally-routable unicast range.
/// Rejects loopback, RFC1918 private, link-local (incl. cloud
/// metadata endpoints), unspecified, broadcast, and CGNAT
/// (100.64.0.0/10). `is_unique_local` / `is_shared` are
/// nightly-only on `Ipv4Addr`, so the CGNAT check is inlined.
fn ipv4_is_publicly_routable(ip: &std::net::Ipv4Addr) -> bool {
    if ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
    {
        return false;
    }
    let o = ip.octets();
    // CGNAT 100.64.0.0/10 — RFC6598. `Ipv4Addr::is_shared` is unstable.
    if o[0] == 100 && (o[1] & 0xc0) == 0x40 {
        return false;
    }
    true
}

/// True iff the IPv6 address is in a globally-routable unicast range.
/// Rejects loopback, unspecified, ULA `fc00::/7`, link-local
/// `fe80::/10`, multicast `ff00::/8`, and IPv4-mapped `::ffff:0:0/96`.
fn ipv6_is_publicly_routable(ip: &std::net::Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        return false;
    }
    let s = ip.segments();
    // Multicast ff00::/8
    if (s[0] & 0xff00) == 0xff00 {
        return false;
    }
    // ULA fc00::/7 (`is_unique_local` is unstable).
    if (s[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // Link-local fe80::/10 (`is_unicast_link_local` is unstable).
    if (s[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    // IPv4-mapped ::ffff:0:0/96 — accidentally classifying these as
    // routable IPv6 would re-introduce the IPv4 attack surface this
    // function is meant to close.
    if s[0..5].iter().all(|&x| x == 0) && s[5] == 0xffff {
        return false;
    }
    // Documentation 2001:db8::/32.
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return false;
    }
    true
}

// ── User + channel registry views (SC 0.6.1) ─────────────────────────
//
// These read on-chain records the l2-node ALREADY tracks locally (from
// `UserRegistered` / `ChannelCreate` gossip events, stored in RocksDB) —
// so they are not on the node's own hot path; the local copy is faster
// and doesn't round-trip to Klever RPC. They exist here as the on-chain
// source-of-truth reads for reconciliation / verification tooling and
// for SDK consumers who query the chain directly without running a node.

/// Returns a channel's on-chain-verified creator address, or `None` if the
/// channel does not exist on-chain (never created there, or `channel_id`
/// simply doesn't correspond to a real SC channel — including every
/// genuinely private channel, which is L2-only by design).
///
/// This is a LIVE, current-state query — unlike the chain scanner's
/// historical block walk, it is never behind and never subject to the
/// scanner's pagination-cap gaps (`chain::scanner::PageOutcome::
/// CapExceededTooDeep`). Used by `ChainScanner::sweep_channel_verification`
/// to independently re-confirm an L2-only `ChannelCreate` skeleton's
/// unverified `creator` claim (`messages::router`) without waiting on — or
/// depending on the completeness of — the historical scan.
pub async fn get_channel_creator(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    channel_id: u64,
) -> Result<Option<String>> {
    let resp = vm_hex_call(
        http,
        klever_node_url,
        contract_address,
        "getChannelCreator",
        &[encode_u64_minimal_hex(channel_id)],
    )
    .await?;
    if resp.is_require_failure() {
        return Ok(None);
    }
    if resp.data.is_empty() {
        return Ok(None);
    }
    // ManagedAddress return: 32 raw bytes, hex-encoded for /vm/hex
    // transport — unlike getCanonicalAnchor's ASCII-hex-string payload,
    // there is no inner ASCII round-trip here.
    let raw = hex::decode(&resp.data).context("hex-decoding getChannelCreator data payload")?;
    decode_address_bytes("getChannelCreator", &raw).map(Some)
}

// ── Anchored-state repair views (l2-node 0.148.0) ───────────────────
//
// The repair sweep confirms a candidate record against the SC before it
// enters the anchored mirror. A wrong NEGATIVE would keep a real record out
// of this node's root, so only a `require!` the view is known to raise for
// "not found" maps to `None`; any other VM error is an `Err` (retried).

/// Decode a `/vm/hex` ManagedBuffer payload that the SC stores as UTF-8.
fn decode_utf8_buffer(func_name: &str, hex_data: &str) -> Result<String> {
    let raw = hex::decode(hex_data).with_context(|| format!("hex-decoding {func_name} payload"))?;
    String::from_utf8(raw).with_context(|| format!("{func_name} payload is not UTF-8"))
}

/// `getUserPubKey(address)` — the hex public key exactly as stored, or
/// `None` for an unregistered address ("User not found").
pub async fn get_user_pub_key(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    klv_address: &str,
) -> Result<Option<String>> {
    let address_hex = encode_address_hex(klv_address)
        .with_context(|| format!("invalid klv address: {}", klv_address))?;
    let resp = vm_hex_call(http, klever_node_url, contract_address, "getUserPubKey", &[address_hex]).await?;
    if resp.is_require_failure() {
        if resp.error.contains("User not found") {
            return Ok(None);
        }
        anyhow::bail!("getUserPubKey failed: {}", resp.error);
    }
    decode_utf8_buffer("getUserPubKey", &resp.data).map(Some)
}

/// `getChannelSlug(channel_id)`, or `None` for an unknown id ("Channel not
/// found").
pub async fn get_channel_slug(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    channel_id: u64,
) -> Result<Option<String>> {
    let resp = vm_hex_call(
        http,
        klever_node_url,
        contract_address,
        "getChannelSlug",
        &[encode_u64_minimal_hex(channel_id)],
    )
    .await?;
    if resp.is_require_failure() {
        if resp.error.contains("Channel not found") {
            return Ok(None);
        }
        anyhow::bail!("getChannelSlug failed: {}", resp.error);
    }
    decode_utf8_buffer("getChannelSlug", &resp.data).map(Some)
}

/// The SC's `DelegationRecord` for a (user, device key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScDelegation {
    pub permissions: u8,
    pub expires_at: u64,
    pub created_at: u64,
    pub revoked_at: u64,
}

/// Decode a top-encoded `DelegationRecord { u8, u64, u64, u64 }`: the
/// fields' nested encodings back to back (1 + 3 × 8 bytes, big-endian).
fn decode_delegation(raw: &[u8]) -> Result<ScDelegation> {
    if raw.len() != 25 {
        anyhow::bail!("getDelegation returned {} bytes (expected 25)", raw.len());
    }
    let u64_at = |at: usize| u64::from_be_bytes(raw[at..at + 8].try_into().expect("length checked"));
    Ok(ScDelegation { permissions: raw[0], expires_at: u64_at(1), created_at: u64_at(9), revoked_at: u64_at(17) })
}

/// `getDelegation(user, device_key)`, or `None` when the SC has no record
/// ("Delegation not found").
pub async fn get_delegation(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
    user: &str,
    device_key: &str,
) -> Result<Option<ScDelegation>> {
    let user_hex = encode_address_hex(user).with_context(|| format!("invalid klv address: {}", user))?;
    let resp = vm_hex_call(
        http,
        klever_node_url,
        contract_address,
        "getDelegation",
        &[user_hex, hex::encode(device_key.as_bytes())],
    )
    .await?;
    if resp.is_require_failure() {
        if resp.error.contains("Delegation not found") {
            return Ok(None);
        }
        anyhow::bail!("getDelegation failed: {}", resp.error);
    }
    let raw = hex::decode(&resp.data).context("hex-decoding getDelegation payload")?;
    decode_delegation(&raw).map(Some)
}

/// The Klever node's current block nonce (`GET /node/overview`). Read
/// right after an SC view, it bounds the block that view's answer can come
/// from — the anchored-state repair sweep's confirmation rule.
pub async fn get_node_nonce(http: &reqwest::Client, klever_node_url: &str) -> Result<u64> {
    let url = format!("{}/node/overview", klever_node_url.trim_end_matches('/'));
    let resp = http.get(&url).send().await.context("GET /node/overview")?;
    let status = resp.status();
    if !status.is_success() {
        anyhow::bail!("/node/overview HTTP {status}");
    }
    let body: serde_json::Value = resp.json().await.context("decoding /node/overview")?;
    body.pointer("/data/overview/nonce")
        .and_then(|v| v.as_u64())
        .filter(|n| *n > 0)
        .context("/node/overview has no nonce")
}

/// Platform stats: `(user_count, channel_count, protocol_version)`.
/// `channel_count` is the current highest assigned channel_id (the SC's
/// `next_channel_id() - 1`) — channel_ids are minted strictly sequentially
/// starting at 1 and never reused (confirmed against
/// `smart-contract/src/channels.rs`: no delete/destroy endpoint exists
/// on-chain at all), so `1..=channel_count` is a complete, gapless,
/// authoritative enumeration space. Used by
/// `ChainScanner::sweep_channel_verification` to walk that space directly
/// instead of only ever seeing whatever a node's local `CHANNELS` table
/// happens to contain — the key fix (audit 2026-09-29) that makes the
/// sweep's cost bounded by the real chain, not by however much junk an
/// attacker manages to inject locally.
pub async fn get_stats(
    http: &reqwest::Client,
    klever_node_url: &str,
    contract_address: &str,
) -> Result<(u64, u64, u32)> {
    let resp = vm_query_multi(http, klever_node_url, contract_address, "getStats", &[]).await?;
    if resp.is_require_failure() {
        // getStats has no require! guard on the SC side — reaching this
        // means a real transport/contract-address problem, not an
        // expected "not found" case, so this is a hard error, not Ok(0).
        anyhow::bail!("getStats returned a require-failure: {}", resp.error);
    }
    if resp.items.len() != 3 {
        anyhow::bail!(
            "getStats returned unexpected item count: {} (expected 3)",
            resp.items.len()
        );
    }
    let user_count = decode_u64_be_bytes(&resp.items[0]);
    let channel_count = decode_u64_be_bytes(&resp.items[1]);
    let protocol_version = decode_u64_be_bytes(&resp.items[2]) as u32;
    Ok((user_count, channel_count, protocol_version))
}

// ── Decoding helpers ────────────────────────────────────────────────

/// Decode a u64 from minimal big-endian raw bytes (used by
/// `vm_query_multi` consumers). Empty slice = 0. Oversize (> 8
/// bytes) → 0 (safe-default to surface protocol issues as "no data"
/// instead of panicking).
fn decode_u64_be_bytes(bytes: &[u8]) -> u64 {
    if bytes.is_empty() || bytes.len() > 8 {
        return 0;
    }
    let mut padded = [0u8; 8];
    padded[8 - bytes.len()..].copy_from_slice(bytes);
    u64::from_be_bytes(padded)
}

/// Klever VM returns integers as big-endian minimal-length hex bytes
/// (empty payload = 0). Decode safely; bad hex defaults to 0 so a
/// transient decoding glitch surfaces as "no data" instead of
/// panicking the caller.
fn decode_u64_be(hex_data: &str) -> u64 {
    if hex_data.is_empty() {
        return 0;
    }
    let bytes = match hex::decode(hex_data) {
        Ok(b) => b,
        Err(_) => return 0,
    };
    if bytes.len() > 8 {
        return 0;
    }
    let mut padded = [0u8; 8];
    padded[8 - bytes.len()..].copy_from_slice(&bytes);
    u64::from_be_bytes(padded)
}

/// Same as `decode_u64_be` but for 16-byte (BigUint up to 2^128) values.
/// Used for KLV amounts (raw on-chain units fit easily in u128).
fn decode_u128_be(hex_data: &str) -> u128 {
    if hex_data.is_empty() {
        return 0;
    }
    let bytes = match hex::decode(hex_data) {
        Ok(b) => b,
        Err(_) => return 0,
    };
    if bytes.len() > 16 {
        return 0;
    }
    let mut padded = [0u8; 16];
    padded[16 - bytes.len()..].copy_from_slice(&bytes);
    u128::from_be_bytes(padded)
}

/// Arbitrary-precision big-endian bytes → decimal string. Used for
/// governance `param_value` (an on-chain `BigUint` — fees can
/// legitimately exceed u64/u128, e.g. an owner accidentally proposing a
/// huge `node_registration_fee`, so this must not silently truncate).
/// Empty bytes → `"0"`.
///
/// Hand-rolled schoolbook base-256→base-10 conversion (no `num-bigint`
/// dependency — this codebase prefers minimal deps for small,
/// self-contained utilities like this one) — repeatedly multiplies a
/// little-endian decimal-digit accumulator by 256 and adds the next
/// byte, carrying overflow into new digits. O(n²) in byte length, but n
/// is always tiny here (a handful of bytes for any realistic KLV fee).
///
/// Phase 6 (governance-dashboard-plan.md) needs the REVERSE conversion
/// (decimal string → minimal big-endian bytes, for the create-proposal
/// calldata builder) — pair a `decimal_string_to_bytes_be` with this
/// function then and share one round-trip test, rather than writing a
/// second, independently-tested big-int conversion.
fn bytes_be_to_decimal_string(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "0".to_string();
    }
    // Little-endian decimal digits (digits[0] is the ones place).
    let mut digits: Vec<u8> = vec![0];
    for &byte in bytes {
        let mut carry = byte as u32;
        for d in digits.iter_mut() {
            let v = (*d as u32) * 256 + carry;
            *d = (v % 10) as u8;
            carry = v / 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    while digits.len() > 1 && *digits.last().unwrap() == 0 {
        digits.pop();
    }
    digits.iter().rev().map(|d| (b'0' + d) as char).collect()
}

/// Reverse of [`bytes_be_to_decimal_string`] — decimal string → minimal
/// big-endian bytes (empty for `"0"`). Used by the create-node-proposal
/// calldata builder (governance-dashboard-plan.md Phase 6, `param_value`
/// TX arg) so there is exactly one tested BigUint⇄bytes conversion in
/// this codebase, not two. Validates the input is a plain non-negative
/// decimal integer (ASCII digits only, no sign, no leading zeros other
/// than a bare `"0"`) — SC `BigUint` args are always non-negative and a
/// malformed string here should fail loudly, not silently coerce.
///
/// Schoolbook long division by 256 over the decimal-digit
/// representation (the mirror image of the multiply-accumulate in
/// `bytes_be_to_decimal_string`) — same O(n²)-in-digit-count
/// complexity, same "n is always tiny for a realistic fee" rationale.
pub(crate) fn decimal_string_to_bytes_be(s: &str) -> Result<Vec<u8>> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        anyhow::bail!("not a valid non-negative decimal integer: {:?}", s);
    }
    if s.len() > 1 && s.starts_with('0') {
        anyhow::bail!("decimal integer has a leading zero: {:?}", s);
    }
    if s == "0" {
        return Ok(Vec::new());
    }
    // Big-endian (MSB-first) decimal digits, mutated in place by
    // repeated division.
    let mut digits: Vec<u8> = s.bytes().map(|b| b - b'0').collect();
    let mut out_bytes_le: Vec<u8> = Vec::new();
    while !(digits.len() == 1 && digits[0] == 0) {
        let mut remainder: u32 = 0;
        for d in digits.iter_mut() {
            let cur = remainder * 10 + (*d as u32);
            *d = (cur / 256) as u8;
            remainder = cur % 256;
        }
        out_bytes_le.push(remainder as u8);
        while digits.len() > 1 && digits[0] == 0 {
            digits.remove(0);
        }
    }
    out_bytes_le.reverse();
    Ok(out_bytes_le)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn u64_decode_minimal() {
        assert_eq!(decode_u64_be(""), 0);
        assert_eq!(decode_u64_be("00"), 0);
        assert_eq!(decode_u64_be("01"), 1);
        assert_eq!(decode_u64_be("64"), 100);
        assert_eq!(decode_u64_be("0100"), 256);
        assert_eq!(decode_u64_be("ff"), 0xff);
        assert_eq!(decode_u64_be("ffffffffffffffff"), u64::MAX);
        // Bad hex / oversize → safe-default zero.
        assert_eq!(decode_u64_be("zz"), 0);
        assert_eq!(decode_u64_be("00112233445566778899"), 0); // 10 bytes, > u64
    }

    #[test]
    fn u128_decode_handles_klv_fee() {
        // 100 KLV in raw units = 100 * 10^6 = 100_000_000 = 0x05F5E100
        assert_eq!(decode_u128_be("05f5e100"), 100_000_000u128);
        assert_eq!(decode_u128_be(""), 0);
        // Oversize → safe-default zero.
        assert_eq!(decode_u128_be(&"01".repeat(20)), 0);
    }

    #[test]
    fn u64_encode_round_trips_with_decoder() {
        for v in [0u64, 1, 100, 256, 0xff, 0xffff, u64::MAX] {
            let encoded = encode_u64_minimal_hex(v);
            assert_eq!(decode_u64_be(&encoded), v, "round-trip for {}", v);
        }
    }

    // --- Transport classifier (spec 13 §4.5, 0.46.5+) ----------------

    #[test]
    fn classify_clearnet_dns_tcp() {
        assert_eq!(
            classify_transport("/dns4/example.org/tcp/41720/p2p/12D3KooW..."),
            TransportKind::Clearnet
        );
    }

    #[test]
    fn classify_clearnet_dns_quic() {
        assert_eq!(
            classify_transport("/dns4/example.org/udp/41720/quic-v1/p2p/12D3KooW..."),
            TransportKind::Clearnet
        );
    }

    #[test]
    fn classify_clearnet_ip4_tcp() {
        // 1.1.1.1 (Cloudflare DNS) — unambiguously routable public IPv4.
        assert_eq!(
            classify_transport("/ip4/1.1.1.1/tcp/41720/p2p/12D3KooW..."),
            TransportKind::Clearnet
        );
    }

    #[test]
    fn classify_onion3() {
        assert_eq!(
            classify_transport("/onion3/abc123/tcp/41720/p2p/12D3KooW..."),
            TransportKind::Onion
        );
    }

    #[test]
    fn classify_real_garlic64_form() {
        // rust-multiaddr prints I2P as /garlic64 or /garlic32, never /garlic/.
        assert_eq!(
            classify_transport("/garlic64/AAAA/p2p/12D3KooW..."),
            TransportKind::I2p
        );
    }

    #[test]
    fn embedded_onion_segment_does_not_bypass_the_ip_check() {
        assert_eq!(
            classify_transport("/ip4/10.0.0.1/tcp/80/onion3/abc123:41720/p2p/12D3KooW..."),
            TransportKind::Unknown
        );
    }

    #[test]
    fn classify_onion_legacy() {
        assert_eq!(
            classify_transport("/onion/abc123/tcp/41720/p2p/12D3KooW..."),
            TransportKind::Onion
        );
    }

    #[test]
    fn classify_garlic_is_i2p() {
        assert_eq!(
            classify_transport("/garlic/abc123/tcp/41720/p2p/12D3KooW..."),
            TransportKind::I2p
        );
    }

    #[test]
    fn classify_loopback_is_unknown() {
        // Loopback isn't useful as a cross-node bootstrap candidate.
        assert_eq!(
            classify_transport("/ip4/127.0.0.1/tcp/41720/p2p/12D3KooW..."),
            TransportKind::Unknown
        );
        assert_eq!(
            classify_transport("/ip6/::1/tcp/41720/p2p/12D3KooW..."),
            TransportKind::Unknown
        );
    }

    #[test]
    fn classify_rfc1918_is_unknown() {
        // Security Audit W1 (0.46.5): hostile node operators must not
        // be able to publish a private-network multiaddr that the
        // discovery API surfaces as "clearnet" and an SDK would dial.
        for raw in [
            "/ip4/10.0.0.1/tcp/41720/p2p/12D3KooW...",
            "/ip4/172.16.0.1/tcp/41720/p2p/12D3KooW...",
            "/ip4/172.31.255.254/tcp/41720/p2p/12D3KooW...",
            "/ip4/192.168.1.1/tcp/41720/p2p/12D3KooW...",
        ] {
            assert_eq!(
                classify_transport(raw),
                TransportKind::Unknown,
                "RFC1918 must be Unknown, not Clearnet: {raw}"
            );
        }
    }

    #[test]
    fn classify_link_local_and_metadata_endpoint_is_unknown() {
        // The cloud-metadata endpoint at 169.254.169.254 lives inside
        // the link-local range — explicitly tested because a hostile
        // SC publisher pointing here against an unsuspecting SDK
        // consumer would otherwise smuggle metadata-endpoint queries.
        assert_eq!(
            classify_transport("/ip4/169.254.169.254/tcp/80/p2p/12D3KooW..."),
            TransportKind::Unknown
        );
        assert_eq!(
            classify_transport("/ip4/169.254.0.1/tcp/41720/p2p/12D3KooW..."),
            TransportKind::Unknown
        );
        // IPv6 link-local + ULA + multicast + unspecified.
        assert_eq!(
            classify_transport("/ip6/fe80::1/tcp/41720/p2p/12D3KooW..."),
            TransportKind::Unknown
        );
        assert_eq!(
            classify_transport("/ip6/fc00::1/tcp/41720/p2p/12D3KooW..."),
            TransportKind::Unknown
        );
        assert_eq!(
            classify_transport("/ip6/fd12:3456::1/tcp/41720/p2p/12D3KooW..."),
            TransportKind::Unknown
        );
        assert_eq!(
            classify_transport("/ip6/ff02::1/tcp/41720/p2p/12D3KooW..."),
            TransportKind::Unknown
        );
        assert_eq!(
            classify_transport("/ip6/::/tcp/41720/p2p/12D3KooW..."),
            TransportKind::Unknown
        );
        // IPv4-mapped IPv6 must NOT smuggle a private IPv4 back in.
        assert_eq!(
            classify_transport("/ip6/::ffff:10.0.0.1/tcp/41720/p2p/12D3KooW..."),
            TransportKind::Unknown
        );
    }

    #[test]
    fn classify_special_ip4_ranges_are_unknown() {
        // CGNAT, unspecified, broadcast, documentation, multicast.
        for raw in [
            "/ip4/100.64.0.1/tcp/41720/p2p/12D3KooW...",
            "/ip4/100.127.255.254/tcp/41720/p2p/12D3KooW...",
            "/ip4/0.0.0.0/tcp/41720/p2p/12D3KooW...",
            "/ip4/255.255.255.255/tcp/41720/p2p/12D3KooW...",
            "/ip4/192.0.2.1/tcp/41720/p2p/12D3KooW...",     // RFC5737 doc
            "/ip4/224.0.0.1/tcp/41720/p2p/12D3KooW...",     // multicast
        ] {
            assert_eq!(
                classify_transport(raw),
                TransportKind::Unknown,
                "special-range IPv4 must be Unknown: {raw}"
            );
        }
    }

    #[test]
    fn classify_routable_ipv4_is_clearnet() {
        // 203.0.113.5 lives in RFC5737 TEST-NET-3 (documentation
        // range), so it correctly classifies as Unknown — covers the
        // doc-range exclusion path. 8.8.8.8 below is the true-positive
        // boundary for routable public IPv4.
        assert_eq!(
            classify_transport("/ip4/203.0.113.5/tcp/41720/p2p/12D3KooW..."),
            TransportKind::Unknown
        );
        // 8.8.8.8 is unambiguously public.
        assert_eq!(
            classify_transport("/ip4/8.8.8.8/tcp/41720/p2p/12D3KooW..."),
            TransportKind::Clearnet
        );
        // Routable IPv6 (Cloudflare).
        assert_eq!(
            classify_transport("/ip6/2606:4700::1111/tcp/41720/p2p/12D3KooW..."),
            TransportKind::Clearnet
        );
    }

    #[test]
    fn classify_garbage_is_unknown() {
        assert_eq!(classify_transport(""), TransportKind::Unknown);
        assert_eq!(classify_transport("not-a-multiaddr"), TransportKind::Unknown);
        // Future protocol with no /tcp or /quic transport.
        assert_eq!(
            classify_transport("/dns4/example.org/webrtc-direct/p2p/12D3KooW..."),
            TransportKind::Unknown
        );
        // Malformed IP literal — must NOT default to Clearnet.
        assert_eq!(
            classify_transport("/ip4/not.an.ip/tcp/41720/p2p/12D3KooW..."),
            TransportKind::Unknown
        );
    }

    #[test]
    fn transport_kind_as_str_stable() {
        // Wire string contract — clients pin these.
        assert_eq!(TransportKind::Clearnet.as_str(), "clearnet");
        assert_eq!(TransportKind::Onion.as_str(), "onion");
        assert_eq!(TransportKind::I2p.as_str(), "i2p");
        assert_eq!(TransportKind::Unknown.as_str(), "unknown");
    }

    // --- Governance decode helpers (governance-dashboard-plan.md Phase 5) ---

    #[test]
    fn bytes_be_to_decimal_zero_and_small() {
        assert_eq!(bytes_be_to_decimal_string(&[]), "0");
        assert_eq!(bytes_be_to_decimal_string(&[0x64]), "100");
        assert_eq!(bytes_be_to_decimal_string(&[0x01, 0xF4]), "500");
        assert_eq!(bytes_be_to_decimal_string(&[0xff]), "255");
    }

    #[test]
    fn bytes_be_to_decimal_round_trips_u64_values() {
        // Cross-check against Rust's own u64 formatting for a spread of
        // values, including the u64::MAX boundary.
        for v in [0u64, 1, 100, 256, 0xffff, 1_000_000, u64::MAX] {
            let bytes = v.to_be_bytes();
            let trimmed: Vec<u8> = {
                let mut i = 0;
                while i < bytes.len() - 1 && bytes[i] == 0 {
                    i += 1;
                }
                bytes[i..].to_vec()
            };
            assert_eq!(
                bytes_be_to_decimal_string(&trimmed),
                v.to_string(),
                "mismatch for {v}"
            );
        }
    }

    #[test]
    fn bytes_be_to_decimal_exceeds_u64() {
        // 2^64 = 18446744073709551616, one more than u64::MAX — exactly
        // the case a naive u64-based implementation would silently
        // truncate/corrupt. 9 bytes: 0x01 followed by 8 zero bytes.
        let bytes = {
            let mut b = vec![0x01u8];
            b.extend(std::iter::repeat(0u8).take(8));
            b
        };
        assert_eq!(
            bytes_be_to_decimal_string(&bytes),
            "18446744073709551616"
        );
    }

    #[test]
    fn decimal_to_bytes_be_zero_and_small() {
        assert_eq!(decimal_string_to_bytes_be("0").unwrap(), Vec::<u8>::new());
        assert_eq!(decimal_string_to_bytes_be("100").unwrap(), vec![0x64]);
        assert_eq!(decimal_string_to_bytes_be("500").unwrap(), vec![0x01, 0xF4]);
        assert_eq!(decimal_string_to_bytes_be("255").unwrap(), vec![0xff]);
    }

    #[test]
    fn decimal_to_bytes_be_exceeds_u64() {
        // The exact mirror of `bytes_be_to_decimal_exceeds_u64` — the
        // same value that would corrupt a naive u64-based implementation.
        let expected = {
            let mut b = vec![0x01u8];
            b.extend(std::iter::repeat(0u8).take(8));
            b
        };
        assert_eq!(
            decimal_string_to_bytes_be("18446744073709551616").unwrap(),
            expected
        );
    }

    #[test]
    fn decimal_to_bytes_be_rejects_malformed_input() {
        assert!(decimal_string_to_bytes_be("").is_err());
        assert!(decimal_string_to_bytes_be("-1").is_err());
        assert!(decimal_string_to_bytes_be("1.5").is_err());
        assert!(decimal_string_to_bytes_be("01").is_err()); // leading zero
        assert!(decimal_string_to_bytes_be("1a").is_err());
        assert!(decimal_string_to_bytes_be(" 1").is_err());
    }

    #[test]
    fn bytes_decimal_round_trip_is_lossless() {
        // Share one round-trip test across a spread of magnitudes,
        // including values requiring more than 8 bytes — proves the
        // two conversions are genuine inverses, not just independently
        // "correct-looking."
        for n in [
            "0",
            "1",
            "100",
            "255",
            "256",
            "18446744073709551615", // u64::MAX
            "18446744073709551616", // u64::MAX + 1
            "340282366920938463463374607431768211455", // u128::MAX
            "340282366920938463463374607431768211456", // u128::MAX + 1
        ] {
            let bytes = decimal_string_to_bytes_be(n).unwrap();
            assert_eq!(bytes_be_to_decimal_string(&bytes), n, "round-trip for {n}");
        }
    }

    #[test]
    fn decode_bool_bytes_wire_convention() {
        assert!(!decode_bool_bytes(&[]));
        assert!(!decode_bool_bytes(&[0x00]));
        assert!(decode_bool_bytes(&[0x01]));
    }

    #[test]
    fn proposal_summary_decodes_all_thirteen_fields() {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x11u8; 32]);
        let verifying_key = signing_key.verifying_key();
        let expected_addr = crate::crypto::pubkey_to_address(&verifying_key).unwrap();

        let items: Vec<Vec<u8>> = vec![
            vec![0x01],                          // id = 1
            verifying_key.to_bytes().to_vec(),   // proposer
            b"raise the fee".to_vec(),           // description
            b"registration_fee".to_vec(),        // param_key
            vec![0x01, 0xF4],                    // param_value = 500
            vec![0x03, 0xE8],                    // created_at = 1000
            vec![0x01, 0x51, 0x80],              // expires_at = 86400
            vec![],                              // executed = false
            vec![0x07],                          // vote_count = 7
            vec![0x02],                          // oppose_count = 2
            vec![0x0a],                          // quorum = 10
            vec![],                              // quorum_met = false
            vec![0x01],                          // supermajority_met = true
        ];
        let summary = decode_proposal_summary("listProposals", &items).unwrap();
        assert_eq!(summary.id, 1);
        assert_eq!(summary.proposer, expected_addr);
        assert_eq!(summary.description, "raise the fee");
        assert_eq!(summary.param_key, "registration_fee");
        assert_eq!(summary.param_value, "500");
        assert_eq!(summary.created_at, 1000);
        assert_eq!(summary.expires_at, 86400);
        assert!(!summary.executed);
        assert_eq!(summary.vote_count, 7);
        assert_eq!(summary.oppose_count, 2);
        assert_eq!(summary.quorum, 10);
        assert!(!summary.quorum_met);
        assert!(summary.supermajority_met);
    }

    #[test]
    fn proposal_summary_rejects_wrong_item_count() {
        assert!(decode_proposal_summary("listProposals", &[vec![0x01]]).is_err());
        assert!(decode_proposal_summary("listNodeProposals", &[]).is_err());
    }

    #[test]
    fn proposal_summary_rejects_malformed_address() {
        let mut items: Vec<Vec<u8>> = (0..13).map(|_| Vec::new()).collect();
        items[1] = vec![0u8; 31]; // wrong length, not 32
        assert!(decode_proposal_summary("listNodeProposals", &items).is_err());
    }

    #[test]
    fn proposal_tally_decodes_five_fields() {
        let items: Vec<Vec<u8>> = vec![
            vec![0x07], // vote_count = 7
            vec![0x02], // oppose_count = 2
            vec![0x0a], // quorum = 10
            vec![],     // quorum_met = false
            vec![0x01], // supermajority_met = true
        ];
        let tally = decode_proposal_tally("getNodeProposalTally", &items).unwrap();
        assert_eq!(tally.vote_count, 7);
        assert_eq!(tally.oppose_count, 2);
        assert_eq!(tally.quorum, 10);
        assert!(!tally.quorum_met);
        assert!(tally.supermajority_met);
    }

    #[test]
    fn proposal_tally_rejects_wrong_item_count() {
        assert!(decode_proposal_tally("getProposalTally", &[vec![0x01]]).is_err());
    }

    // --- End-to-end wrapper tests against a fake Klever node ---
    //
    // Per Phase 5's DoD: pure-decode unit tests above cover the shared
    // decode logic, but a copy-paste bug that sends the WRONG funcName
    // string (e.g. `get_node_proposal_count` accidentally calling
    // `get_proposal_count_generic(..., "getProposalCount")`) would
    // produce IDENTICAL decode behavior and slip past decode-only
    // tests entirely. This spins up a tiny in-process fake node
    // (mirrors `tests/ipfs_client_integration.rs`'s FakeKubo pattern)
    // that returns TRACK-DISTINGUISHABLE canned data per funcName, so
    // a wrong funcName manifests as a wrong VALUE, not just a wrong
    // route.

    use axum::{routing::post, Json, Router};
    use tokio::net::TcpListener;

    fn b64(bytes: &[u8]) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    async fn vm_query_handler(
        axum::extract::Json(body): axum::extract::Json<serde_json::Value>,
    ) -> Json<serde_json::Value> {
        let func_name = body.get("funcName").and_then(|v| v.as_str()).unwrap_or("");
        let key_a = ed25519_dalek::SigningKey::from_bytes(&[0x11u8; 32]).verifying_key();
        let key_b = ed25519_dalek::SigningKey::from_bytes(&[0x22u8; 32]).verifying_key();

        let return_data: Vec<String> = match func_name {
            "listProposals" => vec![
                b64(&[0x01]),                          // id = 1
                b64(&key_a.to_bytes()),                // proposer A
                b64(b"user track"),                    // description
                b64(b"registration_fee"),               // param_key
                b64(&[0x01, 0xF4]),                    // param_value = 500
                b64(&[0x03, 0xE8]),                    // created_at
                b64(&[0x01, 0x51, 0x80]),              // expires_at
                b64(&[]),                              // executed = false
                b64(&[0x03]),                          // vote_count = 3
                b64(&[]),                              // oppose_count = 0
                b64(&[0x0a]),                           // quorum = 10
                b64(&[]),                              // quorum_met = false
                b64(&[0x01]),                          // supermajority_met = true
            ],
            "listNodeProposals" => vec![
                b64(&[0x02]),                          // id = 2 (distinct from user track)
                b64(&key_b.to_bytes()),                // proposer B (distinct)
                b64(b"node track"),                    // description (distinct)
                b64(b"node_registration_fee"),          // param_key (distinct)
                // param_value exceeds u64::MAX — proves the wrapper
                // path doesn't truncate the way a naive impl would.
                b64(&[0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
                b64(&[0x03, 0xE8]),
                b64(&[0x01, 0x51, 0x80]),
                b64(&[0x01]),                          // executed = true (distinct)
                b64(&[0x0b]),                           // vote_count = 11 (distinct)
                b64(&[0x01]),                           // oppose_count = 1 (distinct)
                b64(&[0x03]),                           // quorum = 3 (distinct)
                b64(&[0x01]),                           // quorum_met = true (distinct)
                b64(&[0x01]),                           // supermajority_met = true
            ],
            "getProposalTally" => vec![
                b64(&[0x03]), // vote_count = 3
                b64(&[]),     // oppose_count = 0
                b64(&[0x0a]), // quorum = 10
                b64(&[]),     // quorum_met = false
                b64(&[0x01]), // supermajority_met = true
            ],
            "getNodeProposalTally" => vec![
                b64(&[0x0b]), // vote_count = 11 (distinct)
                b64(&[0x01]), // oppose_count = 1 (distinct)
                b64(&[0x03]), // quorum = 3 (distinct)
                b64(&[0x01]), // quorum_met = true (distinct)
                b64(&[0x01]), // supermajority_met = true
            ],
            other => panic!("fake node received unexpected funcName: {other}"),
        };

        Json(serde_json::json!({
            "data": { "data": { "returnCode": "Ok", "returnMessage": "", "returnData": return_data } },
            "error": "",
        }))
    }

    async fn vm_hex_handler(
        axum::extract::Json(body): axum::extract::Json<serde_json::Value>,
    ) -> Json<serde_json::Value> {
        let func_name = body.get("funcName").and_then(|v| v.as_str()).unwrap_or("");
        let hex_data = match func_name {
            "getProposalCount" => "05",
            "getNodeProposalCount" => "07", // distinct from user track
            "getUserVote" => "01",          // VOTE_SUPPORT
            "getNodeVote" => "02",          // VOTE_OPPOSE (distinct)
            other => panic!("fake node received unexpected funcName: {other}"),
        };
        Json(serde_json::json!({
            "data": { "data": hex_data },
            "error": "",
        }))
    }

    async fn spawn_fake_klever_node() -> String {
        let app: Router = Router::new()
            .route("/vm/query", post(vm_query_handler))
            .route("/vm/hex", post(vm_hex_handler));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{}", addr)
    }

    #[tokio::test]
    async fn governance_wrappers_send_correct_func_names_and_decode_correctly() {
        let node_url = spawn_fake_klever_node().await;
        let http = reqwest::Client::new();
        let contract = "klv1qqqqqqqqqqqqqpgq0000000000000000000000000000000000000000";

        // Counts — distinct values per track prove funcName routing.
        assert_eq!(
            get_proposal_count(&http, &node_url, contract).await.unwrap(),
            5
        );
        assert_eq!(
            get_node_proposal_count(&http, &node_url, contract)
                .await
                .unwrap(),
            7
        );

        // Vote status — distinct values per track.
        let owner = crate::crypto::pubkey_to_address(
            &ed25519_dalek::SigningKey::from_bytes(&[0x11u8; 32]).verifying_key(),
        )
        .unwrap();
        assert_eq!(
            get_user_vote(&http, &node_url, contract, 1, &owner)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            get_node_vote(&http, &node_url, contract, 1, &owner)
                .await
                .unwrap(),
            2
        );

        // Tallies — distinct values per track.
        let user_tally = get_proposal_tally(&http, &node_url, contract, 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(user_tally.vote_count, 3);
        assert_eq!(user_tally.quorum, 10);
        let node_tally = get_node_proposal_tally(&http, &node_url, contract, 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(node_tally.vote_count, 11);
        assert_eq!(node_tally.quorum, 3);

        // Lists — distinct rows per track, including the >u64::MAX
        // param_value on the node-track row round-tripping correctly
        // through the real HTTP + decode path (not just the isolated
        // decode-function unit test above).
        let user_rows = list_proposals(&http, &node_url, contract, 0, 20)
            .await
            .unwrap();
        assert_eq!(user_rows.len(), 1);
        assert_eq!(user_rows[0].id, 1);
        assert_eq!(user_rows[0].description, "user track");
        assert_eq!(user_rows[0].param_value, "500");
        assert!(!user_rows[0].executed);

        let node_rows = list_node_proposals(&http, &node_url, contract, 0, 20)
            .await
            .unwrap();
        assert_eq!(node_rows.len(), 1);
        assert_eq!(node_rows[0].id, 2);
        assert_eq!(node_rows[0].description, "node track");
        assert_eq!(node_rows[0].param_value, "18446744073709551616");
        assert!(node_rows[0].executed);
        assert_ne!(node_rows[0].proposer, user_rows[0].proposer);
    }

    /// Live-network check against the REAL testnet contract (SC 0.8.0,
    /// upgraded 2026-08-25, governance-dashboard-plan.md Phase 4) — not
    /// run by default (`cargo test`), only via `cargo test -- --ignored`,
    /// since it needs network access and depends on live chain state.
    /// No `#[ignore]`-gated test convention existed elsewhere in this
    /// codebase before this one; added because it closes the loop
    /// between Phase 4's manual `curl`-based verification and this
    /// phase's actual Rust client code — proving the real `reqwest`
    /// HTTP path decodes the real Klever RPC response shape correctly,
    /// not just the fake server above. Kept (not deleted after one run)
    /// as regression coverage for future SC upgrades.
    #[tokio::test]
    #[ignore]
    async fn governance_views_work_against_live_testnet() {
        let http = reqwest::Client::new();
        let node_url = "https://node.testnet.klever.org";
        let contract = "klv1qqqqqqqqqqqqqpgq0ja2j7xwz843ryfsk9vlz6xzsaak590h6pgq7nwr02";

        // As of the Phase 4 upgrade, no proposals exist on either track
        // yet — this proves the "empty" paths work against a real node,
        // matching the Phase 4 curl-based verification.
        assert_eq!(
            get_proposal_count(&http, node_url, contract).await.unwrap(),
            0
        );
        assert_eq!(
            get_node_proposal_count(&http, node_url, contract)
                .await
                .unwrap(),
            0
        );
        assert!(list_proposals(&http, node_url, contract, 0, 20)
            .await
            .unwrap()
            .is_empty());
        assert!(list_node_proposals(&http, node_url, contract, 0, 20)
            .await
            .unwrap()
            .is_empty());
        // A nonexistent proposal ID must decode as "not found", not error.
        assert!(get_proposal_tally(&http, node_url, contract, 1)
            .await
            .unwrap()
            .is_none());
        assert!(get_node_proposal_tally(&http, node_url, contract, 1)
            .await
            .unwrap()
            .is_none());
        // The testnet SC owner has never voted on anything.
        let owner = "klv1heatuswg9u9u356snvj20fn9jvcgva8fea5v54uhqadchhaz6pgq26t8jh";
        assert_eq!(
            get_user_vote(&http, node_url, contract, 1, owner)
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            get_node_vote(&http, node_url, contract, 1, owner)
                .await
                .unwrap(),
            0
        );
    }
}

#[cfg(test)]
mod repair_view_tests {
    use super::*;

    #[test]
    fn delegation_record_decodes_field_by_field() {
        let mut raw = vec![7u8];
        raw.extend_from_slice(&0u64.to_be_bytes());
        raw.extend_from_slice(&1_790_000_000u64.to_be_bytes());
        raw.extend_from_slice(&1_790_000_500u64.to_be_bytes());
        assert_eq!(
            decode_delegation(&raw).unwrap(),
            ScDelegation { permissions: 7, expires_at: 0, created_at: 1_790_000_000, revoked_at: 1_790_000_500 }
        );
        assert!(decode_delegation(&raw[..24]).is_err());
    }
}

#[cfg(test)]
mod final_anchor_tests {
    //! `get_final_canonical_anchor` verification rules (l2-node 0.154.0,
    //! security audit 2026-11-22): anchor boundaries only, never above the
    //! Klever node's tip, and a non-escalated root only once settled.
    use super::*;
    use axum::{
        routing::{get, post},
        Json, Router,
    };
    use tokio::net::TcpListener;

    const ROOT: &str = "abababababababababababababababababababababababababababababababab";
    const FINAL: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    const C: &str = "klv1qqqqqqqqqqqqqpgq0000000000000000000000000000000000000000";

    /// Fake Klever node: chain tip `tip`; every height has canonical ROOT;
    /// `escalated` heights answer FINAL from getEscalatedCanonical; every
    /// root has `tenured` tenured votes, and the height `total` overall.
    async fn serve(tip: u64, escalated: bool, tenured: u64, total: u64) -> String {
        let vm = move |Json(body): Json<serde_json::Value>| async move {
            let f = body.get("funcName").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let data = match f.as_str() {
                "getCanonicalAnchor" => hex::encode(ROOT.as_bytes()),
                "getEscalatedCanonical" => hex::encode(FINAL.as_bytes()),
                "isDivergenceEscalated" => if escalated { "01".to_string() } else { String::new() },
                "getEligibleAgreementCount" => format!("{tenured:02x}"),
                "getTenuredVotesAt" => format!("{total:02x}"),
                other => panic!("unexpected view {other}"),
            };
            Json(serde_json::json!({"data": {"data": data}, "error": ""}))
        };
        let overview = move || async move {
            Json(serde_json::json!({"data": {"overview": {"nonce": tip}}}))
        };
        let app: Router = Router::new()
            .route("/vm/hex", post(vm))
            .route("/node/overview", get(overview));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(l, app).await;
        });
        url
    }

    async fn final_at_full(tip: u64, escalated: bool, tenured: u64, total: u64, h: u64, min_age: u64) -> Option<String> {
        let url = serve(tip, escalated, tenured, total).await;
        get_final_canonical_anchor(&reqwest::Client::new(), &url, C, h, min_age).await.unwrap()
    }

    async fn final_at_with(tip: u64, escalated: bool, tenured: u64, h: u64) -> Option<String> {
        final_at_full(tip, escalated, tenured, tenured, h, ANCHOR_SETTLE_BLOCKS).await
    }

    async fn final_at(tip: u64, escalated: bool, h: u64) -> Option<String> {
        final_at_with(tip, escalated, 3, h).await
    }

    #[tokio::test]
    async fn a_root_without_two_thirds_of_the_tenured_votes_is_not_trusted() {
        // Audit round 6 W1: 3 tenured colluders vs 2 honest tenured votes.
        assert_eq!(final_at_full(2 * D, false, 3, 5, D, ANCHOR_SETTLE_BLOCKS).await, None);
        // 4 of 6 is exactly two thirds.
        assert_eq!(final_at_full(2 * D, false, 4, 6, D, ANCHOR_SETTLE_BLOCKS).await.as_deref(), Some(ROOT));
        assert_eq!(final_at_full(2 * D, true, 3, 5, D, ANCHOR_SETTLE_BLOCKS).await, None);
    }

    #[test]
    fn tenured_quorum_rule() {
        assert!(!tenured_quorum_holds(2, 2)); // fewer than 3
        assert!(tenured_quorum_holds(3, 3));
        assert!(!tenured_quorum_holds(3, 5)); // 60 % < 2/3
        assert!(tenured_quorum_holds(4, 6)); // exactly 2/3
        assert!(!tenured_quorum_holds(3, u32::MAX)); // malformed total
    }

    #[tokio::test]
    async fn a_malformed_tenured_total_counts_as_dissent() {
        // Round 7 N1: an oversized total must not decode to 0 ("no dissent").
        let app_url = {
            use axum::{routing::{get, post}, Json, Router};
            let vm = |Json(body): Json<serde_json::Value>| async move {
                let f = body.get("funcName").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let data = match f.as_str() {
                    "getCanonicalAnchor" => hex::encode(ROOT.as_bytes()),
                    "isDivergenceEscalated" => String::new(),
                    "getEligibleAgreementCount" => "03".to_string(),
                    "getTenuredVotesAt" => "01".repeat(9),
                    other => panic!("unexpected view {other}"),
                };
                Json(serde_json::json!({"data": {"data": data}, "error": ""}))
            };
            let overview = || async { Json(serde_json::json!({"data": {"overview": {"nonce": 2 * D}}})) };
            let app: Router = Router::new().route("/vm/hex", post(vm)).route("/node/overview", get(overview));
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let u = format!("http://{}", l.local_addr().unwrap());
            tokio::spawn(async move { let _ = axum::serve(l, app).await; });
            u
        };
        let got = get_final_canonical_anchor(&reqwest::Client::new(), &app_url, C, D, ANCHOR_SETTLE_BLOCKS).await.unwrap();
        assert_eq!(got, None);
    }

    #[tokio::test]
    async fn bootstrap_age_requires_the_full_finality_window() {
        // Snapshot bootstrap passes SC_FINALITY_WINDOW_BLOCKS (round 6 W2).
        let w = SC_FINALITY_WINDOW_BLOCKS;
        assert_eq!(final_at_full(D + w - 1, false, 3, 3, D, w).await, None);
        assert_eq!(final_at_full(D + w, false, 3, 3, D, w).await.as_deref(), Some(ROOT));
    }

    /// A daily trust boundary.
    const D: u64 = TRUST_BOUNDARY_BLOCKS * 700;

    #[tokio::test]
    async fn a_non_boundary_height_is_never_final() {
        // Audit round 3 C1: no honest node anchors 900k + 1, so a root there
        // can never have been contested.
        assert_eq!(final_at(2 * D, false, D + 1).await, None);
    }

    #[tokio::test]
    async fn an_hourly_boundary_off_the_daily_grid_is_not_trusted() {
        // Audit round 4 C1: a fleet on a 4 h grid never anchors D + 900.
        assert_eq!(final_at(2 * D, false, D + 900).await, None);
    }

    #[tokio::test]
    async fn a_root_without_tenured_quorum_is_not_trusted() {
        // Audit round 4 C1/C2: fresh Sybils or pre-0.12.0 votes.
        assert_eq!(final_at_with(2 * D, false, 2, D).await, None);
        assert_eq!(final_at_with(2 * D, true, 2, D).await, None);
    }

    #[tokio::test]
    async fn a_settled_boundary_root_is_final() {
        let h = D;
        assert_eq!(final_at(h + ANCHOR_SETTLE_BLOCKS, false, h).await.as_deref(), Some(ROOT));
    }

    #[tokio::test]
    async fn a_young_root_is_not_final_yet() {
        let h = D;
        assert_eq!(final_at(h + ANCHOR_SETTLE_BLOCKS - 1, false, h).await, None);
    }

    #[tokio::test]
    async fn a_height_above_the_tip_is_refused() {
        assert_eq!(final_at(D, false, D + TRUST_BOUNDARY_BLOCKS).await, None);
    }

    #[tokio::test]
    async fn an_escalated_height_answers_its_final_resolution() {
        // Even a young escalated height: the contest result, never the
        // provisional canonical answer.
        let h = D;
        assert_eq!(final_at(h + 10, true, h).await.as_deref(), Some(FINAL));
    }
}

#[cfg(test)]
mod hostile_registry_tests {
    //! What any registered address can put into the registry (l2-node 0.165.0).
    use super::*;
    use base64::Engine;

    async fn rpc(items: &[&[u8]]) -> String {
        let items: Vec<String> =
            items.iter().map(|i| base64::engine::general_purpose::STANDARD.encode(i)).collect();
        let body = serde_json::json!({ "error": "", "data": { "data": {
            "returnCode": "Ok", "returnData": items }}});
        let app = axum::Router::new()
            .route("/vm/query", axum::routing::post(move || async move { axum::Json(body) }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        url
    }

    #[tokio::test]
    async fn a_registered_contract_does_not_hide_the_other_nodes() {
        // A contract address that is no point on the curve.
        let contract = (0u8..=255)
            .map(|b| {
                let mut a = [0u8; 32];
                (a[8], a[31]) = (5, 1);
                a[12] = b;
                a
            })
            .find(|a| ed25519_dalek::VerifyingKey::from_bytes(a).is_err())
            .unwrap();
        let wallet = ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key();
        let url = rpc(&[&contract, &[1], wallet.as_bytes(), &[2]]).await;
        let nodes = get_active_nodes(&reqwest::Client::new(), &url, "klv1c", 0, 64).await.unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(crate::crypto::address_to_pubkey_bytes(&nodes[0].address).unwrap(), contract);
        assert_eq!(nodes[1].address, crate::crypto::pubkey_to_address(&wallet).unwrap());
    }

    /// Every shape seen or expected from the RPC, and whether the contract spoke.
    #[test]
    fn only_the_contract_can_say_no() {
        let answered = |body: &str| ensure_answered("x", &serde_json::from_str(body).unwrap()).is_ok();
        for yes in [
            r#"{"data":{"data":""},"error":"","code":"successful"}"#,
            r#"{"data":{"data":null},"error":"VMUserError:User not found no return data","code":"successful"}"#,
            r#"{"data":{"data":null},"error":"VMFunctionNotFound:invalid function (not found) no return data"}"#,
            r#"{"data":{"data":{"returnData":null,"returnCode":"VMUserError"}},"error":"VMUserError:x"}"#,
            r#"{"data":{"data":"01"}}"#,
        ] {
            assert!(answered(yes), "{yes}");
        }
        for no in [
            r#"{"error":"too many requests"}"#,
            r#"{"message":"slow down"}"#,
            r#"{"data":null,"error":"doGetVMValue: not a valid address","code":"bad_request"}"#,
            r#"{"data":{"data":null},"error":"VMExecutionFailed:timeout"}"#,
            r#"{"data":{"data":null},"error":{"code":429}}"#,
            r#"{"data":{},"error":""}"#,
            "{}", "[]", "null",
        ] {
            assert!(!answered(no), "{no}");
        }
    }

    /// A registry of `count` nodes; the page at `refuse_at` gets a rate limit,
    /// and every `getNodeMetadata` takes `delay`.
    async fn registry(count: u8, refuse_at: Option<u64>, delay: std::time::Duration) -> String {
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let app = axum::Router::new().route("/vm/query", axum::routing::post(
            move |axum::Json(q): axum::Json<serde_json::Value>| async move {
                let answer = |items: Vec<String>| serde_json::json!({ "error": "", "data": { "data": {
                    "returnCode": "Ok", "returnData": items }}});
                if q["funcName"] == "getNodeMetadata" {
                    tokio::time::sleep(delay).await;
                    let owner = q["args"][0].as_str().unwrap().to_string();
                    return axum::Json(answer(vec![b64(owner.as_bytes())]));
                }
                let offset = u64::from_str_radix(q["args"][0].as_str().unwrap(), 16).unwrap_or(0);
                if refuse_at == Some(offset) {
                    return axum::Json(serde_json::json!({ "error": "too many requests" }));
                }
                let page = (offset..(count as u64).min(offset + 64))
                    .flat_map(|i| [b64(&[i as u8; 32]), b64(&[i as u8])])
                    .collect();
                axum::Json(answer(page))
            },
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        url
    }

    #[tokio::test]
    async fn the_whole_registry_is_listed_or_nothing() {
        let http = reqwest::Client::new();
        let none = std::time::Duration::ZERO;
        for count in [0u8, 63, 64, 65, 128, 150] {
            let url = registry(count, None, none).await;
            let all = list_active_nodes(&http, &url, "klv1c", 0).await.unwrap();
            assert_eq!(all.len(), count as usize);
        }
        // The stale ones on the first pages take no space from later ones.
        let url = registry(150, None, none).await;
        assert_eq!(list_active_nodes(&http, &url, "klv1c", 140).await.unwrap().len(), 10);
        let url = registry(150, Some(64), none).await;
        assert!(list_active_nodes(&http, &url, "klv1c", 0).await.is_err());
    }

    #[tokio::test]
    async fn addresses_are_read_in_parallel_and_until_the_deadline() {
        let http = reqwest::Client::new();
        let delay = std::time::Duration::from_millis(200);
        let url = registry(40, None, delay).await;
        let nodes = list_active_nodes(&http, &url, "klv1c", 0).await.unwrap();
        let start = std::time::Instant::now();
        let read = get_metadata_of(&http, &url, "klv1c", nodes.clone(), start + delay * 100).await;
        assert!(start.elapsed() < delay * 20, "one after another would take {:?}", delay * 40);
        for (node, addrs) in &read {
            // Each answer belongs to its node.
            assert_eq!(addrs.as_ref().unwrap()[0], encode_address_hex(&node.address).unwrap());
        }
        // Too short for all: what was read counts, the rest is unknown.
        let start = std::time::Instant::now();
        let read = get_metadata_of(&http, &url, "klv1c", nodes, start + delay * 5 / 2).await;
        assert!(start.elapsed() < delay * 5);
        let known = read.iter().filter(|(_, r)| r.is_ok()).count();
        assert!((1..40).contains(&known), "{known}");
        assert_eq!(read.len(), 40);
    }

    /// Read-only, against the real contracts:
    /// `cargo test --bins -- --ignored --nocapture registry_reads_work_against_the_live`
    #[tokio::test]
    #[ignore = "needs the network"]
    async fn registry_reads_work_against_the_live_contracts() {
        let http = reqwest::Client::new();
        for (url, contract) in [
            ("https://node.testnet.klever.org", "klv1qqqqqqqqqqqqqpgq0ja2j7xwz843ryfsk9vlz6xzsaak590h6pgq7nwr02"),
            ("https://node.mainnet.klever.org", "klv1qqqqqqqqqqqqqpgq8c9yag9vuc2pe64fwvqsq9e8ul8w5zuglf5qfgh7z3"),
        ] {
            let nodes = list_active_nodes(&http, url, contract, 0).await.unwrap();
            assert!(!nodes.is_empty());
            let first = nodes[0].address.clone();
            assert!(is_node_registered(&http, url, contract, &first).await.unwrap());
            let stranger = crate::crypto::address_from_bytes(&[1; 32]).unwrap();
            assert!(!is_node_registered(&http, url, contract, &stranger).await.unwrap());
            assert_eq!(get_user_pub_key(&http, url, contract, &stranger).await.unwrap(), None);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(25);
            for (node, addrs) in get_metadata_of(&http, url, contract, nodes, deadline).await {
                println!("{url} {} {} {:?}", node.address, node.last_anchor_at, addrs.unwrap());
            }
        }
    }

    #[tokio::test]
    async fn published_bytes_that_are_no_text_are_skipped() {
        let url = rpc(&[&[0xff, 0xfe], b"/dns4/a.example.org/tcp/1"]).await;
        let owner = crate::crypto::address_from_bytes(&[7; 32]).unwrap();
        let got = get_node_metadata(&reqwest::Client::new(), &url, "klv1c", &owner).await.unwrap();
        assert_eq!(got, ["/dns4/a.example.org/tcp/1"]);
    }
}
