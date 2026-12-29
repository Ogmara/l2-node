//! REST and WebSocket API server for client connections.
//!
//! Composes all routes into a single Axum application with:
//! - Public endpoints (no auth)
//! - Authenticated endpoints (Klever wallet signature)
//! - WebSocket endpoints (auth + public read-only)
//! - Admin endpoints (localhost-only)

pub mod admin;
pub mod admin_auth;
pub mod auth;
pub mod dashboard;
#[cfg(test)]
mod epoch_arbitration_tests;
pub mod media_fallback;
pub mod media_limiter;
pub mod media_stream;
pub mod media_upload;
mod upload_drain;
pub mod member_proofs;
pub mod state_proofs;
#[cfg(test)]
mod phase2_fixtures;
pub mod rate_limit_key;
pub mod routes;
pub mod state;
pub mod websocket;

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::middleware;
use axum::routing::{delete, get, post, put};
use axum::Router;
use tower_governor::GovernorLayer;
use tower_governor::governor::GovernorConfigBuilder;
use tower_http::cors::{Any, CorsLayer};
use tower_http::trace::TraceLayer;
use tracing::info;

use crate::config::Config;

use self::state::AppState;

/// Largest HTTP request body and WebSocket message; only the media upload has
/// a limit of its own (`media_upload::body_limit`). A key vault needs up to about
/// 8 MB, because the WebSocket carries it as JSON.
pub(crate) const MAX_REQUEST_BYTES: usize = 10 * 1024 * 1024;

/// Build and start the API server.
pub async fn start_api_server(
    config: &Config,
    app_state: Arc<AppState>,
    mut shutdown_rx: tokio::sync::broadcast::Receiver<()>,
) -> Result<()> {
    log_admin_bypass_posture(config, std::path::Path::new("/.dockerenv").exists());
    let app = build_router(config, app_state);

    let addr: SocketAddr = format!(
        "{}:{}",
        config.api.listen_addr, config.api.listen_port
    )
    .parse()
    .context("parsing API listen address")?;

    info!(addr = %addr, "API server starting");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .context("binding API listener")?;

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let _ = shutdown_rx.recv().await;
        info!("API server shutting down");
    })
    .await
    .context("running API server")?;

    Ok(())
}

/// Build the full Axum router with all route groups.
fn build_router(config: &Config, app_state: Arc<AppState>) -> Router {
    let upload_body_limit = media_upload::body_limit(
        app_state.ipfs.as_ref().map_or(0, |c| c.max_upload_bytes()),
    );
    // CORS configuration
    let cors = build_cors(&config.api.cors_origins);

    // Public routes (no auth required)
    let public_routes = Router::new()
        .route("/api/v1/network/stats", get(routes::network_stats))
        .route("/api/v1/network/nodes", get(routes::network_nodes))
        // v0.126.0 (SC 0.10.0) — everything a client needs to build a
        // `register` transaction: the live fee, the node/treasury split, and
        // this node's operator address to credit. Public (a client needs it
        // BEFORE it has an identity), 60-second cache.
        .route("/api/v1/registration/info", get(routes::registration_info))
        // v0.147.0 — spec 03 §3.6: inclusion proofs for user / channel /
        // delegation / membership records against this node's anchored
        // state checkpoints. Public; private channels are refused.
        .route("/api/v1/state/proof", get(state_proofs::get_state_proof))
        // v0.45.0 — spec 13 §4.5: SC-derived bootstrap discovery for
        // SDK clients and new nodes. Public, 5-min cache.
        .route(
            "/api/v1/network/discovery/bootstrap-candidates",
            get(routes::network_bootstrap_candidates),
        )
        // v0.48.0 — spec 13 §10.6 / spec 03 §4.1: presence-gossip
        // surface (off-chain service-provider discovery). All three
        // endpoints are public; the cache is in-memory only.
        .route("/api/v1/network/identity", get(routes::network_identity))
        .route("/api/v1/network/presence", get(routes::network_presence))
        .route(
            "/api/v1/network/presence/{peer_id}",
            get(routes::network_presence_by_peer),
        )
        // /users/search must be registered BEFORE /users/{address} so axum
        // matches the literal segment first instead of treating "search"
        // as an address parameter.
        .route("/api/v1/users/search", get(routes::search_users))
        .route("/api/v1/users/{address}", get(routes::get_user))
        .route("/api/v1/users/{address}/followers", get(routes::get_followers))
        .route("/api/v1/users/{address}/following", get(routes::get_following))
        // GET and HEAD share the same handler; the handler inspects the
        // method extractor and elides the body for HEAD. RFC 9110 §9.3.2:
        // HEAD must produce the same headers as GET, no body.
        .route(
            "/api/v1/media/{cid}",
            get(routes::get_media).head(routes::get_media),
        )
        .route(
            "/api/v1/moderation/reports",
            get(routes::get_moderation_reports),
        )
        .route(
            "/api/v1/moderation/user/{address}",
            get(routes::get_user_moderation),
        );

    // Routes that optionally benefit from auth (e.g. filtering private channels,
    // or — W37 — filtering Followers-only news posts to actual followers)
    let optional_auth_routes = Router::new()
        .route("/api/v1/channels", get(routes::list_channels))
        .route("/api/v1/channels/by-slug/{slug}", get(routes::channel_by_slug))
        .route("/api/v1/channels/{channel_id}", get(routes::get_channel))
        .route(
            "/api/v1/channels/{channel_id}/messages",
            get(routes::get_channel_messages),
        )
        .route(
            "/api/v1/channels/{channel_id}/members",
            get(routes::get_channel_members),
        )
        .route(
            "/api/v1/channels/{channel_id}/pins",
            get(routes::get_channel_pins),
        )
        .route(
            "/api/v1/channels/{channel_id}/bots",
            get(routes::get_channel_bots),
        )
        .route(
            "/api/v1/news/{msg_id}/reactions",
            get(routes::get_news_reactions),
        )
        .route(
            "/api/v1/news/{msg_id}/reposts",
            get(routes::get_news_reposts),
        )
        .route("/api/v1/news", get(routes::list_news))
        // MUST precede the `{msg_id}` route so "hot-topics" is not captured as
        // a msg_id (spec 3 §4.1). axum 0.8's matchit prioritizes the static
        // segment regardless of order, but keep them adjacent and ordered.
        .route("/api/v1/news/hot-topics", get(routes::hot_topics))
        .route("/api/v1/news/{msg_id}", get(routes::get_news_post))
        .route(
            "/api/v1/users/{address}/posts",
            get(routes::get_user_posts),
        )
        .layer(middleware::from_fn(auth::optional_auth_middleware));

    // Authenticated routes (Klever wallet signature required)
    let auth_routes = Router::new()
        .route("/api/v1/notifications", get(routes::get_notifications))
        .route("/api/v1/messages", post(routes::post_message))
        .route("/api/v1/profile", put(routes::update_profile))
        .route("/api/v1/channels", post(routes::create_channel))
        .route("/api/v1/channels/{channel_id}", delete(routes::delete_channel))
        .route("/api/v1/dm/conversations", get(routes::get_dm_conversations))
        .route("/api/v1/dm/unread", get(routes::get_dm_unread_counts))
        .route("/api/v1/dm/{address}", post(routes::send_dm))
        .route("/api/v1/dm/{address}/messages", get(routes::get_dm_messages))
        .route("/api/v1/dm/{address}/read", post(routes::mark_dm_read))
        .route("/api/v1/users/{address}/follow", post(routes::follow_user).delete(routes::unfollow_user))
        // Device encryption-key directory (protocol §2.4). GET = fetch a wallet's
        // active enc keys; POST = submit a signed DeviceEncBinding/Revoke envelope
        // (routed through the standard message pipeline so it gossips + indexes).
        .route(
            "/api/v1/users/{address}/enc-keys",
            get(routes::get_enc_keys).post(routes::post_message),
        )
        .route("/api/v1/feed", get(routes::personal_feed))
        // News engagement
        .route(
            "/api/v1/news/{msg_id}/react",
            post(routes::react_to_news),
        )
        .route(
            "/api/v1/news/{msg_id}/repost",
            post(routes::repost_news),
        )
        // Bookmarks
        .route("/api/v1/bookmarks", get(routes::list_bookmarks))
        .route(
            "/api/v1/bookmarks/{msg_id}",
            post(routes::save_bookmark).delete(routes::remove_bookmark),
        )
        // Channel read state
        .route(
            "/api/v1/channels/{channel_id}/read",
            post(routes::mark_channel_read),
        )
        .route("/api/v1/channels/unread", get(routes::get_unread_counts))
        // Channel bans (auth-gated — moderator/creator only, per spec)
        .route(
            "/api/v1/channels/{channel_id}/bans",
            get(routes::get_channel_bans),
        )
        // Channel administration
        .route(
            "/api/v1/channels/{channel_id}/moderators",
            post(routes::add_moderator),
        )
        .route(
            "/api/v1/channels/{channel_id}/moderators/{address}",
            delete(routes::remove_moderator),
        )
        // Moderator propagation (l2-node 0.140.0): a moderator fetches its
        // own creator-signed grant to embed in invites as `inviter_grant`.
        .route(
            "/api/v1/channels/{channel_id}/moderators/{address}/grant",
            get(routes::get_moderator_grant),
        )
        .route(
            "/api/v1/channels/{channel_id}/kick/{address}",
            post(routes::kick_user),
        )
        .route(
            "/api/v1/channels/{channel_id}/ban/{address}",
            post(routes::ban_user).delete(routes::unban_user),
        )
        .route(
            "/api/v1/channels/{channel_id}/pin/{msg_id}",
            post(routes::pin_message).delete(routes::unpin_message),
        )
        .route(
            "/api/v1/channels/{channel_id}/invite/{address}",
            post(routes::invite_user),
        )
        .route(
            "/api/v1/channels/{channel_id}/mute/{address}",
            post(routes::mute_user).delete(routes::unmute_user),
        )
        // Private-channel federation (F1): subscribe + replicate to the caller's node
        .route(
            "/api/v1/channels/{channel_id}/federate",
            post(routes::federate_channel),
        )
        // Phase-2 "verify before cover" (l2-node 0.142.0): raw signed
        // membership evidence for up to 100 members, verified client-side.
        .route(
            "/api/v1/channels/{channel_id}/member-proofs",
            post(member_proofs::get_member_proofs),
        )
        // Private channel key distribution
        .route(
            "/api/v1/channels/{channel_id}/keys",
            get(routes::get_channel_keys).post(routes::distribute_channel_keys),
        )
        // Per-device E2E key envelopes (DMs + channels), generalized by key_scope.
        // Publishing flows through the generic message-ingestion path (0x61).
        // Key-epoch arbitration state (l2-node 0.143.0), member-only.
        .route(
            "/api/v1/channels/{channel_id}/key-commitment",
            get(routes::get_key_commitment),
        )
        .route("/api/v1/keys/{key_scope}", get(routes::get_key_envelope))
        .route("/api/v1/keys/{key_scope}/max-epoch", get(routes::get_key_max_epoch))
        // Device identity management
        .route("/api/v1/devices/register", post(routes::register_device))
        .route(
            "/api/v1/devices/{device_address}",
            delete(routes::revoke_device),
        )
        .route("/api/v1/devices", get(routes::list_devices))
        // Settings sync
        .route("/api/v1/settings", get(routes::get_settings))
        // E2E key-recovery vault (publish flows through 0x38 message ingestion)
        .route("/api/v1/key-vault", get(routes::get_key_vault))
        // Key vault v2 (l2-node 0.156.0; publish flows through 0x3A)
        .route("/api/v1/key-vault-v2", get(routes::get_key_vault_v2))
        // Account data export
        .route("/api/v1/account/export", get(routes::export_account))
        .layer(middleware::from_fn(auth::auth_middleware));

    // Outside the login check, `drain_refused` lets refusals arrive (upload_drain.rs).
    let upload_route = Router::new()
        .route("/api/v1/media/upload", post(media_upload::upload_media)
            .layer(axum::extract::DefaultBodyLimit::max(upload_body_limit)))
        .layer(middleware::from_fn(auth::auth_middleware))
        .layer(middleware::from_fn(upload_drain::drain_refused));

    // PoW anti-spam endpoints (public — unauthenticated)
    let pow_routes = Router::new()
        .route("/api/v1/pow/challenge", post(routes::pow_challenge))
        .route("/api/v1/pow/verify", post(routes::pow_verify));

    // WebSocket routes
    let ws_routes = Router::new()
        .route("/api/v1/ws", get(websocket::ws_authenticated))
        .route("/api/v1/ws/public", get(websocket::ws_public));

    // Admin auth state (shared between middleware and auth endpoints).
    // The localhost bypass is decided from the TCP peer, the absence of
    // proxy headers, a loopback `Host` and a same-origin/absent `Origin`
    // (l2-node 0.140.0, `trusted_proxies::direct_loopback_request`), and
    // can be disabled with `[api.admin] localhost_bypass = false` —
    // proxied requests always authenticate.
    let admin_auth_state = std::sync::Arc::new(admin_auth::AdminAuthState::new(
        config.api.admin.admin_wallets.clone(),
        config.api.admin.session_ttl_hours,
        app_state.node_id.clone(),
        config.api.admin.localhost_bypass,
    ));

    // Admin routes (localhost + wallet auth via middleware)
    let admin_routes = if config.api.admin.enabled {
        // Public admin routes — no auth required (login page + auth endpoints).
        // The dashboard HTML must load without auth so it can show the login screen.
        let mut public_admin = Router::new()
            .route("/admin/auth/challenge", get(admin_auth::auth_challenge))
            .route("/admin/auth/login", post(admin_auth::auth_login))
            .route("/admin/auth/logout", post(admin_auth::auth_logout));

        if config.api.admin.dashboard {
            public_admin = public_admin
                .route("/admin/dashboard", get(dashboard::dashboard_page));
        }

        let public_admin = public_admin
            .layer(axum::Extension(admin_auth_state.clone()));

        // Protected admin routes — require localhost or valid session token.
        let mut protected = Router::new()
            .route("/admin/peers", get(admin::list_peers))
            .route("/admin/storage/stats", get(admin::storage_stats))
            .route("/admin/peers/ban", post(admin::ban_peer))
            .route("/admin/channels/pin", post(admin::pin_channel))
            .route("/admin/state/latest", get(admin::state_latest))
            .route("/admin/state/anchor", post(admin::trigger_anchor))
            .route("/admin/node/registration", get(admin::node_registration))
            // v0.45.0 — spec 12 §2.10 + §2.11 operator surface.
            // All four return Klever-extension calldata; no node-side
            // SC signing happens here. See admin::node_metadata doc.
            .route("/admin/node/metadata", get(admin::node_metadata))
            .route("/admin/node/pause-status", get(admin::node_pause_status))
            .route("/admin/node/pause", post(admin::node_pause))
            // v0.126.0 (SC 0.10.0) — operator revenue from user
            // registrations: read the accrued balance, and claim it.
            // Read-only; the write half lives in `governance_write_routes`
            // because it broadcasts a real, fee-costing transaction.
            .route("/admin/node/earnings", get(admin::node_earnings))
            .route("/admin/node/resume", post(admin::node_resume))
            // v0.46.6 — spec 10 §9.2 B4 instrumentation. Per-topic
            // mesh size + subscriber count + cumulative publish-
            // failure counters partitioned by PublishError variant.
            .route("/admin/network/mesh-stats", get(admin::mesh_stats))
            // B4 peer-telemetry (0.48.4): per-peer inbound/outbound
            // connection balance + mesh participation. Diagnoses the
            // asymmetric-mesh case the `mesh_outbound_min = 0` fix
            // tolerates.
            .route("/admin/network/peer-telemetry", get(admin::peer_telemetry))
            // Loopback-only E2E diagnostics (0.68.0): dump a wallet's device
            // enc-key directory + a conversation's wrapped-key envelopes and
            // stored DM messages, to diagnose "can't decrypt" / vanishing DMs.
            .route("/admin/debug/e2e", get(admin::debug_e2e))
            // governance-dashboard-plan.md Phase 6 — user track is
            // read-only from this dashboard; node track is full
            // read+write, signed server-side by the anchoring task's
            // own wallet (no browser wallet connect step for governance).
            .route(
                "/admin/governance/user/proposals",
                get(admin::governance_user_proposals),
            )
            .route(
                "/admin/governance/user/proposals/{id}",
                get(admin::governance_user_proposal_by_id),
            )
            .route(
                "/admin/governance/node/proposals",
                get(admin::governance_node_proposals),
            )
            .route(
                "/admin/governance/node/proposals/{id}",
                get(admin::governance_node_proposal_by_id),
            )
            .route(
                "/admin/governance/node/wallet-status",
                get(admin::governance_node_wallet_status),
            )
            .merge(governance_write_routes(&app_state));

        if config.api.admin.dashboard {
            protected = protected
                .route("/admin/dashboard/ws", get(dashboard::dashboard_ws))
                .route("/admin/metrics/snapshot", get(dashboard::metrics_snapshot))
                .route("/admin/metrics/history", get(dashboard::metrics_history))
                .route("/admin/metrics/peers", get(dashboard::metrics_peers))
                .route("/admin/metrics/storage", get(dashboard::metrics_storage))
                .route("/admin/metrics/rejections", get(dashboard::metrics_rejections))
                .route("/admin/alerts/history", get(dashboard::alerts_history))
                .route("/admin/alerts/config", get(dashboard::alerts_config))
                .merge(alerts_test_routes(&app_state))
                .route("/admin/snapshot/status", get(dashboard::snapshot_status));
        }

        let protected = protected
            .layer(middleware::from_fn(admin_auth::admin_auth_middleware))
            .layer(axum::Extension(admin_auth_state));

        // Merge public + protected admin routes
        public_admin.merge(protected)
    } else {
        Router::new()
    };

    // IP-based rate limiting: limit total HTTP requests per IP per minute.
    // Uses the `governor` crate via `tower_governor` middleware.
    // v0.48.6: key on the REAL client IP (resolved via trusted_proxies +
    // X-Forwarded-For/Forwarded), not the raw peer IP. Behind a reverse
    // proxy the peer is always the proxy, so the default PeerIpKeyExtractor
    // funnels every client into one shared bucket — on the Apache-fronted
    // production node that saturated the 100/min bucket and 429'd every
    // request (including login). Reuses the same resolution as admin_auth
    // so an untrusted direct client still can't spoof its key.
    let rate_limit_per_ip = config.api.rate_limit_per_ip;
    let governor_conf = Arc::new(
        GovernorConfigBuilder::default()
            .per_millisecond(60_000 / rate_limit_per_ip.max(1) as u64)
            .burst_size(rate_limit_per_ip.max(1))
            .key_extractor(rate_limit_key::TrustedProxyIpKeyExtractor::new(
                app_state.trusted_proxies.clone(),
            ))
            .finish()
            .expect("valid governor config"),
    );

    // Audit final pre-mainnet W36: the dashboard's `rate_limited_total`
    // counter had zero callers, so it always read 0 even during a real 429
    // storm. `error_handler` is the one hook `tower_governor` exposes for
    // observing a rejection; `err.into()` preserves the crate's own default
    // response conversion (`impl From<GovernorError> for Response<Body>`) —
    // this only ADDS the counter increment, it doesn't change any response.
    let rate_limit_counters = app_state.counters.clone();
    let governor_error_handler = move |err: tower_governor::errors::GovernorError| {
        if matches!(err, tower_governor::errors::GovernorError::TooManyRequests { .. }) {
            rate_limit_counters.inc_rate_limited();
        }
        err.into()
    };

    // Compose all routes with body size limit
    let limited = Router::new()
        .merge(public_routes)
        .merge(optional_auth_routes)
        .merge(auth_routes)
        .merge(upload_route)
        .merge(pow_routes)
        .merge(ws_routes)
        .merge(admin_routes)
        .layer(axum::extract::DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .layer(GovernorLayer::new(governor_conf).error_handler(governor_error_handler));

    // `limited` is merged INTO the health router, not the other way round:
    // `merge` keeps the 404 fallback of its argument, and that one must stay
    // behind the general limiter.
    health_routes(
        get(routes::health),
        app_state.trusted_proxies.clone(),
        app_state.counters.clone(),
    )
        .merge(limited)
        .layer(cors)
        // Wraps the CORS layer: strips its grants from `/admin` responses.
        .layer(middleware::from_fn(admin_cors_guard))
        .layer(TraceLayer::new_for_http())
        .layer(axum::Extension(app_state))
}

/// `/health` with an allowance of its own (10 per second per IP, burst 200),
/// independent of `api.rate_limit_per_ip`. Clients measure and choose nodes by
/// it: when the general allowance was used up, a node also refused its health
/// check, looked dead, and clients moved to a slower one (l2-node 0.159.0).
fn health_routes(
    health: axum::routing::MethodRouter,
    trusted_proxies: Arc<crate::trusted_proxies::TrustedProxies>,
    counters: Arc<crate::metrics::counters::NetworkCounters>,
) -> Router {
    let governor_conf = Arc::new(
        GovernorConfigBuilder::default()
            .per_millisecond(100)
            .burst_size(200)
            .key_extractor(rate_limit_key::TrustedProxyIpKeyExtractor::new(trusted_proxies))
            .finish()
            .expect("valid governor config"),
    );
    Router::new().route(
        "/api/v1/health",
        health.layer(GovernorLayer::new(governor_conf).error_handler(move |err| {
            if matches!(err, tower_governor::errors::GovernorError::TooManyRequests { .. }) {
                counters.inc_rate_limited();
            }
            err.into()
        })),
    )
}

/// The 3 governance write endpoints (create-proposal/vote/execute) each
/// broadcast a real, gas-costing on-chain TX signed by the node's own
/// anchor wallet on success. They already sit behind `admin_auth` and
/// the API-wide per-IP governor (`config.api.rate_limit_per_ip`,
/// shared across the whole surface), but that shared budget alone
/// would let a compromised admin session or a buggy client loop drive
/// up to the full per-IP allowance in real broadcasts. This gives them
/// their own, much tighter bucket — steady state 10/min with a burst
/// of 5 (room for "create a proposal, then cast a couple of votes"
/// without throttling normal operator use) — layered independently of,
/// and in addition to, the outer API-wide limiter.
fn governance_write_routes(app_state: &Arc<AppState>) -> Router {
    let governor_conf = Arc::new(
        GovernorConfigBuilder::default()
            .per_second(6)
            .burst_size(5)
            .key_extractor(rate_limit_key::TrustedProxyIpKeyExtractor::new(
                app_state.trusted_proxies.clone(),
            ))
            .finish()
            .expect("valid governor config"),
    );
    Router::new()
        .route(
            "/admin/governance/node/create-proposal",
            post(admin::governance_node_create_proposal),
        )
        .route(
            "/admin/governance/node/vote",
            post(admin::governance_node_vote),
        )
        .route(
            "/admin/governance/node/execute-proposal",
            post(admin::governance_node_execute_proposal),
        )
        // v0.126.0 — not a governance action, but it broadcasts a real TX from
        // the anchor wallet, which is exactly what this bucket exists for. The
        // 60s duplicate-broadcast guard already bounds it in practice, but
        // that is incidental (it falls out of the calldata being constant) and
        // would evaporate the moment the call took an argument.
        .route(
            "/admin/node/claim-earnings",
            post(admin::node_claim_earnings),
        )
        .layer(GovernorLayer::new(governor_conf).error_handler(|err| err.into()))
}

/// `POST /admin/alerts/test` fans out to up to 4 real outbound requests
/// against operator-configured third-party targets (Telegram/Discord/
/// webhook/Ogmara-channel) per call — the same "real-world cost beyond
/// generic API load" profile that earned the governance write routes
/// their own tighter limiter above (Security Audit, Phase 8 round: this
/// endpoint was initially shipped WITHOUT one, relying only on the
/// API-wide governor, which would let an admin session generate ~400
/// req/min against an operator's third-party targets). 6/min with a
/// burst of 3 comfortably covers "click, notice a config typo, fix,
/// click again to confirm" without opening up sustained hammering.
fn alerts_test_routes(app_state: &Arc<AppState>) -> Router {
    let governor_conf = Arc::new(
        GovernorConfigBuilder::default()
            .per_second(10)
            .burst_size(3)
            .key_extractor(rate_limit_key::TrustedProxyIpKeyExtractor::new(
                app_state.trusted_proxies.clone(),
            ))
            .finish()
            .expect("valid governor config"),
    );
    Router::new()
        .route("/admin/alerts/test", post(dashboard::alerts_test))
        .layer(GovernorLayer::new(governor_conf).error_handler(|err| err.into()))
}

/// True for the admin surface (`/admin` and everything below it).
fn is_admin_path(path: &str) -> bool {
    path == "/admin" || path.starts_with("/admin/")
}

/// Response headers through which a CORS layer grants another origin
/// access. Removed from every `/admin` response by `admin_cors_guard`.
const CORS_GRANT_HEADERS: &[&str] = &[
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "access-control-allow-methods",
    "access-control-allow-headers",
    "access-control-expose-headers",
    "access-control-max-age",
];

/// Keep the API-wide CORS policy (`cors_origins`, default `*`) off the
/// admin surface (l2-node 0.140.0). The public API is meant to be read by
/// web clients on any origin; the admin API is only ever called by the
/// built-in dashboard, which is same-origin and needs no CORS. Without this
/// a cross-origin page got a passing preflight (any method, any header) for
/// `/admin/...` and could read the responses. With the grant headers
/// stripped, a browser blocks a cross-origin preflighted call before it is
/// sent and hides every cross-origin response; requests that need no
/// preflight are additionally refused by `admin_auth_middleware`'s
/// Origin/Host/`Sec-Fetch-Site` checks.
async fn admin_cors_guard(req: axum::extract::Request, next: middleware::Next) -> axum::response::Response {
    let admin = is_admin_path(req.uri().path());
    let mut resp = next.run(req).await;
    if admin {
        let headers = resp.headers_mut();
        for h in CORS_GRANT_HEADERS {
            headers.remove(*h);
        }
    }
    resp
}

/// Startup log of the admin localhost-bypass posture (`[api.admin]
/// localhost_bypass`, l2-node 0.140.0). Always says whether the bypass is
/// on; when it is, warns once if the deployment looks like it has a
/// forwarder in front of the API port. A forwarder that adds NO
/// forwarding header (bare `proxy_pass` without `X-Forwarded-For`, HAProxy
/// without `option forwardfor`, stunnel/socat/`ssh -L`, a Tor hidden
/// service pointing at the API port) delivers remote requests from a
/// loopback peer with no proxy header — indistinguishable from a local
/// call. Returns the warning text when one was logged (for tests).
fn log_admin_bypass_posture(config: &Config, in_container: bool) -> Option<String> {
    if !config.api.admin.enabled {
        return None;
    }
    if !config.api.admin.localhost_bypass {
        info!(
            "Admin localhost bypass DISABLED ([api.admin] localhost_bypass = false): \
             every admin request needs an admin_wallets session"
        );
        return None;
    }
    info!(
        "Admin localhost bypass ENABLED ([api.admin] localhost_bypass = true): direct \
         loopback requests with a loopback Host, no proxy headers and no cross-origin \
         Origin skip admin authentication"
    );
    let mut reasons: Vec<&str> = Vec::new();
    if !config.api.trusted_proxies.is_empty() {
        reasons.push("api.trusted_proxies is set");
    }
    let listen_loopback = config
        .api
        .listen_addr
        .parse::<std::net::IpAddr>()
        .map(crate::trusted_proxies::is_loopback_canonical)
        .unwrap_or(false);
    if !listen_loopback {
        reasons.push("the API listens on a non-loopback address");
    }
    if in_container {
        reasons.push("running in a container");
    }
    if config.api.public_url.as_deref().is_some_and(|u| !u.trim().is_empty()) {
        reasons.push("api.public_url is set");
    }
    if reasons.is_empty() {
        return None;
    }
    let msg = format!(
        "Admin localhost bypass is enabled and this deployment looks proxied/forwarded ({}). \
         A reverse proxy or forwarder that adds NO forwarding headers (bare proxy_pass, \
         HAProxy without forwardfor, stunnel/socat/ssh -L, a Tor hidden service on the API \
         port) makes remote requests look local and grants them admin access. Configure the \
         proxy to add X-Forwarded-For, or set [api.admin] localhost_bypass = false and use \
         admin_wallets.",
        reasons.join(", ")
    );
    tracing::warn!("{msg}");
    Some(msg)
}

/// Build CORS layer from configured origins.
fn build_cors(origins: &[String]) -> CorsLayer {
    use tower_http::cors::AllowOrigin;

    if origins.is_empty() || origins.iter().any(|o| o == "*") {
        CorsLayer::new()
            .allow_origin(Any)
            .allow_methods(Any)
            .allow_headers(Any)
    } else {
        let parsed: Vec<axum::http::HeaderValue> = origins
            .iter()
            .filter_map(|o| o.parse().ok())
            .collect();
        CorsLayer::new()
            .allow_origin(AllowOrigin::list(parsed))
            .allow_methods(Any)
            .allow_headers(Any)
    }
}

#[cfg(test)]
mod admin_access_tests {
    //! Round-5 S-B1/S-B2: the admin middleware end to end — localhost
    //! bypass rules (Host/Origin/Sec-Fetch-Site), the `localhost_bypass`
    //! switch, the dashboard websocket route, and CORS stripped from
    //! `/admin` responses.
    use super::*;
    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::{Method, Request, StatusCode};
    use tower::ServiceExt;

    async fn ok() -> &'static str {
        "ok"
    }

    /// The admin router shape of `build_router`: protected routes behind
    /// `admin_auth_middleware`, the API-wide CORS layer (`*`) and the
    /// admin CORS guard outside it.
    fn app(localhost_bypass: bool, admin_wallets: Vec<String>) -> Router {
        let state = Arc::new(admin_auth::AdminAuthState::new(admin_wallets, 24, "node".into(), localhost_bypass));
        let protected = Router::new()
            .route("/admin/peers/ban", post(ok))
            .route("/admin/dashboard/ws", get(ok))
            .route("/admin/debug/e2e", get(ok))
            .layer(middleware::from_fn(admin_auth::admin_auth_middleware))
            .layer(axum::Extension(state));
        Router::new()
            .route("/api/v1/health", get(ok))
            .merge(protected)
            .layer(build_cors(&["*".to_string()]))
            .layer(middleware::from_fn(admin_cors_guard))
    }

    async fn call(app: &Router, method: Method, path: &str, peer: &str, hdrs: &[(&str, &str)]) -> axum::response::Response {
        let mut b = Request::builder().method(method).uri(path);
        for (k, v) in hdrs {
            b = b.header(*k, *v);
        }
        let mut req = b.body(Body::empty()).unwrap();
        req.extensions_mut().insert(ConnectInfo(peer.parse::<std::net::SocketAddr>().unwrap()));
        app.clone().oneshot(req).await.unwrap()
    }

    /// l2-node 0.159.0: a client that used up the general allowance can still
    /// check the node, and that check has a limit of its own.
    #[tokio::test]
    async fn health_has_its_own_rate_limit() {
        let tp = Arc::new(crate::trusted_proxies::TrustedProxies::from_strings(&[]).unwrap());
        let counters = Arc::new(crate::metrics::counters::NetworkCounters::new());
        let general = GovernorConfigBuilder::default()
            .per_second(60)
            .burst_size(2)
            .key_extractor(rate_limit_key::TrustedProxyIpKeyExtractor::new(tp.clone()))
            .finish()
            .unwrap();
        let limited = Router::new()
            .route("/api/v1/news", get(ok))
            .layer(GovernorLayer::new(Arc::new(general)));
        let app = health_routes(get(ok), tp, counters.clone()).merge(limited);
        const PEER: &str = "203.0.113.7:50000";
        let mut news = Vec::new();
        for _ in 0..3 {
            news.push(call(&app, Method::GET, "/api/v1/news", PEER, &[]).await.status());
        }
        assert_eq!(news, [StatusCode::OK, StatusCode::OK, StatusCode::TOO_MANY_REQUESTS]);
        // Unknown paths count too (the fallback of the merged router).
        assert_eq!(call(&app, Method::GET, "/nope", PEER, &[]).await.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(call(&app, Method::GET, "/nope", "203.0.113.9:1", &[]).await.status(), StatusCode::NOT_FOUND);
        let mut good = 0;
        for _ in 0..400 {
            if call(&app, Method::GET, "/api/v1/health", PEER, &[]).await.status() == StatusCode::OK {
                good += 1;
            }
        }
        assert!((200..400).contains(&good), "{good}");
        assert_eq!(call(&app, Method::GET, "/api/v1/health", "203.0.113.8:1", &[]).await.status(), StatusCode::OK);
    }

    const LOCAL: &str = "127.0.0.1:50000";
    const HOST: (&str, &str) = ("host", "127.0.0.1:41721");

    #[tokio::test]
    async fn local_dashboard_and_curl_pass_cross_origin_and_rebinding_do_not() {
        let app = app(true, vec![]);
        // curl on the host.
        assert_eq!(call(&app, Method::POST, "/admin/peers/ban", LOCAL, &[HOST]).await.status(), StatusCode::OK);
        // The dashboard's own same-origin POST and websocket upgrade.
        let same = [HOST, ("origin", "http://127.0.0.1:41721"), ("sec-fetch-site", "same-origin")];
        assert_eq!(call(&app, Method::POST, "/admin/peers/ban", LOCAL, &same).await.status(), StatusCode::OK);
        let ws = [
            HOST,
            ("origin", "http://127.0.0.1:41721"),
            ("connection", "upgrade"),
            ("upgrade", "websocket"),
            ("sec-websocket-version", "13"),
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ];
        assert_eq!(call(&app, Method::GET, "/admin/dashboard/ws", LOCAL, &ws).await.status(), StatusCode::OK);
        // A page on another origin, through the operator's browser.
        let evil = [HOST, ("origin", "https://evil.example"), ("sec-fetch-site", "cross-site")];
        assert_ne!(call(&app, Method::POST, "/admin/peers/ban", LOCAL, &evil).await.status(), StatusCode::OK);
        let evil_no_fetch_md = [HOST, ("origin", "https://evil.example")];
        assert_ne!(call(&app, Method::POST, "/admin/peers/ban", LOCAL, &evil_no_fetch_md).await.status(), StatusCode::OK);
        // Cross-site websocket hijack attempt.
        let mut ws_evil = ws;
        ws_evil[1] = ("origin", "http://evil.example");
        assert_ne!(call(&app, Method::GET, "/admin/dashboard/ws", LOCAL, &ws_evil).await.status(), StatusCode::OK);
        // DNS rebinding: same-origin from the page's view, hostile Host.
        let rebind = [("host", "rebind.evil.example:41721"), ("origin", "http://rebind.evil.example:41721")];
        assert_ne!(call(&app, Method::GET, "/admin/debug/e2e", LOCAL, &rebind).await.status(), StatusCode::OK);
        // Not loopback at all.
        assert_ne!(call(&app, Method::GET, "/admin/debug/e2e", "203.0.113.9:1", &[HOST]).await.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn localhost_bypass_false_requires_a_session() {
        let app = app(false, vec![]);
        let r = call(&app, Method::POST, "/admin/peers/ban", LOCAL, &[HOST]).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        let app = app_with_wallet(false);
        assert_eq!(
            call(&app, Method::POST, "/admin/peers/ban", LOCAL, &[HOST]).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }

    fn app_with_wallet(bypass: bool) -> Router {
        app(bypass, vec!["klv1admin".to_string()])
    }

    #[tokio::test]
    async fn cross_site_fetch_metadata_is_refused_even_with_a_session_path() {
        // Session path (remote peer): a cross-site browser request is refused
        // before the token is even looked at.
        let app = app_with_wallet(true);
        let r = call(
            &app,
            Method::POST,
            "/admin/peers/ban",
            "203.0.113.9:1",
            &[("host", "node.example.org"), ("sec-fetch-site", "same-site"), ("cookie", "ogmara_session=x.y")],
        )
        .await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn admin_responses_carry_no_cors_grant_public_api_keeps_it() {
        let app = app(true, vec![]);
        let pre = [
            ("origin", "https://evil.example"),
            ("access-control-request-method", "POST"),
            ("access-control-request-headers", "content-type"),
        ];
        let r = call(&app, Method::OPTIONS, "/admin/peers/ban", LOCAL, &pre).await;
        for h in CORS_GRANT_HEADERS {
            assert!(r.headers().get(*h).is_none(), "{h} on an /admin preflight");
        }
        let r = call(&app, Method::GET, "/admin/debug/e2e", LOCAL, &[HOST]).await;
        assert!(r.headers().get("access-control-allow-origin").is_none());
        // Public API unchanged: `*`.
        let r = call(&app, Method::OPTIONS, "/api/v1/health", LOCAL, &pre).await;
        assert_eq!(r.headers().get("access-control-allow-origin").unwrap(), "*");
        let r = call(&app, Method::GET, "/api/v1/health", LOCAL, &[("origin", "https://any.example")]).await;
        assert_eq!(r.headers().get("access-control-allow-origin").unwrap(), "*");
        assert!(is_admin_path("/admin") && is_admin_path("/admin/x") && !is_admin_path("/administrator"));
    }

    #[test]
    fn startup_posture_warns_only_when_forwarded_deployment_and_bypass_on() {
        let mut c: Config = toml::from_str(&Config::default_toml()).unwrap();
        assert!(c.api.admin.localhost_bypass, "default stays on");
        c.api.listen_addr = "127.0.0.1".into();
        c.api.trusted_proxies.clear();
        c.api.public_url = None;
        assert!(log_admin_bypass_posture(&c, false).is_none());
        assert!(log_admin_bypass_posture(&c, true).unwrap().contains("container"));
        c.api.trusted_proxies = vec!["172.17.0.0/16".into()];
        assert!(log_admin_bypass_posture(&c, false).unwrap().contains("X-Forwarded-For"));
        c.api.trusted_proxies.clear();
        c.api.listen_addr = "0.0.0.0".into();
        assert!(log_admin_bypass_posture(&c, false).is_some());
        c.api.listen_addr = "127.0.0.1".into();
        c.api.public_url = Some("https://node.example.org".into());
        assert!(log_admin_bypass_posture(&c, false).is_some());
        c.api.public_url = Some("  ".into());
        assert!(log_admin_bypass_posture(&c, false).is_none());
        // Bypass off: never a warning.
        c.api.admin.localhost_bypass = false;
        c.api.trusted_proxies = vec!["10.0.0.0/8".into()];
        assert!(log_admin_bypass_posture(&c, true).is_none());
        // `localhost_bypass = false` parses.
        let t = Config::default_toml().replace("localhost_bypass = true", "localhost_bypass = false");
        let c: Config = toml::from_str(&t).unwrap();
        assert!(!c.api.admin.localhost_bypass);
    }
}

#[cfg(test)]
mod route_shape_tests {
    //! Guards the `/api/v1/news/hot-topics` vs `/api/v1/news/{msg_id}`
    //! ordering (spec 3 §4.1): axum 0.8's matchit gives the static segment
    //! precedence over the param, so both may coexist. If a future axum bump
    //! ever changes that, this panics at router-build time.
    use axum::routing::get;
    use axum::Router;

    async fn dummy() -> &'static str {
        "ok"
    }

    #[test]
    fn static_news_subpath_coexists_with_msg_id_param() {
        let _r: Router = Router::new()
            .route("/api/v1/news", get(dummy))
            .route("/api/v1/news/hot-topics", get(dummy))
            .route("/api/v1/news/{msg_id}", get(dummy))
            .route("/api/v1/news/{msg_id}/reactions", get(dummy));
        // Building the Router is enough — matchit validates on insert.
    }
}
