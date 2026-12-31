//! Composed libp2p NetworkBehaviour for the Ogmara node.
//!
//! Combines GossipSub, Kademlia, mDNS, Identify, and Request-Response
//! into a single behaviour for the swarm.

// The derive below writes code for events that some behaviours can never emit.
#![allow(unreachable_code)]

use std::time::Duration;

use anyhow::{Context, Result};
use libp2p::gossipsub::{self, MessageAuthenticity};
use libp2p::identity::Keypair;
use libp2p::kad::store::MemoryStore;
use libp2p::swarm::NetworkBehaviour;
use libp2p::{kad, Swarm, SwarmBuilder};

use crate::config::Config;

use super::dm_sync::DmSyncCodec;
use super::identity_sync::IdentitySyncCodec;
use super::news_sync::NewsSyncCodec;
use super::private_channel_sync::PrivateChannelSyncCodec;
use super::reconcile::ReconcileCodec;
use super::snapshot::SnapshotCodec;

/// The composed network behaviour for the Ogmara node.
#[derive(NetworkBehaviour)]
pub struct OgmaraBehaviour {
    /// Connection limits to prevent resource exhaustion.
    pub connection_limits: libp2p::connection_limits::Behaviour,
    /// GossipSub for pub/sub message propagation.
    pub gossipsub: super::topic_limits::Gossipsub,
    /// Kademlia DHT for peer discovery and content routing.
    pub kademlia: kad::Behaviour<MemoryStore>,
    /// mDNS for local network peer discovery. Audit final pre-mainnet W33:
    /// `Toggle` so `network.enable_mdns = false` actually disables the
    /// behaviour (previously built unconditionally regardless of the flag —
    /// a real privacy/ops surprise on servers, since mDNS broadcasts on the
    /// local network segment).
    pub mdns: libp2p::swarm::behaviour::toggle::Toggle<libp2p::mdns::tokio::Behaviour>,
    /// Identify for exchanging peer information.
    pub identify: libp2p::identify::Behaviour,
    /// Request-Response for sync protocol.
    pub request_response: libp2p::request_response::cbor::Behaviour<
        super::sync::SyncRequest,
        super::sync::SyncResponse,
    >,
    /// Request-Response for the snapshot bootstrap protocol
    /// (spec 11-snapshot-sync.md). Serves cached state snapshots so new
    /// nodes can skip block-by-block Klever scanning.
    pub snapshot: SnapshotCodec,
    /// Request-Response for the channel-history reconciliation
    /// protocol (spec 1 §channel-history-reconciliation, l2-node
    /// 0.47.0+). Used to backfill an empty `CHANNEL_MSGS` index on
    /// cold-join. Wire types in [`super::reconcile`].
    pub reconcile: ReconcileCodec,
    /// Request-Response for the identity-sync protocol (P-1, l2-node
    /// 0.50.0+). Lazily backfills a single wallet's delegation/profile/
    /// follows when that wallet is first seen on this node. Wire types in
    /// [`super::identity_sync`].
    pub identity_sync: IdentitySyncCodec,
    /// Request-Response for the news-sync protocol (P-3, l2-node 0.52.0+).
    /// Bounded backfill of the global news feed (default last 7 days) on a
    /// node with an empty NEWS_FEED. Wire types in [`super::news_sync`].
    pub news_sync: NewsSyncCodec,
    /// Request-Response for the dm-sync protocol (offline store-and-forward
    /// Phase 2, l2-node 0.69.0+). Authenticated, bounded backfill of a single
    /// wallet's missed DMs on a fresh node / after a home-node was down. Wire
    /// types in [`super::dm_sync`].
    pub dm_sync: DmSyncCodec,
    /// Request-Response for the private-channel-sync protocol (closes the
    /// F2 backfill gap, l2-node 0.138.0+). Authenticated (node-signed,
    /// host+channel-bound, wallet-claim-gated, membership-checked)
    /// backfill of a private channel's missed history on federation /
    /// after downtime. Wire types in [`super::private_channel_sync`].
    pub private_channel_sync: PrivateChannelSyncCodec,
}

/// Build the libp2p swarm with all configured behaviours.
pub fn build_swarm(config: &Config, keypair: Keypair) -> Result<Swarm<OgmaraBehaviour>> {
    let peer_id = keypair.public().to_peer_id();

    // Connection limits (enforces max_peers from config)
    let connection_limits = libp2p::connection_limits::Behaviour::new(
        libp2p::connection_limits::ConnectionLimits::default()
            .with_max_established(Some(config.network.max_peers))
            .with_max_established_incoming(Some(config.network.max_peers / 2))
            .with_max_established_per_peer(Some(2))  // prevent per-peer connection exhaustion
            // Bound in-flight outbound dials. Addresses learned from peers
            // (Identify, Kademlia) are attacker-influenced, and an onion dial
            // holds a Tor circuit for up to `ONION_DIAL_TIMEOUT`; 128 leaves
            // room for the 64-peer persisted-book redial plus Kademlia.
            .with_max_pending_outgoing(Some(128)),
    );

    // GossipSub configuration — mesh parameters tuned for small networks.
    // Defaults require mesh_n_low=5 peers to form a mesh, which is impossible
    // with fewer than 5 nodes. Messages won't propagate without a mesh.
    let gossipsub_config = gossipsub::ConfigBuilder::default()
        .heartbeat_interval(Duration::from_secs(1))
        .validation_mode(gossipsub::ValidationMode::Strict)
        // The library's 16 KiB for control data also covers the topic list sent
        // on connect. Not larger than needed: such data takes up to 100 times
        // its size in memory when decoded (see `topic_limits`).
        .max_transmit_size(super::topic_limits::MAX_FRAME_BYTES)
        .max_control_message_size(super::topic_limits::MAX_FRAME_BYTES)
        .mesh_n(3)                 // target 3 peers in mesh (default: 6)
        .mesh_n_low(1)             // form mesh with as few as 1 peer (default: 5)
        .mesh_n_high(6)            // cap at 6 (default: 12)
        // B4 fix proper (mainnet-blockers-fix-plan.md step 6, l2-node
        // 0.48.4). Was `1`. `mesh_outbound_min` is the minimum number
        // of *outbound* (we-dialed-them) peers gossipsub requires in a
        // topic mesh; if unmet, GRAFT is withheld and `publish` returns
        // `NoPeersSubscribedToTopic` even though inbound peers are
        // subscribed. On Ogmara's small / asymmetric testnet meshes a
        // node behind NAT (or one that only ever received dials) holds
        // *only* inbound connections, so `mesh_outbound_min = 1` made
        // its publishes silently fail — exactly the asymmetric
        // propagation the 0.46.6 instrumentation confirmed (one side
        // receives but never delivers). Setting it to `0` lets such a
        // node form a mesh and publish over its inbound links. The
        // tradeoff is weaker eclipse-attack resistance (an attacker
        // controlling all of a victim's inbound peers could sink its
        // mesh), but that defense only bites at mesh sizes Ogmara does
        // not yet reach, and "messages actually propagate" outranks a
        // large-mesh hardening at this scale. The inbound/outbound
        // balance is observable via `/admin/network/peer-telemetry`.
        .mesh_outbound_min(0)      // tolerate inbound-only meshes (B4)
        // Spec 13 §10.3 + v0.48.0: defer relay until each topic's
        // handler reports a validation outcome. Without this flag,
        // gossipsub auto-relays every well-formed envelope before
        // payload validation runs, allowing bad presence records to
        // reach every mesh peer one hop before rejection. With the
        // flag enabled, ALL topic handlers MUST call
        // `gossipsub.report_message_validation_result(msg_id, source,
        // MessageAcceptance::{Accept,Reject,Ignore})` for every
        // received message — see `NetworkService::run` and
        // `handle_swarm_event` in mod.rs.
        .validate_messages()
        .build()
        .map_err(|e| anyhow::anyhow!("gossipsub config error: {}", e))?;

    let mut gossipsub = super::topic_limits::Gossipsub::new_with_subscription_filter(
        MessageAuthenticity::Signed(keypair.clone()),
        gossipsub_config,
        super::topic_limits::topic_filter(config.network_id()),
    )
    .map_err(|e| anyhow::anyhow!("gossipsub behaviour error: {}", e))?;

    // Peer scoring (audit final pre-mainnet W10, l2-node 0.100.0). Library
    // defaults throughout: `topics` stays empty (P1-P4 mesh-quality scoring is
    // inert — Ogmara's per-channel/per-wallet-DM topic space is large and
    // dynamic, so pre-registering `TopicScoreParams` for all of it is out of
    // scope here), P6 (IP colocation) and P7 (behaviour_penalty, gossipsub's
    // own GRAFT-flood / broken-IWANT-promise detection) come for free.
    // Deliberately NOT hand-tuning thresholds the way the mesh parameters
    // above were tuned — those were mesh-membership params that needed
    // adjustment for Ogmara's small/asymmetric testnet fleet (the B4 fix);
    // peer-score thresholds are an orthogonal per-peer accept/relay gate
    // evaluated independently of mesh size, so the well-tested ecosystem
    // defaults apply without that same risk. P5 (app-specific score) is
    // driven explicitly from `NetworkService::handle_gossip_message`'s
    // existing `RouteResult::Invalid` classification via
    // `gossipsub.set_application_score()` — see mod.rs.
    gossipsub
        .with_peer_score(
            gossipsub::PeerScoreParams::default(),
            gossipsub::PeerScoreThresholds::default(),
        )
        .map_err(|e| anyhow::anyhow!("gossipsub peer score config error: {}", e))?;

    // Kademlia DHT — protocol includes network_id for cross-network isolation
    let kad_protocol = format!("/ogmara/{}/kad/1.0.0", config.network_id());
    let kademlia = {
        let store = MemoryStore::new(peer_id);
        let mut kconfig = kad::Config::new(
            libp2p::StreamProtocol::try_from_owned(kad_protocol)
                .map_err(|e| anyhow::anyhow!("invalid Kademlia protocol string: {}", e))?,
        );
        kconfig.set_query_timeout(Duration::from_secs(30));
        let mut kad = kad::Behaviour::with_config(peer_id, store, kconfig);
        // Serve Kademlia queries (audit follow-up 2026-06-08). `with_config`
        // defaults to CLIENT mode and only auto-promotes to Server after libp2p
        // confirms an external address — which historically never happened
        // (we never advertised one), so peers saw `/ogmara/<net>/kad/1.0.0`
        // as "protocol not supported". We now advertise an external address
        // (see NetworkService::new) AND force Server mode so the small fleet's
        // DHT actually answers.
        kad.set_mode(Some(kad::Mode::Server));
        kad
    };

    // mDNS (local network discovery) — audit final pre-mainnet W33: only
    // construct when enabled, so a disabled node neither runs the protocol
    // nor broadcasts on the local network segment.
    let mdns: libp2p::swarm::behaviour::toggle::Toggle<libp2p::mdns::tokio::Behaviour> =
        if config.network.enable_mdns {
            let behaviour = libp2p::mdns::tokio::Behaviour::new(
                libp2p::mdns::Config::default(),
                peer_id,
            )
            .context("creating mDNS behaviour")?;
            Some(behaviour).into()
        } else {
            None.into()
        };

    // Identify protocol — protocol_version includes network_id so peers on
    // different networks (testnet vs mainnet) reject each other at handshake.
    let identify = libp2p::identify::Behaviour::new(
        libp2p::identify::Config::new(
            format!("/ogmara/{}/1.0.0", config.network_id()),
            keypair.public(),
        )
        .with_agent_version(format!("ogmara-node/{}", env!("CARGO_PKG_VERSION"))),
    );

    // Request-Response for sync protocol — includes network_id
    let sync_protocol = format!("/ogmara/{}/sync/1.0.0", config.network_id());
    let request_response =
        libp2p::request_response::cbor::Behaviour::<
            super::sync::SyncRequest,
            super::sync::SyncResponse,
        >::new(
            [(
                libp2p::StreamProtocol::try_from_owned(sync_protocol)
                    .map_err(|e| anyhow::anyhow!("invalid sync protocol string: {}", e))?,
                libp2p::request_response::ProtocolSupport::Full,
            )],
            libp2p::request_response::Config::default()
                .with_request_timeout(Duration::from_secs(30)),
        );

    // Snapshot protocol — separate request-response codec with:
    //  - longer request timeout (chunks can be a few MiB compressed),
    //  - response size cap raised above default 10 MiB to fit MAX_CHUNK_BYTES,
    //  - request size cap kept near default — requests are tiny.
    // Inbound is gated by config.snapshot.serve_enabled; outbound stays
    // available so Phase 2/3 clients can still negotiate the protocol.
    let snapshot_protocol = format!("/ogmara/{}/snapshot/1.0.0", config.network_id());
    let snapshot_support = if config.snapshot.serve_enabled {
        libp2p::request_response::ProtocolSupport::Full
    } else {
        libp2p::request_response::ProtocolSupport::Outbound
    };
    // Allow ~MAX_CHUNK_BYTES + framing overhead for the response, and
    // MAX_MANIFEST_BYTES for the request (covers GetManifest responses
    // and any future Phase-2 requests that include large quorum metadata).
    let snapshot_codec = libp2p::request_response::cbor::codec::Codec::<
        super::snapshot::SnapshotRequest,
        super::snapshot::SnapshotResponse,
    >::default()
        .set_request_size_maximum(super::snapshot::MAX_MANIFEST_BYTES as u64)
        .set_response_size_maximum(
            (super::snapshot::MAX_CHUNK_BYTES as u64).saturating_add(64 * 1024),
        );
    let snapshot = libp2p::request_response::Behaviour::with_codec(
        snapshot_codec,
        [(
            libp2p::StreamProtocol::try_from_owned(snapshot_protocol)
                .map_err(|e| anyhow::anyhow!("invalid snapshot protocol string: {}", e))?,
            snapshot_support,
        )],
        libp2p::request_response::Config::default()
            .with_request_timeout(Duration::from_secs(60)),
    );

    // Channel-history reconciliation protocol (spec 1, l2-node
    // 0.47.0+). Third request-response codec alongside `sync` and
    // `snapshot`. Inbound is gated on `[backfill] enabled` so
    // operators who disabled backfill don't serve requests; outbound
    // stays available regardless.
    let reconcile_protocol = super::reconcile::protocol_string(config.network_id());
    let reconcile_support = if config.backfill.enabled {
        libp2p::request_response::ProtocolSupport::Full
    } else {
        libp2p::request_response::ProtocolSupport::Outbound
    };
    let reconcile = libp2p::request_response::cbor::Behaviour::<
        super::reconcile::ReconcileRequest,
        super::reconcile::ReconcileResponse,
    >::new(
        [(
            libp2p::StreamProtocol::try_from_owned(reconcile_protocol)
                .map_err(|e| anyhow::anyhow!("invalid reconcile protocol string: {}", e))?,
            reconcile_support,
        )],
        libp2p::request_response::Config::default()
            .with_request_timeout(Duration::from_secs(45)),
    );

    // Identity-sync (P-1): always Full — serving a wallet's public identity
    // envelopes is lightweight and read-only, and the per-(peer,wallet) rate
    // limiter bounds it. Independent protocol string so it versions separately.
    let identity_sync_protocol =
        super::identity_sync::protocol_string(config.network_id());
    let identity_sync = libp2p::request_response::cbor::Behaviour::<
        super::identity_sync::IdentitySyncRequest,
        super::identity_sync::IdentitySyncResponse,
    >::new(
        [(
            libp2p::StreamProtocol::try_from_owned(identity_sync_protocol)
                .map_err(|e| anyhow::anyhow!("invalid identity-sync protocol string: {}", e))?,
            libp2p::request_response::ProtocolSupport::Full,
        )],
        libp2p::request_response::Config::default()
            .with_request_timeout(Duration::from_secs(45)),
    );

    // News-sync (P-3): always Full — serving recent public news is lightweight
    // and the per-peer cap + window bound it.
    let news_sync_protocol = super::news_sync::protocol_string(config.network_id());
    let news_sync = libp2p::request_response::cbor::Behaviour::<
        super::news_sync::NewsSyncRequest,
        super::news_sync::NewsSyncResponse,
    >::new(
        [(
            libp2p::StreamProtocol::try_from_owned(news_sync_protocol)
                .map_err(|e| anyhow::anyhow!("invalid news-sync protocol string: {}", e))?,
            libp2p::request_response::ProtocolSupport::Full,
        )],
        libp2p::request_response::Config::default()
            .with_request_timeout(Duration::from_secs(45)),
    );

    // DM-sync (offline store-and-forward Phase 2): Full. Requests are
    // authenticated (node-signed, host-bound) + per-peer capped at the handler.
    let dm_sync_protocol = super::dm_sync::protocol_string(config.network_id());
    let dm_sync = libp2p::request_response::cbor::Behaviour::<
        super::dm_sync::DmSyncRequest,
        super::dm_sync::DmSyncResponse,
    >::new(
        [(
            libp2p::StreamProtocol::try_from_owned(dm_sync_protocol)
                .map_err(|e| anyhow::anyhow!("invalid dm-sync protocol string: {}", e))?,
            libp2p::request_response::ProtocolSupport::Full,
        )],
        libp2p::request_response::Config::default()
            .with_request_timeout(Duration::from_secs(45)),
    );

    // Private-channel-sync (closes the F2 private-channel backfill gap):
    // Full. Requests are authenticated (node-signed, host+channel-bound) +
    // wallet-claim-gated + membership-checked at the handler, same
    // trust-model shape as dm_sync above.
    let private_channel_sync_protocol =
        super::private_channel_sync::protocol_string(config.network_id());
    let private_channel_sync = libp2p::request_response::cbor::Behaviour::<
        super::private_channel_sync::PrivateChannelSyncRequest,
        super::private_channel_sync::PrivateChannelSyncResponse,
    >::new(
        [(
            libp2p::StreamProtocol::try_from_owned(private_channel_sync_protocol)
                .map_err(|e| anyhow::anyhow!("invalid private-channel-sync protocol string: {}", e))?,
            libp2p::request_response::ProtocolSupport::Full,
        )],
        libp2p::request_response::Config::default()
            .with_request_timeout(Duration::from_secs(45)),
    );

    let behaviour = OgmaraBehaviour {
        connection_limits,
        gossipsub,
        kademlia,
        mdns,
        identify,
        request_response,
        snapshot,
        reconcile,
        identity_sync,
        news_sync,
        dm_sync,
        private_channel_sync,
    };

    // Outbound onion dialing (spec 13 §6.4.1, onion Phase 2). Always
    // registered so the builder type doesn't depend on config; with Tor
    // disabled it refuses every address. `Config::validate` already
    // guarantees a loopback `socks_proxy` when enabled, and
    // `Socks5Dialer::new` re-checks.
    let onion_dialer = if config.network.tor.enabled {
        let proxy: std::net::SocketAddr = config
            .network
            .tor
            .socks_proxy
            .trim()
            .parse()
            .context("parsing network.tor.socks_proxy")?;
        let dialer = super::tor::Socks5Dialer::new(proxy)
            .context("constructing the Tor SOCKS5 dialer")?
            .with_handshake_timeout(super::onion_transport::ONION_HANDSHAKE_TIMEOUT);
        tracing::info!(socks_proxy = %proxy, "Outbound onion dialing enabled via Tor");
        Some(dialer)
    } else {
        None
    };

    let swarm = SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            libp2p::tcp::Config::default(),
            libp2p::noise::Config::new,
            libp2p::yamux::Config::default,
        )
        .context("configuring TCP transport")?
        .with_quic()
        .with_other_transport(|keypair| {
            use libp2p::core::Transport;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                super::onion_transport::OnionTransport::new(onion_dialer)
                    .upgrade(libp2p::core::upgrade::Version::V1Lazy)
                    .authenticate(libp2p::noise::Config::new(keypair)?)
                    .multiplex(libp2p::yamux::Config::default()),
            )
        })
        .context("configuring onion transport")?
        .with_dns()
        .context("configuring DNS transport")?
        .with_behaviour(|_| Ok(behaviour))
        .context("configuring behaviour")?
        .with_swarm_config(|cfg: libp2p::swarm::Config| {
            cfg.with_idle_connection_timeout(Duration::from_secs(300)) // 5 min — 60s was too aggressive
        })
        .build();

    info_log_peer_id(&swarm);

    Ok(swarm)
}

fn info_log_peer_id(swarm: &Swarm<OgmaraBehaviour>) {
    tracing::info!(
        peer_id = %swarm.local_peer_id(),
        "Swarm created"
    );
}
