//! GossipSub topic management for the Ogmara network.
//!
//! Topic structure (spec 5.2) — includes network_id for cross-network isolation:
//!   /ogmara/{network}/v1/channel/{channel_id}  — chat messages for a channel
//!   /ogmara/{network}/v1/dm/{address}          — direct messages TO this address
//!   /ogmara/{network}/v1/news/global           — all news posts
//!   /ogmara/{network}/v1/news/tag/{tag}        — news posts with specific tag
//!   /ogmara/{network}/v1/profile               — profile updates
//!   /ogmara/{network}/v1/network               — network coordination messages

use std::collections::HashSet;

use libp2p::gossipsub::{IdentTopic, TopicHash};
use libp2p::Swarm;
use tracing::{debug, warn};

use super::behaviour::OgmaraBehaviour;
use super::topic_limits::{MAX_LOCAL_DM_TOPICS, MAX_PRIVATE_CHANNEL_TOPICS, MAX_PUBLIC_CHANNEL_TOPICS};
use crate::messages::types::is_public_channel_id;

/// Build well-known topic paths with network prefix.
pub fn topic_news_global(network_id: &str) -> String {
    format!("/ogmara/{}/v1/news/global", network_id)
}
pub fn topic_profile(network_id: &str) -> String {
    format!("/ogmara/{}/v1/profile", network_id)
}
pub fn topic_network(network_id: &str) -> String {
    format!("/ogmara/{}/v1/network", network_id)
}

/// Presence-gossip topic for non-anchoring service-provider discovery
/// (spec 13 §10, l2-node 0.48.0+). The per-network prefix mirrors the
/// existing per-network isolation rule in spec 13 §4.2 so mainnet and
/// testnet nodes do not see each other's presence records.
pub fn topic_presence(network_id: &str) -> String {
    format!("/ogmara/{}/presence/v1", network_id)
}

/// Build a channel topic string.
pub fn channel_topic(network_id: &str, channel_id: u64) -> String {
    format!("/ogmara/{}/v1/channel/{}", network_id, channel_id)
}

/// Build a DM topic string for a given recipient address.
pub fn dm_topic(network_id: &str, address: &str) -> String {
    format!("/ogmara/{}/v1/dm/{}", network_id, address)
}

/// Build a news tag topic string.
#[allow(dead_code, reason = "spec 01 per-tag news topic; the node does not publish to it yet")]
pub fn news_tag_topic(network_id: &str, tag: &str) -> String {
    format!("/ogmara/{}/v1/news/tag/{}", network_id, tag)
}

/// Create a TopicHash from a topic string.
pub fn topic_hash(topic: &str) -> TopicHash {
    IdentTopic::new(topic).hash()
}

/// Manages GossipSub topic subscriptions.
pub struct TopicManager {
    /// Network ID for topic prefixing (testnet/mainnet).
    network_id: String,
    /// Currently subscribed channel IDs.
    subscribed_channels: HashSet<u64>,
    /// Currently subscribed DM addresses.
    subscribed_dms: HashSet<String>,
    /// Kinds of topics for which a reached limit was logged.
    warned_full: HashSet<&'static str>,
}

impl TopicManager {
    pub fn new(network_id: &str) -> Self {
        Self {
            network_id: network_id.to_string(),
            subscribed_channels: HashSet::new(),
            subscribed_dms: HashSet::new(),
            warned_full: HashSet::new(),
        }
    }

    /// Whether there is room for one more topic of a kind; logs once per kind
    /// if not. Peers would ignore the whole list of a node above the limits, so
    /// leaving one topic out is the lesser loss.
    fn has_room(&mut self, kind: &'static str, used: usize, max: usize) -> bool {
        if used >= max && self.warned_full.insert(kind) {
            warn!(kind, max, "Topic limit reached; further topics of this kind get no live messages");
        }
        used < max
    }

    /// Return the network ID this manager uses for topic prefixes.
    pub fn network_id(&self) -> &str {
        &self.network_id
    }

    /// Subscribe to default topics that every node should be on.
    ///
    /// - /ogmara/{network}/v1/network — node announcements, coordination
    /// - /ogmara/{network}/v1/profile — profile updates (all nodes sync structure)
    /// - /ogmara/{network}/v1/news/global — global news feed
    pub fn subscribe_defaults(&mut self, swarm: &mut Swarm<OgmaraBehaviour>) {
        let net = topic_network(&self.network_id);
        let prof = topic_profile(&self.network_id);
        let news = topic_news_global(&self.network_id);
        self.subscribe_topic(swarm, &net);
        self.subscribe_topic(swarm, &prof);
        self.subscribe_topic(swarm, &news);
    }

    /// Subscribe to the presence-gossip topic (spec 13 §10, l2-node
    /// 0.48.0+). Called separately from `subscribe_defaults` because
    /// participation is opt-in: only nodes with `[network.presence]
    /// enabled = true` join the topic. Nodes that don't subscribe see
    /// no presence traffic, period.
    pub fn subscribe_presence(&mut self, swarm: &mut Swarm<OgmaraBehaviour>) {
        let topic = topic_presence(&self.network_id);
        self.subscribe_topic(swarm, &topic);
    }

    /// Subscribe to a channel's GossipSub topic. `false` if the limit is
    /// reached. Public and private channels have separate limits, so that
    /// neither kind can crowd out the other.
    pub fn subscribe_channel(
        &mut self,
        swarm: &mut Swarm<OgmaraBehaviour>,
        channel_id: u64,
    ) -> bool {
        if self.subscribed_channels.contains(&channel_id) {
            return true;
        }
        let public = is_public_channel_id(channel_id);
        let (kind, max) = match public {
            true => ("public channel", MAX_PUBLIC_CHANNEL_TOPICS),
            false => ("private channel", MAX_PRIVATE_CHANNEL_TOPICS),
        };
        let used = self.subscribed_channels.iter().filter(|c| is_public_channel_id(**c) == public).count();
        if !self.has_room(kind, used, max) {
            return false;
        }
        self.subscribed_channels.insert(channel_id);
        let topic = channel_topic(&self.network_id, channel_id);
        self.subscribe_topic(swarm, &topic);
        true
    }

    /// Subscribe to a user's DM topic.
    pub fn subscribe_dm(
        &mut self,
        swarm: &mut Swarm<OgmaraBehaviour>,
        address: &str,
    ) {
        if self.subscribed_dms.contains(address)
            || !self.has_room("direct message", self.subscribed_dms.len(), MAX_LOCAL_DM_TOPICS)
        {
            return;
        }
        if self.subscribed_dms.insert(address.to_string()) {
            let topic = dm_topic(&self.network_id, address);
            self.subscribe_topic(swarm, &topic);
        }
    }

    /// Unsubscribe from a user's DM topic (LRU eviction of a local DM user,
    /// l2-node 0.69.0+). No-op if not currently subscribed. Returns `true` iff
    /// a subscription was actually removed.
    pub fn unsubscribe_dm(
        &mut self,
        swarm: &mut Swarm<OgmaraBehaviour>,
        address: &str,
    ) -> bool {
        if self.subscribed_dms.remove(address) {
            let topic = IdentTopic::new(dm_topic(&self.network_id, address));
            match swarm.behaviour_mut().gossipsub.unsubscribe(&topic) {
                true => debug!(topic = %topic, "Unsubscribed from DM topic"),
                false => debug!(topic = %topic, "Was not subscribed to DM topic"),
            }
            true
        } else {
            false
        }
    }

    /// Unsubscribe from a channel's GossipSub topic (private-channel
    /// lifecycle, l2-node 0.149.0 — the last local member is gone). Mirrors
    /// `unsubscribe_dm`. No-op if not currently subscribed. Returns `true`
    /// iff a subscription was actually removed. Callers decide WHETHER a
    /// channel may be dropped (`NetworkService::reconcile_channel_lifecycle`
    /// never drops a public or pinned channel).
    pub fn unsubscribe_channel(
        &mut self,
        swarm: &mut Swarm<OgmaraBehaviour>,
        channel_id: u64,
    ) -> bool {
        if self.subscribed_channels.remove(&channel_id) {
            let topic = IdentTopic::new(channel_topic(&self.network_id, channel_id));
            match swarm.behaviour_mut().gossipsub.unsubscribe(&topic) {
                true => debug!(topic = %topic, "Unsubscribed from channel topic"),
                false => debug!(topic = %topic, "Was not subscribed to channel topic"),
            }
            true
        } else {
            false
        }
    }

    /// `true` if this node is currently subscribed to `channel_id`'s topic.
    pub fn is_channel_subscribed(&self, channel_id: u64) -> bool {
        self.subscribed_channels.contains(&channel_id)
    }

    /// Get the set of subscribed channel IDs — public AND private.
    /// Test-only: production code goes through `subscribed_public_channels()`
    /// so nothing that crosses a trust boundary sees private channel IDs.
    #[cfg(test)]
    pub fn subscribed_channels(&self) -> &HashSet<u64> {
        &self.subscribed_channels
    }

    /// Security-audit hardening (2026-10-06, round 4): the same
    /// `.filter(is_public_channel_id)` composition was independently
    /// needed at two call sites (`publish_node_announcement`,
    /// `sync_channels_with_peer`) after two separate private-channel-id
    /// leaks were found and fixed there — a caller forgetting to apply
    /// it is exactly how the next one would happen. Centralizing the
    /// filter here makes "leaks the full list" impossible to do by
    /// accident: the raw `subscribed_channels()` accessor is test-only.
    pub fn subscribed_public_channels(&self) -> Vec<u64> {
        self.subscribed_channels
            .iter()
            .copied()
            .filter(|id| crate::messages::types::is_public_channel_id(*id))
            .collect()
    }

    fn subscribe_topic(&self, swarm: &mut Swarm<OgmaraBehaviour>, topic_str: &str) {
        let topic = IdentTopic::new(topic_str);
        match swarm.behaviour_mut().gossipsub.subscribe(&topic) {
            Ok(true) => debug!(topic = %topic_str, "Subscribed to topic"),
            Ok(false) => debug!(topic = %topic_str, "Already subscribed"),
            Err(e) => warn!(topic = %topic_str, error = %e, "Failed to subscribe"),
        }
    }

}

#[cfg(test)]
mod subscribed_public_channels_tests {
    use super::*;

    /// No swarm needed: `subscribed_channels` is a plain `HashSet<u64>`
    /// and this test module is inside the same file, so it can populate
    /// it directly instead of going through `subscribe_channel` (which
    /// requires a live `Swarm`).
    fn manager_with(ids: &[u64]) -> TopicManager {
        let mut m = TopicManager::new("testnet");
        m.subscribed_channels = ids.iter().copied().collect();
        m
    }

    #[test]
    fn filters_out_private_ids_keeps_public_ones() {
        let floor = crate::messages::types::PRIVATE_CHANNEL_ID_FLOOR;
        let public_id = 42u64;
        let private_id = floor + 1;
        let m = manager_with(&[public_id, private_id]);
        assert_eq!(m.subscribed_public_channels(), vec![public_id]);
    }

    #[test]
    fn empty_subscriptions_yields_empty() {
        let m = manager_with(&[]);
        assert!(m.subscribed_public_channels().is_empty());
    }

    #[test]
    fn all_private_yields_empty() {
        let floor = crate::messages::types::PRIVATE_CHANNEL_ID_FLOOR;
        let m = manager_with(&[floor + 1, floor + 2]);
        assert!(m.subscribed_public_channels().is_empty());
    }

    #[test]
    fn raw_accessor_still_returns_everything() {
        let floor = crate::messages::types::PRIVATE_CHANNEL_ID_FLOOR;
        let m = manager_with(&[1u64, floor + 1]);
        assert_eq!(m.subscribed_channels().len(), 2);
    }
}
