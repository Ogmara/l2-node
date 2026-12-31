//! How many gossip topics a node may follow, and what it accepts from peers
//! (l2-node 0.168.1).
//!
//! A node follows one topic per channel and one per local wallet, and announces
//! all of them in ONE message when a peer connects. The library's defaults allow
//! 100 topics per peer and 16 KiB per list. Above the first a peer ignores the
//! list, above the second it closes the stream: no more gossip between the two.
//!
//! The receiving side decides, so every node must accept at least what any node
//! announces. The library cannot split the list; its size is bounded here.

use libp2p::gossipsub::{
    IdentityTransform, MaxCountSubscriptionFilter, TopicHash, TopicSubscriptionFilter,
};

// The longest list these limits allow takes 243,852 of the 262,144 bytes of
// `MAX_FRAME_BYTES`, and the library counts up to 8 KiB of the next frame as
// well. Recalculate before raising any of them.

/// Channel topics this node follows at most, per kind.
pub const MAX_PUBLIC_CHANNEL_TOPICS: usize = 700;
pub const MAX_PRIVATE_CHANNEL_TOPICS: usize = 400;
pub use crate::config::MAX_LOCAL_DM_TOPICS;
/// Topics accepted per peer: what any node follows, and some room to spare.
pub const MAX_TOPICS_PER_PEER: usize = 4_000;
/// Longest accepted topic. Ours stay below 100 characters; without a bound,
/// a peer could make us remember a large string per topic.
pub const MAX_TOPIC_LEN: usize = 128;
/// Largest gossip frame, topic list included. Raising it needs an update of all
/// nodes first, and multiplies the memory a hostile peer can use.
pub const MAX_FRAME_BYTES: usize = 256 * 1024;

/// GossipSub with this module's topic limits.
pub type Gossipsub = libp2p::gossipsub::Behaviour<IdentityTransform, MaxCountSubscriptionFilter<OgmaraTopics>>;

/// Lets only topics of this network pass, up to [`MAX_TOPIC_LEN`].
pub struct OgmaraTopics {
    prefix: String,
}

impl TopicSubscriptionFilter for OgmaraTopics {
    fn can_subscribe(&mut self, topic: &TopicHash) -> bool {
        topic.as_str().len() <= MAX_TOPIC_LEN
            && topic.as_str().starts_with(&self.prefix)
    }
}

/// The filter for a node on `network_id`.
pub fn topic_filter(network_id: &str) -> MaxCountSubscriptionFilter<OgmaraTopics> {
    MaxCountSubscriptionFilter {
        filter: OgmaraTopics { prefix: format!("/ogmara/{network_id}/") },
        max_subscribed_topics: MAX_TOPICS_PER_PEER,
        max_subscriptions_per_request: MAX_TOPICS_PER_PEER,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::network::behaviour::{build_swarm, OgmaraBehaviour};
    use crate::network::gossip::TopicManager;
    use libp2p::futures::StreamExt;
    use libp2p::gossipsub::IdentTopic;
    use libp2p::swarm::SwarmEvent;
    use libp2p::{Multiaddr, PeerId, Swarm};
    use std::time::Duration;

    type Node = Swarm<OgmaraBehaviour>;

    fn node() -> Node {
        let mut c: Config = toml::from_str(&Config::default_toml()).unwrap();
        c.network.network_id = Some("testnet".into());
        c.network.enable_mdns = false;
        build_swarm(&c, libp2p::identity::Keypair::generate_ed25519()).unwrap()
    }

    fn known_topics(of: &Node, peer: PeerId) -> usize {
        of.behaviour().gossipsub.all_peers().find(|(p, _)| **p == peer).map_or(0, |(_, t)| t.len())
    }

    /// Run both nodes until `done`, or for 20 s.
    async fn until(a: &mut Node, b: &mut Node, done: impl Fn(&Node, &Node) -> bool) -> bool {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while !done(a, b) {
            tokio::select! {
                _ = a.select_next_some() => {}
                _ = b.select_next_some() => {}
                _ = tokio::time::sleep_until(deadline) => return false,
            }
        }
        true
    }

    /// A 62-character address, as real ones are.
    fn address(i: usize) -> String {
        format!("klv1{i:058}")
    }

    #[tokio::test]
    async fn a_peer_learns_the_longest_list_on_connect_and_after_a_reconnect() {
        let (mut a, mut b) = (node(), node());
        let (a_id, b_id) = (*a.local_peer_id(), *b.local_peer_id());
        let net = "testnet";
        let mut topics = TopicManager::new(net);
        topics.subscribe_defaults(&mut b);
        topics.subscribe_presence(&mut b);
        // More than allowed: the surplus stays out, the rest must arrive.
        for i in 0..MAX_PUBLIC_CHANNEL_TOPICS as u64 + 5 {
            assert_eq!(topics.subscribe_channel(&mut b, u64::from(u32::MAX) - i), i < MAX_PUBLIC_CHANNEL_TOPICS as u64);
        }
        for i in 0..MAX_PRIVATE_CHANNEL_TOPICS as u64 + 5 {
            assert_eq!(topics.subscribe_channel(&mut b, u64::MAX - i), i < MAX_PRIVATE_CHANNEL_TOPICS as u64);
        }
        for i in 0..MAX_LOCAL_DM_TOPICS + 5 {
            topics.subscribe_dm(&mut b, &address(i));
        }
        let all = 4 + MAX_PUBLIC_CHANNEL_TOPICS + MAX_PRIVATE_CHANNEL_TOPICS + MAX_LOCAL_DM_TOPICS;
        assert_eq!(b.behaviour().gossipsub.topics().count(), all);

        a.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap()).unwrap();
        let addr: Multiaddr = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = a.select_next_some().await {
                break address;
            }
        };
        for round in ["first connection", "reconnect"] {
            b.dial(addr.clone()).unwrap();
            assert!(
                until(&mut a, &mut b, |a, _| known_topics(a, b_id) == all).await,
                "{round}: peer knows {} of {all}",
                known_topics(&a, b_id)
            );
            // Changes are still announced one by one afterwards.
            topics.unsubscribe_dm(&mut b, &address(0));
            assert!(until(&mut a, &mut b, |a, _| known_topics(a, b_id) == all - 1).await, "{round}: unsubscribe");
            topics.subscribe_dm(&mut b, &address(0));
            assert!(until(&mut a, &mut b, |a, _| known_topics(a, b_id) == all).await, "{round}: subscribe");
            b.disconnect_peer_id(a_id).unwrap();
            assert!(until(&mut a, &mut b, |a, b| !a.is_connected(&b_id) && !b.is_connected(&a_id)).await);
        }
    }

    #[test]
    fn only_short_topics_of_the_own_network_pass() {
        let mut f = topic_filter("testnet");
        let mut ok = |t: &str| f.can_subscribe(&IdentTopic::new(t).hash());
        assert!(ok(&crate::network::gossip::dm_topic("testnet", &address(1))));
        assert!(ok(&crate::network::gossip::channel_topic("testnet", u64::MAX)));
        assert!(ok(&crate::network::gossip::topic_presence("testnet")));
        assert!(!ok(&crate::network::gossip::channel_topic("mainnet", 1)));
        assert!(!ok("something else"));
        assert!(!ok(&format!("/ogmara/testnet/v1/dm/{}", "x".repeat(MAX_TOPIC_LEN))));
    }
}
