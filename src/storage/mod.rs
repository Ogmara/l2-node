//! Storage engine backed by RocksDB.
//!
//! Uses column families (spec 3.5) for efficient namespaced key-value storage.

pub mod anchored_state;
pub mod channel_lifecycle;
pub mod channel_list;
pub mod channel_purge;
pub mod device_members;
pub mod dm_inbox;
pub mod identity;
pub mod key_commits;
pub mod link_evidence;
pub mod rocks;
pub mod schema;
pub mod snapshot;
pub mod state_checkpoints;
