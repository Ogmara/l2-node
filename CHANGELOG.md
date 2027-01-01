# Changelog

All notable changes to the Ogmara L2 node will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.169.0] - 2027-01-01

### Fixed

- **Your own channels no longer disappear from the channel list when a node knows many channels.** The node read the first
  50 or so channels and only then removed the private ones you may not see. Private channels come last in that order, and
  private channels of other users counted too. The first page now always holds every channel you are a member of (up to
  2,000), on top of the public ones. Apps that are already installed benefit without an update.
- **Unread counts cover all your channels** (up to 1,000) instead of the first 100 that the node stores. With more
  than 200 channels the single counts stop below 99.
- `page` works in `GET /api/v1/channels`; it was ignored.
- `GET /api/v1/channels/by-slug/{slug}` returns only the public channel that the contract has registered under that name.
  It could return a private channel of yours with the same name, or one that the chain had not confirmed.
- The data export lists all your channel memberships, also on nodes with more than 10,000 channels.

### Added

- `GET /api/v1/channels`: `after` and `next_after` to page through any number of public channels, and `q` to search slugs
  and display names.
- An index of channels by member, checked at every start (about 3 seconds for 500,000 memberships).

## [0.168.1] - 2026-12-31

### Fixed

- **A node with more than 100 channels and local wallets lost messages from other nodes.** A node follows one gossip
  topic per channel and one per local wallet, and since 0.130.1 a network library default made peers accept only 100
  topics per node. Beyond that, new wallets got no direct messages sent through other nodes. After a reconnect peers
  ignored the node's whole list, so it got no live messages at all, and with a longer list (about 180 wallets, or 300
  to 400 channels) they closed the connection for live messages. A node now accepts up to 4,000 topics per peer.
- The network statistics that a node collects every 30 seconds take far less time when it or its peers follow many
  topics. They could have held up all network work.

**Every node needs this update**, because the receiving side sets the limit: a node with more than 100 topics stays cut
off from peers that still run an older version.

### Changed

- A node follows at most 700 public channels, 400 private channels and 2,000 local wallets, so that its list always
  fits. Pinned channels come first. A channel beyond that gets no live messages, only the regular catch-up. If there
  are more wallets, the ones that were away longest give way until they come back, as before.
- `[dm] max_local_subscriptions` is 2,000 by default and at most (before: 5,000 and no upper limit). A higher value or
  `0` in an existing configuration is read as 2,000, with a note at the start.

### Security

- Topics of other networks and topics longer than 128 characters are no longer remembered for a peer.

Known limits: a channel that found no free topic gets one only after a restart or when someone subscribes to it again,
even if another channel has left. Because lists may be longer now, hostile peers can make a node use more memory than
before: about 1 GB in a test with 25 attacking connections while the node was busy.

## [0.168.0] - 2026-12-31

### Security

- **A flood of new identities can no longer block a wallet's direct messages.** An inbox holds 2,000 messages per
  wallet, and free identities could fill it, so that nobody else could write to that wallet until the messages aged
  out (30 days by default). Now strangers share only 500 of those slots. A sender is a stranger until the recipient
  has written to them or invited them to a private channel; registered senders are never strangers. An answer takes
  the whole conversation out of the strangers' share. New setting: `[dm] max_stranger_messages_per_recipient`
  (default 500, `0` = off).
- **A direct message that arrives on another wallet's topic is ignored.** Anyone could make nodes store and pass on
  messages to invented recipients that way.
- **Replaying a direct message that the node refuses no longer uses up its sender's rate limit.**

What this does not do: a flood can still keep *new* strangers from reaching its target until the messages age out, and
one registered wallet or one contact can still fill an inbox alone. An inbox that was full before the update empties as
before. An invitation from before the update counts only if the invited wallet joins after it. A refused message gets the existing
code `dm_recipient_cap_exceeded`, so apps need no update.

### Changed

- When a node fetches a wallet's messages from another node and there are more keys than fit, it now gets one of the
  wallet's own keys from each of the newest conversations (up to 2,001 messages back and 1,000 keys), so that it
  knows the wallet's contacts. The node that answers must be on 0.168.0 for this.
- An invitation to an address longer than 70 characters is refused.

### Fixed

- The count of a recipient's stored messages could drift: the client API, the network and the cleanup changed it under
  different locks or none, and a message arriving on two paths at once was counted twice. It now has one lock and is
  rebuilt from the stored messages at every start.
- When a wallet's messages are fetched from other nodes, messages without a slot no longer end the transfer early.

An older node can still open the database.

## [0.167.0] - 2026-12-30

### Changed

- **A client's message whose payload has no field names is refused** with 400 and `payload_not_a_map: …`. The node
  accepted such messages without a word, and the apps then showed them empty. This happened with version 0.20.0 and
  older of the Rust SDK; update it, or encode payloads with `rmp_serde::to_vec_named`. Nodes still accept such messages
  from each other, so older messages stay available.

### Added

- The answer to a new key for direct messages contains `key_status`: `stored`, or `already_present` if the device already
  has another one for that number. A sender can now tell that a device which replaced its keys needs a new one. The Rust
  SDK 0.23.0 already waits for this answer; without it, such a device could not read direct messages from the SDK.

### Fixed

- **Direct messages the other side could not decrypt** after the connection broke while an app was sending a new key. If
  only the recipient had the key by then, the app chose the same key number again for a different key. The node keeps the
  first one, so the recipient could read nothing sent with the second. `GET /api/v1/keys/{scope}/max-epoch` now counts
  every key the caller has sent in the conversation, not only those to the caller's own devices. The apps ask it already
  and need no update. A conversation that is already affected recovers when the sender's key changes the next time.

## [0.166.1] - 2026-12-29

### Fixed

- Refused uploads reach the client with their reason, such as "file too large", also behind a web server like Apache.
  It answered "502 Bad Gateway", because the node closed the connection while the file was still being sent. The node now
  reads the rest and throws it away: at most 128 MiB and 60 seconds per upload, 32 uploads at a time. Beyond that, and
  when the general request limit is reached, the web server's own error can still appear.

## [0.166.0] - 2026-12-29

### Fixed

- **`ipfs.max_upload_size_mb` decides how large uploaded files may be.** A fixed limit of 10 MiB for all requests applied
  as well, so larger values had no effect. All other requests keep the 10 MiB.
- Files over the limit are answered with 413 and the limit. It was 400 or 500 before.

### Added

- **`GET /api/v1/health` has `max_upload_bytes`**, the largest file the node takes, so apps can tell the user before the
  upload.

### Security

- Uploads are held in memory until IPFS has them, so they now have common limits:
  - Running uploads use at most 256 MiB, or two files of the largest size if that is more. Beyond that, the
    answer is 503.
  - One network (/24 or /64) has at most `media_per_ip_permits` uploads at a time (default 4), fewer if the limit is above
    50 MB, so that others can upload too. Beyond that, the answer is 429.
  - An upload that sends nothing for 30 seconds or takes more than 15 minutes is ended with 408.
  - A request with more than 2 MiB or very many small pieces outside the file, or with an overlong boundary, is
    refused. The form reader searched the data again for every piece, so a client could keep a CPU core busy with little traffic.
- **Large downloads no longer fill the memory.** Files over `media_cache_item_mb` were held in memory for each request until
  the client had taken them, so slow clients could use it up. Now they are passed on from IPFS as they arrive. One
  network has at most 4 × `media_per_ip_permits` of these downloads at a time (default 16), then the answer is 429. A
  download without progress ends after 2 minutes; players ask for the rest when they need it.

### Changed

- `max_upload_size_mb` is at most 1024. Larger values are lowered at the start, with a message. With 0 the node
  handles no media, and `/health` reports `media_uploads: false`.
- The build has no warnings any more.

### Notes for operators

- **The default of 50 MB now takes effect.** Set a lower value if you want to keep smaller files. A web server in front of
  the node has to allow the size too: nginx refuses more than 1 MB unless `client_max_body_size` is set, Apache 2.4
  allows 1 GB.
- Nodes with a lower limit can't fetch larger files from other nodes, so their users don't see these.

## [0.165.0] - 2026-12-29

### Security

- **One registered address can no longer stop the other nodes from reading the registry or finding peers.** Anybody who pays the
  registration fee could do this in three ways:
  - Contracts can register too, and about half of all possible contract addresses are no valid keys. A single such entry
    made the whole list unreadable, and with it the peer search of every node.
  - Every newly published peer ID got a further row in the list of known peers, though nobody checks that such a peer
    exists. By changing it again and again, one operator could fill that list within days, and restarted nodes found
    nobody. Now each operator has one row. If two operators name the same peer, the one listed first in the registry counts.
  - One published address that is not text kept all nodes from renewing the list of nodes trusted for Hot Topics.

### Added

- **A node with a separate anchoring wallet proves that both belong together.** The registry lists the wallet and not
  the node, so clients could not check the node's ID against it. `GET /api/v1/network/identity` now has `anchor_wallet`
  with a statement signed by both keys (spec 12 §4.5). It is `null` for nodes that anchor with their identity key. The
  wallet signs once at the start. Operators don't have to do anything.

### Fixed

- **`verified_on_chain` is only true for peers the contract names.** `GET /api/v1/network/presence` also reported it for
  every peer the node had been connected to or had in `bootstrap_nodes`, registered or not.
- The flag no longer depends on whether somebody asked for `bootstrap-candidates` before. A presence request renews
  an outdated answer in the background, and a failed read of the registry keeps the last good one for up to an hour.
- **An error of the Klever RPC is no longer taken for an answer of the contract.** An error such as "too many requests"
  counted as "no", "none" or 0 in every read of the contract. Now it is a failed read, and the node keeps what it knew
  and tries again. Among other things, during such an error:
  - the registry seemed to be empty, which stopped the peer search;
  - a genuine public channel could be marked as unknown to the contract;
  - an anchor that was still being contested could be judged too early;
  - the automatic execution of governance proposals could skip some of them for good.
- **The dashboard says when it doesn't know.** If Klever does not answer, it shows "Registration status unknown" and
  "Status unknown" for voting. Before, it said "Not registered" and offered a paid registration.
- **With a separate anchoring wallet, the dashboard shows that wallet.** Registration, published addresses, pause and
  balance (also for the low-balance alert) were those of the node's identity address. So such a node seemed to be not
  registered, and the dashboard offered to register the wrong wallet.
- **Large registries can be read.** The node asked for the addresses one after another and gave up after 30 seconds, which
  is about 100 nodes. It now reads 8 at a time, and if the time is still too short, it keeps what it got and reads the
  others the next time. Nodes that no longer anchor don't take the place of active ones any more.
- **A node with fewer than two peers keeps trying the ones it knows**, up to 64 at a time in random order, every two
  minutes. Before, it tried the same 64 once at the start.
- Channels created by a contract whose address is not a valid key are now part of the anchored state. Before, they kept a new
  node from anchoring at all. If there is such a channel, nodes with 0.164.0 and 0.165.0 compute different state roots, so
  **update your nodes at about the same time.**
- After a failed read of the registry the media fallback waits a minute before it asks again.
- `bootstrap-candidates` says so (`source_note`) and tries again after a minute when no addresses could be read at all.
- A node's own presence record can be `verified_on_chain`, and a node with a separate anchoring wallet no longer lists
  itself in `bootstrap-candidates`.

## [0.164.0] - 2026-12-29

### Security

- **A node keeps one envelope per device link.** The signatures of a `DeviceDelegation` cover the wallet, the device
  and the time, but not the bytes of the envelope. So anybody who had a genuine one could make any number of others from
  it, and nodes stored and served them all. That used up the wallet's rate limit, and enough of them kept a new node from
  reaching a later revocation of the device.
  - Further envelopes of a link the node already has are now treated as duplicates: not stored, not passed on, and
    without cost for the wallet.
  - A wallet can have at most 64 device links with the same timestamp. More are refused.
  - The first start removes the existing ones from the identity sync. It needs no action.

## [0.163.0] - 2026-12-29

### Security

- **Messages have a size limit.** Only chat messages and profiles had one, and only for their payload. The checks of the
  single fields left some of them out, such as attachment names, and ignored fields the node does not know. So one news
  post, repost or reaction of 10 MB or more was accepted and stored. The signature does not cover all of an envelope, so
  anybody could also pad somebody else's message. A stored news message of several MB kept other nodes from syncing the
  news before it.
  - The payload of a news post or its edit may have 96 KiB, that of most other types 64 KiB. Key vaults, synced settings
    and key distributions have higher limits, device links a lower one of 4 KiB. The envelope around it may add as much
    again plus 4 KiB. All limits are in protocol spec §3.1.1.
  - The node refuses larger messages from clients with `400` and `message_too_large`. Nodes that pass them on are not
    penalised. Larger messages that are already stored stay readable.
  - Syncs remove such padding when they send or receive a stored message, so no kick or revocation gets lost. Posts,
    messages, edits, deletes and reactions that are too large even without it are left out, and no longer keep other
    nodes from syncing the messages around them.
- **An answer of the identity sync has a size limit** of 8 MiB, like those of the other syncs. Larger ones failed.
- **The node refuses `HotTopicsDigest` envelopes.** It stored them without any rate limit. The real digests are not
  envelopes and work as before.
- The WebSocket accepts messages up to 10 MiB, like the HTTP API. It was 64 MiB.

## [0.162.1] - 2026-12-27

### Security

- **A ban or mute of a linked device did not stop the messages of some wallets** (0.162.0 only). It affected
  the wallets named below. They also could not join a channel in which any device address was banned.

### Fixed

- **One device entry in another format broke the whole device list of a wallet.** `GET /api/v1/devices` then
  answered 500, the limit of 10 devices was not checked, and a `DeviceDelegation` for that wallet was not applied.
  Affected are wallets that linked a device by transaction, on nodes that started from a snapshot or an older
  version, and wallets with device links from before 0.15.0. The node now reads these entries, and a damaged one no longer hides the
  others. A link this node missed because of it has to be made again.

## [0.162.0] - 2026-12-27

### Fixed

- **Nobody could act against a member who never linked their device.** Such a member writes under a device address
  (`ogd1…`), and the node refused every kick, ban and mute that named one. Moderators can now use them all.
  Nodes before 0.162.0 still refuse these messages, so update every node.
- **A ban or mute of a device also counts for the wallet it is linked to**, whether the link came before or after.
  A ban takes the wallet out of the channel. An unban or unmute of the wallet or of the device ends it.
- **A ban or mute that reached a node after its own unban stayed in force there**, so nodes disagreed. The later message now counts.

## [0.161.0] - 2026-12-26

### Security

- **A wallet could register a device key that belongs to somebody else.** As long as that device was
  not linked yet, its messages then counted as the wallet's, and its owner could no longer link it.
  `POST /api/v1/devices/register` now requires the device's own signature: either the device sends
  the request itself, or the claim carries a valid `device_signature`. A request of the wallet without it gets a 401.
  The Ogmara apps and sdk-js always send it.
  Still open: the contract's `delegateDevice` takes no signature of the device, so a registered wallet
  can link a foreign device key that is not linked yet by a paid transaction.

### Fixed

- **`GET /api/v1/channels/{id}/members` ignored `page`.** Every page was the first one, so apps did
  not pass the channel key to members beyond the first 200 and read the same page up to 50 times. `total`
  is now the number of members of the channel instead of the length of the page. Both cover at most
  10,000 members.

## [0.160.0] - 2026-12-26

### Fixed

- **Someone who joined a channel before linking the device to the wallet never became a member.**
  The join was stored under the device address and stayed there after the link, so nobody passed
  the channel key to the wallet, and clients showed a member whose device "needs an app update".
  The node now moves such memberships in public and broadcast channels to the wallet: shortly after
  a link, at the start and once an hour, which also repairs the existing ones. A wallet that is
  already a member, or that left, was kicked or was banned since, only loses the leftover entry.

## [0.159.0] - 2026-12-26

### Changed

- **`api.rate_limit_per_ip` defaults to 300 requests per minute (was 100).** Devices in one
  home share an IP, and one app start alone needs dozens of requests. A value set in
  `ogmara.toml` is kept: nodes set up from the example file have `100` there and need
  the change by hand.
- **`GET /api/v1/health` has its own per-IP allowance** (600 per minute, burst 200) and no
  longer counts against the general one. Clients choose their node by it: when the general
  allowance was used up, the node also refused its health check, looked dead, and clients
  moved to a slower node.

## [0.158.3] - 2026-12-26

### Fixed

- **A crash during a second snapshot import could leave the node on incomplete
  chain data.** The mark of an earlier, finished import made the next start take
  the interrupted one for complete. The mark is now removed in the same write
  that starts an import, so the next start restores the state from before it.
  Only possible with `bootstrap_only_if_fresh = false` and
  `allow_apply_over_existing = true`.
- **A node that stopped in the middle of such a restore started empty.** If it
  stopped between the two directory renames, the next start created an empty
  database with a new node identity, and the real data stayed unused in
  `snapshot_rollback_<ts>`. The next start now finishes the restore.

### Security

- **A crafted snapshot could make an import fail after the old data was
  cleared.** The node then ran on incomplete data, and its next start went back
  to the state from before the import, losing what it had received since. All
  chunks are now checked before anything is written. One malicious peer among
  the agreeing peers was enough if the node fetched the snapshot from it, also
  with default settings on a fresh node.

## [0.158.2] - 2026-12-26

### Fixed

- **The channel counter showed 0 after a snapshot import over existing data.**
  Channels the node already had were left out of the count, and users missing
  from the snapshot were too. The dashboard, `/api/v1/network/stats` and the
  node's own user count in `/api/v1/network/nodes` showed too few; the channels
  and users themselves were always there. Both counters now come from the stored
  rows after an import, and are recounted at every start (tables of up to
  200,000 rows), which repairs nodes that show a wrong number today.

## [0.158.1] - 2026-12-24

Upgrade straight to this version; it contains everything in 0.158.0.

### Security

- **A skipped on-chain revoke is no longer forgotten.** An on-chain revoke that is
  older than the device's current link does not end that link, and left no trace
  except the anchored record, which the next on-chain delegation of the device
  overwrites. If that delegation was a limited one, a `DeviceDelegation` from
  before the revoke could keep the device linked. The revoke is now recorded
  right away; revokes skipped by older versions are recorded at startup, as
  long as the anchored record still has them.
- **A device revoked on-chain could be linked again on a node set up from a
  snapshot.** The scanner starts after the snapshot and never saw the revoke, so
  an older `DeviceDelegation` synced from a peer was accepted. The snapshot now
  records these revokes, and every start ends links that are older than one.

### Fixed

- The one-time cleanup of device-authored delegations could be slowed down by
  envelopes that named devices of two wallets in turn: each one read a wallet's
  delegations again. Every wallet is now read once.

## [0.158.0] - 2026-12-24

### Security

- **A linked device can no longer link other devices.** A `DeviceDelegation`
  links a device to its author, and the node accepted one authored by an
  already linked device. Such a device could link itself again or add further
  devices without the wallet, and those kept the wallet's identity after the
  first device was revoked. The author must now be the wallet itself, for local
  submissions, gossip and sync. The official clients always did this.
- **On-chain device delegations with limited permissions or an expiry no
  longer give the device the wallet's full identity.** `delegateDevice` takes
  a permission mask and an expiry, but the node mapped every delegated device
  to the wallet and never looked at either: a "messages only" device could
  create channels and edit the profile, and an expired one kept working
  (confirmed on testnet). The L2 has no scoped device rights, so such a
  delegation now maps nothing — the rule gossiped `DeviceDelegation`s already
  follow. Full, non-expiring delegations are unchanged. The chain record and
  its state proof are still kept.
- **Cleanup at startup.** Each unlinked device is logged.
  - Once: links made by a device-authored `DeviceDelegation` are removed, and
    those messages are no longer served to other nodes.
  - Once more: the 0.142.0 purge of registrations the device signed itself. A
    limited or revoked on-chain delegation, or a revoked `DeviceDelegation`, no
    longer keeps such a row.
  - On every start: links that exist only because of a limited on-chain
    delegation are removed, and delegations known only from the anchored state
    are applied.

  A device stays linked if the wallet registered it (signature on record), has
  another active full on-chain delegation of it, or signed a `DeviceDelegation`
  for it, and has not revoked it since, on-chain or over L2. Before 0.142.0 a
  chain delegation could overwrite the registration record, so a properly
  registered device may be unlinked. This records no new revocation, except an
  on-chain one this node had skipped: an affected device can be linked again
  over L2; on-chain, the limited delegation must be revoked or have expired
  first. Until then its messages are no longer attributed to the wallet on this
  node. Encryption keys the wallet published for the device stay until it
  revokes them.
- A limited delegation also ends an older full mapping of the same device
  whose on-chain revoke this node missed, whether the scanner or the repair
  sweep finds out. The sweep now also links a device whose full re-delegation
  was missed.
- **An open WebSocket ends when its device is revoked or unlinked.** It kept
  receiving the wallet's direct messages until it disconnected.
- A device mapping removed while another request was resolving it could stay in
  the in-memory cache until restart, so a revoked device kept working. The
  cache entry is now re-checked, linking and revoking no longer overlap, and
  the revocation check is part of the same step as the link.
- The device-map rebuild (startup migration and snapshot bootstrap) follows
  the same rules, including revocations made over L2.

Nodes on older versions still accept these links until they upgrade. A node
that goes back to an older version and upgrades again keeps device-authored links
accepted in between: that cleanup runs only once.

## [0.157.1] - 2026-12-18

### Fixed

- **DMs between two users of the same node were never pushed live.**
  `POST /api/v1/dm/{address}` stored and gossiped the DM but never handed it
  to the notification engine, and gossip does not loop back to the
  publisher — so neither participant's WebSocket on the sending node got the
  `dm` event (clients only saw the DM on a poll or after reopening the
  conversation; mobile has no poll). The handler now feeds an accepted DM —
  and a DM edit or delete, which use the same route — to the engine like
  `POST /api/v1/messages`, which pushes it to the sender's and recipient's
  wallets only. The push is spawned before the bounded (≤ 1.5 s) gossip
  publish wait, so it is not delayed by it. DM reactions are still not pushed
  live on any path (their payload names no recipient); clients pick them up
  on the next fetch. The WebSocket `dm` frame had the same gap
  (mention detection and live delivery ran for the `message` frame only) and
  now processes both frames. Test:
  `send_dm_pushes_live_ws_event_to_both_participants`.

## [0.157.0] - 2026-12-16

### Changed

- **Testnet post-quantum activation set: `PQ_KEM_ACTIVATION_MS_TESTNET` =
  1 799 366 400 000 (2027-01-08T00:00:00Z)** (protocol §8.1.6, plan Phase 7;
  the same value as sdk-js 0.75.0 / sdk-rust 0.19.0). From that instant a
  testnet node refuses classic key wraps (`key_wrap_pq_required`) exactly as
  mainnet always has, and `/health` reports `pq_kem_activation_ms` on testnet.
  **Every testnet node must run 0.157.0+ before the activation; clients check
  the value and refuse to wrap keys on a node reporting another one.**

### Added

- **`GET /api/v1/keys/{key_scope}/max-epoch`** (`/health` feature
  `key_max_epoch_v1`; spec 03, protocol §8.2.3): the highest epoch of an
  author's key (default: the caller's own) wrapped to ANY of the caller's
  devices in a scope, including revoked or no longer listed ones. Clients pick a
  fresh DM epoch above it, so a re-key never lands on an epoch one of the user's
  own devices already used — before, a device missing from the directory could
  cause exactly that, and the other side then silently failed to decrypt.
  Authenticated; reads only the caller's own rows and only their keys (no
  wrapped blobs), at most the 4096-row scope cap.

### Fixed

- Router tests on a non-mainnet network keep "unset" unless a test opts in, so
  they do not start failing at the activation instant; a new test pins the
  compiled testnet value.

## [0.156.2] - 2026-12-12

### Fixed

- **Kubo no longer runs as a public DHT server and relay** (deployment
  config, no code change). With Kubo's defaults, an IPFS node on a public IP
  switches itself into DHT server mode and relays traffic for other peers.
  On the mainnet VPS that came to ~630 GB in / ~640 GB out over 10 days
  (~6 Mbit/s each way, 1 269 peers, 1.65 TB written to disk) while the L2
  node was stopped — ~75 % of it DHT traffic for strangers. The L2 node only
  uses Kubo through the local API, so none of that served Ogmara.
  `docker-compose.yml` now mounts `ipfs-init/001-ogmara-tuning.sh` into
  `/container-init.d`; the Kubo image runs it on every start, so existing
  repos are fixed too: `server` profile, `Routing.Type autoclient`, relay
  service off, connection manager 50/200, `Provide.Strategy pinned`. The
  README's bare-metal IPFS steps set the same values and bind the gateway to
  localhost (the node does not use it).

## [0.156.1] - 2026-12-08

### Security

- **serde_json 1.0.149 → 1.0.157** (runtime; RUSTSEC-2026-0650 and
  RUSTSEC-2026-0649, published 2026-12-06). 0650: parsing a
  `serde_json::Value` from untrusted input could overflow the stack through
  the `$serde_json::private::RawValue` token, bypassing the nesting limit —
  the `raw_value` feature is enabled in this build (axum), and the node
  parses `Value`s from data it receives, so a crafted input could crash the
  process (denial of service). 0649: `RawValue` deserialized from a `Map`
  skipped validation. `Cargo.toml` now requires `>= 1.0.157`.

### Added

- `tests/fixtures/pq/vectors.json`: the post-quantum known-answer vectors
  (protocol §8.1.7) shared with sdk-js 0.74.0 and sdk-rust 0.18.0, and a test
  that asserts the node-relevant sections — the binding v2 claim, claim id and
  wallet signature, the Step 4b2 verdicts of `wrap_v2_negative.node`, and the
  algorithm-0 envelope identity (map and array form re-encode byte for byte; a
  trailing element is refused as `unsupported_sig_alg`).

## [0.156.0] - 2026-12-05

Post-quantum hardening, node side (plan Phase 3; protocol §2.4, §2.5.1,
§4.1.7, §8.1, §8.1.6, §8.5.5a). Clients that use the new formats follow in
their own releases; the testnet activation instant (`PQ_KEM_ACTIVATION_MS`)
is still unset, so classic wraps keep working there until it is set.

### Added

- **Hybrid (X-Wing: ML-KEM-768 + X25519) device keys and key wraps.**
  `DeviceEncBinding` (0x36) can carry `kem_alg` / `kem_pub` (claim v2,
  `ogmara-enc-bind-v2:`), `ChannelKeyEnvelope` (0x61) can carry `wrap_alg` /
  `kem_ct`. Size and shape checks per protocol §8.1.6; an unknown algorithm id
  is refused as `unsupported_kem_alg` / `unsupported_wrap_alg` (gossip
  `Ignore`, after the envelope signature verified). `GET /users/{addr}/enc-keys`
  and `GET /keys/{scope}` serve the new fields.
- **Cutover constant** `PQ_KEM_ACTIVATION_MS` (mainnet `0`, testnet unset):
  from it on, classic 0x61 / legacy 0x60 envelopes are refused
  (`key_wrap_pq_required`, gossip `Ignore`, sync neutral), with a per-peer
  signature-check budget (60/min) for the refusal classes. `/health` may show
  `pq_kem_activation_ms`.
- **Key vault v2** (`KeyVaultSyncV2`, 0x3A): random vault root key sealed in
  slots, stored opaque in the new CF `key_vault_v2` with the `key_vault`
  rules (LWW with drift bound, `(env_ts, msg_id)` tie-break, account-deletion
  tombstone), own rate category (10/min), profile-topic gossip, never in
  snapshots or identity-sync. `GET /api/v1/key-vault-v2` (host-bound, own
  wallet); its 404 body carries an advisory `dm_sync_head`.
- **dm-sync revision 2**: the vault v2 in a multi-page head (`DmHeadCursor`,
  whole units deferred, never skipped), hybrid DM wraps served as stored;
  revision-1 requesters are withheld hybrid wraps and 0x3A (scan caps
  4,000 / 128 per author and conversation); `DmSyncResponse.revision` and
  `head_withheld`. The head status is `complete` only when every fan-out peer
  (at least two) delivered a clean revision-2 first page.
- **identity-sync revision 1**: v2 bindings only to requesters that can
  verify them.
- **Envelope signature agility (format only)**: trailing `sig_alg` /
  `signer_pk` fields. Algorithm-0 envelopes encode byte for byte as before.
  Any present agility field is refused as `unsupported_sig_alg` (API 400,
  gossip `Ignore`, sync neutral, never cached by `msg_id`); the envelope
  decoder is written by hand so it never rejects bytes a 0.155 node accepts.
  All account-key signatures go through one dispatch point
  (`verify_author_signature`).
- `/health` features: `pq_kem_v1`, `key_vault_v2`.
- New column families: `device_enc_revoked`, `device_enc_retired_kem`,
  `device_enc_revoked_bound`, `device_enc_claims`, `key_vault_v2`. An older
  binary (0.143+) opens the database with them as unknown CFs and ignores
  them.

### Changed

- **Device encryption-key directory rebuilt** (`messages::enc_keys`):
  order-independent last-write-wins by `(ts, claim_id)` where `claim_id` =
  Keccak-256 of the signed claim string (the envelope `msg_id` is
  malleable); one active key per device, recomputed from stored state; a
  re-encoded copy of a claim is a `Duplicate`; ≤ 128 rows per wallet with
  oldest-superseded eviction. A one-time background rebuild re-verifies
  every stored claim (resumable, lock released in 20 ms slices).
- `ed25519-dalek` 2.2 → 3.0 (curve25519-dalek 5.1); key generation fills 32
  OS-RNG bytes (`crypto::generate_keypair`). Verification semantics unchanged.

### Removed

- Unused dependencies `x25519-dalek`, `aes-gcm`, `hkdf` (still present only
  as libp2p transport dependencies).

### Security

- **Revoked device keys stay revoked**: explicit revokes are absorbing (own CF,
  ≤ 1,024 per wallet; `enc_key_revoked` / `enc_key_revocations_full`), and a
  revoked key's KEM keys are retired.
- **RUSTSEC-2026-0620 cleared for real**: the `curve25519-dalek` 4.1.3 copy
  (shipped code; its AVX-512 backend only builds on nightly, so it was not
  reachable in our stable builds) is gone with the dalek 3.x move;
  `.cargo/audit.toml` ignores nothing. `cargo audit`: 0 vulnerabilities.
- Startup warning when `SSLKEYLOGFILE` is set (libp2p's QUIC/TLS would write
  session secrets to it); see BUILDING.md.

## [0.155.0] - 2026-12-02

### Changed

- **The generated config is now prefilled for mainnet.** `ogmara-node init`,
  the Docker first start (`/etc/ogmara/ogmara.toml`) and `ogmara.example.toml`
  now set `[klever] node_url = "https://node.mainnet.klever.org"`,
  `api_url = "https://api.mainnet.klever.org"` and the official Ogmara mainnet
  contract, so a new operator's node comes up on mainnet without editing
  `[klever]` (network_id auto-detects as `mainnet`, and `start_block = 0`
  resolves to the mainnet default 29,751,480). The testnet values are included
  as commented lines. Only the template changed: the `KleverConfig` struct
  defaults stay empty, so an existing config that omits these keys is not
  silently moved to mainnet.
- The template's commented `network_id` line now reads `"mainnet"` and says
  it must match `[klever]`.

### Security

- **Refuse configs that mix networks.** `validate()` now rejects an explicit
  `network_id` that disagrees with an official `*.klever.org` `node_url` or
  `api_url`, and either official contract on the other network. (A
  self-hosted Klever URL auto-detects as mainnet, so a self-hosted testnet
  node must set `network_id = "testnet"` explicitly.) Without this, switching the
  new mainnet template to testnet by uncommenting only `network_id` would
  have run testnet gossip against the mainnet chain, and re-opened the
  testnet private-join grandfather window for mainnet channels.
- **Bind the data directory to one chain.** The first start with a contract
  configured stores `"{network_id}|{contract}"` in `NODE_STATE`
  (`chain_binding`); a later start with a different pair refuses to run
  instead of resuming the scanner cursor on the other chain. A directory from
  before 0.155.0 (no binding) whose cursor lies below the mainnet start block
  is refused on the mainnet contract. This closes the path where a Docker
  testnet node without a mounted config gets a regenerated (now mainnet)
  config on container recreate and silently mixes the two networks' state.
  The refusal message points at `export-key` / `import-key` before any
  data-directory wipe (the node identity lives in the data directory), and
  the new offline `ogmara-node db rebind` clears the binding when the chain
  did not actually change (e.g. a corrected `network_id` on a self-hosted
  setup).

- **Dependencies (runtime, P2P transport):** `snow` 0.10.0 → 0.10.3
  (RUSTSEC-2026-0626: a failed Noise handshake did not roll back its
  `CipherState` — unauthenticated DoS and possible key leak on the libp2p
  noise handshake), and libp2p's `curve25519-dalek` 5.0.0 → 5.1.0
  (RUSTSEC-2026-0620, AVX-512 scalar-multiplication bug). Lockfile-only,
  semver-compatible; snow 0.10.3 also moves its RustCrypto AEAD stack up a
  minor (chacha20poly1305 0.11, aes-gcm 0.11, blake2 0.11, poly1305 0.9),
  reached only through libp2p-noise. The Noise wire format is unchanged.
- **Known, not reachable:** RUSTSEC-2026-0620 also lists `curve25519-dalek`
  4.1.3, used by our direct `ed25519-dalek` 2.2 / `x25519-dalek` 2.0. The
  affected AVX-512 backend in 4.x compiles only on a nightly toolchain
  (`cfg(all(curve25519_dalek_backend = "simd", nightly))`); every Ogmara
  build is stable (Docker `rust:1.94`). The only fix is the 3.x major of
  both crates (curve25519-dalek 5.1), which touches every signing and
  key-agreement call site — scheduled as its own change, not folded into a
  config release. Recorded as an ignore with its removal condition in
  `.cargo/audit.toml`.

### Changed (docs)

- README, BUILDING.md, docker-compose.yml and the entrypoint message updated
  to match (they still described a testnet default); README's
  `scan_interval_ms` default corrected to 3000.
- BUILDING.md network-switch procedure: `import-key` ran after the node was
  started again, which cannot work (it opens the database the running node
  holds locked). The key is now imported before the start, as the service
  user, from a backup outside the data directory.

## [0.154.0] - 2026-11-22

### Changed

- **A fresh node on the official mainnet contract no longer scans from
  genesis.** With `klever.start_block = 0` and `klever.contract_address`
  set to the mainnet KApp, the node now starts at block 29,751,480 — a few
  blocks before that contract's first user event (`register` at
  29,751,487; the only earlier transactions are the owner's deploy and
  rename, which the node does not index). A genesis scan of ~34.6M blocks
  took a first mainnet node roughly 1.5 days. Keyed on the contract
  address, not `network_id`, since the block is a fact about that
  contract's history. An explicit
  non-zero `start_block` is used unchanged; testnet and other contracts
  still default to genesis. Applied at config load
  (`Config::apply_mainnet_start_block_default`, called from `validate()`).
  `ogmara.example.toml`, the generated default config and spec 03 document
  the automatic value.
- **The scanner no longer seals a boundary the smart contract will refuse.**
  SC 0.12.0 refuses anchors more than 21,600 blocks (24 h) behind the tip
  (spec 12 §2.8a). Sealing was limited to two anchoring intervals, which
  with `interval_hours` = 12-24 reaches 24-48 h; it is now capped at
  `min(2 × interval, 21,600 − 900)` blocks. The default 1 h interval is
  unchanged (1,800 blocks).
- A refusal containing "past the finality window" or "contest for this
  height is closed" (SC 0.12.0, spec 12 §2.8a/§2.9a) is classified as
  "height done" alongside the existing floor / already-submitted refusals.

### Security

- **`url` 2.5.8 → 2.5.9** (RUSTSEC-2026-0592, stack overflow in
  `Url::origin()`), with `form_urlencoded` 1.2.2 → 1.2.3. Runtime
  dependency (reqwest, multiaddr, libp2p, hickory); reachability from
  untrusted input unverified — fixed regardless. `cargo audit`: 0
  vulnerabilities (unmaintained/yanked warnings unchanged).
- **Snapshot bootstrap imports only heights that can no longer be
  contested.** A snapshot is applied irreversibly and never re-validated,
  so the receiver now requires a non-escalated root to be a full SC
  finality window (21,600 blocks) behind the tip, not merely settled, and
  the producer serves its newest canonical daily checkpoint with a
  canonical witness a day above it (the previous day's). Bootstrap starts
  from a ~1–2 day old checkpoint.
- **A root must hold two thirds of the tenured votes at its height**
  (`getTenuredVotesAt`, SC 0.12.0): three tenured colluders who front-run
  a daily boundary while one of three honest nodes is offline face the two
  honest tenured votes as dissent and stay untrusted.
- **Snapshot bootstrap verifies only settled, tenured daily anchors.**
  `sc_views::get_final_canonical_anchor` now refuses a height that is not a
  daily boundary (multiple of 21,600 blocks — the only heights every
  anchoring interval submits; the testnet fleet runs a 4 h grid, so at the
  other hourly boundaries a forged root by three colluders would go
  uncontested and could feed a fresh node forged chain-mirror rows,
  including delegations), a root with fewer than 3 tenured votes
  (`getEligibleAgreementCount`, SC 0.12.0 — roots by fresh nodes or
  planted before the upgrade have none; an older contract fails closed),
  or a height above the Klever node's tip, and returns a non-escalated root only once
  it is at least 2,700 blocks (~3 h, `ANCHOR_SETTLE_BLOCKS`) behind that
  tip (`/node/overview` nonce, not the SC's submission watermark, which a
  pre-0.12.0 contract let anyone push past the tip). Until honest nodes
  contest a front-run root it is the canonical answer, so a young one
  must not be trusted. Disputed heights (SC 0.12.0) have no root and fall
  back to chain scan (spec 03, spec 11 §1.1, spec 12 §2.9a).
- **A root we matched is watched until it is final.** Heights whose root
  matched the canonical one stay on a watch (one `isDivergenceEscalated`
  call each per tick, capped at 200) until they are a full SC finality
  window old. If one is escalated, the node warns, counts it toward the
  divergence alert, drops its canonical mark (so it is no longer served as
  canonical-confirmed) and tracks it until the contest's result is final.
- Heights that never reached quorum and are past the finality window are
  dropped from the watcher with a warning instead of being polled until
  evicted. When a contested height resolves to our own root, its canonical
  mark is restored.
- The watcher's "past the finality window" clock is the Klever node's own
  tip (`/node/overview`), not the SC's submission watermark, which a
  pre-0.12.0 contract let anyone push past the tip.
- A refusal containing "must be an anchor boundary" (SC 0.12.0) is also
  classified as "height done".
- The tenure query lowercases the root, as honest nodes submit it and as
  sdk-js queries it. A malformed or oversized tenured-vote total counts as
  maximal dissent instead of decoding to 0.
- `pause_on_shutdown` docs, the example config and the dashboard Resume
  button explain SC 0.12.0 contest tenure: paused time does not count.
- **Silent denial of trust is reported.** While a matched DAILY height is
  watched (until it is a finality window old), the node checks whether
  verifiers would trust its root (≥ 3 tenured votes and ≥ 2/3 of the
  tenured votes at the height). If not — colluders voting junk roots with
  tenured nodes push the honest share under 2/3 without any contest — it
  warns `ANCHOR UNTRUSTED` and fires a new one-shot `anchor_untrusted`
  alert (Warning, spec 10) once per height; a matched height that gets
  contested fires it too. During a network's first 7 days (no tenure yet)
  this fires daily, accurately. The trust rule lives in one shared
  predicate (`sc_views::tenured_quorum_holds`).
- **A pending daily boundary is anchored first.** After a restart or a
  failed broadcast, the anchorer used to submit only the newest sealed
  height; the SC's per-anchorer floor then made the skipped daily
  boundary unsubmittable — and on a small fleet one missing tenured vote
  leaves that day without a trusted root. It now submits the lowest
  pending daily boundary before the newest height.
- **A missed daily boundary is still sealed and voted.** A daily boundary
  is sealed for as long as the SC accepts it (~23 h), not only within two
  intervals of the tip, so a node that restarts hours late still casts its
  daily vote — one missed vote on a 3-node fleet left the day without a
  trusted root, or let first-arriving colluders keep theirs.
- **Contested daily checkpoints survive their contest.** The three newest
  daily checkpoints are kept regardless of their canonical mark, so a
  daily height that was front-run or contested can be re-marked and served
  when the honest root wins (contests close up to ~48 h after the
  boundary).
- **The previous day's checkpoint is kept until the new one settles.**
  Pruning exempts the two newest canonical daily checkpoints (a new daily
  one settles ~3 h after it is sealed; at a 1 h interval the previous one
  used to be pruned first, leaving nothing verifiable to serve for those
  hours), and the producer / proof fallback prefers a canonical daily
  checkpoint over an hourly one.
- **The state-proof API defaults to a settled daily checkpoint**: the
  newest canonical-confirmed checkpoint `h` at a daily boundary for which
  another canonical-confirmed checkpoint `h' >= h + 2,700` exists (that
  proves the chain tip has passed `h + 2,700`, at any anchoring interval),
  else the newest canonical daily one, else the newest canonical one.
  Snapshot producers prefer the FINAL daily checkpoint (witness a full
  window above, see above), then the same chain. `MAX_STATE_CHECKPOINTS`
  4 → 6 as slack; retention is listed in spec 03.
- **Disputed heights are reported.** The divergence watcher checks
  `isAnchorDisputed` for a height with no canonical root; a disputed one
  (contest closed with tied vote counts) raises an `ANCHOR DISPUTED`
  warning, counts toward the consecutive-divergence alert and is dropped
  instead of being polled until evicted. The check runs only once the
  chain tip is a full finality window past the height (a
  contest cannot have closed earlier), bounding the extra RPCs. Heights
  already tracked as divergent get the same treatment, and a divergent
  height that is past the finality window without ever being contested is
  no longer tracked. On an older contract the view errors and the height
  keeps waiting, as before.
- Docs, logs, alert text and the dashboard's network-divergence card no
  longer describe escalated-quorum resolution (removed in SC 0.12.0); the
  escalated threshold is labelled informational.

## [0.153.0] - 2026-11-20

Fresh-node backfill gaps, part 3 (plan
`docs/planning/fresh-node-backfill-gaps-plan.md`, item G4, owner decision
D2): dm-sync revision 1 backfills the authorizing wallet's key vault,
settings, DM-scope key envelopes and DM reactions. All changes are runtime
code; no dependency changed. The wire change is one additive
`#[serde(default)]` request field (compatible with 0.152 peers both ways);
one new node-local column family.

### Added

- **dm-sync revision 1 (G4, D2).** `DmSyncRequest` gains `revision: u8`
  (`DM_SYNC_REVISION = 1`, sent by every 0.153 requester; not part of the
  signed auth string). For a revision-1 requester the responder adds, for
  the WALLET-AUTHORIZED session only (never identity-sync, which is
  unauthenticated — protocol §8.4.3 stays true):
  - on the session's FIRST page (no cursor), ahead of the DMs: the
    `KeyVaultSync` (0x38) and `SettingsSync` (0x33) envelopes that produced
    the wallet's CURRENT `key_vault` / `settings_sync` rows — each preceded
    by the signing device's wallet-signed `DeviceDelegation` (0x31) when a
    delegated device signed it, and not served at all when that device is
    revoked or no longer maps to the wallet (round-1 audit W2) — and the
    DM-scope `ChannelKeyEnvelope`s (0x61) wrapped FOR the wallet
    (`target == wallet`) in its conversations, scanned per AUTHOR (round-1
    audit W4): per conversation the wallet's own wraps first, then the
    counterpart's, ≤ 32 per author (`DM_KEYS_PER_AUTHOR`), devices visited
    one seek each (≤ 16 per author), each device's newest ≤ 8 epochs, ≤
    1,000 in total (`DM_KEY_ENVELOPE_CAP`), conversations most recently
    active first, each served from `MESSAGES` via the record's stored
    `msg_id`. Served even when the wallet has no conversation. They fit the
    8 MiB page when the ciphertext is MessagePack `bin`-encoded (as the SDK
    does); an item that does not fit is skipped and the next one still
    tried (round-1 audit N3);
  - on the LAST page, after the edit/delete ride-along: the wallet's
    `DirectMessageReaction`s (0x08), newest first per conversation, ≤ 2,000
    (`DM_REACTION_CAP`), inside the window, withheld when the target DM is
    GDPR-erased (D4), no longer stored, or older than the window.
  Before, a fresh node answered vault restore with 404 for anyone whose
  last upload predated it, and backfilled DMs could not be decrypted on a
  new device.
- **`DM_REACTION_MSGS` (new node-local CF).** `conversation_id ‖ ts ‖ msg_id`,
  written when a `DirectMessageReaction` is applied, under the conversation
  of its stored TARGET DM (`Storage::dm_message_target`). Reaped by a fourth
  DM retention reaper pass (index row plus the reaction envelope, by the
  reaction's own timestamp; cursor `dm_reap_cursor_reactions`).
- **Settings / key-vault rows record their producing envelope.** The
  `{"_sv":1,…}` wrapper gains `msg_id` (hex) and `env_ts`;
  `GET /api/v1/settings` / `GET /api/v1/key-vault` still return only the
  inner blob.
- **Migration `migration_dm_sync_v11_indexed`** (≤ 5,000,000 `MESSAGES`
  rows per boot, resumable via `migration_dm_sync_v11_index_cursor`,
  idempotent): indexes stored DM reactions into `DM_REACTION_MSGS`; records
  the producing envelope in a settings / key-vault row only when that row
  has no origin and holds exactly the envelope's blob and LWW `ts` (the row
  is otherwise rewritten unchanged — never a recomputed blob); records the
  `msg_id` of DM-scope key-envelope rows stored before 0.143.0 when the row
  holds exactly that envelope's wrap.
- **Fanout siblings contribute their head.** The fanout race still
  cancels sibling sessions, but the first pages they already answered now
  have their order-independent head envelopes applied — delegation, vault,
  settings and DM key envelopes (round-1 audit N7; ≤ 10,000 remembered
  siblings) — so a fresh node keeps the newest vault any of the ≤ 3 peers
  holds, not just the first responder's.
- **Account-deletion tombstones (round-1 audit W1).** `AllUserContent`
  replaces the `key_vault` / `settings_sync` rows with a tombstone
  (`"deleted": true`, `ts` = the request's timestamp, null blob) instead of
  deleting them: reads see no row (404), dm-sync serves nothing, and any
  vault / settings whose LWW `ts` is not strictly newer than the deletion
  is refused on every path. Before, an old signed vault relayed by gossip
  or served by dm-sync resurrected the erased vault. A row strictly newer
  than the deletion is kept.

### Changed

- **Receiver scope binding (`dm_sync::dm_envelope_fit`).** `is_dm_type`
  accepts the four revision-1 types; each is bound to the requested wallet
  before routing: a key envelope must be DM scope, `target == wallet`, and
  in one of the wallet's conversations (authored by the wallet with
  `key_scope == conversation_id(wallet, peer)`, or naming the wallet as
  `peer`, which the router then binds to the resolved author); a vault /
  settings envelope must be signed by the wallet or by a device this node
  maps to it; a reaction's stored target must be a DM of the wallet.
  A `DeviceDelegation` must be authored by the wallet. Refusals: out of
  scope / another wallet / undecodable → dropped and counted (taint,
  warned with peer and type only); a reaction whose target is not stored
  here, or a vault signed by a device this node cannot resolve → neutral
  (skipped). Router refusals (round-1 audit N1) are neutral ONLY for the
  registration requirement, a full key scope, "target message not found",
  or an envelope (or a reacted-to DM) authored by an `ogd1…` device this
  node cannot resolve; every other `Rejected`, and every `Invalid`, warns.
  The apply loop is factored into `network::tally_dm_sync_envelopes`.
- **Requester page bound per page (round-1 audit N2,
  `dm_sync::max_page_envelopes`):** 200 primary rows; plus the head (4 +
  1,000) only on the first page (no cursor sent); plus the edit/delete
  (1,000) and reaction (2,000) ride-alongs only on the final page
  (`has_more = false`).
- **Responder budget charges blob bytes.** The vault / settings wire bytes
  add one unit per 16 KiB (`BLOB_WIRE_BYTES_PER_BUDGET_UNIT`) to the
  rolling dm-sync budget, so an authorized node cannot re-fetch a 2 MiB
  vault for one unit.
- **Page progress guard.** The primary scan's byte check now counts only
  primary rows already on the page, so a first page whose extras took most
  of the 8 MiB still serves at least one DM (never `has_more` without a
  cursor).
- **Settings / vault last-write-wins tie-break.** Two DIFFERENT envelopes
  with the same LWW `ts` now resolve to the one signed later (`(env_ts,
  msg_id)`) on every path, so nodes converge whatever the arrival order
  (before: the last arrival won). Rows without a recorded origin keep the
  old behaviour. Strictly older `ts` is still dropped on every path —
  live, gossip and dm-sync (tested in both orders).
- **Settings / vault writes are serialized** (round-1 audit W3,
  `Storage::synced_blob_lock`): the swarm loop (gossip, dm-sync) and the
  API tasks no longer race the read-modify-write, which could leave an
  older synced vault over a newer upload. The row header is parsed without
  materialising the blob, and the blob is built only once a write is
  decided (round-1 audit N4).

### Security

- **Step 7h review (DM scope on the sync path): safe, unchanged.** Key-epoch
  arbitration (Step 7h) applies to channel scope only; a DM-scope envelope
  takes the generic path on every ingress. Its authorization (Step 7c)
  runs on the sync path too: `key_scope == conversation_id(resolved author,
  peer)` and `target ∈ {author, peer}`, after the signature check. The
  `CHANNEL_KEYS` row key contains the resolved AUTHOR and is
  first-write-wins per `(scope, target, author, device, epoch)`, so no
  envelope can occupy another sender's slot, and nobody outside a
  conversation can write into its scope (that would need a keccak
  collision). Wrapped keys stay opaque; no commitment or arbitration state
  exists for DM scope. The receiver additionally refuses channel-scope
  envelopes through dm-sync.
- **Far-future `updated_at` refused and healed (round-1 audit blocker).**
  The settings / vault LWW key is the client's cleartext `updated_at`; it
  was unbounded, so a stolen-but-unrevoked device or a broken clock could
  sign `updated_at = u64::MAX` and pin the wallet's row on every node
  forever — and dm-sync would now spread it. A `KeyVaultSync` whose
  `updated_at` is more than the 5-min drift window past its envelope
  timestamp, or a `SettingsSync` more than TWICE that window (round-2
  audit W1: settings `updated_at` is the max across items merged from
  devices with skewed clocks), is now refused on every ingress path
  (`validation::validate_synced_updated_at`,
  `KEY_VAULT_UPDATED_AT_MAX_AHEAD_MS` / `SETTINGS_UPDATED_AT_MAX_AHEAD_MS`).
  Stored rows compete with `min(ts, env_ts + bound)` (same per-type bound);
  a row an older node wrote without `env_ts` whose `ts` lies beyond now +
  bound competes as 0. So an already-poisoned row heals with the next
  upload signed after its own envelope time + bound (rows from older
  nodes: the next upload). The migration never records an origin for such
  an envelope.
- **Revocation before delegation now leaves a tombstone (pre-existing,
  key-exposure class; round-2 audit).** `Storage::revoke_device` returned
  early when the device was not mapped to the revoking wallet, writing NO
  `DEVICE_REVOCATIONS` tombstone — on a fresh / catching-up node an L2
  `DeviceRevocation` or on-chain `revokeDevice` processed before the
  delegation let a later replay of a stale delegation re-map the revoked
  (possibly compromised) device. It now writes a tombstone SCOPED to
  (device, revoking wallet) (`DEVICE_REVOCATIONS` key `device ‖ 0xFF ‖
  wallet`), consulted with the global one by
  `Storage::get_device_revoked_at_for` on EVERY path that maps or
  authorizes a device for a wallet (round-3 audit B1): the router's L2
  delegation path, the chain scanner's delegation path,
  `POST /api/v1/devices/register` (now refuses a claim at or before the
  tombstone; before it checked no tombstone at all), the private-channel
  sync device-claim gate (`device_claim_unrevoked`, now per wallet),
  the delegation-proof lookup (`lookup_device_delegation_proof` — a stale
  delegation the router refused is still stored and indexed, and was
  treated as live), the member-proof join attribution
  (`device_delegated_at`) and the dm-sync head. The global lookup is now
  private to storage. A delegation of that device BY THAT WALLET with
  `timestamp ≤ revoked_at` is refused, a newer one maps it (legitimate
  re-delegation). Cross-wallet: the revocation proves nothing
  about the device (it is unmapped, so nothing binds it to the revoking
  wallet), so the scoped tombstone never affects any OTHER wallet's
  delegation of the same key — a wallet can only block its own future
  delegations (the cross-wallet DoS that kept this path a no-op). Closes
  the "revoke-before-delegate" limitation recorded in earlier releases for
  both the mapping and the authorization paths.
- **Re-delegated devices (round-2 audit N1).** The dm-sync head treats a
  device-signed vault / settings as revoked only when it was signed at or
  before the device's revocation tombstone (the router's rule); one signed
  after a later re-delegation is served.
- **Reaction ride-along work bound (round-2 audit N3).** At most 8,000
  `DM_REACTION_MSGS` rows are examined per page (`DM_REACTION_SCAN_CAP`),
  served or skipped.
- **Privacy.** dm-sync still answers only a node the wallet authorized
  (wallet claim, host-bound node signature); a revision-0 or unauthorized
  request gets nothing new. The new data is the wallet's own (its
  encrypted vault and settings, keys wrapped for its devices, reactions in
  its own conversations). New logs carry peer and message type, never a
  conversation id.

### Known limitations

- `POST /devices/register` stamps a REST revocation with the node's clock, so
  a client whose clock runs behind can get a 409 if it re-registers the same
  device key within that skew (clients normally create a fresh device key).

- A vault / settings envelope signed by a delegated DEVICE arrives with
  the device's delegation (served first on the same page). It is still
  skipped (neutral) if the responder no longer holds that delegation
  envelope — it is searched only among the wallet's 64 newest
  `DeviceDelegation`s (round-2 audit N2) — or the byte budget cut the
  delegation; dm-sync runs once per wallet per process, so it then
  arrives only by live gossip or after a restart of the requester.
- DM reactions, the key vault and settings are not `DeletionRequest`
  `SingleMessage` targets (deliberate, same as 0.152 chat reactions):
  account deletion covers vault / settings through the tombstone; a DM
  reaction is withheld when its target DM is erased.
- Settings / vault rows written before 0.125.0 (unwrapped) are never served;
  rows whose origin envelope is no longer stored, or whose device no
  longer resolves, stay unservable until the next upload.
- DM key envelopes are served only for conversations listed in
  `DM_CONVERSATIONS` (≥ 1 DM within retention); keys published for a
  conversation with no stored DM are not backfilled. Pre-existing: the
  conversation scan reads at most 2,001 `DM_CONVERSATIONS` rows, one per
  DM, so a wallet with more DMs than that in the window only backfills the
  conversations of its most recent DMs.
- Key envelopes are those wrapped for the wallet's EXISTING devices; a
  brand-new device decrypts through the restored vault, not these wraps.
- A conversation participant can still flood its own conversation's key
  scope (4,096 rows, lowest epoch evicted) through gossip or a hostile
  responder (no rate limit on either path) — it only affects conversations
  that participant is in (unchanged).
- Reaction derived rows (`CHAT_REACTIONS`) of reaped DMs are still not
  removed (unchanged).
- A sibling's head is applied only from the first page a cancelled
  sibling already answered; siblings do not page.
- A migration row that keeps failing is logged and skipped (round-1 audit
  N5) PERMANENTLY (round-2 audit N7): the cursor moves past it and the
  completed migration never revisits it, so that one reaction / settings /
  vault / key row stays unindexed (unservable) until the next live write.
- Wallet-scoped revocation tombstones are never reaped (about 130 bytes
  each — a ~125-byte `device ‖ 0xFF ‖ wallet` key plus an 8-byte value —
  one per accepted revocation of an unmapped device; the revocation
  envelope itself is stored anyway).
- **Do not downgrade below 0.153.0**: older nodes ignore `msg_id` /
  `env_ts` (equal-`ts` falls back to last arrival), read an account-deletion
  tombstone as a present row with a `null` blob, accept far-future
  `updated_at` again, and ignore wallet-scoped revocation tombstones. Older binaries open the DB with `dm_reaction_msgs` as
  an unknown CF.

## [0.152.0] - 2026-11-19

Fresh-node backfill gaps, part 2 (plan
`docs/planning/fresh-node-backfill-gaps-plan.md`, items G6 and G7). All
changes are runtime code; no dependency changed. Wire changes are additive
`#[serde(default)]` fields (compatible with 0.151 peers both ways); one new
node-local column family.

### Added

- **Pins and mutes ride the channel metadata backfill (G6).**
  `ChannelPinMessage`/`ChannelUnpinMessage` (0x19/0x1A) and
  `ChannelMute`/`ChannelUnmute` (0x42/0x43) are indexed into
  `CHANNEL_META_MSGS` (keyed by their own payload's channel) and replay in
  tier 1 (`META_REPLAY_TIERS`, chronological by `(ts, msg_id)`), so a
  moderator's pin/mute replays after the grant that authorised it and one
  signed after a demotion is refused — on the public first-page ride-along,
  public metadata pages and private-sync metadata pages alike. Ride-along
  priority after `ChannelUnban`: Mute, Unmute, Unpin, Pin, then Update.
  `envelope_targets_channel` binds Mute/Unmute to the reconciled channel;
  the private-sync type allow-list gains them. Before, pins were missing on
  a fresh node and a muted user could post through it.
- **Chat reactions ride along (G6).** New CF `CHAT_REACTION_MSGS`
  (`channel_id ‖ ts ‖ msg_id`), written when a `ChatReaction` is applied,
  under the channel of its stored TARGET chat message
  (`Storage::chat_message_channel`; never the author-controlled
  `ReactionPayload.channel_id`). Public reconcile serves the newest ≤ 4,000
  (`CHANNEL_REACTION_CAP`) in-window reactions on the LAST page after the
  edit/delete markers, inside the byte budget; private-channel sync serves
  them in the room its page has left. A reaction to a GDPR-erased message is
  withheld (D4).
- **Public-channel metadata paging (G7).** `ReconcileRequest` gains
  `meta_cursor: Option<MetaCursor>` (metadata page request,
  `MetaCursor::START` = from the beginning) and `revision: u8`;
  `ReconcileResponse` gains `meta_page`, `meta_truncated` and
  `meta_next_cursor`. For a 0.152 requester the first page's metadata is the
  CHRONOLOGICAL PREFIX (the first ≤ 256 rows in replay order, byte-bounded);
  when rows remain it reports `meta_truncated` plus the prefix end, and the
  requester continues the walk from there with the same peer after the chat
  pages (keyset paging in replay order, fixed `CHANNEL_META_PAGE_MAX` = 500
  rows per page whatever either side's config, byte-bounded, ≤ 500 pages,
  strictly advancing cursor, metadata types only, same (peer, channel)
  rolling budget). Every row replays exactly once, in order (round-1 audit
  B2: the earlier priority selection followed by a walk from the start
  replayed cut OLDER rows after newer ones — mute/unmute, ban/unban and
  pin/unpin are applied literally, so re-muted / re-banned users ended
  unmuted / unbanned and pins duplicated). A walk cut short keeps its
  position per (channel, peer) in memory (24 h, ≤ 100,000 entries) and the
  next walk with that peer continues there, so a channel whose metadata
  exceeds one session's budget still converges (W2). Before, a large public
  channel's member list, counts and "my channels" stopped at 256 rows on a
  fresh node.
- **Metadata follow-up walk (G7).** After a comparison with no winner whose
  tried candidate offered only byte-verified duplicates and reported
  `meta_truncated`, the requester walks the metadata once with it — at most
  once per channel per 6 h (bounded map, 100,000 channels; an unfinished
  walk with that peer continues regardless). A follow-up never marks the
  channel complete and never moves the attempt throttle.
- **Migrations** (each ≤ 5,000,000 `MESSAGES` rows per boot, resumable,
  idempotent): `migration_channel_meta_indexed_v4` (stored pins/mutes into
  `CHANNEL_META_MSGS`, skipping channels without a `CHANNELS` row or with a
  private-channel lifecycle row — cleanup pending or purging) and
  `migration_chat_reactions_indexed` (stored chat reactions into
  `CHAT_REACTION_MSGS`; index only, nothing re-applied).
- **Private-channel purge step 17 `CHAT_REACTION_MSGS`** (index rows and the
  reaction envelopes). Existing step numbers unchanged; it runs before
  `LOCAL_CHANNEL_HOMES` so a purge in progress at the upgrade reaches it.
  Pin/mute envelopes are now purged through `CHANNEL_META_MSGS`.

### Changed

- **Chat/DM reaction apply is last-write-wins.** `toggle_chat_reaction`
  stores the deciding envelope's `(timestamp, msg_id)` in the
  `CHAT_REACTIONS` value (41 bytes; a removal leaves a tombstone) and ignores
  any envelope that is not newer, so add/remove envelopes converge in any
  arrival order and with duplicates. Before, remove@2 then add@1 left the
  reaction in place on one node and absent on another. Empty (pre-0.152)
  values read as present with the oldest stamp; the reaction-count rebuild
  skips tombstones.
- **Mute rule unchanged: refused on every path.** A muted author's message
  or reaction is refused on gossip, local submit AND sync, whatever its
  timestamp, exactly as in 0.151. (A sync-path exemption for envelopes
  signed before the mute was tried during this release's audit and
  removed — rounds 1/2: no local signal reliably distinguishes a fresh node
  from an established one, so it let a muted user back-date new posts and
  spread them over sync.)
- **Sync-path reactions to unknown targets are refused** (round-2 N1): a
  `ChatReaction` whose target chat message is not stored cannot be checked
  against its channel's bans/mutes, indexed or served; on the sync path it
  is `Rejected` (neutral for the session). Live paths still accept it.
- **Ban / mute refusals are neutral on sync.** In the reconcile and
  private-sync tallies a router refusal because the author is banned or
  muted (`router::is_moderation_refusal`), or a reaction to an unknown
  target (`router::is_neutral_sync_refusal`), is neither progress nor taint
  (`ReconcileTally::ignored_moderation`), so a responder holding legitimate
  pre-ban / pre-mute history is not penalised and in-sync evidence still
  works.
- **Reaction moderation checks use the target's channel** (round-1 audit
  W3). The ban, mute and purge-guard checks of a `ChatReaction` resolve the
  channel from its stored target (`moderation_channel_id`), not the
  author-controlled `ReactionPayload.channel_id` — a muted or banned user
  could omit it or name another channel and react anyway (live paths too).
- **Metadata walks stop on bad pages** (round-1 audit W1). A metadata page
  with more than `CHANNEL_META_PAGE_MAX` envelopes or any non-metadata
  envelope is not applied and stops the walk unfinished — it can never
  complete the channel.
- **Private-sync resume rows: version 2** (round-1 audit W4). Version-1 rows
  carry metadata high-water marks from before pins/mutes were indexed;
  they now read as absent, forcing one fresh walk per (wallet, channel).
- **When a channel counts complete (G7).** Chat pages ended
  (`has_more = false`) AND, when the first page reported `meta_truncated`,
  the metadata walk with the same peer reached its end, AND ≥ 1 envelope
  was `Accepted` in the session. A walk that stops early is "accepted but
  incomplete" (30 s retry), never complete.
- **Requester page bound** (`max_page_with_ride_alongs`) adds the reaction
  cap: primary + 256 + 2,000 + 4,000.
- **Private-sync metadata pages are byte-bounded** (`channel_meta_page_with`,
  `MAX_RESPONSE_ENVELOPE_BYTES`).

### Compatibility

- Revision gating: a requester that does not send `revision` (0.151 and
  older) is served exactly the 0.151 shape — no `ChannelMute`/
  `ChannelUnmute` (it would count the muted user's refused history as page
  taint; its private allow-list lacks the types) and, on public reconcile, no reaction
  ride-along (its page guard lacks the reaction cap). `PrivateChannelSyncRequest`
  gains `revision` likewise (not in the signed auth string).
- A 0.151 responder never sets `meta_truncated`, so a 0.152 requester
  completes on the chat pages as before. CBOR round-trips old ↔ new are
  covered by tests.

### Known limitations

- Private-channel sync carries reactions only in the room left on its last
  page (at most 200 envelopes), so in an active private channel most
  reactions are not backfilled.
- Fresh nodes now learn mutes before chat, so they refuse the whole history
  of a currently muted user (a pre-0.152 fresh node never learned the mute
  and accepted it). The history is not lost: established nodes keep it, and
  catch-up after an unmute or expiry brings it back.
- A reaction whose target was not stored when it arrived (live, out of
  order) is never indexed (not backfilled); on sync it is refused.
- Fresh nodes miss a muted / banned user's LEGITIMATE pre-mute / pre-ban
  posts and reactions: mutes and bans replay with the metadata before the
  chat pages, and the router refuses the author on every path. Future
  item: a pre-mute / pre-ban history exemption for fresh nodes, which needs
  a gate on how the mute arrived (e.g. a `synced_at_local` field on the
  mute/ban record plus a short window) — a timestamp-only exemption lets
  muted users back-date new posts.
- A single hostile responder can mark a channel complete by answering the
  first metadata request with an empty page and `meta_truncated = false`
  (the existing single-peer completion trust model, §8.3.6).
- The metadata resume and follow-up maps do a full `retain` scan when full
  (≤ 100,000 entries each; bounded, acceptable).
- Mute/unmute, ban/unban and pin/unpin are still applied literally, not
  last-write-wins per (channel, target): a node that learned a NEWER row
  first (gossip reordering, or a follow-up walk delivering an older row it
  never saw) can end in the older state. Future item (option c): LWW per
  (channel, target) for mute/ban/pin, which also fixes gossip reordering.
- Pre-existing hole: chronological replay authorises each moderator action
  against the moderator record at replay time, so a demoted moderator can
  back-date kicks/bans/mutes/pins to before the demotion and get them
  applied on FRESH nodes through a hostile responder (the sync path does
  not check the age of a signed timestamp).
- A follow-up walk of an in-sync large channel re-reads all its metadata
  rows (as duplicates) at most once per 6 h per channel.
- **Do not downgrade below 0.152.0** (reaction tombstones are read as
  present by 0.151). Details: `CHAT_REACTIONS` tombstones read as "reacted" there,
  so a later remove/add on such a row can skew that node's count; the
  `CHAT_REACTION_MSGS` CF is ignored; a purge persisted at step 17 is left
  untouched.
- `CHAT_REACTIONS` tombstones of DM reactions are not removed by the DM
  reaper (the reaction rows were not either).

## [0.151.0] - 2026-11-19

Fresh-node backfill gaps, part 1 (plan
`docs/planning/fresh-node-backfill-gaps-plan.md`, items G1, G2, G3, G5, G8,
G9; owner decisions D1, D4, D8). All changes are runtime code; no dependency
changed. No new wire type and no new wire field: identity-sync gains a scope
bit, two sync protocols accept one more message type, and a new node-local
column family is added.

### Added

- **Encryption-key directory backfill (G1).** Identity-sync scope
  `SCOPE_ENC_KEYS = 8` serves `DeviceEncBinding`/`DeviceEncRevoke`
  (0x36/0x37), which were already indexed in `IDENTITY_ENVELOPES` but mapped
  to scope 0 and never served. `SCOPE_ALL` now includes it (D1), so every
  existing pull trigger (auth, observed author, staleness sweep) fetches the
  wallet's enc keys too. A fresh node rebuilds the directory from the synced
  envelopes alone: the wallet claim verifies with no local state, and the
  serve order (revokes first, then bindings by timestamp) plus last-write-wins and the losing-binding supersede (`bound_ts`) reproduces the responder's rows in any arrival order.
  Old-peer compatible both ways: a 0.150 responder never serves 0x36/0x37
  whatever bits are asked for, and an old requester never sets bit 8.
- **`GET /api/v1/users/{a}/enc-keys` pulls on an empty result (G1).** When no
  active key is stored for a plausible, checksum-valid address, the node asks
  peers for that wallet's identity bundle (`SCOPE_ALL`; the network task
  dedups per wallet per session regardless of scope, so a narrower first pull
  would suppress a later full one). The route needs no auth, so the trigger
  is gated by `EncKeysPullGate`: a per-wallet dedup (10 min, bounded at
  10,000 wallets) checked before a node-wide budget of 20 pulls per minute.
  The response itself stays empty; a retry after the pull lands sees the
  keys.
- **`DELETION_REQUESTS` (new node-local CF, G5).** Verified GDPR erasure
  records keyed by the target `msg_id`, written ONLY for a backfilled content
  target — a `ChatMessage`, `NewsPost`/`NewsComment`/`NewsRepost` or
  `DirectMessage` — when a `SingleMessage` request is authorized against it,
  and for every news post an `AllUserContent` request marks. Purged with the
  message by the private-channel purge (`MSG_SIDE_CFS`) and the DM reaper.
- **`PENDING_DELETIONS` (new node-local CF, G5).** Pending requests (see
  Security), three key families: `P ‖ target ‖ requester` (record),
  `T ‖ deleted_at ‖ target ‖ requester` (TTL order), `D ‖ requester ‖ 0xFF ‖
  target` (per-requester count). Capped on INPUT at 100,000 node-wide and
  1,000 per requester (a full table refuses new requests, nothing is
  evicted); the exact count is kept in memory under a lock. A new
  `pending_deletion_reaper` task (every 15 min, ≤ 5,000 rows per pass) drops
  pending requests older than 60 days (the default 30-day backfill window
  plus 30 days) together with their request envelope in `MESSAGES`.
- **One-time migration `migration_deletion_requests_indexed`.** Scans
  `MESSAGES` for stored `DeletionRequest`s and writes their verified records
  and side-index rows; at most 5,000,000 rows per boot, resumable through
  `migration_deletion_requests_index_cursor`.
- **Config keys (G3, D8), all validated `1..=100,000,000` / `1..=1,000,000,000`
  with a full refill within a year, refusing to start otherwise, regardless
  of the section's `enabled` switch:**
  `[backfill] news_responder_budget_burst = 2000`,
  `news_responder_budget_refill_per_hour = 2000`;
  `[dm] sync_responder_budget_burst = 5000`,
  `sync_responder_budget_refill_per_hour = 2500`;
  `[identity_resync] responder_budget_burst = 4000`,
  `responder_budget_refill_per_hour = 1000`. A config without them gets these
  defaults.

### Changed

- **Rolling responder budgets for news-sync, dm-sync and identity-sync
  (G3).** The LIFETIME per-peer counters (news 2,000 per peer, dm 5,000 per
  peer, identity 4,000 per (peer, wallet)) never refilled until the responder
  restarted, so long-lived node pairs stopped catching each other up after
  one busy session. They are now `budget::Gcra` rolling budgets in a bounded
  `budget::BudgetMap` (new shared `budget::PeerBudgetLimits`, ≤ 100,000 keys,
  full map refuses NEW keys, only refilled buckets are pruned on the 30 s
  tick), charged after each build with `reconcile::budget_charge` (the larger
  of envelopes sent and storage rows examined, minimum 1 — ride-along rows
  included), keyed per peer (news, dm) and per (peer, wallet) (identity).
  The dm-sync FIFO eviction (a Sybil cycling identities got its budget back)
  is gone. A full key map counts toward `backfill_budget_map_full_refusals`.
- **Responders withhold GDPR-erased originals (D4).** Channel reconcile,
  private-channel sync, news-sync and dm-sync no longer serve an envelope
  with a verified `DELETION_REQUESTS` record, nor an
  edit/delete/reaction ride-along whose target has one (an edit would
  re-serve the erased content). The `DeletionRequest` itself is served.
- **The identity-pull gate also sees backfilled authors (G9).** Authors of
  envelopes newly `Accepted` from channel reconcile and news-sync go through
  the same gate as live gossip (`observe_author_for_identity_pull`:
  `[identity_resync]` enabled, a per-interval budget, the per-session dedup,
  `triggers_identity_check`, `identity_looks_incomplete`), at most 32
  distinct authors per page. Backfill has its OWN budget
  (`backfill_author_trigger_budget`, sized and refilled like
  `max_observed_triggers_per_interval`), so a large backfill and live gossip
  cannot starve each other.
- **Identity-sync serve order (audit W3).** `DeviceEncRevoke` (0x37) is
  served FIRST, before any binding, so a session cut short never leaves a
  revoked encryption key looking active; `DeviceDelegation` (0x31) and
  `DeviceRevocation` (0x32) are served merged by `(timestamp, msg_id)` (a
  revocation cannot precede the delegation it revokes — it needs the device
  mapped and its signer resolvable — but chronological order means every
  page prefix is a state that really existed); then `ProfileUpdate`,
  `Follow`, `Unfollow`, `DeviceEncBinding`. The cursor format is unchanged.
  To keep revoke-first replay order-independent, a `DeviceEncBinding` that
  loses last-write-wins to its own key's newer record still supersedes the
  device's older keys and stamps the revoked record with `device_id` and
  `bound_ts`, which `plan_enc_key_supersede` treats as "this device had a
  newer key".
- **Responder pages are bounded by bytes (audit W5).** Reconcile, news-sync
  and dm-sync stop a page once the summed worst-case wire cost of its
  envelopes reaches 8 MiB (the libp2p CBOR codec refuses responses above
  10 MiB; `Vec<u8>` travels as a CBOR integer array, so the cost is twice the
  length). The primary scan continues on the next page from the last served
  row; ride-alongs are cut (newest first, the rest not shipped that
  session). This also covers the pre-existing case of 1,000 large chat
  envelopes overflowing the transport cap.
- **No GDPR withholding in identity-sync (audit B1).** Identity envelopes are
  never withheld (and never get a verified record, see Security).

### Fixed

- **Reconcile delivered no history for channels with an old backlog (G2).**
  The first page scanned from the channel's oldest row with a raw-row probe
  of `max_envelopes_per_response + 1`; a channel with more than ~1,000
  messages older than the requester's window (30 days by default) answered
  `envelopes: [], has_more: false` and the requester never got any history
  for it. The first page now seeks to `encode_channel_msg_key(cid,
  min_timestamp × 1000, [0; 32])` (`CHANNEL_MSGS` keys carry the signed
  timestamp in MILLISECONDS; the window is in seconds). Archive mode
  (`u64::MAX`) is unchanged. A full storage batch whose rows were partly
  skipped (window or D4) now reports `has_more` with a cursor past the last
  examined row instead of ending the session early. The KNOWN LIMITATION
  comment is gone.
- **Requester refused every page that carried ride-alongs.** The reconcile,
  news-sync and dm-sync requesters refused to verify any page larger than the
  PRIMARY page cap, but honest responders add the metadata (first page,
  ≤ 256) and edit/delete (last page, ≤ 2,000; news also ≤ 4,000 reactions;
  dm ≤ 1,000) ride-alongs on top. Any busy channel's first page (a full chat
  page plus its `ChannelCreate`) and any last page with enough markers was
  discarded whole. The bound is now the primary cap plus the ride-along caps
  (`reconcile::max_page_with_ride_alongs`,
  `news_sync::MAX_ENVELOPES_PER_PAGE_WITH_RIDE_ALONGS`,
  `dm_sync::MAX_ENVELOPES_PER_PAGE_WITH_RIDE_ALONGS`); larger pages are still
  refused unverified. Found while implementing G5, which depends on these
  ride-alongs.
- **Snapshot-bootstrapped nodes missed live messages of every pre-snapshot
  channel until restart (G8).** `subscribe_stored_channels` runs before the
  bootstrap and the scanner cursor jumps past the derived channels'
  `ChannelCreated` events. After a successful bootstrap every `CHANNELS` id
  (≤ 100,000) is now sent through the scanner's subscribe channel, so
  `handle_channel_subscribe_request` subscribes it with the private-channel
  lifecycle rules applied.

### Security

- **GDPR deletion requests now reach backfilling nodes (G5, compliance).** A
  `DeletionRequest` (0x50) `SingleMessage` was gossip-only and wrote only a
  soft-delete marker, while every responder kept serving the original — a
  fresh node showed content erased everywhere else. The request envelope is
  now indexed into its stored target's side-index — `CHANNEL_EDIT_DELETE_MSGS`
  (channel derived from the target's own payload, never the request),
  `NEWS_EDIT_DELETE` (news post / comment / repost) or `DM_EDIT_DELETE_MSGS`
  (the DM's conversation) — so the existing last-page ride-alongs carry it,
  and the original is withheld (D4). 0x50 is accepted by news-sync, dm-sync
  and private-channel sync; every receiver binds it to the synced scope
  (`deletion_request_fit`: a stored target must be a chat message of that
  channel / news / a DM; `AllUserContent` is never accepted through
  backfill).
- **Pending deletion requests (sync path only).** Because the original is
  withheld, a fresh node receives the request without its target. The live
  paths still reject an unknown target; the sync path accepts it only if it
  is younger than 60 days, inside the receiving sync's own window, and the
  pending caps have room, and records only a pending row that hides
  nothing. When a chat/news/DM message with that id is later stored (e.g.
  served by a 0.150 peer) and its author matches the requester — by resolved
  wallet, by signing key, or by the requester's resolution at that moment
  (audit W2) — the pending row, deletion marker, verified record and
  side-index row are written in ONE batch (router Step 8c). A request naming
  someone else's message never erases it, on any path. A KNOWN target is
  still authorized against its author on the sync path too. A pending-only
  acceptance is not progress: it never counts toward `newly_accepted` /
  completion, the unproductive-page reset or in-sync evidence (audit W1).
- **Erasure is restricted to backfilled content (audit B1, blocking).** A
  `SingleMessage` request against any other stored type — notably the
  author's own `DeviceRevocation` (0x32) or `DeviceEncRevoke` (0x37) — still
  writes its soft-delete marker as before, but no verified record, no
  side-index row, no pending promotion, and the migration skips it; and
  identity-sync never withholds anything. Otherwise a holder of a stolen
  device could "erase" the wallet's revocation of it and fresh nodes would
  never see the revocation.
- **A message erased on arrival is not propagated (audit N7, W-A).** When
  storing a message applies a pending deletion (`RouteResult::Accepted.
  erased_on_arrival`), it is kept hidden on every path: live gossip answers
  `Ignore` (no relay) and skips the WebSocket push and notifications; the
  local submit paths — `POST /messages`, `POST /dm/{address}`, the WS
  `Message`/`Dm` frames, every dedicated REST write that relays through
  `gossip_if_applicable`, and the node's own alert-channel posts — neither
  publish it nor feed it to the notification engine.
- **A refused DeletionRequest never taints a page (audit W4, W-B).** The
  reconcile, news-, dm-, private- and generic-sync requesters treat a
  well-formed `DeletionRequest` that their router refuses by POLICY
  (`Rejected`: unknown target too old, pending caps full, author mismatch),
  that falls outside their window or scope, that is `AllUserContent`, or that
  is accepted only as pending, as neither progress nor a peer fault. An
  `Invalid` one (bad signature / msg_id) or one whose envelope or payload
  does not decode still taints the page (news-/dm-sync drop and warn).
- **Race between a pending request and its target (audit note 3).** The
  pending write re-checks under its lock whether the target was stored in the
  meantime and then promotes it inline, so a request and its original
  arriving concurrently never strand a pending row. The target's own path
  may still have relayed it once before that promotion hides it locally;
  other nodes get the request through backfill.
- **Pending caps hold exactly (audit round 3).** A repeat sync-path request
  for the same (target, requester) while one is pending is refused
  (`Rejected`, neutral for the session) before it is stored, so repeats
  can neither bypass the per-requester cap nor leave envelopes no reaper
  covers. Both caps are re-checked under the pending lock, and the
  in-memory count is taken at open without a cap, so it never undercounts.

### Known limitations

- **`AllUserContent` requests are still gossip-only (audit N6, deferred).**
  No backfill carries them (they have no single target to index under); the
  erasing node and every node that received the gossip withhold the author's
  news posts from news-sync (D4), but a node that missed the request — and
  every 0.150 peer — still serves them, and channel messages / DMs are not
  marked by `AllUserContent` at all (unchanged).
- **Pending rows of other requesters are not cleaned up** when the target
  arrives (they can never match it); the TTL reaper removes them. They are
  bounded by the input caps.
- **A pending request whose author's delegation arrives only AFTER the
  original** is not matched (the original was stored under the then
  unresolved device); it expires with the TTL. A device-signed request by a
  device unknown on the receiving node is rejected anyway (registration
  check), so the request must come from the wallet or a known device.
- **Mixed versions (0.150 requesters).** A 0.150 requester rejects our
  `DeletionRequest` ride-alongs (unknown target, or not on its sync
  allow-list) and counts them as page taint, so it keeps rechecking such a
  channel at the throttle's backoff instead of the in-sync interval. Bounded
  extra traffic; ends when the requester upgrades.
- **Private-channel sync pages are not byte-bounded** (≤ 200 envelopes per
  page, unchanged); very large private envelopes could still exceed the
  transport cap.
- **Pending-cap fill by a hostile responder (audit note 1).** The sync path
  is PoW-exempt, so a responder can fill the 100,000-row pending table with
  requests signed by registered wallets (≤ 1,000 each); while full, new
  pending requests are refused for up to 60 days (TTL). Effect is bounded:
  honest responders withhold erased originals anyway, so a refused pending
  request only matters if the original later arrives from a 0.150 peer.
- **Crash window (audit note 5).** A crash between storing a request
  envelope and writing its pending row leaves that one envelope in
  `MESSAGES` with no pending row; the TTL reaper (which walks pending rows)
  never removes it. The same happens when two concurrent sync tasks carry
  requests for the same target and requester, or a request loses the cap
  race under the pending lock (bounded by sync concurrency times the
  per-requester cap; needs a hostile responder).
- **Unknown future `DeletionType` variants taint (audit round 3 N3).** A
  variant this node does not know decodes as malformed and taints the page —
  deliberate, so garbage 0x50 envelopes cannot pad pages for free; a new
  variant needs a protocol version gate.
- **Supersede scan bound (audit note 8).** `plan_enc_key_supersede` examines
  at most 256 `device_enc_keys` rows per wallet (unchanged bound, now also on
  the losing-binding path).
- **Deferred: per-IP limit on `GET /users/{a}/enc-keys` pulls (audit N2).**
  The route is already behind the tiered HTTP rate limits, and the pull
  trigger has its own node-wide budget and per-wallet dedup.
- **The enc-keys pull is asynchronous**: the first `GET .../enc-keys` on a
  fresh node still answers empty; clients should retry. A wallet admitted by
  the gate is not re-pulled through that route for 10 minutes, and the
  network task pulls a wallet at most once per session (the staleness sweep
  only re-pulls wallets whose profile looks incomplete).
- **Reactions / edits of an erased original** are withheld from backfill but
  existing copies on other nodes are untouched (unchanged).
- **A page whose every raw row is skipped** (a full batch of erased or
  out-of-window rows) answers empty with `has_more`; the requester's
  zero-progress rule may end that session early. Rare: G2 seeks past the
  out-of-window rows.
- **Deep history** (chat/DM older than 30 days, news older than 7) is still
  not fetchable on demand (D6, deferred to after mainnet).
- **Not in this release:** G4 (DM-scope key envelopes and vault/settings,
  0.153.0), G6/G7 (pins, mutes, chat reactions, public metadata paging,
  0.152.0).

## [0.150.0] - 2026-11-19

Private-sync backfill for local members recorded only in `LOCAL_CHANNEL_HOMES`
(Phase E of the private-channel lifecycle), the node part of message
permalinks (`around=` on the channel-messages endpoint), and a fail-closed
access fix on that endpoint (plan `docs/planning/l2-node-0.150.0-plan.md`,
owner decisions E1-E5, P1-P6). All changes are runtime code; no dependency
changed. No wire change on the P2P side; the REST response gains fields.

### Added

- **`LOCAL_CHANNEL_HOMES_BY_WALLET` (new node-local CF).** Key
  `wallet ‖ 0xFF ‖ channel_id` (the same bytes as `LOCAL_CHANNEL_FED`), empty
  value: a wallet-keyed index of `LOCAL_CHANNEL_HOMES`. Every HOMES writer
  and deleter goes through one pair of helpers (`stage_home_put` /
  `stage_home_delete`) that write or delete both rows in one batch:
  `record_local_channel_home`, both seeding passes, the purge-start cancel
  path and the purge's `LOCAL_CHANNEL_HOMES` step (now a dedicated arm that
  deletes both rows, half a page of keys per slice, same cursor semantics;
  phase numbers unchanged). It is a backfill CANDIDATE SET only: it never
  feeds `has_local_member`, the single-host protection, the purge gates or
  any retention decision, and every hit is verified against
  `LOCAL_CHANNEL_HOMES` before it is acted on. Not in snapshot
  `DOMAIN_CFS`, not droppable.
- **Boot-time index rebuild, every boot.** Right after the `LOCAL_CHANNEL_FED`
  re-seed and before the network starts:
  `rebuild_local_channel_homes_wallet_index` adds missing entries and removes
  orphans (e.g. left by a 0.149 binary's purge after a downgrade), at most
  500,000 rows per boot, resumable through the new `NODE_STATE` key
  `homes_wallet_index_cursor`, each chunk under the channel-membership lock.
  Logs `added` / `orphans_removed`.
- **HOMES retry sweep.** A second private-sync retry sweep walks the index
  (`catchup_batch_size` keys per tick, own cursor
  `private_channel_sync_homes_retry_cursor`), checking per key a fresh cached
  wallet claim in memory first (no claim → no storage read), then skipping
  keys the federation sweep covers, then verifying the HOMES row.
- **`around=<msg_id>` on `GET /api/v1/channels/{id}/messages`.** Returns
  `ceil((L-1)/2)` older rows, the target and `floor((L-1)/2)` newer rows for
  `L = clamp(limit, 1, 100)` (the target counts toward the limit), plus
  `target_found`. Precedence `around` > `after` > `before`. A malformed,
  unknown or other-channel id answers with the newest page and
  `target_found: false`, byte-identical in all three cases. A soft-deleted
  target is found and returned as a tombstone; an edited-then-deleted one
  stays a tombstone. DMs have no `around` (their parameters are unchanged).
- **`has_more_before` / `has_more_after`** on every mode of that endpoint,
  exact (one extra key is read beyond the page). Legacy `has_more` is
  unchanged byte for byte ("the page is full" in the direction scanned; in
  `around` mode it equals `has_more_before` when the target is found).
- **Metrics:** `private_sync_skipped_no_host_total`,
  `private_sync_homes_pairs_evaluated_total`.

### Changed

- **Claim gate and claim refresh include local homes.** The REST/WS
  pchansync claim is processed for a wallet with a `LOCAL_CHANNEL_FED` row OR
  an index entry. The refresh re-evaluates the union of the wallet's
  federations (≤ 256) and verified local homes (≤ 256 more, reading at most
  512 index entries, so up to 256 orphan or public-id entries ahead of them
  cannot hide valid ones; the boot-time rebuild removes orphans),
  deduplicated, and
  now caches the claim whenever that union is non-empty (it used to require
  a federation). As a side effect the gap backfill a cancelled cleanup
  requests now also runs for wallets without a federation row.
- **The no-host gate is cheap and late.** It runs only for a pair that is not
  already in flight and that the attempt throttle would let through, and
  looks the topic up in one snapshot of the peers' announced subscriptions,
  built at most once per claim refresh, sweep tick or single trigger (not one
  walk of the peer table per channel).
- **Logs:** the private-sync "triggering bounded private-channel backfill" and
  "applied batch" `info!` lines no longer carry the wallet (no
  wallet + private-channel pair at `info`).
- The HOMES retry sweep does not rewrite its cursor when it did not move.

### Security

- **Fail-closed access on `GET /api/v1/channels/{id}/messages`.** The
  endpoint checked access only when the `CHANNELS` row existed and parsed: a
  missing row (after `tombstone_channel`, during a private-channel purge, or
  for channels deleted before 0.149.0), a corrupt row or a storage error
  served the channel's leftover envelopes (ciphertext, authors, timestamps)
  to anyone, unauthenticated. It now returns 404 when the row is missing and
  the channel is tombstoned, has a lifecycle row, or has a private-range id,
  and 500 on a corrupt row or a storage error. Only a public id with no row,
  no tombstone and no lifecycle row keeps the old behaviour. The other
  channel read endpoints (`/members`, `/pins`, `/bots`, `/bans`, `/keys`,
  `/key-commitment`, `/member-proofs`, `GET /channels/{id}`, unread counts,
  WS delivery) were checked and already fail closed.
- **No connected-peer fallback for non-federated private-sync pairs.** A
  `(wallet, channel)` pair without a `LOCAL_CHANNEL_FED` row is evaluated
  only while some peer subscribes the channel's topic (else skipped before
  any throttle state moves), and asks only subscribed peers (mesh, then
  announced subscribers) — never an arbitrary connected peer, which would
  receive the signed wallet claim and the channel id with nothing to give.
  Federated pairs are unchanged.

### Known limitations

- **Gossip subscriptions are unauthenticated.** A peer that subscribes to a
  private channel's topic (ids are enumerable) passes the no-host gate and
  becomes a candidate for non-federated pairs, learning that the wallet is in
  the channel. The node-id-bound claim cannot be replayed; subscribed-only
  candidates raise the cost, they do not prevent it.
- **ForwardOnly REST parity (decision P1).** The channel-messages endpoint
  applies no ForwardOnly join floor in any mode (as before): a ForwardOnly
  member can page or `around`-jump into history from before it joined and
  receives ciphertext it has no epoch key for. Private-channel sync does
  apply the floor. Recorded, not changed.
- **`thread_root` is not implemented** on the channel-messages endpoint (the
  parameter is ignored; spec 03 now marks it and `thread_reply_count` as not
  implemented).
- Non-federated pairs get no backfill while no peer has announced a
  subscription to the channel (e.g. right after a restart); the next refresh
  or sweep retries.
- Every HOMES row of a wallet that left or was kicked can trigger futile
  healing walks while the client is active, bounded by the due-gate, the
  backoff, the responders' budgets and the no-host gate (federation rows
  already behaved this way).
- The claim gate does not verify the index entry; an orphan costs at most
  one claim verification per wallet per 60 s until the next boot's rebuild.
- **Deferred hardening: gossipsub subscription filter / per-peer topic cap.**
  A peer can announce an unbounded number of topic subscriptions, which
  inflates every walk of gossipsub's peer table (`all_peers()`, allocating
  per peer). 0.150.0 bounds how OFTEN private sync walks it (once per
  refresh / sweep tick / trigger); the per-walk cost — also paid by the
  existing metrics / publish-failure paths — stays until a subscription
  filter or per-peer topic cap is added.
- If a 0.149 binary ran while the index rebuild was paused in its orphan
  pass, the resumed pass does not revisit HOMES rows 0.149 wrote meanwhile;
  their index entries appear on the next full rebuild cycle (a missed
  backfill attempt only, never data).
- A same-peer resume of a non-federated pair (from a resume row written by
  0.149) may still target a peer that does not subscribe the channel; that
  peer already received this wallet's claim for the channel earlier.

## [0.149.0] - 2026-11-19

Private-channel lifecycle on a node, and a persisted resume cursor for
private-channel sync (plan `docs/planning/private-channel-lifecycle-plan.md`,
owner decisions D1-D7). A node now keeps a private channel only while one of
its own users is a member. All changes below are runtime code; no dependency
changed. No wire change: clients and older nodes are unaffected, apart from a
new transient `503` on federate (below).

### Added

- **Local-member evidence (`LOCAL_CHANNEL_HOMES`, new node-local CF).** Key
  `channel_id ‖ wallet`, value `first_seen_ms ‖ last_seen_ms`. A wallet counts
  as a local member of a private channel when it is a member AND it used this
  node for that channel as itself: an accepted `ChannelCreate`, `ChannelJoin`,
  `ChatMessage`, `ChatEdit` or `ChatReaction` it submitted over REST or the
  authenticated WebSocket with `author` equal to the authenticated wallet; a
  successful federate; or a member read of the channel through any
  `check_channel_access` path (lazy touch, throttled per channel and wallet to
  once per 10 min in memory and once per hour on disk). Recorded in the API
  layer, never from an envelope someone else submitted, so replaying a
  member's join cannot pin a channel on a node. Public ids (at or below
  `PRIVATE_CHANNEL_ID_FLOOR`) never get a row. Migration: a one-time,
  resumable seeding pass (500,000 member rows per boot, sentinel
  `migration_private_channel_homes_seeded_v1`) writes a row for every member
  of a private channel who is in `LOCAL_DM_USERS` or has a
  `CHANNEL_READ_STATE` row here; every boot also seeds from every
  `LOCAL_CHANNEL_FED` row (up to 500,000), which covers federations made
  while an older binary ran. Nothing is scheduled for cleanup until the
  one-time pass has finished.
- **Private-channel lifecycle (`PRIVATE_CHANNEL_LIFECYCLE`, new node-local
  CF, JSON row per channel).** When a membership removal (leave, kick, ban)
  leaves a private channel with at least one `LOCAL_CHANNEL_HOMES` row but no
  home wallet still a member, a `pending` row is written in the same batch as
  the removal, under the channel-membership lock. The decision is recomputed
  from current state on every add and every removal, so replay order and
  duplicates cannot leave a stale row. The node then unsubscribes the
  channel's gossip topic at the next event-driven reconcile (deferred while a
  private-sync session for the channel is in flight) and keeps the data for
  `purge_grace_hours` (default 7 days; never earlier than the first boot of
  this release plus the grace). A channel its creator deleted gets a
  `deleted` row due at once (D4). A returning local member (any of the
  evidence paths above) deletes a pending `no_local_member` row; the node
  re-subscribes and asks private sync to backfill the gap for up to 16 local
  members (the API path that cancelled it also sends its own trigger).
  Pinned channels (`[storage] pinned_channels`) and public channel ids are
  never scheduled or unsubscribed, and a pinned channel's `pending` row
  never starts a purge (a pin configured after a purge STARTED does not stop
  it: the channel row is already gone, so it runs to completion and the
  channel can then be federated again). A channel with no local evidence at
  all is never scheduled. **Single-host protection:** a private channel
  created on this node (its `CHANNELS` row has no `federated_from`, which
  only a federate writes) is never scheduled while its creator is still a
  member — this node may be its only host; checked by the removal hook, the
  boot re-evaluation and again at purge start. A deleted private channel
  gets a `deleted` row only when this node holds local data for it (a home,
  or a `CHANNEL_MSGS` / `CHANNEL_META_MSGS` row); otherwise the tombstone
  alone suffices, so a flood of deletes cannot grow the CF. Startup skips the
  topic of a channel with a row, and the chain-discovery / federate / create
  subscribe path no longer undoes a pending decision. A backstop pass every
  `lifecycle_check_interval_secs` re-applies the ids notified since the last
  tick and every channel held unsubscribed (point reads), and reads ONE
  bounded page (1024 rows) of the lifecycle CF from a rotating cursor on the
  blocking pool (a failed or panicked read reports back as an error page, so
  the scan never wedges) — never a whole-CF scan on the network event loop; the
  pending gauge is refreshed when a rotation completes.
- **Purge reaper** (`storage::channel_purge`, own task every
  `purge_interval_secs`, at most about `purge_batch_rows` deleted rows per
  pass, at most 16 purges started per pass). Start, under the membership lock
  with every condition re-checked: the row is a due `pending` row, the id is
  private, the `CHANNELS` row is Private or absent, the channel is not
  pinned, and (unless it is a genuinely tombstoned channel) no local member
  exists, the channel is not single-host protected, and no current member
  authenticated here since the row was written (`LOCAL_DM_USERS.
  last_active_ms`; such a member gets a home row, the pending row is deleted
  and the channel kept). Activity of a local home that is NO LONGER a member
  re-arms the row ONCE (`since = now`, deadline = now + grace, new
  serde-default row field `activity_rearmed`; the topic stays unsubscribed):
  a member wrongly removed by a replayed old kick or leave gets a second
  grace period for its healing sync to restore the membership (which cancels
  the row), while a voluntary leaver who keeps using the node has the
  channel purged after two grace periods instead of never. After that one
  re-arm, home-only activity no longer holds the purge back; member activity
  still cancels. One batch then deletes the `CHANNELS` row (and
  decrements `TOTAL_CHANNELS`) and flips the row to `purging`, capturing the
  channel's creator. The reaper reads one page (4096 rows) of the lifecycle
  CF per pass from a persisted rotating cursor
  (`private_channel_purge_cursor`), so no row beyond any cap is starved.
  Deleted, step
  by step: `CHANNEL_MSGS` with each message's `MESSAGES` envelope,
  `DELETION_MARKERS`, `EDIT_HISTORY`, `CHAT_REACTIONS`,
  `CHAT_REACTION_COUNTS`, `REPORTS` and `COUNTER_VOTES` rows;
  `CHANNEL_EDIT_DELETE_MSGS`, `CHANNEL_META_MSGS`, `CHANNEL_KEYS` and
  `CHANNEL_KEY_COMMITS` with their `MESSAGES` envelopes; `CHANNEL_MEMBERS`,
  `CHANNEL_MODERATORS`, `CHANNEL_PINS`, `CHANNEL_INVITES`,
  `CHANNEL_MEMBERSHIP_INDEX`, `PRIVATE_CHANNEL_KEYS`,
  `PENDING_CHANNEL_MEMBER_REMOVALS`; `CHANNEL_VERIFICATION`,
  `CHANNEL_BACKFILL_STATE`, `PENDING_CHANNEL_DELETES` and `pin_seq:{cid}`;
  per captured wallet (up to 4096, local homes first) `LOCAL_CHANNEL_FED`
  (which frees one of the wallet's 256 federation slots),
  `PRIVATE_CHANNEL_SYNC_STATE`, `PRIVATE_CHANNEL_SYNC_RESUME` and
  `CHANNEL_READ_STATE`; then `LOCAL_CHANNEL_HOMES` and finally the lifecycle
  row. `TOTAL_MESSAGES` and `TOTAL_CHANNEL_MESSAGES` are decremented.
  **Kept** (D5): `CHANNEL_ROLE_WATERMARKS`, `CHANNEL_BANS` and
  `CHANNEL_MUTES` (without them an old pre-kick invite would pass the join
  gate after a re-federation, and a ban or mute would be lifted), the
  `DELETED_CHANNELS` tombstone, and `NOTIFICATIONS` (own 30-day reaper).
  This applies to `no_local_member` purges; for a deleted channel
  `tombstone_channel` already cleared bans and watermarks, as before, and
  the tombstone blocks re-creation. `purge_batch_rows` is a soft cap: a
  message's side rows are deleted together with it, so a pass can
  overshoot; only a message with 4096 or more rows in one side column
  family is spread over several passes. Every pass writes
  its deletes, the counter decrements and the advanced step/cursor in one
  batch, so a crash or restart resumes where it stopped. A purge is
  abandoned (remaining data kept) if the channel's row is re-created while
  it runs. `purge_grace_hours = 0` disables purging entirely, including
  creator-deleted channels (operator opt-out; the topic is still
  unsubscribed).
- **Guards while a purge runs.** The router refuses, before storing,
  every envelope that targets the channel (Step 7f, reason
  `channel cleanup in progress, retry later`), including `ChannelCreate`,
  `ChannelLeave` and channel-scope `ChannelKeyEnvelope`s — except a
  `ChannelDelete` by the creator captured at purge start while the channel
  is not yet tombstoned, which writes the permanent tombstone (the purge
  continues and completes; later deletes are refused); re-creating the channel row is refused under the
  lock (router `ChannelCreate` apply, chain scanner, snapshot import);
  private-sync pages for the channel are dropped; and
  `POST /channels/{id}/federate` answers `503 channel cleanup in progress,
  retry later` (clients already treat 503 as transient) — but only to a
  caller that would be authorized to join (the creator or a wallet the
  purge captured, or a valid invite against the captured creator), checked
  after the pre-fetch join gate; anyone else falls through to exactly the
  path of any other unknown channel id (the bootstrap gate decides before
  anything is stored, and re-creation mid-purge is refused under the lock),
  so federate is no oracle for an ongoing purge. Once the purge has
  finished the channel federates afresh. A `pending` row does not block
  federate: that is the "member returns" case.
- **Private-sync resume cursor (`PRIVATE_CHANNEL_SYNC_RESUME`, new node-local
  CF, keyed like `LOCAL_CHANNEL_FED`).** The requester writes one row per
  applied page: phase, metadata and chat cursors, cumulative `Accepted`
  count, session count, the peer that issued the cursors, and the high-water
  mark of the last finished walk. The high-water mark advances ONLY to the
  highest `(timestamp, msg_id)` of an envelope this node verified and stored
  during the walk (`Accepted`, or a `Duplicate` byte-identical to the stored
  copy), per phase, clamped to now — never to a responder's cursor, so a
  hostile responder's empty final page cannot push it forward. An
  unfinished walk continues with ONE
  request to the SAME peer while it is connected, for at most 6 sessions in
  a row (row field `same_peer_sessions`); a cursor is never handed to
  another peer. Peer gone or that cap reached → a FANOUT continuation from
  this node's own verified position of the walk (`walk_hw`), never a peer
  cursor; the first responder becomes the new resume peer. The walk's
  position is abandoned (high-water mark kept, next trigger fans out) when
  the stored peer rejects the request's auth, or after 3 CONSECUTIVE
  stalled same-peer continuations (row field `stalls`). A session that took
  at least one verified envelope resets the stall count; one that only
  moved the cursor over zero envelopes (ForwardOnly-skipped rows) is
  neutral; anything else (`server_capped`, a failed or timed-out request,
  no cursor move, only unverifiable envelopes) is a stall — so a peer whose
  budget is still refilling does not cost the walk its position. A stall
  never refreshes `updated_at`, so `resume_ttl_hours` still bounds how long
  a peer that never serves can hold the walk. A high-water CATCH-UP (after a
  finished walk) becomes a FRESH walk from the first page once the last
  fresh walk started more than `resume_ttl_hours` ago (row field
  `fresh_walk_at`, set only by a fresh start; a row without it walks
  afresh), so rows a responder withheld before a mark are re-requested at
  least that often; an unfinished walk is never reset by this (it stays
  bounded by the `updated_at` TTL and the 50-session cap). For a
  ForwardOnly channel, a current member's fanout starts (any fanout start:
  fresh walk, fanout continuation or high-water catch-up; never a same-peer
  continuation) begin the chat phase at `min(own joined_at,
  earliest ChannelJoin recorded in its membership index) −
  catchup_overlap_hours` — only the requester's own stored membership, and
  no floor for the creator, a member without a recorded join, or a healing
  walk — so a long pre-join stretch the responder only skips is not
  re-walked by each fallback. A
  healing walk — for a wallet that is NOT a current member here, standing
  only through a `LOCAL_CHANNEL_HOMES` / `LOCAL_CHANNEL_FED` row — always
  starts fresh: the re-join it must recover may predate any mark. Completion is judged on the walk's cumulative
  `Accepted` count, so a walk that needs several budget refills now
  completes. After a finished walk, a catch-up starts at the high-water mark
  minus `catchup_overlap_hours`, with any peer. A row older than
  `resume_ttl_hours` (since its last update) or with 50 sessions in its walk
  is ignored and a fresh walk starts; a row that does not validate is
  treated as absent. No request is dispatched, and no row written, for a
  wallet with no stake in the channel here: neither a member nor holding a
  `LOCAL_CHANNEL_HOMES` / `LOCAL_CHANNEL_FED` row (a home whose membership
  a stale replay removed still runs its healing walk (from the first page
  each time; its row is kept for when the membership is restored)). Wire unchanged: a resumed first request
  is an ordinary continuation request.
- **Config.** New section `[private_channels]`: `purge_grace_hours = 168`
  (0 = never clean up, including creator-deleted channels; the topic is
  still unsubscribed; clamped to at most 8760), `lifecycle_check_interval_secs = 30` (clamped 5..=600),
  `purge_interval_secs = 300` (clamped 10..=86400), `purge_batch_rows = 5000`
  (clamped 100..=100000). New `[private_channel_sync]` keys:
  `resume_ttl_hours = 72` (0 = off, else clamped 1..=720) and
  `catchup_overlap_hours = 24` (clamped 1..=720). All are soft clamps (logged,
  never a startup failure); a config without them gets the defaults.
- **Metrics** (dashboard `MetricsSnapshot`): `private_channels_pending`
  (gauge), `private_channels_purged_total`, `private_channel_purge_rows_total`,
  `private_channel_unsubscribes_total`, `private_channel_resubscribes_total`,
  `private_sync_resumed_sessions_total`.

### Changed

- A private channel whose last local member is gone no longer stays
  subscribed and stored forever. After a purge the channel answers 404 on
  this node; a member who rejoined through a different node sees nothing
  here until they federate again (an unsubscribed node cannot see a remote
  rejoin).
- `LOCAL_CHANNEL_FED` rows are now deleted when their channel is purged.
- **Downgrade.** The three new CFs are node-local, not in snapshot
  `DOMAIN_CFS` and not droppable. 0.148.x opens the database unchanged
  (unknown CFs are tolerated since 0.143.0) and ignores them: it keeps
  every channel subscribed and records no local evidence. Upgrading again is
  detected through `private_lifecycle_chain_cursor` (stamped with every chain
  cursor advance): if another binary advanced the cursor, every pending
  deadline is re-armed to now + grace, and federations made meanwhile are
  re-seeded.

### Known limitations

- **Orphan `MESSAGES` rows.** `ChatReaction`, Pin/Unpin, Mute and Invite
  envelopes of a purged channel are stored but not indexed by channel, so
  the purge cannot find them. They stay behind: small, opaque and
  unreachable through any channel read. Also left: `CHANNEL_READ_STATE`
  rows of wallets that were neither a local home nor a member, per-wallet
  rows beyond the 4096-wallet capture, and superseded `CHANNEL_KEYS`
  envelopes whose index rows were evicted before the purge. Because the
  reaction and pin envelopes stay in `MESSAGES`, after a re-federation the
  same envelopes re-delivered by sync or gossip are `Duplicate`s and the
  derived rows the purge deleted (reaction counts, pins) are NOT rebuilt on
  this node. A per-channel index of auxiliary envelopes (`CHANNEL_AUX_MSGS`)
  would close this gap; not in this release. A `ChannelDelete` accepted
  during a purge (creator only) leaves its own small `MESSAGES` /
  metadata-index row behind if the purge already passed that step
  (unreachable: the channel is tombstoned).
- **Unlocked `ChannelCreate` merge (pre-existing).** The router's merge of
  an EXISTING `CHANNELS` row is an unlocked read-modify-write; one that read
  the row just before a purge started can write it back afterwards. The
  purge then abandons and keeps the remaining data (safe, but the channel is
  left partly purged until a later removal schedules it again).
- **High-water marks prove existence, not contiguity.** `hw` / `walk_hw`
  are the newest positions of verified envelopes a responder CHOSE to serve;
  rows it withheld before them are only re-requested by the next fresh
  walk (forced at least every `resume_ttl_hours` after a finished walk).
- **Healing walks never resume** (as in 0.148): a wallet that is not a
  current member here always walks from the first page.
- **Purge-time federate answers.** While a purge runs, an invite issued by
  a moderator can be answered 403 instead of 503 (the purge already deleted
  the moderator records the authority check needs), and a kicked or banned
  wallet that was captured as a local home sees 503 rather than its usual
  denial.
- **Deferred: two small orphans.** A channel-scope `ChannelKeyEnvelope`
  whose payload carries no `channel_id` is not caught by the Step 7f purge
  guard, so one arriving mid-purge can leave its rows behind the cursor;
  and the creator's one allowed `ChannelDelete` during a purge can itself
  remain as an unreachable row. Both are tiny and unreachable.
- **A left channel can take two grace periods.** A wallet that left a
  channel but keeps using this node re-arms that channel's cleanup once, so
  its data is purged after up to 2 × `purge_grace_hours`.
- **Very long walks.** A private-sync walk that needs more than 50
  budget-limited sessions against one responder (very roughly
  100,000-250,000 rows with the default 20k burst and 5k/h refill) is
  abandoned and restarted, so it still cannot finish.
- **Rows withheld before the high-water mark.** A catch-up only re-reads
  `catchup_overlap_hours` before the last finished walk's end. A row that
  reaches the responder later than that, or that a hostile responder
  withheld before ending the walk early, is only picked up by the next fresh
  walk (forced by the 50-session cap or the TTL).
- **No gap backfill without a federation row** (deferred to Phase E). The
  private-sync claim gate and retry sweep still look only at
  `LOCAL_CHANNEL_FED`, so a local member who created or joined the channel
  directly on this node is re-subscribed after returning but gets no
  automatic gap backfill.
- **Not scheduled: channels that lost their last local member before the
  upgrade.** Seeding only records current members, so such a channel has no
  local evidence and is kept as before.
- **Caps that keep a channel.** A channel with more than 10,000 members (the
  purge-start check cannot be completed) has its pending cleanup cancelled,
  and a channel with 1024 or more local homes always counts as having a
  local member. Both resolve to keep.
- **Old leave/kick ordering (pre-existing).** A late, older leave, kick or
  ban still removes a membership created by a newer join that was already
  applied (for example a federate followed by private sync replaying an old
  kick). The trigger is level-based, an in-flight sync defers the
  unsubscribe and the grace period absorbs it, but the ordering itself is a
  separate protocol audit item.
- **Unfinished walk vs. fresh-walk safety net.** The fresh-walk rule applies
  only after a walk finishes. While a walk is unfinished (bounded by
  `MAX_RESUME_SESSIONS` = 50), rows a hostile first responder withheld before
  `walk_hw` are not re-requested. No data is lost; live gossip is unaffected.
- **ForwardOnly floor and federation-stamped membership.** A responder whose
  member row came from its own federation (stamped with its clock, not a
  signed join) may serve rows older than this node's floor; this node does
  not fetch them. Availability only: the rows stay readable on that node.
- **Federate during purge start.** A federate that read the channel as known
  just before its purge started can write a `LOCAL_CHANNEL_FED` row after the
  purge's wallet step, stranding one of the wallet's 256 federation slots for
  that channel id. Nothing is subscribed or exposed.

## [0.148.1] - 2026-11-18

### Security
- **Synced envelopes can no longer be dated in the future.** Sync skips the
  drift check because history is old, but it also accepted envelopes dated
  years ahead. Several records are last-writer-wins on the envelope's own
  timestamp:
  - a `DeviceDelegation`'s becomes the device claim time, which decides
    against later L2 and on-chain revokes and the revocation tombstone;
  - a `ProfileUpdate`'s becomes the profile watermark;
  - a `DeviceRevocation`'s becomes the tombstone.

  A wallet-signed far-future envelope therefore won against every later
  write until that date (for example, a delegation planted by a compromised
  device survived its revoke). Every sync path now rejects an envelope dated
  more than `MAX_TIMESTAMP_DRIFT_MS` (5 min) ahead of the receiving node, the
  same bound the live and gossip paths already apply. Old envelopes are
  unaffected. In private-channel and channel sync, such a row marks the
  session as unverified (tainted), as any rejected row does. Runtime code.
- **Private-channel sync device claims are bounded the same way.** A device's
  `WalletAuthClaim` presenting a delegation dated beyond the drift window is
  refused. Before, `revoked_at < delegation_timestamp` let a revoked device
  with such a wallet-signed delegation keep authorising sync. Runtime code.
- **Rows stored before this release no longer outlast revokes.** A delegation
  or device registration dated beyond the drift window is ignored when
  building a private-channel sync proof. It also no longer counts as "newer"
  than an on-chain `revokeDevice`. Runtime code.

### Changed
- A node whose clock runs more than 5 min BEHIND real time now also rejects
  recent rows on sync, not only on the live path. Keep node clocks synced (NTP).

### Known limitations
- Rows dated in the future that were accepted through sync BEFORE this release
  stay stored. A peer serving one makes the requester's channel session
  "tainted", so the channel takes exponential backoff instead of the hourly
  in-sync recheck; this clears once the date passes. A far-future
  `DeviceRevocation` tombstone or delegation claim from that time keeps
  blocking re-delegation of that one device key (a fresh key works). Both
  need a wallet- or device-signed envelope, and new ingest is closed. Deferred:
  a responder-side serve filter or a one-time sweep, if any such row is found
  on a live node.
- A delegation the wallet signs for a FUTURE date T, but within T's own drift
  window at delivery, cannot be pre-revoked: once T arrives it is newer than
  any revoke issued before T. Closing this needs a per-key permanent revoke
  or a nonce in the claim.

## [0.148.0] - 2026-11-18

Anchored state v4: nodes now agree on their anchored roots. Live check of
0.147.x showed no height had become canonical since the test anchor at
9 992 356 — every node anchored its own scanner position on its own timer,
and the v3 root covered gossip-derived state (profiles, channel metadata,
memberships) that no two nodes hold identically.

### Changed

- **State root v4 is chain-only** (`ogmara-state-root-v4`, spec 02 §7).
  It covers a new scanner-owned chain mirror, `anchored_state`, with three
  subtrees: users `{address, public_key}`, channels
  `{channel_id, creator, slug}`, delegations
  `{created_at, device_key, expires_at, permissions, revoked_at, user}` —
  canonical JSON, only fields the scanner and the SC views report
  identically. Gossip state left the root (it is authenticated by its
  authors' signatures); the channel-members subtree is gone. The mirror is
  written only by the chain scanner and the repair sweep, never by gossip
  or the API. Registration/creation times are not leaf fields: the SC only
  records them since 0.6.1.
- **Shared anchor heights.** `[anchoring] interval_seconds` is rounded to
  the nearest divisor of 24 h (1, 2, 3, 4, 6, 8, 12, 24 h; logged at
  startup) and anchor heights are exactly the multiples of
  `900 × hours` blocks, so every node anchors every 24 h boundary and nodes
  with overlapping intervals meet more often. The anchor-overdue alert uses
  the rounded interval.
- **Seal at the boundary.** The chain scanner stops each batch at the next
  boundary and, once that block is applied (and nothing after it), seals the
  mirror into a checkpoint — before the cursor moves, so a crash re-seals.
  A catching-up node skips boundaries older than two intervals. A height
  is never re-sealed (its root may already be submitted), and a failed seal
  only costs that height its anchor — it never stalls the scanner. The anchorer
  no longer picks a height: it submits the newest sealed checkpoint above
  its last submission (persisted; a height the SC refuses as already
  submitted or below the floor is marked done). The manual trigger follows
  the same rule.
- **Checkpoints store values** (format v2): `/api/v1/state/proof` serves
  the value sealed at that height, so `409 record_changed` is gone;
  `subtree=channel_members` answers `400`. The private-channel refusal is
  gone too — the mirror holds only on-chain channels. 0.147.x checkpoints
  are purged at startup.
- **Snapshot manifest v2 is chain-only.** A snapshot carries the sealed
  `anchored_state` rows of one height (newest canonical-confirmed, else
  newest). The receiver checks every row is canonical and filed under its
  own key, recomputes the v4 root and requires the SC's FINAL canonical
  root at that height (escalation-aware) — then derives the chain-owned
  `users`/`channels`/`delegations` rows; profiles, channel metadata and
  memberships come through the signed sync paths. Nothing unverified is
  imported any more (previously the gossip rows rode along, and a v3 root
  that never matched let the check fall through to the skip flag).
  Derived users carry `registered_at = 1` ("registered, time unknown"; no
  reputation age credit). v1 and v2 peers ignore each other.

### Added

- **Repair sweep** (`chain::anchored_repair`): keeps the mirror complete
  and correct against the SC. Candidates: every channel id up to
  `getStats`, the scanner's `delegations` rows (existing ones re-checked
  every round — a missed revoke must not survive), wallets in `users`, and
  **other nodes' sealed mirrors** — one connected peer per round, streamed
  over the snapshot protocol in the background one chunk at a time (signed
  manifest, canonical rows, diffed on the fly; 64 MiB / 8 MiB-per-chunk
  caps, 5 min deadline), never trusted: every row it holds differently
  becomes a candidate (≤ 1000 per round; channel ids beyond the SC's count
  are dropped). **Every repair write needs two SC sightings of the same
  value with no scanner write to that row in between** (the scanner reports
  every mirror key it writes; a row that went A → B → A does not count as
  unchanged): a working tick first
  checks the Klever node has reached our cursor (a lagging node would roll
  a correct row back); the first sighting is stamped with the node's block
  nonce (`/node/overview`, read after the value); the write happens on a
  later sighting once the scanner cursor is 10 blocks past that stamp — the
  scanner then provably missed that change, so the write holds for every
  later seal and nodes converge deterministically.
  This inserts registrations this node never saw at all and corrects
  missed key updates, transfers and revokes. A confirmed revoke the scanner
  missed is applied like the scanner's own revoke (see Security).

  A budget of 4 Klever calls per 30 s tick (all counted, failed ones too; a
  step in progress may finish, at most 7) through the
  scanner's own request pacing, only while the scanner is at a tip polled
  within 2 minutes (a frozen cursor during an API outage stops it); a
  `node_url` that keeps lagging the scanner is warned about after ~10 min.
  Assumption: `/vm/hex` and `/node/overview` answers come from one Klever
  backend whose nonce only grows; a stale backend could at worst make a row
  flap until the next round.
  Before the first pass, peer candidates alternate with the local phases. After a
  full round the sweep rests 30 min (not before the first clean round).
  Unregistered wallets are cached as negative for 7 days. A failing item is
  skipped and revisited next round — nothing is counted. On upgrade (and
  after `db drop-cf anchored_state`) the first clean round of the local
  phases fills the mirror and sealing waits for it; an unconfirmed
  observation of the local phases keeps a round unclean, peer candidates
  never do; until then only
  wallets the scanner recorded as registered are `users` candidates, so a
  flood of unregistered rows cannot delay it. New SC view clients:
  `getUserPubKey`, `getChannelSlug`, `getDelegation` (only the documented
  "not found" `require!` maps to `None`; any other VM error is retried),
  the node's `/node/overview` nonce, and an escalation-aware
  `get_final_canonical_anchor`.
- **Downgrade round-trip detection.** The scanner records how far it has
  written the mirror (`anchored_mirror_cursor`); if that is behind the chain
  cursor at startup (an older release ran in between), the mirror counts as
  unmigrated again until a clean repair round.
- `anchored_state` and `anchored_repair` column families, both droppable
  by `ogmara-node db drop-cf` (dropping the mirror restarts the migration).
  Rolling back to 0.147.x: also drop `state_checkpoints` (0.147.x cannot
  read the v2 rows), `anchored_state` and `anchored_repair`.

### Removed

- `chain::anchor_verify` (the v3 snapshot anchor check) and the
  CF-iterating snapshot builder.

### Security

- **Snapshot manifests: the declared chunk sizes must fit the receiver's
  byte cap** (shipped runtime code). Only the producer's `total_bytes`
  claim was checked, so a manifest claiming 1 byte could list thousands of
  128 MiB chunks (a decompression-bomb OOM) — reachable at bootstrap
  before, and on every repair round with the peer mirror fetch. Now the sum
  of the chunks' declared uncompressed sizes — what is actually decoded —
  is bounded too; repair fetches are additionally capped at 64 MiB total and
  8 MiB per chunk and streamed one chunk at a time.
- **An on-chain `revokeDevice` now stops the device authenticating**
  (shipped runtime code; the gap predates this release). The chain scanner
  only set `active = false` on the `delegations` row, but authentication
  resolves devices through the device→wallet map, so a device revoked
  on-chain kept acting for its wallet. The scanner's revoke now removes the
  mapping and writes the revocation tombstone (`IdentityResolver::
  revoke_device_from_chain`, owner-checked, milliseconds) like an L2 or API
  revoke — last writer wins, so a device re-registered AFTER the revoke
  keeps its newer mapping, and a replayed chain delegation never lowers a
  newer same-wallet claim (a catching-up node keeps an L2 re-registration it
  received first). The repair sweep does the same for a revoke the
  scanner missed (before writing the mirror row, so a failure is retried);
  on upgrade its first pass therefore also unmaps devices revoked on-chain
  before 0.148.0 that were never re-registered. A chain delegation is now
  refused only by a strictly newer tombstone, so a revoke and a
  re-delegation in the same block both take effect.
- **A device revoke takes effect in every component at once** (shipped
  runtime code; predates this release). `IdentityResolver` clones (API,
  router, network, scanner) each held their own copy of the device→wallet
  cache, so a revoke through one left the mapping cached in the others until
  restart. The cache is now shared by all clones.

## [0.147.1] - 2026-11-17

### Fixed

- **Chain scanner applied events newest-first.** The Klever API lists
  transactions newest-first and the scanner applied them in that order, so a
  key update sharing a scan range with its registration ran first, hit
  "unknown user" and was dropped. Events of a range are now collected and
  applied in chain order: blocks ascending; inside a block the listing order
  reversed, with one sender's events re-ordered by their nonce (exact for a
  sender, while the API's in-block order is undocumented). When a dense
  range is subdivided, its collected events are dropped and re-collected per
  half.
- **Chain events no longer lost silently.** A failed `getChannelBySlug`
  lookup skipped the `ChannelCreated` event for good, and any other event
  error was only logged while the cursor moved on. A failing event now fails
  its range, which is retried until it succeeds: rate limits, Klever outages
  or lag, and storage errors. A long fault pauses the scanner, which the
  sync-lag alert reports, but loses nothing. Only conditions retrying cannot
  change (a malformed `channelCreated` event log) are recorded as a scan gap
  right away. Scan gaps are deduplicated by range, so retries no longer
  inflate the lifetime gap-blocks counter.
- **`ChannelCreated` reads its channel id from the transaction's own
  `channelCreated` event log** (Klever node
  `/transaction/{hash}?withResults=true`) instead of the `getChannelBySlug`
  view. A call the node reports as failed (non-zero `Result`/`ResultCode`)
  created no channel and is skipped; a transaction the node does not have
  yet is retried; only events emitted by the Ogmara contract count, and a
  successful call without one is recorded as a scan gap (never silently
  skipped). The resolution cache is keyed by transaction, not by slug, so
  a reverted duplicate-slug `createChannel` can never inherit the original
  channel's id (and overwrite its creator). `[klever] node_url` must point at a node
  that serves transaction history (node.testnet / node.mainnet do).
- **A Klever API error inside a 200 response no longer reads as an empty
  page.** It ended the range and moved the cursor past it. The scanner also
  skips any listed transaction whose `resultCode` is present and not `Ok`.
- **Corrupt local rows no longer fail chain events (which would now retry
  forever).** `DeviceRevoked` on a corrupt delegation row rebuilds it as an
  inactive record — revocation always wins; `DeviceDelegated` treats a
  corrupt device→wallet mapping as "no signed row".
- **Rate limits are detected by HTTP status, not by message text.** The
  scanner matched "429" anywhere in an error message, and messages carry
  user-chosen data — a channel slug like `chan-429` could have made it back
  off forever. The former `getChannelBySlug` lookup also never checked the
  HTTP status, so a 429 surfaced as a JSON parse error.
- **Scanner stops 10 blocks short of the tip.** `block/list` can report a
  block whose transactions `transaction/list` has not indexed yet; scanning
  right up to it advanced the cursor past events that were not visible yet.
  The dashboard's sync lag now shows at least 10 blocks (alert threshold
  default: 100).
- **Reputation `account_age_days` was ~56 years for every registered
  account.** `registered_at` is unix seconds but was subtracted from a
  millisecond clock, which also maxed the age part of every trust score.

### Security

- **`libz-sys` 1.1.31 → 1.1.33 (RUSTSEC-2026-0544, heap buffer
  overflow).** Shipped runtime code: it is the zlib binding `librocksdb-sys`
  links for compression. Lockfile-only bump via `--precise`; no other
  dependency moved.

## [0.147.0] - 2026-11-14

### Added

- **State inclusion proofs: `GET /api/v1/state/proof` (spec 03 §3.6,
  spec 02 §7).** Proves that a user, channel, delegation or
  channel-membership record is part of the state root this node anchored
  on-chain. The response carries the record's value, its index, the
  sibling path and the four subtree `(count, root)` pairs; a client checks
  the proof is about the record it asked for, rebuilds the anchored root
  and compares it with the canonical root on-chain (sdk-js 0.69.0
  `verifyStateProofOnChain`), so the node is not trusted. Public; served by
  nodes with `[anchoring] enabled`.
- **Anchored state checkpoints.** After each successful anchor broadcast
  the node stores the keys and leaf hashes the root commits to in the new
  `state_checkpoints` column family (newest 4 heights, plus the newest one
  whose root the divergence watcher saw match the canonical root;
  node-local, not in snapshots). Proofs default to that canonical-confirmed
  height (`canonical_confirmed` in the response is a hint only).
- `ogmara-node db drop-cf state_checkpoints` for rolling back to a release
  before 0.143.0 (0.143.0+ opens column families from newer releases).

### Changed

- The state root is computed in one place (`Storage::compute_state_checkpoint`,
  keys collected only when a checkpoint is stored); the anchorer and
  `/admin/state/latest` both use it. The root format is unchanged (v3); an
  independent recomputation test still matches, and a known-answer test
  now pins the format going forward.
- `crypto::merkle`: the unused `MerkleProof`/`build_proof` (which stopped at a
  subtree root and could not reach the framed state root) are replaced by
  `tree_levels`, `inclusion_path`, `frame_state_root` and a reference
  verifier. Docs no longer claim a per-channel message subtree.

### Security

- Proofs for private channels and their memberships are refused (403
  `private_channel`), and unknown or deleted channels fail closed: a public
  membership proof would reveal who is in a private channel.
- A record that changed after the checkpoint is refused (409
  `record_changed`) instead of being "proven" with a value the node no
  longer holds.
- Proof trees are built one at a time node-wide; a request that needs a build
  while another runs gets 503 `busy` instead of parking a blocking thread,
  so rotating heights and subtrees cannot tie up the blocking pool. The
  default height's trees are evicted from the proof cache last, so clients
  cycling explicit heights cannot push them out.

## [0.146.0] - 2026-11-14

### Added

- **Outbound onion dialing (onion Phase 2, spec 13 §6.4.1).** With
  `[network.tor] enabled = true` the node now dials `/onion3/...`
  multiaddrs from the SC registry, the peer book and `bootstrap_nodes`
  through the local Tor SOCKS proxy. The new
  `network::onion_transport::OnionTransport` wraps the existing SOCKS5
  dialer as a libp2p transport, and the stream is upgraded with Noise +
  yamux exactly like TCP, so the remote peer is authenticated by its
  libp2p identity (a wrong `/p2p` id fails with `WrongPeerId`). Before
  this, onion addresses were discovered and persisted but every dial
  failed with "multiaddr not supported". Startup logs
  `Outbound onion dialing enabled via Tor` when armed.

### Changed

- `network::tor` no longer carries a module-wide `allow(dead_code)`;
  `with_connect_timeout` is test-only.

### Removed

- `Socks5Dialer::proxy_addr` (no callers).

### Fixed

- **SC discovery stored a different address for multi-address peers on
  every refresh.** The peer book keeps one address per peer, but discovery
  wrote each published multiaddr in turn, so the last one won and the value
  flipped on each hourly refresh (tcp → quic → tcp…), re-triggering a
  redial of the whole book every time. With an onion address published
  last, nodes without Tor could no longer reach a dual-stack peer through
  the SC tier. Discovery now stores the first clearnet address and falls
  back to onion/i2p only for peers that publish no usable clearnet one.
  The Identify path uses the same ranking (it previously kept whichever
  address the peer's unordered set listed first, which could be its
  onion address), and an address that differs from the stored row only by
  its `/p2p` suffix no longer counts as a change. A connected peer whose
  Identify address differs from its published one (e.g. IP vs DNS form)
  can still have its row rewritten once per hourly SC refresh; the
  follow-up redial skips it because it is connected.
- **Peer-book redials re-dialed connected peers.** `dial_persisted_peers`
  used a bare `dial(Multiaddr)` (`PeerCondition::Always`); it now dials by
  the peer id from the row key and skips peers that are connected or
  already being dialed. The comment claiming libp2p dropped those dials was
  wrong.
- The SOCKS5 handshake timeout for onion dials is now 60 s per round trip
  instead of the dialer's 5 s default (Tor answers CONNECT only after the
  rendezvous circuit is built, typically 5-30 s), and a whole onion dial is
  capped at 90 s.

### Security

- The onion transport accepts only `/onion3/<addr>` optionally followed by
  one `/p2p/<peer_id>`; anything else is left to the clearnet transports,
  which never accept `/onion3`. Onion targets can therefore leave only
  through the loopback SOCKS proxy, are never resolved locally, and never
  fall back to a direct connection. With Tor disabled the transport refuses
  every address (the previous behaviour).
- In-flight outbound dials are capped at 128 (`max_pending_outgoing`), so
  addresses advertised by hostile peers cannot pile up unbounded dials or
  Tor circuits. A reconnect dial refused by that cap is retried after 30 s
  without counting toward the 10-attempt limit, so saturation cannot evict
  healthy peers from the peer book.
- `classify_transport` recognises onion/i2p only as the first protocol. A
  substring match let `/ip4/<private>/tcp/80/onion3/...` pass the SSRF guard
  as "onion". Real I2P addresses (`/garlic64`, `/garlic32`) now classify as
  `i2p`; the old `/garlic/` check never matched them, so they showed as
  `unknown` in `bootstrap-candidates`.
- Tor is used only for onion addresses. Dials to clearnet multiaddrs stay
  direct, so enabling Tor does not hide the node's IP from clearnet peers
  (now stated in the docs).

## [0.145.0] - 2026-11-14

### Security

- **libp2p-gossipsub 0.50.0 → 0.50.1** (RUSTSEC-2026-0534, runtime): a peer
  could grow the gossipsub backoff table without bound by sending PRUNE
  messages for topics the node never joined. Reachable by any mesh peer.
- **quinn-udp 0.5.14 → 0.5.16** (RUSTSEC-2026-0538, runtime): the QUIC
  receive loop could spin on a truncated datagram.
- **rustix 1.1.4 → 1.1.6** (RUSTSEC-2026-0486, unsound xattr helpers,
  transitive). All three are lockfile-only, semver-compatible
  updates; `cargo audit` reports 0 vulnerabilities. The remaining
  unmaintained/yanked notices (`core2`, `paste`, `pin-utils`, `spin`) are
  transitive and have no replacement upstream yet.

### Changed

- The node now builds with **zero compiler warnings** (previously ~60, nearly
  all dead code). Unused code was removed; code that is deliberately staged
  ahead of its wiring is now marked with an explicit `allow(dead_code,
  reason = …)`: the SOCKS5 Tor dialer (onion Phase 2), Merkle inclusion
  proofs (spec 03), the governance tally SC views, the spec'd per-tag news
  topic and the `reply`/`dm` notification types. Helpers only tests use are
  now `#[cfg(test)]`.
- The channel pin cap uses `MAX_PINS_PER_CHANNEL` instead of literal `10`/`11`
  in the router and `Storage::get_pin_count` (behavior unchanged, spec 07
  "max 10").
- The reconcile protocol name is built by `reconcile::protocol_string` in one
  place instead of being duplicated in the swarm setup (same string).
- Snapshot bootstrap logs how many anchors were checked once the anchor
  verifies against Klever.
- `[ipfs] gateway_url` is documented as currently unused (media is fetched
  through `api_url`); the key is still accepted so existing configs load.

### Removed

- Dead code with no callers: `Storage::cleanup_old_notifications` (the
  retention reaper replaced it), the private-channel-anchor accessors (the
  `private_channel_anchors` column family stays declared so existing
  databases open), `set_follower_counts`, `NetworkService::publish`,
  `IpfsClient::gateway_url_for`, the `getNodeLastAnchorAt` /
  `getUserRegisteredAt` view wrappers, `PresenceError::PeerIdMismatch`,
  unused WebSocket server frame variants, the unused Merkle tree node type,
  and SC event fields that were parsed but never read (including a
  `ChannelCreated.channel_id` that was always a placeholder `0`).

## [0.144.0] - 2026-11-11

### Security

- **Private channel names no longer reach the push provider.** A mention or
  reply push text is rendered by FCM/APNs, but the node sent the channel name
  to the push gateway for every channel type, so a private channel's name
  appeared as "New mention in #name" on Google/Apple servers. The node now
  includes `channel_name` in the gateway trigger only for mention/reply in a
  PUBLIC or READ-PUBLIC channel with an id below `PRIVATE_CHANNEL_ID_FLOOR`
  (checked against stored metadata, failing closed when it is missing); every
  other case sends `null` and the gateway shows generic text. The in-app
  notification record is unchanged. Run push-gateway 0.9.0+ first; an older
  gateway shows "New mention in #unknown" for these.
- **Notification WebSocket frames are recipient-only** (mentions, news-comment
  mentions and public-channel invites). The `notification` frame
  for a mention went to every connected socket, including anonymous ones,
  with the channel id/name and author (only a private channel's preview was
  redacted), revealing that a wallet was mentioned and, for a private channel,
  its name; a news-comment mention (no channel id) additionally leaked the
  comment preview, even for a Followers-only post. The frame has no recipient
  field, so nothing could filter it client-side. It is now delivered only to
  the mentioned wallet's authenticated connections for every channel type
  (previews stay blanked for non-public channels). No shipped client reads
  these frames (they use the persisted notifications API), so nothing
  user-visible changes.

## [0.143.0] - 2026-11-02

Node-side **key-epoch arbitration** for channel-scope `ChannelKeyEnvelope`s
(0x61). Until now every `(scope, target, device, epoch)` wrap was
first-write-wins **per device**, so two members establishing the same
epoch concurrently each won some devices and the channel was permanently
forked for that epoch (reproduced by the Phase-2 client audits with all
three client protocols). The node now records ONE winning key commitment
per channel `(scope, epoch)` and refuses or supersedes everything else.
This is a coordinated, ONE-WAY change: the new clients (sdk-js 0.67.0 and
the held web/desktop/mobile releases) require it, and rolling back to 0.142
needs an operator step and loses arbitration (see Deploy notes and Known
limitations).

### Added

- **`key_commitment` / `key_ts` on `ChannelKeyEnvelopePayload`**, appended
  at the END of the struct (`#[serde(default, skip_serializing_if)]`) so the
  positional (array) form of pre-0.143 envelopes still decodes. Clients
  compute `key_commitment = keccak256("ogmara-chankey-commit-v1" ||
  key_scope || epoch_be8 || key_ts_be8 || channel_key)`; `key_ts` is the
  per-key constant establishment time (ms). `key_ts` is bound into the hash
  so a candidate key is identified by the PAIR `(key_ts, key_commitment)`
  and cannot be re-ranked by editing `key_ts` alone (audit B2: without it,
  re-publishing a known commitment with an earlier `key_ts` could supersede
  the real wraps of that very key — silent message loss). Channel scope
  only: both or neither, commitment
  not all-zero, `0 < key_ts <= envelope.timestamp` (else `400
  key_commitment_invalid`). Ignored for DM scope.
- **Arbitration (router Step 7h)**, per channel `(scope, epoch)` state
  `none | legacy | arbitrated(pair)`. Rank = `(key_ts, key_commitment
  bytes)`, LOWEST wins:
  - **freshness (content-only, uniform at create AND supersede):** an
    envelope with `envelope.timestamp - key_ts > 15 min` → `400
    key_ts_stale`, UNLESS its pair is exactly the current winner (late
    covers of an established key may still join). It depends only on the
    envelope, so every node reaches the same verdict (audit B1: the draft
    applied it only to supersedes, so one node could record a back-dated
    pair as first winner while another refused it — a cross-node fork);
  - none + pair → record `arbitrated(pair)`, store the wrap. A NEW epoch
    must be at most `max(highest known epoch, private key_epoch_floor) +
    256` (`400 key_epoch_too_far`) — the same wide sanity bound as before
    0.143 (no near-`u64::MAX` epochs), now checked under the key lock in
    Step 7h. A tight `+2` bound was tried in round 2 and REVERTED (round-3
    audit B2): its inputs are node-local and key envelopes are never
    backfilled, so a node that federated a channel late or missed two
    rotations refused every later honest rotation forever — and it did not
    even stop pre-squatting (a member can ratchet one epoch at a time);
  - the winning pair → store the wrap (another target of the same key).
    Every `(target, device, epoch)` slot is **write-once** (first write
    wins) — also against the winner's own author. (A "winner's author may
    replace a squatted slot" rule was tried in round 1 and REVERTED: on a
    lagging node the recorded winner author is whoever first delivered the
    public pair there, so the rule let a copier overwrite honest wraps.)
  - any other pair (including the same `C` with a different `key_ts`) →
    SUPERSEDE only if it ranks strictly better AND `now < recorded_at +
    120 s` (finality horizon; `recorded_at` is when this node first
    arbitrated the epoch and is never extended by a supersede). Nothing
    else influences the outcome — an earlier round-1 rule that refused a
    commitment superseded before was REMOVED because it made the winner
    depend on which envelopes a node happened to see (round-2 audit W-A);
    `superseded` is kept for forensics only. Every wrap at that epoch whose
    `(key_commitment, key_ts)` differs is deleted (status-checked scan; if
    the scope holds more rows than its cap the supersede fails closed
    instead of under-deleting). Otherwise → **409 conflict**. The winner
    only ever moves to a strictly better pair (no oscillation); every wrap
    carries the full rank, so the outcome is independent of gossip order
    (pinned by an exhaustive all-orders test).
  - **sync / backfill ingestion** (no drift check, no rate limit) accepts
    ONLY wraps of the already recorded winner; everything else →
    `key_sync_not_winner` (round-2 audit W-C: a responder must not replay
    an old pair onto victim nodes). In practice no sync protocol carries key
    envelopes at all: reconcile refuses them in its pre-check, the
    identity / news / DM / private-channel syncs allow-list their own
    types, and federation replays only `ChannelCreate`/`ChannelUpdate`.
    (A round-5 "sync may supersede" rule was unreachable for exactly that
    reason — and would have allowed unbounded supersedes if ever wired — so
    it was removed in round 6.)
  - `legacy` (an epoch whose `CHANNEL_KEYS` rows predate 0.143) → the old
    first-write-wins, nothing arbitrated. **STRICT policy:** a
    commitment-less envelope is accepted ONLY at a legacy epoch; at
    none/arbitrated it gets `400 key_commitment_required`.
  Hot-path cost under the node-wide `channel_key_envelope_lock` (round-2
  audit W-D): cheap point reads and content checks run first; legacy
  detection and the cap check iterate KEYS only (values are copied only on
  a supersede); once the migration's Phase A has run, legacy detection and
  the max-epoch lookup need no scan at all; the old 8192-row
  `max_channel_key_epoch` scan in Step 7c is gone. Measured on a scope
  with ~4000 rows (release build, before → after): new slot 853 µs →
  623 µs, already-present 10 µs → 9 µs, conflict 5.1 µs → 4.2 µs; with
  Phase A complete the new-slot path no longer scans for legacy rows.
  The whole decision runs under `channel_key_envelope_lock` and commits ONE
  `WriteBatch`: commit row + supersede/eviction deletions + `CHANNEL_KEYS`
  put + `MESSAGES` put + `TOTAL_MESSAGES` merge (the generic Step 8 store
  and the Step 8b apply arm are skipped for channel scope; DM scope is
  unchanged). Legacy epochs are also detected lazily (rows at an epoch with
  no commit row), so correctness never depends on the migration below.
- **New column family `channel_key_commits`** (`key_scope ++ epoch_be8` →
  `{c, key_ts, author, msg_id, recorded_at, state, superseded[≤4]}`), plus
  a per-scope meta row (`{evicted_below}`). Node-local derived state, NOT in
  snapshot `DOMAIN_CFS`. At most **512 epoch rows per scope**; past that the
  lowest epoch is evicted and every epoch at or below it is refused from
  then on (`400 key_epoch_evicted`) so an evicted epoch can never fall back
  to first-write-wins.
- **`CHANNEL_KEYS` records** gain `key_commitment`, `key_ts` (channel
  scope) and `msg_id` (both scopes).
- **`RouteResult::KeyConflict`** with every exhaustive match updated:
  gossip → `Ignore` (policy, no peer penalty; the verdict mapping is now the
  pure, unit-tested `network::gossip_acceptance_for`), sync / backfill /
  identity-, news-, dm- and private-channel-sync → treated like `Rejected`.
- **409 JSON body** `{"error":"key_commitment_conflict","channel_id",
  "epoch","state","winner":{"key_commitment","key_ts","author","msg_id",
  "final"}}` on every message-submitting endpoint — deliberately distinct
  from the plain-text duplicate 409 `"message already exists"` (which still
  means "stored").
- **`key_status`** (`"stored"` | `"already_present"`) on the `POST
  /api/v1/messages` success body for channel-scope key envelopes.
- **`GET /api/v1/channels/{id}/key-commitment?epoch=N`** (authenticated,
  member-only, 404 otherwise; `epoch` omitted = highest known):
  `{channel_id, epoch, state: "none"|"legacy"|"arbitrated", key_commitment,
  key_ts, author, msg_id, recorded_at, final, finality_ms: 120000}`.
- **`GET /api/v1/keys/{scope}?…&proof=1`**: the record additionally
  carries `signed_envelope` (base64 of the original signed envelope from
  `MESSAGES`) and `device_claim` (the dual-signed delegation evidence, same
  shape as `member-proofs`) when it was signed by a delegated device, so a
  client can verify WHO published a wrap instead of trusting the node's
  derived record. `null` for rows with no recoverable `msg_id`.
- **`/api/v1/health` `features: ["key_commitment_v1"]`** — clients refuse to
  establish private-channel epochs on nodes without it.
- **`ogmara-node db drop-cf channel_key_commits`** — offline maintenance
  for the rollback runbook (see Deploy notes).
- **Boot migration** (sentinel `migration_key_commits_v1`; Phase A sets
  `migration_key_commits_legacy_rows_v1`; Phase B logs progress with an
  ETA every 500,000 `MESSAGES` rows): writes `legacy`
  commit rows for every existing channel `(scope, epoch)` (re-checked under
  the key lock — never overwrites an arbitrated row, never re-creates an
  epoch the per-scope cap evicted) and back-fills `msg_id` into existing
  channel-scope `CHANNEL_KEYS` records by streaming `MESSAGES`. A match
  needs the same wrap (`eph_pub`/`nonce`/`wrapped`) AND the same
  `timestamp` AND the envelope author (device resolved to its wallet) equal
  to the record's `author` (audit W1: matching the wrap alone let anyone
  re-sign a copy of a public wrap and have THEIR envelope served as the
  record's `proof=1` evidence). At most 5,000,000 `MESSAGES` rows
  per boot with a persisted resume cursor; any error is logged and boot
  continues; the sentinel is set only on full success.
- **Cross-implementation fixtures** `tests/fixtures/epoch-arbitration/`
  (`vectors.json` + README): commitment KATs (the sdk-js / spec §8.1
  vectors `8016166a…a5d4` and `bcd39e59…8d32`), the rank constants, and signed winner / rival /
  commitment-less envelopes whose payload bytes reproduce sdk-js's
  `@msgpack/msgpack` map encoding, each outcome asserted against the router.
- Tests: arbitration state machine, superseded-history cap, commit-row cap
  and eviction horizon, scope-full, private floor, DB reopen persistence,
  a 12-thread hammering test converging on exactly one commitment,
  migration incl. budget-capped resume and idempotence, full-pipeline
  key_status / conflict / validation codes, DM-scope passthrough, 409 JSON
  vs plain duplicate 409, 400 JSON codes, 429 `retry_after_ms`, the
  key-commitment membership gate, `proof=1` with a device-signed wrap,
  `/health` features, JS map + legacy/full array-form decoding, gossip
  verdict mapping.
  Round 6 added: sync outcomes never cached (sync-then-live of the same
  envelope is evaluated normally), `key_ts_stale` not cached, a cached
  refusal replays the same code without consuming budget, the forced
  bucket prune is gated to once per second, seen-cache entry sizes pinned,
  and sync accepts winner wraps only.
  Round 5 added: replayed already-present / conflicting wraps no longer
  burn the victim's gossip bucket or local window (auditor reproductions,
  inverted), seen-cache bound + TTL, REST does not relay already-present
  wraps, a full gossip-bucket map still admits tracked wallets — and a
  third mutation pass including the auditor's surviving mutants.
  Round 4 added: gossip token buckets (2x-window burst admitted, flood
  refused, refused checks create no entries), already-present wraps not
  stored or relayed, unclean-DB drop-cf message, default-options open
  after drop-cf, peek/refusal map hygiene and 60 s scope-window pruning.
  Round 3 added: `db drop-cf` keeps every row with WAL-resident merges
  (counters, all messages, all key rows), wide epoch bound never wedging a
  fresh / lagging node, lowest-epoch-first eviction letting rotation fit
  past junk at the current epoch, gossip key envelopes bypassing every
  per-wallet budget, refused attempts consuming no slot, short TTL of
  per-scope buckets — and a mutation pass (13 mutations of the round-2/3
  guards, all killed by the suite).
  Round 2 added: exhaustive all-arrival-orders winner test (120 orders),
  late cover at `none`, sync-path winner-only (storage + router + reconcile
  pre-check), floor rotation, corrupt scope meta fails closed, incomplete
  supersede fails closed, write-once slots against a different author,
  `db drop-cf` (allow-list, lock, sentinels cleared), per-(wallet, scope)
  budget, and an ignored lock-hold benchmark
  (`cargo test --release lock_hold_bench -- --ignored --nocapture`).
  Audit round 1 added: uniform `key_ts_stale` incl. late winner wraps,
  pair identity (same C / different `key_ts`), forged-copy-proof msg_id
  back-fill, eviction horizon vs Phase-A re-creation, legacy
  `final: true`, `retry_after_ms` = window end + 1, opening a DB with an
  unknown column family, and the new KATs (cross-checked against
  `@noble/hashes`).

### Changed

- **Rate limit for key envelopes (0x61), exact semantics:**
  - LOCAL ingress (this node's API / WebSocket) uses the fixed windows
    below. GOSSIP uses wider TOKEN buckets instead (round-4 audit W1 — a
    round-3 full exemption let one member fill every node's scope within
    seconds): per wallet capacity **720, refilling 4/s**; per (wallet,
    channel scope) capacity **180, refilling 1/s**. A home node's fixed
    60 s window admits at most 2x its limit in any 60 s span (480 / 120),
    so an honest burst a home node accepted is never refused by a peer;
    they only bound floods from a member that bypasses its home node.
    Checked after authorization (only members' envelopes create bucket
    entries; ≤ 200,000 tracked, buckets that have refilled are pruned at
    least every 60 s); both checked before either is consumed; a refused
    envelope consumes nothing and is simply not accepted or relayed
    (gossipsub `Ignore`). SYNC / backfill stays exempt (it only accepts
    wraps of the recorded winner). A full map still admits wallets it
    already tracks; only new keys are refused, after a forced prune that
    runs at most once per second. A wallet whose clients use
    SEVERAL home nodes at once can exceed a peer's gossip bucket — wraps
    beyond it are lost on that peer.
  - Local fixed-window buckets: **240 per minute per wallet** (new `RateCategory::
    KeyEnvelope`, ALL 0x61 — channel and DM scope; both were in the shared
    `Other` 100/min) and, for channel scope, **60 per minute per (wallet,
    channel scope)**, so one wallet cannot spend its whole budget on a
    single channel's lock-protected scope.
  - Fixed windows: a window starts at the first counted message and resets
    once `now - start > window_ms` (strictly greater). Both buckets are
    checked before either is counted, and a refused (429) attempt consumes
    NOTHING. Every other outcome after Step 6 (accepted, 400, 409) has
    consumed one slot in each applicable bucket.
  - Refused → `429 {"error":"rate_limited","retry_after_ms":N}` with
    `N = start + window_ms + 1 - now` (≥ 1) of the latest-resetting
    exceeded bucket. Every other category keeps its plain-text 400
    `rate limited (…)`.
  - Per-scope windows live in their own map and are pruned every 60 s
    (exactly their window), bounding the per-(wallet, scope) map. Checks
    that only peek or are refused never create map entries.
- **Already-present wraps are neither stored nor relayed** (round-4 audit
  W1b): a key envelope whose `(target, device, epoch)` slot already holds a
  wrap is answered `key_status: "already_present"` (local) / ignored
  (gossip) without writing its envelope to `MESSAGES` or the message
  counter, and it is not re-published — replays of such wraps can no
  longer grow the database.
- **Seen-cache for unstored key envelopes** (round-5 audit B1, rules
  tightened in round 6): a key envelope that reached arbitration on LIVE
  ingestion (API / WebSocket / gossip) but was NOT stored, with an outcome
  that can never change for those exact bytes, is remembered by msg_id in
  memory — ≤ 100,000 entries, oldest evicted first, TTL 10 min (twice the
  ±5 min drift window); worst case ~33 MB (all conflicts), ~12 MB if all
  already-present. Cached: already present (slots are write-once),
  conflict (a worse pair stays worse, a final epoch stays final),
  `key_epoch_below_floor` / `key_epoch_evicted` (floor and horizon only
  rise), `key_commitment_invalid` (content-only). NOT cached:
  `key_ts_stale` (the same pair may become the winner once its fresher
  establishing envelope arrives), `key_scope_full`, `key_epoch_too_far`,
  `key_commitment_required`, rate limits, authorization failures, internal
  errors, and ANY outcome on the sync path (path-dependent: a sync refusal
  must not shadow a later live delivery of the same bytes). A replay is
  answered at Step 3b — BEFORE any rate window or token bucket is touched
  — so a third party re-submitting someone else's envelope cannot burn
  that wallet's budget: already-present → `Duplicate` (plain 409 locally,
  gossip `Ignore`); conflict / refusal → the SAME answer as the first time
  (409 JSON / 400 code), never a `Duplicate` a client would read as
  success. A cached conflict reports the winner as of its first
  evaluation, which may be outdated (the winner can only have improved).
  Like Step 3, the cached answer precedes the signature check: a forged
  envelope reusing a cached msg_id just gets the cached answer — never a
  trust signal. In memory only: after a restart, replays are evaluated
  (and rate-limited) normally again.
- **Scope full is no longer a silent 200** for channel scope: `400
  {"error":"key_scope_full"}` and nothing is stored (DM scope unchanged).
- **Private channels:** a channel-scope 0x61 with `epoch <
  key_epoch_floor` is refused (`400 key_epoch_below_floor`) on every
  ingest path (checked under the key lock).
- Step-7h rejections answer `400 {"error":"<code>","message":…}`
  (`key_commitment_required`, `key_commitment_invalid`, `key_ts_stale`,
  `key_epoch_below_floor`, `key_epoch_evicted`, `key_epoch_too_far`,
  `key_scope_full`, `key_sync_not_winner`).
- `Storage::open` now opens (and ignores) column families it does not know,
  with auto-compaction disabled and a warning per CF, instead of failing: RocksDB refuses to open a database
  holding an unlisted CF, so without this any rollback past a release that
  added a CF bricks the node at boot (audit B3). Applies to rollbacks TO
  0.143.0 or later; see Deploy notes for 0.142.
- The gossip-topic selection for 0x61 decodes the full payload instead of
  a 2-field probe struct, which could not decode the positional (array)
  wire form (recurring shape #20) and left such envelopes un-gossiped.

### Security

- Closes the per-device first-write-wins **key fork**: concurrent epoch
  establishment can no longer leave members of one channel holding
  different keys for the same epoch (within the finality horizon).
- `proof=1` lets clients authenticate a wrap's publisher (signature +
  device delegation) — the pre-existing hole where a hostile node could
  inject a key wrap into a member's slot becomes detectable client-side
  (clients must verify; sdk-js 0.67.0 `verifyChannelKeyWrap`).
- **Dependencies** (advisories published 2026-10/11, all pre-existing in the
  lockfile, none introduced by this change):
  - `zstd` 0.13 → **0.14.3** (direct dependency; pulls `zstd-safe` 8.2.0 and
    `zstd-sys` 2.1.x): fixes RUSTSEC-2026-0391 (abandoned stream data leaks
    into the next stream), RUSTSEC-2026-0403 / -0398 (uninitialised memory /
    bad `Vec` length) and RUSTSEC-2026-0410, plus the `zstd-safe` unsound
    notices -0395..-0406. **Runtime**: zstd decodes peer-supplied snapshot
    chunks and HLL digests. The zstd frame format is unchanged, so snapshots
    and digests stay compatible across nodes.
  - `ctutils` 0.4.2 → 0.4.7 (RUSTSEC-2026-0385, non-constant-time masks;
    runtime, transitive via `digest` in libp2p's ed25519 stack).
  - `libz-sys` 1.1.25 → 1.1.31 (RUSTSEC-2026-0418, build script leaks env
    vars into the build dir; **build-time only**, via rocksdb).
  - `tokio` 1.53.1 → 1.54.1 (RUSTSEC-2026-0386, `AsyncFd` I/O-safety
    unsoundness notice; runtime).
  `cargo audit` now reports 0 vulnerabilities. The two existing
  unmaintained-crate warnings (`core2` RUSTSEC-2026-0105, `paste`
  RUSTSEC-2024-0436) and the yanked `spin` 0.9.8 notice are unchanged: all
  are transitive with no maintained drop-in reachable without upstream
  releases.

### Deploy notes (operators + client release)

- **Hard cutover; all currently released clients are refused on new
  epochs.** STRICT policy: every client released before sdk-js 0.67.0 sends
  commitment-less key envelopes and gets `400 key_commitment_required` both
  when establishing a NEW epoch and when covering a member at an epoch that
  is already arbitrated. Only legacy epochs (keys that existed before the
  upgrade) keep working first-write-wins. Ship the node to all operator
  nodes, then sdk-js 0.67.0 and the held clients, as close together as
  possible.
- **Legacy rows may have no proof.** Rows whose original envelope could not
  be matched by the migration return `signed_envelope: null` (and
  `device_claim: null`) under `proof=1`. Clients that verify wraps must
  special-case legacy epochs (accept with the legacy trust model, or rotate
  to a fresh arbitrated epoch after the upgrade).
- **Rollback to 0.142 needs an operator step.** A 0.142 binary cannot open
  a database that contains `channel_key_commits` (RocksDB: "Column families
  not opened") and will fail at boot. Before downgrading, stop the node and
  run, WITH THE 0.143 BINARY and as the node's service user (never bare
  `sudo` — root-owned DB files stop the service from starting):
  `sudo -u ogmara ogmara-node -c /etc/ogmara/ogmara.toml db drop-cf
  channel_key_commits` (add `--yes` in automation). The new `db drop-cf`
  subcommand uses the node's own RocksDB 10.4.2 (distro `ldb` builds are
  older and are not installed by default), refuses to run while the node
  holds the DB lock, only accepts this one CF name, prints what it did, and
  clears the key-commit migration sentinels so a later re-upgrade re-runs
  the migration. It also refuses unless it runs as the uid that owns the
  database directory. It opens every known CF with exactly the node's
  options (incl. the `NODE_STATE` merge operator — round-3 audit B1: the
  first version did not, WAL replay stopped at the first counter merge
  record and every later write was silently lost), uses WAL recovery
  mode "absolute consistency" so any replay problem aborts instead of
  truncating, writes the sentinel deletes as a synced batch, then syncs the
  WAL and flushes every CF before dropping. 0.142 then starts, but without
  arbitration: epochs arbitrated meanwhile can fork again.
  The node now also flushes every CF on graceful shutdown, so nothing lives
  only in the WAL when an older binary or an offline tool opens the DB.
  The flush runs AFTER the up-to-45 s anchor-pause wait: give the service
  at least 60 s to stop — `docker-compose.yml` now sets
  `stop_grace_period: 60s`; for systemd use `TimeoutStopSec=60` (or more)
  in the unit. If `db drop-cf` reports that the database "was not shut down
  cleanly" (WAL corruption / torn tail), start this 0.143 node once, stop
  it gracefully, then rerun; a lock error means the node is still running.
  For plain `docker run` deployments use `--stop-timeout 60` (or stop with
  `docker stop -t 60`). Even a graceful stop does not GUARANTEE an empty
  WAL: background tasks are aborted without being awaited and can still
  write after the final flush; those records replay normally on the next
  start of a 0.143+ node. (A round-4 boot refusal for "unknown CF + non-
  empty WAL" was removed in round 5 — it also fired after an ordinary crash
  of this release and could stop a node from starting.)
  From 0.143.0 on unknown CFs are tolerated (opened with default options,
  auto-compaction off, one warning per CF), so later rollbacks need no
  step — caveat for a
  FUTURE release: a CF that needs a merge operator is only safe to open
  with default options once its WAL is flushed; the shutdown flush covers
  a graceful stop, a crash-then-rollback does not.
- **Late subscribers / fresh nodes can't take late covers.** Key envelopes
  are not backfilled. A node that never saw an epoch (state `none`)
  refuses a cover whose `key_ts` is more than 15 minutes old with `400
  key_ts_stale` — even when it is the network's winner — because accepting
  stale pairs at `none` would let back-dated keys open epochs. This is a
  regression vs 0.142 for members whose home node subscribes late; the SDK
  recovers by rotating to a new epoch when its home node reports `none` /
  no wrap.

### Known limitations

- **Late covers are refused at nodes in state `none`.** A node that never
  saw an epoch (new/late subscriber, wiped node) answers a cover made more
  than 15 minutes after the key's `key_ts` with `400 key_ts_stale`; see
  the Deploy notes ("Late subscribers / fresh nodes can't take late
  covers"). Recovery is a rotation.
- **Partition split of an epoch's key — OPEN.** A partition of ANY length
  can split an epoch if the establishing envelopes are dropped on one side
  and nothing re-delivers them: only wraps that still arrive LIVE inside
  the 120 s finality horizon converge the epoch afterwards. Each side
  then finalizes its own winner. Key envelopes are never backfilled (no sync protocol carries
  them), so the node does NOT heal this: members on the two sides can keep
  DIFFERENT keys for the same epoch until the next rotation. Mitigations
  are client-side: compare the commitment reported by peers / other nodes
  before confirming (`split` detection), and treat undecryptable messages
  at a confirmed epoch as a heal trigger → rotate. A real key-envelope
  backfill (signed envelopes, sync-path supersede with proper bounds) is a
  possible future design; it is not built.
- **The 120 s boundary is per node.** `recorded_at` is each node's own
  wall clock at its first arrival of the epoch, so a better pair arriving
  right around `recorded_at + 120 s` — or on a node whose clock jumped —
  can be accepted by one node and refused by another (the same split as a
  partition, at the boundary). Mitigation is client-side: the SDK discards
  a pending key older than `finality / 2` before its first publish, so
  honest competitors stay far from the boundary.
- **Old nodes don't arbitrate.** A < 0.143 node in the mesh stores whatever
  arrives first per device and relays it; members homed there can still
  fork. Clients must refuse to establish on nodes without
  `key_commitment_v1`.
- **Member wedge / squat.** Any member may publish a commitment with an
  early `key_ts` and the lowest bytes and win a fresh epoch (within the
  15-minute `key_ts` window), or publish a commitment to a key it never
  distributes. This is attributable (signed, `author` recorded, `proof=1`)
  and recoverable by rotating past it, but not preventable by the node.
- **Slot squat under the winning pair.** The winning `(key_ts, C)` is
  public, so any member can wrap garbage under it into a member's empty
  slot first; slots are write-once, so nothing on the node repairs it.
  Detectable (clients verify `H(scope, epoch, key_ts, K) == C` on every
  adopted wrap and fail safe) and attributable (signed, `proof=1`), not
  preventable. Recovery: kick the squatter and rotate.
- **Squatting, ratcheting and slot floods (attributable, not
  preventable).** Eviction is plain lowest-epoch-first for wraps and for
  commit rows; no epoch is protected. A member can therefore:
  - mint junk epochs above the current one (up to +256, or one at a
    time) and fill wrap slots with fabricated `device_id`s — at the local
    limit that is ~4,096 envelopes in ~68 min per wallet (60/min per
    scope), over gossip ~1/s per (wallet, scope) after the 180 burst, more
    with several wallets — until the 4,096-row scope is full; new wraps at
    those higher epochs then evict the LOWEST epochs first, eventually
    including the current epoch's wraps;
  - mint 512 thin epochs above the current one, so the commit-row cap
    evicts the current epoch's commit row and raises the eviction horizon
    past it: late covers of the current epoch are then refused
    (`key_epoch_evicted`) — a squatter CAN strand late covers of the
    current epoch;
  - occupy free space so a late cover of the current epoch gets
    `key_scope_full` until something lower is evictable.
  Honest rotation always fits (a new epoch evicts lower ones). Every junk
  envelope is signed and attributable (`proof=1`). Recovery: kick the
  member (raises the private floor; rows below it go first) and rotate.
  (Rounds 2 and 4 tried to protect the "current" epoch — newest-K window,
  registered-device gate, best-covered-epoch protection with a forget
  path. All were removed: none can tell an honest rotation from a
  squatter's, and each introduced cross-node divergence or wedged honest
  rotation.)
- **Node-local inputs can desynchronise nodes.** Besides `recorded_at`,
  several arbitration inputs are per node: the highest known epoch, the
  private floor (applied when each node sees the removal), the eviction
  horizon `evicted_below`, `CHANNEL_KEYS` row counts (scope-full and
  eviction) and rate-limit windows (now local ingress only). Two nodes can
  therefore accept / refuse the same envelope differently near those
  edges; the pair-rank rule itself is order-independent.
- **Fresh-node variant of the boundary race.** A node that first sees an
  epoch late records its own `recorded_at` then, so a better pair it gets
  afterwards can still supersede there while every other node already
  treats the epoch as final.
- **Hostile home node.** A node can lie in its 409 / key-commitment
  answers or withhold wraps, partitioning its own users; clients verify
  wraps (`proof=1`) but cannot force a dishonest node to serve them.
- **Duplicate ≠ live after a supersede.** A loser's raw envelope is
  deliberately KEPT in `MESSAGES` (it keeps the cheap Step-3 duplicate check
  that drops re-gossiped losers before signature verification);
  re-submitting it returns the plain duplicate 409 although its wrap was
  deleted. Clients must confirm via `key-commitment` (the sdk settle step),
  and when their own slot lacks a verifying wrap they must re-sign the wrap
  with a NEW envelope timestamp (a new msg_id) instead of re-posting the
  same bytes.
- DM scope keeps its previous first-write-wins behaviour, carries no
  `key_status`, and still drops a scope-full envelope silently.
- No WebSocket `channel_key_commitment` event yet (optional in the
  contract); clients poll `key-commitment`.
- The Step-7h write sits on the hottest key path under one node-wide lock
  (pre-existing `channel_key_envelope_lock`); the bounded scope scan is now
  loaded lazily (conflicts and already-present wraps skip it).

## [0.142.0] - 2026-10-21

Phase 2 of the private-channel join gate ("verify before cover"): the node
now serves the raw, signed evidence behind each member's membership so
clients can verify a member themselves before wrapping a channel key to
them, accepts private-channel-sync backfill claims on every authenticated
request (including device-signed claims for extension/K5 accounts), and
stores the wallet signature of device encryption-key bindings. All wire
changes are additive; 0.141 nodes interoperate (see Known limitations).

### Added

- **`POST /api/v1/channels/{id}/member-proofs`** (authenticated). Body
  `{ "addresses": [...] }` (1..=100 wallet addresses, ≤ 16 KiB). The caller
  must be a current member — 403 otherwise, also for an unknown channel (a
  non-member learns nothing about the channel); then 400 not private / bad
  body, 413 oversized body, 429 past 20 requests per wallet per minute or
  while a build of the same wallet is in flight, 503 when all 4 node-wide
  build slots are busy (the build runs on the blocking pool). Returns the
  channel's `ChannelCreate` once; per address `member`, `basis`
  (`creator` | `invite` | `legacy` | `unavailable`) with a `reason`, the
  newest indexed `ChannelJoin` (from `CHANNEL_MEMBERSHIP_INDEX`; a bounded
  scan of the channel's join rows covers members whose joins predate that
  index), the newest ≤ 16 Kick/Ban envelopes targeting it and the inviter;
  and, ONCE in top-level maps keyed by address, `moderator_grants` (≤ 4
  creator-signed grants per non-creator inviter/remover, served from the
  metadata index so a moderator demoted later still has the grant that
  authorized them), `moderator_removals` (≤ 16 RemoveModerator envelopes
  per inviter) and `device_claims` (every `ogd1…` author). Device claims
  carry the wallet AND device proof-of-possession signatures of stored
  dual-signed `DeviceDelegation` envelopes plus stored `DeviceRevocation`
  envelopes, so a join signed by a since-revoked device stays verifiable
  inside its delegation window. Every item is an original signed envelope
  served as raw bytes — the node vouches for nothing.
- **pchansync claims on every authenticated request.** `auth_middleware`,
  `optional_auth_middleware` and the WebSocket auth frame
  (`pchansync_timestamp` / `pchansync_signature`) accept the
  `X-Ogmara-PchanSync-Auth-Timestamp` / `X-Ogmara-PchanSync-Auth` claim that
  0.138–0.141 only read on `POST /channels/{id}/federate`. Only for wallets
  with a federated private channel on this node; a verified claim (at most
  one per wallet per 60 s, gate checked before any signature work) is
  cached in the network task (freshest usable per wallet) and re-evaluates
  the wallet's federated private channels (≤ 256) through the 0.141.0
  attempt throttle — never the federate bypass. A claim never fails a
  request.
- **Device-signed pchansync claims.** A request signed by a delegated
  device key may carry the device's Klever-message signature over
  `ogmara-private-channel-sync-device-auth:{network}:{nodeId}:{wallet}:{device_pubkey_hex}:{ts}`.
  The node pairs it with a WALLET-signed delegation proof from its storage
  (stored dual-signed `DeviceDelegation`, else a `/devices/register` row
  whose signature re-verifies as the wallet's) and forwards both. The
  private-channel-sync `WalletAuthClaim` gains an additive
  `device: { device_pubkey, delegation_timestamp, delegation_signature }`;
  responders verify both signatures and, after the per-peer slot, refuse a
  device revoked at or after the presented delegation.
- **Enc-key binding signatures.** An accepted `DeviceEncBinding` stores the
  wallet's signature (verified at ingest over
  `ogmara-enc-bind:{network}:{enc_pub}:{device_id}:{wallet}:{ts}`), and
  `GET /api/v1/users/{address}/enc-keys` serves it as `wallet_signature`
  with `"bound": true`. Older rows are served as `"bound": false` (additive
  JSON field; existing rows decode unchanged).
- **Golden vectors** for the sdk verifier: `tests/fixtures/phase2/
  vectors.json` (+ README), generated by the `golden_vectors` test; every
  case's expected verdict is asserted against the node's own join gate. The
  test fails when the file is missing or stale (regenerate only with
  `OGMARA_REGEN_PHASE2_FIXTURES=1`).

### Changed

- `PrivateChannelSyncTrigger.channel_id` is `Option<u64>` (`None` = claim
  refresh of all the wallet's federated private channels), and
  `maybe_trigger_private_channel_sync` takes an explicit `bypass` flag (only
  `federate_channel` with a fresh claim passes `true`).
- The requester only uses claims that are still fresh and whose device is
  not revoked, picking the fresher of an attached and a cached one; the
  per-wallet claim cache is bounded by evicting expired, then oldest entries
  (it used to be cleared wholesale at 100,000).
- `federate_channel` resolves its claim through the same verifier, so a
  device-signed claim works there too.
- Chain `delegateDevice` mappings are written through
  `IdentityResolver::register_device` (cross-wallet hijack guard), skip a
  device whose revocation tombstone is at or after the delegation, and are
  stored as `DeviceClaim` rows with an empty signature (they used to be
  JSON rows that `list_devices` could not decode). An existing
  wallet-signed `/devices/register` row of the same wallet is never
  downgraded to an empty signature.

### Security

- **Device registration impersonation (pre-existing) removed.**
  `POST /devices/register` accepted a claim signed by the DEVICE key itself
  ("K5 fallback"). The device key is the thing being authorised, so that
  proved nothing about the wallet: any fresh device key could map itself to
  any wallet and then be resolved as that wallet on every authenticated
  request to that node. The fallback is gone; only a wallet-signed claim
  registers a device (401 otherwise). Clients that cannot make the wallet
  sign the claim no longer register; they stay on their own device
  identity. (sdk-js `registerDevice`, used by web and mobile, always sends
  the wallet signature plus the device co-signature.)
- **One-time purge of mappings the fallback created** (startup migration,
  sentinel `migration_device_registrations_purged_v1`; skipped, sentinel not
  set, until the `IDENTITY_ENVELOPES` backfill has run). Deliberately
  narrow: a `WALLET_DEVICES` row is purged ONLY when its stored signature
  positively verifies as the DEVICE key signing its own claim — in the
  current network-bound claim format or the pre-0.86.0 format without
  `{network}`, each with lowercase or ALL-UPPERCASE hex — AND does not
  verify as the wallet in any of those formats, AND the device has neither
  a stored `DeviceDelegation` envelope nor an on-chain `DELEGATIONS` row.
  Any row that verifies neither way, gossip/chain rows (empty signature)
  and JSON rows are kept: the purge never deletes a mapping it cannot prove
  came from the fallback. Rows that verify in no known format are counted
  and logged at boot. The reverse row is deleted by its own key, the
  forward `DEVICE_WALLET_MAP` entry only while it still points at that
  wallet; the purged count is logged.
- **member-proofs amplification closed.** No served envelope exceeds 16 KiB
  (a member whose evidence includes a larger, padded one is `unavailable` /
  `oversized_evidence` — fail closed, never served); shared items are served
  once instead of per member; a ~2 MiB evidence budget marks the remaining
  members `unavailable` / `truncated` with top-level `"truncated": true`.
  One in-flight build per wallet.
- **Served device claims require device proof-of-possession**: only stored
  dual-signed `DeviceDelegation` envelopes, never a wallet-only
  `/devices/register` row (a wallet can register a pubkey it does not
  control).
- The per-wallet pchansync gate is set only by a fully verified claim; a
  device without a delegation proof is remembered in a separate per-(wallet,
  device) negative cache, so it can no longer block the wallet's other
  devices.
- Device-signed claims never trust the local device→wallet mapping alone
  (only a wallet signature authorizes a device; chain-only mappings yield no
  claim). New per-request work is bounded (see member-proofs above; the
  claim lookup reads ≤ 64 delegation rows and runs only after the device's
  own signature verified).
- `cargo audit`: 0 vulnerabilities (only the existing allowed
  unmaintained/yanked warnings). No dependency changes.

### Known limitations

- **Withholding is narrowed, not closed.** A malicious or lagging node can
  omit removals, grants, device claims or revocations from `member-proofs`.
  Clients fail closed on missing evidence FOR a member; withholding a
  removal AGAINST a member remains the recorded W3 residual.
- **Scan caps can hide old evidence (N6, deferred).** Each scanned type
  (Kick, Ban, RemoveModerator, AddModerator) is read newest-first up to
  1,024 index rows, the legacy join fallback up to 2,048. In a channel
  spammed with more rows than that, older removals/grants are not served
  (removals: fail-open toward that member, as with withholding; grants: the
  member fails closed).
- **Synchronous storage reads in the auth middleware (N4, deferred).** A
  device-signed claim's delegation lookup (≤ 64 point reads) runs inline in
  the async middleware; bounded by the per-wallet gate and the negative
  cache.
- **Mixed fleets:** 0.141 nodes 404 `member-proofs`, ignore the new auth
  headers outside `/federate`, and fail a device-signed claim closed when
  picked as a backfill responder. Upgrade the fleet before clients depend on
  it.
- **Devices without a dual-signed delegation** (chain-only `delegateDevice`
  mappings, wallet-only `/devices/register` rows from older clients,
  gossip-learned delegations whose envelope is gone) get no device claim in
  `member-proofs`, so their members' envelopes are unverifiable for clients
  (fail closed). Wallet-signed registration rows still authorize
  device-signed pchansync claims.
- **Unbound enc keys:** keys bound before 0.142.0 stay `"bound": false`
  until the device re-publishes its `DeviceEncBinding`.
- The legacy join fallback resolves authors through the CURRENT device
  mapping only; a pre-0.140.0 join by a since-revoked device is
  `unavailable`.
- **Purge residual (pre-0.52.1 registrations).** Before 0.52.1 the node
  verified a registration over the client's original-case device hex but
  stored it lowercased, so the original case is lost. The purge checks
  lowercase and all-uppercase only: a fallback (device-signed) registration
  made before 0.52.1 with MIXED-case hex verifies in no format and is KEPT
  (counted in the boot log as "unprovable") — such a mapping, if it came
  from the fallback, survives the purge.
- **A device mapped via the removed fallback** that the purge removed (or
  that is otherwise left without a wallet-signed registration) does not
  self-heal: its owner must re-register it with a wallet signature
  (`POST /devices/register`, which sdk-js does on login). Until then its
  requests authenticate as the device itself.
- **Revocation tombstones keep only the newest `revoked_at`** per device:
  after revoke → re-delegate → revoke, an earlier revocation window is not
  remembered by the node (the served `DeviceRevocation` envelopes still
  carry each one for clients).
- **Kicks/invites/grants signed by a since-revoked device** are only
  resolvable to their wallet through the CURRENT mapping (the W4 historical
  window covers the member's own join only), so clients cannot verify them
  and fail closed (an invite) or cannot honour them (a kick — withholding-
  equivalent).
- **`device_claims` is keyed by device address only**: if one device key
  was ever delegated by two wallets, only the claim for the wallet of the
  first envelope that needed it is served.
- **On-chain `revokeDevice` still does not unmap the device** (it only
  marks the `DELEGATIONS` record inactive); an L2 `DeviceRevocation` is
  needed to remove the mapping.

## [0.141.0] - 2026-10-21

Rolling-window responder budgets and a requester-side attempt throttle for
channel-history backfill (public `reconcile` and `private-channel-sync`).
No wire change; older and newer nodes interoperate in both directions.

### Security

- **Dependency (runtime, Rust):** `rustls-webpki` 0.103.15 → 0.103.16
  (RUSTSEC-2026-0382) and `webpki-root-certs` 1.0.6 → 1.0.10
  (RUSTSEC-2026-0383) via `cargo update` (lockfile only). Shipped code: TLS
  certificate verification under libp2p-quic and every outbound HTTPS
  connection. `cargo audit` reports 0 vulnerabilities (only the existing
  unmaintained/yanked-crate warnings remain); the full test suite passes.

### Fixed

- **Backfill responder budgets never refilled until restart (shipped
  code, DoS-adjacent).** Both responders kept a LIFETIME counter of work
  served: private-channel-sync 20,000 units per requesting peer,
  `reconcile` `[backfill] total_envelopes_cap` (200,000) per
  `(peer, channel)`. A requester re-walking an in-sync channel every 30 s
  spent it within hours and was then answered `server_capped` until the
  responder restarted. Both are now rolling GCRA budgets: a bucket of
  `burst` units refilled at `refill_per_hour`, charged after each build
  with the existing `budget_charge` (max of envelopes sent and rows
  examined, minimum 1). A request is admitted while at least one whole
  unit remains; debt is clamped at two bursts. Refusals are never
  charged.
- **Private responder budget could be reset by cycling identities.** Past
  100,000 tracked peers the oldest entry was evicted FIFO, handing a Sybil
  that cycles identities its budget back. The budget map now prunes ONLY
  entries whose bucket is full again (never one in debt) on the 30 s tick
  AND on demand (at most once per second) when a new key meets a full map,
  so a one-unit key flood cannot keep honest newcomers locked out between
  ticks; when still full it refuses NEW peers (`server_capped`, fail closed);
  existing peers are unaffected.
- **Reconcile responder budget map grew without bound.** Its key includes
  a requester-chosen `channel_id` (an unknown channel still charges 1
  unit) and the map was never pruned. Now capped at 200,000 keys with the
  same prune/refuse rule. The generic `sync` responder shares this type: its
  former lifetime cap (5,000 per `(peer, channel)`) is now the same rolling
  budget (5,000 burst, 5,000/h).
- **Requesters re-walked in-sync channels on every 30 s sweep.** A
  channel completes only when a session admits new content, so every
  in-sync channel stayed due forever (about 1,800 "triggering
  channel-history reconciliation" INFO lines per hour, and 600-1,500
  budget units per 30 s per responder). A new in-memory attempt throttle
  per channel (public) and per `(wallet, channel)` (private) gates the
  trigger together with the existing due check. It is stamped only when
  requests are actually sent (after every early return): each dispatch
  backs off `min(30 s x 2^(failures-1), retry_backoff_max) +/-20 %`;
  COMPLETE clears the entry; a session that admitted new content but
  stopped early retries in 30 s; a verified IN_SYNC result rechecks after
  `in_sync_recheck_minutes +/-20 %`. No entry means due (restart = one
  attempt per channel, exactly the old behaviour; nothing is persisted, so
  downgrade is safe). Peer connects do not reset it.

### Changed

- **IN_SYNC — a throttle state, never a completion.** Duplicates prove
  only that a responder offered nothing new, not that nothing new exists
  (a stale peer with a subset gives the same evidence), so IN_SYNC never
  writes `CHANNEL_BACKFILL_STATE` / the private completion CF, never
  changes peer health, and only moves the attempt throttle. A `Duplicate`
  counts as evidence only when its received bytes equal the locally
  stored, ingest-verified bytes for that msg_id (a forged envelope that
  reuses a known msg_id fails; a re-encoded stored copy fails safe).
  - Private: the session ended naturally (`has_more == false`), the
    responder walked metadata with us (>= 1 metadata page, so never a
    pre-0.140 responder), nothing was accepted, >= 1 byte-verified
    duplicate, and nothing tainted it (a dropped, rejected, invalid,
    PoW-gated or oversized page, or an unverified duplicate).
    `NextStep::Finish` now carries `{ complete, in_sync }`.
  - Public: the comparison found no winner; no dispatched candidate is
    still outstanding at finalize (not the 3 s deadline path; a candidate
    whose request failed also leaves the set); none answered
    `server_capped`; at least one candidate was tried and EVERY tried
    candidate's first page ended the session and consisted only of
    byte-verified duplicates (so a has-more/zero-progress rejection, an
    oversized page or a forged duplicate blocks it); at least one of them
    is not flagged stale. The 0.136/0.137 rules (Accepted >= 1 for
    completion, peer comparison, uninformative answers excluded,
    unproductive-page counter, no health update without a winner) are
    unchanged.
- Private-channel sync: the early return for an empty, finished response
  now applies only to a session's FIRST response, so an empty final chat
  page after an all-duplicate metadata phase reaches the session state
  machine and can be recorded IN_SYNC (COMPLETE was already reachable).
- A private-channel federate call that carries a fresh wallet claim may
  bypass the throttle, but only when the pair's last dispatch is >= 60 s
  old.
- **`[backfill] total_envelopes_cap` changes meaning: it is now the BURST
  of a rolling per-`(peer, channel)` budget, no longer a lifetime ceiling**
  (name and default 200,000 unchanged). New keys (all additive, defaults
  shown): `[backfill] total_envelopes_refill_per_hour = 10000`,
  `in_sync_recheck_minutes = 60`, `retry_backoff_max_minutes = 30`;
  `[private_channel_sync] responder_budget_burst = 20000`,
  `responder_budget_refill_per_hour = 5000`, `in_sync_recheck_minutes =
  60`, `retry_backoff_max_minutes = 30`. Validation: burst 1..=100,000,000,
  refill 1..=1,000,000,000 per hour, a full burst must refill within a
  year, recheck 1..=10,080 min, backoff cap 1..=1,440 min; a burst below
  one page's estimated charge only warns. The `[backfill]` keys are
  validated when `[backfill] enabled = true` (like the rest of that
  section); the `[private_channel_sync]` keys always.
- The "session ended with has_more=false but zero newly-accepted
  envelopes" WARN is logged at DEBUG for a verified in-sync first page.
- New dashboard metrics (monotonic totals in `MetricsSnapshot`):
  `reconcile_attempts_dispatched_total`,
  `private_sync_attempts_dispatched_total`, `reconcile_in_sync_total`,
  `private_sync_in_sync_total`, `reconcile_budget_refusals_total`,
  `private_sync_budget_refusals_total`, `backfill_budget_map_full_total`.

### Known limitations

- **A real gap can wait up to one in-sync recheck (60 min +/-20 %).** When
  every reachable peer that answers proves the channel in sync but a peer
  that holds new content did not take part (unreachable, or only a
  continuation page would show it), the next attempt is the recheck. A
  restart, a newly discovered channel and (private) a fresh federate call
  after 60 s all attempt immediately.
- **A `server_capped` candidate blocks public IN_SYNC.** While any fanout
  peer answers `server_capped` — e.g. a not-yet-upgraded responder that
  spent its old lifetime budget — the channel never reaches the in-sync
  recheck and is retried on the dispatch backoff instead (at most every
  `retry_backoff_max_minutes`, 30 min).
- **Private sync still cancels siblings on the first answer.** A fast
  stale peer whose answer is a verified subset can therefore delay a
  private pair's repair by one recheck (public reconcile compares all
  candidates). Unchanged from 0.138-0.140 apart from the delay.
- **No "nothing changed" fast path.** An in-sync check still re-serves the
  first page (public) or the full metadata and chat (private); the
  throttle bounds how often. A cheaper check needs the reserved
  fingerprint / epoch-root fields (spec 01 §8.3.3).
- **A channel whose single session costs more than the responder's burst
  still cannot complete against that responder** (no persisted cursor
  across sessions); the requester tries its other fanout peers. The
  private metadata phase stays bounded at 500 pages (100,000 rows).
- **Fairness is per identity.** Total responder throughput is bounded by
  the 8 node-wide build slots and the page caps; there is no global
  budget, and a full budget map refuses newcomers during a key flood.
- **Out of scope here:** the news/dm/identity sync responders keep their
  lifetime caps; private-channel sync still never starts in production
  because no client sends the wallet claim header
  (`x-ogmara-pchansync-auth`) — tracked separately.

## [0.140.0] - 2026-10-20

### Security

- **Client-IP resolution kept the wrong end of long forwarding headers
  (pre-existing since v0.42; shipped code).** `X-Forwarded-For` and RFC 7239
  `Forwarded` were cut to their FIRST 32 entries — the part the client
  writes — before the right-to-left trusted-hop walk. Behind a reverse
  proxy that appends the client address (the usual Apache/nginx setup), a
  client could send more than 32 entries of its own so the appended real
  address was cut off: the node then resolved an address of the client's
  choosing, or, with padding made of loopback/trusted entries, fell back to
  the proxy peer itself. Impact: (1) the per-IP API rate limit and the
  per-IP federation fetch-slot cap could be evaded or charged to someone
  else; (2) **behind a reverse proxy running on the node's own host, a
  remote request could be treated as `localhost` by the admin dashboard
  and admin API (spec 10 §5.6 localhost bypass) — unauthenticated admin
  access.** Direct (un-proxied) deployments and deployments whose proxy
  reaches the node from a non-trusted address were not affected by (2).
  Fixed at the root:
  - the parsers keep the LAST 32 entries (the proxy-appended end); a chain
    longer than that whose kept tail is entirely trusted resolves to `::`
    (never loopback, never the peer);
  - every field line of a repeated header is combined in order (a
    client's own `X-Forwarded-For` line no longer shadows one a proxy adds
    as a separate line), and non-UTF-8 bytes no longer discard the whole
    header;
  - `Forwarded` no longer simply wins over `X-Forwarded-For`: a proxy
    typically maintains one of them and passes the other through from the
    client, so a client-sent `Forwarded` could choose the address. Each is
    resolved on its own; when both yield an address and they differ, the
    result is `::` (a shared key that is never loopback and never chosen by
    the client);
  - the admin localhost bypass no longer looks at forwarding headers at
    all: it is granted only when the TCP peer is loopback AND the request
    carries no proxy header (`Forwarded`, `X-Forwarded-*`, `X-Real-IP`,
    `Via`, …). **Behaviour change:** an operator who reached the dashboard
    through a local reverse proxy without signing in must now use
    `[api.admin] admin_wallets` sign-in or the node's port directly.
  Operators running the node behind a reverse proxy on the same host
  should review their proxy / admin-API access logs for unexpected admin
  requests and rotate anything an admin action could have changed.
- **Admin localhost bypass was reachable from web pages in the operator's
  browser (pre-existing; shipped code).** A page the operator opened in a
  browser on the node host could call the admin API on
  `http://127.0.0.1:<port>`: the TCP peer of that request is loopback and
  it carries no proxy header, so it passed the bypass — and the API-wide
  CORS policy (`cors_origins = ["*"]`, any method/header) let it read the
  responses; DNS rebinding reached the same endpoints without any CORS
  involvement. Reachable actions included governance node votes, proposal
  create/execute and earnings claims (real transactions signed by the
  anchor wallet), peer bans, the E2E debug dump and the dashboard
  websocket. The bypass now additionally requires (1) the request's own
  `Host` (or HTTP/2 `:authority`) to be a loopback literal (`127.x.y.z`,
  `[::1]`) or `localhost`, with an optional port — any other, absent or
  repeated host denies; (2) `Origin` absent, or same-origin with that host
  (`http`/`https`, same host and port); `Origin: null` or any other origin
  denies; (3) `Sec-Fetch-Site`, when sent, to be `none` or `same-origin`.
  These apply to every protected admin route including the
  `/admin/dashboard/ws` upgrade. Independently, every protected admin
  request — session-token path included — is refused when the browser
  reports `Sec-Fetch-Site: same-site` or `cross-site`, and the API-wide
  CORS headers are stripped from all `/admin` responses (the built-in
  dashboard is same-origin and needs none; public API CORS is unchanged).
  curl/scripts on the host and the dashboard opened at
  `http://127.0.0.1:<port>/admin/dashboard` or `http://localhost:<port>/…`
  keep working without sign-in.
- **New `[api.admin] localhost_bypass` switch (default `true`).** `false`
  makes every admin request — local or not — require an `admin_wallets`
  session. The node now logs at startup whether the bypass is on, and
  warns once when it is on and the deployment looks proxied or forwarded
  (`trusted_proxies` set, a non-loopback `listen_addr`, running in a
  container, or `public_url` set). A reverse proxy or forwarder that adds
  NO forwarding headers (bare nginx `proxy_pass`, HAProxy without
  `forwardfor`, stunnel/socat/`ssh -L`, a Tor hidden service on the API
  port) makes remote requests look local — configure the proxy to add
  `X-Forwarded-For`, or disable the bypass.
- **Client-IP resolution fails closed on unparseable forwarding entries.**
  `X-Forwarded-For` / `Forwarded` entries that are not addresses
  (`unknown`, RFC 7239 obfuscated identifiers, garbage, empty segments,
  invalid ports) used to be skipped, so the right-to-left walk could step
  past one and return an address further left, chosen by the client. Such
  an entry now ends the walk and the request resolves to `::` (shared,
  never loopback, never client-chosen); entries to the LEFT of the first
  untrusted address are irrelevant as before. `ip:port` and `[ipv6]:port`
  entries (Azure Application Gateway style) are now parsed as addresses. A
  `Forwarded` header without any `for=` still defers to
  `X-Forwarded-For`. Common Apache/nginx setups are unaffected.
- **Dependency (runtime, Rust):** `rustls` 0.23.45 → 0.23.46 via
  `cargo update -p rustls` (lockfile only), clearing RUSTSEC-2026-0346/0347/
  0348/0349. Shipped code: the TLS stack under every outbound connection.
  `cargo audit` reports 0 vulnerabilities after this and the `quinn-proto`
  bump below.
- **Dependency (runtime, Rust):** `quinn-proto` 0.11.15 → 0.11.19 via
  `cargo update -p quinn-proto` (lockfile only), clearing
  RUSTSEC-2026-0338/0339/0340/0341/0342 (remote-triggerable panics and
  memory-exhaustion guards in QUIC). Shipped code: it is the QUIC transport
  under libp2p (`libp2p-quic`). `cargo audit` now reports 0 vulnerabilities.
  Live P2P wire compatibility with un-upgraded peers is not yet verified.
- **Private channels are now invite-gated, verified by every node**
  (protocol §3.9.1). Previously any signed wallet that knew a private
  `channel_id` could join: the only check was `!has_invite &&
  invite_links_disabled`, and `invite_links_disabled` had no writer, so the
  gate was always open (and an unknown channel fell straight through to
  accept). A `ChannelJoin` to a Private channel signed at or after
  `[channel_verify] private_join_proof_activation_ms` must now carry, in
  the new optional `invite` field, the `ChannelInvite` envelope a creator
  or moderator signed for exactly that wallet. The node verifies it in
  full (structure, type, `msg_id`, signature, channel + invitee binding,
  validity window from signed envelope timestamps only, removal cutoff,
  inviter authority) in the channel-action authorization, AGAIN in the
  apply step under the membership lock, and in `federate_channel`. A
  missing proof is rejected with the stable reason `private channel:
  invite proof required`. An attached proof is always verified, even
  before activation.
- **Kick no longer allows a free rejoin (B3).** New `channel_role_watermarks`
  CF records the MAX signed timestamp of every kick/ban (`removed`, kind
  0x01) per (channel, wallet); an invite issued at or before it can never
  be replayed. The apply step also refuses a join whose own timestamp is at
  or before a stored removal, so backfill delivering a kick before the join
  it supersedes no longer resurrects the member (ties go to the removal).
  A voluntary `ChannelLeave` does not write the watermark. Watermark
  values are clamped to `now + 5 min` before storage so a far-future
  backfilled kick cannot lock a user out indefinitely.
- **Chat no longer auto-adds members of private channels (B1).** A
  `ChatMessage` from a non-member of a Private channel is still accepted,
  but no longer makes its author a member (a second, ungated way in).
  Legacy messages signed before the activation instant keep the old
  behaviour unless a newer removal is stored. Public channels unchanged.
- **`federate_channel` is gated (B2), verify-then-apply.**
  - Fixed local order, all before any outbound work: invite base64/size
    (400) → pre-fetch gate → per-wallet federation-slot cap (429) → local
    decision.
  - Pre-fetch gate: a channel this node KNOWS that is not private passes
    (the handler answers 400 `only private channels need federation` for
    everyone, members or not); for a known PRIVATE channel the caller must
    be a member/creator or attach an `invite` (base64) passing the FULL
    invite rules incl. inviter authority. For a channel it does NOT know,
    a no-invite call may proceed (the caller may be the creator); an
    attached invite is checked structurally.
  - A channel this node already KNOWS is never fetched from the host:
    joining or re-federating it is purely local (membership, subscription,
    backfill trigger) — no `federated_from` rewrite, no host-chosen
    `ChannelUpdate` replay, no creator re-add. Metadata updates arrive via
    channel-topic gossip and private-channel-sync backfill. The creator
    re-federating without a member row is re-added with role `creator`.
  - For a channel this node does not know, the host's bootstrap
    `ChannelCreate` is verified (signature, msg_id, and the private
    channel-id derivation — required on this path regardless of
    `require_private_id_derivation`) and the caller must be that creator
    or carry an invite passing rules 4-8 against it — all BEFORE anything
    is stored. A rejection stores nothing (no channel row, creator member,
    federation slot or subscription).
  - After the bootstrap: active ban (previously ignored entirely), removal
    cutoff and inviter authority, then the same lock-protected insert as a
    join apply with the gate's re-check run inside the lock (a kick/ban/
    demotion landing in between is honored). A caller who ends up not
    added gets 403 `removed from channel` and no federation slot,
    subscription or backfill; 200 only if already a member (refresh).
  - Responses are fixed strings (`banned`, `removed from channel`, the
    stable proof/inviter reasons, `private channel: invite rejected`);
    storage errors are a generic 500; every host-side failure is one
    generic 502 (the distinct texts were a host-liveness / internal-DNS
    oracle). No activation exemption: federation is always a live action.
  - **Correction of an earlier claim:** for a channel the node does not
    know, the pre-fetch check is NOT an SSRF barrier against an
    authenticated caller — it cannot verify inviter authority, and a
    self-signed "invite" passes it. The outbound fetch (unknown channels
    only) stays reachable for any authenticated wallet (as in 0.139.0) and
    is bounded instead by: a per-wallet limit of 30 outbound fetches per
    10 minutes (monotonic clock; only calls that actually reach the fetch
    count — known-channel calls, early rejections and 503s are free; a
    full 10,000-wallet table evicts its oldest entry rather than refusing
    new wallets); a node-wide cap of 8 concurrent outbound fetches, of
    which one client IP (trusted-proxy resolved) may hold at most 2 (503
    when busy); a 5 s DNS timeout and a 10 s bound on the whole request +
    body read, so one permit is held at most ~15 s; the API's existing
    per-IP governor; and a fetch pinned to the DNS-validated addresses
    (closes the DNS-rebinding TOCTOU residual). No registered identity is
    required.
  - The shared SSRF address check additionally rejects 0.0.0.0/8,
    192.0.0.0/24, 192.88.99.0/24, 198.18.0.0/15, 240.0.0.0/4, 6to4
    (2002::/16), Teredo (2001::/32), site-local fec0::/10, IPv4-compatible
    and IPv4-translated (::ffff:0:a.b.c.d) IPv6 (NAT64 64:ff9b::/32 —
    covering 64:ff9b:1::/48 — and IPv4-mapped were already rejected). This
    also applies to the media-fallback peer URL check.
- **Mainnet never grandfathers proofless joins (audit B1).** On mainnet
  `private_join_proof_activation_ms` is forced to `0` whatever the config
  says (a one-time warning is printed if another value was set), at config
  load and again inside the router. Previously a mainnet node running a
  default or testnet-copied config would have accepted proofless private
  joins until 2026-11-01 and backdated proofless joins via backfill
  forever.
- **Demoted moderators' outstanding invites die.** `ChannelRemoveModerator`
  apply records a `moderator_removed` watermark (kind 0x02); a grant older
  than it no longer authorizes a live join (a historical, backfilled join
  made while the moderator was still in office stays valid).
- **`channel_members_changed` "join" is only broadcast for a member the
  node actually added** — an accepted-but-not-applied join (superseded by
  a kick, or failing the apply re-check) no longer prompts members'
  clients to wrap the channel key to the joiner.
- The `CHANNEL_INVITES` derived grant table (never pruned, B4) is no longer
  written and is purged once at startup (capped at 50,000 rows per boot,
  sentinel `migration_channel_invites_purged` written once drained). The CF
  stays declared.

### Added

- `ChannelJoinPayload.invite` (bin, ≤ 2048 bytes) and
  `ChannelInvitePayload.expires_at` (unix ms; default `timestamp + 7d`,
  bounded to `(timestamp, timestamp + 14d]`) and
  `ChannelInvitePayload.inviter_grant` (bin, ≤ 1024 bytes: the
  creator-signed `ChannelAddModerator` naming the inviter). All optional
  and `#[serde(default)]`; map and positional-array payloads from older
  encoders still decode.
- `ChannelInvite` ingest on a known channel also accepts a moderator that
  this node has not learned yet if it carries a valid `inviter_grant`
  (B5 — remote nodes used to reject every moderator-issued invite), and
  rejects an out-of-range `expires_at` / oversized grant.
- `GET /api/v1/notifications`: `channel_invite` entries carry
  `invite_envelope` (standard base64 of the raw stored `ChannelInvite`
  bytes) and `invite_expires_at` (unix ms), attached at read time and
  OMITTED (never null) when unavailable. Never added to the WS broadcast
  or the push payload.
- `POST /api/v1/channels/{id}/federate` body: optional `invite` (standard
  base64; invalid base64 or > 2048 bytes → 400; failing the gate → 403).
- Moderator propagation: `ChannelAddModerator`/`ChannelRemoveModerator`
  are indexed into `CHANNEL_META_MSGS` (one-time `_V3` backfill of
  existing envelopes), allowed on the private-channel sync type allowlist
  and bound to the reconciled channel, so a member's home node learns the
  channel's moderators. `CHANNEL_MODERATORS` records gain `grant_msg_id` +
  `grant_ts`; a grant only replaces the record when newer, a grant at or
  before a known demotion does not reinstate the moderator, and an older
  demotion replayed later does not delete a newer grant.
- `GET /api/v1/channels/{id}/moderators/{address}/grant` (authenticated;
  the caller's resolved wallet — device keys resolve to their wallet —
  must equal `{address}`, else 403): `{ "grant_envelope": "<base64>" }`,
  404 when there is no current record, no `grant_msg_id` (moderators added
  before 0.140.0 — the creator can re-issue `ChannelAddModerator`), or the
  envelope is gone.
- Config `[channel_verify] private_join_proof_activation_ms` (default
  `1793491200000` = 2026-11-01T00:00:00Z, the testnet transition instant
  after the supporting clients ship). **Mainnet is always `0`** (forced;
  any configured value is ignored). All nodes of one network must use the
  same value.

### Changed

- **Private-channel sync pages ALL channel metadata (round-3/4 audits).**
  Every `CHANNEL_META_MSGS` row is served — nothing dropped — on dedicated
  metadata pages
  BEFORE any chat, in replay order `(tier, ts, msg_id)`: tier 0 =
  `ChannelCreate`, tier 1 = every other metadata type by its signed
  timestamp (`ChannelUpdate` moved out of tier 0, so a moderator's update
  replays after the grant that authorises it). Paging is a keyset cursor
  `meta_cursor = {tier, ts, msg_id}` (strictly after; equal timestamps are
  neither repeated nor skipped) served by seeking each per-type index
  stream to the cursor and merging them, so every page costs O(page +
  types) — never a rescan of the channel. Pages hold at most 200 rows. A
  cursor with `tier` > 1 is past the end (empty, finished page). Wire
  change is additive: requests gain optional `meta_paging`/`meta_cursor`/
  `meta_done`, responses `meta_phase`/`meta_has_more`/`meta_next_cursor`.
  Previously only a fixed share of metadata rode along the first page —
  joins, leaves and bans could be starved permanently by many kicks, so a
  lagging node never caught up.
- **Requester state machine (private-channel sync):** completion only after
  BOTH phases and at least one `Accepted` envelope in the session (never
  `Duplicate` alone); a metadata page never ends a session; metadata pages
  are never "unproductive" (a re-sync legitimately gets `Duplicate`s) and
  have their own 500-page budget, separate from the chat phase's; each
  cursor must strictly advance and a metadata page after the chat phase
  started ends the session incomplete — a hostile responder can neither
  loop the requester nor switch back from chat to metadata.
- A requester that does not page metadata (older node) gets the legacy
  first page: up to 64 metadata envelopes reserved (at most half the page)
  plus any room the chat rows leave. That bounded selection — also the
  ≤ 256-row metadata ride-along of public channel reconcile — takes rows
  type by type in the priority Create, Delete, RemoveModerator,
  AddModerator, Kick, Ban, Unban, **Update, then Leave, then Join** (Update
  now ahead of the cheap, high-volume Join/Leave: ~256 joins to a public
  channel used to push every update out; Leave ahead of Join so a join
  flood cannot push access removals out), newest-first within a type
  (Create oldest-first), with the cap applied to the selection and only
  the selected rows sorted into replay order. All moderator grants and
  demotions fit ahead of the high-volume types.
- **No-op `ChannelJoin`/`ChannelLeave` are no longer indexed into
  `CHANNEL_META_MSGS`** (round-4 audit B2). A leave by a wallet that is
  not a member and has no indexed join (or whose indexed history already
  ends in a leave), and a re-join by a current member whose newest indexed
  join is newer than its last leave/kick/ban, are held back instead: a
  non-member could otherwise flood leaves into the index (no verified
  identity needed) and starve the real joins. At most 32 join+leave rows
  are indexed per (channel, wallet); past that the OLDEST of that wallet's
  rows is evicted (deleted from the index), so the newest rows — which
  decide final membership — always stay. Out-of-order delivery cannot lose an
  outcome-changing event: the newest held-back join and leave per
  (channel, wallet) are kept in the new node-local CF
  `channel_membership_index`; indexing a join promotes a held-back leave
  NEWER than it (and that join then does not make the wallet a member — a
  leave that overtook its own join wins), and indexing a leave or a
  kick/ban of the wallet promotes a held-back join newer than it.
- Responder work is charged to the requesting peer's budget: the larger of
  envelopes sent and storage rows examined, minimum 1 per request
  (`budget_charge`) — empty, filtered-out and garbage-cursor pages are no
  longer free. Applies to private-channel sync (`TOTAL_ENVELOPES_CAP`) and
  public reconcile (`[backfill] total_envelopes_cap`; a refused private-
  channel request now costs 1).
- Both backfill responders build their response OFF the libp2p event loop
  (`tokio::task::spawn_blocking`), at most 8 builds node-wide. A
  session-STARTING request (no cursor) arriving when all are busy is
  answered `server_capped`; a continuation page waits up to 5 s for a slot
  (at most 16 waiters node-wide) — see Fixed; the per-peer
  concurrency slot is held until the response is handed to libp2p, as
  before. The edit/delete ride-along of a private-channel page reads only
  the markers that fit instead of up to 2,000.
- The notification engine decodes `ChannelJoin`/`ChannelLeave` through the
  real payload structs, and gossip routing reads `channel_id` / the
  invitee through `deserialize_payload` (a narrow probe would fail on a
  2-element positional-array join or a 5-element invite, so the message
  would never gossip).
- The `channel_members_changed` "join" check is a point lookup in
  `CHANNEL_MEMBERS`, not a scan of the 4096-capped audience list (a joiner
  sorting past the cap was never announced, so never got the key wrapped).
- `ChannelInvite` authorization surfaces a storage error as such (logged)
  instead of mislabelling it "only creator or moderators can invite
  users". **Correction of an earlier draft of this entry:** the router
  used to put RocksDB/anyhow text into rejection reasons (`storage error:
  …`, and `identity resolution failed: …` / `failed to resolve … author:
  …`), and the submission endpoints only turned reasons CONTAINING
  "storage error" into a 500 — identity-resolution failures still echoed
  internal text in the 400 body. Now every infrastructure failure in the
  router is logged with its detail and rejected with the fixed reason
  `storage error` (unprefixed), and the endpoints map exactly that reason
  to a generic 500; every other reason is a policy verdict returned as a
  400. The alert-channel dispatcher's router now uses the node's real
  `[channel_verify]` config; federate storage errors are logged and
  answered with a generic 500 (a storage error while checking whether the
  channel exists is no longer treated as "known").
- The join apply step does cheap reads first (unknown channel / already a
  member → no work), runs the signature checks outside the membership
  lock, and re-checks ban, removal cutoff and inviter authority inside it.
- Rule 8's local-moderator fallback requires the moderator record's
  `grant_ts` to be at or before the invite (a record without `grant_ts`
  is accepted unless a demotion at/after the invite is stored), so an
  invite signed while the inviter was not a moderator does not become
  valid through a later re-promotion.

### Fixed

- **Late `ChannelLeave` vs. a held-back newer rejoin (S-W1).** Sequence
  join@1, join@3 (held back as an idempotent re-join while still a member),
  then the older leave@2 delivered late: the index promoted join@3 (a late
  node replays join → leave → join), but the local apply removed the member
  unconditionally and join@3 was never re-applied, so this node disagreed
  with late nodes. A leave that promotes a NEWER held-back join now removes
  the member and then re-applies that join through the normal join apply
  (private-join gate, ban/removal re-checks), so this node converges with
  late nodes for a late leave that promotes a HELD-BACK newer join; a
  rejoin that needs an invite it does not carry stays refused on both, and
  a ban or kick newer than the re-applied join keeps the member out.
  Equal timestamps: the leave wins (not promoted). Kick/ban get no such
  re-apply (a removal fails closed). Other out-of-order join/leave
  sequences do not converge — see Known limitations.
- **Continuation pages no longer refused by the node-wide build cap
  (C-W1).** The 8-slot responder build cap answered `server_capped` even
  to continuation pages mid-session; the requester treats that as the end
  of the session (there is no in-session retry — an earlier doc comment
  promising one was wrong), so the next attempt restarted from the first
  metadata page and re-charged the responder budget, and under the 0.137.0
  peer comparison a busy honest peer looked uninformative. Only
  session-starting requests are refused when all slots are busy now; a
  continuation (chat cursor, metadata cursor, or the first chat page after
  the metadata phase) waits up to 5 s for a slot, bounded by its per-peer
  slot and 16 waiters node-wide, and is answered `server_capped` only if
  none frees up.
- **Membership index cap kept the wrong rows (C-W3).** The per-(channel,
  wallet) cap of 8 join+leave rows kept the FIRST 8 and refused the
  newest, but the newest row decides final membership: after four or more
  genuine leave/rejoin cycles late nodes reached the wrong member set. The
  cap is now 32 and evicts the oldest rows (deleting them from the index)
  so the newest always survive; the junk-leave flood stays blocked (no-op
  leaves are still held back, not indexed) and metadata paging stays
  exactly-once (keyset cursor; an evicted row is never re-served).
- **Ride-along priority (C-N4):** `ChannelLeave` ranks ahead of
  `ChannelJoin` again in the bounded metadata ride-along / legacy first
  page.
- **Session backstop off-by-one (C-N7):** when the 500th metadata page, or
  the chat page that reaches the page / unproductive-page backstop, was
  the FINAL page, the private-channel-sync session ended incomplete instead
  of moving on to chat / finishing. The backstops now only stop a session
  that would need another page.

### Known limitations

- A malicious node operator (a member's home node or a backfill
  responder) can still insert member rows locally, inject backdated
  pre-activation joins via backfill, or serve a fake member list; clients
  still trust the node's member list. Closing this needs client-side
  verify-before-cover (Phase 2).
- A node that has not yet learned a moderator's demotion keeps accepting
  that moderator's invites until it does — at most `MAX_INVITE_TTL`
  (14 days) per invite.
- Revoked device keys: the inviter is resolved through the current
  device→wallet mapping; invites signed by a since-revoked device are not
  specially handled.
- The `moderator_removed` watermark stores only the latest demotion (MAX).
  On the sync path an invite issued during an EARLIER demotion gap with a
  grant that predates that gap can verify if the moderator was later
  re-granted and re-demoted.
- `channel_role_watermarks` is node-local and not in snapshots: a node
  bootstrapped from a snapshot learns past kicks/bans only via metadata
  backfill.
- Already-joined pre-gate intruders stay members; the creator must kick
  them (which rotates the key).
- **Late-federating / lagging nodes fail open on removals (audit W3,
  deferred by decision).** A node only knows the kicks, bans and demotions
  it has already received; until it has paged through the channel's
  metadata via private-channel sync it can accept a join that a
  fully-synced node would refuse. Bounded by the invite TTL (≤ 14 days)
  until that metadata pass completes (a node that cannot complete one —
  no reachable member peer, no fresh wallet claim — stays bounded only by
  the TTL); closed properly by Phase 2 client-side proof verification.
- Members switching home node: in this phase a member who moves to a new
  home node needs a fresh invite to federate the channel there (their old
  invite may have expired; membership on the old node is not portable).
- The federation attempt limiter and fetch permits are in-memory and
  node-local (reset on restart). Four or more client IPs together can
  still keep all 8 fetch permits busy (503s for others), each permit for
  at most ~15 s (5 s DNS + 10 s fetch). A timed-out DNS lookup's resolver
  thread (`getaddrinfo`) keeps running in the background until the system
  resolver gives up; this is bounded by tokio's blocking-thread pool, not
  by the 5 s timeout.
- Local (known-channel) re-federations are free of the federation limits;
  each one triggers a private-channel-sync session, which spends the
  responding peers' shared per-peer backfill budget. Bounded by those
  responder-side caps and the requester's own session/page backstops.
- **Metadata paging cost and limits (superseded by 0.141.0).** In this
  version every private-channel-sync session re-served the channel's full
  metadata and chat; an in-sync (wallet, channel) pair never completed and
  was re-walked on every 30 s sweep rotation, against a responder budget
  (20,000 units per requesting peer) that never refilled until the
  responder restarted. 0.141.0 replaces the lifetime budget with a rolling
  window and throttles the requester's attempts — see the 0.141.0 entry.
  The 500-page (100,000-row) metadata backstop is unchanged.
- **Recorded residuals from the round-5 audits.** Requests whose forwarding
  headers fail closed (disagreeing `Forwarded`/`X-Forwarded-For`, an
  unparseable entry, an over-long all-trusted chain) all share the `::`
  rate-limit bucket, so one client can exhaust it for the others; Sybil
  peers can hold the 8 responder build slots (and, with continuation
  claims, the 16 waiter slots) since a cursor is unauthenticated, degrading
  backfill for honest peers until their requests time out; a fast hostile
  responder can still win the requester's race for a session against
  slower honest ones; and a channel carrying many deleted/tombstoned index
  entries makes RocksDB seeks in metadata paging walk tombstones (cost
  theory only, not measured).
- **Build-slot residual (C-W1), stated explicitly.** Because the
  continuation claim is the requester's own, peers that keep all 16
  continuation waiter slots queued (cursor-bearing requests waiting up to
  5 s each, re-sent as each one times out) keep the 8 build slots
  contended, so honest peers' session STARTS (first metadata / legacy /
  reconcile pages) are answered `server_capped` for as long as that
  pressure lasts. Bounded by the per-peer responder concurrency guards
  (each waiter also holds its peer's slot), so it takes several peers;
  the affected requesters retry on a later sweep.
- **Out-of-order join/leave that S-W1 does not converge.** (i) A late
  voluntary leave OLDER than a newer join that was already indexed or
  re-applied (e.g. join@1, leave@4, join@5, then a late leave@3) still
  removes the member locally, while a late node replaying in timestamp
  order ends with them a member. This fails closed (a fresh invite
  restores access), only the member's own genuine old leave can trigger
  it, and a variant of it exists before 0.140.0. (ii) The join-side
  mirror: a late OLD join after an indexed newer leave (join@5, leave@11,
  late join@10) re-adds the member locally while late nodes say
  non-member. In a private channel join@10 still needs a valid invite;
  the join is user-signed only, so the impact is low.
- Already-indexed no-op leaves/joins (written before this release, e.g. a
  past leave flood) are not purged from `CHANNEL_META_MSGS`; they cost
  paging work but can no longer starve anything (all rows are paged; the
  bounded ride-along ranks Join/Leave last). A wallet's join/leave rows
  older than its newest 32 are evicted from the index, so late nodes only
  replay that wallet's newest 32 changes. A node that receives a rejoin
  BEFORE the kick/ban it follows still ends with the member removed
  locally (deliberately fail-closed; a backfilling requester replays the
  true order). For a voluntary leave the rejoin is re-applied (see Fixed,
  S-W1). Index state written by an earlier 0.140.0 development build
  carried only a row count; those rows are not tracked for eviction.
- `channel_membership_index` is node-local and not in snapshots; like
  `channel_role_watermarks` it is a new CF that must be opened, so a
  downgrade to 0.139.0 fails to open the database.
- Behind a reverse proxy that reaches the node from a non-loopback
  address (Docker bridge gateway, separate proxy host) with the default
  `[api] trusted_proxies = []`, every client shares the proxy's IP for the
  per-IP limits — including federation, where one client IP may hold at
  most 2 of the node's 8 concurrent outbound fetch slots, so the whole
  node is limited to 2 concurrent federations. Configure `trusted_proxies`
  for the proxy (documented in `ogmara.example.toml`) so the limits key on
  the real client.
- `federate_channel` answers an UNKNOWN channel id at or below
  `PRIVATE_CHANNEL_ID_FLOOR` with the 400 `only private channels need
  federation` locally (no limiter budget, fetch permit or DNS); a legacy
  pre-floor private channel can only be federated where it is already
  known.
- A pre-0.139 private channel without `id_derivation_ts` cannot be
  federated onto a node that has never seen it, even by its creator:
  `[channel_verify] require_private_id_derivation = false` no longer
  relaxes the federation path (it only relaxes backfill first-sight).
  Nodes that already hold the channel are unaffected.
- Removal/demotion watermarks use the SENDER's signed timestamp (clamped
  to at most 5 min ahead of this node's clock). Clock skew between
  moderators and members can shift the cutoff by up to that window;
  it converges as later envelopes arrive.
- The one-time `_V3` metadata re-index scans every stored message once on
  the first boot of 0.140.0; on a large node this lengthens that boot.
- **Downgrade:** going back to 0.139.0 after running 0.140.0 fails to open
  the database, because the new `channel_role_watermarks` column family
  must be opened (RocksDB refuses unknown CFs). Upgrade is automatic.
- Moderators added before 0.140.0 have no `grant_msg_id`; their invites
  verify only on nodes that know them, until the creator re-issues the
  grant.
- The startup `localhost_bypass` posture check is heuristic (cosmetic: it
  only decides whether a warning is logged). Container detection checks
  only `/.dockerenv`, so Podman (`/run/.containerenv`) is not detected; a
  hostname `listen_addr` (e.g. `localhost`) fails the IP parse and can log
  a spurious "looks proxied or forwarded" warning.

## [0.139.0] - 2026-10-06

### Security

- **A private channel's `channel_id` is now verified against its
  identity-binding derivation, closing the `federate_channel`
  first-sight-trust residual** documented in 0.138.0's own CHANGELOG
  entry. Previously, a node's first-ever encounter with a given private
  `channel_id` (via federation, live gossip, or sync) trusted whichever
  self-signed `ChannelCreate` it saw first — any registered wallet could
  forge creatorship of a private channel it didn't create, on any node
  that hadn't yet encountered the real one. `docs/specs/05-clients.md`
  has always specified `channel_id = Keccak-256(creator_wallet_address +
  slug + id_derivation_ts) % (2^53 - 1)` for private channels, and all
  three GUI clients already compute it this way — the node simply never
  verified it (only a namespace-separation floor, `channel_id >
  PRIVATE_CHANNEL_ID_FLOOR`). It does now: `ChannelCreatePayload` gained
  `id_derivation_ts` (optional, `#[serde(default)]`), and
  `validate_channel_create`/the new `verify_private_channel_id_derivation`
  recompute and hard-reject a mismatch.
  - **Severity**: the channel creator is auto-added as a member at
    `ChannelCreate` time, and every client derives its key-wrap target
    set entirely from the member list — so winning first-sight on a
    node isn't just local metadata corruption, it gets the real private
    channel key wrapped directly to the attacker on the next honest
    member's key-rotation pass there.
  - **Residual, by design, not an oversight**: the derivation is bound
    by a `2^53 - 1` modulus (a JS-safe-integer constraint on the
    client), not full 256-bit Keccak strength — forging a SPECIFIC
    target `channel_id` costs roughly 2^53 Keccak-256 evaluations
    (hours-to-days of GPU-farm compute), not "infeasible." This raises
    the bar from "one free signature" to a real, non-trivial, per-channel
    cost; it is not full cryptographic closure. Full closure needs a
    separate, later mechanism (out-of-band creator pinning via the
    invite link itself) — tracked as a follow-up, not implemented here.
  - **Absence policy** (`MessageRouter::require_private_id_derivation`,
    new `[channel_verify] require_private_id_derivation` config, default
    `true`): a LIVE create missing the field is always rejected (the
    timestamp-freshness check already ran, so a "legacy" live create is
    impossible by construction — no cutover window needed or used). A
    synced/backfilled create missing the field is accepted only when
    this node already has a local record for that `channel_id` (the
    pure-merge path, already creator-gated, can't be hijacked) —
    rejected on first-ever encounter, exactly the vulnerable case. Set
    the config flag to `false` only as a temporary operator unblock.
  - **Known limitation**: a private channel created before this version
    has no `id_derivation_ts` (the field didn't exist yet) and cannot
    retroactively gain one — the original signed envelope can't be
    amended. It keeps working for members on nodes that already know
    it, but can no longer be federated onto a node that has never seen
    it. This is a real, immediate compatibility cost (no rollout
    waiting window was used for this release) with no code-level fix
    possible; the config escape hatch is the only mitigation.
  - An earlier **invite-based cross-check** (verify the bootstrapped
    creator against whoever the federating caller was invited by) was
    designed and rejected before implementation: a `ChannelInvite` for
    an unknown `channel_id` is deferred-but-accepted, so an attacker can
    trivially self-invite themselves immediately before federating,
    manufacturing the exact "corroboration" such a check would look
    for. Recorded so it isn't re-proposed.
  - Rejects a rare, pre-existing, unrelated bug found while investigating
    this: a positional-array-encoded `ChannelCreatePayload` (the wire
    form `sdk-rust` uses) now has one more field (10, was 9) — covered by
    an extended regression test; no behavior change for that case beyond
    the new field defaulting to absent.
  - **Three self-caught regressions in this fix's own first draft**,
    found by two further audit rounds against the fixed tree (per this
    project's mandatory re-audit rule) and fixed before shipping:
    1. The escape-hatch config check originally ran BEFORE the live/
       synced check, so `require_private_id_derivation = false` also
       disabled the LIVE-create requirement — silently reopening the
       full original vulnerability on live traffic for any operator who
       set the flag for its documented, narrower purpose (unblocking a
       legacy channel's federation). The live check is now unconditional
       and always evaluated first.
    2. `channel_bootstrap_envelopes` (the function `federate_channel`
       uses to fetch a verifiable `ChannelCreate`) selected the single
       OLDEST indexed envelope for a channel_id — but an attacker who
       already knows an EXISTING channel's id can get their own
       competing `ChannelCreate` accepted+indexed with an artificially
       backdated timestamp (the sync ingest path skips the freshness
       check), becoming the new "oldest" and permanently breaking
       federation for that otherwise-legitimate channel on every future
       first-sight node (the forged envelope carries no matching
       derivation). Fixed to prefer the envelope whose author matches
       the channel's already-known `creator` once this node has a local
       record, falling back to oldest only for genuine first sight.
    3. Private channel_ids were trivially enumerable via the unauthenticated
       `GET /api/v1/network/nodes` (no `channel_type` filter on either
       this node's own channel list or other peers' gossiped lists) AND
       via `NodeAnnouncementPayload.channels`, which broadcast every
       subscribed channel including federated private ones — contradicting
       the protocol spec's own documented no-leakage claim. Enumerability
       directly weakens the ~2^53 forgery-cost claim above to ~2^53/N for
       N enumerated targets; both leaks are now filtered to
       `channel_id <= PRIVATE_CHANNEL_ID_FLOOR`.
    4. (Config-consistency note, not a security hole on its own) the
       network-layer `MessageRouter` — the one handling gossip/reconcile/
       sync, not just HTTP — never received the `channel_verify` config
       at all, so the escape hatch above only ever reached API-layer
       requests. Now wired to both router instances.
  - **A fourth re-audit round found fix #2 above didn't actually work**,
    plus a related leak #3 missed:
    - `channel_bootstrap_envelopes`' creator-preference compared the raw,
      possibly device-signed `Envelope.author` against the `CHANNELS`
      row's WALLET-valued `creator` field, so it silently never matched
      any device-delegated create (the normal case for a Klever-Extension
      wallet, not an edge case) and fell through to its "no match"
      fallback — which still fell back to oldest-wins, exactly as gameable
      as the original bug. Fixed at the root instead of patching the
      selector again: `update_indexes` now refuses to even INDEX a non-
      creator's competing `ChannelCreate` for a channel this node already
      has a `CHANNELS` row for (one extra point read, `ChannelCreate`
      only), so the attacker's envelope never becomes a candidate in the
      first place. `envelope_author_is` now also resolves the envelope's
      author to its wallet before comparing, and "no match against a
      known creator" now returns no create at all rather than falling
      back to oldest.
    - `sync_channels_with_peer` sent a `SyncRequest` for every subscribed
      channel — private ones included — to every peer as soon as libp2p
      Identify succeeded, no membership or relationship check at all. A
      worse disclosure than the REST/gossip leaks above: those need a
      query or a propagation wait, this pushed the full private
      channel_id list to any connecting peer for free. Fixed by filtering
      to public/read-public channels only — private channel MESSAGE
      backfill already has its own dedicated, authenticated, membership-
      gated protocol (`PrivateChannelSyncRequest`, `0.138.0` above) that
      this generic loop never served, so nothing legitimate was lost.
  - **Round-4 re-audit hardening**: `TopicManager::subscribed_channels()`
    (undifferentiated public+private) needed the exact same
    `.filter(is_public_channel_id)` composition bolted on independently
    at BOTH of its production call sites (`publish_node_announcement`
    and `sync_channels_with_peer`, fixed separately, two rounds apart) —
    a pattern that, per this project's own recurring-bug-shapes history,
    is exactly how a third caller eventually forgets it. Added
    `TopicManager::subscribed_public_channels()` and switched both call
    sites to it, making "the full list, private ids included" something
    a caller must explicitly opt into via the raw accessor rather than
    something every new caller has to remember to filter out.
  - `PRIVATE_CHANNEL_ID_FLOOR` and the "is this id private" test are now
    one shared `pub const`/`fn is_public_channel_id` in `messages::types`
    instead of four independently-copied local consts (validation.rs,
    router.rs, network/mod.rs ×2, api/routes.rs) — removes the "a future
    edit changes one copy" drift risk the round-3 audit flagged. Noted
    there, and worth restating here: this filter is exact only for a
    `channel_id` that has actually passed `validate_channel_create`'s
    floor check — a legacy row written before the floor existed
    (`chain::scanner`'s pre-floor-collision handling) can still read as
    "public" here despite being `Private`-typed in storage. Honest client
    derivation lands above the floor with overwhelming probability, so
    the residual exposure from this specific gap is small, not zero.

## [0.138.0] - 2026-10-05

### Added

- **Authenticated private-channel history backfill** (`network::private_
  channel_sync`), closing the long-tracked F2 gap: a private channel
  previously federated forward-only (gossip subscription only) — history
  from before federating, or missed while offline, was permanently
  unrecoverable, since `network::reconcile` (the general backfill
  protocol) deliberately refuses every private-channel request (no
  signed membership proof in its wire format). The new protocol is a
  direct structural port of the already-shipped, already-audited
  `dm_sync` two-layer host-bound authentication scheme (node self-
  signature + wallet-delegation claim), with one addition `dm_sync`
  doesn't need: a live, never-cached, per-request channel-membership
  re-check, and `history_visibility` (ForwardOnly/FullHistory)
  enforcement — the first code path capable of violating a creator's
  explicit ForwardOnly choice at all, so this responder enforces it
  fail-closed against the requester's own join time.
  - Triggered by `federate_channel` (first successful federation) and a
    new periodic retry sweep (`[private_channel_sync]` config section:
    `channel_catchup_interval_hours`, `catchup_batch_size`, `max_age_days`
    — mirrors `[backfill]`'s equivalent knobs).
  - **Deliberately out of scope**: `ChannelKeyEnvelope` (encryption-key)
    backfill. `CHANNEL_KEYS`' stored value is a derived JSON cache built
    after the original envelope was validated, not the original signed
    bytes — there's no way to re-serve a row and have a peer
    independently re-verify it, so shipping that would have traded a
    disclosed, bounded gap (a member offline for an entire key rotation
    stays unable to decrypt until the next rotation) for an unbounded one
    (a malicious peer forging key material). See the module's own doc
    comment for the full reasoning.

### Security

- **`federate_channel` no longer trusts an unauthenticated HTTP JSON
  summary for a private channel's `creator`/`history_visibility`/
  `encryption_enabled`.** Found during this release's own audit pass:
  the endpoint rebuilt its ENTIRE local `CHANNELS` row from a bespoke
  JSON object scraped from a caller-supplied `host_url` on *every* call
  (not just the first), with no signature check and no merge against the
  existing row — letting an attacker repeatedly call `/federate` with a
  forged response to overwrite a channel's `creator` locally (trusted
  elsewhere for granting mod-level permissions) or widen a creator's
  ForwardOnly `history_visibility` choice to FullHistory. Fixed by
  requiring the host's response to also carry the ORIGINAL signed
  `ChannelCreate` (+ all `ChannelUpdate`) envelope bytes
  (`reconcile::channel_bootstrap_envelopes`, new, deliberately narrower
  than the existing `channel_meta_envelopes` — excludes Join/Leave/Kick/
  Ban/Unban, which would over-disclose to this endpoint's unauthenticated
  caller) and routing them through `process_synced_message` — the same
  full-signature-verification pipeline every other envelope in this
  codebase already goes through, rather than a bespoke, weaker inline
  path. No information disclosure changed: every field in the new
  envelope fields was already present, unsigned, in the existing JSON
  response.
  - Membership writes changed from a raw, unlocked `put_cf` to the
    existing hardened, lock-protected `add_channel_member` (gains the
    `channel_membership_lock`, the `member_count` increment this path
    always skipped, and the same `invite_links_disabled` gate
    `ChannelJoin` ingest already enforces, which this endpoint never
    checked at all).
  - Fixed a self-introduced regression caught by this release's own
    re-audit before shipping: the first version of
    `channel_bootstrap_envelopes` selected the LATEST `ChannelCreate`/
    `ChannelUpdate` row by timestamp. For `ChannelCreate` this reopened
    the exact forgery the fix was meant to close — `CHANNEL_META_MSGS`
    indexes every *accepted* `ChannelCreate` envelope, even one a
    registered wallet forges for an already-existing channel_id (the
    merge logic ignores it, but the envelope is still stored+indexed with
    a later timestamp) — so "latest" could hand a bootstrapping node the
    impostor's envelope. Fixed to select the EARLIEST `ChannelCreate`
    (which necessarily predates any such competing claim) and to return
    ALL `ChannelUpdate` envelopes in order (each is a partial patch, not
    a snapshot — "only the latest" silently dropped fields set by earlier
    ones and never touched since).
  - Fixed an unlocked `CHANNELS`-row read-modify-write (patching
    `federated_from`) that could revert a concurrent, lock-protected
    `key_epoch_floor` raise (P2d forward-secrecy) or `member_count`
    update from a race with `ChannelLeave`/`ChannelUpdate` — now runs
    inside `Storage::with_channel_membership_lock`.
  - Added a 4 MiB streamed read cap on the host response (previously
    unbounded — a memory-exhaustion vector via any caller-suppliable
    `host_url`).
  - **Known residual, not fully closed by this fix**: a node's very
    first encounter with a given private `channel_id` — by federation or
    any other path — has no independent anchor (private channels never
    exist on-chain) to distinguish a genuine creator's self-signed
    `ChannelCreate` from an attacker's. This is a pre-existing property
    of the whole private-channel trust model, not introduced by
    federation, but federation is what makes a brand-new node's first
    encounter attacker-reachable at all. This release raises the bar
    from "run any HTTPS endpoint" to "hold a registered wallet + a valid
    signature + the channel_id" (itself already sufficient, by this
    system's own design, for permissionless `ChannelJoin`) — a real
    improvement, not a full close. Fully closing it needs either
    cross-checking the bootstrapped creator against something the
    federating caller already holds (e.g. the inviter identity from
    their own `ChannelInvite`), which would require a `FederateRequest`
    wire-protocol change reaching every client, or accepting this as
    bounded residual risk consistent with the existing `ChannelJoin`
    permissionless-by-channel_id design. Left open for a follow-up
    decision.
  - **Compatibility**: breaking for federation against a host node not
    yet running this version — the new verification step fails closed
    (`BAD_GATEWAY`) rather than falling back to trusting raw JSON.
    Upgrade hosts before relying on cross-node federation.

## [0.137.1] - 2026-10-01

### Fixed

- **Real chat content was silently dropped project-wide during reconcile
  backfill**, hidden behind 0.136.0/0.137.0's "successful" completion
  signal. Root cause: `envelope_targets_channel`'s cross-channel-smuggling
  pre-check deserialized payloads into `serde_json::Value` to read just
  `channel_id` — JSON has no binary type, so this hard-errored (and the
  envelope was dropped) the instant a payload contained a MessagePack
  binary field, which every ENCRYPTED `ChatMessage` has
  (`enc_content`/`enc_nonce`) and every channel in this project is
  encrypted by default. Confirmed live against real wire bytes (a 62-
  message real channel entirely missing after a reconcile session that
  reported itself complete) before fixing.
- The first fix (a narrower `{ channel_id: u64 }` probe struct) traded
  that bug for a related one: `rmp_serde` requires a msgpack ARRAY's
  element count to equal the target struct's field count, so a 1-field
  probe against `sdk-rust`'s positional-array wire form (11 fields for
  `ChatMessagePayload`, 9 for `ChannelCreatePayload`, etc.) fails
  `LengthMismatch` rather than reading the first field — meaning
  array-encoded envelopes from `sdk-rust` clients were STILL silently
  dropped. Fixed for real this time by decoding through
  `deserialize_payload`, the project's one canonical decode function,
  which uses each type's complete real struct (so field count always
  matches both wire forms) rather than a narrower stand-in.
- The identical `serde_json::Value` pattern existed at the LIVE
  ingest-time index writer too (`MessageRouter::update_indexes`'s P-3b
  block) — the actual index a backfilling peer is served from. An
  array-encoded `ChannelCreate`/`ChannelUpdate` (or any of the other 6
  indexed types) was simply never indexed into `CHANNEL_META_MSGS` at
  all, so even a correct requester-side fix couldn't help if the
  responder never had the row. Fixed identically.
- `Storage::backfill_channel_meta` (the one-time migration doing the same
  decode) was fixed identically — but discovered to be permanently
  unreachable on every node that had ever booted a prior version, since
  it was guarded by a sentinel already set. Introduced a new sentinel
  (`CHANNEL_META_INDEXED_V2`, replacing the unversioned original, which
  is removed rather than kept as dead code) so the repaired backfill
  actually runs once more on upgrade. Also widened its covered type set
  from 4 (Create/Update/Join/Leave) to the same 8 `update_indexes`
  covers live (adds Delete/Kick/Ban/Unban) — those were never backfilled
  at all, by any prior version.
- `ChatEdit`/`ChatDelete`/`ChatReaction`'s cross-channel check was
  rejecting on a mismatched `channel_id` — but that field is
  author-controlled and the router (`resolve_chat_channel_id`)
  deliberately never trusts it, instead re-deriving the real channel via
  the edited/deleted message's `target_id`. Rejecting on it actively
  dropped genuine edits/deletes during backfill, reopening the W6
  "deleted content resurfaces on a backfilling node" class one layer up.
  Now defers unconditionally to the router for these three types.
- `ChannelKick`/`ChannelBan`/`ChannelUnban` ride the same metadata-
  reconcile page as `ChannelCreate`/`Update`/`Delete` but weren't bound
  by the per-channel smuggling check, defeating its scoping purpose for
  these three types. Now bound identically.

### Security

- **Three further audit rounds (Code + Security in parallel) chasing this
  fix** — each of the first two rounds found a real, confirmed bug in the
  round before it (see Fixed above); the third round came back with only
  cosmetic findings (stale comments, a redundant test fixture).

## [0.137.0] - 2026-09-30

### Added

- **Peer-completeness comparison + staleness tracking for channel-history
  backfill.** 0.136.0's completion signal still trusted whichever fanout
  candidate answered FIRST with verified progress — live-tested on a
  freshly-reset node, this let a long-decommissioned but still-reachable
  "ghost" peer (constantly reconnecting, so unusually fast to answer) win
  the race with its own stale copy of a channel, over darkw0rld/freeweb's
  fuller, slower responses. A fresh trigger now opens a short (3s,
  capped at 16 concurrently system-wide) comparison window across every
  fanout candidate instead of racing to the first one: rank whichever
  candidates answer informatively by self-reported page size (used only
  to pick try order, never trusted alone), then try them in that order
  through the existing router-verification pipeline, stopping at the
  first one that delivers genuine new signed content. Peers that lose
  comparisons `[backfill] stale_peer_threshold` (default 3) times in a
  row get deprioritized — never excluded — in future fanout selection,
  with a periodic (`stale_peer_reprobe_hours`, default 24h) extra probe
  so a genuinely-recovered peer can requalify.
- New config: `[backfill] stale_peer_threshold` and
  `stale_peer_reprobe_hours`.

### Security

- **Three audit rounds (Code + Security in parallel) on this new
  feature**, on top of the already-hardened 0.136.0 base:
  - Round 1 found and closed: staleness scoring fed raw, pre-
    verification, self-reported page sizes into the comparison BEFORE
    trying anyone, letting a peer padding a huge garbage/duplicate-heavy
    count become the reference and drag every honest peer's staleness
    counter up — the inverse of the feature's purpose. Also found and
    closed two unrelated-but-real gaps in the same pass: no cap on
    concurrently-open comparisons (each buffering full response bodies
    in memory, reachable at scale by the ordinary node-startup subscribe
    loop with no attacker needed) and no cap/prune on the new per-peer
    health map (the identical Sybil-growth shape this file had already
    fixed once for its gossip-rate-limit state, not carried over).
  - Round 2 found and closed: the redesigned verified-outcome scoring
    still had a gap — `has_more = true` was treated as an unconditional
    win regardless of whether that page verified anything, letting a
    peer claim "more is coming" with a padded or all-duplicate first
    page and win the comparison for free, fully reopening the round-1
    class of bug via a different code path. Also tightened the
    concurrency cap (64 → 16) after finding the original bound worst
    case at multi-gigabyte memory, and fixed a minor ordering bug where
    a capped-out trigger could burn a stale peer's daily reprobe chance
    without ever sending it a request.
  - Round 3 came back clean from both audits. One non-blocking residual
    was found and explicitly recorded rather than fixed further: the
    round-2 fix can also reject a genuinely honest peer whose oldest
    history happens to overlap ours but who holds real newer content on
    a later page — judged acceptable to defer (not security/data-loss/
    DoS-class, self-heals via any other candidate with real first-page
    content, and a proper fix risked reopening what this round just
    closed).

## [0.136.0] - 2026-09-30

### Fixed

- **Closed a permanent partial-sync bug in channel-history backfill.**
  `NetworkService::maybe_trigger_backfill` used to gate a channel's P2P
  history reconciliation on "does `CHANNEL_MSGS` have ANY local row for
  this channel" — which flips true, and locks out backfill for the rest
  of the process, the moment a single message arrives via live gossip
  ahead of a full backfill completing. A node could get stuck at
  whatever partial history it happened to have at that instant, with no
  way to recover short of wiping local data and restarting. Found live
  on a production node: channel/user metadata (chain-scan-driven) synced
  correctly while message history (gossip-catch-driven) was badly
  incomplete despite the node running for days.
  - Replaced the any-row heuristic with a real, persisted completion
    signal (new `storage::schema::cf::CHANNEL_BACKFILL_STATE`, stamped
    only when a reconciliation session reaches genuine natural
    completion) and a new periodic retry sweep
    (`retry_incomplete_channel_backfills`, piggybacked on the existing
    30s bootstrap tick, bounded per-tick via a rotating cursor) so an
    incomplete channel keeps getting retried without needing a restart.
  - New config: `[backfill] channel_catchup_interval_hours` (default 6,
    mirrors `news_catchup_interval_hours`) and `catchup_batch_size`
    (default 25, ceiling 10,000). Removed the dead, never-implemented
    `force_resync_if_stale_days` field it replaces.
  - Private channels (unconditionally refused by the responder anyway)
    are now skipped client-side instead of being retried forever.
  - Fixed a related off-by-one in `build_response`'s page-cap detection:
    a channel whose eligible history landed exactly on the page-size
    boundary got a false `has_more = true`, forcing a pointless
    follow-up round-trip that then looked "uninformative" and never
    settled — the same failure class, reached a different way.
  - **Known, deliberately deferred residual**: if a channel accumulates
    more stale (older-than-window) messages than the page cap, the
    ascending-from-oldest scan can exhaust its probe budget on stale
    rows alone, reproducing a narrower version of this same bug. Not
    reachable at this project's current scale; mitigated today by
    setting `max_age_days` to unlimited. See the doc comment above
    `probe_limit` in `src/network/reconcile.rs`.

### Security

- **Two forgery classes in the new completion signal, found and closed
  across the fix's own mandatory re-audit rounds** (four rounds total —
  Code + Security audits run in parallel each round, per this project's
  pipeline):
  - Round 1: the completion mark initially fired on any response merely
    shaped like "no more data," letting an attacker win the fanout race
    with a single instant, free, all-garbage reply and permanently
    suppress a channel's real history — worse than the bug being fixed.
    Closed by requiring genuine router admission before marking
    complete.
  - Round 2: that fix still counted `RouteResult::Duplicate`, which the
    router grants BEFORE signature verification and keys globally (not
    per-channel) — an attacker could replay any msg_id that already
    exists anywhere on the node, paired with a forged envelope claiming
    the target channel, to reach `Duplicate` for free. Also found the
    same response shape was pre-empting honest still-in-flight fanout
    siblings. Closed by gating completion, sibling-cancellation, and the
    unproductive-page backoff strictly on `RouteResult::Accepted` (real
    signature verification), matching an existing precedent already in
    this file's `sync` protocol handler.
  - Round 3 confirmed both classes closed by reading `process_message_
    inner` end-to-end, and flagged a still-open, explicitly-documented,
    lower-severity residual: a fresh, unregistered keypair can still
    sign one trivial message against a genuinely open Public channel
    (`channel_type == 0`; ReadPublic is unaffected — `check_readonly_
    channel` already gates it to the creator/a moderator) and reach
    `Accepted` cheaply, since the sync/backfill ingestion path is
    deliberately PoW-exempt and unrate-limited. Unlike rounds 1-2, this
    is no longer *permanent* — a false completion now expires after
    `channel_catchup_interval_hours` (default 6h). Fully closing it needs
    either the deferred spec-14 fingerprint/epoch-root completeness proof
    or a cheaper interim hardening (e.g. requiring 2+ independent peers
    to agree); deliberately not attempted in this pass and recorded in
    the `ReconcilePending::total_accepted` doc comment so it isn't
    mistaken for closed.
  - Round 4 (the `build_response` off-by-one fix above, plus doc-comment
    corrections) came back clean from both audits — the pipeline's
    mandatory re-audit gate is satisfied.

## [0.135.0] - 2026-09-29

### Security

- **Closed the permanent public-channel squatting risk flagged in
  0.134.2's Security section.** An attacker who gets an L2 node to
  accept a forged `ChannelCreate` (before the real on-chain
  `ChannelCreated` event is scanned, or for an id that may never be
  scanned) previously gained standing `creator` rights — kick/ban/
  delete/moderate — never actually granted on-chain. This took **TEN
  audit rounds** to close safely; each of the first nine passes was
  built, tested, and believed complete, and each of the first nine was
  then caught by the mandatory "re-audit the FIXED tree" pass with a
  genuine, sometimes worse, unresolved issue — including two consecutive
  rounds where the fix for one round's finding became the next round's
  finding, one round where the fix for a starvation bug introduced a
  critical detection-bypass in an unrelated code path, one round where a
  fix applied to one arm of a match left a structurally-identical
  sibling arm completely unguarded, and one round where sweeping for
  THAT exact pattern found the identical bug shape pre-existing in a
  sibling handler nobody had examined. **Round 10 is the first round
  where both audits came back completely clean** — the pipeline's
  mandatory re-audit gate is now satisfied. Full round-by-round history,
  including the process lessons this arc reinforced, is preserved in
  project memory (`project_l2_node_scanner_pagination_gap.md`) as a
  process record; this entry describes the FINAL shipped design.
  - **Bulk SC-authoritative enumeration.** `ChainScanner::
    sweep_channel_verification` walks the SC's own `1..=channel_count`
    id space directly (`chain::sc_views::get_stats`), independent of
    whatever exists locally — channel_ids mint strictly sequentially
    on-chain and are never reused, so this space is complete and immune
    to local-table flooding (the original design's fatal flaw).
  - **Three lanes, each with an independently reserved share of the
    per-tick RPC budget** (`chain::scanner::partition_sweep_budget`) —
    no lane can take budget from a lane it hasn't started yet, so a
    saturated lane degrades only its own throughput:
    - *Priority* — every id newer than a persisted high-water mark;
      closes a new squat fast (should be 0-1 ids/tick in practice).
    - *Out-of-range* — rotates through the BOUNDED window
      `[channel_count+1, channel_count+PUBLIC_CHANNEL_ID_MARGIN]`
      (`chain::scanner::next_out_of_range_id`), closing the gap bulk
      enumeration structurally cannot reach: `channel_id` has no upper
      bound anywhere in the codebase, so an attacker claiming an id
      ABOVE the current count — including the very next one about to
      be minted — would otherwise be invisible. The window's SIZE is
      bounded at ingestion (`messages::router`'s `ChannelCreate`
      handler rejects a Public/ReadPublic `channel_id` more than
      `PUBLIC_CHANNEL_ID_MARGIN` above the cached on-chain count, the
      same pattern proven below for Private ids) rather than merely
      making padding it more expensive — a full rotation now completes
      in a bounded number of ticks no matter how much an attacker pads
      the window, because there is no slot outside it to hide in.
    - *Round-robin* — re-walks the FULL `1..=channel_count` space,
      including already-verified rows (wrapping), catching a
      `ChannelTransferred` lost to a scan gap or a snapshot-imported
      row that inherited another node's verdict with no independent
      check. Skips a row confirmed within the last 24h for free, so
      budget isn't spent re-confirming fresh rows as often as it's
      spent on genuinely stale/unverified ones.
  - **`channel_type` is spec-correct**: a confirmed match never touches
    it; a correction only overwrites it when the row is *currently*
    (re-checked fresh under `channel_membership_lock`) Private — the
    SC's immutable on-chain snapshot never overrides a legitimate
    L2-authoritative Public↔ReadPublic flip (`ChannelUpdate`).
  - **Verification bookkeeping lives in its own unhashed
    `CHANNEL_VERIFICATION` column family**, excluded from
    `snapshot::DOMAIN_CFS` — none of it touches the CHANNELS row or the
    anchored Merkle state root, so it can never cause cross-node anchor
    divergence.
  - **`PRIVATE_CHANNEL_ID_FLOOR` (2^32)**: a Private-typed
    `ChannelCreate`'s `channel_id` must exceed this floor
    (`validate_channel_create`) — bounds a private channel's id, at
    ingestion, far outside the small sequential space the SC will ever
    reach, closing a (assessed as already near-impossible, now provably
    closed) id-collision edge case with an unrelated real channel.
  - **Tombstone-poisoning cross-check** (`ChannelCreate` a not-yet-real
    id, then `ChannelDelete` it — permanently blocking its real future
    creation): `tombstone_channel` records `deleted_by`, and the
    priority/round-robin lanes cross-check it against the SC's live
    creator via `verify_one_channel_creator`'s no-local-row branch, the
    moment the id becomes real and the SC can give a conclusive answer.
    **Detection, not prevention** — see Known limitations. Exempted for
    admin/REST-authenticated deletes (`Storage::
    mark_tombstone_as_admin_delete`), which are a different trust
    boundary entirely and would otherwise false-alert on every routine
    moderation delete.
  - **`RateCategory::ChannelCreate`** (20/hour/wallet) — was previously
    uncategorized `Other` (144,000/day/wallet).
  - **`CHANNEL_VERIFICATION_ALERTS_TOTAL`**
    (`GET /admin/metrics/snapshot` →
    `chain.channel_verification_alerts_total`): a monotonic counter
    bumped on every squat-correction and poisoning-mismatch detection —
    previously `warn!`-log-only, invisible without active log scraping.
  - `creator_verified_at`/`creator_verification_failed` stripped from
    public unauthenticated channel API responses.
  - 24 unit tests cover the invariants each audit round found missing:
    the confirmed/corrected `channel_type` gate, both cooldown
    decisions, the out-of-range rotation's bounded coverage, budget
    partitioning, the private-id floor, and the tombstone-guard race.
  - **Round 6**: the round-5 diff was re-audited (code + security, in
    parallel) — this is the round that finally confirmed the Lane 2
    rotation and margin-based bound genuinely close the "reduced not
    removed" pattern (both auditors tried hard to break it and could
    not) — but found ONE new CRITICAL and several real findings in the
    other round-5 additions:
    - **CRITICAL, found independently by both auditors — the "admin
      delete" tombstone-poisoning exemption completely nullified
      detection.** `DELETE /api/v1/channels/{id}` is plain Klever-wallet
      auth, and its ONLY authorization check is `creator ==
      auth_user.address` against the LOCAL, unverified CHANNELS row —
      the exact forgeable claim the poisoning check exists to catch. Any
      wallet that forges a `ChannelCreate` naming itself creator was
      thereby ALSO authorized to call this endpoint and get the
      exemption stamped, silencing detection more cheaply and quietly
      than the signed-envelope path it was meant to be safe alongside.
      **The exemption's stated false-positive premise was also wrong**:
      this route's own creator check already guarantees `deleted_by ==
      real_creator` for a genuine on-chain channel, so the "false alert
      on routine admin deletes" it was built to prevent does not occur
      for the legitimate case. **Fixed: fully reverted** — the exemption,
      `Storage::mark_tombstone_as_admin_delete`, and its check in
      `check_tombstoned_channel_for_poisoning` are removed. No
      replacement exemption is needed.
    - **BLOCKING — Lane 1 (priority) forfeited cooldown-deferred ids to
      Lane 3's weeks-to-years cadence, defeating its own purpose for
      exactly the ids that matter most.** `verify_one_channel_creator`
      returned `0` identically for "genuinely nothing to check" and "hit
      a cooldown" — but an id can carry cooldown state from BEFORE Lane 1
      ever reaches it (Lane 2 flagged it while still out-of-range, and it
      became real moments before Lane 1 arrived), so "no RPC spent"
      didn't mean "safe to advance high-water past." **Fixed**: a new
      `VerifyStep{rpc_calls, deferred}` return distinguishes the two;
      Lane 1 now stops advancing `CHANNEL_VERIFY_HIGH_WATER` at the FIRST
      deferred id each tick (while still spending budget checking ids
      past it), so a deferred id is re-examined next tick instead of
      being forfeited.
    - **WARNING — the margin check's fail-open (`LAST_KNOWN_CHANNEL_COUNT
      == 0`) conflated "unknown" with "a genuine zero count," and had no
      backstop for the window it's open.** A fresh node's first sweep
      tick, `[channel_verify]` disabled, or a stuck/misconfigured Klever
      endpoint left the FULL `u64` id space unbounded during that window
      — narrower than pre-round-5, but not closed. **Fixed two ways**: a
      written `0` (a real fresh-network count) is no longer treated as
      "unknown" (only a genuinely absent/unparseable cache value is); and
      a new absolute backstop — reject any Public/ReadPublic `channel_id
      >= PRIVATE_CHANNEL_ID_FLOOR` (2^32) in `validate_channel_create`
      itself, needing no cache and therefore never failing open — bounds
      the remaining gap from "any `u64`" down to "somewhere under 2^32."
    - **WARNING — a currently-Private row whose id turns out to have real
      on-chain backing under an unrelated creator was auto-converted to
      that creator/type.** This was the intended fix for "self-label
      Private to dodge verification" before `PRIVATE_CHANNEL_ID_FLOOR`
      existed — but the floor now closes that bypass at ingestion, so
      the only rows left reaching this path are pre-floor legacy rows,
      which can no longer be told apart from a genuinely legitimate old
      private channel that happens to collide with an unrelated on-chain
      id. **Fixed**: `ChannelVerificationOutcome::Corrected` no longer
      touches a currently-Private row at all — detected, not corrected
      (same posture as tombstone-poisoning), surfaced via a `warn!` +
      the alert counter for operator review. The `getChannelInfo` SC
      view call this used to make (and the now-fully-unused
      `ChannelInfo`/`decode_channel_info`) are removed.
    - Also fixed in this pass: the chain scanner's own `ChannelCreated`
      re-scan merge path was found to violate the SAME `channel_type`
      L2-authority invariant this whole feature exists to protect
      elsewhere (round 2's rejected design, reintroduced in a sibling
      code path) — it unconditionally overwrote `channel_type` on every
      re-scan of an already-known channel, reverting any legitimate
      `ChannelUpdate` ReadPublic flip; now only corrects FROM Private,
      same as the sweep's own logic. `mark_channel_creator_verified` is
      now stamped AFTER its corresponding CHANNELS row write succeeds,
      not before — a failed write no longer leaves a "verified" record
      standing (which, combined with the new 24h positive-reverify
      cooldown, could have shielded an uncorrected row from re-checking
      for up to a day).
  - **Round 7**: the round-6 diff was re-audited (code + security, in
    parallel) — the round-6 fixes (admin-delete reversion, Lane 1's
    deferred-id tracking, the margin/backstop fail-open fixes, the
    Private-conversion removal, the `mark_channel_creator_verified`
    reordering) all held up under independent re-verification. Two real
    findings, both now fixed:
    - **The `channel_type` protection the round-6 audit added to the
      `ChannelCreated` re-scan merge left `creator`/`slug`/`created_at`
      in the SAME branch still unconditional** — a legacy pre-
      `PRIVATE_CHANNEL_ID_FLOOR` Private row colliding with a real
      on-chain channel had its ownership and identity silently
      overwritten every re-scan, the identical self-label-collision
      class this feature closes elsewhere, reachable through a
      different code path than the one round 6 actually fixed. **Fixed**:
      the whole merge decision is now `detect, alert, touch NOTHING`
      for a currently-Private row (mirroring `apply_channel_
      verification_result`'s posture exactly), extracted into a new
      pure `merge_channel_created_into_existing` function — unit-tested
      directly, since the surrounding event handler has no HTTP-mocking
      harness otherwise.
    - **Both places implementing "detect, don't auto-correct" for a
      Private collision (`apply_channel_verification_result` and the
      `ChannelCreated` merge above) were unconditionally stamping
      `creator_verified_at` on the very row they'd just declined to
      correct.** That armed the new 24h positive-reverify cooldown on
      exactly the row most needing to stay re-checkable, silencing
      re-alerting for up to a day on a collision that remained
      unresolved the entire time — undercutting this round's own
      "detect and keep alerting" intent. **Fixed**: the verification
      stamp is now gated on whether a correction actually happened, not
      merely on whether a check happened — a detected-but-unresolved
      collision leaves `creator_verified_at` untouched, so the next lane
      pass that reaches it makes a fresh check and alerts again.
  - **Round 8**: the round-7 diff was re-audited (code + security, in
    parallel). The security audit came back clean; the code audit found
    **one CRITICAL**: `apply_channel_verification_result`'s `Confirmed`
    arm had NO `currently_private` guard at all, unlike the `Corrected`
    arm right next to it that rounds 6-7 had just fixed. The caller
    picks `Confirmed` purely from `verified_creator == stored_creator`,
    decided BEFORE any Private check — so a currently-Private row whose
    stored creator happens to MATCH the SC's real on-chain creator for
    that id reached `Confirmed` with no detection at all. That match is
    trivial for a deliberate attacker to arrange (sign both the local
    Private `ChannelCreate` and the real on-chain create with the SAME
    wallet) — it is, in fact, the ONLY way to dodge `Corrected`'s
    detection, making this the exact case a determined attacker would
    engineer, left open by fixing only the accidental-mismatch sibling
    case. Worse than the round-7 bug it resembles: that one delayed
    re-alerting by up to 24h; this one alerted NEVER, and self-renewed
    every time a lane happened to re-check the id, since the same
    attacker-controlled match holds every time. **Fixed**: `Confirmed`
    now branches on `currently_private` exactly like `Corrected` —
    ANY on-chain backing for a claimed-Private id is treated as an
    anomaly regardless of whether the creator happens to match. A new
    unit test seeds a currently-Private row against `Confirmed`
    specifically (the prior test suite only ever seeded `Confirmed`
    against a diverging ReadPublic type — zero coverage existed for
    this exact combination). The security audit's own note — a
    theoretical, currently-unreachable gap if `meta.as_object_mut()`
    ever returned `None` for a confirmed-non-Private row (no CHANNELS
    writer in the codebase produces a non-object row today) — is
    recorded rather than fixed, since closing it would mean guarding
    against a writer that doesn't exist.
  - **Round 9**: the round-8 diff was re-audited (code + security, in
    parallel). Both this round's own targeted fix AND a broader sweep of
    the whole diff for "an attacker-preferred sibling arm left
    unguarded" (round 8's newly-named pattern) — the security audit's
    sweep came back clean; the code audit's sweep found **one CRITICAL,
    pre-existing** (not introduced by any round of this feature — just
    never examined until this round's sweep, prompted by round 8 naming
    the pattern): `ScEvent::ChannelTransferred`'s handler unconditionally
    overwrote a channel's `creator` field with no currently-Private
    guard at all — the identical bug `ChannelCreated`'s sibling merge
    was fixed for in rounds 6-7, in a handler nobody had re-examined
    since. `messages::router`'s `is_channel_creator`/`channel_creator_
    check` gate delete/ban/update/invite authority purely on
    `CHANNELS.creator`, with no `channel_type` distinction — so for a
    pre-`PRIVATE_CHANNEL_ID_FLOOR` legacy row colliding with a real
    on-chain id, whoever controls the ON-CHAIN side of that id's
    transfer (not the victim's own signing key — a materially lower bar
    than round 8's bug) could silently seize delete/ban/update/invite
    authority over an unrelated real user's currently-Private channel.
    **Fixed**: extracted a new pure `apply_channel_transfer_to_existing`
    function (mirroring `merge_channel_created_into_existing`'s already-
    established detect/alert/touch-nothing posture and reusing its
    outcome enum, renamed `ChannelFieldMergeOutcome` since it's now
    shared) — 3 new unit tests pin the fix directly, since this handler
    had zero test coverage before this round.
  - **Round 10**: the round-9 diff was re-audited (code + security, in
    parallel) — including an explicit sweep for a THIRD instance of the
    "guard one arm of a match, forget the attacker-preferred sibling"
    shape rounds 8 and 9 had each found once. **Both audits came back
    completely clean** — the first fully clean round, on both audits
    simultaneously, in this feature's entire history. The extracted
    `apply_channel_transfer_to_existing` function was confirmed
    behavior-preserving (diffed field-for-field against the code it
    replaced) and correctly ordered; the historical scanner's shared
    `ChannelCreated`/`ChannelTransferred` unlocked-write residual
    (tracked since round 6) is unchanged, not newly introduced; and a
    review of every other `ScEvent` handler plus `ChannelDelete`/
    `ChannelUpdate`/`ChannelCreate`/`ChannelJoin` in `messages::router`
    found no third instance of the pattern — this specific class of bug
    is judged closed for this feature, not merely unexamined further.
- **Chain-scan gaps are no longer dashboard-invisible.** Every
  `PageOutcome::CapExceededTooDeep` skip is persisted
  (`chain::scanner::GapRecord`, capped at the most recent 500, with
  same-range-repeat dedup) and surfaced as
  `MetricsSnapshot::klever_scan_gap_count`/`klever_scan_gap_blocks_total`
  in `GET /admin/metrics/snapshot`, alongside `sync_lag_blocks` — which
  alone was misleading, since it's computed from the same cursor that
  just advanced past a skipped range. `klever_scan_gap_blocks_total` is a
  separate monotonic lifetime counter, not derived from the capped list
  (which can shrink as old entries are dropped).

### Known limitations (deliberately out of scope this pass)

- **Tombstone-poisoning is detected, not prevented.** A successful
  attempt still tombstones the id until a lane reaches it, and nothing
  automatically reverses it. Synchronously refusing the delete itself
  would require making `messages::router::update_indexes` (and its
  whole synchronous caller chain) `async`, a separate and much larger
  refactor of the core message-ingest path.
- **Moderator/ban/pin state granted during an attack window is not
  automatically reversed** by a later creator correction — only
  `creator` and (conditionally) `channel_type` are corrected. A member
  list's cosmetic `"role": "creator"` field can also go stale until that
  member independently reloads.
- **Self-labeling a channel Private remains a functioning
  join-authorization bypass** (pre-existing, permissive-by-default
  design, tracked separately) — this pass does not close it.
- **Round-robin full-coverage cycle time is impractical at scale** —
  quantified by audit at ~70 days at 100k channels and ~1.9 years at 1M,
  using default budgets. The priority and out-of-range lanes stay fast
  and scale-independent; the round-robin lane's own purpose — catching
  `ChannelTransferred` events lost to a scan gap, and stale
  snapshot-bootstrap imports — degrades toward theoretical at large
  channel counts. A tuning knob (`[channel_verify]` config), not a code
  fix, this pass — though it can no longer be driven to a literal zero
  share regardless of configuration (`config::validate`'s floor of 3).
- Any *other* SC event type lost to a scan gap (user registrations,
  delegations, non-channel state) has no equivalent independent-reverify
  path. A gapped block range itself is still never retried.
- Cross-module Klever RPC rate-limit unification (`sc_discovery`,
  `anchoring`, `governance_autoexec`, `metadata_reconcile`,
  `media_fallback` each call the SC independently with no shared budget)
  remains separate and untouched.
- `mark_tombstone_poison_checked` (the poisoning-check cache) still does
  an unlocked read→await→write — low impact since nothing in the
  codebase ever removes a tombstone, so the worst case is a concurrent
  second delete's `deleted_at`/`deleted_by` getting reverted, not a
  resurrection. `sweep_channel_verification`'s shutdown handling has a
  similar low-severity edge: a shutdown signal arriving in the narrow
  window between a tick firing and `resubscribe()` completing can delay
  graceful shutdown by up to ~20-30s.
- A legitimate Public/ReadPublic channel whose on-chain confirmation is
  delayed by more than `PUBLIC_CHANNEL_ID_MARGIN` ids' worth of
  subsequent chain growth (or, separately, more than the sweep's own lag
  behind the chain tip) would be rejected by the ingestion-time margin
  check until the cache catches up — assessed as generous headroom for
  documented-normal "0-1 ids per tick" creation rates, not a realistic
  ceiling, but worth monitoring if actual usage differs materially.
- **The ingestion-time bounds are prospective, not retroactive, and Lane
  2 no longer scans local rows at all — so a Public/ReadPublic row that
  is ALREADY outside the margin window (or a Private row already below
  `PRIVATE_CHANNEL_ID_FLOOR`) is unreachable by every lane.** Round 4's
  design at least attempted to walk such rows (unsafely, per rounds 4-5's
  own findings); round 6's audits confirmed round 5 closed that
  unsafety by narrowing the lane's scope to match the now-bounded input
  — with the tradeoff that anything already outside the bound has no
  path back into coverage. Three ways such a row could still exist:
  (1) a fail-open window (this node's very first sweep tick,
  `[channel_verify]` disabled, or a Klever endpoint outage) — narrowed
  by the new absolute `PRIVATE_CHANNEL_ID_FLOOR` backstop but not
  eliminated for ids under 2^32; (2) snapshot-bootstrap import
  (`network::snapshot_client`) writes `CHANNELS` rows directly, bypassing
  `validate_channel_create`/`validate_channel_id_margin` entirely — bound
  by the existing snapshot-quorum-agreement trust model, but a
  colluding-quorum snapshot (or a node that legitimately accepted a row
  during its own fail-open window, propagated via snapshot) could still
  smuggle an out-of-bound row into every bootstrapping peer; (3) any
  build predating these ingestion-time checks. Not fixed this pass — the
  cheapest closing move identified (a purely local, zero-RPC periodic
  scan flagging any out-of-bound row for operator review, since no such
  row can be legitimate under the current rules) is recorded for a
  follow-up rather than rushed into this pass, given this exact feature's
  history of new mechanisms introducing new bugs.
- `check_tombstoned_channel_for_poisoning` (an id above `channel_count`,
  visited transiently before Lane 2's window narrowed to exclude such
  ids) and a non-Public/Private "garbage" row's `NoOnChainBacking` result
  can each spend an RPC without ever stamping a cooldown — bounded (the
  lane's own cursor still advances every iteration) but a minor,
  quantified waste; not fixed this pass.
- See `project_l2_node_scanner_pagination_gap.md` (project memory) for
  the full round-by-round history across all ten audit rounds.

## [0.134.2] - 2026-09-28

### Fixed

- **Chain scanner: combinatorial-explosion subdivision on a rate-limited
  catch-up.** When `process_range_paged` hit its 50-page cap, the caller
  always subdivided the block range and retried each half — correct when a
  range genuinely holds more matching transactions than the page budget,
  but useless (and expensive) when the cap was hit purely because the range
  is far from chain tip: the Klever API ignores `startBlock`/`endBlock` and
  always returns newest-first, so every subdivision re-walks the identical
  pages and hits the identical cap. For a 200-block batch far from tip this
  recursed to single blocks — ~400 near-duplicate `process_range_paged`
  calls, each burning up to 50 HTTP requests — and was observed live
  driving a node into a sustained HTTP 429 storm against Klever testnet's
  15-req/min cap, leaving a catch-up scan barely progressing over multiple
  days. `process_range_paged` now tracks the page on which it first reached
  the target range and only subdivides when meaningful budget remained
  (`classify_cap_outcome`); otherwise it logs and moves on without
  recursing. A first pass distinguished "reached at all" as a bare bool,
  which still misclassified a range reached late (e.g. page 48/50) as
  worth subdividing — fixed before merge by requiring at least half the
  page budget to remain after reaching the range, not just that it was
  reached.
- **Chain scanner: no self-imposed pacing on outbound Klever API calls.**
  The inter-page delay (100ms) allowed roughly 10 req/s — about 40x over
  the documented 15-req/min testnet cap — so a catch-up scan typically drew
  a 429 (discarding the whole batch's progress) well before completing a
  50-page walk, meaning the subdivision fix above often couldn't even be
  reached in practice; reactive exponential backoff only kicks in after the
  wasted requests are already spent. Added `throttle_klever_request`, a
  self-imposed minimum spacing (4.5s) applied uniformly before every
  outbound Klever call this scanner makes (block-height poll, transaction
  paging, channel-slug SC view query), to stay under the limit proactively.
- **`ogmara.example.toml` / `Config::default_toml()` drift, breaking
  `config::tests::ogmara_example_toml_matches_default_toml` on HEAD.**
  0.134.1 hand-edited only the example file when adding the `admin_wallets`
  quoting comment; `default_toml()` — the actual source of truth the
  example is generated from and tested against — was never updated,
  leaving that test failing on the 0.134.1 commit as pushed. Synced.

### Security

- The scanner's "skip without subdividing" path for an unreachable range is
  a genuine, pre-existing gap (the old subdivide-to-single-block path was
  equally unable to reach a genuinely-too-deep range — it just spent ~400x
  the requests failing to), not one newly introduced here — but this fix
  makes it far cheaper and more likely to actually complete, so it is
  documented plainly rather than left implicit: a skipped range's SC events
  (e.g. `ChannelCreated`) are **permanently** missed on that node — nothing
  currently retries a skipped range, the chain cursor only advances forward,
  and Phase 2 snapshot bootstrap only ever triggers on a strictly-fresh
  node (`cursor == 0` at startup), not mid-run. A missed `ChannelCreated`
  leaves `messages/router.rs`'s unverified L2 `ChannelCreate` skeleton
  uncorrected, so a squatted `channel_id`'s forged creator can stand
  permanently on an affected node. Not yet fixed: persisting skipped ranges
  for retry/operator visibility (the dashboard currently reports a node
  with silent gaps as fully synced, since `klever_sync_lag_blocks` is
  computed from the same cursor that just advanced past them), and gating
  the router's unverified-creator trust on whether a gap covers that
  `channel_id`. Tracked for a follow-up pass; full 2026-09-28 code + security
  audit findings recorded for that work.

## [0.134.1] - 2026-09-27

### Fixed

- **`ogmara.example.toml` — `admin_wallets` quoting footgun.** The example
  config shipped `admin_wallets = []` with no indication that array
  elements must be quoted TOML strings. Pasting a bare bech32 address in
  (e.g. `admin_wallets = [klv1...]`) fails config-load with "string values
  must be quoted, expected literal string" and crash-loops the node under
  `--restart unless-stopped` with no obvious cause from the error alone.
  Added an inline comment with a quoted example directly above the field.

## [0.134.0] - 2026-09-26

### Added

- **Governance auto-executor** (`chain::governance_autoexec`, `[governance]`
  config section) — a node now auto-executes its OWN node-track governance
  proposals once voting ends and the tally passes (quorum + supermajority
  met), instead of a proposal sitting `closed` indefinitely until an
  operator noticed it in the dashboard and clicked Execute.
  `executeNodeProposal` is already permissionless on-chain
  (`smart-contract`'s `node_governance.rs`); nothing enforced who — or
  what — actually called it. Scope is deliberately narrow: a node only
  ever executes proposals it itself created (matched by `proposer == this
  node's anchor wallet address`). Discovery uses a persisted incremental
  cursor (`LAST_SCANNED_TOTAL_KEY`/`TRACKED_IDS_KEY` in the `NODE_STATE`
  RocksDB CF) rather than re-scanning the full network-wide proposal
  history every tick, so steady-state cost is O(new proposals since last
  tick) + O(this node's own currently-open proposals), not O(total
  proposals ever created) — and the tracked set self-heals across
  restarts. Reuses the exact same `governance_submit` channel the
  dashboard's Execute button already goes through — no new signing path.
  On a submit failure classified as insufficient wallet balance (Klever's
  tx errors carry no structured code, so this uses the same substring
  heuristic `desktop`/`web`'s `klever.ts` already use client-side), fires
  `AlertType::GovernanceProposalExecuteFundsBlocked` (dedup left to
  `AlertEngine`'s own per-type cooldown, same as `MetadataDriftDetected`)
  and backs off to `funds_retry_interval_secs` (default 6h) instead of
  retrying every tick; an unclassified failure backs off 1h. Default
  `auto_execute = true` (opt-out, not opt-in — unlike
  `[anchoring.metadata]`, the feature has no privacy trade-off and cannot
  touch another node's proposal); `check_interval_secs` and
  `funds_retry_interval_secs` are both validated `> 0` at config-load
  (`tokio::time::interval` panics on a zero duration).

### Changed

- **`sc_views::list_proposals_generic` (backs `listProposals`/
  `listNodeProposals`, used by both governance tracks' dashboard views AND
  the new auto-executor above) now decodes proposal rows leniently.** A
  single row that fails to decode (e.g. a non-UTF-8 `description` — that
  field is attacker-influenced and validated only for LENGTH at create
  time, never encoding) used to fail the ENTIRE page. Since a page must
  decode successfully before pagination can advance past it, one hostile
  `createNodeProposal`/`createProposal` call from any registered
  node/user could have permanently wedged every OTHER node's new
  auto-executor network-wide, not just the dashboard list view. The
  function now skips an undecodable row with a `warn!` log instead of
  failing the page.

### Security

- **Depends on smart-contract 0.11.0's quorum-denominator snapshot fix**
  for correctness under node churn: `getNodeProposalTally`'s live
  `active_node_count` denominator could previously be shrunk by
  `pauseNode`/`unregisterNode` calls made AFTER voting closed, and an
  automated executor acting on that live tally without a human eyeballing
  it first would have made that manipulation silently consequential. Once
  the upgraded contract is deployed, this node reads the corrected,
  creation-time-snapshotted quorum from the same view unchanged.

## [0.133.0] - 2026-09-24

### Added

- **Encrypted `ChatEdit` support** — a `ChatEdit` targeting an already-encrypted
  channel message can now carry its new text as ciphertext
  (`enc_content`/`enc_nonce`/`key_epoch`, protocol §3.7), the same mechanism
  `DirectMessageEdit` has had since L2 v0.70. Previously this was DM-only:
  `validate_chat_edit` had no encrypted branch at all, and the read-time
  projection (`project_edited_payload`) only ever merged the plaintext
  `content`/`attachments`/`buttons` fields for a `ChatMessage` — an encrypted
  edit would have been REJECTED outright by validation (empty `content`, no
  attachments), and even if that check were bypassed, the projection would
  have silently ignored any `enc_content` it carried. This was blocking a
  real feature: the interactive-message-buttons plan's Phase 6 worked example
  needs to edit a bot's own message in place (swap in a new button row / new
  card content) to demonstrate an in-place menu — which only actually works
  end to end in an encrypted channel if the node can apply an encrypted edit,
  and new Public/ReadPublic/Private channels are all encrypted by default.
  Whether the encrypted path applies is derived from the ORIGINAL message's
  own shape, not a separate flag — an edit whose encrypted-or-plaintext shape
  disagrees with the message it targets (a crafted edit, or a race with a
  concurrent edit that changed the shape) is rejected and the original left
  untouched. `docs/specs/01-protocol.md` §3.7 updated (the `EditPayload`
  field table, the encrypted-edit paragraph, and the new `enc_content` byte
  cap). 8 new `validate_chat_edit` unit tests plus 5 new end-to-end tests
  against a real `Storage` instance (`encrypted_chat_edit_projection_tests`)
  cover the new branch and the shape-mismatch handling described below.

### Security

- **Shape-mismatch rejection moved to write time, not just read time** — the
  first pass of the feature above caught an encrypted/plaintext shape
  mismatch only in `project_edited_payload` (read time), whose existing
  fail-safe for an unrecoverable edit is to blank the message's payload
  entirely. Every shipped client today only ever sends a *plaintext*
  `ChatEdit` (no SDK can build an encrypted one yet), so deploying that
  check alone would have turned "editing any message in any encrypted
  channel" — the default for new Public/ReadPublic/Private channels — from a
  harmless no-op into permanent data loss for every reader, the instant the
  edit was next displayed. Fixed (code audit, HIGH) by adding a write-time
  check in `authorize_edit_delete`: a `ChatEdit` whose encrypted-or-plaintext
  shape disagrees with its target's actual stored shape is rejected outright
  — the sender gets a normal error, nothing is stored or gossiped. 5 new
  `chat_edit_encrypted_shape_authorization_tests` drive this through the real
  `process_message` entry point (full signature verification included).
- **Edit/delete type confusion across message types (HIGH, PoC-verified)** —
  `EditPayload`/`DeletePayload` are shared structs with no type tag on
  `target_id`, so nothing stopped a `NewsEdit` from pointing at a
  `ChatMessage`. The validator dispatch is keyed on the *edit's own* type
  (`NewsEdit` → `validate_news_edit`, which has no `enc_content` concept and
  never inspects it), while the projection dispatch in
  `project_edited_payload` is keyed on the *target's actual stored* type —
  so a type-confused `NewsEdit` sailed past `validate_news_edit`, past the
  new ChatEdit-only shape check above (gated on `envelope.msg_type ==
  ChatEdit`, so it never even looked at a `NewsEdit`), and landed in the
  `ChatMessage` projection branch. The security audit's PoC produced a
  20,000-byte ciphertext (2.4× `MAX_CHAT_CIPHERTEXT`), `key_epoch: 0` (a
  value every chat/DM validator explicitly forbids for an encrypted
  message), and plaintext `content` coexisting with `enc_content` — a shape
  every relevant validator is supposed to forbid — written onto the
  attacker's own `ChatMessage`. Impact was bounded to the attacker's own
  messages (the pre-existing authorship check is unbypassed), but it
  defeated caps the code specifically set out to enforce. Fixed by adding a
  type-correspondence check in `authorize_edit_delete`, run before
  authorship or anything type-specific: an edit/delete's own type must match
  what its `target_id` is actually stored as (`ChatEdit`/`ChatDelete` ↔
  `ChatMessage`, `DirectMessageEdit`/`DirectMessageDelete` ↔
  `DirectMessage`, `NewsEdit`/`NewsDelete` ↔ `NewsPost`) — this closes the
  whole class of type-confusion bugs, not just this instance (the same
  unconstrained-`target_id` shape existed, unexploited via this specific
  path, before this version). 5 new `edit_delete_type_correspondence_tests`
  reproduce the audit's own PoC shape and confirm correctly-typed pairings
  are unaffected.
- **Encrypted `ChatEdit` nonce-reuse hardening (NOTE, then found incomplete on
  re-audit and closed properly)** — an encrypted `ChatEdit` that reused a
  nonce under an unchanged `key_epoch` would encrypt the new text under the
  same (key, nonce) pair as whatever ciphertext it collided with, which
  breaks XChaCha20-Poly1305 confidentiality (the two plaintexts' XOR becomes
  recoverable from the two ciphertexts) and exposes the reused Poly1305
  one-time key to forgery. The node never generates nonces itself — all
  crypto here is client-side, the node only relays ciphertext — so this
  could only arise from a buggy or malicious client, but nothing rejected
  it. First fix compared an edit's nonce only against the ORIGINAL message's
  stored nonce; a re-audit (code audit) caught that this misses edit-vs-edit
  reuse, since `project_edited_payload` always overlays only the LATEST
  edit — a second encrypted edit reusing the FIRST edit's nonce at the same
  epoch was still accepted, because the first edit's own encrypted fields
  were never queried. Closed properly in `authorize_edit_delete`: an
  encrypted `ChatEdit` is now compared against the CURRENT effective
  ciphertext — the latest prior edit's `enc_nonce`/`key_epoch` if one
  exists, else the original's — and rejected on a match. Reusing the same
  nonce *bytes* under a *different* epoch remains accepted (a key rotation
  derives a new key, so it is not the same (key, nonce) pair). Note: nonce
  uniqueness for the INITIAL `ChatMessage` send (not an edit) remains a pure
  client obligation — enforcing it server-side would need an unbounded
  per-channel nonce registry, so this hardening only ever covers the edit
  path. 2 tests (`encrypted_edit_reusing_original_nonce_at_same_epoch_is_rejected`,
  `encrypted_edit_reusing_nonce_bytes_under_a_bumped_epoch_is_accepted`).
- **Deploying this version would have retroactively and permanently blanked
  pre-existing encrypted messages (BLOCKING, found on re-audit)** — the
  CHANGELOG originally deferred the "read-time blanking has no recovery
  path" NOTE on the premise that "no encrypted `ChatEdit` existed before
  this version, so there is no legacy data it could apply to." That premise
  was wrong: every node before this version accepted an ORDINARY PLAINTEXT
  `ChatEdit` against an already-encrypted original (there was no shape check
  at all pre-v0.133.0), and that `EDIT_HISTORY` row is permanent. Since
  encrypted channels are the default for new Public/ReadPublic/Private
  channels and every shipped client only ever sends plaintext edits, that
  combination is the NORMAL historical case, not a corner case — testnet
  nodes plausibly already hold such rows. Every node before this version
  projected that combination as a no-op (only the unused plaintext `content`
  field changed; `enc_content`, what every compliant client actually
  renders, was untouched) — but this version's new shape-mismatch check
  would have turned that same stored row into a permanent `payload: null`
  for every reader, forever, the instant it was next displayed, on every
  node that deployed this version. Fixed in `project_edited_payload`
  (api/routes.rs): the plaintext-edit-vs-encrypted-original direction now
  leaves `content`/`enc_content`/`enc_nonce`/`key_epoch` untouched
  (reproducing the exact historical no-op) instead of blanking. The other
  direction (a crafted encrypted edit against a plaintext original) still
  fails closed to a blank — no client before this version could construct
  `enc_content` on a `ChatEdit` at all, so that direction has no legacy rows
  and can only ever be adversarial. New write attempts of the dangerous
  combination are unaffected — `authorize_edit_delete` already rejects those
  before storage, from the fix above.
  **First version of this fix was itself incomplete (caught on a further
  re-audit round)**: it early-returned the original unchanged, which also
  skipped the edit's `attachments`/`buttons` overrides — but every
  pre-v0.133.0 node DID apply those two for this exact row shape (they were
  never gated on ciphertext shape). Deploying that version would have
  silently undone a legacy edit's real effect: restoring an attachment a
  user had deliberately deleted, or re-arming a bot's button row it had
  deliberately cleared (the exact interactive-buttons lifecycle mechanism,
  spec §3.7, that this whole feature exists to support in encrypted
  channels). Fixed by making the legacy branch skip only the text/ciphertext
  fields and fall through to the shared attachments/buttons handling like
  every other edit. Test renamed to
  `plaintext_edit_against_an_encrypted_original_is_a_legacy_noop_not_a_blank`
  and extended to assert attachments/buttons ARE still applied, not just
  that the ciphertext survives.
- **`DeletionRequest{SingleMessage}` had no authorship check anywhere
  (BLOCKING, found on re-audit, independently confirmed by both the code and
  security audits)** — unlike `ChatDelete`/`DirectMessageDelete`/`NewsDelete`
  (gated by `authorize_edit_delete`'s existing self-authorship rule),
  `DeletionType::SingleMessage` was never covered by any authorization check:
  `validate_deletion_request` only checks `target_id` is present and
  non-zero, `authorize_channel_action` falls through to `Ok(())` for
  `DeletionRequest`, and the handler wrote a deletion marker for whatever
  `target_id` the sender supplied — recording who issued the delete, but
  never checking it matched the target's actual author. Since `is_deleted`
  is a bare key-existence check honored by every read, and `DeletionRequest`
  gossips network-wide, this was a working "delete anyone's message"
  primitive gated only by on-chain registration (a cost, not an
  authorization) — any registered wallet could permanently tombstone any
  `ChatMessage`, `NewsPost`, or `DirectMessage` on the entire network just by
  knowing its `msg_id` (returned in hex in every message listing). A
  permissionless censorship/griefing primitive in a project whose explicit
  design principle is no censorship. Pre-existing (not introduced by this
  version's changes), but directly relevant to this version's own "closes
  the whole class of type-confusion bugs" claim, which this bug shows was
  incomplete — `DeletionRequest` carries no type tag at all, so it sat
  entirely outside that check's scope. Fixed with a new
  `authorize_deletion_request` function (mirrors `authorize_edit_delete`'s
  strict self-authorship rule; `DeletionType::AllUserContent` needs no
  equivalent check, since it already scopes itself to the caller's own
  address by construction). A target unresolvable locally is now rejected
  outright rather than writing a marker for an unknown id. 3 new
  `deletion_request_authorization_tests`, including the exact stranger-
  deletes-a-stranger's-message regression both audits demonstrated.
- **Incidental fix, not previously called out**: the type-correspondence
  check above also closes the identical data-loss shape for `NewsComment`
  and `NewsRepost` — a `NewsEdit` against either of those (neither has a
  defined edit-merge rule in `project_edited_payload`, which falls through
  to its catch-all `None`) used to validate and store fine, then permanently
  blank the comment/repost the first time anyone read it. Now rejected at
  write time by the same check, for the same reason.

- **Nonce-reuse check widened again: comparing only the CURRENT edit
  re-opened the exact gap it was meant to close (found on round-3 re-audit,
  fixed)** — the previous version of this hardening compared an encrypted
  edit's nonce/epoch only against the LATEST prior edit (or the original if
  none existed yet), to close an edit-vs-edit reuse gap found the round
  before. That itself was incomplete: it REPLACED the comparison target
  instead of accumulating it, so once any encrypted edit existed, reuse of
  the ORIGINAL's nonce was no longer checked at all (the exact case the
  very first version of this hardening covered), and reuse of any
  non-latest prior edit's nonce was never checked either. Fixed by
  comparing against the FULL set this message has ever used: the original's
  `(enc_nonce, key_epoch)` plus every entry in `get_edit_history` (already
  capped at 100, bounding the scan) — a collision with ANY of them at a
  matching epoch is rejected, not just the most recent one. New test
  `encrypted_edit_reusing_the_original_nonce_is_rejected_even_after_an_intervening_edit`
  reproduces the exact sequence (edit₁ with a fresh nonce+epoch, accepted;
  edit₂ reusing the ORIGINAL's nonce+epoch — must still be rejected even
  though it doesn't match edit₁, the "current" edit at that point). A final
  narrow spot-check round confirmed the decode/skip logic is panic-free on
  malformed/legacy prior edits and that authorization genuinely runs before
  any storage write, but flagged the `get_edit_history` scan branch itself
  had no test (the two tests above both happen to resolve on the pre-loop
  check against the original) — added
  `encrypted_edit_reusing_a_non_latest_non_original_prior_edits_nonce_is_rejected`
  (edit₃ reuses edit₁'s nonce after edit₂ has become the latest edit) to
  close that gap. Also on that round's advice: the code comment now states
  plainly that the check is complete only up to a message's first 100 edits
  (`get_edit_history`'s existing cap, oldest-first — past that, the newest
  edits are the ones NOT checked), and a storage error while reading edit
  history now logs a `warn!` before failing the check open, rather than
  silently bypassing it.

**Deferred, with reason**: a `DeletionRequest{SingleMessage}` now requires
the target to resolve LOCALLY (fix above), so a node that receives the
delete before it has synced the target message rejects it — and since
`DeletionRequest` gossips on a network-wide topic specifically so a deletion
can reach nodes that haven't yet synced the content (unlike `ChatEdit`/
`NewsEdit`/`DirectMessageEdit`, which ride along their channel/DM/news sync
paths), rejecting means gossipsub's `MessageAcceptance::Ignore` does not
relay it further either — an honest node that simply hasn't synced the
target yet stops the deletion signal from propagating past it, and if that
node later backfills the target with no deletion marker in hand, it serves
it undeleted, with no second delivery attempt to heal that. Two audit passes
weighed this differently — one read it as consistent with the PRE-EXISTING
behavior of `ChatDelete`/`NewsDelete`/`DirectMessageDelete` (which have
always rejected "target message not found" the same way, so not a
regression) and therefore acceptable; the other read it as a real,
`DeletionRequest`-specific regression against its documented
network-wide-erasure design intent (the W23 GDPR/right-to-erasure
motivation for using a network-wide topic in the first place) and
recommended moving the authorization decision from write-time rejection to
READ-time enforcement instead — always accept/store/relay the request
(restoring full propagation), but have `is_deleted`'s callers honor a
stored marker only when its already-recorded `deleted_by` actually matches
the target message's real author once/if that target is later known,
otherwise treat it as not deleted. That is very likely the right eventual
design — it keeps both properties (full propagation AND correct
authorization) — but it touches `is_deleted`'s three call sites plus a
consistent identity-resolution comparison and is real, separate scope from
this version's fix. Deferred rather than rushed in: the failure mode in the
meantime fails toward NOT deleting (content an attacker tried to
network-wide-erase without authorization stays up on a node that hasn't
seen it yet) rather than toward wrongly deleting, which is the safer
direction for a project whose explicit principle is no censorship — the
BLOCKING bug this version fixes (anyone could delete anyone's message) is
closed regardless. Tracked as a follow-up, not silently dropped.

`docs/specs/01-protocol.md` §3.8 corrected: it previously claimed "undo by
sending `NewsDelete` targeting the repost's msg_id", which the new
type-correspondence check now rejects (`NewsDelete` targets a `NewsPost`,
not a `NewsRepost`). Investigation found this was never fully correct even
before this version — the repost dedupe key was never removed by a delete
either way, so undo was already broken in practice — and no shipped client
implements repost or repost-undo. Documented as unsupported rather than
silently left contradictory; a real fix needs the dedupe-key removal
addressed too, tracked as a follow-up.

848/848 tests pass this version (30 new: 8 `validate_chat_edit` unit tests, 5
`encrypted_chat_edit_projection_tests`, 9
`chat_edit_encrypted_shape_authorization_tests`, 5
`edit_delete_type_correspondence_tests`, 3
`deletion_request_authorization_tests`; 3 pre-existing tests renamed/re-scoped
without adding a count, see above). `cargo build`, `cargo clippy --all-targets`
(zero new warnings in changed ranges), and `cargo audit` (0 vulnerabilities;
pre-existing unmaintained-crate warnings on `core2`/`paste`/`spin`, unrelated,
unchanged from prior versions) all re-verified clean after every fix above,
per this project's re-audit-the-fixed-tree mandate — five rounds of Code
Audit + Security Audit ran against successive trees before this version was
considered closed; each of the first four found at least one real,
independently-reproducible issue or a genuine coverage gap in the round
before it (the "re-audit the FIXED tree" rule paid for itself concretely
four times over on this change).

## [0.132.0] - 2026-09-23

### Added

- **Closed the identity-sync coverage gap**, confirmed live: a wallet's
  display name set on one testnet node (via `ProfileUpdate`) never reached a
  second node — months later, still not converged. Root cause: the existing
  identity-sync backfill (P-1, 0.50.0+) only ever triggers when a wallet
  *personally, authenticatedly connects to that specific node* — a wallet
  whose peers only ever see it via gossip-relayed messages could never
  trigger a backfill on that node at all, leaving it permanently dependent
  on a single live gossip delivery of its `ProfileUpdate`/`Follow`/`Unfollow`
  never being missed.
  - **Broadened trigger**: a node now also fires a pull the first time it
    *observes*, via live gossip, a message from an author whose local
    `USERS` record has no `profile_updated_at` — i.e. no `ProfileUpdate` has
    ever actually landed there for that wallet. Precisely distinguished from
    a wallet that legitimately set no display name (which still stamps
    `profile_updated_at`) so that case is never repeatedly re-pulled.
  - **Periodic staleness sweep**: a new bounded, resumable-cursor background
    sweep of `USERS` (same shape as the DM retention reaper) re-checks
    previously-seen wallets whose record still looks incomplete — closing
    the case where a wallet updates *again* later and that gossip is also
    missed, which the one-shot trigger above cannot catch by itself.
  - New `[identity_resync]` config section: `enabled` (master switch, default
    true), `sweep_interval_secs` (default 300), `sweep_batch_size` (default
    500, scan-cost bound), `max_retriggers_per_sweep` (default 5, the
    per-sweep request-cost bound — independent of table size or how many
    incomplete rows one batch contains), `max_observed_triggers_per_interval`
    (default 20, see Security below). `sweep_batch_size`,
    `max_retriggers_per_sweep`, and `max_observed_triggers_per_interval` are
    each soft-clamped (upper bound) in `Config::validate()`;
    `sweep_batch_size` additionally has a lower-bound clamp (0 would silently
    make the sweep scan nothing forever); `sweep_interval_secs` is
    intentionally unclamped (`0` is a meaningful "disabled" value — see
    Security below for what else that disables).
  - Spec: `01-protocol.md` §8.4.1(b), new §8.4.5.
  - 17 new tests (pure trigger/staleness-detection logic, sweep
    cursor/batch/cap behavior, `RouteResult::Accepted` carrying the
    *resolved* author — including a delegated-device case proving it's not
    the signing device key). No SDK or client changes — purely a
    node-internal libp2p protocol, never exposed over the public REST/WS API.
  - Deliberately deferred: a watermark/digest exchange for the periodic
    sweep (the wire protocol already reserves `overlap_digest`/`round` for
    this) — a full identity-bundle re-pull already fits comfortably inside
    existing per-request caps at current scale.

### Security

- **The broadened, gossip-observed identity-sync trigger above had no rate
  limit of its own** (Code + Security audit, run in parallel post-
  implementation): the gossip path carries no PoW admission cost, so a
  single attacker-published message — or a burst of them from cheaply
  mintable fresh keypairs — could force `FANOUT`-many outbound identity-sync
  requests network-wide with no cap, and per-wallet rate limits don't help
  against an attacker who never reuses a wallet. Closed with a token-bucket
  style `max_observed_triggers_per_interval` budget (default 20, refilled
  each `sweep_interval_secs` tick) gating the trigger before any storage
  read.
- **Deterministic, head-of-batch sweep selection could starve most of a
  large incomplete backlog**: the periodic sweep always picked the first
  `max_retriggers_per_sweep` incomplete rows in scan order, so entries past
  that point in a batch could go unselected indefinitely as the cursor
  advanced. Fixed by shuffling candidates before truncating.
- **On-chain-registered wallets that never set a display name looked
  permanently "incomplete" and were re-triggered forever**, burning the
  sweep's entire budget on wallets that can never converge. `UserRecord`
  gained `profile_updated_at: Option<u64>`; the chain scanner now stamps a
  `Some(0)` sentinel on fresh on-chain registration to record "no
  `ProfileUpdate` has landed, and that's a settled, expected state" —
  distinct from `None` ("hasn't been checked").
  Pre-existing rows deserialize as `None` (`#[serde(default)]`); the
  scanner-time fix does not itself back-migrate rows written before this
  field existed.
- Bounded `identity_sync_triggered`'s in-session dedup set via oldest-entry
  eviction instead of a wholesale clear at 100k entries — the wholesale
  clear became attacker-triggerable once free, gossip-fed keypairs could
  grow the set, and clearing it reset the dedup guarantee for every
  legitimate wallet at once. Mirrors the existing `IdentityResponderLimits`
  bounded-eviction pattern.
- Capped `pending_identity_sync_requests` at 8192 (mirrors the existing
  snapshot-client pending-request cap) — a peer that never replies could
  otherwise grow this map without limit.
- Added logging to previously-silent failure paths in
  `identity_looks_incomplete` and the sweep's cursor read/write, so a
  storage fault surfaces instead of degrading silently to "skip this
  wallet"/"rescan from the start".
- Sweep candidates are now validated the same way a peer-supplied
  `request.wallet` is before being sent to peers, rather than trusting a
  `USERS` key via `from_utf8_lossy` — relevant because those keys can arrive
  from snapshot bootstrap, not only local writes.
- **Deferred, explicitly** (both audits agreed it's not a security issue):
  one extra bounded local `USERS` CF read per gossip-accepted message of a
  triggering type, while the observed-trigger budget isn't exhausted — the
  budget already bounds the outbound-request worst case; not worth threading
  a cached flag through the gossip path to save a local point lookup
  pre-mainnet.

**Re-audit round 2** (mandatory re-run of Code + Security audit against the
fixed tree above — found the fixes had their own bugs, per this project's
"3 of 4 second-round findings were caused by the first round's own fixes"
pattern):

- **The observed-trigger budget (previous entry) was spent even on triggers
  that dispatched zero requests**, because it was decremented before
  `maybe_trigger_identity_sync`'s own dedup check, which silently no-ops for
  a wallet already in `identity_sync_triggered`. A single wallet whose
  `USERS` row can never converge (e.g. a bare row created as a Follow/
  DeviceDelegation side effect) — or, on a busy node, simply ordinary chat
  traffic from wallets with no `USERS` row at all — could pin the budget at
  0 within seconds of every refill, silently disabling the entire broadened
  trigger for every OTHER wallet for the rest of the interval. This was the
  headline finding of both re-audits and defeated the whole point of this
  release. Fixed by checking `!self.identity_sync_triggered.contains(&author)`
  before spending a budget unit, so the budget is only ever spent on a
  trigger that will actually fire.
- **`sweep_interval_secs = 0`'s doc comment claimed the observed-author
  trigger "stays active"** when disabling the sweep — false: the budget is
  refilled only inside the sweep tick, so at `0` it runs its initial
  allotment down and then silently goes permanently inert for the rest of
  the process's life. Corrected the doc comment; added a one-time `debug!`
  log when the budget hits 0 so exhaustion is at least observable.
- Fixed a misattached doc comment (was documenting
  `identity_sync_triggered_insert` but attached to the `const` above it),
  reordered a log line that announced "triggering pull" before the
  pending-request cap check could still bail it out to "skipping pull",
  corrected a dangling doc reference to a test module that doesn't exist,
  and fixed a sweep test fixture (`klv1has-no-name-by-choice`) whose
  hyphenated wallet key was being excluded by the LOW-1 subject-validation
  fix regardless of whether the test's actual target logic
  (`profile_looks_incomplete_json`) was correct — the test would have stayed
  green even if that logic regressed.
- **Deferred, explicitly** (design gap, not attacker-exploitable, does not
  regress below pre-0.132.0 behavior — recorded rather than silently
  dropped): the `profile_updated_at: Some(0)` sentinel above cannot
  distinguish "this wallet has genuinely never set a profile anywhere" from
  "this node just doesn't have this wallet's `ProfileUpdate` yet, and is
  about to permanently stop looking for one." A wallet whose FIRST contact
  with a given node is that node's chain scanner discovering its on-chain
  registration — with no prior gossip contact at all — gets the sentinel
  stamped immediately, and if that wallet's actual `ProfileUpdate` is never
  independently gossiped to this node afterward, this node never proactively
  re-checks for it (though it will still apply one correctly via LWW if
  gossip ever does deliver it — nothing is corrupted, the row is just never
  chased). This is not a regression: it is identical to the pre-0.132.0
  behavior (passive-only) for this specific ordering, which 0.132.0 was
  never designed to cover — the fix's chain-registration branch only ever
  runs when no `USERS` row exists yet, so a wallet that has EVER been seen
  via any gossip (chat, follow, delegation, or a genuinely-received
  `ProfileUpdate`) before its on-chain registration is scanned is unaffected.
  Closing this fully needs either a protocol-level "this wallet has ever set
  a profile" signal (not available on-chain today) or a bounded-retry budget
  per sentinel row, both judged disproportionate to a narrow, non-adversarial
  edge case for this pass.

## [0.131.1] - 2026-09-22

### Fixed

- **`GET /api/v1/channels/unread` counted a button press (`via_button: true`)
  toward every channel member's generic unread badge**, not just the wallet
  it actually addresses — contradicting `06-frontend.md` §6.1.3's "a
  compliant client must not show" requirement, and caught while building the
  Phase 4 client UI on top of it. The addressed bot correctly still gets a
  badge (it needs to know a command is waiting); the bug was every *other*
  member's badge incrementing on a message they'll never see rendered, since
  it's suppressed client-side from their feed. Fixed by checking
  `via_button` alongside the existing mention check before counting a
  message toward the generic total; the per-mention count (a separate
  figure) is unaffected. New `counts_toward_generic_unread` helper (named
  fields, not positional bools — an argument swap here would silently
  invert the fix and still pass a same-shaped test), unit tested directly
  rather than only through the full HTTP handler.
- Corrected a pre-existing, incorrect doc comment on `ChatMessagePayload::
  enc_content` that claimed `mentions`/`reply_to`/`content_rating` ride
  inside the ciphertext in encrypted channels — they never have; only the
  text itself is sealed. Found while verifying this fix behaves correctly
  in encrypted channels too (it does — the comment was simply wrong).

## [0.131.0] - 2026-09-21

Message buttons: any wallet may attach a row/grid of interactive buttons to
a chat message, each bound to a literal command string, so a user can
trigger a bot follow-up (e.g. switching a chart's timeframe) with a tap
instead of typing. Spec: `docs/specs/01-protocol.md` §3.3, §3.7.

A button press is deliberately an ordinary signed `ChatMessage` — not a new
message type — carrying `via_button: true` and `reply_to` pointing at the
origin message. This is a client-side feed-suppression hint only; the node
treats it identically to any other chat message (attribution, moderation,
rate limits all apply unchanged), and never validates it against the origin
message's actual button list.

### Added
- `ChatMessagePayload` gains `buttons: Vec<ButtonRow>` and `via_button: bool`
  (trailing, `#[serde(default)]` — wire-compatible with pre-0.131 clients).
- `EditPayload` gains `buttons: Option<Vec<ButtonRow>>`, mirroring the
  existing `attachments` wholesale-replace-on-edit pattern — this is the
  button lifecycle mechanism (a bot disables/replaces buttons, or builds an
  in-place sub-menu, by editing its own message; no protocol-level expiry).
- Validation: `MAX_BUTTON_ROWS` (10), `MAX_BUTTONS_PER_ROW` (8),
  `MAX_BUTTONS_TOTAL` (40, the binding cross-row constraint), `MAX_BUTTON_LABEL`
  (24 bytes), `MAX_BUTTON_COMMAND` (256 bytes). Same control/bidi-codepoint
  rejection as `BotCommand.description` — full Unicode, never ASCII-only.
  `buttons` is chat-only: `ChatEdit` accepts a replacement, `DirectMessageEdit`
  and `NewsEdit` reject an explicit value.
- `MAX_CHAT_PAYLOAD_BYTES` (64 KiB): a new pre-deserialization raw-byte bound
  on `ChatMessage`/`ChatEdit` envelopes, checked in `deserialize_payload`
  before any per-field validation runs — mirroring `MAX_PROFILE_PAYLOAD_BYTES`.
  This payload had no overall byte ceiling of its own before `buttons` added a
  second variable-length array alongside `attachments`.

### Security
- Every button-row cap is enforced before storage and before relay
  (`validate_buttons`, wired into `validate_chat_message` — both the
  plaintext and P2-encrypted branches — and into `validate_chat_edit`); a
  violation rejects the whole envelope, never a silent truncation.
- `via_button` carries no server-side authority by design: moderation,
  search, and permalink surfaces are unaffected by it (enforced client-side
  only), and the node does not spend a point-get validating a press's
  `reply_to` against the origin message's actual buttons — see spec §3.3 for
  the reasoning (it would cost a lookup per chat message for a purely
  cosmetic property, and grants the sender no capability they didn't
  already have).

### Fixed
- `get_channel_messages`/`get_dm_messages` `limit` clamp lowered from 500 to
  100, matching every other message-listing endpoint in this file. Found by
  the mandatory post-build DoS/resource-exhaustion audit: `Envelope.payload`
  renders as a JSON array of numbers (32 bytes per payload byte with this
  serde_json build), so `limit=500` at the realistic post-buttons per-message
  ceiling (~34 KiB, up from ~14 KiB pre-buttons) was ~545 MiB resident per
  request — pre-existing exposure that this feature measurably worsened by
  raising the realistic per-message size.
- **`enrich_message_json`'s "latest edit" projection silently went stale
  past 100 edits on any message** — `get_edit_history` caps at 100 entries
  and iterates oldest-first, so its `.last()` returned the 100th-OLDEST edit
  once a message passed 100 edits, not the newest. Pre-existing bug, made
  newly reachable in practice by this release: editing one's own message to
  swap/clear `buttons` IS the documented button lifecycle mechanism (a
  paginated bot menu spends one edit per press, and 100 presses fit inside
  the 30-minute edit window at the existing chat-message rate limit). New
  `Storage::get_latest_edit` seeks the newest entry directly (RocksDB
  `seek_for_prev`, O(1)) instead of scanning the capped history and taking
  `.last()`; `enrich_message_json` now calls it instead. Regression-tested
  past the 100-entry cap.

## [0.130.4] - 2026-09-19

RocksDB internal LOG file has no rotation during a continuous run.
Follow-up from the 0.130.3 WAL investigation: with that fixed, the
question became "what else could grow unbounded on a node that never
restarts?" RocksDB's own diagnostic `db/LOG` (flush/compaction events,
periodic `rocksdb.stats` dumps for every column family) previously only
rotated at the next DB re-open — `max_log_file_size` and
`log_file_time_to_roll` both default to 0 (disabled), so during a single
long-running process it just appends forever. `stats_dump_period_sec`
defaults to 600s (10 min, left unchanged) and dumps stats for all ~55
column families every cycle, so this was a real, slow, unbounded growth
source for a node that genuinely never restarts — separate from and much
smaller per-day than the fixed WAL bug, but unbounded all the same over
a long enough uptime.

### Fixed
- `Storage::open()` now sets `max_log_file_size` (64MB) and
  `log_file_time_to_roll` (7 days), whichever triggers first, plus
  `keep_log_file_num` (20) to bound retained history. Worst case this
  caps LOG history at ~1.28GB — a hard bound in place of what was
  previously unbounded for the life of an uninterrupted process.

## [0.130.3] - 2026-09-18

Chain-scanner retry write amplification, part 3 — the actual root cause.
0.130.1 and 0.130.2 shrunk the catch-up and tip batch sizes on the theory
that large retried batches were the source of WAL write amplification.
Neither one moved the needle: WAL growth stayed at ~43-47MB/hour across
every measurement (pre-fix, post-0.130.1, post-0.130.2), which ruled out
retry-batch-size as the actual mechanism.

Root cause, found by directly querying the Klever testnet API: **the
`startBlock`/`endBlock` query parameters are silently not honored.**
Verified directly — a query with `startBlock=1000000&endBlock=1000100`
against a chain at height ~12.7M still returned current-tip transactions.
Several alternate parameter name spellings were also tried and all
ignored, ruling out a simple param-naming bug on our side. The endpoint
just returns its most recent matching transactions, newest-first,
regardless of the requested range.

This means every single scan tick — independent of what range the
scanner's cursor logic computed, independent of batch size — the actual
HTTP response was just "recent transactions." The scanner faithfully
re-processed (and re-wrote) the same recent window of real `anchorState`
events on every tick, forever. A RocksDB compaction event during
investigation proved this directly: merging 4 recent flush files (9,493
input records) dropped 7,594 as obsolete duplicates, converging on the
same ~1,900-record steady state seen across every compaction sampled —
the true distinct-record count was never growing, just being rewritten
in a loop. Neither prior batch-size fix could have caught this, since the
bug is entirely independent of how large the requested range is.

### Fixed
- `process_range_paged` now filters transactions client-side against
  `tx.block_num` (already deserialized, just never checked): anything
  newer than the range's `end` is skipped (a later tick will cover it
  once the range advances that far); anything older than `start` sets an
  early-termination flag, since newest-first ordering means every
  remaining/later-page entry can only be older still. Extracted the
  classification into a pure `classify_block_range_position` helper with
  its own unit tests (`chain::scanner::range_position_tests`), since the
  prior HTTP-coupled code had no way to test this boundary logic directly.

### Known limitation, not fixed here
- If the API never actually supports historical range queries, genuine
  catch-up scanning (a node significantly behind — extended downtime, a
  fresh bootstrap without a snapshot) may be unable to retrieve the
  historical transactions it needs at all: every range will just get
  handed "recent" data, which for a stale historical range is always newer
  than `end` — every entry classifies as `TooNew`, `walked_past_start`
  never triggers, and MAX_PAGES gets hit repeatedly, driving the W17
  subdivision logic down toward
  single-block ranges without ever succeeding. Not observed on darkw0rld/
  freeweb (neither is in genuine catch-up), but worth a dedicated
  investigation before relying on catch-up mode for a real recovery
  scenario — likely needs either a different Klever API endpoint capable
  of real historical queries, or a different sync strategy entirely
  (snapshot-bootstrap is the existing fallback for this case).

## [0.130.2] - 2026-09-17

Chain-scanner retry write amplification, part 2. 0.130.1 shrunk
`CATCHUP_BATCH_SIZE` on the theory that large catch-up batches were the
dominant source of WAL write amplification. Live data after deploying
0.130.1 to darkw0rld disproved that: WAL was still growing at ~43MB/hour
(vs. the pre-fix ~47MB/hour baseline — essentially unchanged) over a
2h21m window with **zero** "Catch-up scan starting" events logged. All of
that growth happened through `TIP_BATCH_SIZE` (500 blocks) instead — the
scanner apparently spends far more time moderately-behind-but-under-the-
catch-up-threshold than it does in an actual catch-up burst, so the path
I didn't touch turned out to be the dominant contributor.

### Fixed
- Reduced `TIP_BATCH_SIZE` from 500 blocks to 50 — same rationale and same
  ~10x reduction factor as the 0.130.1 catch-up fix, applied to the path
  that turned out to actually matter. Preserves the original design
  ordering (tip batches smaller than catch-up batches).

## [0.130.1] - 2026-09-17

Chain-scanner retry write amplification. Investigated why darkw0rld's
RocksDB data directory had grown to 2.4GB despite only ~500 messages/posts
and 873 real anchors: the directory was almost entirely uncompressed WAL
(write-ahead log) segments, not compacted/compressed SST tables (SST total
was 12MB). A RocksDB flush during the investigation showed a single
column family (`state_anchors`) collapsing 196,857 memtable entries down to
a 165KB SST on flush — consistent with a small number of real keys being
written many times over, not real data volume.

Root cause: the chain scanner's cursor only persists after an entire
catch-up batch (2,000 blocks, up to 50 API pages) succeeds. A transient
failure partway through a batch (rate limit, HTTP/JSON error — routine on
a node that "always falls behind and resyncs") discarded the batch's
progress, and the next tick retried the whole batch from its start,
re-processing and re-writing every event already handled earlier in that
attempt. Writes are idempotent (no data loss, no correctness bug — the
W17 pagination fix already guarantees full range coverage), but every
retry appends a fresh, uncompressed WAL entry per event regardless of
whether the value changed, and WAL can't be trimmed until the memtable
eventually flushes.

### Fixed
- Reduced the catch-up batch size (`CATCHUP_BATCH_SIZE`) from 2,000 blocks
  to 200 — a mid-batch failure now re-does at most 1/10th as much
  already-completed work, bounding both the WAL write amplification and
  the redundant Klever API calls against a rate-limited endpoint (likely
  a contributing cause of the node falling behind in the first place).
  Deferred: `CATCHUP_BATCH_DELAY_MS` (500ms, fixed per-batch) was left
  unchanged — scaling it down with the smaller batch size could improve
  zero-failure catch-up throughput, but risks reintroducing 429 storms
  without empirical validation of Klever's actual rate limits; better
  assessed by watching real catch-up behavior on testnet than guessed.
- Capped `libp2p_gossipsub` logging at `warn` by default (new
  `NOISY_THIRD_PARTY_TARGETS` list in `init_logging`, `RUST_LOG` still
  overrides per target). Found while investigating the WAL issue above:
  darkw0rld's journalctl output was dominated by 3 DEBUG lines per
  subscribed DM topic per gossipsub heartbeat tick (`Updating mesh`,
  `HEARTBEAT: Mesh low`, `RANDOM PEERS`) — unbounded by topic count, and
  never actionable at INFO or above (mesh-low reads permanently true on a
  low-peer testnet). darkw0rld's own `[logging] level` was also `"debug"`
  network-wide (vs. the shipped example's `"info"`) — reset separately as
  an ops change, not a code change.

### Security
- Bumped `libp2p` 0.56.0 → 0.57.0, which pulls `hickory-proto` to 0.26.3
  (via `libp2p-dns` 0.45.0 and `libp2p-mdns` 0.49.0, both now requiring
  `hickory-proto ^0.26`). Resolves both previously-deferred advisories
  against the transitive `hickory-proto 0.25.2` on the DNS-resolver/mDNS
  peer-discovery path: **RUSTSEC-2026-0119** (O(n²) name-compression CPU
  exhaustion, patched `>=0.26.1`) and **RUSTSEC-2026-0118** (NSEC3
  closest-encloser unbounded loop — the affected `DnssecDnsHandle` was
  removed from `hickory-proto` entirely at 0.26.0, so `>=0.26.0-beta.1` is
  unaffected rather than newly patched). `cargo audit` now reports 0
  vulnerabilities (previously 2). This also updates the rest of libp2p's
  wire-protocol stack (gossipsub, kad, mdns, swarm, noise, yamux) and its
  crypto dependencies (`curve25519-dalek`, `ed25519-dalek`, `x25519-dalek`
  — all major-version bumps) — all 762 existing tests pass, but this has
  not been live-verified for P2P wire compatibility. Deploy to the whole
  fleet (darkw0rld + freeweb) together, not staggered — no backward
  compatibility with the old libp2p stack was verified or assumed.

## [0.130.0] - 2026-09-15

Cross-node private-channel invite delivery. Private channels are host-node-
scoped — a channel only exists on its creator's ("anchor") node until
another node federates (replicates) it. `ChannelInvite` never reached a
node that hadn't already federated the target channel: it gossiped on the
channel's own topic, which a node only subscribes to after federating —
and even if it somehow arrived, authorization hard-rejected it because it
required a local channel record to verify the inviter. Found live: a bot
invited to a brand-new private channel on a node its own home node had
never heard of never saw the invite at all.

### Added

- **`ChannelInvite` now gossips on the invitee's `dm_topic`, not the
  channel's topic.** `dm_topic` is a per-wallet topic every node already
  subscribes to for any wallet that has authenticated there — the actual
  "reach a wallet wherever they are" mechanism this message needed, not
  the channel-topic subscription that requires prior federation.
- **Authorization now defers, rather than hard-rejects, when the target
  channel is unknown locally** (`channel_creator_check`, mirroring the
  existing `ChannelDelete` precedent) — the message is accepted so the
  invitee's node receives and can notify on it, since neither creator nor
  moderator status can be verified until the channel actually exists
  locally.
- **`ChannelInvitePayload.anchor_node`** (present on the wire since this
  field was added, never previously populated or surfaced) now flows
  through: the inviting client sets it to its own node's URL, and it's
  now included in the `channel_invite` notification (`GET
  /api/v1/notifications`) so the invitee's client can `POST
  /api/v1/channels/{id}/federate` before joining — the same step the
  existing click-through invite link already triggers, just reachable
  from a notification instead of a URL fragment.

### Security

- **Closed a critical access-control bypass introduced by the
  authorization-deferral change above, before it ever shipped** (found in
  this session's own security audit, fixed same session, re-audited
  clean): the apply step that writes the `CHANNEL_INVITES` record —
  which `ChannelJoin` later trusts as bare proof of a real invite,
  gating the `invite_links_disabled` flag — ran unconditionally whenever
  authorization passed. Once authorization could defer on an unknown
  channel, this meant ANY wallet could send itself a `ChannelInvite` for
  ANY private channel_id, including one with invites explicitly disabled,
  targeting a node that simply hadn't federated that channel yet (the
  default state for most of the network), and get a permanently-trusted
  "invited" grant recorded with zero real authorization. Fixed by having
  the apply step re-verify creator/moderator status independently, fresh,
  before ever writing the record — writing nothing for an unverifiable
  invite (the cross-node notification delivery above does not depend on
  this record at all, so nothing about the actual fix is lost). A
  channel with `invite_links_disabled: true` now requires a genuine
  re-invite once the invitee's node has actually federated and can
  verify the inviter for real; the far more common default
  (`invite_links_disabled: false`) is unaffected either way.

## [0.129.2] - 2026-09-14

### Security

- **`rustls` 0.23.37 → 0.23.45**, fixing RUSTSEC-2026-0285 (TLS 1.3
  handshake messages incorrectly accepted across encryption level
  boundaries, medium severity), disclosed the same day it was found here.
  Transitive dependency (via `reqwest`); a clean patch-level bump within
  the already-pinned 0.23.x line, no code changes needed. The other two
  flagged advisories (hickory-proto, via the pinned libp2p 0.56.0) remain
  the same already-deferred, upstream-blocked pair as before.

### Added

- **Test coverage for the public-channel two-phase creation merge**
  (`src/messages/router.rs`, `channel_create_encryption_merge_tests`).
  Investigated a live report that a channel's `encryption_enabled` field
  was missing from its stored metadata despite the channel being
  genuinely v2-encrypted (its messages carried `enc_content`, and other
  clients decrypted them fine) — the suspected mechanism was a race
  between the chain scanner's bare-skeleton channel record (written on
  seeing the on-chain create event, before any L2 fields exist) and the
  creator's later L2 `ChannelCreate` envelope, which is supposed to merge
  `encryption_enabled` in via `or_insert`. Reproducing both orderings of
  that race in a controlled test did NOT reveal a bug — the merge logic
  held correctly in both directions. Recorded here as a dead end (so it
  isn't re-investigated from scratch) along with the test coverage the
  investigation produced, which is real regression value either way. The
  root cause of the original report turned out to be unrelated: ogmara-bot
  has no channel-key handling at all, so it can never read a genuinely
  encrypted channel regardless of what its metadata says (see ogmara-bot's
  own changelog).

## [0.129.1] - 2026-09-13

Tests only — no behavior change. 0.129.0's `type` query filter was verified
by unit-testing `NotificationParams` directly in Rust, which never exercises
`#[serde(rename = "type")]` against the actual URL-encoded query string
`axum::extract::Query` parses on the wire (it uses `serde_urlencoded`, not
`serde_json`). Added `serde_urlencoded` as a dev-dependency and two tests
that deserialize a real `?since=100&limit=50&type=channel_invite` string,
closing the one boundary the existing tests couldn't reach.

## [0.129.0] - 2026-09-13

Found during the security/code audit of ogmara-bot's channel-invite auto-join
feature (which consumes 0.128.0's `channel_invite` notification): the
untyped `GET /api/v1/notifications` page can silently starve a low-volume
type behind a high-volume one, with no visible sign anything was dropped.

### Added

- **`GET /api/v1/notifications` gains an optional `?type=` filter.**
  Without it, every notification type shares one `limit`-sized page,
  newest-first — for a wallet where one type is rare (an invite) and another
  is frequent (a mention, which fires on every command invocation for an
  answering bot), the rare type can be pushed out of the page entirely with
  no error and a page that still looks complete. `Storage::get_notifications`
  now widens its internal scan window (independent of the output `limit`,
  capped at 2000 rows) whenever a type filter is given, since the key layout
  has no type component — filtering happens after decoding each candidate
  row, so most scanned rows won't match and the scan has to look further
  than the output limit to find enough that do. sdk-js 0.59.0 exposes this
  as a third `getNotifications(since, limit, type)` argument.

## [0.128.0] - 2026-09-13

### Added

- **A `channel_invite` notification type.** `MessageType::ChannelInvite` now
  generates a notification addressed to the invited wallet, alongside its
  existing `CHANNEL_INVITES` storage record. Closes a gap that affected every
  client, not just bots: nobody was ever told they'd been invited to a
  channel — the record existed but nothing surfaced it. Unlike `mention`,
  which only reaches a wallet connected via WebSocket at the moment the
  message arrives (`local_users`-gated — fine for a mention, since the
  recipient is normally already reading the channel), `channel_invite` is
  unconditionally persisted so the invited wallet can discover it later via
  `GET /api/v1/notifications?since=...` after being offline at invite time.
  This matters most for a channel-answering bot, which is typically only
  intermittently running and needs to notice an invite on its next startup or
  poll, not only if it happens to be connected at the exact moment someone
  invites it. Rate-limited to 20/hour per sender (the existing `ChannelInvite`
  category), so unconditional persistence adds no new storage/DoS surface.
  See spec 03 §3.7.

### Security

- **A private-channel invite no longer broadcasts to every connected
  client.** The existing all-clients WS fan-out (`deliver()`) only redacted
  the message *preview* for a non-public channel, which is correct for a
  mention (the channel is already visible to whoever is in it) but was wrong
  for the new `channel_invite` type: it would have leaked "wallet X was just
  invited to private channel Y" — `channel_id`, `channel_name`, and the
  inviter's address — to every connected client, not only the invitee. Caught
  in review before this shipped anywhere. Fixed by skipping the Everyone
  broadcast entirely for a non-public channel's invite; the invitee still
  gets it in full via the persisted, per-recipient `GET
  /api/v1/notifications`. The per-recipient push-gateway delivery is
  unaffected (it was never broadcast).

## [0.127.1] - 2026-09-11

**Tests only — no behaviour change.** The 0.127.0 image remains current; the
fleet does not need a redeploy for this.

### Added

- **A cross-repo wire-compatibility test for `sdk-rust`'s positional encoding.**
  `sdk-rust` builds envelopes with `rmp_serde::to_vec` — the POSITIONAL array
  form — while `sdk-js` sends msgpack maps. The node has to decode both, and the
  array form makes `ProfileUpdatePayload`'s field order load-bearing in a way
  nothing else enforces: a reorder on either side would silently land a bio in
  the avatar CID rather than failing. The test pins the exact array shapes
  `sdk-rust` emits, including that a 2-element `BotCommand` from an older SDK
  (which skipped a `None` `args_hint`) still decodes via the trailing
  `#[serde(default)]`.
- **A regression test for an explicit `bot: nil`.** `sdk-js` emits every profile
  field with `?? null`, so an ordinary display-name edit sends the `bot` key
  PRESENT and nil — a different serde path from the key being absent, which was
  the only case previously covered. If that decoded to anything but `None`,
  every unrelated profile edit from any client would wipe that wallet's
  published command list.

## [0.127.0] - 2026-09-11

### Added

- **Bot self-declaration and the `/`-command picker's server half**
  (spec 01 §3.11, spec 03 §4.1/§4.3). A wallet can declare itself automated
  and advertise the commands it answers to; clients use this to render a
  Telegram-style autocomplete when a user types `/` in a channel composer.
  - `ProfileUpdatePayload.bot` carries a `BotDescriptor { is_bot, handle,
    commands }`. It rides inside `ProfileUpdate` (0x30) rather than a new
    message type, so it inherits profile-topic gossip, the existing
    `profile_updated_at` LWW watermark and identity-sync backfill unchanged —
    no new gossip path, no new anti-replay rule, no new identity-sync scope
    bit. `0x39` is reserved (as a comment, not a variant) for the day
    per-channel or per-language command scopes outgrow the profile record.
  - Descriptor fields flatten into the `users` record as `is_bot`,
    `bot_handle`, `bot_commands`, `bot_updated_at`. **No new column family.**
    `bot_updated_at` is informational — the authoritative watermark stays
    `profile_updated_at`, because a second LWW key on one record is how you
    get two truths.
  - `GET /api/v1/channels/{channel_id}/bots` returns the channel's bots and
    their commands. Reuses `require_channel_access` exactly as `/members` and
    `/pins` do, so a non-member of a private channel gets 404 with no
    existence leak. Bots banned or muted in that channel are filtered out, so
    moderation removes their commands from that channel's picker network-wide
    without a bot-specific moderation primitive.
  - New WebSocket event `bot_commands_changed` so an open picker refreshes
    live. Emitted from the gossip receive path and from all three local submit
    paths (`POST /api/v1/messages`, `PUT /api/v1/profile`, WS) — gossip does not
    loop a publish back to its origin, so without the local paths the one node a
    bot publishes through would be the only node that never told its own users.
  - `GET /api/v1/users/search` now projects `is_bot` and `bot_handle`. That
    response is an explicit field list rather than a passthrough, so without
    this the Bot badge on `@`-mention rows would have been unimplementable.
  - New `[bots]` config section: `channel_bots_cache_ttl_secs` (60),
    `channel_bots_max_members_scanned` (5000), `channel_bots_max_returned`
    (50), `channel_bots_cache_max_entries` (1000) — documented in
    `ogmara.example.toml` and bound-checked at load, since a zero scan cap would
    silently serve an empty list forever and an unbounded one would remove the
    endpoint's only DoS ceiling.
  - The discovery cache holds a channel's bot **addresses**, never the rendered
    response. Commands, bans and mutes are re-read per request, so a descriptor
    edit or a mute takes effect immediately and nothing needs invalidating for
    them; only a membership change evicts an entry. This keeps the cache at a
    few MB rather than ~1 GB (1000 channels x 50 bots x 32 commands held as
    `serde_json::Value`), and removes the need for a global flush — which, being
    reachable from any wallet on any node via gossip, would have been a
    remotely-triggerable off-switch for the endpoint's only protection.
- **`ProfileUpdate` has its own rate-limit category** — 20/hour unverified,
  60/hour registered, replacing the generic `Other` bucket (100/min). No bot
  exemption: a descriptor is metadata, not service. This closes a gap
  spec 01 §6.1 and spec 07 §2.2 had both already flagged as follow-up work.

### Fixed

- **The chain scanner no longer wipes profile fields it does not know about.**
  `UserRegistered` and `PublicKeyUpdated` round-tripped the `users` row through
  the typed `UserRecord` struct, which declares six keys and silently drops
  every other key on re-serialize. The row is free-form JSON written jointly by
  the scanner and the message router, so this deleted `profile_updated_at` —
  **the P-2 anti-replay watermark**. With it gone, `prev_profile_ts` read back
  as `0` and the LWW guard passed for any timestamp, so a stale ProfileUpdate
  served over identity-sync (which deliberately skips the clock-drift check)
  applied cleanly: exactly the backfill downgrade the watermark exists to
  prevent. **This was pre-existing**, reachable on every on-chain registration
  and on any block re-scan; 0.127.0 is what made it matter, since the
  downgradable payload is now a command list rendered in a list users click.
  Both arms now merge field-wise into the raw JSON, as the router does. Adding
  the missing fields to `UserRecord` was deliberately *not* the fix — that
  repairs today and breaks again the next time the router learns a key.
- **Profile rebuild-from-envelopes restores bot descriptors.**
  `rebuild_users_from_profile_updates` (the disaster-recovery path) replayed
  only `display_name`/`avatar_cid`/`bio`, so it would have restored every bot as
  a non-bot with its commands gone, and its "did any update carry content?" gate
  ignored bot fields entirely — a wallet whose only profile content was a
  descriptor was skipped outright. It also decoded payloads without the size
  ceiling, at boot, into an unbounded in-memory map; envelopes written by older
  nodes or restored from a foreign copy carry no guarantee of having passed the
  live check.

### Security

- **`ProfileUpdate` payloads are now bounded before deserialization**
  (`MAX_PROFILE_PAYLOAD_BYTES`, 16 KiB). The per-field caps in
  `validate_profile_update` run only *after* `rmp_serde::from_slice`, and the
  sole ceiling on bytes reaching that decoder was the transport's own — 10 MiB
  via `DefaultBodyLimit` on the HTTP path. Adding a variable-length array
  (`bot.commands`) to this payload would have turned a latent gap into a live
  one. The check sits inside `deserialize_payload`, the single choke point
  every ingestion path (gossip, identity-sync, `PUT /api/v1/profile`,
  `POST /api/v1/messages`) funnels through, so no path can reacquire the gap
  by being added later.
- **Bot descriptor strings reject control and bidirectional codepoints** — C0,
  DEL, C1, `U+061C`, zero-width space, LTR/RTL marks, line/paragraph separators,
  bidi embeddings/overrides/isolates, word joiner and invisible operators,
  `U+FEFF`, interlinear annotation, and the `U+E0000`-`U+E007F` **tag
  characters** that are the standard carrier for invisible text smuggled into a
  rendered string. A command description renders inside a list the user is about
  to click, so an override character could reorder what they think they are
  selecting.

  This is deliberately a *rejection* and **not** an ASCII allowlist —
  descriptions are user-authored prose and keep the full Unicode range.
  `U+200C` ZWNJ and `U+200D` ZWJ are explicitly **permitted** despite sitting
  inside the `U+200B`-`U+200F` block a naive range would sweep up: ZWJ is
  required for emoji ZWJ sequences and ZWNJ for correct Persian and Indic
  orthography. Neither can reorder surrounding text, so neither is part of the
  attack this defends against, and rejecting them would have been a silent
  functional break for exactly the users the rule exists to protect. Regression
  tests cover CJK, Cyrillic, emoji, ZWJ sequences and Persian ZWNJ.
- **`bot_commands_changed` is never emitted from identity-sync.** The sync
  path bypasses rate limiting by design, so a backfill of N profile updates
  would have produced N unbounded broadcasts that the new `ProfileUpdate`
  category could not bound. Enforced by an explicit `!is_sync` gate at the
  construction site, not merely by sync's callers discarding the value.
- **The broadcast is suppressed when the descriptor did not actually change.**
  Bots republish their descriptor on every start, and a restart always carries
  a fresh timestamp — so the LWW watermark alone would let every restart
  through to a network-wide broadcast. The content comparison happens in the
  router, where the pre-merge record still exists. Per-wallet coalescing (10 s)
  backs it up, from a map bounded at 10,000 entries.
- **Both the member scan and the response are bounded, separately.** The scan
  cap bounds the input; `channel_bots_max_returned` bounds the output. A
  channel well under the scan ceiling can still be almost entirely bots, and
  this response sits on a composer keystroke path.
- **The response is sorted BEFORE it is truncated.** Capping during the scan
  would have made the surviving set depend on `CHANNEL_MEMBERS` key order — i.e.
  on raw bech32 address bytes — so an attacker could grind an address that sorts
  early, guarantee inclusion, and push legitimate bots out of a channel's picker
  before declaring their handle. That is the same squatter's ladder the ordering
  rule rejects, reached through truncation instead of ranking.
- **Ban filtering respects expiry and fails closed.** The discovery endpoint uses
  `is_channel_banned` (which honours `duration_secs`) rather than a bare row
  existence check, so a temp-banned bot is not invisible in the picker forever
  after its ban lapses. Both the ban and mute lookups omit the bot on a storage
  error rather than treating the error as "not banned" — a moderation filter must
  not default to permit.

### Notes

- Bot identity is deliberately **off-chain** and **self-declared**: `is_bot` is
  a hint for clients, never an authorization, and no node grants a capability
  on the strength of it. See spec 02 for why paying to record the same
  unverified claim buys nothing.
- A bot invited into a **private** channel can decrypt every message in it —
  private channels are force-encrypted with a *symmetric* epoch key, so there
  is no key that opens one message and not the rest. This is disclosed at
  invite time by the clients rather than prevented here; the node change adds
  no new exposure.

## [0.126.6] - 2026-09-03

### Fixed

- **A failed SC-invoke simulation is now surfaced instead of being
  broadcast as a doomed transaction.** `/transaction/send` simulates the
  contract call while building the raw TX; a panicked or `require!`-reverted
  simulation still returns `data.result`, but *without* the
  `KAppFee`/`BandwidthFee` estimate. `submit_signed_sc_invoke` only checked
  that `data.result` existed, so it signed and broadcast the fee-less TX
  anyway — and the broadcast was rejected with a misleading
  `invalid transaction fees: (0/..) (0/..)` that hid the real cause. This is
  what a node operator saw creating a governance proposal from the dashboard
  against a smart contract that panics on the call; the dashboard now shows
  the contract's actual error, and the doomed TX is never broadcast.

  The classifier (`simulation_error`) keys on the **fee estimate**, not the
  error text: a build that still produced a non-zero `KAppFee` +
  `BandwidthFee` is broadcastable and an unrecognised non-fatal `error`
  string on it does not stall the anchor loop; a build missing that estimate
  is fatal regardless of wording. `nil address in GetExistingAccount` (a
  brand-new sender) stays whitelisted outright. The surfaced error string is
  truncated to 500 bytes before it reaches a log line or the admin HTTP
  response.

## [0.126.5] - 2026-09-02

Audit-pass follow-ups for 0.126.1–0.126.4, which shipped without one.

### Fixed

- **The dashboard guards added in 0.126.2 were giving false assurance.**
  `declared_names` scanned raw text including comments, and the words `for `,
  `catch ` and `function ` occur constantly in English prose there ("for the
  operator", "catch a failure") — so the scan ran away over the following code
  and marked every identifier in it as declared, silently disabling the check.
  It also captured only the FIRST declarator, so real declarations like
  `let min = Infinity, max = -Infinity;` went unseen — a latent false positive
  that would have failed the build on a cosmetic reformat.
  Now: comments and string contents are stripped first, declarator lists are
  split on depth-0 commas, destructuring patterns are harvested, and
  `function`/`catch`/`for` regions are bounded by their parentheses. Verified
  in BOTH directions — it catches the original deleted-declaration regression
  and stays quiet on the reformat that previously would have broken the build.
- `dashboard_never_fetches_the_public_api` missed template-literal fetches,
  which are already the house style in that file, so the exact regression
  could recur as `` fetch(`/api/…`) ``.
- **The `catch` branch of `loadEarnings` erased the claim confirmation it was
  written to protect.** A post-claim refresh hitting a transient failure
  replaced the tx hash — the operator's only record of what was submitted —
  with an error string. It now respects `earnStatusSticky`, as the success
  path already did.
- **`GET /admin/node/earnings` hid the fee and share from any node without an
  anchor wallet.** They are network-wide governance parameters that need no
  wallet to read, so the operator most likely to ask "what would I earn if I
  enabled anchoring?" was the one who could not see the answer. Regression
  from 0.126.1, which moved the values off the public endpoint.

## [0.126.4] - 2026-09-02

### Fixed

- **Node registration from the dashboard was broken for any non-zero
  `node_registration_fee`** — which is 100 KLV by default since SC 0.5.0.
  `registerNodeOnChain` sent `callValue: { KLV: "100000000" }`, a STRING, on
  the authority of a long-standing comment in this file asserting strings were
  required. The Klever node refuses a string at JSON decode ("cannot unmarshal
  string into Go struct field SmartContractRequest.callValue of type int64"),
  so the call returned a 400 before reaching the contract. Verified against
  live testnet on both the extension and direct-RPC signing paths: the number
  form is accepted, the string form is not.

  It went unnoticed because an empty `{}` **is** correct when no value is
  attached, so the path worked for as long as the fee was zero. The misleading
  comment is corrected in place rather than deleted, since it is exactly what
  produced the bug.

### Added

- `call_value_is_never_a_string` guard over the dashboard script. Verified by
  reintroducing the original `.toString()` and confirming the test fails.

## [0.126.3] - 2026-09-02

### Fixed

- **"Your share per verification" rendered as an oversized wrapped sentence.**
  `.metric` is a 1.8em bold mono display style meant for short values like
  "0 KLV"; putting "fee is 0 (free)" through it produced enormous text
  spilling onto two lines. The metric now carries a short token and any
  qualifier moves to a muted sub-line, matching the other two metrics in the
  card: **Free** / "no registration fee set yet" when the fee is 0, and
  **50%** / "of 100 KLV" once one is set.

## [0.126.2] - 2026-09-02

### Fixed

- **Dashboard earnings card broke entirely** with "Could not load earnings:
  earnStatusSticky is not defined". The 0.126.1 edit that moved the split
  fetch also deleted the `let earnStatusSticky = false;` declaration, leaving
  four assignments to a name that no longer existed. Every refresh threw a
  `ReferenceError` and the card rendered `--` across the board. The
  declaration is restored, and now sits BEFORE `loadEarnings` rather than
  after it — a `let` is in the temporal dead zone until its declaration
  executes, so a later one would fail the same way.

### Added

- Two regression guards over `dashboard.html`'s inline script, both written
  against bugs that actually shipped:
  - `no_assignment_to_an_undeclared_variable` — catches assignment to a name
    that was never declared. This class is invisible to a syntax check
    (`node --check` passed on the broken file); it only surfaces at runtime in
    a browser, which nothing in this suite exercises.
  - `dashboard_never_fetches_the_public_api` — the dashboard must stay inside
    `/admin/*`. A public-API fetch returns a correct 200 when queried directly
    but fails silently from the dashboard behind an admin-scoped reverse
    proxy, which is exactly how the 0.126.0 bug hid.

  Both were verified by reintroducing the original defect and confirming the
  test fails, rather than assumed to work.

## [0.126.1] - 2026-09-02

### Fixed

- **Dashboard "Your share per verification" always rendered `--`.** The
  earnings card fetched the split from the public
  `GET /api/v1/registration/info`, but every other one of the dashboard's 25
  fetches targets `/admin/*` — and that turns out to be load-bearing: an
  operator serving the admin surface through a reverse proxy that scopes only
  `/admin` to the node gets a silent failure on any cross-namespace call.
  Confirmed live on the fleet: the endpoint itself returned a correct 200
  while the dashboard still showed `--`.
  `GET /admin/node/earnings` now returns `registration_fee_raw`,
  `registration_fee_klv` and `node_fee_share_bps` alongside the balances, and
  the card reads everything from that one response. The dashboard no longer
  fetches the public API at all. Both new fields follow the same null-not-zero
  convention as the balances.

## [0.126.0] - 2026-09-02

Node-side support for the user registration fee and operator revenue sharing
introduced in smart-contract 0.10.0. Operators can now see and claim the share
of registration fees earned from users who verified through their node.

### Added

- **`GET /api/v1/registration/info`** (public) — everything a client needs to
  build a `register` transaction: `registration_fee` (raw and formatted),
  `node_fee_share_bps`, the `operator_address` to credit, `contract_address`,
  `network`, and `contract_configured`. Public because a client needs it
  BEFORE it has an identity to authenticate with.
  - 60-second positive cache with single-flight refresh, a **15-second
    negative cache**, a **10-second refresh timeout**, and stale-while-error.
    Without the negative cache and timeout, an RPC outage would leave every
    request paying the full RPC timeout while holding the single-flight lock
    — turning an upstream failure into a serialized queue on a public,
    unauthenticated endpoint.
  - `Cache-Control` advertises the REMAINING freshness, not a flat TTL, so a
    hit served at 59s of age cannot be held downstream for another 60.
  - A transport error returns 503 rather than reporting the fee as 0 — a
    client must never be told "free" when the truth is "unknown", or it would
    build a zero-value transaction and have it rejected on chain. A
    slightly-stale cached answer is preferred over a 503 where one exists.
  - When the node has no contract configured, every fee field is `null` and
    `contract_configured` is `false` — **not** `"0"`. A client pinning its own
    contract may well face a contract that DOES charge, so answering "0" would
    be read as "free" and produce a zero-value transaction rejected on chain.
    `null` says the only true thing: this node cannot tell you.
  - **Clients MUST pin `contract_address` from their own configuration** and
    treat only `operator_address` / `node_fee_share_bps` as node-supplied. A
    malicious operator could otherwise serve their own contract address and
    redirect the fee.
  - Field types are deliberately asymmetric and easy to get wrong:
    `registration_fee` is a decimal **string** of raw units (parse with
    `BigInt`, never `Number`), `node_fee_share_bps` is a **number**, and
    `operator_address` / all fee fields may be **null**.
- **`GET /admin/node/earnings`** — this operator's unclaimed balance plus the
  network-wide total. Returns HTTP 200 with `claimable: false` and a `reason`
  when anchoring is disabled, rather than an error: the dashboard should
  explain the state, not render a failure. Both an RPC error and a disabled
  anchorer report `null`, not `0` — "could not read" / "not applicable" and
  "earned nothing" must not look identical.
- **`POST /admin/node/claim-earnings`** — signs `claimNodeEarnings` from the
  anchor wallet. Server-side signing is safe here specifically because the
  contract pays the caller and only the caller, so this grants the dashboard
  no authority it does not already hold. It **checks the balance first** and
  returns 409 instead of broadcasting when nothing has accrued: a claim on a
  zero balance reverts on chain but still costs the anchor wallet its fee, and
  the anchor wallet is what funds anchoring. Rate-limited with the other
  transaction-broadcasting routes (6/s, burst 5), not merely by the API-wide
  limiter.
- **Anchoring-tab "Your earnings" card** — unclaimed balance, network-wide
  total, the current share per verification, and a Claim button that is
  disabled with a specific reason whenever it cannot be used.
- `registration_fee` and `node_fee_share_bps` added to the node-governance
  parameter picker, with the contract's caps shown as an inline hint.
- Four SC view readers in `chain/sc_views.rs`: `get_registration_fee`,
  `get_node_fee_share_bps`, `get_node_earnings`,
  `get_total_unclaimed_node_earnings`. Balances decode as `u128`, not `u64` —
  earnings accumulate unbounded until claimed and must not silently truncate.

### Changed

- `NODE_GOVERNANCE_VALID_PARAM_KEYS` now mirrors the contract's three-key
  node-track set. **This was blocking:** until now the dashboard rejected the
  two new governance keys with a 400 before they could reach the chain. It
  failed closed, so nothing was corrupted — the feature was simply
  unreachable. A unit test now pins the list, because cross-repo drift is
  invisible to both repos' build and audit pipelines.
- Node-governance proposal creation bounds-checks `registration_fee` and
  `node_fee_share_bps` against the contract's caps, so an out-of-range value
  fails immediately with a readable message instead of after the operator has
  signed and broadcast. Advisory only — the contract remains the authority and
  re-checks at both creation and execution. An all-digits value too large for
  `u128` is treated as out of bounds rather than passed through: the calldata
  encoder is arbitrary-precision and would happily encode a 60-digit number,
  so it would otherwise be broadcast at real cost only to hit the contract's
  `require!`.
- The node operator's wallet address is deliberately **not** exposed on
  `GET /api/v1/health`. It lives only on `registration/info`, the endpoint a
  client actually calls before registering. `/health` is polled continuously
  by load balancers and uptime monitors, which would scatter a funded wallet
  address through third-party logs — and for a node with anchoring enabled but
  not yet registered on-chain it would disclose an address-to-endpoint link
  that does not otherwise exist.
- `submit_governance_call` renamed to `submit_signed_call`; it now signs a
  non-governance call (`claimNodeEarnings`) and the old name was a misnomer.
- `format_klv` moved to `util::format_klv_amount` and shared, so the dashboard
  and the public API can never render the same amount differently.

### Notes

- **`claimNodeEarnings` is limited to one claim per 60 seconds.** The
  duplicate-broadcast guard is keyed on exact call data; every other signed
  call varies by argument, but this one takes none, so its calldata is
  constant for the life of the node. Harmless — a second claim inside the
  window would hit "No earnings to claim" anyway — but it is surfaced with a
  specific message rather than the generic governance wording, so it is not
  mistaken for a bug.

### Security

- `cargo audit`: the same 2 pre-existing `hickory-proto 0.25.2` advisories
  (RUSTSEC-2026-0118, -0119), reached transitively through `libp2p 0.56.0`.
  **Re-verified against upstream this pass rather than assumed:** libp2p
  0.56.0 is still the latest release, `libp2p-mdns 0.48.0` still pins
  `hickory-proto ^0.25.2` so 0.26.1 is unreachable, and -0118 has no fix at
  any version. Not deferred by choice — genuinely blocked upstream, and
  unaffected by this change.

## [0.125.0] - 2026-09-01

### Added

- **Cross-node replication for the per-wallet settings blob and E2E
  key-recovery vault.** `SettingsSync` (0x33) and `KeyVaultSync` (0x38) now
  gossip on the `topic_profile` topic (alongside `ProfileUpdate` / `Follow` /
  `Unfollow`), so a wallet's `channelOrg` / `hiddenDms` / `topicGroups` and its
  key vault exist on **every** node — not just the one that received the
  upload. Before this they fell through to `gossip_topic_for_envelope`'s
  `_ => None`, so a second device connected to a different node than the writer
  silently saw *different* settings, and a fresh device could not restore its
  key vault unless it happened to hit the original node. Both blobs are opaque
  to the node (E2E-encrypted / wallet-sealed), so relaying them leaks nothing.
- `SettingsSyncPayload` / `KeyVaultSyncPayload` gain a cleartext `updated_at`
  (ms epoch, `#[serde(default)]`) — the client's own "content last-edited at".
  It is the last-writer-wins ordering key the node uses when the same wallet's
  blob arrives twice (API post + gossip relay) or from two devices. Using the
  client content timestamp rather than the envelope build time means a device
  re-uploading an **older** copy to seed a fresh node can never roll back newer
  content that reached another node first. Older clients omit it → the node
  falls back to the signed envelope timestamp.

### Changed

- `store_settings` / `store_key_vault` are now LWW: a write whose timestamp is
  strictly older than the stored one is dropped (returns `false`). The stored
  value gains an internal wrapper `{"_sv":1,"ts":…,"blob":…}`; `get_settings` /
  `get_key_vault` strip it, and a pre-0.125.0 unwrapped row passes through and
  is upgraded by the first timestamped write. No CF/schema change.
- The `settings_changed` WebSocket nudge now also fires on the gossip-receive
  path (a device on a different node than the writer converges without waiting
  for its next login), and is suppressed when the received copy is not newer
  than what the node already holds.

### Security

- `cargo audit` unchanged from 0.124.0 — **no dependencies added or bumped**.
  The two `hickory-proto` advisories (RUSTSEC-2026-0118 / -0119) remain,
  reachable only via the `libp2p 0.56.0` DNS transport pin; no patched release
  is reachable under that pin, tracked for the next libp2p upgrade.

## [0.124.0] - 2026-09-01

### Added

- **News feed hashtag filter.** `GET /api/v1/news` now honours `?tag=<t>`
  (single tag) and `?tags=t1,t2,...` (OR-set, deduped by `msg_id`, capped at
  50). Every tag is normalized to canonical form (protocol §3.5 — trim →
  lowercase → strip a leading `#` → `^[a-z0-9-]{1,64}$`) before lookup, so
  `?tag=Klever` matches indexed `klever`. Backed by the `news_by_tag` index;
  cursor (`before`/`after`), `has_more` and the audit-W37 follower-visibility
  filter behave exactly as for the unfiltered feed — the two paths share one
  enrichment helper so they cannot drift. `GET /api/v1/feed` does **not**
  accept tag params. The `?tag=` parameter had been accepted-and-ignored
  since the feed's inception; it is now wired.
- **`GET /api/v1/news/hot-topics`** — trending news hashtags over a rolling
  24h window with usage counts. `{ "scope": "network" | "local", "topics":
  [ { "hashtag", "count" } ] }`, sorted by count desc (ties by hashtag asc),
  served from a `[hot_topics] cache_ttl_secs` (default 60s) server-side cache.
  `count` is a network-wide **distinct-`NewsPost`** estimate.
- **Hot Topics mesh aggregation (spec 3 §3.9).** Each node keeps, per
  `(tag, bucket_hour)`, a small hand-rolled dense HyperLogLog sketch
  (`src/hll.rs`, p=12, no new dependency — reuses `zstd`) of the distinct
  `NewsPost` `msg_id`s it has indexed (`hot_topics_local` CF). On a timer
  (`[hot_topics] publish_interval_secs`, default 600, first send jittered) it
  publishes a signed `HotTopicsDigest` (protocol tag `0xE1`,
  `MessageType::HotTopicsDigest`) on the `/network` gossip topic. Receiving
  nodes validate (cost-ordered pipeline modelled on presence-record
  validation: size guard → decode → PeerId/denylist/source-match →
  check-and-arm rate limit → skew → network/window match → shape caps →
  signature → sender-identity gate) and fold accepted digests into
  `hot_topics_merged` — off the swarm event loop, on a `spawn_blocking`
  thread, serialized by a `fold_lock` so two peers' digests for the same
  `(bucket, tag)` can't lose-update the read-modify-write — by HLL **union**,
  so a post gossiped to every node is counted once. Abuse resistance: the
  sender-identity gate folds a digest only if its `peer_id` is in the set of
  PeerIds resolved from SC-registered active nodes' on-chain published
  multiaddrs — with no such set (no Klever RPC, or no published multiaddrs)
  the node folds nothing and serves its own local view; there is **no
  accept-all fallback**. Then a per-node contribution clamp, a query-time
  median trim over distinct contributors, and a minimum-distinct-contributors
  gate before a tag is reported as `scope: "network"`. A fresh / partitioned
  / mesh-disabled node serves its own local counts with `scope: "local"` and
  never blocks.
- **`settings_changed` WebSocket event.** When a wallet's cross-device
  settings blob (`SettingsSync` / `0x33`) is overwritten by any of its
  devices, the node now pushes a payload-free `{ "type": "settings_changed" }`
  to that wallet's other authenticated WS sessions, so a second device
  re-pulls `GET /api/v1/settings` immediately instead of only on its next
  login (the "one-shot sync = permanent divergence" failure mode). The blob
  stays E2E-encrypted — the node still can't read it.
- Two new node-local column families: `hot_topics_local` and
  `hot_topics_merged`. Both are derived aggregates **excluded from the
  snapshot `DOMAIN_CFS`** (a poisoned snapshot must not be able to forge
  trending data; both rebuild cheaply from `news_feed` + inbound digests) and
  hourly-evicted past `window_hours + eviction_slack_hours`. On first start
  after upgrade, `hot_topics_local` is rebuilt from the last window of
  `news_feed` if empty.
- `[hot_topics]` config section (26 keys) with startup validation: hard
  rejects for values that would hot-spin a loop or make the endpoint
  degenerate (`sketch_precision != 12`, `cache_ttl_secs = 0`,
  `inbound_rate_limit_secs = 0`, …), soft clamps for a too-wide window or a
  too-fast publish cadence.
- `util::normalize_tag` / `normalize_tags_dedup` — the canonical tag
  normalization, in the `lib.rs` surface as the SDK-parity reference for
  `@ogmara/sdk`'s `normalizeHashtag()`.

### Changed

- `MessageRouter` indexes `news_by_tag` in canonical normalized form
  (previously the raw client string). A tag-changing `NewsEdit` now re-indexes
  `news_by_tag` for the original post so the feed filter stays correct; Hot
  Topics sketches are deliberately not touched on edit/delete (approximate
  rolling counter; decrement-on-delete is a probe vector).
- `/admin/storage/stats` lists the two new column families.

### Fixed

- **Concurrent-fold lost update** (final Auditor pass). Moving the digest
  fold to a `spawn_blocking` thread opened a race: two trusted peers' digests
  for the same `(bucket, tag)` could each read-modify-write `hot_topics_merged`
  and one would silently drop the other's sketch union and contributor entry.
  Now serialized by a `fold_lock` held for the whole fold; each fold is a
  handful of RocksDB point ops so contention is negligible.

### Security

- Hot Topics digest ingestion is rate-limited per libp2p `PeerId`
  (`[hot_topics] inbound_rate_limit_secs`, default 300s) — armed on every
  digest, valid or malformed, and after the shared W10 per-peer gossip flood
  limit — and gated on a `digest_max_envelope_bytes` (512 KiB) pre-decode
  size check; the HLL wire form's zstd decode is hard-bounded to 4096 output
  bytes so it cannot be a decompression bomb.
- **Sender-identity gate is PeerId-bound** (code + security audit of the
  initial implementation). A digest is folded only if its libp2p `peer_id` —
  which is bound to the signature AND matched against the gossip propagation
  source — is in the set of PeerIds resolved from SC-registered active nodes'
  on-chain published multiaddrs. The self-asserted `node_address` string is
  advisory and never used for trust. When no trusted set can be built (no
  Klever RPC, or the active nodes publish no multiaddrs) the node folds
  nothing and serves its own local view — there is no accept-all fallback.
- **Contributor accounting is per distinct PeerId**, not per fold-event
  (audit critical). `hot_topics_merged.contributors` maps each contributor's
  PeerId to its latest estimate; a peer re-sending its digest refreshes its
  entry and re-unions its sketch but cannot grow the distinct-contributor
  count or the median-trim input. A lone node can no longer walk itself into
  the `min_contributors` / `min_contributors_for_trim` regimes.
- The fold's contribution bound now uses `max(incoming sketch estimate,
  self-reported approx)`, so a sender cannot pass a small `approx` beside a
  saturated sketch; `max_tracked_tags_per_bucket` is enforced on the merged
  view too; Hot Topics counts **public** posts only (`Followers`-only posts
  are not in the unauthenticated aggregate); `normalize_tag` uses ASCII-only
  casefold so no non-ASCII codepoint folds into `[a-z]` and aliases a tag.
- The inbound fold and the `hot-topics` query both run under
  `spawn_blocking` (off the swarm event loop / async reactor); the query is
  single-flighted and its cache is no longer invalidated on every fold.
- `[hot_topics]` validation now also rejects/clamps `max_sketch_bytes = 0`,
  `digest_max_peers` outside `1..=65535`, `min_contributors = 0`,
  `min_contributors_for_trim = 0`, `local_only_multiplier = 0`,
  `max_node_tag_contribution = 0`, an oversized `publish_jitter_secs` /
  `digest_max_envelope_bytes` / `eviction_slack_hours`, and a too-low
  `active_set_refresh_secs`.
- Dependency scan: `cargo audit` reports the same 2 `hickory-proto`
  advisories (RUSTSEC-2026-0118 / -0119) reachable only through the
  `libp2p 0.56` `dns` feature — unchanged by this release, no fixed version
  reachable under the current `libp2p` pin (RUSTSEC-2026-0118 has no fix at
  any version). No new dependencies were added.

## [0.123.0] - 2026-09-01

### Added

- **Cursor pagination for the news feeds.** `GET /api/v1/news` and
  `GET /api/v1/feed` now accept `?before=<hex msg_id>` (page of posts strictly
  older than that post) and `?after=<hex msg_id>` (page strictly newer),
  matching the cursor model `GET /api/v1/channels/{id}/messages` already uses.
  `after` wins if both are given; an unresolvable cursor falls back to the
  newest page. Both responses gain a `has_more` boolean (measured on the raw
  index scan, before the audit-W37 visibility filter, so it can be
  conservatively `true` on the final page). This is the backend half of the
  client News Feed rework — infinite scroll through history plus a
  resume-at-last-position feed that the fixed 20-post page could not support.
- `personal_feed` now does a per-followed-author *seeked* index scan when a
  cursor is present (via `NEWS_BY_AUTHOR` keys), so deep "load older" stays
  exact instead of re-reading each author's newest page every request.

### Changed

- `GET /api/v1/feed` previously accepted a `before=<timestamp>` query but
  silently ignored it; a numeric `before` now simply fails to resolve as a
  msg_id and yields the newest page. `page` on both news endpoints remains
  accepted and echoed but has never paginated and still does not.

### Security

- The `before`/`after` cursor on `GET /api/v1/news` and `GET /api/v1/feed` is
  **visibility-gated**: resolving a cursor that points at a `Followers`-only post
  the caller cannot see returns the newest-page fallback, byte-for-byte
  indistinguishable from an unknown `msg_id`. Without this, a caller holding
  such a post's `msg_id` could hand it in as a cursor and, by observing whether
  pagination took effect, confirm the post exists and bracket its timestamp —
  the row-level W37 filter never runs for a cursor. Mirrors the cross-channel
  cursor guard in `get_channel_messages`.
- No dependency changes in this release. `cargo audit` still reports the two
  `hickory-proto` advisories (RUSTSEC-2026-0118 / -0119) reachable only through
  the `libp2p 0.56.0` transitive pin — unchanged, still upstream-blocked until
  libp2p ships a release that bumps `hickory-*` (tracked since the 2026-08-25
  dependency pass). Not shipped-code-reachable in a way we can trigger: the node
  does not resolve untrusted DNS via hickory on the request path.

## [0.122.2] - 2026-08-30

### Fixed

- **`GET /api/v1/users/{address}/posts` returned `"total"` equal to
  `posts.len()` of the fetched, `limit`-capped page** — never the author's
  real post count. A user with more posts than the caller's `limit` (mobile
  defaults to 20, web/desktop to 50) always saw the profile "Posts" stat
  stuck at exactly that cap, worse on mobile since its default limit is
  lower. Reported as: mobile profile showing "20 Posts" for an address web/
  desktop showed "50 Posts" for — both were wrong, just capped at different
  ceilings. Fixed `get_user_posts` to compute the real `total` from a full
  scan of the author's `NEWS_BY_AUTHOR` prefix (capped at 10,000, matching
  the codebase's other full-author-scan ceilings), independent of the
  requested page — the expensive per-post enrichment (reactions/repost/
  comment counts) still only runs for the entries actually being returned.
  As a side effect, pagination is now also correctly windowed on the
  *visible* post index rather than the raw CF row index, so a deleted or
  filtered-out entry sitting inside a page range can no longer shrink that
  page below the requested `limit`.

## [0.122.1] - 2026-08-28

### Fixed

- **Reposts rendered as empty cards in every client (web, desktop, mobile).**
  `list_news`, `get_news_post`, `get_user_posts`, and `list_bookmarks` all
  serialized a `NewsRepost` item as its raw envelope — `msg_type`,
  `author`, `payload` — with no enrichment. The payload itself only carries
  `{original_id, original_author, comment}`: no title, no body. Clients
  decode `payload` expecting a `NewsPost` shape (`title`/`content`), so a
  repost card had nothing to show but its header and action row.
  `NewsComment` gets an equivalent "parent context" enrichment
  (`parent_post_id`/`parent_author`/`parent_title`) in `list_news`; reposts
  had no counterpart anywhere, including in the two endpoints
  (`get_news_post`, `get_user_posts`) that never got the comment enrichment
  either.

  Added `enrich_repost_json` (`src/api/routes.rs`), wired into all four
  endpoints: resolves the reposted post and adds `original_id`,
  `original_author`, `original_title`, `original_content`,
  `original_attachment` (first attachment, for a thumbnail), and the
  repost's own optional quote-comment as `repost_comment`. A deleted,
  unresolvable, or not-visible-to-the-caller original degrades to
  `original_available: false` (reuses `news_item_visible`'s existing
  Followers-only gating) rather than leaking content or 500ing on a
  dangling reference.



Per-wallet rate limit rework (`docs/planning/l2-node-rate-limit-rework.md`).
The news-post limit (5/hour) was flagged as unrealistic for real user
activity; investigation found three defects beyond the number itself.

### Added

- `[api.rate_limits]` in `ogmara.toml`: operator-tunable `NewsPost` budgets
  (`news_burst_unverified`, `news_burst_registered`, `news_daily_unverified`,
  `news_daily_registered`). Out-of-range values clamp to a compiled maximum
  (`MAX_NEWS_*` in `config.rs`) with a `tracing`-style warning rather than
  aborting startup — enforcement is ingress-only (gossiped/synced messages
  skip the limiter entirely), so an unclamped value would let one
  misconfigured or hostile node become an unbounded spam ingress for the
  whole mesh.
- News-post limits are now tiered by on-chain registration: unverified
  wallets get the lower tier, wallets that paid the ~4.4 KLV registration
  fee get a materially higher one — previously registration bought no
  extra volume at all, wasting a real anti-sybil signal. Chat messages and
  reposts are tiered the same way (compiled constants, not configurable).

### Changed

- Rate limiting moved from a single fixed window per category to
  independent burst + sustained windows (a request is limited if EITHER is
  exceeded). Fixes the real usability problem: posting several items in a
  row (breaking story, feed backlog) used to lock a wallet out for the
  rest of the window even if it posted nothing else all day. Defaults:
  unverified 5/10min burst + 50/day sustained; registered 20/10min burst +
  300/day sustained.
- The rate-limit rejection no longer increments the stored counter — only
  accepted messages consume budget, so a retry storm against an exhausted
  window can't inflate the count.

### Fixed

- `cleanup_rate_limits()` now evicts an entry only when BOTH its windows
  are stale. With a single window this was one threshold check; extending
  it to two without also extending the eviction condition would have
  dropped entries whose sustained window was still live, silently
  resetting that wallet's daily budget early.

## [0.121.0] - 2026-08-25

Closes the two durability gaps left open by 0.119.0/0.120.0. Both are the same
shape: a derived index that nothing rebuilt, so data on disk became unreachable.

### Fixed

- **Reactions never reached a backfilling peer.** News-sync's backfill walks
  `NEWS_FEED`, and reactions are the one news type that isn't in it —
  `NewsComment` and `NewsRepost` are indexed there because they're timeline
  content, but a reaction isn't. So a reaction propagated by live gossip alone,
  and one missed while a node was down or unmeshed was lost permanently. Two
  peered nodes could hold the same post with different counts forever, observed
  in the field as one node showing two reactions and its peer none.

  Added `NEWS_REACTION_MSGS`, a side index with the same key shape and
  ride-along treatment `NEWS_EDIT_DELETE` already had. A one-time migration
  backfills it from existing `MESSAGES`, so reactions that predate the index
  recover too rather than the fix only applying going forward.

  Visibility is preserved: a reaction on a `Followers`-only post does not ride
  along. The post itself is already withheld from these responses, so shipping
  a reaction on it would leak the post's `msg_id` and the reactor's address to
  a peer that never received it — the same side channel `edit_is_backfillable`
  closes for edits.

- **A lost `USERS` index took every display name and avatar with it.** `USERS`
  is derived from signed `ProfileUpdate` envelopes in `MESSAGES`, but nothing
  ever rebuilt it, so if the index was lost — a wipe, a partial restore, an
  aborted migration — profiles vanished network-wide while the authoritative
  envelopes sat untouched on disk. Observed in the field:
  `/api/v1/users/<addr>` returned the empty-profile fallback for every account
  on every node, while clients still showed names from their own local caches.
  No client-side fix could have helped; there was nothing to serve.

  Profiles are now rebuilt at startup by replaying each author's stored
  `ProfileUpdate` envelopes in timestamp order, with the same merge and
  last-writer-wins semantics as the live path — a later update that sets only
  `display_name` must not erase an earlier `bio`. The `USERS_BY_NAME`
  autocomplete index is restored alongside, or a recovered profile would be
  invisible to @-mention search.

  Conservative by design: an address that still has a `USERS` row is left
  untouched, so this can only add back what was lost, never overwrite live data.

### Added

- `NEWS_REACTION_MSGS` column family; `NEWS_REACTIONS_INDEXED` and
  `USERS_REBUILT_FROM_MESSAGES` migration sentinels.
- Five tests: retroactive reaction indexing, reaction ride-along on a public
  post, the followers-only leak guard, profile rebuild preserving merge + LWW,
  and rebuild leaving existing records untouched.

## [0.120.0] - 2026-08-25

Follow-up to 0.119.0, from a live report that reactions still only appeared
after a manual refresh. 0.119.0 taught the notification engine to broadcast news
envelopes, but most write endpoints never call the engine in the first place.

### Fixed

- **Actions taken through a dedicated REST endpoint were never pushed to that
  node's own clients.** Only `post_message` fed accepted envelopes to the
  notification engine. The gossip-receive path does it for everything arriving
  from a peer, so an action appeared live on every OTHER node while the node it
  was performed on pushed nothing — its clients saw the change only on the next
  manual refetch. Reacting to a news post was the visible case; the same applied
  to follow/unfollow and every channel-moderation endpoint (kick, ban, mute,
  pin, invite, add/remove moderator).

  Added `notify_if_applicable`, the notification counterpart to
  `gossip_if_applicable`, and called it from all 15 affected handlers.

- **A repost never federated.** `repost_news` dropped the accepted envelope
  instead of publishing it — no `gossip_if_applicable`, no notification — so a
  repost stayed on the node it was made on and was invisible to the rest of the
  network. It now gossips and notifies like every other news write.

### Known issues

- **Reactions, reposts and comments still do not backfill**, so one missed
  gossip message is permanent for them — the same class of bug 0.119.0 fixed for
  posts. `news_sync::build_response` walks `NEWS_FEED`, which indexes posts only;
  `is_news_type` admits the engagement types but nothing ever offers them. This
  is why a node can hold a post while showing none of its reactions.

  Closing it needs a timestamp-ordered index of engagement envelopes plus a
  migration to populate it from existing `MESSAGES`, mirroring what
  `NEWS_EDIT_DELETE` does for edits and deletes. `NEWS_REACTIONS` cannot serve:
  it is keyed `(msg_id, emoji, author)` and stores the fact of a reaction, not
  the signed envelope. Deferred rather than rushed — it is a schema addition.

## [0.119.0] - 2026-08-25

Two independent bugs kept the global news feed from working across the mesh.
Found from a live fleet report: two healthy, peered, same-version nodes held 32
and 4 news posts respectively, and neither could ever converge.

### Fixed

- **A missed news gossip message was permanent.** `maybe_trigger_news_backfill`
  ran the global-news reconciliation *only* when `NEWS_FEED` was completely
  empty, and latched a "never again" flag the moment it was not:

  ```rust
  if !empty {
      self.news_backfill_triggered = true; // already have news — never need it
      return;
  }
  ```

  Live gossip is best-effort, so a node that was restarting, briefly
  partitioned, or not yet meshed on the news topic when a post was broadcast
  simply never saw it — and holding even a single post disqualified it from
  ever reconciling. There was no mechanism in the system that could close such
  a gap, so divergence only ever grew.

  Reconciliation now runs as soon as peers exist (a cold join and a catch-up
  want the same request) and repeats every `news_catchup_interval_hours`
  (default 6; `0` restores the old one-shot behaviour). Re-serving is safe: the
  responder re-sends signed envelopes, the requester re-validates them through
  the normal routing path, and storing an envelope the node already has is
  idempotent. A transient storage error no longer counts as a completed sync.

- **The node never pushed news over the WebSocket.** `NotificationEngine::process`
  had no arm for `NewsPost`, `NewsEdit`, `NewsDelete`, `NewsReaction` or
  `NewsRepost`, and the `NewsComment` arm only checked mentions. Chat and DMs
  broadcast to connected clients from this same function, but news never did —
  so on every client the feed only updated when something forced a REST
  refetch, which in practice meant navigating away from the feed and back.

  News envelopes now broadcast on both the API-post and gossip-receive paths,
  so a post made on one node appears live on every node's clients.

### Security

- Live news delivery respects `Visibility::Followers`. A followers-only
  `NewsPost` is delivered to a targeted `Wallets` audience — the author plus up
  to 512 followers — never the all-clients `Everyone` audience, mirroring what
  `Storage::news_followers_post_visible_to` enforces on the REST path (audit
  W37). Envelopes that reference a post (edit, delete, reaction, comment,
  repost) inherit the audience of the post they target rather than assuming it
  is public. Anything whose visibility cannot be determined — an undecodable
  payload, an unresolvable target, no storage — is dropped rather than
  broadcast, so a decode failure can never become a disclosure.

### Added

- `[backfill] news_catchup_interval_hours` config key (default 6).
- Tests: `news_target_id` mapping per news payload type, and a fail-closed test
  asserting a followers-only post never produces an `Everyone` frame. Each news
  payload names its parent reference differently — `target_id` on edit, delete
  and reaction, `post_id` on a comment, `original_id` on a repost — and
  decoding one with another's struct fails silently, so the mapping is pinned.

## [0.118.0] - 2026-08-25

Pre-mainnet dependency-security pass. Lockfile-only — no source or behaviour
changes. All 752 tests pass.

### Security

- **Bumped `anyhow` 1.0.102 → 1.0.104** (RUSTSEC-2026-0190, unsoundness in
  `Error::downcast_mut()`, memory-corruption category).
- **Bumped `event-listener` 5.4.1 → 5.4.2** (RUSTSEC-2026-0221, `!Send` tags
  crossing thread boundaries via `StackSlot`).
- **Bumped `rand` 0.8.5 → 0.8.8** (RUSTSEC-2026-0097, unsoundness with a custom
  logger using `rand::rng()`).

  All three are *informational* (unsound) advisories rather than exploitable
  vulnerabilities; cleared so the remaining audit output is short enough to
  actually read.

### Known issues (unchanged, still open)

- **`hickory-proto` 0.25.2 — RUSTSEC-2026-0118 / RUSTSEC-2026-0119** remain
  outstanding, as they have since 2026-06-14. Both are DNS-parsing DoS vectors
  on the resolver / mDNS peer-discovery path, reached transitively through
  `libp2p 0.56.0` (`libp2p-dns` + `libp2p-mdns`).
  - **0118** (NSEC3 unbounded loop on cross-zone responses) has **no upstream
    fix at any version**.
  - **0119** (O(n²) name-compression CPU exhaustion) is fixed in
    `hickory-proto` ≥0.26.1, but `libp2p-mdns 0.48.0` pins `^0.25.2`, so the
    bump is rejected. Re-verified 2026-08-25: `libp2p 0.56.0` is still the
    latest release, so there is still no parent to upgrade to.

  Mitigation available today: disabling mDNS (LAN-only discovery) removes the
  `libp2p-mdns` reach into the affected parser. To be revisited on the first
  `libp2p` release that adopts `hickory` 0.26.

## [0.117.0] - 2026-08-25

Governance-dashboard-plan.md Phase 8: Alert Config UI panel. Independent
of the governance work (Phases 0/5-7) — carried forward from the plan's
original superseded draft, unaffected by the governance-track redesign.

### Added

- **`GET /admin/alerts/config`** (`api/dashboard.rs`) — returns the
  current `[alerts]` configuration. Serializes `AppState.alerts_config`
  (a new `AlertsConfig` snapshot field, cloned from `self.config.alerts`
  at startup) directly rather than hand-building the JSON response —
  every secret field on the underlying config structs
  (`telegram.bot_token`, `discord.webhook_url`,
  `ogmara_channel.signing_key_path`) already carries `#[serde(skip_serializing)]`,
  so this is compiler-enforced-safe against a future secret field
  going unredacted, which a hand-rolled reshape would not guarantee.
  Verified live: `curl | grep` against a real bot-token/webhook-URL
  confirms neither appears in the response.
- **`POST /admin/alerts/test`** — dispatches a one-off `[TEST]`-tagged
  message to every ENABLED channel and reports exactly which
  succeeded/failed (`{"sent_to": [...], "failed": ["telegram: <reason>", ...]}`).
  Bypasses the real-alert cooldown map and never writes to
  `/admin/alerts/history` — a test dispatch is an operator diagnostic
  action, not a real alert condition (3 new unit tests assert this
  directly). Routed into the running `AlertEngine` via a new
  `TestAlertSender`/`TestAlertRequest` channel — the SAME
  "task owns state, handler asks via oneshot with a shared send+reply
  timeout budget" idiom `admin::submit_governance_call` uses (this
  codebase now has 3 independent instances of that pattern:
  `anchor_trigger`, `governance_submit`, and this one).
- **`AlertEngine::send_telegram`/`send_discord`/`send_webhook`** now
  return `Result<(), String>` instead of `()` — needed so
  `send_test_alert` can report per-channel success/failure; `fire()`'s
  existing call sites are unaffected (`let _ = ...`).
- **Dashboard "Alert Configuration" card** (Alerts tab, above Alert
  History) — enabled/disabled badge, per-dispatcher status row
  (Telegram/Discord/Webhook/Ogmara-channel), cooldown, and the full
  threshold table, plus a "Send Test Alert" button showing live
  sent/failed results. Explicitly notes that credentials are never
  exposed here and "Send Test Alert" is the way to verify a channel
  is actually configured correctly, not just enabled (an "enabled"
  dispatcher with an empty/wrong credential is otherwise
  indistinguishable from a correctly configured one from this
  response alone).

### Fixed (same-day Code Audit + Security Audit pass)

- **`self.http`'s `reqwest::Client` had no request timeout** (Code Audit)
  — a hung/slow third-party endpoint (real or test dispatch) could block
  `AlertEngine::run()`'s single-threaded `select!` loop for the OS-level
  TCP timeout, starving the 30s threshold-evaluation tick, real
  event-driven fires, and graceful shutdown for the same duration, with
  no signal to the caller (whose own 15s HTTP timeout would already have
  returned). Now built with a 10s timeout, matching this file's other
  outbound-HTTP precedent (`AppState.klever_view_http`).
- **A transient network-level failure could leak a live secret into the
  dashboard UI** (Security Audit) — `reqwest::Error`'s `Display` impl
  includes the full request URL on connection-level failures, and
  Telegram's `bot_token`/Discord's `webhook_url` are embedded directly in
  that URL. The raw error string flowed unmodified from `send_telegram`/
  `send_discord`/`send_webhook` into `TestAlertResult.failed`, back over
  the wire to `POST /admin/alerts/test`'s JSON response. A DNS/connect/TLS
  blip on "Send Test Alert" would have exposed the token in the browser
  (DevTools, proxy logs). Replaced with a new `describe_reqwest_error`
  helper that categorizes the failure (timeout/connect/HTTP status)
  without ever echoing the URL; the full error still reaches the
  operator-only log file via the existing `warn!(error = %e, ...)` call,
  unaffected.
- **`POST /admin/alerts/test` had no rate limit beyond the generic
  API-wide governor** (Security Audit) — each call fans out to up to 4
  real outbound requests against operator-configured third-party targets
  (Telegram/Discord/webhook/Ogmara-channel), the same "real-world cost
  beyond generic API load" profile that earned the governance write
  endpoints their own tighter limiter in the 0.115.0 round, but this
  endpoint didn't get the same treatment when it shipped. Now behind its
  own `tower_governor` layer (6/min, burst 3), in addition to the
  API-wide per-IP limiter.

## [0.116.0] - 2026-08-25

Governance-dashboard-plan.md Phase 7: the dashboard Governance tab UI —
the first real consumer of the REST endpoints built in Phase 6/0.115.0.
Targets smart-contract 0.9.0, live on testnet (TX
`102fae5b3e7774d9b51dd225539e17a204827bd22d8caf5cb0086557859a784e`).

### Added

- **New "Governance" tab in `api/dashboard.html`** — no browser-wallet-
  connect flow anywhere in it; node-track write actions are signed
  server-side by the anchoring task's own wallet (Phase 6's design),
  so every write button is a plain `POST` + JSON body, never
  `runScInvoke`.
- **Voting-wallet banner** — `GET .../wallet-status?proposal_ids=` on
  tab load, renders Active / Registered but Paused / Not Registered /
  "governance actions unavailable" against `anchor_wallet_address`
  (not `node_address` — distinct when a separate `[anchoring]
  wallet_key` is configured).
- **Node Proposals section** (primary, full read+write) — paginated
  table (status filter, tally bar, quorum-progress bar reusing the
  Storage tab's `disk-gauge` inline-SVG convention), row click opens a
  detail panel with the full description, tally, quorum/supermajority
  status, Vote For / Vote Against (disabled with a specific reason —
  already voted for/against, not an active node, anchoring disabled,
  or voting closed — whichever applies), and an Execute button
  (enabled only when `!executed && quorum_met && supermajority_met &&
  status !== 'open'`, mirroring the SC's own gate as a UX nicety, not
  a security boundary — the SC re-checks and reverts otherwise). A
  "+ New Proposal" form: description (≤512, server-enforced),
  parameter (`<select>`, only `node_registration_fee` for v1 — a
  one-line HTML change to add more later), numeric value, and a
  7/14/21/30-day voting-period picker matching smart-contract 0.9.0's
  actual `MIN/MAX_VOTING_PERIOD_SECONDS` (604800/2592000) — NOT the
  plan doc's original 1/3/7-day picker, which described the node
  track's PRE-hardening bounds before the Sybil-resistance rework
  widened it to 7-30 days.
- **User Proposals section** (secondary, read-only) — same table shape,
  zero interactive controls, persistent note explaining this dashboard
  only signs on the node track's behalf.
- All new write flows show a visible "Submitting…" state — real network
  latency now (server-side sign + broadcast can take a few seconds),
  unlike the old client-signed design's instant local wallet prompt.

### Verified

- Extracted the embedded `<script>` block and ran `node --check` —
  clean syntax.
- Verified the new tab's HTML div-nesting is balanced (12 open / 12
  close) via a small script, since `dashboard.html` is `include_str!`-
  embedded with no Rust-side parsing to catch a malformed tag.
- Smoke-tested against a throwaway local node instance: `cargo build`
  clean, dashboard page serves the new tab, `wallet-status` correctly
  reports `wallet_address: null` when anchoring isn't configured
  (matches the banner's "unavailable" branch), all 8 governance
  endpoints reachable and returning the expected JSON shapes.
- Full functional round-trip (create/vote/execute against a real
  registered+anchored node) deliberately NOT done in this session —
  requires real testnet connectivity and an anchored node past the
  7-day eligibility window; left to the operator against the live
  fleet per this plan phase's own definition-of-done checklist.

### Fixed (same-day Code Audit pass on the new tab)

- **Pagination "Next" could hide proposals under a status filter** —
  status filtering happens server-side AFTER paging a fixed-size
  window, so a filtered page can be shorter than the page size even
  when more matching rows exist further out; disabling "Next" based on
  the returned page's length (instead of the server's raw `total`)
  could strand an operator on page 1 with unseen open/failed/executed
  proposals beyond it. Now compares `offset + page_size` against
  `total` for both the Node and User Proposals tables.
- **No in-flight guard on Vote For / Vote Against / Execute / Submit
  Proposal** — a double-click could fire two overlapping requests;
  the server's 60s duplicate-broadcast guard (0.115.0) prevented a
  second on-chain action but its `409` could still land in the status
  area AFTER the first call's success message, reading as a false
  "it failed." All four buttons now disable for the duration of their
  request and re-enable on error.
- **Closing the detail panel didn't cancel its pending post-vote/
  post-execute refresh** — a 4s-delayed re-render fired unconditionally,
  silently reopening a panel the operator had already dismissed via
  Close. Now checks the panel is still visible before repopulating it.
- **Description length check used JS string length (UTF-16 code
  units) where the server enforces UTF-8 BYTE length** — a non-ASCII
  description (Cyrillic, CJK, emoji) well under 512 JS characters
  could still exceed the server's 512-byte cap and be rejected with no
  client-side warning. Now checks `TextEncoder`-computed byte length;
  removed the char-counting `maxlength` attribute, which was actively
  misleading in the same way.

## [0.115.0] - 2026-08-25

Code Audit + Security Audit pass on 0.114.0's governance-dashboard-plan.md
Phase 6 diff (mandatory pipeline per this org's CLAUDE.md). One real
correctness/spec-compliance bug and two availability findings came back;
all fixed here, plus two lower-severity hardening items the user asked
to weigh in on both of which were judged worth doing given the write
endpoints broadcast real, gas-costing TXs from the node operator's own
wallet.

### Fixed

- **`governance_node_create_proposal` validated the wrong track's voting-
  period bounds** — it checked the USER track's 1-7 day range
  (86400..=604800s) instead of the NODE track's actual 7-30 day range
  (604800..=2592000s, `smart-contract` 0.9.0's
  `node_governance::MIN/MAX_VOTING_PERIOD_SECONDS`). Any node-track
  proposal with a period the SC would accept (7-30 days minus the old
  7-day-exact boundary) was rejected client-side with a wrong error
  message, and periods the SC now REJECTS (1-7 days) were wrongly
  accepted here and would have failed late, on-chain, instead of with an
  immediate 400. Caught by cross-checking the Code+Security Audit
  findings against the actual SC constants — neither audit agent had SC
  source in scope, so this was found by a follow-up manual check, not
  the automated pass itself. Extracted into a testable
  `node_voting_period_in_range` with a dedicated regression test
  (`node_voting_period_bounds_match_sc_not_user_track`).
- **Anchor-backoff sleep starved the governance and manual-trigger
  channels** (Code Audit) — `do_anchor_with_backoff`'s failure-backoff
  sleep (up to 300s) only raced `shutdown_rx`; since `StateAnchorer::run()`
  processes one `select!` branch to completion before polling again, a
  vote/create-proposal/execute submitted while the anchor loop was
  backing off from a flaky Klever RPC would sit unserviced for the full
  backoff window, timing out at the caller's 30s HTTP budget even though
  it was still queued and would have succeeded once backoff ended.
  `do_anchor_with_backoff` now takes `trigger_rx`/`gov_rx` and services
  both (via new shared `handle_trigger`/`handle_gov` helpers, also used
  by the outer loop) inside its own nested `select!` while waiting out
  the backoff deadline.
- **`submit_governance_call`'s 30s timeout didn't cover the channel
  send** (Code Audit + Security Audit, independently) — only the
  `reply_rx` await was wrapped in `tokio::time::timeout`; with the
  bounded (capacity 4) channel and each queued request potentially
  taking ~45s, a 5th concurrent caller could block on `send()` well past
  the advertised 30s budget before the timer even started. Both awaits
  now share one `timeout_at` deadline.
- **No length cap on `param_value` before the O(n²) decimal-to-bytes
  conversion** (Code Audit + Security Audit, independently) —
  `CreateNodeProposalRequest.param_value` had no cap before
  `encode_biguint_calldata_arg` → `sc_views::decimal_string_to_bytes_be`
  (a repeated-division algorithm, O(n²) in digit count), reachable with
  up to the global 10MB body limit's worth of digits. Capped at 100
  characters — far beyond any realistic KLV-denominated governance
  parameter.
- **Sequential RPC fan-out in `governance_node_wallet_status`** (Code
  Audit) — up to `MAX_WALLET_STATUS_IDS` (64) `get_node_vote` calls were
  awaited one at a time instead of concurrently, worst-case minutes for
  one dashboard request. Now uses `futures::future::join_all`, matching
  the `tokio::join!` pattern `governance_list_response` already uses for
  its own two-call fan-out.

### Added

- **Dedicated, tighter rate limit on the 3 governance write endpoints**
  (Security Audit note, judged worth fixing given real on-chain spend) —
  `create-proposal`/`vote`/`execute-proposal` now sit behind their own
  `tower_governor` layer (10 req/min steady state, burst of 5),
  independent of and in addition to the API-wide per-IP limiter. Closes
  the gap where a compromised admin session or buggy client loop could
  otherwise drive up to the full shared per-IP budget (config-dependent,
  commonly 100/min) in real, gas-costing broadcasts.
- **`AppState.governance_inflight`** — a 60s-TTL dedup cache (same moka
  pattern as the existing `auth_nonce_seen`), keyed by the exact
  `call_data` string. `submit_governance_call` now rejects
  (`409 Conflict`) a retry that exactly matches an already-successfully-
  enqueued submission, closing the wasted-gas window where a client
  retry after a `GATEWAY_TIMEOUT` could result in a second broadcast of
  the same TX intent while the first was still in flight (Security Audit
  note). The guard is released immediately if the enqueue itself fails
  (so a legitimate retry after a transport error isn't blocked), but
  deliberately kept in place on a reply-timeout (the original may still
  be broadcasting).

## [0.114.0] - 2026-08-25

Governance-dashboard-plan.md Phase 6: server-side-signing channel + the
REST endpoints that actually let an operator read and act on node-track
governance from the admin dashboard (Phase 7, not yet built, will be
the first real UI consumer). Targets smart-contract 0.9.0 (node-gated
governance with anchoring-history-window eligibility hardening — see
that repo's own CHANGELOG for the full Sybil-resistance design
history); smart-contract not yet deployed anywhere as of this entry.

### Added

- **`chain::anchoring::GovernanceSubmitRequest`/`GovernanceSubmitSender`**
  — a second, parallel channel into the `StateAnchorer` task (alongside
  the existing manual-anchor-trigger channel), so governance writes can
  be signed by the SAME wallet the node already loads for periodic
  anchoring, without that signing key ever leaving the one task that
  owns it. New `select!` arm in `StateAnchorer::run()`; no changes to
  the existing `submit_signed_sc_invoke` (already generic over
  call_data) or to the anchor-trigger channel's own semantics.
- **`AppState.governance_submit`/`AppState.anchor_wallet_address`** —
  `None` when anchoring isn't enabled (no signing key available).
  `anchor_wallet_address` is deliberately NOT `node_address` — it's the
  resolved anchor `wallet_key` (or node identity key if unset), which
  can legitimately differ; the dashboard must show the wallet that
  actually signs, not the node's own identity.
- **8 new admin REST endpoints** (`api/admin.rs`, registered in
  `api/mod.rs`): `GET /admin/governance/{user,node}/proposals` (shared
  internal helper, `node_track: bool` is the only difference — same DRY
  pattern as Phase 5's `sc_views` generic helpers), `GET .../proposals/
  {id}` (reuses `list_proposals`/`list_node_proposals` with
  `offset=id-1, limit=1` rather than adding a new `sc_views` function),
  `GET /admin/governance/node/wallet-status`, and the 3 write endpoints
  `POST .../node/{create-proposal,vote,execute-proposal}`. Read
  endpoints call the Phase 5 `sc_views` functions directly; write
  endpoints build TX calldata server-side and submit via
  `governance_submit`, returning `{ok, tx_hash}` synchronously (signing
  +broadcast happens within the request, no client-side signing step at
  all) — a deliberate departure from the pre-existing `node_metadata`/
  `node_pause`/`node_resume` endpoints, which still return calldata for
  browser-wallet signing.
- **Dedicated TX-calldata encoders** (`api/admin.rs`), separate from
  `sc_views.rs`'s VIEW-call encoders (different wire rules for zero —
  view calls encode `0` as `"00"`, TX calldata encodes `0` as EMPTY —
  confirmed against `klever-sc-codec` 0.19.0 source, see doc comments):
  `encode_bool_calldata_arg` (pinned by unit test: `false → ""`, never
  `"00"` — the landmine this whole design note exists to warn about),
  `encode_u64_calldata_arg`, and `encode_biguint_calldata_arg` (shares
  `sc_views::decimal_string_to_bytes_be`, new this release, paired with
  Phase 5's `bytes_be_to_decimal_string` — one tested BigUint⇄bytes
  conversion used by both the view-decode and calldata-encode
  directions, not two).
- **`proposal_status` now distinguishes `closed` from `failed`**: voting
  ended + tally would pass (quorum and supermajority both met) →
  `closed` (awaiting someone to click Execute); voting ended + tally
  would NOT pass → `failed` (never executable — the SC's own `require!`s
  would reject it). Previously both cases collapsed into `closed`,
  which didn't tell an operator whether a proposal is actually
  actionable. `param_key`/`param_value` allow-list cross-referenced in
  comments against `smart-contract`'s `node_governance.rs`.

### Added

- **`chain::sc_views` gains read-client functions for both governance
  tracks** — 8 new functions (`get_proposal_count`/`list_proposals`/
  `get_proposal_tally`/`get_user_vote` for the existing user-gated
  track, `get_node_proposal_count`/`list_node_proposals`/
  `get_node_proposal_tally`/`get_node_vote` for the new node-gated
  track shipped in smart-contract 0.8.0). Not yet wired into any REST
  endpoint or the dashboard — that's Phases 6-7 of
  `docs/planning/governance-dashboard-plan.md`. Since the two tracks
  share byte-identical wire shapes, all 8 functions share 4 private
  generic fetch+decode helpers (`func_name` is the only thing that
  differs between a track's pair of wrappers) rather than 8
  independent implementations.
- New `bytes_be_to_decimal_string` helper: arbitrary-precision
  big-endian bytes → decimal string, hand-rolled (no new dependency)
  since a governance proposal's `param_value` is an on-chain `BigUint`
  that can legitimately exceed u64/u128. Phase 6's calldata builder
  will need the reverse conversion — designed to share this function's
  test coverage rather than adding a second, independently-tested
  big-int conversion.
- Test coverage: pure-decode unit tests for the shared 13-field
  proposal-summary and 5-field tally shapes; an end-to-end test against
  a fake in-process Klever node (mirrors `tests/ipfs_client_integration
  .rs`'s `FakeKubo` pattern) proving each of the 8 wrapper functions
  sends the correct `funcName` — a wrong `funcName` would decode
  identically to a correct one against a naive fake, so the fake node
  returns track-distinguishable canned data specifically to catch that
  class of bug; and a `#[ignore]`-gated live-testnet integration test
  (`cargo test -- --ignored`) run once against the real testnet 0.8.0
  contract, confirming the real HTTP/decode path matches actual chain
  wire format, not just synthetic test data — no `#[ignore]`
  convention existed in this codebase before this one, added because
  it closes the loop with Phase 4's manual `curl`-based verification.

### Security

- **`list_proposals_generic` had no cap on RPC response size**, found by
  the Security Audit pass on this diff. `vm_query_multi` (the shared
  `/vm/query` transport helper) fully parses and base64-decodes every
  `returnData` entry before any caller sees it, with no bound of its
  own; `get_node_metadata` already defends against this for its own
  view (`MAX_RETURNED_ENTRIES`), but the new `list_proposals_generic`
  only checked `% 13 == 0`, not a size cap — a malicious/compromised
  `klever_node_url` RPC could have forced unbounded allocation before
  that modulo check ever ran. Added `MAX_RETURNED_PROPOSAL_ROWS = 40`
  (2× headroom over the SC's own `LIST_PROPOSALS_MAX_LIMIT = 20`),
  matching the existing `get_node_metadata` defense-in-depth
  convention. Not attacker-reachable by a malicious *proposal
  creator* — only by a compromised/malicious RPC endpoint, which is
  outside this l2-node operator's normal trust boundary, but worth
  closing before Phase 6/7 wire these functions into a REST endpoint.

## [0.112.0] - 2026-08-24

### Added

- **Network tab now surfaces GossipSub mesh state and peer-connection
  telemetry.** `GET /admin/network/mesh-stats` and `GET /admin/network/
  peer-telemetry` (shipped 0.46.6 / 0.48.4 for the B4 asymmetric-
  propagation diagnosis) had no dashboard UI referencing them since the
  day they landed. Two new cards below "Connected Peers": a "GossipSub
  Mesh" card (per-topic mesh size/subscriber table + total mesh slots +
  publish-failure breakdown) and a "Peer Telemetry" card (total/outbound/
  inbound-only peer counts + per-peer connection-direction table).
  Pure frontend — no backend changes, both endpoints already existed and
  are unchanged. Phase 0 of `docs/planning/governance-dashboard-plan.md`.

## [0.111.0] - 2026-08-20

### Added

- **Storage tab now shows a disk free/filled gauge.** Previously the only
  disk visibility on that tab was a raw "disk used bytes" time-series line
  (no reference to total capacity) and RocksDB's own `db_size_bytes` — an
  operator had no at-a-glance answer to "how full is this disk." New
  horizontal bar gauge (color-coded green/yellow/red at 75%/90% thresholds,
  same convention as the existing CPU/memory cards) shows used/free/total
  with the node's own data-dir size called out as a fraction of the total.
  No backend changes — `disk_used_bytes`/`disk_total_bytes` were already in
  every metrics snapshot, just never rendered as a proportion anywhere.

## [0.110.0] - 2026-08-20

### Security

- **`NewsPostPayload.visibility = Followers` was decoded and stored but
  never enforced on any read path (audit W37)** — a "followers-only" post
  was actually served to everyone, including the unauthenticated public
  feed. `GET /api/v1/news`, `GET /api/v1/news/{msg_id}`, and
  `GET /api/v1/users/{address}/posts` now filter/404 a `Followers`-only
  post for any caller who isn't the author or an authenticated, currently-
  following wallet — all 3 moved into the `optional_auth_routes` middleware
  group so an authenticated caller's identity is available to check. The
  P2P news-sync backfill responder (no requester-identity concept) simply
  never backfills a `Followers`-only post to a cold-joining/catch-up node.
- **Post-fix Code Audit found the first pass only gated the `NewsPost`
  envelope itself** — a `NewsComment` or `NewsRepost` referencing a hidden
  post via `post_id`/`original_id` still showed its own content (the
  comment text, or a quote-repost's comment) unfiltered in `list_news`,
  leaking information about the hidden post one hop removed. Fixed:
  `news_item_visible` now resolves a comment/repost's referenced target and
  checks THAT post's visibility recursively (one lookup deep — a
  `NewsComment.post_id` only ever references the top-level post, never
  another comment, so no unbounded chain is possible).
- **Also found: `GET /api/v1/news/{msg_id}/reactions` and
  `GET /api/v1/news/{msg_id}/reposts` were never gated at all** — a caller
  who already had a hidden post's `msg_id` could still see its reaction
  counts and reposter list. Both now 404 the same way `get_news_post` does
  (`get_news_reposts` also moved into `optional_auth_routes`, joining
  `get_news_reactions` which was already there).
- **Also found while implementing: a `NewsEdit` ride-along in news-sync
  could leak a hidden post's EDITED content** even though the original
  post envelope was already excluded — `EditPayload.content`/`title` carry
  the full new plaintext. Fixed: the edit ride-along now re-checks the
  original post's visibility via its `target_id` before including it.
  `NewsDelete` needed no equivalent fix (its payload carries no content).

## [0.109.0] - 2026-08-20

Wires the divergence-watcher and dashboard up to the ogmara-contract
0.7.0 hybrid-quorum surface (new node/user/channel views + the finality
distinction the 0.6.0 grace window introduced).

### Security

- **Divergence-watcher no longer treats a provisional tiebreak preview as
  a settled resolution.** Both `check_divergence` (per-submission matcher)
  and `poll_divergence_resolutions` (re-poll loop) previously judged an
  escalated height's outcome from `getCanonicalAnchor`, which starts
  returning the §2.9 tiebreak's PROVISIONAL preview the instant a height
  escalates — well before the 24h `TIEBREAK_GRACE_PERIOD_SECS` window
  closes, and that preview can still be overridden by genuine
  escalated-quorum agreement on a different root during the window.
  `check_divergence` would commit a match/divergence verdict (bumping
  counters, dropping the height from tracking) on that preview;
  `poll_divergence_resolutions` would fire the `anchor_divergence_resolved`
  info alert and stop tracking. Either way, a later flip to a different
  canonical root went completely unnoticed. Both now check
  `getEscalatedCanonical` (SC 0.7.0) first for an escalated height and
  defer judgment until the resolution is genuinely materialized on-chain.
  Found while wiring up the grace window this session, not by an external
  report — no known incident.
- **Fail-closed on a transient `isDivergenceEscalated` RPC error in
  `check_divergence`.** The first version of the fix above defaulted to
  "not escalated" (`.unwrap_or(false)`) when that specific check failed,
  which — on a genuinely escalated, still-unresolved height — fell through
  to judging the provisional preview directly, reopening the exact bug the
  fix was meant to close for that one failure path. Now defers (keeps the
  submission pending, retries next tick) on error, matching how the
  adjacent `getEscalatedCanonical` call and `poll_divergence_resolutions`
  already handled their own RPC failures. Caught by the post-fix audit
  pass, not shipped to any deploy.

### Added

- `chain::sc_views::get_escalated_canonical` — the SC 0.7.0
  `getEscalatedCanonical` view client; raw finality read, no preview
  fallback.
- `chain::sc_views::get_active_node_count` — the SC 0.5.0+
  `getActiveNodeCount` view client (registered minus paused; the real
  denominator behind the hybrid-quorum escalation threshold).
- `chain::sc_views::get_user_registered_at` / `get_channel_info` — SC
  0.6.1 `getUserRegisteredAt` / `getChannelInfo` view clients. Not wired
  into any hot path: the node already tracks this data locally from
  gossip (faster, no RPC round-trip); these exist as on-chain
  source-of-truth reads for reconciliation/verification tooling and SDK
  consumers without a running node.
- `/admin/node/registration` gains `network_active_node_count` (same
  null-on-RPC-unavailable convention as `network_node_count`). Dashboard
  shows it alongside "Registered nodes" as "Active (non-paused)" so an
  operator doesn't read the registered count as "how many nodes can help
  reach escalated quorum right now" when some are paused.

### Deferred

- Automatic `resolveTiebreak` invocation remains unimplemented (spec 12
  §2.9 leaves it to "the l2-node divergence-watcher... or operators/clients
  manually"). This session closes the finality-detection gap around the
  existing read-only watcher; adding an automatic resolver is a separate,
  larger feature (wallet-signed TX construction, gas/cost policy) and a
  genuine design decision, not a follow-up bug fix.

### Dependencies

- No dependency changes (`Cargo.lock` diff is the version-bump line only).
  `cargo audit`: 2 vulnerabilities, both the pre-existing, already-deferred
  `hickory-proto` 0.25.2 DNS-DoS advisories (RUSTSEC-2026-0118/0119) via the
  `libp2p` 0.56.0 pin — unrelated to this release, tracked separately.

## [0.108.0] - 2026-08-19

Closes the last open items from the final pre-mainnet audit campaign
(`docs/audits/l2-node-final-audit-2026-08-16.md`) — W8, W32–W36, plus a
newly-found W18 residual and a doc-accuracy follow-up. The mainnet gate now
tracks only live-fleet re-verification, not any further code-level fix.

### Security

- **Removed the confirmed-dead, non-host-bound private-channel sync-proof
  code path (audit final pre-mainnet W8).** `network::sync::
  SyncRequestType::PrivateChannelMessages`/`PrivateChannelKeys` and the
  `verify_private_channel_access` proof check existed in code but were
  re-confirmed (fresh reachability sweep across every client/SDK repo, not
  just l2-node) to have zero callers anywhere — nothing ever constructed
  this request type, so the proof's lack of host-binding (no responder
  PeerId/network in the signed preimage, making a captured proof replayable
  to other nodes within its validity window) was real but unreachable.
  Removed rather than fixed. A separate, independently-discovered dead
  scaffolding — `messages::types::ContentRequestType`/`ContentRequest`/
  `PrivateContentRequest`/`PrivateChannelSubscribe` (validated on ingest but
  with zero apply-arm and zero client ever constructing one) — was removed
  in the same pass; `MessageType::SyncRequest` (0xF3) now falls through to
  the existing generic `Raw` catchall, same as the `Ping`/`Pong`/`StateRoot`/
  `SyncResponse` network types already did.

### Fixed

- **A `ChannelKick`/`Ban`/`Leave` arriving before its channel was known
  locally silently dropped the P2d key-epoch-floor raise forever (W18
  residual, found this session).** Mirrors the existing W14 pending-claim
  pattern for `ChannelDelete`-before-`ChannelCreate`: a new
  `PENDING_CHANNEL_MEMBER_REMOVALS` CF records the claim (capped at 256 per
  channel), consumed and replayed the first time the channel is actually
  created (both the L2 `ChannelCreate` handler and the chain scanner's
  `ChannelCreated` handler), with its own periodic reaper for claims that
  never get consumed. New `[channel_member_removal]` config section.
- **`network.enable_mdns = false` didn't actually disable mDNS** — the
  behaviour was built unconditionally regardless of the flag, a real
  privacy/ops surprise on servers (mDNS broadcasts on the local network
  segment). Now genuinely conditional (`libp2p::swarm::behaviour::toggle::
  Toggle`).
- **Dashboard's `rate_limited_total` counter always read 0** even during a
  real 429 storm — nothing incremented it. Now wired via `GovernorLayer`'s
  `error_handler` hook.
- **Two alert types were fully dead** (`KleverDisconnected`: no RPC-health
  signal existed anywhere; `FailedSignatureSpike`: no dedicated counter
  existed) **and a third had the identical gap** (`HighRateLimitTriggers`,
  closed as a natural follow-on once the rate_limited_total fix above made
  its underlying counter real) — all three now fire for real.
  `KleverDisconnected` reuses a new shared last-successful-RPC timestamp
  written by the chain scanner/anchorer/metadata-reconciler/sc_discovery
  tasks; the other two convert their cumulative counters into a per-minute
  rate across alert-engine ticks.
- **`IpfsUnreachable` fired on the very first disconnected reading**,
  ignoring its own configured `ipfs_disconnect_seconds` grace window
  entirely. Now genuinely debounced.

### Added

- **`[alerts.ogmara_channel]` now actually works** — previously entirely
  dead configuration (a code comment literally said "would be added here
  (Phase 6)"). The node now posts alerts as a self-signed `ChatMessage` into
  a configured channel it's already a member of, using a dedicated signing
  identity (env `OGMARA_ALERT_SIGNING_KEY` override, or `signing_key_path`
  file) separate from both the node's libp2p identity and its anchoring
  wallet. Refuses to post to an encrypted channel (this dispatcher has no
  channel key and could never produce valid ciphertext) and disables itself
  at startup rather than posting under the wrong identity if the loaded
  key's derived address doesn't match the configured `wallet_address`. The
  operator must still create the target channel and join this wallet to it
  out-of-band — there is no node-side automation for that part.
- **`storage.max_db_size_gb` is now observed, not silently ignored** — the
  live RocksDB directory size is compared against the configured cap on
  each metrics sample and logged at `warn!` when exceeded. Deliberately
  warn-only, not enforcement: this release does not delete channel history
  to hit a byte target.

### Changed

- **Spec docs corrected** (`docs/specs/01-protocol.md`, `03-l2-node.md`,
  `05-clients.md`): several sections described a "private channel anchor
  node" resolution design — pull-based, single authoritative host node per
  private channel — that was never actually built. What shipped instead
  (P2/P4) is GossipSub resolution identical to public channels, content
  always encrypted, keys delivered permissionlessly by any online member.
  Corrected throughout, including one real functional gap the rewrite
  surfaced: there is currently no mechanism for a node to backfill a
  private channel's message HISTORY it missed while offline (live delivery
  and key delivery both still work) — flagged as an open item for a future
  session, not fixed here.

### Fixed (post-build audit follow-up)

The CLAUDE.md-mandated Code Audit + Security Audit pass run against the
above diff found further issues, all fixed in this same release before
being reported as complete:

- **`ChannelJoin`/`ChannelLeave` had no dedicated rate limit**, falling into
  the generic `Other` category (100/min) — since `ChannelLeave` has no
  verified-identity requirement, a single wallet could mint pending
  member-removal claims (see above) ~3x faster than the new reaper could
  drain them (Code Audit CRITICAL). New `RateCategory::ChannelMembership`
  (20/hour) closes the gap.
- **The pending member-removal claim's retention timestamp was the
  envelope's own `timestamp` field — attacker-controlled** (Security
  Audit WARNING). A forged far-future timestamp would let a claim evade the
  retention reaper forever across arbitrarily many fabricated channel_ids.
  Now always the node's own clock, read at persist time.
- **The new claim's row-write and its replay-on-create were not one atomic
  unit** (Code Audit WARNING): a removal racing the exact moment a channel
  was created could squeeze a fresh claim into the gap between the create's
  `CHANNELS` write and its claim-consuming read, orphaning that claim
  forever (only ever swept un-applied by the reaper). Both steps now run
  under one `channel_membership_lock` critical section
  (`Storage::put_channel_and_replay_pending_member_removals`).
- **`KleverDisconnected` permanently false-positived on any node without
  `[klever]` configured** (isolated-subnet deployments) — such a node never
  makes an RPC call at all, so the alert fired at cold start and could never
  clear, and (once the `ogmara_channel` dispatch above shipped) would have
  spammed the configured channel forever. Now gated on the same
  "Klever actually configured" predicate the chain scanner already uses to
  no-op itself.
- **Two zeroize gaps in secret-key handling** (Security Audit): the alert
  signing key's raw file contents sat in a plain, non-zeroizing `String`
  after being copied into a trimmed `SecretString`; and both the new
  alert-key loader and the pre-existing anchor-wallet-key loader in
  `node.rs` skipped their own `bytes.fill(0)` on the wrong-key-length error
  path (an early `?` return bypassed it). Both fixed — the file read now
  wraps directly into `SecretString` with no intermediate copy, and the
  length check now runs before any early return, on both loaders.
- **`HighRateLimitTriggers` only observed HTTP-layer 429s**, missing the
  router's own separate, lower rate-limit rejection point (`process_message`
  Step 6). Same shared counter now increments from both sources.
- **Three env-var-manipulating tests in `alert_channel.rs` could race each
  other** under cargo's default multi-threaded test runner (Code Audit).
  Now serialized by a dedicated test-only mutex.
- **The `max_db_size_gb` warning re-logged on every metrics tick** for as
  long as a node stayed over the cap (Code Audit). Now fires only on the
  false→true rising edge.
- **The private-channel federation endpoint (`POST /channels/{id}/federate`)
  had the same claim-orphaning race as the W18 residual above**, found by
  the independent final-Auditor confirmation pass on this same release: its
  `CHANNELS` row write for a channel this node had never seen before ran
  outside `channel_membership_lock`, so a concurrent `ChannelLeave` for the
  same channel_id could persist a pending claim in the gap and never have it
  replayed. Now goes through the same
  `put_channel_and_replay_pending_member_removals` atomic path as the
  `ChannelCreate` and chain-scanner handlers.

Two lower-severity findings were reviewed and deliberately left as-is
(documented in code, not fixed): pending-claim replay doesn't re-check
moderator authorization at replay time (only reachable via `ChannelLeave`
today, which can only ever target the author's own membership — see
`storage::schema::cf::PENDING_CHANNEL_MEMBER_REMOVALS`'s doc comment); and
an attacker who can remotely trip a threshold-based alert can indirectly
cause a public `ogmara_channel` post, bounded by the existing per-alert-type
cooldown that already applies uniformly regardless of trigger source (see
`AlertEngine::fire`'s doc comment).

## [0.107.0] - 2026-08-19

### Fixed

- **Moderation state could converge to the wrong final value on a backfilling
  node — a truly-banned user could appear unbanned (final pre-mainnet audit
  W12).** `CHANNEL_META_MSGS`'s key is `channel_id ++ msg_type ++ ts ++
  msg_id`, so `prefix_iter_cf` returns rows sorted by msg_type FIRST,
  timestamp second — NOT chronologically (`ChannelBan` 0x17 sorts before
  `ChannelUnban` 0x18 regardless of real time). A node reconciling a
  channel's history applies the served envelopes in vector order via
  `process_synced_message`, so serve order = replay order: banned@t1,
  unbanned@t2, re-banned@t3 could replay as Ban, Ban, Unban — converging to
  UNBANNED. `channel_meta_envelopes` (reconcile.rs) now sorts the served
  batch by a two-tier key computed straight from each row's `CHANNEL_META_MSGS`
  key bytes (no envelope decode needed): `ChannelCreate`/`ChannelUpdate`
  always first (preserving the pre-existing "channel exists before any
  membership/moderation op tries to apply" guarantee, and the truncation-
  survival property for name/logo under the existing 256-row cap), then
  everything else by real timestamp — closing the actual convergence bug.
- **Channel-membership removal and the P2d key-epoch-floor raise were 3
  separate unbatched, unlocked writes to the same `CHANNELS` row — a crash
  between them permanently defeated forward secrecy for the removed member
  (final pre-mainnet audit W18).** The removed member's old epoch keys kept
  decrypting future traffic, since the triggering envelope is already
  stored/deduped and never re-runs; concurrent writers could also race the
  JSON read-modify-write into `member_count` drift or a lost floor raise.
  New `Storage::add_channel_member`/`Storage::remove_channel_member_and_
  raise_epoch_floor` replace the 3 old `router.rs` methods: each is guarded
  by a new `channel_membership_lock` and writes the member-row change plus
  the updated `CHANNELS` row (member_count, and for private channels
  key_epoch_floor) in ONE `WriteBatch`. `tombstone_channel` now takes the
  same lock around its `CHANNELS`-row deletion, closing an adjacent
  resurrection risk (a concurrent membership op that read the row before the
  delete could otherwise write it back after).
- **The channel-key-envelope first-write-wins store could be raced — an
  attacker could clobber a victim's wrapped E2E key by racing the publish
  (final pre-mainnet audit W19a, the highest-stakes finding in this
  release).** `put_channel_key_envelope_fww`'s exists-check-then-`put_cf` had
  no lock: two concurrent publishers for the same `(key_scope, target,
  author, device, epoch)` could both pass the existence check, and the LAST
  write physically won — silently violating the documented FWW guarantee.
  The whole function body now runs under a new `channel_key_envelope_lock`;
  its scope-full eviction path was also changed from a bare `delete_cf` then
  `put_cf` to one `WriteBatch`, so a crash mid-eviction can no longer lose
  the evicted entry without storing its replacement.
- **Several social-graph counters and 5 pure additive node-wide stat
  counters were racy read-modify-writes with no lock, causing count drift
  under concurrency (final pre-mainnet audit W19b, prior N10).**
  `follow`/`unfollow`/`toggle_news_reaction`/`toggle_chat_reaction`/
  `add_repost` each gained a shared `social_counters_lock` (low-frequency,
  drift-only if raced, unlike W19a). The 5 `TOTAL_*` counters in
  `NODE_STATE` (messages/channel-messages/news-messages/users/channels) —
  which gate every single message store, the hottest write path in the node
  — switched from a racy get-then-put to a RocksDB merge operator
  (`stat_counter_merge`, registered on the `NODE_STATE` CF), which
  accumulates signed `i64` deltas without any application-level lock.
  `get_stat` now clamps to zero at read time instead of at write time.
- **Adjacent correctness fixes found by the post-build Code/Security Audit
  pass on the above (all pre-existing, not introduced by this release, but
  fixed while in the same code):** `remove_channel_member_and_raise_epoch_
  floor` no longer decrements `member_count` for a wallet that was never
  actually a local member (the pre-W18 code did this unconditionally);
  `tombstone_channel` no longer decrements `TOTAL_CHANNELS` for a channel
  this node never actually counted (e.g. one it only learned of via a
  backfilled `ChannelDelete`) — with the new merge-operator counter this
  would otherwise have driven `TOTAL_CHANNELS` into permanent negative debt
  that silently ate future genuine increments, instead of self-correcting
  the way the old clamp-at-write `decrement_stat` did; `add_channel_member`/
  `remove_channel_member_and_raise_epoch_floor` no longer risk a panic via
  `serde_json`'s `IndexMut` on a valid-but-non-object `CHANNELS` value (a
  stored shape the chain scanner already defends against elsewhere);
  `pending_channel_delete_lock` (audit W14) now uses the same poison-
  tolerant `unwrap_or_else(|p| p.into_inner())` idiom as the 3 new locks
  above, so one panic while holding it can no longer permanently brick
  channel deletion node-wide.

### Security

- The W19a fix (first-write-wins channel-key-envelope clobber) is the
  security-relevant item in this release — see above. All other W12/W18/W19
  fixes are correctness/availability, not exploitable-by-design bypasses.
- Accepted, documented tradeoffs (not fixed in this release): the sync
  ingest path (`process_synced_message`) doesn't apply the live-gossip
  ±5-minute drift check to backfilled envelopes, so an envelope with an
  arbitrary far-future timestamp can permanently "win" the new W12
  chronological sort — every affected type is still independently
  permission-gated against the receiving node's CURRENT state, so this is
  not a privilege-escalation path, and it is not a regression (raw key
  order already converged to the same worst case for Ban/Unban).
  `channel_key_envelope_lock`'s critical section includes a bounded
  (≤4096-row) per-scope scan, now serialized node-wide instead of running
  concurrently, on a path that skips per-wallet rate limiting during sync —
  judged acceptable since the underlying scan cost predates this fix and
  W19a's actual exploit (silent key clobber) is worse than the throughput
  concern; candidate for per-`key_scope` striping if contention shows up in
  practice. A separate, pre-existing gap (not part of this release, flagged
  for a future finding): a removal/moderation envelope for a channel not yet
  known locally still silently drops its epoch-floor raise forever (no
  pending-claim mechanism like W14's `ChannelDelete`-before-`ChannelCreate`
  fix) — this is the SAME behavior the pre-W18 code already had, not
  something this release introduced.

### Changed

- Registering a RocksDB merge operator on `NODE_STATE` is a one-way schema
  change for that CF: once merge operands exist, downgrading to a build that
  predates this release will fail `Get`/compaction on the affected keys.
  Treat this as a hard-cutover deploy, same as prior `PROTOCOL_VERSION`
  bumps — not a droppable-in-place patch.

## [0.106.0] - 2026-08-19

### Fixed

- **`ChannelDelete` received before this node knew the channel (out-of-order
  gossip / independent chain-scan timing) was permanently lost, letting a
  later `ChannelCreate` resurrect a channel its own creator had already
  deleted (final pre-mainnet audit W14).** `is_channel_creator` requires the
  `CHANNELS` row to exist; when it didn't, the delete was hard-rejected at
  authorization — before the envelope was ever stored, indexed, or gossiped
  onward — leaving no `DELETED_CHANNELS` tombstone. A later create (from
  gossip, chain scan, or reconcile) found no tombstone and recreated the
  channel, with no memory a delete was ever attempted. A research pass
  confirmed reconcile/backfill was NOT the vector (channel metadata is
  indexed `(channel_id, msg_type, ts, msg_id)`, so `ChannelCreate` always
  sorts before `ChannelDelete` on the wire regardless of real order) — the
  entire remaining risk was the live-gossip / chain-scan-lag race, and it is
  not self-healing: reconcile only serves what the responding node itself
  successfully applied, so the resurrection could propagate to every
  syncing node, not just the one that first raced.
  - New `channel_creator_check` distinguishes "not the creator" (still hard
    rejected) from "the channel doesn't exist locally yet" (now deferred
    instead of rejected) — `is_channel_creator` is left unchanged for its
    other 8 call sites. A delete-of-unknown-channel is now `Accepted` and
    records a pending claim (`claimant`, `requested_at`) in a new
    `PENDING_CHANNEL_DELETES` CF, keyed by `channel_id` (one row per
    channel_id — a channel has exactly one eventual real creator, so only
    the latest claim matters).
  - The claim is consumed the first time the channel is actually created —
    at both places a creator becomes known for the first time
    (`messages::router`'s `ChannelCreate` new-channel branch, and the chain
    scanner's `ChannelCreated` first-time branch, sharing one pure
    `channel_delete_claim_matches` comparison function). A matching
    claimant converges the channel straight to deleted instead of
    momentarily resurrecting it; a mismatched or absent claim is a silent
    no-op — `channel_id` isn't attacker-choosable identity, and a forged
    claimant can never match the real signature-verified creator, so this
    cannot be used to grief a legitimate future creation.
  - **Bonus propagation fix**: gossip relay only happens on
    `RouteResult::Accepted`. A node that previously rejected a
    delete-of-unknown-channel also never relayed it onward — a peer that
    already had the channel and could apply the tombstone immediately might
    never even hear about the delete via this node. Turning this into an
    `Accepted` outcome fixes that gap too.
  - New retention reaper for the new CF (`ChannelDelete` already requires
    on-chain-verified identity and sits in the 30/hour `ChannelAdmin` rate
    category — same threat model already accepted elsewhere this campaign),
    same batch-capped/cursor-resuming shape as the DM (W11), notification
    (W31), and device-enc (W15) reapers. New `[channel_delete]` config
    section (`pending_retention_hours`, default 24; `reap_interval_secs`,
    default 3600). Unlike the device-enc reaper, there's no never-delete
    invariant to protect — an expired, still-unclaimed pending row is safe
    to drop unconditionally; a legitimately-late creator can simply
    re-issue the delete once the channel exists locally.
  - 19 new unit/integration tests: the reaper's pure planner (age-based
    deletion, batch-limit + cursor-never-skips-an-unexamined-row
    regression, empty batch, cursor-advances-on-nothing-deleted), the
    shared claim-match function, and 5 end-to-end scenarios through
    `process_message` (unknown-channel delete is accepted + claim
    recorded; same-wallet create-after-delete converges to deleted;
    different-wallet create-after-delete is unaffected and the stale claim
    is dropped; existing-channel delete by a non-creator is still rejected;
    existing-channel delete by the real creator still tombstones
    immediately via the normal, non-deferred path — the last two are
    regression guards on unchanged behavior).
  - **Post-fix Code Audit + Security Audit pass: Code Audit fully clean.
    Security Audit found a real WARNING, fixed same day** (Code Audit and
    Security Audit converging on real findings before a fix ships has been
    a reliable signal this campaign; here Code Audit found nothing and
    Security Audit found one non-blocking issue — still fixed, since it
    was cheap and clean to close). `put_pending_channel_delete`/
    `take_pending_channel_delete` had no synchronization between them: a
    `take` (a `ChannelCreate` consuming a stale, non-matching claim) could
    read-then-delete while a concurrent `put` (a genuine new delete claim
    for the same channel_id) landed in the gap, silently discarding the
    genuine claim. Narrow and self-recovering (the creator can simply
    re-issue the delete once the channel exists, taking the immediate,
    unaffected `IsCreator` path) — not the kind of hard security bound
    the W11 DM cap's lock protects — but cheap to close cleanly: `Storage`
    gained a new `Arc<Mutex<()>>` (`Storage` is cloned freely across
    `MessageRouter` and the chain scanner, so the lock must be shared via
    `Arc`, not per-clone) guarding both methods' bodies. 1 new stress test
    under heavy real concurrency (8 writer + 8 reader threads, 1,600
    puts/takes racing one row) — see the test's own doc comment for why an
    outside-the-call timing probe can't actually prove mutual exclusion
    here (it measures the whole call, not the lock-held section inside
    it), so the test instead checks the mechanism doesn't silently no-op
    or poison under contention rather than asserting an exact
    interleaving.

## [0.105.0] - 2026-08-19

### Security

- **DEVICE_ENC_KEYS tombstones accumulated forever, and rate-limiting for
  `DeviceEncBinding`/`DeviceEncRevoke` fell into the generic 100/min
  `Other` category (final pre-mainnet audit W15).** Every device
  encryption key supersede/revoke writes a permanent tombstone row
  (`wallet ++ 0xFF ++ enc_pub_hex`); nothing ever pruned old tombstones,
  and the loose 100/min cap allowed ~144,000 rows/day/wallet.
  - New `RateCategory::DeviceEnc` (10/hour, generous for legitimate
    multi-device setup, ~600x tighter abuse ceiling: 240 rows/day/wallet
    vs. 144,000).
  - New tombstone reaper (`reap_device_enc_tombstones`), same
    batch-capped, cursor-resuming shape as the DM (W11) and notification
    (W31) reapers, wired via `spawn_supervised`. Unlike those two CFs,
    `DEVICE_ENC_KEYS` has no timestamp in the key, so this reaper decodes
    each row's JSON value and only deletes rows where `revoked == true`
    AND `ts` is past the retention cutoff — an active binding
    (`revoked == false`) is never touched regardless of age, since
    deleting one would break real E2E encryption for that device. New
    `[device_enc]` config section (`tombstone_retention_days`, default 7;
    `reap_interval_secs`, default 3600).
  - Retention-window analysis: exhaustively checked every
    `process_synced_message` call site (identity_sync/news_sync/
    dm_sync/reconcile) — none backfill `DeviceEncBinding`/
    `DeviceEncRevoke` today, so the only path an envelope of these types
    reaches the router is live gossip, already gated to a ±5 minute
    freshness window. The true minimum safe tombstone retention is
    therefore small (~10-30 min of propagation margin); 7 days is chosen
    as a generous operational margin and defense-in-depth against a
    future protocol change that adds these types to a backfill scope —
    documented explicitly in code so that dependency doesn't silently
    rot.
  - Same-root-cause correctness note (not independently fixed):
    `count_active_enc_keys`/`plan_enc_key_supersede`'s 256-row
    `prefix_iter_cf` scan is not ordered by recency (the key embeds
    `enc_pub` hex directly, no timestamp), so the per-wallet active-key
    cap could silently be bypassed once a wallet's total row count
    exceeds 256. Documented in a code comment as mitigated-by-growth-
    bound: the new rate limit + reaper keep realistic row counts far
    below 256 under both normal use and the new abuse ceiling. An
    independent fix (a maintained counter CF, mirroring W11's
    DM-recipient-count design) is out of scope unless real-world data
    shows otherwise.
  - 6 new unit tests covering the pure planning logic (only-revoked-and-
    expired deletion, active keys never deleted regardless of age,
    missing/malformed `revoked` defaults to never-delete, batch-limit +
    cursor-never-skips-an-unexamined-row regression, empty batch, cursor
    advances even when nothing deleted).

## [0.104.0] - 2026-08-19

### Security

- **NOTIFICATIONS 30-day TTL cleanup was never scheduled — unbounded
  RocksDB growth (final pre-mainnet audit W31).** The schema comment has
  long documented "30-day TTL" as policy, and a `cleanup_old_notifications`
  function existed to enforce it — but it was per-address (needs a caller
  to enumerate every address with notifications) and had zero callers
  anywhere. Nothing ever deleted a `NOTIFICATIONS` row. An attacker
  posting unbounded messages that each mention the same locally-connected
  wallet grows the CF without bound over time (per-message mentions are
  capped at 50, bounding a single message, but there was no bound across
  time).
  - New retention reaper (`reap_expired_notifications`), same batch-capped,
    cursor-resuming design as the DM retention reaper (W11): a whole-CF
    sweep rather than reusing the per-address function, since there's no
    reliable way to enumerate "every address that currently has
    notifications" without a full scan anyway. New `[notifications]`
    config section (`retention_days`, default 30 — matching the
    already-documented policy; `reap_interval_secs`, default 900).
  - `cleanup_old_notifications` is left in place, unused — a genuinely
    different per-address shape that could still back a future
    self-service "clear my notification history" endpoint; not deleted
    since it isn't in conflict with the new whole-CF sweep.
  - 5 new unit tests covering the pure planning logic (cutoff/cursor/
    batch-limit correctness, including a direct regression test for the
    exact cursor-skip class of bug the W11 DM reaper's post-fix Code
    Audit caught).
  - **Post-fix Code Audit + Security Audit pass: Code Audit came back
    fully clean. Security Audit found the time-based reaper alone doesn't
    actually close the finding, fixed same day with a second, orthogonal
    mechanism.** A single already-rate-limited sender can generate
    ~25 notification rows/sec indefinitely (30 `ChatMessages`/min × 50
    mentions/message, using only free WS-connected "victim" keys the
    attacker controls itself) — over 11x the reaper's fixed drain
    ceiling (2,000 deletions per 900s tick ≈ 2.2/sec). A sustained flood
    still grows the CF without bound, just slower than before: the exact
    same "throughput ceiling vs. attacker-achievable ingest rate" gap
    class already found and accepted-as-deferred in W17, except here a
    materially simpler orthogonal fix was available and the original
    finding's own text had already named it as a valid alternative
    ("a per-address row cap on write") — so it was fixed rather than
    deferred. New `Storage::store_notification_capped` enforces
    `[notifications] max_stored_per_address` (default 1000) at write
    time, evicting the target address's OLDEST stored notification when
    at cap. Evict-oldest (not reject-newest, unlike the W11 DM
    per-recipient cap) is the correct choice here: a notification is a
    low-stakes, recoverable POINTER — the chat/news message it
    references is still fully readable in its channel — not
    irreplaceable content like a DM, so losing the oldest one under
    flood is an acceptable trade-off, and rejecting new notifications
    instead would just silently stop a flooded user's feed from
    updating. Threaded through as a new required `NotificationEngine`
    constructor parameter (both call sites in `node.rs` updated). 4 new
    unit tests (eviction at cap, no eviction under cap, per-address
    independence, `0` = unlimited).
    Verification pass confirmed the oldest-row lookup (reverse-seek to a
    constructed max-possible-key for the address's prefix, correct given
    the negated-timestamp key encoding) and `count_prefix_cf`'s
    boundary behavior are both off-by-one-free. One accepted, documented
    trade-off: the count-check → evict → store sequence is not atomic
    (no lock, unlike the W11 DM cap), so concurrent deliveries to the
    same address could transiently push a few rows over cap — judged
    acceptable, not fixed, because (unlike the DM cap, a hard security
    bound) this is a soft, self-correcting storage backstop over
    evictable content: the next write re-checks and evicts again, so the
    overshoot never compounds or grows unboundedly.

## [0.103.0] - 2026-08-19

### Security

- **Mismatched-CID peer-fallback content was pinned and never unpinned —
  unbounded IPFS pinset growth (final pre-mainnet audit W4).**
  `add_and_verify_cid` (`ipfs/client.rs`) calls Kubo's `add?pin=true`
  before it can check whether the returned CID actually matches what the
  caller asked for — a registered peer winning the `select_ok` race with
  valid-but-wrong media gets its junk blob pinned, verification then
  fails and the request 404s, but the blob stayed pinned forever. The
  existing doc comment claimed "background GC will reclaim them" — false;
  Kubo's GC never reclaims pinned objects, so every mismatch permanently
  grew the pinset. Fixed by calling the existing `unpin()` on a CID
  mismatch before returning the error (best-effort — an unpin failure is
  logged but never masks the mismatch error itself, which is the one the
  caller actually needs). Corrected the stale doc comment in place (it
  was also misattached to the wrong function, `max_upload_bytes` instead
  of `add_and_verify_cid` — fixed both issues together). 3 new integration
  tests against the existing `FakeKubo` test harness (extended with
  `/api/v0/add` + `/api/v0/pin/rm` routes): mismatch triggers exactly one
  unpin of the wrong CID; the success path never unpins; a Kubo-reported
  pin/rm failure surfaces as `Err`.
  - **Post-fix Code Audit + Security Audit found two real issues, fixed
    same day.** Security Audit (HIGH): `unpin()` never checked Kubo's HTTP
    response status — `reqwest`'s `send()` only errors on transport-level
    failures, so a real Kubo-side pin/rm failure (busy, disk contention, a
    pin-state race) was silently reported as `Ok(())`. That meant the
    fix's own `warn!`-on-unpin-failure path would almost never fire in
    practice — a milder, quieter version of the original bug (content
    stays pinned, but now with an actively-misleading `debug!` "Unpinned
    from IPFS" log instead of visible silence). `pin()` already had this
    exact fix from a prior audit (its own comment records it); `unpin()`
    just never got the same treatment. Fixed by mirroring `pin()`'s
    `status.is_success()` check. Code Audit: the doc-comment relocation
    described above didn't actually happen in the first cut — the new W4
    explanation was added to the *same* misattached block (still sitting
    above `max_upload_bytes`), so `add_and_verify_cid` — the
    security-sensitive function the docs are actually about — still had
    no doc comment of its own. Properly relocated this time, plus fixed
    an adjacent pre-existing `doc_lazy_continuation` clippy warning
    (a bullet list glued to its following paragraph with no blank line)
    surfaced as a side effect of tracing through the misattachment.

## [0.102.0] - 2026-08-19

### Security

- **Death of a critical subsystem task was silent — the node kept reporting
  `/health` "ok" while gossip/federation/backfill were dead (final
  pre-mainnet audit W17).** All subsystems run as `tokio::spawn`ed tasks;
  none of their `JoinHandle`s were ever polled until shutdown (`.abort()`
  only). A panic inside `NetworkService::run` — the sole writer of the
  `peer_count` metric — silently killed the entire P2P layer while REST
  stayed up and alerts read a permanently-frozen peer count that could
  never trigger. A zombie node on unattended mainnet, invisible to
  monitoring and to this campaign's own "re-verify on live fleet" gate.
  - **Fail-fast for the three genuinely critical tasks** (network, chain
    scanner, API server — the ones whose death makes the node
    non-functional, not just degraded): added as three new branches to the
    existing shutdown `tokio::select!` in `Node::run`. An unexpected exit
    (panic, or a return that isn't the normal shutdown path) now falls
    through into the exact same shutdown/cleanup sequence a normal SIGINT/
    SIGTERM already triggers — no new code path, no restructuring. Relies
    on the fleet's existing systemd/Docker restart policies to recover;
    a hard process exit is also a strictly stronger signal (connection
    refused) than a `/health` flag a monitor might not be checking.
  - **Panic visibility for the ~9 auxiliary subsystems** (presence sweep,
    Lamport persist, snapshot cache rebuild, metrics collector, alert
    engine, SC discovery, metadata reconciler, periodic cleanup, media
    limiter sweep): new `spawn_supervised`/`supervise_handle` helpers wrap
    each spawn with a lightweight watcher that logs a panic through
    structured `tracing` output — previously invisible outside raw stderr,
    since tokio's default panic hook doesn't go through the app's logging.
    Deliberately NOT fail-fast for these — losing one degrades a specific
    feature, it doesn't make the node invisible to the network the way the
    three critical tasks do. Correctly distinguishes an intentional
    `.abort()` (every task gets one during normal shutdown) from a genuine
    panic via `JoinError::is_cancelled()`, so shutdown never gets
    misreported as a crash.
  - **Deliberately not addressed in this pass, documented rather than
    silently dropped**: a *hang* — a subsystem stuck in some await forever,
    never returning and never panicking — is invisible to any
    `JoinHandle`-based mechanism; only a heartbeat/last-alive-timestamp
    catches that. The finding's own named scenario is specifically a panic,
    which this fix fully closes; a hang is a distinct, deeper concern for a
    future pass. `/health` itself is unchanged — fail-fast means the
    signal is a process exit, not a degraded-but-alive JSON flag.
  - 3 new unit tests proving the `is_cancelled()` distinction directly
    against real tokio tasks (a panic, an explicit abort, and that the
    returned `AbortHandle` genuinely still controls the task).
  - **Post-fix Security Audit found a real critical issue, fixed same
    day**: converting "one subsystem panics" into "the whole node exits"
    means any PRE-EXISTING panic reachable from unauthenticated peer input
    is now a full-node remote-crash primitive, not just a degraded
    subsystem — and one such panic already existed. `network/mod.rs`'s
    Identify-info handler byte-sliced a peer-supplied `agent_version`
    string (`agent_ver[..256]`) with no UTF-8 char-boundary check; any
    connected peer (Identify runs on every fresh connection, unauthenticated,
    ungated) could trigger a panic with an `agent_version` engineered to put
    a multi-byte codepoint across byte 256. Before this fix that killed only
    the network task (bad, but the exact "zombie" class W17 exists to
    catch); after it, the same trigger would have crash-looped the entire
    process, repeatably, on demand. Fixed by reusing the codebase's existing
    char-boundary-safe `util::truncate_str` (already used correctly
    elsewhere, e.g. `chain/scanner.rs`) instead of a raw byte-range index —
    already covered by `truncate_str`'s own exhaustive multibyte-boundary
    test suite, no new test needed. This bug predates W17 (traced to the
    v0.29.0 network-isolation commit); W17 is what materially widened its
    blast radius, so fixing it alongside is treated as in-scope, not a
    separate follow-up.
  - **Also surfaced, deliberately accepted rather than changed**: the
    Security Audit noted that `ChainScanner::new()`/`start_api_server`
    construction/bind failures at startup (e.g. a port transiently held
    during a restart race) now also trigger the fail-fast exit, where the
    old behavior was to log a warning and keep running without that one
    subsystem. Judged intentional, not a regression, on reflection: a node
    whose API never starts is not meaningfully "up" for any client regardless
    of what else is running, so restarting (with the process supervisor's
    backoff) to retry is the more honest behavior than silently persisting
    in an unusable state — consistent with this fix's whole premise that a
    silently-degraded subsystem is worse than a visible restart. Flagging
    the restart-loop tail risk explicitly: neither `docker-compose.yml`
    (Docker's own built-in exponential backoff applies) nor the reference
    systemd unit override `StartLimitBurst`/`StartLimitIntervalSec` beyond
    `RestartSec=5` — a deterministic, easily-retriggered crash (like the
    fixed `agent_version` panic would have been) could in principle hit
    systemd's default start-limit and land the unit in `failed` state,
    requiring a manual `systemctl reset-failed`. Not fixed here (an ops/
    deployment config change, not a code change); noted for a future
    deployment-hardening pass.
  - **Post-fix Spec Compliance found a second real bug, fixed same day —
    and this one would have defeated the entire fix's premise on the
    fleet's systemd-deployed node.** The first cut of the 3 fail-fast
    branches only logged an error and fell through into the SAME cleanup
    sequence that ends in `Ok(())` — meaning the process exited with
    status code **0**, indistinguishable from a normal SIGINT/SIGTERM
    shutdown. `systemd`'s `Restart=on-failure` (what §6.2's own new note
    recommends, and what the reference unit at
    `docs/deployment/systemd-services.md` already has) explicitly does
    **not** restart on a clean exit-0 — only on non-zero exit or an
    abnormal signal. So a critical-task panic on the systemd-deployed node
    would have exited cleanly and then **stayed down**, unrecovered,
    requiring a manual restart — worse in one respect than the pre-fix
    behavior (which at least left REST/other subsystems running). Docker's
    `restart: unless-stopped` was unaffected (Docker restarts regardless
    of exit code), so this only bit the systemd deployment mode. Fixed by
    tracking the failure reason in a `critical_task_failure: Option<String>`
    set by the 3 branches, checked at the very end of `run()`: `None` →
    `Ok(())` as before; `Some(reason)` → `anyhow::bail!(...)`, which
    `main.rs`'s `#[tokio::main] async fn main() -> Result<()>` turns into
    exit code 1 via `std::process::Termination`'s standard impl for
    `Result<(), E: Debug>` — no new mechanism, just correctly using the
    one already in place. All graceful cleanup (Lamport persist, anchor
    task's shutdown-grace window, task aborts) still runs identically
    before the non-zero exit; only the final return value changed.

## [0.101.0] - 2026-08-19

### Security

- **DM store-and-forward had no retention reaper and no per-recipient cap —
  disk-fill and LRU-eviction attacks (final pre-mainnet audit W11).** Any
  wallet with a free keypair could enroll in `LOCAL_DM_USERS` and get a
  persistent DM-topic subscription with no admission cost, and nothing ever
  deleted stored DM rows once `retention_days` (default 30) elapsed — both
  already documented as explicitly deferred "later phase" work.
  - **Retention reaper**: 3 independent sweeps (`DM_MESSAGES`+`MESSAGES`,
    `DM_CONVERSATIONS`, `DM_EDIT_DELETE_MSGS`), each keyed off timestamp
    bytes already present in the row being examined (never re-derived from
    another CF's decoded content — identity resolution can change over the
    retention window). Batch-capped (2,000 deletions / 20,000 rows examined
    per tick) with a persisted cursor per pass, so a large post-upgrade
    backlog drains incrementally across ticks instead of blocking. New
    `[dm] reap_interval_secs` (default 900s/15min).
  - **PoW-gated `LOCAL_DM_USERS` enrollment**: reuses the existing
    `PowManager::is_wallet_known` check (already gating gossip message
    sends) at both the REST auth and WebSocket auth call sites, before the
    DM-topic subscription is created. Same fail-open shape as every other
    PoW gate in this codebase (disabled subsystem = no gate). **User-facing
    behavior change**: `subscribe_dm` is the *only* mechanism that gets a
    wallet's DMs delivered at all, live or offline — a wallet that has
    never solved PoW (no message ever sent) now receives zero DMs until it
    does, self-serve via the existing public `/api/v1/pow/challenge` +
    `/api/v1/pow/verify` endpoints or its first accepted message. Client
    SDKs that want new wallets to receive DMs immediately should solve PoW
    eagerly on wallet creation rather than waiting for the first message.
  - **Per-recipient DM storage cap** (`[dm] max_stored_messages_per_recipient`,
    default 2000): new `DM_RECIPIENT_MSG_COUNTS` counter CF, incremented on
    every stored DM and decremented by the reaper. Deliberately **rejects**
    new DMs to an at-cap recipient rather than evicting their oldest stored
    message — `DirectMessagePayload.recipient` is an unauthenticated,
    sender-chosen field, so an evict-oldest cap would let a single
    PoW-solved attacker wallet (subject only to the existing per-SENDER
    30/min rate limit, not a per-recipient one) address a stream of
    throwaway DMs at a real victim and permanently evict their genuine DM
    history — recreating this same finding's eviction-attack shape one
    layer down, inside the fix meant to close it.
  - `ogmara.example.toml` gains a `[dm]` section (previously absent
    entirely; defaults applied silently via serde) documenting all five
    knobs.
  - 16 new unit tests: reaper cutoff/cursor/batch-limit logic (including
    `DM_CONVERSATIONS`' variable-length wallet-address key prefix — an
    earlier draft of this fix assumed a fixed 62-byte prefix, which is
    wrong for the attacker-controlled `recipient` side of the index),
    counter increment/decrement pairing, and the cap's reject-not-evict
    behavior under the exact weaponization scenario it defends against
    (many distinct throwaway senders naming one victim recipient).
  - **Post-fix Code Audit + Security Audit pass found two real bugs, both
    fixed same day:**
    - **Cursor could skip a row it never examined.** In both reaper
      planning functions, the "last row seen" pointer was updated BEFORE
      checking whether the per-tick deletion budget was already
      exhausted, so hitting the batch limit mid-batch advanced the
      persisted cursor past a row whose expiry was never evaluated —
      permanently orphaning it from every future sweep, regardless of how
      expired it later became. Fixed by only advancing the pointer for
      rows actually examined; regression test asserts the exact cursor
      value after a batch-limited sweep, not just the deletion count.
    - **TOCTOU race on the per-recipient counter.** `process_message` runs
      concurrently across many Axum handlers against one shared
      `MessageRouter`, and the counter increment was a plain
      read-then-write with no synchronization, separated from the Step 7g
      cap check by the full message-store step — concurrent
      `DirectMessage`s to the same recipient could all pass the check
      before any of them incremented, overshooting the cap, repeatably,
      per burst of concurrency. Fixed by making check-and-increment one
      atomic step under a new lock (`reserve_dm_recipient_slot`), with the
      reservation rolled back if the subsequent storage write fails.
      Verified with a real multi-threaded regression test (40 concurrent
      senders racing a cap of 5) asserting the persisted count never
      exceeds the cap.
  - **Security Audit also surfaced three residual findings, deliberately
    NOT fixed in this change — documented here rather than silently
    dropped:**
    - The reaper's fixed per-tick batch cap (2,000 deletions/~900s ≈ 2.2/s
      sustained ceiling) can be outpaced by a sustained flood from a
      handful of PoW-passed, WS-connected Sybil wallets (each allowed
      30 DirectMessage/min under the existing per-sender rate limit,
      addressed at unbounded distinct throwaway recipients so the
      per-recipient cap never engages) — net DM storage can grow
      net-positive for as long as such an attack is sustained, though it
      drains back down once the attack stops (unlike the pre-fix state,
      where nothing ever drained it). Raising the batch cap or making it
      adaptive/backlog-aware is a real follow-up, deferred pending real
      operational data on organic vs. attack ingest rates.
    - The PoW gate's real-world cost is far below the module's own "2-3
      seconds" doc-comment assumption (calibrated for browser JS, not
      native attacker code) — this is a **pre-existing property of the
      whole PoW subsystem**, not introduced by this fix, which merely
      reuses the existing `is_wallet_known` check. A difficulty
      recalibration affects every PoW gate in the codebase (including
      message-sending) and needs its own dedicated session with UX input
      from client teams, not a unilateral change inside a DM-specific fix.
    - WebSocket-delivered messages bypass the per-IP HTTP governor
      entirely (the governor only gates the `/api/v1/ws` upgrade request,
      not subsequent frames) — a **pre-existing, systemic gap** that
      undercuts every per-IP-governor-based mitigation in the codebase,
      not specific to DMs. Flagged as a standing follow-up item, not
      addressed here.

## [0.100.0] - 2026-08-18

### Security

- **Non-presence gossip had no per-peer rate limit and gossipsub peer
  scoring was never enabled — a flood of invalid envelopes on any
  channel/DM/news topic ran full Keccak+Ed25519+storage validation inline
  on the single swarm event-loop task with nothing to slow it down (final
  pre-mainnet audit W10).** `handle_presence_message` already had this
  protection (async + `Semaphore`-bounded); every other gossip topic did
  not.
  - New per-peer fixed-window rate limiter (`NetworkService::gossip_rate_limiter`,
    50 msgs/sec, 16,384-peer Sybil soft cap mirroring `PresenceRateLimiter`)
    is checked in `handle_swarm_event` **before** `handle_gossip_message`
    runs, so a flooding peer's messages never reach the router at all.
  - Enabled gossipsub peer scoring (`with_peer_score`, library-default
    `PeerScoreParams`/`PeerScoreThresholds`) in `behaviour.rs`. Read the
    vendored gossipsub 0.49.4 source to confirm scope: P1-P4 (per-topic
    mesh-quality scoring) requires `TopicScoreParams` registered per
    topic, which doesn't fit Ogmara's large/dynamic per-channel/per-wallet
    topic space, so `topics` is left empty (P1-P4 inert); P7
    (`behaviour_penalty`) only fires from gossipsub's own internal
    GRAFT-flood/broken-IWANT-promise detection, unrelated to this
    finding. The public `set_application_score` API (P5) is exactly the
    right tool — topic-independent, fully app-driven.
  - `handle_gossip_message`'s existing `RouteResult` classification now
    drives P5 directly: `Invalid` (the only branch representing genuine
    attacker-grade badness — `Rejected`/`PowRequired`/`Duplicate` cover
    honest peers and are untouched) penalizes the peer's tracked score;
    `Accepted` recovers it, at half the rate of the penalty so an
    attacker can't stay under threshold by interleaving one good message
    per bad one. A handful of invalid messages is enough to cross
    gossipsub's default `graylist_threshold`.
  - No manual disconnect/ban logic added on top — gossipsub's own
    score-driven behavior (stop gossiping to/relaying from low-scored
    peers, eventual graylisting) is the enforcement mechanism, consistent
    with this campaign's existing scope boundary between per-session
    guards (W9) and mesh-wide reputation (W10).
  - No new dependency — reuses existing `std`/`tokio` primitives, same
    shape as `PresenceRateLimiter`.
  - Post-fix Security Audit found one real gap, fixed same day: the
    tracked P5 score map was pruned by *value* (`== 0`) rather than
    staleness, so a peer that connects once with a free keypair, sends a
    single invalid envelope, and disconnects forever left a permanent
    entry — an unbounded-growth path under a slow, one-shot-PeerId Sybil
    campaign, contradicting the pruning's own stated purpose. Fixed by
    tracking a `last_touched: Instant` per entry and pruning by staleness
    (1 hour, matching gossipsub's own default `retain_score` so a
    reconnecting peer's tracked score doesn't get forgotten sooner than
    gossipsub's own native score would be).
  - Two informational notes from the audit, not code changes: (1) there
    is no per-source-IP connection limit anywhere in `network/` (a
    pre-existing gap, not introduced by this fix) — `connection_limits`'
    25-incoming-slot cap is node-wide, so one host can occupy a large
    fraction of it with distinct free PeerIds; (2) the fix's actual
    steady-state guarantee against a peer that never sends anything
    gossipsub scores as invalid is a per-peer ceiling of 50 msg/s (not
    zero) — up to ~1,250 msg/s of fully-validated traffic from one host
    at the connection-limit ceiling above. Both are useful capacity-
    planning inputs for a future per-IP limiting pass, not blockers for
    this fix, which closes the finding's actual complaint (no limit and
    no scoring at all).

## [0.99.0] - 2026-08-18

### Security

- **`get_comment_count`/`get_counter_vote_count` materialized up to 10,000
  full rows just to count them, on a hot feed-enrichment path called once
  per post per request (final pre-mainnet audit W20).** Both called
  `prefix_iter_cf(..., 10_000)` and took `.len()` — heap-copying every key
  AND value into an owned `Vec<(Vec<u8>, Vec<u8>)>` only to discard the
  bytes immediately. A post with thousands of comments, multiplied by
  every post on a page in the default feed, meant real CPU/allocation
  amplification within the existing per-IP rate limit.
  - New `Storage::count_prefix_cf` walks the identical
    `raw_iterator_cf`/`seek`/prefix-check/`next` loop as `prefix_iter_cf`
    but never calls `.to_vec()` on anything — same O(n) row traversal,
    zero allocation. Both hot functions now call it directly.
  - Deliberately NOT switched to a cached running-counter CF (the audit's
    other suggested option, `REACTION_COUNTS`/`REPOST_COUNTS`-style):
    `NEWS_COMMENTS` is keyed by `(post_id, timestamp, msg_id)` so an
    increment-only counter would be safe there, but `COUNTER_VOTES` is
    keyed by `(target_id, voter)` — a second vote from the same voter
    overwrites their own row rather than creating a new one (idempotent,
    one vote per voter), so a naive increment-only counter would have
    double-counted repeat voters. A raw recount avoids that whole class of
    bug for free and needs no new CF or migration.

## [0.98.0] - 2026-08-18

### Security

- **Requester-side backfill paging was unbounded — a malicious responder
  could hold the swarm event loop in an infinite validation loop (final
  pre-mainnet audit W9).** All four paginated backfill protocols
  (reconcile, identity-sync, news-sync, dm-sync) re-requested the next
  page unconditionally whenever a response claimed `has_more: true`, with
  no requester-side budget of any kind — `TOTAL_ENVELOPES_CAP`/
  `total_envelopes_cap` are the RESPONDER's own self-imposed limits; an
  honest peer stops itself, but nothing stopped a peer that simply crafts
  raw wire responses claiming `has_more: true` forever with zero or
  garbage envelopes, each page still costing a Keccak+Ed25519 validation
  pass inline in the shared swarm loop. Reachable automatically — cold-join
  backfill fires without any user action.
  - Each protocol's outbound-request tracking state now carries a
    requester-side paging budget: `pages_fetched` and
    `consecutive_unproductive_pages` (pages where nothing was actually
    admitted — empty, fully cross-scope-dropped, or fully router-rejected).
    A session stops paging once either threshold is hit
    (`MAX_CONSECUTIVE_UNPRODUCTIVE_PAGES = 5`,
    `MAX_PAGES_PER_SESSION = 500`, both in `network/mod.rs`, shared across
    all four protocols).
  - Chose "consecutive unproductive pages" over a low flat page-count cap
    deliberately: a legitimate large channel/wallet/feed genuinely needs
    many pages of real content, and that's fine — the vulnerability is a
    peer making NO progress, not a peer serving a lot of genuine data.
  - `network/sync.rs` (the W7 "legacy" protocol) is unaffected — its
    response handler never re-requests on `has_more` at all, so it was
    already immune to this class.
  - Scoped narrowly: "drop the peer" (the finding's suggested fix text)
    means stop paging this session, not a libp2p-level disconnect/ban —
    actual peer reputation/scoring is W10's job (gossipsub peer scoring),
    not this fix's.
  - **Security-audit follow-up, same day:** the page-count budget alone
    still let a malicious responder pack a raw wire response with far more
    envelopes than any protocol's own documented page size (up to
    libp2p's much larger response-size ceiling), and game the
    `admitted`-tracking (which already counts `RouteResult::Duplicate` the
    same as `Accepted`) by resending one already-known envelope every few
    pages to stay under the consecutive-unproductive threshold — forcing
    real Ed25519 verification on every envelope of every oversized page,
    up to the 500-page hard backstop. Fixed by refusing to verify ANY
    envelope in a page whose count exceeds that protocol's own expected
    max (`identity_sync`/`news_sync`/`dm_sync::MAX_ENVELOPES_PER_RESPONSE`
    = 200; reconcile's own configured `max_envelopes_per_response`) —
    an oversized page is itself unambiguous misbehavior (no honest
    responder ever exceeds its own documented cap), so it's treated as a
    zero-`admitted` page and fed into the SAME W9 threshold machinery
    rather than adding a parallel abort path.
  - **Considered and deliberately deferred**, same review: also bounding
    each protocol's CBOR codec at the libp2p transport layer
    (`set_response_size_maximum`, following the existing `snapshot`
    protocol's precedent in `network/behaviour.rs`) as defense-in-depth
    against raw wire-byte bloat. Not applied here — unlike snapshot chunks
    (a single well-known size), right-sizing a byte cap per protocol risks
    breaking legitimate large content (e.g. `news_sync`'s own
    `MAX_NEWS_CONTENT` allows single posts up to 64 KiB, so 200 envelopes
    can legitimately approach the transport's existing 10 MiB default) —
    and the envelope-COUNT cap above already closes the actual CPU-cost
    vulnerability (unbounded Ed25519 verification), which was the crux of
    the finding. Left as a follow-up for whenever the per-protocol byte
    budgets are worth the calibration risk.

## [0.97.0] - 2026-08-18

### Security

- **Snapshot chunk decompression had no output-size cap — a malicious or
  corrupt quorum mirror could OOM-kill a bootstrapping node with a small
  zstd bomb (final pre-mainnet audit W16).** `decode_chunk` ran
  `zstd::stream::decode_all` unconditionally, before the SHA-256 hash
  check — so a ~100000:1 compression-ratio payload would fully expand into
  memory before any corruption/tampering was ever detected. Snapshot
  bootstrap is default-on and chunks come from quorum mirrors (semi-trusted,
  not the local node's own data).
  - `decode_chunk` now takes the manifest's declared `uncompressed_bytes`
    and bounds the ZSTD decode with `zstd::stream::Decoder` +
    `Read::take(uncompressed_bytes + 1)` — at most one byte more than
    declared is ever buffered, regardless of how large the ACTUAL
    decompressed content turns out to be. If the real decompressed size
    exceeds what was declared, the chunk is rejected (same "drop the peer
    and refetch" handling as a hash mismatch).
  - **Security-audit follow-up, same day:** the `take()` bound alone left
    a second gap — the declared `uncompressed_bytes` itself was honest
    producer input up to `u32::MAX` (~4.3 GiB) with no sanity ceiling, so
    a hostile producer could declare (and honestly provide) a single
    internally-consistent chunk that large, which `decode_chunk` would
    then dutifully allocate and read in full — the aggregate Merkle check
    that would eventually flag such a dishonest producer only runs AFTER
    every chunk in every CF has already been fetched and decoded. Added
    `MAX_CHUNK_UNCOMPRESSED_BYTES` (128 MiB — 32x the default
    `chunk_size_bytes`, matching libzstd's own default window-log
    ceiling), enforced in two places: inside `decode_chunk` itself (the
    actual point of risk) and in `SnapshotManifest::validate()` (fail-fast:
    reject a hostile manifest before spending any bandwidth on its
    chunks). Also added a matching `compressed_bytes` ceiling check in
    `validate()` against the existing wire cap (`MAX_CHUNK_BYTES`, 16 MiB).
  - All 12 `decode_chunk` call sites (1 production, 11 test — including
    the Round 2 regression test below) pass `header.uncompressed_bytes`
    through.

## [0.96.0] - 2026-08-18

### Security

- **Legacy sync protocol had no inbound rate limit and no response scope
  filter (final pre-mainnet audit W7).** `network/sync.rs` is the ONLY
  mechanism that fills the gap when a node reconnects after being briefly
  offline (`reconcile.rs`'s cold-join backfill only fires when a channel
  has zero local history; GossipSub has no message-history replay) — the
  "legacy" name predates the newer sync-protocol family and doesn't mean
  vestigial. Explicitly considered retiring it instead of hardening it
  (mainnet won't carry testnet-era cruft, and testnet can be reset) but
  verified it's load-bearing with an unbounded gap otherwise (a node down
  for days relies solely on this path to catch up), so hardened it per the
  audit's original suggestion.
  - Inbound `SyncRequest`s now go through the same `(peer, channel)`
    concurrency + cumulative-envelope cap every sibling protocol already
    has — reuses `reconcile::ResponderLimits`/`ResponderGuard` directly
    rather than a duplicate type, since `ChannelMessages` (the only sync
    request type with a live requester) is `(peer, channel_id)`-shaped,
    identical to `ReconcileRequest`'s key space.
  - Outbound sync requests now track their `channel_id` by
    `OutboundRequestId`, so the response handler can reject any envelope
    that doesn't match the channel actually requested (mirrors reconcile's
    `envelope_targets_channel` smuggling defense) — previously a
    responder could return content for an entirely different channel with
    no detection.
  - `SyncResponse` gains a `server_capped: bool` field (`#[serde(default)]`
    — old-shaped CBOR still decodes, no protocol-version bump needed, no
    hard cutover required for the 2-node testnet fleet to upgrade
    one-at-a-time), matching every sibling response type.

## [0.95.0] - 2026-08-18

### Security

- **Backfill omitted edit/delete markers — "deleted for everyone" content
  was re-served forever by every fresh/cold-joining node (final pre-mainnet
  audit W6).** `ChatEdit`/`ChatDelete`/`DirectMessageEdit`/
  `DirectMessageDelete`/`NewsEdit`/`NewsDelete` were only ever written into
  the marker CFs (`DELETION_MARKERS`/`EDIT_HISTORY`, keyed by the *original*
  msg_id) — they never got their own row in the channel/DM/news backfill
  indexes (`CHANNEL_MSGS`/`DM_MESSAGES`/`NEWS_FEED`). A node backfilling via
  reconcile, dm-sync, or news-sync received the original message but never
  the edit/delete that followed it. No attacker required — this happened on
  every normal cold-join. News shares the identical gap (not originally
  named in the audit finding, but the same bug — `news_sync::is_news_type`
  already anticipated `NewsEdit`/`NewsDelete` on the receive side, the
  producer side just never wrote them).
  - Added 3 new backfill-only side-index CFs — `CHANNEL_EDIT_DELETE_MSGS`,
    `DM_EDIT_DELETE_MSGS`, `NEWS_EDIT_DELETE` — reusing the existing key
    encoders (`encode_channel_msg_key`/`encode_dm_msg_key`/
    `encode_news_key`). Kept SEPARATE from `CHANNEL_MSGS`/`DM_MESSAGES`/
    `NEWS_FEED` deliberately: those CFs are read directly by
    `GET /channel/messages`/`GET /dm/messages`/`GET /api/v1/news` with no
    msg_type filter, so mixing edit/delete envelopes in would have made
    them render as garbage entries in every client's message list. Mirrors
    the existing `CHANNEL_META_MSGS` precedent (a backfill-only ride-along
    index never read by any listing route).
  - `reconcile.rs`/`dm_sync.rs`/`news_sync.rs` each gained a bounded
    ride-along fetch that appends edit/delete envelopes to a response, but
    ONLY on the session's LAST page (`!hit_cap` / `!has_more`). All pages
    of one backfill session are requested/applied strictly in order against
    a single peer, so by the last page every original message the session
    could have delivered has already been applied — which
    `authorize_edit_delete` requires before an edit/delete can be accepted
    (it looks up the target by `target_id` and hard-rejects if missing).
  - `dm_sync::is_dm_type` (the receiver's type-smuggling defense) widened
    from `DirectMessage` (0x05) only to also accept `DirectMessageEdit`
    (0x06) / `DirectMessageDelete` (0x07) — it was silently dropping these
    even when a responder sent them.
  - New one-time migration `backfill_edit_delete_markers()` (guarded by
    `EDIT_DELETE_MARKERS_INDEXED`, run at startup) makes the fix
    retroactive: it scans existing `MESSAGES` for edit/delete envelopes
    applied before this upgrade and populates the new indexes, so nodes
    already deployed don't need their history wiped to benefit.
  - **Post-fix Code Audit + Security Audit pass caught two real bugs before
    this shipped, both fixed:** (1) the channel-side index trusted
    `EditPayload`/`DeletePayload::channel_id` — an author-controlled,
    unvalidated field — instead of deriving it from the original message
    like the DM side already correctly did; a spoofed/omitted value could
    pollute an unrelated channel or silently evade the fix entirely for
    that message. Fixed with a new `resolve_chat_channel_id` lookup,
    applied to both the live indexing path and the retroactive migration.
    (2) `channel_edit_delete_envelopes`/`dm_edit_delete_envelopes` dropped
    the NEWEST markers under cap overflow instead of the oldest (a forward
    scan on non-negated-timestamp keys is oldest-first; `news_sync.rs`'s
    equivalent was correct by accident since its keys ARE negated). Fixed
    by reverse-scanning from the upper bound in both files.
  - Out of scope, flagged as a residual gap: the legacy sync protocol
    (`network/sync.rs`, fires on every peer reconnect, not just cold-join)
    still reads `CHANNEL_MSGS` directly and doesn't carry the ride-along —
    same shape as the still-open W7 finding (no scope filter at all on that
    protocol). A node that was briefly offline can still miss an edit/delete
    that happened during the outage until W7 is addressed.

### Fixed

- Corrected `docs/specs/03-l2-node.md`'s dm-sync section (it explicitly
  documented the pre-fix "edits/deletes are NOT pulled by dm-sync"
  limitation as permanent) and added new `docs/specs/01-protocol.md`
  §8.3.9/§8.5.4 sections documenting the reconcile/news-sync ride-along
  behavior (mirroring the existing §8.3.8 channel-metadata ride-along
  precedent) — Spec Compliance follow-up caught that the first draft of
  this entry claimed all three were corrected when only dm-sync's doc had
  actually been touched.

### Security (dependency)

- Bumped `h2` 0.4.13 → 0.4.16 (`cargo update -p h2 --precise 0.4.16`, no
  `Cargo.toml` change) — closes RUSTSEC-2026-0258 (unbounded empty DATA
  frames), a runtime-path advisory (h2 is the HTTP/2 layer under `hyper`,
  used by `axum`/`reqwest`/`tonic`). Security-audit follow-up: even
  package-scoped `cargo update` re-resolves the whole graph, so this also
  reshuffled a handful of already-multi-versioned transitive edges
  (`socket2`, `windows-sys`) to other already-compatible versions already
  present elsewhere in the lockfile — verified via `cargo audit` (no
  advisory tied to either the old or new edge versions) and confirmed this
  is NOT something `--precise`/manual lockfile surgery can avoid (a plain
  `cargo build` with no update at all touches only the version bump; ANY
  `cargo update` invocation, precise or not, produces the identical
  broader reshuffle). Full test suite + clippy stayed green throughout. The
  2 known-deferred `hickory-proto` advisories (RUSTSEC-2026-0118/0119,
  blocked on the `libp2p` `^0.25.2` pin) are unchanged.

## [0.94.0] - 2026-08-18

### Security

- **Any Sybil node could scrape any wallet's entire DM history (final
  pre-mainnet audit W5).** `dm_sync::verify_request_auth` only proved the
  REQUESTING NODE controlled some Ed25519 keypair — it never proved the
  WALLET whose DMs were being requested had authorized that node. An
  attacker could generate a fresh throwaway node keypair, connect to any
  node storing DMs for wallet W, and pull W's entire DM history (E2E
  ciphertext + metadata: conversation graph, timestamps, sizes) going back
  `retention_days` (default 30 days).
  - Added a new wallet-signed authorization claim,
    `ogmara-dm-sync-auth:{network}:{node_id}:{wallet}:{timestamp}`,
    mirroring the existing `ogmara-device-claim:`/`ogmara-enc-bind:`
    domain-separated pattern. Signed by the WALLET directly (v1 —
    deliberately no delegated-device support, keeping verification a pure
    bech32-decode with zero local-state dependency, same property
    `crypto::address_to_verifying_key` already gives `DeviceDelegation`/
    `DeviceEncBinding`). `node_id` is derived from the ALREADY-VERIFIED
    `requester_pubkey` in the existing node-self-signature, so a claim
    minted for one node can never be presented by a different one.
    Freshness window 300s (`WALLET_AUTH_MAX_AGE_SECS`), signed once at
    login and reused across the whole backfill session's fanout and
    pagination.
  - `DmSyncRequest` gains an optional `wallet_claim` field
    (`#[serde(default)]` — old CBOR bytes still decode, they just get
    `auth_failed_response()` once the new check runs; no protocol-string
    bump needed). Pre-fix clients simply lose dm-sync backfill until they
    upgrade — Phase 1 live-gossip DM delivery is completely unaffected.
  - Clients attach the claim via two new optional REST headers
    (`X-Ogmara-DmSync-Auth-Timestamp`/`X-Ogmara-DmSync-Auth`) or two new
    optional WS auth-frame fields (`dm_sync_timestamp`/`dm_sync_signature`),
    self-verified by the receiving node (against the RESOLVED wallet, not
    the possibly-device signing address) before being handed to the network
    task, so a bogus claim never wastes a P2P round-trip.
  - Moved `compute_node_id` from a private `node.rs` helper to a public
    `crypto::compute_node_id(&VerifyingKey)`, since `dm_sync`'s responder
    verification only ever holds a `VerifyingKey` reconstructed from wire
    bytes, never a private key.
- **`DmResponderLimits`'s per-peer cumulative-served cap was resettable**
  (bundled fix, directly adjacent to W5): the `served` tracker was cleared
  WHOLESALE at 100k distinct peers, letting an attacker cycling fresh peer
  IDs reset everyone's `TOTAL_ENVELOPES_CAP`. Now evicts a single oldest
  entry on overflow instead. The identical bug shape in
  `identity_sync::IdentityResponderLimits` (keyed `(PeerId, wallet)`) is
  fixed the same way — `news_sync`'s copy is lower severity (public/global
  data, not per-wallet-private) and left for later.

## [0.93.0] - 2026-08-17

### Added

- **`ChannelUnmute` (0x43) — reverses a `ChannelMute` (final pre-mainnet
  audit W30).** `ChannelMute` existed and worked, but there was no way to
  reverse it: `Storage::remove_channel_mute` already did exactly what was
  needed (delete the `CHANNEL_MUTES` entry) but had zero callers anywhere
  in the codebase. A permanent mute (`duration_secs: 0`, the documented
  "permanent" sentinel) was therefore literally irrevocable short of a raw
  DB edit — temporary mutes self-expire lazily on next read, but permanent
  ones had no path back at all. Mirrors `ChannelBan`/`ChannelUnban`:
  `ChannelUnmutePayload { channel_id, target_user }` (no reason/duration),
  reuses the `can_mute` permission (no separate `can_unmute`), no
  creator-check needed (a creator can never have a mute entry — mute
  already blocks muting the creator). New dedicated
  `POST`/`DELETE /api/v1/channels/{channel_id}/mute/{address}` endpoint
  pair, mirroring `ban`/`unban`'s shape — this also closes a pre-existing
  spec-vs-code drift (`docs/specs/03-l2-node.md` already documented the
  `POST` half of this endpoint before it was ever implemented).

### Fixed

- **`ChannelMute` itself never gossiped, via any path (adjacent gap found
  while fixing W30).** `ChannelMute` was missing from
  `gossip_topic_for_envelope` entirely — since there was no dedicated mute
  endpoint before this version, muting went through the generic
  `POST /api/v1/messages`, which falls through to `_ => None` for any type
  missing from that match. A mute therefore never propagated off the host
  node via any path — worse than the pre-W25 state of kick/ban, which at
  least had a (broken) dedicated endpoint. Added `ChannelMute` to the same
  bridge match arm as `ChannelUnmute` (both route to the channel topic).
  Safe to relay: `authorize_channel_action` re-checks `can_mute` (and the
  creator-immunity check for `ChannelMute`) independently on every ingest
  node; both are idempotent under duplicate delivery (keyed put/delete on
  `(channel_id, target_user)`, same key scheme as `ChannelBan`/`ChannelUnban`).

## [0.92.0] - 2026-08-17

### Fixed

- **DirectMessageReaction (0x08) silently dropped (final pre-mainnet audit
  W27).** The apply arm was `MessageType::DirectMessageReaction => {}` — a
  DM reaction was accepted and stored in MESSAGES but never indexed or
  gossiped. A stale comment claimed this was intentional ("DM reactions are
  end-to-end encrypted, can't parse emoji/target_id for indexing"); this
  turned out to be factually wrong — `ReactionPayload.emoji`/`target_id`
  are plain fields, identical in shape to `ChatReaction`, and sdk-js's
  `dmReactionPayload` sends them unencrypted. Fixed by reusing the
  existing `toggle_chat_reaction` function and `chat_reactions`/
  `chat_reaction_counts` column families (keyed purely on the
  globally-unique `msg_id`, so no new schema is needed — the CFs are
  already shared with `ChatReaction`/`NewsReaction`), and adding
  `DirectMessageReaction` to the DM-topic gossip-bridge arm alongside
  `DirectMessageEdit`/`DirectMessageDelete`. `enrich_message_json`
  (already called by `get_dm_messages`) surfaces DM reactions for free —
  no new read-path code needed.

### Security

- **DM reaction cross-conversation forgery (found during W27's own review,
  fixed before ship).** The propagation fix above, on its own, would have
  let any wallet submit a `DirectMessageReaction` against a `msg_id`
  belonging to a DM conversation it has no part in — DM `msg_id`s are not
  participant-secret (envelope headers are plaintext even though `content`
  is E2E-encrypted, and DM-topic gossip subscription is unauthenticated),
  and the new gossip-bridge arm would relay the forged reaction to the
  real participants' nodes, making it appear as an honest reaction from an
  uninvolved wallet. Closed with a new `authorize_dm_reaction` check
  (mirrors the existing `authorize_edit_delete` pattern): looks up the
  target DM's stored original envelope, resolves its sender, decodes its
  `recipient`, and rejects the reaction unless `resolved_author` is one of
  the two conversation participants. Runs inside `process_message_inner`,
  so it applies uniformly on every ingest path (REST, WS, gossip-receive,
  sync backfill) — a forged reaction is rejected at the very first node
  that sees it, never stored, indexed, or relayed further.
  `ChatReaction`/`NewsReaction` are intentionally NOT subject to this
  check — channel/news reactions are a many-to-many social feature where
  any member reacting to any message is the intended model; a DM is
  strictly two-party, so this asymmetry is deliberate.

## [0.91.0] - 2026-08-17

### Security

- **WebSocket `message`/`dm` client frames never gossiped (final pre-mainnet
  audit W26, same class as W25).** The authenticated WS endpoint
  (`/api/v1/ws`)'s `handle_ws_client_message` ran `WsClientMessage::Message`/
  `Dm` frames through the full `process_message()` validation pipeline
  (signature, dedup, rate-limit, authorization — identical to the REST
  path) and applied accepted envelopes locally, but never published them to
  GossipSub. A chat message or DM sent over WS therefore stayed on the
  receiving node only, unlike the same content sent via
  `POST /api/v1/messages` / `POST /api/v1/dm/:address`, which already
  gossip.
  - Widened the existing `gossip_if_applicable` helper (added for W25) from
    private to `pub(crate)` and called it from both WS arms, gated on
    `RouteResult::Accepted { raw_bytes, .. }` — the exact pattern already
    used by the 11 REST call sites.
  - No new authorization surface: `Accepted` already implies the envelope's
    own signature was independently re-verified against its claimed
    author, regardless of which wallet authenticated the WS connection —
    identical to how REST endpoints have always worked. Rate limiting is
    keyed on the resolved wallet in the router's shared state, so mixing
    WS and REST doesn't grant extra throughput.
  - No SDK/client change needed — this is a node-side propagation fix
    only; WS clients already send correctly-formed frames.

## [0.90.0] - 2026-08-17

### Security

- **Dedicated moderation/follow/reaction REST endpoints never gossiped
  (final pre-mainnet audit W25, expanded scope).** `add_moderator`,
  `remove_moderator`, `kick_user`, `ban_user`, `unban_user`, `pin_message`,
  `unpin_message`, and `invite_user` accepted and locally applied a signed
  envelope but never published it to GossipSub — unlike an identically-typed
  envelope submitted via `POST /api/v1/messages`, which already bridges via
  `gossip_topic_for_envelope`. This meant a moderator grant, unban, or
  invite stayed host-node-local; which endpoint a client happened to call
  silently decided whether the action was network-wide or not.
  Additionally, four of these message types (`ChannelAddModerator`,
  `ChannelRemoveModerator`, `ChannelUnban`, `ChannelInvite`) had **no
  gossip-bridge arm at all**, unlike `ChannelKick`/`ChannelBan`/
  `ChannelPinMessage`/`ChannelUnpinMessage` in the same match block — so
  even routing them through `POST /api/v1/messages` directly would not
  have propagated them.
  - Added a shared `gossip_if_applicable` helper, called after local apply
    on all 11 affected endpoints, that re-publishes the same signed bytes
    via the existing `gossip_topic_for_envelope` lookup — identical to
    what `post_message` already does.
  - Added gossip-bridge arms for `ChannelAddModerator`/
    `ChannelRemoveModerator`/`ChannelUnban`/`ChannelInvite` → channel
    topic. Verified relay-safety: `authorize_channel_action` re-checks
    creator/moderator permission from `resolved_author` independently on
    EVERY ingest path (both REST-accept and gossip-receive funnel through
    the same `process_message_inner`), so a relayed envelope can't grant
    itself moderator/unban/invite rights it wasn't authorized for. All
    four apply arms are idempotent under duplicate delivery (keyed
    put/delete on `(channel_id, target_user)`).
  - **Scope expansion during implementation:** discovered `follow_user`,
    `unfollow_user`, and `react_to_news` — REST handlers for `Follow`/
    `Unfollow`/`NewsReaction`, previously believed fixed by W24 and W28 —
    also route through dedicated endpoints, not `POST /api/v1/messages`.
    W24/W28 only added the topic-mapping arms to
    `gossip_topic_for_envelope`; they never took effect for real client
    traffic (sdk-js's `client.follow()`/`unfollow()`/`reactToNews()` all
    call the dedicated endpoints) until this fix wired those three
    endpoints into `gossip_if_applicable` as well. W24/W28 are only fully
    effective as of this version.
  - No SDK/client change needed — the affected builders and endpoints
    already existed; this is a node-side propagation fix only.

## [0.89.0] - 2026-08-17

### Security

- **NewsEdit/NewsDelete/NewsComment/NewsRepost had no live propagation
  (final pre-mainnet audit W29).** The gossip bridge only ever published
  `NewsPost` — edits, comments, and reposts made after a node had already
  synced a post's history never arrived on any other node (only a
  one-shot `news_sync` backfill, triggered when `NEWS_FEED` was empty,
  could ever surface them, and only for a cold-joining node). All four now
  gossip on the news-global topic alongside `NewsPost`. Safe to relay:
  `NewsEdit`/`NewsDelete` re-verify authorship against the ORIGINAL
  message's author on every node independently (a forged relay can't
  edit/delete someone else's post); `NewsComment`/`NewsRepost` are simple
  msg_id-keyed index writes, idempotent under a duplicate relay. No
  SDK/client change needed — all four builders already existed.

## [0.88.0] - 2026-08-17

### Security

- **NewsReaction never propagated (final pre-mainnet audit W28).**
  `NewsReaction` (0x24) propagated by NO mechanism — no gossip bridge arm,
  and excluded from `news_sync`'s `is_news_type` backfill filter — so
  reaction counts on every other node stayed permanently 0. The local
  apply arm (`toggle_news_reaction`) already worked correctly; this was a
  pure propagation gap. Now gossips on the news-global topic alongside
  `NewsPost`, and is included in backfill sync. Safe to relay: idempotent
  (checks existence before add/remove, so a duplicate relay can't
  double-count) and keyed by the envelope's verified signer. No SDK/client
  change needed — `buildReaction`/`OgmaraClient.react()` already built
  correct envelopes.

## [0.87.0] - 2026-08-17

### Security

- **Follow/Unfollow never propagated (final pre-mainnet audit W24, spec
  CCS#1).** `ProfileUpdate` (0x30) got a gossip bridge arm in 0.82.6, but
  `Follow`/`Unfollow` (0x34/0x35) didn't — cross-node follower graphs went
  permanently stale after the one-shot `identity_sync` pull. Both now
  gossip on the profile topic, alongside `ProfileUpdate`. Safe to relay:
  the apply arm keys purely off `resolved_author` (the envelope's verified
  signer, never the payload) with LWW-by-signed-timestamp semantics, so a
  relayed/replayed Follow can only ever affect the sender's own follow
  graph. No SDK/client change needed — `buildFollow`/`buildUnfollow` and
  `OgmaraClient.follow()`/`unfollow()` already built correct envelopes.

## [0.86.0] - 2026-08-17

### Security

- **Snapshot bootstrap content not bound to the Klever-verified anchor
  (final pre-mainnet audit C2 — the last CRITICAL from that audit).** A
  fresh node bootstrapping via snapshot only ever proved (a) the received
  chunks matched what the manifest/quorum claimed (packaging integrity)
  and (b) `STATE_ANCHORS` records bundled in the snapshot corresponded to
  real historical on-chain anchors. It never proved the snapshot's actual
  `USERS`/`CHANNELS`/`DELEGATIONS`/`CHANNEL_MEMBERS` content matched what
  was anchored — those anchor records are public JSON blobs, copyable
  verbatim from a genuine snapshot into a fabricated one. A small Sybil
  quorum (`quorum_min_peers` defaults to 3, permissionless registration)
  could bundle genuine copied anchor records alongside completely
  fabricated content: fake device→wallet delegations (impersonation via
  `identity.resolve`), a forged `registered_at` to unlock the verified
  tier, or arbitrary private-channel membership grants.
  - **Fix, part 1:** after re-verifying a `STATE_ANCHORS` record against
    Klever, the node now recomputes the anchored Merkle root directly from
    the snapshot's own decoded `USERS`/`CHANNELS`/`DELEGATIONS` content
    (`recompute_content_state_root`, new) and requires it to equal the
    verified anchor's `state_root` — entirely in memory, before any DB
    write. Closes the impersonation/verified-tier vectors. No coordinated
    deploy needed.
  - **Fix, part 2:** added `CHANNEL_MEMBERS` as a 4th subtree to the
    anchored commitment (`STATE_ROOT_DOMAIN` bumped `v2` → `v3` —
    canonical cross-node value, same shape as the precedented v1→v2 bump,
    W14, 2026-06). This CF was already transferred by snapshot bootstrap
    but never covered by the Merkle commitment. Closes the private-channel
    membership vector. **Every anchoring node must upgrade together** — a
    mixed fleet computes divergent v2 vs v3 roots for new anchor heights
    (old v2-anchored history stays valid and verifiable regardless, since
    verification always uses the anchor's own recorded height).
  - **Found and fixed while implementing part 2:** `CHANNEL_MEMBERS` row
    values (`{"joined_at": ..., "role": ...}`) do NOT redundantly encode
    their key (`channel_id` + address) the way `USERS`/`DELEGATIONS`
    values do. Hashing the value alone (mirroring the other three
    subtrees) would have let an attacker reassign a genuine
    `(joined_at, role)` blob to a completely different
    `(channel_id, address)` — same leaf multiset, same root, arbitrary
    forged membership. `StateManager::add_channel_member` hashes key+value
    together (`hash_kv`, already used for per-CF snapshot integrity)
    instead of value-only `hash_leaf`.
  - Deferred out of scope (noted in the audit register): binding
    `producer_node_id` to the actual serving libp2p PeerId or to SC
    registration, and per-row `DELEGATIONS` signature re-verification in
    `backfill_delegation_map` — both become largely redundant once content
    is bound to a Klever-verified root (tampering any row now requires a
    SHA-256 second-preimage).

## [0.85.0] - 2026-08-17

### Security

- **Report/CounterVote never propagated (final pre-mainnet audit W22, spec
  07-moderation §3.1/§3.2 violated).** Neither had a `gossip_topic_for_envelope`
  bridge arm, so distributed moderation scoring was structurally impossible
  — each node only ever tallied reports/counter-votes it received directly.
  Both now gossip on the network-wide topic. Both are already
  `requires_verified_identity()`-gated at ingest on every node, so a relayed
  report/vote can't be forged by an unregistered relayer.
- **DeletionRequest never propagated (final pre-mainnet audit W23, spec
  08-compliance §3.5 violated — GDPR/right-to-erasure blocker).** Local
  purge (including key-vault) was fully implemented but had no gossip arm,
  so a deletion only ever affected the home node — every other node kept
  serving the "deleted" content indefinitely. Now gossips on the
  network-wide topic (author-scoped, not channel/DM-scoped — the apply arm
  keys purely off `resolved_author`, so this is correct regardless of where
  the deleted content lives). The apply arm only ever deletes the resolved
  author's OWN content, so a relayed request can't be used to delete
  someone else's data.
- **Note:** no client currently builds/sends a `DeletionRequest` envelope —
  this fix closes the node-side propagation gap; sdk-js 0.44.0 adds the
  first SDK-level builder (`buildDeletionRequest` + `OgmaraClient.deleteMessageRequest`/
  `deleteAllContentRequest`). No web/desktop/mobile UI wired to it yet — that's
  a separate feature-build, out of scope for this fix.

## [0.84.0] - 2026-08-17

### Security

- **DeviceRevocation never propagated (final pre-mainnet audit C3).**
  `register_device` gossips a delegation for free the moment both signatures
  land, but revoking a device only ever wrote locally — `DeviceRevocation`
  (0x32) had no arm in `gossip_topic_for_envelope`. A revoked/stolen device
  stayed valid on every OTHER node until a slow independent catch-up
  (on-chain `revokeDevice` chain-scan, or a once-per-process identity_sync
  pull that already ran). Fixed: `DeviceRevocation` now routes to the same
  network-wide topic as `DeviceDelegation`/`DeviceEncBinding`/
  `DeviceEncRevoke`. `revoked` is a permanent tombstone
  (`identity::revoke_device` is idempotent), so relaying it can never
  regress a wallet's state.
- **Note:** `DELETE /api/v1/devices/{device_address}` (the older REST
  endpoint) is still local-only by design — it authorizes via REST auth
  headers only, never builds a wallet-signed envelope, so the node has
  nothing verifiable to gossip on that path. Doc-commented clearly; callers
  should submit a signed `DeviceRevocation` envelope via
  `POST /api/v1/messages` instead (sdk-js 0.43.0's `OgmaraClient.revokeDevice`
  now does this). No l2-node client currently called the REST endpoint in
  practice — device revocation today goes exclusively through the on-chain
  `revokeDevice` SC call, whose chain-scan already reaches every node
  independently (just slower); this fix adds the fast off-chain path that
  mirrors free device *delegation*.

## [0.83.0] - 2026-08-17

### Security

- **Cross-network envelope replay (final pre-mainnet audit C1).** Signed
  envelope msg_ids and signing preimages carried no binding to the Klever
  network they were created on. Because the same wallet keys exist on both
  testnet and mainnet, a peer could capture a signed envelope from one
  network and rebroadcast it as valid on the other — live gossip has a
  ±5-minute timestamp window, but **synced/backfilled messages skip that
  check entirely**, so this was an arbitrary-age cross-network injection
  vector, not just a narrow live-gossip replay. Fixed by folding
  `network_id` ("testnet"/"mainnet") into both `compute_msg_id` and the
  `ogmara-msg:` signing domain (`crypto/mod.rs`, `crypto/signing.rs`) —
  two independent binding layers, so neither a mismatched msg_id nor a
  mismatched signature can cross networks. `PROTOCOL_VERSION` is bumped
  1 → 2 as a **hard cutover**: `Envelope::validate_structure()` now rejects
  any version other than the current one, rather than silently accepting
  the old, network-unbound preimage format. This is a wire-format break —
  requires the coordinated `sdk-js`/`sdk-rust`/web/desktop/mobile bump
  shipping alongside this release; all nodes and clients must upgrade
  together. Runtime impact: none for honest same-network traffic; a
  same-network envelope's msg_id/signature are unchanged in shape, just
  additionally domain-separated.
- **Same finding, second signing scheme (post-fix internal audit).** The
  generic envelope fix above does not cover `DeviceDelegation` (0x31),
  `DeviceEncBinding` (0x36), or `DeviceEncRevoke` (0x37) — these are
  wallet/device-signed over a fixed **claim string**
  (`ogmara-device-claim:...` / `ogmara-enc-bind:...` / `ogmara-enc-revoke:...`),
  never through `verify_ogmara_message`, and their signature never covers
  `msg_id`. Since `msg_id` is a public hash (not a MAC), an attacker could
  still recompute it for a different network, substitute it into an
  otherwise-untouched captured envelope, and the claim-string signature
  would verify unchanged — `verify_msg_id` passing gave no real protection
  for these three types. Confirmed independently exploitable via ordinary
  `POST /api/v1/messages` (auth headers only gate *who may call the
  endpoint*, not that the caller owns `envelope.author` — by design, so
  relaying works). Fixed by folding `network` into all three claim formats
  too (`router.rs::verify_device_delegation_claim`/`verify_device_enc_claim`,
  `routes.rs::register_device`) — see regression tests
  `device_enc_binding_claim_forged_for_wrong_network_is_rejected` /
  `_same_network_claim_accepted` in `router.rs`.
- **Unrelated bug fixed in the same pass:** `network/mod.rs::publish_node_announcement`
  hand-rolled its own msg_id/signing (no domain separator, no Klever
  prefix over a bare msg_id sign) that never matched
  `verify_ogmara_message`/`verify_klever_message` — `NodeAnnouncement`
  gossip envelopes were unconditionally rejected by every receiver
  regardless of this release. Now uses the shared `crypto::compute_msg_id`/
  `signing::sign_ogmara_message` helpers, fixing the rejection and getting
  network binding for free.

## [0.82.6] - 2026-08-16

### Fixed

- **Username/display-name changes never reached other nodes.** `PUT
  /api/v1/profile` (`update_profile`) stored the signed `ProfileUpdate`
  locally via `router.process_message()` but never published it to
  GossipSub — unlike `POST /api/v1/messages` and `POST /api/v1/dm/:address`,
  which both call `gossip_topic_for_envelope()` + `gossip_tx.send(...)`
  after a successful accept. `ProfileUpdate` already had a dedicated gossip
  topic (`/ogmara/{network}/v1/profile`, subscribed by every node by
  default) and correct LWW handling on the receiving end — the topic was
  simply never published to from this endpoint. Registered and unregistered
  wallets were equally affected (the chain scanner never sets
  `display_name` from on-chain data either way, so there's no
  registered-vs-unregistered distinction for usernames); it just happened
  to be reported against an unregistered wallet first. Fixed by wiring
  `update_profile` to the same gossip-publish pattern used by
  `post_message`/`send_dm`.

## [0.82.5] - 2026-08-02

### Fixed

- **`ChannelBan`/`ChannelKick` don't reliably enforce on federated member
  nodes** — a channel creator's ban/kick could apply cleanly on the host node
  while a federated member node kept letting the banned/kicked user post,
  `CHANNEL_BANS` never got written there, and the P2d key-epoch floor never
  rose. Root cause investigation (two new integration tests, see Added)
  proved the ban/kick apply logic in `router.rs` is correct and identical on
  every node when local state matches — this is **not** a router bug.
  The real cause: `process_message_inner`'s tiered-identity gate (step 4d,
  `MessageType::requires_verified_identity()`) rejects a `ChannelBan`/
  `ChannelKick` envelope on ANY node whose own local chain-scanner hasn't yet
  recorded the author's on-chain `UserRegistered` event — a per-node,
  independently-scanned cache that can lag or gap (tracked separately as the
  L2 node history-backfill completeness gap). The creator/moderator
  authorization check (`is_channel_creator`/`require_mod_permission`, based
  on federated `CHANNELS`/`CHANNEL_MODERATORS` state) passes fine on both
  nodes — it's the earlier, independent registration check that silently
  diverges. This is not ban/kick-specific: every channel-management action
  gated the same way (mute, pin, add/remove moderator, invite, update,
  delete) has the identical latent exposure to per-node chain-scan lag.
  The on-chain registration requirement itself is spec-mandated (protocol
  spec §6.4 / 07-moderation.md §2.4) and intentionally NOT weakened here —
  removing it would let an unregistered wallet moderate without ever paying
  the on-chain registration fee. The actual state-divergence gap needs the
  node history-backfill work to close; this release ships the diagnosability
  and completeness pieces that are safe to land immediately:
  - `network::handle_gossip_message` now logs this specific rejection at
    `warn!` instead of `debug!`, so "local chain-scan state is lagging the
    network" is visible in normal operation instead of requiring
    `RUST_LOG=debug` to notice (which is how this bug went unseen).
  - `update_indexes`'s P-3b channel-metadata reconcile index now also
    indexes `ChannelKick`/`ChannelBan`/`ChannelUnban`, so a node that
    chain-discovers a channel later (or reconciles after a scan gap) also
    learns about removals that already happened, instead of only ever
    seeing create/update/join/leave/delete history.

### Added

- Two `router.rs` integration tests (`cross_node_ban_kick_tests`) simulating
  two independent node instances receiving the identical signed
  `ChannelBan` envelope: a full-parity baseline proving the apply logic
  itself is correct, and a registration-divergence reproduction proving the
  exact live failure mode (`Rejected("on-chain registration required...")`)
  when a receiving node's local `USERS` cache lacks the author's
  registration record.

### Security

- The `on-chain registration required` rejection reason is now a shared
  `router::REGISTRATION_REQUIRED_REASON` constant instead of a
  string literal duplicated between `router.rs` and `network/mod.rs`,
  so the gossip-handler's log-level match can't silently drift out of sync
  with the router's actual rejection text.

## [0.82.4] - 2026-08-01

### Fixed

- **DM media always rejected: `400 payload deserialization failed: missing
  field encrypted_meta`.** `DirectMessagePayload::attachments` was still typed
  `Vec<EncryptedAttachment>` — a pre-P5 shape (`cid` + `encrypted_meta` +
  `nonce`) that P5 (spec 04-ipfs §9) never actually used for DMs. Every
  client sends the stripped `Attachment` shape (`cid`, `mime_type`,
  `size_bytes`, `filename`, `thumbnail_cid`) instead — the per-file key/real
  mime/real filename ride inside the sealed message `content` — same as
  `ChatMessagePayload::attachments`, which was correctly migrated to this
  shape already (that's why channel media worked and DM media never did).
  Changed `DirectMessagePayload::attachments` to `Vec<Attachment>`, matching
  `ChatMessagePayload` and the actual P5 design. No migration needed — DM
  media has never once successfully landed, so there's no old-format data on
  disk anywhere. Removed the now-fully-unused `EncryptedAttachment` struct.
  Also added a `MAX_ATTACHMENTS` cap to `validate_direct_message`, which
  (unlike every sibling validator) had none.

### Added

- Regression tests: a DM with a stripped `Attachment` (opaque
  `application/octet-stream`, `filename: None`) round-trips through
  `rmp_serde` and passes validation; a DM with more than `MAX_ATTACHMENTS`
  is rejected.

## [0.82.3] - 2026-07-28

### Fixed

- **Joining an encrypted PUBLIC channel left the new member stuck "waiting
  for the channel key" forever.** `broadcast_channel_membership_change`
  (the `channel_members_changed` WS event that triggers an existing
  member's client to wrap the channel's epoch key for a joiner) only fired
  for channels it knew were PRIVATE (`channel_type == 2`). P4 (encrypted
  public channels) added `encryption_enabled: true` PUBLIC/READ-PUBLIC
  channels that need the exact same join-time key cover, but the gate
  predates P4 and was never widened — so joins to an encrypted public
  channel never emitted the event, no member's client ever ran
  `coverChannelMembers`, and the joiner's device was never wrapped a key.
  Same-node private channels were unaffected (the gate matched them
  correctly); only encrypted public/read-public channels were stuck.
  Renamed `channel_is_known_private` → `channel_needs_key_cover` and
  broadened it to `channel_type == 2 OR encryption_enabled == true`,
  fail-closed on missing/unparseable channel metadata as before (no
  spurious push for not-yet-synced channels). Kick/ban/leave and the P2d
  `key_epoch_floor` push share the same call path, so they now also cover
  encrypted public channels. Client-side (`coverChannelMembers`) required
  no change — it already runs for any joined channel regardless of
  public/private.

### Known follow-up

- For a large encrypted public channel, every join now fans out
  `channel_members_changed` to every member, each of whom runs
  `coverChannelMembers` — the node de-dupes wraps (FWW), so it's correct
  but wasteful at scale (redundant client work + WS/publish volume). Fine
  for testnet; before mainnet-scale public channels, bound the cover
  audience (e.g. creator + N recent-active members, or a rotating
  coverer) instead of all members.

## [0.82.2] - 2026-07-27

### Fixed

- **Every fresh conversation open landed on the OLDEST messages ever
  exchanged, not the newest.** `GET /api/v1/channels/:id/messages` and
  `GET /api/v1/dm/:address/messages`, when called with no cursor (i.e. every
  time a client opens a channel or DM), seeked from the *start* of the
  message-key range and returned the chronologically oldest page — because
  message keys sort in plain ascending timestamp order and the no-cursor
  path used a forward-only iterator. Any conversation whose history
  exceeded one page (50 for DMs, 50–200 for channels) was permanently stuck
  showing ancient history on every open. Fixed by seeking from the end of
  the conversation's key range and reading backward
  (`storage::reverse_iter_cf`, previously written but never wired to any
  caller) when no cursor is given, then re-ascending the result before
  responding — the wire format/order is unchanged, only the *selected
  window* is now correct.
- **`before` pagination cursor was dead code.** `MessageParams.before` was
  parsed but never read by either handler, so "load older" (scroll-up)
  pagination silently re-fetched the same page instead of retrieving older
  history. Implemented via a new `storage::reverse_iter_cf_before` (mirrors
  the existing `prefix_iter_cf_after`'s skip-boundary logic, in reverse).
  This makes the channel client views' existing "load older" UI (which
  already called the endpoint with `before` — it just did nothing) start
  working with no client changes required.
- New `storage::schema::message_key_upper_bound()` — the shared helper both
  fixes above use to seek to the end of a channel/DM message key range.
- Added regression tests (`storage::rocks::message_pagination_tests`,
  `storage::schema::tests::message_key_upper_bound_sorts_after_any_real_key`)
  covering the no-cursor newest-page selection, the `before`-cursor older
  page, and prefix isolation between channels.

## [0.82.1] - 2026-07-27

### Fixed

- **Chain scanner re-triggered a GossipSub resubscribe + backfill-reconciliation-fanout + log
  line for already-known channels on every re-parse of their `ChannelCreated` event**, observed
  in production (freeweb) as a continuously-repeating cycle roughly every 80-90s, unconditionally
  regardless of whether the channel was new. Root cause of the repeats themselves wasn't fully
  pinned down (the chain cursor is not stuck — freeweb's sync lag was only ~20 blocks at the time
  — so a `ChannelCreated`-classified event keeps re-parsing for these channel_ids by some other
  mechanism not yet isolated), but the downstream waste is fully eliminated regardless: the
  `channel_tx` resubscribe notification and the `"Channel created (on-chain)"` log now only fire
  for a genuinely new channel (`is_new`), matching the scope of the `TOTAL_CHANNELS` counter
  increment and creator-membership write right above it. Already-known channels are subscribed
  once via the startup loop (`node.rs`) and don't need re-triggering on every re-parse. Full
  suite green (448/448, no new tests — this handler is part of an async, network-dependent SC
  event-processing function with no existing test scaffolding, consistent with its sibling
  event-handling arms).

## [0.82.0] - 2026-07-27

### Added

- **`channel_deleted` WS event.** Deleting a channel (via the signed, gossiped `ChannelDelete`
  path — `deleteChannel()` in the SDK, not the legacy REST-only endpoint) correctly tombstones
  the channel and propagates to every node that knows about it, but until now no connected
  client ever found out live: unlike kick/ban (`channel_members_changed`), there was no
  equivalent event for deletion, and "joined channels" is a client-local list that never
  resynced from the server on its own. Result: a deleted channel just sat in every member's
  (including federated members') sidebar/channel list forever, silently 404ing if opened.
  `tombstone_channel` now captures the member list into the `DELETED_CHANNELS` tombstone value
  just before wiping `CHANNEL_MEMBERS` (nothing downstream can derive the audience once that CF
  is empty), and the notification engine reads it back to broadcast `{type:"channel_deleted",
  channel_id}` to every former member, on both the API-post and gossip-receive paths — reaching
  members on the host and every federated node identically. New `deleted_channel_members`
  storage accessor; not exposed via any HTTP endpoint (internal to the notification path only).
  3 new unit tests (member capture + wipe, idempotent re-delete preserves the original list,
  non-deleted channel has none) — the last one caught a real bug in this same change (a
  re-delivered `ChannelDelete` was overwriting the captured list with an empty one) before it
  shipped. Full suite green (448/448).

## [0.81.1] - 2026-07-27

### Fixed

- **A federated channel's creator is never a recognized `CHANNEL_MEMBERS` entry on the
  federating node, so every `ChannelKeyEnvelope` they author is silently rejected.** With
  0.81.0's subscribe-on-create fix deployed and verified working (member_count converges
  correctly cross-node), key delivery still failed 100% of the time on a live 2-node retest.
  Root cause: `ChannelKeyEnvelope` authorization (`router.rs`) requires the envelope's AUTHOR
  to pass `is_channel_member` — but the creator is only ever added to `CHANNEL_MEMBERS` by the
  `ChannelCreate` handler, which is L2-only and never gossips (private channels aren't
  chain-discovered). `federate_channel` only recorded the *caller* (joiner) as a member, never
  the creator, so on a federated node the creator was recognized only via `CHANNELS.creator`
  (`is_channel_creator`) — a different check that `ChannelKeyEnvelope`'s authorization doesn't
  consult. Since the creator/mod always authors the cover envelope that wraps the epoch key to
  a new joiner, that envelope was rejected with "only a channel member may publish a channel
  key" on every node that federated the channel, every time — confirmed identically reproduced
  on 3 separate test channels, with the host holding the full set of key envelopes and every
  federated node holding zero. (`ChatMessage`, by contrast, auto-adds its author as a member on
  receipt, which is why chat content crossed fine while only the key envelope silently vanished
  — a false lead toward a "gossip mesh" theory before this was traced to authorization.)

  Two-part fix: (1) the host's unauthenticated (non-member) `GET /api/v1/channels/:id`
  response — the only response `federate_channel` ever receives, since it calls the host
  without auth — now includes `creator` alongside the existing display fields (a single
  wallet address, much narrower than the member list, which is never exposed to non-members).
  (2) `federate_channel` now also adds that creator to the local `CHANNEL_MEMBERS`, mirroring
  the same invariant `ChannelCreate` establishes on the host. Full suite green (445/445),
  `cargo audit` unchanged (2 pre-existing deferred hickory-proto advisories).

  Still needs a live 2-node fleet retest to confirm this finally closes cross-node key
  delivery end-to-end.

## [0.81.0] - 2026-07-27

### Fixed

- **Host never subscribes to its own private channel's gossip topic on creation.**
  `subscribe_channel` was only called at startup (looping the `CHANNELS` CF) and by a joining
  member's `federate_channel` — never by the channel's own creator. A host that created a
  channel stayed deaf to that channel's GossipSub topic until its next restart, so a federated
  member's gossiped `ChannelJoin` never reached it: the host's `CHANNEL_MEMBERS` never grew past
  the creator, `coverChannelMembers` had no target to wrap the epoch key to, and the joiner sat
  at "waiting for the channel key" forever — same-node worked because no gossip round trip was
  needed. This is what the earlier 0.80.1 fix's "gossip stall" theory had misattributed; a fleet
  restart "fixing" it was actually just startup re-subscribing to the now-existing channel.
  Live-confirmed on the darkw0rld/freeweb testnet fleet: joiner-side `member_count: 2` vs
  host-side `member_count: 1`, and the host's `mesh-stats` had no entry for the channel's topic
  at all. Fixed by firing `channel_subscribe_tx` (the same idempotent plumbing `federate_channel`
  already uses) from `POST /api/v1/channels` (`create_channel`) and, belt-and-suspenders, from
  `POST /api/v1/messages` (`post_message`) for both `ChannelCreate` and a local `ChannelJoin` —
  the latter also covers channels created before this fix was deployed, where the host still
  never subscribed. New `channel_id_for_resubscribe` unit tests cover the extraction logic; the
  cross-node delivery path itself needs a live 2-node fleet retest to confirm.

## [0.80.1] - 2026-07-26

### Fixed

- **Cross-node private-channel federation drops `encryption_enabled`/`history_visibility`.**
  `POST /api/v1/channels/:id/federate` fetches the channel record from the host and stores a
  local copy, but the copied JSON omitted `encryption_enabled` and `history_visibility` even
  though the host's non-member `GET /api/v1/channels/:id` response already includes both
  (routes.rs `get_channel` limited/restricted branch). Result: a federated member's home node
  never learns the channel is encryption-required, so `check_channel_encryption_required`
  (the plaintext-to-encrypted no-downgrade guard) silently didn't enforce on that node.
  `federate_channel` now copies both fields into the stored record. Found during a 2026-07-26
  cross-node private-channel key-delivery diagnosis (see docs/planning/cross-node-private-channel-keys.md);
  the primary "waiting for the channel key" symptom traced to client-side retry timeout, not
  this node bug, but this is a real secondary gap worth closing regardless.

### Security

- **Dependency scan (`cargo audit`).** Bumped two transitive deps to patched versions via
  `Cargo.lock` (both build-tooling-transparent, no direct Cargo.toml change needed):
  `crossbeam-epoch` 0.9.18 → 0.9.20 (RUSTSEC-2026-0204, invalid pointer dereference in a
  `Debug`/`Pointer` impl) and `quinn-proto` 0.11.14 → 0.11.15 (RUSTSEC-2026-0185, severity
  7.5, remote memory exhaustion via unbounded out-of-order QUIC stream reassembly — runtime
  path, reachable over libp2p's QUIC transport). Full release build + all 441 tests re-run
  green after the bump. The remaining 2 advisories (`hickory-proto` 0.25.2, RUSTSEC-2026-0118
  no fix available / RUSTSEC-2026-0119 fix needs hickory 0.26.1, blocked on the `libp2p ^0.25.2`
  pin) are the pre-existing deferred pair tracked separately — unchanged by this bump.

## [0.80.0] - 2026-06-15

### Added

- **Encrypted media upload (P5 / D6 — spec 04 §9.4).** `POST /api/v1/media/upload`
  now accepts an optional `encrypted` multipart field (`"1"`/`"true"`). When set, the
  node treats the payload as an opaque E2E-encrypted blob: it **bypasses the MIME
  allowlist** (which rejects `application/octet-stream`), forces the stored content
  type to `application/octet-stream`, drops the (potentially identifying) filename, and
  pins it normally — the `max_upload_bytes` cap still applies. `IpfsClient::upload_encrypted`
  wraps the shared `upload_inner`. This is the **only** node change for P5: the per-file
  key rides inside the message's already-encrypted content blob (§8.1/§8.2), so the wire
  `Attachment` struct is unchanged and `GET /api/v1/media/:cid` already serves ciphertext
  content-agnostically. The node holds no `file_key` and cannot decrypt media.
- Unit test asserting `application/octet-stream` stays out of the normal allowlist, so a
  future allowlist edit can't silently admit opaque blobs on the non-encrypted path.

### Notes

- No-downgrade gate is satisfied automatically: an encrypted-media message carries
  `enc_content`, so `check_channel_encryption_required` passes. Encrypted media now
  unblocks attachments in DMs and private channels (previously rejected client-side).

## [0.79.0] - 2026-06-14

### Added

- **Encrypted public/ReadPublic channels (P4 / protocol §8.1) — node carrier.** The
  encrypted-channel content carrier (`enc_content`/`enc_nonce`/`key_epoch`, P2) already
  worked for any channel type; P4 adds the per-channel policy so clients know to encrypt.
  - `ChannelCreatePayload` gains `encryption_enabled: Option<bool>` and
    `history_visibility: Option<u8>` (0=ForwardOnly, 1=FullHistory). Stored in the channel
    record (new-record + chain-scanned-skeleton merge, the latter `or_insert` so the flag is
    **immutable** — a channel can't be retroactively un-encrypted). Exposed automatically via
    `GET /channels/:id` (whole record) and added to the restricted (non-member) view.
  - Type-based defaults when a (legacy) client omits the fields: Private → encrypted +
    ForwardOnly; Public/ReadPublic → NOT-encrypted + FullHistory (so legacy plaintext public
    channels stay v1 / dual-read). Updated clients send `encryption_enabled=true` for new
    public channels (encryption is forced on, no user toggle).
  - **No-downgrade enforcement:** an `encryption_enabled` channel rejects a plaintext-text
    `ChatMessage` (`check_channel_encryption_required` at ingest step 7f) — encrypted and
    attachment-only messages pass; legacy channels (no flag) are unaffected.
  - Permissionless key establishment needs no node change: the `ChannelKeyEnvelope` (0x61)
    channel-scope authz is already membership-gated (no mod-only check), so any member of a
    public channel may seed/cover the epoch key. Removal-rotation (`key_epoch_floor`) stays
    private-only — public channels have no forward-secrecy by design (anti-bulk-readout only).

### Security

- **Private channels are forced-encrypted at the node** (audit P4-W1): `channel_encryption_defaults`
  now sets `encryption_enabled = true` for any `Private` channel regardless of the client-sent
  flag, so a malicious/buggy `ChannelCreate { encryption_enabled: false }` cannot create a
  plaintext private channel. `history_visibility` is clamped to {0,1} (out-of-range → type default).
- `check_channel_encryption_required` gains a fast-path early-out (encrypted or empty-content
  messages skip the channel-record read), so only a plaintext-text message pays the lookup.

### Known residuals (accepted, documented)

- **Chain-scan ordering window:** a public channel created on-chain has no `encryption_enabled`
  on its scanner skeleton until the creator's L2 `ChannelCreate` merges (seconds); during that
  window the no-downgrade gate reads `false`. Pre-mainnet, small window; the creator's client
  sends the L2 envelope immediately after the on-chain tx.
- **Public-channel epoch fragmentation:** establishment is permissionless, so a malicious member
  could wrap a higher epoch to only some devices. Largely self-limiting — key fetch is per-device
  (returns each member's own latest wrapped epoch) and honest clients never advance the epoch for a
  public channel (floor 0 → reuse the existing key). Confidentiality is out of scope for public
  channels by design; impact is bounded to that member's own messages.

## [0.78.0] - 2026-06-14

### Added

- **E2E key-recovery vault (P3 / protocol §2.5) — node carrier.** New `KeyVaultSync`
  message (`0x38`) + `key_vault` column family let a user persist their wallet-encrypted
  bundle of symmetric content keys (DM `conv_key`s and channel epoch `channel_key`s) to
  their home node, so a fresh install / new device can restore full message history.
  - The vault blob is **opaque to the node**: sealed client-side with XChaCha20-Poly1305
    under a backup key derived deterministically from the wallet's
    `signMessage("ogmara-keyvault-v1")` — the node never holds the key and cannot decrypt.
  - `KeyVaultSyncPayload { encrypted_vault, nonce: [u8;24], format_version }`; stored
    per-wallet, last-write-wins (only the verified envelope signer writes their own record).
  - `GET /api/v1/key-vault` (authenticated, host-bound) returns the caller's stored vault
    (`{encrypted_vault, nonce, format_version}`) or `404` when none exists. Publish flows
    through the standard signed message-ingestion path (`POST /api/v1/messages`).
  - `validate_key_vault_sync`: non-empty, ≤ 2 MB (`MAX_KEY_VAULT_SIZE`), ciphertext ≥ 16 B
    (Poly1305 tag floor), `format_version >= 1`.
  - `key_vault` is **excluded from snapshot `DOMAIN_CFS`** and **never gossiped**
    (user-private secret material — same boundary as `settings_sync`).

## [0.77.0] - 2026-06-14

### Added

- **P2d private-channel key rotation — `key_epoch_floor`.** When a member is removed
  from a private channel (`ChannelLeave`/`ChannelKick`/`ChannelBan`), the node now raises
  an authoritative `key_epoch_floor` on the channel to `max(floor, current_max_epoch + 1)`
  — above every epoch the removed member held. The node has no key custody (E2E), so
  rotation itself is client-driven; the floor tells clients to re-key (wrapping a fresh
  key to remaining members only) and to refuse sending under a below-floor (compromised)
  epoch. The floor is exposed in `GET /channels/:id` (member view) and in the
  `channel_members_changed` WS event. Bumped on every ingest path (API/gossip/reconcile),
  monotonic, so it converges across nodes. Public/ReadPublic channels are unaffected.
- `Storage::max_channel_key_epoch(scope)` — highest stored channel-key epoch for a scope.

### Security

- **Brick-resistance for the rotation mechanism (found in P2d audit, both fixed before
  ship):** (1) a `ChannelKeyEnvelope` may now be published at most `CHANNEL_KEY_EPOCH_MAX_JUMP`
  (256) epochs ahead of the scope's current max — previously a member could publish at a
  near-`u64::MAX` epoch, saturating the floor (and exceeding JS safe-integer range) so the
  channel became permanently unsendable. (2) When a key scope hits its 4096-envelope cap,
  the store now **evicts the lowest-epoch** envelope to admit a higher one instead of
  rejecting — so a flood of fabricated-device envelopes can no longer starve a legitimate
  rotation (which always carries the highest epoch). Both close a single-member permanent
  denial-of-service on a private channel.
- Accepted residuals (documented, bounded, do NOT breach the hard boundary — the node
  refuses to distribute a new-epoch key to a removed member on any path): intra-node floor
  read-modify-write race on concurrent removals (self-corrects on next removal/key arrival);
  a federated node whose `channel_keys` lag may briefly publish a lower floor (sender uses a
  slightly-old epoch until propagation); the floor is advisory to senders (node does not
  reject below-floor message ingest, to avoid cross-node-lag message loss).
- `cargo audit`: unchanged — the 2 deferred transitive `hickory-proto 0.25.2` advisories
  (via libp2p 0.56.0) remain; no dependency was added/changed. JS clients (`npm audit`): 0.

## [0.76.0] - 2026-06-14

### Added

- **`ChannelDelete` (0x1C) — signed, gossiped channel deletion.** Channels are
  on-chain (each node's chain scanner discovers them from the `ChannelCreated` SC
  event), but deletion was previously a LOCAL-only REST endpoint: it wrote a
  `DELETED_CHANNELS` tombstone on one node, so a channel deleted on node A
  **resurrected on node B** when B's scanner re-processed the event (B had no
  tombstone). The new creator-signed `ChannelDelete` message is gossiped to the
  channel topic AND indexed for metadata-reconcile, so the tombstone propagates to
  every node that discovered the channel. Creator-only authorization is enforced on
  every ingest path (API submit, gossip, reconcile) before the tombstone is applied.
  A shared `Storage::tombstone_channel` helper backs both the new message handler
  and the (retained, local-only) `DELETE /api/v1/channels/:id` endpoint.

### Fixed

- **Tombstone-bypass resurrection (security, found in audit).** A verified wallet
  could re-gossip a `ChannelCreate` for a deleted `channel_id` (fully
  attacker-controlled) and resurrect the channel network-wide with themselves as
  creator — the L2 `ChannelCreate` apply path didn't consult the deletion tombstone
  (only the chain scanner did). The apply path now refuses to (re)create a
  tombstoned channel.
- **`TOTAL_CHANNELS` over-decrement.** `tombstone_channel` decremented the channel
  counter on every call; re-deleting an already-tombstoned channel (e.g. legacy REST
  delete + signed delete) double-counted. It now decrements only on the first
  deletion.
- **Reconcile per-channel binding** now covers `ChannelDelete`, so a relay answering
  a metadata reconcile for one channel can't ride along a delete for another.

### Security

- `cargo audit`: 2 NEW advisories appeared against `hickory-proto 0.25.2` — a
  TRANSITIVE dep pulled in by `libp2p 0.56.0` (libp2p-dns + libp2p-mdns), NOT
  introduced by this change and unrelated to it: RUSTSEC-2026-0118 (NSEC3
  cross-zone unbounded loop — **no upstream fix available**) and RUSTSEC-2026-0119
  (O(n²) name-compression CPU exhaustion — fixed in hickory-proto ≥0.26.1).
  **DEFERRED:** the fix is blocked by libp2p 0.56.0 pinning `hickory-proto ^0.25.2`
  (verified: `cargo update --precise 0.26.1` is rejected by libp2p-mdns 0.48.0), so
  it requires a future libp2p release that adopts hickory 0.26 — flagged for a
  dedicated dependency-remediation pass once that ships. These affect the libp2p DNS
  resolver / mDNS peer-discovery path (a malicious DNS response could drive the DoS).
  Pre-existing advisories carried forward (`paste` unmaintained, `rand` 0.8.5
  unsound-only-as-logger, `core2` yanked) are unchanged. JS clients (`npm audit`): 0.

## [0.75.0] - 2026-06-14

### Added

- **Live private-channel membership push (`channel_members_changed`).** On
  `ChannelJoin`/`ChannelLeave`/`ChannelKick`/`ChannelBan` for a KNOWN-private channel,
  the node now emits a member-targeted WebSocket event
  `{type:"channel_members_changed", channel_id, action, member}` to the channel's
  members (`WsAudience::Wallets`), plus the removed member on kick/ban/leave. This is the
  reliable E2E key-delivery path: an existing member's client wraps the channel epoch key
  to a new joiner on receipt, so key delivery no longer depends on a member actively
  viewing the channel. Fires on BOTH the API-post and gossip-receive paths, so it reaches
  members on every federated node. Gated on `channel_is_known_private` (channel_type==2,
  fail-closed when metadata is absent) so public channels never get a spurious push.

### Changed

- **`ChannelKick` + `ChannelBan` now gossip to the channel topic** (previously only
  `ChannelJoin`/`ChannelLeave` did). Removals therefore propagate to every member's home
  node in a federated private channel — not just the host. `authorize_channel_action`
  re-gates kick/ban to mods on every ingest path (including relayed gossip), so a
  propagated removal cannot be forged.

### Security

- `cargo audit`: 2 pre-existing transitive advisories remain, NOT introduced by this
  change (no dependency was added/changed): `paste` (RUSTSEC-2024-0436, unmaintained,
  build-time proc-macro, no patch published), `rand` 0.8.5 (RUSTSEC-2026-0097, unsound
  only when used as a custom logger via `rand::rng()` — we log via `tracing`, so not
  applicable), and yanked `core2` 0.4.0. The `rand` major bump is deferred to a dedicated
  dependency change to avoid a cross-cutting migration mid-feature. JS clients
  (`npm audit`): 0 vulnerabilities.

## [0.74.3] - 2026-06-14

### Fixed

- **Federate now REFRESHES a federated channel's metadata** (not just create-if-absent),
  so a federated private channel picks up a logo/display-name set after the first
  federation. A channel this node HOSTS (record without `federated_from`) is still never
  touched. Pairs with the client re-federating on an invite-link join.

## [0.74.2] - 2026-06-14

### Fixed

- **Federated private channels now carry the channel logo/banner.** A non-member
  `get_channel` (used by `/federate` to fetch the channel record) only returned
  display_name/slug/description, so a federated channel showed no icon. `logo_cid`
  and `banner_cid` (public branding, not sensitive) are now included in the limited
  response and stored in the federated `CHANNELS` record. New federations pick up the
  logo; an already-federated channel needs to be re-federated to refresh it.

## [0.74.1] - 2026-06-14

### Security

- **Harden the `/channels/{id}/federate` SSRF surface** (audit follow-up to 0.74.0,
  which shipped with a bypassable string guard). `host_url` is now validated with
  `classify_api_endpoint` (rejects bad schemes / .onion / IP-literal private ranges),
  then the host is RESOLVED and every resolved IP must pass `ip_is_routable`
  (loopback/private/link-local/ULA/CGNAT/multicast/IPv4-mapped/NAT64/doc/unspecified,
  v4+v6), and the channel fetch uses a dedicated **no-redirect** client — closing the
  `[::1]` / `0.0.0.0` / `172.16/12` / decimal-IP / DNS→private / 3xx-redirect-to-
  internal bypasses. Residual: DNS-rebinding TOCTOU (documented; F3 connect-to-pinned-IP).
- **Per-wallet federation cap** (`MAX_FEDERATED_PER_WALLET = 256`) via a new
  node-local `LOCAL_CHANNEL_FED` CF — bounds how many gossip-topic subscriptions one
  wallet can drive (the endpoint previously had no cap; channel subscriptions have no
  eviction yet — full unsubscribe/eviction tracked for F3). Storage errors on the
  membership / federation-marker writes now surface instead of being swallowed.

## [0.74.0] - 2026-06-14

Private-channel **federation** — F1 node foundation (mirrors the DM federation
stack). Lets a member's HOME node replicate a private channel hosted elsewhere so
they get its encrypted messages + keys live without switching nodes.

### Added

- **`POST /api/v1/channels/{id}/federate`** (authenticated). The member's home node
  fetches the channel record from the host (`host_url` from the invite link), stores
  a local `CHANNELS` record + the caller's `CHANNEL_MEMBERS` entry, and subscribes to
  the channel's gossip topic — reusing the chain-scanner subscribe path. The channel's
  encrypted messages + `ChannelKeyEnvelope`s already gossip to `channel_topic(id)`, so
  once subscribed they flow here live (stored in `CHANNEL_MSGS` / `CHANNEL_KEYS`, served
  to the local member, and pushed via the member-targeted WS, 0.73.0). The node learns
  only ciphertext + membership/timing, never content. Idempotent.
- **`channel_subscribe_tx`** threaded through `AppState` (a clone of the chain
  scanner's channel-subscribe channel) so the endpoint can subscribe at runtime.
  Startup re-subscription is already covered by the existing all-`CHANNELS` subscribe.

### Security / residuals (tracked for F3)

- SSRF guard on `host_url` is https-only + blocks obvious internal IPs; full
  DNS-resolution / allowlist hardening is deferred. A caller can only add THEMSELVES
  as a member (from the authenticated wallet), and federation yields ciphertext only.
- No per-wallet federation cap yet (global rate limit applies); add in F3.

## [0.73.0] - 2026-06-14

### Fixed

- **Private-channel messages now deliver live to members.** A private channel's
  content must never hit the all-clients WS broadcast (privacy), so
  `broadcast_channel_message` simply *returned* for private channels — meaning
  members only saw new messages after a manual refetch (leave + re-enter the
  channel). Now a private channel is delivered to its **members only** via a
  targeted `Wallets` audience (the same model as DMs): privacy-safe (members are
  authorized, content is encrypted, a member who left is no longer in
  `CHANNEL_MEMBERS` so won't receive), and members get real-time updates. Covers
  messages plus reactions/edits/deletes on private channels. New
  `channel_member_addresses` helper. No client change required (the client already
  appends `message` events for the open channel).

## [0.72.0] - 2026-06-14

P2a — **node foundation for end-to-end-encrypted PRIVATE channels** (OECK). Not yet
usable end-to-end (no client publishes channel keys yet); this lands the node-side
storage, authorization, and message carrier so P2b (SDK + web) can build on it.
Plaintext public/read-public channels are unaffected.

### Added

- **`compute_channel_scope(channel_id)`** = `keccak256("ogmara-channel-scope-v1" ||
  channel_id_be8)` — the deterministic 32-byte `key_scope` for a channel's epoch
  keys, domain-separated from DM `conversation_id` scopes so the two key spaces can
  never collide. (Clients mirror this byte-for-byte.)
- **Channel-scope `ChannelKeyEnvelope` (0x61) support.** The P2 stub in
  `authorize_channel_action` is replaced with a membership-gated branch: a channel
  key envelope is accepted only when `key_scope == compute_channel_scope(channel_id)`
  and BOTH the publisher and the recipient (`target`) are channel members. Non-members
  can neither distribute nor receive a channel key. (Which member may START a new
  epoch — creator/mods — is a client-enforced policy; the node bounds key flow to the
  membership set, the security boundary.)
- **Encrypted chat message carrier.** `ChatMessagePayload` gained trailing
  `serde(default)` `enc_content` / `enc_nonce` / `key_epoch` fields (wire-compatible
  with plaintext messages). `validate_chat_message` gained an encrypted branch:
  `enc_content` non-empty and ≤ `MAX_CHAT_CIPHERTEXT` (8 KiB), `enc_nonce` present,
  `key_epoch ≥ 1`, and the plaintext `content` (text) empty. Per spec §3.3 only the
  message TEXT is encrypted — `mentions` / `reply_to` / `content_rating` stay
  PLAINTEXT (same caps as a plaintext message) so the node keeps serving mention
  notifications, threading, ordering, and rating filters. 17 new unit tests.

### Changed

- Channel epoch keys are stored **author-agnostically** (canonical empty author) in
  the `channel_keys` CF — a single group key per epoch, fetchable by any member via
  `(channel_scope, target=self, device, epoch)` without knowing which member
  published it. DM keys remain per-sender. First-write-wins still yields one key per
  `(target, device, epoch)`.

### Known residuals (tracked for P2b/P2d)

- Clients MUST fetch channel keys with an explicit empty `author=` query param
  (the read endpoint defaults `author` to the caller's own wallet). Wire this in the
  SDK (P2b).
- Group-key FWW: the node gates membership, not which member mints an epoch — a
  member could race a bogus epoch key. Mitigated by the client policy
  (creator/mods-only-establish); revisit with a key-commitment check (P2d).
- The node does not enforce "private channel ⇒ encrypted" (no channel-type lookup in
  the validation hot path) — client responsibility for now (P2d candidate).

## [0.71.0] - 2026-06-14

Cross-node delivery for DM **edits and deletes** — they were stored locally but
never reached the recipient. (Follow-up to 0.70.0's encrypted DM edits.)

### Fixed

- **DM edits/deletes are now gossiped to the recipient's DM topic.** The gossip
  topic router had no `DirectMessageEdit`/`DirectMessageDelete` arm, so they fell
  through to "no topic" and were never propagated cross-node — an edit/delete only
  ever showed on the sender's own node. They now route to `dm_topic(recipient)`,
  exactly like DM content. (The client sends `recipient` in the edit payload.)

### Added

- **Live WS delivery of DM edits/deletes.** New `broadcast_dm_update` pushes a
  `{type:"dm", …, target_msg_id}` event to the two participants' wallets (never a
  global broadcast) on both the API-post and gossip-receive paths, so an edit
  applied on one node updates the recipient's open conversation live instead of on
  the next poll. Mirrors `broadcast_direct_message`; the client refetches the
  authoritative projected conversation on `target_msg_id`.

## [0.70.0] - 2026-06-14

Node-side enforcement of **one active `enc_pub` per `(wallet, device_id)`** at
bind time (protocol §2.4) — closes the long-standing E2E residual that left a
device able to hold several active encryption keys after a rotation without an
explicit revoke. That ambiguity was the root of colliding `channel_keys`
envelopes (the "can't decrypt" class of DM failures): a sender wrapping to two
active `enc_pub`s for the same device could let the wrong wrapping win.

### Security

- **`DeviceEncBinding` now supersedes the device's prior key.** When a wallet
  binds a new `enc_pub` for a `device_id` it already has an active key for, the
  node tombstones the older `enc_pub` (revoked, `superseded_by`) so the directory
  serves exactly one active key per device. The rule is highest-`ts`-wins and so
  converges identically across gossip replays regardless of arrival order: an
  out-of-order (older) replay for the same device is stored as a revoked
  tombstone rather than resurrected as a second active key. This removes the
  clients' reliance on a client-controlled `created_at` for wrap-target dedup —
  correctness is now enforced node-side. Bindings with an empty `device_id` are
  never superseded (identity can't be established); the per-wallet cap (10) still
  bounds them. New `plan_enc_key_supersede` helper + 5 unit tests.

- **Known deferred advisories (no in-range fix).** `cargo audit` flags two
  DoS advisories in `hickory-proto 0.25.2` (RUSTSEC-2026-0118 NSEC3 unbounded
  loop, RUSTSEC-2026-0119 O(n²) name-compression CPU exhaustion), a transitive
  runtime dep via `libp2p 0.56` (libp2p-dns / libp2p-mdns). The fix lands only in
  hickory 0.26.x, which libp2p 0.56's `^0.25` pin rejects — so closing it needs a
  major libp2p bump, deferred to a dedicated session where the P2P stack can be
  re-tested. Pre-existing (present since before 0.69.0); not introduced here. The
  npm clients (sdk-js/web/desktop) report 0 vulnerabilities.

### Added

- **End-to-end-encrypted DM edits (§3.7 / §8.2.2).** A `DirectMessageEdit` now
  carries the new body as ciphertext, not plaintext. `EditPayload` gained three
  trailing `serde(default)` DM-only fields — `enc_content` (XChaCha20-Poly1305
  ciphertext under the conv_key), `enc_nonce` (24-byte), and `key_epoch` — kept
  wire-compatible with Chat/News edits. `project_edited_payload` gained a
  `DirectMessage` arm that swaps `enc_content`/`enc_nonce`/`key_epoch` onto the
  original DM payload, so an edited DM decrypts exactly like a never-edited one;
  an edit missing the ciphertext is unrecoverable and the payload is blanked (a
  redacting edit never reveals the pre-edit content). 4 new validation tests.

### Changed

- **`validate_dm_edit` now requires the encrypted carrier.** A DM edit must carry
  a non-empty `enc_content` (≤ `MAX_DM_CONTENT`), an `enc_nonce`, and `key_epoch ≥ 1`
  (epoch 0 is legacy plaintext), and its plaintext `content` String MUST be empty.
  Legacy plaintext DM edits are rejected. Field overrides remain rejected.

## [0.69.0] - 2026-06-14

DM offline store-and-forward (spec 3 §dm-offline-store-and-forward). Until now a
DM was dropped on the wire if its recipient was offline at send time — the
recipient's node only subscribed to their DM gossip topic while they held a live
WebSocket. This release makes DMs survive an offline recipient, in two phases
shipped together.

### Added

- **Phase 1 — persistent DM subscription for local users.** New node-local
  `LOCAL_DM_USERS` column family (`wallet → {first_seen_ms, last_active_ms}`).
  When a wallet authenticates here (WebSocket OR REST), the node records it and
  persistently subscribes to its DM gossip topic, re-subscribing on every restart
  — so an offline user's cross-node DMs are received and stored by the existing
  `DirectMessage` apply path, then served on reconnect. Gossip-received DMs run
  the full `process_message` pipeline (signature + validation); the node still
  cannot read the E2E-encrypted body.
- **Phase 2 — authenticated `dm-sync` backfill.** New libp2p request/response
  protocol `/ogmara/<net>/dm-sync/1.0.0` (`network/dm_sync.rs`). On a wallet's
  first auth this process, the node pulls that wallet's recent missed DMs from up
  to 3 peers (first non-empty wins) — covering the fresh-node and
  home-node-was-down cases Phase 1 cannot. Re-served envelopes are re-validated
  through `process_synced_message`, so a relaying peer is never trusted. Paging
  walks the wallet's conversations in stable `conversation_id` order with a
  `(conversation_id, after_timestamp, after_msg_id)` cursor.
- **`[dm]` config section** — `max_local_subscriptions` (default 5000, LRU-evicted
  on `last_active_ms`), `retention_days` (default 30), `backfill_max_age_days`
  (default 30).
- `TopicManager::unsubscribe_dm` — gossipsub DM-topic unsubscribe, used by LRU
  eviction (previously absent).

### Security

- **`dm-sync` requests are authenticated, node-signed and host-bound** to the
  responder's PeerId (`ogmara-dm-sync:<net>:<responder_peer_id>:<wallet>:<ts>`,
  signed with the requesting node's key). The responder additionally binds the
  request's claimed pubkey to the transport-authenticated PeerId
  (`pubkey.to_peer_id() == connected_peer`) and enforces a ±120s freshness
  window, so a captured request is neither replayable to another responder nor
  forgeable by a node that is not the connected peer. DM confidentiality rests on
  E2E encryption — the responder only ever serves ciphertext — while the auth and
  per-peer caps defend against DoS and bulk metadata scraping. The `/dm/<wallet>`
  gossip topic is itself openly subscribable, so `dm-sync` exposes nothing the
  live gossip path does not. (This is runtime/shipped behaviour.)
- Responder is bounded: ≤200 envelopes/page, ≤5000 envelopes/peer/process, ≤2
  concurrent requests/peer, ≤2000 conversations scanned per wallet (over-cap is
  logged, never silent), and the auth check runs BEFORE any storage scan.

### Notes

- Dependency scan (`cargo audit`): bumped `rand` 0.9.2 → 0.9.4 (latest). Two
  advisories remain, both `hickory-proto 0.25.2` (RUSTSEC-2026-0118/0119, DoS in
  DNS response parsing) — transitive via `libp2p 0.56`'s DNS/mDNS stack, already
  at the latest version compatible with libp2p's constraints, so unfixable here
  without an upstream libp2p release. Pre-existing and unrelated to this change;
  flagged for an upstream-bump follow-up.
- `LOCAL_DM_USERS` is intentionally excluded from the snapshot `DOMAIN_CFS` —
  it is node-local membership, not network state.
- The 30-day retention reaper and per-conversation DM caps (Phase 3) are
  scheduled for a later release; `retention_days` already bounds how far back
  `dm-sync` serves. Multi-node N-replica DM durability remains a mainnet
  decision; on testnet the sender + home-node replicas are adequate.

## [0.68.1] - 2026-06-13

### Changed

- **Signature-verification rejection now logs `author`, `msg_type`, `ts`,
  `payload_len`, `sig_len`** instead of a bare "signature verification failed for
  both formats". Diagnostics-only — lets operators see exactly which message (and
  from which wallet/type) a peer rejected on the gossip path, instead of guessing.

## [0.68.0] - 2026-06-12

Loopback-only E2E diagnostics endpoint (for "can't decrypt" / vanishing-DM
investigation).

### Added

- **`GET /admin/debug/e2e?wallet=<addr>&peer=<addr>`** (loopback-only, same guard
  as `mesh-stats`). Read-only dump: the wallet's device enc-key directory
  (`enc_keys` — two entries sharing a `device_id` is the wrap-collision
  signature), and for the conversation (scope from `wallet`+`peer`, or explicit
  `scope=<64-hex>`): the stored wrapped-key envelopes (`channel_keys`, decoded
  `target/author/device_id/epoch`) and the conversation's stored DM messages
  (`dm_messages`, with `has_envelope` — `false` ⇒ indexed but body missing, i.e.
  vanishes from history on reload). Public key material + ciphertext metadata
  only; no private keys or plaintext.

## [0.67.0] - 2026-06-12

Real-time cross-node DM delivery — push gossip-received DMs to the recipient's
WebSocket (fixes "web→desktop never arrives").

### Fixed

- **Cross-node DMs are now pushed to the recipient's live WebSocket.** The
  notification engine's `process()` (the real-time WS hook, run on BOTH the
  API-post and gossip-receive paths) had an **empty `DirectMessage` arm** — so a
  DM received from another node via gossip was stored and indexed but **never
  pushed to the connected client**. Channel messages broadcast fine, so the
  symptom was DM-specific and asymmetric: a same-node DM appeared instantly
  (local broadcast), but a cross-node DM only showed on a manual poll/reload —
  and a recipient whose client doesn't poll (desktop) saw nothing at all
  ("web→desktop never arrives"). The arm now pushes a `{"type":"dm","envelope":…}`
  frame (the shape the SDK/web/desktop already handle) with the sender's device
  key resolved to its wallet, on both paths.

### Security

- **DM WS frames are delivered ONLY to the two participants**, never broadcast to
  all clients. The WS broadcast channel now carries a `WsAudience`
  (`Everyone` for public-channel messages, `Wallets([sender, recipient])` for
  DMs); each connection's forward loop drops frames whose audience excludes its
  authenticated wallet, and the public/unauthenticated WS receives only
  `Everyone` frames. This prevents leaking DM ciphertext + sender/recipient
  metadata to every connected client. (`broadcast::Sender<String>` →
  `Sender<Arc<WsOutbound>>`; `Arc` also makes N-receiver fan-out a refcount bump
  instead of N string clones.)

### Note

- Node-only; clients already handle the `dm` WS event (sdk-js `WsEvent`,
  web/desktop `DmConversationView`). 515 tests pass (incl. 3 new audience-filter
  tests); clippy-clean.

## [0.66.0] - 2026-06-12

GossipSub mesh fix — stop sabotaging the mesh with explicit peers (fixes
intermittent cross-node DM loss and "waiting for key").

### Fixed

- **Verified Ogmara peers are no longer marked as gossipsub `explicit_peers`**
  (removed `add_explicit_peer` on identify, `src/network/mod.rs`). gossipsub
  *excludes* explicit peers from mesh grafting (`get_random_peers` requires
  `!explicit_peers.contains(peer)`), so on the small fleet — where every peer
  was marked explicit — the mesh could **never** form: a peer grafted on
  subscribe, then `add_explicit_peer` evicted it, leaving `mesh_size = 0`
  permanently (`RANDOM PEERS: Got 0 peers` every heartbeat). All cross-node
  traffic was thus forced onto the explicit-peer **direct-forward** path, which
  has no IHAVE/IWANT recovery — so any dropped message (reconnect window, an
  inbound-only link) was lost for good, producing intermittent cross-node DM
  loss and stuck "waiting for key" key envelopes. The original empty-mesh cause
  (`mesh_outbound_min = 1` blocking inbound-only nodes) was already fixed
  properly via `mesh_outbound_min = 0` (0.48.4), making the explicit-peer
  workaround both redundant and actively harmful. Peers now graft into a real,
  stable mesh (`mesh_n = 3`, never exceeds `mesh_n_high`) and regain
  gossip-based message recovery.

### Note

- No storage/protocol/API change — pure network-behaviour fix. Requires a fleet
  redeploy to take effect; verify with `mesh_size > 0` on
  `/admin/network/mesh-stats` once all nodes run ≥ 0.66.0.

## [0.65.0] - 2026-06-12

E2E P1 DM — per-sender keys (fixes cross-node "can't decrypt").

### Changed

- **`channel_keys` CF is now keyed by author**: `(key_scope, target, author,
  device_id, epoch)`. Cross-node, two DM participants each generate their own
  epoch-1 `conv_key`; under the old `(key_scope, target, device, epoch)` keying their
  first-write-wins envelopes collided and one party could never obtain the other's
  key (the "split-brain" — `UNWRAP OK` but `DECRYPT FAILED: invalid tag`). Keying by
  the signature-verified `author` lets each participant's sending key coexist; a
  recipient fetches a message's key by its author. Storage-format change (additive;
  old `channel_keys` entries orphaned — pre-mainnet test data).
- **`GET /api/v1/keys/{key_scope}`** gains an optional `author` query param (defaults
  to the caller's own wallet) — to decrypt author X's messages, fetch X's key.

512 tests pass (incl. a per-author coexistence test); clippy-clean. Audit:
code/security clean (the storage author is the signature-verified `resolved_author`,
so no author spoofing).

## [0.64.1] - 2026-06-11

E2E P1 DM fixes found during cross-node testing.

### Fixed

- **Cross-node DM key delivery: `ChannelKeyEnvelope` (0x61) was never gossiped.**
  `gossip_topic_for_envelope` had no arm for 0x61, so a wrapped epoch key stayed on
  the sender's node — a recipient on a *different* node never received it and the DM
  showed "waiting for key" forever (same-node worked). Now routed to the target's DM
  topic (DM scope) or the channel topic (channel scope, P2), the same way DM content
  is delivered.
- **Garbled DM conversation preview.** `GET /api/v1/dm/conversations` built
  `last_message_preview` via `String::from_utf8_lossy(content)` — on encrypted DMs
  the content is ciphertext, so the preview rendered as mojibake (web AND desktop).
  Now the server only previews legacy plaintext DMs (`key_epoch == 0`); encrypted
  conversations get an empty preview (the client builds it after decrypting).

## [0.64.0] - 2026-06-11

E2E encryption P1 (node side) — per-device key delivery for encrypted DMs (spec
8.1.1 / 8.2). The node stays content-blind; it relays/stores opaque ciphertext and
wrapped keys it cannot decrypt.

### Added

- **`ChannelKeyEnvelope` message type (0x61)** — a per-device ECIES-wrapped epoch
  key, generalized over a 32-byte `key_scope` (a DM `conversation_id` now; channel
  scope in P2). Carries `scope_kind`, `epoch`, `target`, `device_id`, `peer` (DM),
  `eph_pub`, `nonce`, `wrapped`.
- **`channel_keys` column family** — per-device wrapped key store, keyed
  `key_scope(32) ++ target ++ 0xFF ++ device_id ++ epoch_be8`. **First-write-wins**
  per `(key_scope, epoch, device)` so a later/hostile publisher can't clobber a good
  key; capped at 4096 envelopes/scope. EXCLUDED from snapshot `DOMAIN_CFS`.
- **`GET /api/v1/keys/{key_scope}`** — authenticated per-device key-envelope
  retrieval (`?device_id=&epoch=`). The lookup is always scoped to the caller's own
  wallet, so no cross-user leakage. Publishing flows through the generic
  message-ingestion path.
- **Scope-aware authorization for 0x61**: DM envelopes require
  `key_scope == compute_conversation_id(author, peer)` and `target ∈ {author, peer}`
  — `conversation_id` is one-way, so the explicit `peer` is what makes
  participant-binding verifiable. Channel scope is reserved for P2.
- Structural validation `validate_channel_key_envelope` (scope_kind, 48-byte wrapped
  length, non-zero `eph_pub`, 64-hex `device_id`, DM-requires-peer). Tests for
  first-write-wins, per-scope cap, latest-epoch lookup, and validation.

### Changed

- **`DirectMessagePayload.nonce` / `EncryptedAttachment.nonce` widened `[u8;12]` →
  `[u8;24]`** for XChaCha20-Poly1305 (was AES-GCM-era 12-byte). DM `content` is now
  documented as XChaCha20-Poly1305 ciphertext under the per-conversation `conv_key`.
  Wire-format change; acceptable pre-mainnet (MVP DMs were plaintext, nonce unused).

### Security

- Audit 2026-06-11 Code-W1: bound `ChannelKeyEnvelope` `target`/`peer` to
  `MAX_KLEVER_ADDRESS_LEN` (70) — they flow into `channel_keys` RocksDB keys, so an
  unbounded length was a storage-amplification path within one's own DM scopes.

## [0.63.4] - 2026-06-11

### Fixed

- **Channel logos (and all media) re-fetched on every page reload.** Media
  responses sent `Vary: Range`, which is not a valid cache-key dimension —
  browsers treated the cached entry as unmatchable and re-fetched/revalidated
  on every load, defeating the `Cache-Control: public, max-age=31536000,
  immutable` directive. Removed `Vary: Range` from all three media response
  paths (200 full, 206 partial, streaming fallback). Range requests are
  unaffected (handled natively via `Accept-Ranges`/206). Media now caches as
  intended — logos paint instantly from disk cache on reload.

## [0.63.3] - 2026-06-09

### Fixed

- **`/api/v1/network/nodes` now fills `api_endpoint` from the presence-gossip
  cache** when the legacy `NodeAnnouncement` → `PEER_DIRECTORY` path hasn't
  populated it (or a peer is known only as a bare libp2p connection). After
  0.63.2 fixed the mesh, presence records propagate reliably and carry each
  peer's `public_url` (the real API endpoint, including port) — but the clients'
  discovery endpoint still returned `api_endpoint: null` for those peers because
  it only read the announcement path. It now falls back to the presence
  `public_url` keyed by libp2p PeerId, so clients discover every reachable peer
  via the connected node (no `nodes.json` dependency). The website network page
  was unaffected (it queries the SC + presence directly).

## [0.63.2] - 2026-06-09

Peer-discovery / gossip-mesh fix. On a small fleet, nodes connected over
libp2p but the gossipsub mesh stayed empty (`HEARTBEAT: Mesh low. Topic
contains: 0 needs: 3`), so `NodeAnnouncement`s never propagated and each node's
`/api/v1/network/nodes` listed peers with `api_endpoint: null` — clients could
only use the node they were directly connected to. Root cause: the node
advertised no public address and ingested peers' private/loopback addresses
unfiltered.

### Fixed

- **Filter Identify-reported peer addresses through `classify_transport`.** A
  node listening on `0.0.0.0` reports every local interface via Identify
  (127.0.0.1, docker bridge, RFC1918 LAN, CGNAT/tailscale). Those were added to
  Kademlia + the reconnect set + `PEER_DIRECTORY` unfiltered, so peers dialed
  private addresses (`WrongPeerId`, or dialed themselves → `LocalPeerId`) and a
  private addr could clobber the routable on-chain `/dns4` entry. Now only
  routable (Clearnet/Onion/I2p) addresses are kept — reusing the SSRF guard the
  SC-discovery path already had. `persist_peer_addr` guards the same way.
- **Advertise the public external address to libp2p** (`add_external_address`),
  derived from `[api] public_url` + `[network] listen_port` (same source as the
  on-chain metadata). Without it the swarm only knew its `0.0.0.0`-expanded
  local addrs; peers had no routable address to dial back, so connections were
  unstable and never meshed.
- **Force Kademlia Server mode** (`set_mode(Server)`). It defaulted to client
  mode and only auto-promotes after an external address is confirmed (which
  never happened), so peers saw `/ogmara/<net>/kad/1.0.0` as "protocol not
  supported".

### Changed

- **Verified Ogmara peers are added as gossipsub explicit peers**, bounded by
  `EXPLICIT_PEER_CAP = 16`. On a small fleet this guarantees `NodeAnnouncement`
  + channel/DM propagation even before the random mesh forms; beyond the cap the
  node relies on the (now correctly forming) mesh, avoiding O(n) per-message
  fan-out on a large network.

## [0.63.1] - 2026-06-08

Cleanup (audit 2026-06-07 fix-plan Batch 5).

### Changed

- **Honest admin controls (audit N5).** `POST /admin/peers/ban` and
  `/admin/channels/pin` were no-ops that returned `{ok:true}` — a false sense of
  control. They now return `501 Not Implemented` until the enforcement paths
  exist.

### Removed

- Dead `localhost_only` admin middleware (superseded by `admin_auth_middleware`),
  the unused `network/discovery.rs` module, the dead gossip-unsubscribe path, and
  the vestigial Lamport-clock helpers (audit N6). Cleared all unused-import /
  unused-variable warnings.

## [0.63.0] - 2026-06-08

Correctness, DoS, and robustness hardening from the 2026-06-07 audit campaign
(fix-plan Batch 4).

### Security

- **Gossip relay now rejects invalid envelopes (audit W6).** A structurally /
  cryptographically invalid gossip message (bad signature, malformed envelope,
  wrong msg_id) now reports `Reject` to gossipsub — penalizing the source peer
  and stopping propagation — instead of the old blanket `Accept`. Valid-but-
  unaccepted messages (policy/authz/duplicate/unproven-wallet) report `Ignore`
  (no relay, no penalty). New `RouteResult::Invalid` distinguishes the two.
- **Snapshot producer signature is now MANDATORY (audit W7).** A snapshot
  manifest with no producer pubkey/signature is rejected (was tolerated with a
  warning, which let an attacker bypass verification by omitting it). **All
  snapshot producers must run ≥0.63.0** (coordinated cutover).
- **Presence-verify DoS bound (audit W5).** Concurrent inbound presence-record
  Ed25519 verifications are capped by a semaphore (≤64); over the cap the record
  is `Ignore`d rather than spawning unbounded verify tasks.
- **SC `GetManifest` is now concurrency-gated (audit W8)**, alongside the
  already-gated `GetChunk`.

### Fixed

- **Chain scanner no longer silently drops events (audit W17).** A block range
  with more SC txs than the page cap is now SUBDIVIDED and fully processed
  before the cursor advances, instead of `break`-ing and skipping the remainder.
- **Bounded `slug_cache` (audit W18)** — cleared at 10k entries (was unbounded).
- **No UTF-8 truncation panics (audit W16)** — error/log bodies are truncated on
  a char boundary via `util::truncate_str` (RPC/Kubo/IPFS error bodies could
  panic the slicer mid-multibyte-char).
- **Delete-all-content fully drains (audit W12)** — the account/content deletion
  path loops until the prefix is empty instead of silently stopping at 10k.
- **IPFS `get()`/`get_range()` bodies are size-capped (audit W19)** — a hostile
  daemon can no longer OOM the node with an unbounded body.
- **Mention notifications deduped (audit W20)** — a message naming the same
  wallet multiple times fires one notification.
- **PoW difficulty clamped ≤32 bits (audit W21)** — a typo/hostile config can no
  longer make PoW unsolvable.

### Changed

- `experimental_skip_anchor_verify` now logs a prominent startup warning (W22).
- The libp2p identity keypair's intermediate key bytes are zeroized after use
  (W23), matching the anchorer-key handling.

## [0.62.0] - 2026-06-08

Data-integrity & authz hardening from the 2026-06-07 audit campaign (fix-plan
Batch 3).

### Security

- **Reaction-count key collision / junk-emoji (audit C3).** The reaction-count
  keys are now u16-length-prefixed (`msg_id ++ len ++ emoji`), matching the
  per-reaction keys, and `validate_reaction` rejects empty / oversize /
  control / bidi / separator / BOM emoji and caps code points. A one-time
  startup migration rebuilds both reaction-count CFs (derived data) from the
  per-reaction CFs, so old unframed counts are recomputed, not lost.
- **Merkle / anchoring hardening (audit W13/W14/W15) — canonical root format
  change.** `StateManager` leaves now go through `hash_leaf` (0x00 domain
  separation) instead of bare `sha256`; `compute_state_root` is framed with a
  domain constant and each subtree's leaf COUNT, defeating the
  duplicate-last-node (CVE-2012-2459-shape) forgery of the anchored root. On-chain
  `state_root` events are validated (exactly 64 hex chars) and the anchorer must
  be a well-formed `klv1` address before being recorded (anchor *authorization*
  remains SC-enforced by the KApp quorum logic). **This changes every node's
  anchored state root — all anchoring nodes must run ≥0.62.0 together or they
  will diverge.**
- **Private-channel ban-list IDOR (audit W3).** `GET /channels/{id}/bans` now
  enforces `require_channel_access`, so a private channel's ban list (member
  addresses) no longer leaks to non-members (404, existence not revealed).
- **Channel-action authz: reject on missing channel_id (audit W9).**
  `authorize_channel_action` no longer defaults a missing/invalid `channel_id`
  to `0` (which ran creator/mod checks against channel 0) — it rejects.
- **Banned users can no longer rejoin (audit W10).** `ChannelJoin` is now
  channel-scoped in `extract_channel_id`, so the ban check sees it and a banned
  user's re-join is rejected.
- **DeviceEnc PoW gate confirmed (audit W11).** Documented that
  `DeviceEncBinding`/`DeviceEncRevoke` are intentionally PoW-gated (via
  `requires_registration`, PoW default-on) and NOT on-chain-registration-gated —
  so unverified wallets can still set up E2E device keys. No behavior change.

## [0.61.0] - 2026-06-08

Security hardening from the 2026-06-07 audit campaign (fix-plan Batch 1).

### Security

- **Admin auth: closed a remote unauthenticated admin bypass (audit C1).** The
  localhost-bypass in `admin_auth_middleware` read the *leftmost*
  `X-Forwarded-For` entry, which an attacker could spoof as `127.0.0.1` (an
  appending reverse proxy yields `127.0.0.1, <attacker>`) to reach every
  protected `/admin/*` route with no token. It now resolves the real client IP
  via `trusted_proxies::resolve_client_ip` (right-to-left walk, only trusting
  headers from loopback / configured proxies) and tests loopback on the
  *resolved* IP. Added a regression test.
- **Auth host-binding: stopped cross-node and same-node auth replay (audit W1
  + W2, project_auth_header_not_host_bound).** REST and WebSocket auth
  signatures now sign
  `ogmara-auth:{network}:{node_id}:{nonce}:{timestamp}:{method}:{path}`, where
  `network` + `node_id` are *this node's own* values — a captured header no
  longer verifies on any other node or network. A client-chosen single-use
  `nonce` (new `X-Ogmara-Nonce` header / WS auth field) is tracked in a bounded
  TTL cache (`AppState::auth_nonce_seen`) for the freshness window, closing
  same-node replay. The future-skew window was tightened to 5s (past stays 60s).
  **Breaking:** all clients must send the new signed form + nonce — requires
  sdk-js ≥0.25.0 / sdk-rust ≥0.8.0 (hard cutover).

- **SSRF: SC-discovered multiaddrs are routability-checked before persistence
  (audit C2).** Node registration is permissionless, so any operator could
  `setNodeMetadata` a multiaddr pointing at a private / loopback / link-local
  target (incl. the 169.254.169.254 cloud-metadata endpoint); since tier-3 SC
  discovery is the primary cold-start boot path, every bootstrapping node would
  dial it. `persist_multiaddr` now runs each multiaddr through
  `classify_transport` and refuses to write anything classified `Unknown`
  (non-routable) to `PEER_DIRECTORY` — routable clearnet / DNS / overlay
  (onion/i2p) addresses are still allowed.
- **rustls-webpki 0.103.10 → 0.103.13 (RUSTSEC-2026-0098/0099/0104,
  cross-cutting B1.5)** — fixes weakened cert-chain validation + a reachable CRL
  panic on every `wss://`/`https://` connection.

### Added

- `GET /api/v1/health` now returns `node_id` and `network` so SDK clients can
  bind their auth signatures to a specific node from a single lightweight fetch.

## [0.60.1] - 2026-06-07

### Fixed

- **Cross-node DMs: the send side now actually gossips.** 0.60.0 made the recipient
  node subscribe to DM topics, but `send_dm` (`POST /api/v1/dm/{address}`) only
  *stored* the DM locally and never published it to gossip ("DMs don't gossip via
  this path") — so cross-node DMs still never left the sender's node. `send_dm` now
  publishes the DM envelope to the recipient's gossip topic (with a delivery hint),
  exactly like `post_message`. Together with the 0.60.0 subscription, cross-node DMs
  are delivered when the recipient is connected. **Both nodes must run ≥0.60.1.**

## [0.60.0] - 2026-06-07

### Fixed

- **Cross-node DMs now delivered.** A node never subscribed to its users' DM
  gossip topics — the `subscribe_dm` topic call existed but had no caller, and the
  WebSocket `SubscribeDm` handler was a stub. So a DM published on the sender's node
  had no subscriber on the recipient's node and was dropped (same-node DMs worked
  via local storage + polling; cross-node never did). Now, on each authenticated
  WebSocket connect, the node subscribes to that user's DM gossip topic (via a new
  API/WS → network `dm_subscribe` command channel, mirroring `identity_sync`), so
  DMs sent from other nodes are received and indexed locally.
  - Known limitation: gossip is not store-and-forward, so a DM sent while the
    recipient has no active connection (their node not yet subscribed) is still
    missed. Persistent subscription for local users + DM backfill is a follow-up.

## [0.59.0] - 2026-06-07

### Added

- **Device encryption-key directory (E2E P0, protocol §2.4).** New message types
  `DeviceEncBinding` (0x36) and `DeviceEncRevoke` (0x37): a wallet binds/revokes a
  per-device X25519 **encryption** public key (distinct from the device signing
  key). The envelope is wallet-authored; its signature is the wallet's
  Klever-message signature over a canonical claim re-derived at the gate
  (`ogmara-enc-bind:{enc_pub}:{device_id}:{wallet}:{timestamp}` /
  `ogmara-enc-revoke:{enc_pub}:{wallet}:{timestamp}`), so a relaying node cannot
  forge a binding. No device co-signature (an X25519 key cannot sign; the wallet
  signature is the sole authority).
- New CF `device_enc_keys: (wallet, 0xFF, enc_pub_hex) → {enc_pub, device_id,
  created_at}`. Opaque public key material; **excluded from snapshot `DOMAIN_CFS`**.
  Indexed in `IDENTITY_ENVELOPES` and gossiped on `topic_network` so a sender's node
  can resolve a recipient's encryption keys cross-node.
- New endpoint `GET /api/v1/users/{address}/enc-keys` (authenticated) returns a
  wallet's active enc keys; `POST` on the same path submits a signed binding/revoke
  via the standard message pipeline.

### Security

- Enc-key directory carries the same stateful defenses as dual-signed
  `DeviceDelegation`: **last-write-wins** ordering (a replayed/stale bind cannot
  overwrite newer state), **revocation tombstones** (revoke writes `revoked: true`
  rather than deleting, so a replayed older bind cannot resurrect a retired key on
  the drift-exempt sync path), a **per-wallet cap** (`MAX_ENC_KEYS_PER_WALLET = 10`),
  and a **wallet-authored gate** (a delegated device cannot bind/revoke keys under
  the wallet — `envelope.author` must equal the resolved wallet). GET returns active
  keys only (tombstones filtered).

## [0.58.1] - 2026-06-06

### Fixed

- **Channel history pagination (`GET /channels/:id/messages?after=`) after the
  0.58.0 re-key** (audit C1): the `after` cursor still rebuilt the CHANNEL_MSGS
  key from `lamport_ts`, which no longer exists post-migration, so "load older"
  silently reset to the first page. Now uses `timestamp`, matching the writer +
  migration.
- **Unread undercount on busy channels** (audit W1): `GET /channels/unread`
  scanned the first 100 (now oldest) rows, so channels with >100 messages could
  report 0 unread despite newer unread ones. Now seeks from the read cursor and
  scans forward.

### Security

- **Mention notifications no longer leak private-channel message previews** over
  the WebSocket broadcast (audit finding). The broadcast fans out to all clients
  (they filter by recipient), so the preview is now redacted for private
  channels; the full preview is still delivered privately to the recipient via
  the authenticated persisted-notification fetch. Extracted a shared
  `channel_is_public` fail-closed helper.
- **Unread now fails CLOSED on an unparseable channel record** (audit N4): a
  corrupt private-channel record is skipped instead of being counted, matching
  the WS broadcast guard.

## [0.58.0] - 2026-06-06

### Changed

- **CHANNEL_MSGS is now keyed by the message's wall-clock `timestamp` instead of
  `lamport_ts`.** Clients always send `lamport_ts: 0`, so the index sorted by
  msg_id (random) — which broke chronological pagination and forced 0.57.1 to
  drop the unread fast-skip (every message fetched). `timestamp` is part of the
  signed envelope, so the key is identical on every node: globally consistent
  chronological ordering, a meaningful reconcile cursor, and a valid
  `key_ts <= last_read` skip. Restored the fast-skip in `GET /channels/unread`
  (now correct), so unread counting no longer reads every candidate envelope.

### Added

- **One-time migration** (`CHANNEL_MSGS_TS_REINDEXED`) re-keys every existing
  chat message in CHANNEL_MSGS from `lamport_ts` to `timestamp` on startup.
  Idempotent and crash-safe (re-runs complete a partial pass); rewrites only the
  index, never message content (messages live in MESSAGES). Runs after the
  CHANNEL_META backfill.

## [0.57.1] - 2026-06-06

### Fixed

- **Unread channel counts work again** (the sidebar badge for new messages since
  your last visit). `GET /channels/unread` had a fast-skip
  `if key_ts <= last_read_ts { continue }` where `key_ts` is the CHANNEL_MSGS
  key's `lamport_ts` field — but clients send `lamport_ts: 0` (the node never
  stamps a wall-clock value), so `0 <= <any last-read ms>` was always true and
  EVERY message was skipped → every channel reported 0 unread. Removed the
  broken skip; the count now uses the authoritative `env.timestamp` (already
  checked just below). Bounded by the 100-row prefix scan + the 99 display cap.

## [0.57.0] - 2026-06-06

### Added

- **Reactions, edits, and deletes now broadcast live over WebSocket** (like
  chat messages did in 0.56.0), so they appear on every node's clients in real
  time instead of only after a poll/reload. The notification engine broadcasts
  a `{type:"message"}` event for `ChatReaction`/`ChatEdit`/`ChatDelete` on both
  the API-post and gossip-receive paths, surfacing `target_msg_id` (+ `emoji`/
  `remove` for reactions) top-level so the client can apply the update. Same
  fail-closed private-channel guard as the message broadcast (private channels
  are never broadcast).

## [0.56.1] - 2026-06-06

### Fixed

- **Replies, reactions, edits, deletes, and DMs now propagate between nodes.**
  `gossip_topic_for_envelope` extracted the routing key (channel_id / recipient)
  by deserializing the payload into a `serde_json::Value` — which **cannot
  represent a msgpack `bin`**. Several payloads carry a `[u8;32]` field that
  encodes as a bin (`reply_to` on a reply, `target_id` on a
  reaction/edit/delete) or a `Vec<u8>` (DM ciphertext), so that deserialize
  failed and the function returned `None` → the message was stored and shown
  **locally but silently never gossiped**. Plain standalone messages
  (`reply_to: null`, no bin) were the only ones that propagated. Now the routing
  key is read with a minimal typed struct that decodes the map and ignores all
  other fields (bins included), so every channel/DM message type gossips.

## [0.56.0] - 2026-06-06

### Added

- **Real-time chat delivery over WebSocket — now works across nodes.**
  Previously the node only broadcast mention-notifications over WS; chat
  messages reached clients only via a 15s poll, and a message posted on one
  node appeared on another node's clients only after a full reload. The
  notification engine's `process()` runs on BOTH the API-post path AND the
  gossip-receive path (after the message is stored), so it now also broadcasts
  each chat message as a `{type:"message"}` WS event. A message posted on any
  node appears live on every node's connected clients (which already handle and
  dedup the event).

### Security

- The chat broadcast **fails closed on channel privacy**: it fans out to all
  connected clients (who filter client-side), so it broadcasts ONLY
  public/read-public channels. A missing/unparseable channel record, a private
  channel, or an unknown type is never broadcast — so a private channel's
  plaintext can't leak to non-members, even on a node that received the message
  before it had the channel record. (Accepts numeric + legacy-string types.)

## [0.55.0] - 2026-06-06

### Added

- **`GET /api/v1/channels/by-slug/:slug`** — resolve a channel by its slug,
  returning the channel metadata (incl. `channel_id`). Lets a browser learn a
  freshly-created channel's SC-assigned id by polling the node, instead of
  calling Klever's RPC `getChannelBySlug` directly (CORS-blocked in browsers).
  The chain scanner records the channel once it sees the on-chain creation, so
  a successful lookup both confirms the TX landed and yields the id. Respects
  private-channel access (non-members get 404, identical to an unknown slug, so
  existence isn't leaked).

## [0.54.1] - 2026-06-06

### Fixed

- **`POST /devices/register` now returns 409 (not an opaque 500) when the device
  key is already linked to a different wallet.** Re-registering a device key
  that's mapped to another wallet trips the cross-wallet hijack defense; that
  surfaced as a 500 "registration failed" and a stuck "device not linked"
  banner. The handler now pre-checks the existing mapping and returns
  `409 Conflict` with a clear message so the client can mint a fresh device key
  for the new wallet. The hijack defense inside `register_device` remains the
  authoritative backstop (the pre-check only sets the status code).

## [0.54.0] - 2026-06-06

### Added

- **Cross-node media now falls back to a direct IPFS network fetch.** When a
  media CID (channel logo, avatar, attachment) isn't in the local Kubo and the
  HTTP peer-fallback can't satisfy it (e.g. an isolated node whose SC
  peer-registry is throttled), the node now asks its own Kubo to fetch + pin the
  CID from the IPFS network (DHT + bitswap), bounded by an 8s timeout. This is
  independent of the SC/peer-registry, so it works as long as *any* provider for
  the CID is reachable on IPFS — fixing channel logos that 404'd on nodes which
  had the logo's CID but not its bytes.

### Security

- The new online IPFS fetch is **size-capped**: it online-stats the CID's
  (content-addressed) size and refuses anything over `max_upload_bytes` *before*
  pinning, so an attacker can't make the node fetch + permanently pin a huge DAG
  (disk-fill). Mirrors the peer-fallback's existing cap.
- `IpfsClient::pin` now checks the HTTP status instead of returning `Ok(())` on
  any response — a Kubo pin failure no longer reads as success.

## [0.53.1] - 2026-06-06

### Fixed

- **Existing chain-discovered channels now backfill their name/logo** (0.53.0
  only covered freshly-discovered, chat-empty channels). The channel-history
  reconcile now also fires for a **skeleton** channel — one that exists from the
  chain scanner (slug/creator) but has had **no L2 metadata envelope applied**
  (no `CHANNEL_META_MSGS` row) — even if it already has chat. So a node that
  chain-discovered a channel before the metadata was available pulls the
  name/logo/members on next start. Keying on "no metadata envelope applied"
  (not "display_name is null") means a channel legitimately created without a
  name isn't re-reconciled every session.

- **Chain scanner no longer re-hammers Klever's RPC (the 429 stall).** The
  scanner resolves a channel's on-chain id with a `getChannelBySlug` SC view
  call; when a `429 Too Many Requests` stalled the cursor, the re-scanned block
  range re-issued that call for **every** channel in the range, compounding the
  rate-limit. Channel ids are immutable per slug, so they're now **cached
  in-memory** (`slug → channel_id`) and resolved once — cutting the redundant
  SC reads that were the main amplifier. (Block fetching was already ranged;
  operators still hitting 429 on a shared/public Klever endpoint should point
  the node at a less-throttled RPC.)

## [0.53.0] - 2026-06-05

### Fixed

- **Channel name + logo now follow a public channel to every node** (not just
  the one it was created on). The chain scanner only writes a channel
  *skeleton* (slug + on-chain creator); the L2 fields — `display_name`,
  `description`, `logo_cid`, `banner_cid`, membership — live in signed
  `ChannelCreate`/`ChannelUpdate`/`Join`/`Leave` envelopes that a node which
  only chain-discovered the channel never received. So a public channel showed
  with no name/logo (or 404'd entirely) on other nodes. Now:
  - `ChannelCreate` apply is **merge-safe**: into an existing (e.g.
    chain-scanned) channel it merges only `display_name`/`description`, only if
    the envelope author is the channel's creator, and never clobbers the
    on-chain `creator`/`member_count` or re-counts the channel. (This is what
    makes a relayed/backfilled `ChannelCreate` safe.)
  - New `CHANNEL_META_MSGS` index of a channel's metadata/membership envelopes
    (written in `update_indexes`; one-time backfilled from `MESSAGES`).
  - The **channel-history reconcile** — which already fires when a node
    subscribes to a chain-discovered channel — now rides the channel's metadata
    envelopes (ChannelCreate/Update + a bounded slice of memberships, name/logo
    first) on the first page. So a node that catches up on chain-scan also
    backfills the channel's name/logo/members, no owner re-save needed. Private
    channels are still refused over reconcile (unchanged).
  - `envelope_targets_channel` now binds `ChannelCreate`/`ChannelUpdate` to the
    reconciled channel so a relay can't smuggle metadata for another channel;
    every served envelope is re-validated through `process_synced_message`.

### Known limitation (accepted)

- An on-chain-registered wallet can pre-create an L2 `CHANNELS` record for a
  `channel_id` the scanner hasn't reached yet. The scanner self-heals the
  creator when it later confirms the on-chain event, so this is **not** a
  name/ownership hijack — but it can leave `TOTAL_CHANNELS` off by one and a
  stale member row. Cosmetic; gated behind on-chain registration.

## [0.52.1] - 2026-06-05

### Fixed

- **Channel logos/metadata now propagate to all nodes.** `ChannelUpdate`
  (which carries `logo_cid`/`banner_cid`/display_name/description — L2-only
  fields the chain scanner does NOT set) was not gossiped, so a channel's logo
  only ever existed on the node where it was set; other nodes discovered the
  channel via the chain scanner but showed no logo. `ChannelUpdate` is now
  gossiped to the channel topic, so subscribed nodes pick up metadata changes.
  Safe: `authorize_channel_action` runs on every ingest path (including gossip)
  and rejects a `ChannelUpdate` whose author isn't the channel creator or a mod
  with `can_edit_info`, so a relayed update can't be forged (the creator is
  known on every node via the chain scanner). NOTE: this propagates updates
  going forward — existing logos appear on other nodes the next time the owner
  saves channel settings (re-emitting a `ChannelUpdate`) or when a node
  bootstraps via snapshot (CHANNELS is a snapshot domain CF).

## [0.52.0] - 2026-06-05

### Added

- **Bounded global-news backfill (P-3).** A fresh or wiped node previously
  showed an empty news feed (NewsPosts gossip once and were never backfilled).
  A new `news-sync` request/response (`/ogmara/{network}/news-sync/1.0.0`,
  mirroring channel-reconcile) now backfills it — but **bounded by design**, so
  it can never pull years of history:
  - **7-day default window** (`[backfill] news_max_age_days = 7`,
    operator-overridable; `0` = unlimited for archive nodes). NEWS_FEED is
    stored newest-first, so the window is a cheap monotonic early-stop. The
    responder serves the tighter of its own window and the request's, so a peer
    can't ask it to scan further back than configured.
  - **Capped + paged:** ≤200 envelopes/page, ≤2000 cumulative per peer, racing
    fan-out to ≤3 peers (first non-empty wins). Per-peer concurrency + served
    maps are size-bounded.
  - **Lazy + once:** fires only when the local NEWS_FEED is empty AND peers are
    connected, once per process lifetime (retries each bootstrap tick until
    peers exist; respects `[backfill] enabled`). New posts arrive live via
    gossip as before.
  - The responder re-serves the original signed envelopes; the requester
    re-validates each through `process_synced_message` and accepts only
    news-feed message types (`0x20`–`0x23`, `0x25`), so a relaying peer is never
    trusted and can't inject non-news content. NEWS_FEED only references public
    news, so no DM/private content is reachable.

### Note

- L2-only channel **metadata/membership** backfill (the other half of plan P-3)
  is deferred (post-mainnet-acceptable): on-chain channels are re-discovered by
  the chain scanner, so the gap is limited to purely-L2 channels.

## [0.51.0] - 2026-06-05

### Security

- **Replay-ordering for identity state (P-2) — closes the identity-sync (P-1)
  pre-deploy gate.** Backfill re-serves genuine signed envelopes, so a
  malicious peer could previously serve a *stale subset* (withholding a newer
  update) to poison a freshly-synced node. The apply arms are now ordered, on
  every path (gossip AND identity-sync), so a stale replay is a no-op:
  - **Device-revocation tombstone** (the serious one — was an on-demand auth
    bypass): `revoke_device` writes `DEVICE_REVOCATIONS[device] = revoked_at`
    (last-writer-wins max; only when the device is mapped to the revoking
    wallet, so it can't be used to DoS another wallet's device). The
    `DeviceDelegation` apply arm rejects any delegation with
    `timestamp <= revoked_at`, so a replayed/stale delegation can never
    resurrect a revoked (possibly compromised) device. A genuine re-delegation
    carries a newer timestamp and is unaffected.
  - **ProfileUpdate LWW:** records `profile_updated_at` and no-ops an update
    with `timestamp <=` it (no profile downgrade).
  - **Follow/Unfollow LWW:** a per-edge `FOLLOW_EDGE_TS` watermark no-ops a
    follow/unfollow with `timestamp <=` the last applied (no follow-graph
    tamper). `FOLLOWS` stays the authoritative state (both ops are idempotent).

### Known limitations (accepted)

- **Revoke-before-delegate ordering:** if a `DeviceRevocation` arrives before
  the device was ever delegated locally (device unmapped), no tombstone is
  written, so a later stale delegation is accepted. Requires the attacker to
  already hold a compromised device key AND control delivery order. Closing it
  fully needs device-proof-of-possession on revocations (a future change);
  writing a tombstone for an unmapped device on a wallet's say-so would
  reintroduce a cross-wallet DoS.
- **Pre-0.51 follow edges** carry no watermark (treated as 0) until their next
  follow/unfollow, so a stale unfollow can apply once to a pre-existing edge;
  self-corrects on the next genuine event.
- A tombstone-/LWW-rejected identity envelope is still stored + indexed, so it
  may be re-served once (and re-rejected by the receiver); bounded by the
  per-(peer, wallet) envelope cap. Not a security issue.

## [0.50.0] - 2026-06-05

### Added

- **Identity-sync: lazy, per-wallet backfill of a user's identity (P-1 of the
  user-state-sync plan).** A new libp2p request/response protocol
  (`/ogmara/{network}/identity-sync/1.0.0`, mirroring channel-reconcile) lets a
  node pull a single wallet's signed identity envelopes — DeviceDelegation,
  DeviceRevocation, ProfileUpdate, Follow, Unfollow — the first time that
  wallet is seen on it. This is how a user keeps their identity, profile, and
  follows when they connect to a node that was offline when those were
  originally gossiped. It is **lazy and per-wallet** (triggered by the auth
  middleware on first-seen, deduped per session) — NOT a 1:1 transfer between
  all nodes — so a node does work proportional to the wallets that use it.
  - New `IDENTITY_ENVELOPES` column family indexes each wallet's identity
    envelopes; written in `router::update_indexes` and one-time backfilled from
    `MESSAGES` at startup (streamed; sentinel `IDENTITY_ENVELOPES_INDEXED`).
  - The responder re-serves the **original signed envelopes**; the requester
    re-validates each through `process_synced_message` (same signature checks
    as gossip), so a relaying peer is never trusted. Only the five PUBLIC
    identity types are ever indexed/served — DMs, private-channel content, and
    encrypted settings are structurally unreachable.
  - A device-resolve-miss pull is keyed by the `ogd1…` device address; the
    responder resolves it to the owning wallet and serves that bundle (the
    returned delegation then lets the requester resolve the device locally).
  - Bounded + rate-limited: per-`(peer, wallet)` cumulative cap, per-peer
    concurrency, capped page size, racing fan-out (first non-empty wins).
    Subjects are validated as `klv1…`/`ogd1…` addresses before use as map keys
    or DB prefixes, and the rate-limiter/dedup maps are size-bounded.

### Security / known follow-up

- **MUST land before deploying identity-sync (P-2):** the identity apply arms
  still lack last-writer-wins ordering and a **device-revocation tombstone**.
  A malicious responder could serve a genuine but *stale* subset (withholding a
  newer ProfileUpdate, an Unfollow, or a DeviceRevocation) to downgrade a
  profile, tamper a follow graph, or **resurrect a revoked device** on a
  freshly-synced node. These are pre-existing gossip weaknesses that
  identity-sync makes on-demand/targeted. P-2 (LWW timestamps on
  ProfileUpdate/Follow/Unfollow + a `device → revoked_at` tombstone that
  rejects older delegations) closes them on every path and is a hard pre-deploy
  gate. **→ Shipped in 0.51.0 below; the gate is now satisfied.**

## [0.49.0] - 2026-06-05

### Added

- **Free, dual-signed device→wallet delegation propagation (P-0 of the
  user-state-sync plan).** A device's delegation now reaches every node via
  gossip with **no on-chain transaction and no fee** — so a user who connects
  to a node that was offline when they first registered no longer hits the
  "device not mapped" wall there. Security model (verified by adversarial
  audit): the delegation is a **dual-signed claim** — the WALLET signs the
  canonical claim string `ogmara-device-claim:{device_pubkey}:{wallet}:{ts}`
  (authorizes the binding) AND the DEVICE key co-signs the SAME claim
  (proof-of-possession). A node re-verifies BOTH signatures at the gate
  (`router::verify_device_delegation_claim`) before storing or relaying, so a
  relaying node is never trusted. Impersonating a wallet requires the wallet
  key; hijacking a device requires the device key — both cryptographically
  infeasible. The existing cross-wallet-hijack defense and per-wallet device
  cap remain as defense-in-depth.
  - `POST /api/v1/devices/register` gained an optional `device_signature`
    field (the device's co-signature). When the wallet signature is valid
    **and** `device_signature` is present and valid, the node constructs the
    dual-signed `DeviceDelegation` envelope itself and gossips it on the
    network topic (`propagated: true`). Without it, registration stays
    local-only (back-compat with pre-0.49 clients and the K5 device-signed-
    claim flow).

### Changed

- `DeviceDelegationPayload` gained a `device_signature` field. The signed
  claim covers only the device↔wallet↔timestamp binding; `permissions` and
  `expires_at` are therefore **not** trusted from gossip — a gossiped
  `DeviceDelegation` must carry canonical permissions (all true) and no
  expiry, or it is rejected at the gate (prevents a relay forging unsigned
  fields). Granular/expiring delegations would require bringing those fields
  under the signature (deferred).

### Removed

- The `signed_envelope_hex` register field and the `propagate_device_delegation`
  path. They required a wallet-signed *envelope* (binary preimage), which a
  browser-extension wallet (`signMessage`, string-only) cannot produce — the
  reason extension delegations never propagated. Replaced by the dual-signed
  claim above, which extension wallets can produce (both signatures are over a
  string).

## [0.48.8] - 2026-06-04

### Changed

- **Default `cors_origins` is now `["*"]` (allow any browser origin)**,
  replacing the hardcoded `["https://ogmara.org", "http://localhost:*"]`.
  Ogmara is a decentralized public-read network: a web client served from
  ANY origin (ogmara.org, a community fork, an IPFS gateway, a self-host,
  localhost) must be able to read whatever node the user points it at.
  Hardcoding one website re-centralized the web app onto a single domain —
  if it went offline or someone forked it, every node needed reconfiguring
  before the browser would talk to it (the browser blocks cross-origin
  responses lacking `Access-Control-Allow-Origin`; Tauri/desktop is exempt,
  which is why the web app showed empty channels/news against a node whose
  CORS list omitted its origin while desktop worked).

  Safe because CORS is NOT the auth boundary: every write/sensitive
  endpoint is gated by an Ed25519 request signature, not by origin, and no
  cookies/credentials are used. A page at any origin can read public data
  but cannot forge authenticated actions without the user's key (kept
  isolated by the browser same-origin policy). Operators who want a node
  restricted to specific origins can still set an explicit `cors_origins`
  list. NOTE: this only changes the DEFAULT — nodes with an existing
  persisted/mounted `ogmara.toml` keep their configured list until updated.

## [0.48.7] - 2026-06-04

Media-capability signal so clients can gracefully handle nodes that
can't host files. A node keeps its IPFS client even when the Kubo daemon
is unreachable ("may come online later"), and the default config always
sets an IPFS `api_url` — so a text-only deployment (Kubo not running) is
"configured but offline". Such a node returned a bare 500 on upload and
404/placeholder on media fetch, with nothing telling the client to
switch nodes.

### Added

- `media_uploads: bool` on `GET /api/v1/health` — live capability:
  IPFS configured AND the Kubo daemon currently reachable. Backed by a
  new `IpfsClient::is_available()` with a 15s cached liveness probe
  (short 5s timeout) so polling `/health` stays cheap and a dead daemon
  can't stall the endpoint. Clients (sdk-js 0.20.0+, desktop 1.24.0+)
  use it to disable the upload UI and render friendly image placeholders.

### Changed

- `IpfsClient::health_check()` now uses a short 5s timeout (was the
  shared 120s upload-client default) so liveness probes fail fast.
- `POST /api/v1/media/upload` returns `503` with an actionable message
  ("media uploads unavailable on this node (storage backend offline) —
  switch to a node with media support") when the upload fails AND the
  backend is unreachable, instead of a generic `500 upload failed`.

## [0.48.6] - 2026-06-03

Fix per-IP rate limiting behind a reverse proxy. On the Apache-fronted
production node (~13 active users) every request — including login —
got `429 Too Many Requests! Wait for 0s`. Root cause: the
`tower_governor` layer used the default `PeerIpKeyExtractor`, which keys
on the raw TCP peer IP. Behind a proxy the peer is always the proxy, so
all clients shared one bucket (the proxy's IP) and the default 100/min
limit saturated under aggregate load (a dashboard polling channel
members at `limit=200` × 13 users). The retry-after rounded to 0s
because the shared bucket refills at 100/min (~1 token per 0.6s). Nodes
without a proxy or without load (Odroid, freeweb) were unaffected.

Notably the rate limiter was the **only** request-IP consumer that did
NOT honour `trusted_proxies` — `admin_auth` and the media limiter
already resolve the real client IP via `X-Forwarded-For`/`Forwarded`.

### Fixed

- **Rate limiter now keys on the real client IP**
  (`api/rate_limit_key.rs`, new `TrustedProxyIpKeyExtractor`). It reuses
  the exact `trusted_proxies::resolve_client_ip` logic `admin_auth` uses:
  `X-Forwarded-For` / RFC 7239 `Forwarded` are honoured **only** when the
  peer is loopback or a configured trusted proxy, with a right-to-left
  chain walk so an untrusted direct client cannot spoof its key. Behind a
  proxy, `rate_limit_per_ip` now means *per real client* again; a direct
  untrusted peer still keys on its own IP exactly like the old extractor.
  No config change required for the common same-host Apache setup
  (loopback is always trusted); operators whose proxy reaches the node on
  a non-loopback address add that address to `api.trusted_proxies`.

## [0.48.5] - 2026-06-03

Quiet the presence-gossip self-broadcast on nodes whose only peer has
presence disabled. Surfaced during the v0.48.4 bake: freeweb logged
`GossipSub publish failed topic=/ogmara/<net>/presence/v1
error=NoPeersSubscribedToTopic` every ~30–60s. Presence is opt-in per
node, so a peer with presence off never subscribes to the topic;
publishing anyway failed and — because the failure went through the
shared `report_publish_failure` path — produced an `error!` log, bumped
the `no_peers_subscribed` counter, and fired the
`publish_failed_insufficient_peers` alert on every retry. None of that
was actionable: there was simply no audience. (Not a B4 case — B4 is
peers-subscribed-but-mesh-won't-graft; this is genuinely zero
subscribers.)

### Fixed

- **Presence broadcast now pre-checks for subscribers**
  (`network/mod.rs` `publish_presence_self_record`). If no connected peer
  is subscribed to the presence topic, the publish is skipped with a
  `debug!` no-op instead of attempting and failing. The one-shot initial
  broadcast still fires the moment a presence-enabled peer subscribes
  (the gossipsub `Subscribed`-event retry is unchanged), and the
  steady-state rebroadcast still runs — they just no longer spam errors
  / alerts / counters when there is nobody to broadcast to. This keeps
  the `no_peers_subscribed` mesh-stats counter meaningful for real
  message-path failures (§9.5/§9.6) rather than conflating it with
  expected presence-cold-start.

## [0.48.4] - 2026-06-03

B4 fix proper — the asymmetric-GossipSub-propagation mainnet blocker
(`docs/planning/mainnet-blockers-fix-plan.md` step 6). The 0.46.6
instrumentation confirmed the root cause: a node holding **only inbound
connections** could not satisfy `mesh_outbound_min = 1` (the minimum
number of *outbound*, we-dialed peers GossipSub requires before
grafting a topic mesh), so its publishes failed with
`NoPeersSubscribedToTopic` even though inbound peers were subscribed.
This is the common case on small / NATed meshes, not an edge case. The
fix that was planned for the never-released v0.46.10 lands here instead
(version numbering moved on while steps 7–8 and the presence subsystem
shipped first).

### Changed

- **`mesh_outbound_min` lowered from `1` to `0`**
  (`network/behaviour.rs`). Lets a node form a topic mesh and publish
  over inbound-only links. Tradeoff: weaker eclipse-attack resistance
  at large mesh sizes Ogmara does not yet reach — "messages actually
  propagate" outranks that hardening at this scale.
- **`POST /api/v1/messages` response gains an optional `delivery`
  field** (`api/routes.rs`). `"propagated"` = handed to the mesh;
  `"degraded"` = no mesh peer right now (message is persisted and will
  arrive via backfill/reconciliation or once the mesh forms);
  `"pending"` = outcome undetermined within the handler's 1.5s bounded
  wait. Omitted for endpoints that don't gossip (DMs, reposts), so
  existing clients are unaffected. Advisory only — the message is
  always stored before the response is sent. Implemented by threading
  an optional outcome responder (`GossipPublish` / `PublishOutcome`)
  through the API → network publish channel.

### Added

- **`GET /admin/network/peer-telemetry`** (`api/admin.rs`, spec 10
  §9.6). Per-peer inbound/outbound connection balance plus mesh
  participation, projected from libp2p `ConnectionEstablished` /
  `ConnectionClosed` direction tracking onto the existing 30s
  mesh-stats snapshot tick. `inbound_only_peers > 0` while
  `outbound_peers == 0` is the B4 danger zone the config change
  tolerates. Reports `gossipsub_scoring: "disabled"` to document that
  score-based mesh pruning is intentionally not enabled (it would evict
  the only peer on a 1–3-peer mesh and make B4 worse).

### Fixed

- Regenerated `ogmara.example.toml` (was out of sync with
  `Config::default_toml()`, failing the
  `ogmara_example_toml_matches_default_toml` test).
- Removed dangling references to the never-released `v0.46.10` across
  the codebase and specs 10/13: the B4 references now point at this
  release; the onion-outbound references (a genuinely pending Phase-2,
  non-blocker feature) are de-pinned to "a future release".

## [0.48.3] - 2026-06-02

Third presence-bootstrap fix in a single day — the v0.48.2 fix
(threshold dropped from 3 peers to 1) was necessary but not
sufficient. The user-visible symptom from the 2026-06-02
walkthrough:

```
GossipSub publish failed
  topic = /ogmara/testnet/presence/v1
  error = NoPeersSubscribedToTopic
  connected_peers = 1
  topic_subscribers = 0
  mesh_size = 0
```

`maybe_publish_initial_presence` fires correctly on the first
`ConnectionEstablished` event (peers transitions 0 → 1), but
that's BEFORE gossipsub has exchanged subscription RPCs
(GRAFT/PRUNE). The TCP/Noise connection is up, but no peer is
yet in the topic-specific mesh. `gossipsub.publish()` therefore
returns `NoPeersSubscribedToTopic` and the publish goes
nowhere. Worse: the old code set
`presence_initial_broadcast_done = true` BEFORE checking the
publish result, so the failed publish was treated as "done" and
never retried.

### Fixed

- **`publish_presence_self_record` now returns `bool`** —
  `true` iff the gossipsub.publish() succeeded (or the publish
  is a no-op because presence is disabled). Caller uses this to
  decide whether to mark the initial-broadcast complete.

- **`maybe_publish_initial_presence` only sets the done flag on
  successful publish.** If the publish fails (e.g.
  `NoPeersSubscribedToTopic`), the flag stays `false` so we
  retry on the next opportunity.

- **`gossipsub::Event::Subscribed` for the presence topic now
  triggers a retry.** This is the correct moment to publish —
  at that point we KNOW a remote peer is in our topic mesh, so
  `NoPeersSubscribedToTopic` can't occur. The retry is the
  natural fix for the cold-start race: the ConnectionEstablished
  trigger may fail, but the subsequent Subscribed event finishes
  the job.

The combined effect: a fresh node connecting to a single
existing presence-enabled peer now reliably publishes its
self-record within ~1 second of the gossipsub mesh forming,
regardless of the order of `ConnectionEstablished` vs the
subscription handshake.

## [0.48.2] - 2026-06-02

Presence-gossip bootstrap UX fix for small networks. Surfaced by
the 2026-06-02 walkthrough — two presence-enabled nodes
(freeweb=1 peer, darkw0rld=2 peers) both showed `broadcasting:
true` with empty caches because:

- `maybe_publish_initial_presence` gated on `connected >= 3`
  (spec 13 §10.5 "wait for mesh stabilization"). On a 2-3 node
  testnet the threshold is rarely met, so the initial broadcast
  never fires.
- The steady-state rebroadcast interval default was 21600s (6h),
  so even after the initial-broadcast bug, fresh nodes wait up
  to 6h before any peer sees their record.

Combined, these meant a fresh small-testnet node was effectively
invisible to the network page for hours after restart, even
though both ends were nominally configured to participate.

### Fixed

- **Initial-broadcast threshold lowered from `>= 3` to `>= 1`
  peer** (`src/network/mod.rs` `maybe_publish_initial_presence`).
  The moment a node connects to ANY peer, it publishes its
  self-record. Larger meshes don't lose anything — they still
  re-broadcast on the steady-state cadence — they just no longer
  bottleneck small-network startups. Calling `gossipsub.publish()`
  with 0 mesh peers returns `InsufficientPeers` and gets nowhere
  anyway, so the `>= 1` floor matches what gossipsub itself can
  actually do.

- **Default `rebroadcast_interval_secs` lowered from 21600s (6h)
  to 3600s (1h)** (`src/config.rs`
  `default_presence_rebroadcast_interval_secs`). Within an hour,
  every presence-enabled node has had at least one publish
  opportunity, so caches converge in a realistic operator-debug
  window. Operators on large stable networks who prefer lower
  gossip traffic can raise this in `ogmara.toml` (up to
  `record_ttl_secs / 2`).

Affects new operators following the tutorial out of the box.
Existing operators who hand-edited a lower
`rebroadcast_interval_secs` keep their override.

## [0.48.1] - 2026-06-02

Network-page dedup follow-up to v0.48.0 — surfaced by the same
fresh-server walkthrough that produced v0.48.0. Without this fix,
operators who enable presence gossip appear as **two** rows on
`ogmara.org/network.html`: once via the existing peer-list path
(keyed by Ogmara `node_id`, e.g. `3Y5BpfC4xHnQLCEAiBjure51yzFn`),
and once via the new presence-gossip path (keyed by libp2p
PeerId, e.g. `12D3KooWAQ5RiGr6oYapQfWtaxZS5ZX9gDVjqFwi1kWiNNt65W81`).
The two encodings derive from the same libp2p public key but can't
be string-matched in JS, so the website's dedup logic missed them.

### Added

- **`peer_id` field on `/api/v1/network/nodes` response.** Each node
  entry now carries both `node_id` (Ogmara short form) and `peer_id`
  (libp2p base58) when the libp2p binding is known. Populated for:
    - The local node (always — from `AppState.network_peer_id`).
    - Currently-connected discovered peers (from
      `ConnectedPeerInfo.peer_id`, set at Identify time when both
      forms are simultaneously known).
  Omitted (`null` / not present in the JSON) when only the cached
  `PEER_DIRECTORY` announcement is available and the peer is not
  currently connected. The `#[serde(skip_serializing_if = ...)]`
  attribute keeps the payload tidy when the field is absent.

- **`ConnectedPeerInfo.peer_id`** — small struct extension to
  persist the libp2p PeerId next to the Ogmara `node_id` at Identify
  time. Both forms are already known at insert time
  (`network/mod.rs:1003`); this just stops dropping one of them.

### Changed

- The library API surface `ConnectedPeerInfo` gained a required
  field. Internal-only struct (not part of the public Rust API
  for SDK consumers), but in-tree call sites updated in lockstep.
- **`[api] cors_origins` default now includes `https://ogmara.org`.**
  Without this, every operator following the tutorial got a red
  "unreachable" dot on `ogmara.org/network.html` because the
  browser-side reachability probe is a cross-origin `fetch()`
  blocked by CORS — even though their API was otherwise serving
  correctly. New default: `["https://ogmara.org",
  "http://localhost:*"]`. Operators who want a narrower origin
  policy can remove the `https://ogmara.org` entry. Affects only
  freshly-generated configs (existing operator configs are never
  modified by the Docker entrypoint).

### How consumers use this

- **Website** (`ogmara.org/network.html`): the presence-gossip merge
  in `js/dashboard.js` now has the data it needs to dedup. The
  `peer_id` exposed here matches the `peer_id` field of presence
  records returned by `/api/v1/network/presence`, so a single
  string comparison collapses the duplicate row.
- **SDK / direct consumers**: prefer `peer_id` when correlating
  against libp2p-derived data (gossip records, dialed multiaddrs).
  Fall back to `node_id` only when the binding isn't published.

## [0.48.0] - 2026-06-01

Off-chain presence-gossip subsystem (spec 13 §10, planning doc
`docs/planning/presence-gossip-plan.md`). Lets service-provider
operators advertise their public REST endpoint, libp2p PeerId, and
node version on a new gossipsub topic **without** committing to the
on-chain anchoring economics of spec 12. The subsystem is opt-in and
default-off — operators flip `[network.presence] enabled = true` to
participate. The Network-page consumer side (spec 9 §10.8) lands in
the website repo separately.

### Added

- **`src/network/presence.rs`** — new module implementing the
  `PresenceRecord` wire schema, Ed25519 sign/verify (libp2p key,
  `rmp_serde::to_vec_named` canonical encoding), the topic-validation
  pipeline (signature + timestamp window + TTL ceiling + URL format
  + denylist + per-peer rate limit), the in-memory `PresenceCache`
  (cap 4096, oldest-10 %-by-`last_heard` eviction on overflow,
  background TTL sweep every 5 min), and the `PresenceManager` that
  owns the cache + rate limiter + self-broadcast keypair.
- **`src/network/gossip.rs` `topic_presence` + `subscribe_presence`**
  helpers — build the per-network presence topic string
  (`/ogmara/{network_id}/presence/v1`) and subscribe to it on the
  gossipsub mesh.
- **`src/network/behaviour.rs`** integration — the gossipsub config
  now enables `.validate_messages()` so libp2p defers mesh relay
  until each topic-handler reports an outcome. Validation for the
  presence topic runs in `src/network/mod.rs::handle_presence_message`
  on a spawned task; the outcome (Accept / Reject / Ignore) is
  routed back to the swarm event loop via an unbounded mpsc and
  delivered to gossipsub via `report_message_validation_result(...)`.
  Non-presence topic handlers (existing channel-message, news,
  profile, network) immediately report `Accept` after dispatch so
  relay isn't held back; they keep the pre-v0.48.0 propagation
  semantics. This satisfies spec 13 §10.3's "Rejected records get
  dropped at the gossipsub layer and are never relayed" guarantee.
- **`src/network/mod.rs`** self-broadcast wiring — a tokio interval
  (`rebroadcast_interval_secs`, default 6h) re-signs and republishes
  the local record; a one-shot mesh-stabilization broadcast fires
  the first time ≥ 3 peers are connected after boot (spec 13 §10.5).
- **`[network.presence]` config block** — `enabled`, `record_ttl_secs`,
  `rebroadcast_interval_secs`, `denylist`. Validated at config-load:
  `record_ttl_secs` must be ≤ 7 days, `rebroadcast_interval_secs`
  must be < `record_ttl_secs / 2`, and each denylist entry must
  parse as a libp2p PeerId. Invalid values abort startup with a
  config-fix message.
- **REST endpoints (public, no auth)**:
  - `GET /api/v1/network/identity` — lightweight self-description
    (`peer_id`, `network_id`, `version`, `public_url`,
    `presence_broadcasting`). Designed as the consumer-side
    Reachable-probe target (spec 13 §10.9).
  - `GET /api/v1/network/presence` — all cached records ranked by
    `last_heard` desc, with `verified_on_chain` set from the local
    bootstrap-candidates SC view. Returns an empty `records` array
    on nodes with presence disabled.
  - `GET /api/v1/network/presence/:peer_id` — single record lookup,
    404 on miss.
- **`ogmara.example.toml`** — annotated `[network.presence]` block
  matching the source-of-truth in `Config::default_toml()`.

### Security

- Topic-validation pipeline (spec 13 §10.3) rejects malformed
  records at the gossipsub layer and **suppresses mesh relay** of
  failed records via `MessageAcceptance::Reject`. Validations: bad
  Ed25519 signature, timestamps outside `(now - 1h, now + 5min)`,
  TTLs over 7 days, `http://` non-onion URLs (downgrade-poisoning
  defence), non-semver version strings, denylisted PeerIds, and
  records from a PeerId exceeding 1 record/minute. Rejected
  records additionally cost the relay peer a gossipsub score
  penalty (P₄), discouraging repeat fanout from compromised nodes.
- **Cost-ordered validation** (Security Audit W1, v0.48.0). Cheap
  checks (envelope size, msgpack decode, peer-id parse, denylist
  lookup, non-mutating rate-limit `peek`) run BEFORE the ~50 µs
  Ed25519 signature verify. An attacker who owns a single valid
  signing key can no longer force the node to burn CPU at
  sig-verify rate just by spamming — the `peek` short-circuits
  every request beyond their per-peer budget.
- **Envelope-size guard** (Security Audit W4, v0.48.0). Every
  incoming presence message is rejected with `EnvelopeTooLarge`
  before msgpack decode if it exceeds 8 KB. The gossipsub
  topic-wide `max_transmit_size` is 256 KB; a 256 KB record padded
  with valid-msgpack garbage would otherwise force a full decode +
  signature verify before field-level rejection. Real records sit
  well under 4 KB.
- **Rate-limiter soft cap** (Security Audit W2, v0.48.0). The
  per-peer `(PeerId → last_heard)` map is bounded to 16 384
  entries between prunes; new PeerIds are refused once the cap is
  hit. A Sybil flood with millions of unique PeerIds can no
  longer grow the map without bound during the 5-minute prune
  cadence. Existing peers can still refresh their slots.
- Cache cap (4 096 records, oldest-by-`last_heard` evict-10 %-on-
  overflow) bounds memory under a Sybil flood; legitimate records
  re-broadcast every 6 h so they sort younger-than-attacker on the
  next round of evictions.
- Operator-configurable denylist surface (`[network.presence]
  denylist`) for surgical PeerId exclusion without touching the
  on-chain SC denylist.
- Ed25519 signature is verified against the public key embedded in
  `PresenceRecord.peer_id` via libp2p's content-addressed PeerId
  (every Ogmara node uses an Ed25519 key, which fits libp2p's
  42-byte inline-hash cap). Records claiming a `peer_id` whose
  hash type is not the inline-protobuf identity code are rejected
  with `UnsupportedPeerIdHash`.

### Fixed (pre-release audit findings)

- **`/api/v1/network/identity` `peer_id` taxonomy** — when presence
  is disabled the fallback `peer_id` field is now the local libp2p
  PeerId (`12D3KooW...`, sourced from `swarm.local_peer_id()` via
  the existing `AppState::network_peer_id`), NOT the L2 anchorer
  `node_id` (sha256-truncated Klever pubkey hash). Same fix
  applied to the `self_peer_id` in `/api/v1/network/presence`'s
  disabled-state response. Without this, reachability-probe
  clients trying to verify gossip claims would always see a
  PeerId-shaped mismatch on presence-disabled nodes. Spec 03
  §4.1 / spec 13 §10.6.

### References

- Spec 13 §10: <https://github.com/Ogmara/ogmara/blob/main/docs/specs/13-node-discovery.md#10-presence-gossip-layer>
- Spec 03 §3.8 + §4.1: <https://github.com/Ogmara/ogmara/blob/main/docs/specs/03-l2-node.md#38-presence-gossip-subsystem-l2-node-0480>
- Planning doc: `docs/planning/presence-gossip-plan.md` (Ogmara
  planning hub repo).

## [0.47.3] - 2026-06-01

Admin-auth localhost-bypass fix for Docker reverse-proxy
deployments. Surfaced by the same 2026-06-01 fresh-server
walkthrough that produced v0.47.2.

### Fixed

- **`admin_auth_middleware` now consults `[api] trusted_proxies`.**
  Previously the middleware only checked `addr.ip().is_loopback()`
  before trusting `X-Forwarded-For`. That worked for source builds
  (Apache talks to `127.0.0.1:41721` on the host, the node sees a
  loopback peer) but failed for Docker deployments — Apache on the
  host talks to `127.0.0.1:41721`, the Docker port forward delivers
  to the container's `eth0`, and inside the container the peer IP
  is the Docker bridge gateway (typically `172.17.0.1`), NOT
  loopback. The bypass branch was skipped, so even with valid
  `X-Forwarded-For: 127.0.0.1` from a same-host proxy, requests
  from the host's reverse proxy required full wallet auth instead
  of getting the localhost bypass.

  The rest of the codebase (rate limiting, media handlers) already
  consults `TrustedProxies` for the same reason. The admin auth
  middleware now does the same: `peer_is_trusted = is_loopback() ||
  trusted_proxies.contains(peer_ip)`. Adding `trusted_proxies =
  ["172.17.0.0/16"]` to the config restores localhost-bypass for
  Docker operators who want it (note: this remains *opt-in* —
  the empty default preserves the v0.47.2 behaviour of "remote-only
  for Docker reverse proxies").

### Changed

- `AdminAuthState::new()` signature now takes `Arc<TrustedProxies>`
  as its fourth argument. Only one call site (`api/mod.rs:237`),
  updated in lockstep.

## [0.47.2] - 2026-06-01

Docker UX fix surfaced by a fresh-server walkthrough on 2026-06-01.
The auto-generate entrypoint shipped in v0.46.1+ wrote the
SOURCE-BUILD defaults straight into the container's config, which
caused two crash-loops + one silent-failure for any operator
following the Docker tutorial verbatim:

### Fixed

- **Entrypoint now rewrites `data_dir` and `listen_addr` for the
  Docker container layout** after `ogmara-node init`. The init
  writer emits the source-build defaults `data_dir = "./data"`
  (relative to the WORKDIR; resolves to `/data/data` inside the
  container with WORKDIR=/data) and `listen_addr = "127.0.0.1"`
  (binds the API to the container's loopback only). For Docker
  the analogous values are `data_dir = "/data"` (matches the
  `-v .../data:/data` mount the operator set up; no nested
  subdirectory) and `listen_addr = "0.0.0.0"` (inside the
  container — the netns isolates it, but the API needs to bind on
  the bridge interface for Docker's `-p 41721:41721` forward to
  actually deliver packets). Without these rewrites the container
  crash-loops on first start with `Permission denied (os error
  13)` creating `/data/data`, and even after that's worked around
  the host-side API endpoint silently returns nothing.

  The rewrites only happen when the entrypoint is creating a
  brand-new config; existing operator-edited configs are never
  touched.

## [0.47.1] - 2026-05-31

Bug-fix release for two issues exposed during the v0.46.5–v0.47.0
testnet bake-in on 2026-05-31. Both prevented a node from peering
with another node it had a stale PEER_DIRECTORY row for.

### Fixed

- **`sc_discovery::persist_multiaddr` no longer ignores stale
  PEER_DIRECTORY entries.** Previously, the "already present, skip"
  short-circuit meant that any stale `pa:<peer_id> → multiaddr`
  row pinned forever, even when the SC returned the correct
  current address for the same peer_id. Symptom: a node had the
  prod operator's peer_id pinned at `127.0.0.1:41720` from an old
  colocated test, kept dialing localhost expecting prod's
  identity, Noise handshake always failed, peers stayed 0. Fix:
  read the existing row's bytes; identical = no-op; different =
  overwrite + mark for reconnect; missing = fresh insert subject
  to the cap. The cap is only enforced on fresh inserts (updates
  do not grow the set).
- **Docker image now ships the auto-generate entrypoint.**
  `.dockerignore` was excluding the entire `scripts/` directory,
  silently preventing the Dockerfile's
  `COPY scripts/docker-entrypoint.sh` from succeeding since
  v0.46.1. Result: the published `l2-node-latest` image still had
  `ENTRYPOINT ["ogmara-node"]` and crash-looped on first start with
  "no config file" — operators following the docs to `docker cp`
  the auto-generated config out hit "Could not find the file
  /etc/ogmara/ogmara.toml in container". Fix: `.dockerignore` now
  excludes only the operator-side helpers under `scripts/` and
  keeps `scripts/docker-entrypoint.sh` in the build context. The
  rebuilt `l2-node-0.47.1` and `l2-node-latest` images now
  auto-generate the default config on first start as documented.

### Added

- **`ogmara-node clear-peer-directory` CLI command.** Operator
  recovery path for nodes with poisoned PEER_DIRECTORY state.
  Requires the node to be stopped (RocksDB write lock); prompts
  for confirmation by default, takes `--yes` to skip in
  automation. On next startup, `sc_discovery` re-populates the
  directory from on-chain metadata.

### Upgrade notes

Operators upgrading from v0.47.0 do NOT need to run
`clear-peer-directory`. The `sc_discovery::persist_multiaddr` fix
self-heals: on the next sc_discovery refresh (default 1-hour
cadence, or immediately on the first cold-start fan-out after
upgrade) any stale `pa:<peer_id> → multiaddr` row will be
overwritten with the correct value from the SC. The CLI command is
only needed when a node is in a stuck state and the operator wants
to force the fastest possible recovery without waiting for the next
refresh tick.

### Diagnostic playbook

See the new website tutorial
[Onion Transport (optional)](https://ogmara.org/tutorials/onion-transport.html)
and the updated `feedback_peer_discovery_pitfalls` operator memory
for the full peers=0 diagnostic ladder
(bootstrap-candidates → reachability → PEER_DIRECTORY staleness →
operator-hostname pollution).

## [0.47.0] - 2026-05-31

B1: channel-history reconciliation. Fresh nodes joining an
existing channel now backfill the missing history from peers
instead of waiting indefinitely for gossip to catch them up. The
mainnet-GA blocker on B1 is closed.

### Why

Before 0.47.0, the first `subscribe_channel(channel_id)` on a
fresh node left `CHANNEL_MSGS` empty. GossipSub propagates future
messages, but the historical content is gone — users on the fresh
node see a channel that "started" the moment their node first
subscribed, with no way to discover what was said before. v0.47.0
ships the cold-join backfill: on first subscribe-with-empty-index,
the node requests history from up to `[backfill] fanout` peers
concurrently, applies the first non-empty response through the
standard router pipeline (signature verify, dedupe, indexes), and
pages via cursor batches until the responding peer signals
`has_more = false`.

### Added

- **`/ogmara/<network>/channel-reconcile/1.0.0` libp2p protocol**
  — third request-response codec alongside the existing `sync` and
  `snapshot` codecs (`crate::network::behaviour`). CBOR encoding.
  45 s request timeout.
- **`crate::network::reconcile` module** — `ReconcileRequest` /
  `ReconcileResponse` wire types, `ReconcileCursor` opaque-to-the-
  wire paging cursor, server-side `ResponderLimits` (Arc<Mutex>
  with per-peer + per-(peer, channel) counters), `build_response`
  that scans `CHANNEL_MSGS` forward from cursor with window-filter
  + cap, `capped_response` for rate-limit fast path. 6 unit tests
  cover the rate-limit guards, cursor ordering, and capped-
  response shape.
- **`[backfill]` config block** (spec 1 §8.3): `enabled`,
  `max_age_days` (`u64::MAX` for archive mode), `fanout`,
  `server_max_concurrent_per_peer`, `server_max_concurrent_per_channel`,
  `max_envelopes_per_response`, `total_envelopes_cap`,
  `force_resync_if_stale_days`. 8 validator tests cover zero-value
  rejection paths and the disabled escape hatch.
- **`NetworkService::subscribe_channel` trigger**: on empty
  `CHANNEL_MSGS`, dispatches `ReconcileRequest`s to up to `fanout`
  shuffled candidate peers (gossip mesh first, fallback to
  connected peers). First non-empty non-`server_capped` response
  wins; sibling pending entries dropped.
- **`NetworkService::handle_reconcile_event`** — full server +
  client event handling. Server side: rate-limit, scan, send;
  client side: apply envelopes via `MessageRouter::process_synced_message`,
  continue paging on `has_more`.
- **Forward-compat wire fields**: `fingerprint` (Vec<u8>) and
  `epoch_root_known` / `epoch_root` (Option<[u8; 32]>) reserved for
  future range-based set-reconciliation and spec 14 epoch-anchor
  completeness proofs. v0.47.0 always sends empty / None;
  responders treat empty fingerprint as "bulk-send everything in
  window". Same wire protocol; future versions populate fields
  without breaking changes.

### Changed

- **`OgmaraBehaviour` gains a `reconcile` field** —
  `libp2p::request_response::cbor::Behaviour<ReconcileRequest,
  ReconcileResponse>`. Inbound support gated on `[backfill]
  enabled`; outbound always available so operators can still
  trigger backfills from peers even if they themselves disabled
  serving.
- **`NetworkService::new` signature gains `backfill_config:
  BackfillConfig`** — cloned at startup, drives both the trigger
  and the responder-side rate limits.

### Security

- **No fast-path bypass for backfilled envelopes.** Every received
  envelope routes through `MessageRouter::process_synced_message`
  — signature verify, msg_id dedupe, payload validation,
  `update_indexes`. A malicious responder cannot poison the local
  store; the worst they can do is waste the receiver's CPU.
- **Per-peer + per-(peer, channel) rate limits** on the responder
  side. RAII guard (`ResponderGuard`) releases counters on drop,
  including panic paths. Excess requests get a clean
  `server_capped = true` response, not a queue.
- **Hard ceiling on `max_envelopes_per_response`** (50 000) at the
  validator AND at the build_response surface. A misconfigured
  `usize::MAX` cannot OOM the responder.
- **Total envelopes per (peer, channel) session cap**
  (`total_envelopes_cap`, default 200 000) enforced through
  `ResponderLimits::add_served` — refuses subsequent paginated
  requests once cumulative envelopes-served exceeds the cap. Reset
  on process restart.
- **Randomised candidate selection**: candidates are shuffled
  before being capped at `fanout`, defeating any attempt to pin a
  fresh node to a malicious clique by controlling the gossip-
  mesh-peer ordering.

### Pre-tag audit-driven fixes

The code + security audit pipeline caught five issues before tag.
All fixed in the v0.47.0 commit, before any wire traffic ships:

- **Paging was structurally broken** (code-audit C1). The earlier
  implementation used `prefix_iter_cf` on every paginated request
  and then post-skipped the cursor — which returned the SAME first
  batch of rows every time, so a cold-join terminated after
  ~1000 envelopes regardless of channel size. Fixed by switching
  to `Storage::prefix_iter_cf_after`, which RocksDB-seeks to the
  cursor key in O(log N) and walks `cap` rows forward. Paging is
  now O(cap) per page regardless of depth, fixing the
  functional regression that would have made the release useless.
- **Private-channel history exfiltration** (security audit C1).
  `build_response` performed no membership check; any peer could
  request a private channel's full ciphertext history. Fixed by
  refusing every channel marked `channel_type = 2` in the CHANNELS
  CF — the responder returns `server_capped = true` with no
  envelopes (and no disclosure of whether the channel exists).
  Authenticated private-channel backfill stays on the existing
  `network::sync::PrivateChannelMessages` path, which carries the
  required `requester` + `proof` fields.
- **`total_envelopes_cap` was dead config** (security audit C2).
  The 200k per-(peer, channel) session cap was parsed, validated,
  and documented but never enforced. Fixed by adding a
  `served: HashMap<(PeerId, channel), u64>` field to
  `ResponderLimits` and gating `try_acquire` on the cumulative
  total.
- **Cross-channel smuggling** (security audit W1). A malicious
  responder could return envelopes for channel B in response to a
  request for channel A; the router would happily index them under
  B in our local CHANNEL_MSGS. Fixed by a payload-`channel_id`
  match check in `handle_reconcile_event` before each envelope
  reaches the router. Mismatches are dropped with a
  `cross_channel_dropped` counter in the per-batch log line.
- **Chain-scanner trigger bypass** (code audit W2). The
  chain-scanner-discovered channels arm called
  `Topics::subscribe_channel` directly, bypassing
  `NetworkService::subscribe_channel` and its backfill trigger.
  Fixed by routing through `Self::subscribe_channel` (idempotent
  via `reconcile_triggered`).

### Spec touches

- `docs/specs/01-protocol.md` §8.3 (new section): trigger,
  wire protocol, reserved fields, client/server behaviour, trust
  model, bandwidth profile.

## [0.46.9] - 2026-05-31

Onion transport — Phase 1. Ships the security-critical SOCKS5
dialer module (hand-rolled, with full security audit), the
`[network.tor]` config surface, inbound hidden-service listen
support, and the `setNodeMetadata` onion-advertisement
integration. Operators can now host a Tor hidden service and
advertise the onion multiaddr on chain; their nodes are
reachable by Tor-aware clients. Outbound onion dial (the libp2p
Transport composition for `/onion3/...` multiaddrs) is Phase 2,
shipping in v0.46.10.

### Why

Spec 13 §6.4's regulatory-resilience profile depends on operators
being able to publish onion-only multiaddrs and have nodes serve
inbound onion traffic. Before 0.46.9 the L2 node had no config
surface, no SOCKS5 wrapper, and no inbound onion listener — even
operators who set up Tor themselves had no way for the node to
participate in the onion overlay. v0.46.9 fills the gaps that
don't depend on the libp2p Transport-trait composition (which is
v0.46.10's larger refactor).

### Added

- **`[network.tor]` config block** (spec 13 §6.4): `enabled`
  (default `false`), `socks_proxy` (default `127.0.0.1:9050` —
  loopback-only enforced at config-load), `listen_onion_port`
  (loopback TCP port the hidden service forwards to),
  `listen_onion_hostname` (v3 onion address, 56 lowercase-base32
  + `.onion`), `advertise_onion_in_metadata` (opt-in append to
  `setNodeMetadata` calldata). 10 unit tests cover the validator
  paths (non-loopback proxy refused, v2 onion refused, non-ASCII
  hostname refused, advertise-without-hostname refused, outbound-
  only mode accepted, disabled-with-garbage-fields ignored).
- **`crate::network::tor`** — hand-rolled SOCKS5 dialer
  (`Socks5Dialer`) with audited security properties:
  - No DNS leak. RFC 1928 ATYP=0x03 (DOMAINNAME) — the `.onion`
    hostname is forwarded to the proxy as bytes; never resolved
    locally.
  - No IP fallthrough. Proxy unreachable / wrong-version /
    CONNECT-refused / handshake-timeout → `Err`; never falls back
    to a direct TCP connect.
  - Loopback-only proxy. Constructor refuses non-loopback
    addresses.
  - Bounded reads, fixed-size buffers; no attacker-controlled
    length feeds an unbounded allocation.
  - Connect (5s) and handshake (5s) timeouts wrap every wire-
    protocol round trip.
  - 10 unit tests covering empty / overlong / non-ASCII hostnames,
    proxy unreachable, wrong-version response, method refusal,
    CONNECT refusal, every ATYP variant in the reply, full
    handshake + byte-forwarding via a mock server.
- **Inbound onion listen path** in `network/mod.rs::new`. When
  `tor.enabled && !listen_onion_hostname.is_empty() &&
  listen_onion_port != 0`, the swarm listens on
  `/ip4/127.0.0.1/tcp/<listen_onion_port>` so the operator's Tor
  hidden-service forward terminates in the swarm and goes through
  the standard Noise / yamux pipeline.
- **`compute_onion_advertisement` helper** in `api/admin.rs`. Both
  the `node_metadata` admin endpoint and the metadata reconciler
  call it to append `/onion3/<stem>:<port>/p2p/<peer_id>` to the
  desired multiaddr list when the operator opts in.
- **Spec 13 §6.4.1** — complete operator workflow including
  `/etc/tor/torrc` snippets, the 56-char-base32 + `.onion`
  validation rules, the onion-multiaddr canonical format, the
  five SOCKS5-dialer audit invariants, and the v0.46.10 follow-up
  scope.

### Changed

- **`AppState` carries a `tor_config: TorConfig` snapshot** so the
  admin endpoint can render the desired-multiaddr list with the
  onion entry on every poll.
- **`MetadataReconciler::new`** signature gains a `tor_config:
  TorConfig` argument. The reconciler's per-tick desired list now
  includes the onion multiaddr when configured.

### Security

- **DNS leak prevention** is the headline SOCKS5 audit property —
  enforced by always using ATYP=0x03 and the absence of any
  IP-target overload on the dialer's public surface.
- **IP fallthrough refusal**: any proxy failure surfaces as `Err`;
  there is no `if let Err(_) = socks_connect { tcp_connect(...) }`
  path in the codebase.
- **Loopback-only SOCKS proxy** is enforced at TWO layers:
  `Config::validate` rejects non-loopback `socks_proxy` at
  config-load, and `Socks5Dialer::new` re-checks at construction
  time for in-process callers.
- **v3 onion hostname validation**: rejects non-ASCII, wrong
  length, non-base32 chars, missing port pairing. v2 onions are
  explicitly refused (deprecated by Tor in 2021).
- **Loopback-only inbound listen**: the inbound onion listener
  binds `127.0.0.1` only; even if the operator's Tor service
  forwards to a different port by mistake, the listener does NOT
  accept clearnet connections — the misconfigured service is what
  would carry them.

### Spec touches

- `docs/specs/13-node-discovery.md` §6.4.1 (new subsection):
  full onion-transport workflow + v0.46.9 scope + v0.46.10
  follow-up scope.

## [0.46.8] - 2026-05-31

B2: cross-node device-delegation propagation. The router now applies
incoming `DeviceDelegation` envelopes to the local device→wallet
identity map, and `POST /api/v1/devices/register` can publish a
wallet-signed envelope on the network-coordination gossip topic so
peer nodes pick up the same mapping. Mobile/web `@klv1...`
auto-complete and cross-node mention notifications now work for
devices registered on any single node, where previously they only
resolved on the registration host.

### Why

Before 0.46.8 the L2 node's `update_indexes` arm for
`MessageType::DeviceDelegation` was a no-op — the gossip topic
routing already directed delegations to `topic_network`, but the
receive-side persistence step was missing. As a result a device
registered on node A was invisible to node B until the device
itself signed a message that B happened to observe and route, at
which point B's `IdentityResolver::resolve` fall-through quietly
treated the device address as its own wallet. The two-sided fix
the mainnet-blockers plan tracks as B2 closes that gap.

### Added

- **`MessageType::DeviceDelegation` arm in `messages/router.rs::update_indexes`**.
  Derives the device address from `payload.device_pub_key`, looks up
  any existing claim for the `(wallet, device)` tuple, applies only
  when the envelope's `timestamp` is strictly newer than the stored
  `registered_at`, and writes via `IdentityResolver::register_device`
  (which already updates both the forward map and the reverse
  index atomically).
- **`signed_envelope_hex` optional field on `POST /api/v1/devices/register`**.
  When present, the server hex-decodes a wallet-signed
  `DeviceDelegation` envelope, validates it (msg_type =
  `DeviceDelegation`, author = the registered wallet,
  payload.device_pub_key derives to the registered device,
  full router pipeline including signature), and publishes it on
  the `/ogmara/{network}/v1/network` topic via the existing gossip
  bridge. The response surfaces a new `propagated: bool` field so
  clients know whether peers were notified.
- **`propagate_device_delegation` helper** in `routes.rs`: structural
  pre-checks (length cap 32 KiB hex, wallet binding, device binding,
  msg_type binding) before the router pipeline; logs decline reasons
  at `warn!` so operators see drift between local storage and
  network state.

### Changed

- **Local registration is still local-only when `signed_envelope_hex`
  is absent** — pre-0.46.8 SDK clients keep working at the original
  semantics. Migration is voluntary: only clients with wallet-key
  access (Klever Extension on desktop; K5 mobile flows that already
  collect the claim signature) gain cross-node propagation by
  populating the field.

### Spec touches

- `docs/specs/01-protocol.md` §3.10 `DeviceDelegationPayload`:
  documents the receive-side apply rules + the two propagation
  paths (envelope POST, gossip relay).
- `docs/specs/03-l2-node.md` §3.4: adds the
  `DeviceDelegation → topic_network` row to the API → GossipSub
  table; adds a B2 cross-node propagation block describing the
  `update_indexes` arm and the `signed_envelope_hex` convenience.

### Security

- **Wallet-binding check on publish path**: the server refuses to
  publish a `signed_envelope_hex` whose `author` does not match the
  registered wallet, blocking a malicious client from smuggling
  someone else's delegation through their own registration call.
- **Device-binding check on publish path**: the server refuses to
  publish a `signed_envelope_hex` whose payload `device_pub_key`
  does not derive to the registered device address, blocking
  cross-device smuggling under the same wallet.
- **MessageType-binding check on publish path**: only
  `MessageType::DeviceDelegation` envelopes are publishable through
  the convenience endpoint; anything else (chat, news, profile,
  etc.) is rejected before the router pipeline runs.
- **32 KiB hex length cap** on `signed_envelope_hex` defeats an
  unbounded body smuggle through the JSON layer.
- **Idempotency / replay defense**: timestamp-based monotonicity in
  the `update_indexes` arm prevents an attacker from re-applying an
  older delegation after a revocation. Same-wallet, same-device
  replays are silent no-ops; gossip dedup at the GossipSub layer
  handles the re-emission economics.

## [0.46.7] - 2026-05-31

B3: cross-node media fallback. When `/api/v1/media/:cid` misses the
local Kubo, the node now optionally fans out to SC-registered peers
and races their responses, with content verification via Kubo's
`add` (so a peer cannot substitute different content for the
requested CID). Closes the cross-node media correctness gap that
made historical attachments unreachable on fresh nodes.

### Why

Before 0.46.7, a fresh node serving a channel with historical media
returned 404 for any CID that was not yet local. The IPFS Bitswap
network would eventually pick it up on cold paths, but in practice
clients saw broken images for an indefinitely long warmup window.
The fix is structurally constrained: peer-fallback fetches go only
to SC-registered, anchoring, unpaused operators (strict trust set
per D2 of the mainnet-blockers fix plan), URLs pass an SSRF
classifier matching the v0.46.5 transport rules, and the returned
bytes are re-added through the local Kubo so the CID is verified
before any client sees them.

### Added

- **`[media]` config block** (spec 3 §3.3.1):
  - `peer_fallback_enabled` (default `true`) — master switch.
  - `peer_fallback_fanout` (default 3, cap 16) — parallel dials per fetch.
  - `peer_fallback_connect_timeout_secs` (default 5).
  - `peer_fallback_read_timeout_secs` (default 30).
  - `peer_fallback_global_concurrent` (default 16, cap 256) —
    global concurrent fan-out semaphore.
  - `peer_fallback_candidate_cache_secs` (default 300) — SC
    candidate-snapshot TTL.
- **`crate::api::media_fallback` module** with `MediaFallbackState`,
  `CandidateSnapshot`, `CandidateEntry`, `PeerDirectoryRecord`,
  `classify_api_endpoint`, `resolve_endpoint`, `resolve_endpoints`,
  `fetch_via_peers`. 7 unit tests cover the SSRF classifier
  (RFC1918, link-local incl. 169.254.169.254 metadata, ULA,
  CGNAT, IPv4-mapped IPv6, doc ranges, `.onion`, non-http schemes),
  the `PeerDirectoryRecord` expiry semantics with the 60s floor,
  and the JSON decoder.
- **`crypto::address_to_node_id`** helper — canonical klv1 →
  Base58(SHA-256(pubkey)[..20]) derivation, centralised so the SC
  → PEER_DIRECTORY bridge doesn't repeat the derivation inline.
- **`IpfsClient::add_and_verify_cid`** — adds untrusted bytes to
  the local Kubo via `/api/v0/add?pin=true&cid-version={0|1}` and
  hard-rejects any CID mismatch. CIDv0 (`Qm…`) and CIDv1
  (`bafy…`) are handled by version-matched add.
- **Spec 3 §3.3.1 + §3.3.2 + §3.3.3** — full documentation of the
  trust set, resource controls, content verification, SSRF
  classifier, and operator opt-out.
- **Spec 4 §4 cross-reference** — retrieval flow updated to
  reflect the new step between local-cache miss and Bitswap.

### Changed

- **`get_media` handler** branches on local-Kubo miss: if peer
  fallback is enabled and a candidate returns verified bytes, the
  response is served from those bytes (and inserted into the LRU
  for small files); otherwise the original 404 path is preserved.
  The local `get_size` failure path is downgraded from `warn!`
  (which fired on every cold-cache fetch) to `debug!` — the
  warning-level signal now comes from the post-fallback path so
  operators see real misses, not normal cache warmups.

### Security

- **SSRF classifier on peer URLs**: refuses non-routable IP
  literals (RFC1918, loopback, link-local incl.
  169.254.169.254, ULA, CGNAT, multicast, IPv4-mapped IPv6,
  RFC5737/RFC3849 doc ranges) and `.onion` hosts (until v0.46.9).
  Defense-in-depth on top of the SC-registration trust constraint.
- **Outbound `reqwest::Client` policy**: no redirects
  (`redirect::Policy::none()`); reqwest's default features do not
  enable `cookies`, so no cookie persistence is possible.
- **Content verification on every fallback hit**: the bytes are
  re-added to Kubo, which computes the CID from the bytes;
  mismatch is a hard reject. A hostile peer cannot poison the
  local store with content that does not match the requested CID.
- **`peer_fallback_candidate_cache_secs`** rejected at zero by
  the validator so an operator misconfig cannot hammer the SC RPC
  on every fallback request.

### Spec touches

- `docs/specs/03-l2-node.md` §3.3.1 (cross-node media fallback,
  full trust model + resource controls), §3.3.2 (peer-URL SSRF
  classifier), §3.3.3 (operator opt-out).
- `docs/specs/04-ipfs.md` §4 (retrieval flow step inserted +
  cross-reference to spec 3 §3.3.1).

## [0.46.6] - 2026-05-31

B4 GossipSub-propagation instrumentation: a new
`/admin/network/mesh-stats` endpoint, per-failure structured logging
upgraded from `warn!` to `error!`, cumulative publish-failure
counters partitioned by `PublishError` variant, and a new
`publish_failed_insufficient_peers` alert. No mesh-config change —
v0.46.6 is data capture; the proper fix is gated on this data and
ships in v0.46.10 per
`docs/planning/mainnet-blockers-fix-plan.md` step 6.

### Why

B4 (`docs/planning/mainnet-blockers-fix-plan.md`) is the asymmetric
GossipSub propagation observed on the Odroid ↔ prod testnet pair —
the operator's local node receives but never delivers, even though
both ends agree on a non-empty mesh. The previous publish-failure
path logged a single `warn!` with the error message and nothing
else: enough to know "something failed", not enough to determine
which mesh-config parameter is wrong. v0.46.6 captures the
peer-count + topic-subscriber-count + mesh-size triple at the
moment of failure and surfaces them both per-failure (in logs)
and cumulatively (via the new endpoint + counters).

### Added

- **`/admin/network/mesh-stats` endpoint** (spec 10 §9.5). Returns a
  snapshot of per-topic mesh size + subscriber count plus
  cumulative publish-failure counters partitioned by `PublishError`
  variant (`NoPeersSubscribedToTopic`, `AllQueuesFull`, other).
  Counters read live from `Arc<AtomicU64>`; topic snapshot refreshed
  every 30 seconds.
- **`AlertType::PublishFailedInsufficientPeers`** (spec 10 §9.2,
  severity Warning, condition name
  `publish_failed_insufficient_peers`). Fires from the gossip-rx
  publish path when the error is `NoPeersSubscribedToTopic`. Cooldown
  bounds re-fire so a chronically empty topic does not flood the
  alert log. `NodeAnnouncement` failures during cold start bump the
  counter but do NOT fire this alert (structurally expected before
  any peer connects).
- **`crate::network::mesh_stats` module**: `TopicMeshStats`,
  `MeshStatsSnapshot`, `PublishFailureCounters`. Shared between
  `NetworkService` (writer) and `AppState` (reader for the endpoint).
  Unit tests cover the four `PublishError` classification paths plus
  the `Arc<AtomicU64>` clone-shared semantics.
- **Operator runbook for B4 diagnosis** (spec 10 §9.5). Documents
  the `RUST_LOG="info,libp2p_gossipsub=trace"` filter for a 30-min
  bracketed capture window paired with mesh-stats snapshots.

### Changed

- **GossipSub publish-failure logging upgraded from `warn!` to
  `error!`** with `topic`, `connected_peers`, `topic_subscribers`,
  and `mesh_size` structured fields. Applies to the gossip-rx
  publish path (application data). The NodeAnnouncement publish
  path keeps its `debug!` level (cold-start failures are expected)
  but bumps the same counters for accurate stats.

### Spec touches

- `docs/specs/10-dashboard.md` §9.2 (new alert row) + new §9.5
  (mesh-stats endpoint + runbook).

## [0.46.5] - 2026-05-31

SC-driven bootstrap is now the primary boot path (spec 13 §4.2). The
legacy hardcoded `node.ogmara.org` seed list has been removed from
`default_bootstrap_nodes()`; fresh installs discover peers via the
on-chain registry (`getActiveNodes` + `getNodeMetadata`) without
needing any out-of-band peer-ID coordination.

### Why

The previous default baked a single `node.ogmara.org` operator into
every fresh install, creating a single point of failure and tying
mirror addition to a code release. The on-chain SC view surface
shipped in v0.4.0 / Phase 2 already exposes every registered
operator's multiaddrs with a 7-day anchor-recency filter — making the
hardcoded list redundant and harmful. From 0.46.5 the default
`bootstrap_nodes = []` triggers pure SC-driven discovery; operators
who want explicit fallback peers can populate the list as before; and
the new `[network.sc_discovery] enabled = false` toggle supports
isolated-subnet deployments for operators in regions where Klever
endpoints must not be queried (politically-resilient mode).

### Added

- **`[network.sc_discovery]` config block** — `enabled` (default
  `true`), `retry_interval_secs` (default `60`), `max_candidates`
  (default `5`). Controls the new SC-discovery primary boot path
  (spec 13 §4.2 + §4.3).
- **Isolated-subnet mode** — `enabled = false` together with a non-
  empty `bootstrap_nodes` list runs a protocol-compatible Ogmara
  mesh that is independently bootstrapped from the main network.
  The bootstrap-candidates API surface and the `sc_discovery`
  background task both honour this flag — no Klever SC views are
  called from the discovery path when isolated mode is active.
- **Cold-start retry loop in `sc_discovery`** — when
  `bootstrap_nodes = []` AND the peer book is empty AND a fan-out
  persists zero peers, the task retries every `retry_interval_secs`
  until at least one peer is found (or another discovery path
  produces one). Replaces the previous one-shot cold-start behaviour
  that could leave a fresh install stuck if the first SC call failed.
- **Transport-tag classifier** (spec 13 §4.5) —
  `chain::sc_views::classify_transport(&str)` returns one of
  `Clearnet`, `Onion`, `I2p`, `Unknown` from a multiaddr's protocol
  prefix. Surfaced as the new `transport` field on every
  `bootstrap-candidates` entry; dashboards can filter or surface a
  "high-resilience mode available" indicator based on the tag.
- **Config validator** — refuses to start when `bootstrap_nodes = []`
  AND `sc_discovery.enabled = false` (both-empty case — no way to
  discover peers). Surfaces the three supported modes in the error
  message.

### Changed

- **`default_bootstrap_nodes()` returns `Vec::new()`** (was a
  two-entry list pointing at `node.ogmara.org`). The default toml
  template now ships an empty `bootstrap_nodes = []`.
- **Auto-fill migration removed.** Configs from <0.27.2 that have
  `bootstrap_nodes = []` are no longer silently populated with the
  legacy seeds on each boot — empty is now the intentional default
  signalling pure SC discovery. Operators with an explicit legacy
  entry in their config.toml retain it (hybrid mode); operators who
  relied on the previous auto-fill transition into pure SC
  discovery on first 0.46.5 boot (the desired behaviour for the
  on-chain operator economy).

### Spec touches

- `docs/specs/13-node-discovery.md` §4.2 (tier 2 rewritten — no
  defaults, override semantics, multiaddr-must-include-`/p2p/`
  requirement, self-service mirror addition) and §4.3 (cold-start
  retry semantics for the empty-`bootstrap_nodes` case).

### Upgrade notes

- **Operators currently relying on the legacy `node.ogmara.org`
  auto-fill** (i.e., they never set `bootstrap_nodes` in their
  config) should ensure `klever.node_url` is set and reachable.
  Their node will discover peers via SC on first 0.46.5 boot.
- **Operators with hand-curated `bootstrap_nodes` lists** keep
  their current behaviour (hybrid mode). No config change needed.
- **Mirror operators** can now ship peer-ID changes without a code
  release — call `setNodeMetadata` with the new multiaddrs.

## [0.46.4] - 2026-05-18

Small-network anchor-verification opt-out, re-introducing v0.35's
`experimental_skip_anchor_verify` flag that was removed in v0.36.

### Why

Phase 3 made Klever anchor re-verification mandatory because in a
real multi-anchorer network it is the strongest defense against a
malicious snapshot producer. The receiver calls `getStateRoot(height)`
on the SC for each anchor in the snapshot — but `getStateRoot`
returns only the quorum-canonical root, and the SC promotes a
height's root to `canonical_anchor` only when `ANCHOR_QUORUM_MIN`
(=3) distinct anchorers have all submitted the same root for that
height.

On a single-anchorer testnet (or any deployment with fewer than 3
active anchorers) that precondition is **structurally
unsatisfiable**: production anchors at height H → SC records it in
`anchor_submission(H, anchorer)` ✓ but never promotes to
`canonical_anchor(H)` because the quorum size of 1 < 3.
`getStateRoot(H)` then returns `Anchor not found` for every recent
height. The receiver's anti-downgrade ratchet (audit Sec W1)
correctly refuses after >2 NotAnchored newer claims, and snapshot
bootstrap fails on every fresh node — a hard wall for any
small-network testing or initial mainnet rollout before quorum is
reached.

### Added
- **`[snapshot] experimental_skip_anchor_verify` flag** (default
  `false`). When `true`, the snapshot client short-circuits the
  Klever anchor-verification loop entirely. The remaining trust
  chain is **quorum agreement + per-chunk hash + Merkle re-rollup
  + producer Ed25519 signature** — what v0.35 shipped before Phase 3
  added the on-chain layer.
- **Loud `warn!` log** whenever the flag is true, naming the
  `manifest.block_height` and `last_verified_anchor_height` of the
  applied snapshot so operators always see they're running in
  trust-the-producer mode.
- **`cutoff_height` fallback to `manifest.block_height`** when
  skipping verification (vs. the verified-anchor-height that the
  Klever path returns). Chain scanner picks up from the snapshot's
  capture height.

### Changed
- **The "Anchor verification failed" warning** now mentions the
  flag explicitly so single-anchorer testnet operators don't have
  to grep the source to find the escape hatch: `… If you're on a
  single-anchorer testnet, this is expected because the SC requires
  3+ distinct anchorers to canonicalize. Set [snapshot]
  experimental_skip_anchor_verify = true to bypass.`
- **`default_toml()` and `ogmara.example.toml`** carry an inline
  comment block explaining the trade-off so operators can't enable
  this flag without understanding what they're giving up.

### Pairs with
- smart-contract is unchanged. `ANCHOR_QUORUM_MIN = 3` stays as-is.
  This patch is purely L2-side and lets the receiver explicitly
  trust the snapshot's producer-signed claims when on-chain quorum
  cannot exist by design.

## [0.46.3] - 2026-05-17

Small-network operator UX patch. Snapshot bootstrap requires
`quorum_min_peers` (default 3) reachable peers before it'll even
attempt the discovery probe. On a 2-node testnet or single-tenant
rollout that requirement can never be satisfied, so bootstrap just
silently never runs and the operator is left wondering why their
fresh node has no profiles / no device→wallet mappings. This patch
makes the failure mode visible and the recovery path obvious.

### Changed
- **Discovery-timeout warning now actionable.** [src/network/snapshot_client.rs](src/network/snapshot_client.rs)
  was already logging "not enough peers within discovery timeout"
  but with no hint what to do. The log now names the exact knob
  (`[snapshot] quorum_min_peers = 1`), explains the trade-off
  (giving up quorum-vote sybil resistance) and reassures that
  Klever anchor re-verification still applies regardless.
- **Non-fresh-DB skip log names the recovery path.** [src/node.rs](src/node.rs)
  logged "Snapshot bootstrap enabled but node is not fresh" without
  telling the operator how to make it fresh. Now spells out the
  data-dir / db-subdirectory wipe sequence, and mentions the
  `bootstrap_only_if_fresh = false` opt-in for the dangerous
  apply-over-existing path.
- **`quorum_min_peers` config comment** in both [src/config.rs](src/config.rs)
  (`default_toml()`) and [ogmara.example.toml](ogmara.example.toml)
  explains the small-network use case and the security trade-off
  inline. Documents that the anchor re-verification against Klever
  is what actually defends the chain, not the quorum size.

No runtime behaviour changes outside log text and config comments.
`default_toml()` ↔ `ogmara.example.toml` byte-for-byte equality test
still passes.

## [0.46.2] - 2026-05-17

Hotfix for the v0.37.0 partial-edit projection: the merged payload
was re-emitted with `rmp_serde::to_vec`, which encodes structs as
msgpack **arrays** (positional). The original (non-edited) post is
authored by the JS SDK using `@msgpack/msgpack`, which emits
**maps** (named fields). JS clients decode by name, so every
edited news post and edited chat message rendered blank in the UI
— title, content, tags, and attachments all read `undefined` —
even though the projection itself was correctly preserving the
field values.

### Fixed
- **Edit projection now re-emits the merged payload as a msgpack
  map.** `project_edited_payload` in `src/api/routes.rs` uses
  `rmp_serde::to_vec_named` for both `NewsPost` and `ChatMessage`
  branches. Rust clients continue to decode happily (rmp_serde
  accepts both map and array struct encodings); JS clients now see
  field names and render the merged title/content/tags/attachments
  exactly as they appear on never-edited posts. Symptoms before
  the fix on the desktop / web / mobile clients: every edited post
  loses its topic, body text, attachments, and tags after the
  client re-fetches. No on-disk migration needed — the projection
  runs at read time off the stored edit envelope, so the next
  request after this binary lands serves correct map-encoded
  bytes for every existing edit in storage.

### Added
- **Four regression tests in `edit_projection_tests`**
  (`src/api/routes.rs`):
  - `news_post_reencodes_as_msgpack_map_not_array` — first byte in
    fixmap range (0x80-0x8f) rather than fixarray (0x90-0x9f).
  - `news_post_named_roundtrip_preserves_every_field` — round-trip
    safety after the encoding swap.
  - `attachments_inner_struct_is_also_map_encoded` — guards
    against partial fixes that flip the outer struct but keep the
    nested `Attachment` as a positional array.
  - `chat_message_reencodes_as_msgpack_map_not_array` — same
    invariant for chat edits, which share the projection branch.

## [0.46.1] - 2026-05-17

Config discoverability + docker bootstrap UX patch. No runtime
behavior change — `serde(default)` on every field means existing
configs continue to load identically. Pure operator-UX fix
surfaced during v0.46.0 release prep: the default config emitted
by `ogmara-node init` and shipped as `ogmara.example.toml` was
missing several v0.45.0 / v0.46.0 sections, so operators using
docker or the `init` subcommand couldn't discover knobs like
`[anchoring.metadata] publish`, `[api] public_url` (required by
Phase D IPv6 auto-derive), or `[network.discovery]
max_peer_staleness_days`.

### Added
- **`Config::default_toml()` now includes every operator-tunable
  section** with sample values + inline comments explaining each
  knob. New sections / fields exposed (all existed in code with
  defaults; this is pure discoverability):
  - `[network.discovery] max_peer_staleness_days` (spec 13 §7)
  - `[ipfs]` media tuning fields: `media_cache_total_mb`,
    `media_cache_item_mb`, `media_handler_permits`,
    `media_per_ip_permits`, `media_max_tracked_ips`
  - `[api] public_url` (commented — operator-specific). Required
    by `[anchoring.metadata]` auto-derive (spec 13 §6.1). With
    v0.46.0 Phase D, supports bracketed IPv6 form
    `http://[2001:db8::1]:41721`.
  - `[api] trusted_proxies` (commented — reverse-proxy IP
    resolution per v0.42)
  - `[anchoring] pause_on_shutdown` (commented — spec 13 §6.3
    SIGTERM graceful-pause)
  - `[anchoring.metadata]` block with `publish = false` +
    `multiaddrs = []` and the auto-derive doc comment
  - `[alerts.telegram]` / `[alerts.discord]` / `[alerts.webhook]`
    backend blocks (spec 10 §9.4). Each ships `enabled = false`
    with commented env-var guidance for the secret field
    (`$TELEGRAM_BOT_TOKEN`, `$DISCORD_WEBHOOK_URL`) so operators
    don't accidentally put bot tokens / webhook URLs into the
    config file. Closes the same discoverability bug class this
    patch targets (caught by the Code Audit on the first draft).
- **`ogmara.example.toml` regenerated from `default_toml()`** —
  195 lines, single source of truth. New test
  `ogmara_example_toml_matches_default_toml` in `src/config.rs`
  enforces byte-for-byte equality so future `default_toml()`
  edits don't silently let the static example file drift.
  Regenerate when the test fails:
  `cargo run --release -- init -o ogmara.example.toml`
- **Docker auto-init entrypoint** (`scripts/docker-entrypoint.sh`):
  fresh containers without a mounted `ogmara.toml` now auto-run
  `ogmara-node init --output /etc/ogmara/ogmara.toml` on first
  start, so operators using the default `docker run ogmara/ogmara:l2-node-0.46.1`
  invocation get a working starter config without manual setup.
  Operators mounting their own config via `-v $(pwd)/ogmara.toml:
  /etc/ogmara/ogmara.toml:ro` see no change.
- **Two new config discoverability tests** in `src/config.rs`:
  `default_toml_includes_all_operator_tunable_sections` (every
  one of 22 `[section]` headers is present, including the new
  alert backends) and `default_toml_documents_v046_knobs`
  (sentinel field names are present so a future
  field-without-default_toml-update fails CI). Catches the exact
  class of bug this patch fixes.

### Changed
- **Dockerfile**: `chown` extended to `/etc/ogmara` (was only
  `/data`) so the auto-init entrypoint can write the config as
  the `ogmara` user. `ENTRYPOINT` changed to the new
  `docker-entrypoint.sh` wrapper. Docker run command in the
  Dockerfile header comment updated for the new auto-init flow.
- **Docker entrypoint readable-config check**: if a bind-mounted
  `/etc/ogmara/ogmara.toml` exists but isn't readable by the
  container's `ogmara` user (common footgun: host file owned by
  `root:root` without world-readable bit), the entrypoint now
  exits with a clear "config exists but is not readable by user
  X (uid N) — chmod a+r ./ogmara.toml on the host" message
  instead of letting the node fail with an opaque "Permission
  denied (os error 13)".

### Migration
- No config-format changes. Existing operators see no behavior
  change — `serde(default)` on every config field means missing
  knobs have always loaded with sensible defaults.
- Operators using docker who relied on the previous fail-on-
  missing-config behavior should mount their config explicitly:
  `docker run -v $(pwd)/ogmara.toml:/etc/ogmara/ogmara.toml:ro ...`.
  Without a mount the entrypoint will now auto-generate a default.
- Operators wanting to discover the full set of available knobs:
  run `ogmara-node init -o /tmp/full-config.toml` against this
  binary OR read the new `ogmara.example.toml` shipped with the
  release.

## [0.46.0] - 2026-05-17

Closes the spec 12 §5.x / spec 13 backlog deferred from 0.45.x plus the
UX and security-hardening observations from the v0.45.0 bake-in. Four
sub-phases (A: spec-13 completion, B: dashboard polish, C: secret
residency, D: IPv6 auto-derive) all passed the full audit pipeline
(Code + Security in parallel → Spec Compliance → Auditor) per
`docs/planning/l2-node-v0.46.0-plan.md`. 277 unit tests + 8 integration
tests green.

Spec 12 §2.8 + spec 13 §4.5 / §6.1 / §7 received clarifying amendments
during the Phase A/B compliance audits; no protocol breakage. Spec 10
§9.2 gains one new `metadata_drift_detected` alert row.

**A1 (multi-mirror default `bootstrap_nodes`) is held for 0.46.1 PATCH**
pending community-mirror coordination per plan R1. Until 0.46.1, the
single-DNS `node.ogmara.org` default still applies.

### Added
- **`bootstrap-candidates` REST union (spec 13 §4.5, Phase A2).** The
  endpoint now returns a union across tier 1 (`PEER_DIRECTORY` peer
  book) + tier 2 (`[network] bootstrap_nodes` config) + tier 3 (SC
  registry — already done in 0.44.0). Dedupes by `(peer_id, transport)`
  so TCP+QUIC variants of the same peer survive (SDK consumers want
  both transports to dial). Collisions across tiers resolved by:
  highest `last_anchor_at` wins (null treated as 0), SC > book >
  config on tie. Sort: non-null timestamps descending, then null
  entries by source-rank `[book, config]`. Capped at 256 total.
  Per-candidate `owner_address` field surfaced for SC-tier entries.
  Tier 1+2 entries continue to serve even when SC is unconfigured /
  failed / timed out, accompanied by `source_note` describing the SC
  condition (60s negative TTL for fast recovery, vs the 5min positive
  TTL when SC contributes).
- **1-hour metadata reconcile timer (spec 13 §6.1, Phase A3).** New
  `chain/metadata_reconcile.rs` background task that compares the
  desired effective multiaddr list against `getNodeMetadata(self)` on
  startup + every hour. **Detect-only**: no proxy signing (spec 12
  §6.2). On drift, writes a `MetadataDriftSnapshot` into shared state
  so `/admin/node/metadata` surfaces `drift_detected: bool` +
  `drift_detected_at: <unix>`, and fires the
  `metadata_drift_detected` info alert (cooldown bounded). Operator
  must click Publish in the dashboard to reconcile. Spawn-gated on
  `[anchoring] enabled = true && [anchoring.metadata] publish = true`.
  60s startup grace before the first tick avoids spurious alerts on
  freshly-registered nodes whose initial `registerNode` TX hasn't
  confirmed yet.
- **Dashboard drift banner (Phase A3).** Yellow banner appears in the
  on-chain metadata card when `drift_detected === true`, with relative
  "observed Xs ago" timestamp.
- **`metadata_drift_detected` alert taxonomy entry (Phase A4 + spec 10
  §9.2 amendment).** Info severity. Cooldown inherits from
  `[alerts.cooldown.seconds]` (default 300s); the natural 1-hour
  reconcile cadence dominates.
- **Split divergence panel (Phase B1, plan OPEN 5).** The pre-0.46.0
  `#anch-divergence-card` is split into `#anch-divergence-local-card`
  (second-person voice, gated strictly on `consec > 0`) and
  `#anch-divergence-network-card` (neutral voice, gated strictly on
  `divergence_escalated === true`). Pre-fix wording misattributed
  chain-history escalation to the local node when only the network
  condition was true (`escalated=true && consec=0` was the
  bake-in-observed case at low anchorer counts). Each card mounts and
  unmounts independently; either or both can be visible.
- **`pause_on_shutdown` restart-required cue (Phase B3, plan OPEN 3).**
  Yellow-border info note inside the pause card explaining that
  `[anchoring] pause_on_shutdown` changes require a full node restart.
  The doc-comment on the config field carries the same explanation
  with a cross-ref to spec 13 §6.3.
- **IPv6-literal auto-derive (Phase D1).** Operators on v6-only hosts
  can now set `[anchoring.metadata] publish = true, multiaddrs = []`
  and have the node auto-derive `/ip6/<addr>/tcp/<port>/p2p/<peer_id>`
  + the QUIC variant. Bracketed `[2001:db8::1]:port` form required in
  `[api] public_url`. Non-routable IPv6 (loopback, link-local
  `fe80::/10`, multicast `ff00::/8`, unspecified, IPv4-mapped) is
  silently dropped from the auto-derive output to avoid burning
  operator gas on an on-chain unreachable address (plan R5).
  Internal `HostKind { Dns, Ipv4, Ipv6 }` enum carries the parsed
  authority through `compute_effective_multiaddrs`.

### Changed
- **`bootstrap-candidates` cache semantics.** Successful responses
  still use the 5min positive TTL; degraded responses (SC missing or
  failed, tier 1+2 only) now use a 60s negative TTL so the upstream
  recovery loop is fast. The `source_note` field on degraded
  responses describes the SC condition. Spec 13 §4.5 amended to
  formally allow the 60s degraded TTL.
- **Publish button gating (Phase B2, plan OPEN 5).** Now gated on
  `!!data.set_calldata && data.in_sync === false` (strict `=== false`,
  so `null`/`undefined` "RPC unavailable" never enables). Tooltips
  explain the two disabled-but-set-calldata states.
- **Spec 13 §4.5 dedupe wording.** Was "Dedupes by peer ID";
  amended to "Dedupes by `(peer_id, transport)`" with TCP/QUIC
  rationale. Plan OPEN 4 resolution. No protocol change — the
  implementation always reflected the new wording; the spec catches up.
- **Spec 13 §7 filter applicability.** Clarifies that timestamp /
  wallet-dependent filters (pause, staleness, empty-metadata, self)
  apply only to SC-tier entries; tier 1 (peer book) and tier 2
  (config) are not subject to them. Implementation always behaved this
  way; spec catches up.
- **Spec 12 §2.8 `isDivergenceEscalated` view doc.** Added "Dashboard
  scope" paragraph clarifying that operator-facing dashboards SHOULD
  surface the view only for `latest_canonical_height` — historical
  escalation at non-latest heights is queryable via the same view but
  is out-of-scope for operator-level UI (Phase B Spec Compliance N2).

### Fixed
- **Auto-derive accepts IPv6.** Previously `extract_host_from_url`
  rejected bracketed `[::1]`-style hosts, forcing v6-only operators
  to set `multiaddrs` explicitly. Now accepted (with non-routable
  filtering).
- **Local card cross-reference.** The divergence local card body now
  cites spec 12 §2.8 + §6.1 (was §6.1 alone — §2.8 is where the
  escalation flow is actually defined).

### Security
- **`AnchoringConfig.wallet_key` wrapped in `secrecy::SecretString`
  (Phase C1, spec 13 §6.3 follow-through).** Type changed from
  `String` → `Option<secrecy::SecretString>`. Source-field residency
  is now bounded by `SecretString::Drop` (zeroize on drop) rather
  than living for the whole `Config` lifetime. `Debug` redacts to
  `<configured>` / `<none>`; `Serialize` is intentionally not
  implemented (the field cannot round-trip through any config-dump
  output). Custom field deserializer preserves backwards compat
  with existing `wallet_key = ""` (treated as absent) and
  `wallet_key = "deadbeef..."` (wrapped) operator configs — no
  TOML format change. The v0.45.0-era `unsafe { as_mut_vec ... }`
  manual zeroize hot-loop in `node.rs` is GONE; `SecretString` Drop
  replaces it. New dependency: `secrecy = "0.10"` (bumped from
  plan's 0.8 per Latest-Crates rule — 0.10 has a different API
  surface, see [docs/planning/l2-node-v0.46.0-plan.md](../docs/planning/l2-node-v0.46.0-plan.md)
  C1.1 row for details).
- **Raw-key intermediate buffer zeroize (Phase C audit N2).** Both
  `Vec<u8>` (from `hex::decode`) AND `[u8; 32]` (from `try_into`)
  now explicitly zeroized after `SigningKey::from_bytes()` at BOTH
  derivation sites: the anchor-wallet resolver in `Node::run` AND
  the sibling `load_or_generate_key` site. `SigningKey` itself is
  `ZeroizeOnDrop` per ed25519-dalek 2.x.
- **`bootstrap-candidates` tier-2 length cap (Phase A audit W1).**
  `gather_config_candidates` now caps tier 2 at 256 entries (same as
  tier 1's `PEER_DIRECTORY` cap). An operator misconfig with a 100k-
  entry `bootstrap_nodes` list would previously have allocated 100k
  `CandidateEntry` objects through `merge_candidates` before the
  final 256-truncate.
- **Multiaddr sanitisation tightened to printable ASCII only (Phase
  A audit N2).** `sanitize_multiaddr_str` now rejects bytes ≥ 0x80
  uniformly across all three tiers. Libp2p multiaddrs are ASCII per
  spec (DNS uses Punycode for IDN, /p2p/ is base58, /onion3/ is
  lowercase base32); permitting bytes ≥ 0x80 would let a hostile SC
  publish multiaddrs containing bidi-override / zero-width / RTL
  marks that render deceptively in operator UIs.
- **Corrupt-row `pa:` peer-book entry skip (Phase A audit W2).**
  `gather_book_candidates` now `continue`s when a row's `pa:`-stripped
  key doesn't decode as UTF-8 (was: silently emitted the multiaddr
  with `peer_id: None`, which weakened the dedupe contract). Corruption
  signals drop rather than degrade.

### Deferred to 0.46.1
- **Multi-mirror default `bootstrap_nodes`** (spec 13 §4.2 / plan A1).
  Blocked on community-mirror coordination — needs ≥3 independent
  operator-controlled DNS hostnames + libp2p peer IDs. Current
  default remains the single-DNS `node.ogmara.org` pair unchanged.
  Re-evaluate when mirrors are ready per plan R1 cut criteria.

### Migration
- No config-format changes. Operators upgrading from 0.45.x do not
  need to edit `ogmara.toml`.
- `[anchoring] wallet_key = "deadbeef..."` continues to work
  unchanged — the SecretString migration is transparent.
- Operators currently running with `publish = true, multiaddrs = []`
  on an IPv4 or DNS host see no change. v6-only operators can now
  drop their explicit `multiaddrs` entry (auto-derive will work).

## [0.45.1] - 2026-05-17

Hotfix discovered during v0.45.0 bake-in (Test 4 sc_discovery stall
trigger). Auto-derived multiaddrs from `[anchoring.metadata]
publish = true` + empty `multiaddrs` omitted the `/p2p/<peer_id>`
suffix, which caused `sc_discovery::persist_multiaddr` to reject
every candidate at the consumer side ("multiaddr lacks /p2p/<peer_id>;
skipping"). End effect: tier 3 (on-chain) discovery was broken for
ANY operator using auto-derive — the documented happy path of
spec 13 §6.1.

Pre-fix bake-in observation: Odroid's cold-start fan-out fetched 7
candidates from `getActiveNodes`, fetched their metadata, then
persisted zero. The stall trigger fired correctly at +60s (security-
hardened threshold-2 floor working), fetched the same 7 candidates,
persisted zero again. Connectivity recovery via SC was effectively
disabled.

### Fixed
- `compute_effective_multiaddrs` now appends `/p2p/<self_peer_id>`
  to both auto-derived TCP and QUIC variants (spec 13 §6.1 compliance).
  Empty peer_id is surfaced as `auto_derived=true, effective_multiaddrs=[]`
  so the dashboard can render "publish enabled but peer_id missing"
  rather than pushing a /p2p-less multiaddr.
- `AppState` gains `network_peer_id: String` (base58 form), captured
  from `NetworkService::local_peer_id()` post-construction.
- Existing tests updated; new `effective_multiaddrs_auto_derive_missing_peer_id`
  guards the empty-peer-id branch.

### Migration
- Operators currently published with v0.45.0 auto-derived multiaddrs
  (missing `/p2p/`) should re-publish after upgrading to v0.45.1.
  Existing published entries can be replaced via the dashboard's
  "Clear on-chain metadata" → "Publish multiaddrs" round-trip, or by
  calling `setNodeMetadata` with the new TCP+QUIC+/p2p form.

### Security
- **Privacy implication of auto-derive** (Security Audit W1 note):
  Now that auto-derived multiaddrs include `/p2p/<peer_id>`, the
  on-chain `getNodeMetadata` view exposes a *wallet ↔ libp2p peer_id*
  binding readable by any chain observer without ever dialing the
  node. Before v0.45.1 the same binding existed but was only learnable
  via active dial + Identify. This is load-bearing for tier 3
  discovery (and matches spec 13 §6.1's intent), but operators who
  require *wallet/peer-id unlinkability* must keep
  `[anchoring.metadata] publish = false` and rely on tier 1+2
  discovery only. The first-class privacy profile defined in spec 13
  §6.2 (non-publication) is unchanged and remains the way to opt
  out of the binding entirely.

## [0.45.0] - 2026-05-16

Network-resilience operator surface (spec 12 Phase 2 + spec 13).
Bundles every consumer-side feature of the resilience pack that SC
v0.4.0 introduced: dashboard pause/resume, on-chain metadata
publication, sc_discovery stall trigger, discovery-source tracking,
and a new public `bootstrap-candidates` REST endpoint for SDK clients
and new nodes.

This release fulfills the four CHANGELOG-flagged deferred items from
v0.44.0 ("Known Limitations" + "Deferred to 0.45.0"): stall trigger,
discovery-source map, bootstrap-candidates REST, and metadata
publication. Also adds the v0.45.0 row of spec 12 §5.2 — the first
node-side SC-signing path (SIGTERM `pauseNode`) is opt-in and
security-audited.

### Added
- `[anchoring.metadata]` config block (spec 12 §2.10):
  - `publish` (bool, default false). Opt-in flag.
  - `multiaddrs` (list, default empty). When empty + `publish = true`,
    auto-derives `/dns4/<host>/tcp/<listen_port>` (or `/ip4/…`) from
    `[api] public_url` + `[network] listen_port`.
- `[anchoring] pause_on_shutdown` (bool, default false; spec 13 §6.3).
  When enabled together with `wallet_key`, the SIGTERM handler signs
  + broadcasts a `pauseNode` TX before exit. Bounded 45s shutdown
  window in `Node::run` so the pause TX gets time to broadcast
  (covers the 4-step Klever RPC chain — nonce, send, decode,
  broadcast — each with a 15s reqwest timeout). First node-side
  SC-signing path — `submit_pause_for_shutdown` reuses the same
  signed-invoke pipeline as `perform_anchor` (extracted into a
  shared `submit_signed_sc_invoke` helper). SIGTERM-initiated pauses
  always carry the fixed reason `"graceful-shutdown"` so consumers
  can distinguish auto-pauses from operator-initiated ones.
- `[network.discovery] max_peer_staleness_days` (default 7; spec 13
  §7). Drops `getActiveNodes` candidates older than this from the
  dial set and the `bootstrap-candidates` response.
- SIGTERM signal handler in `Node::run` (Unix only). Previously only
  SIGINT/Ctrl+C triggered graceful shutdown; systemd / docker stop
  send SIGTERM, so the prior code path skipped the graceful pause
  flow entirely.
- New admin endpoints (calldata-returning; dashboard signs via the
  Klever extension, the node never sees a private key):
  - `GET  /admin/node/metadata` — publish state, configured vs
    effective vs on-chain multiaddrs, in-sync indicator,
    pre-built `setNodeMetadata` / `unsetNodeMetadata` calldata.
  - `GET  /admin/node/pause-status` — live `isNodePaused`,
    pause-on-shutdown config, wallet-key-configured flag, pause +
    resume calldata.
  - `POST /admin/node/pause` — returns `pauseNode` calldata.
  - `POST /admin/node/resume` — returns `resumeNode` calldata.
- New public REST endpoint (spec 13 §4.5):
  - `GET /api/v1/network/discovery/bootstrap-candidates` — paginated
    SC-derived bootstrap candidates with their multiaddrs +
    last-anchor timestamps, sorted by recency. 5-minute cache,
    no-auth, `public, max-age=300` for HTTP caches.
- Discovery-source tracking (spec 13 §4.1):
  - 4-value `DiscoverySource` enum (`book` / `config` / `sc` /
    `runtime`) attached to every `ConnectedPeerInfo` at
    Identify::Received time.
  - Cross-task `Arc<RwLock<HashSet<PeerId>>>` shared with
    `sc_discovery::ScDiscovery` so peers it persists this session
    classify as `sc`.
  - `/admin/metrics/peers` adds per-row `source` and a `by_source`
    summary.
- sc_discovery stall trigger (spec 13 §4.3 third trigger): 60s
  post-startup, if `NetworkService` has observed zero successful
  Identify events, sc_discovery fires an out-of-cycle `fan_out_once`.
  Counter shared via `Arc<AtomicU64>`.
- `/admin/node/registration` extended with `divergence_consecutive`,
  `divergence_escalated`, `divergence_escalated_threshold` so the
  Anchoring tab's new escalated-divergence panel renders without a
  second round-trip.
- Dashboard Anchoring tab — three new sub-sections (spec 12 §4.2
  update): on-chain metadata card with publish/clear buttons, pause
  / resume card with state pill and buttons, escalated-divergence
  panel (hidden unless consecutive > 0 or chain reports escalated
  for the latest canonical height).
- Dashboard Network tab — peer-source pill column on the connected
  peers table + per-tier summary above it.

### Changed
- `AnchoringConfig.wallet_key` doc-comment notes the on-disk
  requirement when `pause_on_shutdown = true`.

### Deferred
- Multi-mirror bootstrap defaults (spec 13 §4.2). `default_bootstrap_nodes()`
  still returns the single `node.ogmara.org` pair pending the
  community-mirror peer-ID coordination. Will land in 0.46.0
  alongside the seed-host launch comms.
- IPv6 host auto-derivation in `[anchoring.metadata]` (operators on
  v6-only hosts must set `multiaddrs` explicitly). Tracked for 0.46.0.
- `bootstrap-candidates` response is **SC-only** in 0.45.0. Spec 13
  §4.5 mandates a union across tier 1 (peer book), tier 2 (config),
  and tier 3 (SC). The book + config tiers will be added in 0.46.0
  once the persisted-peer-book schema gains a stable `peer_id ↔ multiaddr`
  mapping for export. Workaround: clients fall back to the same
  `[network] bootstrap_nodes` defaults the node uses.
- 1-hour `[anchoring.metadata]` reconciliation timer (spec 13 §6.1
  "compares its desired list against the on-chain `getNodeMetadata`
  on each startup and on a 1-hour timer"). Dashboard surfaces the
  diff on every load, but no background task drives auto-republish
  yet. Tracked for 0.46.0.
- Divergence-panel framing on the Anchoring tab. When the network's
  `last_canonical_height` is stuck at a historically-escalated height
  (e.g. with < 3 active anchorers, the chain can't advance canonical),
  the panel correctly reports `divergence_escalated = yes` but the
  second-person wording ("Your node submitted a state root that
  disagreed") incorrectly attributes the divergence to the operator's
  local node. v0.46.0 will split the panel into a strictly-local
  "Your node disagreed" section (gated on `consec > 0`) and a
  neutral "Network divergence history at height H" section for the
  chain-state read.

### Security
- `submit_pause_for_shutdown` is the first feature where the node
  signs a SC TX rather than the dashboard signing client-side. Threat
  model: the `wallet_key` (configured via `[anchoring] wallet_key` or
  `OGMARA_ANCHOR_WALLET_KEY`) lives in process memory for the
  lifetime of `StateAnchorer` — same as the anchor loop — only when
  `pause_on_shutdown = true`. Operators who want the key scoped to
  the anchor loop only must keep `pause_on_shutdown = false` (the
  default). The shutdown invocation carries the fixed reason
  `"graceful-shutdown"` as the SC's `reason: ManagedBuffer` argument
  — no caller-provided or attacker-controlled input is signed.
- **Wallet-key residency:** the local hex-string variable holding
  the decoded key in `Node::run` is now zeroized after `SigningKey`
  is derived (was not in 0.44.x). The `self.config.anchoring.wallet_key`
  source field is still process-resident for the lifetime of the
  node — operators who require strict secret hygiene should use the
  `OGMARA_ANCHOR_WALLET_KEY` env var (transient, never read back)
  rather than the config file. Full `SecretString`-based handling
  of the `Config` field is tracked for 0.46.0.
- **sc_discovery stall trigger** requires `>= 2` distinct Identify
  events within the 60-s window before suppressing the SC fan-out
  (was: `> 0`). Prevents a single hostile peer that completes
  Identify quickly from pinning a freshly-started node in a 1-peer
  adversarial partition with itself (Security Audit W1).
- **`bootstrap-candidates`** sanitizes SC-returned multiaddrs before
  emitting (rejects entries > 256 bytes or containing control
  characters). Defense against a future SC bug or hostile chain
  returning oversized payloads that downstream SDK consumers might
  render unsafely.

## [0.44.1] - 2026-05-16

Hotfix: `chain/sc_views::vm_query_multi` (formerly `vm_hex_call_multi`)
now uses the correct Klever RPC endpoint for `MultiValueEncoded<...>`
view returns. Discovered during the SC v0.4.0 testnet bake-in (see
[docs/testing/v0.4.0-bake-in-runbook.md](../docs/testing/v0.4.0-bake-in-runbook.md)
Test 2 diagnostic).

### Fixed
- `getActiveNodes`, `getNodeMetadata` (and any other `MultiValueEncoded`
  view) now decode their full return payload. Previously they silently
  returned an empty result because:
  - The helper called `/vm/hex`, which truncates multi-value returns to
    the first emitted ManagedBuffer's bytes (only correct for scalar
    single-value views).
  - The response parser then looked for `.data.data` as a JSON array
    and got a string, falling through to `unwrap_or_default()` → empty.
  - End effect: `sc_discovery::fan_out_once` saw zero candidates
    regardless of registry size; `getNodeMetadata` returned an empty
    list for every operator regardless of publication state.
- New endpoint: `/vm/query`. Returns `data.data.returnData` as an array
  of base64-encoded byte strings (one per emitted value, with
  zero-length payloads encoded as empty strings — preserved as empty
  `Vec<u8>` on the consumer side).
- Helper renamed `vm_hex_call_multi` → `vm_query_multi`; response type
  renamed `VmHexMultiResponse` → `VmQueryMultiResponse`; `items` field
  type changed `Vec<String>` (hex-encoded) → `Vec<Vec<u8>>` (raw bytes).
- New decode helper `decode_u64_be_bytes(&[u8]) -> u64` for u64 values
  consumed from `vm_query_multi`. Existing `decode_u64_be(&str) -> u64`
  stays for `/vm/hex` scalar callers.
- Surfaces SC `require!` failures via `returnCode` + `returnMessage`
  in the inner JSON; previously only top-level `.error` was checked.

### Tested
- `getActiveNodes` curl against testnet SC v0.4.0 returns 8 entries
  (4 with non-zero `lastAnchorAt`, 4 with zero — matches the bake-in
  test wallet state at the time of patching).

### Notes for operators
- **No SC change required** — SC v0.4.0 was correct all along. Only
  the l2-node consumer was hitting the wrong endpoint. Restart the
  l2-node after upgrading the binary; sc_discovery will pick up the
  fix on its next refresh tick (≤ 1h) or immediately on cold-start.
- After restart, expect to see `sc_discovery: persisted N multiaddrs
  from SC registry` in the logs (where N > 0 if any registered
  operator has published metadata), followed by the
  `bootstrap_sc_fallback_used` info alert.

## [0.44.0] - 2026-05-16

Spec 12 Phase 2 consumer-side integration + spec 13 on-chain peer
discovery (tier 3 of the bootstrap layering). Requires smart-contract
v0.4.0 live on the target Klever network — calls into views that don't
exist on SC v0.3.x. Spec 12 §5.2 LN2.1 + LN2.2 + LN2.6 + LN2.7.

### Added

#### Spec 12 Phase 2 SC consumer surface ([`src/chain/sc_views.rs`](src/chain/sc_views.rs))
- `is_divergence_escalated(height)` — checks the SC's `divergenceEscalated` flag for a height.
- `get_escalated_threshold(height)` — returns the snapshotted `max(ANCHOR_QUORUM_MIN + 1, node_count/2 + 1)` threshold.
- `is_node_paused(address)` — checks the SC's `nodePaused` flag.
- `get_node_last_anchor_at(address)` — returns the `block_timestamp` of the address's most recent successful `anchorState`. Drives spec 13 §7 client-side staleness filtering.
- `get_node_metadata(address)` — returns the published multiaddr list. Opaque ManagedBuffer entries — caller parses.
- `get_active_nodes(offset, limit)` — paginated registry view returning `(address, last_anchor_at)` tuples. Limit ≤ 64 (capped SC-side).
- New `ActiveNode` struct + `vm_hex_call_multi` helper for `MultiValueEncoded<...>` view returns (the prior scalar-only `vm_hex_call` couldn't decode array payloads).

#### Spec 13 §4.3 tier-3 SC peer discovery ([`src/network/sc_discovery.rs`](src/network/sc_discovery.rs)) — NEW MODULE
- `ScDiscovery` background task spawned alongside `NetworkService`. On startup, if the persisted peer book has < 3 entries, immediately fans out to the on-chain registry. Then runs a 1h-cadence steady-state refresh to keep the book aligned with operator churn.
- Each run: pages `getActiveNodes` (up to 256 total entries), filters by `lastAnchorAt < (now - 7d)` and `isNodePaused`, fetches `getNodeMetadata` per candidate, parses multiaddrs, persists to `PEER_DIRECTORY` under the existing `pa:` prefix.
- After persisting, sends a reconnect-trigger signal so `NetworkService` calls `dial_persisted_peers()` out-of-cycle (vs. waiting up to 30s for the next periodic bootstrap tick).
- Constants exposed: `BOOTSTRAP_SC_FALLBACK_BOOK_THRESHOLD = 3`, `BOOTSTRAP_SC_REFRESH_INTERVAL = 1h`, `MAX_SC_DISCOVERY_TOTAL = 256`, `PEER_STALENESS_THRESHOLD = 7 days`.

#### Alert taxonomy extensions ([`src/notifications/alerts.rs`](src/notifications/alerts.rs))
- `AnchorDivergenceResolved` (info) — fires when the divergence-watcher observes that a previously-divergent height has gained an on-chain resolution via the SC's hybrid quorum (kind=1 escalated quorum OR kind=2 deterministic tiebreak). Observability signal, not action. Spec 12 §5.4.
- `BootstrapScFallbackUsed` (info) — one-shot per startup, fires when `sc_discovery` successfully persists ≥ 1 new multiaddr from the on-chain registry. Confirms the SC-fallback tier engaged. Spec 12 §5.4 (canonical taxonomy) + spec 13 §9.3 (cross-spec ref).
- New `AlertEvent` + `AlertEventSender` cross-task event channel. AlertEngine's `run` loop now `select!`s on either the 30s interval tick (threshold evaluation) or the events channel (one-shot event fires from background tasks). Same cooldown applies, so a burst of events still deduplicates within `cooldown.seconds`.
- `AlertEngine::event_channel()` constructor for upstream channel pre-allocation — sender goes to background tasks that must start before AlertEngine itself (the state anchorer is constructed before the alert engine).

#### Spec 12 Phase 2 hybrid-aware divergence-watcher ([`src/chain/anchoring.rs`](src/chain/anchoring.rs))
- `StateAnchorer::poll_divergence_resolutions` — runs at the start of each `check_divergence` tick. Walks `divergence_observed` (heights where we previously observed a mismatch) and queries `isDivergenceEscalated` + `getCanonicalAnchor`. When the SC reports a resolution, fires `AnchorDivergenceResolved` (info) and removes the entry from tracking.
- `divergence_observed: HashSet<u64>` field on `StateAnchorer`, capped at `MAX_DIVERGENCE_OBSERVED = 1000` with LIFO eviction.
- `alert_event_tx: Option<AlertEventSender>` field on `StateAnchorer` for firing event-driven alerts; new arg on `StateAnchorer::new`.

### Changed
- **`query_klever_state_root_at` now calls `getCanonicalAnchor`** instead of the legacy `getStateRoot` shim (spec 12 §5.2 LN2.7). Function name retained for caller stability — most callers read this as "query Klever for what root it has at this height", which is still accurate just against the hybrid-aware view. Body now delegates to `chain::sc_views::get_canonical_anchor`. Pre-v0.3 heights become invisible to snapshot bootstrap verification; this is intentional and documented (all live nodes are post-v0.3 by the time 0.44.0 deploys).
- `NetworkService::run` gains an `sc_reconnect_rx: mpsc::Receiver<()>` parameter. The `tokio::select!` loop adds a new arm that calls `dial_persisted_peers()` when sc_discovery signals fresh entries. Existing callers in `node.rs` updated.
- `AlertEngine::new` signature changed: now takes `events_rx` as a third argument (was 2-arg). Channel creation lives in `AlertEngine::event_channel()`.
- `is_node_registered` view doc-comment updated to reflect SC v0.4.0 collapse of the dual-OR (only consults `registered_node` now; legacy `authorized_anchorer` allowlist is gone).
- `get_node_count` view doc-comment updated for same reason.
- Admin endpoint `registration_source` classifier: the `"legacy"` branch is documented as unreachable against SC ≥ 0.4.0 but retained as defensive scaffolding (full removal scheduled for 0.45.0 alongside dashboard State B′ cleanup).

### Removed
- Unused `encode_u64_minimal_hex` from `chain/anchor_verify.rs` (and its test) — the function is now centralized in `chain/sc_views.rs` since the anchor-verify path delegates to `sc_views::get_canonical_anchor`. Anchor-verify's `outcomes_compare_correctly` test retained.

### Deferred to 0.45.0 (paired with dashboard work)
- Discovery-source tracking (`book | config | sc | runtime` 4-value session-time map per spec 13 §4.1). Requires invasive `NetworkService` instrumentation that overlaps the dashboard UI work; both ship together in 0.45.0.
- `GET /api/v1/network/discovery/bootstrap-candidates` REST endpoint (spec 13 §4.5). Same rationale — its main SDK consumers (`sdk-js`, `sdk-rust`) ship after the dashboard surface is finalized.

### Security
- `sc_discovery` paused-filter is server-side only via `getActiveNodes` (single SC, single source of truth — a per-candidate `isNodePaused` recheck was dropped per Code Audit W1 / Security Audit N2 as redundant RPC load with no security benefit).
- `sc_discovery::persist_multiaddr` enforces the 256-entry `PEER_DIRECTORY` cap (Security Audit W1 — prevents a Sybil registry attacker from crowding out organically-learned peers via setNodeMetadata refresh churn).
- SC-supplied multiaddr strings are logged via `?` (Debug) formatting so newlines / control chars cannot forge log entries (Security Audit W2).
- `get_node_metadata` caps returned entries at 16 (2× SC's spec-level cap of 8) and bails on oversized payloads — defense in depth against future SC bugs or hostile RPC (Security Audit N1).
- `sc_discovery` skips parse-failed multiaddrs at debug log level (no panic, no propagation).
- Alert event channel sized to 1024 (matches `MAX_DIVERGENCE_OBSERVED`) so a burst of divergence resolutions can be drained without dropping events (Security Audit N3).
- `try_send` to the alert events channel never blocks the divergence-watcher or `sc_discovery` — if the channel is full or the engine is disabled, events drop silently (with a debug log).
- `MAX_DIVERGENCE_OBSERVED = 1000` cap on the tracked-divergence HashSet bounds memory if Klever RPC stalls and many heights enter divergence without resolution. Lowest-numbered-height eviction (with a known limitation for backfilled snapshots — Security Audit N4).

### Notes for operators
- **Requires smart-contract v0.4.0 live** on the target network. Deploying 0.44.0 against an SC ≥ 0.3.x but < 0.4.0 will cause sc_discovery to fail on `getActiveNodes` (logged at debug, fan-out aborts) and the hybrid-aware divergence-watcher to fail on `isDivergenceEscalated` (same). Functionally degrades to v0.43.4 behavior — anchoring continues, just without on-chain peer discovery or hybrid-resolution observability.
- The seed-node SPOF mitigation kicks in IMMEDIATELY for fresh nodes that have a peer book with < 3 entries. Existing nodes with healthy peer books defer to the 1h refresh cadence.
- `bootstrap_sc_fallback_used` (info) alert fires ONCE per startup window — its appearance in the alerts log/dashboard is the operational confirmation that SC discovery actually engaged.

### Known limitations
- **Stall-trigger not implemented** (spec 13 §4.3 calls for a third trigger when tiers 1+2 produce zero successful Identify within 60s). Current implementation only wires cold-start (`book < 3`) + 1h periodic — a node with ≥3 stale unreachable peer-book entries waits up to 1h before its first SC fan-out. Acceptable for current operator pool (testnet bake-in); revisit in 0.45.0 alongside dashboard work.
- **Per-address `getNodeMetadata` cache not implemented** (spec 13 §4.3 suggests 5-min cache). With 1h refresh cadence × ≤ 256 candidates per run, total view-call load is ≤ ~256 calls/hour — well within Klever RPC budgets without caching. Add only if a future scope bumps cadence.
- **Pre-v0.3 snapshot heights become invisible** to bootstrap verification after the LN2.7 `getStateRoot → getCanonicalAnchor` switch. Intentional per spec 12 §5.2 — all live nodes are post-v0.3 by the time this release deploys.

## [0.43.4] - 2026-05-16

Completes the v0.43.0 scaffold — `anchor_divergence` alert is now
**live**, and `/admin/node/registration` reports real local
`anchor_count` / `canonical_count`. Originally slotted as v0.43.1 in
spec 12 §5.2; the three intervening patches (.1 network routing,
.2 buildTransaction shape, .3 State B′) all consumed earlier
PATCH slots first.

### Added
- **`StateAnchorer::check_divergence`** — background watcher built into the existing anchor loop. Every 5 minutes (independent tick alongside the anchor interval) walks the node's pending-submission queue and resolves each entry by querying `getCanonicalAnchor(height)`:
  - **Match** → reset consecutive-divergence counter to 0, bump lifetime canonical counter, drop entry.
  - **Divergence** → bump consecutive counter, log warn, drop entry.
  - **Not yet canonical** → keep entry for the next tick.
  - **RPC error** → keep entry, log debug, retry next tick.
- **`StateAnchorer.pending_submissions: VecDeque<PendingSubmission>`** capped at `MAX_PENDING_SUBMISSIONS = 100` (≈4 days at the default 1h anchor interval). Overflow drops oldest with a warn so the operator notices a long Klever RPC outage.
- **Shared counters** plumbed via `Arc<AtomicU32>` / `Arc<AtomicU64>`:
  - `AppState.anchor_divergence_counter` — consecutive divergences (alert-driving).
  - `AppState.anchor_canonical_counter` — process-local lifetime canonical matches.
  - Both written by the StateAnchorer, read by the MetricsCollector (divergence into snapshot) and the admin endpoint (canonical into JSON).
- **`/admin/node/registration`** `anchor_count` field now populated from `Storage::get_self_anchor_status(node_id)` (RocksDB scan of `ANCHOR_BY_NODE`). Null on storage error, not zero — so the dashboard doesn't misreport on a transient failure.
- **`/admin/node/registration`** `canonical_count` field now populated from the shared `Arc<AtomicU64>` counter. Resets across node restarts — process-local by design; documented in spec 12 §3.2.

### Changed
- `MetricsSnapshot.anchor_divergence_count` is now live (was always 0 in v0.43.0–v0.43.3 scaffolding). The `anchor_divergence` alert will actually fire when the counter crosses `anchor_divergence_consecutive` (default 2).
- `StateAnchorer::new` signature gains two `Arc` parameters for the shared counters. Internal callers (node.rs startup, in-file test) updated. No public API change beyond the constructor.
- `perform_anchor` is now `&mut self` (was `&self`) so it can push to `pending_submissions` on success — no behavioral change in the TX flow, just lets the watcher see what we anchored.

### Security
- Divergence watcher closes the spec 12 §6.1 alert loop — wrong-root quorum (3 colluding anchorers forging a canonical root) is now detectable by every honest node, surfaced as `anchor_divergence` critical alert. Mitigation remains off-chain (operator inspection); slashing is still future work.
- Pending-submission queue cap means a sustained Klever RPC outage cannot inflate node memory unboundedly.

### Operator notes
- The default 5-minute divergence-check cadence means the alert fires within ~5 min of a real divergence — fast enough for operator response, slow enough that Klever RPC load stays bounded (≤ 1200 view calls/hour per node worst-case).
- `canonical_count` resets to 0 on each node restart. If you want a persistent counter, scrape the dashboard JSON to your own time-series store. Cross-restart persistence is deferred — process-local was the simpler honest implementation.

## [0.43.3] - 2026-05-16

UX fix for operators authorized under the pre-v0.3.0 contract.

The dashboard previously showed "Already registered" + an Unregister
button for operators in the SC's deprecated `authorized_anchorer`
allowlist, because the `isNodeRegistered` view OR's the two registries
together. Clicking Unregister then VMUserError'd with "Not registered"
because `unregisterNode` only manages the v0.3+ map. Confusing.

### Added
- **`registration_source`** field on `/admin/node/registration`: one of `"v3"` (in the permissionless v0.3+ registry), `"legacy"` (only in the deprecated `authorized_anchorer` allowlist, carried over from the pre-v0.3 contract state), or `"none"` (not registered anywhere). Derived from `isNodeRegistered` + `getNodeRegisteredAt` (5th view call, added concurrent to the existing 4 via `tokio::join!`).
- **`registered_at`** field — unix timestamp from `getNodeRegisteredAt`, or `null` if not in the v0.3+ registry.
- **Dashboard State B′** ("Legacy authorization detected"). Renders when `registration_source === 'legacy'`. Suppresses the broken Unregister button and offers a **Migrate to v0.3 registry** button that runs the same `registerNode` flow — after migration the operator is in BOTH registries, can self-unregister, and gains the full v0.3+ UX. Existing legacy anchoring keeps working throughout.

### Changed
- Dashboard state machine now branches on `registration_source` (with inline fallback derivation for forward-compat with cached-JS-against-newer-backend deployments).

### Operator notes
- If you see State B′ in the dashboard: your address is in the legacy allowlist (most likely transferred from the pre-v0.3 contract state). The migrate button is the recommended path — one TX to add yourself to the v0.3+ registry, then full self-service.
- If you want to fully remove a legacy entry without migrating, the contract owner runs: `koperator sc invoke <addr> removeAnchorer --args address:klv1... -k <owner_pem> -n https://node.testnet.klever.org --await -s`.

## [0.43.2] - 2026-05-16

Second hotfix to v0.43.0 — the dashboard's `kleverWeb.buildTransaction`
call shape was wrong (guessed at the API instead of mirroring the
verified Ogmara web client + appscan KApp reference). After v0.43.1
correctly routed SC TXs to testnet, the testnet node returned 400 on
`/transaction/send` because the TX shape itself was malformed; the
extension's internal parser then choked on the 400 response with
"Cannot read properties of undefined (reading 'type')".

### Fixed
- **`registerNodeOnChain` + `unregisterNodeOnChain`** now call `kleverWeb.buildTransaction` with the **verified** Klever extension signature:
  - Contract entry: `{ type: 63, payload: { scType: 0, address, callValue } }` (was `{ type: 7, scType, address, callValue, data }` — three fields in the wrong place).
  - Call data: `[btoa('registerNode')]` as a SEPARATE second argument (was inside the contract object as `data: ['registerNode']`).
  - `callValue`: `{ KLV: amount.toString() }` when non-zero, else `{}` (was `{ KLV: 0 }` — numeric, never empty).
  - The hex value `type: 63` matches the Klever protocol's `TransactionType.SmartContract`.
- Dropped the speculative "retry with single object" fallback in the build step — the correct shape works on the first try.

Pattern verified against `web/src/lib/klever.ts:226-230` and `appscan-web/js/rating.js:129-136`. Saved to the project knowledge base so this isn't re-debugged in the next Klever extension caller.

## [0.43.1] - 2026-05-16

Hotfix to v0.43.0 — node registration was unusable because the dashboard
never told the Klever extension which network to target, so SC TXs
defaulted to mainnet (where the contract doesn't exist) instead of the
node's actual network.

### Fixed
- **Klever network mismatch on registration.** The Klever extension's `kleverWeb.provider` is read at `initialize()` time; without setting it the extension defaults to mainnet. `registerNodeOnChain` / `unregisterNodeOnChain` in `dashboard.html` now call a new `applyKleverProvider(network)` helper before `initialize()`, pointing the extension at the testnet or mainnet endpoints depending on the node's configured network. Failure manifested as `POST https://node.mainnet.klever.org/transaction/send 400 (Bad Request)` followed by the extension's internal "Cannot read properties of undefined (reading 'type')" parse error.
- **`/admin/node/registration`** now returns `klever_network` (`"testnet"` / `"mainnet"`) so the dashboard JS can route the extension correctly without parsing the node URL.

### Changed
- **"0 KLV" UX in the registration call-to-action.** When the contract owner hasn't set a registration fee yet (the SC's default is empty / zero), the dashboard now says "**Free registration** (the contract owner has not set a fee). You only pay the standard Klever TX gas." instead of the literally-correct-but-confusing "One-time fee: **0 KLV**". When the fee view RPC fails (`fee === null`), it falls back to "Fee currently unavailable (couldn't reach Klever)."

### Operator notes
- If you want to charge the recommended **100 KLV** registration fee on your contract, the owner wallet should call `setNodeRegistrationFee` post-deploy: `koperator sc invoke <contract_address> setNodeRegistrationFee --args u64:100000000 -k <owner_pem> -n https://node.testnet.klever.org --await -s`. Without this step, registration is free (which is fine for testnet bring-up).

## [0.43.0] - 2026-05-16

Spec 12 Phase 1 (node side) — paired with smart-contract `0.3.0`.

The node now refuses to enter its anchoring loop until the operator's
anchorer wallet is registered on-chain via the new permissionless
`registerNode` endpoint, and the embedded dashboard gains an
**Anchoring** tab that walks the operator through the one-time
registration with their Klever extension wallet. Quorum (3-anchorer
agreement on a `(height, root)` pair) is now the source of canonical
truth.

### Added
- **`chain/sc_views.rs`** — Klever VM view-call clients for the new SC v0.3.0 surface: `is_node_registered`, `get_node_count`, `get_node_registration_fee`, `get_node_registered_at`, `get_canonical_anchor`, `get_latest_canonical_height`. Reuses the established `/vm/hex` POST pattern with safe encoding helpers; bool/integer/`ManagedBuffer` decoding fully tested.
- **Startup registration check** in `chain/anchoring.rs::run` (spec 12 §3.1) — calls `isNodeRegistered` for the node's anchor wallet; if `false`, logs a clear warning with the wallet address and re-polls every 60 s instead of entering the anchor loop blind. Shutdown-aware so the node still exits cleanly during a poll wait.
- **`GET /admin/node/registration`** (spec 12 §3.2) — wallet-authenticated admin endpoint returning `{wallet, registered, fee_klv, fee_klv_raw, contract_address, network_node_count, quorum_min, last_successful_anchor, anchoring_configured}`. Issues the three view calls concurrently via `tokio::join!`; partial failures degrade the payload rather than failing the request.
- **Dashboard Anchoring tab** (spec 12 §4) — new top-level tab positioned after Alerts. Educational collapsible block, network-health row (registered nodes / latest canonical / quorum threshold), node status panel (anchorer wallet with copy button, registration state, last anchor, smart contract), and a state-driven action area:
  - State A (`enabled = false`): config-pointer message, no on-chain action.
  - State B (enabled, not registered): "Register node on-chain" button — runs the Klever-extension build / sign / broadcast flow with a **hard wallet-alignment guard** (refuses to register when the extension address ≠ the node's anchorer address, no "register anyway" path), then polls `/admin/node/registration` every 3 s for up to 60 s until status flips.
  - State C (registered, no anchors yet): "Awaiting first anchor" status with secondary unregister option.
  - State D (registered + anchoring active): compact "Active ✓" status with secondary unregister option.
- **`anchor_divergence` alert** (spec 12 §6.1, spec 10 §9.2) — new `AlertType::AnchorDivergence` (Critical) with `anchor_divergence_consecutive` threshold (default 2) and `MetricsSnapshot.anchor_divergence_count` field. Alert taxonomy + threshold scaffolding ships in 0.43.0; the live divergence-watcher task that compares submitted roots against `getCanonicalAnchor` once each height has had time to canonicalize lands in 0.43.1.
- **Klever node URL** plumbed onto `AppState` as `klever_node_url` so admin handlers can issue SC view calls without reaching back into config.
- **`StateAnchorRecord.anchorer`** — per-anchor attribution (`#[serde(default)]` for backwards compatibility with pre-upgrade records).

### Changed
- **Chain event scanner** now extracts the TX `sender` as the `anchorer` for every `stateAnchored` event and persists it on `StateAnchorRecord`. Call-data parsing in `chain/parser.rs` is unchanged because `anchorState` call args didn't change in SC v0.3.0; the new event-topic ordering is only a concern for separate event-topic parsers (which this codebase doesn't use), so the chain scanner stays compatible without further surgery.
- **Dashboard tab bar** appends "Anchoring" after "Alerts" — previously: Overview | Network | Storage | Messages | Alerts.

### Internationalization
- Anchoring tab strings live in a single `ANCH_STRINGS` const at the top of the JS module so a future dashboard-i18n refactor (planned post-0.43) can extract them under a `dashboard.anchoring.*` namespace without touching DOM logic. v0.43 ships English-only (the dashboard frontend doesn't yet have an i18n layer; clients/desktop/mobile already cover all 7 languages).

### Security
- Wallet alignment **hard guard** in the dashboard registration modal — wrong-wallet registration is impossible by design (would burn 100 KLV and leave the node still unregistered).
- Registration TX signing happens entirely in the Klever extension; the node never sees the operator's private key (matches the user-registration flow in the desktop / web clients).
- New admin endpoint exposes the anchorer wallet, so it sits behind the existing wallet-auth middleware (same trust model as `state_latest`, `peers`, etc.).

### Compatibility
- **Requires smart-contract ≥ 0.3.0** for the new view calls. Against an older contract, the startup registration check fails view-call-with-error (logged, retried), so the node spins in the "waiting for registration" loop until the contract is upgraded — a clear operator signal that the contract upgrade is the next step.
- Snapshot bootstrap continues to work unchanged across the upgrade thanks to the SC's `getStateRoot` shim (canonical-first / legacy-fallback).

## [0.42.0] - 2026-05-15

### Added

- **DashMap overflow cap on the per-IP media limiter.**
  Closes a memory-exhaustion vector flagged after v0.41: between the
  5-minute background sweeps, an attacker rotating through millions
  of source /24s could inflate the `DashMap<IpAddr, Arc<AtomicUsize>>`
  to hundreds of MB (each /24 bucket left a zero-counter entry after
  its fast-rejected acquire). v0.42 adds a hard cap on the tracked-IP
  map; on overflow the limiter runs an opportunistic inline sweep, and
  if still full, new (untracked) buckets get **`503 Service Unavailable`
  + `Retry-After: 300`**. Existing buckets continue to be served
  normally — legitimate clients are never displaced by an unrelated
  flood.
- **`IpfsConfig::media_max_tracked_ips`** — new tunable, default
  `65,536` (≈ 10 MiB resident at worst-case fill). HARD reject zero
  (would 503 every new client); HARD reject ceilings above 16M
  entries (≈ 2.4 GiB resident — clearly a typo).
- **`RejectReason::CapacityExceeded`** variant on `PerIpSemaphore`,
  mapped to 503 + Retry-After in the media handler.
- **`api.trusted_proxies` config field** — list of CIDRs/IPs trusted
  to forward client identity in `Forwarded` / `X-Forwarded-For`
  headers. Loopback (127.0.0.0/8, ::1) remains implicitly trusted;
  add CDN/edge ranges here for multi-hop CDN deployments.
- **RFC 7239 `Forwarded` header support** alongside `X-Forwarded-For`.
  Preferred over XFF when present (more precise; supports
  bracketed IPv6 + port + obfuscated identifiers per RFC).
- **Right-to-left trust walk** for chain resolution
  (`src/trusted_proxies.rs`). Matches the standard pattern in
  Nginx `ngx_http_realip_module` and Apache `mod_remoteip`: walk
  the forwarding chain from rightmost to leftmost, skipping
  trusted-proxy entries; the first untrusted address is the real
  client (or closest unspoofable intermediate). Strictly more
  secure than the v0.41 leftmost-trust scheme — a malicious
  intermediate can no longer fabricate the leftmost entry to
  impersonate any IP.
- **`If-Range: <HTTP-date>` form** on the media endpoint, alongside
  the existing ETag form (RFC 7233 §3.2). Matched at second
  resolution against the cache entry's `last_modified` timestamp.
  Clients that resume a partial download by date (rather than ETag)
  now get a proper 206 instead of falling back to a full 200.
- **`Last-Modified` header** on cached media responses. Records
  when the node first cached the CID. CIDs are content-addressed
  (immutable), so on cache eviction + re-fetch the value updates
  — clients that see a different `Last-Modified` after eviction
  fall back to a fresh 200 (correct per RFC 7233 §3.2).
- **`httpdate` dependency** (v1.0) for RFC 7231 HTTP-date
  parsing/formatting.

### Changed

- **Client-IP resolution semantics changed from leftmost-trust to
  rightmost-untrusted-walk.** With the default empty `trusted_proxies`,
  a multi-hop `X-Forwarded-For: client, proxy1, proxy2` now resolves
  to the rightmost untrusted entry (`proxy2`) rather than the leftmost
  alleged client. This is a security fix: pre-v0.42, a malicious
  intermediate could forge any leftmost IP and bypass per-IP rate
  limiting / media permits.

  **Operators with multi-hop CDN setups must add their CDN/edge IPs
  to `api.trusted_proxies` to recover the original-client resolution.**
  Single-Apache-on-loopback deployments are unaffected because the
  chain has only one entry.

- **`CachedMedia` struct** gained a `last_modified: SystemTime` field.
  Set on cache fill; consumed by `serve_from_cached` for `Last-Modified`
  emission + `If-Range` date matching.
- **`serve_from_cached` signature** now takes the full request
  `HeaderMap` instead of a pre-computed `Option<&str>` range value,
  since `If-Range` matching must run against the cache entry's
  `last_modified` (which the caller doesn't know).
- **`resolve_client_ip` moved to `crate::trusted_proxies`** (top-level
  module) so `config.rs` can call its parse-validate from both bin
  and lib compilation contexts. The `routes.rs` wrapper is now a
  thin extractor that reads `Forwarded` + `X-Forwarded-For` from
  the `HeaderMap` and forwards to the canonical resolver.

### Security

- The leftmost-trust → rightmost-untrusted-walk change closes a
  forgery vector that was present (but unexploitable in the
  single-proxy default deployment) since v0.41 introduced XFF trust.
  Multi-hop and CDN-fronted deployments are now strictly safer.
- DashMap overflow cap caps the worst-case resident memory of the
  per-IP limiter at roughly `max_tracked_ips × ~150 bytes` regardless
  of attack traffic. With defaults that's ≈ 10 MiB.
- `Forwarded` parsing follows RFC 7239 strictly: obfuscated
  identifiers (`_abc123`) and the literal `unknown` are silently
  skipped, not honored as IP claims.

### Notes

- `admin_auth.rs` retains its own loopback-only XFF trust; it does
  NOT consult `api.trusted_proxies`. Aligning the two trust surfaces
  is tracked for a follow-up release. Admin endpoints are
  loopback-restricted by default, so the divergence is not a
  current attack surface — but operators running admin auth from
  off-host shouldn't expect `trusted_proxies` to apply there yet.

## [0.41.0] - 2026-05-15

### Added
- **Per-IP concurrent-permit sub-cap on the media endpoint.**
  Closes the single-IP DoS surface flagged by the v0.39 audit
  (W-1 security). Pre-0.41, a single client IP could grab all 32
  global `media_handler_permits` with slow requests and lock out
  every other client — `tower_governor` caps requests per minute
  but not concurrent in-flight permits, so a slow-loris-style
  attack stayed under the rate limit while monopolizing the
  endpoint. v0.41 adds a per-IP sub-cap (default **4 of 32**) so
  one IP can never hold more than its share.
- **`IpfsConfig::media_per_ip_permits`** — new tunable, default `4`.
  HARD reject zero (would 429 every request); SOFT clamp when
  larger than `media_handler_permits` (no effect — sub-cap can't
  exceed global). Operators can tune in `ogmara.toml` without
  recompile.
- **`PerIpSemaphore` primitive** in `src/api/media_limiter.rs`.
  Wraps a global `tokio::sync::Semaphore` plus a
  `DashMap<IpAddr, Arc<AtomicUsize>>` for per-IP tracking. Acquire
  checks the per-IP cap FIRST (cheap, no await) before queueing on
  the global pool — an attacker burning through their per-IP cap
  never takes global queue slots, so legitimate traffic stays
  responsive even under attack. Per-IP entries are reaped by a
  background sweep task; counters are reference-counted so a
  permit dropped after a sweep correctly decrements the same
  counter (no race-induced under/overflow).
- **`429 Too Many Requests` with `Retry-After: 5`** when the
  per-IP cap is exceeded. The retry hint helps honest burst
  clients (multi-tab browsers, page-load racing) back off
  gracefully.
- **Secure X-Forwarded-For resolution.** `resolve_client_ip`
  follows the same trust boundary as `admin_auth.rs`: XFF is
  trusted ONLY when the TCP peer is loopback (Apache fronting us
  on the same host). A non-loopback peer's XFF is ignored —
  otherwise any remote client could spoof their IP to bypass the
  per-IP cap.

### Apache deploy
No new config required. Apache's `mod_proxy_http` sets
`X-Forwarded-For` automatically when proxying (`ProxyPass` does
this by default since 2.4). The L2 node correctly parses and
trusts this header now. If you're running the node directly
exposed (no reverse proxy), the peer SocketAddr is used directly
— XFF spoofing is impossible.

### Tests
- **8 new `PerIpSemaphore` unit tests** covering single-IP cap,
  rejected-acquire-doesn't-consume-global, permit-drop releases
  slots, sweep removes zero-counter entries, sweep keeps active
  entries, sweep/acquire race safety, distinct-IPs each get own
  cap.
- **8 new `resolve_client_ip` security tests** locking the
  loopback-only XFF trust boundary, including the critical
  `resolve_ip_ignores_xff_when_peer_is_remote` regression test.
- **3 new config-validation tests** for `media_per_ip_permits`
  (hard reject zero, soft clamp when > global, defaults pass).

### Tuning notes
The default per-IP / global ratio is 4/32 = 1/8. For deployments
expecting:
- **Many distinct light users** (e.g. public-facing nodes): keep
  the default. Most browsers hold ≤ 4 concurrent connections to
  the same host.
- **Few power users with many tabs**: bump `media_per_ip_permits`
  to 8 or 12.
- **Heavy embedding sites (websites that proxy media through
  their own backend)**: their IP looks like a single client to
  us — bump `media_per_ip_permits` to match their concurrency
  pattern, OR have them proxy through their own caching layer.

### Migration
Zero-change for existing operators. The new field has a sane
default; pre-v0.41 `ogmara.toml` files continue to work
unmodified. The migration from v0.40.1's
`AppState.media_semaphore` → v0.41's `AppState.media_limiter` is
internal — no external API changes.

### Security hardening (audit-driven)
The v0.41 audit pass surfaced three critical issues that landed
in this release before tagging:

- **Background sweep task now actually runs.** The
  `spawn_sweep_task` function was defined but never called from
  `node.rs`, which meant the per-IP DashMap grew unbounded under
  an IP-rotating attacker (every distinct IP that ever hit the
  endpoint left a permanent entry, even after its counter hit
  zero). `node.rs` now spawns the sweep on startup with a 5-minute
  interval, wired into the node's shutdown signal.
- **Cancellation safety via RAII guard.** The per-IP counter
  increment between `fetch_add` and the global `acquire_owned`
  await is now owned by a `PerIpReservation` guard. If the
  request future is dropped (HTTP/2 RST_STREAM, client
  disconnect) while parked on the await, the guard rolls back
  the increment on Drop. Pre-fix, repeated cancellations could
  inflate a target IP's counter to its cap with zero permits
  actually held — permanent 429 until the next sweep.
- **IPv6 prefix bucketing (`/64`) + IPv4 `/24` collapse.** The
  initial per-IP keying used exact `IpAddr` values, which is
  trivially bypassed on IPv6: a typical end-user has a `/64`
  allocation (2^64 source addresses) and could rotate through
  them faster than the sweep could clean up, defeating both the
  per-IP cap AND the memory bound. v0.41 now buckets by routing
  prefix: IPv4 `/24` (typical residential ISP allocation, 256
  hosts) and IPv6 `/64` (RFC 6177 minimum end-site allocation).
  IPv4-mapped IPv6 (`::ffff:a.b.c.d`) collapses to the IPv4
  bucket for dual-stack listener correctness.

Plus three warnings:

- **IPv4-mapped IPv6 loopback recognized.** On dual-stack Linux
  listeners (bound to `::`), incoming IPv4 connections arrive as
  `::ffff:127.0.0.1`. Plain `IpAddr::is_loopback()` returns false
  for that form — so a same-host Apache talking to a v6-bound
  node would have had XFF silently ignored and every client
  funneled into one bucket. Fixed via `is_loopback_canonical()`
  helper.
- **`debug_assert!` on `PerIpPermit::drop`** catches counter
  underflow regressions in test builds (a future refactor
  constructing a permit without a corresponding `fetch_add`
  would wrap to `usize::MAX` and permanently lock the bucket).
- **Tests expanded** for the audit fixes: `ip_to_bucket_zeroes_low_bits`,
  `ipv4_24_subnet_shares_per_ip_slot`,
  `ipv6_64_subnet_shares_per_ip_slot`,
  `ipv4_mapped_ipv6_collapses_to_ipv4_bucket`,
  `cancellation_safety_rolls_back_per_ip_counter`,
  `resolve_ip_handles_ipv4_mapped_ipv6_loopback`.

### Deployment notes

- **Reverse proxy must run on the same host** for the per-IP
  cap to work. The XFF trust boundary requires the TCP peer to
  be loopback (Apache/nginx on `127.0.0.1` or `::1`). If your
  proxy runs on a separate LAN host, all clients will appear to
  the node as the proxy's LAN IP — bucketing into one shared
  slot. Tracked for v0.42: `trusted_proxies` config field.
- **CDN trust is transitive.** If a CDN (Cloudflare, Fastly)
  sits in front of Apache: client → CDN → Apache → node. The
  XFF chain is `client, cdn`; we take the leftmost entry as the
  real client. This is correct IF the CDN is trusted to set XFF
  honestly. A remote client that bypasses the CDN and sends a
  spoofed XFF directly to Apache would still get caught — Apache
  sees the remote peer as non-loopback and the node never reads
  the spoofed XFF. So as long as the CDN is the only path to
  Apache, trust is intact.
- **Sweep interval is 5 minutes.** Under sustained IP-rotation
  attack, the DashMap can grow between sweeps to roughly
  `(attack_rate × 300s)` entries (~9 MB per 100k req/s × 5min).
  Bounded by host memory. v0.42 will add a hard cap with
  overflow-bucket spillover.
- **`Forwarded` (RFC 7239) header is NOT consulted.** The
  per-IP limiter reads `X-Forwarded-For` only. This is fine for
  Apache, nginx, and HAProxy in their default configs (all emit
  XFF). Some Caddy configurations emit only the RFC 7239
  `Forwarded: for=...` form — those need to be explicitly told
  to also emit XFF, or the per-IP cap collapses every request
  into the proxy's loopback bucket. Tracked for v0.42.

## [0.40.1] - 2026-05-15

### Fixed
- **Upgrade-time crash on pre-0.40 production configs.** v0.40.0's
  `Config::validate` hard-rejected `media_cache_item_mb >
  max_upload_size_mb` and `media_cache_item_mb >
  media_cache_total_mb`. The new field's default is 16 MiB; any node
  whose existing `[ipfs] max_upload_size_mb` was lower (e.g. the
  production testnet node at `max_upload_size_mb = 10`) failed
  validation at startup, exited 1, and the binary couldn't run at
  all until the operator manually added a `media_cache_item_mb`
  override to their TOML. `cargo build` happily produced a binary
  that wouldn't start.

  Fix: those two cross-field checks now AUTO-CLAMP the offending
  value with an `eprintln` warning, instead of bailing. Items that
  exceed `max_upload_size_mb` can't enter the system at upload time
  anyway — the cache cap being slightly higher was always harmless
  for runtime; treating it as a hard error was a misjudgement on
  my part.

  HARD rejects retained for values that actually break runtime:
  zero permits (deadlocks), zero cache caps (degenerate),
  oversized values (re-introduces the v0.39 DoS vector).

### Tests
- 9 new validation tests in `config::tests` covering the hard
  rejects and the new soft-clamp regression. The clamp test
  (`validate_clamps_item_to_max_upload_instead_of_failing`)
  reproduces the exact `[ipfs] max_upload_size_mb = 10` /
  `media_cache_item_mb = 16` combination that broke production.

### Lesson learned
Defaults for new config fields must be chosen so they pass
validation against EXISTING (smaller-than-default) production
configs. A cross-field check that's correct for `default vs
default` can still reject `default vs lower-bound user value` —
that's a regression, not a guard.

## [0.40.0] - 2026-05-15

### Added
- **Media handler tunables are now config-driven.** Three new fields
  in `IpfsConfig`, with defaults matching the v0.39 hardcoded values:
  - `media_cache_total_mb` (default 256) — total LRU weight
  - `media_cache_item_mb` (default 16) — per-item cache cap
  - `media_handler_permits` (default 32) — concurrent handlers
  Operators can now tune these in `ogmara.toml` without a recompile;
  existing TOMLs continue to work unchanged (all fields are
  `#[serde(default)]`). Resource-constrained nodes can lower the
  values; high-throughput nodes can raise them.
- **`If-Range` support** (RFC 7233 §3.2). Clients resuming a partial
  download can send `Range: bytes=N-` plus `If-Range: "<etag>"`; if
  the ETag still matches the current resource, we return 206
  Partial Content. If it doesn't, we ignore the Range and return the
  full body so the client can rebuild from scratch. For
  content-addressed CIDs the ETag is the CID itself, so a match is
  guaranteed for the same content — this is mostly defensive
  correctness against future ETag schemes.
- **`src/lib.rs` library target** alongside the existing binary.
  Re-exports `config` and `ipfs` modules so integration tests in
  `tests/` can construct `IpfsClient` against a fake-Kubo server.
  The binary's module tree is unchanged; this is additive.
- **Integration test suite against a fake Kubo**
  (`tests/ipfs_client_integration.rs`). Spawns an in-process axum
  server mimicking Kubo's `/api/v0/cat` and `/api/v0/files/stat`
  endpoints, then exercises `IpfsClient` end-to-end through
  `reqwest`. 8 scenarios cover: full GET, ranged GET, truncated
  range responses, `Size` field reading, `offline=true` flag flow,
  and the two flavors of "not local" Kubo signalling (500 status
  AND `200 + {"Error": ...}`).

### Fixed (audit-driven hardening)
- **`exists_local` now defends against future Kubo behavior changes.**
  The pre-0.40 implementation trusted the HTTP status alone: 2xx
  meant "local exists". Kubo has historically also signalled
  "not local" with `200 OK + {"Error": ...}` in the response body,
  and could plausibly flip back to that convention in a future
  build. The new code reads the body (bounded to 8 KiB) and treats
  any `Error` key as "not local", regardless of HTTP status —
  closing a small confirmation-oracle window in the
  `If-None-Match` 304 short-circuit.
- **`exists_local` response also bounded at 8 KiB.** Same
  defense-in-depth as `get_size`: a hostile/corrupted Kubo could
  otherwise stream gigabytes of JSON into the lightweight probe.

### Tests
- **45 unit tests in `media_tests`** (was 41 in v0.39) — added 4
  HEAD tuple-form regression tests locking the
  no-double-Content-Length guarantee for both 200 and 206
  responses. A future contributor re-adding a body to the HEAD
  branch trips these immediately.
- **8 integration tests in `ipfs_client_integration`** as above.

### Migration notes
- **Existing `ogmara.toml` files continue to work** — the new fields
  default to the v0.39 hardcoded values. Operators wanting to tune
  media handler resources can add an `[ipfs]` section with any of
  the new fields, or leave the defaults.
- **`AppState::with_broadcast` gained a `MediaTuning` parameter.**
  Only `node.rs` calls this in production; `AppState::new()` passes
  `MediaTuning::default()` for tests. Internal API change only —
  no impact on external callers.

### Security hardening (audit-driven)
- **`Config::validate` now rejects degenerate / abusive media
  tunables at startup.** A misconfigured `media_handler_permits = 0`
  would have made every `/api/v1/media/:cid` request block forever
  (the semaphore yields no permits); huge values like
  `usize::MAX` would have reverted the v0.39 memory-amplification
  mitigation. The new checks reject zero, oversized values
  (`permits > 4096`, `cache_total > 64 GiB`), inconsistent
  combinations (`item_mb > total_mb`, `item_mb > max_upload_mb`).
  Audit critical fix.
- **Streaming size cap on `get_size` + `exists_local` bodies.**
  v0.39's post-buffer length check would still let a chunked-
  transfer Kubo stream gigabytes before the 8 KiB cap fired (the
  cheap Content-Length pre-check is skipped when no header is
  declared). The new `read_body_capped` helper enforces the cap
  INCREMENTALLY as bytes arrive, aborting the read at the boundary.
  Audit warning W-2 (security) fix.
- **`usize::try_from` for `media_cache_item_mb` → bytes
  conversion** (node.rs). v0.39's `as usize` cast would have
  silently truncated values larger than `u32::MAX` on 32-bit
  targets (armv7, i686). Saturating-conversion via `try_from` is
  a no-op on 64-bit and correct on 32-bit. Audit warning W-3
  (security) fix.

### Test cleanup
- **Removed unnecessary startup sleep** in the fake-Kubo
  integration test. `TcpListener::bind` is awaited before the
  axum `serve` spawn, so the OS already has the socket listening
  before any connection attempt — the sleep was cargo-cult and
  slowed every test invocation. Audit warning W-3 (code) fix.
- **Removed dead `fail_sniff_prefix` field** from the test
  harness — referenced by `cat_handler` but never set by any
  committed test. Sniff-failure handling is well-covered in the
  unit test layer.

### Deferred to v0.41 (or later)
- Promote per-IP semaphore sub-cap to prevent single-IP
  saturation of the configured permits. Apache rate-limit in
  front (documented since v0.38) covers this in production.
- Optional `Last-Modified` header — CIDs don't have a natural
  modification time, so this would need to come from the upload
  timestamp tracked elsewhere; not yet worth the wiring cost.
- `If-Range` HTTP-date support — RFC 7233 §3.2 allows
  `HTTP-date` as well as `entity-tag` in `If-Range`. The current
  impl drops Range silently for date-form (safe fallback, full
  body). Future enhancement, not a regression.

## [0.39.0] - 2026-05-15

### Fixed
- **Memory-amplification DoS vector on `/api/v1/media/:cid` closed.**
  v0.38 added Range support but still buffered the full IPFS blob on
  every request and had no concurrency cap. A botnet issuing rolling
  Range requests against a 50 MB asset could trivially push the node
  past memory exhaustion (200 clients × 50 MB ≈ 10 GB transient RSS).
  v0.39 lands the three-part fix the v0.38 CHANGELOG tracked:
  - **Streaming IPFS reads** via the new `IpfsClient::get_range(cid,
    offset, length)` method (Kubo `cat?offset=&length=`). Range
    requests against files larger than `MEDIA_CACHE_ITEM_BYTES` (16 MB)
    fetch ONLY the requested bytes — no full-blob buffering ever.
  - **Bounded LRU cache for hot media** (`moka::future::Cache`).
    Capped at `MEDIA_CACHE_TOTAL_BYTES` (256 MB total, weighted by
    item size) and per-item at `MEDIA_CACHE_ITEM_BYTES` (16 MB).
    Hot small items (thumbnails, frequently-viewed images) serve
    from memory; large items always stream from IPFS.
  - **Semaphore on concurrent media handlers**
    (`MEDIA_HANDLER_PERMITS` = 32). Further requests queue rather
    than spawning unbounded fetch + slice tasks. Combined with the
    per-fetch `max_upload_bytes`, peak transient RSS is now bounded
    at roughly `permits × max_upload`.

### Added
- **`HEAD /api/v1/media/:cid` handler** (RFC 9110 §9.3.2). Same
  headers as GET, empty body. Players probing for `Accept-Ranges`
  no longer need to issue a full GET; cache-fresh clients can
  re-validate with `If-None-Match` against the ETag in a single
  HEAD round-trip. Mitigates the memory amplification further by
  not requiring any IPFS body fetch for probe-only traffic.
- **`Content-Disposition` header on every media response.**
  - `inline; filename="<cid>"` for known media types — browser
    renders inline in `<img>`, `<video>`, `<audio>`.
  - `attachment; filename="<cid>"` for `application/octet-stream`
    fallback — opaque blobs download rather than render. Hardens
    against any future MIME-sniffing regression even though
    `X-Content-Type-Options: nosniff` is already set.
- **`IpfsClient::get_size(cid)`** — offline-only stat call
  (`files/stat?offline=true`) returning the actual `Size` field.
  Used by the media handler for both Range bounds validation and
  cache-eligibility decisions before any bytes leave the IPFS node.
- **`IpfsClient::exists_local(cid)`** — companion offline-only
  existence probe used by the `If-None-Match` 304 short-circuit.
  No DHT walks — an attacker probing fabricated CIDs can no longer
  pin Kubo into network resolution.

### Changed
- **`IpfsClient::get()` now returns `bytes::Bytes` instead of
  `Vec<u8>`.** Reference-counted, zero-copy share. Slicing for
  Range responses no longer copies the underlying buffer; the
  cache stores a single backing allocation that 200 OK, 206
  Partial Content, and N concurrent readers all share.

### Tuning constants
Defined in `api/state.rs`, hardcoded for v0.39; promote to config
in a future release if production tuning demands it:
- `MEDIA_CACHE_TOTAL_BYTES = 256 MiB` — LRU total capacity
- `MEDIA_CACHE_ITEM_BYTES  = 16 MiB`  — per-item cache threshold
- `MEDIA_HANDLER_PERMITS   = 32`      — concurrent handlers

### Migration notes
- **No client-facing API changes.** Same endpoint, same response
  shape, same headers (now with `Content-Disposition` added).
- **Apache config from v0.38 still required** — the no-gzip
  directive for `/api/v1/media/` remains essential for Range
  semantics. The v0.38 rate-limit recommendation can be relaxed
  now that the in-node semaphore caps concurrency at 32, but
  keeping it doesn't hurt.

### Tests
Existing 34 `media_tests` plus 7 new `disposition_*` tests
covering the inline allowlist policy (41 total). The allowlist
tests are the load-bearing security regression — they lock
`image/svg+xml`, `text/html`, `application/javascript`, and
related dangerous types to `attachment`, preventing any future
detector addition from inadvertently promoting them to inline.

### Security hardening (audit-driven)
This release also addresses every actionable finding from the
v0.39 code + security audit pass:

- **CumulativeSize bug fixed.** `get_size` now calls
  `files/stat?offline=true` and returns the actual `Size` field,
  not `CumulativeSize`. The pre-fix path would emit
  `Content-Range: bytes start-end/<inflated-total>` with a body
  shorter than `end-start+1` — clients saw stalled or corrupt
  responses (audit critical C-1 security, warning W-3 code).
- **`If-None-Match` 304 short-circuit runs BEFORE the semaphore
  AND uses offline-only existence checks** (audit warnings W-1
  code / W-3 security). Pre-fix, a CDN periodically revalidating
  could saturate all 32 permits while making cheap probes that
  should not have required them; and an attacker spamming
  fabricated CIDs could pin Kubo into DHT walks. Both closed.
- **`media_cache` value now `CachedMedia { bytes, content_type }`**
  — cache hits skip both the IPFS fetch AND the
  `detect_content_type` re-sniff. The stream-range path's
  separate sniff fetch is unchanged but no longer affects cache
  hits (audit notes #5 code, N-2 security).
- **Cache-fill coalesced via `try_get_with`.** Concurrent cold-
  cache requests for the same CID now share a single IPFS fetch
  rather than each issuing their own (audit note N-4 security).
- **HEAD responses use the `(status, headers)` tuple form** (no
  body in tuple), guaranteeing the user-set `Content-Length`
  header is the only one emitted — no double-Content-Length
  smuggling risk (audit warning W-5 security).
- **`Content-Disposition` inline policy inverted from blacklist
  to allowlist** (audit warning W-4 security). The previous
  policy (anything-not-octet-stream → inline) would have
  auto-inlined any future detector addition; the new policy is
  an explicit MIME enumeration that requires opt-in for new
  types. Notably `image/svg+xml` is NOT inline — SVG's
  `<script>` execution would otherwise be a stored-XSS vector.
- **Stream-range slice length validated against requested
  length** — if Kubo returns a truncated range (e.g. due to an
  inflated stat), we respond with 502 Bad Gateway rather than
  200 + bogus `Content-Range` (audit critical C-1 security).
- **Sniff prefix fetch failure surfaces as 502** rather than
  silently flipping the disposition to `attachment` and breaking
  inline `<video>` playback for an otherwise-valid file (audit
  warning W-2 code).
- **`get_size` response capped at 8 KiB** to bound parser memory
  (audit note #6 code).
- **`exists_local` (offline-only stat) added to `IpfsClient`** as
  the building block for the safe-existence-probe path used in
  the 304 short-circuit.

## [0.38.0] - 2026-05-15

### Fixed
- **`GET /api/v1/media/:cid` now supports HTTP `Range:` requests.**
  Before this release every response was a single `200 OK` with the
  full file body and no `Accept-Ranges` header. That made any
  streaming-aware client (WebKitGTK `<video>`, VLC, mpv, ffplay,
  hls.js, …) unable to play MP4 files whose `moov` atom is positioned
  after `mdat` (the default for many encoders): the player needs to
  seek to the end of the file to read the metadata box before it can
  decode the data box, and a server that ignores Range makes that
  seek impossible. Result: VLC and the WebKit-embedded `<video>`
  element both errored with `mp4 stream error: no moov before mdat
  and the stream is not seekable`, even though the bitstream itself
  was perfectly valid. The handler now honours single-range requests
  per RFC 7233 (`bytes=START-END`, `bytes=START-`, `bytes=-SUFFIX`),
  returns `206 Partial Content` with proper `Content-Range` +
  `Content-Length`, advertises `Accept-Ranges: bytes` on every
  response (even the initial 200), and returns `416 Range Not
  Satisfiable` on malformed or out-of-bounds ranges. Multi-range
  requests (`bytes=0-99,200-299`) are not supported and fall through
  to 416 — clients then retry with single-range. 14 new unit tests
  in `media_tests` cover the parser.

- **`detect_content_type` now recognises video and audio containers.**
  Previously every non-image upload returned
  `application/octet-stream`, which caused WebKit's `<video>` element
  to refuse to even attempt decoding (the codec dispatcher reads
  Content-Type before touching the bitstream). The detector now
  identifies MP4/MOV/M4V/M4A (any `ftyp`-prefixed ISO Base Media file
  → `video/mp4`), WebM/MKV (EBML signature → `video/webm`), Ogg
  (`OggS` → `video/ogg`), AVI (`RIFF...AVI ` → `video/x-msvideo`),
  MP3 (ID3 tag or MPEG audio sync word → `audio/mpeg`), WAV
  (`RIFF...WAVE` → `audio/wav`), and FLAC (`fLaC` → `audio/flac`).
  Existing PNG/JPEG/GIF/WebP/PDF detection is preserved. 9 new
  detection tests in `media_tests`.

### Why these matter together
Either fix alone is insufficient. Without correct Content-Type the
browser/player rejects the file at codec-dispatch time; without Range
support the browser/player rejects it at demux time even when it
knows the type. Both must be in place for an MP4 with an end-of-file
`moov` atom (the typical encoder output) to play inline. With this
release the desktop app's `VideoAttachment` should play H.264 in
WebKitGTK directly (no "Open externally" fallback needed) on any
Linux system whose GStreamer stack has `avdec_h264` registered.

### Added (continued)
- **`Vary: Range` header on every media response.** Without this,
  intermediate caches (Apache `mod_cache`, Cloudflare, etc.) can
  cache a 206 Partial Content under the same key as a 200 full
  response, causing truncated bytes to be replayed to later
  clients. Cache-poisoning vector identified in audit, now closed.
- **`ETag: "<cid>"` + `If-None-Match` revalidation.** CIDs are
  content-addressed (the bytes for a CID never change), making them
  perfect strong validators per RFC 7232. Clients holding a fresh
  copy can probe with `If-None-Match: "<cid>"` and receive `304
  Not Modified` with no body — skips both the IPFS fetch and the
  full-body transfer.
- **`416 Range Not Satisfiable` response now includes
  `Accept-Ranges: bytes`.** Older VLC builds otherwise give up
  entirely on the first malformed-range response instead of
  retrying with a corrected single-range request. Per RFC 9110
  §15.5.17 recommendation.
- **Defensive `usize::try_from` on byte-range bounds before
  slicing.** No-op on 64-bit but guards correctness if anyone
  cross-compiles for armv7 / wasm32, where a u64 → usize cast
  would otherwise silently truncate and produce wrong slice bytes
  (content confusion, panic, or both).

### Deploy notes
- **Apache reverse-proxy operators MUST disable gzip for the media
  endpoint.** Range-byte semantics only work on the raw response
  bytes; if `mod_deflate` re-encodes the body, the `Content-Range`
  header's byte offsets no longer match what the client receives.
  Add the following to your vhost (or to a `Location` block
  scoped to `/api/v1/media/`):
  ```apache
  <Location /api/v1/media/>
      SetEnv no-gzip 1
      Header unset Content-Encoding
  </Location>
  ```
- **Recommended: rate-limit `/api/v1/media/` at the proxy until
  v0.39 ships.** See the security note below — until streaming
  IPFS lands, the handler is a candidate DoS vector under sustained
  load and should be throttled in front (e.g. `mod_ratelimit` /
  `mod_qos` on Apache, or a Cloudflare rate-limiting rule).

### Known security limitation (deferred — tracked for v0.39)
- **Memory-amplification DoS vector on the media handler.** The
  handler fetches the entire IPFS blob into memory before slicing
  it for the Range response. Under sustained load this is a
  candidate denial-of-service vector: ~200 concurrent clients
  rolling Range requests against a 50 MB asset peaks at ~20 GB
  transient RSS, more than enough to OOM-kill the node on most
  deployments. Mitigated for now by the proxy-layer rate limit
  above. Permanent fix in v0.39: switch to a streaming IPFS read
  (`/api/v0/cat?offset=&length=`) + bounded LRU cache for hot
  media + semaphore on concurrent handlers. This issue is not new
  to 0.38 — the pre-0.38 handler had the same full-blob fetch
  pattern — but the Range support makes per-request churn cheaper
  to trigger, so the proxy-level cap matters more now.

## [0.37.0] - 2026-05-15

### Fixed
- **Edits no longer destroy title, tags, attachments, or mentions on read.**
  Before this release `enrich_message_json` replaced the entire `payload`
  field with the edit's content string whenever a message was edited. For
  news posts that meant the title, tags, and attachments vanished from
  every subsequent read; for chat messages, attachments and mentions
  vanished too. The projection now decodes the original payload by
  `msg_type`, applies the edit's `content` plus any field-level overrides
  (`title`, `tags`, `attachments`) on top, and re-encodes as msgpack
  bytes — so clients see the same payload shape whether or not a message
  has been edited. Old envelopes without overrides still work: missing
  fields fall back to the original post's values.

### Added
- **Optional field-level overrides on `EditPayload` (spec §3.7).** The
  struct now carries `title: Option<String>`, `tags: Option<Vec<String>>`,
  and `attachments: Option<Vec<Attachment>>` in trailing positions with
  `#[serde(default)]`. msgpack wire-compat with pre-0.37 4-element edit
  envelopes is preserved — a dedicated test
  (`edit_payload_decodes_legacy_four_field_msgpack`) guards the
  contract. Validation caps mirror `validate_news_post`:
  `MAX_NEWS_TITLE`, `MAX_NEWS_TAGS` (+ `MAX_TAG_LENGTH` per tag),
  `MAX_ATTACHMENTS`. Per-type rules:
  - `NewsEdit` — all three fields applicable.
  - `ChatEdit` — only `attachments` accepted; `title`/`tags` rejected at
    validation so a misconfigured client fails loudly instead of
    silently being ignored.
  - `DirectMessageEdit` — all field overrides rejected (encrypted
    ciphertext blobs have no field-level shape from the server's view).

### Security
- Edit validation now enforces the same caps as the original post on any
  override fields a client supplies, closing a small inconsistency where
  a client could resend an arbitrarily large title in an edit envelope
  (the field was previously decoded but never validated, since the
  struct didn't carry it).

## [0.36.1] - 2026-05-14

### Fixed
- **Anchor count + status no longer cap at 200 lifetime anchors.**
  `get_self_anchor_status` (dashboard `total_anchors`) and
  `compute_anchor_status` (network-page `ANCHORED` column) both
  previously called `prefix_iter_cf(.., 200)`, which returned only the
  **oldest** 200 entries in the per-node anchor index. Once a node
  crossed 200 lifetime anchors, two cascading bugs appeared:
  - Dashboard's "total anchors" stuck at exactly 200 forever.
  - Network page's anchor-verified status went empty (`—`) because
    the function filtered the oldest-200 by `ts >= now - 7 days`, all
    of which were necessarily older than 7 days for any node with
    sustained anchoring → filtered set empty → returned
    `verified: false, level: "none"`.

  Replaced both with a full prefix scan (no limit, single forward
  pass). ANCHOR_BY_NODE is one row per anchor for the calling node
  only — bounded by anchoring frequency (~9k/year at default hourly
  anchoring), so a full scan is cheap. `iter.status()` is checked
  post-loop to surface RocksDB I/O errors. Counter accuracy and
  network-page status are now correct regardless of lifetime anchor
  count. Note: `last_anchor_age_seconds` was always correct — it
  comes from the `LAST_ANCHOR_TS` NODE_STATE counter, a separate
  code path written atomically by the StateAnchorer.

## [0.36.0] - 2026-05-13

### Added
- **Snapshot bootstrap — Phase 3 (anchor-verified, default-on).**
  Closes the security gaps deferred from v0.35 and flips bootstrap to
  default-on for fresh nodes:
  - **Klever anchor re-verification.** New
    `chain::anchor_verify::query_klever_state_root_at` queries the
    Ogmara KApp's `getStateRoot(block_height)` view (spec 02-onchain.md §745)
    per snapshot anchor. `snapshot_client::verify_anchors_against_klever`
    iterates `STATE_ANCHORS` rows top-down, finds the highest matching
    anchor, sets that as `cutoff_height`. Any mismatch = poisoned
    snapshot, hard abort. RPC failures retry up to half the anchor
    count before giving up.
  - **Producer Ed25519 signature verification.** New
    `producer_pubkey: Vec<u8>` field on `SnapshotManifest`
    (`#[serde(default)]` for back-compat). `verify_producer_signature`
    checks pubkey length (== 32), pubkey-to-node_id derivation, and
    Ed25519 signature over `canonical_signing_bytes`. v0.34/v0.35
    producers without the pubkey fall back to "quorum + Merkle +
    anchor verification only" with a clear warning, so a v0.36
    receiver can still bootstrap from upgrade-laggard peers.
    `canonical_signing_bytes` was extended to include the pubkey
    only when non-empty, preserving v0.34/v0.35 canonical signatures.
  - **Default-on bootstrap.** `snapshot.bootstrap_enabled` default
    flipped from `false` to `true`. Fresh nodes auto-fetch snapshots
    from peers. `bootstrap_only_if_fresh` (default true) still
    blocks the apply on non-fresh nodes.
  - **Automatic rollback dir GC.** New
    `chain::scanner::gc_snapshot_rollback_if_ready` runs after each
    block batch. Once `chain_cursor >= SNAPSHOT_APPLIED_AT_HEIGHT + 100`,
    the rollback checkpoint dir is `remove_dir_all`'d and both
    NODE_STATE sentinels are cleared. Best-effort — failure logs but
    doesn't break the scanner.
  - **`experimental_skip_anchor_verify` removed.** Phase 2's flag is
    gone; v0.36 always verifies anchors.
  - **11 new tests** — anchor chunk parse/sort, anchor verify outcome
    invariants, key/value height cross-check, signature verification
    round-trip + pubkey/node_id mismatch + tampered signature
    catches, validate rejects bad pubkey length, rollback GC
    early/ready/no-op cases. 85 total tests passing (was 73 in v0.35.0).
- **`SnapshotManifest::verify_producer_signature` + `SignatureCheck` enum.**
- **`chain::anchor_verify` module** with `query_klever_state_root_at`
  + `verify_anchor` returning a structured `AnchorVerifyOutcome` enum
  (`Match`/`Mismatch`/`NotAnchored`/`RpcError`).
- **Spec `docs/specs/11-snapshot-sync.md`**: new §5a.5 (Klever-verified
  cutoff), §5a.6 (producer signature), §5a.8 (rollback GC), §3.2/§3.4
  updates for `producer_pubkey`. `03-l2-node.md` §3.2.1 rewritten to
  describe the three-phase rollout.

### Changed
- `run_bootstrap` signature now takes `klever_node_url` and
  `contract_address` parameters; `experimental_skip_anchor_verify`
  parameter/field removed.
- `SnapshotManifest::canonical_signing_bytes` extended additively —
  Phase 1/2 signatures remain valid (pubkey appended only when present).
- `ogmara.example.toml` rewritten — bootstrap is documented as
  default-on with the verification chain explained inline.

### Security
- **Closes the Phase 2 audit's deferred items** (the two §5a.9 deferrals
  in v0.35's spec): producer signature verification AND Klever anchor
  re-verification are both now mandatory whenever the data is present.
- **Trust model in v0.36+:** ALL of (quorum agreement on snapshot_root)
  AND (Merkle re-computation from chunks) AND (per-anchor Klever
  re-verification) AND (producer Ed25519 signature, when available)
  must succeed. A peer-controlled attacker who can supply 3+ peers in
  the quorum still cannot apply a poisoned snapshot — every claimed
  anchor would have to also exist on the Klever chain with the same
  state_root, which requires compromising the producer's anchor wallet.
- Phase 1/2 producers (no `producer_pubkey`) fall back to "quorum +
  Merkle + anchor verification" — three independent defenses, only
  the signature backstop is missing. Receivers log a clear warning.

## [0.35.0] - 2026-05-13

### Added
- **Snapshot bootstrap — Phase 2 (opt-in client fetch + apply).** Joining
  nodes can now fetch the snapshot domain from existing peers and skip
  millions of Klever-block catch-up scans. The full pipeline:
  - **Discovery + quorum** — `select_quorum` groups `Advertise` responses
    by `(block_height, snapshot_root)`, requires ≥ `quorum_min_peers`
    (default 3) agreeing peers, ties broken by majority size then height.
    Pure logic, 7 unit tests cover threshold/tie-break/zero-height
    semantics.
  - **Manifest fetch + structural validation** — verifies `network_id`,
    `block_height`, `snapshot_root` match quorum, sums `total_bytes`
    against `max_total_bytes` (default 2 GiB), requires CFs match
    `DOMAIN_CFS` exactly in order.
  - **Parallel chunk fetch with retry** — `parallel_fetches` mirrors
    round-robin, per-chunk `chunk_retries` budget, hash-verify before
    decompress, `RateLimited`/`HeightMismatch` retry without consuming
    budget.
  - **Apply with rocksdb::Checkpoint rollback** — pre-apply Checkpoint
    captures the live DB (hard-linked, cheap), CFs cleared via
    `delete_range_cf`, chunks written via `WriteBatch`,
    `DEVICE_WALLET_MAP`+`WALLET_DEVICES` re-derived from `DELEGATIONS`
    via existing `backfill_delegation_map`, cursor+counters set,
    `SNAPSHOT_APPLIED_AT_HEIGHT` sentinel written last as the atomic
    commit point.
  - **8 new apply-path tests** against real tempdir RocksDB —
    `clear_cf` (empty + populated), `apply_snapshot_chunk` (write +
    cf-name guard), `create_checkpoint` (roundtrip + refuse-existing),
    full **end-to-end roundtrip** (source DB → build snapshot → wipe →
    apply to target → verify state matches), idempotent guard against
    double-apply at same height.
- **`SnapshotClientCommand` channel + correlation map** in
  `NetworkService`. The bootstrap orchestrator runs as its own task and
  dispatches outbound `SnapshotRequest`s through an mpsc channel; each
  outbound libp2p `OutboundRequestId` is stashed against a
  `oneshot::Sender`, and the snapshot event handler resolves the
  oneshot on `Message::Response` or `OutboundFailure`. Wrapped in
  `tokio::time::timeout` for per-request deadlines.
- **`Storage::clear_cf(cf_name)`** — RocksDB `delete_range_cf` over
  `[b"", &[0xff;256])` plus a tail-cleanup walk for keys ≥ the sentinel.
- **`Storage::apply_snapshot_chunk(cf, &ChunkPayload)`** — atomic
  WriteBatch of every `(key, value)` row; rejects cf-name mismatch.
- **`Storage::create_checkpoint(&Path)`** — wraps
  `rocksdb::checkpoint::Checkpoint`; refuses to overwrite existing dirs.
- **`schema::state_keys::SNAPSHOT_APPLIED_AT_HEIGHT`** + **`SNAPSHOT_ROLLBACK_DIR`**
  sentinels for apply pipeline crash recovery.
- **Expanded `SnapshotConfig`** — adds `bootstrap_only_if_fresh`,
  `experimental_skip_anchor_verify`, `allow_apply_over_existing`,
  `parallel_fetches`, `chunk_retries`, `discovery_timeout_secs`,
  `manifest_timeout_secs`, `chunk_timeout_secs`, `max_total_bytes`. All
  bootstrap flags default to safe-off; operators must explicitly opt in.
- **`tests/integration/SNAPSHOT_BOOTSTRAP.md`** — operator procedure for
  manual 3-node testnet verification while the automated harness is
  deferred to Phase 3.
- **Spec `docs/specs/11-snapshot-sync.md` §5a** — full Phase 2 client
  semantics: discovery, quorum, manifest validation, chunk fetch with
  retry, apply pipeline, cutoff semantics, crash recovery procedure.

### Changed
- `NetworkService::new` now takes a `SnapshotClientCommand` receiver.
- Phase 2 snapshot client is **opt-in**: BOTH `bootstrap_enabled = true`
  AND `experimental_skip_anchor_verify = true` must be set. Without the
  experimental flag the orchestrator logs a warn and falls back to scan
  — Phase 3 (v0.36) will remove the flag once anchor re-verification
  against Klever is wired.
- Node startup blocks the chain scanner spawn until the bootstrap task
  finishes (succeeds or falls back). Discovery has a configurable
  timeout (default 30s); on any failure path the scanner starts from
  the existing cursor as before.
- 34 snapshot-related tests now pass (was 15 in v0.34.0), 73 total.

### Security
The Phase 2 client passed parallel Code + Security audits. Findings
addressed before ship:
- **Merkle root recomputation after fetch.** Every received chunk's
  leaves are re-hashed into a chunk_root, cf_roots are recomputed from
  chunk_roots, and the snapshot_root is recomputed via
  `Storage::compute_snapshot_root`. Mismatch aborts the apply. Without
  this, a peer in the agreeing quorum could swap chunk contents for
  any values and only need a matching `chunk_hash` in the manifest —
  the per-chunk hash check by itself was therefore meaningless. New
  `verify_merkle_consistency` function is the most important defense
  added.
- **Boot-time crash recovery.** `check_snapshot_apply_recovery` runs
  before any read/write. If `SNAPSHOT_ROLLBACK_DIR` is set but the
  success sentinel is absent → restore from rollback automatically:
  rename the corrupt DB aside, promote the checkpoint, clear the
  marker. If the rollback dir was manually deleted, refuse to boot
  with a clear error.
- **Per-row JSON validation during apply.** Every row in JSON-valued
  CFs (USERS, CHANNELS, CHANNEL_MEMBERS, DELEGATIONS, STATE_ANCHORS)
  must parse as valid JSON or the apply aborts atomically before any
  destructive op. Closes the "malicious peer plants malformed values
  → persistent API DoS" vector.
- **Anchor height bounds.** Manifests with
  `last_verified_anchor_height > block_height` or `== 0` are rejected.
  The latter blocks unanchored snapshots outright; the former would
  let a malicious primary advance `chain_cursor` past the tip.
- **Stricter fresh-node gate.** "Fresh" is now `cursor == 0` only,
  not `cursor < start_block`. The earlier formulation could let a
  high `start_block` config slip the destructive apply past an
  existing healthy node's state.
- **Quorum split-brain detection.** If two equally-sized groups tie on
  block_height but disagree on `snapshot_root`, `select_quorum`
  returns `None` instead of letting `HashMap::into_iter` ordering
  decide which fork to follow.
- **Bounded `pending_snapshot_requests` map** (8192 cap) with
  opportunistic GC of dropped receivers each send. Caps the per-session
  memory of a peer-churn attack.
- **Spec §5a.7 + §5a.8 explicitly document deferred items:** producer
  signature verification ships in Phase 3 (currently only length is
  checked), and sybil resistance relies on `bootstrap_nodes` being
  trusted. The release-note language is unambiguous that Phase 2 is
  an experimental opt-in with a quorum-based trust model.

## [0.34.0] - 2026-05-12

### Added
- **Snapshot bootstrap — Phase 1 (serve-only).** New `[snapshot]` config
  section and `/ogmara/{net}/snapshot/1.0.0` libp2p request-response
  protocol let v0.34+ nodes cache a Merkle-rooted summary of their
  SC-derived state (users, channels, channel_members, delegations,
  state_anchors, anchor_by_node) and serve it to peers. `device_wallet_map`
  and `wallet_devices` are deliberately excluded — Phase 2 receivers
  re-derive them from `delegations` rather than exposing wallet↔device
  linkages in bulk to any peer. Once Phase 2 ships in v0.35, joining nodes will be
  able to bootstrap from these caches instead of replaying millions of
  Klever blocks. See `docs/specs/11-snapshot-sync.md` for the full
  format, including the three-level Merkle hashing scheme, signed
  manifests, and forward-compatibility plan.
  - **Cache builder.** A background task rebuilds the cached snapshot
    every `serve_rebuild_interval_secs` (default 3600s). Chunks target
    4 MiB uncompressed, are MessagePack-serialized, then zstd-3
    compressed. The first build is intentionally deferred 60s after
    startup so it doesn't block boot.
  - **Manifest signing.** Producers sign the canonical manifest bytes
    with their Ed25519 node identity key. Receivers in Phase 2 will
    verify against the libp2p PeerId-derived public key.
  - **`GET /admin/snapshot/status`.** New admin endpoint surfaces the
    current cache: block height, snapshot root, per-CF entry counts and
    Merkle roots, compressed total bytes, and the producer node ID.
  - **`NodeAnnouncementPayload` gains optional `snapshot_height` /
    `snapshot_root` fields.** Older nodes ignore the new fields via
    `#[serde(default)]` — backwards-compatible additive change.
  - **`Capability::SnapshotServe` is implicit:** rather than extending
    the `Capability` enum (which would break old `serde(repr(u8))`
    decoders), peers infer snapshot-serving from the presence of
    `snapshot_height` in the announcement.
  - Adds `zstd = "0.13"` dependency for chunk compression.
- **`crypto::merkle::hash_kv(key, value)`** — domain-separated leaf hash
  for `(key, value)` pairs. Used by snapshot Merkle trees so that
  `("a", "bc")` and `("ab", "c")` cannot collide.
- **`storage::snapshot` module** — the wire-shared `ChunkHeader`,
  `ChunkPayload`, `CfManifest`, and `BuiltCf` types plus
  `finish_chunk` / `decode_chunk` helpers. 10 new unit tests cover the
  round-trip and tampering detection paths.
- **`Storage::build_snapshot_cf` and `Storage::compute_snapshot_root`**
  produce the per-CF chunks and the overall snapshot root, respectively.
- **`schema::snapshot::DOMAIN_CFS` constant** — canonical ordering of
  the column families covered by a snapshot. Changing the order is a
  manifest-version-bumping wire break.

### Changed
- `src/network/behaviour.rs` adds a second `request_response::cbor::Behaviour`
  for the snapshot protocol. Per-request timeout is 60s (vs. 30s for sync) to
  accommodate larger chunk responses. When `snapshot.serve_enabled = false`,
  the protocol registers as `Outbound`-only so the node still negotiates the
  protocol string for future Phase 2 client requests but doesn't accept
  inbound serve requests.
- `NetworkService::new` now takes a `SharedSnapshotCache` handle. `AppState`
  carries the same handle so the admin endpoint can read it without going
  through the network layer. Default-constructed (test) AppStates pass an
  empty cache.
- Spec `docs/specs/03-l2-node.md` §3.2.1 cross-references the new spec.

## [0.33.1] - 2026-05-12

### Changed
- **Admin dashboard — "Recent Rejections" table now shows full date + time.**
  Previously the Time column only rendered `toLocaleTimeString()`, which made
  it impossible to tell whether a rejection happened today or last week.
  The cell now uses `toLocaleString()` (locale-formatted date + time) and a
  `title` tooltip with the full ISO-8601 timestamp for millisecond-precise
  inspection. Header relabeled `Time` → `Date / Time`. No API changes —
  the existing `/admin/metrics/rejections` payload already carried a
  millisecond `timestamp` field; only the dashboard renderer changed.

## [0.33.0] - 2026-05-12

### Added
- **Per-channel mention counts in `GET /api/v1/channels/unread`.**
  Response now includes a `mentions` map alongside `unread`:
  `{ "unread": { "1": 5 }, "mentions": { "1": 2 } }`. For each unread
  message, the payload is MessagePack-decoded and its `mentions[]`
  array is scanned for the viewer's wallet address (resolved through
  delegation, so device-key mentions count too). Counts are capped at
  99 like `unread`. Only channels with `mention_count > 0` appear in
  the map. Older clients that ignore the new field continue to work
  unchanged. Lets clients show a per-channel `@` indicator in the
  sidebar so users see *where* they were pinged at a glance.
- Spec `docs/specs/03-l2-node.md` §unread updated to document the new field.

## [0.32.0] - 2026-05-06

### Added
- **`@`-mention autocomplete endpoint (`GET /api/v1/users/search`).**
  Implements protocol spec §3.3 and L2 spec §4.1. Case-insensitive
  prefix search on `display_name` returns up to 50 results with
  `{ address, display_name, avatar_cid, verified }` per match. The
  `verified` flag is `true` for on-chain-registered users
  (`registered_at > 0`). No authentication required — display names
  are already public profile data.
  - Address-prefix matches: when the query starts with `klv1`, results
    also include any address with that prefix from USERS, so users
    can complete `@klv1abc...` without a display name set.
  - Validation: `q` is required, 1..=64 chars after trim; `limit` is
    clamped to 1..=50 (default 20). Empty/missing q returns 400.
- **`USERS_BY_NAME` column family** — case-insensitive prefix index
  keyed by `lowercase(display_name) + 0x00 + klever_address`. The
  null separator is below printable ASCII so prefix scans of the
  lowercased name match every entry without leaking into the address
  suffix. Maintained in lockstep with USERS on every `ProfileUpdate`
  (delete old name's row, insert new name's row).
- **One-time migration `backfill_users_by_name`** — runs on first
  startup after v0.32.0, scans existing USERS records and writes index
  entries for every user with a non-empty display name. Protected by
  the `USERS_BY_NAME_BACKFILLED` sentinel in `NODE_STATE` so it runs
  exactly once. Without this, only post-upgrade `ProfileUpdate` events
  would populate the index, leaving long-time users invisible to
  autocomplete.
- 4 new schema tests covering the index key encoding/decoding,
  lexicographic prefix-scan ordering, and the separator's position
  relative to the `klv1` prefix. Total tests: 35 → 39.

### Notes
- The chain scanner's `UserRegistered` handler doesn't need updating —
  it preserves the existing `display_name` field on re-registration,
  so any index row created by an earlier `ProfileUpdate` survives.
  New on-chain registrations with no prior profile have no display
  name and therefore no index row, which is correct.
- `display_name` collisions are allowed: two users named "alice" both
  appear in autocomplete and the client disambiguates by address.
  This is consistent with the "no global username uniqueness" decision
  in the original Phase 2 plan.

## [0.31.0] - 2026-05-04

### Added
- **Read-only / broadcast channel enforcement (protocol spec §3.6, L2 spec §3.4
  step 7e).** When a channel's runtime `channel_type` is `ReadPublic` (1), the
  router now rejects `ChatMessage`, `ChatEdit`, and `ChatDelete` envelopes
  whose resolved author is neither the channel creator nor a moderator.
  `ChatReaction` is intentionally unaffected so members can still react.
  Rejection surfaces as `broadcast_channel_post_denied` in the route result.
  The check reads the L2 channel record (not the on-chain immutable
  `channel_type`) so creators can flip broadcast mode at runtime.

- **Runtime channel-type toggle via `ChannelUpdate`.** `ChannelUpdatePayload`
  gained an optional `channel_type` field. Creators and moderators with
  `can_edit_info` may flip a channel between `Public` and `ReadPublic` by
  publishing a signed `ChannelUpdate` envelope. Switching to or from
  `Private` is refused (the storage and discovery model differs and cannot
  be retrofitted post-creation); refused flips are logged via `warn!` and
  silently dropped from the merge — every other field in the same envelope
  still applies.

- **Threaded mode toggle (`threads_enabled`).** `ChannelUpdatePayload` also
  gained an optional `threads_enabled: bool` flag persisted on the L2
  channel record. The flag is a pure rendering/pagination hint — no
  structural migration is performed and no router enforcement is wired
  against it yet (Phase 3 will land the indexing CFs and thread endpoints).
  Existing chat messages remain readable in either mode.

### Changed
- **Atomic ChannelUpdate semantics for refused type flips.** A
  `ChannelUpdate` envelope that requests a flip to `Private` is now refused
  at validation (`validate_channel_update`) rather than silently dropping
  the `channel_type` field while applying sibling fields (display_name,
  description, etc.). Clients receive a clear rejection ("channel_type
  cannot be flipped to Private post-creation") instead of a misleading
  partial-success. The exotic "flip away from Private" case is still guarded
  inside the merge handler (validation cannot see the current channel state).
- **Removed redundant CHANNELS read in read-only enforcement.** The
  `check_readonly_channel` step now reuses the JSON value already loaded for
  the channel-type lookup to derive `creator`, eliminating a second
  `get_cf` call per chat write and closing a TOCTOU window where a deleted
  channel record between reads could surface an error to the caller.

### Notes
- API responses already include the L2 channel JSON verbatim, so
  `channel_type` and `threads_enabled` surface immediately in
  `GET /api/v1/channels` and `GET /api/v1/channels/{id}` without further
  changes. Clients should treat the L2 value as authoritative for runtime
  posting policy (per protocol spec §3.6).
- 6 new validation tests cover the channel_type flip matrix (Public,
  ReadPublic, Private rejection, atomic-reject with sibling fields, and
  the threads_enabled toggle). All 35 in-repo tests pass.

### Known follow-ups (not blockers for this release)
- Read-only enforcement adds an unconditional `CHANNELS` lookup and JSON
  parse on every `ChatMessage`/`ChatEdit`/`ChatDelete`. RocksDB block cache
  absorbs this under steady state, but a future pass should memoize
  `(channel_id → channel_type, creator)` in a small `DashMap` invalidated
  on `ChannelUpdate` to drop the JSON parse cost from the hot path.
- `ChannelType` is `#[repr(u8)]` but lacks `serde_repr` — the wire format
  is the variant name string, while storage uses the numeric discriminant.
  This works correctly today but is a footgun if a future change ever
  expects numeric wire format.
- Mods with `can_edit_info` can flip `channel_type` (Public ⇄ ReadPublic),
  not just creators. Per spec §3.6 this is intentional, but worth confirming
  product-side; tightening to creator-only is a one-line change in
  `authorize_channel_action`.

## [0.30.5] - 2026-05-02

### Fixed
- **Chain scanner overwrote L2-only channel fields** — both `ChannelCreated`
  and `ChannelTransferred` event handlers rebuilt the `CHANNELS[id]` row from
  a struct that only knew `display_name`, `description`, `member_count`.
  Fields written by L2 `ChannelUpdate` envelopes (`logo_cid`, `banner_cid`,
  `website_url`, `tags`) were silently dropped on every overwrite. Symptom:
  public channel avatars and banners disappeared after node restart, chain
  re-scan, or any on-chain event that re-emitted `ChannelCreated` /
  `ChannelTransferred`. Private channels were unaffected because they have
  no on-chain footprint.

  Both handlers now JSON-merge into the existing record instead of struct-
  serializing — only the on-chain authoritative fields are overwritten
  (`channel_id`, `slug`, `creator`, `channel_type`, `created_at` for
  ChannelCreated; `creator` for ChannelTransferred), every other field
  survives intact. New channels still get the canonical `ChannelRecord`
  skeleton on first sight. Future L2-only fields are preserved automatically
  without requiring scanner changes. Corrupted-JSON and non-object record
  shapes are now logged via `tracing::warn!`/`error!` instead of silently
  swallowed or aborting the entire scan tick.

## [0.30.4] - 2026-04-11

### Fixed
- **Device registration 500 on corrupted entries** — `list_devices` fails to
  deserialize pre-v0.15 device claims (JSON/MessagePack format mismatch),
  causing a 500 that permanently blocks wallet connection. Now logs a warning
  and proceeds with registration instead of crashing. The new valid device
  claim overwrites the corrupted data.

## [0.30.3] - 2026-04-11

### Fixed
- **PoW challenge response includes resolved address** — the 429 `pow_required`
  response now includes an `address` field with the exact resolved author
  address the challenge was issued for. This lets the SDK submit the correct
  address without guessing, fixing mismatches when device registration hasn't
  completed yet.
- Added detailed debug logging for auth signature failures (temporary diagnostic).

## [0.30.2] - 2026-04-11

### Fixed
- **`export-key` and `identity` work while node is running** — these commands
  used `Node::init()` which requires a write lock on RocksDB, failing with
  "Resource temporarily unavailable" when the node process holds the lock.
  Now uses a read-only RocksDB open (`open_cf_descriptors_read_only`) that
  coexists with the running node's write lock.

## [0.30.1] - 2026-04-11

### Fixed
- **Config file auto-discovery** — all subcommands (`run`, `identity`, `export-key`,
  `import-key`) now auto-detect the config file at common locations
  (`/etc/ogmara/ogmara.toml`, `/etc/ogmara-node/ogmara.toml`) if the default
  `ogmara.toml` doesn't exist in the current directory. Previously, running
  `ogmara-node export-key` on a server failed with "No such file" because the
  config was in `/etc/ogmara/` but the command expected `./ogmara.toml`.

## [0.30.0] - 2026-04-11

### Added
- **`ogmara-node export-key`** — exports the node's Ed25519 private key to a file
  for backup. Includes address and node ID in comments, sets 0600 permissions.
  Prevents fund loss when the data directory is deleted or migrated.
- **`ogmara-node import-key`** — imports a previously exported key into the node's
  database. Restores the node's identity (wallet address, peer ID) after a data
  wipe, server migration, or disaster recovery.
- **Startup wallet address log** — the node now logs its Klever wallet address at
  startup with a reminder to back up the key.

### Changed
- **Documentation warnings** — all docs mentioning `rm -rf data` now include
  prominent warnings about private key loss and instructions to `export-key` first.
  Updated 03-l2-node.md spec and BUILDING.md.

## [0.29.2] - 2026-04-11

### Added
- **`klever.start_block` config** — skip blocks before the SC deployment on first
  sync. Only used when the chain cursor is 0 (fresh node). Prevents scanning
  millions of irrelevant blocks. Mainnet SC deployed at block 29,686,185 —
  without this, a fresh node would scan from block 1.

## [0.29.1] - 2026-04-11

### Added
- **Node wallet in dashboard** — Overview tab shows the node's Klever wallet address
  and KLV balance. Balance fetched from Klever API every 60 seconds. Color-coded:
  green (>50 KLV), yellow (10-50 KLV), red (<10 KLV) to warn node operators when
  the anchoring wallet needs funding.

## [0.29.0] - 2026-04-11

### Added
- **Network isolation between testnet and mainnet** — nodes on different Klever
  networks now refuse to peer with each other. All libp2p protocol identifiers
  (Identify, Kademlia, Sync, GossipSub topics) include the network name
  (`mainnet` or `testnet`), so cross-network connections are rejected at the
  protocol-negotiation level. The `network.network_id` config field is
  auto-detected from `klever.node_url` if not explicitly set. This prevents
  data corruption from mixed-network syncing and channel ID collisions.

### Security
- **Cross-network peering vulnerability** — prior to this version, a testnet
  node and a mainnet node could discover, connect, and sync messages with each
  other because all protocol IDs and topic names were identical across networks.
  This could cause channel ID collisions and data corruption.

## [0.28.3] - 2026-04-11

### Changed
- **User profile endpoint returns empty profile instead of 404** — `GET /api/v1/users/:address`
  now returns a minimal profile object (`address`, `follower_count`, `following_count`) for
  addresses without a stored profile, instead of `404 user not found`. This avoids noisy
  console errors on web/desktop clients when displaying messages from users who haven't set
  up a profile yet.

## [0.28.2] - 2026-04-11

### Fixed
- **Anchor status always "none"** — `compute_anchor_status()` and `get_self_anchor_status()`
  used milliseconds for `now` but Klever TX timestamps stored in ANCHOR_BY_NODE keys are
  in unix seconds. The seconds-vs-milliseconds mismatch caused every timestamp comparison
  to fail, making all nodes show `level: "none"` regardless of actual anchoring activity.
  Both functions now use `as_secs()` consistently.

## [0.28.1] - 2026-04-11

### Fixed
- **PEER_DIRECTORY key collision** — persisted peer addresses and NodeAnnouncement
  entries shared the same CF without key prefixes. Peer addresses now use `pa:` prefix
  (`pa:{peer_id}` → multiaddr). Prevents cross-contamination where `dial_persisted_peers`
  tried to parse JSON announcements as multiaddrs, and `/network/nodes` tried to parse
  multiaddrs as JSON.
- **Unbounded peer address writes** — `persist_peer_addr()` now caps at 256 stored
  entries. Previously every Identify event wrote to storage with no limit.
- **O(n) reconnect queue eviction** — `remove(0)` replaced with `swap_remove(0)` for
  O(1) performance when the 128-entry queue is full.

## [0.28.0] - 2026-04-11

### Added
- **Persistent peer storage** — when an Ogmara peer is identified via the Identify
  protocol, its multiaddr is persisted to the `PEER_DIRECTORY` RocksDB column family.
  On startup, the node dials all stored peers (up to 64) alongside bootstrap nodes.
  This eliminates the single point of failure: if all bootstrap nodes are down, the
  node can still rejoin the network using previously-connected peers.
- **Stale peer cleanup** — when reconnection attempts are exhausted (10 attempts),
  the peer is removed from both in-memory cache and persistent storage.

## [0.27.4] - 2026-04-11

### Fixed
- **Empty bootstrap_nodes auto-populated on startup** — existing configs with
  `bootstrap_nodes = []` (from pre-v0.27.2) now get the official bootstrap nodes
  injected at load time via a config migration. Logged as "Config migration: adding
  default bootstrap nodes". No manual config editing required for upgrades.

## [0.27.3] - 2026-04-11

### Fixed
- **DNS bootstrap nodes couldn't resolve** — the libp2p swarm was built without
  the DNS transport (`.with_dns()`), so `/dns4/node.ogmara.org/...` multiaddrs
  silently failed to dial. Added `dns` feature to libp2p and `.with_dns()` to
  the swarm builder. This was the root cause of new nodes not connecting to the
  network even with bootstrap nodes configured.
- **Bootstrap redial errors invisible** — dial failures were logged at `debug`
  level, invisible at default `info` log level. Upgraded to `warn`/`info`.

## [0.27.2] - 2026-04-11

### Added
- **Default bootstrap nodes** — `ogmara-node init` now generates config with the
  official Ogmara bootstrap node (`node.ogmara.org`) pre-configured for both TCP
  and QUIC transports. New node operators no longer need to manually find and add
  bootstrap peers — the node connects to the network automatically on first start.
  Uses DNS-based multiaddrs (`/dns4/`) so the config survives IP changes.
- **Bootstrap nodes in struct default** — if `bootstrap_nodes` is omitted from
  `ogmara.toml`, the official nodes are used automatically via `serde(default)`.

## [0.27.1] - 2026-04-11

### Fixed
- **Unbounded reconnect queue** — capped at 128 entries, evicts oldest when full.
  Prevents memory growth from mass disconnection events.
- **Unbounded known_peer_addrs** — capped at 2048 entries. Addresses are cleaned up
  when reconnection attempts are exhausted (max 10 attempts).

## [0.27.0] - 2026-04-11

### Fixed
- **Peer reconnection deadlock** — nodes could not reconnect after restart because
  Kademlia bootstrap was skipped when `peer_count == 0`, creating a deadlock: can't
  find peers without bootstrap, can't bootstrap without peers. Now always attempts
  Kademlia bootstrap and redials configured bootstrap nodes when peer count is zero.
- **No reconnection on peer disconnect** — when a peer disconnected, the node forgot
  about it entirely with no retry. Now queues disconnected peers for reconnection with
  exponential backoff (5s base, doubling up to 5 min, max 10 attempts).
- **Idle connection timeout too aggressive** — was 60 seconds, causing peers to
  disconnect during quiet periods. Increased to 5 minutes.
- **Non-Ogmara peers polluted DHT** — Identify results from non-Ogmara peers were
  added to the Kademlia routing table, wasting queries. Now only adds peers whose
  protocol version starts with `/ogmara/`.
- **GossipSub Unsubscribed event ignored** — peer unsubscriptions were silently
  swallowed. Now logged for mesh debugging.
- **GossipsubNotSupported event ignored** — peers that don't support GossipSub were
  silently accepted. Now logged for protocol compatibility tracking.

### Added
- **Peer reconnection with exponential backoff** — `ReconnectEntry` queue processes
  every 10 seconds. Disconnected Ogmara peers are redialed with 5s→10s→20s→...→5min
  backoff, up to 10 attempts. Successfully reconnected peers are removed from queue.
- **Known peer address tracking** — stores the first listen address from Identify
  for each peer. Used for reconnection after disconnect.
- **Periodic bootstrap node redial** — every 30 seconds, if peer count is zero,
  actively redials all configured bootstrap nodes. Previously only dialed once at
  startup.
- **Per-peer connection limit** — max 2 connections per peer to prevent a single
  peer from exhausting the inbound connection limit.

## [0.26.1] - 2026-04-11

### Added
- **PoW counter in dashboard** — Messages tab now shows "PoW Required" count
  separately from "Rejected". Previously PoW rejections were uncounted.
- **Recent rejections log** — Messages tab shows the last 20 rejection reasons
  with timestamps and author addresses. Helps node operators diagnose why messages
  are failing (signature errors, timestamp drift, PoW required, payload validation).
- **`GET /admin/metrics/rejections`** — REST endpoint returning last 50 rejections
  with reason, author, and timestamp.

### Fixed
- **"Failed Signatures" renamed to "Rejected"** — the counter tracks ALL rejection
  reasons (signature, timestamp, rate limit, payload), not just signature failures.
  The old label was misleading.

## [0.26.0] - 2026-04-10

### Added
- **IP rate limiting** — per-IP request throttling via `governor` crate middleware.
  Configured via `api.rate_limit_per_ip` (default: 100 req/min). Previously this
  config value existed but was deliberately ignored (`_rate_limit_per_minute`).
- **Proof-of-Work anti-spam** — new wallets must solve a SHA-256 hash puzzle
  (~2-3 seconds) before their first message is accepted. On-chain registered
  wallets and wallets that have previously solved a challenge are exempt.
  Configurable via `[api.pow]` section (difficulty, TTL, enable/disable).
- **Known wallets persistence** — new `KNOWN_WALLETS` RocksDB column family
  stores wallets that have solved PoW or are on-chain registered. Survives
  node restarts (unlike in-memory rate limit counters).
- **PoW API endpoints** — `POST /api/v1/pow/challenge` and
  `POST /api/v1/pow/verify` for requesting and submitting PoW solutions.
- **Background cleanup task** — periodic eviction (every 5 min) of stale
  per-user rate limit entries and expired PoW challenges.

### Fixed
- Rate limit entries now cleaned up periodically. Previously
  `cleanup_rate_limits()` existed but was never called, causing unbounded
  memory growth.

### Security
- Mitigates Sybil spam attacks via key rotation. Each new wallet identity
  now requires ~2-3 seconds of CPU work before posting, making mass identity
  creation impractical (1000 wallets = ~30-40 min CPU time).
- IP-based rate limiting prevents HTTP-level DoS from single sources.

## [0.25.2] - 2026-04-10

### Fixed
- **Messages card showed total envelopes, not chat messages** — the "Messages"
  card on the Overview tab was showing `TOTAL_MESSAGES` which includes ALL
  envelope types (chat, news, profiles, channel events, delegations, etc.).
  Now shows `channel_messages_total` (actual chat messages) as the primary
  number, with news count and total envelopes as a label below.

### Added
- **Message type breakdown** in WebSocket payload — `channel_messages_total`
  and `news_messages_total` fields added alongside `messages_total`.

## [0.25.1] - 2026-04-10

### Security
- **Challenge nonce failures now return errors** — previously, if the mutex was
  poisoned or the 100-nonce limit was reached, the server returned a nonce that
  could never be consumed (silent failure). Now returns HTTP 503 with an error
  message. Prevents DoS via challenge pool exhaustion.
- **Cookie parse errors handled** — `cookie.parse().unwrap()` replaced with
  graceful error handling to prevent panics on malformed session tokens.
- **Atomic WebSocket connection limit** — the check-and-increment was a non-atomic
  load+compare that could exceed the 10-connection limit under concurrency. Now
  uses `fetch_update` for a single atomic operation.
- **Mutex poison logged on challenge consume** — poisoned mutex during nonce
  consumption now logs a warning instead of silently returning None.

## [0.25.0] - 2026-04-10

### Added
- **Chain sync lag** — chain scanner now stores the chain tip height in NODE_STATE
  on every poll cycle. Dashboard computes real `sync_lag_blocks` as `chain_tip -
  last_indexed_block` instead of hardcoded 0.
- **Alert history endpoint** — `GET /admin/alerts/history` returns the last 100
  alerts from the shared AlertEngine history (severity, condition, message, timestamp).
- **Alerts tab wired** — loads alert history from the REST endpoint with severity
  color coding. Shows "No alerts recorded" when alerts are disabled.
- **Alert banner wired** — top-of-page banner now shows the latest unresolved alert
  from the history endpoint. Previously was dead HTML that never triggered.
- **History ring buffer charts** — Network, Storage, and Messages tabs now fetch
  real 1-minute resolution data from `GET /admin/metrics/history` instead of relying
  solely on the 2-second in-browser sparkline buffer. Charts show actual last-hour
  data from the server's ring buffer.

### Fixed
- **Klever health dot** — now turns yellow when sync lag exceeds 100 blocks (was
  only checking if any block was ever indexed).
- **Anchoring health dot** — now turns yellow when last anchor age exceeds 2 hours
  (was only checking if any anchor existed, regardless of recency).

## [0.24.9] - 2026-04-10

### Fixed
- **Message counters were always zero** — counters were only wired into the GossipSub
  handler. Messages from REST API (`POST /api/v1/messages`) and sync protocol were
  not counted. Added counter increments to `post_message` route handler (received,
  stored, failed) and sync response handler (received, stored, failed per message).

## [0.24.8] - 2026-04-10

### Fixed
- **Storage tab disk chart was empty** — the `chart-disk` container existed but
  was never rendered into. Added disk usage data to sparkline collection and
  wired `lineChart()` call when the Storage tab is active.

## [0.24.7] - 2026-04-10

### Fixed
- **Anchor count was inflated** — used RocksDB `estimate-num-keys` which grows
  with each flush/compaction. Now uses `get_self_anchor_status()` which accurately
  counts this node's anchors from the `ANCHOR_BY_NODE` column family.

### Added
- **Ogmara favicon** — embedded the official purple-blue monogram "O" SVG favicon
  as an inline data URI in the dashboard page.

## [0.24.6] - 2026-04-10

### Fixed
- **Line charts no longer stretched** — charts now use the container's actual pixel
  dimensions instead of a fixed viewBox with `preserveAspectRatio="none"`, which
  was causing extreme horizontal stretching on wide screens.
- **Y-axis labels on zero-value charts** — when all values are 0, the axis showed
  "1,1,1,0,0" (rounded integers from a 0-1 range). Now uses smart formatting
  (decimal places based on value range) and anchors Y-axis at 0 when appropriate.

## [0.24.5] - 2026-04-10

### Fixed
- **Klever block number shows full value** — was shortened via `fmt()` (e.g., "9.2M"),
  now displays with locale formatting (e.g., "9,220,119").

## [0.24.4] - 2026-04-10

### Fixed
- **Klever Extension detection** — was only checking `window.klever` (K5 mobile),
  now checks both `window.kleverWeb` (desktop extension) and `window.klever`.
  Desktop extension requires `initialize()` before `getWalletAddress()`. Message
  signing tries `window.klever.signMessage` first, then `window.kleverWeb.signMessage`
  as fallback. Matches the patterns used in the web and desktop apps.

## [0.24.3] - 2026-04-10

### Fixed
- **Dashboard page loads without auth** — the HTML page was behind the auth
  middleware, returning "authentication required" before the login UI could
  render. Moved `/admin/dashboard` to the public route group alongside the
  auth endpoints. Data endpoints (metrics, WebSocket) remain protected.

## [0.24.2] - 2026-04-10

### Fixed
- **Admin auth middleware Extension ordering** — the `AdminAuthState` extension
  layer was added inside the middleware layer, making it unavailable when the
  middleware ran. Swapped layer order so Extension is outermost (available first).

## [0.24.1] - 2026-04-10

### Fixed
- **Reverse proxy support for admin auth** — the localhost bypass now checks
  `X-Forwarded-For` header when the TCP peer is loopback. Without this, all
  requests through Apache/nginx appeared as localhost and bypassed auth entirely.
  Only trusts the header when TCP peer is `127.0.0.1` (prevents spoofing from
  remote clients).
- **Cookie path changed from `/admin` to `/`** — ensures the session cookie is
  sent for auth endpoint requests at `/admin/auth/*` which were outside the
  previous path scope.
- **Cookie SameSite changed from Strict to Lax** — Strict blocks the cookie on
  initial navigation from external links (e.g., bookmarks). Lax allows it.
- **Added Secure flag to session cookies** — ensures cookies are only sent over
  HTTPS in production.

## [0.24.0] - 2026-04-10

### Added
- **Wallet-based dashboard authentication** — challenge-response login using Klever
  wallet signatures (spec 10-dashboard.md §5). Flow: GET `/admin/auth/challenge` →
  sign with Klever Extension → POST `/admin/auth/login` → HMAC-signed session token.
  Enables remote dashboard access for wallets listed in `admin_wallets` config.
- **Login page in dashboard UI** — "Connect Wallet" button integrates with Klever
  Extension (`window.klever.signMessage`). Shows wallet address on success, logout
  button clears session. Localhost access remains auth-free (bypass preserved).
- **Session tokens** — HMAC-SHA256 signed, HttpOnly cookie + Bearer header support,
  configurable TTL (default 24h), invalidated on node restart (new HMAC secret).
- **Admin auth middleware** — replaces `localhost_only`. Passes localhost requests
  without auth, validates session token for remote requests, rejects if no
  `admin_wallets` configured.
- **`/admin/auth/challenge`** — generates 32-byte random nonce with 5-minute TTL.
- **`/admin/auth/login`** — verifies nonce, wallet address against admin list,
  Klever message signature, issues session token + cookie.
- **`/admin/auth/logout`** — clears session cookie.

### Security
- Nonces are single-use and TTL-bounded (5 min, max 100 pending).
- Session tokens use constant-time comparison to prevent timing attacks.
- Challenge nonces pruned on every new challenge request.
- WebSocket connection limit (max 10) prevents local DoS.
- Secret config fields (`bot_token`, `webhook_url`, `auth_token`) marked
  `skip_serializing` with redacted `Debug` impl — never leak via logs or serialization.

## [0.23.0] - 2026-04-09

### Added
- **Node operator dashboard** — complete multi-section SPA served at `/admin/dashboard`
  with real-time metrics via WebSocket (2s push). Sections: Overview (health indicators,
  metric cards with sparklines), Network (peers table, bandwidth charts), Storage
  (RocksDB column family breakdown, IPFS stats), Messages (throughput charts, counters),
  Alerts (status display). Dark theme default with light toggle. Vanilla HTML/CSS/JS,
  inline SVG charts, zero external dependencies. (spec 10-dashboard.md)
- **Metrics collection infrastructure** — background `MetricsCollector` task sampling
  CPU/memory/disk via `sysinfo` crate, network counters via shared atomics, storage
  stats via RocksDB properties, IPFS stats via HTTP API. 24-hour ring buffer at
  1-minute resolution (~280 KB memory).
- **New admin REST endpoints** — `GET /admin/metrics/snapshot` (full current metrics),
  `GET /admin/metrics/history` (time-series from ring buffer), `GET /admin/metrics/peers`
  (detailed peer table), `GET /admin/metrics/storage` (column family breakdown).
- **Network counters** — `NetworkCounters` struct with shared atomics tracking bytes
  in/out, messages received/relayed/stored, failed validations, rate-limited requests.
  Wired into NetworkService gossip handlers for real-time tracking.
- **Alert engine** — background task evaluating configurable thresholds every 30 seconds.
  Conditions: IPFS unreachable, low peers, high disk/memory, SC sync lag. Dispatchers:
  Telegram, Discord, generic webhook. Severity levels: critical, warning, info.
  Cooldown support to prevent spam. (spec 10-dashboard.md §9)
- **`[alerts.ogmara_channel]` config** — configuration for posting alerts to an Ogmara
  private channel using the operator's wallet identity. (dispatcher implementation in
  next version)
- **`[metrics]` config section** — configurable sampling intervals for system (10s),
  IPFS (30s), storage (60s), and ring buffer capacity (1440 slots = 24h).
- **`admin_wallets` and `session_ttl_hours`** in `[api.admin]` config — preparation
  for wallet-signature dashboard authentication (auth endpoints in next version).
- **`Storage::estimate_db_size()`** — estimates live data size across all column families.
- **`Storage::cf_stats()`** — returns per-CF key count and size estimates.
- **`IpfsClient::repo_stat()`** — queries IPFS repo size and object count.

### Changed
- **Dashboard WebSocket payload** upgraded to v2 format with structured sections:
  `node`, `system`, `network`, `storage`, `ipfs`, `chain`, `anchoring`.
- **Alert severity levels** standardized to `critical`/`warning`/`info` (was
  `error`/`warning`/`info`). Node restart alert renamed to `node_started` (info
  severity, fires on every startup for uptime tracking).

## [0.22.0] - 2026-04-06

### Added
- **Connected peers in `/api/v1/network/nodes`** — peers that are connected via
  libp2p but haven't sent a `NodeAnnouncement` yet now appear in the nodes list.
  Uses the Identify protocol to extract the peer's Ed25519 public key and compute
  their Ogmara node_id. Entries are added on connection and removed on disconnect.
  This ensures the dashboard shows all reachable nodes, not just those that have
  completed the 5-minute announcement cycle.

## [0.21.0] - 2026-04-06

### Added
- **GossipSub publishing from API layer** — messages submitted via `POST /api/v1/messages`
  are now published to the appropriate GossipSub topic after validation and storage.
  Previously, accepted messages were stored locally but never forwarded to peers — the
  API layer had no connection to the network layer. Added an `mpsc` channel from the
  API to the network event loop for gossip publishing. Topic routing covers chat
  messages (channel topics), news posts (global), profile updates, DMs (recipient
  topic), and node announcements (network topic).

## [0.20.1] - 2026-04-06

### Fixed
- **Sync rejects historical messages** — the message router applied the ±5 minute
  timestamp drift check to synced historical messages, rejecting 79 of 81 messages
  in testing. Added `process_synced_message()` which skips timestamp and rate-limit
  validation while still enforcing signature, identity, and payload checks.
- **GossipSub mesh can't form with <5 peers** — the default `mesh_n_low=5` meant
  GossipSub couldn't form a mesh with fewer than 5 nodes, so `publish()` never
  reached the other node. NodeAnnouncements were published locally but never
  delivered. Tuned mesh parameters: `mesh_n=3, mesh_n_low=1, mesh_outbound_min=1`
  so the mesh forms with as few as 1 peer.

## [0.20.0] - 2026-04-06

### Added
- **Periodic NodeAnnouncement publishing** — the node now announces itself to
  the `/ogmara/v1/network` GossipSub topic every 5 minutes, and immediately on
  first peer connection. The announcement includes node_id, served channels,
  user count, capabilities, and public API URL. This is how nodes discover each
  other and appear in the `/api/v1/network/nodes` endpoint and the website's
  network dashboard. Previously, NodeAnnouncement was defined in the protocol
  but never published — nodes were invisible to each other.

## [0.19.0] - 2026-04-06

### Added
- **Sync protocol: initial message sync on peer connection** — when a peer is
  identified as an Ogmara node, the node sends `SyncRequest` for every subscribed
  channel, requesting messages after the latest Lamport timestamp already stored
  locally. This is how new nodes catch up on historical messages.
- `Storage::latest_channel_timestamp()` — finds the most recent Lamport timestamp
  for a channel by seeking to the end of the CHANNEL_MSGS index.
- `Storage::iter_cf_from()` — iterates a column family from a seek position,
  bounded by a prefix. Used for incremental sync (after_timestamp filtering).

### Fixed
- **Sync response was never sent** — `handle_sync_request()` built the response
  from local storage but dropped the `ResponseChannel` without sending it. The
  production node was preparing messages but never delivering them to the requester.
  Now `send_response()` is called on the swarm's request-response behaviour.
- **`after_timestamp` filter was ignored** — `fetch_channel_messages()` ignored
  the `after_timestamp` field, always returning messages from the start. Now seeks
  to the correct position in the CHANNEL_MSGS index.

## [0.18.0] - 2026-04-06

### Added
- **Auto-subscribe to channel GossipSub topics** — the node now subscribes to
  `/ogmara/v1/channel/{id}` for every channel it knows about. On startup, all
  existing channels from storage are subscribed. When the chain scanner discovers
  new channels, it notifies the network layer via an internal channel to subscribe
  immediately. Previously, only pinned channels and the three default topics
  (network, profile, news/global) were subscribed — meaning the node never
  received or relayed channel messages over GossipSub.
- `tokio::mpsc` bridge from chain scanner to network service for real-time
  channel topic subscription on discovery.

## [0.17.1] - 2026-04-06

### Fixed
- **Chain scanner rate limiting (HTTP 429)** — new nodes syncing from block 0 were
  hammering the Klever API with back-to-back requests, causing persistent 429 errors.
  Added exponential backoff (5s base, doubles each time, 120s cap) on rate-limit
  responses, inter-batch delays (500ms catch-up, 200ms near tip), and larger batch
  sizes during catch-up (2000 blocks vs 500 near tip).
- **Transaction API filtering** — queries now filter by `type=63` (SC invoke) and
  `toAddress=<contract>` server-side, dramatically reducing response size and API load.
  Previously fetched ALL transactions and filtered locally.
- **Missing transaction pagination** — the scanner now pages through all results
  instead of only processing the first 100 transactions per block range. Capped at
  50 pages with a warning if hit.
- Unparseable transactions now logged at debug level instead of silently skipped.

## [0.17.0] - 2026-04-06

### Added
- **Connection event diagnostics** — `OutgoingConnectionError`, `IncomingConnectionError`,
  and `Dialing` swarm events are now handled and logged. Previously these were silently
  swallowed by a catch-all handler, making handshake failures invisible.
- **Kademlia bootstrap integration** — bootstrap node peer IDs are extracted from
  multiaddrs and added to the Kademlia routing table before dialing. Kademlia
  `bootstrap()` is triggered on first peer connection and retried every 30 seconds.
  Previously Kademlia always reported "No known peers" because bootstrap nodes were
  never registered in the DHT.
- **Connection limits** — `max_peers` config is now enforced via libp2p's
  `connection_limits::Behaviour`. Inbound connections are capped at half of
  `max_peers` (default 25) to prevent resource exhaustion from a single source.

### Changed
- `ConnectionEstablished` and `ConnectionClosed` events upgraded from `debug!` to
  `info!` level with additional fields: direction (inbound/outbound), remote address,
  total peer count, and close cause
- `Identify::Received` upgraded from `debug!` to `info!` level with listen address count
- Kademlia `RoutingUpdated` events logged at `info!` level (was `debug!`)
- Identify address injection capped at 16 addresses per peer to mitigate routing
  table poisoning

### Fixed
- **Health endpoint peer count always 0** — the network layer now shares an atomic
  peer counter with the API layer. `ConnectionEstablished` and `ConnectionClosed`
  update the shared counter, so `/api/v1/health` and `/api/v1/network/stats` report
  the actual connected peer count.

### Security
- Added `memory-connection-limits` feature to libp2p to enforce `max_peers` config
- Capped Identify listen address injection (max 16 per peer) to prevent DHT poisoning

## [0.16.0] - 2026-04-06

### Added
- **State anchoring to Klever blockchain** — the node can now periodically compute
  a Merkle root of L2 state (users, channels, delegations) and submit it on-chain
  by invoking the `anchorState` endpoint on the Ogmara KApp smart contract. This
  creates verifiable trust anchors proving L2 state at each checkpoint.
- `StateAnchorer` background task (`chain/anchoring.rs`) with configurable interval,
  exponential backoff on failure, and graceful shutdown handling
- `[anchoring]` config section with `enabled`, `interval_seconds`, and optional
  `wallet_key` (supports `OGMARA_ANCHOR_WALLET_KEY` env var for secret management)
- `compute_current_state_root()` on `Storage` — iterates USERS, CHANNELS, and
  DELEGATIONS column families to build the Merkle tree and produce the state root
- `POST /admin/state/anchor` — trigger an immediate state anchor on-demand
- `GET /admin/state/latest` — returns the current Merkle root, message/channel/user
  counts, and last anchor timestamp
- Full Klever TX construction flow: build → decode hash → Ed25519 sign → broadcast
- Unit tests for hex encoding and SC call data construction

### Security
- Anchor wallet key is redacted in Debug output and skipped during serialization
- Supports loading wallet key from environment variable instead of config file
- Intermediate key material is zeroized after use
- HTTP status codes checked before parsing Klever API responses

## [0.15.0] - 2026-04-05

### Added
- **Device address prefix (`ogd1...`)** — device keys now use a distinct bech32
  prefix `ogd` instead of `klv`, making them visually distinguishable from wallet
  addresses. Prevents confusion between ephemeral device keys and wallet identities.
- `device_pubkey_to_address()` function in crypto module for encoding device
  public keys with the `ogd` HRP
- `is_device_address()` helper to check if an address uses the device prefix
- One-time startup migration (`migrate_device_hrp`) re-derives all existing
  device addresses in `DEVICE_WALLET_MAP` and `WALLET_DEVICES` from `klv1` to
  `ogd1` format

### Changed
- `address_to_pubkey_bytes()` and `address_to_verifying_key()` now accept both
  `klv1...` (wallet) and `ogd1...` (device) addresses
- Auth middleware accepts `ogd1...` device addresses in `X-Ogmara-Address` header
- `/api/v1/devices/register` now returns `ogd1...` device addresses
- Chain scanner writes `ogd1...` device addresses for on-chain delegations

## [0.14.0] - 2026-04-05

### Changed
- **Tiered identity access** — unverified wallets (no on-chain registration) can
  now use basic features: chat messages, news posts, comments, reactions, DMs,
  channel join/leave, follows, profile updates, and reports. Advanced features
  (edits, deletes, channel creation/management, moderation, private channels)
  still require on-chain registration via the Klever smart contract.
- `requires_verified_identity()` method on `MessageType` determines which
  messages need on-chain verification vs. just a valid signature
- Router Step 4d now checks `registered_at > 0` in the USERS record to
  distinguish on-chain registered users from profile-only records
- `ProfileUpdate`-created USERS records now set `registered_at: 0` (previously
  used the envelope timestamp), clearly distinguishing them from on-chain
  registrations set by the chain scanner

## [0.13.3] - 2026-04-05

### Added
- **Unread divider support** — `GET /channels/{id}/messages` now includes
  `last_read_ts` in the response when the caller is authenticated, enabling
  clients to render a "New messages" divider at the first unread message

## [0.13.2] - 2026-04-05

### Added
- **Incremental message fetching** — `after` query parameter on
  `GET /channels/{id}/messages` and `GET /dm/{address}/messages` endpoints.
  Clients can poll with `after=<latest_msg_id>` to fetch only new messages
  instead of re-fetching the entire history. Reduces server load and bandwidth.
- `prefix_iter_cf_after` storage method for efficient forward seeks past a
  cursor key in RocksDB column families

## [0.13.1] - 2026-04-04

### Fixed
- Stored notification JSON now uses SDK field names (`type`/`from` instead of
  `notification_type`/`author`, `channel_id` as string) — notifications now
  appear correctly on the web app's Notifications page

## [0.13.0] - 2026-04-04

### Added

- **Private channel anchor node model** — private channels are now hosted on a
  single anchor node (the creator's node) with no GossipSub metadata leakage.
  Members access private channels through their home node, which proxies
  authenticated requests to the anchor node via libp2p (spec §5.5.5)
- **New message type: `PrivateChannelKeyDistribution` (0x60)** — allows channel
  creators/admins to distribute encrypted group keys to members. The anchor node
  stores opaque key material but cannot decrypt it (spec §8.1.1)
- **New content request types**: `PrivateChannelMessages` (0x07) and
  `PrivateChannelKeys` (0x08) for authenticated cross-node private channel access
- **New API endpoints**: `GET/POST /api/v1/channels/{id}/keys` for fetching and
  distributing encrypted group key material (members-only, 404 for non-members)
- **New storage column families**: `private_channel_keys` (encrypted key material
  per epoch), `private_channel_anchors` (remote anchor node URLs)
- **Authenticated sync protocol** — `SyncRequest` now supports `requester`,
  `proof`, and `proof_timestamp` fields for Ed25519-signed membership proofs
  when accessing private channel data across nodes
- **`PrivateContentRequest` and `PrivateChannelSubscribe` types** — protocol
  structs for authenticated content fetching and live subscription streams

### Changed

- `ChannelInvitePayload` now includes `anchor_node: Option<String>` field
  (mandatory for private channels) — tells the invited user's node where to
  connect for the channel
- `NodeAnnouncementPayload.channels` now explicitly filters out private channels
  (type 0x02) when storing peer directory entries — defense-in-depth even if a
  misbehaving node includes them
- `ContentRequestType` extended with `PrivateChannelMessages` and
  `PrivateChannelKeys` variants

## [0.12.3] - 2026-04-04

### Fixed

- DM unread counts now exclude the requesting user's own messages (same fix as channels in v0.11.4)

## [0.12.2] - 2026-04-04

### Changed

- Private channel join now allowed via invite links by default — knowing the channel ID (via shared link) is treated as proof of invitation. Owners can disable this with `invite_links_disabled: true` in channel metadata

## [0.12.1] - 2026-04-04

### Fixed

- `GET /api/v1/channels/:id` now returns limited channel info (name, slug, description, type, member count) for private channels when the caller is not a member, instead of 404 — enables invite/join page to display channel details

## [0.12.0] - 2026-04-04

### Added
- **Notification engine wired into node startup** — `NotificationEngine` is now
  created during `Node::run()` and connected to both the GossipSub message pipeline
  and the REST API message submission endpoint
- Mention detection for `ChatMessage` and `NewsComment` — parses the `mentions`
  field and delivers notifications to locally connected users
- Push gateway integration — when `[push_gateway]` is configured, notifications
  are forwarded via HTTP POST to the push gateway with correct `PushTrigger` payload
- WebSocket user tracking — authenticated WS clients are registered/unregistered
  with the notification engine for real-time mention matching
- `RouteResult::Accepted` now carries `raw_bytes` for downstream processing
  without re-deserialization
- `NotificationEngine` uses `Arc<RwLock<HashSet>>` for thread-safe local user tracking
- `AppState::with_broadcast()` constructor for sharing the broadcast channel
  between the notification engine and WebSocket layer

## [0.11.6] - 2026-04-04

### Fixed

- User profile endpoint now returns `follower_count` and `following_count` from cached counts

## [0.11.5] - 2026-04-04

### Fixed

- Edited messages now return the updated content — `enrich_message_json` fetches the latest edit envelope and replaces the original payload with `EditPayload.content`

## [0.11.4] - 2026-04-04

### Added

- `GET /api/v1/settings` endpoint — returns encrypted settings with `encrypted_settings`, `nonce`, and `key_epoch` fields

### Fixed

- Settings sync now stores full payload (nonce + key_epoch) instead of just ciphertext, so clients can decrypt
- Unread counts no longer include the requesting user's own messages

## [0.11.3] - 2026-04-04

### Fixed

- Chat message reactions now included in API responses — `enrich_message_json` adds `reactions` field with emoji counts from `CHAT_REACTION_COUNTS` storage

## [0.11.2] - 2026-04-04

### Added

- **Self-entry in `/api/v1/network/nodes`**: Node now includes itself as the first entry in the node list with real data (node_id, channels, user_count, anchor_status) instead of relying solely on peer announcements
- **`NodeAnnouncement` persistence**: `NodeAnnouncement` (0xE0) messages are now stored in the `PEER_DIRECTORY` column family, populating the network node list from gossip
- **`public_url` config option**: New `[api]` config field to advertise the node's public API endpoint in the network node list

### Security

- **NodeAnnouncement identity verification**: Claimed `node_id` in announcements is verified against the envelope author's public key (`Base58(SHA-256(pubkey)[:20])`) to prevent spoofing
- **Announcement payload validation**: `api_endpoint` validated as HTTP/HTTPS URL (max 256 bytes), `channels` list capped at 10,000 entries
- **Peer directory size cap**: Maximum 10,000 entries; new nodes rejected when at capacity (existing nodes can still update)
- **TTL filtering**: Stale peer entries (past `last_seen + ttl_seconds`) excluded from API response

## [0.11.1] - 2026-04-02

### Fixed

- **ChannelUpdate not applied**: ChannelUpdate envelopes were authorized and validated but never written to storage — channel edits (name, description, logo, banner, website, tags) are now merged into existing channel metadata
- **Chain scanner overwrites L2 metadata**: On-chain `channelCreated` events were overwriting the full channel record with `display_name: None` and `description: None`, erasing the L2-provided values. The scanner now preserves existing `display_name`, `description`, and `member_count` when re-processing a known channel

## [0.11.0] - 2026-04-02

### Added
- **9 new column families** — `deletion_markers`, `edit_history`, `chat_reactions`,
  `chat_reaction_counts`, `reports`, `counter_votes`, `channel_mutes`,
  `settings_sync`, `notifications` with full key encoders and storage helpers.
- **Moderation routing** — `Report` (0x40), `CounterVote` (0x41), and `ChannelMute`
  (0x42) messages now stored and indexed. Reports and counter-votes tracked per
  target. Mutes stored with expiration support.
- **Account/Device routing** — `SettingsSync` (0x33) stores encrypted settings
  per user. `DeviceRevocation` (0x32) revokes device keys via identity resolver.
  `DeletionRequest` (0x50) soft-deletes single messages or all user news posts.
- **5 new API endpoints:**
  - `GET /api/v1/users/{address}/posts` — user's news posts with enrichment
  - `GET /api/v1/notifications` — persisted mention notifications (30-day retention)
  - `GET /api/v1/moderation/reports?target=<hex>` — transparency log with score
  - `GET /api/v1/moderation/user/{address}` — reputation profile with trust score
  - `GET /api/v1/account/export` — downloadable text file with all user data
- **Notification persistence** — NotificationEngine now stores notifications in
  the NOTIFICATIONS CF for API retrieval, not just WebSocket broadcast.
- **`create_channel` handler** — `POST /api/v1/channels` now returns
  `{ "ok": true, "msg_id": "...", "channel_id": N }` instead of generic post_message.
- **`enrich_message_json` helper** — centralized deletion/edit status enrichment
  applied to all message-returning endpoints.
- **Mute enforcement in API** — `get_channel_messages` adds `"muted": true` flag
  on messages from muted authors (content still delivered, clients hide by default).

### Changed
- All message-returning endpoints now check `DELETION_MARKERS` and `EDIT_HISTORY`,
  adding `"deleted": true` / `"edited": true` fields and blanking deleted payloads.
- Payload validators wired for CounterVote, ChannelMute, SettingsSync,
  DeviceRevocation, and DeletionRequest message types.

### Removed
- Stale TODO comment about ChannelDelete in router.rs (already implemented via API).

## [0.10.0] - 2026-04-02

### Added
- **Edit/Delete message routing (Phase 2)** — full routing pipeline for 8
  message types: ChatEdit, ChatDelete, ChatReaction, DirectMessageEdit,
  DirectMessageDelete, DirectMessageReaction, NewsEdit, NewsDelete.
- **`authorize_edit_delete` method** — verifies original message authorship,
  enforces 30-minute edit window, and requires registered user for NewsEdit.
- **`extract_channel_id` for ChatEdit/ChatDelete** — enables channel-scoped
  ban enforcement for edit and delete operations.
- **`update_indexes` arms** — stores edit history (EDIT_HISTORY CF), deletion
  markers (DELETION_MARKERS CF), and chat reactions (CHAT_REACTIONS CF). DM
  reactions are encrypted and intentionally not indexed.
- **Payload validators** — `validate_chat_edit`, `validate_chat_delete`,
  `validate_dm_edit`, `validate_dm_delete`, `validate_news_edit`,
  `validate_news_delete` with type-specific length limits.
- **Type-specific validation dispatch** — Edit and Delete payloads now route
  to the correct validator based on `msg_type` (chat vs DM vs news limits).

## [0.9.7] - 2026-04-02

### Fixed
- **Device-signed registration rejected unnecessarily** — removed USERS CF
  existence check that blocked device-signed claims for wallets not yet
  registered on-chain. The device auth check (caller = device) is sufficient
  security. Added server-side logging for registration success/failure to
  aid debugging.

## [0.9.6] - 2026-04-02

### Added
- **Device-signed registration fallback** — `POST /api/v1/devices/register`
  now accepts device-signed claims (in addition to wallet-signed). When the
  wallet signature fails verification, the server checks if the claim was
  signed by the device key itself. Requires: caller must be the device (auth
  headers), and wallet must be a registered on-chain user (USERS CF).
  Enables K5 mobile browser device registration where `signMessage` is
  unavailable.

## [0.9.5] - 2026-04-02

### Fixed
- **Startup migration: backfill DEVICE_WALLET_MAP from DELEGATIONS** — v0.9.4
  fixed the scanner for new delegations, but existing delegations (already
  processed before the fix) were never backfilled. This one-time startup
  migration reads all active entries from `DELEGATIONS`, converts hex pubkeys
  to klv1 addresses, and creates the missing `DEVICE_WALLET_MAP` + `WALLET_DEVICES`
  entries. Fixes K5 wallet users unable to see private channels, DMs, or
  bookmarks on the web app opened in K5 browser.

## [0.9.4] - 2026-04-02

### Fixed
- **K5 delegation identity resolution broken** — chain scanner stored device
  delegations in `DELEGATIONS` CF but never wrote to `DEVICE_WALLET_MAP`.
  The auth middleware uses `DEVICE_WALLET_MAP` for device → wallet resolution,
  so K5-delegated devices were never resolved to their wallet address. All
  operations (channel access, DMs, unread counts) used the device address
  instead of the wallet address, causing cross-device identity mismatch.
  Scanner now writes both `DEVICE_WALLET_MAP` and `WALLET_DEVICES` entries
  when processing `DeviceDelegated` events.

## [0.9.3] - 2026-04-02

### Security
- **Private channel members/pins leak** — `GET /channels/:id/members` and
  `GET /channels/:id/pins` were fully public endpoints with no access control.
  Anyone could enumerate members and read pinned content of private channels.
  Now gated behind optional auth with `require_channel_access()` check.
- **Unread counts leaked private channels** — `GET /channels/unread` returned
  counts for all channels, revealing private channel IDs and activity to any
  authenticated user. Now filters out private channels the user isn't a member of.

### Changed
- Extracted `is_private_channel()` and `require_channel_access()` helpers to
  centralize the dual-format channel_type check across all endpoints.
- Moved `/channels/:id/members` and `/channels/:id/pins` from public routes
  to optional-auth routes.

## [0.9.2] - 2026-04-02

### Security
- **Router invite check bypassed for L2-created private channels** — the
  `ChannelJoin` authorization only checked `channel_type == 2` (integer), but
  L2-created channels stored it as `"Private"` (string). Users could join
  private channels without an invite. Now checks both forms.

### Fixed
- **channel_type serialization normalized** — router now stores `channel_type`
  as `u8` integer (matching the chain scanner) instead of serde enum string.
- **Startup migration** — one-time migration normalizes existing string
  `channel_type` values (`"Public"`, `"ReadPublic"`, `"Private"`) to integers
  (0, 1, 2) in the `CHANNELS` column family. Runs automatically on first boot.

## [0.9.1] - 2026-04-02

### Fixed
- **Private channel filter bypassed** — `channel_type` is stored as `"Private"`
  (string) by the message router but as `2` (integer) by the chain scanner.
  The privacy check only matched the integer form, so router-created private
  channels passed through the filter. Now checks both representations.

## [0.9.0] - 2026-04-02

### Security
- **Private channels exposed to everyone** — `list_channels`, `get_channel`, and
  `get_channel_messages` returned private channels (type 2) to all users including
  unauthenticated visitors. Private channels are now filtered from listings and
  return 404 for non-members on detail/messages endpoints.

### Added
- **Optional auth middleware** — `optional_auth_middleware` parses auth headers
  when present but passes through without error when missing. Used on public
  endpoints that need to optionally know the caller's identity.
- `check_channel_access()` helper — reusable private channel membership check
  used across list, detail, and messages endpoints.

## [0.8.4] - 2026-04-02

### Fixed
- **Chain scanner missing creator member** — channels created via on-chain events
  did not add the creator to `CHANNEL_MEMBERS` with role `"creator"`. This caused
  the web admin dashboard to be hidden for channel owners. Scanner now adds the
  creator as first member on new channel creation (consistent with message router).

## [0.8.3] - 2026-04-02

### Fixed
- **Channel deletion resurrection bug** — chain scanner unconditionally re-created
  deleted channels from on-chain `ChannelCreated` events. Added `DELETED_CHANNELS`
  tombstone column family; scanner now skips tombstoned channel IDs.
- **Incomplete channel cleanup** — `delete_channel` handler now also removes
  moderator records from `CHANNEL_MODERATORS` and decrements `TOTAL_CHANNELS`.
- **Non-atomic deletion** — tombstone write + channel metadata delete now use
  `WriteBatch` for crash-safe atomicity.
- **Silent error swallowing** — cleanup operations now log warnings on failure
  instead of discarding errors with `let _ =`.

### Added
- `DELETED_CHANNELS` column family — tombstone set (channel_id → deletion timestamp)
  prevents chain scanner from resurrecting intentionally deleted channels.
- `Storage::decrement_stat()` — saturating decrement for u64 stat counters.

## [0.7.0] - 2026-04-01

### Added
- **Direct Messaging endpoints** — full DM retrieval and read-state tracking:
  - `GET /api/v1/dm/conversations` — list DM conversations with peer address,
    last message preview, timestamp, and unread count. Paginated, deduplicated.
  - `GET /api/v1/dm/{address}/messages` — retrieve messages in a DM conversation.
    Computes conversation_id from auth user + path address.
  - `POST /api/v1/dm/{address}/read` — mark DM conversation as read (wall-clock cursor).
  - `GET /api/v1/dm/unread` — get unread DM counts per conversation, capped at 99.
- `DM_READ_STATE` column family — per-user per-conversation read cursors.
- `compute_conversation_id` — Keccak-256 of lexicographically sorted wallet addresses.
- `validate_direct_message` — validates recipient address, sender != recipient,
  content length, and conversation_id correctness.
- DM conversation index writes in `update_indexes` — both sender and recipient
  get entries in `DM_CONVERSATIONS` with the peer address stored as value.

### Fixed
- **DM_MESSAGES prefix extractor** — changed from 8 bytes to 32 bytes to match
  the conversation_id key prefix. Previous value caused incorrect bloom filter behavior.
- **DM_CONVERSATIONS prefix extractor** — changed from 8 bytes to 44 bytes to match
  klv1 bech32 address length.
- Address validation on DM GET endpoints — rejects non-klv1 or wrong-length addresses.

## [0.6.4] - 2026-04-01

### Added
- **Channel read state** — new `CHANNEL_READ_STATE` column family stores
  per-user per-channel read cursors (wall-clock timestamps).
- `POST /api/v1/channels/{channel_id}/read` — mark channel as read.
- `GET /api/v1/channels/unread` — get unread message counts per channel,
  comparing envelope timestamps against the read cursor. Capped at 99.

## [0.6.3] - 2026-04-01

### Fixed
- **Chain scanner no longer wipes profile data** — `UserRegistered` events
  now merge with existing user records, preserving `display_name`,
  `avatar_cid`, and `bio`. Previously, re-scanning a registration block
  would overwrite the entire record with empty profile fields.

## [0.6.2] - 2026-04-01

### Changed
- **API responses now return wallet addresses as author** — `envelope_to_json`
  resolves device keys to wallet addresses via the IdentityResolver. Clients
  always see the canonical wallet identity, never ephemeral device keys.
- `GET /api/v1/users/:address` now resolves device addresses to wallet
  addresses before profile lookup, so lookups by device key find the correct
  profile stored under the wallet address.
- `comment_count` added to `GET /api/v1/news` list response.
- Identity resolution errors are now logged instead of silently ignored.

## [0.6.1] - 2026-04-01

### Added
- **GET /api/v1/news/{msg_id}** — single news post endpoint returning the
  full post with engagement counts and a list of comments, enabling the
  web app's thread view.
- `comment_count` field in the `GET /api/v1/news` list response, allowing
  the feed to show how many comments each post has.

## [0.6.0] - 2026-04-01

### Added
- **Device-to-wallet identity mapping** (Phase 1: storage layer) — enables
  multi-device support where multiple device keys map to a single wallet address.
  New `DEVICE_WALLET_MAP` and `WALLET_DEVICES` column families in RocksDB.
  Storage methods: `register_device`, `revoke_device`, `resolve_wallet`, `list_devices`.
- **IdentityResolver** — in-memory DashMap cache backed by RocksDB for O(1)
  device→wallet resolution on hot paths. Bounded positive-only caching (50K max),
  cache warming at startup, structured logging for data corruption detection.
- 7 unit tests covering registration, resolution, revocation, multi-device,
  cache warming, and idempotent registration.
- **Auth middleware identity resolution** (Phase 2) — after signature verification,
  the middleware resolves device key → wallet address via IdentityResolver.
  `AuthUser` now has `address` (resolved wallet) and `signing_address` (device key).
  Fallback: if no mapping, device key IS the wallet (built-in wallet mode).
  Identity resolver warmed on node startup.
- **Device registration API** (Phase 3) — three new authenticated endpoints:
  `POST /api/v1/devices/register` (wallet-signed claim verification, max 10
  devices per wallet, caller binding), `DELETE /api/v1/devices/{device_address}`
  (wallet-owned revocation, sibling devices can manage each other),
  `GET /api/v1/devices` (list registered devices for authenticated wallet).
- **Message router identity resolution** (Phase 4) — after signature verification,
  `envelope.author` (device key) is resolved to wallet address via IdentityResolver.
  All storage/indexing, rate limiting, ban checks, and authorization use the
  resolved wallet identity. Signature verification still uses the device key.

### Fixed
- Ban expiration check now uses server wall-clock time instead of sender's
  claimed timestamp (prevents ban evasion via timestamp manipulation).
- Removed duplicate `NewsComment` match arm in `update_indexes`.
- Rate limiter counter uses `saturating_add` to prevent u32 overflow.

## [0.5.8] - 2026-04-01

### Changed
- Auth middleware now logs address, method, path, and timestamp on signature
  verification failure for debugging 401 errors

## [0.5.7] - 2026-04-01

### Changed
- **Body size limit** — increased from 1 MB to 10 MB to support media uploads
  (avatar images, attachments). The IPFS client's own size validation still
  enforces the configured max_upload_size_mb limit.

## [0.5.6] - 2026-04-01

### Fixed
- **ProfileUpdate now stored** — `update_indexes` was missing a handler for
  `MessageType::ProfileUpdate`, so profile envelopes were accepted but the
  user record was never updated. Now merges display_name, avatar_cid, and
  bio into the USERS column family. Creates a new user record if none exists
  (unregistered users can set profiles per spec).

## [0.5.5] - 2026-04-01

### Added
- **Media upload endpoint** — `POST /api/v1/media/upload` accepts multipart
  file uploads, validates MIME type and size, and stores on IPFS via Kubo.
  Returns `{ cid, size, mime_type }`. Requires authentication.
- **Media retrieval endpoint** — `GET /api/v1/media/:cid` fetches content
  from IPFS by CID. Public, with immutable cache headers. Detects content
  type from magic bytes (PNG, JPEG, GIF, WebP, PDF).
- IPFS client now stored in AppState and shared with API handlers.

## [0.5.4] - 2026-04-01

### Added
- **Contract address in stats endpoint** — `GET /api/v1/network/stats` now
  returns `contract_address` from the node's `klever.contract_address` config.
  Web/desktop clients use this for on-chain operations (tipping, registration)
  without needing a separate env var.

## [0.5.3] - 2026-04-01

### Added
- **Network field in stats endpoint** — `GET /api/v1/network/stats` now returns
  a `network` field ("testnet" or "mainnet"), derived from the configured Klever
  node URL. Allows clients to display which network the node is connected to.

## [0.5.2] - 2026-03-31

### Added
- **Auto channel membership** — users are automatically added as channel
  members when they send their first ChatMessage to a channel. Previously
  member_count was always 0 because no join mechanism existed.
- **ChannelCreate handler** — `update_indexes` now processes ChannelCreate
  envelopes: stores channel metadata, adds creator as first member,
  increments total_channels counter
- **ChannelJoin/Leave handlers** — adds/removes members from the
  CHANNEL_MEMBERS column family
- **NewsComment indexing** — comments are now indexed in NEWS_COMMENTS
  CF by (post_id, timestamp, msg_id) for future retrieval

### Security
- Channel member check uses `get_cf` before adding to prevent duplicate
  entries (idempotent on repeated messages)

## [0.5.1] - 2026-03-31

### Added

- **Split message counters** — `total_news_messages` and `total_channel_messages`
  fields in `/api/v1/network/stats` response, replacing the single combined
  `total_messages` count (which is still available for backwards compatibility)
- **Counter migration** — existing nodes automatically rebuild the new split
  counters from NEWS_FEED and CHANNEL_MSGS indexes on first startup after
  upgrade, with a `COUNTERS_V2` sentinel to prevent repeated rebuilds

## [0.5.0] - 2026-03-31

### Changed

- **Chain scanner: batch block scanning** — scans 500 blocks per API call
  instead of one-by-one, reducing API requests by 500x and avoiding Klever
  testnet rate limits
- **Chain scanner: use API for block height** — switched from
  `node_url/node/status` (aggressive rate limiting) to
  `api_url/v1.0/block/list?limit=1` for latest block height
- **Chain scanner: parse SC calls from transaction data** — Klever API
  receipts don't contain SC event identifiers. Rewrote scanner to match
  transactions by `contract[0].parameter.address` and decode function
  calls from the hex-encoded `data[0]` field (`functionName@arg1@arg2`)
- **Parser rewrite** — `parse_receipt()` replaced with `parse_sc_call()`
  that decodes SC function names and arguments directly from transaction
  data instead of receipt topics
- **Channel ID resolution** — `createChannel` events now resolved via
  `getChannelBySlug` SC view query since the channel ID isn't in the
  call data

### Fixed

- Missing semicolon after `public_routes` chain in API router setup
- RocksDB `cf_handle` return type updated to `Arc<BoundColumnFamily>`
  for compatibility with newer `rocksdb` crate versions
- All `WriteBatch` operations now pass `&cf_handle` references correctly
- `KleverTransaction` struct updated to match actual Klever API response
  format (contract array with parameter.address, data array with hex calls)

## [0.4.0] - 2026-03-31

### Added

- **Live Network Stats** — `GET /api/v1/network/stats` now returns real counts
  for `total_messages`, `total_users`, and `total_channels` instead of hardcoded
  zeros, making the website status bar reflect actual network state
- Stat counter keys in `NODE_STATE` column family (`stat_total_messages`,
  `stat_total_users`, `stat_total_channels`) with `get_stat()` and
  `increment_stat()` storage methods
- Automatic counter rebuild on startup — scans existing `MESSAGES`, `USERS`,
  and `CHANNELS` column families when counters are zero (handles upgrade from
  pre-stats versions)
- `NEWS_COMMENTS` column family — indexes comments by parent post
  `(post_id, timestamp, msg_id)` for efficient comment retrieval
- `NewsComment` messages now indexed in `update_indexes()` (previously fell
  through to the catchall and were invisible to queries)
- `encode_news_comment_key()` key encoding function
- `get_comment_count()` method on `Storage` for per-post comment counts

### Fixed

- Website status bar showing `0 Users`, `0 Messages`, `0 Channels` despite
  having stored content — stats endpoint was returning hardcoded zeros
- `NewsComment` messages stored but never indexed, making them unqueryable

## [0.3.0] - 2026-03-30

### Added

- **Node Anchor Verification** — nodes that anchor L2 state on-chain are now
  tracked with verification levels (`active`, `verified`, `none`)
- `ANCHOR_BY_NODE` column family — reverse index of anchors by submitting node
  for efficient per-node anchor history queries
- `compute_anchor_status()` — determines verification level based on anchor
  consistency over the last 7 days
- `get_self_anchor_status()` — reports this node's own anchoring activity
- `GET /api/v1/network/stats` now includes `anchor_status` object with
  `is_anchorer`, `last_anchor_height`, `last_anchor_age_seconds`,
  `total_anchors`, `anchoring_since`
- `GET /api/v1/network/nodes` — new endpoint listing all known peers with
  per-node `anchor_status` (verified, level, last_anchor_age_seconds,
  anchoring_since)
- Chain scanner now writes anchor-by-node reverse index when processing
  `stateAnchored` events

## [0.2.0] - 2026-03-30

### Security
- Authorization guard for all channel admin operations (add/remove mod, kick, ban, pin, invite)
  - Creator-only actions enforced (moderator management)
  - Per-permission checks for moderators (can_kick, can_ban, can_pin, etc.)
  - Cannot kick/ban the channel creator
- Ban enforcement in message pipeline — banned users rejected from channel-scoped messages
- Ban expiration enforcement — temporary bans auto-expire on read and in pipeline
- Per-action-type rate limiting (7 categories per spec Part 5) replacing flat counter
- Rate limiter memory cleanup (evicts expired entries)
- Atomic WriteBatch for follow/unfollow, reaction toggle, repost count updates
- Proper error propagation replacing `unwrap_or_default()` on serialization
- Ban list endpoint moved behind authentication (moderator/creator only)
- Ban reason now required per spec section 2.6
- Monotonic pin sequence to prevent pin_order collisions
- ContentRequest.limit capped to 500 per spec
- Feed endpoint fan-out capped to 200 followed users
- Bookmark removal uses O(1) reverse index instead of O(N) scan

### Added
- **News Engagement**
  - NewsReaction (0x24) and NewsRepost (0x25) message types
  - ReactionPayload reuse for news reactions (like, dislike, love, fire, funny)
  - NewsRepostPayload with optional quote comment (max 512 chars)
  - Storage: news_reactions, reaction_counts, reposts, repost_counts, bookmarks CFs
  - API: GET/POST news reactions, GET/POST reposts, GET/POST/DELETE bookmarks
  - Toggle-based reaction counting with cached counts
  - Repost idempotency (can't repost same post twice, can't repost own post)

- **Channel Administration**
  - 8 new message types: ChannelAddModerator (0x14), ChannelRemoveModerator (0x15),
    ChannelKick (0x16), ChannelBan (0x17), ChannelUnban (0x18), ChannelPinMessage (0x19),
    ChannelUnpinMessage (0x1A), ChannelInvite (0x1B)
  - ModeratorPermissions struct (can_mute, can_kick, can_ban, can_pin, can_edit_info, can_delete_msgs)
  - Storage: channel_moderators, channel_bans, channel_pins, channel_members, channel_invites CFs
  - API: Full CRUD for moderators, bans, pins, invites, member listing
  - Pin message FIFO (max 10 per channel, oldest removed when limit exceeded)
  - Ban records with duration, reason, banned_by tracking

- **Channel Update Extensions**
  - logo_cid, banner_cid, website_url, tags fields on ChannelUpdatePayload
  - Validation for website_url (max 256), tags (max 5, each max 64 chars)

- **Validation**
  - Full validation for all 10 new message types
  - Address format checks (klv1 prefix) on all target_user fields
  - Reason length limits (max 256) for kick/ban payloads

## [0.1.0] - 2026-03-29

### Added
- **Phase 1 — Foundation**
  - Core types: 27+ MessageType enum entries with full payload structs
  - Crypto module: Ed25519 signing in Klever message, TX, and Ogmara protocol formats
  - Keccak-256 hashing, bech32 address encoding, key generation
  - RocksDB storage with 17 column families and key encoding functions
  - Configuration loading from ogmara.toml with safe defaults
  - CLI with run, init, and identity subcommands
  - Node identity management with Lamport clock (atomic CAS)

- **Phase 2 — Networking**
  - libp2p composed behaviour: GossipSub, Kademlia DHT, mDNS, Identify, Request-Response
  - GossipSub topic management (channel, DM, news, profile, network topics)
  - Peer directory with TTL-based staleness tracking
  - Sync protocol: CBOR request-response for on-demand content fetching
  - Message router: 11-step pipeline with Ed25519 signature verification
  - Per-user rate limiting with sliding time windows
  - Type-specific payload validation for all message types

- **Phase 3 — Chain Integration**
  - Klever block scanner with configurable polling interval and cursor persistence
  - SC event parsing for all 8 Ogmara contract events
  - Local state building in RocksDB from on-chain events
  - IPFS client: upload with pinning, bounded retrieval, CID validation, health check
  - MIME type allowlist for uploads

- **Phase 4 — API**
  - REST API with Axum: health, stats, channels, messages, users, news
  - Authenticated endpoints with Klever wallet signature verification
  - WebSocket: authenticated (full read/write) and public (read-only)
  - Admin endpoints with localhost-only enforcement via ConnectInfo
  - 1 MB request body size limit, proper CORS configuration

- **Phase 5 — Advanced**
  - Merkle tree with SHA-256 and domain separation (leaf/internal node prefixes)
  - State manager for computing state roots from users/channels/delegations
  - Notification engine with mention detection and push gateway integration
  - Alerting system: Telegram, Discord, webhook channels with cooldown
  - Embedded admin dashboard (self-contained HTML/CSS/JS, dark/light theme)
  - Dashboard metrics WebSocket with 2-second push interval

- **Social Features (backport)**
  - Follow/Unfollow message types (0x34, 0x35) with validation
  - Three storage column families: follows, followers, follower_counts
  - Bidirectional follow indexes with cached counts
  - API endpoints: followers, following, follow, unfollow, personal feed

### Security
- All ingestion paths (gossip + sync) route through MessageRouter
- Ed25519 signature verification on every message
- CID format validation on all IPFS API calls
- Admin endpoints locked to localhost via IP check middleware
- WebSocket auth verifies Klever signature
- Safe integer parsing (try_from, no silent truncation)
- Mentions capped at 50 per message (anti-amplification)
- Merkle domain separation prevents second-preimage attacks
