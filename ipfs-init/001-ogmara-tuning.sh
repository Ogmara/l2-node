#!/bin/sh
# Ogmara Kubo tuning — mounted into /container-init.d by docker-compose.yml.
#
# The Kubo image runs every /container-init.d/*.sh on EVERY container start,
# after `ipfs init` and before the daemon, so these settings also reach repos
# that were initialized before this file existed. Every command is idempotent.
#
# Why: with defaults, a Kubo node on a public IP switches itself into DHT
# server mode and becomes a circuit relay for strangers. That costs ~60 GB of
# traffic per day in each direction plus TBs of disk writes on a VPS, none of
# which Ogmara needs — the L2 node only talks to Kubo over the local API.

# No LAN discovery, no UPnP, no dials to private ranges (hosters flag those
# as port scans). Same as IPFS_PROFILE=server on a fresh repo.
ipfs config profile apply server >/dev/null

# Use the DHT to find and announce content, but never serve it for others.
ipfs config Routing.Type autoclient

# Don't relay traffic for other peers.
ipfs config --json Swarm.RelayService.Enabled false

# Keep the connection count small (a DHT server ends up with 1000+ peers).
ipfs config --json Swarm.ConnMgr.LowWater 50
ipfs config --json Swarm.ConnMgr.HighWater 200

# Only announce what Ogmara pinned, not every cached block.
ipfs config Provide.Strategy pinned
