# Routed IPv4 sites

Give a gateway a management `/32` and publish independent LANs behind it.
The hub remains a pure relay. LAN hosts need routes through the gateway;
they need no tunnel client. A management-only spoke can keep its old binary.

## Provision

The normal build accepts 32 peers per node. For 33–128 spokes use the Linux
`hub128` bundle (arm64 or amd64) or build the hub, CLI and offline tools together:

```sh
zig build install tool:config-gen tool:config-lint -Dmax-peers=128
```

Use matching capacity on the provisioning workstation. A monitoring station
counts as a spoke. Spokes only need one peer slot. Keep the original management
subnet and private `.provisioning.json` when expanding an existing deployment.
Example `inventory.json` (replace the documentation address):

```json
{
  "hub": "203.0.113.10:18020",
  "subnet": "10.70.0.0/24",
  "spokes": ["noc", "east", "west", "legacy"],
  "underlay_subnets": ["172.30.66.0/30"],
  "routing": {
    "exports": {
      "east": ["192.168.10.0/24", "172.16.10.0/24"],
      "west": ["192.168.20.0/24"]
    },
    "lan_groups": [["noc", "east"], ["noc", "west"]]
  }
}
```

- An export assigns a canonical RFC 1918 prefix to exactly one site. Maximum:
  **8 per site and 128 total** in addition to management addresses. Overlap
  with an export, management space, declared underlay or hub/seed address
  fails generation. List WAN and transit networks in `underlay_subnets`.
- A group permits **both directions** between its members whenever the source
  or destination is a LAN address. `[]` denies all LAN paths. Sharing a member
  does not join groups. Here `noc` can reach all three LANs. Add `["east",
  "west"]` to allow traffic between east and west LANs. Enforce port and
  connection-direction restrictions with site firewalls.
- Management IPs retain mutual reachability. `legacy` gets its original file.
  Omitting `routing` restores the management-only format.

```sh
zig-out/tools/config-gen --inventory inventory.json --out ./mesh
zig-out/tools/config-lint ./mesh/hub.json
zig-out/bin/subnetrad --check --config ./mesh/spoke-east.json
zig-out/bin/subnetrad --print-network-plan --config ./mesh/spoke-east.json
```

For installed bundles use `tools/` and `bin/` directly. Generate in a private
staging directory. The generator lists changed filenames, validates the entire
set before replacing files and writes each file by atomic rename. After an
interruption rerun without `--rotate`. Send only the matching file to each node.
Keep the state file private. Validate with each target binary before deployment.

## Generated policy

`routed_hub` peers each have a management `allowed_src` string (`/32`) and
optional `lan_sources` array. Top-level `lan_groups` contains numeric peer ID
arrays. The relay verifies sources and destination ownership independently of
runtime policy. A disallowed source increments `drop_udp_spoof`; an unauthorized
relay increments `drop_udp_drop_rule`. `policy add --src` cannot grant access.

`routed_spoke` has one upstream peer with `allowed_src` equal to the management
subnet and `lan_sources` listing authorized imports. `local_routes` starts with
its `local_tun_ip` `/32` followed by exports. `remote_routes` starts with the
management subnet followed by identical imports in order. Keepalive, UDP port
and endpoint defaults follow the corresponding ordinary roles. Unknown routed
fields fail validation. Each file must fit 64 KiB.

The host plan prints remote routes for a routed spoke and no routes for a
routed hub. Review and apply after the interface appears. Enable IPv4 forwarding
on gateways, permit intended traffic in both directions and install return routes
via the gateway. Preserve original LAN sources. `--check` cannot inspect host
routes. Verify path MTU, the default route and the physical route to the hub.

## Rollout and rollback

1. Back up binaries, inventory, private state, configs, host routes and extra
   operator rules. `save` snapshots rules; startup does not reload them.
2. Upgrade the CLI before expansion. Start the upgraded hub and participating
   spokes with original files. Keep header settings and keys unchanged. Verify
   two-way management traffic. Old versions reject the new roles.
3. Restart the hub and one upgraded pair with routed files. Apply reviewed
   host changes and test TCP between LAN hosts. Check one denied path too.
   On withdrawal revoke the group at the hub first, then remove stale routes.
4. Roll back by removing added routes, restoring matched binaries and files,
   restarting with synchronized clocks and reapplying prior host setup and extra
   rules. A 0.9.0 hub requires explicit seeds. A 32-peer hub cannot serve the
   expanded set; use a matching capacity or revert the added cohort too.
