# Management Network Inventory

Use an offline inventory to bring up a small IPv4 management network: one
reachable hub and named spokes. Only the management subnet is routed through
this overlay. Keep the host default routes and use normal service authentication
and host firewall policy. Each site needs an approved UDP path to the hub.

This workflow is available in builds that support receive-first hub peers. Wire v1
still interoperates with 0.9.0; a **0.9.0 hub** needs explicit endpoints in its JSON.
See [Upgrade & Release](../operations/upgrade.md#rolling-upgrade-from-090).

## 1. Make a site list

Save this as `inventory.json` on your provisioning workstation. Substitute the
real reachable **numeric IPv4 address and UDP port** of the hub and choose a private
subnet not in use at any site. The hub listens on that port; an upstream firewall
must allow the path. If the hub itself is behind NAT, arrange the UDP port mapping.

```json
{
  "hub": "203.0.113.10:18020",
  "subnet": "10.70.0.0/24",
  "spokes": ["noc", "branch-01"]
}
```

Names are stable labels, at most 32 lowercase ASCII characters: start with a
letter; then use letters, digits, `-`, or `_`. `hub` is reserved. The hub is ID 1
and has no overlay address. The first two spokes get `10.70.0.2/32` and
`10.70.0.3/32`. The generator reserves host offset 1, the network address and
broadcast address. The subnet must be a canonical RFC 1918 CIDR with enough hosts.
The maximum site count is the build's `MAX_PEERS` (32 by default); match the target
hub's build and confirm with `--check`.

Optional fields:

| Field | Purpose |
|---|---|
| `path_mtu` | Smallest IPv4 underlay path MTU in use, if known. Default 1500; 1420 gives a tunnel MTU of 1356. |
| `underlay_subnets` | List of physical CIDRs to check for overlap with the management subnet before generating configs (for example `["192.168.88.0/24"]`). It is not a discovery scan. |
| `legacy_endpoints` | Only for a hub that needs old-format configs. List one `{"name":"branch-01","endpoint":"198.51.100.2:18020"}` per spoke with distinct, real numeric endpoints. Omit on a receive-first hub. |

Unknown fields are rejected. The inventory describes management addresses, not
exported LANs or a default route. Use [manual site routing](roles.md) for cases
outside this profile; don't widen a peer's trust to `0.0.0.0/0` to make multiple
unrelated prefixes fit the v1 single-prefix model.

## 2. Generate and validate

From the project source with Zig 0.16.0:

```bash
zig build tool:config-gen
zig-out/tools/config-gen --inventory inventory.json --out ./management-mesh
```

The tool creates a private output directory (use a dedicated new directory or
one with private mode `0700`). It writes `hub.json` and `spoke-NAME.json` files
mode `0600`, and checks each config and its matching peer before writing any
config. Copy **only** the corresponding node file over a secure channel and run
`subnetrad --check --config PATH` with the intended binary at the destination.
Never copy or publish the directory wholesale: its `.provisioning.json` is the
workstation's backup of all allocations and PSKs. The public inventory does not
contain any PSKs.

On a rerun, existing assignments and keys are reused regardless of the inventory
order. New names get new IDs, addresses and keys. Keep that private state backed
up; if it disappears from a populated output directory the generator fails instead
of silently changing every key. Subnet changes, deleting/renaming an existing site,
and migration between independently provisioned meshes require a deliberate operator
change rather than an implicit inventory edit. To rotate one link, back up the
state, run the command with `--rotate NAME` once, then coordinate deploying the two
updated node configs. If generation is interrupted after the state is written,
rerun **without** `--rotate` to re-render the same keys. See
[Key rotation](../operations/upgrade.md#key-rotation-runbook).

## 3. Start and verify

On each node, preview the [host network plan](network-plan.md); pass the actual
minimum `--path-mtu` if it differs from 1500. Start the daemon, then apply the
reviewed commands to the TUN interface. On macOS, substitute the `utunN` shown by
the running daemon. Compare the host's default route before and after; it should
not change. No `policy add` is needed for the generated roles.

On the hub, `subnetra status` shows `endpoint=pending` until an authenticated
empty keepalive or source-checked packet arrives from that spoke. The daemon does
not buffer traffic while waiting. Startup or hub restart may require one spoke
keepalive interval (20 seconds by default); sending management traffic from the
spoke can learn the endpoint earlier. Once each spoke has sent traffic or a
keepalive, verify a **real two-way transfer** between management IPs; for example,
from `noc`, ping `10.70.0.3` and confirm the Hub's relay counters increase. An
`online` value alone means only that the peer was seen recently, not that it can
receive replies.
