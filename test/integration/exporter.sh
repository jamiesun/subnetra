#!/usr/bin/env bash
# The schema-v1 exporter must keep one stable label set per link as LANs change.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export SUBNETRA_BIN="$tmp/client" OUTPUT="$tmp/out.prom"
cat > "$SUBNETRA_BIN" <<'EOF'
#!/bin/sh
test "$*" = 'status --json' || exit 1
cat
EOF
chmod +x "$SUBNETRA_BIN"
sh deploy/subnetra-textfile-exporter.sh <<'EOF'
{"schema_version":1,"version":"test","mode":"raw_direct","local_id":1,"listen_port":18020,"tun":"snr0","peers":[{"id":2,"allowed_src":"10.70.0.2/32","lan_sources":["192.168.1.0/24","192.168.2.0/24"],"online":true,"last_seen_age_seconds":1}],"counters":{"drop_udp_drop_rule":4}}
EOF
grep -Fx 'subnetra_peer_online{id="2",allowed_src="10.70.0.2/32"} 1' "$OUTPUT"
grep -Fx 'subnetra_drop_udp_drop_rule_total 4' "$OUTPUT"
if grep -q '192\.168' "$OUTPUT"; then exit 1; fi
sh deploy/subnetra-textfile-exporter.sh </dev/null
grep -Fx 'subnetra_up 0' "$OUTPUT"
