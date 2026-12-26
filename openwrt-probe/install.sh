#!/bin/sh
set -e

URL="$1"
TOKEN="$2"
INTERVAL="${3:-10}"
LAN_IF="${4:-br-lan}"

if [ -z "$URL" ] || [ -z "$TOKEN" ]; then
    echo "Usage: sh install.sh <INGEST_URL> <PROBE_TOKEN> [INTERVAL_SEC=10] [LAN_IF=br-lan]"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cp "$SCRIPT_DIR/cpe-traffic-probe.sh" /usr/bin/cpe-traffic-probe.sh
chmod +x /usr/bin/cpe-traffic-probe.sh
cp "$SCRIPT_DIR/cpe-traffic-probe.init" /etc/init.d/cpe-traffic-probe
chmod +x /etc/init.d/cpe-traffic-probe

cat > /etc/config/cpe-probe <<EOF
config probe 'main'
    option url '$URL'
    option token '$TOKEN'
    option interval '$INTERVAL'
    option lan_if '$LAN_IF'
EOF

/etc/init.d/cpe-traffic-probe enable
/etc/init.d/cpe-traffic-probe restart
echo "[OK] cpe-traffic-probe installed & started (<15KB, zero flash writes)."
echo "Target: $URL | Interval: ${INTERVAL}s | Interface: $LAN_IF"
