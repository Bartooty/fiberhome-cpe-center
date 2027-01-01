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

# Enable kernel conntrack byte accounting in RAM (persist via sysctl.d once at install time)
mkdir -p /etc/sysctl.d 2>/dev/null || true
printf 'net.netfilter.nf_conntrack_acct=1\n' > /etc/sysctl.d/99-cpe-probe.conf 2>/dev/null || true
if command -v sysctl >/dev/null 2>&1; then
    sysctl -w net.netfilter.nf_conntrack_acct=1 >/dev/null 2>&1 || true
fi
[ -w /proc/sys/net/netfilter/nf_conntrack_acct ] && echo 1 > /proc/sys/net/netfilter/nf_conntrack_acct 2>/dev/null || true

# Enable RAM-only dnsmasq query logging & larger ring buffer so DNS replies map IPs -> domains
if [ -f /etc/dnsmasq.conf ]; then
    sed -i 's/^[[:space:]]*log-facility=\/dev\/null/#&/' /etc/dnsmasq.conf 2>/dev/null || true
fi
if command -v uci >/dev/null 2>&1; then
    uci set dhcp.@dnsmasq[0].logqueries='1' 2>/dev/null || true
    uci commit dhcp 2>/dev/null || true
    cur_log_sz="$(uci -q get system.@system[0].log_size || echo 0)"
    if [ "${cur_log_sz:-0}" -lt 128 ] 2>/dev/null; then
        uci set system.@system[0].log_size='128' 2>/dev/null || true
        uci commit system 2>/dev/null || true
        /etc/init.d/log restart >/dev/null 2>&1 || true
        sleep 1
    fi
    /etc/init.d/dnsmasq restart >/dev/null 2>&1 || true
fi

/etc/init.d/cpe-traffic-probe enable
/etc/init.d/cpe-traffic-probe restart
echo "[OK] cpe-traffic-probe v2 installed & started (<20KB, zero runtime flash writes)."
echo "Target: $URL | Interval: ${INTERVAL}s | Interface: $LAN_IF"
echo "[REMINDER] Please disable Flow Offloading in OpenWrt Network -> Firewall so nftables + conntrack count every byte."
