#!/bin/sh
# Ultra-lightweight per-device traffic accounting probe for Cudy TR3000 (OpenWrt)
# Uses kernel nftables IPv4/IPv6 forward counters in RAM (fallback: iptables).
# Note: in Linux netfilter `forward`, L2 `ether daddr` does NOT match routed LAN
# download packets; matching per-client IPv4/IPv6 addresses fixes RX accounting!
# Zero flash writes during runtime!

CONFIG_FILE="/etc/config/cpe-probe"
INGEST_URL=""
PROBE_TOKEN=""
INTERVAL="10"
LAN_IF="br-lan"

load_config() {
    if [ -f "$CONFIG_FILE" ] && command -v uci >/dev/null 2>&1; then
        INGEST_URL="$(uci -q get cpe-probe.main.url)"
        PROBE_TOKEN="$(uci -q get cpe-probe.main.token)"
        val_int="$(uci -q get cpe-probe.main.interval)"
        val_if="$(uci -q get cpe-probe.main.lan_if)"
        [ -n "$val_int" ] && INTERVAL="$val_int"
        [ -n "$val_if" ] && LAN_IF="$val_if"
    fi
    [ -n "$CPE_INGEST_URL" ] && INGEST_URL="$CPE_INGEST_URL"
    [ -n "$CPE_PROBE_TOKEN" ] && PROBE_TOKEN="$CPE_PROBE_TOKEN"
    [ -n "$CPE_INTERVAL" ] && INTERVAL="$CPE_INTERVAL"
}

NFT_TABLE="inet cpe_acct"

setup_nft() {
    nft list table $NFT_TABLE >/dev/null 2>&1 && return 0
    nft -f - <<EOF
table $NFT_TABLE {
    chain forward_acct {
        type filter hook forward priority 0; policy accept;
        iifname "$LAN_IF" jump ip_tx
        oifname "$LAN_IF" jump ip_rx
    }
    chain ip_tx {
    }
    chain ip_rx {
    }
}
EOF
}

ensure_nft_ip4() {
    ip="$1"
    mac="$2"
    [ -z "$ip" ] && return
    # Delete stale rule if DHCP reassigned this IP to a different MAC
    for spec in "ip_tx:saddr" "ip_rx:daddr"; do
        chain="${spec%%:*}"
        dir="${spec##*:}"
        existing="$(nft -a list chain $NFT_TABLE "$chain" 2>/dev/null | grep -F "ip $dir $ip ")"
        if [ -n "$existing" ]; then
            if printf '%s\n' "$existing" | grep -F -q "comment \"$mac\""; then
                continue
            fi
            handle="$(printf '%s\n' "$existing" | awk '{for(i=1;i<=NF;i++) if($i=="handle") print $(i+1)}' | head -n1)"
            [ -n "$handle" ] && nft delete rule $NFT_TABLE "$chain" handle "$handle" 2>/dev/null
        fi
        nft add rule $NFT_TABLE "$chain" ip "$dir" "$ip" counter comment "\"$mac\"" 2>/dev/null
    done
}

ensure_nft_ip6() {
    ip6="$1"
    mac="$2"
    [ -z "$ip6" ] && return
    for spec in "ip_tx:saddr" "ip_rx:daddr"; do
        chain="${spec%%:*}"
        dir="${spec##*:}"
        existing="$(nft -a list chain $NFT_TABLE "$chain" 2>/dev/null | grep -F "ip6 $dir $ip6 ")"
        if [ -n "$existing" ]; then
            if printf '%s\n' "$existing" | grep -F -q "comment \"$mac\""; then
                continue
            fi
            handle="$(printf '%s\n' "$existing" | awk '{for(i=1;i<=NF;i++) if($i=="handle") print $(i+1)}' | head -n1)"
            [ -n "$handle" ] && nft delete rule $NFT_TABLE "$chain" handle "$handle" 2>/dev/null
        fi
        nft add rule $NFT_TABLE "$chain" ip6 "$dir" "$ip6" counter comment "\"$mac\"" 2>/dev/null
    done
}

setup_iptables() {
    iptables -t mangle -N CPE_TX 2>/dev/null
    iptables -t mangle -N CPE_RX 2>/dev/null
    iptables -t mangle -C FORWARD -i "$LAN_IF" -j CPE_TX 2>/dev/null || iptables -t mangle -I FORWARD -i "$LAN_IF" -j CPE_TX
    iptables -t mangle -C FORWARD -o "$LAN_IF" -j CPE_RX 2>/dev/null || iptables -t mangle -I FORWARD -o "$LAN_IF" -j CPE_RX
}

ensure_iptables_ip() {
    ip="$1"
    [ -z "$ip" ] && return
    iptables -t mangle -C CPE_TX -s "$ip" -j RETURN 2>/dev/null || \
        iptables -t mangle -A CPE_TX -s "$ip" -j RETURN 2>/dev/null
    iptables -t mangle -C CPE_RX -d "$ip" -j RETURN 2>/dev/null || \
        iptables -t mangle -A CPE_RX -d "$ip" -j RETURN 2>/dev/null
}

sanitize_json_str() {
    printf '%s' "$1" | tr -cd 'A-Za-z0-9._-' | cut -c1-48
}

discover_clients() {
    # Collect IPv4 neighbors strictly on LAN_IF (exclude WAN gateway!)
    awk -v iface="$LAN_IF" 'NR>1 && $6==iface && $4!="00:00:00:00:00:00" {print toupper($4)" "$1}' /proc/net/arp 2>/dev/null | sort -u > /tmp/.cpe_arp
    # Deduplicate by MAC (keep first entry per MAC)
    awk '!seen[$1]++' /tmp/.cpe_arp > /tmp/.cpe_arp_u
    mv /tmp/.cpe_arp_u /tmp/.cpe_arp
    if command -v ip >/dev/null 2>&1; then
        ip -6 neigh show dev "$LAN_IF" 2>/dev/null | awk '$1 !~ /^fe80:/ && $4=="lladdr" {print toupper($5)" "$1}' > /tmp/.cpe_arp6
    else
        : > /tmp/.cpe_arp6
    fi
    while read -r mac ip; do
        [ -z "$mac" ] && continue
        host=""
        if [ -f /tmp/dhcp.leases ]; then
            host="$(awk -v m="$mac" 'toupper($2)==m {print $4; exit}' /tmp/dhcp.leases)"
            [ "$host" = "*" ] && host=""
        fi
        host="$(sanitize_json_str "$host")"
        printf "%s %s %s\n" "$mac" "$ip" "$host"
    done < /tmp/.cpe_arp
}

sum_nft_bytes() {
    dump="$1"
    needle="$2"
    printf '%s\n' "$dump" | grep -F "\"$needle\"" | awk '{for(i=1;i<=NF;i++) if($i=="bytes") sum+=$(i+1)} END {print sum+0}'
}

build_json_nft() {
    # Ensure rules exist for current IPv4 + global IPv6 neighbors before dumping
    discover_clients > /tmp/.cpe_clients
    while read -r mac ip host; do
        [ -z "$mac" ] && continue
        ensure_nft_ip4 "$ip" "$mac"
    done < /tmp/.cpe_clients
    if [ -s /tmp/.cpe_arp6 ]; then
        while read -r mac ip6; do
            [ -z "$mac" ] && continue
            ensure_nft_ip6 "$ip6" "$mac"
        done < /tmp/.cpe_arp6
    fi

    tx_dump="$(nft list chain $NFT_TABLE ip_tx 2>/dev/null)"
    rx_dump="$(nft list chain $NFT_TABLE ip_rx 2>/dev/null)"
    first=1
    printf '{"probe":"openwrt-nft","devices":['
    while read -r mac ip host; do
        [ -z "$mac" ] && continue
        tx="$(sum_nft_bytes "$tx_dump" "$mac")"
        rx="$(sum_nft_bytes "$rx_dump" "$mac")"
        [ "$first" -eq 0 ] && printf ','
        first=0
        printf '{"mac":"%s","ip":"%s","hostname":"%s","tx_bytes":%s,"rx_bytes":%s}' "$mac" "$ip" "$host" "$tx" "$rx"
    done < /tmp/.cpe_clients
    printf ']}'
}

build_json_iptables() {
    discover_clients > /tmp/.cpe_clients
    while read -r mac ip host; do
        [ -z "$mac" ] && continue
        ensure_iptables_ip "$ip"
    done < /tmp/.cpe_clients
    tx_dump="$(iptables -t mangle -L CPE_TX -nvx 2>/dev/null)"
    rx_dump="$(iptables -t mangle -L CPE_RX -nvx 2>/dev/null)"
    first=1
    printf '{"probe":"openwrt-iptables","devices":['
    while read -r mac ip host; do
        [ -z "$mac" ] && continue
        tx="$(printf '%s\n' "$tx_dump" | awk -v s="$ip" '$8==s {sum+=$2} END {print sum+0}')"
        rx="$(printf '%s\n' "$rx_dump" | awk -v d="$ip" '$9==d {sum+=$2} END {print sum+0}')"
        [ "$first" -eq 0 ] && printf ','
        first=0
        printf '{"mac":"%s","ip":"%s","hostname":"%s","tx_bytes":%s,"rx_bytes":%s}' "$mac" "$ip" "$host" "$tx" "$rx"
    done < /tmp/.cpe_clients
    printf ']}'
}

post_json() {
    payload="$1"
    [ -z "$INGEST_URL" ] && return 1
    if command -v curl >/dev/null 2>&1; then
        curl -fsS -m 5 -X POST "$INGEST_URL" \
            -H "Content-Type: application/json" \
            -H "X-Probe-Token: $PROBE_TOKEN" \
            -d "$payload" >/dev/null 2>&1
    elif command -v uclient-fetch >/dev/null 2>&1; then
        uclient-fetch -q -T 5 -O /dev/null \
            --header="Content-Type: application/json" \
            --header="X-Probe-Token: $PROBE_TOKEN" \
            --post-data="$payload" \
            "$INGEST_URL" >/dev/null 2>&1
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 5 -O /dev/null \
            --header="Content-Type: application/json" \
            --header="X-Probe-Token: $PROBE_TOKEN" \
            --post-data="$payload" \
            "$INGEST_URL" >/dev/null 2>&1
    fi
}

load_config
if [ -z "$INGEST_URL" ]; then
    logger -t cpe-probe "Missing ingest URL in $CONFIG_FILE"
    exit 1
fi

BACKEND="iptables"
if command -v nft >/dev/null 2>&1; then
    if setup_nft; then
        BACKEND="nft"
    fi
fi
if [ "$BACKEND" = "iptables" ]; then
    setup_iptables
fi

logger -t cpe-probe "Started using backend=$BACKEND interval=${INTERVAL}s target=$INGEST_URL"

while true; do
    if [ "$BACKEND" = "nft" ]; then
        JSON="$(build_json_nft)"
    else
        JSON="$(build_json_iptables)"
    fi
    post_json "$JSON" || true
    sleep "$INTERVAL"
done
