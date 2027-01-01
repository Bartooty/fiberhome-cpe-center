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

sanitize_domain() {
    printf '%s' "$1" | tr -cd 'A-Za-z0-9._-' | tr 'A-Z' 'a-z' | cut -c1-96
}

enable_conntrack_acct() {
    if command -v sysctl >/dev/null 2>&1; then
        sysctl -w net.netfilter.nf_conntrack_acct=1 >/dev/null 2>&1 || true
    fi
    if [ -w /proc/sys/net/netfilter/nf_conntrack_acct ]; then
        echo 1 > /proc/sys/net/netfilter/nf_conntrack_acct 2>/dev/null || true
    fi
}

DNS_CACHE_FILE="/tmp/.cpe_dns_map"
CT_PREV_FILE="/tmp/.cpe_ct_prev"
CT_CUR_FILE="/tmp/.cpe_ct_cur"

update_dns_cache() {
    dns_src=""
    if command -v logread >/dev/null 2>&1; then
        dns_src="$(logread -e dnsmasq 2>/dev/null)"
        [ -z "$dns_src" ] && dns_src="$(logread 2>/dev/null | grep 'dnsmasq')"
    fi
    [ -z "$dns_src" ] && return 0
    {
        [ -f "$DNS_CACHE_FILE" ] && cat "$DNS_CACHE_FILE"
        printf '%s\n' "$dns_src" | awk '
            function is_ip(s) {
                return (s ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ || s ~ /^[0-9a-fA-F:]+:[0-9a-fA-F:]*$/)
            }
            function root_of(d,    seen) {
                split("", seen)
                while (d in cname_parent && !(d in seen)) {
                    seen[d] = 1
                    d = cname_parent[d]
                }
                return d
            }
            /query\[A(AAA)?\]/ {
                for (i = 1; i <= NF; i++) {
                    if ($i ~ /^query\[A(AAA)?\]$/ && (i + 1) <= NF) {
                        q = tolower($(i + 1))
                        gsub(/[^a-z0-9._-]/, "", q)
                        last_q = q
                        pending_cname = ""
                        pending_leaf = ""
                        pending_kind = ""
                        if ((i - 2) >= 1 && $(i - 2) ~ /^[0-9]+$/ && $(i - 1) ~ /\//) {
                            rid = $(i - 2) "|" $(i - 1)
                            if (q != "" && q ~ /\./) req_q[rid] = q
                        }
                        break
                    }
                }
            }
            /(reply|cached) / {
                kind = ""
                dom = ""
                tgt = ""
                rid = ""
                for (i = 1; i <= NF; i++) {
                    if (($i == "reply" || $i == "cached") && (i + 3) <= NF && $(i + 2) == "is") {
                        kind = $i
                        dom = tolower($(i + 1))
                        tgt = tolower($(i + 3))
                        if ((i - 2) >= 1 && $(i - 2) ~ /^[0-9]+$/ && $(i - 1) ~ /\//) {
                            rid = $(i - 2) "|" $(i - 1)
                        }
                        break
                    }
                }
                if (dom == "" || tgt == "") next
                if (tgt == "<cname>") {
                    if (kind == "reply" || kind == "cached") {
                        gsub(/[^a-z0-9._-]/, "", dom)
                        if (rid != "" && !(rid in req_q) && dom != "" && dom ~ /\./) {
                            req_q[rid] = dom
                        }
                        if (dom != "" && dom ~ /\./) {
                            if (pending_leaf != "" || (pending_kind != "" && pending_kind != kind)) {
                                pending_cname = dom
                                pending_leaf = ""
                                pending_kind = kind
                            } else if (pending_cname == "") {
                                pending_cname = dom
                                pending_kind = kind
                            }
                            if (last_q != "" && pending_cname == "") {
                                pending_cname = last_q
                                pending_kind = kind
                            }
                        }
                    }
                    next
                }
                if (tgt ~ /^</ || tgt == "nodata" || tgt == "nxdomain" || tgt == "nodata-ipv4" || tgt == "nodata-ipv6") {
                    if (rid == "") {
                        pending_cname = ""
                        pending_leaf = ""
                        pending_kind = ""
                    }
                    next
                }
                gsub(/[^a-z0-9._-]/, "", dom)
                gsub(/[^a-z0-9.:_-]/, "", tgt)
                if (dom == "" || tgt == "") next
                if (is_ip(tgt)) {
                    if (rid != "" && (rid in req_q)) {
                        orig = req_q[rid]
                    } else if (pending_cname != "" && pending_kind == kind && dom != pending_cname && (pending_leaf == "" || dom == pending_leaf)) {
                        pending_leaf = dom
                        orig = pending_cname
                    } else {
                        pending_cname = ""
                        pending_leaf = ""
                        pending_kind = ""
                        orig = root_of(dom)
                    }
                    if (orig != "" && orig ~ /\./) {
                        print tgt " " substr(orig, 1, 96)
                    }
                } else if (tgt ~ /\./) {
                    if (rid != "" && !(rid in req_q) && dom != "" && dom ~ /\./) {
                        req_q[rid] = dom
                    }
                    if (!(dom in cname_parent)) cname_parent[tgt] = dom
                    else cname_parent[tgt] = root_of(dom)
                    pending_cname = root_of(dom)
                    pending_leaf = ""
                    pending_kind = kind
                }
            }
        '
    } 2>/dev/null | awk '{seq[$1]=++n; m[$1]=$2} END {for (ip in m) printf "%d %s %s\n", seq[ip], ip, m[ip]}' | sort -n | tail -n 2000 | awk '{print $2 " " $3}' > "${DNS_CACHE_FILE}.tmp"
    [ -s "${DNS_CACHE_FILE}.tmp" ] && mv "${DNS_CACHE_FILE}.tmp" "$DNS_CACHE_FILE" || rm -f "${DNS_CACHE_FILE}.tmp"
}

collect_flow_deltas_json() {
    ct_file=""
    if [ -r /proc/net/nf_conntrack ]; then
        ct_file="/proc/net/nf_conntrack"
    elif command -v conntrack >/dev/null 2>&1; then
        conntrack -L > /tmp/.cpe_ct_raw 2>/dev/null || true
        [ -s /tmp/.cpe_ct_raw ] && ct_file="/tmp/.cpe_ct_raw"
    fi
    if [ -z "$ct_file" ]; then
        printf '[]'
        return 0
    fi

    : > /tmp/.cpe_ip2mac
    if [ -s /tmp/.cpe_clients ]; then
        awk '{if($1!="" && $2!="") print $2" "$1}' /tmp/.cpe_clients >> /tmp/.cpe_ip2mac
    fi
    if [ -s /tmp/.cpe_arp6 ]; then
        awk '{if($1!="" && $2!="") print $2" "$1}' /tmp/.cpe_arp6 >> /tmp/.cpe_ip2mac
    fi
    first_run=0
    [ ! -f "$CT_PREV_FILE" ] && first_run=1
    [ -f "$CT_PREV_FILE" ] || : > "$CT_PREV_FILE"
    [ -f "$DNS_CACHE_FILE" ] || : > "$DNS_CACHE_FILE"

    awk -v first_run="$first_run" -v prev_f="$CT_PREV_FILE" -v cur_f="$CT_CUR_FILE" -v ipm_f="$DNS_CACHE_FILE" -v clients_f="/tmp/.cpe_ip2mac" '
        function pad4(s) {
            return substr("0000" s, length(s) + 1, 4)
        }
        function norm_ip(ip,    lip, idx, lhs, rhs, n1, n2, z, i, out, a1, a2, p) {
            lip = tolower(ip)
            if (index(lip, ":") == 0) return lip
            idx = index(lip, "::")
            if (idx > 0) {
                lhs = substr(lip, 1, idx - 1)
                rhs = substr(lip, idx + 2)
                n1 = (lhs == "") ? 0 : split(lhs, a1, ":")
                n2 = (rhs == "") ? 0 : split(rhs, a2, ":")
                z = 8 - n1 - n2
                if (z < 0) return lip
                out = ""
                for (i = 1; i <= n1; i++) out = (out == "" ? "" : out ":") pad4(a1[i])
                for (i = 1; i <= z; i++) out = (out == "" ? "" : out ":") "0000"
                for (i = 1; i <= n2; i++) out = (out == "" ? "" : out ":") pad4(a2[i])
                return out
            }
            n1 = split(lip, p, ":")
            if (n1 != 8) return lip
            out = ""
            for (i = 1; i <= 8; i++) out = (out == "" ? "" : out ":") pad4(p[i])
            return out
        }
        function is_private(ip,    lip) {
            if (ip ~ /^192\.168\./ || ip ~ /^10\./ || ip ~ /^127\./ || ip ~ /^169\.254\./ || ip ~ /^224\./ || ip ~ /^239\./ || ip ~ /^255\./ || ip == "0.0.0.0") return 1
            if (ip ~ /^172\.(1[6-9]|2[0-9]|3[0-1])\./) return 1
            lip = tolower(ip)
            if (lip ~ /^fe80:/ || lip ~ /^ff/ || lip ~ /^fc/ || lip ~ /^fd/ || lip == "::1" || lip == "0000:0000:0000:0000:0000:0000:0000:0001" || lip == "0000:0000:0000:0000:0000:0000:0000:0000") return 1
            return 0
        }
        BEGIN {
            while ((getline line < clients_f) > 0) {
                split(line, a, " ")
                if (a[1] != "" && a[2] != "") ip2mac[norm_ip(a[1])] = a[2]
            }
            close(clients_f)
            while ((getline line < ipm_f) > 0) {
                split(line, a, " ")
                if (a[1] != "" && a[2] != "") ip2dom[norm_ip(a[1])] = a[2]
            }
            close(ipm_f)
            while ((getline line < prev_f) > 0) {
                split(line, a, " ")
                if (a[1] != "") {
                    prev_tx[a[1]] = a[2] + 0
                    prev_rx[a[1]] = a[3] + 0
                }
            }
            close(prev_f)
        }
        {
            proto = ""
            if ($1 == "ipv4" || $1 == "ipv6") proto = tolower($3)
            else proto = tolower($1)
            if (proto != "tcp" && proto != "udp" && proto != "icmp" && proto != "icmpv6") next

            src=""; dst=""; sport="0"; dport="0"; b_tx=0; b_rx=0; b_cnt=0; s_cnt=0; d_cnt=0; sp_cnt=0; dp_cnt=0
            for (i = 1; i <= NF; i++) {
                if (substr($i, 1, 4) == "src=" && s_cnt == 0) { src = norm_ip(substr($i, 5)); s_cnt = 1 }
                else if (substr($i, 1, 4) == "dst=" && d_cnt == 0) { dst = norm_ip(substr($i, 5)); d_cnt = 1 }
                else if (substr($i, 1, 6) == "sport=" && sp_cnt == 0) { sport = substr($i, 7); sp_cnt = 1 }
                else if (substr($i, 1, 6) == "dport=" && dp_cnt == 0) { dport = substr($i, 7); dp_cnt = 1 }
                else if (substr($i, 1, 6) == "bytes=") {
                    b_cnt++
                    val = substr($i, 7) + 0
                    if (b_cnt == 1) b_tx = val
                    else if (b_cnt == 2) b_rx = val
                }
            }
            if (src == "" || dst == "" || b_cnt == 0) next
            if (!(src in ip2mac)) next
            if (is_private(dst)) next

            key = proto "|" src "|" sport "|" dst "|" dport
            printf "%s %.0f %.0f\n", key, b_tx, b_rx > cur_f
            if (first_run == 1) next

            dtx = (key in prev_tx && b_tx >= prev_tx[key]) ? (b_tx - prev_tx[key]) : b_tx
            drx = (key in prev_rx && b_rx >= prev_rx[key]) ? (b_rx - prev_rx[key]) : b_rx
            if (dtx <= 0 && drx <= 0) next

            mac = ip2mac[src]
            agg = mac "|" dst "|" dport "|" proto
            agg_tx[agg] += dtx
            agg_rx[agg] += drx
            agg_mac[agg] = mac
            agg_dst[agg] = dst
            agg_port[agg] = dport + 0
            agg_proto[agg] = proto
        }
        END {
            close(cur_f)
            if (first_run != 1) {
                for (k in agg_tx) {
                    tot = agg_tx[k] + agg_rx[k]
                    dom = (agg_dst[k] in ip2dom) ? ip2dom[agg_dst[k]] : ""
                    gsub(/[^A-Za-z0-9._-]/, "", dom)
                    printf "%.0f\t%s\t%s\t%d\t%s\t%s\t%.0f\t%.0f\n", tot, agg_mac[k], agg_dst[k], agg_port[k], agg_proto[k], dom, agg_tx[k], agg_rx[k]
                }
            }
        }
    ' "$ct_file" 2>/dev/null | sort -rn | head -n 80 | awk -F'\t' '
        BEGIN { printf "["; first = 1 }
        NF >= 8 {
            if (!first) printf ","
            first = 0
            printf "{\"mac\":\"%s\",\"dst_ip\":\"%s\",\"dst_port\":%d,\"proto\":\"%s\",\"domain\":\"%s\",\"tx_bytes\":%.0f,\"rx_bytes\":%.0f}", $2, $3, $4, $5, $6, $7, $8
        }
        END { printf "]" }
    '
    [ -f "$CT_CUR_FILE" ] && mv "$CT_CUR_FILE" "$CT_PREV_FILE" || : > "$CT_PREV_FILE"
    rm -f /tmp/.cpe_ct_raw /tmp/.cpe_ip2mac
}

discover_clients() {
    # Collect IPv4 neighbors strictly on LAN_IF (exclude WAN gateway!)
    awk -v iface="$LAN_IF" 'NR>1 && $6==iface && $4!="00:00:00:00:00:00" {print toupper($4)" "$1}' /proc/net/arp 2>/dev/null | sort -u > /tmp/.cpe_arp
    # Deduplicate by MAC (keep first entry per MAC)
    awk '!seen[$1]++' /tmp/.cpe_arp > /tmp/.cpe_arp_u
    mv /tmp/.cpe_arp_u /tmp/.cpe_arp
    if command -v ip >/dev/null 2>&1; then
        ip -6 neigh show dev "$LAN_IF" 2>/dev/null | awk '$1 !~ /^fe80:/ {for(i=2;i<NF;i++) if($i=="lladdr" && $(i+1)!="") {print toupper($(i+1))" "$1; break}}' > /tmp/.cpe_arp6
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
    printf '%s\n' "$dump" | grep -F "\"$needle\"" | awk '{for(i=1;i<=NF;i++) if($i=="bytes") sum+=$(i+1)} END {printf "%.0f\n", sum+0}'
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
    update_dns_cache
    flows_json="$(collect_flow_deltas_json)"
    [ -z "$flows_json" ] && flows_json="[]"
    first=1
    printf '{"probe":"openwrt-nft-v2","devices":['
    while read -r mac ip host; do
        [ -z "$mac" ] && continue
        tx="$(sum_nft_bytes "$tx_dump" "$mac")"
        rx="$(sum_nft_bytes "$rx_dump" "$mac")"
        [ "$first" -eq 0 ] && printf ','
        first=0
        printf '{"mac":"%s","ip":"%s","hostname":"%s","tx_bytes":%s,"rx_bytes":%s}' "$mac" "$ip" "$host" "$tx" "$rx"
    done < /tmp/.cpe_clients
    printf '],"flows":%s}' "$flows_json"
}

build_json_iptables() {
    discover_clients > /tmp/.cpe_clients
    while read -r mac ip host; do
        [ -z "$mac" ] && continue
        ensure_iptables_ip "$ip"
    done < /tmp/.cpe_clients
    tx_dump="$(iptables -t mangle -L CPE_TX -nvx 2>/dev/null)"
    rx_dump="$(iptables -t mangle -L CPE_RX -nvx 2>/dev/null)"
    update_dns_cache
    flows_json="$(collect_flow_deltas_json)"
    [ -z "$flows_json" ] && flows_json="[]"
    first=1
    printf '{"probe":"openwrt-iptables-v2","devices":['
    while read -r mac ip host; do
        [ -z "$mac" ] && continue
        tx="$(printf '%s\n' "$tx_dump" | awk -v s="$ip" '$8==s {sum+=$2} END {printf "%.0f\n", sum+0}')"
        rx="$(printf '%s\n' "$rx_dump" | awk -v d="$ip" '$9==d {sum+=$2} END {printf "%.0f\n", sum+0}')"
        [ "$first" -eq 0 ] && printf ','
        first=0
        printf '{"mac":"%s","ip":"%s","hostname":"%s","tx_bytes":%s,"rx_bytes":%s}' "$mac" "$ip" "$host" "$tx" "$rx"
    done < /tmp/.cpe_clients
    printf '],"flows":%s}' "$flows_json"
}

post_json() {
    payload="$1"
    [ -z "$INGEST_URL" ] && return 1
    sep="?"
    case "$INGEST_URL" in *\?*) sep="&" ;; esac
    url_tok="${INGEST_URL}${sep}token=${PROBE_TOKEN}"
    if command -v curl >/dev/null 2>&1; then
        printf '%s' "$payload" > /tmp/.cpe_payload
        curl -fsS -m 5 -X POST "$INGEST_URL" \
            -H "Content-Type: application/json" \
            -H "X-Probe-Token: $PROBE_TOKEN" \
            --data-binary @/tmp/.cpe_payload >/dev/null 2>&1
        rc=$?
        rm -f /tmp/.cpe_payload
        return $rc
    elif command -v uclient-fetch >/dev/null 2>&1; then
        uclient-fetch -q -T 5 -O /dev/null \
            --header="Content-Type: application/json" \
            --header="X-Probe-Token: $PROBE_TOKEN" \
            --post-data="$payload" \
            "$INGEST_URL" >/dev/null 2>&1 || \
        uclient-fetch -q -T 5 -O /dev/null \
            --post-data="$payload" \
            "$url_tok" >/dev/null 2>&1
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 5 -O /dev/null \
            --header="Content-Type: application/json" \
            --header="X-Probe-Token: $PROBE_TOKEN" \
            --post-data="$payload" \
            "$INGEST_URL" >/dev/null 2>&1 || \
        wget -q -T 5 -O /dev/null \
            --post-data="$payload" \
            "$url_tok" >/dev/null 2>&1
    fi
}

load_config
if [ -z "$INGEST_URL" ]; then
    logger -t cpe-probe "Missing ingest URL in $CONFIG_FILE"
    exit 1
fi

enable_conntrack_acct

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
