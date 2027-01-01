#!/bin/sh
set -e

/etc/init.d/cpe-traffic-probe stop 2>/dev/null || true
/etc/init.d/cpe-traffic-probe disable 2>/dev/null || true
rm -f /etc/init.d/cpe-traffic-probe /usr/bin/cpe-traffic-probe.sh /etc/config/cpe-probe /etc/sysctl.d/99-cpe-probe.conf /tmp/.cpe_arp /tmp/.cpe_arp6 /tmp/.cpe_clients /tmp/.cpe_dns_map /tmp/.cpe_dns_map.tmp /tmp/.cpe_ct_prev /tmp/.cpe_ct_cur /tmp/.cpe_ct_raw /tmp/.cpe_ip2mac /tmp/.cpe_payload
nft delete table inet cpe_acct 2>/dev/null || true
if command -v iptables >/dev/null 2>&1; then
    iptables -t mangle -D FORWARD -j CPE_TX 2>/dev/null || true
    iptables -t mangle -D FORWARD -j CPE_RX 2>/dev/null || true
    for c in CPE_TX CPE_RX; do
        iptables -t mangle -S FORWARD 2>/dev/null | grep -F " -j $c" | sed 's/^-A /-D /' | while read -r rule; do
            iptables -t mangle $rule 2>/dev/null || true
        done
        iptables -t mangle -F "$c" 2>/dev/null || true
        iptables -t mangle -X "$c" 2>/dev/null || true
    done
fi
echo "[OK] cpe-traffic-probe removed cleanly."
