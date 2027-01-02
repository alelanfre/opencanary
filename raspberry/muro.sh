#!/usr/bin/env bash
# Optional: on wlan0 the closed ports stop answering, as the Windows firewall does.
# Usage: sudo bash raspberry/muro.sh          (apply, safe to repeat)
#        sudo bash raspberry/muro.sh --undo   (revert)
#        bash raspberry/muro.sh --mostra      (print the rules, apply nothing)
# The fake ports and the log reading port answer; the rest of TCP and UDP on wlan0 is dropped.
# If the wall does not load, the network stays as it was.
set -euo pipefail

DIR=/etc/canary-muro
RULES="$DIR/muro.nft"
UNIT=/etc/systemd/system/canary-muro.service
CONF=/etc/opencanaryd/opencanary.conf
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Sets TCP_PORTS and UDP_PORTS, comma separated, from the configuration. Fails if it cannot be read.
read_ports() {
    local list
    list="$(python3 "$HERE/migra.py" --porte "$CONF")" || return 1
    TCP_PORTS="$(awk '$2 == "tcp" {print $3}' <<< "$list" | sort -nu | paste -sd, -)"
    UDP_PORTS="$(awk '$2 == "udp" {print $3}' <<< "$list" | sort -nu | paste -sd, -)"
}

# Prints the nft rules for the ports found by read_ports.
rules() {
    local udp_rule=""
    [ -z "$UDP_PORTS" ] || udp_rule="udp dport { ${UDP_PORTS//,/, } } accept"
    cat <<EOF2
table inet canary_muro
delete table inet canary_muro
table inet canary_muro {
    chain input {
        type filter hook input priority filter + 5; policy accept;
        iifname != "wlan0" accept
        ct state established,related accept
        udp sport 67 udp dport 68 accept
        udp sport 547 udp dport 546 accept
        icmp type echo-request limit rate 10/second burst 20 packets accept
        icmp type echo-request drop
        icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept
        icmpv6 type echo-request limit rate 10/second burst 20 packets accept
        icmpv6 type echo-request drop
        tcp dport { ${TCP_PORTS//,/, }, 49670 } accept
        $udp_rule
        meta l4proto { tcp, udp } drop
    }
}
EOF2
}

if [ "${1:-}" = "--mostra" ]; then
    read_ports || { echo "Errore: configurazione non letta." >&2; exit 1; }
    [ -n "$TCP_PORTS" ] || { echo "Errore: nessuna porta nella configurazione dell'honeypot." >&2; exit 1; }
    rules
    exit 0
fi

if [ "$EUID" -ne 0 ]; then
    echo "Errore: lancia lo script con sudo." >&2
    exit 1
fi

if [ "${1:-}" = "--undo" ]; then
    systemctl disable --now canary-muro.service 2>/dev/null || true
    nft delete table inet canary_muro 2>/dev/null || true
    rm -rf "$UNIT" "$DIR"
    systemctl daemon-reload
    echo "Muro tolto: le porte chiuse tornano a rispondere come prima."
    exit 0
fi

[ -x /usr/sbin/nft ] || { echo "Errore: manca nft. La rete non e' stata toccata." >&2; exit 1; }
# The real SSH would become unreachable: on a board managed that way the wall locks its owner out.
if systemctl is-active --quiet ssh.service || systemctl is-active --quiet ssh.socket; then
    echo "Errore: qui e' acceso l'SSH vero, e il muro ti chiuderebbe fuori. Spegnilo o non usare il muro (vedi raspberry/README.md). La rete non e' stata toccata." >&2
    exit 1
fi
read_ports || { echo "Errore: configurazione non letta. La rete non e' stata toccata." >&2; exit 1; }
[ -n "$TCP_PORTS" ] || { echo "Errore: nessuna porta nella configurazione dell'honeypot. La rete non e' stata toccata." >&2; exit 1; }

install -d -m 755 "$DIR"
rules > "$DIR/muro.nft.new"
# Check first: a rule that does not load must not touch the network.
if ! nft -c -f "$DIR/muro.nft.new"; then
    rm -f "$DIR/muro.nft.new"
    echo "Errore: il muro non si carica. La rete resta com'era." >&2
    exit 1
fi
mv "$DIR/muro.nft.new" "$RULES"

cat > "$UNIT" <<UNIT_EOF
[Unit]
Description=Canary firewall on wlan0, like Windows
After=network-pre.target
Before=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f $RULES
ExecStop=-/usr/sbin/nft delete table inet canary_muro

[Install]
WantedBy=multi-user.target
UNIT_EOF

systemctl daemon-reload
systemctl enable canary-muro.service
if ! systemctl restart canary-muro.service || ! nft list table inet canary_muro >/dev/null 2>&1; then
    # Back to the network as it was before this script.
    systemctl disable --now canary-muro.service 2>/dev/null || true
    nft delete table inet canary_muro 2>/dev/null || true
    journalctl -u canary-muro -n 20 --no-pager >&2 || true
    echo "Errore: il muro non si e' caricato. La rete e' tornata com'era." >&2
    exit 1
fi
echo "Fatto: sul wifi le porte chiuse non rispondono piu'."
