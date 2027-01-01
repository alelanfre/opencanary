#!/usr/bin/env bash
# Optional: records who looks for open ports on the board, also beyond the fake services.
# Usage: sudo bash raspberry/scansioni.sh          (apply, safe to repeat)
#        sudo bash raspberry/scansioni.sh --undo   (revert)
# The firewall only takes notes: every port keeps answering as before.
set -euo pipefail

READER=canary-scansioni
DIR=/etc/canary-scansioni
UNIT=/etc/systemd/system/canary-scansioni.service
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "$EUID" -ne 0 ]; then
    echo "Errore: lancia lo script con sudo." >&2
    exit 1
fi

if [ "${1:-}" = "--undo" ]; then
    systemctl disable --now canary-scansioni.service 2>/dev/null || true
    nft delete table inet canary_scansioni 2>/dev/null || true
    rm -rf "$UNIT" "$DIR"
    systemctl daemon-reload
    if id "$READER" >/dev/null 2>&1; then userdel "$READER"; fi
    echo "Rilevamento delle scansioni tolto. Il registro resta in /var/log/canary-scansioni."
    exit 0
fi

[ -x /usr/sbin/nft ] || { echo "Errore: manca nft." >&2; exit 1; }
getent group canary >/dev/null || { echo "Errore: installa prima l'honeypot." >&2; exit 1; }

# Its own user: it reads the system log, the honeypot does not.
id "$READER" >/dev/null 2>&1 ||
    useradd --system --no-create-home --home-dir / --shell /usr/sbin/nologin --gid canary "$READER"

install -d -m 755 "$DIR"
install -m 644 "$HERE/scansioni.py" "$DIR/scansioni.py"
PORTS="$(python3 "$DIR/scansioni.py" --ports)"
[ -n "$PORTS" ] || { echo "Errore: nessuna porta nella configurazione dell'honeypot." >&2; exit 1; }

# 49670 is the log reading of accesso-wifi.sh. Limits per device and in total:
# a scan of every port must not fill the system log.
cat > "$DIR/note.nft" <<EOF
table inet canary_scansioni
delete table inet canary_scansioni
table inet canary_scansioni {
    set visti4 { type ipv4_addr; size 1024; flags dynamic,timeout; timeout 10m; }
    set visti6 { type ipv6_addr; size 1024; flags dynamic,timeout; timeout 10m; }
    chain input {
        type filter hook input priority filter - 5; policy accept;
        iifname != "wlan0" accept
        tcp flags & (fin | syn | rst | ack) != syn accept
        tcp dport { $PORTS, 49670 } accept
        meta nfproto ipv4 update @visti4 { ip saddr limit rate over 30/minute burst 60 packets } accept
        meta nfproto ipv6 update @visti6 { ip6 saddr limit rate over 30/minute burst 60 packets } accept
        limit rate 300/minute burst 300 packets log prefix "canary-porta " level info
    }
}
EOF

cat > "$UNIT" <<EOF
[Unit]
Description=Canary port scans
After=network.target systemd-journald.service

[Service]
User=$READER
Group=canary
SupplementaryGroups=systemd-journal
ExecStartPre=+/usr/sbin/nft -f $DIR/note.nft
ExecStart=/usr/bin/python3 -u $DIR/scansioni.py
Restart=always
RestartSec=10
LogsDirectory=canary-scansioni
LogsDirectoryMode=0750
UMask=0027
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX
MemoryMax=64M
TasksMax=16

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable canary-scansioni.service
systemctl restart canary-scansioni.service
sleep 2
systemctl is-active --quiet canary-scansioni.service || {
    journalctl -u canary-scansioni -n 20 --no-pager >&2
    echo "Errore: il servizio delle scansioni non e' partito." >&2
    exit 1
}
echo "Fatto: da ora il registro segnala anche chi cerca porte aperte."
