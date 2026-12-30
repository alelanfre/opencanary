#!/usr/bin/env bash
# Optional: make the board itself look like a Windows PC on the network.
# Usage: sudo bash raspberry/travestimento.sh          (apply)
#        sudo bash raspberry/travestimento.sh --undo   (revert)
set -euo pipefail

NAME=DESKTOP-4T7QK2M   # same name shown on the fake login page
SAVED=/etc/opencanaryd/hostname.orig
TTL=/etc/sysctl.d/90-canary.conf

if [ "$EUID" -ne 0 ]; then
    echo "Errore: lancia lo script con sudo." >&2
    exit 1
fi

if [ "${1:-}" = "--undo" ]; then
    if [ -f "$SAVED" ]; then
        hostnamectl set-hostname "$(cat "$SAVED")"
        rm "$SAVED"
    fi
    sed -i "/^127\.0\.1\.1 $NAME # canary$/d" /etc/hosts
    rm -f "$TTL"
    sysctl -q -w net.ipv4.ip_default_ttl=64
    systemctl unmask avahi-daemon.service avahi-daemon.socket
    systemctl start avahi-daemon.socket avahi-daemon.service || true
    echo "Travestimento rimosso."
    exit 0
fi

[ -f "$SAVED" ] || hostname > "$SAVED"
grep -q "^127\.0\.1\.1 $NAME # canary$" /etc/hosts || echo "127.0.1.1 $NAME # canary" >> /etc/hosts
hostnamectl set-hostname "$NAME"
# Windows answers with TTL 128, Linux with 64.
echo 'net.ipv4.ip_default_ttl = 128' > "$TTL"
sysctl -q -p "$TTL"
# Avahi announces the board as an Arduino on the local network.
systemctl mask --now avahi-daemon.socket avahi-daemon.service
echo "Fatto: in rete la scheda si chiama $NAME. Riavviala perche' il router veda il nuovo nome."
