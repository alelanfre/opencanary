#!/usr/bin/env bash
# Optional: make the board itself look like a Windows PC on the network.
# Usage: sudo bash raspberry/travestimento.sh          (apply)
#        sudo bash raspberry/travestimento.sh --undo   (revert)
set -euo pipefail

SAVED=/etc/opencanaryd/hostname.orig
NAME_FILE=/etc/opencanaryd/name   # invented once, kept only on this board
TTL=/etc/sysctl.d/90-canary.conf
# Outside /etc/opencanaryd: aggiorna.sh puts that folder back as it was, and would lose them.
BEFORE=/etc/canary-travestimento
ECN_SAVED=$BEFORE/ecn.orig          # value before this script, to put it back
CLASS_SAVED=$BEFORE/dhcp-class.orig # DHCP class before this script
CONN_SAVED=$BEFORE/wifi-connection  # which Wi-Fi connection was changed
NTP_DROP=/etc/systemd/timesyncd.conf.d/90-canary.conf

if [ "$EUID" -ne 0 ]; then
    echo "Errore: lancia lo script con sudo." >&2
    exit 1
fi

# UUID of the active connection on wlan0, nothing if there is none or nmcli is missing.
wifi_uuid() {
    command -v nmcli >/dev/null 2>&1 || return 0
    nmcli -g UUID,DEVICE connection show --active 2>/dev/null | awk -F: '$2 == "wlan0" { print $1; exit }' || true
}

if [ "${1:-}" = "--undo" ]; then
    if [ -f "$SAVED" ]; then
        hostnamectl set-hostname "$(cat "$SAVED")"
        rm "$SAVED"
    fi
    sed -i '/^127\.0\.1\.1 .* # canary$/d' /etc/hosts
    rm -f "$TTL"
    sysctl -q -w net.ipv4.ip_default_ttl=64
    if [ -f "$ECN_SAVED" ]; then
        sysctl -q -w net.ipv4.tcp_ecn="$(cat "$ECN_SAVED")"
        rm -f "$ECN_SAVED"
    else
        sysctl -q -w net.ipv4.tcp_ecn=2   # Linux default
    fi
    if [ -f "$CONN_SAVED" ] && [ -f "$CLASS_SAVED" ] && command -v nmcli >/dev/null 2>&1; then
        nmcli connection modify "$(cat "$CONN_SAVED")" ipv4.dhcp-vendor-class-identifier "$(cat "$CLASS_SAVED")" 2>/dev/null || true
    fi
    rm -rf "$BEFORE"
    if [ -f "$NTP_DROP" ]; then
        rm -f "$NTP_DROP"
        systemctl restart systemd-timesyncd.service 2>/dev/null || true
    fi
    systemctl unmask avahi-daemon.service avahi-daemon.socket
    systemctl start avahi-daemon.socket avahi-daemon.service || true
    echo "Travestimento rimosso."
    exit 0
fi

mkdir -p /etc/opencanaryd "$BEFORE"
[ -f "$SAVED" ] || hostname > "$SAVED"
if [ ! -s "$NAME_FILE" ]; then
    # Same shape as the names Windows invents: DESKTOP- and 7 characters.
    python3 -c 'import secrets, string
print("DESKTOP-" + "".join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(7)))' > "$NAME_FILE"
fi
NAME="$(cat "$NAME_FILE")"
sed -i '/^127\.0\.1\.1 .* # canary$/d' /etc/hosts
echo "127.0.1.1 $NAME # canary" >> /etc/hosts
hostnamectl set-hostname "$NAME"

# Windows answers with TTL 128, Linux with 64. Windows does not ask for ECN.
[ -f "$ECN_SAVED" ] || sysctl -n net.ipv4.tcp_ecn > "$ECN_SAVED"
printf 'net.ipv4.ip_default_ttl = 128\nnet.ipv4.tcp_ecn = 0\n' > "$TTL"
sysctl -q -p "$TTL"

# The DHCP request says "MSFT 5.0", as a Windows PC does. Saved once, so a second run keeps the first value.
UUID="$(wifi_uuid)"
if [ -n "$UUID" ]; then
    [ -f "$CLASS_SAVED" ] || nmcli -g ipv4.dhcp-vendor-class-identifier connection show "$UUID" > "$CLASS_SAVED"
    echo "$UUID" > "$CONN_SAVED"
    nmcli connection modify "$UUID" ipv4.dhcp-vendor-class-identifier "MSFT 5.0"
    CLASS_NOTE="classe DHCP cambiata (dal prossimo collegamento Wi-Fi)"
else
    CLASS_NOTE="classe DHCP non cambiata: Wi-Fi non attivo o nmcli mancante"
fi

# The clock comes from the same server Windows uses.
if systemctl cat systemd-timesyncd.service >/dev/null 2>&1; then
    mkdir -p /etc/systemd/timesyncd.conf.d
    printf '[Time]\nNTP=\nNTP=time.windows.com\n' > "$NTP_DROP"
    systemctl restart systemd-timesyncd.service || true
    CLOCK_NOTE="orologio da time.windows.com"
else
    CLOCK_NOTE="orologio non cambiato: manca systemd-timesyncd"
fi

# Avahi announces the board as an Arduino on the local network.
systemctl mask --now avahi-daemon.socket avahi-daemon.service
echo "Fatto: in rete la scheda si chiama $NAME."
echo "Anche: $CLASS_NOTE; $CLOCK_NOTE."
echo "Ora lancia (o rilancia) raspberry/install.sh, poi riavvia la scheda."
