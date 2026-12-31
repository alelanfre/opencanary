#!/usr/bin/env bash
# Optional: lets one PC read the event log over Wi-Fi, and nothing else.
# Usually started by pannello/wifi.py, which prepares the files next to this script.
# Usage: sudo bash accesso-wifi.sh <PC MAC address>   (apply, safe to repeat)
#        sudo bash accesso-wifi.sh --undo             (revert)
# Next to it: chiave.pub (public key of the PC) and leggi.sh (the only command allowed).
set -euo pipefail

READER=canary-lettura
DIR=/etc/canary-lettura
UNIT=/etc/systemd/system/canary-lettura.service
PORT=49670   # in the range Windows uses for its own services
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "$EUID" -ne 0 ]; then
    echo "Errore: lancia lo script con sudo." >&2
    exit 1
fi

if [ "${1:-}" = "--undo" ]; then
    systemctl disable --now canary-lettura.service 2>/dev/null || true
    rm -rf "$UNIT" "$DIR"
    systemctl daemon-reload
    if id "$READER" >/dev/null 2>&1; then userdel "$READER"; fi
    echo "Accesso Wi-Fi rimosso."
    exit 0
fi

MAC="${1:-}"
if ! [[ "$MAC" =~ ^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$ ]]; then
    echo "Errore: indirizzo della scheda di rete del PC non valido." >&2
    exit 1
fi
KEY="$(cat "$HERE/chiave.pub")"
if ! [[ "$KEY" =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+(\ [a-z-]+)?$ ]]; then
    echo "Errore: chiave pubblica non valida." >&2
    exit 1
fi
[ -s "$HERE/leggi.sh" ] || { echo "Errore: manca leggi.sh." >&2; exit 1; }
for tool in /usr/sbin/sshd /usr/sbin/nft; do
    [ -x "$tool" ] || { echo "Errore: manca $tool." >&2; exit 1; }
done
getent group canary >/dev/null || { echo "Errore: installa prima l'honeypot." >&2; exit 1; }

# Its own user: it can read the log and has no password ("*", not "!": sshd refuses locked users).
id "$READER" >/dev/null 2>&1 ||
    useradd --system --no-create-home --home-dir / --shell /bin/sh --gid canary "$READER"
usermod --gid canary --groups '' --password '*' "$READER"

install -d -m 755 "$DIR"
install -m 755 "$HERE/leggi.sh" "$DIR/leggi.sh"
echo "restrict $KEY" > "$DIR/authorized_keys"
chmod 644 "$DIR/authorized_keys"
[ -s "$DIR/host_key" ] || ssh-keygen -q -t ed25519 -N '' -C canary -f "$DIR/host_key"

cat > "$DIR/sshd_config" <<EOF
Port $PORT
AddressFamily inet
HostKey $DIR/host_key
PidFile none
AllowUsers $READER
AuthorizedKeysFile $DIR/authorized_keys
AuthenticationMethods publickey
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
UsePAM no
DisableForwarding yes
PermitTTY no
PermitUserRC no
MaxSessions 1
LoginGraceTime 10
LogLevel ERROR
ForceCommand $DIR/leggi.sh
EOF

# Every other device gets the same answer as from a closed port.
cat > "$DIR/filtro.nft" <<EOF
table inet canary_lettura
delete table inet canary_lettura
table inet canary_lettura {
    chain input {
        type filter hook input priority filter; policy accept;
        iifname "wlan0" ether saddr $MAC tcp dport $PORT accept
        tcp dport $PORT reject with tcp reset
    }
}
EOF

# The filter loads first: if it fails, the door does not open.
cat > "$UNIT" <<EOF
[Unit]
Description=Canary log reading
After=network.target

[Service]
RuntimeDirectory=sshd
RuntimeDirectoryPreserve=yes
ExecStartPre=/usr/sbin/nft -f $DIR/filtro.nft
ExecStartPre=/usr/sbin/sshd -t -f $DIR/sshd_config
ExecStart=/usr/sbin/sshd -D -f $DIR/sshd_config
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable canary-lettura.service
systemctl restart canary-lettura.service
sleep 1
systemctl is-active --quiet canary-lettura.service || {
    journalctl -u canary-lettura -n 20 --no-pager >&2
    echo "Errore: il servizio di lettura non e' partito." >&2
    exit 1
}
echo "Fatto: la scheda accetta la lettura del registro solo da questo PC."
