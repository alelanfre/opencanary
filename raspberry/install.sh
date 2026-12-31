#!/usr/bin/env bash
# Installs OpenCanary as a systemd service on Raspberry Pi OS (64-bit).
# Usage: sudo bash raspberry/install.sh
# Idempotent: safe to run more than once.
set -euo pipefail

if [ "$EUID" -ne 0 ]; then
    echo "Errore: lancia lo script con sudo: sudo bash raspberry/install.sh" >&2
    exit 1
fi

case "$(uname -m)" in
    aarch64|x86_64) ;;
    *)
        echo "Errore: architettura non supportata ($(uname -m)). Serve Raspberry Pi OS a 64 bit." >&2
        exit 1
        ;;
esac

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
CONF=/etc/opencanaryd/opencanary.conf

# Prints "name port" for each enabled TCP module that declares a port
# (UDP modules are skipped: the ss checks below only look at TCP).
# Exits non-zero (stopping the script) if the config cannot be read.
list_ports() {
    python3 -c '
import json, sys
UDP = {"llmnr", "ntp", "sip", "snmp", "tftp"}
with open(sys.argv[1]) as f:
    conf = json.load(f)
for key, value in conf.items():
    name = key.removesuffix(".enabled")
    if name != key and value is True and name not in UDP:
        port = conf.get(name + ".port")
        if port is not None:
            print(name, port)
' "$1"
}

echo "Installo le dipendenze di sistema..."
apt-get update
apt-get install -y python3-venv iproute2

if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
    echo "Errore: serve Python 3.10 o superiore. Versione trovata: $(python3 -V 2>&1)" >&2
    exit 1
fi

# Check ports before installing anything else, unless the service already runs.
if ! systemctl is-active --quiet canary; then
    if [ -f "$CONF" ]; then
        CFG_READ="$CONF"
    else
        CFG_READ="$HERE/opencanary.conf"
    fi
    if ! ports="$(list_ports "$CFG_READ")"; then
        echo "Errore: impossibile leggere la configurazione $CFG_READ" >&2
        exit 1
    fi
    busy=()
    while read -r name port; do
        [ -z "$name" ] && continue
        occupied="$(ss -Hltn "sport = :$port")"
        if [ -n "$occupied" ]; then
            busy+=("$name (porta $port)")
        fi
    done <<< "$ports"
    if [ "${#busy[@]}" -gt 0 ]; then
        echo "Errore: queste porte sono gia' occupate:" >&2
        for item in "${busy[@]}"; do
            echo "  - $item" >&2
        done
        if printf '%s\n' "${busy[@]}" | grep -q '^ssh '; then
            echo "La porta 22 e' l'SSH vero del Raspberry. Spostalo su un'altra porta seguendo raspberry/README.md (non modifico io la configurazione di sshd)." >&2
        fi
        exit 1
    fi
fi

if ! id -u canary >/dev/null 2>&1; then
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin canary
fi

install -d -m 0755 /opt/canary
python3 -m venv /opt/canary/venv

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
# Two separate folders, or the first package would also pick up the second one
mkdir "$tmp/opencanary"
(cd "$REPO" && cp -a pyproject.toml README.md LICENSE MANIFEST.in bin opencanary "$tmp/opencanary/")
cp -a "$HERE/winsmb" "$tmp/winsmb"
# The fake SSH needs DSA keys, which cryptography will drop in a future release.
/opt/canary/venv/bin/pip install --no-cache-dir --upgrade "$tmp/opencanary" "$tmp/winsmb" 'cryptography<52'

# Fake login page, readable by the service
rm -rf /opt/canary/skin
install -d -m 0755 /opt/canary/skin
install -m 0644 "$HERE"/skin/*.html /opt/canary/skin/
# Same name as the fake file sharing, which uses the hostname too
sed -i "s/@NAME@/$(hostname | cut -d. -f1 | tr a-z A-Z)/g" /opt/canary/skin/index.html

install -d -o root -g canary -m 0750 /etc/opencanaryd
if [ ! -e "$CONF" ]; then
    install -o root -g canary -m 0640 "$HERE/opencanary.conf" "$CONF"
    echo "Configurazione installata in $CONF"
else
    echo "Configurazione esistente lasciata invariata: $CONF"
fi

install -m 0644 "$HERE/canary.service" /etc/systemd/system/canary.service
systemctl daemon-reload
systemctl enable canary
systemctl restart canary

if ! ports="$(list_ports "$CONF")"; then
    echo "Errore: impossibile leggere la configurazione $CONF" >&2
    exit 1
fi

# First start loads Python and generates SSH keys: slow on small boards.
for _ in {1..30}; do
    sleep 2
    not_listening=()
    while read -r name port; do
        [ -z "$name" ] && continue
        if [ -z "$(ss -Hltn "sport = :$port")" ]; then
            not_listening+=("$name (porta $port)")
        fi
    done <<< "$ports"
    [ "${#not_listening[@]}" -eq 0 ] && break
done

if [ "${#not_listening[@]}" -gt 0 ] || ! systemctl is-active --quiet canary; then
    echo "Errore: il servizio canary non e' partito bene. Porte non in ascolto: ${not_listening[*]:-nessuna}. Ultimi log:" >&2
    journalctl -u canary -n 30 --no-pager >&2
    exit 1
fi

echo "OpenCanary e' attivo. Per vedere gli eventi in tempo reale:"
echo "sudo tail -f /var/log/canary/canary.log"
