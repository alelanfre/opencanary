#!/usr/bin/env bash
# Read-only check of the board: changes nothing, no sudo needed.
# Usage: bash raspberry/controllo.sh
# Exit code 1 if at least one check fails ([!!]).
set -u

problems=0
skipped=0
ok()   { echo "[ok] $*"; }
bad()  { echo "[!!] $*"; problems=$((problems + 1)); }
skip() { echo "[--] $*"; skipped=$((skipped + 1)); }
have() { command -v "$1" >/dev/null 2>&1; }
# Prints the state of a unit (active, inactive...), nothing if systemctl is missing.
unit_state() { have systemctl && systemctl is-active "$1" 2>/dev/null; }

# Service and ports
if ! have systemctl; then
    skip "servizio canary: non verificabile, manca il comando systemctl"
elif [ "$(systemctl is-active canary 2>/dev/null)" = active ] && [ "$(systemctl is-enabled canary 2>/dev/null)" = enabled ]; then
    ok "servizio canary attivo e avviato all'accensione"
else
    bad "servizio canary non attivo o non avviato all'accensione"
fi

if have ss; then
    listening="$(ss -Hltn 2>/dev/null)"
    for port in 22 135 139 445 3389 7680; do
        if printf '%s\n' "$listening" | awk '{print $4}' | grep -q ":$port\$"; then
            ok "porta $port in ascolto"
        else
            bad "porta $port non in ascolto"
        fi
    done
    # Names on UDP: NetBIOS and LLMNR
    listening_udp="$(ss -Hlun 2>/dev/null)"
    for port in 137 5355; do
        if printf '%s\n' "$listening_udp" | awk '{print $4}' | grep -q ":$port\$"; then
            ok "porta UDP $port in ascolto"
        else
            bad "porta UDP $port non in ascolto"
        fi
    done
else
    skip "porte in ascolto: non verificabili, manca il comando ss"
fi

# Log disk
if have df; then
    free="$(df -Pm /var/log 2>/dev/null | awk 'NR == 2 {print $4}')"
    if [ -z "$free" ]; then
        skip "spazio sul disco dei log: non verificabile"
    elif [ "$free" -ge 200 ] 2>/dev/null; then
        ok "spazio libero sul disco dei log: $free MB"
    else
        bad "spazio libero sul disco dei log basso: $free MB (servono almeno 200)"
    fi
else
    skip "spazio sul disco dei log: non verificabile, manca il comando df"
fi

if [ -r /var/log/canary ] && have du; then
    ok "cartella dei log /var/log/canary: $(du -sh /var/log/canary 2>/dev/null | cut -f1)"
else
    echo "[--] dimensione di /var/log/canary: non verificabile senza sudo"
fi

# Clock
if have timedatectl; then
    if [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" = yes ]; then
        ok "orologio sincronizzato"
    else
        bad "orologio non sincronizzato"
    fi
else
    skip "orologio: non verificabile, manca il comando timedatectl"
fi

# Disguise as a Windows PC
if have sysctl; then
    ttl="$(sysctl -n net.ipv4.ip_default_ttl 2>/dev/null)"
    if [ "$ttl" = 128 ]; then
        ok "TTL di rete a 128, come Windows"
    else
        bad "TTL di rete a ${ttl:-valore sconosciuto} invece di 128"
    fi
else
    skip "TTL di rete: non verificabile, manca il comando sysctl"
fi

avahi="$(unit_state avahi-daemon)"
case "$avahi" in
    "") skip "avahi-daemon: non verificabile, manca il comando systemctl" ;;
    active) bad "avahi-daemon attivo: la scheda si annuncia in rete come Arduino" ;;
    *) ok "avahi-daemon spento" ;;
esac

ssh="$(unit_state ssh)"
case "$ssh" in
    "") skip "SSH vero: non verificabile, manca il comando systemctl" ;;
    active|activating) bad "SSH vero attivo: tradisce il finto PC (vedi raspberry/README.md)" ;;
    *) ok "SSH vero spento" ;;
esac

if have hostname; then
    case "$(hostname 2>/dev/null)" in
        DESKTOP-*) ok "nome della scheda da PC Windows" ;;
        *) bad "nome della scheda non inizia con DESKTOP-" ;;
    esac
else
    skip "nome della scheda: non verificabile, manca il comando hostname"
fi

# Optional services
for unit in canary-lettura canary-scansioni canary-muro; do
    if ! have systemctl; then
        skip "$unit: non verificabile, manca il comando systemctl"
    elif ! systemctl list-unit-files "$unit.service" --no-legend 2>/dev/null | grep -q "^$unit\.service"; then
        echo "[--] $unit: non installato"
    elif [ "$(systemctl is-active "$unit" 2>/dev/null)" = active ]; then
        ok "$unit attivo"
    else
        bad "$unit installato ma non attivo"
    fi
done

if [ "$problems" -eq 0 ]; then
    if [ "$skipped" -eq 0 ]; then
        echo "Tutto a posto"
    else
        echo "Nessun problema trovato, ma controlli non riusciti: $skipped"
    fi
    exit 0
fi
echo "Problemi trovati: $problems"
exit 1
