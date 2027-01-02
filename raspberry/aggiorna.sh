#!/usr/bin/env bash
# Updates the honeypot on the board in one go. Makes a backup first, and goes back by itself if a step fails.
# Usage: sudo bash raspberry/aggiorna.sh [MAC]     MAC = Wi-Fi card of the one PC allowed to read the log (optional)
#        sudo bash raspberry/aggiorna.sh --indietro  go back to the last backup by hand
# Backups: /var/backups/canary, the last 2 kept. Needs at least 600 MB free.
# Not undone: the accounts created by accesso-wifi.sh and scansioni.sh, and the last touches of
# travestimento.sh (DHCP class, clock server, ECN: travestimento.sh --undo removes those).
set -euo pipefail

# Empty on the board; the tests put a folder here.
ROOT="${CANARY_ROOT:-}"
OPT_REL=opt/canary
ETC_REL=etc/opencanaryd
UNITS_DIR="$ROOT/etc/systemd/system"
BACKUPS="$ROOT/var/backups/canary"
LOCK="$ROOT/run/canary-aggiorna.lock"
MIN_MB=600
# slug:folder pairs saved in each backup
DIRS="opt:$OPT_REL etc-opencaryd:$ETC_REL etc-canary-lettura:etc/canary-lettura etc-canary-scansioni:etc/canary-scansioni etc-canary-muro:etc/canary-muro"
# unit:nft table, removed when a unit was added by this update
TABLES="canary-muro:canary_muro canary-scansioni:canary_scansioni canary-lettura:canary_lettura"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

PART=""
BK=""
ROLLBACK_READY=0
SUCCESS=0
LOCKED=0

fail() {
    echo "Errore: $*" >&2
    exit 1
}

# Prints whether a port is listening.
listening() {
    if [ "$1" = udp ]; then
        ss -Hlun "sport = :$2" 2>/dev/null || true
    else
        ss -Hltn "sport = :$2" 2>/dev/null || true
    fi
}

# Prints the names of the canary units (services and timers) in the systemd folder.
unit_files() {
    local f
    for f in "$UNITS_DIR"/canary*.service "$UNITS_DIR"/canary*.timer; do
        [ -e "$f" ] && basename "$f"
    done || true
}

# Prints the complete backups, oldest first (their names are dates).
complete_backups() {
    ls -1 "$BACKUPS" 2>/dev/null | grep -E '^[0-9]{8}-[0-9]{6}$' | sort || true
}

# Keeps the newest 2 complete backups.
prune_backups() {
    complete_backups | head -n -2 | while read -r old; do
        rm -rf "$BACKUPS/$old"
    done || true
}

# Puts the system back as it was in backup $1. Returns 1 if some part does not come back.
ripristina() {
    local dir="$1" pair slug rel dest unit table en act ok=1
    # A cable or a terminal closing now must not stop the way back
    trap '' HUP PIPE INT TERM
    set +e
    echo "Torno alla versione di prima, dalla copia $(basename "$dir")..."

    # Units added by this update: stop, disable, remove
    while read -r unit; do
        [ -z "$unit" ] && continue
        if ! grep -qx "$unit" "$dir/unidades.txt"; then
            systemctl disable --now "$unit" >/dev/null 2>&1
            rm -f "$UNITS_DIR/$unit"
            echo "Tolta l'unita' $unit (non c'era prima)."
        fi
    done < <(unit_files)
    for pair in $TABLES; do
        unit="${pair%%:*}"; table="${pair#*:}"
        if ! grep -qx "$unit.service" "$dir/unidades.txt"; then
            nft delete table inet "$table" >/dev/null 2>&1
        fi
    done

    # Folders back from the copy (or removed, if they were added)
    for pair in $DIRS; do
        slug="${pair%%:*}"; rel="${pair#*:}"; dest="$ROOT/$rel"
        [ -n "$dest" ] || continue
        rm -rf "$dest"
        if [ -e "$dir/$slug" ]; then
            mkdir -p "$(dirname "$dest")"
            cp -a "$dir/$slug" "$dest" || ok=0
        fi
    done

    # Unit files back, then their state
    while read -r unit; do
        [ -z "$unit" ] && continue
        cp -a "$dir/units/$unit" "$UNITS_DIR/$unit" || ok=0
    done < "$dir/unidades.txt"
    systemctl daemon-reload || ok=0
    while read -r unit en act; do
        [ -z "$unit" ] && continue
        if [ "$en" = enabled ]; then
            systemctl enable "$unit" >/dev/null 2>&1 || ok=0
        else
            systemctl disable "$unit" >/dev/null 2>&1
        fi
        if [ "$act" = active ]; then
            systemctl restart "$unit" >/dev/null 2>&1 || ok=0
        else
            systemctl stop "$unit" >/dev/null 2>&1
        fi
    done < "$dir/stato.txt"

    if grep -q "^canary.service enabled active$" "$dir/stato.txt" 2>/dev/null; then
        [ "$(systemctl is-active canary 2>/dev/null)" = active ] || ok=0
    fi

    if [ "$ok" -eq 1 ]; then
        echo "Versione di prima ripristinata."
    else
        echo "ATTENZIONE: il ripristino non e' riuscito del tutto. Controlla con: bash raspberry/controllo.sh" >&2
        echo "La copia e' in $dir; i log del servizio: journalctl -u canary -n 30" >&2
    fi
    return $((1 - ok))
}

# Checks the free space, then saves everything the update can change. Sets BK when complete.
make_backup() {
    local stamp pair slug rel unit
    mkdir -p "$BACKUPS"
    local free
    free="$(df -Pm "$BACKUPS" | awk 'NR == 2 {print $4}')"
    if [ -z "$free" ] || [ "$free" -lt "$MIN_MB" ]; then
        fail "spazio libero insufficiente: ${free:-sconosciuto} MB, servono almeno $MIN_MB MB. Non ho cambiato niente."
    fi
    rm -rf "$BACKUPS"/.parziale-* 2>/dev/null || true

    stamp="$(date +%Y%m%d-%H%M%S)"
    while [ -e "$BACKUPS/$stamp" ]; do
        sleep 1
        stamp="$(date +%Y%m%d-%H%M%S)"
    done
    PART="$BACKUPS/.parziale-$stamp"
    mkdir "$PART"
    chmod 700 "$PART"

    # Ports served now: checked after the update. Also proves the configuration can be read.
    if [ -e "$ROOT/$ETC_REL/opencanary.conf" ]; then
        python3 "$HERE/migra.py" --porte "$ROOT/$ETC_REL/opencanary.conf" > "$PART/porte.txt" \
            || fail "configurazione non leggibile. Non ho cambiato niente."
    else
        : > "$PART/porte.txt"
    fi

    for pair in $DIRS; do
        slug="${pair%%:*}"; rel="${pair#*:}"
        if [ -e "$ROOT/$rel" ]; then
            cp -a "$ROOT/$rel" "$PART/$slug"
        fi
    done

    mkdir "$PART/units"
    unit_files > "$PART/unidades.txt"
    : > "$PART/stato.txt"
    while read -r unit; do
        [ -z "$unit" ] && continue
        cp -a "$UNITS_DIR/$unit" "$PART/units/$unit"
        echo "$unit $(systemctl is-enabled "$unit" 2>/dev/null || true) $(systemctl is-active "$unit" 2>/dev/null || true)" >> "$PART/stato.txt"
    done < "$PART/unidades.txt"

    mv "$PART" "$BACKUPS/$stamp"
    BK="$BACKUPS/$stamp"
    PART=""
    ROLLBACK_READY=1
    echo "Copia di sicurezza: $BK"
    prune_backups
}

# Every port served before must still be served; every new TCP port must listen.
# A new UDP port that does not listen is only a note (the other modules still work).
verify_ports() {
    local new name proto port oldpairs newpairs
    new="$(python3 "$HERE/migra.py" --porte "$ROOT/$ETC_REL/opencanary.conf")" \
        || { echo "Errore: configurazione non leggibile dopo l'aggiornamento." >&2; return 1; }
    oldpairs="$(awk '{print $2, $3}' "$BK/porte.txt")"
    newpairs="$(awk '{print $2, $3}' <<< "$new")"
    while read -r proto port; do
        [ -z "$proto" ] && continue
        if ! grep -qx "$proto $port" <<< "$newpairs"; then
            echo "Errore: la porta $proto $port era servita e ora non lo e' piu'." >&2
            return 1
        fi
    done <<< "$oldpairs"
    while read -r name proto port; do
        [ -z "$name" ] && continue
        [ -n "$(listening "$proto" "$port")" ] && continue
        if [ "$proto" = udp ] && ! grep -qx "udp $port" <<< "$oldpairs"; then
            echo "Attenzione: $name (UDP $port) non risponde: non era servito prima, lo segnalo."
            continue
        fi
        echo "Errore: $name (porta $port $proto) non risponde." >&2
        return 1
    done <<< "$new"
    echo "Porte controllate: tutte quelle finte rispondono."
    return 0
}

aggiorna() {
    local mac="$1"
    for file in install.sh migra.py scansioni.sh muro.sh; do
        [ -f "$HERE/$file" ] || fail "manca $file nella cartella raspberry. Non ho cambiato niente."
    done
    if [ -n "$mac" ]; then
        [ -f "$HERE/accesso-wifi.sh" ] || fail "manca accesso-wifi.sh. Non ho cambiato niente."
    fi

    make_backup

    echo "Passo 1/4: installo la versione nuova (e sistemo la configurazione)..."
    bash "$HERE/install.sh"
    echo "Passo 2/4: rilevamento delle scansioni..."
    bash "$HERE/scansioni.sh"
    echo "Passo 3/4: muro sulla rete Wi-Fi..."
    bash "$HERE/muro.sh"
    if [ -n "$mac" ]; then
        echo "Passo 4/4: lettura del registro dal PC indicato..."
        bash "$HERE/accesso-wifi.sh" "$mac"
    else
        echo "Passo 4/4: lettura via Wi-Fi non toccata (manca il MAC)."
    fi

    echo "Controllo finale delle porte..."
    verify_ports || fail "controllo delle porte non superato."
    SUCCESS=1
    # Only on a board already disguised. Small touches: if they fail, the update stays.
    if [ -s "$ROOT/$ETC_REL/name" ] && [ -f "$HERE/travestimento.sh" ]; then
        echo "Ritocchi al travestimento in rete..."
        bash "$HERE/travestimento.sh" >/dev/null || echo "Attenzione: travestimento non aggiornato, il resto funziona." >&2
    fi
    echo "Fatto: la scheda e' aggiornata. Copia di prima: $BK"
}

on_exit() {
    local code=$?
    trap - EXIT
    if [ "$SUCCESS" -ne 1 ]; then
        if [ "$ROLLBACK_READY" -eq 1 ]; then
            echo "Un passo non e' riuscito: torno indietro." >&2
            ripristina "$BK" || true
        fi
        [ -n "$PART" ] && rm -rf "$PART"
        [ "$code" -eq 0 ] && code=1
    fi
    [ "$LOCKED" -eq 1 ] && rmdir "$LOCK" 2>/dev/null
    exit "$code"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

MODE=aggiorna
MAC=""
if [ "$#" -gt 1 ]; then
    fail "troppi argomenti. Uso: sudo bash raspberry/aggiorna.sh [MAC] oppure --indietro"
fi
case "${1:-}" in
    --indietro) MODE=indietro ;;
    "") ;;
    *) MAC="$1" ;;
esac

if [ "$(id -u)" -ne 0 ]; then
    fail "lancia lo script con sudo: sudo bash raspberry/aggiorna.sh"
fi
if [ "$MODE" = aggiorna ] && [ -n "$MAC" ] && ! [[ "$MAC" =~ ^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$ ]]; then
    fail "indirizzo della scheda di rete del PC non valido (serve la forma 00:11:22:33:44:55)."
fi

mkdir -p "$ROOT/run"
if ! mkdir "$LOCK" 2>/dev/null; then
    fail "un aggiornamento e' gia' in corso (se non lo e', togli la cartella $LOCK)."
fi
LOCKED=1

if [ "$MODE" = indietro ]; then
    newest="$(complete_backups | tail -n 1)"
    [ -n "$newest" ] || fail "nessuna copia di sicurezza in $BACKUPS."
    if ripristina "$BACKUPS/$newest"; then
        SUCCESS=1
    fi
    exit $((1 - SUCCESS))
fi

aggiorna "$MAC"
