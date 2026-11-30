#!/usr/bin/env bash
# mailguard-ai – creates an LXC container on a Proxmox VE host and installs mailguard.
#
#   bash -c "$(curl -fsSL https://raw.githubusercontent.com/mrclksr2409/mailguard-ai/main/create-lxc.sh)"
#
# Environment variables (all optional):
#   MG_REPO, MG_REF (branch/tag, default main), GITHUB_TOKEN (private repo)
#   MG_NONINTERACTIVE=1  no questions, values from the variables below
#   MG_CTID MG_HOSTNAME MG_STORAGE MG_TEMPLATE_STORAGE MG_TEMPLATE MG_DISK MG_RAM MG_SWAP
#   MG_CORES MG_BRIDGE MG_IP (dhcp | CIDR) MG_GW MG_VLAN MG_DNS MG_PASSWORD MG_SSH_KEY
#   MG_CLEANUP_ON_FAIL=1 remove a half-created container without asking
#   MG_LOCAL_LLM=1       also install Ollama + a local model (asked interactively, default yes)
#   MG_LLM_MODEL         local model (default qwen3.5:4b)
#   MG_RELAY=1           also set up the relay mode (Postfix as MX, asked interactively, default no)
set -Eeuo pipefail

MG_REPO="${MG_REPO:-https://github.com/mrclksr2409/mailguard-ai}"
MG_REF="${MG_REF:-main}"
LOCAL_LLM="${MG_LOCAL_LLM:-1}"
LLM_MODEL="${MG_LLM_MODEL:-qwen3.5:4b}"
RELAY="${MG_RELAY:-0}"
NONINTERACTIVE="${MG_NONINTERACTIVE:-0}"
APP="mailguard-ai"
LOG="/tmp/mailguard-install-$$.log"
CT_CREATED=0
CTID=""

# --- output helpers ----------------------------------------------------------
if [[ -t 1 ]]; then
  GN=$'\033[32m'; RD=$'\033[31m'; YW=$'\033[33m'; BL=$'\033[36m'; BD=$'\033[1m'; CL=$'\033[0m'
else
  GN=""; RD=""; YW=""; BL=""; BD=""; CL=""
fi
msg_info() { printf "  %s⏳%s %s…" "$BL" "$CL" "$1"; }
msg_ok()   { printf "\r\033[K  %s✓%s %s\n" "$GN" "$CL" "$1"; }
msg_warn() { printf "  %s!%s %s\n" "$YW" "$CL" "$1"; }
msg_err()  { printf "\r\033[K  %s✗%s %s\n" "$RD" "$CL" "$1" >&2; }
run()      { "$@" >>"$LOG" 2>&1; }
die()      { msg_err "$1"; offer_cleanup; exit 1; }

offer_cleanup() {
  trap - ERR INT
  if [[ $CT_CREATED -eq 1 && -n "$CTID" ]]; then
    local remove=0
    if [[ "$NONINTERACTIVE" == "1" ]]; then
      [[ "${MG_CLEANUP_ON_FAIL:-0}" == "1" ]] && remove=1
    elif whiptail --title "$APP" --yesno \
      "Die Installation ist fehlgeschlagen.\n\nSoll der halbfertige Container $CTID wieder entfernt werden?" 10 60; then
      remove=1
    fi
    if [[ $remove -eq 1 ]]; then
      pct stop "$CTID" >>"$LOG" 2>&1 || true
      pct destroy "$CTID" --purge >>"$LOG" 2>&1 || true
      msg_ok "Container $CTID entfernt"
    else
      msg_warn "Container $CTID bleibt zur Fehlersuche bestehen (pct enter $CTID)"
    fi
  fi
}

on_error() {
  local rc=$? line=$1
  msg_err "Fehler in Zeile $line (Exit-Code $rc) – Details im Log: $LOG"
  offer_cleanup
  exit "$rc"
}
on_interrupt() {
  printf "\n"
  msg_err "Abgebrochen"
  offer_cleanup
  exit 130
}
trap 'on_error $LINENO' ERR
trap on_interrupt INT

# --- preconditions -------------------------------------------------------------
header() {
  cat <<EOF
${BD}${BL}
  ┌───────────────────────────────────────────┐
  │  mailguard-ai – KI-Spamfilter für Proxmox │
  └───────────────────────────────────────────┘${CL}
  Repository: $MG_REPO  (Version: $MG_REF)

EOF
}

check_host() {
  [[ $EUID -eq 0 ]] || die "Bitte als root auf dem Proxmox-Host ausführen"
  command -v pveversion >/dev/null 2>&1 || die "Kein Proxmox-VE-Host (pveversion nicht gefunden)"
  local major
  major=$(pveversion | sed -n 's#^pve-manager/\([0-9]\+\).*#\1#p')
  [[ -n "$major" && "$major" -ge 8 ]] || die "Proxmox VE 8 oder neuer erforderlich (gefunden: $(pveversion))"
  if [[ "$NONINTERACTIVE" != "1" ]]; then
    command -v whiptail >/dev/null 2>&1 || die "whiptail fehlt (apt install whiptail) – oder MG_NONINTERACTIVE=1 nutzen"
  fi
}

# --- validation ------------------------------------------------------------------
is_int()      { [[ "$1" =~ ^[0-9]+$ ]]; }
int_min()     { is_int "$1" && (( $1 >= $2 )); }
valid_ipv4()  {
  local ip=$1 IFS=.
  [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
  # shellcheck disable=SC2206
  local parts=($ip)
  for p in "${parts[@]}"; do (( p <= 255 )) || return 1; done
}
valid_cidr()  { [[ "$1" == */* ]] && valid_ipv4 "${1%/*}" && is_int "${1#*/}" && (( ${1#*/} >= 1 && ${1#*/} <= 32 )); }
ctid_in_use() { compgen -G "/etc/pve/nodes/*/lxc/$1.conf" >/dev/null || compgen -G "/etc/pve/nodes/*/qemu-server/$1.conf" >/dev/null; }

validate() {
  int_min "$CTID" 100 || die "CT-ID '$CTID' ungültig (Zahl ab 100)"
  ctid_in_use "$CTID" && die "CT-ID $CTID ist bereits belegt"
  [[ "$HN" =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$ ]] || die "Hostname '$HN' ungültig"
  int_min "$DISK" 4 || die "Disk muss mindestens 4 GB sein"
  int_min "$RAM" 512 || die "RAM muss mindestens 512 MB sein"
  if [[ "$LOCAL_LLM" == "1" ]] && (( RAM < 6144 )); then
    msg_warn "Nur $RAM MB RAM für ein lokales Modell – empfohlen sind 8192 MB"
  fi
  is_int "$SWAP" || die "Swap ungültig"
  int_min "$CORES" 1 || die "Cores ungültig"
  ip link show "$BRIDGE" >/dev/null 2>&1 || die "Bridge '$BRIDGE' existiert nicht"
  if [[ "$IP" != "dhcp" ]]; then
    valid_cidr "$IP" || die "IP '$IP' ungültig – erwartet z. B. 192.168.1.50/24 oder dhcp"
    valid_ipv4 "$GW" || die "Gateway '$GW' ungültig (bei statischer IP erforderlich)"
  fi
  if [[ -n "$VLAN" ]] && ! { int_min "$VLAN" 1 && (( VLAN <= 4094 )); }; then die "VLAN-Tag ungültig"; fi
  if [[ -n "$DNS" ]]; then
    for d in $DNS; do valid_ipv4 "$d" || die "DNS-Server '$d' ungültig"; done
  fi
  pvesm status -content rootdir 2>/dev/null | awk 'NR>1{print $1}' | grep -qx "$STORAGE" \
    || die "Storage '$STORAGE' existiert nicht oder erlaubt keine Container"
  pvesm status -content vztmpl 2>/dev/null | awk 'NR>1{print $1}' | grep -qx "$TSTORAGE" \
    || die "Template-Storage '$TSTORAGE' existiert nicht oder erlaubt keine Templates"
  if [[ -n "$PASSWORD" && ${#PASSWORD} -lt 5 ]]; then die "Root-Passwort muss mindestens 5 Zeichen haben"; fi
  if [[ -n "$SSH_KEY" ]]; then
    if [[ -f "$SSH_KEY" ]]; then SSH_KEY=$(cat "$SSH_KEY"); fi
    [[ "$SSH_KEY" =~ ^(ssh-(rsa|ed25519)|ecdsa-sha2-|sk-) ]] || die "SSH-Key ungültig (erwartet: ssh-ed25519 … oder Pfad zur .pub-Datei)"
  fi
}

# --- defaults & dialogs -------------------------------------------------------------
pick_storage() {  # $1 = content type, $2 = preferred
  local list
  list=$(pvesm status -content "$1" 2>/dev/null | awk 'NR>1 && $3=="active"{print $1}')
  if grep -qx "$2" <<<"$list"; then echo "$2"; else head -n1 <<<"$list"; fi
}

apply_resource_defaults() {
  # a local model needs considerably more RAM, CPU and disk
  if [[ "$LOCAL_LLM" == "1" ]]; then
    DISK="${MG_DISK:-20}"; RAM="${MG_RAM:-8192}"; SWAP="${MG_SWAP:-1024}"; CORES="${MG_CORES:-4}"
  else
    DISK="${MG_DISK:-8}"; RAM="${MG_RAM:-1024}"; SWAP="${MG_SWAP:-512}"; CORES="${MG_CORES:-2}"
  fi
}

set_defaults() {
  CTID="${MG_CTID:-$(pvesh get /cluster/nextid)}"
  HN="${MG_HOSTNAME:-mailguard}"
  STORAGE="${MG_STORAGE:-$(pick_storage rootdir local-lvm)}"
  TSTORAGE="${MG_TEMPLATE_STORAGE:-$(pick_storage vztmpl local)}"
  apply_resource_defaults
  BRIDGE="${MG_BRIDGE:-vmbr0}"
  IP="${MG_IP:-dhcp}"
  GW="${MG_GW:-}"
  VLAN="${MG_VLAN:-}"
  DNS="${MG_DNS:-}"
  PASSWORD="${MG_PASSWORD:-}"
  SSH_KEY="${MG_SSH_KEY:-}"
  TEMPLATE="${MG_TEMPLATE:-}"
}

wt_input() {  # $1 title/prompt, $2 default -> echo value, returns 1 on cancel
  whiptail --title "$APP" --inputbox "$1" 10 70 "$2" 3>&1 1>&2 2>&3
}

wt_menu_storage() {  # $1 content, $2 current, $3 label
  local items=() name type avail
  while read -r name type _ _ _ avail _; do
    items+=("$name" "$type, frei: $((avail / 1024 / 1024)) GB")
  done < <(pvesm status -content "$1" 2>/dev/null | awk 'NR>1 && $3=="active"')
  if (( ${#items[@]} <= 2 )); then echo "$2"; return 0; fi
  whiptail --title "$APP" --default-item "$2" --menu "$3" 16 70 6 "${items[@]}" 3>&1 1>&2 2>&3
}

ask_credentials() {
  local p1 p2
  while true; do
    p1=$(whiptail --title "$APP" --passwordbox \
      "Root-Passwort für den Container (mind. 5 Zeichen).\nLeer lassen = kein Passwort (Zugang nur über 'pct enter' oder SSH-Key)." \
      11 70 3>&1 1>&2 2>&3) || exit 130
    [[ -z "$p1" ]] && break
    p2=$(whiptail --title "$APP" --passwordbox "Passwort wiederholen" 9 70 3>&1 1>&2 2>&3) || exit 130
    if [[ "$p1" == "$p2" && ${#p1} -ge 5 ]]; then break; fi
    whiptail --title "$APP" --msgbox "Passwörter stimmen nicht überein oder sind zu kurz." 8 60
  done
  PASSWORD="$p1"
  SSH_KEY=$(wt_input "Optional: SSH-Public-Key (Inhalt oder Pfad zur .pub-Datei auf dem Host).\nLeer lassen = kein Key." "$SSH_KEY") || exit 130
}

ask_local_llm() {
  if whiptail --title "$APP" --yesno \
    "Lokales KI-Modell mitinstallieren?\n\nInstalliert Ollama und das Modell $LLM_MODEL im Container. Die KI-Analyse läuft dann komplett lokal auf der CPU – keine Grafikkarte, kein API-Key, keine Mailinhalte nach außen.\n\nBedarf: ca. 8 GB RAM, 4 Cores, 20 GB Disk. Download ca. 3–4 GB." 16 74; then
    LOCAL_LLM=1
  else
    LOCAL_LLM=0
  fi
  apply_resource_defaults
}

ask_relay() {
  if whiptail --title "$APP" --defaultno --yesno \
    "Relay-Modus (MX) mitinstallieren?\n\nDann nimmt mailguard Mails für ganze Domains direkt aus dem Internet an (Postfix auf Port 25), filtert sie und stellt sie per IMAP ins Postfach oder an einen Mailserver zu – mit Quarantäne und Quarantänebericht.\n\nVoraussetzung: Port 25 per Port-Forwarding auf den Container, MX-Record der Domain zeigt auf den Container.\n\nKann auch später nachgerüstet werden: mailguard relay setup" 18 74; then
    RELAY=1
  else
    RELAY=0
  fi
}

advanced_settings() {
  ask_local_llm
  ask_relay
  if [[ "$LOCAL_LLM" == "1" ]]; then
    LLM_MODEL=$(wt_input "Ollama-Modell" "$LLM_MODEL") || exit 130
  fi
  CTID=$(wt_input "Container-ID" "$CTID") || exit 130
  HN=$(wt_input "Hostname" "$HN") || exit 130
  STORAGE=$(wt_menu_storage rootdir "$STORAGE" "Storage für das Root-Dateisystem") || exit 130
  TSTORAGE=$(wt_menu_storage vztmpl "$TSTORAGE" "Storage für das Debian-Template") || exit 130
  DISK=$(wt_input "Disk-Größe in GB" "$DISK") || exit 130
  RAM=$(wt_input "RAM in MB" "$RAM") || exit 130
  SWAP=$(wt_input "Swap in MB" "$SWAP") || exit 130
  CORES=$(wt_input "CPU-Cores" "$CORES") || exit 130
  BRIDGE=$(wt_input "Netzwerk-Bridge" "$BRIDGE") || exit 130
  IP=$(wt_input "IPv4-Adresse mit Präfix (z. B. 192.168.1.50/24) oder 'dhcp'" "$IP") || exit 130
  if [[ "$IP" != "dhcp" ]]; then
    GW=$(wt_input "Gateway" "$GW") || exit 130
  else
    GW=""
  fi
  VLAN=$(wt_input "VLAN-Tag (leer = kein VLAN)" "$VLAN") || exit 130
  DNS=$(wt_input "DNS-Server, mit Leerzeichen getrennt (leer = wie Proxmox-Host).\nWichtig für SPF/DKIM/DNSBL-Abfragen." "$DNS") || exit 130
  ask_credentials
}

summary_text() {
  cat <<EOF
CT-ID:      $CTID
Hostname:   $HN
Storage:    $STORAGE ($DISK GB), Template: $TSTORAGE
RAM/Swap:   $RAM MB / $SWAP MB, Cores: $CORES
Netzwerk:   $BRIDGE, IP: $IP${GW:+, GW: $GW}${VLAN:+, VLAN: $VLAN}
DNS:        ${DNS:-wie Host}
Typ:        unprivilegiert, nesting=1, Autostart
Version:    $MG_REF
KI:         $( [[ "$LOCAL_LLM" == "1" ]] && echo "lokales Modell $LLM_MODEL (Ollama, ohne GPU)" || echo "später konfigurieren")
Relay (MX): $( [[ "$RELAY" == "1" ]] && echo "ja (Postfix auf Port 25)" || echo "nein")
EOF
}

interactive() {
  local choice
  choice=$(whiptail --title "$APP" --menu "Installationsart wählen" 14 70 3 \
    "1" "Standard-Installation (empfohlene Einstellungen)" \
    "2" "Erweiterte Installation (alle Parameter einzeln)" \
    "3" "Abbrechen" 3>&1 1>&2 2>&3) || exit 130
  case "$choice" in
    1) ask_local_llm; ask_relay; ask_credentials ;;
    2) advanced_settings ;;
    *) echo "Abgebrochen."; exit 0 ;;
  esac
  whiptail --title "$APP" --yesno "Container mit diesen Einstellungen anlegen?\n\n$(summary_text)" 20 74 || exit 0
}

# --- steps -----------------------------------------------------------------------
ensure_template() {
  msg_info "Debian-Template prüfen"
  if [[ -z "$TEMPLATE" ]]; then
    run pveam update || true
    local available
    available=$(pveam available --section system 2>/dev/null | awk '{print $2}')
    TEMPLATE=$(grep -E '^debian-13-standard_.*_amd64\.tar\.(zst|xz|gz)$' <<<"$available" | sort -V | tail -n1 || true)
    if [[ -z "$TEMPLATE" ]]; then
      TEMPLATE=$(grep -E '^debian-12-standard_.*_amd64\.tar\.(zst|xz|gz)$' <<<"$available" | sort -V | tail -n1 || true)
    fi
    if [[ -z "$TEMPLATE" ]]; then
      # offline: use the newest Debian template already present
      TEMPLATE=$(pveam list "$TSTORAGE" 2>/dev/null | awk 'NR>1{print $1}' | sed 's#.*/##' \
        | grep -E '^debian-1[23]-standard' | sort -V | tail -n1 || true)
    fi
    [[ -n "$TEMPLATE" ]] || die "Kein Debian-12/13-Template gefunden (pveam available)"
  fi
  if ! pveam list "$TSTORAGE" 2>/dev/null | grep -q "/$TEMPLATE"; then
    msg_info "Template $TEMPLATE herunterladen"
    run pveam download "$TSTORAGE" "$TEMPLATE"
  fi
  msg_ok "Template: $TEMPLATE"
}

create_container() {
  local net="name=eth0,bridge=$BRIDGE,ip=$IP"
  [[ "$IP" != "dhcp" ]] && net+=",gw=$GW"
  [[ -n "$VLAN" ]] && net+=",tag=$VLAN"
  local args=(
    "$CTID" "$TSTORAGE:vztmpl/$TEMPLATE"
    --hostname "$HN" --cores "$CORES" --memory "$RAM" --swap "$SWAP"
    --rootfs "$STORAGE:$DISK" --net0 "$net"
    --unprivileged 1 --features nesting=1 --onboot 1 --ostype debian
    --tags mailguard --description "mailguard-ai – KI-gestützter IMAP-Spamfilter ($MG_REPO)"
  )
  [[ -n "$DNS" ]] && args+=(--nameserver "$DNS")
  [[ -n "$PASSWORD" ]] && args+=(--password "$PASSWORD")
  local keyfile=""
  if [[ -n "$SSH_KEY" ]]; then
    keyfile=$(mktemp)
    printf '%s\n' "$SSH_KEY" >"$keyfile"
    args+=(--ssh-public-keys "$keyfile")
  fi

  msg_info "Container $CTID anlegen"
  ctid_in_use "$CTID" && die "CT-ID $CTID ist inzwischen belegt"
  CT_CREATED=1
  run pct create "${args[@]}"
  [[ -n "$keyfile" ]] && rm -f "$keyfile"
  LOG_NEW="/tmp/mailguard-install-$CTID.log"
  mv "$LOG" "$LOG_NEW" && LOG="$LOG_NEW"
  msg_ok "Container $CTID ($HN) angelegt"

  msg_info "Container starten"
  run pct start "$CTID"
  msg_ok "Container gestartet"
}

wait_for_network() {
  msg_info "Warte auf Netzwerk und DNS im Container"
  for _ in $(seq 1 60); do
    if pct exec "$CTID" -- getent hosts github.com >/dev/null 2>&1; then
      msg_ok "Netzwerk und DNS funktionieren"
      return 0
    fi
    sleep 2
  done
  die "Kein Netzwerk/DNS im Container nach 120 s (Bridge, DHCP, Gateway, DNS prüfen)"
}

install_app() {
  local cexec=(pct exec "$CTID" -- env LANG=C.UTF-8 DEBIAN_FRONTEND=noninteractive)
  msg_info "Grundpakete installieren (apt update, git)"
  run "${cexec[@]}" apt-get update
  run "${cexec[@]}" apt-get -y upgrade
  run "${cexec[@]}" apt-get install -y --no-install-recommends git ca-certificates curl locales
  msg_ok "Grundpakete installiert"

  msg_info "Repository klonen ($MG_REF)"
  if [[ -n "${GITHUB_TOKEN:-}" ]]; then
    local auth
    auth=$(printf 'x-access-token:%s' "$GITHUB_TOKEN" | base64 -w0)
    # the token is only passed for this command and never stored in the container
    run "${cexec[@]}" git -c "http.extraHeader=Authorization: Basic $auth" \
      clone --branch "$MG_REF" "$MG_REPO" /opt/mailguard
  else
    run "${cexec[@]}" git clone --branch "$MG_REF" "$MG_REPO" /opt/mailguard
  fi
  run "${cexec[@]}" git -C /opt/mailguard remote set-url origin "$MG_REPO"
  msg_ok "Repository nach /opt/mailguard geklont"

  msg_info "mailguard installieren (dauert ein paar Minuten)"
  if [[ "$LOCAL_LLM" == "1" ]]; then
    msg_ok "Lokales Modell $LLM_MODEL wird mitinstalliert (Download mehrere GB, bitte Geduld)"
  fi
  run "${cexec[@]}" MG_FROM_CREATE=1 MG_LOCAL_LLM="$LOCAL_LLM" MG_LLM_MODEL="$LLM_MODEL" MG_RELAY="$RELAY" \
    bash /opt/mailguard/install.sh
  msg_ok "mailguard installiert"
}

summary() {
  local ip version
  ip=$(pct exec "$CTID" -- hostname -I 2>/dev/null | awk '{print $1}' || true)
  version=$(pct exec "$CTID" -- /opt/mailguard/venv/bin/mailguard version 2>/dev/null | awk '{print $2}' || echo "?")
  cat <<EOF

${GN}${BD}  Installation abgeschlossen!${CL}

  CT-ID:     $CTID ($HN)
  IP:        ${ip:-unbekannt}
  Version:   mailguard-ai $version ($MG_REF)
  Log:       $LOG

${BD}  Nächste Schritte:${CL}
    pct enter $CTID
    mailguard-config                     # Menü: Postfächer, KI, Prüfungen …
    mailguard check-config               # alles testen
    mailguard test-llm                   # lokale KI testen und Dauer messen
    journalctl -u mailguard -f           # Live-Log
$( [[ "$RELAY" == "1" ]] && printf '    %s\n' "Relay einrichten: Dashboard → Relay (hostname, Domain), dann mailguard relay check-dns" )

  Neue Postfächer laufen standardmäßig im Dry-Run (nur bewerten, nichts verschieben).
  Update später im Container:  mailguard update

EOF
}

main() {
  header
  check_host
  : >"$LOG"
  set_defaults
  if [[ "$NONINTERACTIVE" != "1" ]]; then
    interactive
  fi
  validate
  [[ "$NONINTERACTIVE" == "1" ]] && summary_text | sed 's/^/  /' && echo
  ensure_template
  create_container
  wait_for_network
  install_app
  summary
}

main "$@"
