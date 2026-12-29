#!/usr/bin/env bash
# mailguard-ai – installation inside the container (Debian 12/13).
# Called by create-lxc.sh, can also be run manually for a (re)installation:
#   bash /opt/mailguard/install.sh
set -Eeuo pipefail

MG_HOME="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MG_USER=mailguard
CONF_DIR=/etc/mailguard
DATA_DIR=/var/lib/mailguard
LOG_DIR=/var/log/mailguard
LOG_FILE="${MG_INSTALL_LOG:-/var/log/mailguard-install.log}"

if [[ -t 1 ]]; then
  GN=$'\033[32m'; RD=$'\033[31m'; YW=$'\033[33m'; BD=$'\033[1m'; CL=$'\033[0m'
else
  GN=""; RD=""; YW=""; BD=""; CL=""
fi
msg_info() { printf "  %s…" "$1"; }
msg_ok()   { printf "\r\033[K  %s✓%s %s\n" "$GN" "$CL" "$1"; }
msg_warn() { printf "  %s!%s %s\n" "$YW" "$CL" "$1"; }
msg_err()  { printf "\r\033[K  %s✗%s %s\n" "$RD" "$CL" "$1" >&2; }
run()      { "$@" >>"$LOG_FILE" 2>&1; }

trap 'msg_err "Installation fehlgeschlagen (Zeile $LINENO) – Details: $LOG_FILE"; exit 1' ERR

[[ $EUID -eq 0 ]] || { msg_err "Bitte als root ausführen"; exit 1; }
[[ -f "$MG_HOME/pyproject.toml" ]] || { msg_err "$MG_HOME ist kein mailguard-Checkout"; exit 1; }
: >"$LOG_FILE"

echo "${BD}mailguard-ai – Installation in $MG_HOME${CL}"

msg_info "Systempakete installieren"
export DEBIAN_FRONTEND=noninteractive
run apt-get update
run apt-get install -y --no-install-recommends python3 python3-venv python3-pip git ca-certificates sqlite3 whiptail
PYV=$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' \
  || { msg_err "Python $PYV ist zu alt (mindestens 3.11 nötig)"; exit 1; }
msg_ok "Systempakete installiert (Python $PYV)"

msg_info "Service-User und Verzeichnisse anlegen"
if ! id "$MG_USER" >/dev/null 2>&1; then
  run useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$MG_USER"
fi
install -d -m 750 -o root -g "$MG_USER" "$CONF_DIR"
install -d -m 750 -o "$MG_USER" -g "$MG_USER" "$DATA_DIR" "$DATA_DIR/backups" "$LOG_DIR"
msg_ok "Service-User '$MG_USER' und Verzeichnisse bereit"

msg_info "Python-Umgebung einrichten"
[[ -x "$MG_HOME/venv/bin/python" ]] || run python3 -m venv "$MG_HOME/venv"
run "$MG_HOME/venv/bin/pip" install --upgrade pip
rm -rf "$MG_HOME/build" "$MG_HOME"/app/*.egg-info   # leftovers would end up in the package
run "$MG_HOME/venv/bin/pip" install --upgrade "$MG_HOME"
run "$MG_HOME/venv/bin/pip" install --force-reinstall --no-deps "$MG_HOME"
git -C "$MG_HOME" rev-parse HEAD >"$MG_HOME/venv/.mailguard-commit" 2>/dev/null || true
ln -sf "$MG_HOME/venv/bin/mailguard" /usr/local/bin/mailguard
ln -sf "$MG_HOME/venv/bin/mailguard-config" /usr/local/bin/mailguard-config
VERSION=$("$MG_HOME/venv/bin/mailguard" version | awk '{print $2}')
msg_ok "mailguard-ai $VERSION installiert"

FRESH_CONFIG=0
if [[ ! -f "$CONF_DIR/config.ini" ]]; then
  install -m 600 -o "$MG_USER" -g "$MG_USER" "$MG_HOME/config/config.example.ini" "$CONF_DIR/config.ini"
  FRESH_CONFIG=1
  msg_ok "Beispielkonfiguration nach $CONF_DIR/config.ini kopiert"
else
  chown "$MG_USER:$MG_USER" "$CONF_DIR/config.ini"; chmod 600 "$CONF_DIR/config.ini"
  msg_ok "Vorhandene Konfiguration beibehalten"
fi
if [[ ! -f "$CONF_DIR/mailguard.env" ]]; then
  cat >"$CONF_DIR/mailguard.env" <<'EOF'
# Secrets für mailguard-ai (Format NAME=wert, ohne Leerzeichen um das =).
# Werden in config.ini über ${NAME} referenziert.
#MAILGUARD_LLM_KEY=
#MAILGUARD_PW_PRIVAT=
#MAILGUARD_SMTP_PW=
EOF
  chown "$MG_USER:$MG_USER" "$CONF_DIR/mailguard.env"; chmod 600 "$CONF_DIR/mailguard.env"
fi

msg_info "Datenbank initialisieren"
run runuser -u "$MG_USER" -- "$MG_HOME/venv/bin/mailguard" migrate
msg_ok "Datenbank bereit"

if [[ "${MG_LOCAL_LLM:-0}" == "1" ]]; then
  MG_OLLAMA_LOG="$LOG_FILE" bash "$MG_HOME/scripts/install-ollama.sh" "${MG_LLM_MODEL:-qwen3.5:4b}"
fi

msg_info "systemd-Dienst einrichten"
install -m 644 "$MG_HOME/systemd/mailguard.service" /etc/systemd/system/mailguard.service
run systemctl daemon-reload
run systemctl enable mailguard
msg_ok "Dienst 'mailguard' aktiviert"

msg_info "Web-Dashboard einrichten"
run "$MG_HOME/venv/bin/mailguard" web-setup --no-password
msg_ok "Web-Dashboard läuft auf Port 8080 (Passwort setzen: mailguard web-password)"

if [[ "${MG_RELAY:-0}" == "1" ]] || [[ -f /etc/systemd/system/mailguard-relay.service ]]; then
  msg_info "Relay-Modus (Postfix) einrichten"
  if "$MG_HOME/venv/bin/mailguard" relay setup >>"$LOG_FILE" 2>&1; then
    msg_ok "Relay-Modus eingerichtet (aktivieren im Dashboard unter Relay)"
  else
    msg_warn "Relay-Modus konnte nicht eingerichtet werden – Details: $LOG_FILE"
  fi
fi

if [[ $FRESH_CONFIG -eq 1 ]]; then
  msg_warn "Dienst noch nicht gestartet – zuerst die Konfiguration anpassen"
else
  if runuser -u "$MG_USER" -- "$MG_HOME/venv/bin/mailguard" check-config --no-connect >>"$LOG_FILE" 2>&1; then
    run systemctl restart mailguard
    msg_ok "Dienst neu gestartet"
  else
    msg_warn "Konfiguration unvollständig – Dienst nicht gestartet (mailguard check-config)"
  fi
fi

trap - ERR
if [[ -z "${MG_FROM_CREATE:-}" ]]; then
  cat <<EOF

${BD}Nächste Schritte:${CL}
  0. Dashboard-Passwort:       mailguard web-password   (danach http://<ip>:8080)
  1. Einrichten (Menü):        mailguard-config
     oder von Hand:            nano $CONF_DIR/config.ini  (Secrets: $CONF_DIR/mailguard.env)
  2. Prüfen:                   mailguard check-config
  3. Log ansehen:              journalctl -u mailguard -f
EOF
fi
