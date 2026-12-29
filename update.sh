#!/usr/bin/env bash
# mailguard-ai – update inside the container.
#   mailguard update            latest state of the current branch
#   mailguard update v0.2.0     switch to a tag (or branch)
# Config (/etc/mailguard) and database are never overwritten. The database is
# backed up before every update. Private repos: export GITHUB_TOKEN=... first.
set -Eeuo pipefail

# MG_HOME is passed on when re-running from the private copy (see below)
MG_HOME="${MG_HOME_COPY:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
MG_USER=mailguard
DATA_DIR=/var/lib/mailguard
LOG_FILE=/var/log/mailguard-update.log
TARGET="${1:-}"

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

[[ $EUID -eq 0 ]] || { msg_err "Bitte als root ausführen"; exit 1; }

# git replaces this very file during the update - run from a private copy
if [[ -z "${MG_UPDATE_COPY:-}" ]]; then
  COPY=$(mktemp /tmp/mailguard-update.XXXXXX.sh)
  cp "${BASH_SOURCE[0]}" "$COPY"
  MG_UPDATE_COPY="$COPY" MG_HOME_COPY="$MG_HOME" exec bash "$COPY" "$@"
fi
trap 'rm -f "$MG_UPDATE_COPY"' EXIT
cd "$MG_HOME"
: >"$LOG_FILE"

git_cmd() {
  if [[ -n "${GITHUB_TOKEN:-}" ]]; then
    local auth
    auth=$(printf 'x-access-token:%s' "$GITHUB_TOKEN" | base64 -w0)
    git -c http.extraHeader="Authorization: Basic $auth" "$@"
  else
    git "$@"
  fi
}

# Which commit the installed Python package was built from. HEAD alone says nothing about it: after an
# interrupted update the source is new while the venv still runs the old code.
STAMP="$MG_HOME/venv/.mailguard-commit"

install_package() {
  # leftovers of earlier builds would end up in the new package
  rm -rf "$MG_HOME/build" "$MG_HOME"/app/*.egg-info
  "$MG_HOME/venv/bin/pip" install --upgrade "$MG_HOME" \
    && "$MG_HOME/venv/bin/pip" install --force-reinstall --no-deps "$MG_HOME" \
    && git -C "$MG_HOME" rev-parse HEAD >"$STAMP"
}

heal_pause()  { systemctl stop mailguard-heal.timer mailguard-heal.path >>"$LOG_FILE" 2>&1 || true; }
heal_resume() {
  if [[ -f "$MG_HOME/systemd/mailguard-heal.timer" ]]; then
    systemctl start mailguard-heal.timer mailguard-heal.path >>"$LOG_FILE" 2>&1 || true
  else  # downgrade to a version without self-healing
    systemctl disable --now mailguard-heal.timer mailguard-heal.path >>"$LOG_FILE" 2>&1 || true
  fi
}

OLD_COMMIT=$(git rev-parse HEAD)
OLD_VERSION=$("$MG_HOME/venv/bin/mailguard" version 2>/dev/null | awk '{print $2}' || echo "?")
WAS_ACTIVE=0
systemctl is-active --quiet mailguard && WAS_ACTIVE=1

rollback() {
  msg_err "Update fehlgeschlagen – Details: $LOG_FILE"
  msg_info "Stelle vorherige Version $OLD_VERSION wieder her"
  git checkout --force --quiet "$OLD_COMMIT" >>"$LOG_FILE" 2>&1 || true
  install_package >>"$LOG_FILE" 2>&1 || true
  [[ $WAS_ACTIVE -eq 1 ]] && systemctl start mailguard >>"$LOG_FILE" 2>&1 || true
  systemctl try-restart mailguard-relay mailguard-web >>"$LOG_FILE" 2>&1 || true
  heal_resume
  msg_warn "Vorherige Version wiederhergestellt (Datenbank-Backup unter $DATA_DIR/backups)"
  exit 1
}
trap rollback ERR

echo "${BD}mailguard-ai – Update (aktuell: $OLD_VERSION)${CL}"

msg_info "Neue Version von GitHub holen"
run git_cmd fetch --tags --prune --force origin
if [[ -n "$TARGET" ]]; then
  if git show-ref --verify --quiet "refs/remotes/origin/$TARGET"; then
    run git checkout --force -B "$TARGET" "origin/$TARGET"
  elif git rev-parse --quiet --verify "refs/tags/$TARGET" >/dev/null; then
    run git checkout --force --detach "refs/tags/$TARGET"
  else
    trap - ERR
    msg_err "'$TARGET' ist weder Branch noch Tag im Repository"
    exit 1
  fi
else
  BRANCH=$(git symbolic-ref --quiet --short HEAD || true)
  if [[ -n "$BRANCH" ]]; then
    run git reset --hard "origin/$BRANCH"
  else
    CURRENT_TAG=$(git describe --tags --exact-match 2>/dev/null || echo "")
    LATEST_TAG=$(git tag --list 'v*' --sort=-v:refname | head -n1)
    msg_ok "Feste Version ${CURRENT_TAG:-$(git rev-parse --short HEAD)} – bleibt unverändert"
    if [[ -n "$LATEST_TAG" && "$LATEST_TAG" != "$CURRENT_TAG" ]]; then
      msg_warn "Neueres Release verfügbar: $LATEST_TAG  →  mailguard update $LATEST_TAG"
    fi
  fi
fi
NEW_COMMIT=$(git rev-parse HEAD)
msg_ok "Quellcode auf Stand $(git describe --tags --always)"

if [[ "$NEW_COMMIT" == "$OLD_COMMIT" ]]; then
  if [[ "$(cat "$STAMP" 2>/dev/null)" == "$NEW_COMMIT" ]]; then
    trap - ERR
    msg_ok "Bereits aktuell"
    msg_info "Dienste prüfen"
    run "$MG_HOME/venv/bin/mailguard" heal || true
    msg_ok "Dienste geprüft – Ergebnis: mailguard heal -v"
    exit 0
  fi
  msg_warn "Quellcode ist aktuell, das installierte Programm aber nicht nachweislich – wird neu installiert"
fi

msg_info "Datenbank sichern"
if [[ -f "$DATA_DIR/mailguard.db" ]]; then
  BACKUP="$DATA_DIR/backups/mailguard-$(date +%Y%m%d-%H%M%S)-$OLD_VERSION.db"
  run runuser -u "$MG_USER" -- "$MG_HOME/venv/bin/mailguard" backup "$BACKUP"
  # keep the last 10 backups
  # shellcheck disable=SC2012  # file names are generated by this script
  ls -1t "$DATA_DIR"/backups/mailguard-*.db 2>/dev/null | tail -n +11 | xargs -r rm -f || true
  msg_ok "Datenbank gesichert: $BACKUP"
else
  msg_ok "Keine Datenbank vorhanden – kein Backup nötig"
fi

msg_info "Dienst stoppen"
heal_pause
run systemctl stop mailguard || true
msg_ok "Dienst gestoppt"

msg_info "Python-Abhängigkeiten aktualisieren"
run "$MG_HOME/venv/bin/pip" install --upgrade pip
run install_package
NEW_VERSION=$("$MG_HOME/venv/bin/mailguard" version | awk '{print $2}')
msg_ok "mailguard-ai $NEW_VERSION installiert"

msg_info "Datenbank-Migrationen"
run runuser -u "$MG_USER" -- "$MG_HOME/venv/bin/mailguard" migrate
msg_ok "Datenbank-Schema aktuell"

if ! cmp -s "$MG_HOME/systemd/mailguard.service" /etc/systemd/system/mailguard.service; then
  install -m 644 "$MG_HOME/systemd/mailguard.service" /etc/systemd/system/mailguard.service
  run systemctl daemon-reload
  msg_ok "systemd-Unit aktualisiert"
fi
if [[ -f /etc/systemd/system/mailguard-relay.service ]]; then
  if ! cmp -s "$MG_HOME/systemd/mailguard-relay.service" /etc/systemd/system/mailguard-relay.service; then
    install -m 644 "$MG_HOME/systemd/mailguard-relay.service" /etc/systemd/system/mailguard-relay.service
    run systemctl daemon-reload
  fi
  run "$MG_HOME/venv/bin/mailguard" relay apply --quiet || msg_warn "Postfix-Konfiguration konnte nicht übernommen werden"
  run "$MG_HOME/venv/bin/mailguard" relay setup-dns || msg_warn "Eigener DNS-Resolver nicht eingerichtet – mailguard relay setup-dns"
  run systemctl restart mailguard-relay || msg_warn "mailguard-relay startet nicht – journalctl -u mailguard-relay"
  msg_ok "Relay-Dienst aktualisiert"
fi
if [[ -f "$MG_HOME/systemd/mailguard-web.service" ]]; then
  run "$MG_HOME/venv/bin/mailguard" web-setup --no-password || msg_warn "Web-Dashboard konnte nicht eingerichtet werden"
fi

trap - ERR
heal_resume
if [[ $WAS_ACTIVE -eq 1 ]]; then
  msg_info "Dienst starten"
  if systemctl start mailguard >>"$LOG_FILE" 2>&1; then
    msg_ok "Dienst läuft"
  else
    msg_err "Dienst startet nicht – journalctl -u mailguard"
  fi
fi

MISSING=$(runuser -u "$MG_USER" -- "$MG_HOME/venv/bin/mailguard" check-config --no-connect 2>&1 \
  | grep -E '^      \[' || true)
if [[ -n "$MISSING" ]]; then
  msg_warn "Neue Optionen in config.example.ini (optional, Defaults greifen):"
  echo "$MISSING"
fi
echo "${GN}Update von $OLD_VERSION auf $NEW_VERSION abgeschlossen.${CL}"
