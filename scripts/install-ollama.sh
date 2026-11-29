#!/usr/bin/env bash
# mailguard-ai – install Ollama plus a local model inside the container and
# switch mailguard's AI stage to it. Called by install.sh when MG_LOCAL_LLM=1,
# can also be run on an existing installation:
#   bash /opt/mailguard/scripts/install-ollama.sh [model]     (default: qwen3.5:4b)
set -Eeuo pipefail

MODEL="${1:-${MG_LLM_MODEL:-qwen3.5:4b}}"
MG_HOME="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG_FILE="${MG_OLLAMA_LOG:-/var/log/mailguard-ollama.log}"
OLLAMA_URL="http://127.0.0.1:11434"

if [[ -t 1 ]]; then
  GN=$'\033[32m'; RD=$'\033[31m'; YW=$'\033[33m'; CL=$'\033[0m'
else
  GN=""; RD=""; YW=""; CL=""
fi
msg_info() { printf "  %s…" "$1"; }
msg_ok()   { printf "\r\033[K  %s✓%s %s\n" "$GN" "$CL" "$1"; }
msg_warn() { printf "  %s!%s %s\n" "$YW" "$CL" "$1"; }
msg_err()  { printf "\r\033[K  %s✗%s %s\n" "$RD" "$CL" "$1" >&2; }
run()      { "$@" >>"$LOG_FILE" 2>&1; }
trap 'msg_err "Installation des lokalen Modells fehlgeschlagen (Zeile $LINENO) – Details: $LOG_FILE"; exit 1' ERR

[[ $EUID -eq 0 ]] || { msg_err "Bitte als root ausführen"; exit 1; }
: >>"$LOG_FILE"

if ! grep -qw -e avx2 -e avx /proc/cpuinfo; then
  msg_warn "CPU ohne AVX erkannt – das Modell läuft dann sehr langsam"
fi
MEM_MB=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)
if (( MEM_MB < 6000 )); then
  msg_warn "Nur ${MEM_MB} MB RAM – für ${MODEL} werden mindestens 6–8 GB empfohlen"
fi

msg_info "Ollama installieren"
if ! command -v ollama >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  run apt-get install -y --no-install-recommends curl ca-certificates zstd
  run curl -fsSL https://ollama.com/install.sh -o /tmp/ollama-install.sh
  # OLLAMA_VERSION pins a release if MG_OLLAMA_VERSION is set
  run env OLLAMA_VERSION="${MG_OLLAMA_VERSION:-}" sh /tmp/ollama-install.sh
  rm -f /tmp/ollama-install.sh
fi
run systemctl enable --now ollama
for _ in $(seq 1 60); do
  curl -fsS "$OLLAMA_URL/api/version" >/dev/null 2>&1 && break
  sleep 1
done
curl -fsS "$OLLAMA_URL/api/version" >/dev/null 2>&1 || { msg_err "Ollama-Dienst antwortet nicht"; exit 1; }
msg_ok "Ollama $(ollama --version 2>/dev/null | awk '{print $NF}') läuft (nur lokal auf 127.0.0.1:11434)"

msg_info "Modell $MODEL herunterladen (einige GB, dauert je nach Leitung ein paar Minuten)"
run ollama pull "$MODEL"
msg_ok "Modell $MODEL bereit"

msg_info "mailguard auf das lokale Modell umstellen"
run "$MG_HOME/venv/bin/mailguard" local-llm --model "$MODEL" --base-url "$OLLAMA_URL"
msg_ok "KI-Stufe nutzt jetzt $MODEL (Ollama)"

msg_info "Testanfrage an das Modell (erster Start lädt das Modell in den RAM)"
if OUT=$("$MG_HOME/venv/bin/mailguard" test-llm 2>&1); then
  msg_ok "Modell antwortet: $(tail -n1 <<<"$OUT")"
else
  echo "$OUT" >>"$LOG_FILE"
  msg_warn "Testanfrage fehlgeschlagen – später mit 'mailguard test-llm' prüfen (Details: $LOG_FILE)"
fi
trap - ERR
