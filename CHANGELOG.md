# Changelog

## Unveröffentlicht

- Branch `local-llm` (Prototyp): lokales KI-Modell über Ollama (Standard: Qwen3.5 4B, CPU-only). Neuer Provider `ollama` (native API, Denkphase abgeschaltet, JSON-Schema), `scripts/install-ollama.sh`, Option im Installer mit angepassten Container-Ressourcen, Befehle `mailguard test-llm` und `mailguard local-llm`, Ollama im Konfigurationsmenü
- Fix: Zielordner (Spam, Phishing, Verdacht, Lernordner) werden jetzt direkt beim Verbinden angelegt – auch im Dry-Run. Vorher entstanden sie erst bei der ersten verschobenen Mail, im Dry-Run nie.
- IMAP-Server mit Namespace-Präfix (z. B. `INBOX.Spam`) werden automatisch erkannt

## v0.1.0 – erste Testversion

- IMAP-Collector für beliebig viele Postfächer (IDLE mit Polling-Fallback, UIDVALIDITY/UID-Tracking, Reconnect)
- Stufe 1: Authentication-Results, SPF, DKIM, DMARC, ARC, Header-Anomalien, Lookalike-Domains, DNSBL/URIBL, URLs, Anhänge, Allow-/Blocklisten
- Stufe 2: KI-Analyse nur in der Grauzone – IONOS, OpenAI, Anthropic, OpenAI-kompatibel (Ollama u. a.), mit Tageslimits, Pseudonymisierung und Prompt-Injection-Schutz
- Aktionen: verschieben, IMAP-Keywords, optional Betreff-Präfix, Dry-Run als Default
- Lernen aus Korrekturen (zurückverschobene Mails, Lernordner)
- Benachrichtigungen per Webhook/Home Assistant, ntfy, Gotify, E-Mail
- Konfigurationsmenü `mailguard-config` (whiptail): Postfächer mit Verbindungstest und Ordnerauswahl, KI mit Testanfrage, Prüfungen, Scoring, Benachrichtigungen; Secrets automatisch in mailguard.env, Kommentare der config.ini bleiben erhalten
- CLI: check-config, test, recent, stats, list/allow/block, rescan, update, backup
- Deployment: create-lxc.sh (Einzeiler auf dem Proxmox-Host), install.sh, update.sh mit Datenbank-Backup und Rollback
