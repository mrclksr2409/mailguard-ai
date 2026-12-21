# Changelog

## Unveröffentlicht

- **KI für jede Mail:** Neue Option `llm_scope` in `[scoring]` – `grayzone` (wie bisher), `not_spam` (alles, was Stufe 1 nicht schon als Spam aussortiert, also auch Mails, die die technischen Prüfungen bestanden haben) oder `all`. Ersetzt `llm_on_grayzone_only`, die alte Option wird weiter gelesen und beim Speichern im Dashboard/Menü entfernt
- **Keine Mail ohne KI-Urteil:** Neue Option `llm_required`. Kann die KI eine Mail nicht bewerten (Fehler, Zeitüberschreitung, Tageslimit), lehnt der Relay sie vorläufig mit 451 ab (Absender stellt später erneut zu), der Postfach-Modus lässt sie bis zum nächsten Durchlauf liegen. Domains im Dry-Run stellen trotzdem zu; was Stufe 1 schon als Spam einstuft, wird nie zurückgehalten
- **Dashboard neu auf Tabler** (Admin-Template, MIT): Seitenleiste mit neu geordnetem Menü (Mails, Postfächer, Relay, Lernen, Einstellungen, Dienst & Log), Karten und Tabellen im Tabler-Stil, Ergebnis-Balken der letzten 7 Tage, Bestätigungsdialoge beim Löschen, Hell/Dunkel-Umschalter, Handy-Menü. Neue Seiten `/mailboxes`, `/lists`, `/relay/settings`; Einstellungen als Reiter unter `/settings/<abschnitt>`. Tabler liegt im Paket (`app/mailguard/static/tabler`, Aktualisieren mit `scripts/update-tabler.sh`) – kein CDN, funktioniert offline im LAN
- **Relay-Modus (MX):** mailguard nimmt Mails für ganze Domains direkt aus dem Internet an (Postfix auf Port 25, mailguard als Milter) und bewertet sie noch während der SMTP-Sitzung. Zustellung per IMAP direkt ins Postfach (keine SPF/DMARC-Probleme bei externen Anbietern) oder per SMTP an einen Mailserver. Pro Domain einstellbar: markieren, Quarantäne oder schon beim Absender ablehnen; Dry-Run. KI mit Zeitbudget (`smtp_time_budget`), danach entscheidet Stufe 1. Neue Abschnitte `[relay]` und `[domain:<name>]`
- Quarantäne mit Freigabe/Löschen im Dashboard und per CLI (`mailguard quarantine …`), automatische Löschung nach `quarantine_days`; Freigeben lernt den Absender als erwünscht
- Quarantänebericht per E-Mail (`report_schedule`, `report_to`), optional mit Freigabe-Links ins Dashboard
- Dashboard: neue Seiten „Relay“ (Status, Warteschlange, Domains, DNS- und Zustelltest) und „Quarantäne“
- Befehle `mailguard relay setup|apply|cert|status|check-dns|test-delivery|report`; Postfix-Konfiguration wird bei jeder Änderung der config.ini automatisch übernommen (`mailguard-relay-apply.path`)
- Relay: Ändert sich `inet_interfaces`/`inet_protocols`, wird Postfix neu gestartet statt nur neu geladen – vorher lauschte Postfix nach dem Einschalten des Relays weiter nur auf 127.0.0.1
- Relay: Lernen per Weiterleitung an `spam@<hostname>` / `kein-spam@<hostname>` (am besten als Anhang; nur authentifizierte Absender der eigenen Domains bzw. `learn_senders`) und Knöpfe „Spam“/„Kein Spam“ bei Relay-Mails unter *Entscheidungen*. Dafür merkt sich der Relay die Wort-Hashes jeder Mail (nicht nur der Quarantäne)
- Relay: **Einrichtung prüfen** im Dashboard (Relay → Einrichtung prüfen) und `mailguard relay doctor`: geht Grundinstallation, Port 25, A-Record/Reverse-DNS, DNS-Resolver, Spamhaus-Listung der eigenen IP, TLS und je Domain MX, Zustellziel, SPF und DMARC durch und sagt bei jedem Problem, was zu tun ist (mit DNS-Einträgen zum Abschreiben)
- Relay: Der lokale DNS-Resolver bleibt jetzt eingetragen. `mailguard relay setup-dns` hindert dhclient/dhcpcd daran, `/etc/resolv.conf` bei jeder DHCP-Erneuerung mit dem Router zu überschreiben, und richtet den Wächter `mailguard-resolv-guard.path` ein, der die Datei sofort repariert (nur wenn unbound antwortet). Die Einrichtungsprüfung meldet, wenn der Wächter fehlt
- Relay: Eine Lern-Mail darf mehrere Mails als Anhang enthalten – jede wird gelernt (vorher nur die erste)
- Relay: Die Lern-Adressen (`spam@<hostname>` …) stehen jetzt in der Übersicht, auf der Relay-Seite und in `mailguard relay status` – an `spam@<eigene Domain>` lehnt der Mailanbieter die Mail mit „User unknown“ ab
- Relay: eigener DNS-Resolver (unbound) wird bei `mailguard relay setup` und beim Update mit eingerichtet, damit Spamhaus-Abfragen nicht als „öffentlicher Resolver“ verweigert werden; neu: `mailguard relay setup-dns`. resolv.conf wird erst umgestellt, wenn unbound nachweislich funktioniert
- Relay-DNS-Test prüft zusätzlich, ob Postfix im Netz (nicht nur auf 127.0.0.1) lauscht und ob Spamhaus-Abfragen funktionieren
- Relay-Zustelltest erkennt Ablehnungen wegen Blocklisten (Spamhaus & Co.) und nennt die Abhilfen
- Installer: Relay-Modus optional mitinstallieren (`MG_RELAY=1`)
- Vom Relay bewertete Mails tragen einen signierten Header `X-Mailguard-Verdict`; der IMAP-Filter prüft sie nicht doppelt. Gefälschte `X-Mailguard-*`-Header werden bei der Annahme entfernt
- Web-Dashboard auf Port 8080 (Dienst `mailguard-web`, Login mit Passwort): Übersicht, Entscheidungen, Lernstand, Reputation, Allow-/Blocklisten, Postfächer und alle Einstellungen bearbeiten, config.ini-Editor, Log. Befehle `mailguard web-setup` und `mailguard web-password`
- Der Filterdienst lädt geänderte `config.ini`/`mailguard.env` automatisch neu (kein Neustart nötig)
- `update.sh` läuft aus einer Kopie, damit das Ersetzen des Skripts während des Updates nichts stört
- `mailguard detect-authserv`: ermittelt die authserv-id des Providers aus empfangenen Mails und trägt sie ein (auch im Menü); `trusted_authserv_id` akzeptiert mehrere IDs
- `mailguard check-config` bietet an, die veraltete Option `learn_spam_folder` zu entfernen, sobald der Ordner abgearbeitet ist (`--fix` ohne Rückfrage)
- Lernen aus Korrekturen: Zurückholen aus Spam/Phishing/Verdacht (auch in beliebige Ordner), Löschen und eigenes Einsortieren in den Spam-Ordner werden erkannt. Neuer Bayes-Filter (nur gehashte Wörter) und Absender-Reputation als Prüfungen; Allowlist erst nach drei Korrekturen. Befehle `mailguard learn status|bootstrap|reset`, Abschnitt `[learning]`
- Der Lernordner `Spam-Lernen` entfällt: vorhandene Mails werden gelernt, nach Spam verschoben und der leere Ordner gelöscht
- Lokales KI-Modell (Prototyp) über Ollama (Standard: Qwen3.5 4B, CPU-only). Neuer Provider `ollama` (native API, Denkphase abgeschaltet, JSON-Schema), `scripts/install-ollama.sh`, Option im Installer mit angepassten Container-Ressourcen, Befehle `mailguard test-llm` und `mailguard local-llm`, Ollama im Konfigurationsmenü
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
