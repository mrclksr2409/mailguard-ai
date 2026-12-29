# mailguard-ai

KI-gestützter Spam- und Phishing-Filter für beliebige IMAP-Postfächer – als LXC-Container auf Proxmox VE.

**Installation** (in der Proxmox-Shell als root):

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/mrclksr2409/mailguard-ai/main/create-lxc.sh)"
```

Eine feste Version installieren (empfohlen, sobald es Releases gibt):

```bash
MG_REF=v0.1.0 bash -c "$(curl -fsSL https://raw.githubusercontent.com/mrclksr2409/mailguard-ai/v0.1.0/create-lxc.sh)"
```

> **Neu: lokales KI-Modell.** Der Installer bietet an, zusätzlich [Ollama](https://ollama.com) und
> das Modell **Qwen3.5 4B** im Container einzurichten. Die KI-Analyse läuft dann komplett lokal auf
> der CPU – ohne Grafikkarte, ohne API-Key, ohne dass Mailinhalte den Container verlassen.
> Details: [Lokales KI-Modell](#lokales-ki-modell).

> **Status: Version 0.1 – frühe Testphase.** Neue Postfächer laufen standardmäßig im **Dry-Run**:
> Es wird nur bewertet und geloggt, nichts verschoben. Erst wenn die Ergebnisse passen,
> `dry_run = false` setzen.

---

## Inhalt

1. [Funktionsweise](#funktionsweise)
2. [Installation](#installation)
3. [Konfiguration](#konfiguration)
4. [Betrieb und CLI](#betrieb-und-cli)
5. [Lernen aus Korrekturen](#lernen-aus-korrekturen)
6. [Relay-Modus (MX)](#relay-modus-mx)
7. [Updates](#updates)
8. [Datenschutz und Sicherheit](#datenschutz-und-sicherheit)
9. [Troubleshooting](#troubleshooting)
10. [Entwicklung](#entwicklung)

---

## Funktionsweise

mailguard arbeitet **nachgelagert**: Mails werden ganz normal von deinem Provider zugestellt.
mailguard überwacht die Postfächer per IMAP (IDLE, Polling als Fallback), bewertet jede neue
Mail und verschiebt Spam und Phishing in eigene Ordner. Dadurch funktioniert es mit jedem
Provider, der IMAP anbietet (IONOS, Microsoft 365 mit IMAP, eigener Mailserver …).

```
IMAP-Postfächer ──► Stufe 1: technische Prüfungen (lokal, ohne KI)
                         │
                 eindeutig?  ── ja ──► Aktion
                         │ nein (Grauzone)
                         ▼
                    Stufe 2: KI-Analyse ──► Entscheidung ──► Aktion
```

**Stufe 1 – technische Prüfungen**

| Prüfung | Was geprüft wird |
|---|---|
| Authentication-Results | Ergebnisse deines Providers (nur vom konfigurierten `trusted_authserv_id`) |
| SPF | eigene Prüfung der ersten externen Absender-IP, falls kein Provider-Ergebnis vorliegt |
| DKIM | Signaturprüfung und Alignment der Signatur-Domain zur `From`-Domain |
| DMARC | Policy der Absender-Domain, Alignment von SPF/DKIM |
| ARC | gleicht DMARC-Fehler bei Weiterleitungen aus (nur bei vertrauenswürdigen Sealern) |
| Header | `Reply-To`/`Return-Path`-Abweichungen, Display-Name-Spoofing, `Message-ID`, `Date` |
| Lookalike | Tippfehler-, Homoglyph- und IDN-Domains, die eigene Domains oder bekannte Marken imitieren |
| DNSBL/URIBL | Absender-IP und Link-Domains gegen Blocklisten (z. B. Spamhaus) |
| URLs | Linktext ≠ Linkziel, URL-Shortener, IP-Adressen als Ziel, optional sehr junge Domains (RDAP) |
| Anhänge | ausführbare Dateien, doppelte Endungen, Makro-Office, HTML-Anhänge, verschlüsselte Archive |
| Listen | Allow-/Blocklist aus Config und gelernten Einträgen |

Jede Prüfung vergibt Punkte (positiv = verdächtig, negativ = vertrauenswürdig).

**Stufe 2 – KI-Analyse**

Welche Mails an die KI gehen, legt `llm_scope` im Abschnitt `[scoring]` fest:

| `llm_scope` | KI bewertet |
|---|---|
| `grayzone` (Default) | nur die **Grauzone** (Default: Score 3 bis 8). Eindeutige Fälle (z. B. DMARC-Fail bei `p=reject`, mehrere DNSBL-Treffer) werden ohne API-Aufruf entschieden – das spart Kosten und reduziert, welche Inhalte das Haus verlassen |
| `not_spam` | jede Mail, die Stufe 1 nicht schon als Spam aussortiert – also auch alle Mails, die die technischen Prüfungen bestanden haben |
| `all` | alle Mails, auch eindeutiger Spam |

Allow- und Blocklist entscheiden immer ohne KI.

Unterstützte Anbieter: **IONOS AI Model Hub**, **OpenAI**, **Anthropic (Claude)** und alles mit
OpenAI-kompatibler API (**Ollama**, vLLM, LM Studio). Fällt die KI aus oder ist das Tageslimit
erreicht, entscheidet allein Stufe 1 – keine Mail bleibt hängen.

Soll **keine Mail ohne KI-Urteil** durchkommen, setze `llm_required = true`. Kann die KI eine Mail
dann nicht bewerten (Fehler, Zeitüberschreitung, Tageslimit), wird sie nicht nach Stufe 1
zugestellt, sondern später erneut geprüft: Der Relay lehnt sie vorläufig mit `451` ab (der
Absender stellt automatisch erneut zu), der Postfach-Modus lässt sie bis zum nächsten Durchlauf
unbearbeitet im Posteingang. Domains im Dry-Run stellen trotzdem zu. Was Stufe 1 schon als Spam
einstuft, wird nie zurückgehalten. Wichtig: `daily_request_limit` so hoch setzen, dass es für alle
Mails eines Tages reicht – sonst stockt die Annahme, bis der Tag vorbei ist.

**Entscheidung**

| Score | Ergebnis | Standard-Aktion |
|---|---|---|
| `< 3` | Ham | bleibt im Posteingang |
| `3 – 8` | Verdacht | Ordner `Verdacht` |
| `≥ 8` | Spam | Ordner `Spam` |
| KI sagt „Phishing“ mit hoher Confidence, oder Spam mit Phishing-Merkmalen | Phishing | Ordner `Phishing` |

Zusätzlich werden IMAP-Keywords gesetzt (`$MailguardSpam`, `$MailguardScore_9` …). Jede
Entscheidung wird mit allen Begründungen in der Datenbank und im Log festgehalten.

---

## Installation

### Voraussetzungen

- Proxmox VE 8 oder neuer
- Internetzugang für den Container (IMAPS 993, DNS, HTTPS zur KI-API)
- Eingehende Ports sind **nicht** nötig – außer für den optionalen [Relay-Modus](#relay-modus-mx) (Port 25)

### Mit dem Einzeiler

Der Befehl oben startet ein Menü:

- **Standard-Installation** – empfohlene Einstellungen, nur Root-Passwort/SSH-Key werden abgefragt
- **Erweiterte Installation** – CT-ID, Hostname, Storage, Disk, RAM, Cores, Netzwerk, VLAN, DNS einzeln
- **Abbrechen**

Das Skript lädt bei Bedarf das aktuelle Debian-Template (13, sonst 12), legt einen
**unprivilegierten** Container mit `nesting=1` und Autostart an, klont das Repository nach
`/opt/mailguard` und führt `install.sh` aus. Die ausführliche Ausgabe landet in
`/tmp/mailguard-install-<ctid>.log` auf dem Host. Schlägt ein Schritt fehl, fragt das Skript,
ob der halbfertige Container wieder entfernt werden soll.

Standardwerte: Hostname `mailguard`, 8 GB Disk, 1024 MB RAM, 512 MB Swap, 2 Cores,
Bridge `vmbr0`, DHCP.

### Automatisiert (ohne Rückfragen)

```bash
MG_NONINTERACTIVE=1 MG_CTID=150 MG_IP=192.168.1.50/24 MG_GW=192.168.1.1 MG_DNS="192.168.1.1" \
MG_SSH_KEY=/root/.ssh/id_ed25519.pub \
bash -c "$(curl -fsSL https://raw.githubusercontent.com/mrclksr2409/mailguard-ai/main/create-lxc.sh)"
```

| Variable | Bedeutung | Default |
|---|---|---|
| `MG_REF` | Branch oder Tag | `main` |
| `MG_REPO` | Repository-URL (für Forks) | dieses Repo |
| `MG_CTID` | Container-ID | nächste freie |
| `MG_HOSTNAME` | Hostname | `mailguard` |
| `MG_STORAGE` / `MG_TEMPLATE_STORAGE` | Storage für Rootfs / Templates | `local-lvm` / `local` |
| `MG_DISK` / `MG_RAM` / `MG_SWAP` / `MG_CORES` | Ressourcen (GB / MB / MB / Anzahl) | `8` / `1024` / `512` / `2` |
| `MG_BRIDGE` / `MG_IP` / `MG_GW` / `MG_VLAN` | Netzwerk (`MG_IP=dhcp` oder CIDR) | `vmbr0` / `dhcp` |
| `MG_DNS` | DNS-Server (Leerzeichen-getrennt) | wie Host |
| `MG_PASSWORD` / `MG_SSH_KEY` | Root-Passwort / SSH-Key (Inhalt oder Pfad) | – |
| `MG_TEMPLATE` | festes Template, z. B. `debian-12-standard_12.7-1_amd64.tar.zst` | automatisch |
| `MG_CLEANUP_ON_FAIL=1` | halbfertigen Container bei Fehler entfernen | behalten |

### Privates Repository

Mit einem Fine-grained Token (nur Lesezugriff auf dieses Repo):

```bash
export GITHUB_TOKEN=github_pat_xxx
bash -c "$(curl -fsSL -H "Authorization: Bearer $GITHUB_TOKEN" https://raw.githubusercontent.com/mrclksr2409/mailguard-ai/main/create-lxc.sh)"
```

Der Token wird nur für den Abruf und das Klonen genutzt und **nicht** im Container gespeichert.

### Manuelle Installation / Neuinstallation

In einem bestehenden Debian-12/13-System oder Container:

```bash
apt install -y git
git clone https://github.com/mrclksr2409/mailguard-ai /opt/mailguard
bash /opt/mailguard/install.sh
```

`install.sh` legt den Service-User `mailguard`, das virtualenv `/opt/mailguard/venv`, die
systemd-Unit und den Befehl `mailguard` an. Vorhandene Konfiguration und Datenbank bleiben erhalten.

---

## Lokales KI-Modell

Statt eines Cloud-Anbieters kann mailguard ein kleines Sprachmodell lokal über
[Ollama](https://ollama.com) nutzen. Eine Grafikkarte ist nicht nötig: Die KI bewertet standardmäßig nur
Mails in der Grauzone, da darf eine Antwort auch 20–60 Sekunden dauern. Mit `llm_scope = not_spam`
geht fast jede Mail an die KI – dann auf die Rechenzeit pro Mail achten.

**Bei der Installation mit dem Einzeiler:** Das Menü fragt, ob das lokale Modell
mitinstalliert werden soll (Standard: ja). Dann werden die Container-Ressourcen automatisch
erhöht und Ollama samt Modell eingerichtet.

| | mit lokalem Modell | ohne |
|---|---|---|
| RAM | 8192 MB | 1024 MB |
| Cores | 4 | 2 |
| Disk | 20 GB | 8 GB |

Ohne Rückfragen: `MG_NONINTERACTIVE=1`, anderes Modell mit `MG_LLM_MODEL=gemma4:e4b`, ohne lokales
Modell mit `MG_LOCAL_LLM=0`.

**Nachträglich in einem bestehenden Container** (vorher `mailguard update`):

```bash
bash /opt/mailguard/scripts/install-ollama.sh            # Standard: qwen3.5:4b
bash /opt/mailguard/scripts/install-ollama.sh phi4-mini  # anderes Modell
```

Das Skript installiert Ollama (lauscht nur auf `127.0.0.1`, also nicht im Netz erreichbar), lädt
das Modell (ca. 3–4 GB), stellt die KI-Stufe in der `config.ini` um und schickt eine Testanfrage.

**Testen und messen:**

```bash
mailguard test-llm                       # Beispiel-Phishing bewerten, Dauer anzeigen
mailguard test meine-mail.eml --force-llm
```

**Was für lokale Modelle eingestellt wird** (`mailguard local-llm`):

| Option | Wert | Grund |
|---|---|---|
| `provider` | `ollama` | native Ollama-API, damit die Denkphase abschaltbar ist |
| `think` | `false` | die Denkphase würde auf der CPU Minuten dauern |
| `timeout_seconds` | `300` | der erste Aufruf lädt das Modell erst in den RAM |
| `max_body_chars` | `2000` | kürzerer Text = deutlich schnellere Antwort |
| `context_length` | `4096` | reicht für Prompt und gekürzte Mail, spart RAM |
| `llm_weight` | `4` | kleine Modelle irren öfter – ihr Urteil zählt etwas weniger |
| `phishing_confidence` | `0.9` | Phishing-Ordner nur bei sehr sicherem Urteil |

Ein anderes Ollama-Modell lässt sich jederzeit in `mailguard-config` unter **KI-Anbieter** wählen;
das Menü zeigt die installierten Modelle an. Weitere Modelle: `ollama pull <name>`.

> **Prototyp:** Qualität und Geschwindigkeit hängen stark von CPU und Modell ab. Bitte zunächst im
> Dry-Run beobachten (`mailguard recent -v`), wie gut die Einschätzungen bei deinen Mails passen.

---

## Konfiguration

### Per Menü (empfohlen)

Im Container (`pct enter <ctid>`):

```bash
mailguard-config
```

Ein Menü im Stil der Installation führt durch alle Einstellungen:

- **Postfächer** anlegen, bearbeiten und löschen. Beim Anlegen wird der Login getestet, und die
  zu überwachenden Ordner sowie die Zielordner (Spam, Phishing, Verdacht) können direkt aus der
  Ordnerliste des Servers gewählt werden.
- **KI-Anbieter** wählen, Modell, Base-URL und API-Key eintragen und mit einer Testanfrage prüfen
- **Prüfungen** an-/abschalten, eigene Domains und Namen, authserv-id, Blocklisten
- **Schwellenwerte**, **Benachrichtigungen** (mit Testnachricht) und **Allgemeines**

Beim Speichern wird die Konfiguration geprüft; anschließend bietet das Menü an, den Dienst neu zu
starten. Passwörter, API-Keys und Tokens landen automatisch in `/etc/mailguard/mailguard.env`, in
der `config.ini` steht nur der Verweis `${NAME}`. Kommentare und eigene Formatierungen in der
`config.ini` bleiben erhalten – Menü und Handbearbeitung lassen sich beliebig mischen.

### Von Hand

```bash
nano /etc/mailguard/config.ini       # Postfächer, KI-Provider, Prüfungen
nano /etc/mailguard/mailguard.env    # Passwörter und API-Keys
mailguard check-config               # prüft Config, IMAP-Login, DNS und KI
systemctl restart mailguard
```

Alle Optionen sind in [`config/config.example.ini`](config/config.example.ini) kommentiert.
Jedes Postfach ist ein eigener Abschnitt `[mailbox:<name>]`; davon kann es beliebig viele geben.

### Secrets

Passwörter und API-Keys gehören in `/etc/mailguard/mailguard.env` (Rechte `600`) und werden in der
`config.ini` mit `${NAME}` referenziert:

```ini
# /etc/mailguard/mailguard.env
MAILGUARD_PW_PRIVAT=mein-imap-passwort
MAILGUARD_LLM_KEY=sk-...
```

```ini
# /etc/mailguard/config.ini
[mailbox:privat]
password = ${MAILGUARD_PW_PRIVAT}
```

### Minimalbeispiel

```ini
[general]
dry_run = true

[llm]
provider = ionos
model = <Modellname aus dem IONOS AI Model Hub>
base_url = <OpenAI-kompatible Base-URL laut IONOS-Doku>
api_key = ${MAILGUARD_LLM_KEY}

[checks]
trusted_authserv_id = <erstes Wort deines Authentication-Results-Headers>
protected_domains = meine-domain.de
protected_names = Max Mustermann

[mailbox:privat]
host = imap.ionos.de
username = ich@meine-domain.de
password = ${MAILGUARD_PW_PRIVAT}
watch_folders = INBOX
dry_run = true
```

### KI-Anbieter

| `provider` | `model` | `base_url` | `api_key` |
|---|---|---|---|
| `ionos` | Modellname laut IONOS AI Model Hub | OpenAI-kompatible URL laut IONOS-Doku | IONOS-Token |
| `openai` | z. B. `gpt-4o-mini` | leer | OpenAI-Key |
| `anthropic` | z. B. `claude-opus-5-5` oder ein günstigeres Claude-Modell | leer | Anthropic-Key |
| `ollama` | z. B. `qwen3.5:4b` | leer (= `http://127.0.0.1:11434`) | – |
| `openai_compatible` | Modellname des Endpunkts | z. B. `http://192.168.1.20:8000/v1` (vLLM, LM Studio) | meist leer |
| `none` | – | – | – (nur Stufe 1, Grauzone = Verdacht) |

Die KI muss ein JSON-Objekt nach festem Schema zurückgeben; Antworten, die nicht passen, werden
verworfen (dann gilt nur Stufe 1). Tages- und Token-Limits: `daily_request_limit`, `daily_token_limit`.

### `trusted_authserv_id` herausfinden

Am einfachsten automatisch – mailguard liest die Header der letzten Mails jedes Postfachs und
schlägt den Wert vor (auch in `mailguard-config` unter **Prüfungen → authserv-id**):

```bash
mailguard detect-authserv
```

Liegen Postfächer bei verschiedenen Providern, werden mehrere IDs kommagetrennt eingetragen.
Von Hand: Öffne den Quelltext einer empfangenen Mail und suche den obersten Header
`Authentication-Results:`. Das erste Wort danach (vor dem Semikolon) ist die authserv-id,
z. B. `Authentication-Results: mx.example.net; spf=pass …` → `mx.example.net`.
Ohne diesen Wert prüft mailguard SPF/DKIM selbst.

### Scoring anpassen

```ini
[scoring]
ham_below = 3
spam_from = 8
llm_weight = 6
phishing_confidence = 0.8

[weights]
dnsbl = 1.5     ; DNSBL-Treffer stärker gewichten
headers = 0.5
```

---

## Web-Dashboard

Im Browser unter `http://<container-ip>:8080`. Die Oberfläche nutzt das Admin-Template
[Tabler](https://tabler.io) (MIT); CSS, JavaScript und Icons liegen im Paket, das Dashboard braucht
also kein Internet. Hell/Dunkel lässt sich unten im Menü umschalten. Das Menü:

- **Übersicht:** Status von Filterdienst, KI, Quarantäne und Lernstand, alle Postfächer und
  Relay-Domains mit den Ergebnissen der letzten 7 Tage, die letzten Entscheidungen
- **Mails → Entscheidungen:** filterbar nach Postfach, Ergebnis, Absender/Betreff – Begründung per
  Klick auf den Betreff; bei Relay-Mails Knöpfe „Spam“/„Kein Spam“
- **Mails → Quarantäne:** zurückgehaltene Relay-Mails freigeben oder löschen (Zähler im Menü)
- **Postfächer (IMAP):** anlegen, bearbeiten, entfernen, Verbindung testen
- **Relay (MX):** *Status & Domains* (Postfix, Warteschlange, Domains), *Relay-Einstellungen*,
  *Einrichtung prüfen*
- **Lernen:** *Lernstand & Reputation* (Bayes-Stand, Absender-Reputation, Zurücksetzen) und
  *Allow- & Blocklist*
- **Einstellungen:** je Abschnitt ein Reiter (Allgemein, Schwellenwerte, KI-Anbieter inkl.
  „KI testen“, Prüfungen, Lernen, Benachrichtigungen) und *config.ini (Experte)* zum direkten Bearbeiten
- **Dienst & Log:** Status der Dienste und die letzten Log-Zeilen

Jede Änderung wird vor dem Speichern geprüft. Der Filterdienst übernimmt Änderungen an
`config.ini` und `mailguard.env` automatisch nach wenigen Sekunden – ein Neustart ist nicht nötig
(das gilt auch für Änderungen von Hand). Passwörter und API-Keys werden nie angezeigt, nur neu gesetzt.

Einrichten bzw. Passwort setzen (im Container):

```bash
mailguard web-setup       # Dienst mailguard-web einrichten (fragt nach dem Passwort)
mailguard web-password    # Passwort ändern
```

> Das Dashboard spricht unverschlüsseltes HTTP und ist für das lokale Netz gedacht. Nicht ins
> Internet freigeben. Abschalten: `[web] enabled = false` oder `systemctl disable --now mailguard-web`.

---

## Betrieb und CLI

```bash
systemctl status mailguard
journalctl -u mailguard -f            # Live-Log mit jeder Entscheidung
```

| Befehl | Zweck |
|---|---|
| `mailguard-config` | Konfigurationsmenü (auch: `mailguard config`) |
| `mailguard web-setup` / `web-password` | Web-Dashboard einrichten / Passwort setzen |
| `mailguard check-config` | Config prüfen, IMAP-Login, DNS und KI-Verbindung testen (`--notify`: Testbenachrichtigung, `--fix`: veraltete Optionen entfernen) |
| `mailguard detect-authserv [postfach]` | authserv-id des Providers aus empfangenen Mails ermitteln und eintragen |
| `mailguard test <datei.eml>` | eine Mail offline bewerten und Begründung ausgeben (`--no-llm`, `--force-llm`, `--json`) |
| `mailguard recent [-v]` | zuletzt bewertete Mails (mit `-v` inkl. Begründungen) |
| `mailguard stats [--days 7]` | Anzahl Ham/Verdacht/Spam/Phishing, KI-Aufrufe, Tokens, Kostenschätzung |
| `mailguard learn status\|bootstrap\|reset` | Lernfunktion (siehe [Lernen aus Korrekturen](#lernen-aus-korrekturen)) |
| `mailguard list allow\|block` | Allow-/Blocklist anzeigen |
| `mailguard allow add\|remove <adresse\|domain>` | Allowlist pflegen |
| `mailguard block add\|remove <adresse\|domain>` | Blocklist pflegen |
| `mailguard rescan <postfach> --days N` | Mails der letzten N Tage erneut bewerten (`--force`, `--dry-run`) |
| `mailguard test-llm [datei.eml]` | Testanfrage an die KI, misst die Dauer |
| `mailguard local-llm --model <name>` | KI-Stufe auf ein lokales Ollama-Modell umstellen |
| `mailguard heal [-v]` | Dienste, Postfix und DNS prüfen und reparieren (läuft automatisch, siehe [Selbstheilung](#selbstheilung)) |
| `mailguard update [tag]` | Update (siehe unten) |
| `mailguard backup <datei>` | Datenbank sichern |

Eine Mail als `.eml` erhältst du in den meisten Mailprogrammen über „Speichern unter“ oder
„Quelltext anzeigen“.

### Benachrichtigungen

Bei Phishing (oder auch Spam/Verdacht) kann mailguard benachrichtigen: Webhook (auch
Home Assistant), ntfy, Gotify oder E-Mail – siehe Abschnitt `[notify]` der Beispielkonfiguration.
Außerdem meldet es Störungen von mailguard selbst (siehe [Selbstheilung](#selbstheilung)).
Benachrichtigungen enthalten nur Absender, Betreff, Score und die KI-Begründung, nie den Mailtext.

---

## Lernen aus Korrekturen

mailguard lernt aus dem, was du ohnehin im Postfach tust – ein eigener Lernordner ist nicht nötig:

| Du … | mailguard lernt |
|---|---|
| holst eine Mail aus `Spam`, `Phishing` oder `Verdacht` zurück – in den Posteingang **oder einen beliebigen anderen Ordner** | **erwünscht**: Bayes-Filter lernt „Ham“, Absender-Reputation steigt |
| löschst eine Mail im Spam-Ordner oder schiebst sie in den Papierkorb | **Spam bestätigt** |
| ziehst eine Mail selbst in den Spam- oder Phishing-Ordner | **Spam** |
| lässt Spam einfach im Spam-Ordner liegen (Default 14 Tage) | Spam bestätigt (gilt nicht für `Verdacht`) |

Gelernt wird auf drei Arten:

- **Bayes-Filter** – das bewährte Prinzip von SpamAssassin/rspamd: Er lernt, welche Wörter bei dir
  typisch für Spam bzw. erwünschte Mails sind, und vergibt dafür Punkte. Gespeichert werden nur
  gesalzene Hash-Werte von Wörtern, **keine lesbaren Mailinhalte**. Er wird aktiv, sobald er je
  20 Spam- und Ham-Mails kennt (`bayes_min_messages`). Eindeutige Fälle lernt er automatisch mit
  (`autolearn`).
- **Absender-Reputation** – statt einer sofortigen Allowlist: Jede Korrektur verbessert bzw.
  verschlechtert die Bewertung eines Absenders schrittweise (±2 Punkte, höchstens ±6). Unbekannte
  Absender derselben Domain profitieren zur Hälfte (nicht bei Freemail-Domains).
- **Allowlist** – erst nach drei zurückgeholten Mails desselben Absenders
  (`allow_after_corrections`).

Gute Reputation und Allowlist greifen nur, wenn die Absender-Authentifizierung (SPF/DKIM/DMARC)
nicht fehlschlägt – eine gefälschte Mail mit vertrauenswürdiger Adresse kommt also nicht durch.
Gelernt wird ausschließlich aus deinen Handlungen, nie aus Text in den Mails.

```bash
mailguard learn status                    # Lernstand und Absender-Reputation
mailguard learn bootstrap privat          # einmalig aus Spam-Ordner und Posteingang vortrainieren
mailguard learn bootstrap privat --ham-folder Archiv --limit 500
mailguard learn reset bayes               # Gelerntes verwerfen (bayes | reputation | all)
```

`bootstrap` lohnt sich direkt nach der Einrichtung: Dann ist der Bayes-Filter sofort aktiv,
statt erst nach einigen Wochen. Als Ham-Quelle möglichst einen Ordner wählen, in dem kein Spam liegt.

**Umstieg von früheren Versionen:** Der Ordner `Spam-Lernen` (`learn_spam_folder`) wird nicht mehr
gebraucht. mailguard lernt die Mails darin noch als Spam, verschiebt sie nach `Spam` und löscht den
dann leeren Ordner (im Dry-Run wird nur gelernt). Ist der Ordner weg, bietet `mailguard check-config`
an, die veraltete Option aus der Config zu entfernen (ohne Rückfrage: `--fix`).

---

## Relay-Modus (MX)

Zusätzlich zum IMAP-Modus kann mailguard als **eingehender Mailserver (MX)** für ganze Domains
arbeiten. Die Mails werden dann bewertet, **bevor** sie zugestellt werden – eindeutiger Spam
erreicht das Postfach gar nicht erst, sondern landet in der Quarantäne. Beide Modi lassen sich
beliebig kombinieren: Domain A per Relay, Postfach B per IMAP.

```
Internet ──25──► Postfix (postscreen, TLS, nur eigene Domains, Empfängerprüfung)
                    │  Milter: Bewertung noch während der SMTP-Sitzung
                    ▼
                 mailguard ──► zustellen / Quarantäne / ablehnen (550)
                    │
                    ├─ delivery = imap ─► direkt per IMAP ins Postfach (z. B. bei IONOS)
                    └─ delivery = smtp ─► an einen Mailserver (Exchange, Mailcow, eigener Server …)
```

### Einrichten

1. Im Dashboard unter **Relay**: öffentlichen Namen (`hostname`, z. B. `mx.meine-domain.de`)
   eintragen, **Domain hinzufügen**, zuerst mit **Dry-Run**, dann **Relay aktiv** setzen.
   Den Rest erledigt mailguard selbst: Postfix, den Dienst `mailguard-relay` und einen eigenen
   DNS-Resolver (unbound, für Spamhaus-Abfragen) installieren, starten und bei jeder Änderung
   anpassen. Beim ersten Mal dauert das ein paar Minuten, das Ergebnis steht auf der Seite **Relay**
   (von Hand: `mailguard relay setup`).
2. Im Router **Port 25** (TCP) auf den Container weiterleiten.
3. Beim DNS-Anbieter: `A`-Record für `mx.meine-domain.de` auf die öffentliche IP und den
   **MX-Record** der Domain auf `mx.meine-domain.de` setzen. Alte MX-Einträge entfernen (oder mit
   niedrigerer Priorität als Backup behalten – Mails über sie umgehen den Filter).
4. Prüfen: **Einrichtung prüfen** auf der Seite Relay (mailguard prüft DNS, Blocklisten und Zustellung
   auch von selbst, alle 30 Minuten und nach jeder Änderung), **DNS prüfen** und **Zustellung testen** auf der Seite der Domain bzw.
   `mailguard relay check-dns` und `mailguard relay test-delivery meine-domain.de`.
5. Optional: TLS-Zertifikat von Let's Encrypt mit `mailguard relay cert` (dafür muss kurz auch
   Port 80 auf den Container zeigen). Ohne eigenes Zertifikat wird ein selbstsigniertes genutzt –
   für eingehende Mails funktioniert das, ist aber nicht schön.

Läuft der mailguard-Dienst einmal nicht, antwortet Postfix mit „später erneut versuchen“ (4xx) –
Absender stellen dann bis zu fünf Tage lang erneut zu, es geht nichts verloren.

### Zustellung: IMAP oder SMTP

| | `delivery = imap` | `delivery = smtp` |
|---|---|---|
| Wohin | per IMAP direkt in ein Postfach (`mailbox_map`, Postfächer aus `[mailbox:*]`) | an einen Mailserver (`deliver_to = host:port`) |
| Gut für | Postfächer bei **externen Anbietern** (IONOS & Co.) | eigener Server im LAN, Exchange, Mailcow, Microsoft 365/Google mit „Inbound Gateway“ |
| SPF/DMARC | kein Problem – die Mail wird nicht weitergeleitet | der Zielserver sieht die IP des Containers: Weiterleitungen an externe Anbieter scheitern oft an SPF/DMARC |
| Spam-Ordner | Verdacht/Spam mit `tag` landen direkt im passenden Ordner | Header `X-Mailguard-Verdict`, `X-Spam-Flag` zum Sortieren |

Bei IMAP-Zustellung greifen serverseitige Regeln/Weiterleitungen des Anbieters nicht (die Mail
wird abgelegt, nicht zugestellt). Ein Postfach, das nur als Ziel dient, kann im Dashboard
„Postfach aktiv“ ausgeschaltet haben; ist es aktiv, lernt mailguard dort wie gewohnt aus deinen
Verschiebungen – Mails, die das Relay schon bewertet hat, werden nicht doppelt geprüft.

### Was mit Spam passiert

Pro Domain einstellbar (`on_suspect`, `on_spam`, `on_phishing`):

- `tag` – zustellen und markieren (bei IMAP in den Spam-/Phishing-/Verdacht-Ordner)
- `quarantine` – zurückhalten; Freigabe im Dashboard (**Quarantäne**) oder per Link im Bericht.
  Freigeben lernt den Absender als erwünscht, Löschen bestätigt Spam.
- `reject` – schon während der SMTP-Sitzung mit `550` ablehnen. Der Absender bekommt eine
  Fehlermeldung, es entstehen keine Rückläufer an gefälschte Adressen.

Default: Verdacht markieren, Spam und Phishing in die Quarantäne. Im **Dry-Run** wird alles
zugestellt und nur markiert; im Log steht, was passiert wäre (`dry-run:quarantine`).

Die KI-Stufe läuft auch im Relay-Modus, aber höchstens `smtp_time_budget` Sekunden (Default 60),
damit der Absender nicht zu lange wartet. Dauert es länger, entscheidet Stufe 1 – mit
`llm_required = true` wird die Mail stattdessen vorläufig abgelehnt (`451`) und vom Absender später
erneut zugestellt. Solche Fälle stehen nur im Log („ohne KI-Urteil nicht zugestellt“).

### Quarantänebericht

`report_schedule = daily 08:00` (oder `weekly mon 08:00`, `off`) schickt regelmäßig eine Liste
der neu zurückgehaltenen Mails – an jeden Empfänger seine eigenen (`report_to = recipients`)
und/oder an feste Adressen. Mit `web_url` (Adresse des Dashboards) enthält jeder Eintrag einen
Freigabe-Link. Das Dashboard bleibt dabei im LAN – die Links funktionieren nur von dort bzw. per VPN.
Jetzt sofort senden: `mailguard relay report`.

### Einrichtung prüfen

Im Dashboard unter **Relay → Einrichtung prüfen** (oder `mailguard relay doctor`) geht mailguard
alles durch, was ein funktionierender Relay braucht – in der Reihenfolge, in der man es einrichtet:

1. **Grundinstallation:** Postfix installiert, hostname eingetragen, Domain angelegt, Relay an, Dienste laufen
2. **Erreichbarkeit:** Postfix lauscht im LAN (nicht nur auf 127.0.0.1), Port 25 über die öffentliche IP
3. **Öffentlicher Name:** A-Record des hostname zeigt auf die öffentliche IP, Reverse-DNS
4. **DNS-Resolver und Blocklisten:** Spamhaus-Abfragen funktionieren, die eigene IP ist nicht gelistet (PBL!)
5. **TLS-Zertifikat**
6. **je Domain:** MX zeigt auf den hostname, Zustellziel erreichbar, SPF und DMARC vorhanden – ohne SPF
   sind die eigenen Mails unbestätigt und das Lernen per Weiterleitung scheitert an DMARC

Bei jedem Problem steht dabei, was zu tun ist, DNS-Einträge zum Abschreiben.

### Lernen im Relay-Modus

Weil mailguard die Postfächer im Relay-Modus nicht sieht, gibt es zwei eigene Rückkanäle –
ohne Zugangsdaten pro Postfach:

- **Weiterleiten an die Lern-Adressen** `spam@<hostname>` und `kein-spam@<hostname>`
  (z. B. `spam@mailguard.meine-domain.de`). Sie liegen absichtlich unter dem `hostname` und nicht
  unter der eigenen Domain: Der Mailanbieter kennt sie nicht und schickt sie über DNS (A-Record) an
  mailguard, statt sie selbst zuzustellen. Am besten **„als Anhang weiterleiten“** – dann findet
  mailguard die Original-Bewertung exakt. Mehrere Mails auf einmal als Anhänge gehen auch; jede wird gelernt. Bei normaler Weiterleitung sucht er die Mail über Absender
  und Betreff unter den Entscheidungen der letzten 30 Tage. Lernen dürfen nur Absender der
  Relay-Domains (zusätzlich `learn_senders`), deren Mail DMARC, SPF oder DKIM besteht. Lern-Mails
  werden nie zugestellt; das Ergebnis steht im Log (`journalctl -u mailguard-relay | grep Lern-Mail`).
- **Knöpfe „Spam“ / „Kein Spam“** im Dashboard unter *Entscheidungen* bei jeder Relay-Mail.

Beides wirkt wie eine Korrektur im IMAP-Modus: Bayes-Filter umlernen, Absender-Reputation anpassen,
nach `allow_after_corrections` Rückholungen kommt der Absender auf die Allowlist. Gespeichert werden
dafür nur gesalzene Wort-Hashes, keine Inhalte; sie werden nach `retention_days` gelöscht.
Abschalten: `learn_spam_address =` bzw. `learn_ham_address =` leer lassen.

### Selbstheilung

`mailguard heal` vergleicht alle 3 Minuten, beim Start des Containers und sofort nach jeder Änderung
der Konfiguration, was laufen soll und was wirklich läuft (`mailguard-heal.timer` und `.path`):

- **Dienste:** Relay-Filter, Postfach-Filter, Dashboard, Postfix, unbound und eine lokale KI (Ollama)
  werden neu gestartet, wenn sie ausgefallen sind oder nicht mehr reagieren. Kommt ein Dienst dreimal
  nicht hoch, wird er gemeldet und eine halbe Stunde später erneut versucht.
- **Postfix:** Konfiguration aktuell? Nimmt es wirklich im Netz Mails an und nicht nur auf 127.0.0.1?
- **DNS:** `/etc/resolv.conf` zeigt auf den eigenen Resolver. Startet unbound nicht mehr, laufen Abfragen
  vorübergehend über den vorherigen DNS-Server, damit weiter Mails ankommen.
- **Was mailguard nicht selbst beheben kann** (falscher MX oder A-Record, IP auf einer Blockliste, Zielserver
  lehnt ab, KI-Tageslimit erreicht), steht mit Erklärung im Dashboard. Ist `[notify]` eingerichtet, kommt eine
  Benachrichtigung – einmal, wenn das Problem bei der nächsten Prüfung noch besteht, und einmal, wenn es behoben ist.

Dienste, die mit `systemctl disable --now …` abgeschaltet wurden, bleiben aus. Den Relay schaltet man im
Dashboard ab (`[relay] enabled = false`). Selbstheilung ganz abschalten
(das nächste Update schaltet sie wieder ein): `systemctl disable --now mailguard-heal.timer mailguard-heal.path`.

Lehnt der Zielserver wegen einer Blockliste, des HELO-Namens oder fehlendem Reverse-DNS **uns** ab, behandelt
Postfix das als vorübergehend: Mails bleiben in der Warteschlange bzw. beim Absender und gehen nicht verloren.

### Befehle

```bash
mailguard heal -v                        # Dienste, Postfix und DNS jetzt prüfen und reparieren
mailguard relay status                   # Dienste, Domains, Warteschlange, Quarantäne
mailguard relay doctor                   # Einrichtung Schritt für Schritt prüfen (wie im Dashboard)
mailguard relay check-dns [domain]       # Port 25 im Netz, Spamhaus-DNS, MX, A-Record, öffentliche IP, Reverse-DNS
mailguard relay setup-dns                # eigenen DNS-Resolver (unbound) einrichten
mailguard relay test-delivery <domain>   # Zielserver bzw. IMAP-Postfächer testen
mailguard relay apply                    # Postfix-Konfiguration neu erzeugen (passiert automatisch)
mailguard quarantine list                # zurückgehaltene Mails
mailguard quarantine show|release|delete <id>
journalctl -u mailguard-relay -f         # Entscheidungen live
```

### Stolperfallen

- Manche Internetanschlüsse sperren eingehenden Port 25 – dann hilft nur der Provider (oder ein
  Business-Tarif). Von außen testen, z. B. `swaks --to test@meine-domain.de --server mx.meine-domain.de`.
- Für einen MX ist eine **feste öffentliche IP** sehr zu empfehlen.
- Alte MX-Einträge beim Anbieter, die noch auf dessen Server zeigen, umgehen den Filter.
- Ausgehende Mails laufen **nicht** über mailguard – nur eingehende.

---

## Updates

Im Container:

```bash
mailguard update            # neuester Stand des installierten Branches
mailguard update v0.2.0     # gezielt auf ein Release wechseln
```

Das Update holt den Code von GitHub, sichert die Datenbank nach `/var/lib/mailguard/backups/`
(die letzten 10 bleiben erhalten), aktualisiert die Python-Abhängigkeiten, führt
Datenbank-Migrationen aus und startet den Dienst neu. Schlägt etwas fehl, wird automatisch die
vorherige Version wiederhergestellt. Ist schon alles aktuell, prüft und repariert der Befehl die
Dienste. `config.ini` und Datenbank werden **nie** überschrieben; neue
Optionen erscheinen in `config.example.ini`, und `mailguard check-config` weist auf sie hin.

Releases werden als Git-Tags gepflegt (`v0.1.0`, `v0.2.0` …). Für den produktiven Einsatz ein
Tag statt `main` verwenden.

---

## Datenschutz und Sicherheit

- Container unprivilegiert, Dienst läuft als eigener User `mailguard` mit systemd-Härtung
- Keine eingehenden Ports, nur ausgehend IMAPS, DNS und HTTPS – im Relay-Modus zusätzlich Port 25
  (Postfix nimmt nur Mails für die konfigurierten Domains an, kein offenes Relay, Annahme nur für
  gültige Empfänger, Ratenlimits pro IP)
- Quarantäne-Mails liegen mit Rechten 600 unter `/var/lib/mailguard/quarantine` und werden nach
  `quarantine_days` gelöscht; Dashboard und Quarantänebericht zeigen nur Header-Daten, nie den Inhalt
- TLS-Zertifikatsprüfung für IMAP und APIs immer aktiv; unverschlüsselte IMAP-Verbindungen werden abgelehnt
- Secrets nie im Log; Mailinhalte nur auf Log-Level `DEBUG`
- An die KI gehen nur Betreff, Absendername und -domain, eine kompakte Zusammenfassung der
  technischen Prüfung und der Text (gekürzt auf `max_body_chars`, optional pseudonymisiert:
  E-Mail-Adressen, Telefonnummern und IBANs werden durch Platzhalter ersetzt). **Keine Anhänge,
  keine vollständigen Header.**
- Der Mailtext wird der KI als nicht vertrauenswürdige Daten übergeben (Schutz gegen
  Prompt-Injection); Anweisungen im Mailtext werden ignoriert.
- Die Datenbank enthält nur Metadaten und Bewertungen, keine Mailinhalte; Aufbewahrung
  `retention_days` (Default 90 Tage)
- Bei externen KI-Anbietern Auftragsverarbeitung/AVV prüfen. IONOS (Rechenzentren in
  Deutschland) ist für geschäftliche Postfächer der naheliegende Default; maximale Datenhoheit
  bietet ein lokales Modell über `openai_compatible` (z. B. Ollama).

---

## Troubleshooting

| Problem | Lösung |
|---|---|
| `check-config`: „Umgebungsvariable … nicht gesetzt“ | Variable in `/etc/mailguard/mailguard.env` eintragen (`NAME=wert`) |
| IMAP-Login schlägt fehl | Host/Port/Benutzer prüfen; bei Microsoft 365 muss IMAP mit Basic-Auth erlaubt sein |
| Ordner `INBOX` existiert nicht | `check-config` listet die vorhandenen Ordnernamen – exakt so in `watch_folders` übernehmen |
| Spamhaus-Warnung „verweigert die Abfrage“ / `listed … as 127.255.255.x` im Postfix-Log | Spamhaus blockt öffentliche Resolver (1.1.1.1, 8.8.8.8, 9.9.9.9, oft auch Router/Provider). `mailguard relay setup-dns` richtet unbound ein; sonst Spamhaus aus `dnsbl_lists` entfernen |
| Resolver „springt zurück“: in `/etc/resolv.conf` steht wieder der Router | Ein DHCP-Client (dhclient/dhcpcd) schreibt die Datei bei jeder Lease-Erneuerung neu. `mailguard relay setup-dns` stellt dhclient/dhcpcd ruhig und richtet den Wächter `mailguard-resolv-guard.path` ein, der 127.0.0.1 sofort wieder einträgt (Log: `journalctl -u mailguard-resolv-guard`) |
| Keywords werden nicht gesetzt | manche Server erlauben keine eigenen Keywords – `set_flags = false` |
| Viele Fehlalarme | im Dry-Run mit `mailguard recent -v` die Begründungen ansehen, Gewichte unter `[weights]` anpassen, `trusted_authserv_id` setzen |
| KI-Antworten werden verworfen | Modell zu klein oder ohne JSON-Modus; anderes Modell wählen oder `max_output_tokens` erhöhen |
| Dienst startet nicht | `journalctl -u mailguard -e` und `mailguard check-config` |
| Relay: Absender bekommen „451 Service unavailable“ | `mailguard-relay` läuft nicht (wird automatisch neu gestartet: `mailguard heal -v`, `journalctl -u mailguard-relay -e`) – oder `llm_required` ist an und die KI antwortet nicht bzw. das Tageslimit ist erreicht (`mailguard relay doctor`) |
| Relay: von außen nicht erreichbar, `ss -ltn` zeigt nur `127.0.0.1:25` | `mailguard heal -v` (passiert sonst automatisch innerhalb von 3 Minuten) |
| Relay: Zielserver lehnt ab mit „blocked using ZEN“/Spamhaus | Die IP des Anschlusses steht auf einer Blockliste (meist PBL bei Kundenanschlüssen): auf check.spamhaus.org austragen, beim Provider eigenes Reverse-DNS setzen lassen oder Freigabe beim Zielanbieter; alternativ Port 587 mit Anmeldung |
| Relay: Mails hängen in der Warteschlange | Dashboard → Relay zeigt den Grund; `mailguard relay test-delivery <domain>` |
| Relay: „User unknown in relay recipient table“ | Empfänger fehlt in `mailbox_map`/`recipient_list` – oder `catchall_mailbox`/`recipients = catchall` setzen |
| Dienst scheitert mit „namespace“-Fehlern | Container braucht `nesting=1` (Proxmox: Optionen → Features) |

---

## Entwicklung

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[test]"
pytest
```

Projektstruktur:

```
create-lxc.sh            Proxmox-Host: Container anlegen und installieren
install.sh               Container: Installation
update.sh                Container: Update
app/mailguard/           Anwendung (checks/ = Stufe 1, llm/ = Stufe 2)
config/                  Beispielkonfiguration
systemd/                 systemd-Unit
tests/                   Tests mit Beispiel-Mails (tests/samples/*.eml)
```

Neue Prüfungen: Modul in `app/mailguard/checks/` mit `NAME` und `check(msg, ctx) -> CheckResult`
anlegen und in `checks/__init__.py` registrieren.
