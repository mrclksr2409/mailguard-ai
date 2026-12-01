#!/usr/bin/env bash
# Holt Tabler (CSS/JS) und die benötigten Tabler Icons für das Web-Dashboard.
# Aufruf im Repository: scripts/update-tabler.sh [core-version] [icons-version]
# Braucht npm (nur zum Herunterladen) und python3. Danach die Änderungen committen.
set -Eeuo pipefail

CORE_VERSION="${1:-1.7.4}"
ICONS_VERSION="${2:-3.35.0}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$REPO/app/mailguard/static/tabler"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cd "$WORK"
npm pack "@tabler/core@$CORE_VERSION" "@tabler/icons@$ICONS_VERSION" >/dev/null
mkdir core icons
tar xzf "tabler-core-$CORE_VERSION.tgz" -C core
tar xzf "tabler-icons-$ICONS_VERSION.tgz" -C icons

mkdir -p "$DEST"
for f in css/tabler.min.css js/tabler.min.js js/tabler-theme.min.js; do
  # Sourcemap-Verweise entfernen (die .map-Dateien werden nicht mitgeliefert)
  sed -e 's#/\*\# sourceMappingURL=.*\*/##' -e 's#//\# sourceMappingURL=.*##' \
    "core/package/dist/$f" > "$DEST/$(basename "$f")"
done
cat > "$DEST/LICENSE.txt" <<EOF
Tabler (https://tabler.io) – @tabler/core $CORE_VERSION und @tabler/icons $ICONS_VERSION
Copyright (c) 2018-2026 The Tabler Authors / codecalm.net Paweł Kuna
Lizenz: MIT (https://github.com/tabler/tabler/blob/main/LICENSE,
https://github.com/tabler/tabler-icons/blob/main/LICENSE)
Aus den npm-Paketen übernommen, nur die Sourcemap-Verweise sind entfernt.
Aktualisieren: scripts/update-tabler.sh
EOF

python3 -I - "$WORK/icons/package/icons/outline" "$REPO/app/mailguard/webicons.py" "$ICONS_VERSION" <<'PY'
import re
import sys
from pathlib import Path

src, out, version = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
# Namen wie auf https://tabler.io/icons
NAMES = """
activity adjustments alert-circle alert-triangle arrow-left bell brain chart-bar check circle-check circle-x
clock database device-floppy external-link eye file-code filter home inbox info-circle list-check lock-open
logout mail mail-forward mail-opened mailbox moon plug-connected plus refresh robot school search send
server-2 settings shield-check shield-lock stethoscope sun trash user-check world x ban
""".split()
lines = [f'"""Tabler Icons {version} (MIT, https://tabler.io/icons) – erzeugt von scripts/update-tabler.sh."""',
         "", "ICONS = {"]
for name in sorted(set(NAMES)):
    svg = (src / f"{name}.svg").read_text(encoding="utf-8")
    inner = "".join(re.findall(r"<path[^>]*/>|<circle[^>]*/>|<rect[^>]*/>|<line[^>]*/>|<polyline[^>]*/>", svg))
    inner = inner.replace('<path stroke="none" d="M0 0h24v24H0z" fill="none"/>', "")
    inner = re.sub(r"\s+/>", "/>", inner)
    lines.append(f"    {name!r}: {inner!r},")
lines += ["}", "", "",
          "def icon(name: str, extra: str = \"\") -> str:",
          "    \"\"\"Inline-SVG im Tabler-Stil (Klasse 'icon').\"\"\"",
          "    cls = f\"icon {extra}\".strip()",
          "    return (f\"<svg xmlns='http://www.w3.org/2000/svg' class='{cls}' width='24' height='24' \"",
          "            \"viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='2' \"",
          "            f\"stroke-linecap='round' stroke-linejoin='round'>{ICONS[name]}</svg>\")", ""]
out.write_text("\n".join(lines), encoding="utf-8")
print(f"{len(set(NAMES))} Icons nach {out}")
PY
echo "Tabler $CORE_VERSION / Icons $ICONS_VERSION nach $DEST"
