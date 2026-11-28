"""Attachment checks: dangerous extensions, double extensions, macros, encrypted archives."""

from __future__ import annotations

import io
import zipfile

from mailguard.checks import TAG_PHISHING, CheckContext, CheckResult

NAME = "attachments"

EXECUTABLE = {
    "exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "wsh", "hta",
    "ps1", "msi", "msix", "msp", "jar", "lnk", "reg", "cpl", "dll", "appx", "appinstaller",
    "application", "gadget", "inf", "scf", "url", "xll", "chm", "one",
}
DISK_IMAGES = {"iso", "img", "vhd", "vhdx", "dmg"}
HTML_LIKE = {"html", "htm", "shtml", "xhtml", "svg", "mht", "mhtml"}
MACRO_OFFICE = {"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam", "sldm"}
LEGACY_OFFICE = {"doc", "xls", "ppt", "dot", "xlt"}
OTHER_ARCHIVES = {"rar", "7z", "ace", "arj", "cab", "gz", "tgz", "bz2", "xz", "z"}
_VBA_MARKERS = (b"_VBA_PROJECT", "_VBA_PROJECT".encode("utf-16-le"))
DOCUMENT_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt", "zip", "ppt", "pptx"}


def _ext(name: str) -> str:
    return name.rsplit(".", 1)[1].lower() if "." in name else ""


def _inspect_zip(payload: bytes) -> tuple[bool, list[str]]:
    """Return (encrypted, dangerous_member_names)."""
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as zf:
            infos = zf.infolist()[:500]
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError):
        return False, []
    encrypted = any(i.flag_bits & 0x1 for i in infos)
    dangerous = [i.filename for i in infos
                 if _ext(i.filename) in EXECUTABLE | DISK_IMAGES | MACRO_OFFICE | HTML_LIKE]
    return encrypted, dangerous


def check(msg, ctx: CheckContext) -> CheckResult:
    res = CheckResult(NAME)
    total_cap = 10.0
    for att in msg.attachments:
        if res.score >= total_cap:
            break
        name = (att.filename or "").strip().lower().rstrip(". ")
        if not name:
            continue
        ext = _ext(name)
        parts = name.split(".")
        if len(parts) >= 3 and parts[-2] in DOCUMENT_EXT and ext in EXECUTABLE | DISK_IMAGES | HTML_LIKE:
            res.add(6.0, f"Doppelte Dateiendung: {att.filename}", TAG_PHISHING)
            continue
        if ext in EXECUTABLE:
            res.add(5.0, f"Ausführbarer Anhang: {att.filename}")
        elif ext in DISK_IMAGES:
            res.add(5.0, f"Disk-Image als Anhang: {att.filename}")
        elif ext in HTML_LIKE:
            res.add(3.0, f"HTML/SVG-Anhang (typisch für Phishing): {att.filename}", TAG_PHISHING)
        elif ext in MACRO_OFFICE:
            res.add(4.0, f"Office-Datei mit Makros: {att.filename}")
        elif ext in LEGACY_OFFICE and any(n in att.payload for n in _VBA_MARKERS):
            res.add(3.0, f"Altes Office-Format mit Makros: {att.filename}")
        elif ext == "zip":
            encrypted, dangerous = _inspect_zip(att.payload)
            if encrypted:
                res.add(3.0, f"Passwortgeschütztes Archiv: {att.filename}")
            if dangerous:
                res.add(5.0, f"Archiv {att.filename} enthält gefährliche Datei {dangerous[0]}")
        elif ext in OTHER_ARCHIVES:
            res.add(1.0, f"Nicht prüfbares Archiv: {att.filename}")
    return res
