"""Line-based editors for config.ini and mailguard.env that preserve comments and layout."""

from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path

_SECTION_RE = re.compile(r"^\s*\[([^\]]+)\]\s*(?:[;#].*)?$")
_KEY_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*=\s?(.*)$")
_INLINE_COMMENT_RE = re.compile(r"\s[;#].*$")


def _commented_key_re(key: str) -> re.Pattern:
    return re.compile(rf"^\s*[;#]\s*{re.escape(key)}\s*=")


class IniEditor:
    def __init__(self, text: str = ""):
        self.lines = text.splitlines()

    @classmethod
    def load(cls, path: str) -> "IniEditor":
        try:
            return cls(Path(path).read_text(encoding="utf-8"))
        except FileNotFoundError:
            return cls("")

    def text(self) -> str:
        return "\n".join(self.lines).rstrip("\n") + "\n"

    # -- structure ------------------------------------------------------------

    def sections(self) -> list[str]:
        return [m.group(1).strip() for line in self.lines if (m := _SECTION_RE.match(line))]

    def has_section(self, section: str) -> bool:
        return section in self.sections()

    def _range(self, section: str) -> tuple[int, int] | None:
        """(header_index, end_index_exclusive) of a section."""
        start = None
        for i, line in enumerate(self.lines):
            m = _SECTION_RE.match(line)
            if not m:
                continue
            if start is not None:
                return start, i
            if m.group(1).strip() == section:
                start = i
        return (start, len(self.lines)) if start is not None else None

    def add_section(self, section: str) -> None:
        if self.has_section(section):
            return
        while self.lines and not self.lines[-1].strip():
            self.lines.pop()
        if self.lines:
            self.lines.append("")
        self.lines.append(f"[{section}]")

    def remove_section(self, section: str) -> None:
        rng = self._range(section)
        if rng is None:
            return
        # the block includes its trailing blank lines up to the next header
        del self.lines[rng[0]:rng[1]]

    def rename_section(self, old: str, new: str) -> None:
        rng = self._range(old)
        if rng is not None:
            self.lines[rng[0]] = f"[{new}]"

    # -- values -------------------------------------------------------------

    def keys(self, section: str) -> list[str]:
        rng = self._range(section)
        if rng is None:
            return []
        out = []
        for line in self.lines[rng[0] + 1:rng[1]]:
            if line.lstrip().startswith((";", "#")):
                continue
            m = _KEY_RE.match(line)
            if m:
                out.append(m.group(1).lower())
        return out

    def get(self, section: str, key: str, default: str = "") -> str:
        rng = self._range(section)
        if rng is None:
            return default
        for line in self.lines[rng[0] + 1:rng[1]]:
            if line.lstrip().startswith((";", "#")):
                continue
            m = _KEY_RE.match(line)
            if m and m.group(1).lower() == key.lower():
                return _INLINE_COMMENT_RE.sub("", m.group(2)).strip()
        return default

    def set(self, section: str, key: str, value: str) -> None:
        value = " ".join(str(value).splitlines()).strip()
        new_line = f"{key} = {value}" if value else f"{key} ="
        if not self.has_section(section):
            self.add_section(section)
        start, end = self._range(section)  # type: ignore[misc]
        commented = None
        for i in range(start + 1, end):
            line = self.lines[i]
            if line.lstrip().startswith((";", "#")):
                if commented is None and _commented_key_re(key).match(line):
                    commented = i
                continue
            m = _KEY_RE.match(line)
            if m and m.group(1).lower() == key.lower():
                self.lines[i] = new_line
                return
        if commented is not None:
            self.lines[commented] = new_line
            return
        # insert after the last non-blank, non-comment line of the section
        pos = start + 1
        for i in range(start + 1, end):
            if self.lines[i].strip() and not self.lines[i].lstrip().startswith((";", "#")):
                pos = i + 1
        self.lines.insert(pos, new_line)

    def delete(self, section: str, key: str) -> None:
        rng = self._range(section)
        if rng is None:
            return
        for i in range(rng[0] + 1, rng[1]):
            m = _KEY_RE.match(self.lines[i])
            if m and not self.lines[i].lstrip().startswith((";", "#")) and m.group(1).lower() == key.lower():
                del self.lines[i]
                return


_SECRET_NAME_RE = re.compile(r"MAILGUARD_[A-Z0-9_]+")


def safe_secret_name(name: str) -> bool:
    """Names mailguard writes to mailguard.env itself – never PATH, LD_PRELOAD & co."""
    return bool(_SECRET_NAME_RE.fullmatch(name))


class EnvEditor:
    """KEY=VALUE file (systemd EnvironmentFile compatible)."""

    _LINE_RE = re.compile(r"^\s*#?\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$")

    def __init__(self, text: str = ""):
        self.lines = text.splitlines()

    @classmethod
    def load(cls, path: str) -> "EnvEditor":
        try:
            return cls(Path(path).read_text(encoding="utf-8"))
        except FileNotFoundError:
            return cls("")

    def text(self) -> str:
        return "\n".join(self.lines).rstrip("\n") + "\n"

    @staticmethod
    def quote(value: str) -> str:
        if value and re.fullmatch(r"[A-Za-z0-9_@%+=:,./-]+", value):
            return value
        if "'" not in value:
            return f"'{value}'"
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$") + '"'

    @staticmethod
    def unquote(value: str) -> str:
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] == "'":
            return value[1:-1]
        if len(value) >= 2 and value[0] == value[-1] == '"':
            return re.sub(r"\\(.)", r"\1", value[1:-1])
        return value

    def get(self, key: str) -> str | None:
        for line in self.lines:
            if line.lstrip().startswith("#"):
                continue
            m = self._LINE_RE.match(line)
            if m and m.group(1) == key:
                return self.unquote(m.group(2))
        return None

    def items(self) -> dict[str, str]:
        out = {}
        for line in self.lines:
            if line.lstrip().startswith("#"):
                continue
            m = self._LINE_RE.match(line)
            if m:
                out[m.group(1)] = self.unquote(m.group(2))
        return out

    def set(self, key: str, value: str) -> None:
        new_line = f"{key}={self.quote(value)}"
        commented = None
        for i, line in enumerate(self.lines):
            m = self._LINE_RE.match(line)
            if not m or m.group(1) != key:
                continue
            if line.lstrip().startswith("#"):
                commented = i if commented is None else commented
                continue
            self.lines[i] = new_line
            return
        if commented is not None:
            self.lines[commented] = new_line
        else:
            self.lines.append(new_line)

    def delete(self, key: str) -> None:
        self.lines = [line for line in self.lines
                      if not ((m := self._LINE_RE.match(line)) and m.group(1) == key
                              and not line.lstrip().startswith("#"))]


def atomic_write(path: str, text: str, mode: int = 0o600, owner: str | None = None) -> None:
    """Write via temp file + rename, keep restrictive permissions and owner."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd, tmp = tempfile.mkstemp(dir=str(target.parent), prefix=f".{target.name}.")
    except PermissionError:
        # e.g. the service user may write config.ini but not create files in /etc/mailguard
        if target.exists() and os.access(target, os.W_OK):
            with open(target, "r+", encoding="utf-8") as fh:
                fh.write(text)
                fh.truncate()
                fh.flush()
                os.fsync(fh.fileno())
            return
        raise
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp, mode)
        if owner and os.geteuid() == 0:
            import pwd
            try:
                pw = pwd.getpwnam(owner)
                os.chown(tmp, pw.pw_uid, pw.pw_gid)
            except KeyError:
                pass
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
