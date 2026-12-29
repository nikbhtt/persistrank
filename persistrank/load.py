"""Read Sysinternals Autoruns CSV exports (autorunsc -c) and a simple generic CSV."""
from __future__ import annotations

import csv
import io
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path


@dataclass
class Entry:
    host: str
    location: str      # registry key, folder, "Task Scheduler", "HKLM\\System\\CurrentControlSet\\Services", ...
    name: str
    category: str
    enabled: bool
    signer: str
    verified: bool | None
    company: str
    image: str
    launch: str
    sha256: str
    time: datetime | None
    source: str = ""


def _dt(v):
    v = (v or "").strip()
    for fmt in ("%Y%m%d-%H%M%S", "%m/%d/%Y %I:%M %p", "%m/%d/%Y %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(v, fmt)
        except ValueError:
            pass
    return None


def _decode(raw: bytes) -> str:
    # autorunsc writes UTF-16 LE with a BOM when redirected in PowerShell; handle both
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16")
    return raw.decode("utf-8-sig", errors="replace")


def _row_get(r, *names):
    for n in names:
        for k in r:
            if k and k.strip().lower() == n.lower():
                return (r[k] or "").strip()
    return ""


def parse_rows(rows, host_default: str, source: str) -> list[Entry]:
    out = []
    location = ""
    for r in rows:
        loc = _row_get(r, "Entry Location", "location")
        name = _row_get(r, "Entry", "name")
        if loc and not name:  # autoruns prints a location header row with no entry
            location = loc
            continue
        loc = loc or location
        if not name and not _row_get(r, "Image Path", "image"):
            continue
        signer = _row_get(r, "Signer", "signer")
        verified = None
        if signer.startswith("(Verified)"):
            verified = True
        elif signer.startswith("(Not verified)") or signer == "" and _row_get(r, "Image Path", "image"):
            verified = False
        if _row_get(r, "Image Path", "image").lower().startswith("file not found"):
            verified = None
        sv = _row_get(r, "verified")
        if sv:
            verified = sv.lower() in ("true", "yes", "1", "verified")
        en = _row_get(r, "Enabled", "enabled").lower()
        out.append(Entry(
            host=_row_get(r, "Host", "ComputerName", "hostname") or host_default,
            location=loc, name=name, category=_row_get(r, "Category", "category"),
            enabled=en not in ("disabled", "false", "0", "no"),
            signer=signer.replace("(Verified)", "").replace("(Not verified)", "").strip(), verified=verified,
            company=_row_get(r, "Company", "company"), image=_row_get(r, "Image Path", "image"),
            launch=_row_get(r, "Launch String", "command", "launch"), sha256=_row_get(r, "SHA-256", "sha256").lower(),
            time=_dt(_row_get(r, "Time", "created", "time")), source=source))
    return out


def load(path: str | Path) -> list[Entry]:
    p = Path(path)
    text = _decode(p.read_bytes())
    host = p.stem.split(".")[0].replace("autoruns_", "").replace("autoruns-", "")
    return parse_rows(csv.DictReader(io.StringIO(text)), host, p.name)


def load_paths(paths) -> list[Entry]:
    out = []
    for p in map(Path, paths):
        files = sorted(p.glob("*.csv")) if p.is_dir() else [p]
        for f in files:
            out += load(f)
    return out
