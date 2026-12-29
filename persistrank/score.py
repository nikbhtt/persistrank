"""Score each autostart entry on suspicious traits and fleet rarity."""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from .load import Entry

USER_WRITABLE = re.compile(r"\\(users\\[^\\]+\\(appdata|downloads|desktop|documents)|users\\public|windows\\temp|"
                           r"programdata|\$recycle\.bin|perflogs)\\|\\temp\\|%(appdata|localappdata|temp|tmp|public|programdata)%", re.I)
LOLBIN = re.compile(r"\b(powershell|pwsh|cmd(\.exe)?\s+/c|mshta|rundll32|regsvr32|wscript|cscript|certutil|bitsadmin|"
                    r"installutil|msbuild|forfiles|wmic)\b", re.I)
ENCODED = re.compile(r"(-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}|frombase64string|\biex\b|invoke-expression|"
                     r"downloadstring|downloadfile|-w(indowstyle)?\s+hidden|-nop\b|net\.webclient)", re.I)
URL = re.compile(r"https?://|\\\\[a-z0-9.-]+\\", re.I)
SCRIPT_EXT = re.compile(r"\.(vbs|vbe|js|jse|hta|ps1|bat|cmd|wsf|scr)\b", re.I)
HIGH_VALUE = re.compile(r"winlogon|image file execution options|appinit_dlls|\\wmi\b|wmi database|lsa|security packages|"
                        r"silentprocessexit|bootexecute|knowndlls|print monitors|netsh", re.I)


@dataclass
class Scored:
    entry: Entry
    score: int
    reasons: list
    hosts: int = 1            # hosts with the same item
    fleet: int = 1

    @property
    def severity(self) -> str:
        return "high" if self.score >= 8 else "medium" if self.score >= 5 else "low" if self.score >= 3 else "info"


def key(e: Entry) -> str:
    """Identity of an autostart item across hosts: hash when present, else normalised launch string + location."""
    if e.sha256:
        return "h:" + e.sha256
    launch = re.sub(r"c:\\users\\[^\\]+", r"c:\\users\\*", (e.launch or e.image).lower())
    return "l:" + re.sub(r"\s+", " ", launch) + "|" + e.location.lower()


def score_all(entries: list[Entry], rare_hosts: int = 1, recent_days: int = 14, trusted_signers=("microsoft windows", "microsoft corporation")) -> list[Scored]:
    hosts = {e.host for e in entries}
    prevalence = defaultdict(set)
    for e in entries:
        prevalence[key(e)].add(e.host)
    newest = max((e.time for e in entries if e.time), default=None)
    out = []
    for e in entries:
        pts, why = 0, []
        text = f"{e.image} {e.launch}"
        signed_ms = e.verified and any(e.signer.lower().startswith(t) for t in trusted_signers)
        if e.verified is False:
            pts += 3; why.append("unsigned or signature not verified")
        if USER_WRITABLE.search(text):
            if e.verified:  # signed per-user installs (OneDrive, Teams, Zoom) live in AppData legitimately
                pts += 1; why.append("signed, but runs from a user-writable folder")
            else:
                pts += 3; why.append("runs from a user-writable folder")
        if ENCODED.search(e.launch):
            pts += 4; why.append("encoded or download-and-run PowerShell")
        elif LOLBIN.search(e.launch) and not signed_ms:
            pts += 2; why.append("launches through a script host or LOLBin")
        elif LOLBIN.search(e.launch) and SCRIPT_EXT.search(e.launch):
            pts += 2; why.append("signed binary launching a script")
        if URL.search(e.launch):
            pts += 2; why.append("launch string contains a URL or UNC path")
        if SCRIPT_EXT.search(e.image) and not LOLBIN.search(e.launch):
            pts += 1; why.append("script file as autostart")
        if "file not found" in e.image.lower() or (e.image and not e.launch and not e.signer and e.verified is None):
            pts += 1; why.append("target file missing")
        if "image file execution options" in e.location.lower() and re.search(r"cmd\.exe|powershell|pwsh|explorer\.exe|taskmgr", e.launch, re.I):
            pts += 4; why.append("IFEO debugger hijack to a shell (accessibility-tool backdoor)")
        if HIGH_VALUE.search(e.location):
            pts += 2; why.append(f"rarely legitimate location ({e.location.split(chr(92))[-1] or e.location})")
        n = len(prevalence[key(e)])
        if len(hosts) >= 5 and n <= rare_hosts:
            pts += 2; why.append(f"only on {n} of {len(hosts)} hosts")
        if newest and e.time and newest - e.time <= timedelta(days=recent_days) and (pts or not signed_ms):
            pts += 2; why.append(f"created in the last {recent_days} days")
        if signed_ms and pts and not any(w.startswith(("encoded", "launch string", "runs from", "IFEO")) for w in why):
            pts = max(0, pts - 3)  # Microsoft-signed system components: only flag strong signals
        if not e.enabled:
            why.append("disabled")
            pts = max(0, pts - 3)
        out.append(Scored(e, pts, why, n, len(hosts)))
    out.sort(key=lambda s: (-s.score, s.entry.host, s.entry.name))
    return out


def group(scored: list[Scored]) -> list[dict]:
    """Collapse identical items across hosts so a fleet-wide finding shows once."""
    g = {}
    for s in scored:
        k = key(s.entry)
        if k not in g:
            g[k] = {"top": s, "hosts": []}
        g[k]["hosts"].append(s.entry.host)
        if s.score > g[k]["top"].score:
            g[k]["top"] = s
    out = [{"item": v["top"], "hosts": sorted(set(v["hosts"]))} for v in g.values()]
    out.sort(key=lambda x: (-x["item"].score, -len(x["hosts"]), x["item"].entry.name))
    return out
