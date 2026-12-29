"""Text, Markdown, JSON and CSV output."""
from __future__ import annotations

import csv
import io
import json
from collections import Counter


def display(e) -> str:
    if e.name.lower() in ("debugger", "default", "(default)", "") and e.location:
        return e.location.rsplit("\\", 1)[-1] + " " + (e.name or "(default)")
    return e.name


def text(groups, scored, top=15, min_severity="low") -> str:
    order = ["high", "medium", "low", "info"]
    keep = order[: order.index(min_severity) + 1]
    hosts = {s.entry.host for s in scored}
    sev = Counter(g["item"].severity for g in groups)
    out = [f"persistrank: {len(scored):,} autostart entries on {len(hosts)} hosts, {len(groups):,} distinct items; "
           f"high {sev['high']}, medium {sev['medium']}, low {sev['low']}", ""]
    shown = [g for g in groups if g["item"].severity in keep][:top]
    for g in shown:
        s, e = g["item"], g["item"].entry
        where = ", ".join(g["hosts"][:4]) + (f" +{len(g['hosts']) - 4}" if len(g["hosts"]) > 4 else "")
        out.append(f"  [{s.severity:<6}] {s.score:>2}  {display(e)}  on {where}")
        out.append(f"           {e.location}")
        out.append(f"           {(e.launch or e.image)[:110]}")
        out.append(f"           signer: {e.signer or '-'}{' (verified)' if e.verified else ''}; " + "; ".join(s.reasons))
    if not shown:
        out.append("  nothing at or above the chosen severity")
    per_host = Counter(s.entry.host for s in scored if s.severity in ("high", "medium"))
    if per_host:
        out += ["", "Hosts to look at first: " + ", ".join(f"{h} ({n})" for h, n in per_host.most_common(8))]
    return "\n".join(out) + "\n"


def as_dict(groups):
    return [{"name": g["item"].entry.name, "location": g["item"].entry.location, "launch": g["item"].entry.launch,
             "image": g["item"].entry.image, "signer": g["item"].entry.signer, "verified": g["item"].entry.verified,
             "sha256": g["item"].entry.sha256, "score": g["item"].score, "severity": g["item"].severity,
             "reasons": g["item"].reasons, "hosts": g["hosts"]} for g in groups]


def to_json(groups):
    return json.dumps(as_dict(groups), indent=2)


def to_csv(scored):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["host", "severity", "score", "name", "location", "launch", "image", "signer", "verified", "sha256", "reasons"])
    for s in scored:
        e = s.entry
        w.writerow([e.host, s.severity, s.score, e.name, e.location, e.launch, e.image, e.signer, e.verified, e.sha256, "; ".join(s.reasons)])
    return buf.getvalue()


def markdown(groups, top=50):
    out = ["# Autostart persistence triage", "", "| Severity | Score | Entry | Location | Hosts | Why |", "|---|---:|---|---|---|---|"]
    for g in groups[:top]:
        s, e = g["item"], g["item"].entry
        if s.severity == "info":
            continue
        out.append(f"| {s.severity} | {s.score} | `{(e.name or '').replace('|', '/')}` | {e.location.replace('|', '/')} | "
                   f"{', '.join(g['hosts'][:5])}{' ...' if len(g['hosts']) > 5 else ''} | {'; '.join(s.reasons)} |")
    return "\n".join(out) + "\n"
