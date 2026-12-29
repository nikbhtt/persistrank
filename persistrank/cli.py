"""persistrank command line."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import report
from .load import load_paths
from .score import group, score_all


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="persistrank", description="Rank Windows autostart entries from Autoruns CSV exports across many hosts.")
    ap.add_argument("paths", nargs="+", help="autorunsc -c CSV files (one per host, named after the host) or folders of them")
    ap.add_argument("--rare-hosts", type=int, default=1, help="an item on this many hosts or fewer counts as rare (fleets of 5+ hosts)")
    ap.add_argument("--recent-days", type=int, default=14)
    ap.add_argument("--top", type=int, default=15)
    ap.add_argument("--min-severity", choices=["high", "medium", "low", "info"], default="medium")
    ap.add_argument("--md"); ap.add_argument("--json"); ap.add_argument("--csv", help="every entry with its score, one row per host")
    ap.add_argument("--fail-on", choices=["high", "medium", "never"], default="never")
    a = ap.parse_args(argv)
    try:
        entries = load_paths(a.paths)
    except (OSError, UnicodeError) as e:
        print(f"persistrank: {e}", file=sys.stderr)
        return 2
    if not entries:
        print("persistrank: no autostart entries found", file=sys.stderr)
        return 2
    scored = score_all(entries, a.rare_hosts, a.recent_days)
    groups = group(scored)
    print(report.text(groups, scored, a.top, a.min_severity))
    for path, content in ((a.md, lambda: report.markdown(groups)), (a.json, lambda: report.to_json(groups)), (a.csv, lambda: report.to_csv(scored))):
        if path:
            Path(path).write_text(content(), encoding="utf-8")
    levels = {"high": ("high",), "medium": ("high", "medium")}
    if a.fail_on != "never" and any(g["item"].severity in levels[a.fail_on] for g in groups):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
