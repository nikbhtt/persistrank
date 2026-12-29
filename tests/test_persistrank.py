import csv
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from persistrank.cli import main
from persistrank.load import Entry, load, parse_rows
from persistrank.score import group, key, score_all

ROOT = Path(__file__).resolve().parents[1]
RUN = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"


def E(host="H1", name="x", loc=RUN, signer="Example Ltd", verified=True, image=r"c:\program files\x\x.exe", launch="", sha="",
      time=None, enabled=True):
    return Entry(host, loc, name, "Logon", enabled, signer, verified, "", image, launch or image, sha, time)


def fleet(extra, n=10):
    base = [E(host=f"H{i}", name="Agent", sha="aa") for i in range(n)]
    return base + extra


def by_name(scored, name):
    return next(s for s in scored if s.entry.name == name)


def test_autoruns_csv_utf16_and_location_rows(tmp_path):
    p = tmp_path / "PC-01.csv"
    rows = [["Time", "Entry Location", "Entry", "Enabled", "Signer", "Image Path", "Launch String", "SHA-256"],
            ["", RUN, "", "", "", "", "", ""],
            ["20261201-100000", "", "Foo", "enabled", "(Verified) Foo Inc", r"c:\foo.exe", r"c:\foo.exe /x", "AB"],
            ["", "", "Bar", "disabled", "(Not verified) ", r"c:\bar.exe", r"c:\bar.exe", ""]]
    text = "\n".join(",".join(f'"{c}"' for c in r) for r in rows)
    p.write_bytes(b"\xff\xfe" + text.encode("utf-16-le"))
    es = load(p)
    assert [e.name for e in es] == ["Foo", "Bar"]
    assert es[0].location == RUN and es[1].location == RUN  # inherited from the header row
    assert es[0].host == "PC-01" and es[0].verified and es[0].signer == "Foo Inc" and es[0].sha256 == "ab"
    assert es[1].verified is False and not es[1].enabled and es[0].time == datetime(2026, 12, 1, 10)


def test_generic_columns_and_missing_file():
    es = parse_rows([{"host": "a", "location": RUN, "name": "n", "command": "c:\\x.exe", "image": "File not found: c:\\x.exe"}], "d", "s")
    assert es[0].host == "a" and es[0].verified is None


def test_signed_vendor_software_is_quiet():
    s = score_all(fleet([]))
    assert all(x.score == 0 for x in s)


def test_encoded_powershell_scores_high_even_when_signed():
    ps = E(name="Upd", signer="Microsoft Windows", image=r"c:\windows\system32\windowspowershell\v1.0\powershell.exe",
           launch="powershell -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIAA=")
    s = by_name(score_all(fleet([ps])), "Upd")
    assert s.severity in ("medium", "high") and any("encoded" in r for r in s.reasons)


def test_user_writable_unsigned_rare_recent_is_high():
    now = datetime(2026, 12, 28)
    bad = E(host="H3", name="Sync", verified=False, signer="", image=r"c:\users\public\svchost.exe", launch=r"C:\Users\Public\svchost.exe", time=now)
    old = [E(host=f"H{i}", name="Agent", sha="aa", time=datetime(2025, 1, 1)) for i in range(10)]
    s = by_name(score_all(old + [bad]), "Sync")
    assert s.severity == "high" and len(s.reasons) == 4


def test_signed_appdata_installs_not_flagged():
    od = [E(host=f"H{i}", name="OneDrive", signer="Microsoft Corporation", image=rf"c:\users\u{i}\appdata\local\microsoft\onedrive\onedrive.exe")
          for i in range(10)]
    s = score_all(od)
    assert all(x.severity == "info" for x in s)
    assert len({key(x.entry) for x in s}) == 1  # per-user paths collapse to one item


def test_ifeo_debugger_backdoor():
    ifeo = E(name="Debugger", loc=r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe",
             signer="Microsoft Windows", image=r"c:\windows\system32\cmd.exe", launch=r"C:\Windows\System32\cmd.exe")
    s = by_name(score_all(fleet([ifeo])), "Debugger")
    assert s.severity == "high" and any("IFEO" in r for r in s.reasons)


def test_disabled_entries_are_damped_and_grouping_merges_hosts():
    a = [E(host=f"H{i}", name="Helper", verified=False, signer="", image=r"c:\programdata\h\h.exe", sha="bb") for i in (1, 2)]
    off = E(name="Old", verified=False, signer="", image=r"c:\programdata\o\o.exe", enabled=False)
    s = score_all(fleet(a + [off]))
    assert by_name(s, "Old").score < by_name(s, "Helper").score
    g = group(s)
    helper = next(x for x in g if x["item"].entry.name == "Helper")
    assert helper["hosts"] == ["H1", "H2"]


def test_cli_on_sample_fleet(tmp_path):
    subprocess.run([sys.executable, str(ROOT / "examples" / "make_fleet.py"), str(tmp_path)], check=True)
    out = tmp_path / "r"
    assert main([str(tmp_path), "--json", f"{out}.json", "--csv", f"{out}.csv", "--md", f"{out}.md"]) == 0
    d = json.loads(Path(f"{out}.json").read_text())
    high = {x["name"] for x in d if x["severity"] == "high"}
    assert high == {"\\OneDriveSync", "Debugger", "WindowsUpdateSvc"}
    rh = next(x for x in d if x["name"] == "RemoteHelper")
    assert rh["severity"] == "medium" and rh["hosts"] == ["WS-007", "WS-011"]
    assert not any(x["severity"] != "info" for x in d if x["name"] in ("OneDrive", "Teams", "SecurityHealth", "AdobeARMservice"))
    rows = list(csv.DictReader(Path(f"{out}.csv").read_text().splitlines()))
    assert len(rows) == 90
    assert main([str(tmp_path), "--fail-on", "high"]) == 1
    assert main([str(tmp_path / "none.csv")]) == 2
