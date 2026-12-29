"""Write synthetic Autoruns CSV exports (autorunsc -a * -c -h -s format) for a 12-host fleet.

Most entries are ordinary signed software; a few planted ones look like real persistence:
an encoded PowerShell Run key, a fake 'OneDriveSync' task running from C:\\Users\\Public,
a sticky-keys IFEO debugger, and an unsigned service from ProgramData on two hosts.

Usage: python examples/make_fleet.py OUTDIR
"""
import csv
import re
import hashlib
import sys
from pathlib import Path

COLS = ["Time", "Entry Location", "Entry", "Enabled", "Category", "Profile", "Description", "Signer", "Company",
        "Image Path", "Version", "Launch String", "MD5", "SHA-1", "PESHA-1", "PESHA-256", "SHA-256", "IMP"]
RUN = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
HKCU_RUN = r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
TASKS = "Task Scheduler"
SVC = r"HKLM\System\CurrentControlSet\Services"
IFEO = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"


def h(s):
    return hashlib.sha256(s.encode()).hexdigest()


def row(time, loc, entry, cat, signer, company, image, launch, desc="", enabled="enabled"):
    return {"Time": time, "Entry Location": loc, "Entry": entry, "Enabled": enabled, "Category": cat, "Profile": "System-wide",
            "Description": desc, "Signer": signer, "Company": company, "Image Path": image, "Version": "1.0",
            "Launch String": launch, "SHA-256": h(re.sub(r"users\\[^\\]+", "users", image)) if image and not image.startswith("File not found") else ""}


def baseline(user):
    ms = "(Verified) Microsoft Windows"
    return [
        row("20250310-090000", RUN, "SecurityHealth", "Logon", ms, "Microsoft Corporation", r"c:\windows\system32\securityhealthsystray.exe",
            r"%windir%\system32\SecurityHealthSystray.exe"),
        row("20250310-090000", HKCU_RUN, "OneDrive", "Logon", "(Verified) Microsoft Corporation", "Microsoft Corporation",
            rf"c:\users\{user}\appdata\local\microsoft\onedrive\onedrive.exe", rf'"C:\Users\{user}\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background'),
        row("20250402-101500", TASKS, r"\GoogleUpdateTaskMachineUA", "Tasks", "(Verified) Google LLC", "Google LLC",
            r"c:\program files (x86)\google\update\googleupdate.exe", r'"C:\Program Files (x86)\Google\Update\GoogleUpdate.exe" /ua /installsource scheduler'),
        row("20250115-080000", SVC, "AdobeARMservice", "Services", "(Verified) Adobe Inc.", "Adobe Inc.",
            r"c:\program files (x86)\common files\adobe\arm\1.0\armsvc.exe", r'"C:\Program Files (x86)\Common Files\Adobe\ARM\1.0\armsvc.exe"'),
        row("20250310-090000", TASKS, r"\Microsoft\Windows\Defrag\ScheduledDefrag", "Tasks", ms, "Microsoft Corporation",
            r"c:\windows\system32\defrag.exe", r"%windir%\system32\defrag.exe -c -h -o -$"),
        row("20250601-120000", HKCU_RUN, "Teams", "Logon", "(Verified) Microsoft Corporation", "Microsoft Corporation",
            rf"c:\users\{user}\appdata\local\microsoft\teams\update.exe", rf'"C:\Users\{user}\AppData\Local\Microsoft\Teams\Update.exe" --processStart "Teams.exe"'),
        row("20250820-140000", SVC, "VendorVpnAgent", "Services", "(Verified) Example VPN Ltd", "Example VPN Ltd",
            r"c:\program files\examplevpn\agent.exe", r'"C:\Program Files\ExampleVPN\agent.exe" --service'),
    ]


def main(out):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    for i in range(1, 13):
        host = f"WS-{i:03d}"
        user = f"user{i:02d}"
        rows = baseline(user)
        if i == 4:
            rows.append(row("20261226-221400", HKCU_RUN, "WindowsUpdateSvc", "Logon", "(Verified) Microsoft Windows", "Microsoft Corporation",
                            r"c:\windows\system32\windowspowershell\v1.0\powershell.exe",
                            "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"))
            rows.append(row("20261226-221900", TASKS, r"\OneDriveSync", "Tasks", "(Not verified) ", "", r"c:\users\public\svchost.exe",
                            r"C:\Users\Public\svchost.exe -k netsvcs"))
        if i == 9:
            rows.append(row("20261219-031000", IFEO + r"\sethc.exe", "Debugger", "Image Hijacks", "(Verified) Microsoft Windows",
                            "Microsoft Corporation", r"c:\windows\system32\cmd.exe", r"C:\Windows\System32\cmd.exe"))
        if i in (7, 11):
            rows.append(row("20261118-090000", SVC, "RemoteHelper", "Services", "(Not verified) ", "", r"c:\programdata\rh\rh.exe",
                            r'"C:\ProgramData\rh\rh.exe" --listen 0.0.0.0:4899'))
        if i == 2:
            rows.append(row("20240301-100000", RUN, "OldPrinterTool", "Logon", "", "", r"File not found: C:\Program Files\PrintTool\pt.exe",
                            r"C:\Program Files\PrintTool\pt.exe", enabled="disabled"))
        with open(out / f"{host}.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, COLS)
            w.writeheader()
            for r in rows:
                w.writerow(r)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "examples/out")
