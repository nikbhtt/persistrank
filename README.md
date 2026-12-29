# persistrank

[![CI](https://github.com/nikbhtt/persistrank/actions/workflows/ci.yml/badge.svg)](https://github.com/nikbhtt/persistrank/actions/workflows/ci.yml)

Triage Windows persistence across many machines. Feed it the Sysinternals Autoruns exports from your fleet and it ranks the handful of autostart entries worth an analyst's time out of the thousands that are just OneDrive, Teams and driver helpers.

During an incident, or a "was anything left behind?" check after one, responders collect Autoruns from every host and then face hundreds of rows per machine. Most persistence that matters stands out for the same few reasons. It's unsigned, it runs from a folder any user can write to, it launches hidden or encoded PowerShell, it sits in a location that is almost never legitimate (an IFEO debugger, Winlogon, AppInit), it exists on one machine out of a hundred, or it appeared last week. persistrank scores those traits, compares items across the fleet, and gives you a short list per host.

## What it scores

| Points | Trait |
|---:|---|
| 3 | unsigned, or signature not verified |
| 3 | runs from a user-writable folder (`AppData`, `Users\Public`, `ProgramData`, `Temp`...); only 1 point if it's signed, because per-user installers such as OneDrive and Teams live there |
| 4 | encoded or download-and-run PowerShell (`-enc`, `FromBase64String`, `IEX`, `DownloadString`, `-w hidden`) |
| 2 | launched through a script host or LOLBin (`mshta`, `rundll32`, `regsvr32`, `wscript`, `certutil`, `bitsadmin`...) |
| 2 | URL or UNC path in the launch string |
| 4 | IFEO debugger pointing to a shell (the sticky-keys backdoor) |
| 2 | rarely legitimate location (Winlogon, IFEO, AppInit_DLLs, WMI, LSA packages, BootExecute...) |
| 2 | rare in the fleet: on `--rare-hosts` hosts or fewer, in fleets of 5+ hosts |
| 2 | created in the last `--recent-days` days of the collection |
| 1 | script file used directly as an autostart, or target file missing |

Microsoft-signed system components lose 3 points unless a strong trait (encoded PowerShell, URL, user-writable path, IFEO hijack) is present, and disabled entries lose 3. A score of 8 or more is **high**, 5-7 **medium** and 3-4 **low**. The same item on many hosts (matched by SHA-256, or by launch string with user names normalised) is shown once with its host list.

## Usage

Collect on each host with `autorunsc64.exe -a * -c -h -s -nobanner > HOSTNAME.csv` (UTF-16 output is fine), put the files in one folder and run:

```bash
pip install "git+https://github.com/nikbhtt/persistrank"
persistrank collected/ --md triage.md --json triage.json --csv all_entries.csv --fail-on high
```

The host name comes from a `Host`/`ComputerName` column when present, otherwise from the file name. A generic CSV with `host, location, name, command, image, signer, verified, sha256, created` columns works too, for scheduled-task or service exports from other tools.

## Sample run

`examples/make_fleet.py` writes Autoruns-format exports for 12 workstations, all running the same normal software. Four planted entries look like real persistence:
- a hidden, encoded PowerShell Run key named like a Windows component;
- a fake `\OneDriveSync` task running an unsigned `svchost.exe` from `C:\Users\Public`;
- a sticky-keys IFEO debugger;
- an unsigned remote-access service in `ProgramData` on two hosts.

```text
$ python examples/make_fleet.py fleet
$ persistrank fleet
persistrank: 90 autostart entries on 12 hosts, 12 distinct items; high 3, medium 1, low 0

  [high  ] 10  sethc.exe Debugger  on WS-009
           HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe
           C:\Windows\System32\cmd.exe
           signer: Microsoft Windows (verified); IFEO debugger hijack to a shell (accessibility-tool backdoor); rarely legitimate location (sethc.exe); only on 1 of 12 hosts; created in the last 14 days
  [high  ] 10  \OneDriveSync  on WS-004
           Task Scheduler
           C:\Users\Public\svchost.exe -k netsvcs
           signer: -; unsigned or signature not verified; runs from a user-writable folder; only on 1 of 12 hosts; created in the last 14 days
  [high  ]  8  WindowsUpdateSvc  on WS-004
           HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
           powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB
           signer: Microsoft Windows (verified); encoded or download-and-run PowerShell; only on 1 of 12 hosts; created in the last 14 days
  [medium]  6  RemoteHelper  on WS-007, WS-011
           HKLM\System\CurrentControlSet\Services
           "C:\ProgramData\rh\rh.exe" --listen 0.0.0.0:4899
           signer: -; unsigned or signature not verified; runs from a user-writable folder

Hosts to look at first: WS-004 (2), WS-009 (1), WS-007 (1), WS-011 (1)
```

All 85 ordinary entries (signed system tools, OneDrive, Teams, Google Update, Adobe, a VPN agent, and a disabled printer tool whose file is gone) score as info and stay out of the way.

## Limits

- This is a triage aid that ranks entries for a person to review. It doesn't decide whether something is malicious and it doesn't remove anything.
- Signature status comes from Autoruns (`-s`). If you collect without it, every entry counts as unverified, so collect with it.
- Rarity needs a fleet. With fewer than 5 hosts the rarity points are switched off.
- Name-based tricks (a task called "OneDriveSync") aren't scored directly. They're caught through the path, signer and rarity signals instead.

## Development

```bash
pip install -e ".[dev]"
pytest -q   # 9 tests
```

MIT licence.
