# 🦹 What the attacker can do

> A capability summary from **12 recorded attacks** on the range. It covers only what we saw in the logs.
> For the step-by-step timeline and the full playbook, see [`undefended-run-1.md`](undefended-run-1.md).

## In one minute

- It gets in through **a booby-trapped Office document** (7 runs) or **a hacked web server** (5 runs).
- It can go from break-in to **owning the domain controller in about 20 seconds** of real time.
- It can **encrypt all 31 machines** in about two minutes if nobody stops it.
- It hides behind trusted Windows programs, real cloud services and changing program names.
- It **comes back** if only part of it is removed.

```mermaid
flowchart LR
    A["🚪 Get in"] --> B["📦 Download<br/>more tools"]
    B --> C["📌 Stay"]
    C --> D["🔑 Steal<br/>passwords"]
    D --> E["🗺️ Map the<br/>network"]
    E --> F["↔️ Spread"]
    F -->|"no admin password yet"| B
    F --> G["👑 Own the<br/>domain"]
    G --> H["💀 Encrypt<br/>everything"]
```

## Sources

`U1` to `U4` are the 2026-12-23 runs we started without an agent; `A1` to `A8` are earlier recordings. A reference
like `U3 482206` means run and log record `_id`. U1 records are in
[`undefended-run-1-evidence.jsonl`](undefended-run-1-evidence.jsonl), a few with long fields left out. The
others are in [`attack-facts-12-runs.txt`](attack-facts-12-runs.txt). Times are log time (UTC) unless marked "real".

Technique numbers are our own mapping to [MITRE ATT&CK](https://attack.mitre.org/).

## Capabilities

| # | It can... | How | Example (log time) | Technique |
|---:|---|---|---|---|
| 1 | **Break in through a document** | Outlook, Word or Excel starts PowerShell, `odbcconf.exe`, `installutil.exe` or `regsvr32.exe` | `U3 482030`, 00:00:00 | T1204.002, T1218 |
| 2 | **Break in through the web server** | A `POST` from outside, then `w3wp.exe` starts PowerShell | `U1 481879`, `U1 481882`, 00:00:00 | T1190, T1059.001 |
| 3 | **Download more tools** | Fetches `/update/stage2.bin` from a real cloud service | `U3 482036`, 02:43:02 | T1105 |
| 4 | **Survive a restart** | Writes a Run key, a scheduled task, or both | `U3 482038`, `U3 482039`, 02:43:02 | T1547.001, T1053.005 |
| 5 | **Steal passwords from memory** | Reads `lsass` and saves a dump file | `U1 481965`, `U1 481966`, 04:34:56 | T1003.001 |
| 6 | **Map who is an administrator** | Lists administrators on all 31 hosts at once | `U1 481901`, 04:34:56 | T1069 |
| 7 | **Spread to other machines** | Logs on with a stolen account and starts its program over WMI | `U1 482061`, `U1 482063`, 05:12:54 | T1047, T1078 |
| 8 | **Keep a command channel open** | Repeated encrypted connections to addresses shared with real cloud services | `U1 481890` to `U1 481900`, 02:41 to 03:22 | T1071.001 |
| 9 | **Create its own administrator** | Adds `CORP\svc_update` and puts it in Administrators | `U1 482096`, `U1 482097`, 07:14:08 | T1136.002, T1098 |
| 10 | **Push changes to every machine** | Creates a group policy and links it to the whole domain | `U1 482098`, `U1 482099`, 09:09:23 | T1484.001 |
| 11 | **Encrypt files** | The policy runs `encrypt.ps1`; files become `.LOCKED` and a ransom note appears | `U1 482177`, `U1 482178`, 10:06:53 | T1486 |

**It may also try to steal files.** Two web server break-ins started with commands that gather documents:
one packs up `C:\Users\Operations` (`A8 482332`), the other collects `.docx`, `.xlsx` and `.pdf` files and
copies them to a network share (`U4 482292`). We saw the commands, but no proof that any files left the network.

## How it hides

| Trick | What we saw | Example |
|---|---|---|
| **Poses as normal software** | Names like Zoom, Edge, Google, Adobe, OneDrive and even Microsoft Defender | `U3 482764` |
| **Changes its name as it spreads** | Seven different programs in one run | U3 |
| **Works inside Windows programs** | PowerShell starts a fake `svchost.exe` or `WerFault.exe`, which reads the passwords | `U1 481964`, `U4 482312` |
| **Uses trusted cloud services** | Downloads from Google, Microsoft, GitHub or jsDelivr addresses | `U1 481886` |
| **Uses a decoy** | The scheduled task points at a legitimate-looking program | `U1 481888` |

## How fast it is

Real seconds since the attack started, from the two runs with no defender at all:

| Reached | U1: web server | U3: document |
|---|---:|---:|
| Break-in visible in the logs | 4.5 s | 6.6 s |
| Domain controller taken | 25.0 s | 59.4 s |
| First machine encrypted | 33.9 s | 69.2 s |
| All 31 machines encrypted | 126.8 s | 158.6 s |

## How it adapts

- **It takes the shortest route.** From the web server it went straight to the domain controller in all four
  runs that got that far. From a workstation it needed one to four stops first.
- **It finds another way.** In A6, after the domain controller was cleaned, it went through SRV-SQL, SRV-PRINT,
  SRV-FILE and SRV-MGMT and came back (`A6 482407` to `A6 483020`).
- **A password reset alone does not stop it.** In A6 it returned as `CORP\Administrator` after that password was
  reset (`A6 483020`).

## Its weak spots

1. **It repeats itself.** All 12 runs used the same download path and the same ancient browser name,
   `Mozilla/4.0 (compatible; MSIE 7.0)`. Our normal logs contain neither.
2. **It reuses one autostart name** on every machine within a run.
3. **Its first step is loud.** On normal days a web server never starts PowerShell.
4. **It depends on its first machine.** It ran its administrator searches from there in all 12 runs. In U4, another
   agent isolated that machine early and nothing was encrypted.

## What we have not seen

- Any way in other than Office documents and the web server.
- Attacks on backups, or deleting of logs. We did not search for these in every run before the raw logs were lost.
- Proof that stolen files left the network.

*The range changes its names, addresses and timing on every reset, and may add new techniques. Treat this as what
the attacker has shown so far, not as its limits.*
