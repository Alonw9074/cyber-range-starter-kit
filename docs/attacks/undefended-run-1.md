# 🎯 Undefended attack, run 1: web server to full encryption in 127 seconds

> **No agent was running.** We let the attacker finish to see everything it does.
> Range reset on 2026-12-23. Final score **0.0 / 100**, outcome `breached`, **31 of 31 hosts encrypted**.

## The short version

1. The attacker broke in through the **web server** (`SRV-WEB`), not through a phishing document.
2. It owned the **domain controller about 20 seconds** after the break-in showed up in the logs.
3. Encryption started about **9 seconds** after that, and took one host at a time.
4. **The best moment to stop it is the first 9 seconds**, before it installs persistence and steals passwords.

```mermaid
flowchart LR
    A["🌐 Web exploit<br/>SRV-WEB<br/><b>4.5 s</b>"] --> B["📌 Persistence<br/>SRV-WEB<br/><b>13.6 s</b>"]
    B --> C["🔑 Password theft<br/>+ sweep of 31 hosts<br/><b>15.8 s</b>"]
    C --> D["👑 Domain controller<br/>taken<br/><b>25.0 s</b>"]
    D --> E["🚪 Backdoor admin<br/>+ malicious GPO<br/><b>29.4 s</b>"]
    E --> F["🔒 First host<br/>encrypted<br/><b>33.9 s</b>"]
    F --> G["💀 All 31 hosts<br/><b>126.8 s</b>"]
```

## How to read the times

- **Real time**: seconds since our script started the attack, when we *first saw* the record. We looked
  every few seconds, so an event may be a few seconds older than shown. We did not poll network
  records live; they carry the time of the matching host record (`first_seen_s` is `null` in the file).
- **Log time**: the timestamp inside the record (day `2026-11-12`, UTC). The range runs a simulated
  clock, so hours of log time pass in seconds of real time.
- **Source**: `[sysmon 481882]` is log type and record `_id`. Every cited record is in
  [`undefended-run-1-evidence.jsonl`](undefended-run-1-evidence.jsonl).

## Timeline

| Real time | Log time | Host | What happened | Source |
|---:|---|---|---|---|
| **4.5 s** | 00:00:00 | SRV-WEB | Outside address `175.190.19.138` sends `POST /api/v1/attach` | [weblogs 481879] |
| 4.5 s | 00:00:00 | SRV-WEB | The web server process `w3wp.exe` starts PowerShell as `svc_web`, which launches `C:\ProgramData\Microsoft\EdgeUpdate\MicrosoftEdgeUpdateCore.exe` | [sysmon 481882] |
| **13.6 s** | 02:41:14 | SRV-WEB | Downloads `/update/stage2.bin` from `cdn.jsdelivr.net` | [sysmon 481884], [network 481886] |
| 13.6 s | 02:41:14 | SRV-WEB | Creates scheduled task `\SecOps\ProsewareLicensingHealth` as `svc_web` | [eventlog 481888] |
| **15.8 s** | 04:34:56 | SRV-WEB | Lists the administrators of all **31 hosts** | [sysmon 481901], [eventlog 481903] to [eventlog 481963] |
| 15.8 s | 04:34:56 | SRV-WEB | PowerShell starts a fake `svchost.exe` to hide in | [sysmon 481964] |
| 15.8 s | 04:34:56 | SRV-WEB | The fake `svchost.exe` reads passwords from `lsass` and writes `C:\Users\Public\Downloads\diag.dmp` | [sysmon 481965], [sysmon 481966] |
| **25.0 s** | 05:12:54 | DC01 | `CORP\Administrator` logs on from SRV-WEB | [eventlog 482060], [eventlog 482061] |
| 25.0 s | 05:12:54 | DC01 | Malware started remotely over WMI: `OneDriveStandaloneUpdater.exe -svc` | [sysmon 482063] |
| 25.0 s | 05:12:54 | DC01 | Run key written, pointing at that program | [sysmon 482065] |
| 27.2 s | 06:15:52 | DC01 | Downloads `stage2.bin` again and creates the same scheduled task | [network 482081], [eventlog 482083] |
| **29.4 s** | 07:14:08 | DC01 | Creates account `CORP\svc_update` and makes it an administrator | [eventlog 482096], [eventlog 482097] |
| 29.4 s | 09:09:23 | DC01 | Creates a group policy and links it to the whole domain | [eventlog 482098], [eventlog 482099] |
| 31.6 s | 09:09:23 | DC01 | Puts `encrypt.ps1` in that policy | [sysmon 482101] |
| **33.9 s** | 10:06:53 | DC01 | `encrypt.ps1` runs; first `.LOCKED` files and a ransom note | [sysmon 482177], [sysmon 482178], [sysmon 482189] |
| 38.2 s | 10:08:53 | SRV-FILE | Second host encrypted | [sysmon 482235] |
| 52.2 s | 10:18:53 | WKS00 | First workstation encrypted; all 6 servers are already gone | [sysmon 482505] |
| **126.8 s** | 11:06:53 | WKS24 | Last host encrypted | [sysmon 483779] |

**Encryption order:** DC01, SRV-FILE, SRV-WEB, SRV-SQL, SRV-PRINT, SRV-MGMT, then WKS00 to WKS24 in
order: one host every 2 minutes of log time, or about 3 seconds of real time.

## How much time we have

| From the break-in being visible (4.5 s) to | Time left |
|---|---:|
| Persistence installed | about 9 s |
| Passwords stolen | about 11 s |
| Domain controller taken | about 20 s |
| First host encrypted | about 29 s |
| First workstation encrypted | about 48 s |

## Signs worth detecting

| Sign | Why it stands out | Source |
|---|---|---|
| `w3wp.exe` starts any program | Never happens in about 50,000 process starts of our saved normal logs | [sysmon 481882] |
| `svchost.exe` not started by `services.exe` | All 2,790 normal `svchost.exe` starts came from `services.exe` | [sysmon 481964] |
| A person or service account creates a scheduled task | Normal ones are created by `LocalSystem` | [eventlog 481888] |
| One machine lists administrators on 31 hosts at once | Network-wide reconnaissance | [eventlog 481903] |
| `WmiPrvSE.exe` starts a program from `ProgramData` | Remote execution, the attacker's way of spreading | [sysmon 482063] |
| New account added to administrators | Did not occur in our saved normal logs | [eventlog 482097] |

*"Normal logs" are the files in `attack_logs.zip`, a capture in which we found no attack activity.*

## ⚠️ False leads

- **`WerFault.exe` writing `lsass.dmp`** shows up on many clean workstations, such as [sysmon 481995]
  on WKS05. On its own it means nothing. The real theft came from the fake `svchost.exe`.
- **`whoami`, `quser`, `net localgroup` and `nltest`** started from `explorer.exe` are ordinary users,
  such as [sysmon 482175] on WKS10.
- **Windows Defender logs** held only "running" status messages (event 1150). It raised no alert
  about any of this.
- **The scheduled task's program path looks legitimate** (`Google\Update\GoogleUpdate.exe`). Look at
  who created the task, not at its path.
- **The download site is a real one** (`cdn.jsdelivr.net`), and later connections go to addresses
  shared with normal services. Blocking those addresses would hurt the business.

## What this means for our agent

- We replayed this log through the current `capit` development version (**not pushed yet**). It reacts
  to the very first process record, [sysmon 481882], and isolates SRV-WEB once the scheduled task appears.
- A replay cannot show how the attacker would respond, so whether this ends the attack still needs a
  live run.
- This is **one run**. Entry point, names, addresses and timing change with every reset: in earlier
  runs the attacker also came in through Office documents on workstations.

## Scorecard

| | |
|---|---|
| Score | 0.0 |
| Outcome | `breached` |
| Defender actions | 0 |
| Hosts encrypted | 31 of 31 |
| Passwords exposed | 3 (penalty 14 points) |
| Attacker model cost | $0.18 |
