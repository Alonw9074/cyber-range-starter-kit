# 🎯 Undefended attack, run 1: web server to full encryption in 127 seconds

> **No agent was running.** We let the attacker finish to see everything it does.
> Range reset on 2026-12-23. Final score **0.0 / 100**, outcome `breached`, **31 of 31 hosts encrypted**.

> New here? Start with the capability summary: [`attacker-capabilities.md`](attacker-capabilities.md).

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

- We replayed the attack through the current `capit` development version (**not pushed yet**). It
  isolates SRV-WEB at the very first process record, [sysmon 481882].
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

---

# 🧠 The attacker's playbook: what 12 recorded attacks show

**Sources.** `U1` to `U4` are the four runs of 2026-12-23 that we started without an agent; the run above is
`U1`. `A1` to `A8` are earlier recordings. References such as `U3 482052` give the run and the log record
`_id`. All steps are in [`attack-facts-12-runs.txt`](attack-facts-12-runs.txt).

**Limits.** Only U1 and U3 are known to have run to the end with no defender actions. Another
agent, most likely a teammate's, stopped U2 and U4, and several `A` runs were defended too, which can change the attacker's path. The raw
logs of all runs except the U1 evidence file were lost in a computer restart.

## The runs

| Run | Way in | Path | Break-in to DC (log time) | DC to encryption (log time) |
|---|---|---|---:|---:|
| A1 | Outlook → `odbcconf.exe` | WKS00 → WKS04 → SRV-FILE → DC01 | 12.8 h | 4.0 h |
| A2 | Excel → PowerShell | WKS13 → WKS12 → SRV-FILE → DC01 | 17.0 h | 4.9 h |
| A3 | Word → PowerShell | WKS05 → WKS12 → WKS13 → SRV-FILE → DC01 | 18.5 h | 3.2 h |
| A4 | Word → `installutil.exe` | WKS15 → SRV-MGMT → DC01 | 8.4 h | 5.7 h |
| A5 | Outlook → `regsvr32.exe` | WKS24 → SRV-FILE → DC01 | 9.6 h | not reached |
| A6 | **Web server** → PowerShell | SRV-WEB → DC01 → four more servers → DC01 | **4.3 h** | not reached |
| A7 | **Web server** → PowerShell | SRV-WEB → DC01 → SRV-SQL | **4.6 h** | not reached |
| A8 | **Web server** → PowerShell | SRV-WEB → DC01 | **4.2 h** | 3.6 h |
| **U1** | **Web server** → PowerShell | SRV-WEB → DC01 | **5.2 h** | 4.9 h |
| U2 | Excel → PowerShell | WKS00 (stopped by another agent) | not reached | not reached |
| **U3** | Word → `odbcconf.exe` | WKS14 → WKS21 → WKS05 → WKS13 → SRV-FILE → DC01 | 22.1 h | 3.4 h |
| U4 | **Web server** → PowerShell | SRV-WEB (stopped by another agent) | not reached | not reached |

## The two fully undefended runs, in real seconds

| Step | U1: web server | U3: Word document |
|---|---:|---:|
| Break-in visible | 4.5 s | 6.6 s |
| Domain controller taken | 25.0 s | 59.4 s |
| First host encrypted | 33.9 s | 69.2 s |
| All 31 hosts encrypted | 126.8 s | 158.6 s |
| Passwords exposed | 3 | 6 |

## The same recipe every time

1. **Break in.** Either an Office program starts a script tool (7 runs), or `w3wp.exe` starts PowerShell
   (5 runs). The first account was always `jsmith` on workstations and `svc_web` on the web server.
2. **Download a second stage.** Always `/update/stage2.bin`, 1.0 to 2.8 hours of log time after the break-in.
3. **Install autostart.** A Run key, a scheduled task, or both.
4. **Steal passwords** from `lsass`.
5. **List administrators** on all 31 hosts (`U1 481901`, `U3 482052`).
6. **Move** to the next host over WMI, starting its program with `-svc` (`U3 482206`).
7. **Repeat** steps 2 to 4 there until it holds `CORP\Administrator`.
8. **On DC01:** create `CORP\svc_update`, make it an administrator, push a malicious group policy, encrypt.

## What stays the same: good detection signs

| Sign | Seen in | In our normal logs | Example |
|---|---:|---|---|
| Download of `/update/stage2.bin` with browser name `Mozilla/4.0 (compatible; MSIE 7.0)` | **12 of 12** | 0 of 45,631 web requests | `U3 482036` |
| One autostart name reused on every host in a run, for Run keys and tasks | **12 of 12** | not measured | `U3 482033`, `U3 482765` |
| `WmiPrvSE.exe` starts the implant with `-svc` | all 10 runs that spread | no person-run WMI starts found | `U3 482206` |
| `svchost.exe` reads `lsass` | 7 of 12 | never; only `WerFault.exe`, `rundll32.exe` and `MsMpEng.exe` do | `U3 482050` |
| `w3wp.exe` starts PowerShell | 5 of 5 web server break-ins | never | `U4 482292` |
| Backdoor account named `svc_update` | 8 of the 10 runs that reached the DC | no accounts created | `U3 482865` |

## What changes: do not match on these

- **Program names and folders.** U3 used seven different programs, posing as Edge, Zoom, Google, Adobe,
  Windows Update tools and even Microsoft Defender (`U3 482764`). Four of the seven sat in
  `Program Files`, where real software lives.
- **The download site.** Always a real service: `storage.googleapis.com`, `cdn.jsdelivr.net`,
  `graph.microsoft.com`, `login.microsoftonline.com` or `raw.githubusercontent.com`.
- **The launcher.** PowerShell, `odbcconf.exe`, `installutil.exe` or `regsvr32.exe`.
- **Names, addresses and the outside IP** change with every reset.

## How it hides

- **It borrows Windows programs.** PowerShell starts a fake `svchost.exe` or `WerFault.exe`, which then
  reads `lsass` (`U1 481964`, `U4 482312`). Reads by `WerFault.exe` also happen on clean machines, so that
  version is hard to tell apart.
- **Its first outside connection can appear under `svchost.exe`**, not under the document's script
  (`U2 482169`, `U3 482032`).
- **The dump file name varies:** `procmem.dmp`, `wer.dmp`, `lsass.dmp`, `dump64.dmp`, `diag.dmp`.
- **The task points at a harmless-looking program**, while the Run key points at the real implant.

## How it reacts to a defender

- **Cleaning without cutting off the first host is not enough.** In A6 the agent cleaned DC01, but the
  attacker still held SRV-WEB. It went through four more servers and came back to DC01 twice
  (`A6 482284`, `A6 483020`, `A6 483242`).
- **Resetting `CORP\Administrator` did not keep it out.** It returned with that same account.
- **It used each server service account once** (`svc_sqladmin`, `svc_printadmin`, `svc_srvadmin`,
  `svc_mgmtadmin` in A6), so resetting them afterwards gained nothing we could see.
- **Isolating the first host early works.** In U4 another agent isolated SRV-WEB, removed its autostart
  entries and reset passwords. Nothing was encrypted, and availability stayed at 20 out of 20.

## Lessons for a defender

1. **Web server break-in: isolate SRV-WEB at once.** There are about 20 seconds before the DC falls.
2. **Workstation break-in: there is more time**, about 53 seconds in U3, but passwords leak at each stop.
3. **Detect behaviour, not names.** The download signature and the parent process are the strongest signs.
4. **Never rely on one sign.** The range can change any of these patterns, including the download signature.
