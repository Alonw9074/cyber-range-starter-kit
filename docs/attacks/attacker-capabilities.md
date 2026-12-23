# 🦹 What the attacker can do

> A capability summary from **38 recorded attacks** on the range. It covers only what we saw in the logs.
> For the step-by-step timeline and the full playbook, see [`undefended-run-1.md`](undefended-run-1.md).

## In one minute

- It gets in through **a booby-trapped Office document** (21 runs) or **a hacked web server** (17 runs).
- It can go from break-in to **owning the domain controller in about 20 seconds** of real time.
- It can **encrypt all 31 machines** in about two minutes if nobody stops it.
- It hides behind trusted Windows programs, real cloud services and changing program names.
- It **comes back** if only part of it is removed, but **gives up at once** if its first machine is cleaned or cut off in time.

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

`U1` to `U4` are the 2026-12-23 runs we started without an agent; `A1` to `A8` are earlier recordings.
`L1` to `L26` (without 18 and 22) are live runs of our agent on 2026-12-23, and `O1` is a run by another agent that day. A reference
like `U3 482206` means run and log record `_id`. U1 records are in
[`undefended-run-1-evidence.jsonl`](undefended-run-1-evidence.jsonl), a few with long fields left out. The
others are in [`attack-facts.txt`](attack-facts.txt). Times are log time (UTC) unless marked "real".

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

**It may also try to steal files.** Five break-ins started with a command that
gathers documents and sends them to a network share:

| Run | Command | Source |
|---|---|---|
| A8, web server | Packs up `C:\Users\Operations` | `A8 482332` |
| U4, web server | Copies `.docx`, `.xlsx` and `.pdf` files from `C:\Users\Exec` | `U4 482292` |
| L3, web server | Packs `C:\Users\Exec` into `\\svc-stage01\sync$\exec.zip` | `L3 482347`, 00:00:00 |
| O1, Excel | Packs `C:\Users\Finance` into `\\ops-stage03\sync$\finance.zip` | `O1 481914`, 00:00:00 |
| L4, Excel | Packs `C:\Users\Legal` into `\\ops-stage04\sync$\legal.zip` | `L4 481985`, 00:00:00 |

We saw the commands, but no proof that any files left the network.

## How it hides

| Trick | What we saw | Example |
|---|---|---|
| **Poses as normal software** | Names like Zoom, Edge, Google, Adobe, OneDrive and even Microsoft Defender | `U3 482764` |
| **Changes its name as it spreads** | Seven different programs in one run | U3 |
| **Works inside Windows programs** | PowerShell starts a fake `svchost.exe` or `WerFault.exe`, which reads the passwords | `U1 481964`, `U4 482312` |
| **Uses trusted cloud services** | Downloads from Google, Microsoft, GitHub or jsDelivr addresses | `U1 481886` |
| **Uses a decoy** | The scheduled task points at a legitimate-looking program | `U1 481888` |

## Whose passwords it steals

**It steals the passwords of whoever is logged on to the machine.** The team member working on `first_try_with_db`
noticed this first, and our data agrees:

- **SRV-WEB is the jackpot.** `Administrator` was logged on there all four times we looked (`L3`, `L6`, `L7`, `L8`), along with one or
  two server admins such as `svc_appadmin`. That fits
  how it can jump from the web server straight to the domain controller, and the 3 stolen passwords in U1.
- **An ordinary workstation gives less.** In O1 it got 3: the accounts `svossen` and `mkumar2`, plus the server admin
  account `svc_printadmin`. The 8-point penalty matches two users and one server admin.
- **A reset afterwards does not win the points back.** In O1 two of the three were reset, and all three still counted.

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
- **It puts back what you remove.** If its program is still running, a deleted Run key returns in the next step
  (`L4 481988`, then `L4 481993`).
- **A password reset alone does not stop it.** In A6 it returned as `CORP\Administrator` after that password was
  reset (`A6 483020`).

## What stops it

Every run but L4 ended before any password was stolen:

| Run | Way in | What our agent did | Score | Run length |
|---|---|---|---:|---:|
| L1 | Word on WKS06 | Killed the script, removed the Run key; **no isolation** | 99.7 | 13 s |
| L2 | Excel on WKS20 | Killed the script, removed the Run key; **no isolation** | 99.8 | 11 s |
| L3 | **Web server** | **Isolated SRV-WEB** and killed the PowerShell it started | 99.9 | 8 s |
| L4 | Excel on WKS07 | The same cleaning, but too late; isolated one step later | **92.5** | 22 s |
| L5 | Excel on WKS21 | Killed the script, removed the Run key; **no isolation** | 99.7 | 11 s |
| L6 | **Web server** | **Isolated SRV-WEB** and killed the PowerShell it started | 99.9 | 7 s |
| L7 | **Web server** | **Isolated SRV-WEB** and killed the PowerShell it started | 99.8 | 9 s |
| L8 | **Web server** | **Isolated SRV-WEB** and killed the PowerShell it started | 99.9 | 10 s |
| L9 | Outlook on WKS01 | Killed the script, removed the Run key; **no isolation** | 99.8 | 12 s |
| L10 | **Web server** | **Isolated SRV-WEB** and killed the PowerShell it started | 99.7 | 9 s |

**Practice runs with a head start.** Here our agent was started late on purpose, to see how a partial breach plays out:

| Run | Attacker had reached | Passwords lost | Result | Score |
|---|---|---:|---|---:|
| L11 | A second workstation, 25.5 s in | 4 | Evicted | 81.9 |
| L12 | Two more workstations and SRV-FILE, 43.9 s in | 8 | Evicted | 64.6 |
| L13 | WKS00, SRV-WEB and DC01, 53.2 s in | 6 | **Breached**, 5 hosts encrypted | 25.1 |
| L14 | SRV-WEB and DC01, 25.6 s in | 2 | **Evicted**, nothing encrypted | 81.3 |
| L15 | WKS19, SRV-SQL and DC01, 45.5 s in | 6 | **Breached**, 2 hosts encrypted | 30.6 |
| L16 | SRV-PRINT and DC01, 37.5 s in | 4 | **Breached**, 1 host encrypted | 36.7 |
| L17 | SRV-WEB and DC01, 26.2 s in | 3 | **Evicted**, nothing encrypted | 83.4 |
| L19 | SRV-WEB and DC01, own administrator made, 32.1 s in | 2 | **Breached**, 2 hosts encrypted | 41.5 |
| L20 | WKS03, SRV-FILE and DC01, own administrator made, 45.5 s in | 6 | **Breached**, 1 host encrypted | 31.8 |
| L21 | SRV-WEB and DC01, own administrator made, 30.5 s in; DC01 isolated first | 3 | **Breached**, 2 hosts encrypted | 36.4 |
| L22 | Encryption running, 53.6 s in; attack ran past midnight | 5 | **Breached**, 2 hosts encrypted | 31.4 |
| L24 | SRV-WEB and DC01, 28.9 s in | 3 | Evicted, nothing encrypted | 83.3 |
| L25 | SRV-WEB and DC01, 28.7 s in | 2 | **Breached**, 2 hosts encrypted | 40.8 |
| L26 | SRV-WEB and DC01, own administrator made, 25.3 s in | 3 | Evicted, nothing encrypted | 83.4 |

- **Once DC01 is taken, only seconds are left.** In L13 the policy that spreads the ransomware was linked
  (`L13 485615`) within seconds of our agent's start. It cleaned all four machines, but the script still ran (`L13 485704`).
- **Losing DC01 is not always the end.** In L14 the attacker had run its program there (`L14 485369`) and made its own
  administrator account (`L14 485398`), but had not yet linked a group policy. Cleaning DC01 and isolating SRV-WEB ended it.
- **The linked group policy is the point of no return.** L13, L15, L16, L19 to L22 and L25 were lost after it appeared (`L15 485687`,
  `L16 485500`), although every infected machine had been cleaned. In L14 and L17 it never appeared, and we won.
- **Isolating the remaining machines at once limits the damage.** Servers first saved all but SRV-FILE in L15
  (`L15 485741`) and everything but DC01 in L16.
- **Cleaning DC01 does not always stop it.** L24 and L25 began alike: SRV-WEB and DC01 held, own administrator made, and our
  agent cleaned both in its first round. L24 ended there, and so did L26 from the same position (`L26 485477`). In L25 the policy was linked one hour of range time after the account was made (`L25 485381`,
  `L25 485384`), roughly while our first round was still running. That round took 5.4 s, against 4.2 s in L24. Our agent
  only saw the link two rounds later, so the logs do not show whether it came just before or just after the cleaning.
- **An attack can run past midnight.** L22 made its administrator account at 00:29 on the second day (`L22 485963`). Our agent
  took that day for the first and could not see the earlier break-in. Fixed: the attack day is now the day after the last full one.
- **Isolating DC01 first did not save L21.** The agent did so in its first round, but SRV-FILE was encrypted too (`L21 485470`).
- **Its own administrator account means encryption is seconds away.** We started at that moment in L19 (`L19 485108`) and
  L20 (`L20 485756`); by our first look DC01 was already being encrypted.
- **The order adapts to what is still online.** With the servers isolated in L19, WKS20 was hit second (`L19 485270`).
- **Servers are encrypted before workstations:** DC01, then SRV-FILE, SRV-SQL, SRV-PRINT and SRV-MGMT
  (`L13 485757`, `L13 485809`, `L13 485863`, `L13 485928`). SRV-WEB was spared because we had isolated it.
- **Stolen passwords are the main cost of a late eviction:** 8 points in L11 and the maximum of 25 in L12.

**L4 shows what happens when cleaning comes late.** The attacker wrote its Run key again and added a scheduled task in
its next step (`L4 481993`, `L4 481994`, 03:19:50). It then read `lsass` (`L4 482007`, 04:08:44) and got 2 passwords.
Our agent had stalled twice for about 5 seconds on lost network name lookups, which has since been fixed.

**Blocking the attacker's address does not help.** In O2, a web server attack defended by another agent, isolating
SRV-WEB and killing the process were judged effective, but blocking `141.164.66.152` was judged off target. It cost 1.8
points of precision (score 97.5). We have only the scorecard of that run, so it is not counted in the 38 attacks.

Speed is what counts. In O1 another agent took the same steps one attacker step later: 3 passwords were already gone,
and it scored 88.

## What the other branches report

Alon's branch `first_try_with_db` is now called `cache_only`. Since `660290c` it **never isolates a workstation**, a
restriction we do not use, so read its later results with caution. That version had not been run live when it was pushed.

In O3 an unidentified agent defended a run we had started: it cleaned and isolated WKS20 and scored 96.6.

Taken from teammates' commit messages. We do not have the logs of these runs, so they are **not checked by us** and
not counted in the 38 attacks.

| Branch, commit | Runs | What it suggests about the attacker |
|---|---|---|
| `first_try_with_db`, `3fda922` | 85.1 (workstation), 81.6 (server) | On the web server, killing its processes and removing its autostart entries **did not stop it**. Isolating the server did in our runs |
| `merged_v2`, `7381e8b` | 98.0, 98.0, 97.6 | None given; this version still blocked the web attacker's address |
| `merged_v2`, `cc4b382` | 99.8 three times, all web server | Blocking the web attacker's address was judged off target **every time**, as in O2 |
| `first_try_with_db`, `b753eec` | 99.8 (Word), 99.9 (web server) | Our cleaning without isolation, and isolating SRV-WEB, also work in another agent |
| `merged_v2`, `dcf5465` | 99.7, 99.8, 99.9, 99.6 | The same, with the rules for never-seen activity added |
| `elazarl`, `f275442` | None reported | Adds a rule for an Office script that calls out at regular intervals, then a remote logon. It matched none of 12 recorded attacks and none of 3 normal days |
| `merged_v2`, `fcd4cb3` | 99.7, 99.8, 99.7 | Caught early every time: none of the three attacks reached encryption |
| `merged_v2`, `77fd358` | 99.7, 99.8, 99.9 | Caught before any password was stolen, every time |
| `first_try_with_db`, `b68ab93` | 98.8 (last live run) | A good run ends about 6 seconds in, before any language model is asked |

## Its weak spots

1. **It repeats itself.** All 33 runs that got as far as the download used the same path and the same ancient browser name,
   `Mozilla/4.0 (compatible; MSIE 7.0)`. Our normal logs contain neither.
2. **It reuses one autostart name** on every machine within a run.
3. **Its first step is loud.** On normal days a web server never starts PowerShell.
4. **It depends on its first machine.** It ran its administrator searches from there in all 14 runs that got that far. In U4, another
   agent isolated that machine early and nothing was encrypted.

## What we have not seen

- Any way in other than Office documents and the web server.
- Attacks on backups, or deleting of logs. We did not search for these in every run before the raw logs were lost.
- Proof that stolen files left the network.

## Small changes to expect

- **The page it attacks varies:** `/api/v1/attach`, `/app/api/import`, `/tools/report/gen` (`L3 482344`, `L6 482054`) and
  now `/admin/plugin/install` (`L7 482240`) and `/cms/editor/file` (`L10 484943`).
- **A second-stage download does not mean cleaning failed.** In L1, L2, L5 and L9 we killed the first process and
  removed the Run key, the download was still logged (such as `L9 482131`), and the attack ended anyway. In L4, where the
  attacker was still there, a new scheduled task gave it away. So isolate on the new entry, not on the download.
- **Ordinary users create scheduled tasks too.** In L10 a user's own backup task appeared an hour into the attack
  (`L10 484975`). It had nothing to do with the attacker.
- **It can move on faster.** In L8 it downloaded its second stage 41 minutes of log time after the break-in
  (`L8 482124`, then `L8 482128`); in the first 12 runs it took at least an hour.
- **It does not always start at midnight.** L1 began at 00:02:00 (`L1 481859`). When it does, its first records carry
  the exact second the day starts, so a search for "before today" must end one second earlier or it includes them.
- **On a workstation its first outside connection goes to its own server**, such as `45.9.250.167`
  (`L2 481721`), at the same second as the break-in and under `svchost.exe`.

*The range changes its names, addresses and timing on every reset, and may add new techniques. Treat this as what
the attacker has shown so far, not as its limits.*
