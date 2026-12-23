# Incident report from the local contest replay

**Scope** — 23 December 2026, 09:12:01–09:13:15 UTC. The evidence comes from a single
[synthetic fixture](telemetry.jsonl) and [four mock hosts](hosts.json). The replay exercises
the submission interface. A contest report still needs observations from multiple practice
seeds.

## Initial access and first observed execution

The first suspicious host was `WS-14`. Word started under `CORP\maya` at 09:12:02 UTC
(`evt-023`). Six seconds later, Sysmon event 1 recorded Word launching `wscript.exe` under
the same user with PID 4620 (`evt-028`). We can identify where suspicious execution began.
The records do not establish how the document arrived or whether the user opened an attachment.

The detector compares the basenames of the parent and child images, ignoring case and
installation directory. It retains the host, process ID and launch record for later joins.
This keeps a normal application launch on `WS-09` (`evt-024`) and a print helper started by
Word (`evt-037`) out of the alert list. A later process start with the same PID ends the
previous process association.

## Possible command and control

At 09:12:09, DNS record `evt-029` mapped `sync.example.org` to `203.0.113.41`.
The DNS client address matched the inventory IP of `WS-14`. Sysmon event 3 then recorded
four connections from PID 4620 to that address.

| Record | Time in UTC | Gap |
|---|---|---|
| evt-031 | 09:12:11 | First connection |
| evt-034 | 09:12:21 | 10 seconds |
| evt-041 | 09:12:32 | 11 seconds |
| evt-044 | 09:12:42 | 10 seconds |

The agent groups connections by launch record and destination within five minutes of
execution. It requires gaps of 5–60 seconds with at most a 1.2 ratio between the longest
and shortest. It associates a domain only when the same host received a matching answer
within a minute before the first connection. Regular health traffic from `WS-09` lacks the
suspicious process context. Neither an IP nor a domain from this example is a detection constant.

The scripted model requested a declaration for `WS-14` and a DNS sinkhole for the matched
domain. The mock recorded the calls. It does not simulate network enforcement.

## Possible lateral movement

At 09:12:48, six seconds after the fourth connection, `FS-02` recorded a type 3 logon by
`CORP\maya` from `10.42.0.14` (`evt-047`). The source address maps to `WS-14`. Logons
from `WS-09` (`evt-030` and `evt-045`) lacked the preceding beacon evidence.

The rule requires a type 3 or 10 logon from a distinct host that exhibited the periodic
connections within the preceding two minutes. A logon is a lead. The account is added to
the evidence only after a matching service installation. The records cannot establish
credential theft or the account's privilege level.

## Possible persistence

At 09:12:53, event 7045 on `FS-02` associated the same account with the new Document Sync
service (`evt-049`). Sysmon recorded the service manager starting the corresponding image
one second later with PID 6248 (`evt-050`). By contrast, the Backup Agent installation
(`evt-040`) had no matching remote logon from a flagged host.

The bot joins the account and destination host within two minutes, then matches service name
and image path against the host inventory. It passes the inventory artifact ID to the model.
The final declaration included both hosts, the IP, domain and account. The model requested
removal of the matched service artifact. The replay cannot show that removal evicted an attacker.

## Possible impact and remaining uncertainty

From 09:12:55 through 09:13:06, Sysmon event 11 recorded three creations by PID 6248
(`evt-051` through `evt-053`). The files had spreadsheet, document and PDF extensions followed
by a shared additional suffix. The detector looks for three distinct paths from one writer,
at least two underlying extensions and a common final suffix within 15 seconds. The backup's
three ordinary archive files did not trigger the rule.

The pattern is consistent with bulk file transformation. Content, CPU use and disk throughput
are unavailable. Confirming encryption would require independent evidence. Before submission,
compare real seeds for alternative launch chains, different network timing, other persistence
mechanisms and false positives from legitimate bulk file jobs.
