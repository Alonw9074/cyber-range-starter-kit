# test_db_idea — a judgment cache for the defender agent

An experiment: give the hackathon agent a small database of its own judgments (a cleared
list and a blacklist), so the model is only asked about activity it has not judged yet. The
verdicts are saved in a file, so the next run starts with what the last one learned.

Everything is in `agent.py` (the starter-kit skeleton plus the cache). It is still one file,
standard library only (`sqlite3`), and parses as Python 3.9.

## On branch `bonus_version`

`agent.py` here is the `cache_only` agent plus a mode for the bonus challenge, where `isolate`,
`unisolate`, `shutdown_all`, `kill_process` and `disable_account` answer HTTP 403.

- The mode turns on by itself at the first 403 from one of those actions, or from the start with
  `--bonus` (or `BONUS=1`) to practise on an ordinary range. On an ordinary range nothing changes.
- Once on, the agent no longer plans the removed actions. It still removes autostart entries and
  resets accounts the attacker used, and it resets the attacker's own new account instead of
  disabling it.
- To evict, it cuts the command channel of each infected host (`_channel`): the domain and address
  that served the second stage, any name looked up in the same log second as an attacker step on
  that host, the open connections of the attacker's processes, and every outside address the host
  contacts after its second-stage download other than from a browser or an office program.

One live run with `--bonus` so far, a web server break-in, before the last rule existed: **77.5,
attacker stalled but not evicted**. All four channel cuts were judged effective (two domains, two
addresses), so the range does count these as the command channel. The foothold survived because the
channel rotated through three addresses and only one was cut; 3 passwords were lost (12 points)
and resetting `CORP\Administrator` was judged off target (3 points for the disruption). The last
rule was added for that.

Three more live runs with `--bonus`, all document break-ins on a workstation: **98.3, 98.5, 98.6,
all evicted**, no passwords lost. Removing the autostart entry, sinkholing the download's domain
and blocking its address were judged effective every time. A fourth action was off target every
time (1.2 points): blocking an address the host contacted in the second of the break-in. That
block has been removed.

Three live runs of this version (commit `eaae9e9`) with `--bonus`: **99.5** (Word on a workstation,
3 actions, all effective), **98.3** and **97.1** (both web server break-ins), all evicted, no
passwords lost. On the web server the agent cut the download's domain and address and the second
address the server contacted, which is what the 77.5 run had missed. In both web server runs one
more address, contacted after the channel was already cut, was blocked and judged off target
(about 1 point each).

Still untested: an attack that has already spread to several machines, and a range that really
answers 403 (all runs used `--bonus` on the ordinary range).

After those runs the team's newest logic (branch `capit`, `19c6a6d`) was merged in:

- Passwords the attacker used are reset only if evicting it did not end the run within 10 seconds.
  A reset evicts nobody; in the 77.5 run the one reset cost 5.6 points, enough to pass 80.
- The attack day is the day after the last full day, so an attack that runs past midnight is
  still seen from its start.
- The first round sends its lookups in earlier days all at once.
- A switched-off experiment of the team (`DC_LAST_RESORT=1`) came along; it isolates, so it does
  nothing in bonus mode.

And one change of this branch: when an action is first refused with 403, the agent plans again in
the same round with the allowed actions instead of waiting for the next round.

Three live runs of the merged version, without `--bonus`: the five removed actions were answered
with 403 before they reached the range, so the agent had to find the restriction out by itself. It
did, every time, in the round of its first action.

- **72.3, attacker stalled, not evicted.** Excel on a workstation; the attacker spread by WMI to two
  more workstations, the file server and the domain controller, and 5 passwords were lost. In this
  run the implant called out under a browser's name (`firefox.exe`, `msedge.exe`), six times in the
  hour after its download, to a second address. The agent skips browsers, so that address stayed
  open until the file server used it under `svchost.exe`. **Not fixed in this commit.**
- **99.6, evicted.** Web server, 3 actions, all effective.
- **99.4, evicted.** Workstation, 3 actions, all effective.

The range gives a team no switch for the difficulty level or the restricted toolkit and does not
report its level, so the level of these runs is whatever the organizers have set.

Kept on purpose: blocking every address an infected host contacts after its download. On the web
server that cost about 1 point per run for one harmless address, but the bonus only asks for 80,
and a missed channel address costs the eviction (about 20 points).

## On branch `cache_only`

`agent.py` here is the agent logic of branch `capit` at commit `985702a`, plus the cache of
range lookups for the current run only (`RunCache`), with one rule changed: a workstation is
never isolated. An infected workstation is only cleaned (its processes killed, its autostart
entries removed). A server the attacker broke into is still cut off, and the domain controller
never is. Not run live yet in this form.

The section below was written for `first_try_with_db` and still holds here, except for the
`capit` commit it names.

## On branch `first_try_with_db`: the judgment cache was removed

The judgment cache is no longer in this branch's `agent.py`. It lives on branch
`test_db_idea`, which the rest of this document describes, and in this branch's history up to
commit `b753eec`.

Why: it had nothing to do. In seven graded live runs on this branch the model was asked once
in total, about one domain. The detection code ends a good run in about 6 seconds, before the
slower checks that feed the model even start, so no model call was ever saved. The range's
addresses and names are also new on every reset, so little of a saved verdict carries over.

What `agent.py` holds now:

- The agent logic of branch `capit` (`starter_kit/skeleton_agent.py` there, commit `9c686a2`),
  unchanged.
- A small cache of range lookups for the current run only (`RunCache`). It keeps the host
  list for 3 seconds and one host's details for 1 second, and drops both as soon as the agent
  acts on what they describe. Nothing is saved between runs. On the saved day with 0.3 s per
  request it cut the time to the first action from 2.6 s to 1.7 s. In its first live run it
  answered 8 of 13 such lookups.

The replay demo and its report page (`fake_run/run.py`) showed the judgment cache, so they
were removed here too; `fake_run/world.py` and `fake_run/snapshot.py`, the replayed range,
stay. The numbers under "The fake run" below were measured on `test_db_idea`.

## How it works

Each round the detection returns evidence items. Before anything reaches the model, the
cache sorts them:

| What the cache knows about the item | What happens | Model cost |
|---|---|---|
| This exact sighting was already dealt with in this run | skipped | none |
| Same activity is normal in this range's baseline | dropped | none |
| Same activity was judged bad (confidence ≥ 0.7) | sent as KNOWN BAD, to be acted on, not re-judged | small |
| Same activity was judged benign (confidence ≥ 0.8) | dropped | none |
| Nothing | sent as NEW; the model's verdict is stored | full |

"Same activity" means the same identity: the kind of thing plus the fields that define it
(for a process: image, command line, parent image), with host, pid and time left out. So a
tool judged on one workstation is not paid for again on the next.

## The rules

- One judgment per identity, reused everywhere.
- A benign verdict clears an activity only when the model is sure. A later judgment
  replaces an earlier one, and a non-benign verdict ends a clearance.
- **The baseline fills the cache for free.** `gather_baseline()` (empty for now) returns
  what was normal on the days before the attack; each item is cleared without a model call.
  This is where most of the saving should come from.
- **Known bad still reaches the model**, because a new sighting needs a new action (kill
  this pid on this host). It arrives already judged.
- **Actions are remembered too**, so the same block or kill is not sent twice in a run.

## What is saved between runs

The verdicts are saved in `judgment_cache.db`, next to `agent.py`. Use `--cache-db FILE`
to put the file somewhere else, or `--cache-db :memory:` to save nothing.

| Table | Holds | Lifetime |
|---|---|---|
| `blacklist` | activities the model judged malicious or suspicious | saved in the file |
| `clearances` | activities the model judged benign and was sure about | saved in the file |
| `baseline` | what is normal in this range | this run only, in memory |
| `sightings` | what was already dealt with, and where | this run only, in memory |
| `actions` | what was already sent to the range | this run only, in memory |

The last three describe one world, so they are not saved. After a reset every host is as it
was and every action has to be sent again; and two agents sharing one file must not hold
back each other's actions. The baseline is learned again at the start of each run, and it
outranks a saved verdict: what this range does every day is normal here.

Things to know:

- **The contest evaluates `agent.py` alone.** The cache file is not part of the submission,
  so a scored run starts with an empty cache unless the harness runs the agent twice in the
  same folder. The saving helps your own practice runs.
- **A verdict from one range is trusted in the next.** If a saved verdict is wrong for a
  new range, the agent will not ask again. Delete the file to start clean.
- **A cache file that cannot be used never stops the agent.** If the folder is read-only or
  the file is damaged, the agent says so and keeps the run's verdicts in memory.

## What is not done

- `gather_evidence()` and `gather_baseline()` are still empty: there is no detection yet,
  so the agent takes no action on a real range. The cache has only been tested offline.
- No measurement of how many model calls it saves on a real run.

## Try it

```
python -m unittest test_agent_cache -v
python -m fake_run.run
python agent.py --api <range url> --token <token>
```

The tests use a fake range and a fake model; they contact nothing.

## The fake run

```
python -m fake_run.snapshot <range url>     # once: read-only copy of the logs
python -m fake_run.run                      # writes fake_run/report.html
```

`fake_run.snapshot` copies part of a range's logs into `fake_run/snapshot/` (GET requests
only; the folder is kept out of git). `fake_run.run` replays that copy to `agent.py` in the
range's own record layout, round by round, and writes a page that follows the data from log
records to the questions that reached the judge.

What is real: the logs and `agent.py`. What is not:

- The attack. The copied live day of the example range held nothing the baseline had not
  seen, so `fake_run/world.py` injects one (34 records, marked for the report only).
- The judge. No model is called: a script gives verdicts that were written by hand.
- The detection: every activity seen on the live day counts as evidence.

On the example range (3 baseline days, live day to 03:24), the run found:

- All 583 sightings from the range's own live-day records were cleared by the baseline.
- Naming matters: on the third baseline day 97 of 973 activities were new by exact text,
  5 of 874 once user and server names were masked.
- 8 of 26 injected sightings were cleared as baseline, 4 of them PsExec and administrator
  logons on workstations, where the baseline has neither. The identity leaves out the
  computer, so "first time on this computer" needs its own check.
- With so little left after the baseline, the verdict memory saves few tokens (an estimated
  31K against 33K input tokens): the fixed text per request is most of the cost.
