# test_db_idea — a judgment cache for the defender agent

An experiment: give the hackathon agent a small database of its own judgments (a cleared
list and a blacklist), so the model is only asked about activity it has not judged yet. The
verdicts are saved in a file, so the next run starts with what the last one learned.

Everything is in `agent.py` (the starter-kit skeleton plus the cache). It is still one file,
standard library only (`sqlite3`), and parses as Python 3.9.

## On branch `first_try_with_db`: the cache around the team's agent logic

`agent.py` holds three parts, so it can be submitted on its own:

- The agent logic of branch `capit` (`starter_kit/skeleton_agent.py` there, commit `9c686a2`),
  unchanged: how it reads the logs, what it detects, its limits on actions, the urgent actions
  it takes itself with no model call (`act_now`), and its loop, which runs the slower checks
  and the model beside the detection so that neither delays the next look for an infection.
- The cache, in front of the model step only (`cached_decision`). `to_items()` turns the
  evidence that is left for the model into cache items, one per suggested action.

| Item | Identity | Verdict kept |
| --- | --- | --- |
| `domain` | the domain to sinkhole | between runs |
| `address` | the outside address to block | between runs |
| `account` | the account to reset or disable | this run only |
| `host` | any other action aimed at one host | this run only |

- An item the cache already knows to be malicious runs its suggested action at once, with
  no model call (`act_on_known`, switch `AUTO_ACT`). This also holds for a verdict saved by
  an earlier run. Items judged only suspicious, and items where an action failed, still go
  to the model.
- Whether an action is repeated is decided by the agent logic (`_pending`). The cache only
  keeps a record of the actions of the run.
- The system prompt is the `capit` branch's, with the verdict step added.
- The model step runs in a background thread, so the cache is used by one thread at a time
  (a lock) and never by the detection loop.
- A second, much smaller cache holds range lookups for the current run only (`RunCache`):
  the host list for 3 seconds and one host's details for 1 second, both dropped as soon as
  the agent acts on what they describe. Nothing is saved. On the saved day with 0.3 s per
  request it cut the time to the first action from 2.6 s to 1.7 s, and 2 of 13 requests.

The numbers under "The fake run" below were measured on `test_db_idea` with its demo
detection and an earlier copy of the example range. They do not describe this branch.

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
