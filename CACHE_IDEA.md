# Range lookup and verdict caches

The live defender reuses the host list for three seconds and individual host
details for one second. `RunCache` invalidates those values after relevant
actions and forwards event queries directly. The lookup cache never persists.

## Optional model verdicts

The team recorded one model consultation in seven practice runs and no saved
calls in [its cache evaluation](https://github.com/Alonw9074/cyber-range-starter-kit/blob/b68ab93/CACHE_IDEA.md).
This integration follows that branch's default of running without SQLite.
The earlier experiment remains available for comparison.

| Option on `agent.py` | Behavior |
|---|---|
| No cache option | Use the regular evidence prompt and skip repeated identical evidence |
| `--cache-db :memory:` | Remember verdicts during this process |
| `--cache-db judgment_cache.db` | Save reusable domain and address verdicts across practice sessions |

With the option enabled, `to_items` builds identities for actions and correlated
events. The model labels new items. A benign verdict at confidence 0.8 or higher
can suppress repeat questions. A malicious verdict at confidence 0.7 or higher
can trigger a matching suggested action through the usual guards. Suspicious
items and failed actions still need review. Host and account decisions stay
within a single run. A stale verdict about an address or domain can be wrong in
a new range. Use an in-memory cache for an independent comparison.

Submit only `agent.py`. A previous database does not travel with it. Keep local
database files private. The optional `fake_run` utilities below are a separate
cache experiment. Use [demo_bot.py](demo_bot.py) for the integrated agent.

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
