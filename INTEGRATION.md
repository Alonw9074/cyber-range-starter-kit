# Integrated range defender

Edit [agent.py](agent.py). It is the complete submission. The team detectors, recording
client, optional cache and model loop run in that file. The organizer's unchanged
[starter kit](starter_kit/) supplies the HTTP client and a control agent.

## What happens in a round

1. **Read the range.** The bot uses `RangeClient` to get inventory, count events and
   identify the live day after the seven baseline days. It refreshes changed event
   types and reuses host listings for up to three seconds and individual host details
   for one second. Actions invalidate relevant cached lookups.
2. **Check hosts.** `gather_evidence` combines process ancestry, startup changes,
   unusual credential access, remote logons, directory events and connections.
   It compares unfamiliar activity with baseline logs. Some signals can confirm a
   host alone. Others need corroboration. A guard suppresses a wave of host
   confirmations if more than half the inventory is flagged at once.
3. **Respond to urgent findings.** `act_now` sends eligible actions in parallel
   through the range API. It can stop processes, remove matched persistence,
   disable newly created administrator accounts and reset accounts observed in
   lateral movement. A single workstation caught at an early document-related
   stage can get up to ten seconds for cleanup. Newer activity or signs of
   spread can end that grace period sooner.
4. **Limit encryption damage.** An encrypted host or corroborated group-policy
   execution triggers isolation of still-clean, connected machines. Eligible
   servers are ordered before workstations. The agent excludes domain controllers
   and refuses global shutdown. Broad isolation can reduce availability.
5. **Review other evidence.** A background worker checks domain look-alikes,
   directory anomalies, external destinations and firewall signals. Scan evidence
   alone is logged. The correlation pass examines up to 200 recent events each from
   Sysmon, Windows event logs and network logs. It joins a suspicious process,
   periodic connections, remote logon, service installation and bursts of file
   creation. The last signal cannot prove encryption.
6. **Ask the model when evidence changes.** The model can declare findings and
   propose actions through the same guarded client. Urgent containment can happen
   without a model call. The optional [SQLite experiment](CACHE_IDEA.md) can reuse
   earlier verdicts. The default keeps only short-lived lookup and decision state.
7. **Save and finish.** Live runs record by default. The agent checks the partial
   score and polls the scorecard until the run ends or an iteration limit is reached.
   On exit it fills gaps across the eight documented sources. The download can
   take minutes and reduce query efficiency. Wait for `[recording] Saved` before a
   reset. A one-poll run can finish before the attack starts.

## Test without a range

Run these commands from the repository root. Choose a new folder for each recording.

```sh
uv run --no-project python -B -m unittest -q
uv run --no-project python demo_bot.py --record-dir runs/example --html demo-report.html
uv run --no-project python demo_bot.py --replay runs/example --html demo-report.html
uv run --no-project python make_submission.py
```

The bundled scenario produces five correlation findings on two hosts. The offline
runner uses the same agent in a clean directory, waits for each round's worker and
keeps all calls on loopback. Its model and scores are scripted. The report includes
the agent output and mock actions. The packager validates the source and writes an
identical copy to `dist/agent.py`. It never uploads or overwrites the source.

## Practice with a live range

Keep `RANGE_API`, `TOKEN`, `ANTHROPIC_BASE_URL` and `ANTHROPIC_API_KEY` in a local
`run_env` file. Use the API origin without the map path. The continuous defender
can change the simulation and spend model credits. It does not start or reset the
range.

```sh
uv run --no-project --env-file run_env python agent.py --record-dir runs/practice-01
uv run --no-project python demo_bot.py --replay runs/practice-01 --html demo-report.html
```

Use `--iterations 1` for a single poll, `--no-record` to skip the history download
and `--sync` to finish the worker before advancing each round. The normal polling
pause defaults to 0.5 seconds and honors a larger `--interval`.

For the actual run, inspect `actions.jsonl` for attempted range actions and
`rounds.jsonl` for the live scores. A successful final scorecard is saved as
`scorecard.json`. Files for actions and scorecards appear only when observed.
`windows.jsonl` records the event IDs read by the correlation pass so changing
source counts do not shift its inputs during replay. Older archives use source
counts alone. Replays can produce different decisions because the model is
scripted and timing differs. Keep recordings and reports private.

## Where the logic came from

| Branch | Contribution |
|---|---|
| `main` and `readme-how-to-submit` | Contest kit, documentation and the team fork's example log archive |
| `first_try`, `evidence-detections`, `merged` | Host evidence, signal weights, action eligibility and urgent response |
| `capit` | Baseline comparisons, parallel inventory checks, background follow-up and server-priority rollout response |
| `merged_v2` | Watch for fresh activity after cleanup and match processes launched by compromised server applications |
| `test_db_idea`, `first_try_with_db` | Short-lived lookup cache, optional verdict storage, tests and the separate `fake_run` experiment |
| `demo/rangeclient-defender` | Correlation rules, recording, loopback mock, HTML report and replay |

The working root agent replaces the competing copies in the team branches.
`python -m starter_kit.skeleton_agent` remains the organizer's control program.
