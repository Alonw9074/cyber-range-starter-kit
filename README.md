# Cyber Range — Integrated defender

Start with [how the integrated agent makes decisions](INTEGRATION.md).
Edit and submit the root [agent.py](agent.py). Run the offline demo below to
exercise the full agent. The original starter remains available as a control.

The public starter kit for the **AI-vs-AI Cyber Range**. Everything here is what you need to build
and run a defender agent; the contest engine, scoring, and attacker live in the private repo.

- **[starter_kit/QUICKSTART.md](starter_kit/QUICKSTART.md)** — your first loop in 30 minutes.
- **[starter_kit/README.md](starter_kit/README.md)** — the client API, the action set, and how you're scored.
- **[starter_kit/CONTEST.md](starter_kit/CONTEST.md)** — rules and how the eval works.
- **[starter_kit/skeleton_agent.py](starter_kit/skeleton_agent.py)** — the organizer’s original control agent.

## Run the contest bot locally

[agent.py](agent.py) is the single-file submission. From the repository root, run

```bash
uv run --no-project python demo_bot.py --html demo-report.html
```

Open `demo-report.html` and select **Replay 5×**. Click an alert to see the exact event IDs
and an investigation suggestion. **Mock run** shows the recorded actions, bot output and HTTP
requests. No keys, paid calls or package installs are needed. Python 3.9+ also works directly.

[demo_bot.py](demo_bot.py) copies just `agent.py`, `starter_kit/__init__.py` and the unmodified
`starter_kit/client.py` into a temporary directory, then runs the submission with `--api` and
`--api-key`. [mock_server.py](mock_server.py) listens on loopback and serves the range and the
Messages API. The agent acts on urgent findings and the model stub processes follow-up evidence. The agent executes
them through `RangeClient` and reports usage. The server records actions without rewriting the
fixture. The scores and token counts are scripted and cannot measure contest performance.

| Round | Evidence available | Expected mock response |
|---|---|---|
| 1 | Seven baseline days and the first event of the live day | No model request |
| 2 | A document application launches an interpreter | Wait for corroboration |
| 3 | Four periodic connections, a DNS match and a remote logon | Declare the workstation and sinkhole the domain |
| 4 | A service installation and a burst of file creations | Update the declaration and remove the matched service artifact |

Expect five findings on two hosts. The incident report covers the [evidence and limitations](demo/incident-report.md).
The mock returns HTTP 409 for the first three scorecard polls and a final card on the fourth.
Use these commands for a control run, a JSON trace, or the test suite.

```bash
uv run --no-project python demo_bot.py --skeleton
uv run --no-project python demo_bot.py --json > /tmp/range-run.json
uv run --no-project python -m unittest -v
```

### Try one read-only poll on a practice range

Set `RANGE_API` to the origin of your team's map. For example, if the page ends in
`/map`, leave that part off. Run these commands from the repository root.

```bash
export RANGE_API='https://your-range-host'
uv run --no-project python demo_bot.py --snapshot-api "$RANGE_API" --html demo-report.html
```

`--snapshot-api` also accepts the full map URL. It uses the same `gather_correlations` and
`RangeClient` as the submission. It requires a practice range that allows reads without
credentials. It makes GET requests only, saves every returned event under `runs/`, then
runs the submitted bot for one round against the local mock. It sends no credentials,
model calls or actions to the range. Log queries can still affect query efficiency.

This snapshot covers up to 200 latest rows per source for `sysmon`, `eventlog` and
`network` on the latest simulation day. The manifest records `scope: snapshot`. Open
`demo-report.html` to inspect the events, even if there are no alerts. The printed
`--replay` command repeats the same poll offline. Keep the report and capture private.

### Run the live defender

For the live agent, export `TOKEN` (range driver token), `ANTHROPIC_BASE_URL` (model
gateway) and `ANTHROPIC_API_KEY` (team model key) from your organizer's team card.
Leave `RANGE_API` set to the origin above. With those environment variables set, run

```bash
uv run --no-project python agent.py --iterations 1
```

This polls once. Omit `--iterations 1` for continuous defense. The agent does not
start or reset the simulation. On new findings it can spend the team's model budget
and take defender actions on the range. It downloads the full supported log history
at exit by default, even for one round. Wait for `[recording] Saved` before resetting.

### Save and rerun the range logs

Both `agent.py` and the demo record by default. Each prints a fresh directory under
`runs/`. The demo also prints the command to replay it. To choose the directory yourself,
give it a new name.

```bash
uv run --no-project python demo_bot.py --record-dir runs/practice-01
uv run --no-project python demo_bot.py --replay runs/practice-01 --html demo-report.html
```

The second command runs the **current** submission against the saved logs and host inventory
using the local mock. It needs no range or model credentials and leaves the capture unchanged.
Use `--json` to compare the findings and mock actions between versions. Model responses and
scores are simulated on replay.

On a practice range, run the submission normally with the range and model environment
variables set. Add `--record-dir runs/practice-02` to name the capture. If the default
directory is read-only, the agent prints a temporary directory path instead.

- `telemetry.jsonl` contains each event once by `_id`. The client saves retrieved pages as
  they arrive. At shutdown it uses `stats()` and paginated reads to fill in missing rows
  across all eight documented sources, including baseline days.
- `hosts.json` contains the initial inventory. `rounds.jsonl` records changes, host details
  used by the detector, partial scores and per-source counts.
- `windows.jsonl` stores the original event IDs for each bounded correlation query.
- `actions.jsonl` records attempted range actions when they occur. A final scorecard
  appears in `scorecard.json` if the range returns one.
- `manifest.json` marks completion after the event totals match. Replay rejects incomplete
  recordings. Let the agent finish copying before resetting the range.

The final reads can add query cost and time. Pass `--no-record` to `agent.py` to skip
recording and those reads. Capture directories are private and `runs/` is ignored by Git.
The client does not save authentication headers or keys. Logs and host details can contain
sensitive data, so keep captures and exported reports local.

### Range contract and scope

The [synthetic fixture](demo/telemetry.jsonl) uses only `sysmon` (1, 3, 11), `eventlog`
(4624, 7045) and `network` (DNS). The client defines the supported sources and filters.
[The earlier repository agent](https://github.com/hackathon-tlv/cyber-range-starter-kit/blob/dd88a4a/starter_kit/team_agent.py)
shows the `results`, `next_offset`, `_id`, `timestamp` and source-specific field conventions.
The mock mirrors the practice API's source labels in stats and returned rows. The client
maps `security`, `zeek`, `dnssrv` and `weblog` to the documented `eventlog`, `network`,
`dnsserver` and `weblogs` endpoints respectively. It ignores unrelated sources.
The public kit does not include a complete live schema. CPU and disk counters are outside this
demo. The file alert relies on Sysmon evidence and cannot prove encryption.

Alongside the fast checks in `gather_evidence`, `gather_correlations` reads up to 200 latest
incident-day rows per relevant source, and checks `host()` for a matching service before
giving the model an artifact ID. Busy sources can push earlier events outside this window.

To inspect the final snapshot manually, run `uv run --no-project python mock_server.py` in one
terminal. From a second terminal at the repo root, run

```bash
ANTHROPIC_BASE_URL=http://127.0.0.1:8101 ANTHROPIC_API_KEY=demo \
  uv run --no-project python agent.py --api http://127.0.0.1:8101 --token demo
```

The single-file bot reads the model settings from exported environment variables. On a real
range it can take containment actions and use model budget. The commands above target only
the mock. Keep the demo scaffolding out of the contest upload. A separate written report
requires observations across real practice seeds under [CONTEST.md §6](starter_kit/CONTEST.md).

## Run the skeleton

Python 3.10+, standard library only: nothing to install. Your team card and range page give you the
four values below.

```bash
export RANGE_API=<your range url>  TOKEN=<your range token>
export ANTHROPIC_BASE_URL=<the model URL>  ANTHROPIC_API_KEY=<your team's model key>
python -m starter_kit.skeleton_agent --api $RANGE_API --token $TOKEN
```

## Submit your agent

You submit by **uploading one file, `agent.py`**, with the same model URL and key you already use.
No GitHub account, no fork, no pull request. Your upload is private: only the organizers can read it.

**1. Use the existing [agent.py](agent.py).** It already imports
`RangeClient` and `RangeError` from `starter_kit.client`. Copying the empty skeleton over it
would discard the detection code.

**2. Test it the way we run it**, from the folder that holds `starter_kit/`:

```bash
python agent.py --api $RANGE_API --token $TOKEN
```

**3. Upload it** (run it again any time to replace your upload):

```bash
curl -sS -H "x-api-key: $ANTHROPIC_API_KEY" --data-binary @agent.py "$ANTHROPIC_BASE_URL/intake/agent"
```

**4. Check what we have from you:**

```bash
curl -sS -H "x-api-key: $ANTHROPIC_API_KEY" "$ANTHROPIC_BASE_URL/intake/agent"
shasum -a 256 agent.py
```

The answer shows your team, whether submissions are open, and your upload's time, size and
**sha256**. If the sha256 equals the one `shasum` prints, we have the file you meant.

What to know:

- **Upload as often as you like.** The last upload accepted before the deadline is the one we run.
  Upload a working agent early and replace it as you improve it.
- **Two deadlines: checkpoint and final.** The organizers announce both. After a deadline an upload
  is refused with a message saying so. If you upload nothing new for the final, your checkpoint
  upload is the one scored.
- **One self-contained file.** We run only `agent.py`, next to the starter kit. A second file of
  your own (`from detect import ...`) is not uploaded, so the agent crashes at the eval and gets no
  score. Standard library only.
- **Read the model URL and key from `ANTHROPIC_BASE_URL` and `ANTHROPIC_API_KEY`.** Never write a
  URL or key into the file: at the eval we set both, and an agent that calls another address fails.
- **Refused at upload** (the answer says why): an empty file, a file over 256 KB, a file that isn't
  valid Python, or a key that isn't your team's model key.

The full rules for `agent.py`, including the command line we start it with, are in
**[starter_kit/CONTEST.md §5](starter_kit/CONTEST.md#5-how-you-submit--upload-agentpy)**.

> `starter_kit/` is auto-synced from the private contest repo — open issues/PRs for the kit here.
