# Cyber Range — Starter Kit

The public starter kit for the **AI-vs-AI Cyber Range**. Everything here is what you need to build
and run a defender agent; the contest engine, scoring, and attacker live in the private repo.

- **[starter_kit/QUICKSTART.md](starter_kit/QUICKSTART.md)** — your first loop in 30 minutes.
- **[starter_kit/README.md](starter_kit/README.md)** — the client API, the action set, and how you're scored.
- **[starter_kit/CONTEST.md](starter_kit/CONTEST.md)** — rules and how the eval works.
- **[starter_kit/skeleton_agent.py](starter_kit/skeleton_agent.py)** — the file you build on (fill in `gather_evidence`).

## Run the skeleton

Python 3.10+, standard library only: nothing to install. Your team card and range page give you the
four values below.

```bash
export RANGE_API=<your range url>  TOKEN=<your range token>
export ANTHROPIC_BASE_URL=<the model URL>  ANTHROPIC_API_KEY=<your team's model key>
python -m starter_kit.skeleton_agent --api $RANGE_API --token $TOKEN
```

## Remote logon after beaconing

The defender checks three event types it already reads through `RangeClient`.

1. Sysmon 1 shows an Office application starting a script interpreter.
2. Within five minutes, Sysmon 3 shows that process contacting the same external IPv4
   address four times. Each gap must be 5–60 seconds and the longest gap can be at most
   20% longer than the shortest.
3. Within two minutes of the fourth connection, Windows event 4624 on another range host
   records a network or remote interactive logon (type 3 or 10) from the first host's IP.

The agent reports possible lateral movement and adds evidence against the source host.
Combined with the existing Office callback signal, this can trigger source containment.
The new rule alone does not mark the destination compromised or request an account reset.
Run the offline checks with `uv run --no-project python -m unittest -v test_beacon_logon`.

## Submit your agent

You submit by **uploading one file, `agent.py`**, with the same model URL and key you already use.
No GitHub account, no fork, no pull request. Your upload is private: only the organizers can read it.

**1. Make `agent.py`.** If you built on `skeleton_agent.py`, copy it and change its client import:

```bash
cp starter_kit/skeleton_agent.py agent.py
# in agent.py, change:  from .client import RangeClient, RangeError
#                  to:  from starter_kit.client import RangeClient, RangeError
```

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
