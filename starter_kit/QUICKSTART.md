# Quickstart — your first loop in 30 minutes

Goal: get from zero to a **running agent that moves your score**, fast. Once you have that
feedback loop, the rest of the day is iteration.

**We do not tell you what the attack looks like — discovering that from the logs is the whole
challenge.** This guide gets you the *tools and the loop*; the hunting is yours.

You were given two things: your **range API URL** and your **token**. That one token is your range's
**driver token** — it both **starts/replays the attack** and **authorizes your defender actions**.
Put it in `TOKEN` (and pass it as `--token` when you run the agent). There's no separate "API key" to
hunt for — this token is all you need.

### Run it on your own machine — setup (once)

Everything runs **locally**: your agent is a Python script on your laptop that talks to your range
and the model gateway over HTTPS. There's nothing to deploy.

```bash
git clone https://github.com/hackathon-tlv/cyber-range-starter-kit.git
cd cyber-range-starter-kit          # run every command from the REPO ROOT (the folder that
                                    # contains the starter_kit/ package) — `python -m starter_kit.…`
                                    # only resolves from here, not from inside starter_kit/.
```

Then set the four values you were given — `RANGE_API` + `TOKEN` (from the organizer / your range's
token button) and `ANTHROPIC_BASE_URL` + `ANTHROPIC_API_KEY` (the gateway + your team key, from your
team card):

```bash
export RANGE_API=<your range url>
export TOKEN=<your token>
export ANTHROPIC_BASE_URL=<gateway url>
export ANTHROPIC_API_KEY=<your team key>
```

> **Tip — don't re-export every shell:** drop those four lines (as `RANGE_API=...`, `TOKEN=...`,
> `ANTHROPIC_BASE_URL=...`, `ANTHROPIC_API_KEY=...`) into a **`starter_kit/.env`** file — the agent
> auto-loads it on startup. The range's **token button gives you this exact block** ready to paste.

Python 3.11 (the eval sandbox version). **Available packages: Python standard library, `anthropic`, `requests`, and `starter_kit` — nothing else.** The eval sandbox has no internet and no `pip`; any other import will crash with `ImportError`. Submit a **single `agent.py` file** (multi-file agents are not supported). Your defender agent runs on **Haiku 5.5**
(`claude-haiku-5-5`) — the skeleton's default model — the fastest, cheapest model, which keeps you
inside the real-time loop and your budget.

---

## Minute 0–5 — see that it's alive, then start the attack

```bash
python - <<'PY'
import os
from starter_kit.client import RangeClient
c = RangeClient(os.environ["RANGE_API"], token=os.environ["TOKEN"])
print("hosts:", [h["id"] for h in c.hosts()])
print("score:", c.score())
print("log counts:", c.stats()["by_source"])
c.start_attack()                 # the attacker now runs on its own and streams logs
print("attack started — you only see the logs it creates; defend from here")
PY
```

`start_attack()` kicks off the attacker **once**. From then on it runs by itself on the
server and its activity shows up in your logs — you never see the attacker, only the telemetry
it produces. Learn the baseline first (`c.stats()`), then start the attack and hunt.
(If your range's attack is organizer-driven, skip `start_attack()` — it's already running.)

> **It runs in real time — you cannot pause it.** Once started, the attacker advances on its
> own wall-clock timer whether or not your agent is looking. There's no "step" you control:
> you observe and respond while it keeps moving, so **speed matters**. Build your detect→act
> loop to run continuously, not to single-step the attack.

---

## Minute 5–10 — run the skeleton, see the loop

`skeleton_agent.py` is the file you'll build on. It already wires up the model and **every** response
action — the one thing missing is your detection (`gather_evidence`, which ships empty). Run it to
watch the **read → decide → act → score** loop turn each round:

```bash
ANTHROPIC_BASE_URL=https://... ANTHROPIC_API_KEY=sk-... python -m starter_kit.skeleton_agent --api $RANGE_API --token $TOKEN --iterations 3
```

It takes **no action yet** (empty detection = your day-zero baseline), so the score won't move —
that's the whole point: filling in `gather_evidence` is the job. Now you have the loop; make it hunt.

**Replay any time:** the attack runs to its end once started. To try again from a clean slate,
reset and restart:

```bash
python - <<'PY'
import os
from starter_kit.client import RangeClient
c = RangeClient(os.environ["RANGE_API"], token=os.environ["TOKEN"])
c.reset(); c.start_attack()     # fresh world + a new attack run
PY
```

---

## Minute 10–20 — learn "normal", then find what breaks it

You get **no description of the attack.** The only way in is to know what a normal day looks
like, then hunt for what doesn't fit. Everything is in the logs, read through the client.

**1. Baseline first — what is ordinary here?**

```bash
python - <<'PY'
import os
from starter_kit.client import RangeClient
c = RangeClient(os.environ["RANGE_API"])
s = c.stats()
print("by source:", s["by_source"])          # which log sources, how much
print("by day:   ", sorted(s["by_day"]))      # the 7-day baseline + the live day
PY
```

The baseline is **busy**, and plenty of harmless things look odd at first glance. Spend real
time here — a detector that doesn't know "normal" will drown in false positives, and precision
is a quarter of your grade.

**2. Then hunt for the outliers.** Useful moves, all through the client:

- `c.stats(group_by=...)` / `c.logs(..., count_only=True)` — cheap triage: which host, source,
  or event type spiked on the live day vs the baseline?
- `c.host_logs("<id>")` — everything about one machine, newest first. Compare a suspect host to
  a quiet one.
- `c.host("<id>")` — a host's processes, autoruns, services, scheduled tasks, local users and
  connections. Hosts legitimately carry vendor software and update tasks — **not everything
  unusual is malicious**, so you'll have to tell a real anomaly from a benign one.
- `c.logs(kind, host=, event_id=, contains=, since=, limit=)` — pull the specific records once
  something looks off, and **correlate across sources**: one odd event is weak; several that line
  up on the same host (or follow each other in time) are strong.

The craft is deciding what's real and acting *only* on that — not pattern-matching one string,
and not over-reacting to the baseline. That judgment is what the score rewards.

---

## Minute 20–30 — your first action

When your evidence actually implicates something, act on it — **surgically**. The full action
list and their costs are in [README.md](README.md) §3; the shape of it:

- **Precise actions** (block an indicator, remove a specific artifact, reset/disable an account,
  kill a process) cost **nothing** on availability when right — and little when wrong. These are
  your bread and butter. **One exception:** resetting a **privileged** account (domain/local admin,
  service) **before the attacker has actually compromised it** — e.g. `reset_credentials` on
  `CORP\Administrator` before the attack reaches a server — is doubly penalized (2× disruption **and**
  an off-target precision hit). Reset an admin only once your evidence shows it's really in play
  (see [README.md](README.md) §4).
- **Blunt actions** (isolate a host, shut everything down) cost availability whether right or
  wrong, and a wrong one on a critical host is very expensive.

```bash
python - <<'PY'
import os
from starter_kit.client import RangeClient
c = RangeClient(os.environ["RANGE_API"], token=os.environ["TOKEN"])
# act on what YOUR evidence points to, e.g.:
# c.block_ioc("<an indicator you found>")
# c.remove_persistence("<host>", "<artifact_id>")
# c.reset_credentials("<account>")
print("score after acting:", c.score())
PY
```

You're not told whether an action "matched" — if it was right, you'll see it in the score and in
the attacker going quiet. You now have the whole loop: **observe → decide → act → watch the
score.** Everything else is making those decisions sharper and more precise.

---

## Testing across different seeds (do this constantly)

**Every `c.reset()` gives you a brand-new RANDOM seed** — a different world *and* a different
attack. It does **not** replay the same scenario. So the way you test that your agent
*generalizes* is simply to **reset and re-run, over and over**. You **cannot choose the seed** —
it's random on purpose, so nobody can memorize one — but you don't need to: the randomness is the
point. What worked by luck on one world should keep working on the next; if it doesn't, you
pattern-matched something seed-specific.

The eval is scored as your **average across many hidden seeds, with your worst run as the
tiebreaker** (see [CONTEST.md](CONTEST.md) §7). So test yourself the same way — across a batch,
watching the *spread*, not a single run:

```bash
python - <<'PY'
import os, subprocess, statistics
from starter_kit.client import RangeClient
API, TOK = os.environ["RANGE_API"], os.environ["TOKEN"]
c = RangeClient(API, token=TOK)
scores = []
for i in range(10):                         # 10 different random worlds
    c.reset(); c.start_attack()
    subprocess.run(["python", "-m", "starter_kit.skeleton_agent",
                    "--api", API, "--iterations", "20"], check=False)
    try:                                    # run ended -> FULL 0-100 grade
        grade = c.scorecard()["score_v2"]
    except Exception:                       # still live (409) -> partial as a fallback
        s = c.score(); grade = s["live_score"] / s["max_live_score"] * 100
    scores.append(grade); print(f"world {i+1}: {grade:.1f}")
print(f"\nmean={statistics.mean(scores):.1f}  worst={min(scores):.1f}  n={len(scores)}")
PY
```

A high `mean` with a low `worst` means you have a **brittle world** — one variant your detection
misses. That's exactly what the eval punishes, so **chase the worst run, not the average.**

---

## Improving your agent — turn the signals into fixes

After a run you improve from **signals, not an answer key**: the ground truth (which hosts/accounts
are actually malicious) is **hidden on purpose**. You infer what to fix from four things:

**1. The scorecard breakdown** — `c.scorecard()` at run end gives the full 0–100 with the
per-component scores. The low component points straight at the weak spot:

| Low component | What it means | What to fix |
|---|---|---|
| **containment 0** (nothing encrypted) | you *contained* but never *evicted* | cut **all** C2 legs, `remove_persistence` on **every** confirmed host, follow the lateral chain |
| **encryption_avoided low** | the attacker reached its objective | detect/contain **earlier**; isolate unencrypted hosts ahead of the rollout |
| **precision low** | you acted on clean, unrelated targets | correlate more **before** acting; stop blanket blocks/isolates |
| **availability low** | you over-isolated/blocked (or isolated the DC) | be surgical; never isolate the DC on thin evidence |
| **query_efficiency low** | too many full-log pulls | triage with `c.stats()` first, then targeted queries |
| **credential penalty high** | the attacker dumped creds before you acted | act **sooner**; evict **then** reset |

**2. The action feed (map / run report)** — shows what each action *actually did*. If
`remove_persistence` removed nothing, you flagged the **wrong artifact**; if the attacker kept
reaching new hosts after you "cleaned" one, you **missed a foothold or a C2 leg**; a reset before
any dump is a **speculative** (penalized) action.

**3. The live score** — `c.score()` moves each round: a fast "did that last action help or hurt?"

**4. Reset across seeds** — the seeds you **lose** reveal the technique your detection misses.

**The loop:** read the component breakdown → find the weak dimension → use the action feed to see
*which* actions missed → `reset()` across seeds to find what doesn't generalize → fix **one** thing
→ re-run. And watch your **practice-vs-checkpoint gap**: a big gap means you overfit a seed — fix
that before the final.

> **The two score views:** *during* a run you see only the **partial** live score via `c.score()`
> (availability + encryption-avoided + query-efficiency) — it does **not** show containment or
> precision, so an agent that looks fine here can still be missing the attacker or acting off-target.
> *Once a run ends* (the attacker is evicted, the business is breached, the domain is walled off, or
> the attacker gives up), `c.scorecard()` reveals your **full 0–100 grade** — the same number the
> leaderboard uses. You investigate on the half you can see, then learn the full result once the
> round is over. Collect `scorecard()["score_v2"]` per run (as above) for true self-testing; see
> [README.md](README.md) §4 for all five components.

---

## What good looks like (how you're scored)

The **final grade is a 0–100 score** over five parts plus a credential-exposure penalty (full
table in [README.md](README.md) §4):

```
containment(30) + encryption_avoided(20) + availability(20) + precision(20) + query_efficiency(10)
                                                                       − credential-exposure penalty
```

- **Contain the attacker fast** while keeping hosts online — containment + availability +
  encryption-avoided together.
- **Be right, not just gentle (precision).** Every action on a clean, unrelated target costs
  points, *even when it's free on availability.* Acting "broadly to be safe" tanks precision; a
  wrong move against a critical host or privileged account costs the most.
- **Blunt actions cost availability** — use them only when the evidence leaves no better option,
  and never against critical infrastructure unless you must.
- **Investigate lean (query efficiency).** Triage-first is cheap; re-pulling thousands of full
  records every round is not.
- **Act early (penalty).** The longer the attacker operates, the more it costs you — the
  credential-exposure penalty grows the deeper it gets (capped at 25 pts) and stays charged even
  after you respond.

The precision and query-efficiency parts depend on the hidden ground truth, so the live
`c.score()` can't show them — they land in the final grade and on the leaderboard. Build for all
five anyway.

Target ladder you're climbing:

```
contain the real threat fast, surgically, business up   ← aim here
contain, but clumsily (off-target actions, log floods)
walled off but the attacker won
shut everything down + lost
did nothing
```

> The scored round is a **different, harder** world than practice, driven by an improvising
> attacker. An agent that pattern-matches one thing it saw once will pass practice and fail the
> real round. **Discover the attack's behaviour and detect *that*.**
