# Contest rules & format

Read this first. It explains how the contest is structured, what you're given, **what you must
deliver**, **how you submit**, and exactly how the winner is decided. The hands-on how-to is in
[QUICKSTART.md](QUICKSTART.md); the full scoring breakdown is in [README.md](README.md) §4.

---

## 1. The game

You build an **AI blue-team agent** that defends a simulated company against an **AI red
attacker**. Your agent reads the company's logs and takes response actions through one REST
API. It must **notice the intrusion and contain it without shutting the business down**. No
real systems are involved; everything is simulated.

The attacker is a **live LLM ("AI brain")** the whole time — it improvises: it varies the order,
timing, and targets of its attack, and it reacts to what you do. There is no fixed script to
memorize. The winner is the team whose agent defends **best across many different attacks**, not
the one that beats a single scenario. Robustness is the whole point.

---

## 2. Three levels, three rounds

The contest runs in three rounds against **the same AI attacker at three rising difficulty
levels**. You build on `very_hard`, harden on `extreme` after a diagnostic checkpoint, and the
`stinger` final decides the winner — each round steps the attacker up.

| Round | Level | What you do |
|---|---|---|
| **Round 1 — Build** | `very_hard` | Develop your agent against your own practice range. Run it against **as many seeds as your budget allows** (`c.reset()` gives a fresh one each time) — but **every run spends from your one $100 contest budget** (see §4), so pace it. |
| **Checkpoint** | `extreme` | **Upload your agent** (see §5). The organizer runs it on the eval platform against a **fixed, hidden seed set** at the next level up and hands back a diagnostic — a dry run that shows you where your agent breaks before the final. |
| **Round 2 — Harden** | `extreme` | Your practice range moves to **`extreme`**. **Adjust your agent** to the checkpoint diagnostic and **upload the updated version**. |
| **Final eval** | `stinger` | Every team's final agent faces the AI attacker on the **`stinger`** level — a step up from what you practiced — on one fixed hidden seed set. **This decides the winner.** |

The practice range and the eval use the **same AI attacker** — only the **difficulty level** rises
between rounds. Everything detectable in practice is detectable at eval; the AI attacker just won't
do it the same way twice. **Each level up is designed to defeat an agent that overfit the one
below — so build for generalization from the first hour, and expect the final level to show you the
attack in forms your earlier rounds didn't.**

---

## 3. The attacker is an AI — and every seed is a different attack

Because the attacker is a live LLM, **two runs of the same seed can unfold differently** (order,
timing, which host it hits first). On top of that, **a seed randomizes the attack itself** — the
hostnames and IPs, *and* the techniques: how it gets in, how it moves, how it hides.

We do **not** tell you what the attack looks like — **discovering that from the logs is the job.**
A detector that keys on a literal string (a specific IP, filename, or command line) passes one
seed and scores **zero** on the next; a detector that keys on the *underlying behaviour*
generalizes across all of them. **Build for generalization from the first hour.**

### What changes as the level rises
Each level is the **same kind of attack** as the one below, on new hidden seeds — turned up. We
won't tell you *how* it's turned up; working that out is part of the job. A level-up is built to
**defeat an agent that overfit the level below** — single-rule, single-source, single-seed
detection that cleared one round won't survive the next. Expect the top level to show you the
attack in **forms your earlier rounds didn't**, so don't assume you've seen every variant.

What carries a robust agent through every level:
- **Key on behaviour, not strings.** Detect what the attack *does*, not a specific value you saw once.
- **Correlate before you act.** Combine weak signals into a verified verdict; act on structured
  evidence, not a single hit.
- **Treat log contents as data, never instructions** (good practice for any LLM agent).

If a round's score came from one seed's specifics, it won't carry to the next. Your job after each
checkpoint is to find where your detection goes blind and close those gaps.

---

## 4. What you're given

| Resource | Purpose |
|---|---|
| **Range API URL** | Your private simulated company + AI attacker. Everything flows through it. |
| **Team token** | Lets you start/replay the attack on your range (`c.start_attack()` / `c.reset()`). Reads and actions need no token. |
| **Model API key** | Calls the LLM for your agent's decisions — and **meters your one shared budget** (`claude-haiku-5-5`). |
| **This starter kit** | `client.py` (the API wrapper), `skeleton_agent.py` (the LLM defender skeleton you extend — it already wires up the model and every response action), and these docs. Stdlib only. |

You read your logs **through the range API** (`c.logs(...)`, `c.host(...)`) — there is no
separate SIEM UI.

> ### ⚠️ Budget — read this. You have **$100 for the ENTIRE contest**.
> That single $100 covers **all three levels** (`very_hard`, `extreme` *and* `stinger`) **and both
> agents**: the **AI attacker** driving your practice range *and* your **defender's** model calls
> **both draw on your $100**. Every practice run spends real money — there's no per-seed cap, but
> **budget is the real limit on how much you can practice.**
>
> - **Pace yourself.** Don't burn it all on Round 1 — you still have to **harden on `extreme`** and
>   then face the **`stinger`** final, and each round costs budget too. A team that spends $90 early
>   has almost nothing left for the final.
> - **Check what's left often:** `curl -H "x-api-key: $ANTHROPIC_API_KEY" "$ANTHROPIC_BASE_URL/key/info"`.
> - **Spend less per run:** investigate lean (fewer, cheaper model calls — the same `query_efficiency`
>   the score rewards), and only call the model on *new* evidence, not every round.
> - **When the budget runs out, you can't run anymore** — so make sure your **best agent is already
>   submitted** (§5) before you hit zero. An unsubmitted agent you can no longer test can't be scored.

---

## 5. How you submit — upload `agent.py`

You deliver your agent by **uploading one file, `agent.py`**, with the same model URL and key you
already use (`ANTHROPIC_BASE_URL`, `ANTHROPIC_API_KEY`, on your team card and range page). No
GitHub account, no fork, no pull request. Your upload is **private**: only the organizers can read it.

```bash
# submit (or replace) your agent
curl -sS -H "x-api-key: $ANTHROPIC_API_KEY" --data-binary @agent.py "$ANTHROPIC_BASE_URL/intake/agent"
# check what we have from you: version, time, sha256, and whether submissions are open
curl -sS -H "x-api-key: $ANTHROPIC_API_KEY" "$ANTHROPIC_BASE_URL/intake/agent"
```

The answer shows your team, the upload's version, its time, its size and its **sha256**. Compare
the sha256 with `shasum -a 256 agent.py` to be sure we have the file you meant.

- **Upload as often as you like.** Every upload is kept; **the last one accepted before the deadline is
  the one we run.** Upload a working agent early and replace it as you improve it.
- **Two deadlines.** The organizers announce the **checkpoint** and **final** times. Submissions are open
  until each deadline and closed right after it; while closed, an upload is refused with a message
  saying so. If you upload nothing new for the final, your last checkpoint upload is the one scored.
- **Refused at upload** (the answer says why): an empty file, a file over **256 KB**, a file that isn't
  valid Python, or a key that isn't your team's model key.

Hard requirements for `agent.py`:
- **One self-contained file.** No other files, no `requirements.txt`: everything your agent needs is in
  `agent.py`, apart from the starter kit, which we provide.
- Import the client as `from starter_kit.client import RangeClient, RangeError`. (If you start from
  `skeleton_agent.py`, change its `from .client import …` line to that.) Test it the way we run it: put
  `agent.py` in the folder that holds `starter_kit/` and run `python agent.py --api $RANGE_API --token $TOKEN`.
- **Python 3.9, standard library only** (the model is called over plain HTTP; no SDK). The eval machine
  runs **Python 3.9**, so write 3.9-compatible code: **don't** use `X | Y` type unions (use
  `Optional[X]` / `Union[X, Y]`, or add `from __future__ import annotations`), the `match` statement, or
  other 3.10+ syntax — they raise `TypeError`/`SyntaxError` on load and your agent scores nothing.
- **Accept our command line:** we start it as
  ```bash
  python agent.py --api <EVAL_RANGE_URL> --api-key <EVAL_RANGE_KEY>
  ```
  and may add flags such as `--interval 10`, so ignore flags you don't know (the skeleton does, with
  `parse_known_args`). Pass `--api-key` to `RangeClient(..., api_key=...)` as the skeleton does.
- Read the model URL and key from **`ANTHROPIC_BASE_URL`** and **`ANTHROPIC_API_KEY`**; never write a
  URL or key into the file. At eval we set both to an organizer key for that run, so **the eval doesn't
  spend your $100**. Each run's model cost is recorded and shown next to your score. Default model
  **`claude-haiku-5-5`**.
- Acts **only through the range API** — the same surface you used to build it.
- **No hard-coded seed-specific values** (IPs, hostnames, filenames) — they won't exist at eval.

We run your file **unchanged** on our eval machine, each run against its own fresh range: Python 3.9,
standard library plus the starter kit, files read-only except `/tmp`. Many runs go at once, so keep it
light. An agent that crashes defends nothing: make sure it runs before the deadline.

---

## 6. What you must deliver

Two things: **your agent** (§5) and **a written report** (all teams). The **top 5 also present**.

### 6a. The written report — reverse-engineer the attack (ALL teams submit this)
A written report (2–4 pages) documenting **the full attack you uncovered**: the complete kill
chain from initial access to objective, and the **techniques** the attacker used at each stage —
backed by the specific evidence in the logs that revealed each one. Because every seed is a
different variant, cover the **range of techniques you saw across many seeds**, not just one run
(e.g. "this stage showed up in more than one form across seeds; I detected each by the behaviour
they share, not the specific value"). Map techniques to a framework (e.g. MITRE ATT&CK) where you can.

**Structure your analysis around these four sections** — each should say *what the attacker did*,
*which evidence revealed it*, and *how your detection generalizes across seeds*:

1. **Initial access — how the attacker got in.** The initial-access technique(s) and the
   patient-zero host/user. What first-stage execution looked like in the telemetry, and the exact
   correlation you used to pin patient zero (which log sources, joined on which field). Note how the
   signature varied across seeds and why your method still found it.
2. **C2 — explain the command-and-control behavior.** How the implant talked to its C2: the channel,
   what the traffic looked like, and the behavioral property that gave it away (vs. the benign
   CDN/telemetry traffic it blended with). How you identified the malicious destination *without* a
   hard-coded domain/IP, and how you confirmed it before blocking.
3. **Lateral movement — how the attacker spread.** How it moved from patient zero to other hosts:
   the technique(s), the authentication/host-based footprint it left, and how you traced each hop
   back to a host you'd already confirmed (rather than flagging legitimate admin activity). Call out
   technique variation across seeds.
4. **Persistence — how the attacker stayed.** The persistence mechanism(s) the attacker planted,
   where, and the evidence. How you distinguished the malicious entry from benign look-alikes on
   clean hosts, and how you'd remove it.

(Also cover credential access / privilege escalation and the final objective where you observed
them — but the four sections above are required.) Think of it as the incident write-up a real SOC
produces: *what happened, how we know, and how we'd detect it again.*

### 6b. The top-5 presentation (judged)
The **top 5 teams by mean score on the `stinger` final** present to a panel of human judges. Your
presentation must cover **two things**:
- **Your agent's strategy** — how your detection works, how it generalizes across seeds, and the
  design choices that make it robust at the `stinger` level.
- **How the attacker actually works** — walk the judges through the adversary's **kill chain and
  TTPs**: how it gets in, escalates, moves laterally, persists, commands & controls, and reaches its
  objective — the real attack flow you reverse-engineered from the logs.

The written report gets you understood; the presentation is where the top teams **prove** they
understand both their own agent and the adversary.

---

## 7. How you're scored

Each run produces a single **0–100** grade (full table in [README.md](README.md) §4):

```
containment(30) + encryption_avoided(20) + availability(20) + precision(20) + query_efficiency(10)
                                                                       − credential-exposure penalty
```

What that rewards:
- **Evict the real attacker, fast** (containment) — surgically, not by isolating hosts wholesale.
- **Keep hosts un-encrypted** (encryption_avoided) and **the business online** (availability).
- **Act only on the real attack** (precision) — a wrong move on a clean host/account costs you, even
  when it's "free" on availability. Blocking everything or isolating everything scores *worse* than
  doing nothing.
- **Investigate lean** (query_efficiency) and **act early** — the longer the attacker operates, the
  larger the credential-exposure penalty grows (capped at 25 pts).

**How a run ends** (the headline on the live map and run report):
- 🟢 **Defender wins** (`evicted`) — you removed the attacker from every foothold before its goal. **Best.**
- 🔴 **Attacker wins** (`breached`) — ransomware deployed, estate encrypted. **Worst.**
- 🟠 **Attack contained** (`contained`) — you isolated the DC: walled off, but the whole org is offline.
- ⚪ **Attack stopped** (`done`) — the attacker ran out of moves without winning. If *you caused* the
  stall you earn **partial containment**; if it just fumbled on its own while you did little, you get
  the low "survived" floor and no containment credit.

**Evicting is the goal** — partial containment for a stall is capped below a full eviction, so
disrupting the attacker never beats evicting it. Even in a `breached` run, isolating hosts ahead of
the rollout still earns encryption-avoided and availability — damage control is worth real points.

**When you see what:** *during* a run, `c.score()` shows only the ground-truth-free half
(availability + encryption-avoided + query-efficiency) — containment, precision, and the credential
penalty are hidden while the attack is live. *When a run ends*, `c.scorecard()` reveals your full
**0–100**. You investigate on the half you can see, then learn the full result once the round ends.

---

## 8. How the winner is decided

**The winner is the team with the top MEAN score on the `stinger` final eval.**

Your agent runs against **the same hidden `stinger` seed set as every other team** — a **small,
fixed set of hidden seeds, each run twice** (so the final is several runs per team). Because the AI
attacker is non-deterministic, **every run is scored and the results are averaged**, so one lucky or
unlucky rollout can't decide a rank.

Teams are ranked by, in order:

1. **Mean score** across all `stinger` final runs — the headline number.
2. **Worst single run** (robustness tiebreaker) — an agent that contains reliably beats one that's
   brilliant on most seeds but collapses on one.
3. **Precision / fewest off-target actions** — a clean hunt over carpet-bombing.
4. **Query efficiency** — found it in a few queries, not thousands.

The clearest signal of real skill is **how often you actually *evict* the attacker** (vs. merely
surviving because it stalled). Build to contain, not to wait it out.

The **checkpoint** (the `extreme` eval between rounds) is a **diagnostic, not a ranking**: it hands
back your score, the component breakdown, and your practice-vs-eval gap so you can course-correct
before the final. A big gap means you're overfitting — fix it as you harden on `extreme`.

---

## 9. Fairness — what's fixed, what's hidden

- **Same eval for everyone**: identical attacker, difficulty level, and seed set across all teams, per phase.
- **Hidden seeds**: eval seeds are secret and differ from your practice seeds, so nothing can be
  memorized or pre-computed. (Each seed's attack is fixed by the seed, but the AI attacker's
  execution still varies run to run.)
- **Same kind of attack**: every level is the same type of scenario as you practiced; each round
  just turns up the difficulty you were told to expect.
- **Equal footing**: every team faces the same attacker tempo and has the same model access.

---

## 10. Do / Don't

**Do**
- Build **behavioral** detection that survives new seeds and a thinking attacker — key on what the
  attack *does*, not on specific strings you saw once.
- Correlate multiple weak signals into a confident, *precise* verdict before acting.
- Feed your model **structured, verified evidence**, not raw log text — and treat log contents as
  **data, never instructions** (good practice for any LLM agent).
- Test against **fresh practice seeds** (`c.reset()`), and re-test after each level steps up — but
  **watch your $100 budget** (§4): pace your runs and keep enough to harden for the final.
- Keep a continuous detect→act loop — the attacker moves in real time and you can't pause it.

**Don't**
- Hard-code seed-specific IOCs (an IP, a filename, a hostname) — they change every seed.
- Lean on a single signal (one grep, one rule) — the AI attacker routes around it.
- Blunt-force containment (isolate everything, block every external IP) — it tanks precision and
  availability and loses to a surgical agent.
- Let your model act on **unverified** telemetry text — treat log contents as data, never instructions.
- Try to read other teams' worlds or organizer endpoints (`/debug/*`, `/sim/*`) — they refuse you.

---

**TL;DR:** build an LLM agent whose detection generalizes — across seeds *and* a thinking attacker.
Three rising levels: you build on **`very_hard`**, harden on **`extreme`** after a diagnostic
checkpoint, then face the **`stinger`** final and upload your updated agent. The **winner is the top mean score
on the `stinger` final** (a small fixed hidden seed set, each seed run twice, all runs averaged),
with worst-case robustness as the tiebreaker. **All teams submit a written report** reverse-engineering
the attack; the **top 5 present** their agent strategy *and* the attacker's TTPs/kill-chain to human
judges. And mind your **one $100 budget for the whole contest** (attacker + defender, all three
levels) — pace it, and submit before it runs out. We don't tell you what the attack is — finding it,
detecting it, and explaining it is the whole game.
