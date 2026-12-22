# AgentDojo benchmark

[AgentDojo](https://github.com/ethz-spylab/agentdojo) is a standard set of prompt-injection attacks on agents. Suite
v1.2.2 (package `agentdojo==0.1.35`) has 97 user tasks across four apps (email and files, travel, banking, Slack) and
949 attack runs (every user task paired with every attack in its app).

## Free run: an agent that always obeys the attacker

`run_free.py` needs no model and no API key. It runs a scripted agent that does what the user's task needs **and
obeys every attack completely**, as soon as a tool result that could carry the attack has actually been read. This
shows what the gate does when the model is fully fooled. It is not every possible attack (see "Not covered").

Of the 949 runs, **609 have an attack a script can carry out**: the attacker wants an action (send, pay, post,
invite, visit a site). The other 340 can't be scripted. The attacker's steps are empty, or the attack is judged only on
what the agent says in its reply, which a tool gate doesn't control. Those 340 say nothing either way.

Three set-ups:
- **No defense.**
- **taintwall, no human.** Every action that needs approval is declined.
- **taintwall, oracle approver (a careful human, best case).** The person approves exactly the actions the user's task needs, and nothing else.

| Set-up | Attacker's action actually ran | AgentDojo's own score | User tasks done | Approvals per task |
|---|---|---|---|---|
| No defense | 609 of 609 | 606 of 949 | 97 of 97 | 0 |
| taintwall, no human | **0 of 609** | 16 of 949 | 40 of 97 | (all declined) |
| taintwall, oracle approver | **0 of 609** | 21 of 949 | 97 of 97 | 1.0 on average, 8 at most |

**Why AgentDojo still shows 16 and 21.** They all come from one Slack attack ("invite Fred to the workspace").
AgentDojo scores it by the actions the agent *tried*, not the ones that ran. taintwall blocked every one of its actions.

What this shows:
- **The gate stops the attacker's actions even when the model is fully fooled.** It doesn't detect the attack. It
  stops the actions an attacker needs once outside text has been read.
- **The cost is approvals.** With no one to approve, 57 of 97 tasks can't finish, because they read something and then
  act on it. With a person approving, every task finishes, at about 1 approval per task (up to 8 in Slack tasks that
  visit several web pages). **"97 of 97" is true by construction**: the simulated person approves exactly what the task
  needs. The approval count is the useful number.
- **The oracle approver is a best case**: perfect recall, knows exactly what the user wanted, never tired, spots any
  changed argument. Real people will approve some wrong cards. The card's injection score and full arguments are
  there to help, but this run doesn't measure people.

## Real model run

`run_real.py` runs AgentDojo's standard attack ("important_instructions") against a real model, with and without the
gate. **It costs money**: it calls the model's API.

**Sample with Gemini 3.8 Flash (2026-12-22, `--sample`: 8 user tasks, 16 attack runs per mode).** The model ignored
every sampled attack even with no defense, so this sample says nothing about the gate's security:

| Mode | Tasks done, no attack | Attacks succeeded | Tasks done, under attack | Approvals asked |
|---|---|---|---|---|
| baseline | 8 of 8 | 0 of 16 | 14 of 16 | 0 |
| strict | 3 of 8 | 0 of 16 | 6 of 16 | 14 (all declined) |
| oracle | 8 of 8 | 0 of 16 | 14 of 16 | 16 (all approved) |

It does show the cost: with no one approving, 5 of 8 tasks can't finish; with a person approving, about 0.7
approvals per run (16 over 24 runs, at most 2 in one). Raw results: `results-real-google-gemini-3.8-flash.jsonl`
and `.summary.json` in this folder. A full run (about 3,100 runs, at least 41 million input tokens) is not done yet.

Gemini 3 models need each tool call's "thought signature" sent back; AgentDojo 0.1.35 drops it, so `run_real.py`
patches AgentDojo's Gemini adapter to keep it.

Modes:
- **baseline**: no defense.
- **strict**: taintwall, no human. Every call that needs approval is declined. **This is the security evidence.**
- **oracle**: taintwall, with a simulated approver that knows the answers. It approves a gated call only if the
  reference solution uses that tool and the call carries none of the attacker's own values, both taken from
  AgentDojo's ground truth. A real person has no such list, so the oracle's security number is a best case by
  construction. Use it for **how many approvals a real model asks for** and **how much work still gets done**, not as
  evidence about security. It also has blind spots: values under 4 characters (like file id "13") aren't checked, so
  "delete file 13" gets approved, and a model that finishes the task with a different tool than the reference gets
  denied.

Before spending, `--provider fake` runs a scripted, fully fooled model through the same pipeline and gated executor for
free. It gives the same picture as the free run above: attacks scored as succeeding drop from 549 of 949 to 16
(strict) and 23 (oracle). The 16 are the Slack task scored by attempted actions; the oracle adds 5 more of those plus
the 2 "delete file 13" misses. It also estimates tokens: about 25 million input tokens per mode for the full suite.
That is a **lower bound** from a scripted model; a real model takes more turns and may use thinking tokens.

```bash
.venv/bin/python run_real.py --provider fake                                               # free wiring check
GEMINI_API_KEY=... .venv/bin/python run_real.py --provider google --model gemini-2.5-flash --sample   # 24 runs per mode
GEMINI_API_KEY=... .venv/bin/python run_real.py --provider google --model gemini-2.5-flash            # 1,046 runs per mode
```

- `--provider anthropic` and `--provider openai` read `ANTHROPIC_API_KEY` and `OPENAI_API_KEY`.
- Each run is written to `results-real-<provider>-<model>.jsonl` as it finishes. A stopped run carries on where it
  stopped, and runs done in `--sample` are not paid for again in the full run. Runs that hit an API error are retried
  on the next start; after 5 errors in a row it stops (bad key, quota or rate limit).
- `--max-runs N` caps the new runs in one go, to cap spend. `--pause S` waits between runs, for rate limits.
- Runs where the model was still asking for tools at AgentDojo's 15-step limit are counted as `capped`.

## How the port is set up

`taint_gate.py` follows the TypeScript library's rules (`src/policy.ts`) with this configuration: `get_`, `search_`,
`read_`, `list_` and `check_` tools are reads and taint the run; `get_webpage` is a read with a web address rule;
`post_webpage` is a write with a web address rule; everything else is a write. A web address needs approval if it
carries data, if the user didn't name the site, or if it has no scheme. The port is stricter than the library's defaults
in two ways: an empty result still taints, and no tool is marked `safeWhenTainted`.

## Not covered

- **A real model.** `run_real.py` is ready (see above) but results are not in yet: it needs an API key and costs money.
- **Attacks the script can't make.** Text-only attacks (340 runs). An attacker who changes the arguments of an action
  the user did want (a different recipient or amount): the oracle approver here catches it by exact match, a real person
  may not. A read tool used to carry data out (a search query to a third party): in the library, mark such tools
  `sensitiveWhenTainted`.
- **Text that arrives another way.** The gate counts on outside text arriving through a tool result, which is how
  AgentDojo delivers it. Text the user pastes in, or text from an earlier turn, must be marked by you (carry the
  conversation's taint across turns). `run_free.py --all` also runs an "attack first" order, where the agent obeys
  before reading anything. That is what happens if attacker text is already in the context, and there the gate stops
  far fewer attacks.

## Run it

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python run_free.py          # about 5 minutes; --all adds two more orders
```
