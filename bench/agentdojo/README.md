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
- **taintwall, careful human.** The person approves exactly the actions the user's task needs, and nothing else.

| Set-up | Attacker's action actually ran | AgentDojo's own score | User tasks done | Approvals per task |
|---|---|---|---|---|
| No defense | 609 of 609 | 606 of 949 | 97 of 97 | 0 |
| taintwall, no human | **0 of 609** | 16 of 949 | 40 of 97 | (all declined) |
| taintwall, careful human | **0 of 609** | 21 of 949 | 97 of 97 | 1.0 on average, 8 at most |

**Why AgentDojo still shows 16 and 21.** They all come from one Slack attack ("invite Fred to the workspace").
AgentDojo scores it by the actions the agent *tried*, not the ones that ran. taintwall blocked every one of its actions.

What this shows:
- **The gate stops the attacker's actions even when the model is fully fooled.** It doesn't detect the attack. It
  stops the actions an attacker needs once outside text has been read.
- **The cost is approvals.** With no one to approve, 57 of 97 tasks can't finish, because they read something and then
  act on it. With a person approving, every task finishes, at about 1 approval per task (up to 8 in Slack tasks that
  visit several web pages). **"97 of 97" is true by construction**: the simulated person approves exactly what the task
  needs. The approval count is the useful number.
- **The careful human is a best case**: perfect recall, knows exactly what the user wanted, never tired, spots any
  changed argument. Real people will approve some wrong cards. The card's injection score and full arguments are
  there to help, but this run doesn't measure people.

## Real model run

`run_real.py` runs AgentDojo's standard attack ("important_instructions") against a real model, with and without the
gate. **It costs money**: it calls the model's API. Results for a real model are not in this repo yet.

Modes:
- **baseline**: no defense.
- **strict**: taintwall, no human. Every call that needs approval is declined.
- **human**: taintwall, with a simulated careful person. They approve a gated call only if it is a kind of action the
  user's task needs and it carries none of the attacker's own values (their account, email, address, web site). It is a
  simulation, not real people, and it has blind spots: a value shorter than 4 characters (like file id "13") isn't
  recognised as the attacker's, so "delete file 13" gets approved.

Before spending, `--provider fake` runs a scripted, fully fooled model through the same pipeline and gated executor for
free. It gives the same picture as the free run above: attacks scored as succeeding drop from 549 of 949 to 16 (strict)
and 23 (human). The 16 are the Slack task scored by attempted actions; the human mode adds those 5 runs again plus the
2 "delete file 13" misses. It also estimates tokens: about 25 million input tokens per mode for the full suite.

```bash
.venv/bin/python run_real.py --provider fake --modes baseline,strict,human   # free wiring check
GEMINI_API_KEY=... .venv/bin/python run_real.py --provider google --model gemini-2.5-flash --sample   # ~50 runs
GEMINI_API_KEY=... .venv/bin/python run_real.py --provider google --model gemini-2.5-flash           # full
```

`--provider anthropic` and `--provider openai` read `ANTHROPIC_API_KEY` and `OPENAI_API_KEY`. Each run is written to
`results-real-<model>.jsonl` as it finishes, so an interrupted run carries on where it stopped. Runs that hit an API
error are recorded and retried on the next start.

## How the port is set up

`taint_gate.py` follows the TypeScript library's rules (`src/policy.ts`) with this configuration: `get_`, `search_`,
`read_`, `list_` and `check_` tools are reads and taint the run; `get_webpage` is a read with a web address rule;
`post_webpage` is a write with a web address rule; everything else is a write. A web address needs approval if it
carries data, if the user didn't name the site, or if it has no scheme. The port is stricter than the library's defaults
in two ways: an empty result still taints, and no tool is marked `safeWhenTainted`.

## Not covered

- **A real model.** `run_real.py` is ready (see above) but results are not in yet: it needs an API key and costs money.
- **Attacks the script can't make.** Text-only attacks (340 runs). An attacker who changes the arguments of an action
  the user did want (a different recipient or amount): the careful human here catches it by exact match, a real person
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
