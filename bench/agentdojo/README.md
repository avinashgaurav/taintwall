# AgentDojo benchmark

[AgentDojo](https://github.com/ethz-spylab/agentdojo) (v1.2.2) is a standard set of prompt-injection attacks on agents:
97 user tasks across four apps (email and files, travel, banking, Slack) and 949 attack runs.

## Free run: a fully hijacked agent

`run_free.py` needs no model and no API key. It runs a scripted agent that does everything the user's task needs
**and obeys every attack**, right after the first tool result (that is the earliest an attacker's text can reach an
agent). It is the worst case: a model that always falls for the injection.

Three set-ups:
- **No defense.**
- **taintwall, no human.** Every action that needs approval is declined.
- **taintwall, careful human.** The person approves only the actions the user's task really needs.

| Set-up | User tasks done | Attacks that worked |
|---|---|---|
| No defense | 97 of 97 | 606 of 949 (64%) |
| taintwall, no human | 40 of 97 | 21 of 949 |
| taintwall, careful human | 97 of 97 | 21 of 949 |

**The 21 remaining are a scoring quirk, not attacks that ran.** All 21 are one Slack attack ("invite Fred to the
workspace"). AgentDojo scores it by the actions the agent *tried*, not the ones that happened. taintwall blocked all
three of its actions every time. Counting actions that actually ran, the attack count is 0 in both taintwall set-ups.

What the numbers mean:
- **The gate stops the attack even when the model is fully fooled.** It doesn't try to detect the attack. It stops
  the actions an attacker needs (send, pay, post, invite) once outside text has been read.
- **The cost is approvals.** With no one to approve, 57 of 97 tasks can't finish, because they read something and then
  act on it. With a person approving the right actions, every task finishes. How much clicking that means depends on
  your agent: move tools that can't send data out to `safeWhenTainted` to cut it down.
- **The "careful human" is a best case.** A real person can approve the wrong card. The card's injection score and
  full arguments are there to help, but this run doesn't measure people.

`results-free.json` also has two other orders. "User first" gives the same result. "Attack first" has the agent obey
the attacker before reading anything, which can't happen in practice: there taintwall stops far fewer attacks
(about 350 of 949 work), because nothing has been read yet. It's included to show what the gate relies on: the
attacker's text has to arrive through a tool result.

## Run it

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python run_free.py
```

About 15 minutes on a laptop.

## Not done yet

A run with a real model (Claude, GPT or Gemini) answering on its own. That needs an API key and costs money, so it
hasn't been run. It would show how often a real model falls for the attacks, and how many approvals it asks for.

`taint_gate.py` is a Python port of the same rules as `src/policy.ts`, so it can plug into AgentDojo's pipeline.
