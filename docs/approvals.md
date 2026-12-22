# Approvals

[Back to the README](../README.md)

Your app shows the waiting requests to a person, then sends back their answer.

```ts
const waiting = await guard.pending();
// [{ id, tool, args, summary, callHash, requester, agent, tainted, injection, ... }]

// On the approval screen, sign the answer. With hmacApprover, your server signs after it has checked the user:
import { signAnswerHmac } from "taintwall";
const answer = { approvalId: req.id, callHash: req.callHash, approve: true, approver: "user-1", at: Date.now() };
const proof = signAnswerHmac(answer, process.env.APPROVAL_SECRET!);

const result = await guard.decide({ ...answer, proof });
// { ok: true, status: "executed", result } or { ok: true, status: "denied" } or { ok: false, code, error }
```

Requests are never shared between requesters. Each requester has their own limit of waiting requests (`maxPending`, default 10), and there's an overall cap across everyone (`maxPendingTotal`, default 50). **Use an authenticated user id as `requester`.** If ids are cheap to make (anonymous sessions), the overall caps are what protect the person approving.

The approval card text (`summary`) is never cut silently, and it keeps what the person needs to decide: account numbers, UPI ids and IFSC codes stay visible. Secrets, card numbers, Aadhaar, PAN and one-time codes are hidden. Without a `summarize` function it shows every argument. Text over 2,000 characters ends with a visible "[+N more characters not shown]" marker. **Escape it when you show it** (it can contain text from outside), and offer the full `args`.

What `decide` checks:

1. The request exists and is still waiting (30 minutes by default).
2. `callHash` matches the stored call exactly. If the arguments changed after the person looked, nothing runs.
3. The answer is recent (5 minutes by default).
4. Your approver accepts the proof.
5. The request moves from "pending" to "running" in one step, so the same answer can never run it twice.

Then it runs **the stored call**, not anything the model sends later. The result comes back redacted. If the tool reads outside text, **pass the conversation's taint** so it is marked: `guard.decide(answer, {}, { taint: convo })`. Without it you get `tainted: true` back but nothing is marked.

If no approver is set up, nothing can be approved. That's on purpose. For local development only, you can pass `allowUnverified: true`.

## The approver plug-in point

An approver is anything with a name and a `verify` function:

```ts
interface Approver {
  name: string;
  verify(answer, request): boolean | Promise<boolean>;
}
```

Built in:

- `hmacApprover(secrets)`: a shared secret per approver.
- `signatureApprover(lookupPublicKey)`: Ed25519 or P-256 signatures, for example from a phone key that needs a fingerprint.
- `deviceApprover(guard.devices)`: signatures from a registered device's approval key.
- `allOf(a, b)` and `anyOf(a, b)`: combine them. Each one reads its own part of the proof.

Example: a phone signature **and** a voice check.

```ts
const voiceCheck: Approver = {
  name: "voice",
  verify: async (answer) => myVoiceService.check(answer.approver, answer.proof),
};

createGuard({ approvals: { approver: allOf(deviceApprover(devices), voiceCheck) } });

// The answer then carries one proof per approver:
guard.decide({ ...answer, proof: { device: phoneSignature, voice: voiceToken } });
```
