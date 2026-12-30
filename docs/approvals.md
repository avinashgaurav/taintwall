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
- `telegramApprover({ token, chatId, allowedUserIds, onAnswer })`: Approve and Deny buttons on your phone. See [Approve from your phone](#approve-from-your-phone-telegram).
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

## Approve from your phone (Telegram)

`telegramApprover` sends each held call to your private chat with a Telegram bot, with **Approve** and **Deny** buttons. It uses the global `fetch` and long polling, so there is no webhook server to run and no new dependency.

### Set up the bot

1. In Telegram, open a chat with **@BotFather**, send `/newbot`, pick a name and a username. BotFather replies with the bot token (it looks like `123456789:AA...`). Treat it like a password.
2. Open a chat with your new bot and send it any message (a bot can't message you first).
3. Get your chat id and user id with curl, not a browser, so the token stays out of your browser history. Paste the token when asked (it is not echoed or saved in your shell history):

   ```sh
   read -rs TG && curl -s "https://api.telegram.org/bot$TG/getUpdates"; unset TG
   ```

   In the answer, `message.chat.id` is the chat id and `message.from.id` is your user id. In a private chat they are the same number. Do this before you start taintwall: once it is polling, it takes the updates.

### In your code

```ts
import { createGuard, telegramApprover } from "taintwall";

let guard: ReturnType<typeof createGuard>;
const phone = telegramApprover({
  token: process.env.TELEGRAM_BOT_TOKEN!,   // from your secret manager
  chatId: 123456789,
  allowedUserIds: [123456789],
  onAnswer: (answer) => guard.decide(answer, executors),
});
guard = createGuard({ tools, approvals: { approver: phone } });
phone.start();   // long-polls for button presses; phone.stop() on shutdown

const r = await guard.run(run, "send_money", args);
if (r.status === "needs_approval") {
  const [request] = (await guard.pending()).filter((p) => p.id === r.approvalId);
  await phone.notify({ request, reason: r.reason });   // false if Telegram could not be reached: the call stays held
}
```

### In the MCP proxy

Save the token in taintwall's secret store, never in the client's config or on the command line:

```sh
taintwall-mcp secret set telegram-bot-token
```

Add your ids to the config and start the proxy with `--approver telegram` (or set `"approver": "telegram"` in the config):

```json
{ "approvals": { "telegram": { "chatId": 123456789, "allowedUserIds": [123456789] } } }
```

The token goes only to the Telegram Bot API; it is never passed to the MCP server and is scrubbed from every log line. A held call is sent to your phone and the agent gets the usual "it did not run" reply. Press Approve and the agent's next identical call runs once, exactly as after `taintwall-mcp approve <id>`. Press Deny and it is declined at once. The terminal commands keep working either way. If the token is missing, the proxy does not start.

Several proxies can share one bot if they share the same approvals folder: the button tokens are kept in `telegram-tokens.json` there (private to you), and a lease file (`telegram-poller.json`) makes sure only one of them polls Telegram at a time. Proxies with different approvals folders need different bots. If the token is refused (revoked), the proxy stops polling and logs it once; held calls stay held and the terminal still works.

### What it checks

- Only presses of its own buttons count. Message text is never read, so nobody can approve by typing.
- A press must come from the configured chat **and** an allowed user id, and must be on the message the button was sent with. Anything else is ignored and uses up nothing.
- Each button carries a random one-time token bound to the approval id and the exact call hash. The first press uses it up, for both buttons; a replay does nothing.
- A press becomes a signed answer that goes through the normal checks: the call hash must still match, the request must still be waiting and not expired, and it moves out of "pending" once.
- Every value on the card is shown on one line (line breaks and hidden characters appear as escapes), and every argument line starts with `| `, so a tool's arguments can't pose as the tool name, the reason or the instructions. The tool and approval id are in the header at the top.
- A card with anything cut short, or too long for one Telegram message, offers only Deny. See the whole call and approve it in a terminal.
- A press on a card whose text has changed since taintwall sent it is ignored and logged.
- Secret values the proxy holds for servers, and the bot token itself, are removed from the card.
- If a press can't be recorded, the card is replaced with the terminal command to use instead.
- Any error (no network, Telegram down, a bad answer) leaves the call held.

### Threat notes

- **Anyone holding your unlocked phone can approve.** Use a phone lock, and consider Telegram's own passcode.
- **Telegram sees the card**: the tool name, the arguments (redacted: secrets, card numbers, Aadhaar, PAN and one-time codes are hidden; account numbers, UPI ids and IFSC stay so you can see who gets paid) and why it was held. Bot chats are not end-to-end encrypted. If that is too much, use the terminal or your own approver.
- **Use a private chat with the bot**, not a group, and list only your own user id.
- **The bot token is as sensitive as the approval key.** Someone with it can send you fake cards, take button presses before taintwall sees them, and edit the text and buttons of a real card to disguise a harmful call. taintwall ignores a press on a card whose text changed since it was sent, but don't rely on that alone: keep the token only in taintwall's secret store, never in a config file, an environment variable or a browser URL. If it leaks, revoke it in BotFather (`/revoke`) and save the new one.
