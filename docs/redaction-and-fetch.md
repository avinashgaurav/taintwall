# Redaction and safe fetch

[Back to the README](../README.md)

## Redaction

On by default for every tool result. Use it directly too:

```ts
import { redactText, redactDeep } from "taintwall";

redactText("Pay to sam@okhdfcbank, PAN ABCPE1234F, card 4111 1111 1111 1111").text;
// "Pay to [UPI], PAN [PAN], card [CARD]"

redactDeep({ card_number: "4111111111111111", name: "Sam" });
// { card_number: "[CARD]", name: "Sam" }
```

Phone numbers, order IDs, PNRs and amounts are kept. Card numbers must pass the Luhn check, and Aadhaar numbers must pass the Verhoeff check, so ordinary numbers aren't hidden by mistake. Turn it off with `redactOutputs: false`.

## Safe fetch

```ts
import { safeFetchText, guardedFetch } from "taintwall/fetch";

const page = await safeFetchText("https://example.com/pricing");   // throws for private addresses
const mcp = new SomeClient({ fetch: guardedFetch });                // public HTTPS only, no redirects
```
