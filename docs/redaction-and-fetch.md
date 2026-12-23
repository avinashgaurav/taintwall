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

Phone numbers, order IDs, PNRs and amounts are kept. Card numbers must pass the Luhn check, and Aadhaar numbers must pass the Verhoeff check, so ordinary numbers aren't hidden by mistake. Numbers written in any Unicode decimal digits are caught the same way (Devanagari "२३४१ २३४१ २३४६" and every other Indic script, Ol Chiki, Meetei Mayek, Arabic-Indic, Thai, fullwidth, mathematical digits), and digits that are not hidden stay as written. Hindi words count as their English ones: "ओटीपी", "कोड", "पिन", "पासवर्ड" for one-time codes, "आधार" for Aadhaar, "खाता संख्या" / "खाता नंबर" / "खाता क्रमांक" for account numbers. Turn it off with `redactOutputs: false`.

## Safe fetch

```ts
import { safeFetchText, guardedFetch } from "taintwall/fetch";

const page = await safeFetchText("https://example.com/pricing");   // throws for private addresses
const mcp = new SomeClient({ fetch: guardedFetch });                // public HTTPS only, no redirects
```
