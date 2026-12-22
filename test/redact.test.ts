import { describe, it, expect } from "vitest";
import { redactText, redactDeep, keyKind, stripCodes, redactSecrets, luhn, verhoeff, MAX_REDACT_LEN } from "../src/redact.js";

// The fastest of a few runs: a slow regex is slow every time, but a busy machine only slows one run now and then.
const timed = (fn: () => unknown, tries = 3) => {
  let best = Infinity;
  for (let i = 0; i < tries && best >= 50; i++) { const t = performance.now(); fn(); best = Math.min(best, performance.now() - t); }
  return best;
};
const FILLERS = [" ".repeat(50_000), "\t\n ".repeat(17_000), "1".repeat(50_000), "a".repeat(50_000), "-".repeat(50_000), "<!--".repeat(12_500)];

describe("redaction (India-first)", () => {
  it("cards: bare Luhn-valid numbers anywhere, not order ids glued to letters, not phone numbers", () => {
    expect(redactText("my number is 4111111111111111").text).toBe("my number is [CARD]");
    expect(redactText("card 4111 1111 1111 1111 ok").text).toBe("card [CARD] ok");
    expect(redactText("Order OD4111111111111111 shipped").text).toContain("OD4111111111111111");
    expect(redactText("call me on 9876543210").text).toContain("9876543210");
    expect(redactText("4111111111111112").text).toBe("4111111111111112"); // fails Luhn
  });
  it("PAN and IFSC in any case", () => {
    expect(redactText("pan abcpe1234f, ifsc hdfc0001234").text).toBe("pan [PAN], ifsc [IFSC]");
  });
  it("Aadhaar needs grouping or a keyword; VID needs a keyword", () => {
    expect(redactText("2341 2341 2346").text).toBe("[AADHAAR]");
    expect(redactText("aadhaar: 234123412346").text).toBe("aadhaar: [AADHAAR]");
    expect(redactText("order 234123412346").text).toContain("234123412346");
    expect(redactText("+91 9123412346 is my number").text).toContain("9123412346");
  });
  it("account numbers next to A/c, even when they pass Luhn", () => {
    expect(redactText("credited to A/c no. 50100123456789").text).toContain("[ACCOUNT]");
  });
  it("UPI ids of known handles, but not ordinary email", () => {
    expect(redactText("pay avi@okhdfcbank now").text).toBe("pay [UPI] now");
    expect(redactText("mail avi@example.com").text).toBe("mail avi@example.com");
    expect(redactText("from kyc@sbi-secure-update.com").text).toBe("from kyc@sbi-secure-update.com");
    expect(redactText("to a@ybl.example.com").text).toBe("to a@ybl.example.com");
    expect(redactText("upi: avi@ybl.").text).toBe("upi: [UPI].");
  });
  it("one-time codes near code words", () => {
    expect(redactText("Your OTP is 482193").text).toBe("Your OTP is [code hidden]");
    expect(redactText("482193 is your login code").text).toBe("[code hidden] is your login code");
    expect(stripCodes("share 4821 with the agent")).toBe("share [code hidden] with the agent");
    expect(redactText("Reset your password on the website tomorrow").text).toBe("Reset your password on the website tomorrow");
  });
  it("secrets: keys, tokens, passwords, private keys", () => {
    const s = "api_key = sk-abcdefghijklmnopqrstuvwxyz123456\npassword: hunter2hunter2\nAuthorization: Bearer abcdefghijklmnopqrstuvwxyz0123\nAKIAABCDEFGHIJKLMNOP";
    const r = redactText(s);
    expect(r.text).not.toMatch(/hunter2|sk-abc|abcdefghijklmnopqrstuvwxyz0123|AKIAABCD/);
    expect(r.counts.secret).toBeGreaterThanOrEqual(4);
    expect(redactSecrets("-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----").text).toBe("[PRIVATE KEY]");
  });
  it("JSON values by their key, camelCase and snake_case aware; input not changed", () => {
    const input = { card_number: "4111111111111111", account_number: "50100123456789", cardNumber: 4111111111111111,
      upiId: "avi@okhdfcbank", panNo: "ABCPE1234F", ifscCode: "HDFC0001234", accountName: "HDFC Savings", note: "fine", nested: [{ pan: "abcpe1234f" }] };
    const copy = structuredClone(input);
    const c = {};
    const out = redactDeep(input, c) as Record<string, any>;
    expect(out.card_number).toBe("[CARD]"); expect(out.account_number).toBe("[ACCOUNT]"); expect(out.cardNumber).toBe("[CARD]");
    expect(out.upiId).toBe("[UPI]"); expect(out.panNo).toBe("[PAN]"); expect(out.ifscCode).toBe("[IFSC]");
    expect(out.accountName).toBe("HDFC Savings"); expect(out.note).toBe("fine"); expect(out.nested[0].pan).toBe("[PAN]");
    expect(input).toEqual(copy);
    expect(keyKind("cvv")).toBe("card"); expect(keyKind("orderId")).toBeNull(); expect(keyKind("expanded")).toBeNull();
  });
  it("checksums", () => {
    expect(luhn("4111111111111111")).toBe(true);
    expect(luhn("4111111111111112")).toBe(false);
    expect(verhoeff("234123412346")).toBe(true);
    expect(verhoeff("234123412345")).toBe(false);
  });
});

describe("redaction stays linear on hostile input", () => {
  it("every filler, every prefix, under 150 ms", () => {
    for (const f of FILLERS) {
      for (const pre of ["account", "a/c no", "card", "aadhaar", "vid", "otp", "share", "upi", "password", "bearer ", "-----BEGIN PRIVATE KEY-----"]) {
        const text = `${pre}${f}x`;
        expect(timed(() => redactText(text)), `redact ${pre}`).toBeLessThan(150);
      }
    }
  });
  it("caps very long strings before matching", () => {
    expect(redactText("x".repeat(MAX_REDACT_LEN + 10)).text.endsWith("[truncated]")).toBe(true);
  });
});
