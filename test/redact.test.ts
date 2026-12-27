import { describe, it, expect } from "vitest";
import { redactText, redactDeep, keyKind, stripCodes, redactSecrets, luhn, verhoeff, asciiDigits, MAX_REDACT_LEN } from "../src/redact.js";
import { budget } from "./helpers/perf.js";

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

describe("issue #25 gaps", () => {
  it("UPI ids followed by -text or .digit are hidden", () => {
    expect(redactText("pay sam@ybl-SAMEER").text).toBe("pay [UPI]-SAMEER");
    expect(redactText("pay sam@ybl.5 now").text).toBe("pay [UPI].5 now");
    expect(redactText("upi sam@okaxis-2 ok").text).toBe("upi [UPI]-2 ok");
  });
  it("emails and domains are still not mangled as UPI", () => {
    // Local parts of 2+ characters, so the UPI rule could match them if it were wrong.
    for (const t of ["sam@ybl.co.in", "ab.c@gmail.com", "to sam@ybl.example.com", "from kyc@sbi-secure-update.com", "sam@paytm.com", "sam@hsbc.com",
      "sam@sbi.in", "support@jio.com", "info@airtel.in", "sam@ybl.org", "sam@fam.app", "sam@kotak.com", "sam@hdfcbank.com", "ops@axisbank.co.in",
      "sam@ybl@example.com", "see https://sbi.co.in/sam@sbi.co.in"]) {
      const r = redactText(t);
      expect(r.text, t).toBe(t);
      expect(r.counts.upi, t).toBeUndefined();
    }
    // Known limit: a UPI id run into a word after a dot reads as an email.
    expect(redactText("sam@ybl.Thanks").text).toBe("sam@ybl.Thanks");
  });
  it("secret values that start with [ are hidden", () => {
    expect(redactText("token=[hunter2xyz]").text).toBe("token=[SECRET]");
    expect(redactText("apiToken=[abcdefghijkl]").text).toBe("apiToken=[SECRET]");
  });
  it("a placeholder at the start of a value does not hide the rest", () => {
    const cases: [string, string][] = [
      ["token=[SECRET]hunter2hunter2", "token=[SECRET]"],
      ["token=[secret]hunter2hunter2", "token=[SECRET]"],
      ["password=[UPI]hunter2hunter2", "password=[SECRET]"],
      ["api_key=[CARD]sk1234567890abc", "api_key=[SECRET]"],
      ["password=[REDACTED]xyz12345678", "password=[SECRET]"],
      ["private_key=[PRIVATE KEY]hunter2hunter2", "private_key=[SECRET]"],
      ['password="[SECRET]realpass123"', 'password="[SECRET]"'],
      ['{"password":"[SECRET]hunter2hunter2"}', '{"password":"[SECRET]"}'],
      ["dbPassword=[SECRET]hunter2hunter2", "dbPassword=[SECRET]"],
      ["Authorization: Bearer [SECRET]abcdefghijklmnopqrstuvwx", "Authorization: Bearer [SECRET]"],
      ["Authorization: Basic [SECRET]dXNlcjpwYXNz", "Authorization: Basic [SECRET]"],
      ["postgres://u:[SECRET]@x:realpass@h.com/db", "postgres://u:[SECRET]@h.com/db"],
      ["password=[SECRET]\\nhunter2hunter2", "password=[SECRET]"],
    ];
    for (const [input, out] of cases) {
      const r = redactText(input);
      expect(r.text, input).toBe(out);
      expect(r.counts.secret, input).toBe(1);
    }
  });
  it("placeholders and short arrays are left alone, so redacting twice changes nothing", () => {
    for (const t of ['{"private_key":"[PRIVATE KEY]"}', "password=[SECRET]", "dbPassword=[SECRET]", "token: [REDACTED]", "password=[secret]", "postgres://u:[SECRET]@h.com/x",
      "Authorization: Bearer [SECRET]", "Authorization: Basic [SECRET]", '{"private_key":"[PRIVATE KEY]\\n"}', "tokens=[1,2,3]", "secret=[a, b]"]) {
      const r = redactText(t);
      expect(r.text, t).toBe(t);
      expect(r.counts.secret, t).toBeUndefined();
    }
    const once = redactText('{"private_key":"-----BEGIN PRIVATE KEY-----\\nMIIE\\n-----END PRIVATE KEY-----"} token=[hunter2xyz] postgres://u:pw123456@h.com/x pay sam@ybl');
    expect(redactText(once.text)).toEqual({ text: once.text, counts: {} });
  });
  it("a NUL next to a word cannot hide a secret, code or id", () => {
    expect(redactText("x\u0000password=hunter2hunter2").text).toBe("xpassword=[SECRET]");
    expect(redactText("my\u0000token=abcdefghijkl").text).toBe("mytoken=[SECRET]");
    expect(redactText("pass\u0000word=hunter2hunter2").text).toBe("password=[SECRET]");
    expect(redactText("OTP\u0000482193").text).toBe("OTP[code hidden]");
    expect(redactText("pay\u0000sam@ybl").text).toBe("pay[UPI]");
    const r = redactText("x\u0000password=hunter2hunter2 and api_key=sk-abcdefghijklmnopqrstuvwxyz");
    expect(r.counts.secret).toBe(2);
    expect(r.text).not.toContain("\u0000");
  });
  it("a NUL read both ways in one text cannot hide a secret or code", () => {
    expect(redactText("x\u0000pass\u0000word=hunter2hunter2").text).toBe("xpassword=[SECRET]");
    expect(redactText("O\u0000TP\u0000482193").text).toBe("OTP[code hidden]");
    expect(redactText("x\u00004111\u0000111111111111").text).toBe("x[CARD]");
    expect(redactText("pa\u0000ss\u0000word=hunter2hunter2").text).toBe("password=[SECRET]");
  });
  it("a NUL used as a space cannot hide a token, Aadhaar or VID", () => {
    expect(redactText("Bearer\u0000abcdefghijklmnopqrstuv").text).toBe("Bearer [SECRET]");
    expect(redactText("Authorization:\u0000Bearer\u0000abcdefghijklmnopqrstuv").text).toBe("Authorization:Bearer [SECRET]");
    expect(redactText("Authorization: Basic\u0000dXNlcjpwYXNzd29yZA==").text).toBe("Authorization: Basic [SECRET]");
    expect(redactText("2341\u00002341\u00002346").text).toBe("[AADHAAR]");
    expect(redactText("virtual\u0000id 1234567890123455").text).toBe("virtualid [VID]");
    expect(redactText("card 4111\u00001111\u00001111\u00001111").text).toBe("card [CARD]");
    // Both readings in one text: a NUL as a space and a NUL inside a word.
    expect(redactText("Bearer\u0000abcdefghijklmnopqrstuv and pass\u0000word=hunter2hunter2").text).toBe("Bearer [SECRET] and password=[SECRET]");
  });
  it("a NUL used as a space in a private key header cannot hide the key", () => {
    const body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC";
    for (const begin of ["-----BEGIN\u0000PRIVATE KEY-----", "-----BEGIN PRIVATE\u0000KEY-----", "-----BEGIN\u0000RSA\u0000PRIVATE\u0000KEY-----"]) {
      const out = redactText(`x ${begin}\n${body}\n-----END\u0000PRIVATE KEY-----\ny`).text;
      expect(out).not.toContain(body);
      expect(out).toContain("[PRIVATE KEY]");
      expect(out.endsWith("y")).toBe(true);
    }
  });
  it("text with NULs is read loosely on purpose: a key name glued to a word still counts", () => {
    expect(redactText("bypass=somevalue1\u0000").text).toBe("bypass=[SECRET]");
    expect(redactText("bypass=somevalue1").text).toBe("bypass=somevalue1");
  });
  it("a flood of private-use characters does not switch the NUL check off", () => {
    let flood = "";
    for (let c = 0xe000; c <= 0xf8ff; c++) flood += String.fromCharCode(c);
    const r = redactText(`${flood}x\u0000password=hunter2hunter2`);
    expect(r.text).toBe(`${flood}xpassword=[SECRET]`);
    expect(r.counts.secret).toBe(1);
  });
  it("NUL is dropped from plain text and still cannot forge a kept account", () => {
    expect(redactText("hello\u0000world").text).toBe("helloworld");
    expect(redactText("a \u0000acct0\u0000 b A/c 123456789012", { keep: ["account"] }).text).toBe("a acct0 b A/c 123456789012");
  });
});

describe("redaction stays linear on hostile input", () => {
  it("every filler, every prefix, under 150 ms", () => {
    for (const f of FILLERS) {
      for (const pre of ["account", "a/c no", "card", "aadhaar", "vid", "otp", "share", "upi", "password", "bearer ", "-----BEGIN PRIVATE KEY-----"]) {
        const text = `${pre}${f}x`;
        expect(timed(() => redactText(text)), `redact ${pre}`).toBeLessThan(budget(400));
      }
    }
  });
  it("text full of NULs stays fast", () => {
    for (const f of ["\u0000".repeat(50_000), "password\u0000".repeat(5_000), "a\u0000".repeat(25_000), "x\u0000pass\u0000word=".repeat(4_000), "1\u0000a".repeat(16_000),
      "a_".repeat(25_000) + "\u0000", "a@ybl-".repeat(8_000), "a@ybl.".repeat(8_000), "token=[".repeat(8_000), "token=[SECRET]".repeat(5_000), "Bearer [SECRET]".repeat(5_000)]) {
      expect(timed(() => redactText(f)), JSON.stringify(f.slice(0, 10))).toBeLessThan(budget(400));
    }
  });
  it("kept account numbers with NULs stay fast", () => {
    for (const unit of ["A/c 123456789012\u0000 ", "a/c 123456789\u0000", "a/c 123456789\u0000\u0000\u0000"]) {
      const text = unit.repeat(Math.ceil(MAX_REDACT_LEN / unit.length)).slice(0, MAX_REDACT_LEN);
      expect(timed(() => redactText(text, { keep: ["account"] })), JSON.stringify(unit)).toBeLessThan(budget(400));
    }
  });
  it("caps very long strings before matching", () => {
    expect(redactText("x".repeat(MAX_REDACT_LEN + 10)).text.endsWith("[truncated]")).toBe(true);
  });
});

describe("numbers written in Indic digits (#32)", () => {
  it("reads Indic, Arabic-Indic and fullwidth digits as ASCII without changing the length", () => {
    expect(asciiDigits("०१२३४५६७८९ ٠٩ ۰۹ ０９ abc")).toBe("0123456789 09 09 09 abc");
    expect(asciiDigits("२०२६").length).toBe(4);
    // Any Unicode decimal digit, including ones outside the BMP (two UTF-16 units each, one ASCII digit out).
    expect(asciiDigits("᱐᱙ ꯰꯹ ༠༩ ๐๙ ၀၉ 𝟎𝟗 𝟘𝟡 𝟿")).toBe("09 09 09 09 09 09 09 9");
  });
  it("Devanagari Aadhaar, spaced and unspaced, keeps the Hindi around it", () => {
    expect(redactText("आधार २३४१ २३४१ २३४६").text).toBe("आधार [AADHAAR]");
    expect(redactText("मेरा आधार नंबर २३४१-२३४१-२३४६ है।").text).toBe("मेरा आधार नंबर [AADHAAR] है।");
    expect(redactText("मेरा आधार २३४१२३४१२३४६ है").text).toBe("मेरा आधार [AADHAAR] है");
    expect(redactText("aadhaar: २३४१२३४१२३४६").counts).toEqual({ aadhaar: 1 });
    // Twelve digits with no Aadhaar word stay, as with ASCII digits.
    expect(redactText("ऑर्डर २३४१२३४१२३४६").text).toBe("ऑर्डर २३४१२३४१२३४६");
  });
  it("mixed ASCII and Indic digits", () => {
    expect(redactText("२३४१ 2341 २३४६").text).toBe("[AADHAAR]");
    expect(redactText("card 4111 ११११ 1111 ११११ ok").text).toBe("card [CARD] ok");
  });
  it("a number that fails its checksum stays as written", () => {
    expect(redactText("आधार २३४१ २३४१ २३४७").text).toBe("आधार २३४१ २३४१ २३४७");
    expect(redactText("कार्ड ४१११ ११११ ११११ १११२").text).toBe("कार्ड ४१११ ११११ ११११ १११२");
  });
  it("cards with Luhn, grouped and bare", () => {
    expect(redactText("कार्ड ४१११ ११११ ११११ ११११ से भुगतान").text).toBe("कार्ड [CARD] से भुगतान");
    expect(redactText("card ४१११११११११११११११").text).toBe("card [CARD]");
  });
  it("phone numbers stay, as with ASCII digits, and are written as they were", () => {
    expect(redactText("कॉल करें +९१ ९८७६५ ४३२१०").text).toBe("कॉल करें +९१ ९८७६५ ४३२१०");
    expect(redactText("+९१ ९१२३४१२३४६ मेरा नंबर है").text).toBe("+९१ ९१२३४१२३४६ मेरा नंबर है");
  });
  it("one-time codes near OTP or ओटीपी", () => {
    expect(redactText("Your OTP is ४८२१९३").text).toBe("Your OTP is [code hidden]");
    expect(redactText("आपका ओटीपी ४८२१९३ है").text).toBe("आपका ओटीपी [code hidden] है");
    expect(redactText("ओटीपी: ४८२ १९३").text).toBe("ओटीपी: [code hidden]");
    expect(redactText("४८२१९३ आपका ओटीपी है").text).toBe("[code hidden] आपका ओटीपी है");
    expect(redactText("आपका ओटीपी 482193 है").counts).toEqual({ otp: 1 });
    expect(stripCodes("OTP ४८२१९३, २०२६")).toBe("OTP [code hidden], २०२६");
  });
  it("PAN digits and account numbers", () => {
    expect(redactText("पैन ABCPE१२३४F").text).toBe("पैन [PAN]");
    expect(redactText("A/c no. ५०१००१२३४५६७८९ में").text).toBe("A/c no. [ACCOUNT] में");
    expect(redactText("खाता संख्या ५०१००१२३४५६७८९ ठीक").text).toBe("खाता संख्या [ACCOUNT] ठीक");
  });
  it("a kept account number comes back as written, and the card rule does not hide it", () => {
    const r = redactText("A/c ५०१००१२३४५६७८९ ओटीपी ४८२१९३", { keep: ["account"] });
    expect(r.text).toBe("A/c ५०१००१२३४५६७८९ ओटीपी [code hidden]");
    expect(r.counts).toEqual({ otp: 1 });
    expect(redactText("a/c ४१११११११११११११११", { keep: ["account"] }).text).toBe("a/c ४१११११११११११११११");
  });
  it("digits that are not PII stay as written", () => {
    expect(redactText("वर्ष २०२६ में कीमत ₹४९९ और ऑर्डर ८८२१").text).toBe("वर्ष २०२६ में कीमत ₹४९९ और ऑर्डर ८८२१");
    expect(redactText("२०२६ आधार २३४१ २३४१ २३४६ ₹४९९").text).toBe("२०२६ आधार [AADHAAR] ₹४९९");
  });
  it("secrets and NULs with Indic digits", () => {
    expect(redactText("password=१२३४५६७८९० २०२६").text).toBe("password=[SECRET] २०२६");
    expect(redactText("आधार २३४१\u0000२३४१\u0000२३४६ २०२६").text).toBe("आधार [AADHAAR] २०२६");
    expect(redactText("O\u0000TP ४८२१९३ २०२६").text).toBe("OTP [code hidden] २०२६");
    expect(redactSecrets("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY----- २०२६").text).toBe("[PRIVATE KEY] २०२६");
  });
  it("under a sensitive JSON key, Indic digits count", () => {
    const counts = {};
    expect(redactDeep({ account_number: "५०१००१२३", note: "२०२६" }, counts)).toEqual({ account_number: "[ACCOUNT]", note: "२०२६" });
    expect(counts).toEqual({ account: 1 });
  });
  it("one Aadhaar per script", () => {
    const cases = ["২৩৪১ ২৩৪১ ২৩৪৬", "੨੩੪੧ ੨੩੪੧ ੨੩੪੬", "૨૩૪૧ ૨૩૪૧ ૨૩૪૬", "୨୩୪୧ ୨୩୪୧ ୨୩୪୬", "௨௩௪௧ ௨௩௪௧ ௨௩௪௬", "౨౩౪౧ ౨౩౪౧ ౨౩౪౬",
      "೨೩೪೧ ೨೩೪೧ ೨೩೪೬", "൨൩൪൧ ൨൩൪൧ ൨൩൪൬", "２３４１ ２３４１ ２３４６", "٢٣٤١ ٢٣٤١ ٢٣٤٦", "۲۳۴۱ ۲۳۴۱ ۲۳۴۶"];
    for (const c of cases) expect(redactText(`x ${c} y`).text, c).toBe("x [AADHAAR] y");
  });
  it("Indic digit filler stays fast", () => {
    for (const f of ["२".repeat(50_000), "२ ".repeat(25_000), "२\u0000".repeat(25_000), "ओटीपी २".repeat(8_000), "आधार ".repeat(10_000), "खाता संख्या २".repeat(5_000)]) {
      expect(timed(() => redactText(f)), JSON.stringify(f.slice(0, 10))).toBeLessThan(budget(400));
      expect(timed(() => redactText(f, { keep: ["account"] })), JSON.stringify(f.slice(0, 10))).toBeLessThan(budget(400));
    }
  });
  it("English keywords glued to Hindi still count, as before", () => {
    expect(redactText("बैंकaccount 501001234567").text).toBe("बैंकaccount [ACCOUNT]");
    expect(redactText("मेराa/c 501001234567").text).toBe("मेराa/c [ACCOUNT]");
    expect(redactText("खाताaccount 501001234567").text).toBe("खाताaccount [ACCOUNT]");
    expect(redactText("ग्राहकuid 234123412346").text).toBe("ग्राहकuid [AADHAAR]");
    expect(redactText("मेराaadhaar २३४१२३४१२३४६").text).toBe("मेराaadhaar [AADHAAR]");
  });
  it("more scripts: Ol Chiki, Meetei Mayek, Tibetan, Thai, Myanmar, mathematical bold", () => {
    const cases = ["᱒᱓᱔᱑ ᱒᱓᱔᱑ ᱒᱓᱔᱖", "꯲꯳꯴꯱ ꯲꯳꯴꯱ ꯲꯳꯴꯶", "༢༣༤༡ ༢༣༤༡ ༢༣༤༦", "๒๓๔๑ ๒๓๔๑ ๒๓๔๖", "၂၃၄၁ ၂၃၄၁ ၂၃၄၆", "𝟐𝟑𝟒𝟏 𝟐𝟑𝟒𝟏 𝟐𝟑𝟒𝟔"];
    for (const c of cases) expect(redactText(`x ${c} y`).text, c).toBe("x [AADHAAR] y");
    expect(redactText("card 𝟒𝟏𝟏𝟏 𝟏𝟏𝟏𝟏 𝟏𝟏𝟏𝟏 𝟏𝟏𝟏𝟏 ok").text).toBe("card [CARD] ok");
    // Astral digits that are not PII come back whole, next to emoji.
    expect(redactText("OTP 𝟒𝟖𝟐𝟏𝟗𝟑 🙂 𝟐𝟎𝟐𝟔 𝟙").text).toBe("OTP [code hidden] 🙂 𝟐𝟎𝟐𝟔 𝟙");
    expect(redactText("a/c 𝟓𝟎𝟏𝟎𝟎𝟏𝟐𝟑𝟒𝟓𝟔𝟕 🙂", { keep: ["account"] }).text).toBe("a/c 𝟓𝟎𝟏𝟎𝟎𝟏𝟐𝟑𝟒𝟓𝟔𝟕 🙂");
  });
  it("more Hindi words", () => {
    expect(redactText("आपका ओटिपी ४८२१९३ है").text).toBe("आपका ओटिपी [code hidden] है");
    expect(redactText("आपका कोड 482193 है").text).toBe("आपका कोड [code hidden] है");
    expect(redactText("पिन ४८२१").text).toBe("पिन [code hidden]");
    expect(redactText("वन टाइम पासवर्ड ४८२१९३").text).toBe("वन टाइम पासवर्ड [code hidden]");
    expect(redactText("खाता नम्बर ५०१००१२३४५६७ ठीक").text).toBe("खाता नम्बर [ACCOUNT] ठीक");
    expect(redactText("खाता क्रमांक 501001234567").text).toBe("खाता क्रमांक [ACCOUNT]");
    expect(redactText("खाता सं. 501001234567").text).toBe("खाता सं. [ACCOUNT]");
  });
  it("astral digit filler stays fast", () => {
    for (const f of ["𝟐".repeat(25_000), "𝟐 ".repeat(25_000), "पिन 𝟐".repeat(8_000)]) {
      expect(timed(() => redactText(f)), JSON.stringify(f.slice(0, 10))).toBeLessThan(budget(400));
    }
  });
});
