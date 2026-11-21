// `displayText`: page text shown in LocalPass's panel (site names, account names) loses every character that has no
// width or that reorders or hides the text around it (8.6 F4: the same set as lp-broker's `is_invisible`).

import { describe, expect, test } from "bun:test";
import { displayHost, displayNotice, displayText, isolatedHost } from "../src/shared/limits";
import { describePasskey, expiredText } from "../src/shared/shown";

describe("displayText", () => {
  test("drops direction marks, zero-width characters and the byte order mark (as before)", () => {
    expect(displayText("a‮b​c﻿d⁦e")).toBe("abcde");
    expect(displayText("؜‏x­y")).toBe("xy");
    expect(displayText("Café 日本語")).toBe("Café 日本語");
  });

  test("drops the tag characters (hidden text after a visible name)", () => {
    expect(displayText("a\u{E0001}\u{E0068}\u{E0069}\u{E007F}b")).toBe("ab");
    expect(displayText("a\u{E0000}b\u{E0020}c")).toBe("abc");
  });

  test("line and paragraph separators become a space", () => {
    expect(displayText("a b c")).toBe("a b c");
  });

  test("drops the Hangul fillers and the combining grapheme joiner: a name of blank letters shows as nothing", () => {
    expect(displayText("ᅟᅠaㅤbﾠc͏d")).toBe("abcd");
    expect(displayText("ㅤㅤㅤ")).toBe("");
  });

  test("drops every other format character", () => {
    for (const c of ["؀", "؅", "۝", "܏", "࢐", "࢑", "࣢", "\u{110BD}", "\u{110CD}", "\u{13430}", "\u{1343F}", "\u{1BCA0}", "\u{1BCA3}", "\u{1D173}", "\u{1D17A}"]) {
      expect(displayText(`x${c}y`), c.codePointAt(0)!.toString(16)).toBe("xy");
    }
    // Their neighbours stay, and so do the halves of other astral characters (the pattern works on code points).
    expect(displayText("؆ᅡㅥ\u{E0080}😀")).toBe("؆ᅡㅥ\u{E0080}😀");
  });

  test("cuts by characters, not UTF-16 units", () => {
    expect(displayText("😀".repeat(5), 3)).toBe("😀😀…");
  });
});

// `displayHost` (L-15): a host keeps its right end, where the registrable domain is.
describe("displayHost", () => {
  const evil = `accounts.google.com.signin-${"x".repeat(80)}.evil.test`;
  /** No lone surrogate (half of a split pair). */
  const wellFormed = (text: string) => !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(text);

  test("a long host loses its beginning, not its end", () => {
    const shown = displayHost(evil, 40);
    expect([...shown]).toHaveLength(40);
    expect(shown.startsWith("…")).toBe(true);
    expect(shown.endsWith(".evil.test")).toBe(true);
    expect(shown).not.toContain("google");
    // displayText keeps the beginning, which is all the attacker's choice: names keep that rule.
    expect(displayText(evil, 40)).toContain("accounts.google.com");
    expect(displayHost("login.example.com", 40)).toBe("login.example.com");
  });

  test("cuts by code points: a surrogate pair is never split", () => {
    const host = `${"😀".repeat(10)}.example`;
    expect(displayHost(host, 12)).toBe(`…${"😀".repeat(3)}.example`);
    for (let max = 2; max < 20; max++) expect(wellFormed(displayHost(host, max)), String(max)).toBe(true);
  });

  test("strips controls, invisible and direction characters like displayText", () => {
    expect(displayHost("a\u202eb\u200bc\u2066d\u2069\ufeff.example\u0000")).toBe("abcd.example");
    expect(displayHost("x\u2067א.evil.test")).toBe("xא.evil.test");
  });

  test("isolatedHost puts LocalPass's own left-to-right isolate around it; page marks never survive", () => {
    expect(isolatedHost("a.example")).toBe("\u2066a.example\u2069");
    expect(isolatedHost("\u2069\u202ea.example\u2066")).toBe("\u2066a.example\u2069");
    expect(isolatedHost(evil, 40)).toBe(`\u2066${displayHost(evil, 40)}\u2069`);
  });

  test("hosts in composed text are isolated and keep their right end; page-supplied names keep the left-cut rule", () => {
    const row = describePasskey({ itemId: "k", rpId: "example.com", rpName: "\u2067Bank\u2069", userName: "alice", userDisplayName: "", credentialId: "c", userHandle: "u", createdMs: 0 });
    expect(row.sub).toBe("\u2066example.com\u2069 (Bank)");
    const notice = expiredText({ host: evil, username: "\u202ezoe", minutes: 10 });
    expect(notice).toContain(`on \u2066${displayHost(evil, 80)}\u2069 ran out`);
    expect(notice).toContain("save zoe on");
  });

  test("displayNotice keeps the isolate marks of a composed notice, and closes one its cut left open", () => {
    const notice = expiredText({ host: "a.example", username: "zoe", minutes: 10 });
    expect(displayNotice(notice)).toBe(notice);
    expect(displayText(notice)).not.toContain("\u2066");
    const cut = displayNotice(`The offer on \u2066${"a".repeat(50)}\u2069 ran out`, 20);
    expect(cut.endsWith("\u2069…")).toBe(true);
    expect(displayNotice("a\u202eb\u200bc")).toBe("abc");
  });
});
