import { describe, expect, test } from "bun:test";
import { approvalsStayOpen, countdown, listenerProblem, pairingView, spacedCode, waitingText } from "../src/lib/broker";

describe("browser connection status", () => {
  test("running, starting and unsupported show nothing", () => {
    expect(listenerProblem({ state: "running" })).toBeNull();
    expect(listenerProblem({ state: "starting" })).toBeNull();
    expect(listenerProblem({ state: "unsupported" })).toBeNull();
    expect(listenerProblem(undefined)).toBeNull();
  });

  test("retrying and failed say why and offer Try again", () => {
    const retrying = listenerProblem({ state: "retrying", attempt: 2, of: 5, reason: "Another program is using it.", detail: "os error 5" });
    expect(retrying?.canRetry).toBe(true);
    expect(retrying?.text).toContain("Another program is using it.");
    expect(retrying?.text).toContain("2 of 5");
    const failed = listenerProblem({ state: "failed", reason: "Permission denied.", detail: "x" });
    expect(failed?.canRetry).toBe(true);
    expect(failed?.text).toContain("Permission denied.");
  });
});

describe("approvals and the unlock screen", () => {
  test("approval dialogs close unless the vault is unlocked", () => {
    expect(approvalsStayOpen("unlocked")).toBe(true);
    expect(approvalsStayOpen("locked")).toBe(false);
    expect(approvalsStayOpen("noVault")).toBe(false);
  });

  test("the unlock screen says what the waiting request wants", () => {
    expect(waitingText({ name: "Chrome extension", what: "Chrome extension wants to sign in to example.com with a passkey" })).toBe(
      "Chrome extension wants to sign in to example.com with a passkey. Unlock LocalPass to continue.",
    );
    expect(waitingText({ name: "Chrome extension", what: null })).toBe("Chrome extension is waiting: unlock LocalPass to continue.");
    expect(waitingText({ name: null, what: null })).toBeNull();
  });
});

describe("the pairing window in Settings (9.3c-2)", () => {
  const base = { open: true, kind: "extension" as const, expiresMs: 120_000, pending: null };

  test("closed or expired offers Pair a browser", () => {
    expect(pairingView(null, 0)).toEqual({ state: "idle" });
    expect(pairingView({ ...base, open: false }, 0)).toEqual({ state: "idle" });
    expect(pairingView(base, 120_000)).toEqual({ state: "idle" });
  });

  test("open counts down", () => {
    expect(pairingView(base, 0)).toEqual({ state: "waiting", text: "Waiting for a browser… (2:00)" });
    expect(pairingView({ ...base, kind: null }, 61_500)).toEqual({ state: "waiting", text: "Waiting for a browser… (0:59)" });
    expect(countdown(-5)).toBe("0:00");
    expect(countdown(9_001)).toBe("0:10");
  });

  test("a browser that asks is named with the code to compare", () => {
    const view = pairingView({ ...base, pending: { name: "Chrome extension", kind: "extension", code: "042137" } }, 0);
    expect(view).toEqual({ state: "comparing", text: "Chrome extension asks to pair: compare the code 042 137 with the browser." });
    expect(spacedCode("123456")).toBe("123 456");
    expect(spacedCode("12a")).toBe("12a");
  });

  test("a window for the Windows passkey provider is not the browser's", () => {
    expect(pairingView({ ...base, kind: "provider" }, 0)).toEqual({ state: "other" });
    expect(pairingView({ ...base, kind: null, pending: { name: "Provider", kind: "provider", code: "111111" } }, 0)).toEqual({ state: "other" });
  });
});
