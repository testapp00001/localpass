import { describe, expect, test } from "bun:test";
import { approvalsStayOpen, listenerProblem, waitingText } from "../src/lib/broker";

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
