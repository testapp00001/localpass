import type { ListenerStatus, PairingWindow, VaultStatus } from "./api";

/** What Settings shows about the browser connection when it is not running: a line of text and
 *  whether "Try again" helps. `null` while it runs, starts, or does not exist on this platform. */
export function listenerProblem(status: ListenerStatus | undefined): { text: string; canRetry: boolean } | null {
  switch (status?.state) {
    case "retrying":
      return { text: `${status.reason} Trying again by itself (${status.attempt} of ${status.of}).`, canRetry: true };
    case "failed":
      return { text: `${status.reason} Browsers cannot reach LocalPass until it starts.`, canRetry: true };
    default:
      return null;
  }
}

/** Approval dialogs from browsers (connect, replace, "is it you?") never stay open over a vault
 *  that is not unlocked: the app withdraws them in Rust too. */
export function approvalsStayOpen(status: VaultStatus): boolean {
  return status === "unlocked";
}

/** The unlock screen's line about a waiting browser: what it wants, else who it is. */
export function waitingText(waiting: { name: string | null; what: string | null }): string | null {
  if (waiting.what) return `${waiting.what}. Unlock LocalPass to continue.`;
  if (waiting.name) return `${waiting.name} is waiting: unlock LocalPass to continue.`;
  return null;
}

/** "123456" as "123 456", the way the extension shows it, so the two are easy to compare. */
export function spacedCode(code: string): string {
  return /^\d{6}$/.test(code) ? `${code.slice(0, 3)} ${code.slice(3)}` : code;
}

/** Time left as "m:ss" (never negative). */
export function countdown(msLeft: number): string {
  const total = Math.max(0, Math.ceil(msLeft / 1000));
  return `${Math.floor(total / 60)}:${String(total % 60).padStart(2, "0")}`;
}

/** What Settings > Browser extension shows for the pairing window (9.3c): `idle` offers "Pair a
 *  browser"; `waiting` counts down with Cancel; `comparing` names who asks (the approval dialog
 *  shows the code); `other` means the window is open for the Windows passkey provider. */
export function pairingView(
  status: PairingWindow | null,
  nowMs: number,
): { state: "idle" } | { state: "other" } | { state: "waiting"; text: string } | { state: "comparing"; text: string } {
  if (!status?.open) return { state: "idle" };
  if (status.pending) {
    if (status.pending.kind !== "extension") return { state: "other" };
    return { state: "comparing", text: `${status.pending.name} asks to pair: compare the code ${spacedCode(status.pending.code)} with the browser.` };
  }
  if (status.kind === "provider") return { state: "other" };
  const left = status.expiresMs === null ? 0 : status.expiresMs - nowMs;
  if (left <= 0) return { state: "idle" };
  return { state: "waiting", text: `Waiting for a browser… (${countdown(left)})` };
}
