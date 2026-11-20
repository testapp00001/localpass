import type { ListenerStatus, VaultStatus } from "./api";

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
