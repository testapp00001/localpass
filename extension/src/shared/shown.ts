// What LocalPass shows about a request in its decision panel (or window), in every browser. The first
// line names the relying party id or site the extension checked, never the name a page gave itself;
// page text is cleaned, shortened and only ever shown as text.

import { displayHost, displayText, isolatedHost } from "./limits";
import type { PasskeyCreateInput } from "./messages";
import type { PasskeyCandidate, SaveOutcome } from "./protocol";

/** What the create dialog says. */
export function createDialogLines(p: PasskeyCreateInput, host: string): string[] {
  const rpId = displayHost(p.rpId || host, 253);
  const lines = [isolatedHost(p.rpId || host, 253)];
  const account = displayText(p.userName);
  const display = displayText(p.userDisplayName);
  if (account) lines.push(`Account: ${account}${display && display !== account ? ` (${display})` : ""}`);
  const name = displayText(p.rpName);
  if (name && name.toLowerCase() !== rpId.toLowerCase()) lines.push(`The site calls itself "${name}"`);
  lines.push("The passkey is saved in your LocalPass vault and syncs to your other devices.");
  return lines;
}

/** Every passkey row names the site (its id, as the app verified it) before anything the page called it. */
export function describePasskey(c: PasskeyCandidate): { label: string; sub: string } {
  const site = displayHost(c.rpId);
  const name = displayText(c.rpName);
  const named = name && name.toLowerCase() !== site.toLowerCase() ? ` (${name})` : "";
  return {
    label: displayText(c.userName || c.userDisplayName) || "Passkey",
    sub: `${isolatedHost(c.rpId)}${named}${c.createdMs ? ` · ${new Date(c.createdMs).toLocaleDateString()}` : ""}`,
  };
}

/**
 * How a captured sign-in is offered: always the same, whether the login is new, saved already or a changed password
 * (L-14, 9.4b-1: nothing is asked of the app before the user's Save). What saving did is told after it (`saveMessage`);
 * the app asks "Replace?" itself before it changes a saved password.
 */
export const SAVE_OFFER = { question: "Save this login to LocalPass?", button: "Save", failed: "Could not save the login." } as const;

/** What the save offer says once the app has answered. */
export function saveMessage(outcome: SaveOutcome): string {
  if (outcome.status === "declined") return "You chose not to replace the saved password. Nothing was changed.";
  return outcome.status === "created" ? "Saved to LocalPass." : outcome.status === "updated" ? "Password updated in LocalPass." : "Already saved.";
}

/** What a save offer says when its capture ran out before the user saved it (B-8, 9.4b-2). */
export const SAVE_EXPIRED = "This offer to save the login ran out. Nothing was saved.";

/** The notice for a capture that ran out while it waited (shown in the tab's save panel, or the toolbar popup). */
export function expiredText(n: { host: string; username: string; minutes: number }): string {
  return `The offer to save ${displayText(n.username, 60) || "a login"} on ${isolatedHost(n.host, 80)} ran out after ${n.minutes} minutes. Nothing was saved.`;
}

/** The notice for a capture that was not kept because too many wait already (in the tab, or in the browser). */
export function notKeptText(n: { host: string; username: string; inTab: boolean; limit: number }): string {
  const where = n.inTab ? "in this tab" : "in this browser";
  return `The sign-in as ${displayText(n.username, 60) || "(no username)"} on ${isolatedHost(n.host, 80)} was not kept for saving: ${n.limit} logins already wait ${where}. Save or dismiss them first.`;
}

/**
 * A host shown in an element of its own (the header): an isolated left-to-right `<bdi>` that keeps the right end of a
 * long host (`displayHost`). Its container may cut it further with CSS: `header #site` cuts from the left (L-15).
 */
export function hostNode(host: string, max = 80): HTMLElement {
  const node = document.createElement("bdi");
  node.dir = "ltr";
  node.className = "host";
  node.textContent = displayHost(host, max);
  return node;
}
