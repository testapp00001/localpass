// Pure helpers for the vault recovery screens (screens/Recovery.tsx): default selection and
// grouping of the changes a survivor can import, labels, and the checks the dialogs make before
// they call Rust. No secret ever passes through here: the DTOs carry none.
import type { RecoveryReview, SurvivorChange, SurvivorChangeKind, SurvivorSkipped } from "./api";

export const PAIR_AGAIN_STEPS =
  "On that device: Settings > Vault recovery > Join a replacement vault, using a pairing code from Devices > Add device on this device.";

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}

/** Format 1 is the old format that every vault made before this version has. */
export function formatLabel(format: number): string {
  return format === 1 ? "Format 1 (old)" : `Format ${format}`;
}

/** A device's status, as the preview, the report and the status call name it. */
export function deviceStatusLabel(status: string): string {
  switch (status) {
    case "active":
      return "Must pair again";
    case "mustRejoin":
      return "Must pair again";
    case "revoked":
      return "Removed";
    case "pending":
      return "Needs approval";
    case "outstanding":
      return "Outstanding";
    case "rejoined":
      return "Rejoined";
    default:
      return status;
  }
}

export function deviceStatusTone(status: string): "slate" | "green" | "amber" | "rose" | "indigo" {
  switch (status) {
    case "rejoined":
      return "green";
    case "outstanding":
    case "mustRejoin":
    case "active":
    case "pending":
      return "amber";
    case "revoked":
      return "rose";
    default:
      return "slate";
  }
}

const KIND_ORDER: SurvivorChangeKind[] = ["newItem", "changedField", "deletedForGood", "folder"];

export function changeKindTitle(kind: SurvivorChangeKind): string {
  switch (kind) {
    case "newItem":
      return "New items";
    case "changedField":
      return "Changed fields";
    case "deletedForGood":
      return "Deleted for good";
    case "folder":
      return "Folders";
  }
}

/** What importing a change of this kind does, in one line. */
export function changeKindHint(kind: SurvivorChangeKind): string {
  switch (kind) {
    case "newItem":
      return "Items that exist only on this device.";
    case "changedField":
      return "Values you changed on this device.";
    case "deletedForGood":
      return "Items you deleted for good here. Importing moves them to the trash in the new vault.";
    case "folder":
      return "Folders you created, renamed or deleted here.";
  }
}

/** Preselected: new items and changed fields that nobody else changed. Everything else is a choice. */
export function defaultSelected(c: SurvivorChange): boolean {
  if (c.conflict) return false;
  return c.kind === "newItem" || c.kind === "changedField";
}

export function defaultSelection(changes: SurvivorChange[]): Set<string> {
  return new Set(changes.filter(defaultSelected).map((c) => c.id));
}

export interface ChangeGroup {
  kind: SurvivorChangeKind;
  title: string;
  hint: string;
  changes: SurvivorChange[];
}

const collator = new Intl.Collator(undefined, { sensitivity: "base", numeric: true });

/** Changes grouped by kind in a fixed order; in a group the both-changed ones come first, then by title. */
export function groupChanges(changes: SurvivorChange[]): ChangeGroup[] {
  const groups: ChangeGroup[] = [];
  for (const kind of KIND_ORDER) {
    const list = changes
      .filter((c) => c.kind === kind)
      .sort(
        (a, b) =>
          Number(b.conflict) - Number(a.conflict) ||
          collator.compare(changeTitle(a), changeTitle(b)) ||
          collator.compare(a.fieldLabel ?? "", b.fieldLabel ?? "") ||
          (a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
      );
    if (list.length > 0) groups.push({ kind, title: changeKindTitle(kind), hint: changeKindHint(kind), changes: list });
  }
  return groups;
}

export function changeTitle(c: SurvivorChange): string {
  return c.itemTitle?.trim() || (c.kind === "folder" ? "Folder" : "Untitled item");
}

/** The ids to hand to `survivorCommit`: only ones the review listed, in the review's order. */
export function selectedIds(changes: SurvivorChange[], selected: Set<string>): string[] {
  return changes.filter((c) => selected.has(c.id)).map((c) => c.id);
}

export function importButtonLabel(n: number): string {
  return n === 0 ? "Join without importing" : `Join and import ${plural(n, "change")}`;
}

/** Lines for what the review did not offer; empty when nothing was left out. */
export function skippedSummary(s: SurvivorSkipped): string[] {
  const lines: string[] = [];
  if (s.identical > 0) lines.push(`${plural(s.identical, "change")} already the same in the new vault`);
  if (s.purgedInNewVault > 0) lines.push(`${plural(s.purgedInNewVault, "item")} changed here but deleted for good in the new vault (not brought back)`);
  if (s.passkeyAlreadyThere > 0) lines.push(`${plural(s.passkeyAlreadyThere, "passkey")} the new vault already has`);
  if (s.undecryptable > 0) lines.push(`${plural(s.undecryptable, "change")} that this version cannot read (they stay in the archive)`);
  return lines;
}

/** One-line explanations for the preview's review counts that are not zero. */
export function reviewLines(r: RecoveryReview): string[] {
  const lines: string[] = [];
  if (r.futureDated > 0) lines.push(`${plural(r.futureDated, "value")} dated far in the future (carried over unchanged)`);
  if (r.outOfRange > 0) lines.push(`${plural(r.outOfRange, "change")} out of range (not carried over)`);
  if (r.flagged > 0) lines.push(`${plural(r.flagged, "change")} from removed devices (carried over)`);
  if (r.undecryptable > 0) lines.push(`${plural(r.undecryptable, "change")} that this version cannot read (left in the archive)`);
  return lines;
}

/** Fingerprints are compared without case, spaces or dashes; an empty entry never matches. */
export function normalizeFingerprint(text: string): string {
  return text.replace(/[^0-9a-z]/gi, "").toUpperCase();
}

export function fingerprintMatches(typed: string, fingerprint: string): boolean {
  const t = normalizeFingerprint(typed);
  return t.length > 0 && t === normalizeFingerprint(fingerprint);
}

/** The engine's stale-preview error: the preview expired, was used, or the vault changed. */
export function isStaleError(message: string): boolean {
  return /has expired or the vault changed|just been replaced/i.test(message);
}

/** The engine's "a sync session is still finishing" error. */
export function isSyncBusyError(message: string): boolean {
  return /still finishing/i.test(message);
}

/** What the dialogs show for an error of the recovery commands (the engine's own text stays visible). */
export function recoveryErrorText(message: string): string {
  return isSyncBusyError(message) ? `Sync is still finishing. Try again in a moment. (${message})` : message;
}
