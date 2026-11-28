import { describe, expect, test } from "bun:test";
import type { SurvivorChange } from "../src/lib/api";
import {
  changeKindTitle,
  defaultSelection,
  deviceStatusLabel,
  fingerprintMatches,
  formatLabel,
  groupChanges,
  importButtonLabel,
  isStaleError,
  isSyncBusyError,
  normalizeFingerprint,
  recoveryErrorText,
  reviewLines,
  selectedIds,
  skippedSummary,
} from "../src/lib/recovery";

const change = (patch: Partial<SurvivorChange> = {}): SurvivorChange => ({
  id: "x",
  kind: "changedField",
  conflict: false,
  itemId: "i",
  itemTitle: "Bank",
  field: "login.username",
  fieldLabel: "Username",
  secret: false,
  thisValue: "a",
  newVaultValue: "b",
  note: null,
  ...patch,
});

describe("default selection of survivor changes", () => {
  test("new items and plain changed fields are preselected", () => {
    const sel = defaultSelection([change({ id: "item:1", kind: "newItem" }), change({ id: "field:1:u" })]);
    expect([...sel].sort()).toEqual(["field:1:u", "item:1"]);
  });
  test("anything both-changed, deleted for good or a folder is not", () => {
    const sel = defaultSelection([
      change({ id: "a", kind: "changedField", conflict: true }),
      change({ id: "b", kind: "newItem", conflict: true }),
      change({ id: "c", kind: "deletedForGood" }),
      change({ id: "d", kind: "folder" }),
      change({ id: "e", kind: "folder", conflict: true }),
    ]);
    expect(sel.size).toBe(0);
  });
});

describe("grouping and ordering", () => {
  test("fixed group order, empty groups left out", () => {
    const groups = groupChanges([
      change({ id: "f", kind: "folder" }),
      change({ id: "n", kind: "newItem" }),
      change({ id: "d", kind: "deletedForGood" }),
    ]);
    expect(groups.map((g) => g.kind)).toEqual(["newItem", "deletedForGood", "folder"]);
    expect(groups[0].title).toBe(changeKindTitle("newItem"));
  });
  test("in a group, both-changed first, then by title, then field, then id", () => {
    const groups = groupChanges([
      change({ id: "4", itemTitle: "Alpha", fieldLabel: "Username" }),
      change({ id: "3", itemTitle: "Alpha", fieldLabel: "Password" }),
      change({ id: "2", itemTitle: "Zulu", conflict: true }),
      change({ id: "1", itemTitle: "beta" }),
    ]);
    expect(groups).toHaveLength(1);
    expect(groups[0].changes.map((c) => c.id)).toEqual(["2", "3", "4", "1"]);
  });
  test("does not change the list it is given", () => {
    const list = [change({ id: "b", itemTitle: "B" }), change({ id: "a", itemTitle: "A" })];
    groupChanges(list);
    expect(list.map((c) => c.id)).toEqual(["b", "a"]);
  });
  test("selected ids are only listed ones, in the review's order", () => {
    const list = [change({ id: "a" }), change({ id: "b" }), change({ id: "c" })];
    expect(selectedIds(list, new Set(["c", "a", "gone"]))).toEqual(["a", "c"]);
  });
});

describe("labels", () => {
  test("format 1 is the old format", () => {
    expect(formatLabel(1)).toBe("Format 1 (old)");
    expect(formatLabel(2)).toBe("Format 2");
  });
  test("device statuses from the preview, the report and the status call", () => {
    expect(deviceStatusLabel("active")).toBe("Must pair again");
    expect(deviceStatusLabel("mustRejoin")).toBe("Must pair again");
    expect(deviceStatusLabel("revoked")).toBe("Removed");
    expect(deviceStatusLabel("rejoined")).toBe("Rejoined");
    expect(deviceStatusLabel("outstanding")).toBe("Outstanding");
    expect(deviceStatusLabel("something")).toBe("something");
  });
  test("the import button says what it does", () => {
    expect(importButtonLabel(0)).toBe("Join without importing");
    expect(importButtonLabel(1)).toBe("Join and import 1 change");
    expect(importButtonLabel(4)).toBe("Join and import 4 changes");
  });
  test("skipped and review counts say nothing when zero", () => {
    expect(skippedSummary({ identical: 0, purgedInNewVault: 0, undecryptable: 0, passkeyAlreadyThere: 0 })).toEqual([]);
    expect(skippedSummary({ identical: 2, purgedInNewVault: 1, undecryptable: 0, passkeyAlreadyThere: 1 })).toHaveLength(3);
    expect(reviewLines({ futureDated: 0, outOfRange: 0, flagged: 0, undecryptable: 0 })).toEqual([]);
    expect(reviewLines({ futureDated: 1, outOfRange: 2, flagged: 0, undecryptable: 3 })).toHaveLength(3);
  });
});

describe("fingerprint confirmation", () => {
  const fp = "ABCD-EFGH-2345-6723";
  test("matches whatever the case, spaces or dashes", () => {
    expect(fingerprintMatches("ABCD-EFGH-2345-6723", fp)).toBe(true);
    expect(fingerprintMatches("abcd efgh 2345 6723", fp)).toBe(true);
    expect(fingerprintMatches(" abcdefgh23456723 ", fp)).toBe(true);
  });
  test("an empty, partial or different entry does not match", () => {
    expect(fingerprintMatches("", fp)).toBe(false);
    expect(fingerprintMatches("---", fp)).toBe(false);
    expect(fingerprintMatches("ABCD-EFGH", fp)).toBe(false);
    expect(fingerprintMatches("ABCD-EFGH-2345-6724", fp)).toBe(false);
    expect(fingerprintMatches("ABCD-EFGH-2345-6723X", fp)).toBe(false);
  });
  test("an empty fingerprint is never confirmed", () => {
    expect(fingerprintMatches("", "")).toBe(false);
    expect(normalizeFingerprint("a-b c")).toBe("ABC");
  });
});

describe("engine error texts", () => {
  test("recognises the stale preview and the busy sync errors", () => {
    expect(isStaleError("this recovery or rejoin step has expired or the vault changed meanwhile; nothing was changed, please start again")).toBe(true);
    expect(isStaleError("this vault has just been replaced by a recovery; nothing was changed, try again")).toBe(true);
    expect(isStaleError("wrong password")).toBe(false);
    expect(isSyncBusyError("sync with another device is still finishing; nothing was changed, try again in a moment")).toBe(true);
    expect(isSyncBusyError("wrong password")).toBe(false);
  });
  test("a busy sync is shown with a plain retry hint, other errors unchanged", () => {
    expect(recoveryErrorText("sync with another device is still finishing; nothing was changed")).toContain("Try again in a moment");
    expect(recoveryErrorText("wrong password")).toBe("wrong password");
  });
});
