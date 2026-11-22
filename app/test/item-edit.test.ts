import { expect, test } from "bun:test";
import type { ItemDetail } from "../src/lib/api";
import { itemDraft, itemPatch } from "../src/lib/item-edit";

const detail: ItemDetail = {
  id: "item",
  kind: "login",
  title: "Example",
  username: "alice",
  hasPassword: true,
  hasTotp: true,
  hasNotes: true,
  urls: ["https://example.test"],
  folder: null,
  favorite: false,
  trashed: false,
  card: null,
  passkey: null,
  custom: [{ id: "hidden", label: "PIN", hidden: true, hasValue: true }],
  createdMs: 0,
  updatedMs: 0,
  updatedBy: "Test device",
  passwordHistory: [],
  conflicts: [],
};

const onWire = (patch: ReturnType<typeof itemPatch>) => JSON.parse(JSON.stringify(patch));

test("item drafts leave saved secrets empty and a title-only edit sends only the title", () => {
  const original = itemDraft(detail);
  expect(original.password).toBe("");
  expect(original.totp).toBe("");
  expect(original.notes).toBe("");
  expect(original.custom[0].value).toBe("");
  const draft = { ...original, title: "New title" };
  expect(onWire(itemPatch(original, draft, {}, new Set()))).toEqual({
    title: { action: "set", value: "New title" },
  });
  expect(onWire(itemPatch(original, { ...draft, password: "test-password" }, { password: "test-password" }, new Set()))).toEqual({
    title: { action: "set", value: "New title" },
  });
});

test("sends explicit clears and sets while preserving a hidden custom value on relabel", () => {
  const original = itemDraft(detail);
  const draft = { ...original, password: "replacement", custom: [{ ...original.custom[0], label: "Renamed" }] };
  expect(onWire(itemPatch(original, draft, {}, new Set(["totp"])))).toEqual({
    password: { action: "set", value: "replacement" },
    totp: { action: "clear" },
    custom: [{ action: "upsert", id: "hidden", label: { action: "set", value: "Renamed" } }],
  });
});
