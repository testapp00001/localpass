import type { CustomFieldPatch, FieldPatch, ItemDetail, ItemInput, ItemPatch } from "./api";

export type SecretField = "password" | "notes" | "totp" | "card.number" | "card.cvv" | `custom.${string}`;
type Loaded = Partial<Record<SecretField, string>>;

export function itemDraft(detail: ItemDetail): ItemInput {
  return {
    id: detail.id,
    kind: detail.kind,
    title: detail.title,
    username: detail.username,
    password: "",
    urls: detail.urls,
    notes: "",
    totp: "",
    folder: detail.folder,
    favorite: detail.favorite,
    card: detail.card && {
      holder: detail.card.holder,
      brand: detail.card.brand,
      expMonth: detail.card.expMonth,
      expYear: detail.card.expYear,
      number: "",
      cvv: "",
    },
    custom: detail.custom.map((field) => ({
      id: field.id,
      label: field.label,
      value: field.value ?? "",
      hidden: field.hidden,
    })),
  };
}

function change<T>(before: T | null, after: T | null): FieldPatch<T> | undefined {
  if (before === after) return;
  return after === null || after === "" ? { action: "clear" } : { action: "set", value: after };
}

export function itemPatch(
  original: ItemInput,
  draft: ItemInput,
  loaded: Loaded,
  cleared: ReadonlySet<SecretField>,
): ItemPatch {
  const secret = (key: SecretField, after: string, before = ""): FieldPatch<string> | undefined =>
    cleared.has(key) ? { action: "clear" } : change(loaded[key] ?? before, after);
  const originalFields = new Map(original.custom.map((field) => [field.id, field]));
  const custom: CustomFieldPatch[] = [];
  for (const field of draft.custom) {
    const before = field.id ? originalFields.get(field.id) : undefined;
    if (field.id) originalFields.delete(field.id);
    const label = change(before?.label ?? "", field.label);
    const value = field.id
      ? secret(`custom.${field.id}`, field.value, before?.value)
      : change("", field.value);
    const hidden = change(before?.hidden ?? false, field.hidden);
    if (label || value || hidden) custom.push({ action: "upsert", id: field.id, label, value, hidden });
  }
  for (const id of originalFields.keys()) {
    if (id) custom.push({ action: "remove", id });
  }

  const urls = draft.urls.map((url) => url.trim()).filter(Boolean);
  const sameUrls = draft.urls === original.urls || (urls.length === original.urls.length && urls.every((url, i) => url === original.urls[i]));
  const card = original.card && draft.card ? {
    holder: change(original.card.holder, draft.card.holder),
    brand: change(original.card.brand, draft.card.brand),
    expMonth: change(original.card.expMonth, draft.card.expMonth),
    expYear: change(original.card.expYear, draft.card.expYear),
    number: secret("card.number", draft.card.number),
    cvv: secret("card.cvv", draft.card.cvv),
  } : undefined;
  return {
    title: change(original.title, draft.title),
    username: change(original.username, draft.username),
    password: secret("password", draft.password),
    notes: secret("notes", draft.notes),
    totp: secret("totp", draft.totp),
    urls: sameUrls ? undefined : urls.length ? { action: "set", value: urls } : { action: "clear" },
    folder: change(original.folder, draft.folder),
    favorite: change(original.favorite, draft.favorite),
    card: card && Object.values(card).some(Boolean) ? card : undefined,
    custom: custom.length ? custom : undefined,
  };
}
