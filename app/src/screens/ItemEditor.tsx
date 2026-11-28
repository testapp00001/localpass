import { useEffect, useRef, useState } from "react";
import { CreditCard, KeyRound, Plus, ScanLine, StickyNote, Trash2, Wand2, X } from "lucide-react";
import { api, emptyItem, errorText, type FolderView, type ItemDetail, type ItemInput, type ItemKind, type ItemSecret } from "../lib/api";
import { itemDraft, itemPatch, type SecretField } from "../lib/item-edit";
import { Button, ErrorText, IconButton, PasswordInput, SecretTextArea, Select, TextInput, Toggle } from "../components/ui";
import { PasswordGenerator } from "../components/PasswordGenerator";
import { TotpQrTools } from "../components/TotpQrTools";
import { canScan, scanQr } from "../lib/scan";

const kinds: { kind: ItemKind; label: string; icon: typeof KeyRound }[] = [
  { kind: "login", label: "Login", icon: KeyRound },
  { kind: "note", label: "Secure note", icon: StickyNote },
  { kind: "card", label: "Card", icon: CreditCard },
];

export function ItemEditor({
  id,
  folders,
  defaultFolder,
  onSaved,
  onCancel,
}: {
  id: string | null;
  folders: FolderView[];
  defaultFolder: string | null;
  onSaved: (id: string) => void;
  onCancel: () => void;
}) {
  const [item, setItem] = useState<ItemInput | null>(id ? null : { ...emptyItem(), folder: defaultFolder });
  const [detail, setDetail] = useState<ItemDetail | null>(null);
  const [loaded, setLoaded] = useState<Partial<Record<SecretField, string>>>({});
  const [cleared, setCleared] = useState<Set<SecretField>>(new Set());
  const [loadingField, setLoadingField] = useState<SecretField | null>(null);
  const revealRequest = useRef<{ field: SecretField; controller: AbortController } | null>(null);
  const [genOpen, setGenOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!id) return;
    let active = true;
    api
      .getItem(id)
      .then((v) => {
        if (active) {
          setDetail(v);
          setItem(itemDraft(v));
        }
      })
      .catch((e) => { if (active) setError(errorText(e)); });
    const abortReveal = () => {
      revealRequest.current?.controller.abort();
      revealRequest.current = null;
      setLoadingField(null);
    };
    window.addEventListener("lp-vault-changed", abortReveal);
    return () => {
      active = false;
      revealRequest.current?.controller.abort();
      window.removeEventListener("lp-vault-changed", abortReveal);
    };
  }, [id]);

  if (!item) return error ? <p className="p-6 text-sm text-rose-600">{error}</p> : null;

  const set = (patch: Partial<ItemInput>) => setItem((i) => (i ? { ...i, ...patch } : i));
  const setCard = (patch: Partial<NonNullable<ItemInput["card"]>>) =>
    setItem((i) => (i ? { ...i, card: { ...(i.card ?? emptyItem("card").card!), ...patch } } : i));
  const setCustom = (index: number, patch: Partial<ItemInput["custom"][number]>) =>
    setItem((i) => i && { ...i, custom: i.custom.map((field, at) => at === index ? { ...field, ...patch } : field) });
  const writeCustom = (id: string, value: string) =>
    setItem((i) => i && { ...i, custom: i.custom.map((field) => field.id === id ? { ...field, value } : field) });

  const forgetReveal = (field: SecretField) => {
    if (revealRequest.current?.field === field) {
      revealRequest.current.controller.abort();
      revealRequest.current = null;
      setLoadingField(null);
    }
  };
  const setClear = (field: SecretField, clear: boolean) => setCleared((previous) => {
    if (previous.has(field) === clear) return previous;
    const next = new Set(previous);
    if (clear) next.add(field);
    else next.delete(field);
    return next;
  });
  const changeSecret = (field: SecretField, value: string, write: (value: string) => void) => {
    forgetReveal(field);
    if (value) setClear(field, false);
    write(value);
  };
  const loadSaved = async (field: SecretField, secret: ItemSecret, write: (value: string) => void) => {
    if (!id || revealRequest.current) return;
    const controller = new AbortController();
    revealRequest.current = { field, controller };
    setLoadingField(field);
    try {
      const value = await api.revealItemSecret(id, secret);
      if (controller.signal.aborted) return;
      setLoaded((previous) => ({ ...previous, [field]: value }));
      write(value);
    } catch (e) {
      if (!controller.signal.aborted) setError(errorText(e));
    } finally {
      if (!controller.signal.aborted) {
        revealRequest.current = null;
        setLoadingField(null);
      }
    }
  };

  const savedValueControls = (
    present: boolean | undefined,
    field: SecretField,
    label: string,
    secret: ItemSecret,
    draft: string,
    write: (value: string) => void,
  ) => {
    if (!present) return null;
    const isCleared = cleared.has(field);
    return (
      <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
        {isCleared ? "Will be cleared" : "Saved value"}
        {!isCleared && !draft && loaded[field] === undefined && (
          <Button type="button" variant="ghost" disabled={loadingField !== null} onClick={() => loadSaved(field, secret, write)}>
            {loadingField === field ? "Loading…" : `Load saved ${label}`}
          </Button>
        )}
        <Button type="button" variant="ghost" onClick={() => {
          forgetReveal(field);
          write("");
          if (isCleared) {
            setLoaded((previous) => ({ ...previous, [field]: undefined }));
          }
          setClear(field, !isCleared);
        }}>
          {isCleared ? `Keep saved ${label}` : `Clear ${label}`}
        </Button>
      </div>
    );
  };

  const setPassword = (password: string) => changeSecret("password", password, (value) => set({ password: value }));
  const writeTotp = (totp: string) => set({ totp });
  const setTotp = (totp: string) => changeSecret("totp", totp, writeTotp);
  const writeNotes = (notes: string) => set({ notes });
  const urls = item.urls.length ? item.urls : [""];
  const totpField = (
    <>
      <TextInput
        label="2FA secret (optional)"
        value={item.totp}
        onChange={(e) => setTotp(e.target.value)}
        placeholder="otpauth://… or base32 key"
        hint="Paste the setup key or otpauth:// link shown when you enable two-factor authentication."
        className="secret"
      />
      {savedValueControls(detail?.hasTotp, "totp", "2FA secret", { kind: "totp" }, item.totp, writeTotp)}
    </>
  );

  const save = async () => {
    if (busy || revealRequest.current) return;
    setBusy(true);
    setError(null);
    try {
      const saved = detail ? detail.id : await api.saveItem({ ...item, urls: item.urls.filter((u) => u.trim()) });
      if (detail) await api.patchItem(saved, itemPatch(itemDraft(detail), item, loaded, cleared));
      onSaved(saved);
    } catch (e) {
      setError(errorText(e));
      setBusy(false);
    }
  };

  return (
    <div className="mx-auto max-w-2xl p-4 sm:p-6">
      <div className="mb-4 flex items-center gap-2">
        <h2 className="flex-1 text-xl font-semibold">{id ? "Edit item" : "New item"}</h2>
        <IconButton label="Cancel" onClick={onCancel}>
          <X className="size-5" />
        </IconButton>
      </div>
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          save();
        }}
      >
        {!id && (
          <div className="grid grid-cols-3 gap-2">
            {kinds.map(({ kind, label, icon: Icon }) => (
              <button
                type="button"
                key={kind}
                onClick={() => set({ kind, card: kind === "card" ? (item.card ?? emptyItem("card").card) : null })}
                className={`flex flex-col items-center gap-1 rounded-xl px-2 py-3 text-sm ring-1 transition ${
                  item.kind === kind
                    ? "bg-indigo-50 text-indigo-700 ring-indigo-400 dark:bg-indigo-950/50 dark:text-indigo-300"
                    : "bg-white ring-slate-200 hover:ring-slate-300 dark:bg-slate-900 dark:ring-slate-800"
                }`}
              >
                <Icon className="size-5" />
                {label}
              </button>
            ))}
          </div>
        )}
        <TextInput label="Title" value={item.title} onChange={(e) => set({ title: e.target.value })} autoFocus={!id} placeholder="e.g. Gmail" />

        {item.kind === "login" && (
          <>
            <TextInput label="Username or email" value={item.username} onChange={(e) => set({ username: e.target.value })} autoComplete="off" />
            <PasswordInput
              label="Password"
              value={item.password}
              onChange={(e) => setPassword(e.target.value)}
              trailing={
                <IconButton type="button" label="Generate password" onClick={() => setGenOpen(true)} className="size-8">
                  <Wand2 className="size-4" />
                </IconButton>
              }
            />
            {savedValueControls(detail?.hasPassword, "password", "password", { kind: "password" }, item.password, (password) => set({ password }))}
            <div className="space-y-2">
              <label className="block text-sm font-medium text-slate-700 dark:text-slate-300">Websites</label>
              {urls.map((u, i) => (
                <div key={i} className="flex gap-2">
                  <TextInput
                    value={u}
                    placeholder="https://"
                    aria-label={urls.length > 1 ? `Website ${i + 1}` : "Website"}
                    onChange={(e) => set({ urls: urls.map((x, j) => (j === i ? e.target.value : x)) })}
                  />
                  {urls.length > 1 && (
                    <IconButton type="button" label="Remove website" onClick={() => set({ urls: urls.filter((_, j) => j !== i) })}>
                      <Trash2 className="size-4" />
                    </IconButton>
                  )}
                </div>
              ))}
              <button type="button" className="text-sm text-indigo-600 hover:underline dark:text-indigo-400" onClick={() => set({ urls: [...urls, ""] })}>
                + Add website
              </button>
            </div>
            {canScan ? (
              <div className="space-y-2">
                {totpField}
                <Button
                  type="button"
                  variant="secondary"
                  onClick={async () => {
                    try {
                      const text = (await scanQr())?.trim();
                      if (!text) return;
                      if (text.startsWith("otpauth://")) setTotp(text);
                      else setError("That QR code is not a two-factor setup code.");
                    } catch (e) {
                      setError(errorText(e));
                    }
                  }}
                >
                  <ScanLine className="size-4" />
                  Scan setup QR code
                </Button>
              </div>
            ) : (
              <TotpQrTools value={item.totp} onFound={setTotp}>
                {totpField}
              </TotpQrTools>
            )}
          </>
        )}

        {item.kind === "card" && item.card && (
          <div className="grid grid-cols-2 gap-3">
            <div className="col-span-2">
              <TextInput label="Cardholder name" value={item.card.holder} onChange={(e) => setCard({ holder: e.target.value })} />
            </div>
            <div className="col-span-2">
              <TextInput label="Card number" value={item.card.number} onChange={(e) => changeSecret("card.number", e.target.value, (number) => setCard({ number }))} inputMode="numeric" className="secret" />
              {savedValueControls(detail?.card?.hasNumber, "card.number", "card number", { kind: "cardNumber" }, item.card.number, (number) => setCard({ number }))}
            </div>
            <TextInput label="Brand" value={item.card.brand} onChange={(e) => setCard({ brand: e.target.value })} placeholder="Visa" />
            <div>
              <TextInput label="Security code" value={item.card.cvv} onChange={(e) => changeSecret("card.cvv", e.target.value, (cvv) => setCard({ cvv }))} inputMode="numeric" className="secret" />
              {savedValueControls(detail?.card?.hasCvv, "card.cvv", "security code", { kind: "cardCvv" }, item.card.cvv, (cvv) => setCard({ cvv }))}
            </div>
            <TextInput label="Expiry month" value={item.card.expMonth} onChange={(e) => setCard({ expMonth: e.target.value })} placeholder="MM" />
            <TextInput label="Expiry year" value={item.card.expYear} onChange={(e) => setCard({ expYear: e.target.value })} placeholder="YYYY" />
          </div>
        )}

        <SecretTextArea label="Notes" value={item.notes} onChange={(e) => changeSecret("notes", e.target.value, writeNotes)} rows={item.kind === "note" ? 8 : 3} />
        {savedValueControls(detail?.hasNotes, "notes", "notes", { kind: "notes" }, item.notes, writeNotes)}

        <div className="space-y-2">
          <label className="block text-sm font-medium text-slate-700 dark:text-slate-300">Custom fields</label>
          {item.custom.map((f, i) => {
            const id = f.id;
            const savedField = detail?.custom.find((field) => field.id === id);
            return (
              <div key={id ?? `new-${i}`}>
                <div className="flex flex-wrap items-center gap-2 sm:flex-nowrap">
                  <TextInput
                    value={f.label}
                    placeholder="Label"
                    aria-label="Field label"
                    onChange={(e) => setCustom(i, { label: e.target.value })}
                    className="sm:w-40"
                  />
                  <TextInput
                    value={f.value}
                    placeholder="Value"
                    aria-label={f.label ? `${f.label} value` : "Field value"}
                    type={f.hidden ? "password" : "text"}
                    onChange={(e) => id
                      ? changeSecret(`custom.${id}`, e.target.value, (value) => setCustom(i, { value }))
                      : setCustom(i, { value: e.target.value })}
                  />
                  <label className="flex shrink-0 items-center gap-1 text-xs text-slate-500">
                    <input
                      type="checkbox"
                      checked={f.hidden}
                      onChange={(e) => setCustom(i, { hidden: e.target.checked })}
                    />
                    Hidden
                  </label>
                  <IconButton type="button" label="Remove field" onClick={() => {
                    if (id) forgetReveal(`custom.${id}`);
                    set({ custom: item.custom.filter((_, j) => j !== i) });
                  }}>
                    <Trash2 className="size-4" />
                  </IconButton>
                </div>
                {id && savedValueControls(savedField?.hidden && savedField.hasValue, `custom.${id}`, "field value", { kind: "custom", id }, f.value,
                  (value) => writeCustom(id, value))}
              </div>
            );
          })}
          <button
            type="button"
            className="inline-flex items-center gap-1 text-sm text-indigo-600 hover:underline dark:text-indigo-400"
            onClick={() => set({ custom: [...item.custom, { id: null, label: "", value: "", hidden: false }] })}
          >
            <Plus className="size-4" /> Add field
          </button>
        </div>

        <Select label="Folder" value={item.folder ?? ""} onChange={(e) => set({ folder: e.target.value || null })}>
          <option value="">No folder</option>
          {folders.map((f) => (
            <option key={f.id} value={f.id}>
              {f.name}
            </option>
          ))}
        </Select>
        <Toggle label="Favorite" checked={item.favorite} onChange={(v) => set({ favorite: v })} />

        <ErrorText>{error}</ErrorText>
        <div className="flex justify-end gap-2 pt-2">
          <Button type="button" variant="ghost" onClick={onCancel}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" busy={busy} disabled={!item.title.trim() || loadingField !== null}>
            Save
          </Button>
        </div>
      </form>
      <PasswordGenerator open={genOpen} onClose={() => setGenOpen(false)} onUse={setPassword} />
    </div>
  );
}
