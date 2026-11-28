import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { AlertTriangle, ArrowLeft, Copy, ExternalLink, Eye, EyeOff, Fingerprint, History, Pencil, RotateCcw, Star, Trash2 } from "lucide-react";
import { openUrl } from "@tauri-apps/plugin-opener";
import { ask } from "@tauri-apps/plugin-dialog";
import { api, errorText, type ItemDetail as Detail, type ItemSecret } from "../lib/api";
import { formatDate, openableUrl, timeAgo } from "../lib/format";
import { Badge, Button, IconButton, Spinner } from "../components/ui";
import { TotpCode } from "../components/TotpCode";
import { useToast } from "../components/Toaster";

const fieldLabels: Record<string, string> = {
  password: "Password",
  username: "Username",
  title: "Title",
  notes: "Notes",
  totp: "2FA secret",
  urls: "Websites",
};

function Row({ label, children, actions }: { label: string; children: ReactNode; actions?: ReactNode }) {
  return (
    <div className="group flex items-center gap-3 border-b border-slate-100 py-3 last:border-0 dark:border-slate-800">
      <div className="min-w-0 flex-1">
        <div className="text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">{label}</div>
        <div className="mt-0.5 min-w-0 break-words text-sm">{children}</div>
      </div>
      {actions && <div className="flex shrink-0 items-center">{actions}</div>}
    </div>
  );
}

const masked = <span className="secret text-slate-400">••••••••••••</span>;

function RevealValue({ id, secret, label, children }: {
  id: string;
  secret: ItemSecret;
  label: string;
  children: (value: string | null, button: ReactNode) => ReactNode;
}) {
  const toast = useToast();
  const request = useRef<AbortController | null>(null);
  const [value, setValue] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  useEffect(() => () => request.current?.abort(), []);

  const toggle = async () => {
    if (value !== null || request.current) {
      request.current?.abort();
      request.current = null;
      setPending(false);
      setValue(null);
      return;
    }
    const active = new AbortController();
    request.current = active;
    setPending(true);
    try {
      const revealed = await api.revealItemSecret(id, secret);
      if (!active.signal.aborted) setValue(revealed);
    } catch (e) {
      if (!active.signal.aborted) toast(errorText(e), "error");
    } finally {
      if (!active.signal.aborted) {
        request.current = null;
        setPending(false);
      }
    }
  };

  const open = value !== null || pending;
  return children(value, (
    <IconButton label={`${open ? "Hide" : "Show"} ${label}`} onClick={toggle}>
      {open ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
    </IconButton>
  ));
}

export function ItemDetail({ id, onEdit, onBack, onGone }: { id: string; onEdit: () => void; onBack: () => void; onGone: () => void }) {
  const toast = useToast();
  const [item, setItem] = useState<Detail | null>(null);
  const [revision, setRevision] = useState(0);
  const [showHistory, setShowHistory] = useState(false);
  const [showCode, setShowCode] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Trash, restore or delete is running: their buttons are busy (no second press).
  const [acting, setActing] = useState(false);
  const latestLoad = useRef(0);

  const load = useCallback(async () => {
    const request = ++latestLoad.current;
    setRevision(request);
    setShowCode(false);
    try {
      const detail = await api.getItem(id);
      if (request !== latestLoad.current) return;
      // Any reveal started from the previous metadata is also discarded on arrival.
      setRevision(++latestLoad.current);
      setShowCode(false);
      setItem(detail);
      setError(null);
    } catch (e) {
      if (request === latestLoad.current) setError(errorText(e));
    }
  }, [id]);

  useEffect(() => {
    void load();
    window.addEventListener("lp-vault-changed", load);
    return () => {
      latestLoad.current++;
      window.removeEventListener("lp-vault-changed", load);
    };
  }, [load]);

  if (error) return <p className="p-6 text-sm text-rose-600">{error}</p>;
  if (!item) return <Spinner className="m-6" />;

  const copy = (field: string, what: string) =>
    api
      .copyField(item.id, field)
      .then((s) => toast(s ? `${what} copied · clears in ${s}s` : `${what} copied`))
      .catch((e) => toast(errorText(e), "error"));
  const copyButton = (field: string, what: string) => (
    <IconButton label={`Copy ${what.toLowerCase()}`} onClick={() => copy(field, what)}>
      <Copy className="size-4" />
    </IconButton>
  );
  const secretRow = (label: string, field: string, secret: ItemSecret, display?: (v: string) => string, heading = label) => (
    <RevealValue key={field} id={item.id} secret={secret} label={label.toLowerCase()}>
      {(value, button) => (
        <Row label={heading} actions={<>{button}{copyButton(field, label)}</>}>
          {value === null ? masked : <span className="secret whitespace-pre-wrap">{display ? display(value) : value}</span>}
        </Row>
      )}
    </RevealValue>
  );

  const fail = (e: unknown) => toast(errorText(e), "error");
  const trash = async () => {
    setActing(true);
    try {
      await api.trashItem(item.id);
    } catch (e) {
      return fail(e);
    } finally {
      setActing(false);
    }
    toast("Moved to trash");
    onGone();
  };
  const restore = async () => {
    setActing(true);
    try {
      await api.restoreItem(item.id);
    } catch (e) {
      return fail(e);
    } finally {
      setActing(false);
    }
    toast("Restored");
    load();
  };
  const purge = async () => {
    setActing(true);
    try {
      if (!(await ask(`Delete “${item.title}” permanently from all your devices?`, { title: "Delete forever", kind: "warning" }))) return;
      await api.purgeItem(item.id);
    } catch (e) {
      return fail(e);
    } finally {
      setActing(false);
    }
    toast("Deleted");
    onGone();
  };

  return (
    <div key={revision} className="mx-auto max-w-2xl p-4 sm:p-6">
      <div className="mb-4 flex items-start gap-2">
        <IconButton label="Back" onClick={onBack} className="md:hidden">
          <ArrowLeft className="size-5" />
        </IconButton>
        <div className="min-w-0 flex-1">
          <h2 className="truncate text-xl font-semibold">{item.title}</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Changed {timeAgo(item.updatedMs)} on {item.updatedBy}
          </p>
        </div>
        {!item.trashed && (
          <>
            <IconButton
              label={item.favorite ? "Remove from favorites" : "Add to favorites"}
              onClick={() => api.setFavorite(item.id, !item.favorite).then(load).catch(fail)}
            >
              <Star className={`size-5 ${item.favorite ? "fill-amber-400 text-amber-400" : ""}`} />
            </IconButton>
            <Button onClick={onEdit}>
              <Pencil className="size-4" /> Edit
            </Button>
          </>
        )}
      </div>

      {item.conflicts.length > 0 && (
        <div className="mb-4 rounded-xl bg-amber-50 p-4 ring-1 ring-amber-200 dark:bg-amber-950/40 dark:ring-amber-900">
          <div className="mb-2 flex items-center gap-2 font-medium text-amber-900 dark:text-amber-200">
            <AlertTriangle className="size-4" /> Changed on two devices at the same time
          </div>
          {item.conflicts.map((c) => (
            <div key={c.field} className="space-y-2 text-sm">
              <p className="text-amber-900/80 dark:text-amber-200/80">
                {fieldLabels[c.field] ?? c.field}: keeping the version from <b>{c.current.device}</b>. Other version:
              </p>
              {c.alternatives.map((a) => (
                <RevealValue key={a.op} id={item.id} secret={{ kind: "conflict", field: c.field, op: a.op }} label="other version">
                  {(value, button) => (
                    <div className="flex items-center gap-2 rounded-lg bg-white/70 px-3 py-2 dark:bg-slate-900/60">
                      <span className="secret min-w-0 flex-1 truncate">{value ?? masked}</span>
                      <span className="shrink-0 text-xs text-slate-500">{a.device}</span>
                      {button}
                      <Button
                        onClick={() =>
                          api
                            .resolveConflict(item.id, c.field, a.op)
                            .then(() => (toast("Kept the other version"), load()))
                            .catch(fail)
                        }
                      >
                        Use this
                      </Button>
                    </div>
                  )}
                </RevealValue>
              ))}
            </div>
          ))}
        </div>
      )}

      <div className="rounded-xl bg-white px-4 shadow-sm ring-1 ring-slate-200 dark:bg-slate-900 dark:ring-slate-800">
        {item.username && (
          <Row label="Username" actions={copyButton("username", "Username")}>
            {item.username}
          </Row>
        )}
        {item.hasPassword && secretRow("Password", "password", { kind: "password" })}
        {item.hasTotp && (
          <Row label="2FA code" actions={
            <IconButton label={showCode ? "Hide 2FA code" : "Show 2FA code"} onClick={() => setShowCode((shown) => !shown)}>
              {showCode ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
            </IconButton>
          }>
            {showCode ? <TotpCode itemId={item.id} /> : masked}
          </Row>
        )}
        {item.urls.map((u, i) => {
          const href = openableUrl(u);
          return (
            <Row
              key={i}
              label={i === 0 ? "Website" : "Website " + (i + 1)}
              actions={
                href && (
                  <IconButton label="Open in browser" onClick={() => openUrl(href).catch(fail)}>
                    <ExternalLink className="size-4" />
                  </IconButton>
                )
              }
            >
              <span className="text-indigo-700 dark:text-indigo-300">{u}</span>
            </Row>
          );
        })}
        {item.passkey && (
          <Row label="Passkey">
            <div className="flex items-center gap-2">
              <Fingerprint className="size-4 shrink-0 text-indigo-600" />
              <span>
                {item.passkey.userName || item.passkey.userDisplayName || "Passkey"} on {item.passkey.rpId}
              </span>
            </div>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              {item.passkey.createdMs ? `Created ${formatDate(item.passkey.createdMs)}. ` : ""}The private key stays inside LocalPass and syncs encrypted between your devices.
            </p>
          </Row>
        )}
        {item.card && (
          <>
            {item.card.holder && <Row label="Cardholder">{item.card.holder}</Row>}
            {item.card.hasNumber && secretRow("Card number", "card.number", { kind: "cardNumber" },
              (value) => value.replace(/(\d{4})(?=\d)/g, "$1 "), item.card.brand || "Card number")}
            {(item.card.expMonth || item.card.expYear) && (
              <Row label="Expires">
                {item.card.expMonth}/{item.card.expYear}
              </Row>
            )}
            {item.card.hasCvv && secretRow("Security code", "card.cvv", { kind: "cardCvv" })}
          </>
        )}
        {item.custom.map((f) => f.hidden && f.hasValue ? (
          secretRow(f.label || "Field", `custom.${f.id}`, { kind: "custom", id: f.id })
        ) : (
          <Row key={f.id} label={f.label || "Field"} actions={f.hasValue && copyButton(`custom.${f.id}`, f.label || "Value")}>
            {f.value}
          </Row>
        ))}
        {item.hasNotes && secretRow("Notes", "notes", { kind: "notes" })}
        {!item.username && !item.hasPassword && !item.hasTotp && !item.hasNotes && !item.urls.length && !item.card && !item.passkey && !item.custom.length && (
          <p className="py-6 text-center text-sm text-slate-500">No details yet.</p>
        )}
      </div>

      {item.passwordHistory.length > 0 && (
        <div className="mt-4">
          <button className="flex items-center gap-2 text-sm text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200" onClick={() => setShowHistory((s) => !s)}>
            <History className="size-4" /> Password history ({item.passwordHistory.length})
          </button>
          {showHistory && (
            <ul className="mt-2 space-y-1 rounded-xl bg-white p-2 text-sm ring-1 ring-slate-200 dark:bg-slate-900 dark:ring-slate-800">
              {item.passwordHistory.map((h) => (
                <RevealValue key={h.op} id={item.id} secret={{ kind: "passwordHistory", op: h.op }} label="past password">
                  {(value, button) => (
                    <li className="flex items-center gap-2 rounded-lg px-2 py-1.5">
                      <span className="secret min-w-0 flex-1 truncate">{value ?? masked}</span>
                      <span className="shrink-0 text-xs text-slate-500">
                        {formatDate(h.setMs)} · {h.device}
                      </span>
                      {button}
                    </li>
                  )}
                </RevealValue>
              ))}
            </ul>
          )}
        </div>
      )}

      <div className="mt-6 flex flex-wrap items-center gap-2">
        {item.trashed ? (
          <>
            <Badge tone="rose">In trash</Badge>
            <Button onClick={restore} busy={acting}>
              <RotateCcw className="size-4" /> Restore
            </Button>
            <Button variant="danger" onClick={purge} busy={acting}>
              <Trash2 className="size-4" /> Delete forever
            </Button>
          </>
        ) : (
          <Button variant="ghost" onClick={trash} busy={acting} className="text-rose-600 dark:text-rose-400">
            <Trash2 className="size-4" /> Move to trash
          </Button>
        )}
        <span className="ml-auto text-xs text-slate-400">Created {formatDate(item.createdMs)}</span>
      </div>
    </div>
  );
}
