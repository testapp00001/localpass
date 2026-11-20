import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { Archive, Check, RefreshCw, ScanLine, Trash2 } from "lucide-react";
import {
  api,
  errorText,
  type AppInfo,
  type RecoveryArchive,
  type RecoveryDevice,
  type RecoveryPreview,
  type RecoveryReport,
  type RecoveryStatus,
  type SurvivorChange,
  type SurvivorPreview,
  type SurvivorReport,
} from "../lib/api";
import { formatDate, platformLabel } from "../lib/format";
import {
  PAIR_AGAIN_STEPS,
  changeTitle,
  defaultSelection,
  deviceStatusLabel,
  deviceStatusTone,
  fingerprintMatches,
  formatLabel,
  groupChanges,
  importButtonLabel,
  plural,
  recoveryErrorText,
  reviewLines,
  selectedIds,
  skippedSummary,
} from "../lib/recovery";
import { canScan, scanQr } from "../lib/scan";
import { Badge, Button, Card, ErrorText, Modal, PasswordInput, TextInput } from "../components/ui";
import { useToast } from "../components/Toaster";

function useMounted() {
  const ref = useRef(true);
  useEffect(() => {
    ref.current = true;
    return () => {
      ref.current = false;
    };
  }, []);
  return ref;
}

function Fingerprint({ value }: { value: string }) {
  return <span className="font-mono text-xs break-all">{value}</span>;
}

function Bullets({ items }: { items: ReactNode[] }) {
  return (
    <ul className="list-disc space-y-1 pl-5 text-sm text-slate-700 dark:text-slate-300">
      {items.map((t, i) => (
        <li key={i}>{t}</li>
      ))}
    </ul>
  );
}

function Warnings({ warnings }: { warnings: string[] }) {
  if (warnings.length === 0) return null;
  return (
    <div className="space-y-1">
      <div className="text-sm font-medium">Please note</div>
      <ul className="list-disc space-y-1 pl-5 text-xs text-amber-700 dark:text-amber-300">
        {warnings.slice(0, 12).map((w, i) => (
          <li key={i}>{w}</li>
        ))}
      </ul>
      {warnings.length > 12 && <p className="text-xs text-slate-500">…and {warnings.length - 12} more.</p>}
    </div>
  );
}

function DeviceRow({ d, thisDeviceLabel = "This device" }: { d: RecoveryDevice; thisDeviceLabel?: string }) {
  return (
    <li className="flex flex-wrap items-center gap-x-2 gap-y-1 py-1.5 text-sm">
      <span className="font-medium">{d.name || "Unnamed device"}</span>
      <span className="text-xs text-slate-500 dark:text-slate-400">{platformLabel(d.platform)}</span>
      {d.isThisDevice ? <Badge tone="indigo">{thisDeviceLabel}</Badge> : <Badge tone={deviceStatusTone(d.status)}>{deviceStatusLabel(d.status)}</Badge>}
      <span className="w-full font-mono text-xs text-slate-500 dark:text-slate-400">{d.fingerprint}</span>
    </li>
  );
}

/** Offered after a replacement that turned quick unlock off. */
function QuickUnlockAgain({ kind, onInfoChange }: { kind: AppInfo["quickUnlock"]["kind"]; onInfoChange: () => void }) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const what = kind === "windowsHello" ? "Windows Hello" : kind === "biometric" ? "fingerprint or face" : "quick";
  const enable = async () => {
    setBusy(true);
    try {
      await api.quickUnlockEnable();
      setDone(true);
      toast("Quick unlock is on");
      onInfoChange();
    } catch (e) {
      if (errorText(e) !== "cancelled") toast(errorText(e), "error");
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="flex flex-wrap items-center gap-3 rounded-lg bg-slate-50 px-3 py-2 text-sm dark:bg-slate-800/60">
      <span className="min-w-0 flex-1">{done ? `Unlocking with ${what} is on again.` : `Unlocking with ${what} was turned off. Your master password still works.`}</span>
      {!done && (
        <Button busy={busy} onClick={enable}>
          Turn it on again
        </Button>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// Replace this vault (recovery on the device that starts it)

type RecoveryStep = "password" | "preview" | "committing" | "result";

export function RecoveryDialog({ info, onClose, onInfoChange }: { info: AppInfo; onClose: () => void; onInfoChange: () => void }) {
  const mounted = useMounted();
  const [step, setStep] = useState<RecoveryStep>("password");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [preview, setPreview] = useState<RecoveryPreview | null>(null);
  const [understood, setUnderstood] = useState(false);
  const [report, setReport] = useState<RecoveryReport | null>(null);
  // The pending preview's token while there is one (it pauses sync until it ends).
  const token = useRef<string | null>(null);

  const dropPreview = () => {
    const t = token.current;
    token.current = null;
    if (t) api.recoveryCancel(t).catch(() => {});
  };
  // Closing in any way (Cancel, Esc, the parent removing the dialog) ends a pending preview.
  useEffect(() => dropPreview, []);

  const close = () => {
    dropPreview();
    onClose();
  };

  // Fixed when the dialog opens: the info refreshes under it once the vault is upgraded.
  const [wasLegacy] = useState(info.migrationRequired);
  const legacy = wasLegacy || !!preview?.effects.legacyMigration;
  const title = legacy ? "Upgrade this vault" : "Replace this vault";

  const runPreview = async () => {
    if (!password || busy) return;
    setBusy(true);
    setError(null);
    try {
      const p = await api.recoveryPreview(password);
      if (!mounted.current) {
        api.recoveryCancel(p.token).catch(() => {});
        return;
      }
      token.current = p.token;
      setPreview(p);
      setPassword("");
      setUnderstood(false);
      setStep("preview");
    } catch (e) {
      if (mounted.current) setError(recoveryErrorText(errorText(e)));
    } finally {
      if (mounted.current) setBusy(false);
    }
  };

  const commit = async () => {
    const t = token.current;
    if (!t || !understood) return;
    // The engine takes the preview whatever the outcome, so it is never cancelled after this.
    token.current = null;
    setError(null);
    setStep("committing");
    try {
      const r = await api.recoveryCommit(t);
      onInfoChange();
      if (!mounted.current) return;
      setReport(r);
      setStep("result");
    } catch (e) {
      if (!mounted.current) return;
      setPreview(null);
      setError(recoveryErrorText(errorText(e)));
      setStep("password");
    }
  };

  const locked = busy || step === "committing";
  let footer: ReactNode;
  if (step === "password") {
    footer = (
      <>
        <Button variant="ghost" onClick={close} disabled={locked}>
          Cancel
        </Button>
        <Button variant="primary" busy={busy} disabled={!password} onClick={runPreview}>
          Continue
        </Button>
      </>
    );
  } else if (step === "preview") {
    footer = (
      <>
        <Button variant="ghost" onClick={close}>
          Cancel
        </Button>
        <Button variant="danger" disabled={!understood} onClick={commit}>
          {legacy ? "Upgrade vault" : "Replace vault"}
        </Button>
      </>
    );
  } else if (step === "result") {
    footer = (
      <Button variant="primary" onClick={onClose}>
        Done
      </Button>
    );
  }

  return (
    <Modal open onClose={close} title={title} wide locked={locked} footer={footer}>
      {step === "password" && (
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            runPreview();
          }}
        >
          <p className="text-sm text-slate-600 dark:text-slate-400">
            {legacy
              ? "This vault is in the old format. Upgrading makes a new vault with new keys from this device's copy. "
              : "Replacing the vault makes a new vault with new keys from this device's copy. "}
            Every other device must pair again, and the old vault stays on this device as a private archive.
          </p>
          <p className="text-sm text-slate-600 dark:text-slate-400">Enter your master password to see what would change. Nothing changes yet.</p>
          <PasswordInput label="Master password" value={password} onChange={(e) => setPassword(e.target.value)} autoFocus disabled={busy} />
          {busy && <p className="text-sm text-slate-500">Checking your password and reading the vault. This can take a few seconds, and sync pauses meanwhile.</p>}
          <ErrorText>{error}</ErrorText>
        </form>
      )}
      {step === "preview" && preview && <RecoveryPreviewBody p={preview} />}
      {step === "committing" && (
        <div className="space-y-2 py-6 text-center">
          <RefreshCw className="mx-auto size-6 animate-spin text-indigo-600" aria-hidden />
          <p className="font-medium">{legacy ? "Upgrading the vault…" : "Replacing the vault…"}</p>
          <p className="text-sm text-slate-500">This can take a few seconds. Keep LocalPass open.</p>
        </div>
      )}
      {step === "result" && report && <RecoveryResultBody r={report} info={info} onInfoChange={onInfoChange} />}
      {step === "preview" && (
        <div className="mt-4 space-y-3">
          <label className="flex cursor-pointer items-start gap-2 text-sm">
            <input type="checkbox" className="mt-0.5 size-4 accent-indigo-600" checked={understood} onChange={(e) => setUnderstood(e.target.checked)} />
            <span>I understand that my other devices must be paired again</span>
          </label>
          <ErrorText>{error}</ErrorText>
        </div>
      )}
    </Modal>
  );
}

function Stat({ label, value }: { label: string; value: number }) {
  return (
    <div className="rounded-lg bg-slate-50 px-3 py-2 dark:bg-slate-800/60">
      <div className="text-lg font-semibold tabular-nums">{value}</div>
      <div className="text-xs text-slate-500 dark:text-slate-400">{label}</div>
    </div>
  );
}

function RecoveryPreviewBody({ p }: { p: RecoveryPreview }) {
  const c = p.counts;
  const review = reviewLines(p.review);
  const effects: ReactNode[] = [];
  if (p.effects.legacyMigration) effects.push("The new vault uses the current format; this one is in the old format.");
  effects.push(
    p.effects.devicesThatMustRejoin > 0
      ? `${plural(p.effects.devicesThatMustRejoin, "other device")} must be paired again before it can sync.`
      : "No other device is in this vault.",
  );
  if (p.effects.quickUnlockWillBeDisabled) effects.push("Quick unlock is turned off. You can turn it on again afterwards.");
  if (p.effects.browserAndProviderSessionsClose) effects.push("Browser and passkey provider connections close and reconnect by themselves.");
  if (p.effects.sourceKeptAsArchive) effects.push("The old vault stays on this device as a private archive until you delete it.");
  return (
    <div className="space-y-5">
      <div className="space-y-1 text-sm">
        <div className="text-slate-600 dark:text-slate-400">
          This device's vault <Fingerprint value={p.source.vaultFingerprint} /> · {formatLabel(p.source.format)}
        </div>
        {p.source.format === 1 && <Badge tone="amber">Upgrade from the old format</Badge>}
        <p className="text-slate-600 dark:text-slate-400">
          Everything below is copied into the new vault. Sync is paused until you cancel or finish. Changes made meanwhile make this check expire.
        </p>
      </div>

      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        <Stat label="Items" value={c.liveItems} />
        <Stat label="In the trash" value={c.trashedItems} />
        <Stat label="Folders" value={c.folders} />
        <Stat label="Passkeys" value={c.passkeys} />
        <Stat label="Earlier values" value={c.historyValues} />
        <Stat label="Fields with conflicts" value={c.conflictedFields} />
        <Stat label="Deleted for good" value={c.purged} />
      </div>

      {review.length > 0 && (
        <div className="space-y-1">
          <div className="text-sm font-medium">Worth a look</div>
          <ul className="list-disc space-y-1 pl-5 text-xs text-amber-700 dark:text-amber-300">
            {review.map((l, i) => (
              <li key={i}>{l}</li>
            ))}
          </ul>
        </div>
      )}

      <div className="space-y-1">
        <div className="text-sm font-medium">Devices</div>
        <ul className="divide-y divide-slate-100 dark:divide-slate-800">
          {p.devices.length > 0 ? p.devices.map((d, i) => <DeviceRow key={`${d.fingerprint}-${i}`} d={d} />) : <li className="py-1.5 text-sm text-slate-500">Only this device.</li>}
        </ul>
      </div>

      <div className="space-y-1">
        <div className="text-sm font-medium">What happens</div>
        <Bullets items={effects} />
      </div>
    </div>
  );
}

function RecoveryResultBody({ r, info, onInfoChange }: { r: RecoveryReport; info: AppInfo; onInfoChange: () => void }) {
  const others = r.devicesToRejoin;
  return (
    <div className="space-y-4 text-sm">
      <div className="flex items-start gap-2 rounded-lg bg-emerald-50 px-3 py-2 text-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-300">
        <Check className="mt-0.5 size-4 shrink-0" />
        <span>
          The vault was replaced. New vault <Fingerprint value={r.newVaultFingerprint} />
        </span>
      </div>
      <p className="text-slate-600 dark:text-slate-400">
        Carried over: {plural(r.replay.items, "item")}, {plural(r.replay.folders, "folder")}
        {r.replay.purges > 0 && <>, {plural(r.replay.purges, "deleted-for-good item")}</>}. The old vault is kept as a private archive (Settings → Vault recovery).
      </p>
      <Warnings warnings={r.warnings} />
      {others.length > 0 ? (
        <div className="space-y-2">
          <div className="font-medium">Pair these devices again</div>
          <ul className="divide-y divide-slate-100 dark:divide-slate-800">
            {others.map((d, i) => (
              <DeviceRow key={`${d.fingerprint}-${i}`} d={d} />
            ))}
          </ul>
          <p className="text-slate-600 dark:text-slate-400">{PAIR_AGAIN_STEPS}</p>
        </div>
      ) : (
        <p className="text-slate-600 dark:text-slate-400">No other device had this vault.</p>
      )}
      {r.quickUnlockWasEnabled && <QuickUnlockAgain kind={info.quickUnlock.kind} onInfoChange={onInfoChange} />}
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// Join a replacement vault (a device that still has the old vault)

type SurvivorStep = "form" | "joining" | "review" | "committing" | "result";

export function SurvivorDialog({ info, onClose, onInfoChange }: { info: AppInfo; onClose: () => void; onInfoChange: () => void }) {
  const mounted = useMounted();
  const [step, setStep] = useState<SurvivorStep>("form");
  const [code, setCode] = useState("");
  const [addr, setAddr] = useState("");
  const [showAddr, setShowAddr] = useState(false);
  const [password, setPassword] = useState("");
  const [name, setName] = useState(info.deviceName ?? info.suggestedDeviceName);
  const [error, setError] = useState<string | null>(null);
  const [preview, setPreview] = useState<SurvivorPreview | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [report, setReport] = useState<SurvivorReport | null>(null);
  const token = useRef<string | null>(null);

  const digits = code.replace(/\D/g, "");
  const isQr = code.trim().startsWith("localpass://");
  const valid = (digits.length === 8 || isQr) && !!password && !!name.trim();

  const dropReview = () => {
    const t = token.current;
    token.current = null;
    if (t) api.survivorCancel(t).catch(() => {});
  };
  useEffect(() => dropReview, []);

  const close = () => {
    dropReview();
    onClose();
  };

  const join = async () => {
    if (!valid || step !== "form") return;
    setError(null);
    setStep("joining");
    try {
      const addrs = addr.split(/[\s,]+/).filter(Boolean);
      const p = await api.survivorJoin(isQr ? code.trim() : digits, addrs, password, name.trim());
      if (!mounted.current) {
        api.survivorCancel(p.token).catch(() => {});
        return;
      }
      token.current = p.token;
      setPassword("");
      setPreview(p);
      setSelected(defaultSelection(p.changes));
      setStep("review");
    } catch (e) {
      if (!mounted.current) return;
      setError(recoveryErrorText(errorText(e)));
      setStep("form");
    }
  };

  const commit = async () => {
    const t = token.current;
    if (!t || !preview) return;
    const ids = selectedIds(preview.changes, selected);
    // A commit takes the review whatever the outcome; a failed one has rolled back by itself.
    token.current = null;
    setError(null);
    setStep("committing");
    try {
      const r = await api.survivorCommit(t, ids);
      onInfoChange();
      if (!mounted.current) return;
      setReport(r);
      setStep("result");
    } catch (e) {
      api.survivorCancel(t).catch(() => {});
      if (!mounted.current) return;
      setPreview(null);
      setError(recoveryErrorText(errorText(e)));
      setStep("form");
    }
  };

  const scanCode = async () => {
    setError(null);
    try {
      const text = (await scanQr())?.trim();
      if (!text) return;
      if (text.startsWith("localpass://")) setCode(text);
      else setError("That is not a LocalPass pairing code. Open Devices → Add device on the device that made the new vault.");
    } catch (e) {
      setError(errorText(e));
    }
  };

  const toggle = (id: string, on: boolean) =>
    setSelected((s) => {
      const next = new Set(s);
      if (on) next.add(id);
      else next.delete(id);
      return next;
    });
  const setMany = (changes: SurvivorChange[], on: boolean) =>
    setSelected((s) => {
      const next = new Set(s);
      for (const c of changes) {
        if (on) next.add(c.id);
        else next.delete(c.id);
      }
      return next;
    });

  const locked = step === "joining" || step === "committing";
  const count = preview ? selectedIds(preview.changes, selected).length : 0;
  let footer: ReactNode;
  if (step === "form") {
    footer = (
      <>
        <Button variant="ghost" onClick={close}>
          Cancel
        </Button>
        <Button variant="primary" disabled={!valid} onClick={join}>
          Join
        </Button>
      </>
    );
  } else if (step === "review") {
    footer = (
      <>
        <Button variant="ghost" onClick={close}>
          Cancel
        </Button>
        <Button variant="primary" onClick={commit}>
          {importButtonLabel(count)}
        </Button>
      </>
    );
  } else if (step === "result") {
    footer = (
      <Button variant="primary" onClick={onClose}>
        Done
      </Button>
    );
  }

  return (
    <Modal open onClose={close} title="Join a replacement vault" wide locked={locked} footer={footer}>
      {step === "form" && (
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            join();
          }}
        >
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Another device replaced the vault. Join its new vault from this device: your changes since then are listed first, and you choose which ones to bring over. The old vault stays here as a private archive.
          </p>
          <ol className="list-decimal space-y-1 pl-5 text-sm text-slate-600 dark:text-slate-400">
            <li>
              On the device that replaced the vault, open <b>Devices → Add device</b>.
            </li>
            <li>Keep both devices on the same network and enter the code here. You approve this device there.</li>
          </ol>
          {isQr ? (
            <div className="flex items-center gap-3 rounded-lg bg-emerald-50 px-3 py-2.5 text-sm text-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-300">
              <Check className="size-4 shrink-0" />
              <span className="flex-1">QR code scanned</span>
              <button type="button" className="font-medium underline" onClick={() => setCode("")}>
                Clear
              </button>
            </div>
          ) : (
            <div className="space-y-2">
              <TextInput label="Pairing code" value={code} onChange={(e) => setCode(e.target.value)} placeholder="1234-5678" inputMode="numeric" autoFocus className="text-center text-lg tracking-widest" />
              {canScan && (
                <Button type="button" variant="secondary" className="w-full" onClick={scanCode}>
                  <ScanLine className="size-4" />
                  Scan QR code instead
                </Button>
              )}
            </div>
          )}
          {showAddr ? (
            <TextInput
              label="Address of the other device (optional)"
              value={addr}
              onChange={(e) => setAddr(e.target.value)}
              placeholder="192.168.1.20:47821"
              hint="Shown under the code on the other device. Needed only if networks block discovery."
            />
          ) : (
            <button type="button" className="text-sm text-indigo-600 hover:underline dark:text-indigo-400" onClick={() => setShowAddr(true)}>
              Can't find the other device?
            </button>
          )}
          <PasswordInput
            label="Master password of this vault"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            hint="It also becomes the master password of the new vault on this device."
          />
          <TextInput label="Name of this device" value={name} onChange={(e) => setName(e.target.value)} />
          <ErrorText>{error}</ErrorText>
        </form>
      )}
      {step === "joining" && (
        <div className="space-y-2 py-6 text-center">
          <RefreshCw className="mx-auto size-6 animate-spin text-indigo-600" aria-hidden />
          <p className="font-medium">Joining the new vault…</p>
          <p className="text-sm text-slate-500">Approve this device on the other device if it asks. Pairing and the first sync can take a while.</p>
        </div>
      )}
      {step === "review" && preview && <SurvivorReviewBody p={preview} selected={selected} onToggle={toggle} onMany={setMany} error={error} />}
      {step === "committing" && (
        <div className="space-y-2 py-6 text-center">
          <RefreshCw className="mx-auto size-6 animate-spin text-indigo-600" aria-hidden />
          <p className="font-medium">Joining and importing…</p>
          <p className="text-sm text-slate-500">Keep LocalPass open.</p>
        </div>
      )}
      {step === "result" && report && <SurvivorResultBody r={report} info={info} onInfoChange={onInfoChange} />}
    </Modal>
  );
}

function ChangeRow({ c, checked, onToggle }: { c: SurvivorChange; checked: boolean; onToggle: (on: boolean) => void }) {
  const what = c.kind === "changedField" ? c.fieldLabel : c.kind === "deletedForGood" ? "Deleted for good on this device" : c.kind === "folder" ? c.fieldLabel : null;
  const show = (v: string | null) => (v === null || v === "" ? "(empty)" : v);
  return (
    <li className="py-2">
      <label className="flex cursor-pointer items-start gap-2 text-sm">
        <input type="checkbox" className="mt-0.5 size-4 shrink-0 accent-indigo-600" checked={checked} onChange={(e) => onToggle(e.target.checked)} />
        <span className="min-w-0 flex-1 space-y-0.5">
          <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <span className="font-medium break-words">{changeTitle(c)}</span>
            {what && <span className="text-slate-600 dark:text-slate-400">{what}</span>}
            {c.conflict && <Badge tone="amber">Both changed</Badge>}
            {c.secret && <Badge>hidden value</Badge>}
          </span>
          {!c.secret && (c.thisValue !== null || c.newVaultValue !== null) && (
            <span className="block text-xs break-words text-slate-600 dark:text-slate-400">
              This device: {show(c.thisValue)} <span aria-hidden>/</span> New vault: {show(c.newVaultValue)}
            </span>
          )}
          {c.note && <span className="block text-xs text-slate-500 dark:text-slate-400">{c.note}</span>}
        </span>
      </label>
    </li>
  );
}

function SurvivorReviewBody({
  p,
  selected,
  onToggle,
  onMany,
  error,
}: {
  p: SurvivorPreview;
  selected: Set<string>;
  onToggle: (id: string, on: boolean) => void;
  onMany: (changes: SurvivorChange[], on: boolean) => void;
  error: string | null;
}) {
  const groups = groupChanges(p.changes);
  const skipped = skippedSummary(p.skipped);
  const effects: ReactNode[] = [];
  if (p.effects.sourceKeptAsArchive) effects.push("Your current vault stays on this device as a private archive.");
  if (p.effects.quickUnlockWillBeDisabled) effects.push("Quick unlock is turned off. You can turn it on again afterwards.");
  if (p.effects.browserAndProviderSessionsClose) effects.push("Browser and passkey provider connections close and reconnect by themselves.");
  return (
    <div className="space-y-5">
      <div className="space-y-1 text-sm text-slate-600 dark:text-slate-400">
        <div>
          New vault <Fingerprint value={p.newVault.fingerprint} />
        </div>
        <div>
          Your vault <Fingerprint value={p.thisVault.fingerprint} /> · {formatLabel(p.thisVault.format)}
        </div>
      </div>
      {!p.newVault.baselineApplies && (
        <p className="rounded-lg bg-amber-50 px-3 py-2 text-sm text-amber-800 dark:bg-amber-950/50 dark:text-amber-300">
          This vault was not made from yours, so LocalPass cannot tell which differences are your changes. Every difference is listed: read them carefully.
        </p>
      )}
      {groups.length === 0 ? (
        <p className="text-sm text-slate-600 dark:text-slate-400">No changes of yours are missing from the new vault. You can join without importing.</p>
      ) : (
        <>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            These are changes on this device that the new vault does not have. Tick the ones to bring over. Passwords and other secrets are never shown here.
          </p>
          {groups.map((g) => (
            <section key={g.kind} className="space-y-1">
              <div className="flex flex-wrap items-baseline gap-x-3">
                <h3 className="text-sm font-semibold">
                  {g.title} ({g.changes.length})
                </h3>
                <button type="button" className="text-xs text-indigo-600 hover:underline dark:text-indigo-400" onClick={() => onMany(g.changes, true)}>
                  Select all
                </button>
                <button type="button" className="text-xs text-indigo-600 hover:underline dark:text-indigo-400" onClick={() => onMany(g.changes, false)}>
                  Select none
                </button>
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400">{g.hint}</p>
              <ul className="divide-y divide-slate-100 dark:divide-slate-800">
                {g.changes.map((c) => (
                  <ChangeRow key={c.id} c={c} checked={selected.has(c.id)} onToggle={(on) => onToggle(c.id, on)} />
                ))}
              </ul>
            </section>
          ))}
        </>
      )}
      {skipped.length > 0 && (
        <div className="space-y-1">
          <div className="text-sm font-medium">Not offered</div>
          <Bullets items={skipped} />
        </div>
      )}
      {effects.length > 0 && (
        <div className="space-y-1">
          <div className="text-sm font-medium">What happens</div>
          <Bullets items={effects} />
        </div>
      )}
      <ErrorText>{error}</ErrorText>
    </div>
  );
}

function SurvivorResultBody({ r, info, onInfoChange }: { r: SurvivorReport; info: AppInfo; onInfoChange: () => void }) {
  return (
    <div className="space-y-4 text-sm">
      <div className="flex items-start gap-2 rounded-lg bg-emerald-50 px-3 py-2 text-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-300">
        <Check className="mt-0.5 size-4 shrink-0" />
        <span>
          This device joined the new vault <Fingerprint value={r.newVaultFingerprint} />
        </span>
      </div>
      <ul className="list-disc space-y-1 pl-5 text-slate-700 dark:text-slate-300">
        <li>{plural(r.imported, "change")} imported</li>
        {r.skipped > 0 && <li>{plural(r.skipped, "change")} offered but not imported (they stay in the archive)</li>}
        {r.conflicts > 0 && <li>{plural(r.conflicts, "value")} changed on both sides: the imported one is current and the other is kept as an earlier value</li>}
      </ul>
      <Warnings warnings={r.warnings} />
      {r.quickUnlockWasEnabled && <QuickUnlockAgain kind={info.quickUnlock.kind} onInfoChange={onInfoChange} />}
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// Deleting an archive

function DeleteArchiveDialog({ archive, onClose, onDeleted }: { archive: RecoveryArchive; onClose: () => void; onDeleted: () => void }) {
  const toast = useToast();
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const ok = fingerprintMatches(typed, archive.vaultFingerprint);
  const run = async () => {
    if (!ok || busy) return;
    setBusy(true);
    setError(null);
    try {
      await api.recoveryDeleteArchive(archive.generation, archive.vaultFingerprint);
      toast("Archive deleted");
      onDeleted();
      onClose();
    } catch (e) {
      setError(errorText(e));
      setBusy(false);
    }
  };
  return (
    <Modal
      open
      onClose={onClose}
      title="Delete this archive?"
      locked={busy}
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button variant="danger" busy={busy} disabled={!ok} onClick={run}>
            Delete archive
          </Button>
        </>
      }
    >
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          run();
        }}
      >
        <p className="text-sm text-slate-600 dark:text-slate-400">
          This deletes the old vault <Fingerprint value={archive.vaultFingerprint} /> from this device for good. Keep it until every device has paired again and you have checked that your data is complete: it is the only copy of anything that was not carried over.
        </p>
        <TextInput label="Type the archive's fingerprint to confirm" value={typed} onChange={(e) => setTyped(e.target.value)} placeholder={archive.vaultFingerprint} autoFocus autoComplete="off" spellCheck={false} className="font-mono" />
        <ErrorText>{error}</ErrorText>
      </form>
    </Modal>
  );
}

// ---------------------------------------------------------------------------------------------
// The Settings section

/** The "Vault recovery" section of Settings: replace the vault, join a replacement, status and archives. */
export function RecoverySection({ info, onInfoChange }: { info: AppInfo; onInfoChange: () => void }) {
  const [status, setStatus] = useState<RecoveryStatus | null>(null);
  const [dialog, setDialog] = useState<"replace" | "join" | null>(null);
  const [deleting, setDeleting] = useState<RecoveryArchive | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const load = useCallback(() => {
    api.recoveryStatus().then(setStatus).catch(() => {});
  }, []);
  useEffect(() => {
    load();
    // A sync can announce many changes in a row: look at most twice a second.
    const soon = () => {
      if (timer.current) clearTimeout(timer.current);
      timer.current = setTimeout(load, 400);
    };
    window.addEventListener("lp-vault-replaced", soon);
    window.addEventListener("lp-vault-changed", soon);
    return () => {
      if (timer.current) clearTimeout(timer.current);
      window.removeEventListener("lp-vault-replaced", soon);
      window.removeEventListener("lp-vault-changed", soon);
    };
  }, [load]);

  const legacy = info.migrationRequired;
  return (
    <section id="vault-recovery" className="space-y-2">
      <h2 className="px-1 text-sm font-semibold text-slate-500 uppercase dark:text-slate-400">Vault recovery</h2>
      <Card className="divide-y divide-slate-100 py-1 dark:divide-slate-800">
        <div className="space-y-1 px-4 py-3 text-xs text-slate-500 dark:text-slate-400">
          <p>
            {legacy
              ? "This vault is in the old format. Upgrading replaces it with a new vault made from this device's copy."
              : "Use this to remove a lost device, or after a security problem."}{" "}
            Replacing the vault makes a new vault with new keys from this device's copy. Every other device must pair again, and the old vault stays on this device as a private archive.
          </p>
        </div>
        <div className="flex items-center justify-between gap-4 px-4 py-3">
          <div className="min-w-0">
            <div className="text-sm font-medium">{legacy ? "Upgrade this vault" : "Replace this vault"}</div>
            <div className="text-xs text-slate-500 dark:text-slate-400">You see what changes first, and you can still cancel.</div>
          </div>
          <Button onClick={() => setDialog("replace")}>{legacy ? "Upgrade…" : "Replace this vault…"}</Button>
        </div>
        <div className="flex items-center justify-between gap-4 px-4 py-3">
          <div className="min-w-0">
            <div className="text-sm font-medium">Join a replacement vault</div>
            <div className="text-xs text-slate-500 dark:text-slate-400">Another device replaced the vault: pair with its new one and bring over your recent changes.</div>
          </div>
          <Button onClick={() => setDialog("join")}>Join a replacement vault…</Button>
        </div>

        {status?.recoveredFrom && (
          <div className="px-4 py-3 text-sm">
            Recovered from vault <Fingerprint value={status.recoveredFrom.vaultFingerprint} /> ({formatLabel(status.recoveredFrom.format)}) on {formatDate(status.recoveredFrom.takenMs)}.
          </div>
        )}

        {status && status.outstandingDevices.length > 0 && (
          <div className="space-y-1 px-4 py-3">
            <div className="text-sm font-medium">Devices of the old vault</div>
            <ul className="divide-y divide-slate-100 dark:divide-slate-800">
              {status.outstandingDevices.map((d, i) => (
                <li key={`${d.fingerprint}-${i}`} className="flex flex-wrap items-center gap-x-2 gap-y-1 py-1.5 text-sm">
                  <span className="font-medium">{d.name || "Unnamed device"}</span>
                  <span className="text-xs text-slate-500 dark:text-slate-400">{platformLabel(d.platform)}</span>
                  <Badge tone={d.status === "rejoined" ? "green" : "amber"}>{d.status === "rejoined" ? "Rejoined" : "Outstanding"}</Badge>
                </li>
              ))}
            </ul>
            {status.outstandingDevices.some((d) => d.status !== "rejoined") && (
              <p className="text-xs text-slate-500 dark:text-slate-400">Outstanding devices still have to pair again. {PAIR_AGAIN_STEPS}</p>
            )}
          </div>
        )}

        {status && status.archives.length > 0 && (
          <div className="space-y-1 px-4 py-3">
            <div className="text-sm font-medium">Archived vaults</div>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Old vaults kept on this device, locked with their own master password. Keep them until every device has paired again and you have checked your data.
            </p>
            <ul className="divide-y divide-slate-100 dark:divide-slate-800">
              {status.archives.map((a) => (
                <li key={a.generation} className="flex items-center gap-3 py-2">
                  <Archive className="size-4 shrink-0 text-slate-400" aria-hidden />
                  <div className="min-w-0 flex-1 text-sm">
                    <div>
                      Generation {a.generation} · {formatLabel(a.format)}
                    </div>
                    <div className="text-xs text-slate-500 dark:text-slate-400">
                      <Fingerprint value={a.vaultFingerprint} /> · archived {formatDate(a.archivedMs)}
                    </div>
                  </div>
                  <Button variant="ghost" className="text-rose-600 dark:text-rose-400" onClick={() => setDeleting(a)}>
                    <Trash2 className="size-4" /> Delete…
                  </Button>
                </li>
              ))}
            </ul>
          </div>
        )}
      </Card>

      {dialog === "replace" && <RecoveryDialog info={info} onClose={() => (setDialog(null), load())} onInfoChange={onInfoChange} />}
      {dialog === "join" && <SurvivorDialog info={info} onClose={() => (setDialog(null), load())} onInfoChange={onInfoChange} />}
      {deleting && <DeleteArchiveDialog archive={deleting} onClose={() => setDeleting(null)} onDeleted={load} />}
    </section>
  );
}
