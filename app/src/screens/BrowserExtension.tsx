import { useCallback, useEffect, useState } from "react";
import { FolderOpen, Globe, Trash2 } from "lucide-react";
import { api, errorText, type BrowserStatus, type PairingWindow, type Settings as AppSettings } from "../lib/api";
import { timeAgo } from "../lib/format";
import { listenerProblem, pairingView } from "../lib/broker";
import { Button, Card, IconButton, Toggle } from "../components/ui";
import { useToast } from "../components/Toaster";

/** Names joined for a sentence: "A", "A and B", "A, B and C". */
function joinNames(names: string[]): string {
  return names.length < 2 ? (names[0] ?? "") : `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
}

/** Settings section for the browser extension (Chrome and Edge on Windows; Firefox and the Chromium browsers on Linux). */
export function BrowserExtension({ settings, onChange }: { settings: AppSettings; onChange: (patch: Partial<AppSettings>) => void }) {
  const toast = useToast();
  const [status, setStatus] = useState<BrowserStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [pairing, setPairing] = useState<PairingWindow | null>(null);
  const [now, setNow] = useState(() => Date.now());

  const reload = useCallback(() => {
    api.browserStatus().then(setStatus).catch(() => {});
  }, []);

  useEffect(() => {
    reload();
    window.addEventListener("lp-browser-paired", reload);
    window.addEventListener("lp-broker-status", reload);
    return () => {
      window.removeEventListener("lp-browser-paired", reload);
      window.removeEventListener("lp-broker-status", reload);
    };
  }, [reload]);

  // The pairing window (9.3c): its state comes from the app, also when it closes by itself.
  useEffect(() => {
    api.brokerPairingStatus().then(setPairing).catch(() => {});
    const onWindow = (e: Event) => {
      const next = (e as CustomEvent<PairingWindow>).detail;
      setPairing(next);
      // The window closes once a pairing has ended: the new browser is in the list by then.
      if (!next.open) reload();
    };
    window.addEventListener("lp-pairing-window", onWindow);
    return () => window.removeEventListener("lp-pairing-window", onWindow);
  }, [reload]);

  const pairingOpen = !!pairing?.open;
  useEffect(() => {
    if (!pairingOpen) return;
    setNow(Date.now());
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [pairingOpen]);

  if (!status?.available) return null;

  const linux = status.os === "linux";
  const registered = status.browsers.filter((b) => b.registered).map((b) => b.name);
  const present = status.browsers.filter((b) => b.present).map((b) => b.name);
  const connected = registered.length > 0;
  // Linux: a browser first run after the set-up still needs its own file (Set up again writes it).
  const missing = linux ? status.browsers.filter((b) => b.present && !b.registered).map((b) => b.name) : [];
  const otherCopy = linux ? status.otherCopy : null;
  const found = present.length > 0 ? joinNames(present) : "your browsers";
  const problem = listenerProblem(status.listener);

  const retry = async () => {
    try {
      if (!(await api.brokerRetry())) reload();
    } catch (e) {
      toast(errorText(e), "error");
    }
  };

  const run = async (action: () => Promise<BrowserStatus>) => {
    setBusy(true);
    try {
      setStatus(await action());
    } catch (e) {
      toast(errorText(e), "error");
    } finally {
      setBusy(false);
    }
  };

  const view = pairingView(pairing, now);

  const openPairing = async () => {
    try {
      setNow(Date.now());
      setPairing(await api.brokerPairingOpen("extension"));
    } catch (e) {
      toast(errorText(e), "error");
    }
  };

  const closePairing = async () => {
    try {
      await api.brokerPairingClose();
      setPairing(await api.brokerPairingStatus());
    } catch (e) {
      toast(errorText(e), "error");
    }
  };

  const removeClient = async (id: string) => {
    try {
      await api.browserClientRemove(id);
      reload();
    } catch (e) {
      toast(errorText(e), "error");
    }
  };

  return (
    <section className="space-y-2">
      <h2 className="px-1 text-sm font-semibold text-slate-500 uppercase dark:text-slate-400">Browser extension</h2>
      <Card className="divide-y divide-slate-100 py-1 dark:divide-slate-800">
        {problem && (
          <div role="alert" className="flex items-center justify-between gap-4 px-4 py-3">
            <div className="min-w-0">
              <div className="text-sm font-medium text-red-700 dark:text-red-400">The browser connection is not running</div>
              <div className="text-xs text-slate-500 dark:text-slate-400">{problem.text}</div>
            </div>
            {problem.canRetry && (
              <Button className="shrink-0" onClick={() => void retry()}>
                Try again
              </Button>
            )}
          </div>
        )}
        <div className="flex items-center justify-between gap-4 px-4 py-3">
          <div className="min-w-0">
            <div className="text-sm font-medium">1. Let {found} reach LocalPass</div>
            <div className="text-xs text-slate-500 dark:text-slate-400">
              {otherCopy ? (
                <>
                  {connected ? `Set up for ${joinNames(registered)}. ` : ""}
                  {connected ? "Some browsers are" : "Your browsers are"} set up for another copy of LocalPass: <code className="break-all">{otherCopy}</code>
                </>
              ) : connected ? (
                `Set up for ${joinNames(registered)}.${missing.length > 0 ? ` Not yet for ${joinNames(missing)}.` : ""}`
              ) : linux ? (
                "Not set up yet. This only adds one small file to each browser's settings folder (~/.mozilla and ~/.config)."
              ) : (
                "Not set up yet. This only adds a small registration for your Windows user."
              )}
            </div>
          </div>
          <div className="flex shrink-0 gap-2">
            {otherCopy ? (
              <Button variant="primary" busy={busy} onClick={() => run(api.browserInstall)}>
                <Globe className="size-4" /> Use this copy
              </Button>
            ) : (
              missing.length > 0 &&
              connected && (
                <Button busy={busy} onClick={() => run(api.browserInstall)}>
                  <Globe className="size-4" /> Set up
                </Button>
              )
            )}
            {connected ? (
              <Button busy={busy} onClick={() => run(api.browserRemove)}>
                Remove
              </Button>
            ) : (
              !otherCopy && (
                <Button variant="primary" busy={busy} onClick={() => run(api.browserInstall)}>
                  <Globe className="size-4" /> Set up
                </Button>
              )
            )}
          </div>
        </div>
        <div className="space-y-2 px-4 py-3">
          <div className="text-sm font-medium">2. Add the extension to your browser</div>
          {linux &&
            (status.firefoxAddon ? (
              <>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  <span className="font-medium">Firefox:</span> open <code>about:addons</code>, click the gear, choose Install Add-on From File, and pick this file (signed by Mozilla, it came with LocalPass):
                </p>
                <div className="flex items-center gap-2">
                  <code className="min-w-0 flex-1 rounded bg-slate-100 px-2 py-1 text-xs break-all dark:bg-slate-800">{status.firefoxAddon}</code>
                  <Button onClick={() => api.openFirefoxAddon().catch((e) => toast(errorText(e), "error"))}>
                    <FolderOpen className="size-4" /> Open
                  </Button>
                </div>
              </>
            ) : (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                <span className="font-medium">Firefox:</span> open <code>about:addons</code>, click the gear, choose Install Add-on From File, and pick the LocalPass add-on (the <code>.xpi</code> file from the release).
              </p>
            ))}
          <p className="text-xs text-slate-500 dark:text-slate-400">
            {linux ? (
              <>
                <span className="font-medium">Chrome, Chromium, Brave, Edge or Vivaldi:</span> open <code>chrome://extensions</code>, turn on Developer mode, choose Load unpacked, and pick this folder:
              </>
            ) : (
              <>
                Open <code>chrome://extensions</code> (or <code>edge://extensions</code>), turn on Developer mode, choose Load unpacked, and pick this folder:
              </>
            )}
          </p>
          {status.extensionFolder ? (
            <div className="flex items-center gap-2">
              <code className="min-w-0 flex-1 rounded bg-slate-100 px-2 py-1 text-xs break-all dark:bg-slate-800">{status.extensionFolder}</code>
              <Button onClick={() => api.openExtensionFolder().catch((e) => toast(errorText(e), "error"))}>
                <FolderOpen className="size-4" /> Open
              </Button>
            </div>
          ) : (
            <p className="text-xs text-amber-700 dark:text-amber-400">The extension has not been built yet. Run <code>bun run build</code> in the <code>extension</code> folder.</p>
          )}
          <p className="text-xs text-slate-500 dark:text-slate-400">Then pair it: choose Pair a browser below, click the LocalPass icon in the browser and choose Pair, and compare the code.</p>
          {linux && <p className="text-xs text-slate-500 dark:text-slate-400">Browsers installed as a Flatpak or Snap cannot reach LocalPass.</p>}
        </div>
        <div className="flex items-center justify-between gap-4 px-4 py-3">
          <div className="min-w-0">
            <div className="text-sm font-medium">3. Pair a browser</div>
            <div className="text-xs text-slate-500 dark:text-slate-400" aria-live="polite">
              {view.state === "waiting" || view.state === "comparing"
                ? view.text
                : view.state === "other"
                  ? "Pairing is open for the Windows passkey provider."
                  : "Opens pairing for two minutes. Then click the LocalPass icon in the browser and choose Pair."}
            </div>
          </div>
          {view.state === "waiting" || view.state === "comparing" ? (
            <Button className="shrink-0" onClick={() => void closePairing()}>
              Cancel
            </Button>
          ) : (
            <Button className="shrink-0" variant="primary" disabled={view.state === "other"} onClick={() => void openPairing()}>
              Pair a browser
            </Button>
          )}
        </div>
        <div className="px-4 py-3">
          <div className="mb-1 text-sm font-medium">Connected browsers</div>
          {status.clients.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-slate-400">None yet.</p>
          ) : (
            <ul className="divide-y divide-slate-100 dark:divide-slate-800">
              {status.clients.map((c) => (
                <li key={c.id} className="flex items-center justify-between gap-3 py-2">
                  <div className="min-w-0">
                    <div className="truncate text-sm">{c.name}</div>
                    <div className="text-xs text-slate-500 dark:text-slate-400">Last used {timeAgo(c.lastUsedMs)}</div>
                  </div>
                  <IconButton label={`Disconnect ${c.name}`} onClick={() => removeClient(c.id)}>
                    <Trash2 className="size-4" />
                  </IconButton>
                </li>
              ))}
            </ul>
          )}
        </div>
        <div className="px-4">
          <Toggle
            label={linux ? "Ask for your master password at every passkey sign-in" : "Ask Windows Hello for every passkey sign-in"}
            description="Even when a website says it doesn't need it."
            checked={settings.passkeyVerifyEveryTime}
            onChange={(v) => onChange({ passkeyVerifyEveryTime: v })}
          />
        </div>
      </Card>
    </section>
  );
}
