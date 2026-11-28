import { useCallback, useEffect, useState } from "react";
import { Folder, FolderPlus, KeyRound, Laptop, Lock, Pencil, Settings as SettingsIcon, Star, Trash2, Vault as VaultIcon, X } from "lucide-react";
import { api, errorText, type AppInfo, type FolderView, type SyncStatus } from "../lib/api";
import { timeAgo } from "../lib/format";
import { ask } from "@tauri-apps/plugin-dialog";
import { Button, FormatNotice, IconButton, Modal, TextInput } from "../components/ui";
import { useToast } from "../components/Toaster";
import { Vault, type Section } from "./Vault";
import { Devices } from "./Devices";
import { Settings } from "./Settings";
import { Duplicates } from "./Duplicates";
import { RecoveryDialog } from "./Recovery";

type Page = { page: "vault"; section: Section } | { page: "devices" } | { page: "settings"; focus?: "recovery" } | { page: "duplicates" };

function sectionTitle(s: Section, folders: FolderView[]): string {
  switch (s.kind) {
    case "all":
      return "All items";
    case "favorites":
      return "Favorites";
    case "trash":
      return "Trash";
    case "folder":
      return folders.find((f) => f.id === s.id)?.name ?? "Folder";
  }
}

function NavButton({ active, onClick, icon: Icon, label, trailing }: { active: boolean; onClick: () => void; icon: typeof KeyRound; label: string; trailing?: React.ReactNode }) {
  return (
    <button
      onClick={onClick}
      className={`group flex w-full items-center gap-3 rounded-lg px-3 py-2 text-sm ${
        active ? "bg-indigo-50 font-medium text-indigo-700 dark:bg-indigo-950/60 dark:text-indigo-300" : "text-slate-700 hover:bg-slate-200/60 dark:text-slate-300 dark:hover:bg-slate-800"
      }`}
    >
      <Icon className="size-4 shrink-0" />
      <span className="min-w-0 flex-1 truncate text-left">{label}</span>
      {trailing}
    </button>
  );
}

export function Shell({ info, lastSyncMs, onInfoChange }: { info: AppInfo; lastSyncMs: number | null; onInfoChange: () => void }) {
  const toast = useToast();
  const [page, setPage] = useState<Page>({ page: "vault", section: { kind: "all" } });
  const [folders, setFolders] = useState<FolderView[]>([]);
  const [sync, setSync] = useState<SyncStatus | null>(null);
  const [folderEdit, setFolderEdit] = useState<{ id: string | null; name: string } | null>(null);
  const [savingFolder, setSavingFolder] = useState(false);
  // The upgrade dialog lives here, not in the notice: the notice disappears once the vault is upgraded.
  const [upgradeOpen, setUpgradeOpen] = useState(false);

  const reloadFolders = useCallback(() => {
    api.folders().then(setFolders).catch(() => {});
  }, []);

  useEffect(() => {
    reloadFolders();
    window.addEventListener("lp-vault-changed", reloadFolders);
    return () => window.removeEventListener("lp-vault-changed", reloadFolders);
  }, [reloadFolders]);

  useEffect(() => {
    const load = () => api.syncStatus().then(setSync).catch(() => {});
    load();
    const t = setInterval(load, 10000);
    window.addEventListener("lp-sync", load);
    return () => {
      clearInterval(t);
      window.removeEventListener("lp-sync", load);
    };
  }, []);

  const saveFolder = async () => {
    // A second Save (or Enter) while the first runs would create the folder twice.
    if (!folderEdit || savingFolder) return;
    setSavingFolder(true);
    try {
      await api.saveFolder(folderEdit.id, folderEdit.name);
      setFolderEdit(null);
      reloadFolders();
    } catch (e) {
      toast(errorText(e), "error");
    } finally {
      setSavingFolder(false);
    }
  };

  // Deleting a folder keeps its items: they stay in the vault (All items), just no longer in a folder.
  const deleteFolder = async (f: FolderView) => {
    const holds = f.items > 0 ? `It holds ${f.items} item${f.items === 1 ? "" : "s"}. ` : "";
    const text = `Delete the folder “${f.name}” on all your devices? ${holds}Items are not deleted with it: they stay in All items, outside any folder.`;
    if (!(await ask(text, { title: "Delete folder", kind: "warning" }))) return;
    try {
      await api.deleteFolder(f.id);
    } catch (e) {
      toast(errorText(e), "error");
      return;
    }
    if (page.page === "vault" && page.section.kind === "folder" && page.section.id === f.id) setPage({ page: "vault", section: { kind: "all" } });
    reloadFolders();
  };

  const lock = () => api.lock().catch((e) => toast(errorText(e), "error"));

  const isSection = (k: Section["kind"], id?: string) => page.page === "vault" && page.section.kind === k && (!id || (page.section.kind === "folder" && page.section.id === id));
  const online = sync?.peers.filter((p) => p.visible).length ?? 0;
  const syncLine = !sync?.running ? "Sync is off" : online > 0 ? `${online} device${online === 1 ? "" : "s"} nearby` : "No devices nearby";

  const nav = (
    <>
      <NavButton active={isSection("all")} onClick={() => setPage({ page: "vault", section: { kind: "all" } })} icon={VaultIcon} label="All items" />
      <NavButton active={isSection("favorites")} onClick={() => setPage({ page: "vault", section: { kind: "favorites" } })} icon={Star} label="Favorites" />
      <div className="flex items-center justify-between px-3 pt-4 pb-1 text-xs font-semibold text-slate-500 uppercase">
        Folders
        <button aria-label="New folder" title="New folder" onClick={() => setFolderEdit({ id: null, name: "" })} className="rounded p-1 hover:bg-slate-200/60 dark:hover:bg-slate-800">
          <FolderPlus className="size-3.5" />
        </button>
      </div>
      {folders.map((f) => (
        // The rename and delete buttons sit over the item count; they show on hover and when
        // the row has the keyboard focus, so Tab reaches them after the folder itself.
        <div key={f.id} className="group/folder relative">
          <NavButton
            active={isSection("folder", f.id)}
            onClick={() => setPage({ page: "vault", section: { kind: "folder", id: f.id } })}
            icon={Folder}
            label={f.name}
            trailing={<span className="w-10 shrink-0 text-right text-xs text-slate-400 group-hover/folder:invisible group-focus-within/folder:invisible">{f.items}</span>}
          />
          <span className="absolute top-1/2 right-2 hidden -translate-y-1/2 items-center group-hover/folder:flex group-focus-within/folder:flex">
            <button
              type="button"
              aria-label={`Rename folder ${f.name}`}
              title="Rename folder"
              onClick={() => setFolderEdit({ id: f.id, name: f.name })}
              className="rounded p-0.5 text-slate-400 hover:text-slate-700 focus-visible:outline-2 focus-visible:outline-indigo-500 dark:hover:text-slate-200"
            >
              <Pencil className="size-3.5" />
            </button>
            <button
              type="button"
              aria-label={`Delete folder ${f.name}`}
              title="Delete folder"
              onClick={() => deleteFolder(f)}
              className="ml-1 rounded p-0.5 text-slate-400 hover:text-rose-600 focus-visible:outline-2 focus-visible:outline-indigo-500"
            >
              <X className="size-3.5" />
            </button>
          </span>
        </div>
      ))}
      <div className="pt-4" />
      <NavButton active={isSection("trash")} onClick={() => setPage({ page: "vault", section: { kind: "trash" } })} icon={Trash2} label="Trash" />
      <NavButton active={page.page === "devices"} onClick={() => setPage({ page: "devices" })} icon={Laptop} label="Devices" />
      <NavButton active={page.page === "settings" || page.page === "duplicates"} onClick={() => setPage({ page: "settings" })} icon={SettingsIcon} label="Settings" />
    </>
  );

  return (
    <div className="flex h-full flex-col md:flex-row">
      <aside className="hidden w-60 shrink-0 flex-col border-r border-slate-200 bg-slate-100/60 md:flex dark:border-slate-800 dark:bg-slate-900/40">
        <div className="flex items-center gap-2 px-4 py-4">
          <div className="flex size-8 items-center justify-center rounded-lg bg-indigo-600 text-white">
            <KeyRound className="size-4" />
          </div>
          <div className="min-w-0">
            <div className="text-sm font-semibold">LocalPass</div>
            <div className="truncate text-xs text-slate-500">{info.deviceName}</div>
          </div>
        </div>
        <nav className="min-h-0 flex-1 space-y-0.5 overflow-y-auto px-2">{nav}</nav>
        <div className="flex items-center gap-2 border-t border-slate-200 p-3 dark:border-slate-800">
          <button className="min-w-0 flex-1 text-left" onClick={() => setPage({ page: "devices" })}>
            <div className="flex items-center gap-1.5 text-xs font-medium">
              <span className={`size-2 rounded-full ${online > 0 ? "bg-emerald-500" : "bg-slate-300 dark:bg-slate-600"}`} />
              {syncLine}
            </div>
            <div className="text-xs text-slate-500">Last sync {timeAgo(lastSyncMs)}</div>
          </button>
          <IconButton label="Lock" onClick={lock}>
            <Lock className="size-4" />
          </IconButton>
        </div>
      </aside>

      <header className="flex items-center gap-2 border-b border-slate-200 px-3 py-2 md:hidden dark:border-slate-800">
        <KeyRound className="size-5 text-indigo-600" />
        <span className="flex-1 font-semibold">LocalPass</span>
        <span className={`size-2 rounded-full ${online > 0 ? "bg-emerald-500" : "bg-slate-300"}`} title={syncLine} />
        <IconButton label="Lock" onClick={lock}>
          <Lock className="size-4" />
        </IconButton>
      </header>

      <main className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
        {(info.migrationRequired || info.unsupportedFormat) && (
          <div className="shrink-0 px-3 pt-3">
            <FormatNotice migrationRequired={info.migrationRequired} unsupportedFormat={info.unsupportedFormat} onUpgrade={() => setUpgradeOpen(true)} />
          </div>
        )}
        <div className="min-h-0 flex-1 overflow-y-auto">
          {page.page === "vault" && <Vault section={page.section} folders={folders} title={sectionTitle(page.section, folders)} />}
          {page.page === "devices" && <Devices onOpenRecovery={() => setPage({ page: "settings", focus: "recovery" })} />}
          {page.page === "settings" && <Settings info={info} onInfoChange={onInfoChange} onOpenDuplicates={() => setPage({ page: "duplicates" })} focus={page.focus} />}
          {page.page === "duplicates" && <Duplicates info={info} onInfoChange={onInfoChange} onBack={() => setPage({ page: "settings" })} />}
        </div>
      </main>

      <nav className="grid grid-cols-4 border-t border-slate-200 bg-white pb-[env(safe-area-inset-bottom)] md:hidden dark:border-slate-800 dark:bg-slate-950">
        {(
          [
            ["Items", VaultIcon, () => setPage({ page: "vault", section: { kind: "all" } }), page.page === "vault" && page.section.kind !== "trash"],
            ["Trash", Trash2, () => setPage({ page: "vault", section: { kind: "trash" } }), isSection("trash")],
            ["Devices", Laptop, () => setPage({ page: "devices" }), page.page === "devices"],
            ["Settings", SettingsIcon, () => setPage({ page: "settings" }), page.page === "settings" || page.page === "duplicates"],
          ] as const
        ).map(([label, Icon, go, active]) => (
          <button key={label} onClick={go} className={`flex flex-col items-center gap-0.5 py-2 text-xs ${active ? "text-indigo-600 dark:text-indigo-400" : "text-slate-500"}`}>
            <Icon className="size-5" />
            {label}
          </button>
        ))}
      </nav>

      {upgradeOpen && <RecoveryDialog info={info} onClose={() => setUpgradeOpen(false)} onInfoChange={onInfoChange} />}

      <Modal
        open={!!folderEdit}
        onClose={() => setFolderEdit(null)}
        title={folderEdit?.id ? "Rename folder" : "New folder"}
        footer={
          <>
            <Button variant="ghost" onClick={() => setFolderEdit(null)}>
              Cancel
            </Button>
            <Button variant="primary" busy={savingFolder} disabled={!folderEdit?.name.trim()} onClick={saveFolder}>
              Save
            </Button>
          </>
        }
      >
        <form
          onSubmit={(e) => {
            e.preventDefault();
            saveFolder();
          }}
        >
          <TextInput label="Name" value={folderEdit?.name ?? ""} onChange={(e) => setFolderEdit((f) => (f ? { ...f, name: e.target.value } : f))} autoFocus />
        </form>
      </Modal>
    </div>
  );
}
