// Typed wrappers around the Rust commands (see src-tauri/src/commands.rs).
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

export type VaultStatus = "noVault" | "locked" | "unlocked";

export interface Settings {
  autoLockMinutes: number;
  clipboardClearSeconds: number;
  closeToTray: boolean;
  startAtLogin: boolean;
  theme: "system" | "light" | "dark";
  passkeyVerifyEveryTime: boolean;
  duplicatesIncludeSubdomains: boolean;
}

export interface AppInfo {
  status: VaultStatus;
  /** The vault is in an older format: read-only and no sync until it is upgraded. */
  migrationRequired: boolean;
  /** The vault was made by a newer LocalPass, which this version does not open. */
  unsupportedFormat: boolean;
  deviceName: string | null;
  deviceId: string | null;
  suggestedDeviceName: string;
  platform: string;
  version: string;
  quickUnlock: { kind: "windowsHello" | "biometric" | "none"; available: boolean; enabled: boolean };
  settings: Settings;
}

export interface Strength {
  score: number;
  guessesLog10: number;
  crackTime: string;
  warning: string | null;
  suggestions: string[];
}

export interface ItemQuery {
  search?: string;
  folder?: string | null;
  trash?: boolean;
  favorites?: boolean;
}

export type ItemKind = "login" | "note" | "card" | "identity" | "passkey";

export interface ItemSummary {
  id: string;
  kind: ItemKind;
  title: string;
  subtitle: string;
  url: string | null;
  favorite: boolean;
  folder: string | null;
  hasPassword: boolean;
  hasTotp: boolean;
  trashed: boolean;
  updatedMs: number;
  conflicted: boolean;
}

/** One saved copy in a group of duplicate logins (no secrets: only whether notes, 2FA and fields exist). */
export interface DuplicateItem extends ItemSummary {
  urls: string[];
  hasNotes: boolean;
  customFields: number;
  updatedBy: string;
}

export interface DuplicateGroup {
  /** The websites that two or more copies share. */
  sites: string[];
  username: string;
  /** Two or more copies, the most recently changed first. */
  items: DuplicateItem[];
}

export interface CardFields {
  holder: string;
  brand: string;
  number: string;
  expMonth: string;
  expYear: string;
  cvv: string;
}

export interface CustomField {
  id: string | null;
  label: string;
  value: string;
  hidden: boolean;
}

export interface ItemInput {
  id: string | null;
  kind: ItemKind;
  title: string;
  username: string;
  password: string;
  urls: string[];
  notes: string;
  totp: string;
  folder: string | null;
  favorite: boolean;
  card: CardFields | null;
  custom: CustomField[];
}

export interface ValueVersion {
  op: string;
  setMs: number;
  device: string;
}

export interface ConflictView {
  field: string;
  current: ValueVersion;
  alternatives: ValueVersion[];
}

export interface PasskeyInfo {
  rpId: string;
  rpName: string;
  userName: string;
  userDisplayName: string;
  createdMs: number;
}

export interface ItemDetail extends Omit<ItemInput, "id" | "password" | "totp" | "notes" | "card" | "custom"> {
  id: string;
  hasPassword: boolean;
  hasNotes: boolean;
  hasTotp: boolean;
  card: (Omit<CardFields, "number" | "cvv"> & { hasNumber: boolean; hasCvv: boolean }) | null;
  custom: (Omit<CustomField, "id" | "value"> & { id: string; value?: string; hasValue: boolean })[];
  passkey: PasskeyInfo | null;
  trashed: boolean;
  createdMs: number;
  updatedMs: number;
  updatedBy: string;
  passwordHistory: ValueVersion[];
  conflicts: ConflictView[];
}

export type ItemSecret =
  | { kind: "password" | "notes" | "totp" | "cardNumber" | "cardCvv" }
  | { kind: "custom"; id: string }
  | { kind: "passwordHistory"; op: string }
  | { kind: "conflict"; field: string; op: string };

export type FieldPatch<T> = { action: "unchanged" | "clear" } | { action: "set"; value: T };

export type CustomFieldPatch =
  | { action: "remove"; id: string }
  | ({ action: "upsert"; id: string | null } & {
    [K in "label" | "value" | "hidden"]?: FieldPatch<CustomField[K]>;
  });

export type ItemPatch = {
  [K in "title" | "username" | "password" | "notes" | "totp" | "urls" | "folder" | "favorite"]?: FieldPatch<NonNullable<ItemInput[K]>>;
} & {
  card?: { [K in keyof CardFields]?: FieldPatch<CardFields[K]> };
  custom?: CustomFieldPatch[];
};

/** A 2FA setup QR code found in a picture. `clipboardCleared`: the copied picture was removed from the clipboard. */
export interface TotpQr {
  uri: string;
  issuer: string | null;
  account: string | null;
  clipboardCleared: boolean;
}

export interface TotpCode {
  code: string;
  period: number;
  remaining: number;
}

export interface FolderView {
  id: string;
  name: string;
  items: number;
}

export interface DeviceInfo {
  id: string;
  fingerprint: string;
  name: string;
  platform: string;
  status: "active" | "revoked" | "pending";
  thisDevice: boolean;
  genesis: boolean;
  addedBy: string | null;
  addedMs: number;
  lastSeenMs: number | null;
  lastSyncMs: number | null;
  lastError: string | null;
  online: boolean;
  addrs: string[];
  /** False in a format 2 vault: a device is removed by replacing the vault (not available yet). */
  removable: boolean;
}

export interface InviteInfo {
  code: string;
  codeDisplay: string;
  addrs: string[];
  qrText: string;
  qrSvg: string;
  expiresInSecs: number;
}

export interface PairingRequest {
  requestId: number;
  deviceName: string;
  platform: string;
  fingerprint: string;
}

export interface PeerStatus {
  device: string | null;
  name: string | null;
  addrs: string[];
  source: string;
  visible: boolean;
  busy: boolean;
  lastOkSecsAgo: number | null;
  failures: number;
  lastError: string | null;
}

export interface SyncStatus {
  running: boolean;
  port: number | null;
  listenAddrs: string[];
  peers: PeerStatus[];
  inviteActive: boolean;
}

export interface ImportReport {
  format: string;
  imported: number;
  duplicates: number;
  warnings: string[];
}

export type FilePurpose = "import" | "keepassKey" | "jsonExport" | "backupExport" | "totpQr";

export interface FileSelection {
  token: string;
  name: string;
  importKind: "plain" | "keepass" | "backup" | null;
}

export interface PasswordOptions {
  length: number;
  lowercase: boolean;
  uppercase: boolean;
  digits: boolean;
  symbols: boolean;
  avoidAmbiguous: boolean;
}

/** Who is connected to the broker: a browser extension, or the Windows passkey provider. */
export type ClientKind = "extension" | "provider";

/** The pairing window for browsers and the Windows provider (9.3c): a new client may only ask
 * to connect while it is open. */
export interface PairingWindow {
  open: boolean;
  /** The only kind it accepts; null accepts both. */
  kind: ClientKind | null;
  /** When it closes unless a pairing has started (ms since the epoch). */
  expiresMs: number | null;
  /** The pairing in progress: who asks and the code both sides show. */
  pending: { name: string; kind: ClientKind; code: string } | null;
}

export interface BrowserClient {
  id: string;
  name: string;
  kind: ClientKind;
  createdMs: number;
  lastUsedMs: number;
}

export interface BrowserInfo {
  name: string;
  /** The browser is there for this user (Linux: it has been run; Windows: always true). */
  present: boolean;
  /** The browser finds LocalPass, and the registration points at this copy of the app. */
  registered: boolean;
}

export interface BrowserStatus {
  available: boolean;
  /** "windows" or "linux". */
  os: string;
  extensionId: string;
  extensionFolder: string | null;
  /** The signed Firefox add-on (.xpi) that came with this copy (a release RPM); null otherwise. */
  firefoxAddon: string | null;
  /** Windows: Chrome and Edge. Linux: Firefox and the Chromium browsers. */
  browsers: BrowserInfo[];
  /** Linux: the program of another copy of LocalPass that a browser's registration names. */
  otherCopy: string | null;
  clients: BrowserClient[];
  /** Whether the browser connection listens, is being tried again, or failed. */
  listener: ListenerStatus;
}

/** How the browser connection (named pipe; Linux: socket) stands. `reason` is a short text for the user. */
export type ListenerStatus =
  | { state: "starting" }
  | { state: "running" }
  | { state: "retrying"; attempt: number; of: number; reason: string; detail: string }
  | { state: "failed"; reason: string; detail: string }
  | { state: "unsupported" };

/** Where the Windows passkey provider set-up stands (Settings > Windows passkeys). `available` is false
 *  where the section should be hidden (not Windows, or a development profile). */
export interface WindowsPasskeysStatus {
  available: boolean;
  supported: boolean;
  windowsVersion: string | null;
  developerMode: boolean;
  providerExeFound: boolean;
  packageRegistered: boolean;
  packageInBundle: boolean;
  registeredInWindows: boolean;
  enabledInWindows: boolean;
  paired: boolean;
  appPathOk: boolean;
  problem: string | null;
}

export type UiEvent =
  | { type: "status"; status: VaultStatus }
  | { type: "vaultChanged" }
  | { type: "syncCompleted"; peer: string; received: number; sent: number; clockSkewMs: number }
  | { type: "syncFailed"; addr: string; error: string }
  | { type: "peerDiscovered"; device: string | null }
  | { type: "networkChanged" }
  | ({ type: "pairingRequest" } & PairingRequest)
  | { type: "pairingFinished"; device: string | null; error: string | null }
  | { type: "inviteWrongCode"; attemptsLeft: number }
  | { type: "forkDetected" }
  | { type: "extensionPairing"; requestId: number; name: string; code: string; kind: ClientKind }
  | { type: "extensionPairingCancelled"; requestId: number }
  | { type: "brokerPairingWindow"; status: PairingWindow }
  | { type: "confirmOverwrite"; requestId: number; kind: "login" | "passkey"; title: string; username: string; site: string; savedFor: string | null; sameHost: boolean }
  | { type: "confirmOverwriteCancelled"; requestId: number }
  | { type: "verifyUser"; requestId: number; reason: string; what: string }
  | { type: "verifyUserCancelled"; requestId: number }
  | { type: "windowShown" }
  | ({ type: "unlockWaiting" } & UnlockWaiting)
  /** Windows Hello checks the user for a browser or the provider: what for, or null once it ended. */
  | { type: "userCheck"; requestId: number; what: string | null }
  | { type: "brokerStatus"; status: ListenerStatus }
  /** A recovery or rejoin replaced the vault (vault ids in hex); `status` and `vaultChanged` follow. */
  | { type: "vaultReplaced"; oldVault: string; newVault: string };

/** Which browser (broker client) waits for an unlock; `version` grows with every change. */
export interface UnlockWaiting {
  version: number;
  name: string | null;
  /** What the waiting request would do ("Chrome extension wants to sign in to example.com with a passkey"). */
  what: string | null;
}

/** One part of the phone's set-up: "unknown" means Android does not let an app read it. */
export type SetupState = "unsupported" | "on" | "off" | "unknown";
export interface AndroidSetup {
  sdk: number;
  autofill: SetupState;
  credentialProvider: SetupState;
  /** "off" when the phone has no screen lock, which passkeys need. */
  screenLock: SetupState;
  localNetwork: SetupState;
}
export type SetupTarget = "autofill" | "credentials" | "app" | "security";

// ---- vault recovery and rejoining (Rust: lp_engine::recovery, lp_engine::survivor) ----
// None of these carries a secret value.

export interface RecoverySource {
  vaultFingerprint: string;
  format: number;
  generation: number;
  /** Snapshot revision (hex). */
  revision: string;
  takenMs: number;
}

export interface ThisDeviceInfo {
  fingerprint: string;
  name: string;
  platform: string;
}

export interface RecoveryCounts {
  liveItems: number;
  trashedItems: number;
  /** Folders that are not deleted. */
  folders: number;
  /** Passkeys outside the trash. */
  passkeys: number;
  historyValues: number;
  conflictedFields: number;
  purged: number;
}

export interface RecoveryReview {
  futureDated: number;
  outOfRange: number;
  flagged: number;
  undecryptable: number;
}

export interface RecoveryDevice {
  name: string;
  platform: string;
  /** Preview: "active" | "revoked" | "pending"; report: "mustRejoin"; status: "outstanding" | "rejoined". */
  status: string;
  fingerprint: string;
  isThisDevice: boolean;
  appliedSeq: number;
}

export interface RecoveryEffects {
  devicesThatMustRejoin: number;
  quickUnlockWillBeDisabled: boolean;
  browserAndProviderSessionsClose: boolean;
  sourceKeptAsArchive: boolean;
  legacyMigration: boolean;
}

export interface RecoveryPreview {
  /** Commits (`recoveryCommit`) or cancels (`recoveryCancel`) this preview. Sync is paused meanwhile. */
  token: string;
  source: RecoverySource;
  thisDevice: ThisDeviceInfo;
  counts: RecoveryCounts;
  review: RecoveryReview;
  devices: RecoveryDevice[];
  effects: RecoveryEffects;
}

export interface ReplayReport {
  items: number;
  folders: number;
  purges: number;
  entries: number;
  ops: number;
  skippedItems: string[];
  skippedPurgedItems: string[];
  skippedPasskeys: string[];
  skippedFolders: string[];
  skippedPurges: string[];
  unresolvedBases: number;
}

export interface RecoveryReport {
  newVaultFingerprint: string;
  newGeneration: number;
  archivedGeneration: number;
  replay: ReplayReport;
  devicesToRejoin: RecoveryDevice[];
  /** Quick unlock was on before: offer to turn it on again. */
  quickUnlockWasEnabled: boolean;
  warnings: string[];
}

export interface RecoveryArchive {
  generation: number;
  vaultFingerprint: string;
  format: number;
  archivedMs: number;
}

export interface RecoveredFrom {
  vaultFingerprint: string;
  format: number;
  takenMs: number;
}

export interface RecoveryStatus {
  inProgress: boolean;
  archives: RecoveryArchive[];
  /** Unlocked only. */
  recoveredFrom: RecoveredFrom | null;
  /** Unlocked only: the source's other devices, "outstanding" or "rejoined". */
  outstandingDevices: RecoveryDevice[];
}

export interface SurvivorNewVault {
  fingerprint: string;
  recovered: boolean;
  baselineApplies: boolean;
  sourceFingerprint: string | null;
}

export interface SurvivorThisVault {
  fingerprint: string;
  format: number;
}

export type SurvivorChangeKind = "newItem" | "changedField" | "deletedForGood" | "folder";

export interface SurvivorChange {
  /** Stable id, passed back in `selected`. */
  id: string;
  kind: SurvivorChangeKind;
  conflict: boolean;
  itemId: string | null;
  itemTitle: string | null;
  field: string | null;
  fieldLabel: string | null;
  /** A secret field: no value is shown. */
  secret: boolean;
  thisValue: string | null;
  newVaultValue: string | null;
  note: string | null;
}

export interface SurvivorSkipped {
  identical: number;
  purgedInNewVault: number;
  undecryptable: number;
  passkeyAlreadyThere: number;
}

export interface SurvivorEffects {
  sourceKeptAsArchive: boolean;
  quickUnlockWillBeDisabled: boolean;
  browserAndProviderSessionsClose: boolean;
}

export interface SurvivorPreview {
  token: string;
  newVault: SurvivorNewVault;
  thisVault: SurvivorThisVault;
  changes: SurvivorChange[];
  skipped: SurvivorSkipped;
  effects: SurvivorEffects;
}

export interface SurvivorReport {
  newVaultFingerprint: string;
  newGeneration: number;
  archivedGeneration: number;
  imported: number;
  skipped: number;
  conflicts: number;
  quickUnlockWasEnabled: boolean;
  warnings: string[];
}

export function onEvent(handler: (e: UiEvent) => void): Promise<UnlistenFn> {
  return listen<UiEvent>("lp-event", (e) => handler(e.payload));
}

/** Errors from Rust arrive as strings. */
export function errorText(e: unknown): string {
  if (typeof e === "string") return e;
  if (e instanceof Error) return e.message;
  return String(e);
}

export const api = {
  appInfo: () => invoke<AppInfo>("app_info"),
  touch: () => invoke<void>("touch"),
  passwordStrength: (password: string) => invoke<Strength>("password_strength", { password }),

  createVault: (password: string, deviceName: string) => invoke<void>("create_vault", { password, deviceName }),
  joinVault: (code: string, addrs: string[], password: string, deviceName: string) =>
    invoke<void>("join_vault", { code, addrs, password, deviceName }),
  unlock: (password: string) => invoke<void>("unlock", { password }),
  // `auto`: the unlock screen offering Hello by itself; the app refuses ("hidden") while its window is hidden.
  unlockQuick: (auto = false) => invoke<void>("unlock_quick", { auto }),
  lock: () => invoke<void>("lock"),
  quickUnlockEnable: () => invoke<void>("quick_unlock_enable"),
  quickUnlockDisable: () => invoke<void>("quick_unlock_disable"),
  changePassword: (old: string, next: string) => invoke<void>("change_password", { old, new: next }),

  listItems: (query: ItemQuery) => invoke<ItemSummary[]>("list_items", { query }),
  findDuplicates: (includeSubdomains: boolean) => invoke<DuplicateGroup[]>("find_duplicates", { includeSubdomains }),
  getItem: (id: string) => invoke<ItemDetail>("get_item", { id }),
  revealItemSecret: (id: string, secret: ItemSecret) => invoke<string>("reveal_item_secret", { id, secret }),
  saveItem: (input: ItemInput) => invoke<string>("save_item", { input }),
  patchItem: (id: string, patch: ItemPatch) => invoke<void>("patch_item", { id, patch }),
  trashItem: (id: string) => invoke<void>("trash_item", { id }),
  restoreItem: (id: string) => invoke<void>("restore_item", { id }),
  purgeItem: (id: string) => invoke<void>("purge_item", { id }),
  emptyTrash: () => invoke<number>("empty_trash"),
  setFavorite: (id: string, favorite: boolean) => invoke<void>("set_favorite", { id, favorite }),
  resolveConflict: (id: string, field: string, op: string) => invoke<void>("resolve_conflict", { id, field, op }),
  copyField: (id: string, field: string) => invoke<number>("copy_field", { id, field }),
  copyText: (text: string) => invoke<number>("copy_text", { text }),
  totpCode: (id: string) => invoke<TotpCode>("totp_code", { id }),
  // Desktop only: a 2FA setup QR code read from a copied picture, a picture file or the screen.
  totpQrFromClipboard: () => invoke<TotpQr>("totp_qr_from_clipboard"),
  totpQrFromFile: (selection: string) => invoke<TotpQr>("totp_qr_from_file", { selection }),
  totpQrFromScreen: () => invoke<TotpQr | null>("totp_qr_from_screen"),
  generatePassword: (options: PasswordOptions) =>
    invoke<{ password: string; entropyBits: number }>("generate_password", { options }),

  folders: () => invoke<FolderView[]>("folders"),
  saveFolder: (id: string | null, name: string) => invoke<string>("save_folder", { id, name }),
  deleteFolder: (id: string) => invoke<void>("delete_folder", { id }),

  devices: () => invoke<DeviceInfo[]>("devices"),
  renameDevice: (name: string) => invoke<void>("rename_device", { name }),
  revokeDevice: (id: string) => invoke<void>("revoke_device", { id }),
  inviteStart: () => invoke<InviteInfo>("invite_start"),
  inviteCancel: () => invoke<void>("invite_cancel"),
  inviteRespond: (requestId: number, approve: boolean) => invoke<void>("invite_respond", { requestId, approve }),
  syncStatus: () => invoke<SyncStatus>("sync_status"),
  syncNow: () => invoke<number>("sync_now"),
  addPeer: (addr: string) => invoke<void>("add_peer", { addr }),

  selectFile: (purpose: FilePurpose) => invoke<FileSelection | null>("select_file", { purpose }),
  discardFileSelection: (selection: string) => invoke<void>("discard_file_selection", { selection }),
  importFile: (selection: string, password: string | null, keyfile: string | null) =>
    invoke<ImportReport>("import_file", { selection, password, keyfile }),
  exportBackup: (selection: string, password: string) => invoke<void>("export_backup", { selection, password }),
  /** Resolves to how many passkeys the plain file leaves out (only the encrypted backup carries them). */
  exportJson: (selection: string) => invoke<number>("export_json", { selection }),

  getSettings: () => invoke<Settings>("get_settings"),
  saveSettings: (settings: Settings) => invoke<void>("save_settings", { settings }),
  leaveVault: () => invoke<void>("leave_vault"),
  recoveryPreview: (password: string) => invoke<RecoveryPreview>("recovery_preview", { password }),
  recoveryCommit: (token: string) => invoke<RecoveryReport>("recovery_commit", { token }),
  recoveryCancel: (token: string) => invoke<void>("recovery_cancel", { token }),
  recoveryStatus: () => invoke<RecoveryStatus>("recovery_status"),
  recoveryDeleteArchive: (generation: number, fingerprint: string) =>
    invoke<void>("recovery_delete_archive", { generation, fingerprint }),
  survivorJoin: (input: string, addrs: string[], password: string, deviceName: string) =>
    invoke<SurvivorPreview>("survivor_join", { input, addrs, password, deviceName }),
  survivorCommit: (token: string, selected: string[]) => invoke<SurvivorReport>("survivor_commit", { token, selected }),
  survivorCancel: (token: string) => invoke<void>("survivor_cancel", { token }),
  browserStatus: () => invoke<BrowserStatus>("browser_status"),
  browserInstall: () => invoke<BrowserStatus>("browser_install"),
  browserRemove: () => invoke<BrowserStatus>("browser_remove"),
  browserClientRemove: (id: string) => invoke<void>("browser_client_remove", { id }),
  /** False when the request had already ended, so the answer reached no one. */
  brokerRespond: (requestId: number, approve: boolean) => invoke<boolean>("broker_respond", { requestId, approve }),
  brokerUnlockWaiting: () => invoke<UnlockWaiting>("broker_unlock_waiting"),
  /** Opens the pairing window for two minutes (kind null: any client). Needs an unlocked vault. */
  brokerPairingOpen: (kind: ClientKind | null) => invoke<PairingWindow>("broker_pairing_open", { kind }),
  brokerPairingClose: () => invoke<void>("broker_pairing_close"),
  brokerPairingStatus: () => invoke<PairingWindow>("broker_pairing_status"),
  /** "Try again" for a browser connection that could not start; false when it is not waiting for that. */
  brokerRetry: () => invoke<boolean>("broker_retry"),
  /** Linux: the master password for a browser's "is it you?" check. */
  brokerVerify: (requestId: number, password: string) =>
    invoke<"accepted" | "wrong" | "refused">("broker_verify", { requestId, password }),
  openExtensionFolder: () => invoke<void>("open_extension_folder"),
  /** Shows the shipped Firefox add-on in the file manager. */
  openFirefoxAddon: () => invoke<void>("open_firefox_addon"),
  windowsPasskeysStatus: () => invoke<WindowsPasskeysStatus>("windows_passkeys_status"),
  windowsPasskeysSetup: () => invoke<WindowsPasskeysStatus>("windows_passkeys_setup"),
  windowsPasskeysPair: () => invoke<WindowsPasskeysStatus>("windows_passkeys_pair"),
  windowsPasskeysRemove: (forgetPairing: boolean) => invoke<WindowsPasskeysStatus>("windows_passkeys_remove", { forgetPairing }),
  windowsPasskeysOpenSettings: () => invoke<void>("windows_passkeys_open_settings"),
  androidSetupStatus: () => invoke<AndroidSetup>("android_setup_status"),
  androidOpenSetup: (target: SetupTarget) => invoke<void>("android_open_setup", { target }),
};

export const emptyItem = (kind: ItemKind = "login"): ItemInput => ({
  id: null,
  kind,
  title: "",
  username: "",
  password: "",
  urls: [],
  notes: "",
  totp: "",
  folder: null,
  favorite: false,
  card: kind === "card" ? { holder: "", brand: "", number: "", expMonth: "", expYear: "", cvv: "" } : null,
  custom: [],
});
