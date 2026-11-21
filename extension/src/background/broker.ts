// The connection to the LocalPass app: a native-messaging port to the helper (`localpass.exe`
// started by the browser), which ends the encrypted channel to the app (broker protocol 2, Noise in
// the helper, crates/lp-broker/src/nmhost.rs). This side speaks the helper's stdio protocol:
//
//   open{clientId, secret}  -> ready{status, appVersion}            | error{code}
//   pair{name}              -> pairing{code} -> paired{clientId, secret, status} | error{code}
//   req{body}               -> res{body}   (only after ready or paired)
//
// The browser's stdio to its own native host is private to this extension, so the secret goes to
// the helper and nowhere else (only in `open`); the helper proves the app knows it. Pairing works
// only while the user has the app's pairing window open, and both sides show a code to compare.
//
// Everything a connection has done lives in one `Connection` per port, so nothing from an earlier
// connection can make a later one look ready. Nothing is sent before `ready` or `paired` on this
// very connection; a message out of turn is refused (the port is closed and nothing is sent to it).

import { BrokerError, type HelperMessage, type ResponseMessage, type VaultStatus } from "../shared/protocol";
import { fromBase64Url } from "../shared/crypto";
import { browserName } from "../shared/platform";
import { local } from "./storage";

const HOST = "app.localpass.host";
/** The app may need a few seconds to start when the helper launches it. */
const CONNECT_TIMEOUT_MS = 40_000;
const REQUEST_TIMEOUT_MS = 130_000;
/** The helper refuses frames over 1 MiB: never send one. */
const MAX_REQUEST_BYTES = 1_000_000;
/** The helper cuts names to 200 characters. */
const MAX_NAME = 200;
const MAX_CLIENT_ID = 128;

export type Phase =
  | "disconnected"
  | "connecting"
  | "unpaired" // no pairing stored (never paired, or the app no longer knows this browser)
  | "pairingClosed" // asked to pair, but the app's pairing window is not open
  | "pairing" // waiting for the user to compare the code and approve in the app
  | "ready"
  | "appNotRunning"
  | "denied" // the pairing was refused, timed out or the window closed
  | "updateRequired" // the app is newer: this extension must be updated
  | "appOutdated" // an older LocalPass is running: it must be updated or restarted
  | "untrusted" // whatever answered could not prove it is the app
  | "error";

export interface BrokerState {
  phase: Phase;
  /** The comparison code while pairing. */
  code?: string;
  vaultStatus?: VaultStatus;
  detail?: string;
  /** With `unpaired`: this browser was paired once, and the app no longer knows it. */
  forgotten?: boolean;
  /** The helper's error code that led here, if any. */
  reason?: string;
}

interface Credentials {
  clientId: string;
  secret: string;
}

interface Pending {
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

/** One port and what has happened on it so far. */
interface Connection {
  port: chrome.runtime.Port;
  /** `open`: logging in with stored credentials; `pair`: asking to be paired. */
  mode: "open" | "pair";
  /** The credentials this connection sent in `open`. */
  creds: Credentials | null;
  /** The comparison code the helper showed (pairing only). */
  code: string | null;
  /** `ready` or `paired` arrived on this connection: requests may be sent. */
  trusted: boolean;
  /** Messages are handled one at a time, in order. */
  queue: Promise<void>;
}

const VAULT_STATUSES = new Set(["noVault", "locked", "unlocked"]);
/** After `ready`, these error codes concern one request; the connection stays. */
const REQUEST_ERRORS = new Set(["tooLarge", "tooMany"]);

const isStatus = (value: unknown): value is VaultStatus => typeof value === "string" && VAULT_STATUSES.has(value);

function isSecret(value: unknown): value is string {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(value)) return false;
  try {
    return fromBase64Url(value).length === 32;
  } catch {
    return false;
  }
}

const isClientId = (value: unknown): value is string => typeof value === "string" && value.length > 0 && value.length <= MAX_CLIENT_ID;

/** What the popup shows for an error code of the helper. */
export function stateForError(code: string, message?: string): BrokerState {
  switch (code) {
    case "appNotRunning":
      return { phase: "appNotRunning", reason: code, detail: message };
    case "pairingClosed":
    case "denied":
    case "updateRequired":
    case "appOutdated":
      return { phase: code, reason: code };
    case "notLocalPass":
    case "protocol":
      return { phase: "untrusted", reason: code, detail: "The program on the other end could not prove it is LocalPass." };
    case "busy":
      return { phase: "unpaired", reason: code, detail: "LocalPass is pairing another browser or app right now. Try again when it has finished." };
    case "cancelled":
      return { phase: "unpaired", reason: code };
    case "appClosed":
      return { phase: "disconnected", reason: code, detail: message ?? "LocalPass closed the connection" };
    case "retryLater":
      return { phase: "error", reason: code, detail: "LocalPass refused several tries from this browser. Try again in a minute." };
    case "locked":
      return { phase: "error", reason: code, detail: "Unlock LocalPass first, then try again." };
    case "forbidden":
      return { phase: "error", reason: code, detail: "This extension may not use LocalPass (it is not the LocalPass extension the app knows)." };
    default:
      return { phase: "error", reason: code, detail: message ?? code };
  }
}

export class BrokerClient {
  state: BrokerState = { phase: "disconnected" };
  private conn: Connection | null = null;
  private opening: Promise<void> | null = null;
  private pending = new Map<number, Pending>();
  private nextId = 1;
  /** The current state is the outcome of the user's own Pair click: an automatic connection leaves it shown. */
  private pairOutcome = false;
  private waiters: Array<() => void> = [];
  private onState: (state: BrokerState) => void;

  constructor(onState: (state: BrokerState) => void) {
    this.onState = onState;
  }

  /** `quiet`: nobody is told (a check that found nothing to connect to). */
  private setState(next: BrokerState, quiet = false) {
    this.state = next;
    if (!quiet) this.onState(next);
    // Wake anyone waiting for the connection to settle.
    if (next.phase !== "connecting") {
      const waiting = this.waiters;
      this.waiters = [];
      for (const wake of waiting) wake();
    }
  }

  private async loadCredentials(): Promise<Credentials | null> {
    const stored = await (await local()).get(["clientId", "secret"]);
    if (isClientId(stored.clientId) && isSecret(stored.secret)) {
      return { clientId: stored.clientId, secret: stored.secret };
    }
    return null;
  }

  /**
   * Opens the connection if it isn't open. `pair` (only ever the user's own Pair click) asks the
   * app to pair this browser; without it, a browser with no stored pairing does not connect at all.
   */
  async connect(pair = false): Promise<void> {
    if (pair) return this.startPairing();
    await (this.opening ??= this.openWithCredentials().finally(() => {
      this.opening = null;
    }));
  }

  private openPort(mode: Connection["mode"], creds: Credentials | null): Connection | null {
    let port: chrome.runtime.Port;
    try {
      port = chrome.runtime.connectNative(HOST);
    } catch (e) {
      this.setState({ phase: "error", detail: String(e) });
      return null;
    }
    const conn: Connection = { port, mode, creds, code: null, trusted: false, queue: Promise.resolve() };
    this.conn = conn;
    port.onMessage.addListener((message: unknown) => {
      if (this.conn !== conn) return;
      conn.queue = conn.queue
        .then(() => this.onMessage(conn, message))
        .catch((e) => {
          console.warn("broker message failed", e instanceof Error ? e.message : String(e));
          if (!conn.trusted) this.refuse(conn);
        });
    });
    port.onDisconnect.addListener(() => {
      const reason = chrome.runtime.lastError?.message;
      if (this.conn !== conn) return;
      this.dropConnection(conn);
      const phase = this.state.phase;
      if (phase === "ready" || phase === "connecting" || phase === "pairing") {
        // "Specified native messaging host not found" means the browser connection isn't set up.
        const detail = reason ?? "disconnected";
        this.setState({ phase: /not found|forbidden/i.test(detail) ? "appNotRunning" : "disconnected", detail });
      }
    });
    return conn;
  }

  private async openWithCredentials(): Promise<void> {
    if (this.conn) return;
    const before = this.state;
    // Quietly until it is known whether there is anything to open: a browser that is not paired
    // never connects, and the popup redraws on every announced change.
    this.setState({ phase: "connecting" }, true);
    let creds: Credentials | null;
    try {
      creds = await this.loadCredentials();
    } catch (e) {
      this.setState({ phase: "error", detail: `LocalPass could not protect this extension's storage, so it does not connect (${String(e)})` });
      return;
    }
    // A Pair click meanwhile owns the connection.
    if (this.conn) return;
    if (!creds) {
      // Not paired: nothing to open. The answer to the user's last Pair click (or "forgotten") stays shown.
      const keep = this.pairOutcome || before.phase === "unpaired";
      this.setState(keep ? before : { phase: "unpaired" }, keep);
      return;
    }
    this.pairOutcome = false;
    this.setState({ phase: "connecting" });
    const conn = this.openPort("open", creds);
    if (!conn) return;
    this.send(conn, { t: "open", clientId: creds.clientId, secret: creds.secret });
  }

  private async startPairing(): Promise<void> {
    if (this.opening) await this.opening.catch(() => {});
    const current = this.conn;
    if (current?.trusted) return;
    if (current?.mode === "pair") return; // already asking
    if (current) this.dropConnection(current);
    this.pairOutcome = true;
    this.setState({ phase: "connecting" });
    const conn = this.openPort("pair", null);
    if (!conn) return;
    this.send(conn, { t: "pair", name: `${browserName()} extension`.slice(0, MAX_NAME) });
  }

  /** The user cancelled a pairing in the popup: the helper withdraws the app's dialog. */
  cancelPairing() {
    const conn = this.conn;
    if (!conn || conn.mode !== "pair" || conn.trusted) return;
    this.send(conn, { t: "cancel" });
    this.dropConnection(conn);
    this.setState({ phase: "unpaired", reason: "cancelled" });
  }

  private send(conn: Connection, message: unknown): boolean {
    try {
      conn.port.postMessage(message);
      return true;
    } catch {
      // The port is gone (Chrome throws on a disconnected port): let the next request reconnect.
      if (this.conn === conn) {
        this.dropConnection(conn);
        this.setState({ phase: "disconnected", detail: "disconnected" });
      }
      return false;
    }
  }

  /** Closes the port and forgets it; requests still waiting fail at once. */
  private dropConnection(conn: Connection) {
    if (this.conn === conn) this.conn = null;
    try {
      conn.port.disconnect();
    } catch {}
    for (const [, p] of this.pending) {
      clearTimeout(p.timer);
      p.reject(new BrokerError("disconnected", "LocalPass closed the connection"));
    }
    this.pending.clear();
  }

  /** Whatever answered did not follow the protocol. */
  private refuse(conn: Connection, detail = "The program on the other end did not answer like LocalPass.") {
    if (this.conn !== conn) return;
    this.dropConnection(conn);
    this.setState({ phase: "untrusted", detail });
  }

  disconnect() {
    if (this.conn) this.dropConnection(this.conn);
    this.setState({ phase: "disconnected" });
  }

  private async onMessage(conn: Connection, raw: unknown) {
    if (this.conn !== conn) return;
    if (typeof raw !== "object" || raw === null) return this.refuse(conn);
    const message = raw as HelperMessage;
    switch (message.t) {
      case "ready": {
        if (conn.mode !== "open" || conn.trusted || !isStatus(message.status)) return this.refuse(conn);
        conn.trusted = true;
        this.setState({ phase: "ready", vaultStatus: message.status });
        return;
      }
      case "pairing": {
        if (conn.mode !== "pair" || conn.trusted || conn.code !== null) return this.refuse(conn);
        if (typeof message.code !== "string" || !/^\d{6}$/.test(message.code)) return this.refuse(conn);
        conn.code = message.code;
        this.setState({ phase: "pairing", code: message.code });
        return;
      }
      case "paired": {
        if (conn.mode !== "pair" || conn.trusted || conn.code === null) return this.refuse(conn);
        if (!isClientId(message.clientId) || !isSecret(message.secret) || !isStatus(message.status)) return this.refuse(conn);
        const creds = { clientId: message.clientId, secret: message.secret };
        try {
          await (await local()).set(creds);
        } catch (e) {
          if (this.conn !== conn) return;
          this.dropConnection(conn);
          this.setState({ phase: "error", detail: `LocalPass paired, but this extension could not store the pairing (${String(e)})` });
          return;
        }
        if (this.conn !== conn) return;
        conn.creds = creds;
        conn.trusted = true;
        this.pairOutcome = false;
        this.setState({ phase: "ready", vaultStatus: message.status });
        return;
      }
      case "res": {
        // Requests are only sent on a ready connection; answers on any other are out of turn.
        if (!conn.trusted) return this.refuse(conn);
        this.onResponse(conn, message.body);
        return;
      }
      case "error": {
        const code = typeof message.code === "string" ? message.code : "error";
        const text = typeof message.message === "string" ? message.message : undefined;
        if (conn.trusted && REQUEST_ERRORS.has(code)) return; // one request was refused; it times out or was never sent
        this.dropConnection(conn);
        if (code === "authFailed" && conn.mode === "open" && !conn.trusted) {
          // The app does not know these credentials (removed, reset, or a wrong secret). Forget them
          // once and show "not paired": pairing again is the user's explicit step, never automatic.
          await this.forgetCredentials(conn.creds);
          this.setState({ phase: "unpaired", forgotten: true, reason: code });
          return;
        }
        this.setState(stateForError(code, text));
        return;
      }
      default:
        if (!conn.trusted) return this.refuse(conn);
        // A ready connection ignores what it does not know.
        return;
    }
  }

  private onResponse(conn: Connection, body: ResponseMessage | undefined) {
    if (!body || typeof body !== "object" || typeof body.id !== "number") return;
    const pending = this.pending.get(body.id);
    if (!pending) return;
    this.pending.delete(body.id);
    clearTimeout(pending.timer);
    if (body.ok) {
      pending.resolve(body.result);
      return;
    }
    const code = body.error?.code ?? "internal";
    pending.reject(new BrokerError(code, body.error?.message ?? "request failed"));
    // The app says this browser was removed: forget the secret and show "not paired" instead of
    // trying again with a key the app no longer accepts.
    if (code === "unpaired") void this.forget(conn);
  }

  /** Removes the stored pairing if it is still the one `creds` names (a newer pairing stays). */
  private async forgetCredentials(creds: Credentials | null) {
    try {
      const area = await local();
      const stored = await area.get(["clientId", "secret"]);
      if (!creds || (stored.clientId === creds.clientId && stored.secret === creds.secret)) await area.remove(["clientId", "secret"]);
    } catch (e) {
      console.warn("could not forget the pairing", e instanceof Error ? e.message : String(e));
    }
  }

  private async forget(conn: Connection) {
    if (this.conn === conn) {
      this.dropConnection(conn);
      this.setState({ phase: "unpaired", forgotten: true });
    }
    await this.forgetCredentials(conn.creds);
  }

  /** Waits (at most until `deadline`) while the phase is one of `phases`. */
  private async waitWhile(phases: Phase[], deadline: number): Promise<void> {
    while (phases.includes(this.state.phase)) {
      const left = deadline - Date.now();
      if (left <= 0) break;
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, left);
        this.waiters.push(() => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
  }

  /** Waits up to `ms` for a connection being made to get an answer (ready, a pairing code, a refusal). Never connects. */
  async settled(ms: number): Promise<void> {
    await this.waitWhile(["connecting"], Date.now() + ms);
  }

  /** Waits until the connection is ready, or fails with a reason the UI can show. */
  async whenReady(): Promise<void> {
    if (this.state.phase !== "ready" || !this.conn) await this.connect();
    await this.waitWhile(["connecting", "pairing"], Date.now() + CONNECT_TIMEOUT_MS);
    if (this.state.phase !== "ready") {
      throw new BrokerError(this.state.phase, this.state.detail ?? `not connected (${this.state.phase})`);
    }
  }

  async request<T = unknown>(op: string, params: Record<string, unknown> = {}): Promise<T> {
    await this.whenReady();
    const conn = this.conn;
    if (!conn || !conn.trusted) throw new BrokerError("disconnected", "LocalPass is not connected");
    const id = this.nextId++;
    // The envelope goes last: a parameter named `id` or `op` must not replace it.
    const frame = { t: "req", body: { ...params, id, op } };
    if (new TextEncoder().encode(JSON.stringify(frame)).length > MAX_REQUEST_BYTES) {
      throw new BrokerError("tooLarge", "That request is too large for LocalPass");
    }
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new BrokerError("timeout", "LocalPass did not answer in time"));
      }, REQUEST_TIMEOUT_MS);
      this.pending.set(id, { resolve: resolve as (v: unknown) => void, reject, timer });
      if (!this.send(conn, frame)) {
        this.pending.delete(id);
        clearTimeout(timer);
        reject(new BrokerError("disconnected", "LocalPass closed the connection"));
      }
    });
  }
}
