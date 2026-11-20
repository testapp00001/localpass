// Shared by the e2e scripts that run the REAL debug app with its own profile and WebView2 folder and
// drive its UI over WebView2's debugging port (app-recovery.ts; app.ts has its own copy of the
// same approach). Windows only.

import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

export const root = resolve(import.meta.dir, "../..");
// LP_APP_EXE: a build made in another target directory (so a localpass.exe you use is not replaced).
export const appExe = process.env.LP_APP_EXE ?? join(root, "target/debug/localpass.exe");
export const lpExe = process.env.LP_CLI_EXE ?? join(root, "target/debug/lp.exe");

export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

let failures = 0;
export function check(name: string, ok: boolean, detail = "") {
  console.log(`${ok ? "ok  " : "FAIL"} ${name}${detail ? ` (${detail})` : ""}`);
  if (!ok) failures++;
}
export const failureCount = () => failures;
export function fail(message: string) {
  console.log(`FAIL ${message}`);
  failures++;
}

export function freePort(): Promise<number> {
  return new Promise((res, rej) => {
    const s = createServer();
    s.once("error", rej);
    s.listen(0, "127.0.0.1", () => {
      const port = (s.address() as { port: number }).port;
      s.close(() => res(port));
    });
  });
}

/** Everything the script starts or creates, so one `cleanup()` removes it even after a failure. */
const processes = new Set<{ pid: number; kill(): void; exited: Promise<number> }>();
const folders = new Set<string>();

export function makeWorkDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  folders.add(dir);
  return dir;
}
export function trackFolder(dir: string) {
  folders.add(dir);
}
export function track(proc: { pid: number; kill(): void; exited: Promise<number> }) {
  processes.add(proc);
  return proc;
}
export function killTree(proc: { pid: number; kill(): void }) {
  // The app starts WebView2 helper processes: take the whole tree of OUR process, nothing else.
  Bun.spawnSync(["taskkill", "/F", "/T", "/PID", String(proc.pid)], { stdout: "ignore", stderr: "ignore" });
  try {
    proc.kill();
  } catch {}
}
export async function cleanup() {
  for (const p of processes) killTree(p);
  processes.clear();
  await sleep(1500);
  for (const dir of folders) {
    for (let i = 0; i < 5; i++) {
      try {
        rmSync(dir, { recursive: true, force: true });
        break;
      } catch {
        await sleep(500);
      }
    }
  }
  folders.clear();
}

// ---- the app ----

export type AppHandle = {
  ui: AppUi;
  profile: string;
  proc: ReturnType<typeof Bun.spawn>;
  stop(): Promise<void>;
};

/** Starts the real app with its own profile and WebView2 folder and connects to its web view. */
export async function startApp(tag: string): Promise<AppHandle> {
  const workDir = makeWorkDir(`lp-${tag}-app-`);
  const profile = `e2e${tag}${process.pid}`;
  const dataDir = join(process.env.APPDATA ?? "", "app.localpass", "profiles", profile);
  trackFolder(dataDir);
  const debugPort = await freePort();
  const proc = Bun.spawn([appExe, "--minimized"], {
    env: {
      ...process.env,
      LOCALPASS_PROFILE: profile,
      WEBVIEW2_USER_DATA_FOLDER: join(workDir, "webview"),
      WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${debugPort}`,
    },
    stdout: "ignore",
    stderr: "ignore",
  });
  track(proc);
  const ui = await AppUi.connect(debugPort);
  return {
    ui,
    profile,
    proc,
    async stop() {
      ui.close();
      killTree(proc);
      processes.delete(proc);
      await sleep(1500);
    },
  };
}

/** A minimal DevTools client for the app's web view, with a few helpers that read the page like a user. */
export class AppUi {
  private id = 0;
  private pending = new Map<number, (m: any) => void>();
  private constructor(private ws: WebSocket) {
    ws.onmessage = (ev) => {
      const m = JSON.parse(String(ev.data));
      this.pending.get(m.id)?.(m);
    };
  }

  static async connect(debugPort: number): Promise<AppUi> {
    let target: any;
    for (let i = 0; i < 150 && !target; i++) {
      try {
        const targets: any[] = await (await fetch(`http://127.0.0.1:${debugPort}/json`)).json();
        target = targets.find((t) => t.type === "page");
      } catch {}
      if (!target) await sleep(200);
    }
    if (!target) throw new Error("the app's web view never appeared");
    const ws = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise<void>((res, rej) => {
      ws.onopen = () => res();
      ws.onerror = rej;
    });
    return new AppUi(ws);
  }

  close() {
    try {
      this.ws.close();
    } catch {}
  }

  async eval<T>(expression: string): Promise<T> {
    const my = ++this.id;
    const reply = await new Promise<any>((resolve) => {
      this.pending.set(my, resolve);
      this.ws.send(JSON.stringify({ id: my, method: "Runtime.evaluate", params: { expression, awaitPromise: true, returnByValue: true } }));
    });
    this.pending.delete(my);
    if (reply.result?.exceptionDetails) throw new Error(JSON.stringify(reply.result.exceptionDetails.exception?.description ?? reply.result.exceptionDetails));
    return reply.result.result.value as T;
  }

  /** A Tauri command, as the app's own screens call it. */
  invoke<T = unknown>(command: string, args: object = {}): Promise<T> {
    return this.eval<T>(`window.__TAURI_INTERNALS__.invoke(${JSON.stringify(command)}, ${JSON.stringify(args)})`);
  }

  text(): Promise<string> {
    return this.eval<string>("(document.body ? document.body : { innerText: '' }).innerText.replace(/\\s+/g, ' ')");
  }

  async waitForText(needle: string, timeoutMs = 20000) {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
      // innerText applies CSS text-transform, so section titles come back in capitals.
      if ((await this.text()).toLowerCase().includes(needle.toLowerCase())) return;
      await sleep(250);
    }
    throw new Error(`the app never showed "${needle}"; it shows: ${(await this.text()).slice(0, 400)}`);
  }

  async waitForGone(needle: string, timeoutMs = 20000) {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
      if (!(await this.text()).toLowerCase().includes(needle.toLowerCase())) return;
      await sleep(250);
    }
    throw new Error(`the app still shows "${needle}"`);
  }

  /** The scope of clicks and fields: the topmost open dialog, else the whole page. */
  private static SCOPE = `(() => { const d = [...document.querySelectorAll('[role=dialog]')]; return d.length ? d[d.length - 1] : document.body; })()`;

  /** 'missing' | 'disabled' | 'enabled' for the visible button whose text is `label` (exact match preferred). */
  buttonState(label: string): Promise<"missing" | "disabled" | "enabled"> {
    return this.eval(`(() => {
      const scope = ${AppUi.SCOPE};
      const all = [...scope.querySelectorAll('button')].filter((x) => x.offsetParent !== null);
      const t = (x) => (x.textContent || '').trim();
      const want = ${JSON.stringify(label)};
      const b = all.find((x) => t(x) === want) || all.find((x) => t(x).includes(want));
      return !b ? 'missing' : b.disabled ? 'disabled' : 'enabled';
    })()`);
  }

  /** Waits for the button to exist and be enabled, then clicks it. */
  async clickButton(label: string, timeoutMs = 15000) {
    const start = Date.now();
    let state = "missing";
    while (Date.now() - start < timeoutMs) {
      state = await this.buttonState(label);
      if (state === "enabled") break;
      await sleep(200);
    }
    if (state !== "enabled") throw new Error(`button "${label}" is ${state}; the app shows: ${(await this.text()).slice(0, 300)}`);
    await this.eval(`(() => {
      const scope = ${AppUi.SCOPE};
      const all = [...scope.querySelectorAll('button')].filter((x) => x.offsetParent !== null);
      const t = (x) => (x.textContent || '').trim();
      const want = ${JSON.stringify(label)};
      (all.find((x) => t(x) === want) || all.find((x) => t(x).includes(want))).click();
      return true;
    })()`);
  }

  /** Types into the input named by its label, aria-label or placeholder (React-controlled inputs need the native setter). */
  async setField(label: string, value: string) {
    const ok = await this.eval<boolean>(`(() => {
      const scope = ${AppUi.SCOPE};
      const want = ${JSON.stringify(label)};
      const inputs = [...scope.querySelectorAll('input')].filter((i) => i.offsetParent !== null);
      const labelled = (exact) => {
        for (const l of scope.querySelectorAll('label')) {
          const text = (l.textContent || '').trim();
          if (exact ? text === want : text.startsWith(want)) {
            const el = l.htmlFor ? document.getElementById(l.htmlFor) : l.querySelector('input');
            if (el && el.tagName === 'INPUT') return el;
          }
        }
        return null;
      };
      const el = labelled(true) || labelled(false) || inputs.find((i) => i.getAttribute('aria-label') === want) || inputs.find((i) => i.placeholder === want);
      if (!el) return false;
      const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
      el.focus();
      set.call(el, ${JSON.stringify(value)});
      el.dispatchEvent(new Event('input', { bubbles: true }));
      return true;
    })()`);
    if (!ok) throw new Error(`no field "${label}"; the app shows: ${(await this.text()).slice(0, 300)}`);
  }

  /** Clicks the checkbox or switch that a label text names (clicking the input, as a user clicking the label does). */
  async clickLabeled(text: string) {
    const ok = await this.eval<boolean>(`(() => {
      const scope = ${AppUi.SCOPE};
      const want = ${JSON.stringify(text)};
      for (const l of scope.querySelectorAll('label')) {
        if (!(l.textContent || '').includes(want)) continue;
        const el = l.htmlFor ? document.getElementById(l.htmlFor) : l.querySelector('input');
        if (el) { el.click(); return true; }
      }
      return false;
    })()`);
    if (!ok) throw new Error(`no checkbox or switch "${text}"`);
  }

  /** Visible checkboxes in the current scope that are ticked / all, for review lists. */
  checkboxes(): Promise<{ checked: boolean; label: string }[]> {
    return this.eval(`(() => {
      const scope = ${AppUi.SCOPE};
      return [...scope.querySelectorAll('input[type=checkbox]')].map((i) => ({ checked: i.checked, label: ((i.closest('label') || {}).textContent || '').replace(/\\s+/g, ' ').trim() }));
    })()`);
  }

  /** The monospace fingerprints shown in the current scope, in document order. */
  fingerprints(): Promise<string[]> {
    return this.eval(`(() => [...${AppUi.SCOPE}.querySelectorAll('.font-mono')].map((e) => (e.textContent || '').trim()))()`);
  }

  /** The number in a stat tile ("Items", ...) of the current scope. */
  stat(label: string): Promise<number | null> {
    return this.eval(`(() => {
      for (const d of ${AppUi.SCOPE}.querySelectorAll('div')) {
        if (d.children.length === 0 && (d.textContent || '').trim() === ${JSON.stringify(label)} && d.previousElementSibling) {
          const n = Number((d.previousElementSibling.textContent || '').trim());
          return Number.isFinite(n) ? n : null;
        }
      }
      return null;
    })()`);
  }
}
