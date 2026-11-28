// Full-system test: the real LocalPass app (its UI driven over WebView2's debugging port), the
// native-messaging registration it writes, Chrome (or Edge) with the extension, and a local site.
//
//   cargo build -p localpass --features custom-protocol && cd extension && bun run build --e2e
//   bun run e2e/app.ts          (BROWSER=edge for Edge)
//
// The app runs with its own profile and WebView2 folder, so a LocalPass you have open is not touched.
// The browser registration is added through the app's own Settings page. It lives in the real per-user
// Chrome and Edge native-messaging keys, so both keys are saved first (e2e/regkeys.ts, with every value and
// subkey), cleared for the run, and put back exactly as they were at the end: normal end, a failed check,
// an exception, Ctrl+C or a termination signal.

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import puppeteer, { type Browser, type Page } from "puppeteer-core";
import { restoreOnExit, snapshotKeys } from "./regkeys";
import { Panels, panelClick, panelShows, panelText } from "./harness";
import { startRelyingParty } from "./rp";

const root = resolve(import.meta.dir, "../..");
const extensionDir = resolve(import.meta.dir, "../dist-e2e");
// LP_APP_EXE: a build made in another target directory (so a localpass.exe you use is not replaced).
const appExe = process.env.LP_APP_EXE ?? join(root, "target/debug/localpass.exe");
const EXTENSION_ID = "khlgdnhadbjfghhonaohnhdmedgnenlc";
const HOST_KEY = (browser: string) => `HKCU\\Software\\${browser === "edge" ? "Microsoft\\Edge" : "Google\\Chrome"}\\NativeMessagingHosts\\app.localpass.host`;
const browserKind = (process.env.BROWSER ?? "chrome").toLowerCase();
const browserExe = browserKind === "edge" ? "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe" : "C:/Program Files/Google/Chrome/Application/chrome.exe";

let failures = 0;
function check(name: string, ok: boolean, detail = "") {
  console.log(`${ok ? "ok  " : "FAIL"} ${name}${detail ? ` (${detail})` : ""}`);
  if (!ok) failures++;
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const reg = (...args: string[]) => Bun.spawnSync(["reg", ...args], { stdout: "pipe", stderr: "pipe" });
const registered = (browser: string) => reg("query", HOST_KEY(browser), "/ve").exitCode === 0;

// Save the real Chrome and Edge keys before anything (the app, Set up, Remove) can touch them. If this fails,
// nothing has been changed and the run stops here. Then clear them, so "not set up yet" holds on a PC that has
// LocalPass installed; the end of the run (or any exit) puts them back.
const savedKeys = snapshotKeys([HOST_KEY("chrome"), HOST_KEY("edge")]);
restoreOnExit(savedKeys);
console.log(`the Chrome and Edge keys are saved in ${savedKeys.dir} and restored at the end`);
for (const b of ["chrome", "edge"]) reg("delete", HOST_KEY(b), "/f");

// ---- a local site ----

const site = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/login")
      return new Response(
        `<!doctype html><title>Login</title><form method="post" action="/session"><input name="username" autocomplete="username"><input name="password" type="password"><button>Sign in</button></form>`,
        { headers: { "content-type": "text/html" } },
      );
    return new Response("<!doctype html><title>Done</title>ok", { headers: { "content-type": "text/html" } });
  },
});

// ---- the app, with its own profile and WebView2 folder ----

const workDir = mkdtempSync(join(tmpdir(), "lp-app-e2e-"));
const profile = `e2eapp${process.pid}`;
const debugPort = 9300 + (process.pid % 500);
const app = Bun.spawn([appExe, "--minimized"], {
  env: {
    ...process.env,
    LOCALPASS_PROFILE: profile,
    WEBVIEW2_USER_DATA_FOLDER: join(workDir, "webview"),
    WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${debugPort}`,
  },
  stdout: "ignore",
  stderr: "ignore",
});

/** Minimal DevTools client for the app's web view. */
async function connectToApp() {
  let target: any;
  for (let i = 0; i < 100 && !target; i++) {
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
  let id = 0;
  const pending = new Map<number, (m: any) => void>();
  ws.onmessage = (ev) => {
    const m = JSON.parse(String(ev.data));
    pending.get(m.id)?.(m);
  };
  return {
    async eval<T>(expression: string): Promise<T> {
      const my = ++id;
      const reply = await new Promise<any>((resolve) => {
        pending.set(my, resolve);
        ws.send(JSON.stringify({ id: my, method: "Runtime.evaluate", params: { expression, awaitPromise: true, returnByValue: true } }));
      });
      if (reply.result?.exceptionDetails) throw new Error(JSON.stringify(reply.result.exceptionDetails.exception?.description ?? reply.result.exceptionDetails));
      return reply.result.result.value as T;
    },
    close: () => ws.close(),
  };
}

const text = (ui: Awaited<ReturnType<typeof connectToApp>>) => ui.eval<string>("document.body.innerText.replace(/\\s+/g, ' ')");
async function waitForText(ui: Awaited<ReturnType<typeof connectToApp>>, needle: string, timeoutMs = 20000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    // innerText applies CSS text-transform, so section titles come back in capitals.
    if ((await text(ui)).toLowerCase().includes(needle.toLowerCase())) return;
    await sleep(250);
  }
  throw new Error(`the app never showed "${needle}"; it shows: ${(await text(ui)).slice(0, 300)}`);
}
const clickButton = (ui: Awaited<ReturnType<typeof connectToApp>>, label: string) =>
  ui.eval(`(() => { const b = [...document.querySelectorAll('button')].filter(x => x.offsetParent !== null).find(x => x.textContent.trim().includes(${JSON.stringify(label)})); if (!b) throw new Error('no button ${label}'); b.click(); return true; })()`);

let chrome: Browser | undefined;
let rp: ReturnType<typeof startRelyingParty> | undefined;
let ui: Awaited<ReturnType<typeof connectToApp>> | undefined;
try {
  ui = await connectToApp();
  await waitForText(ui, "Create a new vault");
  check("the app starts with the welcome screen", true);

  // A vault with one login for the local site (through the app's own commands).
  const invoke = (command: string, args: object) => ui!.eval(`window.__TAURI_INTERNALS__.invoke(${JSON.stringify(command)}, ${JSON.stringify(args)})`);
  await invoke("create_vault", { password: "end to end master password", deviceName: "E2E PC" });
  await invoke("save_item", { input: { title: "Local site", username: "alice", password: "alice-secret", urls: [`http://localhost:${site.port}`] } });
  await waitForText(ui, "Local site");
  check("the vault shows the login", true);

  // Settings → Browser extension.
  await clickButton(ui, "Settings");
  await waitForText(ui, "Browser extension");
  check("Settings has a Browser extension section", true);
  check("the browser is not set up yet", (await text(ui)).includes("Not set up yet") && !registered("chrome") && !registered("edge"));
  await clickButton(ui, "Set up");
  await waitForText(ui, "Set up for Chrome and Edge");
  check("Set up registers Chrome and Edge", registered("chrome") && registered("edge"));
  check("the extension folder is offered", (await text(ui)).includes("extension"));

  // The browser connects; the app asks the user to approve it.
  chrome = await puppeteer.launch({
    executablePath: browserExe,
    headless: true,
    userDataDir: join(workDir, "browser"),
    enableExtensions: [extensionDir],
    args: ["--no-first-run", "--no-default-browser-check"],
    env: { ...process.env, LOCALPASS_PROFILE: profile } as Record<string, string>,
  });
  // Every pick and passkey confirmation is made in LocalPass's toolbar panel (8.3b), which puppeteer reaches as a page.
  const panels = new Panels(chrome);
  const popup = await chrome.newPage();
  await popup.goto(`chrome-extension://${EXTENSION_ID}/popup.html`);
  await popup.waitForFunction(() => document.body.innerText.includes("Pair with LocalPass"), { timeout: 30000 });
  check("an unpaired browser opens no connection and says how to pair", (await popup.evaluate(() => document.body.innerText)).includes("Pair a browser, then click Pair here"));
  // 9.3c: with the app's pairing window closed the browser is told so, and the app shows nothing.
  await panelClick(popup, "Pair"); // the popup in a tab is held for 0.6 s (8.3c)
  await popup.waitForFunction(() => document.body.innerText.includes("Pairing is not open in LocalPass"), { timeout: 30000 });
  check("pairing with the window closed is refused without a dialog in the app", !(await text(ui)).includes("Connect a browser?"));
  // The user opens the pairing window in Settings, then pairs from the popup.
  await clickButton(ui, "Pair a browser");
  await waitForText(ui, "Waiting for a browser");
  check("Settings shows the pairing window with its countdown", /Waiting for a browser… \((2:00|1:5\d)\)/.test(await text(ui)), (await text(ui)).match(/Waiting for a browser[^)]*\)/)?.[0]);
  await panelClick(popup, "Pair");
  await popup.waitForFunction(() => /^\d{3} \d{3}$/.test(document.querySelector(".code")?.textContent ?? ""), { timeout: 15000 });
  const shown = await popup.$eval(".code", (el) => el.textContent ?? "");
  await waitForText(ui, "Connect a browser?");
  const prompt = await text(ui);
  check("the app asks to approve the browser with the same code", prompt.includes(shown), `popup shows ${shown}`);
  check("the popup asks to compare the same code", (await popup.evaluate(() => document.body.innerText)).includes(`Check that LocalPass shows the same code: ${shown}`));
  await clickButton(ui, "Approve");
  await popup.waitForFunction(() => !document.body.innerText.includes("Compare the code"), { timeout: 15000 });
  await waitForText(ui, "Connected browsers");
  await sleep(500);
  check("the connected browser is listed in Settings", /Last used/.test(await text(ui)));
  check("the pairing window closed after the pairing", !(await text(ui)).includes("Waiting for a browser") && (await text(ui)).includes("Pair a browser"));

  // A login is filled on its own site.
  const page = await chrome.newPage();
  await page.goto(`http://localhost:${site.port}/login`);
  await page.bringToFront();
  await page.focus('input[name="username"]');
  const badge = await page.waitForSelector("pierce/.badge[data-ready]", { timeout: 10000 });
  const picker = panels.next();
  await badge!.click();
  await panelClick(await picker, "Local site");
  await sleep(600);
  const filled = await page.evaluate(() => [(document.querySelector('input[name="username"]') as HTMLInputElement).value, (document.querySelector('input[name="password"]') as HTMLInputElement).value]);
  check("the login is filled from the real app", filled[0] === "alice" && filled[1] === "alice-secret", JSON.stringify(filled));

  // Passkeys through the real app. Windows Hello is switched off for this test profile only
  // (its settings live in the profile's own folder), so no prompt appears on the desktop.
  const settings = await invoke("get_settings", {});
  await invoke("save_settings", { settings: { ...(settings as object), passkeyVerifyEveryTime: false } });
  // "discouraged": with Windows Hello switched off above, the real app then asks nothing (any other value makes it ask Hello, which nobody answers here).
  rp = startRelyingParty({ userVerification: "discouraged" });
  const rpStatus = async (p: Page, expected: string) => {
    for (let i = 0; i < 100; i++) {
      const t = await p.$eval("#status", (el) => el.textContent ?? "");
      if (t === expected || t.startsWith("error:")) return t;
      await sleep(150);
    }
    return "timeout";
  };
  const rpPage = await chrome.newPage();
  await rpPage.goto(`${rp.origin}/`);
  await rpPage.bringToFront();
  const createPanel = panels.next();
  await rpPage.click("#register");
  const creating = await createPanel;
  await panelClick(creating, "Create passkey");
  const registered_ = await rpStatus(rpPage, "registered");
  const sheetNow = await panelText(creating).catch(() => "(the panel closed)");
  check("a passkey is created through the real app and the site accepts it", registered_ === "registered", registered_ === "registered" ? "" : `${registered_}; dialog: ${sheetNow.slice(0, 200)}`);
  const vaultItems = (await invoke("list_items", { query: {} })) as { kind: string; title: string }[];
  check("the passkey is in the app's vault", vaultItems.some((i) => i.kind === "passkey"), JSON.stringify(vaultItems.map((i) => i.kind)));
  const signIn = await chrome.newPage();
  await signIn.goto(`${rp.origin}/`);
  await signIn.bringToFront();
  const signInPanel = panels.next();
  await signIn.click("#signin");
  await panelClick(await signInPanel, "alice", 10000);
  check("signing in with it through the real app works", (await rpStatus(signIn, "signed-in")) === "signed-in");

  // Locking the app makes the extension ask for an unlock; unlocking in the app lets it continue.
  await invoke("lock", {});
  await page.goto(`http://localhost:${site.port}/login`);
  await page.bringToFront(); // focus events only fire in the tab in front
  await sleep(500);
  await page.focus('input[name="username"]');
  const lockedPanel = panels.next();
  await (await page.waitForSelector("pierce/.badge[data-ready]", { timeout: 8000 }))!.click();
  const lockedMenu = await panelShows(await lockedPanel, /locked/);
  check("a locked app is reported in the panel", lockedMenu.includes("locked"), lockedMenu);

  // Disconnect the paired browser in Settings and wait for the list to refresh.
  await invoke("unlock", { password: "end to end master password" });
  await waitForText(ui, "Local site");
  await clickButton(ui, "Settings");
  await waitForText(ui, "Connected browsers");
  const clickedDisconnect = await ui.eval<boolean>(`(() => {
    const button = document.querySelector('button[aria-label^="Disconnect "]:not(:disabled)');
    if (!button) return false;
    button.click();
    return true;
  })()`);
  if (!clickedDisconnect) throw new Error("the connected browser has no enabled Disconnect button");
  await waitForText(ui, "None yet.");
  check("disconnecting removes the browser from the list", true);

  // Remove the registration through Settings.
  await clickButton(ui, "Remove");
  await waitForText(ui, "Not set up yet");
  check("Remove undoes the registration", !registered("chrome") && !registered("edge"));
} catch (e) {
  console.error(e);
  failures++;
} finally {
  await chrome?.close().catch(() => {});
  ui?.close();
  app.kill();
  site.stop(true);
  rp?.stop();
  await sleep(1000);
  // Leave the machine as it was: both keys exactly as saved at the start (or gone, if they did not exist).
  try {
    savedKeys.restore();
    check("the Chrome and Edge keys are back as they were", savedKeys.matches());
  } catch (e) {
    console.error(e);
    check("the Chrome and Edge keys are back as they were", false);
  }
  try {
    rmSync(workDir, { recursive: true, force: true });
    const appData = process.env.APPDATA ?? "";
    rmSync(join(appData, "app.localpass", "profiles", profile), { recursive: true, force: true });
  } catch {}
}

if (failures) {
  console.error(`${failures} check(s) failed`);
  process.exit(1);
}
console.log("the real app, the registration and the browser work together");
