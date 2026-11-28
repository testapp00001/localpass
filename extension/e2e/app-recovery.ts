// Recovery in the running app (Phase 9.2.3d): the real debug app, its UI driven over WebView2's
// debugging port, and `lp` (the headless CLI peer) as the other device. Windows only; no browser
// and no extension are involved.
//
//   cargo build -p localpass --features custom-protocol && cargo build -p lp-cli
//   (the app embeds app/dist: run `cd app && bun run build` first when app/src changed)
//   cd extension && bun run e2e/app-recovery.ts
//
// A: replace this vault in the app (preview, acknowledgement, result, item kept, lock/unlock, archive
//    with a typed-fingerprint delete).
// B: the app is a survivor and `lp` is the device that replaces the vault: join through onboarding,
//    change something in the app while `lp` is offline, `lp recover --yes`, "Join a replacement
//    vault..." in the app with the review, and `lp` seeing the imported change and the app's device
//    as `rejoined`. Everything runs on 127.0.0.1 with mDNS off.
//
// Every app runs with its own profile (LOCALPASS_PROFILE) and WebView2 folder, every `lp` with a
// temporary --data-dir; LP_APP_EXE / LP_CLI_EXE name other builds. The script never touches your
// LocalPass profile, installed app, browser keys or autostart (the onboarding switch "Sync in the
// background" is turned off, and the Run key is compared before and after). Everything it creates is
// removed at the end, also after a failure.

import { join } from "node:path";
import { AppUi, appExe, check, cleanup, fail, failureCount, freePort, killTree, lpExe, makeWorkDir, sleep, startApp, track } from "./app-ui";

const PASSWORD = "violet-ferry-anchor-lantern-8842";
const RUN_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const runKey = () => Bun.spawnSync(["reg", "query", RUN_KEY], { stdout: "pipe", stderr: "pipe" }).stdout.toString();

// ---- the CLI peer ----

type Long = { out: () => string; waitFor(re: RegExp, ms: number): Promise<RegExpExecArray>; exited: Promise<number>; kill(): void };

class Cli {
  constructor(
    private dataDir: string,
    private port: number,
  ) {}
  private args(extra: string[]) {
    return [lpExe, "--data-dir", this.dataDir, "--no-mdns", "--port", String(this.port), "--password-env", "LP_E2E_PW", ...extra];
  }
  private env() {
    return { ...process.env, LP_E2E_PW: PASSWORD, NO_COLOR: "1" } as Record<string, string>;
  }
  /** Runs one command to its end. */
  async run(extra: string[], timeoutMs = 90000): Promise<{ code: number; out: string }> {
    const l = this.spawn(extra);
    const timer = setTimeout(() => l.kill(), timeoutMs);
    const code = await l.exited;
    clearTimeout(timer);
    return { code, out: l.out() };
  }
  /** Starts a command that keeps running (invite, serve); its output can be waited on. */
  spawn(extra: string[]): Long {
    const proc = Bun.spawn(this.args(extra), { env: this.env(), stdin: "ignore", stdout: "pipe", stderr: "pipe" });
    track(proc);
    let buf = "";
    const pump = async (s: ReadableStream<Uint8Array>) => {
      const dec = new TextDecoder();
      for await (const chunk of s) buf += dec.decode(chunk);
    };
    pump(proc.stdout as ReadableStream<Uint8Array>);
    pump(proc.stderr as ReadableStream<Uint8Array>);
    return {
      out: () => buf,
      async waitFor(re, ms) {
        const start = Date.now();
        while (Date.now() - start < ms) {
          const m = re.exec(buf);
          if (m) return m;
          await sleep(200);
        }
        throw new Error(`lp never printed ${re}; it printed: ${buf.slice(-400)}`);
      },
      exited: proc.exited,
      kill: () => killTree(proc),
    };
  }
}

// ---- helpers over the UI ----

async function onboardingSwitchOff(ui: AppUi) {
  await ui.clickLabeled("Sync in the background"); // default on: it would write the Run key of the owner's account
  const on = await ui.eval<string>(`document.querySelector('[role=switch]').getAttribute('aria-checked')`);
  if (on !== "false") throw new Error("could not turn the autostart switch off");
}

async function openSettings(ui: AppUi) {
  await ui.clickButton("Settings");
  await ui.waitForText("Vault recovery");
}

async function waitForVault(ui: AppUi) {
  const start = Date.now();
  while (Date.now() - start < 30000) {
    if ((await ui.buttonState("Settings")) === "enabled") return;
    await sleep(250);
  }
  throw new Error(`the vault never appeared; the app shows: ${(await ui.text()).slice(0, 300)}`);
}

type Summary = { id: string; title: string };
const items = (ui: AppUi) => ui.invoke<Summary[]>("list_items", { query: {} });

// ---- scenario A ----

async function scenarioA() {
  console.log("-- scenario A: replace a vault in the app");
  const app = await startApp("recA");
  const ui = app.ui;
  try {
    await ui.waitForText("Create a new vault");
    check("A: the app starts with the welcome screen", true);

    // Onboarding creates the vault.
    await ui.clickButton("Create a new vault");
    await ui.waitForText("Create your vault");
    await ui.setField("Name of this device", "E2E App A");
    await ui.setField("Master password", PASSWORD);
    await ui.setField("Repeat master password", PASSWORD);
    await onboardingSwitchOff(ui);
    await ui.clickButton("Create vault");
    await waitForVault(ui);
    check("A: onboarding created the vault", true);

    await ui.invoke("save_item", { input: { title: "Recovery login", username: "alice", password: "alice-secret", urls: ["https://example.com"] } });
    await ui.waitForText("Recovery login");
    check("A: the vault shows the login", true);

    // Settings > Vault recovery > Replace this vault...
    await openSettings(ui);
    check("A: Settings has Vault recovery with both buttons", (await ui.buttonState("Replace this vault…")) === "enabled" && (await ui.buttonState("Join a replacement vault…")) === "enabled");
    await ui.clickButton("Replace this vault…");
    await ui.waitForText("Enter your master password to see what would change");
    await ui.setField("Master password", PASSWORD);
    await ui.clickButton("Continue");
    await ui.waitForText("I understand that my other devices must be paired again", 60000);
    const sourceFp = (await ui.fingerprints())[0] ?? "";
    check("A: the preview shows the source vault fingerprint", sourceFp.length > 8, sourceFp);
    check("A: the preview counts the item", (await ui.stat("Items")) === 1, `Items = ${await ui.stat("Items")}`);
    check("A: Replace vault is disabled until the acknowledgement is ticked", (await ui.buttonState("Replace vault")) === "disabled");
    await ui.clickLabeled("I understand that my other devices must be paired again");
    check("A: ticking the acknowledgement enables Replace vault", (await ui.buttonState("Replace vault")) === "enabled");
    await ui.clickButton("Replace vault");
    await ui.waitForText("The vault was replaced", 90000);
    const newFp = (await ui.fingerprints())[0] ?? "";
    check("A: the result shows a new vault fingerprint that differs from the source", newFp.length > 8 && newFp !== sourceFp, `${sourceFp} -> ${newFp}`);
    await ui.clickButton("Done");
    await ui.waitForGone("The vault was replaced");

    // The item is still there; lock and unlock with the same password.
    const after = await items(ui);
    check("A: the item is still in the vault", after.some((i) => i.title === "Recovery login"), JSON.stringify(after.map((i) => i.title)));
    await ui.invoke("lock");
    await ui.waitForText("Unlock LocalPass");
    await ui.setField("Master password", PASSWORD);
    await ui.clickButton("Unlock");
    await waitForVault(ui);
    check("A: lock and unlock with the same password works", (await items(ui)).some((i) => i.title === "Recovery login"));

    // Status: one archive; the delete needs the typed fingerprint.
    await openSettings(ui);
    await ui.waitForText("Archived vaults");
    const st = await ui.invoke<{ archives: { generation: number; vaultFingerprint: string }[]; recoveredFrom: { vaultFingerprint: string } | null }>("recovery_status");
    check("A: the status shows exactly one archive, of the source vault", st.archives.length === 1 && st.archives[0]?.vaultFingerprint === sourceFp, JSON.stringify(st.archives));
    check("A: the status says which vault this one was recovered from", st.recoveredFrom?.vaultFingerprint === sourceFp);
    check("A: Settings lists the archive", (await ui.text()).includes("Generation") && (await ui.text()).includes("Recovered from vault"));
    await ui.clickButton("Delete…");
    await ui.waitForText("Delete this archive?");
    check("A: Delete archive is disabled before anything is typed", (await ui.buttonState("Delete archive")) === "disabled");
    await ui.setField("Type the archive's fingerprint to confirm", "WRONG-FINGERPRINT");
    await sleep(300);
    check("A: a wrong fingerprint keeps Delete archive disabled", (await ui.buttonState("Delete archive")) === "disabled");
    await ui.setField("Type the archive's fingerprint to confirm", sourceFp.toLowerCase());
    await sleep(300);
    check("A: the right fingerprint enables Delete archive", (await ui.buttonState("Delete archive")) === "enabled");
    await ui.clickButton("Delete archive");
    await ui.waitForGone("Delete this archive?");
    await ui.waitForGone("Archived vaults");
    const st2 = await ui.invoke<{ archives: unknown[] }>("recovery_status");
    check("A: the archive is gone from the status and from Settings", st2.archives.length === 0);
    check("A: the item survived the archive delete", (await items(ui)).some((i) => i.title === "Recovery login"));
  } finally {
    await app.stop();
  }
}

// ---- scenario B ----

/** The pairing code printed by `lp invite`. */
const CODE = /lp join (\d{4}-\d{4})/;

async function scenarioB() {
  console.log("-- scenario B: the app is a survivor, lp replaces the vault");
  const dataDir = join(makeWorkDir("lp-recB-cli-"), "cli");
  const port = await freePort();
  const addr = `127.0.0.1:${port}`;
  const cli = new Cli(dataDir, port);

  let r = await cli.run(["init", "--name", "E2E CLI"]);
  check("B: lp creates a vault", r.code === 0, r.out.trim().split("\n")[0]);
  r = await cli.run(["add", "--title", "CLI item", "--username", "cli-user", "--password", "cli-secret", "--url", "https://cli.example.com"]);
  check("B: lp adds an item", r.code === 0, r.out.trim());

  const invite1 = cli.spawn(["invite", "--yes"]);
  const code1 = (await invite1.waitFor(CODE, 30000))[1]!;
  check("B: lp serves an invite", !!code1, code1);

  const app = await startApp("recB");
  const ui = app.ui;
  try {
    await ui.waitForText("Create a new vault");
    await ui.clickButton("I already use LocalPass on another device");
    await ui.waitForText("Join your vault");
    await ui.setField("Pairing code", code1);
    await ui.clickButton("Can't find the other device?");
    await ui.setField("Address of the other device (optional)", addr);
    await ui.setField("Name of this device", "E2E App B");
    await ui.setField("Master password", PASSWORD);
    await ui.setField("Repeat master password", PASSWORD);
    await onboardingSwitchOff(ui);
    await ui.clickButton("Join vault");
    await waitForVault(ui);
    await ui.waitForText("CLI item", 60000);
    check("B: the app joined through onboarding and shows the CLI's item (sync)", true);
    await Promise.race([invite1.exited, sleep(20000)]);
    invite1.kill(); // lp is offline from here on

    // A change that never reaches lp before the recovery.
    const cliItem = (await items(ui)).find((i) => i.title === "CLI item");
    if (!cliItem) throw new Error("the item is not in the app's list");
    const before = await ui.invoke<{ hasPassword: boolean; password?: string }>("get_item", { id: cliItem.id });
    check("B: app detail reports password presence without the value", before.hasPassword && !("password" in before));
    await ui.invoke("patch_item", { id: cliItem.id, patch: { username: { action: "set", value: "app-user-changed" } } });
    const after = await ui.invoke<{ username: string; hasPassword: boolean }>("get_item", { id: cliItem.id });
    const password = await ui.invoke<string>("reveal_item_secret", { id: cliItem.id, secret: { kind: "password" } });
    check("B: a username patch preserves the saved password", after.username === "app-user-changed" && after.hasPassword && password === "cli-secret");
    await ui.invoke("save_item", { input: { title: "App only item", username: "bob", password: "bob-secret", urls: ["https://app.example.com"] } });
    await ui.waitForText("App only item");
    check("B: the app changed an item's user name and added an item while lp is offline", true);

    // lp replaces the vault, offline.
    r = await cli.run(["recover", "--yes"], 120000);
    check("B: lp recover --yes replaces the vault", r.code === 0 && r.out.includes("Vault replaced"), r.out.split("\n").filter((l) => /replaced|rejoin|warning|error/i.test(l)).join(" | ").slice(0, 300));
    check("B: lp lists the app's device as one that must rejoin", r.out.includes("E2E App B"));
    const invite2 = cli.spawn(["invite", "--yes"]);
    const code2 = (await invite2.waitFor(CODE, 30000))[1]!;
    check("B: lp serves an invite in the NEW vault", !!code2, code2);

    // The app joins the replacement vault.
    await openSettings(ui);
    await ui.clickButton("Join a replacement vault…");
    await ui.waitForText("Join a replacement vault");
    await ui.setField("Pairing code", code2);
    await ui.clickButton("Can't find the other device?");
    await ui.setField("Address of the other device (optional)", addr);
    await ui.setField("Master password of this vault", PASSWORD);
    await ui.clickButton("Join");
    await ui.waitForText("These are changes on this device that the new vault does not have", 120000);
    const review = await ui.text();
    check("B: the review lists the changed user name", review.includes("CLI item") && /user ?name/i.test(review), review.slice(review.indexOf("Changed fields"), review.indexOf("Changed fields") + 200));
    check("B: the review lists the new item", review.includes("App only item"));
    const boxes = await ui.checkboxes();
    check("B: both app-only changes are preselected", boxes.length === 2 && boxes.every((b) => b.checked), JSON.stringify(boxes));
    check("B: the review shows no secret", !review.includes("bob-secret") && !review.includes("cli-secret"));
    await ui.waitForText("Join and import 2 changes");
    await ui.clickButton("Join and import 2 changes");
    await ui.waitForText("This device joined the new vault", 120000);
    check("B: the result says 2 changes were imported", (await ui.text()).includes("2 changes imported"));
    await ui.clickButton("Done");
    await ui.waitForGone("This device joined the new vault");

    check("B: the app shows an archive in its status", await (async () => {
      const st = await ui.invoke<{ archives: unknown[] }>("recovery_status");
      return st.archives.length === 1;
    })());
    await ui.waitForText("Archived vaults");
    check("B: the app still has both items", (await items(ui)).filter((i) => ["CLI item", "App only item"].includes(i.title)).length === 2);
    await Promise.race([invite2.exited, sleep(10000)]);
    invite2.kill();

    // lp serves until the two have synced, then it looks at the result.
    const serve = cli.spawn(["serve"]);
    let synced = false;
    try {
      const start = Date.now();
      while (Date.now() - start < 120000 && !synced) {
        synced = /^synced with \S+ \(/m.test(serve.out());
        if (!synced) await sleep(500);
      }
      if (synced) await sleep(1500);
    } finally {
      serve.kill();
      await serve.exited.catch(() => {});
    }
    check("B: lp synced with the app after the recovery", synced, serve.out().trim().split("\n").slice(-4).join(" | "));
    await sleep(500);
    const list = await cli.run(["list"]);
    check("B: lp lists the app's new item", list.out.includes("App only item"), list.out.trim());
    const idPrefix = /^(\w{8})\s.*CLI item/m.exec(list.out)?.[1];
    const show = idPrefix ? await cli.run(["show", idPrefix]) : { code: 1, out: "(CLI item not listed)" };
    check("B: lp shows the imported user name change", /username:\s+app-user-changed/.test(show.out), show.out.trim().split("\n").slice(0, 4).join(" | "));
    const status = await cli.run(["recovery-status"]);
    check("B: lp recovery-status lists the app's device as rejoined", /E2E App B\s+rejoined/.test(status.out), status.out.trim());
  } finally {
    await app.stop();
  }
}

// ---- run ----

const runBefore = runKey();
try {
  console.log(`app: ${appExe}\ncli: ${lpExe}`);
  await scenarioA();
  await scenarioB();
} catch (e) {
  console.error(e);
  fail(`the run stopped: ${e instanceof Error ? e.message.slice(0, 400) : String(e)}`);
} finally {
  await cleanup();
}
check("the Run key (autostart) is unchanged", runKey() === runBefore);

if (failureCount()) {
  console.error(`${failureCount()} check(s) failed`);
  process.exit(1);
}
console.log("recovery works in the running app");
