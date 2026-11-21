// Browser pairing in the running app (Phase 9.3c-2): the real debug app (UI driven over WebView2's
// debugging port) and `localpass.exe` started as the browser's native-messaging helper, speaking the
// extension's stdio protocol (broker protocol 2). Windows only. No browser and no registry key is
// involved: the helper is started directly with the extension's origin and the app's private
// profile (LOCALPASS_PROFILE selects the pipe), so a LocalPass you use and your browsers' native-
// messaging keys are never touched.
//
//   cargo build -p localpass --features custom-protocol   (after `cd app && bun run build`)
//   cd extension && bun run e2e/app-pairing.ts
//
// Checks: Settings > Browser extension > Pair a browser opens the window with a countdown, Cancel
// closes it; a pair with the window closed gets `pairingClosed` and no dialog; with the window open
// the app's dialog shows the same code as the helper, Approve pairs (the secret reaches only the
// helper), the window closes after one pairing, `open` with the stored pairing is ready, Deny gives
// `denied`, and locking the vault closes the dialog and refuses the pairing.

import { type AppUi, appExe, check, cleanup, fail, failureCount, sleep, startApp, track } from "./app-ui";

const EXTENSION_ID = "khlgdnhadbjfghhonaohnhdmedgnenlc";
const PASSWORD = "pairing end to end master password";
const RUN_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const runKey = () => Bun.spawnSync(["reg", "query", RUN_KEY], { stdout: "pipe", stderr: "pipe" }).stdout.toString();

/** `localpass.exe` started the way a browser starts its native-messaging helper. */
function startHelper(profile: string) {
  const child = Bun.spawn([appExe, `chrome-extension://${EXTENSION_ID}/`, "--parent-window=0"], {
    env: { ...process.env, LOCALPASS_PROFILE: profile },
    stdin: "pipe",
    stdout: "pipe",
    stderr: "ignore",
  });
  track(child);
  const reader = child.stdout.getReader();
  let buffer = new Uint8Array(0);
  const fill = async (n: number): Promise<boolean> => {
    while (buffer.length < n) {
      const { done, value } = await reader.read();
      if (done) return false;
      const next = new Uint8Array(buffer.length + value.length);
      next.set(buffer);
      next.set(value, buffer.length);
      buffer = next;
    }
    return true;
  };
  return {
    send(message: unknown) {
      const body = new TextEncoder().encode(JSON.stringify(message));
      const frame = new Uint8Array(4 + body.length);
      new DataView(frame.buffer).setUint32(0, body.length, true);
      frame.set(body, 4);
      child.stdin.write(frame);
      child.stdin.flush();
    },
    async recv(timeoutMs = 30000): Promise<any | null> {
      const result = await Promise.race([
        (async () => {
          if (!(await fill(4))) return null;
          const length = new DataView(buffer.buffer, buffer.byteOffset).getUint32(0, true);
          if (!(await fill(4 + length))) return null;
          const body = buffer.slice(4, 4 + length);
          buffer = buffer.slice(4 + length);
          return JSON.parse(new TextDecoder().decode(body));
        })(),
        sleep(timeoutMs).then(() => "timeout" as const),
      ]);
      if (result === "timeout") throw new Error("the helper did not answer in time");
      return result;
    },
    async finish(): Promise<number> {
      child.stdin.end();
      return child.exited;
    },
  };
}

async function openWindow(ui: AppUi) {
  await ui.clickButton("Pair a browser");
  await ui.waitForText("Waiting for a browser");
}

async function scenario() {
  const app = await startApp("pair");
  const ui = app.ui;
  try {
    await ui.waitForText("Create a new vault");
    await ui.invoke("create_vault", { password: PASSWORD, deviceName: "E2E pairing PC" });
    await ui.clickButton("Settings", 30000);
    await ui.waitForText("Pair a browser");
    check("Settings > Browser extension offers Pair a browser", (await ui.buttonState("Pair a browser")) === "enabled");

    // The window is closed: a pairing is refused and the app shows nothing.
    const closed = startHelper(app.profile);
    closed.send({ t: "pair", name: "Chrome extension" });
    const refusal = await closed.recv();
    check("with the window closed the helper gets pairingClosed", refusal?.t === "error" && refusal?.code === "pairingClosed", JSON.stringify(refusal));
    await sleep(500);
    check("and the app shows no dialog", !(await ui.text()).includes("Connect a browser?"));
    await closed.finish();

    // Pair a browser: the countdown; Cancel closes the window again.
    await openWindow(ui);
    const shown = (await ui.text()).match(/Waiting for a browser… \((\d:\d\d)\)/)?.[1] ?? "";
    check("the window counts down from 2:00", /^(2:00|1:5\d)$/.test(shown), shown);
    await sleep(2200);
    const later = (await ui.text()).match(/Waiting for a browser… \((\d:\d\d)\)/)?.[1] ?? "";
    check("the countdown moves", later !== "" && later < shown, `${shown} -> ${later}`);
    await ui.clickButton("Cancel");
    await ui.waitForGone("Waiting for a browser");
    const afterCancel = startHelper(app.profile);
    afterCancel.send({ t: "pair", name: "Chrome extension" });
    check("Cancel closes the window: pairingClosed again", (await afterCancel.recv())?.code === "pairingClosed");
    await afterCancel.finish();

    // Approve: the same code on both sides, the secret only to the helper.
    await openWindow(ui);
    const helper = startHelper(app.profile);
    helper.send({ t: "pair", name: "Chrome extension" });
    const pairing = await helper.recv();
    check("the helper shows a 6-digit code", pairing?.t === "pairing" && /^\d{6}$/.test(pairing?.code ?? ""), JSON.stringify(pairing));
    const spaced = `${pairing.code.slice(0, 3)} ${pairing.code.slice(3)}`;
    await ui.waitForText("Connect a browser?");
    const dialog = await ui.text();
    check("the app's dialog names the browser and shows the same code", dialog.includes("Chrome extension") && dialog.includes(spaced), spaced);
    check("Settings says who asks and the code to compare", dialog.includes(`Chrome extension asks to pair: compare the code ${spaced}`));
    await ui.clickButton("Approve");
    const paired = await helper.recv();
    check("Approve pairs the browser", paired?.t === "paired" && typeof paired?.secret === "string" && typeof paired?.clientId === "string", paired?.t);
    check("the app's page never shows the secret", !(await ui.text()).includes(paired.secret));
    helper.send({ t: "req", body: { id: 1, op: "status" } });
    const status = await helper.recv();
    check("a request works on the new pairing", status?.t === "res" && status?.body?.result?.status === "unlocked", JSON.stringify(status?.body?.result));
    await helper.finish();
    await ui.waitForText("Last used");
    check("the paired browser is listed and the window closed after one pairing", !(await ui.text()).includes("Waiting for a browser") && (await ui.buttonState("Pair a browser")) === "enabled");
    const reopen = startHelper(app.profile);
    reopen.send({ t: "open", clientId: paired.clientId, secret: paired.secret });
    const ready = await reopen.recv();
    check("open with the stored pairing is ready (no window needed)", ready?.t === "ready" && ready?.status === "unlocked", JSON.stringify(ready));
    await reopen.finish();

    // Deny.
    await openWindow(ui);
    const denied = startHelper(app.profile);
    denied.send({ t: "pair", name: "Edge extension" });
    check("a second browser gets a code", (await denied.recv())?.t === "pairing");
    await ui.waitForText("Connect a browser?");
    await ui.clickButton("Deny");
    const no = await denied.recv();
    check("Deny refuses the pairing", no?.t === "error" && no?.code === "denied", JSON.stringify(no));
    await denied.finish();
    await ui.waitForGone("Waiting for a browser");
    check("the window closed after the refusal", (await ui.buttonState("Pair a browser")) === "enabled");

    // Locking while the dialog is open closes it and refuses the pairing.
    await openWindow(ui);
    const locked = startHelper(app.profile);
    locked.send({ t: "pair", name: "Brave extension" });
    check("a third browser gets a code", (await locked.recv())?.t === "pairing");
    await ui.waitForText("Connect a browser?");
    await ui.invoke("lock", {});
    const answer = await locked.recv();
    check("locking refuses the waiting pairing", answer?.t === "error" && answer?.code === "denied", JSON.stringify(answer));
    await locked.finish();
    await sleep(500);
    check("and the dialog is gone", !(await ui.text()).includes("Connect a browser?"));
    const list = (await ui.invoke<{ clients: { name: string }[] }>("browser_status", {})).clients.map((c) => c.name);
    check("only the approved browser is paired", JSON.stringify(list) === JSON.stringify(["Chrome extension"]), JSON.stringify(list));
  } finally {
    await app.stop();
  }
}

const runBefore = runKey();
try {
  console.log(`app: ${appExe}`);
  await scenario();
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
console.log("browser pairing works in the running app");
