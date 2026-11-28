// Checks that `localpass.exe` works as the browser's native-messaging helper: started the way a
// browser starts it (extension origin as the first argument, frames on stdin/stdout), it relays to
// a broker. Uses the dev host's private pipe name, so a running LocalPass is not touched.
//
//   cargo build -p lp-broker --examples && cargo build -p localpass --features custom-protocol
//   bun run e2e/host.ts [path\to\localpass.exe]      (use the release exe to test the GUI build)

import { join, resolve } from "node:path";

const root = resolve(import.meta.dir, "../..");
const appExe = process.argv[2] ?? join(root, "target/debug/localpass.exe");
const devHostExe = join(root, "target/debug/examples/dev_host.exe");
const EXTENSION_ID = "khlgdnhadbjfghhonaohnhdmedgnenlc";
const profile = `hosttest${process.pid}`;
const env = { ...process.env, LOCALPASS_PROFILE: profile };

let failures = 0;
function check(name: string, ok: boolean, detail = "") {
  console.log(`${ok ? "ok  " : "FAIL"} ${name}${detail ? ` (${detail})` : ""}`);
  if (!ok) failures++;
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** A helper process with framed JSON on its stdio, like the browser sees it. */
function startHelper(origin: string) {
  const child = Bun.spawn([appExe, origin, "--parent-window=0"], { env, stdin: "pipe", stdout: "pipe", stderr: "ignore" });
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
    child,
    send(message: unknown) {
      const body = new TextEncoder().encode(JSON.stringify(message));
      const frame = new Uint8Array(4 + body.length);
      new DataView(frame.buffer).setUint32(0, body.length, true);
      frame.set(body, 4);
      child.stdin.write(frame);
      child.stdin.flush();
    },
    async recv(timeoutMs = 20000): Promise<any | null> {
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

const host = Bun.spawn([devHostExe], { env, stdin: "pipe", stdout: "pipe", stderr: "inherit" });
try {
  // Wait for the dev host to listen. Keep reading its output afterwards: a closed pipe would
  // make its next print fail.
  const decoder = new TextDecoder();
  let seen = "";
  void (async () => {
    for await (const chunk of host.stdout) seen += decoder.decode(chunk);
  })();
  for (let i = 0; i < 150 && !seen.includes("READY"); i++) await sleep(100);
  check("the dev host is listening", seen.includes("READY"));

  // The browser's helper path: relays frames to the broker.
  const helper = startHelper(`chrome-extension://${EXTENSION_ID}/`);
  // Broker protocol 2 (9.3c): the helper ends the encrypted channel and speaks t-messages on stdio.
  // The dev host keeps its pairing window open while the vault is unlocked.
  helper.send({ t: "pair", name: "Chrome extension" });
  const shown = await helper.recv();
  check("the pairing code comes back", shown?.t === "pairing" && /^\d{6}$/.test(shown?.code), JSON.stringify(shown));
  const paired = await helper.recv();
  check("the browser is paired", paired?.t === "paired" && typeof paired?.clientId === "string" && typeof paired?.secret === "string", paired?.t);
  helper.send({ t: "req", body: { id: 1, op: "status" } });
  const status = await helper.recv();
  check("requests work through the helper", status?.t === "res" && status?.body?.id === 1 && status?.body?.result?.status === "unlocked", JSON.stringify(status));
  check("closing the browser's side ends the helper", (await helper.finish()) === 0);

  // A second connection opens with the stored pairing.
  const again = startHelper(`chrome-extension://${EXTENSION_ID}/`);
  again.send({ t: "open", clientId: paired.clientId, secret: paired.secret });
  const ready = await again.recv();
  check("open with the stored pairing is ready", ready?.t === "ready" && ready?.status === "unlocked", JSON.stringify(ready));
  again.send({ t: "req", body: { id: 7, op: "status" } });
  check("requests work after open", (await again.recv())?.body?.id === 7);
  check("the second helper ends", (await again.finish()) === 0);

  // A wrong secret is refused and never turns into a pairing.
  const wrong = startHelper(`chrome-extension://${EXTENSION_ID}/`);
  wrong.send({ t: "open", clientId: paired.clientId, secret: "A".repeat(43) });
  const refused = await wrong.recv();
  check("a wrong secret gets authFailed", refused?.t === "error" && refused?.code === "authFailed", JSON.stringify(refused));
  await wrong.finish();

  // A version 1 extension is told to update.
  const old = startHelper(`chrome-extension://${EXTENSION_ID}/`);
  old.send({ type: "hello", v: 1, name: "Chrome extension", kind: "extension" });
  const update = await old.recv();
  check("an old extension gets updateRequired", update?.t === "error" && update?.code === "updateRequired", JSON.stringify(update));
  await old.finish();

  // Any other extension is refused.
  const stranger = startHelper("chrome-extension://abcdefghijklmnopabcdefghijklmnop/");
  const refusal = await stranger.recv();
  check("other extensions are refused", refusal?.t === "error" && refusal?.code === "forbidden", JSON.stringify(refusal));
  check("the refused helper exits with an error", (await stranger.finish()) === 1);
} catch (e) {
  console.error(e);
  failures++;
} finally {
  host.stdin.write("quit\n");
  host.stdin.flush();
  host.kill();
}

if (failures) {
  console.error(`${failures} check(s) failed`);
  process.exit(1);
}
console.log("the helper works as the browser's native-messaging host");
