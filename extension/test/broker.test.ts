// The connection to the native-messaging helper on broker protocol 2 (9.3c-2): open/ready, pairing
// with a code, req/res, every error code's state, the secret only ever in `open`, nothing sent
// before `ready`, and how the connection recovers, against a fake helper port.

import { beforeEach, describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { BrokerClient, type BrokerState } from "../src/background/broker";
import { toBase64Url } from "../src/shared/crypto";
import { BrokerError } from "../src/shared/protocol";
import { type FakeChrome, type FakePort, type Json, installChrome, sleep, until } from "./chrome";
import { AppError, CLIENT_ID, CODE, NEW_CLIENT, SECRET_TEXT, type AppOptions, honestApp, seedCredentials } from "./fakeapp";

let fake: FakeChrome;
let broker: BrokerClient;
let announced: BrokerState[] = [];

const honest = (answer?: (request: Json) => unknown, options: AppOptions = {}) => honestApp({ answer, ...options });
const rand = () => toBase64Url(new Uint8Array(randomBytes(32)));
const allSent = () => fake.ports.flatMap((p) => p.sent);

/** A helper that answers each message with `reply(message, port)`. */
function scripted(reply: (message: Json, port: FakePort) => void) {
  return (port: FakePort) => {
    port.onSend = reply;
  };
}

beforeEach(() => {
  fake = installChrome();
  announced = [];
  broker = new BrokerClient((state) => announced.push(state));
});

describe("open and ready", () => {
  test("a paired browser opens with its stored pairing, gets ready, and requests go as req/res", async () => {
    seedCredentials(fake);
    fake.server = honest();
    await broker.connect();
    await until(() => broker.state.phase === "ready");
    expect(broker.state.vaultStatus).toBe("unlocked");
    expect(fake.ports[0]!.sent[0]).toEqual({ t: "open", clientId: CLIENT_ID, secret: SECRET_TEXT });
    expect(await broker.request("status")).toEqual({ op: "status" });
    expect(fake.ports[0]!.sent[1]).toEqual({ t: "req", body: { id: 1, op: "status" } });
  });

  test("nothing is sent before ready: a request waits for it", async () => {
    seedCredentials(fake);
    let release = () => {};
    fake.server = (port) => {
      honest()(port);
      const normal = port.onSend!;
      port.onSend = (m, p) => {
        if (m.t === "open") release = () => normal(m, p);
        else normal(m, p);
      };
    };
    const answer = broker.request("status");
    await sleep(30);
    expect(fake.ports[0]!.sent.map((m) => m.t)).toEqual(["open"]);
    release();
    expect(await answer).toEqual({ op: "status" });
  });

  test("the secret is only ever in open: not in requests, pairing, or any announced state", async () => {
    seedCredentials(fake);
    fake.server = honest();
    await broker.request("findLogins", { origin: "https://a.example" });
    const carrying = allSent().filter((m) => JSON.stringify(m).includes(SECRET_TEXT));
    expect(carrying).toEqual([{ t: "open", clientId: CLIENT_ID, secret: SECRET_TEXT }]);
    expect(JSON.stringify(announced)).not.toContain(SECRET_TEXT);
    expect(JSON.stringify(broker.state)).not.toContain(SECRET_TEXT);
  });

  test("a ready that is out of turn (on a pairing connection, twice, a bad status) is refused and nothing is sent", async () => {
    // A pairing connection gets a ready without any code.
    fake.server = scripted((m, p) => m.t === "pair" && p.emit({ t: "ready", status: "unlocked", appVersion: "x" }));
    await broker.connect(true);
    await until(() => broker.state.phase === "untrusted");
    await expect(broker.request("fillLogin", { itemId: "i" })).rejects.toBeInstanceOf(BrokerError);
    expect(fake.ports[0]!.requests).toEqual([]);
    expect(fake.ports[0]!.disconnected).toBe(true);

    seedCredentials(fake);
    fake.server = scripted((m, p) => m.t === "open" && p.emit({ t: "ready", status: "everything", appVersion: "x" }));
    await broker.connect();
    await until(() => fake.ports.length === 2 && broker.state.phase === "untrusted");
    expect(fake.ports[1]!.requests).toEqual([]);
  });

  test("a res before ready is refused", async () => {
    seedCredentials(fake);
    fake.server = scripted((m, p) => m.t === "open" && p.emit({ t: "res", body: { id: 1, ok: true, result: "x" } }));
    await broker.connect();
    await until(() => broker.state.phase === "untrusted");
    expect(fake.ports[0]!.requests).toEqual([]);
  });

  test("a browser that is not paired opens no connection until the user's Pair", async () => {
    fake.server = honest();
    await broker.connect();
    expect(broker.state.phase).toBe("unpaired");
    expect(fake.ports).toHaveLength(0);
    await expect(broker.request("status")).rejects.toMatchObject({ code: "unpaired" });
    expect(fake.ports).toHaveLength(0);
  });
});

describe("pairing", () => {
  test("Pair shows the code, then paired stores the new pairing and the connection is ready", async () => {
    fake.server = honest(undefined, { pairing: "wait" });
    await broker.connect(true);
    await until(() => broker.state.phase === "pairing");
    expect(broker.state.code).toBe(CODE);
    expect(fake.ports[0]!.sent).toEqual([{ t: "pair", name: "Chrome extension" }]);
    expect(fake.local.data.clientId).toBeUndefined();

    fake.server = honest();
    broker = new BrokerClient(() => {});
    await broker.connect(true);
    await until(() => broker.state.phase === "ready");
    expect(fake.local.data.clientId).toBe(NEW_CLIENT);
    expect(typeof fake.local.data.secret).toBe("string");
    expect(await broker.request("status")).toEqual({ op: "status" });
    // The new secret never goes back out: the requests carry none.
    expect(JSON.stringify(fake.ports[1]!.requests)).not.toContain(fake.local.data.secret as string);
  });

  test("a later automatic connection opens with the new pairing", async () => {
    fake.server = honest(undefined, { knows: null });
    await broker.connect(true);
    await until(() => broker.state.phase === "ready");
    const secret = fake.local.data.secret as string;
    broker.disconnect();
    fake.server = honest(undefined, { knows: { clientId: NEW_CLIENT, secret } });
    await broker.connect();
    await until(() => broker.state.phase === "ready");
    expect(fake.ports[1]!.sent[0]).toEqual({ t: "open", clientId: NEW_CLIENT, secret });
  });

  test("paired without a code first, or with a malformed secret, is refused and the stored pairing stays", async () => {
    seedCredentials(fake);
    const before = { ...fake.local.data };
    fake.server = scripted((m, p) => m.t === "pair" && p.emit({ t: "paired", clientId: "evil", secret: rand(), status: "unlocked" }));
    await broker.connect(true);
    await until(() => broker.state.phase === "untrusted");
    expect(fake.local.data).toEqual(before);

    fake.server = scripted((m, p) => {
      if (m.t !== "pair") return;
      p.emit({ t: "pairing", code: "654321" });
      p.emit({ t: "paired", clientId: "evil", secret: "short", status: "unlocked" });
    });
    await broker.connect(true);
    await until(() => fake.ports.length === 2 && broker.state.phase === "untrusted");
    expect(fake.local.data).toEqual(before);
  });

  test("a code that is not six digits is refused", async () => {
    fake.server = scripted((m, p) => m.t === "pair" && p.emit({ t: "pairing", code: "12 34" }));
    await broker.connect(true);
    await until(() => broker.state.phase === "untrusted");
  });

  test("cancel while the code is shown tells the helper and shows not paired", async () => {
    fake.server = honest(undefined, { pairing: "wait" });
    await broker.connect(true);
    await until(() => broker.state.phase === "pairing");
    broker.cancelPairing();
    expect(fake.ports[0]!.sent.map((m) => m.t)).toEqual(["pair", "cancel"]);
    expect(broker.state.phase).toBe("unpaired");
    expect(fake.ports[0]!.disconnected).toBe(true);
  });

  test("the answer to the user's Pair stays shown when the popup reconnects by itself", async () => {
    fake.server = honest(undefined, { pairing: "closed" });
    await broker.connect(true);
    await until(() => broker.state.phase === "pairingClosed");
    const announcedBefore = announced.length;
    await broker.connect();
    expect(broker.state.phase).toBe("pairingClosed");
    // Nothing new was announced (the popup redraws on every announcement).
    expect(announced.length).toBe(announcedBefore);
    expect(fake.ports).toHaveLength(1);
  });
});

describe("error codes", () => {
  const cases: Array<[string, Partial<BrokerState>]> = [
    ["pairingClosed", { phase: "pairingClosed" }],
    ["denied", { phase: "denied" }],
    ["busy", { phase: "unpaired", reason: "busy" }],
    ["updateRequired", { phase: "updateRequired" }],
    ["appOutdated", { phase: "appOutdated" }],
    ["appNotRunning", { phase: "appNotRunning" }],
    ["notLocalPass", { phase: "untrusted" }],
    ["locked", { phase: "error", reason: "locked" }],
    ["timeout", { phase: "error", reason: "timeout" }],
  ];

  for (const [code, expected] of cases) {
    test(`pair answered with ${code}`, async () => {
      fake.server = honest(undefined, { pairing: code === "denied" ? "deny" : code === "pairingClosed" ? "closed" : code });
      await broker.connect(true);
      await until(() => broker.state.phase !== "connecting" && broker.state.phase !== "pairing");
      expect(broker.state).toMatchObject(expected);
      expect(fake.ports[0]!.disconnected).toBe(true);
      expect(fake.local.data.secret).toBeUndefined();
    });
  }

  for (const code of ["updateRequired", "appOutdated", "appNotRunning", "notLocalPass", "retryLater"]) {
    test(`open answered with ${code} keeps the stored pairing`, async () => {
      seedCredentials(fake);
      fake.server = scripted((m, p) => m.t === "open" && p.emit({ t: "error", code, message: code }));
      await expect(broker.request("status")).rejects.toBeInstanceOf(BrokerError);
      expect(fake.local.data.secret).toBe(SECRET_TEXT);
      expect(broker.state.reason).toBe(code);
    });
  }

  test("authFailed forgets the stored pairing once and shows not paired, without pairing or looping", async () => {
    seedCredentials(fake);
    fake.server = honest(undefined, { knows: null });
    await expect(broker.request("status")).rejects.toMatchObject({ code: "unpaired" });
    expect(broker.state).toMatchObject({ phase: "unpaired", forgotten: true });
    expect(fake.local.data.clientId).toBeUndefined();
    expect(fake.local.data.secret).toBeUndefined();
    const removes = fake.local.log.filter((l) => l === "remove").length;
    expect(removes).toBe(1);
    // Later attempts open nothing and remove nothing more; nothing asks to pair.
    for (let i = 0; i < 3; i++) await expect(broker.request("status")).rejects.toMatchObject({ code: "unpaired" });
    await broker.connect();
    expect(broker.state).toMatchObject({ phase: "unpaired", forgotten: true });
    expect(fake.ports).toHaveLength(1);
    expect(fake.local.log.filter((l) => l === "remove").length).toBe(1);
    expect(allSent().filter((m) => m.t === "pair")).toEqual([]);
  });

  test("an error for one request after ready keeps the connection", async () => {
    seedCredentials(fake);
    fake.server = honest();
    await broker.request("status");
    fake.ports[0]!.emit({ t: "error", code: "tooLarge", message: "too large" });
    await sleep(10);
    expect(broker.state.phase).toBe("ready");
    expect(await broker.request("status")).toEqual({ op: "status" });
    expect(fake.ports).toHaveLength(1);
  });
});

describe("requests", () => {
  test("a parameter named id or op cannot replace the envelope", async () => {
    seedCredentials(fake);
    fake.server = honest();
    await broker.request("findLogins", { id: 999, op: "searchItems", t: "open", origin: "https://a.example" });
    const sent = fake.ports[0]!.sent[1]!;
    expect(sent.t).toBe("req");
    const body = sent.body as Json;
    expect(body.op).toBe("findLogins");
    expect(body.id).toBe(1);
    expect(body.origin).toBe("https://a.example");
  });

  test("answers for ids nobody asked about, or without a body, are ignored", async () => {
    seedCredentials(fake);
    fake.server = honest();
    await broker.connect();
    await until(() => broker.state.phase === "ready");
    fake.ports[0]!.emit({ t: "res", body: { id: 4242, ok: true, result: "late" } });
    fake.ports[0]!.emit({ t: "res", body: { id: "x", ok: false } });
    fake.ports[0]!.emit({ t: "res" });
    expect(await broker.request("status")).toEqual({ op: "status" });
  });

  test("a request that would not fit the helper's frame is refused before it is sent", async () => {
    seedCredentials(fake);
    fake.server = honest();
    await expect(broker.request("passkeyCreate", { exclude: ["x".repeat(1_100_000)] })).rejects.toMatchObject({ code: "tooLarge" });
    expect(fake.ports[0]!.requests).toEqual([]);
  });

  test("error codes from the app reach the caller unchanged", async () => {
    seedCredentials(fake);
    for (const code of ["tooLarge", "tooMany", "denied"]) {
      fake.server = honest(() => new AppError(code, `m-${code}`));
      broker = new BrokerClient(() => {});
      const error = (await broker.request("status").catch((e: unknown) => e)) as BrokerError;
      expect(error).toBeInstanceOf(BrokerError);
      expect(error.code).toBe(code);
      expect(error.message).toBe(`m-${code}`);
    }
  });
});

describe("recovering", () => {
  test("a connection the app closed (appClosed, then the helper ends) is reopened by the next request", async () => {
    seedCredentials(fake);
    fake.server = honest();
    await broker.request("status");
    fake.ports[0]!.emit({ t: "error", code: "appClosed", message: "LocalPass closed the connection" });
    fake.ports[0]!.serverClose();
    await until(() => broker.state.phase === "disconnected");
    expect(await broker.request("status")).toEqual({ op: "status" });
    expect(fake.ports.length).toBe(2);
  });

  test("a request in flight when the connection drops fails at once, not after the time-out", async () => {
    seedCredentials(fake);
    fake.server = (port) => {
      honest()(port);
      const normal = port.onSend!;
      port.onSend = (m, p) => (m.t === "req" ? p.serverClose() : normal(m, p));
    };
    const started = Date.now();
    await expect(broker.request("status")).rejects.toMatchObject({ code: "disconnected" });
    expect(Date.now() - started).toBeLessThan(1000);
  });

  test("a request sent while the port is gone fails at once", async () => {
    seedCredentials(fake);
    fake.server = honest();
    await broker.request("status");
    fake.ports[0]!.disconnected = true; // closed without a notification yet
    const result = await Promise.race([broker.request("status").then(() => "ok", (e: BrokerError) => e.code), sleep(1500).then(() => "hung")]);
    expect(result).not.toBe("hung");
  });

  test("a client the app forgot while connected: unpaired on a request clears the pairing and does not loop", async () => {
    seedCredentials(fake);
    fake.server = (port) => {
      honest()(port);
      const normal = port.onSend!;
      port.onSend = (m, p) => {
        if (m.t === "req") p.emit({ t: "res", body: { id: (m.body as Json).id, ok: false, error: { code: "unpaired", message: "this browser was removed" } } });
        else normal(m, p);
      };
    };
    await expect(broker.request("findLogins", { origin: "https://a.example" })).rejects.toMatchObject({ code: "unpaired" });
    await until(() => broker.state.phase === "unpaired");
    expect(broker.state.forgotten).toBe(true);
    await until(() => !("secret" in fake.local.data), 1000, "the pairing to be removed");
    await expect(broker.request("status")).rejects.toMatchObject({ code: "unpaired" });
    expect(fake.ports.length).toBe(1);
  });
});
