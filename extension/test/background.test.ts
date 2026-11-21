// The service worker's message handling: who may ask what (V26 reads, popup-only; 8.3b: a content
// script gets no password, signature or save by a message of its own, and no login names), delivering
// a fill only to the page it was checked for (V6), the one-shot "all logins" list that replaces
// per-keystroke searching, and what happens when the app declines (Replace? / Hello).

import { beforeEach, describe, expect, test } from "bun:test";
import { IDBFactory } from "fake-indexeddb";
import { type FakeChrome, FakePort, type Json, installChrome, installToolbar, installWindows, sleep, until } from "./chrome";
import { AppError, type SavedLogin, honestApp, saveLoginAnswer, seedCredentials } from "./fakeapp";

const EXT = "khlgdnhadbjfghhonaohnhdmedgnenlc";
const FILL = { id: "i1", username: "alice", password: "pw", totpCode: null };

let fake: FakeChrome;
let loads = 0;
let requests: Json[] = [];
/** The fill ports the tabs' top documents opened when the popup's Fill asked (`fillConnect`, 9.4a). */
let fillPorts: FakePort[] = [];

/**
 * The content script of a tab's top document answering `fillConnect`: it opens the fill port, which the browser
 * reports with `sender` (by default that tab's top frame at its address), or refuses (`opened: false`).
 */
function documents(sender?: (tab: { id: number; url: string }) => unknown, opened = true) {
  fake.answerTab = (tabId, message) => {
    const m = message as { kind?: string; nonce?: string };
    if (m.kind !== "fillConnect") return undefined;
    const tab = fake.tabs.find((t) => t.id === tabId);
    if (!tab || !opened) return false;
    const port = new FakePort();
    port.name = `fill:${m.nonce}`;
    port.sender = sender ? sender(tab) : page(tab.url, tabId);
    fillPorts.push(port);
    fake.onConnect!(port);
    return true;
  };
}

/** The doFill messages the documents got through their fill ports. */
const delivered = () => fillPorts.flatMap((p) => p.sent);

async function boot(answer?: (request: Json) => unknown, before?: () => void) {
  fake = installChrome();
  requests = [];
  fillPorts = [];
  documents();
  seedCredentials(fake);
  before?.();
  fake.server = honestApp({
    answer: (request) => {
      requests.push(request);
      return answer ? answer(request) : { op: request.op };
    },
  });
  await import(`../src/background/index.ts?${++loads}`);
}

function call(message: unknown, sender: unknown): Promise<{ ok: boolean; data?: any; code?: string; message?: string }> {
  return new Promise((resolve) => fake.onMessage!(message, sender, resolve as (reply: unknown) => void));
}

const popup = { id: EXT, url: `chrome-extension://${EXT}/popup.html` };
const page = (url = "https://a.example/login", tabId = 7) => ({ id: EXT, url, origin: new URL(url).origin, frameId: 0, tab: { id: tabId, url } });

/**
 * What the top page learns from `pendingSave` (only the id, 8.3b), with the user name the worker keeps for the panel
 * read from session storage, so the rules can still be checked.
 */
async function offer(sender: ReturnType<typeof page> = page()): Promise<{ id: string; username: unknown } | null> {
  const reply = await call({ kind: "pendingSave" }, sender);
  if (!reply.data) return null;
  expect(Object.keys(reply.data)).toEqual(["id"]);
  const stored = queueOf(sender.tab.id).find((p) => p.id === reply.data.id);
  return { id: reply.data.id, username: stored?.username };
}

/** The captures waiting in a tab (session storage `pending:<tab>`, oldest first). */
const queueOf = (tabId = 7) => (fake.session.data[`pending:${tabId}`] as Record<string, unknown>[] | undefined) ?? [];

/** A login filled through the popup into tab `tabId` at `url` (what the worker remembers, so the sign-in after it is not offered). */
async function filledFromPopup(url = "https://a.example/login", tabId = 7) {
  fake.tabs = [{ id: tabId, url }];
  expect((await call({ kind: "fillTab", tabId, itemId: "i1", force: false }, popup)).ok).toBe(true);
}

beforeEach(() => {
  requests = [];
});

describe("who may ask", () => {
  test("every popup-only message is refused for a page and answered for the popup", async () => {
    await boot();
    fake.tabs = [{ id: 7, url: "https://a.example/login" }];
    const popupOnly: unknown[] = [
      { kind: "state" },
      { kind: "connect" },
      { kind: "loadLogins" },
      { kind: "cachedLogins" },
      { kind: "fillTab", tabId: 7, itemId: "i1", force: false },
      { kind: "getPrivacy" },
      { kind: "setPrivacy", disableBrowserManager: false },
    ];
    for (const message of popupOnly) {
      const refused = await call(message, page());
      expect(refused, JSON.stringify(message)).toMatchObject({ ok: false, code: "forbidden" });
    }
    expect((await call({ kind: "cachedLogins" }, popup)).ok).toBe(true);
    // Nothing a page asked for reached the app.
    expect(requests).toEqual([]);
  });

  test("a message from another extension is refused", async () => {
    await boot();
    const reply = await call({ kind: "cachedLogins" }, { id: "someotherextension", url: "chrome-extension://someotherextension/x.html" });
    expect(reply).toMatchObject({ ok: false, code: "forbidden" });
  });

  test("storage.local is restricted as soon as the worker starts, before any message", async () => {
    await boot();
    await until(() => fake.local.accessLevel === "TRUSTED_CONTEXTS");
    expect(fake.local.log).toEqual(["setAccessLevel:TRUSTED_CONTEXTS"]);
  });

  test("a page learns the passkey switch from the service worker, after storage is restricted", async () => {
    await boot();
    expect((await call({ kind: "passkeysEnabled" }, page())).data).toBe(true);
    fake.local.data.passkeysEnabled = false;
    expect((await call({ kind: "passkeysEnabled" }, page())).data).toBe(false);
    expect(fake.local.log[0]).toBe("setAccessLevel:TRUSTED_CONTEXTS");
  });

  test("the never-save list is read and written through the restricted area", async () => {
    await boot();
    await call({ kind: "capture", username: "u", password: "p" }, page());
    expect(fake.local.log[0]).toBe("setAccessLevel:TRUSTED_CONTEXTS");
  });
});

describe("Firefox senders (F3, F7)", () => {
  test("a moz-extension:// page is an extension page, not a web page, so it can use the popup-only messages", async () => {
    await boot();
    // Firefox names its own pages moz-extension://; the worker compares with the extension's own base URL.
    (globalThis as unknown as { chrome: typeof chrome }).chrome.runtime.getURL = (path: string) => `moz-extension://abc/${path}`;
    const mozPopup = { id: EXT, url: "moz-extension://abc/popup.html", tab: { id: 1, url: "moz-extension://abc/popup.html" } };
    expect((await call({ kind: "cachedLogins" }, mozPopup)).ok).toBe(true);
    // A web page with the same shape of sender is still refused.
    expect(await call({ kind: "cachedLogins" }, page())).toMatchObject({ ok: false, code: "forbidden" });
  });

  test("a sandboxed frame (sender.origin is the string \"null\" but sender.url is real) is never served", async () => {
    await boot();
    const sandboxed = { id: EXT, url: "https://a.example/frame", origin: "null", frameId: 9, tab: { id: 7, url: "https://a.example/" } };
    for (const message of [{ kind: "findLogins", interactive: true }, { kind: "decide", ref: "r", request: { decision: "chooseLogin" } }]) {
      expect(await call(message, sandboxed), JSON.stringify(message)).toMatchObject({ ok: false, code: "invalid" });
    }
    expect(requests).toEqual([]);
  });
});

describe("decisions are for pages, and only the decision's own UI may read or answer them (8.3b: both builds)", () => {
  const decide = { kind: "decide", ref: "r1", request: { decision: "chooseLogin" } };

  test("a window opens for a page (where the panel cannot), not for the popup, and the window's own messages need its own address", async () => {
    await boot();
    const windows = installWindows();
    // The popup (an extension page) may not ask for a decision on behalf of a site.
    expect(await call(decide, popup)).toMatchObject({ ok: false, code: "forbidden" });
    expect(windows.created).toEqual([]);
    void call(decide, page("https://a.example/login", 7));
    await until(() => windows.created.length === 1);
    const id = new URL(windows.created[0]!.url).searchParams.get("id")!;
    // A page's content script cannot read or answer it, and neither can the popup.
    for (const sender of [page("https://a.example/login", 7), popup]) {
      for (const message of [{ kind: "decisionInfo", id }, { kind: "decisionLogins", id }, { kind: "decisionCandidates", id }, { kind: "decisionUnlock", id }, { kind: "decisionAnswer", id, answer: { action: "fill", itemId: "i1" } }]) {
        expect(await call(message, sender), message.kind).toMatchObject({ ok: false, code: "forbidden" });
      }
    }
    expect(requests).toEqual([]);
    const window = { id: EXT, url: windows.created[0]!.url, tab: { id: 1, windowId: windows.created[0]!.windowId } };
    expect(await call({ kind: "decisionInfo", id }, window)).toMatchObject({ ok: true, data: { decision: "chooseLogin", origin: "https://a.example" } });
  });

  test("an extension page shown in a tab (sender.tab set, extension URL) may not ask for, withdraw or ping a decision", async () => {
    await boot();
    const windows = installWindows();
    const url = `chrome-extension://${EXT}/popup.html`;
    const extensionTab = { id: EXT, url, frameId: 0, tab: { id: 3, url } };
    for (const message of [decide, { kind: "decideCancel", ref: "r1" }, { kind: "decidePing", ref: "r1" }]) {
      expect(await call(message, extensionTab), message.kind).toMatchObject({ ok: false, code: "forbidden" });
    }
    expect(windows.created).toEqual([]);
    expect(requests).toEqual([]);
  });
});

describe("what a content script may no longer ask by itself (8.3b)", () => {
  const LOGINS = [{ id: "i1", title: "Bank of Alice", username: "alice@a.example" }];
  const closed: { kind: string; [key: string]: unknown }[] = [
    { kind: "fill", itemId: "i1" },
    { kind: "savePending", id: "x" },
    { kind: "dismissPending", id: "x", never: true },
    { kind: "passkeyCandidates", rpId: "a.example", allow: [] },
    { kind: "passkeyCreate", request: { rpId: "a.example", rpName: "A", userHandle: "AA", userName: "u", userDisplayName: "U", challenge: "AAAA", algorithms: [-7], exclude: [], uv: "preferred" } },
    { kind: "passkeyAssert", itemId: "k1", rpId: "a.example", challenge: "AAAA", uv: "preferred" },
    { kind: "generate" },
    { kind: "unlock" },
  ];

  for (const message of closed) {
    test(`\`${message.kind}\` from a page is refused, and the app is not asked`, async () => {
      await boot((request) => (request.op === "fillLogin" ? FILL : request.op === "generatePassword" ? { password: "Zx9" } : { op: request.op }));
      await call({ kind: "capture", username: "alice", password: "typed-pw" }, page());
      // The real id, so a refusal cannot hide behind "nothing to save".
      if ("id" in message) message.id = queueOf(7).at(-1)!.id as string;
      const before = JSON.stringify(fake.session.data);
      expect(await call(message, page()), message.kind).toMatchObject({ ok: false, code: "forbidden" });
      expect(requests).toEqual([]);
      expect(JSON.stringify(fake.session.data)).toBe(before);
      expect(fake.local.data.neverSave).toBeUndefined();
    });
  }

  test("only `unlock` is still there, for the popup; the others are gone for everyone", async () => {
    await boot();
    expect((await call({ kind: "unlock" }, popup)).ok).toBe(true);
    expect(requests.map((r) => r.op)).toEqual(["unlock"]);
    for (const message of closed.filter((m) => m.kind !== "unlock")) {
      expect(await call(message, popup), message.kind).toMatchObject({ ok: false, code: "forbidden" });
    }
    expect(await call({ kind: "nonsense" }, page())).toMatchObject({ ok: false, code: "forbidden" });
    expect(requests.map((r) => r.op)).toEqual(["unlock"]);
  });

  test("findLogins tells a page's content script whether there is something to offer, never titles or user names", async () => {
    await boot((request) => (request.op === "findLogins" ? LOGINS : {}));
    const reply = await call({ kind: "findLogins", interactive: true }, page());
    expect(reply).toEqual({ ok: true, data: { status: "ok", hasLogins: true } });
    expect(JSON.stringify(reply)).not.toContain("alice");
    await boot((request) => (request.op === "findLogins" ? [] : {}));
    expect((await call({ kind: "findLogins", interactive: true }, page())).data).toEqual({ status: "ok", hasLogins: false });
  });

  test("pendingSave hands the page only the capture's id: no user name, site or update flag", async () => {
    await boot();
    await call({ kind: "capture", username: "alice@a.example", password: "typed-pw" }, page());
    const reply = await call({ kind: "pendingSave" }, page());
    expect(Object.keys(reply.data)).toEqual(["id"]);
    expect(JSON.stringify(reply)).not.toMatch(/alice|a\.example|typed-pw/);
  });
});

describe("captured sign-ins (RA-3)", () => {
  test("a page cannot make the worker store a huge or non-text value", async () => {
    await boot();
    const sender = page("https://a.example/login");
    await call({ kind: "capture", username: "alice", password: "x".repeat(5_000_000) }, sender);
    await call({ kind: "capture", username: "u".repeat(5_000), password: "pw" }, sender);
    await call({ kind: "capture", username: 5, password: { toString: "x" } }, sender);
    expect((await offer(sender))).toBeNull();
    expect(Object.keys(fake.session.data).filter((k) => k.startsWith("pending:"))).toEqual([]);
    await call({ kind: "capture", username: "alice", password: "ok-pw" }, sender);
    expect((await offer(sender))!.username).toBe("alice");
  });
});

describe("fillTab (V6)", () => {
  test("a fill is dropped when the tab went to another site while LocalPass was asking", async () => {
    await boot((request) => {
      if (request.op !== "fillLogin") return {};
      fake.tabs[0]!.url = "https://evil.example/phish"; // the user navigated during the unlock
      return FILL;
    });
    fake.tabs = [{ id: 5, url: "https://a.example/login" }];
    const reply = await call({ kind: "fillTab", tabId: 5, itemId: "i1", force: false }, popup);
    expect(reply).toMatchObject({ ok: false, code: "changed" });
    expect(delivered()).toEqual([]);
    expect(fake.session.data["filled:5"]).toBeUndefined();
  });

  test("a fill is dropped when the tab is gone", async () => {
    await boot((request) => {
      if (request.op !== "fillLogin") return {};
      fake.tabs.length = 0;
      return FILL;
    });
    fake.tabs = [{ id: 5, url: "https://a.example/login" }];
    const reply = await call({ kind: "fillTab", tabId: 5, itemId: "i1", force: false }, popup);
    expect(reply.ok).toBe(false);
    expect(delivered()).toEqual([]);
  });

  test("the fill goes to the top frame of the same site, with the site it was checked for", async () => {
    await boot((request) => {
      if (request.op !== "fillLogin") return {};
      fake.tabs[0]!.url = "https://a.example/next"; // same site, another address of the same document (history.pushState): still fine
      return FILL;
    });
    fake.tabs = [{ id: 5, url: "https://a.example/login" }];
    const reply = await call({ kind: "fillTab", tabId: 5, itemId: "i1", force: true }, popup);
    expect(reply.ok).toBe(true);
    // The tab's top frame is only asked to open its port; the password goes through that port.
    expect(fake.sentToTabs).toHaveLength(1);
    expect(fake.sentToTabs[0]).toMatchObject({ tabId: 5, options: { frameId: 0 }, message: { kind: "fillConnect" } });
    expect(JSON.stringify(fake.sentToTabs)).not.toContain("pw");
    expect(delivered()).toEqual([{ kind: "doFill", origin: "https://a.example", fill: FILL }]);
    expect(requests.find((r) => r.op === "fillLogin")).toMatchObject({ origin: "https://a.example", force: true });
  });

  test("a page the extension can't fill is refused before anybody is asked", async () => {
    await boot();
    fake.tabs = [{ id: 5, url: "about:blank" }];
    const reply = await call({ kind: "fillTab", tabId: 5, itemId: "i1", force: false }, popup);
    expect(reply).toMatchObject({ ok: false, code: "invalid" });
    expect(requests).toEqual([]);
  });
});

describe("the popup's Fill goes only to the document that asked (M-2, 9.4a)", () => {
  const fillLogin = () => requests.filter((r) => r.op === "fillLogin");

  test("a sandboxed top document (sender.origin \"null\", its address the site's) is refused before the app is asked", async () => {
    await boot((request) => (request.op === "fillLogin" ? FILL : {}));
    documents((tab) => ({ ...page(tab.url, tab.id), origin: "null" }));
    fake.tabs = [{ id: 5, url: "https://a.example/upload/1" }];
    const reply = await call({ kind: "fillTab", tabId: 5, itemId: "i1", force: false }, popup);
    expect(reply).toMatchObject({ ok: false, code: "invalid" });
    expect(fillLogin()).toEqual([]);
    expect(delivered()).toEqual([]);
    expect(fillPorts[0]!.disconnected).toBe(true);
  });

  test("a port from another frame, another tab, another site or an extension page is refused", async () => {
    const senders: Array<(tab: { id: number; url: string }) => unknown> = [
      (tab) => ({ ...page(tab.url, tab.id), frameId: 3 }),
      (tab) => page(tab.url, tab.id + 1),
      (tab) => page("https://evil.example/", tab.id),
      (tab) => ({ id: EXT, url: `chrome-extension://${EXT}/popup.html`, origin: `chrome-extension://${EXT}`, frameId: 0, tab: { id: tab.id, url: tab.url } }),
      (tab) => ({ ...page(tab.url, tab.id), id: "someotherextension" }),
    ];
    for (const sender of senders) {
      await boot((request) => (request.op === "fillLogin" ? FILL : {}));
      documents(sender);
      fake.tabs = [{ id: 5, url: "https://a.example/login" }];
      const reply = await call({ kind: "fillTab", tabId: 5, itemId: "i1", force: false }, popup);
      expect(reply, String(sender)).toMatchObject({ ok: false, code: "invalid" });
      expect(fillLogin()).toEqual([]);
      expect(delivered()).toEqual([]);
    }
  });

  test("a document that refuses (a frame, a sandboxed page) or has no content script is not waited for", async () => {
    for (const refuse of [() => documents(undefined, false), () => (fake.answerTab = () => Promise.reject(new Error("Receiving end does not exist.")))]) {
      await boot((request) => (request.op === "fillLogin" ? FILL : {}));
      refuse();
      fake.tabs = [{ id: 5, url: "https://a.example/login" }];
      const start = Date.now();
      const reply = await call({ kind: "fillTab", tabId: 5, itemId: "i1", force: false }, popup);
      expect(reply).toMatchObject({ ok: false, code: "invalid" });
      expect(Date.now() - start).toBeLessThan(1000);
      expect(fillLogin()).toEqual([]);
    }
  });

  test("a navigation or a closed tab during the wait for the app (its document's port ends) delivers nothing", async () => {
    await boot((request) => {
      if (request.op !== "fillLogin") return {};
      fillPorts[0]!.serverClose(); // the document went: same site, same address shown, but another document
      return FILL;
    });
    fake.tabs = [{ id: 5, url: "https://a.example/login" }];
    const reply = await call({ kind: "fillTab", tabId: 5, itemId: "i1", force: false }, popup);
    expect(reply).toMatchObject({ ok: false, code: "changed" });
    expect(fillLogin()).toHaveLength(1);
    expect(delivered()).toEqual([]);
    expect(fake.session.data["filled:5"]).toBeUndefined();
  });

  test("only the port asked for is heard: an unknown or used nonce gets nothing", async () => {
    await boot((request) => (request.op === "fillLogin" ? FILL : {}));
    fake.tabs = [{ id: 5, url: "https://a.example/login" }];
    expect((await call({ kind: "fillTab", tabId: 5, itemId: "i1", force: false }, popup)).ok).toBe(true);
    for (const name of [fillPorts[0]!.name, "fill:00000000-0000-4000-8000-000000000000"]) {
      const port = new FakePort();
      port.name = name;
      port.sender = page("https://a.example/login", 5);
      fake.onConnect!(port);
      expect(port.disconnected).toBe(true);
      expect(port.sent).toEqual([]);
    }
    expect(fillLogin()).toHaveLength(1);
  });

  test("the normal popup fill still fills: one port, one delivery, remembered for the sign-in after it", async () => {
    await boot((request) => (request.op === "fillLogin" ? FILL : {}));
    fake.tabs = [{ id: 5, url: "https://a.example/login" }];
    expect((await call({ kind: "fillTab", tabId: 5, itemId: "i1", force: false }, popup)).ok).toBe(true);
    expect(fillPorts).toHaveLength(1);
    expect(delivered()).toEqual([{ kind: "doFill", origin: "https://a.example", fill: FILL }]);
    expect(fake.session.data["filled:5"]).toBeDefined();
  });
});

describe("popup-only messages need the popup page itself (L-17, 9.4a)", () => {
  const base = `chrome-extension://${EXT}/`;
  test("another extension page, a lookalike address, or the popup in a frame is refused", async () => {
    await boot();
    const senders = [
      { id: EXT, url: `${base}decide.html?id=x` },
      { id: EXT, url: `${base}popup.html#x` },
      { id: EXT, url: `${base}popup.html?from=panelx` },
      { id: EXT, url: `${base}popup.htmlx` },
      { id: EXT, url: `${base}sub/popup.html` },
      { id: EXT },
      // The popup page inside a frame (of a tab, or of no tab at all).
      { id: EXT, url: `${base}popup.html`, frameId: 2, tab: { id: 3, url: "https://a.example/" } },
      { id: EXT, url: `${base}popup.html`, frameId: 0 },
    ];
    for (const sender of senders) {
      expect(await call({ kind: "cachedLogins" }, sender), JSON.stringify(sender)).toMatchObject({ ok: false, code: "forbidden" });
    }
    expect(requests).toEqual([]);
  });

  test("the toolbar popup, the popup a panel turned into, and the popup page as its own tab's page are answered", async () => {
    await boot();
    for (const sender of [
      popup,
      { id: EXT, url: `${base}popup.html?from=panel` },
      { id: EXT, url: `${base}popup.html`, frameId: 0, tab: { id: 3, url: `${base}popup.html` } },
    ]) {
      expect((await call({ kind: "cachedLogins" }, sender)).ok, JSON.stringify(sender)).toBe(true);
    }
  });
});

describe("the list of all logins", () => {
  const ITEMS = [{ id: "i1", kind: "login", title: "Shop", subtitle: "alice", url: null, favorite: false, hasPassword: true, hasTotp: false, trashed: false }];

  test("one explicit action asks for up to 200 logins once; the popup reuses the answer for a short time", async () => {
    await boot((request) => (request.op === "searchItems" ? ITEMS : {}));
    expect((await call({ kind: "cachedLogins" }, popup)).data).toBeNull();
    const loaded = await call({ kind: "loadLogins" }, popup);
    expect(loaded.data).toEqual(ITEMS);
    const searches = requests.filter((r) => r.op === "searchItems");
    expect(searches).toHaveLength(1);
    expect(searches[0]).toMatchObject({ query: "", limit: 200 });
    // Reopening the popup (it closes when Windows Hello takes the focus) shows the list again
    // without another prompt.
    expect((await call({ kind: "cachedLogins" }, popup)).data).toEqual(ITEMS);
    expect(requests.filter((r) => r.op === "searchItems")).toHaveLength(1);
  });

  test("the list is not kept for long", async () => {
    await boot((request) => (request.op === "searchItems" ? ITEMS : {}));
    await call({ kind: "loadLogins" }, popup);
    const cached = fake.session.data["logins:all"] as { at: number };
    cached.at -= 10 * 60_000;
    expect((await call({ kind: "cachedLogins" }, popup)).data).toBeNull();
  });

  test("a declined Hello is an ordinary `denied` answer and keeps nothing", async () => {
    await boot((request) => (request.op === "searchItems" ? new AppError("denied", "The request was not approved") : {}));
    const reply = await call({ kind: "loadLogins" }, popup);
    expect(reply).toMatchObject({ ok: false, code: "denied" });
    expect(fake.session.data["logins:all"]).toBeUndefined();
  });
});

describe("saving a login (through the decision, the only way since 8.3b)", () => {
  /** A capture offered in the decision window (the fake browser has no toolbar panel); `save()` is the window's Save. */
  async function offeredInWindow() {
    const windows = installWindows();
    const sender = page("https://a.example/login");
    await call({ kind: "capture", username: "alice", password: "new-pw" }, sender);
    const { id } = (await offer(sender))!;
    const outcome = call({ kind: "decide", ref: "r", request: { decision: "saveLogin", id } }, sender);
    await until(() => windows.created.length === 1);
    const w = windows.created[0]!;
    const decision = new URL(w.url).searchParams.get("id")!;
    const save = () => call({ kind: "decisionAnswer", id: decision, answer: { action: "save" } }, { id: EXT, url: w.url, tab: { id: 1, windowId: w.windowId } });
    return { outcome, save };
  }

  test("declining the Replace? dialog says so, forgets the password and is never retried", async () => {
    await boot((request) => (request.op === "saveLogin" ? new AppError("denied", "You chose not to replace what is saved in LocalPass") : {}));
    const { outcome, save } = await offeredInWindow();
    expect(await save()).toMatchObject({ ok: true, data: { message: "You chose not to replace the saved password. Nothing was changed." } });
    expect(await outcome).toMatchObject({ ok: true, data: { status: "declined" } });
    expect(requests.filter((r) => r.op === "saveLogin")).toHaveLength(1);
    expect(Object.keys(fake.session.data).filter((k) => k.startsWith("pending:"))).toEqual([]);
    // A second click finds nothing to save.
    expect(await save()).toMatchObject({ ok: false, code: "notFound" });
    expect(requests.filter((r) => r.op === "saveLogin")).toHaveLength(1);
  });

  test("other failures keep the capture so the user can try again", async () => {
    await boot((request) => (request.op === "saveLogin" ? new AppError("tooMany", "busy") : {}));
    const { save } = await offeredInWindow();
    expect(await save()).toMatchObject({ ok: false, code: "tooMany" });
    expect(Object.keys(fake.session.data).some((k) => k.startsWith("pending:"))).toBe(true);
  });
});

describe("answers for pages", () => {
  test("busy and too-large answers reach the badge as a status, not an exception", async () => {
    await boot((request) => (request.op === "findLogins" ? new AppError("tooMany", "busy") : {}));
    const reply = await call({ kind: "findLogins", interactive: true }, page());
    expect(reply).toMatchObject({ ok: true, data: { status: "tooMany", hasLogins: false } });
  });
});

// ---- saving: what LocalPass filled is not offered (8.2, L-13), everything else is offered alike (L-14) ----

/** The app with these logins saved: `saveLogin` answers from them (created, updated, unchanged), fills give FILL. */
function savedLogins(saved: SavedLogin[]) {
  const save = saveLoginAnswer(saved);
  return (request: Json) => (request.op === "fillLogin" ? FILL : request.op === "saveLogin" ? save(request) : {});
}

const pendingKeys = () => Object.keys(fake.session.data).filter((k) => k.startsWith("pending:"));
const checks = () => requests.filter((r) => r.op === "checkLogin");
/** A content script's frame in the document `documentId` (Chrome reports it; Firefox does not). */
const inDocument = (documentId: string, url = "https://a.example/login", tabId = 7) => ({ ...page(url, tabId), documentId });

describe("a sign-in LocalPass filled is not offered (8.2)", () => {
  async function filled(sender = page("https://a.example/login")) {
    await filledFromPopup(sender.tab.url, sender.tab.id);
    return sender;
  }

  test("the password step of a two-step sign-in (no user name box) is not offered", async () => {
    await boot((request) => (request.op === "fillLogin" ? FILL : new AppError("unsupported", "unknown request")));
    const sender = await filled();
    await call({ kind: "capture", username: "", password: "pw" }, sender);
    await call({ kind: "capture", username: "   ", password: "pw" }, page("https://a.example/next"));
    expect(pendingKeys()).toEqual([]);
    expect((await offer(sender))).toBeNull();
  });

  test("the user name may differ in case and surrounding spaces, as the app compares them", async () => {
    await boot((request) => (request.op === "fillLogin" ? FILL : new AppError("unsupported", "unknown request")));
    const sender = await filled();
    for (const username of ["Alice", " alice ", "ALICE\t"]) await call({ kind: "capture", username, password: "pw" }, sender);
    expect(pendingKeys()).toEqual([]);
  });

  test("another account, or another password, is still captured", async () => {
    await boot((request) => (request.op === "fillLogin" ? FILL : new AppError("unsupported", "unknown request")));
    const sender = await filled();
    await call({ kind: "capture", username: "bob", password: "pw" }, sender);
    expect((await offer(sender))!.username).toBe("bob");
    await call({ kind: "capture", username: "", password: "typed-new" }, sender);
    expect((await offer(sender))!.username).toBe("");
  });

  test("a fill from the popup counts too", async () => {
    await boot((request) => (request.op === "fillLogin" ? FILL : new AppError("unsupported", "unknown request")));
    fake.tabs = [{ id: 7, url: "https://a.example/login" }];
    expect((await call({ kind: "fillTab", tabId: 7, itemId: "i1", force: false }, popup)).ok).toBe(true);
    await call({ kind: "capture", username: "", password: "pw" }, page("https://a.example/login", 7));
    await call({ kind: "capture", username: "Alice", password: "pw" }, page("https://a.example/login", 7));
    expect(pendingKeys()).toEqual([]);
  });
});

describe("a remembered fill is bound to its site, document and lifetime (L-13, 9.4b-1)", () => {
  const fills = () => boot((request) => (request.op === "fillLogin" ? FILL : new AppError("unsupported", "unknown request")));
  /** The browser reports a navigation of tab 7 to `url`. */
  const navigate = (url: string, tabId = 7) => {
    fake.tabs = [{ id: tabId, url }];
    for (const f of fake.tabUpdated) f(tabId, { url, status: "loading" });
  };

  test("a fill on site A, then the same tab on site B: B's sign-in with that password is offered, and A's fill is forgotten", async () => {
    await fills();
    await filledFromPopup("https://a.example/login");
    expect(fake.session.data["filled:7"]).toBeDefined();
    navigate("https://b.example/login");
    await until(() => fake.session.data["filled:7"] === undefined);
    for (const username of ["alice", ""]) {
      await call({ kind: "capture", username, password: "pw" }, page("https://b.example/login"));
      expect((await offer(page("https://b.example/login"))), username).toMatchObject({ username });
    }
    // Back on A: the fill was forgotten, so A's sign-in is offered too.
    await call({ kind: "capture", username: "alice", password: "pw" }, page("https://a.example/login"));
    expect((await offer(page()))).toMatchObject({ username: "alice" });
  });

  test("a capture from site B that arrives before the browser reports the navigation is never compared with A's fill", async () => {
    await fills();
    await filledFromPopup("https://a.example/login");
    // The tab already shows B, the remembered fill is still there: B's own frame origin is what counts.
    await call({ kind: "capture", username: "", password: "pw" }, page("https://b.example/login"));
    expect((await offer(page("https://b.example/login")))).toMatchObject({ username: "" });
    // A's own filled page, a moment later, is still recognised: B's capture stays the one offered.
    await call({ kind: "capture", username: "alice", password: "pw" }, page("https://a.example/login"));
    expect(queueOf(7)).toMatchObject([{ origin: "https://b.example", username: "" }]);
  });

  test("another address of the same site keeps the fill (a redirect or the next step of a sign-in)", async () => {
    await fills();
    await filledFromPopup("https://a.example/login");
    navigate("https://a.example/challenge");
    await sleep(10);
    await call({ kind: "capture", username: "", password: "pw" }, page("https://a.example/challenge"));
    expect(pendingKeys()).toEqual([]);
  });

  test("after its lifetime (3 minutes) the sign-in on site A is offered, and the record is gone", async () => {
    await fills();
    await filledFromPopup("https://a.example/login");
    (fake.session.data["filled:7"] as { at: number }).at -= 3 * 60_000 + 1000;
    await call({ kind: "capture", username: "alice", password: "pw" }, page());
    expect((await offer(page()))).toMatchObject({ username: "alice" });
    expect(fake.session.data["filled:7"]).toBeUndefined();
    // Just inside the lifetime it is still dropped.
    delete fake.session.data["pending:7"];
    await filledFromPopup("https://a.example/login");
    (fake.session.data["filled:7"] as { at: number }).at -= 3 * 60_000 - 5000;
    await call({ kind: "capture", username: "alice", password: "pw" }, page());
    expect(pendingKeys()).toEqual([]);
  });

  test("Chrome: only the very document that was filled; another document of the site with a user name is offered", async () => {
    await fills();
    documents((tab) => inDocument("doc-1", tab.url, tab.id));
    fake.tabs = [{ id: 7, url: "https://a.example/login" }];
    expect((await call({ kind: "fillTab", tabId: 7, itemId: "i1", force: false }, popup)).ok).toBe(true);
    expect(fake.session.data["filled:7"]).toMatchObject({ origin: "https://a.example", documentId: "doc-1" });
    // The filled document's sign-in is dropped.
    await call({ kind: "capture", username: "alice", password: "pw" }, inDocument("doc-1"));
    expect(pendingKeys()).toEqual([]);
    // A password-only step on the next page of the same site still is (the account was the step before's).
    await call({ kind: "capture", username: "", password: "pw" }, inDocument("doc-2", "https://a.example/challenge"));
    expect(pendingKeys()).toEqual([]);
    // Another document of the site with a user name and that password: offered. So is one with no document id.
    await call({ kind: "capture", username: "alice", password: "pw" }, inDocument("doc-2"));
    expect((await offer(inDocument("doc-2")))).toMatchObject({ username: "alice" });
    await call({ kind: "capture", username: "alice", password: "pw" }, page());
    expect((await offer(page()))).toMatchObject({ username: "alice" });
  });

  test("a fill picked in the decision panel is remembered for the asking frame's site and document", async () => {
    await fills();
    const windows = installWindows();
    const sender = inDocument("doc-9");
    fake.tabs = [{ id: 7, url: "https://a.example/login", windowId: 1, active: true } as never];
    const outcome = call({ kind: "decide", ref: "r", request: { decision: "chooseLogin" } }, sender);
    await until(() => windows.created.length === 1);
    const w = windows.created[0]!;
    const decision = new URL(w.url).searchParams.get("id")!;
    const answer = await call({ kind: "decisionAnswer", id: decision, answer: { action: "fill", itemId: "i1" } }, { id: EXT, url: w.url, tab: { id: 1, windowId: w.windowId } });
    expect(answer.ok).toBe(true);
    expect((await outcome).data).toEqual({ fill: FILL });
    expect(fake.session.data["filled:7"]).toMatchObject({ origin: "https://a.example", documentId: "doc-9" });
    await call({ kind: "capture", username: "alice", password: "pw" }, sender);
    expect(pendingKeys()).toEqual([]);
  });

  test("the record holds no password and no plain hash: an HMAC under a random key of its own", async () => {
    await fills();
    await filledFromPopup("https://a.example/login");
    const first = { ...(fake.session.data["filled:7"] as Record<string, unknown>) };
    const plainHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("pw")));
    const hex = Array.from(plainHash, (b) => b.toString(16).padStart(2, "0")).join("");
    const text = JSON.stringify(first);
    expect(text).not.toContain('"pw"');
    expect(text).not.toContain(hex);
    expect(Object.keys(first).sort()).toEqual(["at", "key", "mac", "origin", "username"]);
    await filledFromPopup("https://a.example/login");
    const second = fake.session.data["filled:7"] as Record<string, unknown>;
    expect(second.key).not.toBe(first.key);
    expect(second.mac).not.toBe(first.mac);
  });
});

describe("the account name of a two-step sign-in (8.2)", () => {
  test("a password-only capture takes the name sent on the step before, on the same site", async () => {
    await boot();
    await call({ kind: "seenUser", username: "carol" }, page("https://a.example/identifier"));
    await call({ kind: "capture", username: "", password: "typed" }, page("https://a.example/challenge"));
    expect((await offer(page("https://a.example/challenge")))).toMatchObject({ username: "carol" });
    // A box that has a user name keeps its own.
    await call({ kind: "capture", username: "dave", password: "typed2" }, page("https://a.example/login"));
    expect((await offer(page()))).toMatchObject({ username: "dave" });
  });

  test("another site, another tab, or an old name is not used", async () => {
    await boot();
    await call({ kind: "seenUser", username: "carol" }, page("https://a.example/identifier", 7));
    await call({ kind: "capture", username: "", password: "typed" }, page("https://b.example/login", 7));
    expect((await offer(page("https://b.example/login", 7)))).toMatchObject({ username: "" });
    await call({ kind: "capture", username: "", password: "typed" }, page("https://a.example/login", 8));
    expect((await offer(page("https://a.example/login", 8)))).toMatchObject({ username: "" });
    (fake.session.data["seenUser:7"] as { at: number }).at -= 5 * 60_000 + 1000;
    await call({ kind: "capture", username: "", password: "typed-again" }, page("https://a.example/login", 7));
    expect((await offer(page("https://a.example/login", 7)))).toMatchObject({ username: "" });
  });

  test("what a page reports is checked like a capture, and never comes from the popup", async () => {
    await boot();
    for (const username of ["", "   ", "u".repeat(5_000), 5, { toString: "x" }, null]) {
      await call({ kind: "seenUser", username }, page());
    }
    await call({ kind: "seenUser", username: "eve" }, popup);
    expect(Object.keys(fake.session.data).filter((k) => k.startsWith("seenUser:"))).toEqual([]);
    expect(requests).toEqual([]);
  });

  test("the password step after a filled first step is not offered", async () => {
    await boot((request) => (request.op === "fillLogin" ? FILL : new AppError("unsupported", "unknown request")));
    await filledFromPopup("https://a.example/identifier");
    await call({ kind: "seenUser", username: "alice" }, page("https://a.example/identifier"));
    await call({ kind: "capture", username: "", password: "pw" }, page("https://a.example/challenge"));
    expect(pendingKeys()).toEqual([]);
  });
});

describe("no answer from the app before the user's Save (L-14, 9.4b-1)", () => {
  const SAVED = [{ origin: "https://a.example", username: "Alice", password: "old-pw" }];
  /** A new login, the saved one unchanged, a changed password, and a page's guesses (also with the user's click). */
  const CASES = [
    { what: "new", username: "bob", password: "pw" },
    { what: "unchanged", username: " alice", password: "old-pw" },
    { what: "update", username: "alice", password: "new-pw" },
    { what: "guess", username: "alice", password: "guess-1" },
  ];

  async function connected(answer: (request: Json) => unknown) {
    await boot(answer);
    // Opening the popup connects a paired browser (the popup's Connect is only Pair since 9.3c-2).
    fake.tabs = [{ id: 7, url: "https://a.example/login" }];
    expect((await call({ kind: "state" }, popup)).ok).toBe(true);
    await until(() => fake.ports.length === 1 && fake.ports[0]!.sent.some((m) => m.t === "open"));
    await sleep(10);
  }

  /** What the page, its content script and the panel learn before Save, with the app's requests while it happened. */
  async function preConsent(username: string, password: string, byUser: unknown) {
    const before = requests.length;
    const capture = await call({ kind: "capture", username, password, byUser }, page());
    const start = Date.now();
    const replies = [await call({ kind: "pendingSave" }, page()), await call({ kind: "pendingSave" }, page("https://a.example/home"))];
    const took = Date.now() - start;
    const stored = queueOf(7).at(-1);
    return {
      capture,
      // The id is random per capture; its shape is what a page sees.
      replies: replies.map((r) => ({ ok: r.ok, keys: Object.keys(r.data ?? {}), id: typeof r.data?.id })),
      stored: Object.keys(stored ?? {}).sort(),
      asked: requests.slice(before),
      took,
    };
  }

  test("new, unchanged, changed and guessed logins give the same reply, the same stored offer, and the app is not asked", async () => {
    for (const byUser of [true, false, undefined]) {
      const seen: unknown[] = [];
      for (const c of CASES) {
        await connected(savedLogins(SAVED));
        const result = await preConsent(c.username, c.password, byUser);
        expect(result.asked, `${c.what} ${byUser}`).toEqual([]);
        expect(checks()).toEqual([]);
        expect(result.took, `${c.what} ${byUser}`).toBeLessThan(200);
        const { took: _took, ...same } = result;
        seen.push(same);
      }
      for (const s of seen) expect(s).toEqual(seen[0]);
      expect(seen[0]).toMatchObject({ capture: { ok: true }, replies: [{ ok: true, keys: ["id"], id: "string" }, { ok: true, keys: ["id"], id: "string" }] });
      expect((seen[0] as { stored: string[] }).stored).toEqual(["at", "id", "origin", "password", "tabId", "username"]);
    }
  });

  /** A capture offered in the decision window (the fake browser has no toolbar panel): what the window learns, and its Save. */
  async function offeredInWindow(username: string, password: string) {
    const windows = installWindows();
    const sender = page("https://a.example/login");
    await call({ kind: "capture", username, password, byUser: true }, sender);
    const { id } = (await offer(sender))!;
    const outcome = call({ kind: "decide", ref: "r", request: { decision: "saveLogin", id } }, sender);
    await until(() => windows.created.length === 1);
    const w = windows.created[0]!;
    const decision = new URL(w.url).searchParams.get("id")!;
    const ui = { id: EXT, url: w.url, tab: { id: 1, windowId: w.windowId } };
    const info = await call({ kind: "decisionInfo", id: decision }, ui);
    const save = () => call({ kind: "decisionAnswer", id: decision, answer: { action: "save" } }, ui);
    return { outcome, info, save };
  }

  test("the panel shows the same offer for each; after Save it says what the app did (already saved, updated, saved)", async () => {
    const infos: unknown[] = [];
    for (const [c, message, status] of [
      [CASES[0]!, "Saved to LocalPass.", "created"],
      [CASES[1]!, "Already saved.", "unchanged"],
      [CASES[2]!, "Password updated in LocalPass.", "updated"],
    ] as const) {
      await connected(savedLogins(SAVED));
      const { outcome, info, save } = await offeredInWindow(c.username, c.password);
      expect(info.ok).toBe(true);
      const { username: _u, ...shape } = info.data as Record<string, unknown>;
      infos.push(shape);
      expect(requests.filter((r) => r.op === "saveLogin")).toEqual([]);
      expect(await save(), c.what).toMatchObject({ ok: true, data: { message } });
      expect(await outcome).toMatchObject({ ok: true, data: { status } });
      expect(requests.filter((r) => r.op === "saveLogin")).toEqual([expect.objectContaining({ origin: "https://a.example", username: c.username, password: c.password })]);
      expect(checks()).toEqual([]);
    }
    for (const i of infos) expect(i).toEqual(infos[0]);
    expect("update" in (infos[0] as object)).toBe(false);
  });

  test("Firefox: the same reply for each, and the app is not asked", async () => {
    const flag = globalThis as unknown as { __FIREFOX__: boolean; indexedDB: unknown };
    const savedIdb = flag.indexedDB;
    try {
      const seen: unknown[] = [];
      for (const c of CASES) {
        // Connected as the Chrome build (the test's credentials are in storage.local), then the
        // worker behaves as the Firefox build, whose never-save list is in IndexedDB.
        await connected(savedLogins(SAVED));
        flag.__FIREFOX__ = true;
        flag.indexedDB = new IDBFactory();
        const { took: _took, ...same } = await preConsent(c.username, c.password, true);
        expect(same.asked, c.what).toEqual([]);
        seen.push(same);
        flag.__FIREFOX__ = false;
      }
      for (const s of seen) expect(s).toEqual(seen[0]);
    } finally {
      flag.__FIREFOX__ = false;
      flag.indexedDB = savedIdb;
    }
  });
});

describe("a sign-in the user sent may connect; a page load never does (8.2)", () => {
  const SAVED = [{ origin: "https://a.example", username: "alice", password: "old-pw" }];
  const pairs = () => fake.ports.flatMap((p) => p.sent).filter((m) => m.t === "pair");

  test("(a) a user-sent capture with no connection connects, and is offered without asking the app", async () => {
    await boot(savedLogins(SAVED));
    await call({ kind: "capture", username: "alice", password: "old-pw", byUser: true }, page());
    expect(fake.ports).toHaveLength(1);
    expect((await offer(page()))).toMatchObject({ username: "alice" });
    await sleep(20);
    expect(requests).toEqual([]);
    expect(pairs()).toEqual([]);
  });

  test("(b) a capture that is not marked as sent by the user never connects", async () => {
    for (const byUser of [false, undefined, "true", 1]) {
      await boot(savedLogins(SAVED));
      await call({ kind: "capture", username: "alice", password: "old-pw", byUser }, page());
      expect((await offer(page())), String(byUser)).toMatchObject({ username: "alice" });
      expect(fake.ports, String(byUser)).toHaveLength(0);
      expect(requests).toEqual([]);
    }
  });

  test("(c) asking for a pending save never connects", async () => {
    await boot(savedLogins(SAVED));
    expect((await offer(page()))).toBeNull();
    await call({ kind: "capture", username: "alice", password: "old-pw" }, page());
    for (let i = 0; i < 3; i++) await call({ kind: "pendingSave" }, page());
    expect(fake.ports).toHaveLength(0);
  });

  test("(d) a capture that is dropped (what LocalPass filled, or a never-save site) does not connect", async () => {
    await boot(savedLogins(SAVED));
    await filledFromPopup();
    fake.ports[0]!.serverClose(); // the app went away (or the worker lost its connection)
    await until(() => fake.ports.length === 1);
    await call({ kind: "capture", username: "", password: "pw", byUser: true }, page());
    await call({ kind: "capture", username: "Alice", password: "pw", byUser: true }, page());
    fake.local.data.neverSave = ["https://b.example"];
    await call({ kind: "capture", username: "zoe", password: "zoe-pw", byUser: true }, page("https://b.example/login"));
    await sleep(20);
    expect(fake.ports).toHaveLength(1);
    expect(pendingKeys()).toEqual([]);
    // The control: a sign-in that is kept for an offer does reconnect from the same state.
    await call({ kind: "capture", username: "zoe", password: "zoe-pw", byUser: true }, page());
    expect(fake.ports).toHaveLength(2);
  });

  test("an unpaired browser is left unpaired: no new connection, no pairing request", async () => {
    await boot(savedLogins(SAVED));
    delete fake.local.data.clientId;
    delete fake.local.data.secret;
    await call({ kind: "findLogins", interactive: true }, page());
    await sleep(20);
    await call({ kind: "capture", username: "alice", password: "old-pw", byUser: true }, page());
    await sleep(20);
    // Not paired: nothing to open at all (9.3c-2), and nothing asks to pair.
    expect(fake.ports).toHaveLength(0);
    expect(pairs()).toEqual([]);
    expect((await offer(page()))).toMatchObject({ username: "alice" });
  });

  test("an app that could not prove who it is stays refused: a sign-in does not reconnect to it", async () => {
    await boot(savedLogins(SAVED));
    fake.server = (port) => {
      port.onSend = (message) => {
        if (message.t === "open") port.emit({ t: "error", code: "notLocalPass", message: "the other end failed the handshake" });
      };
    };
    await call({ kind: "findLogins", interactive: true }, page());
    await until(() => fake.ports[0]?.disconnected ?? false);
    await call({ kind: "capture", username: "alice", password: "old-pw", byUser: true }, page());
    await sleep(20);
    expect(fake.ports).toHaveLength(1);
    expect((await offer(page()))).toMatchObject({ username: "alice" });
  });

  test("(e) a page load does not wait for a connection being made: the offer is there at once", async () => {
    // The app answers the handshake only after 300 ms.
    await boot(savedLogins(SAVED));
    const honest = fake.server!;
    fake.server = (port) => {
      honest(port);
      const answer = port.onSend!;
      port.onSend = (message, p) => void setTimeout(() => answer(message, p), message.t === "req" ? 0 : 300);
    };
    await call({ kind: "capture", username: "alice", password: "old-pw", byUser: true }, page());
    const start = Date.now();
    expect((await offer(page()))).toMatchObject({ username: "alice" });
    expect(Date.now() - start).toBeLessThan(200);
    await sleep(400);
    expect(requests).toEqual([]);
  });
});

describe("Firefox: the save offer in the toolbar panel (8.3a)", () => {
  const flag = globalThis as unknown as { __FIREFOX__: boolean; indexedDB: unknown };
  let savedIdb: unknown;
  let toolbar: ReturnType<typeof installToolbar>;
  const panelOf = (id: string) => `chrome-extension://${EXT}/decide.html?id=${id}&presentation=panel`;
  const pendingOf = (tab = 7) => queueOf(tab).at(-1);

  async function firefox(answer?: (request: Json) => unknown, seed?: () => void) {
    savedIdb = flag.indexedDB;
    flag.__FIREFOX__ = true;
    flag.indexedDB = new IDBFactory();
    await boot(answer, () => {
      toolbar = installToolbar();
      fake.tabs = [{ id: 7, url: "https://a.example/login", windowId: 20, active: true } as never];
      seed?.();
    });
  }
  const done = () => {
    flag.__FIREFOX__ = false;
    flag.indexedDB = savedIdb;
  };

  test("the panel opens by itself once per capture; the pages after the sign-in take it over and keep it alive", async () => {
    try {
      await firefox();
      await call({ kind: "capture", username: "zoe", password: "zoe-pw" }, page());
      const capture = (await offer(page("https://a.example/dashboard")))!;
      void call({ kind: "decide", ref: "first", request: { decision: "saveLogin", id: capture.id } }, page("https://a.example/dashboard"));
      await until(() => toolbar.opened.length === 1);
      const decisionId = new URL(toolbar.popups.get(7)!).searchParams.get("id")!;
      await until(() => pendingOf()?.offered === true);
      expect(pendingOf()).toMatchObject({ offered: true, decisionId });
      expect(toolbar.badges.get(7)).toBe("1");
      // A redirect to another address of the site: its page asks again and takes the offer over.
      fake.tabs[0]!.url = "https://www.a.example/home";
      const again = (await offer(page("https://www.a.example/home")))!;
      expect(again.id).toBe(capture.id);
      void call({ kind: "decide", ref: "second", request: { decision: "saveLogin", id: capture.id } }, page("https://www.a.example/home"));
      await sleep(30);
      expect(toolbar.opened).toHaveLength(1);
      expect((await call({ kind: "decidePing", ref: "second" }, page("https://www.a.example/home"))).data).toBe(true);
      expect((await call({ kind: "decidePing", ref: "first" }, page("https://www.a.example/home"))).data).toBe(false);
      // The panel still shows the capture's site, never the password.
      const info = await call({ kind: "decisionInfo", id: decisionId }, { id: EXT, url: panelOf(decisionId) });
      expect(info).toMatchObject({ ok: true, data: { decision: "saveLogin", host: "a.example", username: "zoe" } });
      expect(JSON.stringify(info)).not.toContain("zoe-pw");
    } finally {
      done();
    }
  });

  test("a ping is answered only for the page's own open request, in both builds", async () => {
    await boot();
    expect((await call({ kind: "decidePing", ref: "r" }, page())).data).toBe(false);
    try {
      await firefox();
      expect((await call({ kind: "decidePing", ref: "r" }, page())).data).toBe(false);
      expect(await call({ kind: "decidePing", ref: "r" }, popup)).toMatchObject({ ok: false, code: "forbidden" });
    } finally {
      done();
    }
  });

  test("after a restart the forgotten panels are gone from the toolbar and an offered save waits again under its id", async () => {
    try {
      const stale = panelOf("gone");
      const kept = panelOf("keep-id");
      await firefox(undefined, () => {
        fake.tabs.push({ id: 8, url: "https://b.example/", windowId: 20, active: false } as never);
        fake.session.data = {
          "decidePanel:8": stale,
          "decidePanel:7": kept,
          "pending:7": [{ id: "cap", origin: "https://a.example", username: "zoe", password: "pw", tabId: 7, at: Date.now(), offered: true, decisionId: "keep-id" }],
        };
        toolbar.popups.set(8, stale);
        toolbar.badges.set(8, "1");
        toolbar.popups.set(7, kept);
      });
      // A panel the toolbar showed for the save before the restart still works.
      const info = await call({ kind: "decisionInfo", id: "keep-id" }, { id: EXT, url: kept });
      expect(info).toMatchObject({ ok: true, data: { decision: "saveLogin", username: "zoe" } });
      expect(toolbar.popups.get(8)).toBe(`chrome-extension://${EXT}/popup.html`);
      expect(toolbar.badges.get(8)).toBe("");
      expect(toolbar.popups.get(7)).toBe(kept);
      expect(toolbar.badges.get(7)).toBe("1");
      expect(toolbar.opened).toEqual([]);
      expect(fake.session.data["decidePanel:8"]).toBeUndefined();
    } finally {
      done();
    }
  });

  test("after a restart an expired capture is not offered again, and its tab gets the normal popup", async () => {
    try {
      const kept = panelOf("old-id");
      await firefox(undefined, () => {
        fake.session.data = {
          "decidePanel:7": kept,
          "pending:7": [{ id: "cap", origin: "https://a.example", username: "zoe", password: "pw", tabId: 7, at: Date.now() - 10 * 60_000 - 1000, offered: true, decisionId: "old-id" }],
        };
        toolbar.popups.set(7, kept);
        toolbar.badges.set(7, "1");
      });
      expect(await call({ kind: "decisionInfo", id: "old-id" }, { id: EXT, url: kept })).toMatchObject({ ok: false, code: "notFound" });
      expect(toolbar.popups.get(7)).toBe(`chrome-extension://${EXT}/popup.html`);
      expect(toolbar.badges.get(7)).toBe("");
    } finally {
      done();
    }
  });

  // ---- B-8 (9.4b-2): a waiting save survives other decisions; a bounded queue with visible errors ----

  const panelSender = (id: string) => ({ id: EXT, url: panelOf(id) });
  const popupDecision = (tab = 7) => new URL(toolbar.popups.get(tab) ?? "http://x/").searchParams.get("id");
  const PICK = { decision: "chooseLogin", newPassword: true };
  const GET = { decision: "passkeyGet", rpId: "a.example", allow: [], challenge: "AAAA", uv: "preferred" };

  /** A sign-up with a generated password is sent, offered by itself, and its panel closed: it waits behind the badge. */
  async function waitingSave(username = "zoe", password = "Gen-9f$k2") {
    await call({ kind: "capture", username, password, byUser: true }, page("https://a.example/signup"));
    const { id } = (await offer(page("https://a.example/welcome")))!;
    const first = call({ kind: "decide", ref: "save-1", request: { decision: "saveLogin", id } }, page("https://a.example/welcome"));
    await until(() => toolbar.opened.length === 1 && pendingOf()?.offered === true);
    return { id, decision: popupDecision()!, first };
  }

  /** The Firefox build keeps its pairing in IndexedDB: the test's credentials go there too, so Save can reach the app. */
  async function pairedFirefox() {
    await firefox(savedLogins([]));
    const { local } = await import("../src/background/storage");
    await (await local()).set({ clientId: fake.local.data.clientId, secret: fake.local.data.secret });
  }

  test("B-8: a generated-password save survives a pick and a passkey request in the tab, is offered again behind the badge, and Save works", async () => {
    try {
      await pairedFirefox();
      const save = await waitingSave();
      expect(toolbar.badges.get(7)).toBe("1");
      for (const request of [PICK, GET]) {
        const opened = toolbar.opened.length;
        const other = call({ kind: "decide", ref: `other-${request.decision}`, request }, page("https://a.example/login"));
        await until(() => toolbar.opened.length === opened + 1 && popupDecision() !== save.decision);
        // The newer request is shown; the save's capture is still there (never dismissed).
        expect(queueOf()).toHaveLength(1);
        expect(queueOf()[0]).toMatchObject({ id: save.id, password: "Gen-9f$k2" });
        const otherId = popupDecision()!;
        expect((await call({ kind: "decisionAnswer", id: otherId, answer: { action: "cancel" } }, panelSender(otherId))).ok).toBe(true);
        expect((await other).ok).toBe(false);
        // Offered again under its old decision id, behind the badge: no panel opens by itself.
        await until(() => popupDecision() === save.decision && toolbar.badges.get(7) === "1", 1500, "the save offered again");
        await sleep(20);
        expect(toolbar.opened).toHaveLength(opened + 1);
      }
      expect((await save.first).ok).toBe(false); // that page's request was replaced; the capture was not
      const info = await call({ kind: "decisionInfo", id: save.decision }, panelSender(save.decision));
      expect(info).toMatchObject({ ok: true, data: { decision: "saveLogin", username: "zoe", host: "a.example" } });
      expect(await call({ kind: "decisionAnswer", id: save.decision, answer: { action: "save" } }, panelSender(save.decision))).toMatchObject({ ok: true, data: { message: "Saved to LocalPass." } });
      expect(requests.filter((r) => r.op === "saveLogin")).toEqual([expect.objectContaining({ origin: "https://a.example", username: "zoe", password: "Gen-9f$k2" })]);
      expect(queueOf()).toEqual([]);
    } finally {
      done();
    }
  });

  test("B-8: two captures in a tab are both kept; after the newer one is saved the older one is offered", async () => {
    try {
      await firefox(savedLogins([]));
      const older = await waitingSave("zoe", "zoe-pw");
      await call({ kind: "capture", username: "yan", password: "yan-pw", byUser: true }, page("https://a.example/login"));
      expect(queueOf().map((p) => p.username)).toEqual(["zoe", "yan"]);
      // The page after the second sign-in is offered the newer capture; the older one's decision is only hidden.
      const newer = (await offer(page("https://a.example/home")))!;
      expect(newer.username).toBe("yan");
      void call({ kind: "decide", ref: "save-2", request: { decision: "saveLogin", id: newer.id } }, page("https://a.example/home"));
      await until(() => toolbar.opened.length === 2 && popupDecision() !== older.decision);
      const newerDecision = popupDecision()!;
      await call({ kind: "decisionAnswer", id: newerDecision, answer: { action: "save" } }, panelSender(newerDecision));
      await until(() => popupDecision() === older.decision, 1500, "the older save offered again");
      expect(queueOf().map((p) => p.username)).toEqual(["zoe"]);
      expect((await call({ kind: "decisionInfo", id: older.decision }, panelSender(older.decision))).data).toMatchObject({ username: "zoe" });
    } finally {
      done();
    }
  });

  test("B-8: the same account sent again keeps one entry with the newest password; another account is a second entry", async () => {
    await boot();
    for (const password of ["first-try", "second-try", "third-try"]) await call({ kind: "capture", username: "Pat", password }, page());
    const first = queueOf()[0]!.id;
    await call({ kind: "capture", username: " pat ", password: "fourth-try" }, page("https://a.example/retry"));
    expect(queueOf()).toHaveLength(1);
    expect(queueOf()[0]).toMatchObject({ id: first, password: "fourth-try" });
    // Another site, or another account, is not the same entry.
    await call({ kind: "capture", username: "pat", password: "b-pw" }, page("https://b.example/login"));
    await call({ kind: "capture", username: "quinn", password: "q-pw" }, page());
    expect(queueOf().map((p) => [p.origin, p.username, p.password])).toEqual([
      ["https://a.example", " pat ", "fourth-try"],
      ["https://b.example", "pat", "b-pw"],
      ["https://a.example", "quinn", "q-pw"],
    ]);
  });

  test("B-8: a full queue keeps what it has and says so in the panel and in the popup; nothing is told to the page", async () => {
    await boot();
    const replies = [];
    for (const user of ["u1", "u2", "u3", "u4"]) replies.push(await call({ kind: "capture", username: user, password: `${user}-pw` }, page()));
    // The fourth reply is the same as the others: the page cannot tell it was not kept.
    for (const r of replies) expect(r).toEqual(replies[0]!);
    expect(queueOf().map((p) => p.username)).toEqual(["u1", "u2", "u3"]);
    expect((await call({ kind: "pendingSave" }, page())).data).toEqual({ id: queueOf()[2]!.id });
    // The panel for a waiting capture shows the notice.
    const windows = installWindows();
    const sender = page();
    void call({ kind: "decide", ref: "r", request: { decision: "saveLogin", id: queueOf()[2]!.id } }, sender);
    await until(() => windows.created.length === 1);
    const w = windows.created[0]!;
    const decision = new URL(w.url).searchParams.get("id")!;
    const info = await call({ kind: "decisionInfo", id: decision }, { id: EXT, url: w.url, tab: { id: 1, windowId: w.windowId } });
    expect(info.data.notices).toEqual([expect.stringContaining("u4 on \u2066a.example\u2069 was not kept for saving: 3 logins already wait in this tab")]);
    // The toolbar popup tells it once.
    fake.tabs = [{ id: 7, url: "https://a.example/login" }];
    const state = await call({ kind: "state" }, popup);
    expect(state.data.notices).toEqual([expect.stringContaining("u4 on \u2066a.example\u2069 was not kept")]);
    expect((await call({ kind: "state" }, popup)).data.notices).toEqual([]);
  });

  test("B-8: the whole browser holds at most 12; the 13th is not kept and its tab is told", async () => {
    await boot();
    for (const tab of [1, 2, 3, 4]) for (const user of ["a", "b", "c"]) await call({ kind: "capture", username: user, password: "pw" }, page("https://a.example/login", tab));
    await call({ kind: "capture", username: "d", password: "pw" }, page("https://a.example/login", 5));
    expect(queueOf(5)).toEqual([]);
    fake.tabs = [{ id: 5, url: "https://a.example/login" }];
    expect((await call({ kind: "state" }, popup)).data.notices).toEqual([expect.stringContaining("12 logins already wait in this browser")]);
  });

  test("B-8: a capture lives 10 minutes; one that ran out is removed and the user is told, also in an open panel", async () => {
    try {
      await firefox(savedLogins([]));
      const save = await waitingSave();
      // Just inside its life it is still offered.
      (queueOf()[0] as { at: number }).at -= 10 * 60_000 - 5000;
      expect((await offer(page()))?.id).toBe(save.id);
      (queueOf()[0] as { at: number }).at -= 10_000;
      // The panel shown now says it ran out, and Save says so too instead of closing silently.
      expect((await call({ kind: "decisionInfo", id: save.decision }, panelSender(save.decision))).data).toMatchObject({ decision: "saveLogin", expired: true });
      expect(queueOf()).toEqual([]);
      expect(await call({ kind: "decisionAnswer", id: save.decision, answer: { action: "save" } }, panelSender(save.decision))).toMatchObject({ ok: false, code: "expired" });
      expect(requests.filter((r) => r.op === "saveLogin")).toEqual([]);
      expect((await offer(page()))).toBeNull();
      fake.tabs[0] = { ...fake.tabs[0]!, id: 7, url: "https://a.example/login" };
      expect((await call({ kind: "state" }, popup)).data.notices).toEqual([expect.stringContaining("The offer to save zoe on \u2066a.example\u2069 ran out after 10 minutes")]);
    } finally {
      done();
    }
  });

  test("B-8: Not now drops only its capture; Never drops every capture of that site and remembers it", async () => {
    try {
      await firefox(savedLogins([]));
      await call({ kind: "capture", username: "x1", password: "p" }, page());
      await call({ kind: "capture", username: "y1", password: "p" }, page("https://b.example/login"));
      const save = await waitingSave("x2", "p2");
      await call({ kind: "decisionAnswer", id: save.decision, answer: { action: "cancel" } }, panelSender(save.decision));
      expect(queueOf().map((p) => p.username)).toEqual(["x1", "y1"]);
      // The newest one left is offered by itself (it never was); Never for this site drops every capture of b.example.
      await until(() => toolbar.opened.length === 2, 1500, "the next capture offered");
      const next = popupDecision()!;
      expect((await call({ kind: "decisionInfo", id: next }, panelSender(next))).data).toMatchObject({ username: "y1", host: "b.example" });
      await call({ kind: "capture", username: "y2", password: "p" }, page("https://b.example/login"));
      await call({ kind: "decisionAnswer", id: next, answer: { action: "never" } }, panelSender(next));
      expect(queueOf().map((p) => p.username)).toEqual(["x1"]);
      // And b.example is remembered: its next sign-in is not kept.
      await call({ kind: "capture", username: "y3", password: "p" }, page("https://b.example/login"));
      expect(queueOf().map((p) => p.username)).toEqual(["x1"]);
    } finally {
      done();
    }
  });

  test("B-8: after a restart the queue is still there and the offered save waits again", async () => {
    try {
      const now = Date.now();
      await firefox(undefined, () => {
        fake.session.data = {
          "pending:7": [
            { id: "cap-1", origin: "https://a.example", username: "zoe", password: "pw1", tabId: 7, at: now, offered: true, decisionId: "keep-id" },
            { id: "cap-2", origin: "https://a.example", username: "yan", password: "pw2", tabId: 7, at: now },
          ],
        };
      });
      await until(() => popupDecision() === "keep-id" && toolbar.badges.get(7) === "1");
      expect(toolbar.opened).toEqual([]);
      expect(queueOf().map((p) => p.id)).toEqual(["cap-1", "cap-2"]);
      expect((await call({ kind: "decisionInfo", id: "keep-id" }, panelSender("keep-id"))).data).toMatchObject({ username: "zoe" });
      // The page asks for the newest; it gets its own offer, and the older one waits.
      expect((await offer(page()))?.id).toBe("cap-2");
    } finally {
      done();
    }
  });
});
