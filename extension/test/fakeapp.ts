// A fake LocalPass on the other end of a fake native-messaging port: it speaks the native-messaging
// helper's stdio protocol (crates/lp-broker/src/nmhost.rs; the helper ends the encrypted channel to
// the app, so the extension only sees open/ready, pair/pairing/paired, req/res and error) and answers
// requests.

import { randomBytes } from "node:crypto";
import { toBase64Url } from "../src/shared/crypto";
import type { FakeChrome, FakePort, Json } from "./chrome";

export const SECRET = randomBytes(32);
export const CLIENT_ID = "client-1";
export const SECRET_TEXT = toBase64Url(new Uint8Array(SECRET));
/** The comparison code the fake shows while pairing. */
export const CODE = "123456";

export function seedCredentials(fake: FakeChrome) {
  fake.local.data.clientId = CLIENT_ID;
  fake.local.data.secret = SECRET_TEXT;
}

/** An error answer, as the app sends it. */
export class AppError {
  constructor(
    public code: string,
    public message = code,
  ) {}
}

export interface AppOptions {
  /** The answer to a request: a result, an `AppError`, or a promise of either. */
  answer?: (request: Json) => unknown | Promise<unknown>;
  /**
   * What a `pair` gets: "approve" (default: code, then paired), "closed" (the window is not open),
   * "deny" (code, then denied), "wait" (code only, the user has not decided), or another error code.
   */
  pairing?: string;
  /** The credentials the fake app knows (default: CLIENT_ID and SECRET). */
  knows?: { clientId: string; secret: string } | null;
}

/** The new pairing the fake hands out. */
export const NEW_CLIENT = "new-client";

/** The helper with an honest app behind it. */
export function honestApp(options: AppOptions = {}) {
  const knows = options.knows === undefined ? { clientId: CLIENT_ID, secret: SECRET_TEXT } : options.knows;
  return (port: FakePort) => {
    let ready = false;
    let waiting = false;
    port.onSend = (message) => {
      if (waiting) {
        // Anything while a pairing waits cancels it.
        waiting = false;
        port.emit({ t: "error", code: "cancelled", message: "the pairing was cancelled" });
        return;
      }
      if (message.t === "open") {
        if (knows && message.clientId === knows.clientId && message.secret === knows.secret) {
          ready = true;
          port.emit({ t: "ready", status: "unlocked", appVersion: "0.3.0" });
        } else port.emit({ t: "error", code: "authFailed", message: "LocalPass does not know this client" });
      } else if (message.t === "pair") {
        const how = options.pairing ?? "approve";
        if (how === "closed") return port.emit({ t: "error", code: "pairingClosed", message: "the pairing window is not open" });
        if (!["approve", "deny", "wait"].includes(how)) return port.emit({ t: "error", code: how, message: how });
        port.emit({ t: "pairing", code: CODE });
        if (how === "wait") waiting = true;
        else if (how === "deny") port.emit({ t: "error", code: "denied", message: "refused" });
        else {
          ready = true;
          port.emit({ t: "paired", clientId: NEW_CLIENT, secret: toBase64Url(new Uint8Array(randomBytes(32))), status: "unlocked" });
        }
      } else if (message.t === "req") {
        if (!ready) return port.emit({ t: "error", code: "invalid", message: "req before ready" });
        const body = message.body as Json;
        void (async () => {
          const result = options.answer ? await options.answer(body) : { op: body.op };
          if (result instanceof AppError) port.emit({ t: "res", body: { id: body.id, ok: false, error: { code: result.code, message: result.message } } });
          else port.emit({ t: "res", body: { id: body.id, ok: true, result } });
        })();
      } else port.emit({ t: "error", code: "invalid", message: "unknown message" });
    };
  };
}

export interface SavedLogin {
  origin: string;
  username: string;
  password: string;
}

/**
 * The app's answer to `saveLogin` for a vault holding `saved`, compared the way `Engine::plan_save_login` compares
 * (user names trimmed, ASCII letters in any case; the site here is the exact origin, which is enough for these tests).
 * The app's own "Replace?" for an update is taken as answered yes.
 */
export function saveLoginAnswer(saved: SavedLogin[]) {
  const norm = (u: string) => u.trim().replace(/[A-Z]/g, (c) => c.toLowerCase());
  return (request: Json) => {
    const same = saved.find((s) => s.origin === request.origin && norm(s.username) === norm(String(request.username)));
    return { id: "item-1", status: !same ? "created" : same.password === request.password ? "unchanged" : "updated" };
  };
}
