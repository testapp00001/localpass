// Types for the broker protocol (see crates/lp-broker/src/protocol.rs). The extension talks to the
// LocalPass app through the native-messaging helper; every message is JSON.

export type VaultStatus = "noVault" | "locked" | "unlocked";

export interface LoginMatch {
  id: string;
  title: string;
  username: string;
  url: string | null;
  /** Same host as the page, as opposed to the same registrable domain. */
  exact: boolean;
  hasPassword: boolean;
  hasTotp: boolean;
  favorite: boolean;
}

export interface LoginFill {
  id: string;
  username: string;
  password: string;
  totpCode: string | null;
}

export interface SaveOutcome {
  id: string;
  /** "declined": the user said no to replacing what is saved. */
  status: "created" | "updated" | "unchanged" | "declined";
}

export interface ItemSummary {
  id: string;
  kind: string;
  title: string;
  subtitle: string;
  url: string | null;
  favorite: boolean;
  hasPassword: boolean;
  hasTotp: boolean;
  trashed: boolean;
}

export interface PasskeyCandidate {
  itemId: string;
  rpId: string;
  rpName: string;
  userName: string;
  userDisplayName: string;
  credentialId: string;
  userHandle: string;
  createdMs: number;
}

/** An error the app (or the helper) reports; `code` is stable, `message` is for people. */
export class BrokerError extends Error {
  constructor(
    public code: string,
    message: string,
  ) {
    super(message);
  }
}

// The native-messaging helper's stdio protocol (crates/lp-broker/src/nmhost.rs). The helper ends
// the encrypted channel to the app; these are what it sends to the extension. Every field is
// checked before use (broker.ts): the types say what is expected, not what arrived.

export type HelperMessage =
  | { t: "ready"; status: VaultStatus; appVersion: string }
  | { t: "pairing"; code: string }
  | { t: "paired"; clientId: string; secret: string; status: VaultStatus }
  | { t: "res"; body: ResponseMessage }
  | { t: "error"; code: string; message?: string };

export interface ResponseMessage {
  id: number;
  ok: boolean;
  result?: unknown;
  error?: { code: string; message: string };
}
