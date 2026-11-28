// Saves registry keys before a test touches them and puts them back afterwards (Windows only).
//
//   const saved = snapshotKeys([...]);   // throws, and changes nothing, when a key cannot be read
//   ...the run writes, changes and deletes those keys...
//   saved.restore();                     // existing key: back exactly as it was; missing key: deleted
//
// A key is saved with `reg export` (every value and every subkey) into a private temp folder and put back
// with `reg delete /f` + `reg import`, so whatever the run added to it is gone too. restore() is safe to call
// more than once. When an import fails, the export file is kept and its path is in the error.

import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const reg = (...args: string[]) => Bun.spawnSync(["reg", ...args], { stdout: "pipe", stderr: "pipe" });

const long = (key: string) => key.replace(/^HKCU\\/i, "HKEY_CURRENT_USER\\");
const parentOf = (key: string) => (key.includes("\\") ? key.slice(0, key.lastIndexOf("\\")) : null);

/** Whether the key exists; throws when it cannot be told apart from an unreadable one. The answer does not depend on the language of reg's messages: a missing key is one whose parent exists and
 *  does not list it (or whose parent is missing itself). */
function exists(key: string): boolean {
  if (reg("query", key).exitCode === 0) return true;
  const parent = parentOf(key);
  if (!parent) throw new Error(`cannot read the registry key ${key}`);
  if (!exists(parent)) return false;
  const listing = reg("query", parent);
  if (listing.exitCode !== 0) throw new Error(`cannot read the registry key ${parent}`);
  const wanted = long(key).toLowerCase();
  const listed = listing.stdout.toString().split(/\r?\n/).some((line) => line.trim().toLowerCase() === wanted);
  if (listed) throw new Error(`cannot read the registry key ${key}`);
  return false;
}

/** The key's complete content as `reg export` writes it, or null when the key does not exist. */
function content(key: string, file: string): string | null {
  if (!exists(key)) return null;
  const out = reg("export", key, file, "/y");
  if (out.exitCode !== 0) throw new Error(`cannot export the registry key ${key}: ${out.stderr.toString().trim()}`);
  return readFileSync(file).toString("utf16le").replace(/^﻿/, "");
}

export interface RegSnapshot {
  /** Puts every key back as it was when the snapshot was made. Later calls do nothing. */
  restore(): void;
  /** True when every key now has exactly the content it had in the snapshot (or is still missing). */
  matches(): boolean;
  /** The folder with the export files (removed by a successful restore). */
  readonly dir: string;
}

export function snapshotKeys(keys: string[]): RegSnapshot {
  if (process.platform !== "win32") throw new Error("registry keys can only be saved on Windows");
  for (const key of keys) {
    if (!/^(HKCU|HKEY_CURRENT_USER)\\[^\\]/i.test(key)) throw new Error(`not a registry key under HKCU: ${key}`);
  }
  const dir = mkdtempSync(join(tmpdir(), "lp-regkeys-"));
  const files = keys.map((_, i) => join(dir, `key${i}.reg`));
  const saved: (string | null)[] = [];
  try {
    keys.forEach((key, i) => saved.push(content(key, files[i]!)));
  } catch (error) {
    rmSync(dir, { recursive: true, force: true });
    throw error;
  }
  let done = false;
  return {
    dir,
    matches() {
      // its own folder: the snapshot's folder is gone after a successful restore
      const scratch = mkdtempSync(join(tmpdir(), "lp-regkeys-now-"));
      try {
        return keys.every((key, i) => content(key, join(scratch, "now.reg")) === saved[i]);
      } finally {
        rmSync(scratch, { recursive: true, force: true });
      }
    },
    restore() {
      if (done) return;
      done = true;
      const problems: string[] = [];
      keys.forEach((key, i) => {
        try {
          if (exists(key)) {
            const gone = reg("delete", key, "/f");
            if (gone.exitCode !== 0) throw new Error(`cannot delete: ${gone.stderr.toString().trim()}`);
          }
          if (saved[i] !== null) {
            const back = reg("import", files[i]!);
            if (back.exitCode !== 0) throw new Error(`cannot import ${files[i]}: ${back.stderr.toString().trim()}`);
          }
        } catch (error) {
          problems.push(`${key}: ${(error as Error).message}`);
        }
      });
      if (problems.length) throw new Error(`the registry keys were not fully restored (exports kept in ${dir}): ${problems.join("; ")}`);
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

/** Calls restore() when the process ends in any way a handler can see: normal exit, an uncaught exception,
 *  Ctrl+C or a termination signal. (A killed process or a power cut cannot be caught; the export files stay
 *  in the snapshot's folder.) */
export function restoreOnExit(saved: RegSnapshot): void {
  const run = () => {
    try {
      saved.restore();
    } catch (error) {
      console.error(String((error as Error).message));
    }
  };
  process.on("exit", run);
  for (const signal of ["SIGINT", "SIGTERM", "SIGBREAK"] as const) {
    process.on(signal, () => {
      run();
      process.exit(130);
    });
  }
}
