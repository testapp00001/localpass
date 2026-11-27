// e2e/regkeys.ts (saves registry keys before an end-to-end run and puts them back) against THROWAWAY keys
// under HKCU\Software\LocalPassE2ETest-<random> and the real `reg`. No real LocalPass or browser key is ever
// named here. Windows only; skipped elsewhere.
import { afterAll, describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import { snapshotKeys } from "../e2e/regkeys";

const windows = process.platform === "win32";
const root = `HKCU\\Software\\LocalPassE2ETest-${randomBytes(6).toString("hex")}`;

const reg = (...args: string[]) => Bun.spawnSync(["reg", ...args], { stdout: "pipe", stderr: "pipe" });
const present = (key: string) => reg("query", key).exitCode === 0;
const dump = (key: string) => reg("query", key, "/s").stdout.toString();
const put = (key: string, name: string | null, value: string) =>
  expect(reg("add", key, ...(name === null ? ["/ve"] : ["/v", name]), "/d", value, "/f").exitCode).toBe(0);

afterAll(() => {
  if (windows) reg("delete", root, "/f");
});

describe.skipIf(!windows)("registry key snapshot and restore", () => {
  test("a key with a value and a subkey comes back exactly after the run changed and deleted it", () => {
    const key = `${root}\\existing`;
    put(key, null, "C:\\kept\\host.json");
    put(key, "Other", "one");
    put(`${key}\\Sub`, "Deep", "two");
    const before = dump(key);

    const saved = snapshotKeys([key]);
    put(key, null, "C:\\other\\host.json"); // overwritten
    put(key, "Added", "x"); // new value
    put(`${key}\\Extra`, "More", "y"); // new subkey
    reg("delete", `${key}\\Sub`, "/f"); // removed subkey
    expect(saved.matches()).toBe(false);
    reg("delete", key, "/f"); // and then the whole key goes

    saved.restore();
    expect(dump(key)).toBe(before);
    expect(saved.matches()).toBe(true);
    expect(existsSync(saved.dir)).toBe(false);
  });

  test("a key that did not exist is gone again after the run created it", () => {
    const key = `${root}\\missing\\deeper`;
    const saved = snapshotKeys([key]);
    expect(present(key)).toBe(false);
    put(key, null, "created by the run");
    expect(saved.matches()).toBe(false);

    saved.restore();
    expect(present(key)).toBe(false);
    expect(saved.matches()).toBe(true);
  });

  test("two keys are restored together, whatever each one's state", () => {
    const had = `${root}\\pair-had`;
    const lacked = `${root}\\pair-lacked`;
    put(had, null, "original");
    const saved = snapshotKeys([had, lacked]);
    put(had, null, "changed");
    put(lacked, null, "new");
    saved.restore();
    expect(reg("query", had, "/ve").stdout.toString()).toContain("original");
    expect(present(lacked)).toBe(false);
  });

  test("restoring twice is harmless: the second call changes nothing", () => {
    const key = `${root}\\twice`;
    put(key, null, "original");
    const saved = snapshotKeys([key]);
    put(key, null, "changed");
    saved.restore();
    put(key, null, "written after the restore");
    saved.restore();
    expect(reg("query", key, "/ve").stdout.toString()).toContain("written after the restore");
    reg("delete", key, "/f");
  });

  test("a snapshot that fails stops before anything is changed", () => {
    const key = `${root}\\fine`;
    put(key, null, "untouched");
    const before = dump(key);

    expect(() => snapshotKeys([key, "HKXX\\Software\\Nope"])).toThrow();
    expect(() => snapshotKeys([key, "not a key"])).toThrow();
    expect(() => snapshotKeys([key, "HKCU"])).toThrow();
    expect(() => snapshotKeys([key, ""])).toThrow();
    expect(dump(key)).toBe(before);
    expect(present(`${root}\\not-created`)).toBe(false);
  });
});
