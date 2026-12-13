import { promises as fs } from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { envelopeKeyId } from "../identity/envelope.js";
import { record } from "./config.js";
import { appDirectory, privateDirectory, readPrivateFile } from "./files.js";

type Profile = {
  name: string;
  source: "primary" | "managed" | "existing";
  data_home?: string;
  config_home?: string;
  key_id?: string;
};

const limit = 65536;
const validName = (name: unknown): name is string =>
  typeof name === "string" && /^[a-z0-9][a-z0-9_-]{0,47}$/.test(name);
const validHome = (path: unknown): path is string =>
  typeof path === "string" && isAbsolute(path) && !/[\x00-\x1f\x7f]/.test(path) && resolve(path) === path;

function validProfile(p: unknown, index: number): p is Profile {
  if (!record(p) || !validName(p.name) ||
      Object.keys(p).some(k => !["name", "source", "config_home", "data_home", "key_id"].includes(k)) ||
      (p.config_home !== undefined && !validHome(p.config_home)) ||
      (p.key_id !== undefined && (typeof p.key_id !== "string" || !/^[a-f0-9]{64}$/.test(p.key_id)))) return false;
  if (index === 0) return p.source === "primary" && p.data_home === undefined;
  if (p.source === "existing") return validHome(p.data_home) && p.key_id !== undefined;
  return p.source === "managed" && p.data_home === undefined;
}

export async function profiles(dir = appDirectory("data")): Promise<Profile[]> {
  let raw: string;
  try {
    await privateDirectory(dir);
    raw = await readPrivateFile(join(dir, "profiles.json"), limit);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw err;
  }
  let file: unknown;
  try { file = JSON.parse(raw); } catch { throw Error("PROFILE_INVALID"); }
  if (!record(file) || file.version !== 1 || !Array.isArray(file.profiles) || !file.profiles.length ||
      !file.profiles.every(validProfile) ||
      new Set(file.profiles.map(p => p.name)).size !== file.profiles.length) throw Error("PROFILE_INVALID");
  return file.profiles;
}

export function profilePaths(p: Profile) {
  const dir = appDirectory("data");
  const data_home = p.source === "managed" ? join(dir, "profiles", p.name) : p.data_home ?? dirname(dir);
  return { data_home, config_home: p.config_home ?? dirname(appDirectory("config")) };
}

async function keyId(home: string, required: boolean) {
  const dir = join(home, "agent-wallet");
  try {
    await privateDirectory(dir);
    return envelopeKeyId(await readPrivateFile(join(dir, "identity.json"), 4096));
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    if (required) throw Error("IDENTITY_NOT_FOUND");
  }
}

export async function inspectProfile(p: Profile) {
  const paths = profilePaths(p);
  const key_id = await keyId(paths.data_home, p.key_id !== undefined);
  if (p.key_id && key_id !== p.key_id) throw Error("PROFILE_IDENTITY_CHANGED");
  return { name: p.name, source: p.source, ...paths, key_id };
}

export function namedProfile(list: Profile[], name: string) {
  if (!validName(name)) throw Error("PROFILE_NAME");
  const profile = list.find(p => p.name === name);
  if (!profile) throw Error("PROFILE_NOT_FOUND");
  return profile;
}

async function storeProfile(dir: string, change: (list: Profile[]) => Promise<Profile>) {
  await privateDirectory(dir, true);
  // Serialize registration. Readers always see the last fully published registry.
  const pending = join(dir, "profiles.json.pending");
  const file = await fs.open(pending, "wx", 0o600).catch(err => {
    if (err.code === "EEXIST") throw Error("PROFILE_BUSY");
    throw err;
  });
  let published = false;
  try {
    const list = await profiles(dir);
    const p = await change(list);
    const index = list.findIndex(other => other.name === p.name);
    if (index >= 0 && list[index] === p) return p;
    if (p.key_id && list.some(other => other.name !== p.name && other.key_id === p.key_id)) throw Error("PROFILE_CONFLICT");
    if (index < 0) list.push(p);
    else list[index] = p;
    const raw = JSON.stringify({ version: 1, profiles: list }, null, 2) + "\n";
    if (Buffer.byteLength(raw) > limit) throw Error("PROFILE_LIMIT");
    await file.writeFile(raw);
    await file.sync();
    await fs.rename(pending, join(dir, "profiles.json"));
    published = true;
    const parent = await fs.open(dir, "r");
    try { await parent.sync(); } finally { await parent.close(); }
    return p;
  } finally {
    await file.close();
    if (!published) await fs.unlink(pending);
  }
}

export async function addProfile(name: string, dataHome?: string, configHome?: string) {
  if (!validName(name)) throw Error("PROFILE_NAME");
  if ([dataHome, configHome].some(path => path !== undefined && !validHome(path))) throw Error("PROFILE_PATH");
  const entry = await storeProfile(appDirectory("data"), async list => {
    const old = list.find(p => p.name === name);
    if (old) {
      if (old.data_home !== dataHome || old.config_home !== configHome) throw Error("PROFILE_CONFLICT");
      return old;
    }
    if (!list.length && dataHome) throw Error("PROFILE_PRIMARY_REQUIRED");
    const p: Profile = { name, source: !list.length ? "primary" : dataHome ? "existing" : "managed",
      data_home: dataHome, config_home: configHome };
    const { data_home } = profilePaths(p);
    if (list.some(other => profilePaths(other).data_home === data_home)) throw Error("PROFILE_CONFLICT");
    p.key_id = await keyId(data_home, p.source === "existing");
    return p;
  });
  return inspectProfile(entry);
}

// A new profile can be named before its first agent init. Pin the authenticated key
// back in the original registry, even if this process now uses a different data home.
export async function pinProfileKey(dir: string, name: string, key: string) {
  await storeProfile(dir, async list => {
    const p = namedProfile(list, name);
    if (p.key_id && p.key_id !== key) throw Error("PROFILE_IDENTITY_CHANGED");
    return p.key_id ? p : { ...p, key_id: key };
  });
}
