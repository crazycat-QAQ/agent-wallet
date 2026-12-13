import { constants, promises as fs } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";

export function appDirectory(kind: "config" | "data"): string {
  const base = process.env[kind === "config" ? "XDG_CONFIG_HOME" : "XDG_DATA_HOME"];
  return join(base && isAbsolute(base) ? base : join(homedir(), kind === "config" ? ".config" : ".local/share"), "agent-wallet");
}

export async function privateDirectory(path: string, create = false) {
  if (create) await fs.mkdir(path, { recursive: true, mode: 0o700 });
  const stat = await fs.lstat(path);
  if (!stat.isDirectory() || stat.uid !== process.getuid?.() || (stat.mode & 0o077)) {
    throw new Error("UNSAFE_DIRECTORY");
  }
}

export async function readPrivateFile(path: string, limit: number) {
  const file = await fs.open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await file.stat();
    if (!stat.isFile() || stat.uid !== process.getuid?.() || (stat.mode & 0o077) || stat.size > limit) {
      throw new Error("UNSAFE_FILE");
    }
    const data = Buffer.alloc(limit + 1);
    let used = 0;
    while (used < data.length) {
      const { bytesRead } = await file.read(data, used, data.length - used, null);
      if (!bytesRead) break;
      used += bytesRead;
    }
    if (used > limit) throw new Error("FILE_TOO_LARGE");
    return data.subarray(0, used).toString("utf8");
  } finally {
    await file.close();
  }
}
