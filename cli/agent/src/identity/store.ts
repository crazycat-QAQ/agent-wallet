import { randomUUID } from "node:crypto";
import { promises as fs } from "node:fs";
import { join } from "node:path";
import { appDirectory, privateDirectory, readPrivateFile } from "../state/files.js";
import { createEnvelope, unlockEnvelope } from "./envelope.js";

function hasCode(error: unknown, code: string) {
  return error instanceof Error && "code" in error && error.code === code;
}

export async function getIdentity(initialize: boolean, passphrase: Buffer) {
  const dir = appDirectory("data");
  const path = join(dir, "identity.json");
  const read = async () => unlockEnvelope(await readPrivateFile(path, 4096), passphrase);
  try {
    await privateDirectory(dir, initialize);
    return await read();
  } catch (error) {
    if (!hasCode(error, "ENOENT")) throw error;
    if (!initialize) throw new Error("IDENTITY_NOT_FOUND");
  }

  const fresh = createEnvelope(passphrase);
  const tmp = join(dir, ".identity-" + randomUUID());
  const file = await fs.open(tmp, "wx", 0o600);
  try {
    try {
      await file.writeFile(fresh.serialized);
      await file.sync();
    } finally {
      await file.close();
    }
    // A hard link publishes the completed file only when the destination is absent.
    try { await fs.link(tmp, path); }
    catch (error) {
      if (hasCode(error, "EEXIST")) return await read();
      throw error;
    }
    const directory = await fs.open(dir, "r");
    try { await directory.sync(); } finally { await directory.close(); }
    return fresh.identity;
  } finally {
    await fs.unlink(tmp);
  }
}
