import { connect } from "node:net";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { appDirectory, privateDirectory } from "../state/files.js";
export async function socketPath() {
  const dir = appDirectory("data");
  await privateDirectory(dir);
  if (Buffer.byteLength(dir) < 80) return join(dir, "sign.sock");
  const short = join(
    "/tmp",
    "wallet-cli-" + process.getuid!() + "-" + createHash("sha256").update(dir).digest("hex").slice(0, 24),
  );
  await privateDirectory(short, true);
  return join(short, "sign.sock");
}
export async function callSession(command: object): Promise<Record<string, unknown>> {
  let path: string;
  try {
    path = await socketPath();
  } catch (err) {
    if ("action" in command && command.action === "status" && (err as NodeJS.ErrnoException).code === "ENOENT")
      return {locked:true};
    throw err;
  }
  return new Promise((resolve, reject) => {
    const s = connect(path),
      parts: Buffer[] = [];
    let size = 0;
    s.setTimeout(3000, () => s.destroy(Error("UNLOCK_REQUIRED")));
    s.on("error", (e: NodeJS.ErrnoException) => {
      if ("action" in command && command.action === "status" && ["ENOENT", "ECONNREFUSED"].includes(e.code ?? "")) resolve({locked:true});
      else reject(Error("UNLOCK_REQUIRED"));
    });
    s.on("connect", () => s.end(JSON.stringify(command)));
    s.on("data", (b: Buffer) => {
      size += b.length;
      if (size > 4096) s.destroy();
      else parts.push(b);
    });
    s.on("close", () => {
      try {
        const result = JSON.parse(Buffer.concat(parts).toString());
        if (!result.ok) throw Error();
        resolve(result);
      } catch {
        reject(Error("UNLOCK_REQUIRED"));
      }
    });
  });
}
