import { createServer, type Socket } from "node:net";
import { chmod } from "node:fs/promises";
import { join } from "node:path";
import { createHash, sign } from "node:crypto";
import { publicIdentity, unlockSigningKey } from "./envelope.js";
import { appDirectory, readPrivateFile } from "../state/files.js";
import { callSession, socketPath } from "./session-io.js";
async function readInput(max: number) {
  const parts: Buffer[] = [];
  let size = 0;
  for await (const b of process.stdin) {
    size += b.length;
    if (size > max) throw Error("USAGE");
    parts.push(b);
  }
  const value = Buffer.concat(parts);
  for (const b of parts) b.fill(0);
  return value;
}
async function serve() {
  const path = await socketPath(),
    envelope = await readPrivateFile(join(appDirectory("data"), "identity.json"), 4096);
  const password = await readInput(4096);
  let key;
  try {
    key = unlockSigningKey(envelope, password);
  } finally {
    password.fill(0);
  }
  const identity = publicIdentity(key),
    signer = key;
  const state = { ...identity, locked: false, lifetime: "until_locked_or_exit" };
  const clients = new Set<Socket>();
  let stopped = false;
  const server = createServer({ allowHalfOpen: true }, (socket) => {
    clients.add(socket);
    socket.on("error", () => socket.destroy());
    socket.once("close", () => clients.delete(socket));
    socket.setTimeout(2000, () => socket.destroy());
    let raw = "";
    socket.on("data", (b) => {
      raw += b;
      if (raw.length > 8192) socket.destroy();
    });
    socket.on("end", () => {
      try {
        if (stopped) throw Error();
        const q = JSON.parse(raw);
        if (q.action === "lock") {
          stop(socket);
          socket.end(JSON.stringify({ ok: true, locked: true }));
          return;
        }
        if (q.action === "public" || q.action === "status") {
          socket.end(JSON.stringify({ ok: true, ...state }));
          return;
        }
        if (
          q.action !== "sign" ||
          q.key_id !== identity.key_id ||
          ![
            "agent-wallet/agent-request/v1",
            "agent-wallet/agent-binding-claim/v1",
            "agent-wallet/agent-discovery/v1",
          ].includes(q.domain)
        )
          throw Error();
        const hash = createHash("sha256").update(q.domain).update(Buffer.from(q.body, "base64")).digest();
        socket.end(JSON.stringify({ ok: true, signature: sign(null, hash, signer).toString("base64") }));
      } catch {
        socket.end("{}");
      }
    });
  });
  function stop(reply?: Socket) {
    if (stopped) return;
    stopped = true;
    server.close();
    for (const other of clients) if (other !== reply) other.destroy();
  }
  process.umask(0o077);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(path, resolve);
  });
  try {
    await chmod(path, 0o600);
  } catch (err) {
    stop();
    throw err;
  }
  process.once("SIGTERM", () => stop());
  process.once("SIGINT", () => stop());
  process.stdout.end(JSON.stringify(state));
}
try {
  if (process.argv[2] === "serve" && process.argv.length === 3) await serve();
  else if (process.argv[2] === "client") {
    const reply = await callSession(JSON.parse((await readInput(8192)).toString()));
    process.stdout.write(String(reply.signature));
  } else throw Error();
} catch (e) {
  if (process.argv[2] === "serve")
    process.stdout.end(
      JSON.stringify({
        error: e instanceof Error && e.message === "IDENTITY_UNLOCK_FAILED" ? e.message : "UNLOCK_REQUIRED",
      }),
    );
  process.exitCode = 1;
}
