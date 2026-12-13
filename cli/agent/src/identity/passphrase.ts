import { readSync } from "node:fs";
import { createInterface } from "node:readline";
import { Writable } from "node:stream";

const limit = 4096;

function fromDescriptor(fd: number): Buffer {
  if (!Number.isSafeInteger(fd) || fd < 3) throw new Error("USAGE");
  const scratch = Buffer.alloc(limit + 2);
  try {
    let used = 0;
    while (used < scratch.length) {
      const n = readSync(fd, scratch, used, scratch.length - used, null);
      if (!n) break;
      const end = scratch.indexOf(10, used);
      used += n;
      if (end >= 0 && end < used) {
        if (end !== used - 1) throw new Error();
        used = end;
        if (used && scratch[used - 1] === 13) used--;
        break;
      }
    }
    if (!used || used > limit) throw new Error();
    return Buffer.from(scratch.subarray(0, used));
  } catch {
    throw new Error("UNLOCK_REQUIRED");
  } finally {
    scratch.fill(0);
  }
}

async function readOnce(prompt: string): Promise<Buffer> {
  if (!process.stdin.isTTY || !process.stderr.isTTY) throw new Error("UNLOCK_REQUIRED");
  const muted = new Writable({ write(_chunk, _encoding, done) { done(); } });
  const terminal = createInterface({ input: process.stdin, output: muted, terminal: true, historySize: 0 });
  process.stderr.write(prompt);
  try {
    const line = await new Promise<string>((resolve, reject) => {
      terminal.once("line", resolve);
      terminal.once("close", () => reject(new Error("UNLOCK_REQUIRED")));
      terminal.once("SIGINT", () => terminal.close());
    });
    return Buffer.from(line, "utf8");
  } finally {
    terminal.close();
    process.stderr.write("\n");
  }
}

export async function readPassphrase(fd?: number): Promise<Buffer> {
  if (fd !== undefined) return fromDescriptor(fd);
  for (;;) {
    const first = await readOnce("Agent passphrase: ");
    try {
      if (!first.length || first.length > limit) {
        process.stderr.write(`Enter a passphrase of 1 to ${limit} bytes.\n`);
        continue;
      }
      const repeat = await readOnce("Confirm Agent passphrase: ");
      if (first.equals(repeat)) return repeat;
      repeat.fill(0);
      process.stderr.write("The entries do not match. Please enter both again.\n");
    } finally {
      first.fill(0);
    }
  }
}
