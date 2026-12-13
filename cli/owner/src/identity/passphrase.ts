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

async function readOnce(fd: number | undefined, prompt: string): Promise<Buffer> {
  if (fd !== undefined) return fromDescriptor(fd);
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

export function readPassphrase(fd?: number, prompt = "Owner passphrase: "): Promise<Buffer> {
  return readConfirmed(fd, prompt, "Confirm " + prompt, readOnce);
}

export function readNewArchivePassphrase(owner: Buffer, fd?: number, read = readOnce): Promise<Buffer> {
  return readConfirmed(fd, "New archive passphrase (must differ from your Owner passphrase): ",
    "Confirm archive passphrase: ", read, owner);
}

async function readConfirmed(fd: number | undefined, prompt: string, confirmation: string,
                             read: typeof readOnce, owner?: Buffer): Promise<Buffer> {
  for (;;) {
    const first = await read(fd, prompt);
    if (owner && first.equals(owner)) {
      first.fill(0);
      if (fd !== undefined) throw new Error("SEPARATE_ARCHIVE_PASSPHRASE_REQUIRED");
      process.stderr.write("That matches your Owner passphrase. Choose a different archive passphrase.\n");
      continue;
    }
    if (fd !== undefined) return first;
    try {
      if (!first.length || first.length > limit) {
        process.stderr.write(`Enter a password of 1 to ${limit} bytes.\n`);
        continue;
      }
      const repeat = await read(undefined, confirmation);
      if (first.equals(repeat)) return repeat;
      repeat.fill(0);
      process.stderr.write("The entries do not match. Please enter both again.\n");
    } finally {
      first.fill(0);
    }
  }
}
