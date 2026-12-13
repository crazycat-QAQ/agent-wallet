import { signedCall } from "../walletd/signed.js";
import { sessionKey } from "../identity/session.js";
import { readConfig, verifySelection } from "../state/config.js";
import { join } from "node:path";
import { readPassphrase } from "../identity/passphrase.js";
import { unlockSigningKey } from "../identity/envelope.js";
import { appDirectory, privateDirectory, readPrivateFile } from "../state/files.js";
import { proveBinding, verifyBinding } from "../protocol/binding.js";
import { requireWire } from "../protocol/wire.js";

export function options(args: string[], required: string[], optional: string[] = []) {
  const result = new Map<string,string>();
  for (let i = 0; i < args.length; i += 2) {
    const aliases: Record<string,string> = {"--from-address-id":"--address-id",
      "--idempotency-key":"--business-key"};
    const name = aliases[args[i]] ?? args[i], value = args[i+1];
    if (!value || value.startsWith("--") || (!required.includes(name) && !optional.includes(name) && name !== "--passphrase-fd") || result.has(name)) throw Error("USAGE");
    result.set(name, value);
  }
  if (!required.every(k => result.has(k))) throw Error("USAGE");
  return result;
}

export async function signingKey(opts: Map<string,string>) {
  const fd = opts.get("--passphrase-fd");
  if (fd !== undefined && !/^\d+$/.test(fd)) throw Error("USAGE");
  const dir = appDirectory("data");
  await privateDirectory(dir);
  const envelope = await readPrivateFile(join(dir, "identity.json"), 4096);
  if (fd===undefined) {
    try { return await sessionKey(envelope); } catch(e) { if (!(e instanceof Error && e.message==="UNLOCK_REQUIRED")) throw e; }
  }
  const password = await readPassphrase(fd === undefined ? undefined : Number(fd));
  try { return unlockSigningKey(envelope, password); }
  finally { password.fill(0); }
}

export async function localBinding(args: string[]) {
  const opts = options(args, ["--manifest", "--environment", "--instance", "--wallet"]);
  const base64 = (await readPrivateFile(opts.get("--manifest")!, 350000)).trim();
  const raw = Buffer.from(base64, "base64");
  requireWire(raw.toString("base64") === base64);
  const target = {environment: opts.get("--environment")!, instance: opts.get("--instance")!, wallet: opts.get("--wallet")!};
  const key = await signingKey(opts);
  const now = Date.now();
  const proof = proveBinding(key, raw, target, now, now + 60_000);
  return { ...verifyBinding(raw, target, proof, now), proof: proof.toString("base64") };
}

export async function readKnownWallet(args: string[]) {
  const resume = args.includes("--resume");
  const opts = options(args.filter(k => k !== "--resume"), ["--environment","--instance","--wallet","--agent","--credential","--business-key"]);
  const credential = opts.get("--credential")!;
  if (!/^[1-9][0-9]{0,18}$/.test(credential)) throw Error("USAGE");
  const scope = {environment:opts.get("--environment")!,instance:opts.get("--instance")!,wallet:opts.get("--wallet")!,
    agent:opts.get("--agent")!,credential:BigInt(credential)};
  const config = await readConfig();
  verifySelection(config.expectedWalletId,scope.wallet);
  return signedCall(await signingKey(opts),scope,config.socket,opts.get("--business-key")!,{kind:"wallet.read"},resume);
}
