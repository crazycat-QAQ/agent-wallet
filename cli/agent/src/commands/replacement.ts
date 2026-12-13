import { context } from "./chain.js";
import { options } from "./signed.js";
import { prepare, preview } from "./payment.js";
import { original, replacementBody } from "../protocol/replacement.js";
import { publicIdentity } from "../identity/envelope.js";
import { RequestJournal } from "../state/requests.js";
import { requireWire, token } from "../protocol/wire.js";
import { readTransaction } from "./abort.js";

export async function replacement(args: string[], cancel: boolean) {
  const job = token(args[0]);
  const opts = options(args.slice(1), ["--business-key"], ["--wallet", "--chain", ...(cancel ? ["--grant-id", "--grant-hash"] : [])]);
  const hex = opts.get("--grant-hash");
  if (opts.has("--grant-id") !== opts.has("--grant-hash") || (hex && !/^[0-9a-f]{64}$/.test(hex))) throw Error("USAGE");
  const grant = hex ? { id: token(opts.get("--grant-id")), hash: Buffer.from(hex, "hex") } : undefined;
  const c = await context(opts);
  if (cancel && !grant && !c.wallet.actions.includes("transaction.cancel-own")) throw Error("CANCEL_GRANT_REQUIRED");
  const db = await RequestJournal.open();
  try {
    const source = original(db, { ...c.scope, keyId: publicIdentity(c.key).key_id }, job, c.wallet.mode);
    const view = await readTransaction(c, job);
    requireWire(source.plan.chain === c.config.chain.chainId && view.plan_hash === "0x" + source.plan.hash &&
      String(view.nonce) === String(source.plan.nonce) && String(view.nonce_generation) === String(source.plan.generation));
    const body = replacementBody(c.scope, source, grant ?? (cancel ? "CANCEL_OWN" : "SPEEDUP"));
    return preview(c, await prepare(c, opts.get("--business-key")!, body, source.from, false));
  } finally { db.close(); }
}
