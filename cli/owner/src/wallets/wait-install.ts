import { setTimeout as delay } from "node:timers/promises";
import { type Vault } from "../state/vault.js";
import { type Binding } from "../protocol/binding.js";
import { bindingCommand } from "./binding.js";
import { localTime } from "../output.js";

export async function waitInstall(v: Vault, application: string, opts: Record<string, string>) {
  const slot = "binding/" + application;
  const draft = v.get<Binding>(slot)!;
  process.stderr.write(
    process.stderr.isTTY && !opts.json ? [
      "Waiting for the Agent to prove key ownership",
      "  Application     "+application,
      "  Wallet          "+draft.wallet,
      "  Deadline        "+localTime(draft.expires),
      "Run agent prove-binding in the Agent terminal. Keep this window open.\n",
    ].join("\n") : JSON.stringify({
      application_id: application,
      wallet_id: draft.wallet,
      state: "WAITING_FOR_PROOF",
      expires_at: draft.expires,
    },null,process.stderr.isTTY && process.stdout.isTTY ? 2 : undefined) + "\n",
  );
  // Local first activation uses the original verified backup and wallet version.
  if (["creation", "verification", "wallet-version", "package-hash"].some((k) => opts[k] !== undefined))
    await bindingCommand(v, "prepare", application, opts);

  let renewalNotified = false;
  for (;;) {
    // A lost install reply must be reconciled before reading a new proof, even after expiry.
    if (v.get<Binding>(slot)?.proof) {
      try {
        return await bindingCommand(v, "install", application, opts);
      } catch (error) {
        if (!(error instanceof Error) || error.message !== "AGENT_PROOF_EXPIRED") throw error;
        const r = await bindingCommand(v, "retry-proof", application, opts);
        if (r.state === "ALREADY_INSTALLED") return await bindingCommand(v, "install", application, opts);
        renewalNotified = true;
        process.stderr.write("AGENT_PROOF_RENEWAL_REQUIRED\n");
      }
    }
    if (Date.now() >= draft.expires) throw Error("BINDING_DRAFT_EXPIRED");
    try {
      const r = await bindingCommand(v, "read", application, opts);
      if (r.state === "PROVED") continue;
      if (r.state === "EXPIRED") throw Error("BINDING_DRAFT_EXPIRED");
      if (r.state !== "DRAFT") throw Error("INVALID_BINDING_STATE");
    } catch (error) {
      if (!(error instanceof Error) || error.message !== "AGENT_PROOF_EXPIRED") throw error;
      if (!renewalNotified) process.stderr.write("AGENT_PROOF_RENEWAL_REQUIRED\n");
      renewalNotified = true;
    }
    await delay(Math.min(2000, Math.max(0, draft.expires - Date.now())));
  }
}
