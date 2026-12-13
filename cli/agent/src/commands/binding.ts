import { RequestJournal } from "../state/requests.js";
import { digest, schema, decode } from "../protocol/wire.js";
import { options, signingKey } from "./signed.js";
import { readConfig, verifySelection } from "../state/config.js";
import { proveBinding, verifyBinding } from "../protocol/binding.js";
import { requireWire, token } from "../protocol/wire.js";
import { agentPost, binary, exactReply, obtainChallenge } from "../walletd/agent-challenge.js";

export async function handoffBinding(args: string[]) {
  const recovering = args.includes("--recovery");
  const withSource = recovering || args.includes("--source-instance") || args.includes("--key-ref");
  const opts = options(args, ["--application", "--environment", "--instance", "--wallet",
    ...(recovering ? ["--recovery"] : []), ...(withSource ? ["--source-instance", "--key-ref"] : [])]);
  const application = token(opts.get("--application")), environment = token(opts.get("--environment"), 64);
  const instance = token(opts.get("--instance")), wallet = token(opts.get("--wallet"));
  const source = withSource ? token(opts.get("--source-instance")) : instance;
  const keyRef = withSource ? token(opts.get("--key-ref")) : undefined;
  if (withSource) requireWire(source !== instance);
  const config = await readConfig();
  verifySelection(config.expectedWalletId, wallet);
  const key = await signingKey(opts);
  const {challenge, signature} = await obtainChallenge(config.socket, key, {kind: "binding.claim", application},
    {environment, instance});
  const prefix = "/v1/agent/bindings:";
  const response = await agentPost(config.socket, prefix + "claim", {version: 1, application_id: application,
    challenge: challenge.nonce.toString("base64"), signature}, 360000);
  const fields = ["application_id", "manifest", "manifest_hash", "expires_at"];
  if (recovering) fields.push("recovery");
  const claim = exactReply(response, fields);
  requireWire(claim.application_id === application && typeof claim.expires_at === "number" && Number.isSafeInteger(claim.expires_at));
  if (recovering) {
    const r = exactReply(claim.recovery, ["recovery_id", "source_instance", "new_instance", "key_ref"]);
    requireWire(r.recovery_id === opts.get("--recovery") && r.source_instance === source &&
      r.new_instance === instance && r.key_ref === keyRef);
  }
  const raw = binary(claim.manifest, 256 * 1024);
  const now = Date.now(), target = {environment, instance: source, wallet};
  const manifest = schema(decode(raw, 256 * 1024), 16);
  requireWire(manifest.get(4) === source && (!withSource || manifest.get(6) === keyRef));
  const hash = digest("agent-wallet/policy-manifest/v1", raw).toString("hex");
  requireWire(hash === claim.manifest_hash && now < claim.expires_at);
  const expires = Math.min(now + 60_000, claim.expires_at);
  const journal = await RequestJournal.open();
  let proof: Buffer;
  try {
    proof = journal.bindingProof(environment, instance, application, challenge.keyId.toString("hex"),
      hash, now, expires, () => proveBinding(key, raw, target, now, expires));
  } finally { journal.close(); }
  const verified = verifyBinding(raw, target, proof, now);
  requireWire(verified.manifest_hash === claim.manifest_hash);
  const receipt = exactReply(await agentPost(config.socket, prefix + "prove", {version: 1, application_id: application,
    manifest_hash: verified.manifest_hash, proof: proof.toString("base64")}),
    ["application_id", "manifest_hash", "state", "issued_at", "proof_expires_at"]);
  requireWire(receipt.application_id === application && receipt.manifest_hash === verified.manifest_hash &&
    receipt.state === "PROVED" && receipt.issued_at === verified.issued_at && receipt.proof_expires_at === verified.expires_at);
  return receipt;
}
