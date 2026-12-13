import { type Vault, credentialVersion, keyId, publicKey } from "./vault.js";
import { binary, map } from "../protocol/binding.js";
import type { Pin } from "../nodes/registry.js";

// A completed rotation retains the old Owner's original signed command in the encrypted vault.
export function policySignerId(v: Vault, alias: string, pin: Pin, version: unknown): Buffer {
  const current = credentialVersion(v.identity, pin.environment, pin.instance_id);
  if (String(version) === current) return keyId(publicKey(v.identity));
  if (!/^[1-9][0-9]*$/.test(String(version)) || BigInt(String(version)) >= BigInt(current))
    throw Error("UNKNOWN_POLICY_SIGNER");

  const successor = String(BigInt(String(version)) + 1n);
  const records = v.db.prepare("SELECT name FROM vault WHERE name GLOB 'rotation/result/*'").all();
  for (const row of records) {
    const r = v.get<{operation: string; state: string; nodes: {alias: string; state: string; owner_version: string}[]}>(String(row.name));
    if (r?.state !== "COMPLETE" || !r.nodes.some(n => n.alias === alias && n.state === "VERIFIED" && n.owner_version === successor)) continue;
    const original = v.get<{proof: string}>("rotation/request/" + r.operation + "/" + alias);
    if (!original) continue;
    const header = map(binary(original.proof, 8192)).get(1).get(1);
    if (header.get(3) === pin.environment && header.get(4).get(1) === "instance" &&
        header.get(4).get(2) === pin.instance_id && String(header.get(7)) === String(version) &&
        header.get(8) === "owner.rotate.v1" && Buffer.isBuffer(header.get(6)) && header.get(6).length === 32)
      return header.get(6);
  }
  throw Error("UNKNOWN_POLICY_SIGNER");
}
