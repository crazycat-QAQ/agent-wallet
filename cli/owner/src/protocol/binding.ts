import cbor from "cbor";
import { createPublicKey, sign, verify } from "node:crypto";
import { keyId, publicKey, type Vault } from "../state/vault.js";
import { readNode, type Registration } from "../nodes/registry.js";
import { fields, encode, hash } from "./wire.js";
const manifestDomain = "agent-wallet/policy-manifest/v1";
export type Binding = {
  local: string;
  policy?: string;
  pair?: string;
  wallet: string;
  manifest: string;
  application: string;
  expires: number;
  operation: string;
  recovery?: {id:string;source:string;target:string;keyRef:string};
  ownerOnly?: boolean;
  installOperation?: string;
  proof?: string;
};
export function binary(s: unknown, limit: number) {
  if (typeof s !== "string" || !s.length || s.length > 4 * Math.ceil(limit / 3))
    throw Error("INVALID_BINDING_INPUT");
  const raw = Buffer.from(s, "base64");
  if (raw.length > limit || raw.toString("base64") !== s) throw Error("INVALID_BINDING_INPUT");
  return raw;
}
export function map(raw: Buffer) {
  const v = cbor.decodeFirstSync(raw, { preferMap: true, preventDuplicateKeys: true, max_depth: 20 });
  if (!(v instanceof Map) || !encode(v).equals(raw)) throw Error("INVALID_BINDING_INPUT");
  return v;
}
export function parseBinding(v: Vault, b: Binding, node: Registration) {
  const raw = binary(b.manifest, 256 * 1024),
    manifest = map(raw),
    agent = manifest.get(12);
  const restored=v.get<{source:string;keyRef:string}>("recovered-wallet/"+node.pin.environment+"/"+node.pin.instance_id+"/"+b.wallet);
  const source=b.recovery?.source ?? (restored?readNode(v,restored.source).pin.instance_id:node.pin.instance_id);
  if (
    node.pin.role !== "local" ||
    manifest.get(1) !== manifestDomain ||
    manifest.get(2) !== 1 ||
    manifest.get(3) !== node.pin.environment ||
    manifest.get(4) !== source || (restored && manifest.get(6)!==restored.keyRef) ||
    (b.recovery && (b.recovery.target !== node.pin.instance_id || b.recovery.keyRef !== manifest.get(6))) ||
    manifest.get(5) !== b.wallet ||
    !(agent instanceof Map) ||
    !Buffer.isBuffer(agent.get(2)) ||
    !keyId(agent.get(2)).equals(agent.get(3))
  )
    throw Error("BINDING_SCOPE_MISMATCH");
  const digest = hash(manifestDomain, raw);
  return { raw, manifest, agent, digest };
}
export function inspect(v: Vault, b: Binding, node: Registration) {
  const parsed = parseBinding(v, b, node);
  const { manifest, digest } = parsed;
  if (!keyId(publicKey(v.identity)).equals(manifest.get(11))) throw Error("BINDING_SCOPE_MISMATCH");
  return {
    ...parsed,
    // Drafts and proof polls need the verified scope and digest only.
    signManifest: () => encode(fields(manifest, digest, sign(null, digest, v.identity))),
  };
}
export function checkProof(input: ReturnType<typeof inspect>, raw: Buffer, now: number) {
  const { manifest: m, agent: a, digest } = input,
    signed = map(raw),
    message = signed.get(1);
  const replay = message?.get(3),
    issued = replay?.get(4),
    expires = replay?.get(5);
  if (
    !Number.isSafeInteger(issued) ||
    !Number.isSafeInteger(expires) ||
    issued < m.get(13) ||
    expires > m.get(14) ||
    issued > now ||
    expires <= now ||
    expires - issued > 900000
  )
    throw Error("AGENT_PROOF_EXPIRED");
  const domain = "agent-wallet/agent-request/v1",
    session = "policy-agent-binding-v1",
    id = digest.toString("hex");
  const header = fields(
    1,
    domain,
    m.get(3),
    fields("wallet", m.get(4), m.get(5)),
    "ed25519",
    a.get(3),
    a.get(4),
    "agent.binding.v1",
    digest,
  );
  const expected = encode(
    fields(header, a.get(1), fields(id, session, 1, issued, expires), fields(id, session)),
  );
  const key = createPublicKey({
    key: { kty: "OKP", crv: "Ed25519", x: a.get(2).toString("base64url") },
    format: "jwk",
  });
  if (!expected.equals(encode(message)) || !verify(null, hash(domain, expected), key, signed.get(2)))
    throw Error("AGENT_PROOF_INVALID");
}
