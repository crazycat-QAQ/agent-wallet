import { NodeRejection } from "../commands/output.js";
import { verify } from "node:crypto";
import { agentDomain, bytes, decode, digest, encode, schema, token, requireWire, type Replay } from "../protocol/wire.js";
import { freshReplay, signedBody, type Client } from "./query.js";
import type { Packet } from "../state/requests.js";

// The local journal orders the stages. Each network stage starts its own
// replay session so a lost or renewed proof cannot leave a sequence gap.
export function stageReplay(ids: Pick<Replay, "request" | "idempotency">): Replay {
  return { ...freshReplay(), request: ids.request, idempotency: ids.idempotency };
}

// The operation and idempotency key stay fixed across a fresh replay session.
export async function postStage(
  c: Client,
  packet: Packet,
  action: string,
  domain: string,
  deliver: (proof: Buffer) => Promise<unknown>,
) {
  try {
    return await deliver(packet.proof);
  } catch (e) {
    if (!(e instanceof NodeRejection && e.walletdCode === "AUTHENTICATION_EXPIRED")) throw e;
    const envelope = schema(decode(packet.proof, 65536), 2);
    const message = schema(envelope.get(1), 4);
    requireWire(verify(null, digest(agentDomain, encode(message)), c.key, bytes(envelope.get(2), 64)));
    const ids = schema(message.get(4), 2);
    const r = stageReplay({ request: token(ids.get(1)), idempotency: token(ids.get(2), 256) });
    const renewed = signedBody(c, action, domain, packet.body, r);
    const expected = schema(schema(decode(renewed, 65536), 2).get(1), 4);
    requireWire(encode(expected.get(1)).equals(encode(message.get(1))) && expected.get(2) === message.get(2));
    return deliver(renewed);
  }
}
