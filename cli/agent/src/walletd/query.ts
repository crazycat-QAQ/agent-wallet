import { connection } from "../state/config.js";
import { randomUUID } from "node:crypto";
import { type context } from "../commands/chain.js";
import { digest, encode, fields, signRequest, token, type Replay } from "../protocol/wire.js";
import { requestJson } from "./status.js";

export type Client = Awaited<ReturnType<typeof context>>;
export function freshReplay(): Replay {
  const issued = Date.now();
  return {
    message: randomUUID(),
    request: randomUUID(),
    session: randomUUID(),
    idempotency: randomUUID(),
    sequence: 1n,
    issued,
    expires: issued + 60000,
  };
}
export function signedBody(c: Client, action: string, domain: string, body: Buffer, replay: Replay) {
  return signRequest(c.key, c.scope, action + ".v1", digest(domain + "\0", body), replay);
}
export async function query(
  c: Client,
  action: string,
  path: string,
  request = "",
  after = 0n,
  afterId = "",
  limit = 0,
  timeout = 0,
) {
  if (request) token(request);
  const r = freshReplay(),
    domain = "agent-wallet/transaction-query-body/v1";
  const body = encode(
    fields(
      domain,
      1,
      action,
      c.scope.environment,
      c.scope.instance,
      c.scope.wallet,
      request,
      r.request,
      after,
      afterId,
      limit,
      timeout,
    ),
  );
  const proof = signedBody(c, action, domain, body, r);
  return requestJson(
    {
      ...connection(c.config.socket),
      path,
      method: "GET",
      headers: { "X-Wallet-Body": body.toString("base64"), "X-Wallet-Proof": proof.toString("base64") },
    },
    "NODE_UNAVAILABLE",
    undefined,
    512 * 1024,
    (timeout + 5) * 1000,
  );
}
