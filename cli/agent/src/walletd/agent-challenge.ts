import { type AgentEndpoint, connection } from "../state/config.js";
import { type KeyObject } from "node:crypto";
import { publicIdentity } from "../identity/envelope.js";
import { signChallenge, type Challenge, type Purpose } from "../protocol/challenge.js";
import { requireWire, token } from "../protocol/wire.js";
import { record } from "../state/config.js";
import { requestJson } from "./status.js";

export function exactReply(value: unknown, fields: string[]): Record<string, unknown> {
  requireWire(record(value) && Object.keys(value).length === fields.length && fields.every(k => Object.hasOwn(value, k)));
  return value;
}

export function binary(value: unknown, max: number) {
  requireWire(typeof value === "string" && value.length > 0 && value.length <= 4 * Math.ceil(max / 3));
  const raw = Buffer.from(value, "base64");
  requireWire(raw.length <= max && raw.toString("base64") === value);
  return raw;
}

export function agentPost(socket: AgentEndpoint, path: string, body: object, limit = 16384, timeout = 5000) {
  return requestJson({...connection(socket), method: "POST", path, headers: {"content-type": "application/json"}},
    "NODE_UNAVAILABLE", JSON.stringify(body), limit, timeout);
}

export async function obtainChallenge(socket: AgentEndpoint, key: KeyObject, purpose: Purpose,
  target: {environment?: string; instance?: string}) {
  const keyId = publicIdentity(key).key_id;
  const binding = purpose.kind === "binding.claim";
  const path = binding ? "/v1/agent/bindings:challenge" : "/v1/agent/discovery:challenge";
  const response = await agentPost(socket, path, {version: 1, key_id: keyId,
    ...(binding && {application_id: token(purpose.application)})});
  const fields = ["version", "environment", "instance_id", "key_id", "challenge", "issued_at", "expires_at"];
  if (binding) fields.push("application_id");
  const r = exactReply(response, fields);
  requireWire(r.version === 1 && r.key_id === keyId && (!binding || r.application_id === purpose.application));
  const environment = token(r.environment, 64), instance = token(r.instance_id);
  requireWire((target.environment === undefined || environment === target.environment) &&
    (target.instance === undefined || instance === target.instance));
  requireWire(typeof r.issued_at === "number" && typeof r.expires_at === "number");
  const challenge: Challenge = {environment, instance, keyId: Buffer.from(keyId, "hex"),
    nonce: binary(r.challenge, 32), issued: r.issued_at, expires: r.expires_at};
  const signature = signChallenge(key, challenge, purpose, Date.now()).toString("base64");
  return {challenge, signature};
}
