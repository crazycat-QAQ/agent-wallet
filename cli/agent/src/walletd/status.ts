import { type AgentEndpoint, connection } from "../state/config.js";
import http from "node:http";
import https from "node:https";
import type { RequestOptions } from "node:http";
import { record, type Chain } from "../state/config.js";

import { nodeRejection, parseWire } from "../commands/output.js";

export function requestJson(options: RequestOptions, failure: string, body?: string, responseLimit = 65536, timeout = 5000, expectedStatus = 200): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const transport = options.protocol === "https:" ? https : http;
    const req = transport.request({ ...options, agent: false, signal: AbortSignal.timeout(timeout) }, res => {
      const chunks: Buffer[] = [];
      let size = 0;
      res.on("error", () => reject(new Error(failure)));
      res.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > responseLimit) req.destroy(new Error(failure));
        else chunks.push(chunk);
      });
      res.on("end", () => {
        try {
          const payload = parseWire(Buffer.concat(chunks).toString("utf8"));
          if (res.statusCode !== expectedStatus) reject(failure === "NODE_UNAVAILABLE" ? nodeRejection(payload) : new Error(failure));
          else resolve(payload);
        } catch { reject(new Error(failure)); }
      });
    });
    req.on("error", (err: NodeJS.ErrnoException) => {
      const code=err.code ?? "";
      const tlsError = options.protocol === "https:" && (code === "EPROTO" || /CERT|TLS|SSL|ISSUER|SELF_SIGNED/.test(code));
      let reason=failure;
      if(failure==="NODE_UNAVAILABLE" && tlsError)reason="AGENT_TLS_FAILED";
      if(failure==="RPC_UNAVAILABLE"){
        if(tlsError)reason="RPC_TLS_FAILED";
        else if(code==="ENOTFOUND" || code==="EAI_AGAIN")reason="RPC_DNS_FAILED";
      }
      reject(new Error(reason));
    });
    req.end(body);
  });
}

export async function nodeStatus(socketPath: AgentEndpoint) {
  const value = await requestJson({ ...connection(socketPath), path: "/v1/status" }, "NODE_UNAVAILABLE");
  if (!record(value) || value.api_version !== 1 || value.node_role !== "local" ||
      (value.state !== "SEALED" && value.state !== "UNSEALED") ||
      typeof value.identity_ready !== "boolean" || typeof value.development_mode !== "boolean") throw new Error("NODE_RESPONSE");
  return { api_version: 1, node_role: "local", state: value.state, identity_ready: value.identity_ready, development_mode: value.development_mode };
}

export class RpcRejection extends Error {
  constructor(readonly rpcCode: number) { super("RPC_RESPONSE"); }
}
export async function rpc(chain: Chain, method: string, params: unknown[]) {
  const url = chain.rpcUrl;
  const value = await requestJson({
    protocol: url.protocol, hostname: url.hostname.replace(/^\[|\]$/g, ""), port: url.port,
    path: url.pathname + url.search, method: "POST", headers: { "content-type": "application/json" },
    auth: url.username || url.password ? decodeURIComponent(url.username) + ":" + decodeURIComponent(url.password) : undefined,
  }, "RPC_UNAVAILABLE", JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }), 512 * 1024);
  if (record(value) && value.jsonrpc==="2.0" && value.id===1 && record(value.error) &&
      typeof value.error.code==="number" && Number.isSafeInteger(value.error.code)) throw new RpcRejection(value.error.code);
  if (!record(value) || value.jsonrpc !== "2.0" || value.id !== 1 || value.error !== undefined ||
      !Object.hasOwn(value,"result")) throw Error("RPC_RESPONSE");
  return value.result;
}

export async function checkRpc(chain: Chain) {
  const id = await rpc(chain,"eth_chainId",[]);
  if (typeof id !== "string" || !/^0x[1-9a-fA-F][0-9a-fA-F]{0,63}$/.test(id)) throw Error("RPC_RESPONSE");
  if (BigInt(id) !== BigInt(chain.chainId)) throw Error("RPC_CHAIN_MISMATCH");
}
