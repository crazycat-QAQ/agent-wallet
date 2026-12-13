import { createHash } from "node:crypto";
import type { TLSSocket } from "node:tls";
import http from "node:http";
import https from "node:https";
import { checkSecretRecipient, sendFromCurrentController, type Registration } from "./registry.js";

export async function post(
  node: Registration,
  path: string,
  body: Record<string, unknown> | (() => Record<string, unknown>),
  method: "POST" | "PUT" | "GET" = "POST",
  secretWallet?: string,
): Promise<Record<string, unknown>> {
  const url = new URL(node.endpoint);
  const local = url.protocol === "unix:";
  if (!local && url.protocol !== "https:") throw Error("INVALID_ENDPOINT");
  const options: http.RequestOptions & https.RequestOptions = local
    ? { socketPath: decodeURIComponent(url.pathname) }
    : {
        protocol: "https:",
        hostname: url.hostname.replace(/^\[|\]$/g, ""),
        port: url.port || 443,
        minVersion: "TLSv1.3",
        rejectUnauthorized: true,
        ca: node.ca,
      };
  return new Promise((resolve, reject) => {
    const req = (local ? http : https).request(
      {
        ...options,
        method,
        path,
        agent: false,
        headers: { "content-type": "application/json" },
        signal: AbortSignal.timeout(15000),
      },
      (res) => {
        const parts: Buffer[] = [];
        let size = 0;
        res.on("error", reject);
        res.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > 1024 * 1024) req.destroy(Error("NODE_RESPONSE_TOO_LARGE"));
          else parts.push(chunk);
        });
        res.on("end", () => {
          try {
            // S returns plain text on failure. Do not parse it as an A/B JSON envelope.
            if (path === "/v1/backup/register" && res.statusCode !== 200) {
              if (res.statusCode === 503) throw Error("BACKUP_SERVER_UNAVAILABLE");
              if (res.statusCode === 409) throw Error("BACKUP_GRANT_CONFLICT");
              throw Error("BACKUP_REGISTRATION_REJECTED");
            }
            const value = JSON.parse(Buffer.concat(parts).toString());
            if (res.statusCode !== 200 && res.statusCode !== 202)
              throw Error(
                typeof value?.error?.code === "string" && /^[A-Za-z_]{2,64}$/.test(value.error.code)
                  ? "NODE_REJECTED_" + value.error.code.toUpperCase()
                  : "NODE_REJECTED",
              );
            if (!value || typeof value !== "object" || Array.isArray(value))
              throw Error("NODE_RESPONSE_INVALID");
            resolve(value);
          } catch (error) {
            reject(error);
          }
        });
      },
    );
    req.on("error", reject);
    // A query allocates its sequence only after connecting to its trusted endpoint.
    // If the node is offline there is no signed read to reconcile on reconnection.
    req.once("socket", (socket) => {
      socket.once(local ? "connect" : "secureConnect", () => {
        try {
          if (node.certificateSHA256 && (local || createHash("sha256").update((socket as TLSSocket).getPeerCertificate().raw).digest("hex") !== node.certificateSHA256)) throw Error("TLS_PIN_MISMATCH");
          const packet = typeof body === "function" ? body() : body;
          sendFromCurrentController(node,()=>{
          if (secretWallet) checkSecretRecipient(node,secretWallet);
          if (method === "GET") {
            if (typeof packet.body !== "string" || typeof packet.proof !== "string") throw Error("INVALID_QUERY");
            req.setHeader("X-Wallet-Body", packet.body);
            req.setHeader("X-Wallet-Proof", packet.proof);
            req.end();
          } else req.end(JSON.stringify(packet));
          });
        } catch (error) {
          req.destroy(error instanceof Error ? error : Error("REQUEST_PREPARATION_FAILED"));
        }
      });
    });
  });
}
