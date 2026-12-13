// Interrupt a selected walletd path or RPC method before sending, or after a successful reply.
import http from "node:http";
import {appendFileSync} from "node:fs";

import https from "node:https";

for (const transport of [http, https]) {
  const request = transport.request;
  transport.request = function (options, callback) {
    if (process.env.TRACE_DISCOVERY && options.socketPath && options.path.startsWith("/v1/agent/discovery:"))
      appendFileSync(process.env.TRACE_DISCOVERY, options.path+"\n");
    let method;
    const req = request.call(this, options, (response) => {
      const match =
        options.socketPath || transport === https
          ? options.path.endsWith(process.env.DROP_PAYMENT_REPLY)
          : method === process.env.DROP_PAYMENT_REPLY;
      if (!match || ![200, 202].includes(response.statusCode)) return callback(response);
      response.resume();
      response.on("end", () => process.exit(91));
    });
    const end = req.end;
    req.end = function (body, ...args) {
      if (!options.socketPath && typeof body === "string") method = JSON.parse(body).method;
      const before = process.env.DROP_BEFORE_SEND;
      if (before && (options.path?.endsWith(before) || method === before)) process.exit(92);
      return end.call(this, body, ...args);
    };
    return req;
  };
}
