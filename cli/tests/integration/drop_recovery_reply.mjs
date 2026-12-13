import https from "node:https";

const fetchRPC = globalThis.fetch;
globalThis.fetch = async function (url, init) {
  const fault = process.env.RECOVERY_RPC_FAULT;
  if (!fault) return fetchRPC(url, init);
  const { method } = JSON.parse(init.body);
  if (fault === "lookup-unavailable" && method === "eth_getTransactionByHash")
    throw Error("simulated RPC lookup failure");
  if (method === "eth_sendRawTransaction" && fault !== "lose-broadcast-reply")
    process.exit(93);
  const reply = await fetchRPC(url, init);
  if (fault === "lose-broadcast-reply" && method === "eth_sendRawTransaction") {
    const { result } = await reply.json();
    process.exit(reply.ok && /^0x[0-9a-f]{64}$/.test(result) ? 91 : 92);
  }
  return reply;
};

const request = https.request;
https.request = function (options, callback) {
  if (String(options.port) !== process.env.DROP_PORT || options.path !== process.env.DROP_PATH)
    return request.call(this, options, callback);
  if (process.env.DROP_STATE === "UNAVAILABLE")
    throw Error("TEST_NODE_OFFLINE");
  if (process.env.DROP_STATE === "BEFORE_SEND") {
    const outgoing = request.call(this, options, callback);
    outgoing.end = () => process.exit(91);
    return outgoing;
  }
  return request.call(this, options, (response) => {
    const chunks = [];
    response.on("data", (chunk) => chunks.push(chunk));
    // Register before the transport consumes the result. Only a successful
    // response from the selected node/action can simulate a lost committed reply.
    response.on("end", () => {
      if (response.statusCode !== 200 && response.statusCode !== 202) return;
      const state = JSON.parse(Buffer.concat(chunks)).state;
      if (!process.env.DROP_STATE || state === process.env.DROP_STATE) process.exit(91);
    });
    callback(response);
  });
};
