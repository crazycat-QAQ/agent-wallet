import { connection } from "../state/config.js";
import {
  concat,
  decodeRlp,
  encodeRlp,
  getBytes,
  hexlify,
  keccak256,
  recoverAddress,
  stripZerosLeft,
  toBeHex,
  zeroPadValue,
} from "../ethers.js";
import { type Prepared } from "./confirm.js";
import { type Client, query, freshReplay, signedBody } from "../walletd/query.js";
import { requireWire, fields, encode, token } from "../protocol/wire.js";
import { numberWord, type verifyPlan } from "../protocol/plan.js";
import { checkRpc, rpc, requestJson, RpcRejection } from "../walletd/status.js";
import { RequestJournal } from "../state/requests.js";
import { record } from "../state/config.js";

type Plan = ReturnType<typeof verifyPlan>;
export function verifyRaw(plan: Plan, raw: string, payloadHash: string, recordedHash: unknown) {
  requireWire(payloadHash === recordedHash && /^0x02(?:[0-9a-f]{2})+$/.test(raw) &&
    raw.length < 160 * 1024 && keccak256(raw) === payloadHash);
  const parts = decodeRlp("0x" + raw.slice(4));
  requireWire(Array.isArray(parts) && parts.length === 12 && "0x02" + encodeRlp(parts).slice(2) === raw);
  const t = plan.tx,
    quantity = (n: bigint) => stripZerosLeft(toBeHex(n));
  const hex = (i: number) => {
    const value = t.get(i);
    requireWire(Buffer.isBuffer(value));
    return hexlify(value);
  };
  const expected = [
    quantity(BigInt(plan.chain)),
    quantity(plan.nonce),
    quantity(numberWord(t.get(9))),
    quantity(numberWord(t.get(8))),
    quantity(BigInt(String(t.get(7)))),
    hex(3),
    quantity(numberWord(t.get(5))),
    hex(6),
    [],
  ];
  requireWire(encodeRlp(parts.slice(0, 9)) === encodeRlp(expected));
  const [parity, r, s] = parts.slice(9);
  requireWire(
    (parity === "0x" || parity === "0x01") &&
      typeof r === "string" &&
      typeof s === "string" &&
      r === stripZerosLeft(r) &&
      s === stripZerosLeft(s) &&
      getBytes(r).length <= 32 &&
      getBytes(s).length <= 32,
  );
  const signer = recoverAddress(keccak256(concat(["0x02", encodeRlp(expected)])), {
    yParity: parity === "0x" ? 0 : 1,
    r: zeroPadValue(r, 32),
    s: zeroPadValue(s, 32),
  });
  requireWire(signer.toLowerCase() === hex(2));
}
export async function transactionView(c: Client, p: Prepared) {
  const result = await query(c, "transaction.read", "/v1/transactions/" + p.plan.job, p.plan.job);
  requireWire(record(result) && result.wallet_id === c.scope.wallet && record(result.transaction));
  const v = result.transaction;
  requireWire(
    v.request_id === p.plan.job &&
      v.chain_id === p.plan.chain &&
      v.plan_hash === "0x" + p.plan.hash &&
      String(v.nonce) === String(p.plan.nonce) &&
      String(v.nonce_generation) === String(p.plan.generation),
  );
  return v;
}

async function transactionSeen(c: Client, hash: string) {
  const seen = await rpc(c.config.chain, "eth_getTransactionByHash", [hash]);
  if (seen === null) return false;
  requireWire(record(seen) && seen.hash === hash);
  return true;
}

export async function broadcast(c: Client, p: Prepared, label: string, observed?:Awaited<ReturnType<typeof transactionView>>) {
  const view = observed ?? await transactionView(c, p);
  if (typeof view.transaction_hash === "string" && typeof view.signing_attempt_id === "string") {
    const journal = await RequestJournal.open();
    try {
      const old = journal.activeBroadcast(view.transaction_hash, label);
      if (old) {
        // This label was persisted after verifyRaw, before the RPC send. A
        // crash may have lost the answer. Lookup needs no raw transaction lease.
        let outcome = old.outcome;
        if (!outcome) {
          await checkRpc(c.config.chain);
          if (await transactionSeen(c, view.transaction_hash)) {
            outcome = journal.finishBroadcast(old.id, "SUBMITTED");
          }
        }
        return {
          view,
          observation: {
            report_id: old.id,
            outcome: outcome ?? "UNKNOWN",
            transaction_hash: view.transaction_hash,
            attempt: view.signing_attempt_id,
          },
        };
      }
    } finally {
      journal.close();
    }
  }
  // A signed job stays SIGNED even when its account is quarantined or another
  // transaction won the nonce. Only an existing report can be replayed then.
  if (view.state !== "SIGNED" || view.nonce_finalized !== false || view.finalized !== false ||
      view.recovery_required !== false || view.execution_status === "RECOVERY_REQUIRED") return { view };
  const attempt = token(view.signing_attempt_id);
  const r = freshReplay(),
    domain = "agent-wallet/signed-payload-read-body/v1";
  const body = encode(
    fields(
      domain,
      1,
      c.scope.environment,
      c.scope.instance,
      c.scope.wallet,
      p.plan.job,
      r.request,
      Buffer.from(p.plan.hash, "hex"),
    ),
  );
  const signed = signedBody(c, "transaction.signed-payload", domain, body, r);
  const payload = await requestJson(
    {
      ...connection(c.config.socket),
      path: "/v1/transactions/" + p.plan.job + "/signed-payload",
      headers: {
        "X-Wallet-Body": body.toString("base64"),
        "X-Wallet-Proof": signed.toString("base64"),
      },
    },
    "NODE_UNAVAILABLE",
    undefined,
    256 * 1024,
  );
  requireWire(
    record(payload) &&
      payload.request_id === p.plan.job &&
      typeof payload.raw_signed_transaction === "string" &&
      typeof payload.transaction_hash === "string",
  );
  const hash = payload.transaction_hash;
  verifyRaw(p.plan, payload.raw_signed_transaction, hash, view.transaction_hash);
  await checkRpc(c.config.chain);
  const db = await RequestJournal.open();
  try {
    const obs = db.beginBroadcast(hash, label);
    let outcome = obs.outcome ? String(obs.outcome) : undefined;
    if (!outcome && obs.first) {
      let answer;
      try {
        answer = await rpc(c.config.chain, "eth_sendRawTransaction", [payload.raw_signed_transaction]);
      } catch (e) {
        if (e instanceof RpcRejection && [-32602, -32003].includes(e.rpcCode)) outcome = "FAILED";
      }
      if (answer !== undefined && answer !== hash) throw Error("RPC_RESPONSE");
      if (answer === hash) outcome = "SUBMITTED";
    }
    if (!outcome) {
      if (await transactionSeen(c, hash)) outcome = "SUBMITTED";
      else if (obs.first) outcome = "TIMED_OUT";
    }
    if (outcome) outcome = db.finishBroadcast(obs.id, outcome);
    return {
      view,
      observation: { transaction_hash: hash, report_id: obs.id, outcome: outcome ?? "UNKNOWN", attempt },
    };
  } finally {
    db.close();
  }
}
