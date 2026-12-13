import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { decode, encode, fields } from "../dist/protocol/wire.js";
import { numberWord, verifyPlan, confirmDomain } from "../dist/protocol/plan.js";
import { replacementBody, replacementTarget, verifyReplacement } from "../dist/protocol/replacement.js";
import { intentBody } from "../dist/commands/intent.js";

test("speedup commits the entire source binding and same slot before confirmation", () => {
  const fixture = JSON.parse(readFileSync(new URL("../../../walletd/internal/adapters/canonicalcbor/testdata/evm-plan-v1/vectors.json", import.meta.url))).vectors[0];
  const raw = decode(Buffer.from(fixture.cborHex, "hex"), 96000), binding = raw.get(4), tx = raw.get(7);
  const scope = { environment: "test", instance: binding.get(5), wallet: binding.get(6) };
  const input = intentBody("native", fields(...[1,2,3,4,5,6,7].map(k => binding.get(k))),
    fields(tx.get(7), tx.get(8), tx.get(9)), tx.get(3), numberWord(tx.get(5)), null, null, "");
  function receipt(id, generation = 1) {
    const bytes = encode(raw);
    const confirmation = fields(confirmDomain, "test", scope.instance, scope.wallet, id, bytes, generation, 2, null);
    return { request_id: id, plan: bytes.toString("base64"), confirmation_body: encode(confirmation).toString("base64") };
  }
  const from = fixture.input.from, plan = verifyPlan(receipt("R9"), input, from, "local_hd", "test");
  const source = { plan, raw: decode(encode(raw), 96000), from, input };
  const v = decode(replacementBody(scope, source), 96000);
  const prices = decode(v.get(9), 72000).get(5);
  tx.set(8, prices.get(2)); tx.set(9, prices.get(3));
  const check = (g = 1) => verifyReplacement(receipt("R10", g), v, source, "local_hd", scope);
  assert.equal(check().nonce, plan.nonce);
  assert.throws(() => check(2));
  for (const [key, value] of [[3, Buffer.alloc(20)], [4, 8], [6, Buffer.from("01","hex")], [8, plan.tx.get(8)]]) {
    const previous = tx.get(key); tx.set(key, value);
    assert.throws(() => check()); tx.set(key, previous);
  }
  const cancel = decode(replacementBody(scope, source, { id: "G1", hash: Buffer.alloc(32, 1) }), 96000);
  const own = decode(replacementBody(scope, source, "CANCEL_OWN"), 96000);
  assert.equal(replacementTarget(own).action, "transaction.cancel-own");
  assert.equal(replacementTarget(cancel).action, "transaction.nonce-repair.prepare");
  assert.equal(own.get(7), "");
  assert.deepEqual(own.get(8), Buffer.alloc(32));
  assert.deepEqual(own.get(9), cancel.get(9));
  const self = decode(cancel.get(9), 72000);
  assert.equal(cancel.get(6), "CANCEL");
  assert.equal(self.get(5).get(1), 21000);
  assert.deepEqual(self.get(6), plan.tx.get(2));
  assert.equal(numberWord(self.get(7)), 0n);
  assert.equal(self.get(9), null);
  assert.throws(() => verifyReplacement(receipt("C1"), cancel, source, "local_hd", scope));
  binding.set(11, "m/7"); assert.throws(() => check());
});
