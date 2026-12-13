// Offline comparison using the existing locked ethers implementation and public HD fixture.
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {expected, reference} from "../interop-v1/reference_verify.mjs";

const base = JSON.parse(readFileSync(new URL("../interop-v1/vectors.json", import.meta.url))).vectors[0];
const vector = JSON.parse(readFileSync(new URL("expected.json", import.meta.url)));
const ethers = reference(process.argv[2]);
const result = expected(ethers, {...base.input, ...vector.transfer});
assert.deepEqual(Object.keys(vector.public).sort(),
  ["publicKey", "from", "to", "value", "data", "unsignedSerialized", "signingDigest", "signature", "rawSignedTransaction", "txHash"].sort());
for (const [key, value] of Object.entries(vector.public)) assert.equal(result[key], value, key);
// The stored unsigned SDK envelope includes three empty signature fields.
const fields = ethers.decodeRlp("0x" + result.unsignedSerialized.slice(4));
assert.equal(fields.length, 9);
assert.equal(vector.sdkUnsigned, "0x02" + ethers.encodeRlp([...fields, "0x", "0x", "0x"]).slice(2));
console.log("W1 Base nonce 9 public vector verified");
