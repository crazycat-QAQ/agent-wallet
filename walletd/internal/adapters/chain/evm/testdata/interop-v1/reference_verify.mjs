// Read-only, offline ethers oracle for PUBLIC test keys. No provider or wallet API.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
export function reference(runtime) {
  const require = createRequire(join(resolve(runtime), "package.json"));
  const ethers = require("ethers");
  assert.equal(ethers.version, "6.17.0");
  assert.equal(readFileSync(join(runtime, "package-lock.json"), "utf8"), readFileSync(join(here, "reference/package-lock.json"), "utf8"));
  return ethers;
}

export function expected(ethers, input) {
  const wallet = ethers.HDNodeWallet.fromPhrase(input.mnemonic, input.passphrase, input.path);
  assert.equal(wallet.provider, null);
  let to, value, data;
  if (input.operation === "EVM_NATIVE_TRANSFER") {
    to = input.to; value = BigInt(input.amount); data = "0x";
  } else if (input.operation === "EVM_ERC20_TRANSFER") {
    to = input.tokenContract; value = 0n;
    data = new ethers.Interface(["function transfer(address,uint256)"]).encodeFunctionData("transfer", [input.to, BigInt(input.amount)]);
  } else {
    assert.equal(input.operation, "EVM_TRUSTED_CONTRACT_CALL");
    to = input.contractAddress; value = BigInt(input.nativeValue);
    data = input.dataRepeatHex === undefined ? input.data : "0x" + input.dataRepeatHex.repeat(input.dataRepeatCount);
  }
  assert.ok(ethers.getBytes(data).length <= 65536);
  const nonce = Number(input.nonce);
  assert.ok(Number.isSafeInteger(nonce) && nonce >= 0); // ethers nonce uses JS Number.
  const tx = ethers.Transaction.from({type: 2, chainId: BigInt(input.chainID), nonce,
    gasLimit: BigInt(input.gasLimit), maxFeePerGas: BigInt(input.maxFeePerGas),
    maxPriorityFeePerGas: BigInt(input.maxPriorityFeePerGas), to, value, data, accessList: []});
  const signingDigest = tx.unsignedHash;
  const signature = wallet.signingKey.sign(signingDigest);
  tx.signature = signature;
  const restored = ethers.Transaction.from(tx.serialized);
  assert.equal(restored.from.toLowerCase(), wallet.address.toLowerCase());
  assert.equal(restored.unsignedHash, signingDigest);
  assert.equal(ethers.keccak256(tx.serialized), tx.hash);
  return {privateKey: wallet.privateKey, publicKey: wallet.signingKey.compressedPublicKey,
    from: wallet.address.toLowerCase(), to: to.toLowerCase(), value: value.toString(), data,
    unsignedSerialized: tx.unsignedSerialized, signingDigest,
    signature: signature.r + signature.s.slice(2) + (signature.yParity === 0 ? "00" : "01"),
    rawSignedTransaction: tx.serialized, txHash: tx.hash};
}

function main(runtime) {
  assert.ok(runtime && process.argv.length === 3, "supply the locked temporary runtime directory");
  const manifest = JSON.parse(readFileSync(join(here, "manifest.json"), "utf8"));
  for (const name of ["vectors.json", "reference/package.json", "reference/package-lock.json", "reference_verify.mjs", "reference_verify.py"]) {
    assert.equal(createHash("sha256").update(readFileSync(join(here, name))).digest("hex"), manifest.files[name]);
  }
  const ethers = reference(runtime);
  const doc = JSON.parse(readFileSync(join(here, "vectors.json"), "utf8"));
  assert.equal(doc.schema, "walletd/evm-interop/v1");
  assert.equal(doc.reference.version, ethers.version);
  assert.equal(doc.vectors.length, 12);
  for (const row of doc.vectors) assert.deepEqual(expected(ethers, row.input), row.expected, row.name);
  process.stdout.write("Verified 12 offline ethers 6.17.0 HD/ABI/digest/signature/raw-transaction/hash vectors.\n");
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main(process.argv[2]);
