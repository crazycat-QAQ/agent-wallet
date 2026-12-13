import { readFileSync, writeFileSync } from "node:fs";
import { getAddress } from "../ethers.js";
import { token, readNode } from "../nodes/registry.js";
import { keyId, publicKey, type Vault } from "../state/vault.js";
import { policySignerId } from "../state/policy-signer.js";
import { binary, map } from "./binding.js";
import { encode, fields, hash, zero } from "./wire.js";

const domain = "agent-wallet/policy-manifest/v1";
function check(value: unknown): asserts value {
  if (!value) throw Error("INVALID_POLICY_SPEC");
}
function obj(value: unknown, names: string) {
  check(value && typeof value === "object" && !Array.isArray(value));
  const v = value as Record<string, unknown>;
  check(Object.keys(v).every((k) => names.split(" ").includes(k)));
  return v;
}
function unsigned(value: unknown, max = (1n << 63n) - 1n) {
  check(typeof value === "string" && /^(0|[1-9][0-9]*)$/.test(value) && value.length <= 78);
  const n = BigInt(value);
  check(n <= max);
  return n;
}
function list(v: unknown, limit = 128) {
  check(Array.isArray(v) && v.length <= limit);
  return v;
}
function pair(v: unknown) {
  const a = list(v);
  check(a.length === 2);
  return a;
}
function amount(v: unknown) {
  return Buffer.from(
    unsigned(v, (1n << 256n) - 1n)
      .toString(16)
      .padStart(64, "0"),
    "hex",
  );
}
function limits(v: unknown) {
  const [a, b] = pair(v);
  check(unsigned(a, (1n << 256n) - 1n) <= unsigned(b, (1n << 256n) - 1n));
  return fields(amount(a), amount(b));
}
function metadata(v: unknown) {
  const [a, b] = pair(v);
  return fields(unsigned(a, 255n), positive(b));
}
function address(v: unknown) {
  check(typeof v === "string" && /^(0x)?[a-fA-F0-9]{40}$/.test(v));
  try {
    return Buffer.from(getAddress(v).slice(2), "hex");
  } catch {
    throw Error("INVALID_POLICY_ADDRESS_CHECKSUM");
  }
}
function positive(value: unknown, max = (1n << 63n) - 1n) {
  const n = unsigned(value, max);
  check(n > 0n);
  return n;
}
function ordered<T>(items: T[], key: (item: T) => string) {
  check(items.every((item, i) => i === 0 || key(items[i - 1]) < key(item)));
  return items;
}
const supportedScopes = new Set([
  "wallet.read",
  "address.derive",
  "events.read",
  ...[
    "quota",
    "prepare",
    "confirm",
    "read",
    "wait",
    "signed-payload",
    "report-broadcast",
    "reconcile",
    "speedup",
    "cancel-own",
    "nonce-repair.prepare",
    "cancel",
  ].map((a) => "transaction." + a),
]);
function chain(value: unknown) {
  const c = obj(
    value,
    "chainID allowNative recipients denied tokens trusted nativeMetadata nativeValue fees gasBudget outstanding variants feeContract",
  );
  check(
    typeof c.chainID === "string" &&
      unsigned(c.chainID, (1n << 256n) - 1n) > 0n &&
      typeof c.allowNative === "boolean",
  );
  const fees = list(c.fees);
  check(fees.length === 3);
  const tokens = list(c.tokens, 64).map((x) => {
    const t = obj(x, "contract metadata amount");
    return fields(address(t.contract), metadata(t.metadata), limits(t.amount));
  });
  const recipientList = (v: unknown, limit: number) =>
    ordered(list(v, limit).map(address), (a) => a.toString("hex"));
  const gas = positive(fees[0], (1n << 64n) - 1n),
    cap = unsigned(fees[1], (1n << 256n) - 1n),
    tip = unsigned(fees[2], (1n << 256n) - 1n);
  check(tip <= cap && unsigned(pair(c.nativeValue)[0], (1n << 256n) - 1n) + gas * cap < 1n << 256n);
  const evm = fields(
    "eip155",
    c.chainID,
    "evm/eip1559/v1",
    1,
    c.allowNative,
    recipientList(c.recipients, 128),
    recipientList(c.denied, 128),
    ordered(tokens, (t) => (t.get(1) as Buffer).toString("hex")),
    recipientList(c.trusted, 64).map((x) => fields(x, "all_methods", "outer_transaction_only")),
    metadata(c.nativeMetadata),
    limits(c.nativeValue),
    fields(gas, amount(fees[1]), amount(fees[2])),
    limits(c.gasBudget),
    positive(c.outstanding),
    positive(c.variants),
  );
  if (c.feeContract !== undefined) {
    check(
      [
        "execution/cap/v1",
        "inclusive-rollup/cap/v1",
        "additive-rollup/cap/v1",
        "additive-rollup/estimate/v1",
      ].includes(typeof c.feeContract === "string" ? c.feeContract : ""),
    );
    evm.set(16, c.feeContract);
  }
  return evm;
}
export function compilePolicy(v: Vault, wallet: string, opts: Record<string, string>) {
  const pin = readNode(v, token(opts.local)).pin;
  const restored = v.get<{source:string;keyRef:string}>(
    ["recovered-wallet",pin.environment,pin.instance_id, token(wallet)].join("/"));
  const source = restored ? readNode(v,restored.source).pin : pin;
  const s = obj(
    JSON.parse(readFileSync(opts.spec, "utf8")),
    "keyRef ownerVersion agentID agentPublicKey agentVersion bindingVersion agentStatus scopes notBefore expiresAt rules",
  );
  check(
    pin.role === "local" && source.role === "local" && pin.environment === source.environment &&
      (!restored || restored.keyRef === s.keyRef) &&
      typeof s.agentPublicKey === "string" && /^[a-f0-9]{64}$/.test(s.agentPublicKey),
  );
  const pub = Buffer.from(s.agentPublicKey, "hex"),
    owner = keyId(publicKey(v.identity));
  check(
    !keyId(pub).equals(owner) &&
      ["ACTIVE", "SUSPENDED", "REVOKED"].includes(typeof s.agentStatus === "string" ? s.agentStatus : ""),
  );
  const r = obj(s.rules, "window count countReverted rate chains");
  check(
    ["utc_day", "rolling_24h"].includes(typeof r.window === "string" ? r.window : "") &&
      typeof r.countReverted === "boolean",
  );
  const [window, rate] = pair(r.rate);
  const rules = fields(
    1,
    r.window,
    unsigned(r.count),
    r.countReverted,
    fields(positive(window, 86400n), unsigned(rate)),
    ordered(list(r.chains, 8).map(chain), (c) => String(c.get(2))),
  );
  let version = 1n;
  let previous: Buffer = zero;
  let previousPaymentScopes: string[] | undefined;
  if (opts.previous) {
    const raw = binary(readFileSync(opts.previous, "utf8").trim(), 256 * 1024),
      prior = map(raw);
    check(
      prior.get(1) === domain &&
        prior.get(3) === pin.environment &&
        prior.get(4) === source.instance_id &&
        prior.get(5) === wallet &&
        prior.get(6) === s.keyRef &&
        policySignerId(v, opts.local, pin, prior.get(10)).equals(prior.get(11)),
    );
    const agent = prior.get(12);
    if (
      agent.get(1) === s.agentID &&
      pub.equals(agent.get(2)) &&
      String(agent.get(4)) === s.agentVersion &&
      String(agent.get(5)) === s.bindingVersion
    ) {
      const priorScopes = list(agent.get(7)).map(token);
      if (priorScopes.includes("transaction.prepare") && priorScopes.includes("transaction.confirm"))
        previousPaymentScopes = priorScopes;
    }
    version = BigInt(prior.get(7)) + 1n;
    previous = hash(domain, raw);
  }
  const scopes = list(s.scopes).map(token);
  check(
    scopes.length > 0 &&
      scopes.length <= 16 &&
      scopes.every((s) => supportedScopes.has(s)) &&
      scopes.every((x, i) => !i || scopes[i - 1] < x),
  );
  const own = "transaction.cancel-own",
    grant = "transaction.nonce-repair.prepare";
  const canSend = scopes.includes("transaction.prepare") && scopes.includes("transaction.confirm");
  const effective = new Set(scopes);
  if (opts["require-cancel-grant"]) {
    check(!opts["allow-cancel-own"] && canSend);
    effective.delete(own);
    effective.add(grant);
  } else if (
    opts["allow-cancel-own"] ||
    (canSend && (!previousPaymentScopes || previousPaymentScopes.includes(own)))
  ) {
    effective.add(own);
  } else if (canSend && previousPaymentScopes) {
    // An existing payment binding retains its restrictions when renewed from the original spec.
    effective.delete(own);
    if (previousPaymentScopes.includes(grant)) effective.add(grant);
  }
  check(!effective.has(own) || effective.has("transaction.confirm"));
  const signedScopes = [...effective].sort();
  check(signedScopes.length <= 16);
  const agent = fields(
    token(s.agentID),
    pub,
    keyId(pub),
    positive(s.agentVersion),
    positive(s.bindingVersion),
    s.agentStatus,
    signedScopes,
  );
  const start = unsigned(s.notBefore),
    end = unsigned(s.expiresAt);
  check(end > start && end <= 253402300799999n);
  const manifest = encode(
    fields(
      domain,
      1,
      pin.environment,
      source.instance_id,
      token(wallet),
      token(s.keyRef),
      version,
      previous,
      "ed25519",
      positive(s.ownerVersion),
      owner,
      agent,
      start,
      end,
      hash("agent-wallet/policy-rules/v1", encode(rules)),
      rules,
    ),
  );
  check(manifest.length <= 256 * 1024);
  writeFileSync(opts.manifest, manifest.toString("base64") + "\n", { flag: "wx", mode: 0o600 });
  return {
    wallet_id: wallet,
    instance_id: source.instance_id,
    ...(restored ? {local_instance_id:pin.instance_id} : {}),
    policy_version: String(version),
    previous_hash: previous.toString("hex"),
    manifest_hash: hash(domain, manifest).toString("hex"),
    policy: { ...s, scopes: signedScopes },
  };
}
