import {agentSummary,nextStep} from "./summary.js";
import { record } from "../state/config.js";

const inputMessages: Record<string, string> = {
  INVALID_ADDRESS: "Check the 0x-prefixed address and its mixed-case checksum.",
  GAS_FIELDS_INCOMPLETE: "Supply all three gas fields together or omit all three.",
  GAS_FIELDS_INVALID: "Check gas limit, fee cap and priority fee; the tip must fit within the fee cap.",
  USAGE: "Unknown command or invalid arguments. Run wallet-cli --help.",
  PROFILE_REQUIRED: "Choose an Agent with wallet-cli --profile NAME.",
  PROFILE_NAME: "Use 1-48 lowercase letters, digits, underscores or hyphens, starting with a letter or digit.",
  PROFILE_NOT_FOUND: "Unknown profile. Run wallet-cli profile list.",
  PROFILE_PATH: "Supply an absolute XDG home directory without a trailing slash.",
  PROFILE_CONFLICT: "This profile name or identity is already registered. Check wallet-cli profile list.",
  PROFILE_PRIMARY_REQUIRED: "Name the original data home first with wallet-cli profile add NAME.",
  PROFILE_INVALID: "Check the original agent-wallet/profiles.json. No identity selected.",
  PROFILE_LIMIT: "The profile registry is full.",
  PROFILE_BUSY: "Check whether registration is running or profiles.json.pending was left behind.",
  PROFILE_IDENTITY_CHANGED: "The registered Agent key has changed. Verify the original identity directory.",
  CONFIG_FILE: "Check agent-wallet/config.json and its permissions.",
  CONFIG_VERSION: "Set configuration version to 1.",
  CONFIG_AGENT_HTTPS: "Check agentHttps URL, CA, client certificate and private key file.",
  AGENT_TLS_FAILED: "Check the Agent endpoint name, server CA and client certificate.",
  CONFIG_AGENT_SOCKET: "Set agentSocket to the absolute Agent socket path.",
  CONFIG_CHAINS: "Configure chains and defaults.chain.",
  CONFIG_CHAIN_ID: "Set a positive decimal chainId for each chain.",
  CONFIG_WALLET: "Check expectedWalletId.",
  CONFIG_ADDRESS: "Check defaultAddressId for the chain.",
  CONFIG_RPC_URL: "Set a valid HTTP(S) rpcUrl for each chain.",
  UNKNOWN_CHAIN: "Select a configured chain.",
  REQUEST_CHAIN_MISMATCH: "Select the chain on which the original transaction was prepared.",
};

const knownFailures = new Set(["DISCOVERY_UNSUPPORTED", "NO_READABLE_WALLET", "NODE_UNAVAILABLE", "NODE_RESPONSE", "RPC_RESPONSE", "RPC_DNS_FAILED", "RPC_TLS_FAILED", "RPC_UNAVAILABLE",
  "RPC_CHAIN_MISMATCH", "WALLET_MISMATCH", "ADDRESS_MISMATCH", "UNSAFE_DIRECTORY", "UNSAFE_FILE",
  "PLAN_HASH_MISMATCH", "PLAN_EXPIRED", "CONFIRMATION_REQUIRED", "INVALID_PROTOCOL", "REQUEST_RECEIPT_CONFLICT", "REQUEST_PENDING", "REQUEST_EVIDENCE_MISSING",
  "REQUEST_IDENTITY_CHANGED", "IDEMPOTENCY_CONFLICT", "IDENTITY_NOT_FOUND", "IDENTITY_INVALID", "IDENTITY_UNLOCK_FAILED", "UNLOCK_REQUIRED"]);

export class PrepareUnavailable extends Error {
  constructor(readonly businessKey:string) {super("NODE_UNAVAILABLE");}
}

export class ProfileRequired extends Error {
  constructor(readonly profiles: string[]) { super("PROFILE_REQUIRED"); }
}

const syncReasons: Record<string,string> = {
  WALLET_NOT_READY:"Wallet is not ready", HEAD_NOT_OBSERVED:"A has not yet verified the policy version on B",
  PEER_HEAD_UNVERIFIED:"A could not verify the policy version on B", PEER_HAS_NO_POLICY:"B has no installed policy",
  LOCAL_POLICY_CHECK_PENDING:"A is still checking the local policy", HEAD_OBSERVATION_EXPIRED:"The last policy verification has expired",
  NEWER_POLICY_RESERVED:"A newer policy version is pending sync", LOCAL_HEAD_MISMATCH:"The policy on A differs from the verified version",
};
export class NodeRejection extends Error {
  sync?: {blocked_reason?:string; last_verified_policy_version?:string; last_verified_at_ms?:number; last_verified_policy_lease_at_ms?:number};
  required?: string;
  limit?: string;
  requestId?: string;
  constructor(readonly walletdCode?: string) { super("NODE_REJECTED"); }
}

// Copy only protocol codes. Remote messages and caller-supplied text may contain credentials.
const protocolCodes = new Set([
  "GAS_LIMIT_TOO_LOW", "TOKEN_AMOUNT_LIMIT", "GAS_LIMIT_ABOVE_POLICY", "FEE_CAP_ABOVE_POLICY", "TIP_CAP_ABOVE_POLICY", "FEE_CAP_BELOW_BASE_FEE", "GAS_ESTIMATE_FAILED",
  "BINDING_CONFLICT", "POLICY_SYNC_PENDING", "ALREADY_EXISTS", "AUTHENTICATION_EXPIRED", "AUTHENTICATION_FAILED",
  "AUTHENTICATION_UNAVAILABLE", "AUTHORIZATION_DENIED", "AUTHORIZATION_UNAVAILABLE",
  "CANCELLED", "CANONICAL_CODEC_UNAVAILABLE", "COMMIT_UNKNOWN",
  "CREDENTIAL_ROTATION_UNCERTAIN", "DATA_DIRECTORY_CLOSED", "DATA_DIRECTORY_IN_USE",
  "DEADLINE_EXCEEDED", "DUPLICATE_ROOT_KEY", "ENTROPY_FAILURE",
  "IDEMPOTENCY_CONFLICT", "IDENTITY_KEY_MISMATCH", "IDENTITY_KEY_UNAVAILABLE",
  "IDENTITY_OPERATION_FAILED", "IDENTITY_SIGNATURE_INVALID", "IDENTITY_UNAVAILABLE",
  "IMMUTABLE_FIELD", "INSTANCE_SEALED", "INTERNAL_ERROR",
  "INVALID_ARGUMENT", "INVALID_BIP39_PASSPHRASE", "INVALID_ENVELOPE",
  "INVALID_IDENTITY_PUBLIC_KEY", "INVALID_LEASE", "INVALID_MESSAGE_ENCODING",
  "INVALID_MNEMONIC", "INVALID_TRANSITION", "ISOLATION_REQUIRED",
  "KEY_DERIVATION_FAILED", "KEY_RUNTIME_CLOSED", "LOCAL_STATE_RECOVERY_BLOCKED",
  "MIGRATION_CHECKSUM_MISMATCH", "MIGRATION_FAILED", "MIGRATION_HISTORY_INVALID",
  "MIGRATION_REQUIRED", "MIGRATION_SOURCE_INVALID", "MNEMONIC_CODEC_FAILED",
  "MNEMONIC_GENERATION_FAILED", "NESTED_TRANSACTION", "NODE_STOPPING",
  "NOT_FOUND", "PASSWORD_CHANGE_UNCERTAIN", "POLICY_ACTIVATION_UNCERTAIN", "WALLET_CREATION_UNCERTAIN",
  "POLICY_STATE_RECOVERY_BLOCKED", "PRINCIPAL_ENCODING_FORBIDDEN", "PROTECTOR_BUSY",
  "QUOTA_INSUFFICIENT", "QUOTA_UNAVAILABLE", "RECOVERY_PACKAGE_INVALID",
  "REPAIR_INSUFFICIENT_BALANCE", "REPLAY_DETECTED", "REPLAY_UNAVAILABLE",
  "REQUEST_TOO_LARGE", "RESOURCE_LIMITED", "RPC_CHAIN_MISMATCH",
  "RPC_INVALID_RESPONSE", "RPC_DNS_FAILED", "RPC_TLS_FAILED", "RPC_UNAVAILABLE", "SCHEMA_TOO_NEW",
  "SCOPE_MISMATCH", "SECRET_AUTHENTICATION_FAILED", "SECRET_CIPHER_FAILED",
  "SECRET_DESTROYED", "SECRET_ENCODING_FORBIDDEN", "SECRET_IN_USE",
  "SIGNATURE_INVALID", "SIGNING_INPUT_MISMATCH", "SIGNING_UNAVAILABLE",
  "SIGNING_UNCERTAIN", "STORAGE_CLOSED", "STORAGE_CONFIGURATION",
  "STORAGE_FAILURE", "STORAGE_UNAVAILABLE", "TRANSACTION_CLOSED",
  "TRANSACTION_IN_USE", "UNKNOWN_ERROR", "UNKNOWN_SECRET_ERROR",
  "UNLOCK_LIMIT", "UNSAFE_DATA_DIRECTORY", "UNSUPPORTED_ENVELOPE",
  "UNSUPPORTED_FILESYSTEM", "UNSUPPORTED_MEDIA_TYPE", "VERSION_CONFLICT",
  "BOTH_WALLETS_LOCKED","LOCAL_WALLET_LOCKED","POLICY_WALLET_LOCKED","LOCAL_LEASE_UNKNOWN","POLICY_LEASE_UNKNOWN",
  "WALLET_CREATION_UNCERTAIN", "WALLET_LOCKED",
]);

export function nodeRejection(payload: unknown): NodeRejection {
  const error = record(payload) && record(payload.error) ? payload.error : undefined;
  const code = error?.code;
  const rejection = new NodeRejection(typeof code === "string" && protocolCodes.has(code) ? code : undefined);
  if (error && ["GAS_LIMIT_TOO_LOW","GAS_LIMIT_ABOVE_POLICY","TOKEN_AMOUNT_LIMIT"].includes(String(rejection.walletdCode))) {
    const decimal = (v:unknown) => typeof v === "string" && /^(0|[1-9][0-9]{0,77})$/.test(v) ? v : undefined;
    rejection.required = decimal(error.required);
    rejection.limit = decimal(error.limit);
  }
  if (error && code === "POLICY_SYNC_PENDING") {
    const {blocked_reason, last_verified_policy_version, last_verified_at_ms} = error;
    const leaseAt = error.last_verified_policy_lease_at_ms;
    rejection.sync = {
      ...(typeof leaseAt === "number" && Number.isSafeInteger(leaseAt) && leaseAt > 0 && leaseAt <= 8640000000000000 &&
        {last_verified_policy_lease_at_ms:leaseAt}),
      ...(typeof blocked_reason === "string" && Object.hasOwn(syncReasons, blocked_reason) && {blocked_reason}),
      ...(typeof last_verified_policy_version === "string" && /^[1-9][0-9]{0,19}$/.test(last_verified_policy_version) &&
        typeof last_verified_at_ms === "number" && Number.isSafeInteger(last_verified_at_ms) && last_verified_at_ms > 0 &&
        last_verified_at_ms <= 8640000000000000 && {last_verified_policy_version, last_verified_at_ms}),
    };
  }
  return rejection;
}

export function parseWire(text: string): unknown {
  return JSON.parse(text, (_key: string, value: unknown, context?: { source?: string }) => {
    if (typeof value !== "number") return value;
    const source = context?.source;
    if (!source || !/^-?\d+$/.test(source)) throw new Error("NODE_RESPONSE");
    return Number.isSafeInteger(value) ? value : BigInt(source);
  });
}

function print(data: object, json: boolean) {
  console.log(JSON.stringify(data, (_key, value) => typeof value === "bigint" ? value.toString() : value, json && !process.stdout.isTTY ? undefined : 2));
}

export function success(stage: string, fields: Record<string, unknown>, json: boolean) {
  if(!json && process.stdout.isTTY){
    const summary=agentSummary(stage,fields);
    if(summary){
      if(fields.profile) console.log("Profile  "+fields.profile);
      console.log(summary);
      return;
    }
  }
  print({ ...fields, version: 1, ok: true, stage }, json);
}

export function failure(err: unknown, json: boolean) {
  const raw = err instanceof Error ? err.message : "";
  const walletd = err instanceof NodeRejection ? err.walletdCode : undefined;
  let code = knownFailures.has(raw) ? raw : "OPERATION_FAILED";
  let exit = 1;
  let next: string | undefined;
  if (err instanceof PrepareUnavailable) {
    next = "resume_with_original_business_key";
  } else if (Object.hasOwn(inputMessages, raw)) {
    code = raw;
    exit = 2;
  } else if (raw === "CANCEL_GRANT_REQUIRED") {
    code = "OWNER_REQUIRED";
    next = "request_cancel_grant";
  } else if (err instanceof NodeRejection) {
    code = "NODE_REJECTED";
    if (walletd && ["COMMIT_UNKNOWN", "SIGNING_UNCERTAIN", "PASSWORD_CHANGE_UNCERTAIN", "POLICY_ACTIVATION_UNCERTAIN", "WALLET_CREATION_UNCERTAIN"].includes(walletd)) {
      code = "RESULT_UNKNOWN";
      next = "resume";
      exit = 3;
    } else if (walletd && ["AUTHORIZATION_DENIED", "INSTANCE_SEALED", "WALLET_LOCKED", "INVALID_LEASE"].includes(walletd)) {
      code = "OWNER_REQUIRED";
      next = "owner_action";
    } else if (walletd === "BOTH_WALLETS_LOCKED") {
      code = "OWNER_REQUIRED"; next = "owner_unlock_both_wallets";
    } else if (walletd === "LOCAL_WALLET_LOCKED" || walletd === "POLICY_WALLET_LOCKED") {
      code = "OWNER_REQUIRED";
      next = walletd === "LOCAL_WALLET_LOCKED" ? "owner_unlock_local_wallet" : "owner_unlock_policy_wallet";
    } else if (walletd === "LOCAL_LEASE_UNKNOWN" || walletd === "POLICY_LEASE_UNKNOWN") {
      code = walletd;
      next = walletd === "LOCAL_LEASE_UNKNOWN" ? "check_local_node" : "check_policy_connection";
    } else if (walletd === "POLICY_SYNC_PENDING") {
      code = walletd; next = "retry_discovery";
    } else if (walletd === "BINDING_CONFLICT") {
      code = walletd; next = "owner_action";
    } else if (walletd === "TOKEN_AMOUNT_LIMIT" || walletd === "GAS_LIMIT_ABOVE_POLICY") {
      next = walletd === "TOKEN_AMOUNT_LIMIT" ? "review_amount_or_owner_policy" : "review_gas_limit_or_owner_policy";
    } else if (walletd === "GAS_LIMIT_TOO_LOW") {
      next = "review_requested_gas_limit";
    } else if (walletd === "GAS_ESTIMATE_FAILED") {
      next = "inspect_transaction_simulation";
    } else if (walletd === "RPC_DNS_FAILED" || walletd === "RPC_TLS_FAILED") {
      next = walletd === "RPC_DNS_FAILED" ? "inspect_node_rpc_dns" : "inspect_node_rpc_tls";
    } else if (walletd === "RPC_UNAVAILABLE" || walletd === "AUTHORIZATION_UNAVAILABLE") {
      next = walletd === "RPC_UNAVAILABLE" ? "inspect_node_rpc" : "inspect_node_configuration";
    } else if (walletd === "RPC_CHAIN_MISMATCH") {
      code = walletd;
    }
  }
  if (code === "UNLOCK_REQUIRED" || code === "IDENTITY_UNLOCK_FAILED") next = "unlock_agent";
  if (err instanceof ProfileRequired) next = "select_profile";
  let message = raw === "CANCEL_GRANT_REQUIRED"
    ? "Ask the Owner for a cancellation grant for this request, then supply --grant-id and --grant-hash."
    : inputMessages[code] ?? code;
  if (code === "IDENTITY_UNLOCK_FAILED")
    message = "IDENTITY_UNLOCK_FAILED · Check the selected profile and use the passphrase set when this Agent was created.";
  if (err instanceof NodeRejection && walletd === "POLICY_SYNC_PENDING") {
    const sync = err.sync;
    message = sync?.blocked_reason ? syncReasons[sync.blocked_reason] : "Current policy unverified";
    if (sync?.last_verified_at_ms) message += ` · Last verified v${sync.last_verified_policy_version} (${new Date(sync.last_verified_at_ms).toLocaleString("en-US", {timeZoneName:"short"})})`;
    if (sync?.last_verified_policy_lease_at_ms) message += ` · Wallet share on B unverified. Last verified at ${new Date(sync.last_verified_policy_lease_at_ms).toLocaleString("en-US", {timeZoneName:"short"})}`;
  }
  if(raw==="RPC_DNS_FAILED" || raw==="RPC_TLS_FAILED"){
    next=raw==="RPC_DNS_FAILED"?"inspect_agent_rpc_dns":"inspect_agent_rpc_tls";
    message=raw==="RPC_DNS_FAILED"?"Check DNS for chains.<chain>.rpcUrl on the Agent machine.":"Check the TLS certificate, hostname and trust chain of chains.<chain>.rpcUrl on the Agent machine.";
  }
  if(walletd==="RPC_DNS_FAILED" || walletd==="RPC_TLS_FAILED")
    message=walletd==="RPC_DNS_FAILED"?"Check DNS for evm_rpc_profiles on the reporting node.":"Check the TLS certificate, hostname and trust chain for evm_rpc_profiles on the reporting node.";
  if (err instanceof PrepareUnavailable) message = `Preparation reply unavailable. Resume on the original chain with wallet-cli tx resume --business-key ${err.businessKey}.`;
  if (err instanceof NodeRejection && err.required && err.limit) {
    const unit = walletd === "TOKEN_AMOUNT_LIMIT" ? "token base units" : "gas units";
    message = `${walletd}: ${err.required} ${unit} required, limit ${err.limit}. ${walletd === "GAS_LIMIT_TOO_LOW" ? "Review the requested gas limit." : "Review the payment or ask the Owner to review its policy."}`;
  }
  if (err instanceof ProfileRequired) message += " " + err.profiles.join(", ");
  if (json || (!process.stdin.isTTY && !process.stdout.isTTY)) print({ version: 1, ok: false,
    profiles: err instanceof ProfileRequired ? err.profiles : undefined,
    business_key:err instanceof PrepareUnavailable ? err.businessKey : undefined, request_id: err instanceof NodeRejection ? err.requestId : undefined, error: { code, walletd_code: walletd, ...(err instanceof NodeRejection ? err.sync : {}), required:err instanceof NodeRejection ? err.required : undefined, limit:err instanceof NodeRejection ? err.limit : undefined, next_action: next, message } }, true);
  console.error(!json && process.stderr.isTTY && next ? message+" · "+nextStep(next) : message);
  process.exitCode = exit;
}
