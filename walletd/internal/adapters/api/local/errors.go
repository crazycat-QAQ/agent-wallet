package local

import (
	"context"
	"encoding/json"
	"errors"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	variant "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	"net/http"
)

type WalletError struct {
	LastPeerLeaseAt   int64             `json:"last_verified_policy_lease_at_ms,omitempty"`
	BlockedReason     string            `json:"blocked_reason,omitempty"`
	LastVersion       core.StateVersion `json:"last_verified_policy_version,omitempty,string"`
	LastVerifiedAt    int64             `json:"last_verified_at_ms,omitempty"`
	Required          string            `json:"required,omitempty"`
	Limit             string            `json:"limit,omitempty"`
	Code              string            `json:"code"`
	Message           string            `json:"message"`
	Retryable         bool              `json:"retryable"`
	SafeToRebroadcast bool              `json:"safe_to_rebroadcast"`
	SafeToResign      bool              `json:"safe_to_resign"`
	NextAction        string            `json:"next_action"`
}

func mapError(err error) (int, WalletError) {
	v := WalletError{Code: "INTERNAL_ERROR", Message: "operation failed", NextAction: "inspect_status"}
	var known core.ErrorCode
	if errors.As(err, &known) && known.Valid() {
		v.Code = known.Error()
	}
	var secretCode core.SecretErrorCode
	if errors.As(err, &secretCode) && secretCode.Valid() {
		v.Code = secretCode.Error()
	}
	status := http.StatusInternalServerError
	for _, entry := range []struct {
		err          error
		status       int
		code, action string
		retry        bool
	}{
		{core.ErrPolicySyncPending, 503, "POLICY_SYNC_PENDING", "retry_discovery", true},
		{core.ErrBindingConflict, 409, "BINDING_CONFLICT", "inspect_binding", false},
		{core.ErrNodeStopping, 503, "NODE_STOPPING", "query_original_request", true},
		{core.ErrResourceLimited, 429, "RESOURCE_LIMITED", "retry_original_request", true},
		{context.DeadlineExceeded, 504, "DEADLINE_EXCEEDED", "query_original_request", true},
		{context.Canceled, 408, "CANCELLED", "query_original_request", true},
		{core.ErrLocalStateRecoveryBlocked, 409, core.ErrLocalStateRecoveryBlocked.Error(), "inspect_authority_state", false},
		{core.ErrPolicyStateRecoveryBlocked, 409, core.ErrPolicyStateRecoveryBlocked.Error(), "inspect_authority_state", false},
		{core.ErrCommitUnknown, 409, "COMMIT_UNKNOWN", "reconcile_original_request", true},
		{core.ErrSigningUncertain, 409, "SIGNING_UNCERTAIN", "reconcile_original_request", false},
		{core.ErrPasswordChangeUncertain, 409, "PASSWORD_CHANGE_UNCERTAIN", "reconcile_original_request", false},
		{core.ErrPolicyActivationUncertain, 409, "POLICY_ACTIVATION_UNCERTAIN", "reconcile_original_request", false},
		{core.ErrAuthenticationFailed, 401, "AUTHENTICATION_FAILED", "authenticate", false},
		{core.ErrAuthenticationExpired, 401, "AUTHENTICATION_EXPIRED", "authenticate", false},
		{core.ErrScopeMismatch, 403, "SCOPE_MISMATCH", "inspect_target_instance", false},
		{core.ErrAuthorizationDenied, 403, "AUTHORIZATION_DENIED", "request_owner_authorization", false},
		{variant.InsufficientBalance, 409, "REPAIR_INSUFFICIENT_BALANCE", "fund_wallet_or_reduce_fee", false},
		{quota.Insufficient, 403, "QUOTA_INSUFFICIENT", "inspect_status", false},
		{quota.Unavailable, 503, "QUOTA_UNAVAILABLE", "inspect_status", false},
		{core.ErrInvalidArgument, 400, "INVALID_ARGUMENT", "correct_request", false},
		{core.ErrInvalidMessageEncoding, 400, "INVALID_MESSAGE_ENCODING", "correct_request", false},
		{core.ErrNotFound, 404, "NOT_FOUND", "inspect_status", false},
		{core.ErrAlreadyExists, 409, "ALREADY_EXISTS", "query_original_request", false},
		{core.ErrVersionConflict, 409, "VERSION_CONFLICT", "query_original_request", true},
		{core.ErrIdempotencyConflict, 409, "IDEMPOTENCY_CONFLICT", "inspect_original_request", false},
		{core.ErrInvalidTransition, 409, "INVALID_TRANSITION", "inspect_status", false},
		{core.ErrTransactionInUse, 409, "TRANSACTION_IN_USE", "retry_original_request", true},
		{core.ErrInstanceSealed, 423, "INSTANCE_SEALED", "unlock_instance", false},
		{core.BothWalletsLocked, 423, "BOTH_WALLETS_LOCKED", "owner_unlock_both_wallets", false},
		{core.LocalWalletLocked, 423, "LOCAL_WALLET_LOCKED", "owner_unlock_local_wallet", false},
		{core.PolicyWalletLocked, 423, "POLICY_WALLET_LOCKED", "owner_unlock_policy_wallet", false},
		{core.LocalLeaseUnknown, 503, "LOCAL_LEASE_UNKNOWN", "check_local_node", true},
		{core.PolicyLeaseUnknown, 503, "POLICY_LEASE_UNKNOWN", "check_policy_connection", true},
		{core.ErrWalletLocked, 423, "WALLET_LOCKED", "unlock_wallet", false},
		{core.ErrInvalidLease, 401, "INVALID_LEASE", "unlock_wallet", false},
		{core.ErrSigningUnavailable, 503, "SIGNING_UNAVAILABLE", "inspect_status", false},
		{evm.ErrRPCDNS, 503, "RPC_DNS_FAILED", "inspect_node_rpc_dns", true},
		{evm.ErrRPCTLS, 503, "RPC_TLS_FAILED", "inspect_node_rpc_tls", true},
		{evm.ErrRPCUnavailable, 503, "RPC_UNAVAILABLE", "retry_query", true},
		{evm.ErrGasLimitTooLow, 400, evm.ErrGasLimitTooLow.Error(), "review_gas_fields", false},
		{evm.ErrTokenAmountLimit, 400, evm.ErrTokenAmountLimit.Error(), "review_token_amount", false},
		{evm.ErrPolicyGasLimit, 400, evm.ErrPolicyGasLimit.Error(), "review_gas_fields", false},
		{evm.ErrPolicyFeeCap, 400, evm.ErrPolicyFeeCap.Error(), "review_gas_fields", false},
		{evm.ErrPolicyTipCap, 400, evm.ErrPolicyTipCap.Error(), "review_gas_fields", false},
		{evm.ErrFeeBelowBase, 400, evm.ErrFeeBelowBase.Error(), "review_gas_fields", false},
		{evm.ErrGasEstimate, 400, evm.ErrGasEstimate.Error(), "review_transaction", false},
		{evm.ErrRPCResponse, 502, "RPC_INVALID_RESPONSE", "retry_query", true},
		{evm.ErrRPCChain, 502, "RPC_CHAIN_MISMATCH", "inspect_rpc_configuration", false},
		{core.ErrStorageUnavailable, 503, "STORAGE_UNAVAILABLE", "query_original_request", true},
		{core.ErrStorageFailure, 503, "STORAGE_FAILURE", "inspect_status", false},
		{core.ErrAuthorizationUnavailable, 503, "AUTHORIZATION_UNAVAILABLE", "retry_original_request", true},
		{core.ErrAuthenticationUnavailable, 503, "AUTHENTICATION_UNAVAILABLE", "retry_original_request", true},
	} {
		if errors.Is(err, entry.err) {
			status = entry.status
			v.Code = entry.code
			v.NextAction = entry.action
			v.Retryable = entry.retry
			break
		}
	}
	var syncPending *core.PolicySyncPending
	if errors.As(err, &syncPending) {
		v.LastPeerLeaseAt = syncPending.LastPeerLeaseAt
		v.BlockedReason, v.LastVersion, v.LastVerifiedAt = syncPending.Reason, syncPending.LastVersion, syncPending.LastVerifiedAt
	}
	var limit *evm.LimitError
	if errors.As(err, &limit) {
		v.Required = limit.Required
		v.Limit = limit.Limit
	}
	var size *http.MaxBytesError
	if errors.As(err, &size) {
		status = 413
		v.Code = "REQUEST_TOO_LARGE"
		v.NextAction = "reduce_request"
	}
	if errors.Is(err, errMedia) {
		status = 415
		v.Code = "UNSUPPORTED_MEDIA_TYPE"
		v.NextAction = "use_application_json"
	}
	return status, v
}
func writeError(w http.ResponseWriter, err error) {
	status, v := mapError(err)
	if status == 429 {
		w.Header().Set("Retry-After", "1")
	}
	writeJSON(w, status, struct {
		Error WalletError `json:"error"`
	}{v})
}
func writeJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		status = 500
		data = []byte(`{"error":{"code":"INTERNAL_ERROR","message":"operation failed","retryable":false,"safe_to_rebroadcast":false,"safe_to_resign":false,"next_action":"inspect_status"}}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

// Shared transport-only error/JSON presentation; no authorization bypass.
func WriteError(w http.ResponseWriter, e error)          { writeError(w, e) }
func WriteJSON(w http.ResponseWriter, status int, v any) { writeJSON(w, status, v) }
