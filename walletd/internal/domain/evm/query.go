package evm

import (
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"time"
)

const QueryDomain = "agent-wallet/transaction-query-body/v1"

type QueryBody struct {
	GrantID        string
	GrantHash      [32]byte
	Action         identity.APIAction
	Environment    string
	Wallet         core.WalletRef
	RequestID      string
	OperationID    core.OperationID
	After          uint64
	AfterID        string
	Limit          uint32
	TimeoutSeconds uint64
}

func (b QueryBody) Validate() error {
	if !core.ValidToken(b.Environment, core.MaxEnvironmentBytes) || b.Wallet.Validate() != nil || !b.OperationID.Valid() || b.After > core.MaxVersion {
		return core.ErrInvalidArgument
	}
	if b.GrantID != "" || b.GrantHash != ([32]byte{}) {
		if b.Action != identity.ActionOwnerTransactionRead || b.RequestID == "" || !core.ValidToken(b.GrantID, 128) || b.GrantHash == ([32]byte{}) {
			return core.ErrInvalidArgument
		}
	}
	switch b.Action {
	case identity.ActionTransactionQuota:
		if b.RequestID != "" || b.AfterID != "" || b.After != 0 || b.TimeoutSeconds != 0 || b.Limit != 0 {
			return core.ErrInvalidArgument
		}
	case identity.ActionTransactionRead, identity.ActionOwnerTransactionRead:
		if b.TimeoutSeconds != 0 || b.After != 0 {
			return core.ErrInvalidArgument
		}
		if b.RequestID != "" {
			if !core.ValidToken(b.RequestID, 128) || b.AfterID != "" || b.Limit != 0 {
				return core.ErrInvalidArgument
			}
		} else if b.Limit < 1 || b.Limit > 100 || b.AfterID != "" && !core.ValidToken(b.AfterID, 128) {
			return core.ErrInvalidArgument
		}
	case identity.ActionTransactionWait:
		if !core.ValidToken(b.RequestID, 128) || b.AfterID != "" || b.Limit != 0 || b.TimeoutSeconds < 1 || b.TimeoutSeconds > 20 {
			return core.ErrInvalidArgument
		}
	case identity.ActionEventsRead:
		if b.RequestID != "" || b.AfterID != "" || b.TimeoutSeconds != 0 || b.Limit < 1 || b.Limit > 100 {
			return core.ErrInvalidArgument
		}
	default:
		return core.ErrInvalidArgument
	}
	return nil
}

type TransactionView struct {
	From                    string                 `json:"from,omitempty"`
	ReservedFeeWei          string                 `json:"reserved_fee_wei,omitempty"`
	PolicySigningMS         *int64                 `json:"policy_mpc_signing_ms,omitempty"`
	FinalityRule            string                 `json:"finality_rule,omitempty"`
	ActualFeeWei            string                 `json:"actual_fee_wei,omitempty"`
	TokenTransferProven     *bool                  `json:"token_transfer_proven,omitempty"`
	BroadcastReportedAt     int64                  `json:"broadcast_reported_at_ms,omitempty"`
	ObservedHead            *uint64                `json:"observed_head,omitempty"`
	Trace                   string                 `json:"trace,omitempty"`
	LocalSigningSession     string                 `json:"-"`
	SignedPayloadAt         int64                  `json:"signed_payload_at_ms,omitempty"`
	ConfirmedAt             int64                  `json:"confirmed_at_ms,omitempty"`
	ConfirmationToPayloadMS *int64                 `json:"confirmation_to_payload_ms,omitempty"`
	MPCSigningMS            *int64                 `json:"local_mpc_signing_ms,omitempty"`
	ReceiptBlock            *uint64                `json:"receipt_block,omitempty"`
	FinalityAnchor          *uint64                `json:"finality_anchor,omitempty"`
	PolicyReservation       string                 `json:"policy_reservation,omitempty"`
	LastBlocked             *core.PaymentBlockView `json:"last_blocked,omitempty"`
	ShouldWait              *bool                  `json:"should_wait,omitempty"`

	Leases              *core.WalletLeaseView `json:"leases,omitempty"`
	BlockedReason       string                `json:"blocked_reason,omitempty"`
	NextAction          string                `json:"next_action,omitempty"`
	PlanExpires         int64                 `json:"plan_expires_at_ms,omitempty"`
	ConfirmationExpires int64                 `json:"confirmation_expires_at_ms,omitempty"`

	Kind             string            `json:"kind,omitempty"`
	AnchorID         string            `json:"anchor_request_id,omitempty"`
	OwnsSlot         bool              `json:"owns_slot"`
	NonceFinalized   bool              `json:"nonce_finalized"`
	ExecutionStatus  string            `json:"execution_status"`
	ReceiptSuccess   *bool             `json:"receipt_success,omitempty"`
	RequestID        string            `json:"request_id"`
	ChainID          string            `json:"chain_id"`
	State            string            `json:"state"`
	Version          core.StateVersion `json:"version"`
	WalletState      core.WalletState  `json:"wallet_state"`
	PlanHash         string            `json:"plan_hash"`
	Nonce            uint64            `json:"nonce"`
	Generation       core.StateVersion `json:"nonce_generation"`
	Attempt          string            `json:"signing_attempt_id,omitempty"`
	TransactionHash  string            `json:"transaction_hash,omitempty"`
	QuotaState       string            `json:"quota_state"`
	ChainState       string            `json:"chain_state"`
	ClientBroadcast  string            `json:"client_broadcast,omitempty"`
	Finalized        bool              `json:"finalized"`
	RecoveryRequired bool              `json:"recovery_required"`
	ChainReason      string            `json:"chain_reason,omitempty"`
	WinnerHash       string            `json:"winner_hash,omitempty"`
}
type PublicEvent struct {
	ID        string            `json:"event_id"`
	Cursor    uint64            `json:"cursor"`
	Kind      string            `json:"kind"`
	RequestID string            `json:"request_id"`
	Version   core.StateVersion `json:"version"`
	CreatedAt time.Time         `json:"created_at"`
}
type FeePolicyView struct {
	MaxGasLimit          GasLimit    `json:"max_gas_limit"`
	MaxFee               Uint256     `json:"max_fee_per_gas_wei"`
	MaxTip               Uint256     `json:"max_priority_fee_per_gas_wei"`
	BudgetPerTransaction Uint256     `json:"budget_per_transaction"`
	BudgetPerWindow      Uint256     `json:"budget_per_window"`
	Window               string      `json:"window"`
	FeeContract          FeeContract `json:"fee_contract"`
}
type ChainQuota struct {
	FeePolicy        FeePolicyView      `json:"fee_policy"`
	ChainID          string             `json:"chain_id"`
	Native           Uint256            `json:"native_remaining"`
	Gas              Uint256            `json:"gas_remaining"`
	Tokens           map[string]Uint256 `json:"tokens_remaining"`
	Transactions     uint64             `json:"transactions_remaining"`
	Outstanding      uint64             `json:"outstanding_slots_remaining"`
	OutstandingLimit uint64             `json:"outstanding_slots_limit,omitempty"`
	Rate             uint64             `json:"rate_remaining"`
}
type QuotaView struct {
	AsOf          time.Time         `json:"as_of"`
	PolicyVersion core.StateVersion `json:"policy_version"`
	LedgerVersion core.StateVersion `json:"ledger_version"`
	Chains        []ChainQuota      `json:"chains"`
}
type SourceAgentView struct {
	AgentID    string `json:"agent_id"`
	Credential uint64 `json:"credential_version"`
	Binding    uint64 `json:"binding_version"`
	KeyID      string `json:"key_id"`
}
type GrantView struct {
	ID      string   `json:"grant_id"`
	Hash    [32]byte `json:"grant_hash"`
	State   string   `json:"state"`
	Expires uint64   `json:"expires_at_ms"`
	Used    uint64   `json:"used_variants"`
	Limit   uint64   `json:"max_variants"`
}
type QueryResult struct {
	SourceCanCancel bool `json:"source_can_cancel,omitempty"`

	SourceAgent  *SourceAgentView  `json:"source_agent,omitempty"`
	Grant        *GrantView        `json:"grant,omitempty"`
	Quota        *QuotaView        `json:"quota,omitempty"`
	Plan         []byte            `json:"plan,omitempty"`
	WalletID     core.WalletID     `json:"wallet_id"`
	Cursor       uint64            `json:"cursor"`
	Changed      bool              `json:"changed"`
	TimedOut     bool              `json:"timed_out"`
	Transaction  *TransactionView  `json:"transaction,omitempty"`
	Transactions []TransactionView `json:"transactions,omitempty"`
	Events       []PublicEvent     `json:"events,omitempty"`
	NextID       string            `json:"next_id,omitempty"`
}
