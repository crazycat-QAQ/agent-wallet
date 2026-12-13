package evm

const ReconcileRequestDomain = "agent-wallet/reconcile-request-body/v1"

type ReconcileBody PayloadReadBody

func (b ReconcileBody) Validate() error { return PayloadReadBody(b).Validate() }

type ReconcileResult struct {
	Transaction      TransactionView `json:"transaction"`
	Reason           string          `json:"reason,omitempty"`
	NextAction       string          `json:"next_action,omitempty"`
	RecoveryRequired bool            `json:"recovery_required"`
}
