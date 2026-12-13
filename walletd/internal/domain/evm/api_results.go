package evm

import job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"

type PrepareResult struct {
	FeeQuote         *FeeQuote    `json:"fee_quote,omitempty"`
	PlanHash         string       `json:"plan_hash,omitempty"`
	RequestID        string       `json:"request_id"`
	State            job.JobState `json:"state"`
	Plan             []byte       `json:"plan"`
	ConfirmationBody []byte       `json:"confirmation_body"`
}

type VariantOutcome struct {
	RequestID             string `json:"request_id"`
	State                 string `json:"state"`
	Version               uint64 `json:"version"`
	AnchorID              string `json:"anchor_request_id"`
	Generation            uint64 `json:"nonce_generation"`
	OwnsSlot              bool   `json:"owns_slot"`
	ConfirmationCommitted bool   `json:"confirmation_committed"`
}
