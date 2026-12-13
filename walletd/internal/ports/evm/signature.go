package evm

import (
	"context"

	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	signing "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
)

// SignatureAdapter handles public signatures only. The trusted internal caller
// supplies a full Plan and an existing Local HD result; the adapter rebuilds the
// digest/PlanHash and checks result bindings, low-S, recovery ID, key and sender.
// This does not verify current approval/lease/Gate or grant authority. It offers
// no bare-hash signing/recovery API, Raw Tx input, private key or broadcast port.
type SignatureAdapter interface {
	AdaptSignature(context.Context, model.TransactionPlan, signing.SignatureResult) (model.TransactionSignature, error)
	// Reverify a public artifact against the exact full Plan. Constructors and
	// earlier successful verification are not treated as trusted capabilities.
	RecoverSender(context.Context, model.TransactionPlan, model.TransactionSignature) (model.Address, error)
}
