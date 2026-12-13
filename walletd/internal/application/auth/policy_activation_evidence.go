package auth

import (
	"context"
	"encoding/json"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

type CommittedPolicyActivationVerifier struct {
	codec      protocol.CanonicalCodec
	signatures protocol.IdentitySignatures
}

func NewCommittedPolicyActivationVerifier(c protocol.CanonicalCodec, s protocol.IdentitySignatures) (*CommittedPolicyActivationVerifier, error) {
	if c == nil || s == nil {
		return nil, core.ErrInvalidArgument
	}
	return &CommittedPolicyActivationVerifier{c, s}, nil
}
func (v *CommittedPolicyActivationVerifier) VerifyPolicyActivation(ctx context.Context, tx storage.TxPorts, r policy.ActivationRecord) error {
	if v == nil || r.Validate() != nil {
		return core.ErrInvalidArgument
	}
	result, e := json.Marshal(r.Result)
	if e != nil {
		return core.ErrStorageFailure
	}
	return VerifyCommittedOwnerOperation(ctx, tx, r.Body.Ref(), r.Request.Authorization, r.CommandHash, r.ProofHash, result, v.codec, v.signatures)
}
