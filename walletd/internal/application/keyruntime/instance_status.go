package keyruntime

import (
	"context"
	requestauth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

// InspectIdentity verifies the SAME protected history used by Unseal, while
// leaving keys sealed. No password/lease, public-key selector or bypass flag.
func (r *KeyRuntime) InspectIdentity(ctx context.Context) (result identitymodel.InstanceIdentityStatus, err error) {
	defer func() {
		err = keyServiceError(err)
		if err != nil {
			result = identitymodel.InstanceIdentityStatus{}
		}
	}()
	if ctx == nil || r == nil || r.identity == nil {
		return result, domaincore.ErrInvalidArgument
	}
	work, err := r.cache.startWork(ctx)
	if err != nil {
		return result, err
	}
	defer r.cache.finishWork(work)
	ctx, cancel := context.WithTimeout(work.ctx, instanceKeyTimeout)
	defer cancel()
	err = r.identity.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		v, e := r.identity.readCheckpoint(tx.Context(), tx, r.opts.InstanceID)
		if e != nil {
			return e
		}
		head, e := tx.Replay().GetOwnerHead(tx.Context(), r.opts.InstanceID)
		if e != nil {
			return e
		}
		if head.Sequence == 1 && (head.CredentialVersion != 1 || head.CommandHash != v.identity.OwnerCommandHash) {
			return domaincore.ErrIdentityUnavailable
		}
		// A chain head records the LAST signer; an exact committed rotation
		// may have just activated the next Owner generation.
		if e = requestauth.ValidateOwnerChain(tx.Context(), tx, head, v.ownerCredential); e != nil {
			return e
		}

		result = identitymodel.InstanceIdentityStatus{Device: deviceIdentity(v), OwnerCredentialVersion: v.ownerCredential.Ref.CredentialVersion, AuditKeyID: v.identity.AuditKeyID}
		return nil
	})
	return result, err
}
