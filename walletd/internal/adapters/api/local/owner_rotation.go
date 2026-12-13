//go:build linux || darwin

package local

import (
	"context"
	"encoding/hex"
	"net/http"
	"strconv"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
)

type ownerRotationActions interface {
	RotateOwner(context.Context, identity.OwnerRotationRequest) (identity.CredentialRotationResult, error)
	ResolveOwnerRotation(context.Context, identity.RotationResolutionRequest) (identity.CredentialRotationResult, error)
}

func ownerRotationRoute(w http.ResponseWriter, r *http.Request, action ownerRotationActions, codec protocol.CanonicalCodec, resolve bool) {
	var result identity.CredentialRotationResult
	var err error
	if resolve {
		q, e := DecodeJSON[struct {
			Instance  core.InstanceID  `json:"instance_id"`
			Query     core.OperationID `json:"query_id"`
			Operation core.OperationID `json:"operation_id"`
			Hash      []byte           `json:"body_hash"`
			Proof     []byte           `json:"proof"`
		}](w, r, 16384)
		if e != nil {
			writeError(w, e)
			return
		}
		if len(q.Hash) != 32 {
			writeError(w, core.ErrInvalidArgument)
			return
		}
		p, e := codec.DecodeSignedOwnerCommand(q.Proof)
		if e != nil {
			writeError(w, e)
			return
		}
		target := identity.CredentialRotationRef{Scope: core.OperationScope{InstanceID: q.Instance}, OperationID: q.Operation}
		result, err = action.ResolveOwnerRotation(r.Context(), identity.RotationResolutionRequest{Body: identity.RotationResolutionBody{InstanceID: q.Instance, OperationID: q.Query, Target: target, Kind: identity.PrincipalOwner, BodyHash: identity.MessageDigest(q.Hash)}, Authorization: p})
	} else {
		q, e := DecodeJSON[struct {
			Instance   core.InstanceID  `json:"instance_id"`
			Operation  core.OperationID `json:"operation_id"`
			Credential uint64           `json:"expected_credential_version,string"`
			Record     uint64           `json:"expected_record_version,string"`
			Public     []byte           `json:"public_key"`
			Proof      []byte           `json:"proof"`
			NewProof   []byte           `json:"new_proof"`
		}](w, r, 16384)
		if e != nil {
			writeError(w, e)
			return
		}
		if len(q.Public) != 32 {
			writeError(w, core.ErrInvalidArgument)
			return
		}
		p, e := codec.DecodeSignedOwnerCommand(q.Proof)
		if e != nil {
			writeError(w, e)
			return
		}
		newProof, e := codec.DecodeSignedOwnerCommand(q.NewProof)
		if e != nil {
			writeError(w, e)
			return
		}
		result, err = action.RotateOwner(r.Context(), identity.OwnerRotationRequest{Body: identity.OwnerRotationBody{InstanceID: q.Instance, OperationID: q.Operation, ExpectedCredentialVersion: identity.CredentialVersion(q.Credential), ExpectedRecordVersion: core.StateVersion(q.Record), PublicKey: identity.IdentityPublicKey(q.Public)}, Authorization: p, NewOwnerProof: newProof})
	}
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"instance_id": result.Ref.Scope.InstanceID, "operation_id": result.Ref.OperationID, "kind": result.Kind, "applied": result.Applied, "previous_version": strconv.FormatUint(uint64(result.PreviousVersion), 10), "owner_version": strconv.FormatUint(uint64(result.CredentialVersion), 10), "key_id": hex.EncodeToString(result.KeyID[:]), "public_key": hex.EncodeToString(result.PublicKey[:])})
}
