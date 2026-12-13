//go:build linux || darwin

package local

import (
	"context"
	"errors"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	evmports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"net/http"
	"strings"
)

type AgentTransactions interface {
	Prepare(context.Context, evm.TransactionIntent, identity.SignedAgentRequest) (evm.PrepareResult, error)
	AcceptMPC(context.Context, evm.ConfirmRequest) error
	Confirm(context.Context, evm.ConfirmRequest) (evm.ConfirmationOutcome, []byte, error)
}

func NewTransactionRoutes(base Routes, s AgentTransactions, intents evmports.IntentCodec, confirmations evmports.ConfirmationCodec, id protocol.CanonicalCodec) (Routes, error) {
	if base.Agent == nil || s == nil || intents == nil || confirmations == nil || id == nil {
		return Routes{}, core.ErrInvalidArgument
	}
	next := base.Agent
	base.Agent = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prepare := r.URL.Path == "/v1/transactions:prepare"
		confirm := strings.HasPrefix(r.URL.Path, "/v1/transactions/") && strings.HasSuffix(r.URL.Path, ":confirm")
		async := strings.HasPrefix(r.URL.Path, "/v1/transactions/") && strings.HasSuffix(r.URL.Path, ":confirm-async")
		if !prepare && !confirm && !async {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method != "POST" {
			writeError(w, core.ErrNotFound)
			return
		}
		d, e := DecodeJSON[signedBodyDTO](w, r, 256<<10)
		if e != nil {
			writeError(w, e)
			return
		}
		p, e := id.DecodeSignedAgentRequest(d.Proof)
		if e != nil {
			writeError(w, e)
			return
		}
		if prepare {
			i, e := intents.DecodeIntent(d.Body)
			if e != nil {
				writeError(w, e)
				return
			}
			out, e := s.Prepare(r.Context(), i, p)
			if e != nil {
				writeError(w, e)
				return
			}
			writeJSON(w, 200, out)
			return
		}
		suffix := ":confirm"
		if async {
			suffix = ":confirm-async"
		}
		requestID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/transactions/"), suffix)
		if !core.ValidToken(requestID, core.MaxIdentifierBytes) {
			writeError(w, core.ErrInvalidArgument)
			return
		}
		body, e := confirmations.DecodeConfirmation(d.Body)
		if e != nil {
			writeError(w, e)
			return
		}
		if body.Ref.RequestID != requestID {
			writeError(w, core.ErrScopeMismatch)
			return
		}
		q := evm.ConfirmRequest{Body: body, Proof: p}
		if async {
			if err := s.AcceptMPC(r.Context(), q); err != nil {
				writeError(w, err)
				return
			}
			writeJSON(w, http.StatusAccepted, struct {
				RequestID             string `json:"request_id"`
				State                 string `json:"state"`
				ConfirmationCommitted bool   `json:"confirmation_committed"`
			}{requestID, "ACCEPTED", true})
			return
		}
		out, authorization, e := s.Confirm(r.Context(), q)
		if e != nil && out.Receipt.Ref.RequestID == "" && (out.Variant == nil || !out.Variant.ConfirmationCommitted) {
			writeError(w, e)
			return
		}
		response := struct {
			RequestID             string       `json:"request_id"`
			State                 string       `json:"state"`
			ConfirmationCommitted bool         `json:"confirmation_committed"`
			AuthorizationStatus   string       `json:"authorization_status"`
			Authorization         []byte       `json:"authorization,omitempty"`
			Error                 *WalletError `json:"error,omitempty"`
		}{RequestID: out.Receipt.Ref.RequestID, State: string(out.Job.State), ConfirmationCommitted: true, AuthorizationStatus: confirmationAuthorizationStatus(out.AuthorizationState, e), Authorization: authorization}
		if out.Variant != nil {
			response.RequestID = out.Variant.RequestID
			response.State = out.Variant.State
			response.ConfirmationCommitted = out.Variant.ConfirmationCommitted
		}
		if e != nil {
			_, mapped := mapError(e)
			response.Error = &mapped
			response.Authorization = nil
		}
		writeJSON(w, 200, response)
	})
	return base, nil
}

// Both listeners distinguish a committed confirmation from the later
// reservation/signing result. An unknown commit never advertises authorization.
func confirmationAuthorizationStatus(state string, err error) string {
	if errors.Is(err, core.ErrCommitUnknown) {
		return "UNKNOWN"
	}
	if state != "" {
		return state
	}
	if err != nil {
		return "NOT_AUTHORIZED"
	}
	return "RESERVED"
}
