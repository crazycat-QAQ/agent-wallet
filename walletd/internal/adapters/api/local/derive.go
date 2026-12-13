//go:build linux || darwin

package local

import (
	"context"
	address "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"net/http"
	"strings"
)

type AgentDerivation interface {
	Derive(context.Context, address.DeriveBody, identity.SignedAgentRequest) (address.DeriveResult, error)
}
type signedBodyDTO struct {
	Body  []byte `json:"body"`
	Proof []byte `json:"proof"`
}

func NewDerivationRoutes(base Routes, s AgentDerivation, c protocol.AddressDerivationCodec, id protocol.CanonicalCodec) (Routes, error) {
	if s == nil || c == nil || id == nil || base.Agent == nil {
		return Routes{}, core.ErrInvalidArgument
	}
	next := base.Agent
	base.Agent = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/v1/wallets/") || !strings.HasSuffix(r.URL.Path, "/addresses:derive") {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method != "POST" {
			writeError(w, core.ErrNotFound)
			return
		}
		walletID := core.WalletID(strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/wallets/"), "/addresses:derive"))
		if !walletID.Valid() {
			writeError(w, core.ErrInvalidArgument)
			return
		}
		d, e := DecodeJSON[signedBodyDTO](w, r, 16384)
		if e != nil {
			writeError(w, e)
			return
		}
		b, e := c.DecodeDerivation(d.Body)
		if e != nil {
			writeError(w, e)
			return
		}
		if b.Wallet.WalletID != walletID {
			writeError(w, core.ErrScopeMismatch)
			return
		}
		p, e := id.DecodeSignedAgentRequest(d.Proof)
		if e != nil {
			writeError(w, e)
			return
		}
		out, e := s.Derive(r.Context(), b, p)
		if e != nil {
			writeError(w, e)
			return
		}
		writeJSON(w, 200, out)
	})
	return base, nil
}
