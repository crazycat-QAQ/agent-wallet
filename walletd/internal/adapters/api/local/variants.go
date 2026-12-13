//go:build linux || darwin

package local

import (
	"context"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	variant "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	ports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"net/http"
	"strings"
)

type VariantActions interface {
	GrantRepair(context.Context, variant.Grant, identity.SignedOwnerCommand) (variant.GrantRecord, error)
	PrepareVariant(context.Context, variant.PrepareRequest) (evm.PrepareResult, error)
	ConfirmVariantOwner(context.Context, variant.ConfirmRequest) (evm.ConfirmationOutcome, []byte, error)
	AbortTransaction(context.Context, evm.AbortRequest) (any, error)
	WithRepairPayload(context.Context, evm.PayloadReadBody, identity.SignedOwnerCommand, func(context.Context, string, secret.SecretBytes) error) error
}

func NewVariantRoutes(base Routes, s VariantActions, c ports.ReplacementCodec, aborts ports.AbortCodec, confirm ports.ConfirmationCodec, reads ports.PayloadReadCodec, id protocol.CanonicalCodec) (Routes, error) {
	if base.Agent == nil || base.Admin == nil || s == nil || c == nil || aborts == nil || confirm == nil || reads == nil || id == nil {
		return Routes{}, core.ErrInvalidArgument
	}
	wrap := func(next http.Handler, admin bool) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			prefix := "/v1/transactions/"
			if admin {
				prefix = "/v1/admin/transactions/"
			}
			if !strings.HasPrefix(r.URL.Path, prefix) {
				next.ServeHTTP(w, r)
				return
			}
			tail := strings.TrimPrefix(r.URL.Path, prefix)
			if admin && r.Method == "GET" && strings.HasSuffix(tail, "/repair-payload") {
				request := strings.TrimSuffix(tail, "/repair-payload")
				body, proof, e := publicReadHeaders(r)
				if e != nil {
					writeError(w, e)
					return
				}
				b, e := reads.DecodePayloadRead(body)
				if e != nil {
					writeError(w, e)
					return
				}
				if b.Ref.RequestID != request {
					writeError(w, core.ErrScopeMismatch)
					return
				}
				p, e := id.DecodeSignedOwnerCommand(proof)
				if e != nil {
					writeError(w, e)
					return
				}
				started := false
				e = s.WithRepairPayload(r.Context(), b, p, func(ctx context.Context, hash string, raw secret.SecretBytes) error {
					if e := ctx.Err(); e != nil {
						return e
					}
					return writeRawPayload(w, request, hash, raw, &started)
				})
				if e != nil && !started {
					writeError(w, e)
				}
				return
			}
			parts := strings.Split(tail, ":")
			if len(parts) != 2 || !core.ValidToken(parts[0], 128) {
				next.ServeHTTP(w, r)
				return
			}
			request, action := parts[0], parts[1]
			recognized := !admin && (action == "speedup" || action == "cancel" || action == "nonce-repair") || admin && (action == "abort" || action == "repair-grant" || action == "repair" || action == "confirm-repair")
			if !recognized {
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
			p := variant.Proof{}
			if admin {
				x, e := id.DecodeSignedOwnerCommand(d.Proof)
				if e != nil {
					writeError(w, e)
					return
				}
				p.Owner = &x
			} else {
				x, e := id.DecodeSignedAgentRequest(d.Proof)
				if e != nil {
					writeError(w, e)
					return
				}
				p.Agent = &x
			}
			var out any
			switch action {
			case "repair-grant":
				out, e = submitRepairGrant(r.Context(), s, c, request, d.Body, *p.Owner, false)

			case "confirm-repair":
				b, x := confirm.DecodeConfirmation(d.Body)
				e = x
				if e == nil {
					if b.Ref.RequestID != request {
						e = core.ErrScopeMismatch
					} else {
						record, auth, x := s.ConfirmVariantOwner(r.Context(), variant.ConfirmRequest{Body: b, Proof: p})
						e = x
						if record.Variant != nil && record.Variant.ConfirmationCommitted {
							var mapped *WalletError
							if x != nil {
								_, v := mapError(x)
								mapped = &v
								auth = nil
							}
							writeJSON(w, 200, struct {
								Variant             any          `json:"variant"`
								Authorization       []byte       `json:"authorization,omitempty"`
								AuthorizationStatus string       `json:"authorization_status"`
								Error               *WalletError `json:"error,omitempty"`
							}{record.Variant, auth, confirmationAuthorizationStatus(record.AuthorizationState, x), mapped})
							return
						}
						out = record.Variant
					}
				}
			case "abort", "cancel":
				b, x := aborts.DecodeAbort(d.Body)
				if x == nil {
					if b.Ref.RequestID != request {
						e = core.ErrScopeMismatch
					} else {
						out, e = s.AbortTransaction(r.Context(), evm.AbortRequest{Body: b, Agent: p.Agent, Owner: p.Owner})
					}
					break
				}
				if action == "abort" {
					e = x
					break
				}
				fallthrough
			default:
				b, x := c.DecodeReplacement(d.Body)
				e = x
				if e == nil {
					expected := variant.Fill
					if action == "speedup" {
						expected = variant.Speedup
					} else if action == "cancel" {
						expected = variant.Cancel
						if b.Kind == variant.CancelOwn {
							expected = variant.CancelOwn
						}
					}
					if b.Source.RequestID != request || action != "repair" && action != "nonce-repair" && b.Kind != expected || (action == "repair" || action == "nonce-repair") && b.Kind.UsesWalletPolicy() {
						e = core.ErrScopeMismatch
					} else {
						out, e = s.PrepareVariant(r.Context(), variant.PrepareRequest{Body: b, Proof: p})
					}
				}
			}
			if e != nil {
				writeError(w, e)
				return
			}
			writeJSON(w, 200, out)
		})
	}
	base.Agent = wrap(base.Agent, false)
	base.Admin = wrap(base.Admin, true)
	return base, nil
}

type repairGrantWriter interface {
	GrantRepair(context.Context, variant.Grant, identity.SignedOwnerCommand) (variant.GrantRecord, error)
}

func submitRepairGrant(ctx context.Context, s repairGrantWriter, c ports.ReplacementCodec, request string, raw []byte, p identity.SignedOwnerCommand, remote bool) (any, error) {
	b, e := c.DecodeGrant(raw)
	if e != nil {
		return nil, e
	}
	if b.Source.RequestID != request {
		return nil, core.ErrScopeMismatch
	}
	if remote && (b.Kind != variant.Cancel || b.Agent == nil) {
		return nil, core.ErrAuthorizationDenied
	}
	record, e := s.GrantRepair(ctx, b, p)
	if e != nil {
		return nil, e
	}
	return struct {
		ID   string   `json:"grant_id"`
		Hash [32]byte `json:"grant_hash"`
	}{record.Body.GrantID, record.Hash}, nil
}
