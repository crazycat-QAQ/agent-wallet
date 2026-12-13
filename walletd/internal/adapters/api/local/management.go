//go:build linux || darwin

package local

import (
	"context"
	"encoding/base64"
	"errors"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	evmports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"net/http"
	"strings"
	"time"
)

type ManagementActions interface {
	WritePolicy(context.Context, policy.ActivationRequest, identity.APIAction) (policy.ActivationResult, error)
	WithMnemonic(context.Context, model.Request, model.Input, func(context.Context, secret.SecretBytes, bool) error) error
	Lock(context.Context, model.Request) (model.Result, error)
	Unlock(context.Context, model.Request, model.Input) (model.Result, error)
	OwnerRead(context.Context, model.Request) (model.Result, error)
	AgentRead(context.Context, model.Body, identity.SignedAgentRequest) (model.Result, error)
	Unseal(context.Context, model.Request, model.Input) (model.Result, error)
	Create(context.Context, model.Request, model.Input) (model.Result, error)
	PrepareActivation(context.Context, model.Request) (model.Result, error)
	ActivateInitial(context.Context, policy.ActivationRequest) (model.Result, error)
	Backup(context.Context, model.Request, model.Input) (model.Result, error)
	VerifyBackup(context.Context, model.Request, model.Input) (model.Result, error)
}
type managementHTTP struct {
	admin    bool
	service  ManagementActions
	body     protocol.ManagementCodec
	identity protocol.CanonicalCodec
	policies protocol.PolicyManifestCodec
}

func NewManagementRoutes(s ManagementActions, b protocol.ManagementCodec, id protocol.CanonicalCodec, p protocol.PolicyManifestCodec) (Routes, error) {
	if s == nil || b == nil || id == nil || p == nil {
		return Routes{}, core.ErrInvalidArgument
	}
	return Routes{Admin: &managementHTTP{admin: true, service: s, body: b, identity: id, policies: p}, Agent: &managementHTTP{service: s, body: b, identity: id, policies: p}}, nil
}

type ownerDTO struct {
	Body        []byte `json:"body"`
	Proof       []byte `json:"proof"`
	Password    []byte `json:"password,omitempty"`
	Mnemonic    []byte `json:"mnemonic,omitempty"`
	Passphrase  []byte `json:"passphrase,omitempty"`
	RecoveryKey []byte `json:"recovery_key,omitempty"`
	Package     []byte `json:"package,omitempty"`
}

func (d ownerDTO) clear() {
	for _, b := range [][]byte{d.Password, d.Mnemonic, d.Passphrase, d.RecoveryKey} {
		clear(b)
	}
}
func (d ownerDTO) input() (out model.Input, err error) {
	defer func() {
		if err != nil {
			out.Destroy()
		}
	}()
	for _, v := range []struct {
		raw []byte
		to  *secret.SecretBytes
		max int
	}{{d.Password, &out.Password, 1024}, {d.Mnemonic, &out.Mnemonic, 4096}, {d.Passphrase, &out.Passphrase, 4096}, {d.RecoveryKey, &out.RecoveryKey, 32}} {
		if len(v.raw) > v.max {
			return out, core.ErrInvalidArgument
		}
		if len(v.raw) > 0 {
			*v.to, err = secret.NewSecretBytes(v.raw)
			if err != nil {
				return out, err
			}
		}
	}
	if len(d.Package) > 0 {
		out.Package, err = wallet.NewLocalHDRecoveryPackage(d.Package)
	}
	return
}

type policyDTO struct {
	OperationID core.OperationID `json:"operation_id"`
	Manifest    []byte           `json:"manifest"`
	Possession  []byte           `json:"possession,omitempty"`
	Proof       []byte           `json:"proof"`
}

func (h *managementHTTP) decodePolicy(w http.ResponseWriter, r *http.Request) (q policy.ActivationRequest, err error) {
	d, e := DecodeJSON[policyDTO](w, r, 1<<20)
	if e != nil {
		return q, e
	}
	q.OperationID = d.OperationID
	q.Signed, e = h.policies.DecodeSignedManifest(d.Manifest)
	if e != nil {
		return q, e
	}
	q.Authorization, e = h.identity.DecodeSignedOwnerCommand(d.Proof)
	if e != nil {
		return q, e
	}
	if len(d.Possession) > 0 {
		q.Possession, e = h.identity.DecodeSignedAgentRequest(d.Possession)
	}
	return q, e
}

func (h *managementHTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		h.read(w, r)
		return
	}
	if !h.admin {
		writeError(w, core.ErrNotFound)
		return
	}
	if r.Method != "POST" && r.Method != "PUT" {
		writeError(w, core.ErrNotFound)
		return
	}
	path := r.URL.Path
	if r.Method == "POST" && (path == "/v1/admin/agents:enroll" || path == "/v1/admin/agents:revoke") || r.Method == "PUT" && strings.HasPrefix(path, "/v1/admin/policies/") {
		route := identity.ActionPolicyWrite
		if path == "/v1/admin/agents:enroll" {
			route = identity.ActionAgentEnroll
		} else if path == "/v1/admin/agents:revoke" {
			route = identity.ActionAgentRevoke
		}
		q, e := h.decodePolicy(w, r)
		if e != nil {
			writeError(w, e)
			return
		}
		if route == identity.ActionPolicyWrite && strings.TrimPrefix(path, "/v1/admin/policies/") != string(q.Signed.Manifest.Fields().Scope.Wallet.WalletID) {
			writeError(w, core.ErrScopeMismatch)
			return
		}
		out, e := h.service.WritePolicy(r.Context(), q, route)
		if e != nil {
			writeError(w, e)
			return
		}
		writeJSON(w, 200, out)
		return
	}
	if r.Method != "POST" {
		writeError(w, core.ErrNotFound)
		return
	}
	if strings.HasPrefix(path, "/v1/admin/wallets/") && strings.HasSuffix(path, ":activate") {
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/v1/admin/wallets/"), ":activate")
		if !core.WalletID(id).Valid() {
			writeError(w, core.ErrInvalidArgument)
			return
		}
		q, e := h.decodePolicy(w, r)
		if e != nil {
			writeError(w, e)
			return
		}
		if string(q.Signed.Manifest.Fields().Scope.Wallet.WalletID) != id {
			writeError(w, core.ErrScopeMismatch)
			return
		}
		out, e := h.service.ActivateInitial(r.Context(), q)
		if e != nil {
			writeError(w, e)
			return
		}
		writeJSON(w, 200, out)
		return
	}
	action := identity.APIAction("")
	walletID := core.WalletID("")
	switch path {
	case "/v1/admin/instance:unseal":
		action = identity.ActionInstanceUnseal
	case "/v1/admin/wallets:create":
		action = identity.ActionWalletCreate
	case "/v1/admin/wallets:import":
		action = identity.ActionWalletImport
	default:
		if strings.HasPrefix(path, "/v1/admin/wallets/") {
			parts := strings.Split(strings.TrimPrefix(path, "/v1/admin/wallets/"), ":")
			if len(parts) == 2 && core.WalletID(parts[0]).Valid() {
				walletID = core.WalletID(parts[0])
				switch parts[1] {
				case "export-mnemonic":
					action = model.ExportMnemonic
				case "lock":
					action = identity.ActionWalletLock
				case "unlock":
					action = identity.ActionWalletUnlock
				case "prepare-activation":
					action = model.Activate
				case "restore":
					action = model.Restore
				case "backup":
					action = model.Backup
				case "verify-backup":
					action = model.VerifyBackup
				}
			}
		}
	}
	if action == "" {
		writeError(w, core.ErrNotFound)
		return
	}
	d, e := DecodeJSON[ownerDTO](w, r, 1<<20)
	if e != nil {
		writeError(w, e)
		return
	}
	defer d.clear()
	b, e := h.body.DecodeManagement(d.Body)
	if e != nil {
		writeError(w, e)
		return
	}
	if b.Action != action || b.Wallet != walletID {
		writeError(w, core.ErrScopeMismatch)
		return
	}
	p, e := h.identity.DecodeSignedOwnerCommand(d.Proof)
	if e != nil {
		writeError(w, e)
		return
	}
	input, e := d.input()
	if e != nil {
		writeError(w, e)
		return
	}
	defer input.Destroy()
	q := model.Request{Body: b, Proof: p}
	var out model.Result
	switch action {
	case model.ExportMnemonic:
		started := false
		e = h.service.WithMnemonic(r.Context(), q, input, func(ctx context.Context, words secret.SecretBytes, hasPassphrase bool) error {
			if e := ctx.Err(); e != nil {
				return e
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(200)
			started = true
			if _, e := w.Write([]byte(`{"mnemonic":"`)); e != nil {
				return e
			}
			if e := words.Use(func(raw []byte) error { _, e := w.Write(raw); return e }); e != nil {
				return e
			}
			suffix := `","has_passphrase":false}`
			if hasPassphrase {
				suffix = `","has_passphrase":true}`
			}
			_, e := w.Write([]byte(suffix))
			return e
		})
		if e != nil && !started {
			writeError(w, e)
		}
		return
	case identity.ActionWalletLock:
		if len(d.Password)+len(d.Mnemonic)+len(d.Passphrase)+len(d.RecoveryKey)+len(d.Package) != 0 {
			e = core.ErrInvalidArgument
		} else {
			out, e = h.service.Lock(r.Context(), q)
		}
	case identity.ActionWalletUnlock:
		out, e = h.service.Unlock(r.Context(), q, input)
	case identity.ActionInstanceUnseal:
		out, e = h.service.Unseal(r.Context(), q, input)
	case identity.ActionWalletCreate, identity.ActionWalletImport:
		out, e = h.service.Create(r.Context(), q, input)
	case model.Activate:
		if len(d.Password)+len(d.Mnemonic)+len(d.Passphrase)+len(d.RecoveryKey)+len(d.Package) != 0 {
			e = core.ErrInvalidArgument
		} else {
			out, e = h.service.PrepareActivation(r.Context(), q)
		}
	case model.Backup:
		out, e = h.service.Backup(r.Context(), q, input)
	case model.Restore:
		service, ok := h.service.(interface {
			Restore(context.Context, model.Request, model.Input) (model.Result, error)
		})
		if !ok {
			e = core.ErrAuthorizationUnavailable
		} else {
			out, e = service.Restore(r.Context(), q, input)
		}
	case model.VerifyBackup:
		out, e = h.service.VerifyBackup(r.Context(), q, input)
	}
	if e != nil {
		writeError(w, e)
		return
	}
	writeJSON(w, 200, out)
}

func withRoutes(minimal, business http.Handler, timeout time.Duration) http.Handler {
	if business == nil {
		return minimal
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/status" {
			minimal.ServeHTTP(w, r)
			return
		}
		defer func() {
			if recover() != nil {
				writeError(w, errors.New("operation failed"))
			}
		}()
		if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Header.Get("Origin") != "" {
			writeError(w, core.ErrInvalidArgument)
			return
		}
		base := r.Context()
		if signingConfirmRequest(r) {
			// Installed only. Confirm extends after the Agent and job are known.
			base = evmports.WithSigningBudget(base, signingBudget(base, w))
		}
		ctx, cancel := context.WithTimeout(base, timeout)
		defer cancel()
		business.ServeHTTP(w, r.WithContext(ctx))
	})
}

func signingConfirmRequest(r *http.Request) bool {
	if r == nil || r.Method != http.MethodPost {
		return false
	}
	rest, ok := strings.CutPrefix(r.URL.Path, "/v1/transactions/")
	if !ok {
		return false
	}
	id, ok := strings.CutSuffix(rest, ":confirm")
	return ok && core.ValidToken(id, core.MaxIdentifierBytes) && !strings.Contains(id, "/")
}

// signingBudget replaces the ordinary 30s route timeout with the same 60s
// ceiling ReserveSigning applies, still honoring an earlier caller deadline
// and disconnect. The extra seconds cover only writing the finished response.
func signingBudget(parent context.Context, w http.ResponseWriter) evmports.SigningBudget {
	return func() (context.Context, context.CancelFunc) {
		ctx, cancel := context.WithTimeout(parent, 60*time.Second)
		writeAt := time.Now().Add(65 * time.Second)
		if deadline, ok := ctx.Deadline(); ok {
			writeAt = deadline.Add(5 * time.Second)
		}
		if e := http.NewResponseController(w).SetWriteDeadline(writeAt); e != nil && !errors.Is(e, http.ErrNotSupported) {
			cancel()
			return ctx, cancel
		}
		return ctx, cancel
	}
}

// Signed GETs carry only public Canonical CBOR/proof headers, never secrets.
func (h *managementHTTP) read(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	action := identity.ActionWalletRead
	walletID := core.WalletID("")
	if h.admin {
		if strings.HasPrefix(path, "/v1/admin/policies/") {
			action = identity.ActionPolicyRead
			walletID = core.WalletID(strings.TrimPrefix(path, "/v1/admin/policies/"))
			if !walletID.Valid() {
				writeError(w, core.ErrNotFound)
				return
			}
		} else if path == "/v1/admin/wallets" {
			action = model.AdminList
		} else if strings.HasPrefix(path, "/v1/admin/wallets/") {
			action = model.AdminRead
			walletID = core.WalletID(strings.TrimPrefix(path, "/v1/admin/wallets/"))
			if !walletID.Valid() {
				writeError(w, core.ErrNotFound)
				return
			}
		} else {
			writeError(w, core.ErrNotFound)
			return
		}
	} else if path != "/v1/wallets" && path != "/v1/capabilities" {
		writeError(w, core.ErrNotFound)
		return
	}
	if r.ContentLength != 0 || r.TransferEncoding != nil {
		writeError(w, core.ErrInvalidArgument)
		return
	}
	decode := func(name string) ([]byte, error) {
		values := r.Header.Values(name)
		if len(values) != 1 || len(values[0]) > 12000 {
			return nil, core.ErrInvalidMessageEncoding
		}
		v, e := base64.StdEncoding.Strict().DecodeString(values[0])
		if e != nil {
			return nil, core.ErrInvalidMessageEncoding
		}
		return v, nil
	}
	raw, e := decode("X-Wallet-Body")
	if e != nil {
		writeError(w, e)
		return
	}
	b, e := h.body.DecodeManagement(raw)
	if e != nil {
		writeError(w, e)
		return
	}
	if b.Action != action || h.admin && b.Wallet != walletID {
		writeError(w, core.ErrScopeMismatch)
		return
	}
	proof, e := decode("X-Wallet-Proof")
	if e != nil {
		writeError(w, e)
		return
	}
	var out model.Result
	if h.admin {
		p, x := h.identity.DecodeSignedOwnerCommand(proof)
		e = x
		if e == nil {
			out, e = h.service.OwnerRead(r.Context(), model.Request{Body: b, Proof: p})
		}
	} else {
		p, x := h.identity.DecodeSignedAgentRequest(proof)
		e = x
		if e == nil {
			out, e = h.service.AgentRead(r.Context(), b, p)
		}
		if e == nil && path == "/v1/wallets" {
			out.Wallets = []model.WalletView{*out.Wallet}
			out.Wallet = nil
		}
	}
	if e != nil {
		writeError(w, e)
		return
	}
	writeJSON(w, 200, out)
}
