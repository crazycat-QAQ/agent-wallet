// Package management coordinates authenticated LocalHD lifecycle operations.
package management

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	addressapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/address"
	auditapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/audit"
	authapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	journalapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/journal"
	pairingapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	policyapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/policy"
	quotaapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/quota"
	reconciliationapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/reconciliation"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/recovery"
	replacementapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/replacement"
	signingapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/signing"
	transactionapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/transaction"
	walletapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/wallet"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	chain "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	journal "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/journal"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	outbox "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	policy "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	quota "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	secret "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	wallet "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	auth "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/auth"
	cryptoports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/crypto"
	evmports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	keys "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/keys"
	protocol "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	walletports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/wallet"
	"log/slog"
	"slices"
	"time"
)

type PasswordVerifier interface {
	VerifyWalletPassword(context.Context, core.WalletRef, core.StateVersion, secret.SecretBytes) error
}
type PolicyWriter interface {
	ActivateRecorded(context.Context, policy.ActivationRequest, policyapp.ActivationObserver) (policy.ActivationResult, error)
}
type Dependencies struct {
	FinalityRules     map[string]string
	OpenInput         pairingapp.OwnerInputOpener
	RecipientVersion  uint32
	PolicySignatures  protocol.PolicyManifestSignatures
	BindingSignatures protocol.IdentitySignatures
	Inventory         recovery.Inventory
	Pairings          *pairingapp.Sessions
	Replacements      map[chain.Selection]*replacementapp.Service
	ReplacementCodec  evmports.ReplacementCodec
	Aborts            evmports.AbortCodec
	Aborter           *transactionapp.EVMAborter
	VariantSigners    func(secret.InstanceUnlockLease, *replacementapp.Service) (*signingapp.LocalHD, error)
	Reconcilers       map[chain.Selection]*reconciliationapp.Service
	ReconcileCodec    evmports.ReconcileRequestCodec
	ChainObservations evmports.ReconciliationCodec
	Broadcast         *transactionapp.EVMBroadcastReporter
	BroadcastCodec    evmports.BroadcastReportCodec
	Queries           evmports.QueryCodec
	PayloadReads      evmports.PayloadReadCodec
	EnableSigning     bool
	AsyncMPCWorker    bool
	Signers           func(secret.InstanceUnlockLease) (*signingapp.LocalHD, error)
	WalletKeys        keys.WalletKeyService
	Cipher            cryptoports.EnvelopeCipher
	Signatures        evmports.SignatureAdapter
	Assembler         evmports.SignatureAssembler
	Payloads          evmports.SignedPayloadCodec
	StoredPayloads    evmports.StoredPayloadVerifier
	Preparers         map[chain.Selection]*transactionapp.EVMPreparer
	Confirmer         *transactionapp.EVMConfirmer
	Quota             *quotaapp.Service
	Intents           evmports.IntentCodec
	Plans             evmports.PlanCodec
	Confirmations     evmports.ConfirmationCodec
	Authorizations    protocol.AuthorizationCodec
	MPCAddresses      *addressapp.Allocation
	Addresses         *addressapp.Allocation
	DeriveCodec       protocol.AddressDerivationCodec
	Store             storage.UnitOfWork
	Instance          core.InstanceID
	Environment       string
	Auth              *authapp.Authenticators
	Authorize         auth.APIAuthorizer
	Replay            auth.ReplayGuard
	Codec             protocol.ManagementCodec
	Identity          protocol.CanonicalCodec
	Candidates        *walletapp.LocalHDCandidates
	Backups           *walletapp.LocalHDBackups
	Readiness         *walletapp.LocalHDBackupReadiness
	ReadWalletLease   func(context.Context, core.WalletRef) core.NodeLeaseView
	InstanceLocker    keys.InstanceLocker
	WalletLocker      keys.WalletLocker
	Passwords         PasswordVerifier
	Export            walletapp.BackupRuntime
	PolicyEngine      *policyapp.ActivationEngine
	Policies          protocol.PolicyManifestCodec
	ActivationBodies  protocol.PolicyActivationCodec
	PolicyWriter      PolicyWriter
	Audit             *auditapp.Service
	AuditRuntime      auditapp.Runtime
	Journal           *journalapp.Service
	JournalRuntime    journalapp.Runtime
	Now               func() time.Time
	Importer          walletports.MnemonicMaterialImporter
	Mnemonic          walletports.MnemonicCodec
	Roots             walletports.LocalHDRootDeriver
}
type Service struct {
	d        Dependencies
	serial   chan struct{}
	instance secret.InstanceUnlockLease
	wallets  map[core.WalletRef]secret.WalletUnlockLease
}

func New(d Dependencies) (*Service, error) {
	if d.ReadWalletLease == nil || d.OpenInput == nil || d.RecipientVersion == 0 || d.ReplacementCodec == nil || d.Aborts == nil || d.Aborter == nil || d.VariantSigners == nil || d.ReconcileCodec == nil || d.ChainObservations == nil || d.Broadcast == nil || d.BroadcastCodec == nil || d.Queries == nil || d.PayloadReads == nil || d.Signers == nil || d.WalletKeys == nil || d.Cipher == nil || d.Signatures == nil || d.Assembler == nil || d.Payloads == nil || d.StoredPayloads == nil || d.Confirmer == nil || d.Quota == nil || d.Intents == nil || d.Plans == nil || d.Confirmations == nil || d.Authorizations == nil || d.Addresses == nil || d.DeriveCodec == nil || d.PolicyWriter == nil || d.Mnemonic == nil || d.Importer == nil || d.Roots == nil || d.Store == nil || !d.Instance.Valid() || !core.ValidToken(d.Environment, core.MaxEnvironmentBytes) || d.Auth == nil || d.Authorize == nil || d.Replay == nil || d.Codec == nil || d.Identity == nil || d.Candidates == nil || d.Backups == nil || d.Readiness == nil || d.InstanceLocker == nil || d.WalletLocker == nil || d.Passwords == nil || d.Export == nil || d.PolicyEngine == nil || d.Policies == nil || d.ActivationBodies == nil || d.Audit == nil || d.AuditRuntime == nil || d.Journal == nil || d.JournalRuntime == nil || d.Now == nil {
		return nil, core.ErrInvalidArgument
	}
	preparers := map[chain.Selection]*transactionapp.EVMPreparer{}
	for k, v := range d.Preparers {
		if k.Validate() != nil || v == nil {
			return nil, core.ErrInvalidArgument
		}
		preparers[k] = v
	}
	d.Preparers = preparers
	reconciles := map[chain.Selection]*reconciliationapp.Service{}
	for k, v := range d.Reconcilers {
		if k.Validate() != nil || v == nil {
			return nil, core.ErrInvalidArgument
		}
		reconciles[k] = v
	}
	d.Reconcilers = reconciles
	variants := map[chain.Selection]*replacementapp.Service{}
	for k, v := range d.Replacements {
		if k.Validate() != nil || v == nil {
			return nil, core.ErrInvalidArgument
		}
		variants[k] = v
	}
	d.Replacements = variants
	return &Service{d: d, serial: make(chan struct{}, 1), wallets: map[core.WalletRef]secret.WalletUnlockLease{}}, nil
}
func (s *Service) enter(ctx context.Context) error {
	select {
	case s.serial <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (s *Service) leave() { <-s.serial }
func (s *Service) owner(ctx context.Context, q model.Request) (identity.PrincipalContext, identity.MessageDigest, error) {
	if q.Body.Validate() != nil || q.Body.Instance != s.d.Instance || q.Body.Environment != s.d.Environment || q.Proof.Validate() != nil {
		return nil, identity.MessageDigest{}, core.ErrInvalidArgument
	}
	hash, e := s.d.Codec.HashManagement(q.Body)
	if e != nil {
		return nil, hash, e
	}
	action := q.Body.Action
	if s.remoteLocked(ctx) {
		action = model.SealedAction(action)
	}
	rule, _ := action.Permission()
	h := q.Proof.Message.Header
	if h.BodyHash != hash || h.BodyType != rule.BodyType || h.Resource != q.Body.Resource() || h.Environment != q.Body.Environment || q.Proof.Message.Request.RequestID != string(q.Body.Operation) {
		return nil, hash, core.ErrAuthenticationFailed
	}
	p, e := s.d.Auth.VerifyOwnerCommand(ctx, q.Proof)
	if e != nil {
		return nil, hash, e
	}
	e = s.d.Authorize.Authorize(ctx, p, action, q.Body.Resource())
	return p, hash, e
}

type sessions struct {
	a auditapp.Session
	j journalapp.Session
}

func (v sessions) close() {
	if v.j != nil {
		v.j.Close()
	}
	if v.a != nil {
		v.a.Close()
	}
}
func (s *Service) begin(ctx context.Context) (v sessions, err error) {
	if s.instance.Validate() != nil {
		return v, core.ErrInstanceSealed
	}
	v.a, err = s.d.AuditRuntime.BeginAudit(ctx, s.instance)
	if err != nil {
		return v, err
	}
	v.j, err = s.d.JournalRuntime.BeginJournal(ctx, s.instance)
	if err != nil {
		v.close()
		return sessions{}, err
	}
	return
}
func (s *Service) fact(ctx context.Context, tx storage.TxPorts, ss sessions, ref core.WalletRef, event model.EventRef, kind audit.Kind, version core.StateVersion, hash [32]byte) error {
	c := audit.Chain{Environment: s.d.Environment, Wallet: ref, Actor: core.RoleLocal}
	id := event.ID(ref)
	prior, e := s.readFact(ctx, tx, c, event)
	if e == nil {
		if prior.Event.Fact != (audit.Fact{Kind: kind, SubjectID: string(ref.WalletID), Version: version, StateHash: hash}) {
			return core.ErrIdempotencyConflict
		}
		id = prior.Event.EventID
	} else if !errors.Is(e, core.ErrNotFound) {
		return e
	}
	if _, e := s.d.Audit.Append(ctx, tx, ss.a, audit.Request{Chain: c, EventID: id, Fact: audit.Fact{Kind: kind, SubjectID: string(ref.WalletID), Version: version, StateHash: hash}}); e != nil {
		return e
	}
	if e := tx.Outbox().Enqueue(ctx, c, id, []outbox.Destination{{ID: "local-events", Kind: outbox.CLI}}, s.d.Now()); e != nil {
		return e
	}
	if journal.Critical(kind) {
		_, e := s.d.Journal.Append(ctx, tx, ss.j, c, id)
		return e
	}
	return nil
}
func (s *Service) accept(ctx context.Context, q model.Request, p identity.PrincipalContext, hash identity.MessageDigest, effect func(context.Context, storage.TxPorts) (core.StateVersion, error)) (model.Record, error) {
	_, e := s.d.Replay.Execute(ctx, p, identity.ReplayExecution{OperationID: q.Body.Operation, BodyType: q.Proof.Message.Header.BodyType, BodyHash: hash}, func(c context.Context, tx storage.TxPorts, op core.OperationRef) ([]byte, error) {
		version := core.StateVersion(0)
		var e error
		if effect != nil {
			version, e = effect(c, tx)
			if e != nil {
				return nil, e
			}
		}
		r := model.Record{Request: q, BodyHash: hash, CommandHash: p.SigningHash(), ProofHash: p.ProofHash(), TargetVersion: version, CreatedAt: s.d.Now().UTC()}
		if e = tx.Management().Create(c, r); e != nil {
			return nil, e
		}
		if q.Body.Action == model.Activate {
			if e = tx.Management().SetActivation(c, q.Body.WalletRef(), op); e != nil {
				return nil, e
			}
		}
		return json.Marshal(model.Ack{OperationID: q.Body.Operation, BodyHash: hash, WalletVersion: version})
	})
	if e != nil {
		return model.Record{}, e
	}
	var r model.Record
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		var e error
		r, e = tx.Management().Get(tx.Context(), q.Body.Ref())
		return e
	})
	return r, e
}
func (s *Service) view(ctx context.Context, tx storage.TxPorts, ref core.WalletRef, owner bool) (model.WalletView, error) {
	w, e := tx.Wallets().Get(ctx, ref)
	if e != nil {
		return model.WalletView{}, e
	}
	if w.Mode != core.WalletLocalHD || !owner && w.State != core.WalletActive && w.State != core.WalletLocked {
		return model.WalletView{}, core.ErrAuthorizationDenied
	}
	r, e := tx.LocalHD().GetRoot(ctx, ref)
	if errors.Is(e, core.ErrNotFound) && owner && w.State == core.WalletCreatePending {
		return model.WalletView{WalletID: ref.WalletID, State: w.State, Version: w.Version, Capabilities: []string{}}, nil
	}
	if e != nil {
		return model.WalletView{}, e
	}
	v := model.WalletView{WalletID: ref.WalletID, State: w.State, Version: w.Version, Capabilities: []string{"wallet.read", "address.derive", "transaction.read", "transaction.wait", "events.read", "transaction.report-broadcast", "transaction.cancel"}}
	if len(s.d.Preparers) > 0 {
		v.Capabilities = append(v.Capabilities, "transaction.prepare", "transaction.confirm")
	}
	v.Capabilities = append(v.Capabilities, "transaction.signed-payload")
	if len(s.d.Replacements) > 0 {
		v.Capabilities = append(v.Capabilities, "transaction.speedup", "transaction.cancel-own", "transaction.nonce-repair.prepare")
	}
	if len(s.d.Reconcilers) > 0 {
		v.Capabilities = append(v.Capabilities, "transaction.reconcile")
	}
	if !owner {
		credential, e := tx.Identity().GetActiveAgent(ctx, ref)
		if e != nil {
			return model.WalletView{}, e
		}
		allowed := []string{}
		for _, cap := range v.Capabilities {
			if slices.Contains(credential.Scopes, cap) {
				allowed = append(allowed, cap)
			}
		}
		v.Capabilities = allowed
	}
	if owner {
		v.KeyRef = r.Creation.Binding.KeyRef
		v.Root = &r.Root
		v.CreationID = r.Creation.CreationID
	}
	return v, nil
}
func (s *Service) resultWallet(ctx context.Context, ref core.WalletRef, op core.OperationID) (out model.Result, err error) {
	out.OperationID = op
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error { v, e := s.view(tx.Context(), tx, ref, true); out.Wallet = &v; return e })
	if err != nil {
		return model.Result{}, err
	}
	status, e := s.d.WalletLocker.Status(ctx, ref)
	if e != nil {
		return model.Result{}, e
	}
	out.Wallet.Unlocked = status.Unlocked
	return
}
func changeWallet(ctx context.Context, tx storage.TxPorts, ref core.WalletRef, expected core.StateVersion, state core.WalletState, at time.Time) (core.StateVersion, error) {
	w, e := tx.Wallets().Get(ctx, ref)
	if e != nil {
		return 0, e
	}
	if w.Version != expected {
		return 0, core.ErrVersionConflict
	}
	old := w.Version
	w.State = state
	w.Version++
	w.UpdatedAt = at.UTC()
	if e = tx.Wallets().CompareAndSet(ctx, old, w); e != nil {
		return 0, e
	}
	return w.Version, nil
}

func (s *Service) Create(ctx context.Context, q model.Request, input model.Input) (out model.Result, err error) {
	defer func() {
		if recover() != nil {
			err = core.ErrWalletCreationUncertain
		}
		if err != nil {
			out = model.Result{}
		}
	}()
	if s == nil || ctx == nil || q.Body.Action != identity.ActionWalletCreate && q.Body.Action != identity.ActionWalletImport {
		return out, core.ErrInvalidArgument
	}
	if !s.remoteLocked(ctx) {
		if e := s.enter(ctx); e != nil {
			return out, e
		}
		defer s.leave()
	}
	p, hash, e := s.owner(ctx, q)
	if e != nil {
		return out, e
	}
	if e := input.Validate(q.Body.Action); e != nil {
		return out, e
	}
	if input.Password.Len() == 0 || q.Body.Action == identity.ActionWalletCreate && (input.Mnemonic.Len() != 0 || input.Passphrase.Len() != 0) {
		return out, core.ErrInvalidArgument
	}
	if s.instance.Validate() != nil {
		return out, core.ErrInstanceSealed
	}
	if q.Body.Action == identity.ActionWalletImport {
		var phrase *secret.SecretBytes
		if input.Passphrase.Len() > 0 {
			v := input.Passphrase
			phrase = &v
		}
		material, e := s.d.Importer.Import(ctx, input.Mnemonic, phrase)
		defer clearMaterial(material)
		if e != nil {
			return out, e
		}
		root, e := s.d.Roots.RootIdentity(ctx, material.Seed)
		if e != nil {
			return out, e
		}
		if root != q.Body.Root {
			return out, core.ErrScopeMismatch
		}
	}
	if _, e = s.accept(ctx, q, p, hash, nil); e != nil {
		return out, e
	}
	req := wallet.LocalHDCandidateRequest{InstanceID: q.Body.Instance, CreationID: q.Body.Creation, Lease: s.instance, Password: input.Password}
	var candidate wallet.LocalHDCandidate
	if q.Body.Action == identity.ActionWalletImport {
		var phrase *secret.SecretBytes
		if input.Passphrase.Len() > 0 {
			v := input.Passphrase
			phrase = &v
		}
		candidate, e = s.d.Candidates.ImportMnemonic(ctx, req, input.Mnemonic, phrase)
	} else {
		candidate, e = s.d.Candidates.Create(ctx, req)
	}
	if e != nil {
		return out, e
	}
	if q.Body.Action == identity.ActionWalletImport && candidate.Root.Root != q.Body.Root {
		return out, core.ErrScopeMismatch
	}
	// Verify expected import root BEFORE staging in the runtime path as well;
	// this final equality also fences replays against a different original root.
	ss, e := s.begin(ctx)
	if e != nil {
		return out, e
	}
	defer ss.close()
	rh, e := candidate.Root.Root.Hash()
	if e != nil {
		return out, e
	}
	e = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		if _, e := s.d.Auth.CurrentOwner(tx.Context(), tx, p); e != nil {
			return e
		}
		return s.fact(tx.Context(), tx, ss, candidate.Wallet.Ref, model.Event("mgmt-stage-", q.Body.Creation), audit.WalletStaged, 2, rh)
	})
	if e != nil {
		return out, e
	}
	return s.resultWallet(ctx, candidate.Wallet.Ref, q.Body.Operation)
}

// Activation starts with a locked wallet. A historical activation request can
// also arrive after a later unlock; only close leases in the preparation states.
func (s *Service) lockForInitialActivation(ctx context.Context, ref core.WalletRef) error {
	var preparing bool
	err := s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		w, e := tx.Wallets().Get(tx.Context(), ref)
		preparing = w.Mode == core.WalletLocalHD && (w.State == core.WalletBackupReady || w.State == core.WalletCommitting)
		return e
	})
	if err != nil || !preparing {
		return err
	}
	if err := s.d.WalletLocker.Lock(ctx, ref); err != nil {
		return err
	}
	delete(s.wallets, ref)
	return nil
}

func (s *Service) PrepareActivation(ctx context.Context, q model.Request) (out model.Result, err error) {
	defer func() {
		if err != nil {
			out = model.Result{}
		}
	}()
	if s == nil || ctx == nil || q.Body.Action != model.Activate {
		return out, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	p, hash, e := s.owner(ctx, q)
	if e != nil {
		return out, e
	}
	if e = s.lockForInitialActivation(ctx, q.Body.WalletRef()); e != nil {
		return out, e
	}
	ss, e := s.begin(ctx)
	if e != nil {
		return out, e
	}
	defer ss.close()
	_, e = s.accept(ctx, q, p, hash, func(c context.Context, tx storage.TxPorts) (core.StateVersion, error) {
		w, e := tx.Wallets().Get(c, q.Body.WalletRef())
		if e != nil {
			return 0, e
		}
		if w.State != core.WalletBackupReady && w.State != core.WalletCommitting {
			return 0, core.ErrInvalidTransition
		}
		v, e := tx.LocalHD().GetBackupVerification(c, w.Ref)
		if e != nil {
			return 0, e
		}
		if v.Creation.CreationID != q.Body.Creation || v.VerificationID != q.Body.VerificationID || v.PackageHash != q.Body.PackageHash {
			return 0, core.ErrScopeMismatch
		}
		if _, e = tx.Policies().GetCurrent(c, w.Ref); !errors.Is(e, core.ErrNotFound) {
			if e == nil {
				return 0, core.ErrInvalidTransition
			}
			return 0, e
		}
		version, e := changeWallet(c, tx, w.Ref, q.Body.ExpectedVersion, core.WalletCommitting, s.d.Now())
		if e != nil {
			return 0, e
		}
		e = s.fact(c, tx, ss, w.Ref, model.Event("mgmt-activate-prepare-", q.Body.Operation), audit.WalletActivationPrepared, version, [32]byte(hash))
		return version, e
	})
	if e != nil {
		return out, e
	}
	return s.resultWallet(ctx, q.Body.WalletRef(), q.Body.Operation)
}

func (s *Service) ActivateInitial(ctx context.Context, q policy.ActivationRequest) (out model.Result, err error) {
	defer func() {
		if recover() != nil {
			err = core.ErrCommitUnknown
		}
		if err != nil {
			out = model.Result{}
		}
	}()
	if s == nil || ctx == nil || q.Validate() != nil {
		return out, core.ErrInvalidArgument
	}
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	defer s.leave()
	f := q.Signed.Manifest.Fields()
	if f.Scope.Wallet.InstanceID != s.d.Instance || f.Scope.Environment != s.d.Environment {
		return out, core.ErrScopeMismatch
	}
	p, e := s.d.Auth.VerifyOwnerCommand(ctx, q.Authorization)
	if e != nil {
		return out, e
	}
	if e = s.d.Authorize.Authorize(ctx, p, identity.ActionPolicyWrite, q.Authorization.Message.Header.Resource); e != nil {
		return out, e
	}
	mh, e := s.d.Policies.HashManifest(q.Signed.Manifest)
	if e != nil {
		return out, e
	}

	if e = s.lockForInitialActivation(ctx, f.Scope.Wallet); e != nil {
		return out, e
	}
	ss, e := s.begin(ctx)
	if e != nil {
		return out, e
	}
	defer ss.close()
	_, e = s.d.Replay.Execute(ctx, p, identity.ReplayExecution{OperationID: q.OperationID, BodyType: "policy.write.v1", BodyHash: q.Authorization.Message.Header.BodyHash}, func(c context.Context, tx storage.TxPorts, op core.OperationRef) ([]byte, error) {
		intent, e := tx.Management().Activation(c, f.Scope.Wallet)
		if e != nil {
			return nil, e
		}
		w, e := tx.Wallets().Get(c, f.Scope.Wallet)
		if e != nil {
			return nil, e
		}
		if w.State != core.WalletCommitting || w.Version != intent.TargetVersion || intent.Request.Body.PolicyHash != [32]byte(mh) || f.PolicyVersion != 1 {
			return nil, core.ErrInvalidTransition
		}
		backup, e := tx.LocalHD().GetBackupVerification(c, w.Ref)
		if e != nil {
			return nil, e
		}
		if backup.Creation.CreationID != intent.Request.Body.Creation || backup.PackageHash != intent.Request.Body.PackageHash || backup.VerificationID != intent.Request.Body.VerificationID {
			return nil, core.ErrScopeMismatch
		}
		snapshot, e := tx.Quota().Snapshot(c, quotaScope(s.d.Environment, w.Ref))
		if e != nil {
			return nil, e
		}
		if snapshot.Head.Version != 0 || len(snapshot.Entries) != 0 {
			return nil, core.ErrInvalidTransition
		}
		if _, e = changeWallet(c, tx, w.Ref, w.Version, core.WalletActive, s.d.Now()); e != nil {
			return nil, e
		}
		plan, e := s.d.PolicyEngine.Prepare(c, tx, q)
		if e != nil {
			return nil, e
		}
		r, e := s.d.PolicyEngine.Apply(c, tx, plan, p.SigningHash(), p.ProofHash())
		if e != nil {
			return nil, e
		}
		current, e := tx.Wallets().Get(c, w.Ref)
		if e != nil {
			return nil, e
		}
		version, e := changeWallet(c, tx, w.Ref, current.Version, core.WalletActive, s.d.Now())
		if e != nil {
			return nil, e
		}
		creationRef := core.OperationRef{Scope: core.OperationScope{InstanceID: w.Ref.InstanceID}, OperationID: backup.Creation.CreationID}
		creation, e := tx.Operations().Get(c, creationRef)
		if e != nil {
			return nil, e
		}
		if creation.Kind != core.OperationWalletCreate || creation.State != core.OperationRunning {
			return nil, core.ErrInvalidTransition
		}
		before := creation.Version
		creation.State = core.OperationSucceeded
		creation.Version++
		creation.UpdatedAt = s.d.Now().UTC()
		creation.Result = []byte(`{"activated":true}`)
		if e = tx.Operations().CompareAndSet(c, before, creation); e != nil {
			return nil, e
		}
		if e = s.fact(c, tx, ss, w.Ref, model.Event("mgmt-activated-", q.OperationID), audit.WalletActivated, version, [32]byte(mh)); e != nil {
			return nil, e
		}
		return json.Marshal(r.Result)
	})
	if e != nil {
		return out, e
	}
	return s.resultWallet(ctx, f.Scope.Wallet, q.OperationID)
}

// Alias kept local to avoid inventing an independent quota ledger.
func quotaScope(env string, ref core.WalletRef) quota.Scope {
	return quota.Scope{Environment: env, Wallet: ref}
}

func clearMaterial(m wallet.ImportedMnemonicMaterial) {
	for _, v := range []secret.SecretBytes{m.Seed, m.Entropy, m.Mnemonic} {
		v.Destroy()
		<-v.Cleared()
	}
	if m.Passphrase != nil {
		m.Passphrase.Destroy()
		<-m.Passphrase.Cleared()
	}
}

func (*Service) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("[REDACTED MANAGEMENT SERVICE]")) }
func (*Service) LogValue() slog.Value         { return slog.StringValue("[REDACTED MANAGEMENT SERVICE]") }
func (*Service) MarshalJSON() ([]byte, error) { return nil, core.ErrSecretEncoding }
func (*Service) MarshalText() ([]byte, error) { return nil, core.ErrSecretEncoding }

// Compatibility reads preserve already committed v27 short event IDs. A legacy
// ID belonging to another Wallet is never treated as this wallet's receipt.
func (s *Service) readFact(ctx context.Context, tx storage.TxPorts, c audit.Chain, event model.EventRef) (audit.SignedEvent, error) {
	for _, id := range event.IDs(c.Wallet) {
		v, e := tx.Audits().Get(ctx, c, id)
		if e == nil {
			return v, nil
		}
		if !errors.Is(e, core.ErrNotFound) && !errors.Is(e, core.ErrScopeMismatch) {
			return audit.SignedEvent{}, e
		}
	}
	return audit.SignedEvent{}, core.ErrNotFound
}
