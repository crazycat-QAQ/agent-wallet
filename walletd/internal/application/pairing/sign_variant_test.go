package pairing

import (
	"context"
	"errors"
	"testing"
	"time"

	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	variant "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/replacement"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/crazycat-QAQ/agent-wallet/walletd/tests/policyvectors"
)

// A policy lookup starts at the recovery guard. Stop proof assembly at the
// nonce lookup, before any other proof material is required.
type variantReadTx struct {
	storage.TxPorts
	storage.DeviceRecoveryRepository
	policyReads, nonceReads int
}

func (tx *variantReadTx) DeviceRecovery() storage.DeviceRecoveryRepository { return tx }
func (tx *variantReadTx) Replacement(context.Context, core.WalletRef) (storage.Replacement, error) {
	tx.policyReads++
	return storage.Replacement{}, core.ErrStorageFailure
}
func (tx *variantReadTx) Nonces() storage.NonceRepository { return variantNonceRead{tx: tx} }

type variantNonceRead struct {
	storage.NonceRepository
	tx *variantReadTx
}

func (r variantNonceRead) Get(context.Context, evm.NonceLeaseRef) (evm.NonceLease, error) {
	r.tx.nonceReads++
	return evm.NonceLease{}, core.ErrNotFound
}

func TestLocalVariantProofReusesCurrentPolicy(t *testing.T) {
	f := policyvectors.Load(t)[0].Fields(t)
	f.Agent.Scopes = []string{"transaction.confirm", "transaction.nonce-repair.prepare", "transaction.prepare"}
	now := time.UnixMilli(int64(f.NotBefore) + 1000)
	codec, _ := canonical.NewPolicyManifestCodec()
	s := &Sessions{d: SessionDependencies{Instance: f.Scope.Wallet.InstanceID, Role: core.RoleLocal, Policies: codec, Now: func() time.Time { return now }}}
	var r variant.Record
	r.Ref.Wallet = f.Scope.Wallet
	r.ValidUntil = now.Add(time.Hour)
	r.Request.Body.Kind = variant.Cancel
	r.Request.Proof.Agent = &identity.SignedAgentRequest{}
	r.Request.Proof.Agent.Message.AgentID = f.Agent.AgentID
	r.Request.Proof.Agent.Message.Header.KeyID = f.Agent.Key.KeyID
	r.Confirmation = &r.Request.Proof
	from := evm.NewAddress([20]byte{1})
	gas, _ := evm.NewGasLimit(21000)
	nonce, _ := evm.NewNonce(9)
	one, _ := evm.ParseUint256("1")
	h := evm.PlanHeader{PlanVersion: evm.PlanVersion, ParserVersion: evm.ParserVersion, Binding: chain.PlanBinding{
		Selection: f.Rules.EVM[0].Selection, Wallet: r.Ref.Wallet, AddressID: "addr-1", KeyRef: f.Scope.KeyRef,
		BackendID: wallet.MPCBackendID, DerivationScheme: evm.DerivationScheme, DerivationPath: "m/0/7", RootIdentityHash: [32]byte{8},
	}}
	plan, err := evm.NewNativeTransferPlan(h, evm.EIP1559Parameters{From: from, Nonce: nonce, GasLimit: gas, MaxFeePerGas: one, MaxPriorityFeePerGas: one}, evm.NativeTransferPlanFields{To: from, Amount: evm.Uint256FromBytes([32]byte{})})
	if err != nil {
		t.Fatal(err)
	}
	r.Plan = plan
	tx := &variantReadTx{}
	v := verifiedWalletPolicy{fields: f, bindingFrom: f.NotBefore, bindingUntil: f.ExpiresAt}
	_, err = s.localVariantProof(context.Background(), tx, r, v, identity.MessageDigest{1}, 1)
	if !errors.Is(err, core.ErrNotFound) || tx.policyReads != 0 || tx.nonceReads != 1 {
		t.Fatalf("extra policy reads=%d nonce reads=%d err=%v", tx.policyReads, tx.nonceReads, err)
	}
	at := identity.MessageTime(now.UnixMilli())
	for name, change := range map[string]func(*verifiedWalletPolicy, *variant.Record){
		"binding expired":    func(v *verifiedWalletPolicy, _ *variant.Record) { v.bindingUntil = at },
		"binding not active": func(v *verifiedWalletPolicy, _ *variant.Record) { v.bindingFrom = at + 1 },
		"policy expired":     func(v *verifiedWalletPolicy, _ *variant.Record) { v.fields.ExpiresAt = at },
		"plan expired":       func(_ *verifiedWalletPolicy, r *variant.Record) { r.ValidUntil = now },
		"missing cancellation scope": func(v *verifiedWalletPolicy, _ *variant.Record) {
			v.fields.Agent.Scopes = []string{"transaction.confirm", "transaction.prepare"}
		},
		"another agent": func(v *verifiedWalletPolicy, _ *variant.Record) { v.fields.Agent.AgentID = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			checked, replacement := v, r
			change(&checked, &replacement)
			tx := &variantReadTx{}
			_, err := s.localVariantProof(context.Background(), tx, replacement, checked, identity.MessageDigest{1}, 1)
			if !errors.Is(err, core.ErrAuthorizationDenied) || tx.policyReads != 0 || tx.nonceReads != 0 {
				t.Fatalf("extra policy reads=%d nonce reads=%d err=%v", tx.policyReads, tx.nonceReads, err)
			}
		})
	}
	// The prepare API has no previously verified policy and must still load one.
	if _, err = s.MPCVariantLimit(context.Background(), tx, r); !errors.Is(err, core.ErrStorageFailure) || tx.policyReads != 1 {
		t.Fatal("prepare skipped live policy lookup", tx.policyReads, err)
	}
}
