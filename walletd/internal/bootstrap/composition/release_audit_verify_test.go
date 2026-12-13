//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	cc "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	crypto "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/journal"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/recovery"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	"github.com/ethereum/go-ethereum/core/types"
)

// This verifier takes only public records and separately retained heads/keys.
// It has no node fixture, wallet runtime, RPC client or database handle.
type releaseFacts struct {
	events   map[string]audit.Event
	critical map[string]journal.Record
}

func verifyReleaseChain(ctx context.Context, rows releaseChain, pin releaseAnchor, role core.NodeRole) (releaseFacts, error) {
	facts := releaseFacts{map[string]audit.Event{}, map[string]journal.Record{}}
	scope := pin.Audit.Chain
	if pin.Audit.Validate() != nil || pin.Journal.Validate() != nil || pin.Journal.Chain != scope || scope.Actor != role ||
		scope.Wallet.WalletID != "W1" {
		return facts, fmt.Errorf("chain scope")
	}
	ac, _ := cc.NewAuditCodec()
	as, _ := crypto.NewAuditSignatures(ac)
	var prev audit.Hash
	hashes := map[string]audit.Hash{}
	for i, wire := range rows.Audit {
		row, err := ac.DecodeSignedAudit(wire)
		e := row.Event
		if err != nil || as.VerifyAudit(ctx, pin.AuditKey, row) != nil || e.Chain != scope || int(e.Sequence) != i+1 || e.PreviousHash != prev {
			return facts, fmt.Errorf("audit link %d", i+1)
		}
		if _, ok := facts.events[e.EventID]; ok {
			return facts, fmt.Errorf("duplicate audit ID")
		}
		prev, err = ac.HashSignedAudit(row)
		if err != nil {
			return facts, err
		}
		hashes[e.EventID], facts.events[e.EventID] = prev, e
	}
	if prev != pin.Audit.Hash || len(rows.Audit) != int(pin.Audit.Sequence) {
		return facts, fmt.Errorf("audit head")
	}
	jc, _ := cc.NewCriticalCodec()
	js, _ := crypto.NewCriticalSignatures(jc)
	var last journal.Hash
	for i, wire := range rows.Journal {
		row, err := jc.DecodeSignedCritical(wire)
		r := row.Record
		if err != nil || js.VerifyCritical(ctx, pin.DeviceKey, row) != nil || r.Chain != scope || int(r.Sequence) != i+1 ||
			r.PreviousHash != last {
			return facts, fmt.Errorf("journal link %d", i+1)
		}
		e, ok := facts.events[r.EventID]
		if !ok || r.Fact != e.Fact || hashes[r.EventID] != r.AuditHash {
			return facts, fmt.Errorf("journal audit reference")
		}
		if _, ok := facts.critical[r.EventID]; ok {
			return facts, fmt.Errorf("duplicate journal ID")
		}
		facts.critical[r.EventID] = r
		last, err = jc.HashSignedCritical(row)
		if err != nil {
			return facts, err
		}
	}
	if last != pin.Journal.Hash || len(rows.Journal) != int(pin.Journal.Sequence) {
		return facts, fmt.Errorf("journal head")
	}
	return facts, nil
}

func verifyPeerReceipt(ctx context.Context, row peering.SignedRecord, sender, recipient releaseAnchor, kind peering.Kind, id, state string) error {
	pc, _ := cc.NewPeeringCodec()
	codec, _ := cc.New()
	sigs, _ := crypto.New(codec)
	digest, err := pc.HashPeerRecord(row.Body)
	m := row.Proof.Message
	src := sender.Audit.Chain
	if err != nil || row.Body.Kind != kind || row.Body.ID != id || row.Body.State != state ||
		row.Body.Instance != src.Wallet.InstanceID || row.Body.Environment != src.Environment ||
		m.Header.BodyType != peering.RecordBodyType || m.Header.BodyHash != digest || m.SenderRole != src.Actor ||
		m.SenderInstanceID != row.Body.Instance ||
		m.Header.Resource.InstanceID != recipient.Audit.Chain.Wallet.InstanceID ||
		m.Header.Environment != src.Environment {
		return fmt.Errorf("receipt scope %s", kind)
	}
	return sigs.VerifyPeerEnvelope(ctx, sender.DeviceKey, row.Proof)
}

type releaseAck struct {
	Scope struct {
		Request, Session, Wallet, Environment, Pair, Config, Key string
		Plan, Authorization                                      identity.MessageDigest
		Binding                                                  core.StateVersion
	}
	Expected, BoxHash identity.MessageDigest
}

func verifyVariant(ctx context.Context, v releaseVariant, local, b releaseAnchor, facts releaseFacts) (releaseAck, error) {
	var ack releaseAck
	id := v.Result.Ref.RequestID
	if err := verifyPeerReceipt(ctx, v.Grant, b, local, peering.SpendAuthorization, id, "RESERVED"); err != nil {
		return ack, err
	}
	if err := verifyPeerReceipt(ctx, v.Mirror, local, b, peering.SpendAuthorization, id, "MIRRORED"); err != nil {
		return ack, err
	}
	grantHash := v.Grant.Proof.Message.Header.BodyHash
	var embedded struct{ Body, Proof []byte }
	pc, _ := cc.NewPeeringCodec()
	ic, _ := cc.New()
	body, err := pc.EncodePeerRecord(v.Grant.Body)
	if err != nil {
		return ack, err
	}
	proof, err := ic.EncodeSignedPeerEnvelope(v.Grant.Proof)
	if err != nil {
		return ack, err
	}
	if v.Mirror.Body.SourceHash != grantHash || json.Unmarshal(v.Mirror.Body.Payload, &embedded) != nil ||
		!bytes.Equal(embedded.Body, body) || !bytes.Equal(embedded.Proof, proof) {
		return ack, fmt.Errorf("A mirror differs from B authorization")
	}
	ec, _ := cc.NewExposureCodec()
	es, _ := crypto.NewExposureSignatures(ec)
	gate, err := ec.DecodeSignedExposure(v.Gate)
	if err != nil || es.VerifyExposure(ctx, b.DeviceKey, gate) != nil {
		return ack, fmt.Errorf("B signed Gate")
	}
	gh, err := ec.HashSignedExposure(gate)
	if err != nil {
		return ack, err
	}
	r := v.Result
	rh, err := r.Hash()
	if err != nil || r.Final == nil {
		return ack, fmt.Errorf("invalid resolution")
	}
	var grant app.SignAuthorization
	q := gate.Receipt.Request
	plans, _ := cc.NewEVMPlanCodec()
	plan, err := plans.DecodePlan(v.Plan)
	if err != nil {
		return ack, err
	}
	ph, err := plans.HashPlan(plan)
	if err != nil {
		return ack, err
	}
	if json.Unmarshal(v.Grant.Body.Payload, &grant) != nil ||
		!quota.SameReservation(grant.Entry, gate.Receipt.Reservation) ||
		grant.Entry.ProofHash != gate.Receipt.Reservation.ProofHash ||
		q.MPC == nil || q.Ref != r.Ref || r.Ref.Wallet != b.Audit.Chain.Wallet ||
		r.Ref.Environment != b.Audit.Chain.Environment || r.SessionID != signing.MPCSessionForReceipt(grantHash) ||
		q.MPC.SessionID != r.SessionID || q.AuthorizationHash != quota.Hash(grantHash) || q.PlanHash != ph ||
		r.PlanHash != ph || r.ExposureHash != gh || plan.Header().Binding.Wallet != local.Audit.Chain.Wallet {
		return ack, fmt.Errorf("reservation, plan, session or Gate mismatch")
	}
	authEvent := facts.events[quota.EventID(r.Ref, "auth")]
	gateID, closeID := quota.EventID(r.Ref, "gate"), quota.EventID(r.Ref, "mpc-settle")
	gateEvent, closeEvent := facts.events[gateID], facts.events[closeID]
	if authEvent.Fact.Kind != audit.Authorized || authEvent.Fact.StateHash != grantHash ||
		gateEvent.Fact.Kind != audit.ExposureLocked || gateEvent.Fact.StateHash != [32]byte(gh) ||
		closeEvent.Fact.Kind != audit.Settled || closeEvent.Fact.StateHash != rh ||
		authEvent.Sequence >= gateEvent.Sequence || gateEvent.Sequence >= closeEvent.Sequence ||
		facts.critical[gateID].Sequence == 0 || facts.critical[gateID].Sequence >= facts.critical[closeID].Sequence {
		return ack, fmt.Errorf("B authorization, Gate or closure evidence")
	}
	if err := verifyPeerReceipt(ctx, v.PolicyAck, b, local, peering.ResultReceived, id, "RECEIVED"); err != nil {
		return ack, err
	}
	if err := verifyPeerReceipt(ctx, v.LocalAck, local, b, peering.ResultReceived, id, "RECEIVED"); err != nil {
		return ack, err
	}
	var other releaseAck
	if json.Unmarshal(v.LocalAck.Body.Payload, &ack) != nil || json.Unmarshal(v.PolicyAck.Body.Payload, &other) != nil ||
		ack != other || ack.Expected == (identity.MessageDigest{}) || ack.BoxHash == (identity.MessageDigest{}) ||
		ack.Scope.Plan != r.PlanHash || ack.Scope.Authorization != grantHash || ack.Scope.Request != id ||
		ack.Scope.Session != r.SessionID || ack.Scope.Wallet != "W1" || ack.Scope.Pair != v.Grant.Body.PairingID ||
		ack.Scope.Config != q.MPC.ActiveConfigID {
		return ack, fmt.Errorf("A/B signed delivery acknowledgements")
	}
	return ack, nil
}

func verifyConsent(ctx context.Context, a releaseAccount, p releasePins) error {
	if !bytes.Equal(a.LocalManifest, a.PolicyManifest) {
		return fmt.Errorf("A/B manifest mismatch")
	}
	mc, _ := cc.NewPolicyManifestCodec()
	ms, _ := crypto.NewPolicySignatures(mc)
	manifest, err := mc.DecodeSignedManifest(a.PolicyManifest)
	if err != nil || ms.VerifyPolicyManifest(ctx, p.B.OwnerKey, manifest) != nil || p.OldA.OwnerKey != p.B.OwnerKey ||
		p.NewA.OwnerKey != p.B.OwnerKey {
		return fmt.Errorf("Owner manifest signature")
	}
	fields := manifest.Manifest.Fields()
	mh, err := mc.HashManifest(manifest.Manifest)
	if err != nil {
		return err
	}
	cf, _ := cc.NewEVMConfirmationCodec()
	confirmation, err := cf.DecodeConfirmation(a.Confirmation)
	if err != nil {
		return err
	}
	hash, err := cf.HashConfirmation(confirmation)
	if err != nil {
		return err
	}
	ic, _ := cc.New()
	sig, _ := crypto.New(ic)
	agent, err := ic.DecodeSignedAgentRequest(a.AgentProof)
	if err != nil || sig.VerifyAgentRequest(ctx, fields.Agent.Key.PublicKey, agent) != nil {
		return fmt.Errorf("original Agent signature")
	}
	var grant app.SignAuthorization
	m := agent.Message
	if json.Unmarshal(a.Original.Grant.Body.Payload, &grant) != nil || grant.Entry.PolicyHash != mh ||
		grant.Entry.PolicyVersion != fields.PolicyVersion ||
		grant.Entry.ProofHash != identity.ProofDigest(identity.DomainAgentRequest, a.AgentProof) ||
		m.Header.BodyHash != hash || m.Header.BodyType != evm.ConfirmBodyType || m.AgentID != fields.Agent.AgentID ||
		m.Header.CredentialVersion != core.StateVersion(fields.Agent.CredentialVersion) ||
		fields.Scope.Wallet != p.OldA.Audit.Chain.Wallet ||
		confirmation.Ref.RequestID != a.Original.Result.Ref.RequestID || confirmation.Ref.Wallet != fields.Scope.Wallet ||
		m.Header.Resource.WalletID != fields.Scope.Wallet.WalletID ||
		m.Header.Resource.InstanceID != fields.Scope.Wallet.InstanceID {
		return fmt.Errorf("R9 manifest, Agent or confirmation scope")
	}
	plans, _ := cc.NewEVMPlanCodec()
	ph, err := plans.HashPlan(confirmation.Plan)
	nonce, _ := confirmation.Plan.Parameters().Nonce.Uint64()
	value, _ := confirmation.Plan.Value().Decimal()
	if err != nil || ph != a.Original.Result.PlanHash || value != "50000000000000000" || nonce != 9 ||
		confirmation.Plan.OperationKind() != evm.NativeTransfer ||
		confirmation.Plan.Header().Binding.Selection.Chain.Reference != "1" {
		return fmt.Errorf("W1 original plan")
	}
	batch := a.Cancel.Batch
	digest, err := batch.Digest()
	msg := a.Cancel.Proof.Message
	if err != nil || sig.VerifyRecoveryCommand(ctx, p.B.OwnerKey, a.Cancel.Proof) != nil || msg.Header.BodyHash != digest ||
		msg.Header.BodyType != "recovery.cancel.confirm.v1" || msg.Header.Resource.InstanceID != batch.Policy ||
		msg.Header.Resource.WalletID != batch.Wallet || msg.Expiry != batch.Expiry ||
		msg.Header.Environment != batch.Environment ||
		batch.Wallet != "W1" || batch.Policy != p.B.Audit.Chain.Wallet.InstanceID ||
		batch.Local != p.NewA.Audit.Chain.Wallet.InstanceID || len(batch.Plans) != 1 || a.Cancel.Index != 0 ||
		recovery.CancellationID(digest, 0) != a.Cancellation.Result.Ref.RequestID ||
		batch.Plans[0].Parent != a.Original.Result.Ref.RequestID {
		return fmt.Errorf("Owner cancellation batch")
	}
	cancelPlan, err := batch.Plans[0].Plan()
	if err != nil {
		return err
	}
	ch, err := plans.HashPlan(cancelPlan)
	if err != nil || ch != a.Cancellation.Result.PlanHash || ch != a.Cancel.PlanHash ||
		cancelPlan.Parameters().Nonce != confirmation.Plan.Parameters().Nonce ||
		cancelPlan.Parameters().From != confirmation.Plan.Parameters().From ||
		cancelPlan.Header().Binding.Selection != confirmation.Plan.Header().Binding.Selection ||
		cancelPlan.To() != cancelPlan.Parameters().From || !cancelPlan.Value().IsZero() || cancelPlan.Data().Len() != 0 {
		return fmt.Errorf("cancellation plan")
	}
	wire, err := ic.EncodeSignedRecoveryCommand(a.Cancel.Proof)
	if err != nil {
		return err
	}
	if json.Unmarshal(a.Cancellation.Grant.Body.Payload, &grant) != nil ||
		grant.Entry.Source != quota.SourceRecoveryCancel || grant.Entry.GrantHash == nil ||
		*grant.Entry.GrantHash != digest ||
		grant.Entry.ProofHash != identity.ProofDigest(identity.DomainRecoveryCommand, wire) {
		return fmt.Errorf("cancellation funding authority")
	}
	return nil
}

func verifyReleaseAccount(ctx context.Context, a releaseAccount, p releasePins, originalWins bool) error {
	old, err := verifyReleaseChain(ctx, a.OldA, p.OldA, core.RoleLocal)
	if err != nil {
		return fmt.Errorf("old A: %w", err)
	}
	if _, err := verifyReleaseChain(ctx, a.NewA, p.NewA, core.RoleLocal); err != nil {
		return fmt.Errorf("new A: %w", err)
	}
	facts, err := verifyReleaseChain(ctx, a.B, p.B, core.RolePolicy)
	if err != nil {
		return err
	}
	if err = verifyConsent(ctx, a, p); err != nil {
		return err
	}
	origAck, err := verifyVariant(ctx, a.Original, p.OldA, p.B, facts)
	if err != nil {
		return fmt.Errorf("R9: %w", err)
	}
	cancelAck, err := verifyVariant(ctx, a.Cancellation, p.NewA, p.B, facts)
	if err != nil {
		return fmt.Errorf("cancel: %w", err)
	}
	var confirmed, stored core.StateVersion
	for _, event := range old.events {
		if event.Fact.SubjectID != a.Original.Result.Ref.RequestID {
			continue
		}
		switch event.Fact.Kind {
		case audit.Confirmed:
			if event.Fact.StateHash == a.Original.Result.PlanHash {
				confirmed = event.Sequence
			}
		case audit.SignedPayloadStored:
			if event.Fact.StateHash == origAck.Expected {
				stored = event.Sequence
			}
		}
	}
	if confirmed == 0 || stored <= confirmed {
		return fmt.Errorf("old A confirmation and signed payload")
	}
	winner, loser, ack := a.Cancellation, a.Original, cancelAck
	wantValue, wantFee := "0", "63000"
	if originalWins {
		winner, loser, ack = a.Original, a.Cancellation, origAck
		wantValue, wantFee = "50000000000000000", "42000"
	}
	final := winner.Result.Final
	if origAck.Expected == cancelAck.Expected || winner.Result.Winner != "" || winner.Superseded || !loser.Superseded ||
		loser.Result.Winner != winner.Result.Ref.RequestID || winner.Result.Cancel == originalWins ||
		*loser.Result.Final != *final || loser.ActualGas != "0" || winner.ActualGas != wantFee ||
		ack.Expected != final.TransactionHash {
		return fmt.Errorf("winner, superseded entry or single charge")
	}
	var receipt types.Receipt
	if err = json.Unmarshal(a.Receipt, &receipt); err != nil {
		return err
	}
	var included, anchor types.Header
	if err = json.Unmarshal(a.ReceiptHeader, &included); err != nil {
		return err
	}
	if err = json.Unmarshal(a.FinalityHeader, &anchor); err != nil {
		return err
	}
	if included.Hash() != final.ReceiptBlock.Hash || anchor.Hash() != final.FinalityAnchor.Hash ||
		anchor.ParentHash != included.Hash() || !anchor.Number.IsUint64() || !included.Number.IsUint64() ||
		included.Number.Uint64() != final.ReceiptBlock.Number || anchor.Number.Uint64() != final.FinalityAnchor.Number ||
		anchor.Number.Uint64()-included.Number.Uint64() != 1 {
		return fmt.Errorf("receipt block and confirmation anchor")
	}
	value, _ := final.OuterValueSpent.Decimal()
	fee, _ := final.ActualGas.Decimal()
	if !final.Success || receipt.Status != types.ReceiptStatusSuccessful || receipt.TxHash != final.TransactionHash ||
		receipt.BlockHash != final.ReceiptBlock.Hash || receipt.BlockNumber == nil || !receipt.BlockNumber.IsUint64() ||
		receipt.BlockNumber.Uint64() != final.ReceiptBlock.Number ||
		final.FinalityAnchor.Number <= final.ReceiptBlock.Number || receipt.EffectiveGasPrice == nil || value != wantValue ||
		fee != wantFee ||
		fee != new(big.Int).Mul(new(big.Int).SetUint64(receipt.GasUsed), receipt.EffectiveGasPrice).String() {
		return fmt.Errorf("receipt, confirmation depth or actual cost")
	}
	return nil
}

func TestReleaseW1OfflineAudit(t *testing.T) {
	root := os.Getenv("WALLETD_RELEASE_AUDIT_VERIFY_DIR")
	if root == "" {
		root = "../../../tests/testdata/offline-audit"
	}
	for _, label := range []string{"original-wins", "cancel-wins"} {
		t.Run(label, func(t *testing.T) {
			read := func(name string, dst any) {
				t.Helper()
				data, err := os.ReadFile(filepath.Join(root, label, name))
				if err != nil {
					t.Fatal(err)
				}
				if err = json.Unmarshal(data, dst); err != nil {
					t.Fatal(err)
				}
			}
			var a releaseAccount
			var p releasePins
			read("account.json", &a)
			read("anchors.json", &p)
			check := func(v releaseAccount) error { return verifyReleaseAccount(t.Context(), v, p, label == "original-wins") }
			if err := check(a); err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				name   string
				change func(*releaseAccount)
			}{
				{"truncated-policy-journal", func(x *releaseAccount) { x.B.Journal = x.B.Journal[:len(x.B.Journal)-1] }},
				{"missing-manifest", func(x *releaseAccount) { x.PolicyManifest = nil }},
				{"truncated-old-A-audit", func(x *releaseAccount) { x.OldA.Audit = x.OldA.Audit[:len(x.OldA.Audit)-1] }},
				{"changed-agent-proof", func(x *releaseAccount) {
					x.AgentProof = bytes.Clone(x.AgentProof)
					x.AgentProof[len(x.AgentProof)-1] ^= 1
				}},
				{"changed-owner-budget", func(x *releaseAccount) { x.Cancel.Batch.TotalGas = quota.Zero() }},
				{"swapped-gate", func(x *releaseAccount) { x.Cancellation.Gate = x.Original.Gate }},
				{"missing-confirmation-block", func(x *releaseAccount) { x.FinalityHeader = x.ReceiptHeader }},
				{"wrong-delivery-ack", func(x *releaseAccount) { x.Original.LocalAck = x.Cancellation.LocalAck }},
				{"altered-settlement", func(x *releaseAccount) { x.Original.Result.Sequence++ }},
				{"loser-charged", func(x *releaseAccount) {
					if x.Original.Superseded {
						x.Original.ActualGas = "1"
					} else {
						x.Cancellation.ActualGas = "1"
					}
				}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					v := a
					tc.change(&v)
					if check(v) == nil {
						t.Fatal("accepted altered evidence")
					}
				})
			}
		})
	}
}
