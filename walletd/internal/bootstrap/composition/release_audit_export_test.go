//go:build linux || darwin

package composition

import (
	"bytes"

	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	cc "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/journal"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"

	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/ethereum/go-ethereum/core/types"
)

// Public evidence only. Never serialize an entire DB, result-delivery packet or signed Ethereum transaction.
type releaseChain struct {
	Audit, Journal [][]byte
}

type releaseAnchor struct {
	AuditKey, DeviceKey, OwnerKey identity.IdentityPublicKey
	Audit                         audit.Head
	Journal                       journal.Head
}

type releaseVariant struct {
	Grant, Mirror       peering.SignedRecord
	Gate                []byte
	Plan                []byte
	Result              quota.MPCResolution
	ActualGas           string
	Superseded          bool
	LocalAck, PolicyAck peering.SignedRecord
}

type releaseAccount struct {
	OldA, NewA, B                          releaseChain
	LocalManifest, PolicyManifest          []byte
	Confirmation, AgentProof               []byte
	Cancel                                 storage.ConfirmedCancellation
	Original, Cancellation                 releaseVariant
	Receipt, ReceiptHeader, FinalityHeader json.RawMessage
}

type releasePins struct{ OldA, NewA, B releaseAnchor }

type releaseCapture struct {
	account releaseAccount
	pins    releasePins
}

func readReleaseChain(tx storage.TxPorts, scope audit.Chain, out *releaseChain, anchor *releaseAnchor) error {
	c := tx.Context()
	id, err := tx.InstanceIdentity().GetIdentity(c, scope.Wallet.InstanceID)
	if err != nil {
		return err
	}
	owner, err := tx.Identity().GetActiveOwner(c, scope.Wallet.InstanceID)
	if err != nil {
		return err
	}
	anchor.AuditKey, anchor.DeviceKey, anchor.OwnerKey = id.AuditPublicKey, id.DevicePublicKey, owner.Key.PublicKey
	anchor.Audit, err = tx.Audits().Head(c, scope)
	if err != nil {
		return err
	}
	anchor.Journal, err = tx.Journal().Head(c, scope)
	if err != nil {
		return err
	}
	ac, _ := cc.NewAuditCodec()
	jc, _ := cc.NewCriticalCodec()
	for len(out.Audit) < int(anchor.Audit.Sequence) {
		page, err := tx.Audits().ListAfter(c, scope, uint64(len(out.Audit)), 100)
		if err != nil {
			return err
		}
		if len(page) == 0 {
			return fmt.Errorf("incomplete audit export")
		}
		for _, row := range page {
			wire, err := ac.EncodeSignedAudit(row)
			if err != nil {
				return err
			}
			out.Audit = append(out.Audit, wire)
		}
	}
	for len(out.Journal) < int(anchor.Journal.Sequence) {
		page, err := tx.Journal().ListAfter(c, scope, uint64(len(out.Journal)), 100)
		if err != nil {
			return err
		}
		if len(page) == 0 {
			return fmt.Errorf("incomplete journal export")
		}
		for _, row := range page {
			wire, err := jc.EncodeSignedCritical(row)
			if err != nil {
				return err
			}
			out.Journal = append(out.Journal, wire)
		}
	}
	return nil
}

func releaseManifest(tx storage.TxPorts, scope audit.Chain) ([]byte, error) {
	row, err := tx.Peering().Get(tx.Context(), scope.Wallet.InstanceID, peering.PolicyRecord, string(scope.Wallet.WalletID))
	if err != nil {
		return nil, err
	}
	var state struct{ Manifest []byte }
	err = json.Unmarshal(row.Body.Payload, &state)
	return state.Manifest, err
}

func releaseLocal(tx storage.TxPorts, ref job.JobRef, v *releaseVariant) error {
	var err error
	v.Mirror, err = tx.Peering().Get(tx.Context(), ref.Wallet.InstanceID, peering.SpendAuthorization, ref.RequestID)
	if err != nil {
		return err
	}
	v.LocalAck, err = tx.Peering().Get(tx.Context(), ref.Wallet.InstanceID, peering.ResultReceived, ref.RequestID)
	return err
}

func captureOriginalA(t *testing.T, h *pairingHTTP, ref job.JobRef) *releaseCapture {
	t.Helper()
	if os.Getenv("WALLETD_RELEASE_AUDIT_DIR") == "" {
		return nil
	}
	// Finish the original delivery before taking the old device offline.
	// The snapshots below only read committed records.
	if err := h.localNode.management.TaskParticipant().RecoverSign(storage.PeerAdmission(t.Context()), ref); err != nil {
		t.Fatal("complete original result acknowledgement", err)
	}
	var out releaseCapture
	scope := audit.Chain{Wallet: ref.Wallet, Environment: ref.Environment, Actor: core.RoleLocal}
	err := h.s.WithinTransaction(storage.PeerAdmission(t.Context()), func(tx storage.TxPorts) error {
		if err := readReleaseChain(tx, scope, &out.account.OldA, &out.pins.OldA); err != nil {
			return err
		}
		var err error
		out.account.LocalManifest, err = releaseManifest(tx, scope)
		if err != nil {
			return err
		}
		row, err := tx.Transactions().GetConfirmation(tx.Context(), ref)
		if err != nil {
			return err
		}
		codec, _ := cc.NewEVMConfirmationCodec()
		out.account.Confirmation, err = codec.EncodeConfirmation(row.Request.Body)
		if err != nil {
			return err
		}
		id, _ := cc.New()
		out.account.AgentProof, err = id.EncodeSignedAgentRequest(row.Request.Proof)
		if err != nil {
			return err
		}
		return releaseLocal(tx, ref, &out.account.Original)
	})
	if err != nil {
		t.Fatal("export original A", err)
	}
	return &out
}

func releasePolicyVariant(tx storage.TxPorts, ref job.JobRef, v *releaseVariant) error {
	c := tx.Context()
	var err error
	v.Grant, err = tx.Peering().Get(c, ref.Wallet.InstanceID, peering.SpendAuthorization, ref.RequestID)
	if err != nil {
		return err
	}
	gate, err := tx.Quota().Exposure(c, ref)
	if err != nil {
		return err
	}
	ec, _ := cc.NewExposureCodec()
	v.Gate, err = ec.EncodeSignedExposure(gate.Exposure)
	if err != nil {
		return err
	}
	plan, err := tx.Quota().MPCPlan(c, ref)
	if err != nil {
		return err
	}
	pc, _ := cc.NewEVMPlanCodec()
	v.Plan, err = pc.EncodePlan(plan.Plan)
	if err != nil {
		return err
	}
	v.PolicyAck, err = tx.Peering().Get(c, ref.Wallet.InstanceID, peering.ResultReceived, ref.RequestID)
	if err != nil {
		return err
	}
	v.Result, err = tx.Quota().MPCResolution(c, ref)
	if err != nil {
		return err
	}
	entry, err := tx.Quota().Get(c, ref)
	if err != nil {
		return err
	}
	if entry.State != quota.Settled || entry.Settlement == nil {
		return core.ErrInvalidTransition
	}
	v.ActualGas, err = entry.Settlement.ActualGas.Decimal()
	v.Superseded = entry.Settlement.Superseded
	return err
}

func (out *releaseCapture) finish(t *testing.T, f *peerPairFixture, ref job.JobRef, rpc string, winner *types.Transaction, originalWins bool) {
	t.Helper()
	if out == nil {
		return
	}
	c := storage.PeerAdmission(t.Context())
	scope := audit.Chain{Wallet: ref.Wallet, Environment: ref.Environment, Actor: core.RoleLocal}
	err := f.a.s.WithinTransaction(c, func(tx storage.TxPorts) error {
		if err := readReleaseChain(tx, scope, &out.account.NewA, &out.pins.NewA); err != nil {
			return err
		}
		return releaseLocal(tx, ref, &out.account.Cancellation)
	})
	if err != nil {
		t.Fatal("export replacement A", err)
	}
	scope.Actor = core.RolePolicy
	scope.Wallet.InstanceID = f.b.f.cfg.InstanceID
	ref.Wallet = scope.Wallet
	err = f.b.s.WithinTransaction(c, func(tx storage.TxPorts) error {
		if err := readReleaseChain(tx, scope, &out.account.B, &out.pins.B); err != nil {
			return err
		}
		var err error
		out.account.PolicyManifest, err = releaseManifest(tx, scope)
		if err != nil {
			return err
		}
		out.account.Cancel, err = tx.DeviceRecovery().Cancellation(tx.Context(), scope.Wallet, ref.RequestID)
		if err != nil {
			return err
		}
		if err = releasePolicyVariant(tx, ref, &out.account.Cancellation); err != nil {
			return err
		}
		ref.RequestID = out.account.Original.Mirror.Body.ID
		return releasePolicyVariant(tx, ref, &out.account.Original)
	})
	if err != nil {
		t.Fatal("export B", err)
	}
	win := out.account.Cancellation.Result
	if originalWins {
		win = out.account.Original.Result
	}
	out.account.Receipt = publicRPCResult(t, rpc, "eth_getTransactionReceipt", winner.Hash().Hex())
	out.account.ReceiptHeader = publicRPCResult(t, rpc, "eth_getBlockByNumber", fmt.Sprintf("0x%x", win.Final.ReceiptBlock.Number), false)
	out.account.FinalityHeader = publicRPCResult(t, rpc, "eth_getBlockByNumber", fmt.Sprintf("0x%x", win.Final.FinalityAnchor.Number), false)
	label := "cancel-wins"
	if originalWins {
		label = "original-wins"
	}
	dir := filepath.Join(os.Getenv("WALLETD_RELEASE_AUDIT_DIR"), label)
	if err = os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]any{"account.json": out.account, "anchors.json": out.pins} {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(name, err)
		}
		if err = os.WriteFile(filepath.Join(dir, name), append(data, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func publicRPCResult(t *testing.T, endpoint, method string, params ...any) json.RawMessage {
	t.Helper()
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var result struct{ Result json.RawMessage }
	if err = json.NewDecoder(resp.Body).Decode(&result); err != nil || resp.StatusCode != http.StatusOK || len(result.Result) == 0 || bytes.Equal(result.Result, []byte("null")) {
		t.Fatal("export RPC", method, err)
	}
	return result.Result
}
