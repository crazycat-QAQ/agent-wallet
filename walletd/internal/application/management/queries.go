package management

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	pairingapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/pairing"
	quotaapp "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/quota"
	audit "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	metadata "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/storage"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/wallet"
	op "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"slices"
	"sort"
	"time"
)

func originalAgent(j job.Job, p identity.PrincipalContext) bool {
	return j.Agent.Credential.AgentID == p.PrincipalID() && j.Agent.Credential.CredentialVersion == p.CredentialVersion() && j.Agent.BindingVersion == p.BindingVersion() && j.Agent.KeyID == p.KeyID() && j.Ref.Wallet.WalletID == p.Resource().WalletID && j.Ref.Wallet.InstanceID == p.Resource().InstanceID
}
func (s *Service) transactionView(ctx context.Context, tx storage.TxPorts, j job.Job) (evm.TransactionView, error) {
	w, e := tx.Wallets().Get(ctx, j.Ref.Wallet)
	if e != nil {
		return evm.TransactionView{}, e
	}
	return s.transactionViewForWallet(ctx, tx, j, w)
}
func (s *Service) transactionViewForWallet(ctx context.Context, tx storage.TxPorts, j job.Job, w metadata.WalletMetadata) (out evm.TransactionView, err error) {
	if w.Ref != j.Ref.Wallet {
		return out, core.ErrScopeMismatch
	}
	lease, e := tx.Nonces().Get(ctx, evm.NonceLeaseRef{Wallet: j.Ref.Wallet, RequestID: j.Ref.RequestID})
	if e != nil {
		return evm.TransactionView{}, e
	}
	nonce, _ := lease.Nonce.Uint64()
	out = evm.TransactionView{RequestID: j.Ref.RequestID, State: string(j.State), Version: j.Version, WalletState: w.State, PlanHash: "0x" + hex.EncodeToString(j.Plan.Hash[:]), Nonce: nonce, Generation: lease.Generation, Attempt: j.Attempt.ID, QuotaState: "NONE", ChainState: "NOT_OBSERVED", ExecutionStatus: "UNRESOLVED"}
	out.From, e = lease.Account.Address.Hex()
	if e != nil {
		return out, e
	}
	out.ChainID = lease.Account.Chain.Reference
	if w.Mode == core.WalletMPC2of2 {
		if j.State == job.Signed {
			cp, e := tx.MPCSessions().Commitment(ctx, j.Ref.Wallet, j.Ref.RequestID)
			if e != nil {
				return out, e
			}
			out.LocalSigningSession = cp.SessionID
			if cp.PlanHash != [32]byte(j.Plan.Hash) || cp.SignatureHash != j.Result.Hash || cp.LogicalKey != j.Result.ID {
				return out, core.ErrStorageFailure
			}
			out.QuotaState = string(quota.Exposed)
		} else if e := pendingMPCStatus(ctx, tx, j.Ref, &out); e != nil {
			return out, e
		}

	} else {
		q, e := tx.Quota().Get(ctx, j.Ref)
		if e == nil {
			if e = tx.Quota().Verify(ctx, j.Ref); e != nil {
				return out, e
			}
			out.QuotaState = string(q.State)
			out.ReservedFeeWei, _ = q.EVM.MaximumGasCost.Decimal()
		} else if !errors.Is(e, core.ErrNotFound) {
			return out, e
		}
	}
	if j.State == job.Signed {
		anchor, e := s.readFact(ctx, tx, audit.Chain{Environment: j.Ref.Environment, Wallet: j.Ref.Wallet, Actor: core.RoleLocal}, model.Event("mgmt-txhash-", core.OperationID(j.Ref.RequestID)))
		if e != nil {
			return out, e
		}
		if anchor.Event.Fact.Kind != audit.SignedPayloadStored {
			return out, core.ErrStorageFailure
		}
		out.SignedPayloadAt = anchor.Event.CreatedAt.UnixMilli()
		out.TransactionHash = "0x" + hex.EncodeToString(anchor.Event.Fact.StateHash[:])
	}
	report, e := tx.Observations().LatestReport(ctx, j.Ref)
	if e == nil {
		out.BroadcastReportedAt = report.Receipt.CreatedAt.UnixMilli()
		out.ClientBroadcast = string(report.Request.Body.Outcome)
	} else if !errors.Is(e, core.ErrNotFound) {
		return out, e
	}
	if w.Mode == core.WalletMPC2of2 {
		e := applyMPCClose(ctx, tx, j.Ref, j.Plan.Hash, &out)
		return out, e
	} // B owns the chain-evidence ledger.
	return localChainView(ctx, tx, j.Ref, lease.Account, lease.Ref, out)
}

// All versions of a nonce share chain evidence. Only the winning request gets
// the execution result and fee. Reused nonces keep their own generation.
func localChainView(ctx context.Context, tx storage.TxPorts, ref job.JobRef, account evm.NonceAccount, anchor evm.NonceLeaseRef, out evm.TransactionView) (evm.TransactionView, error) {
	nonce, e := evm.NewNonce(out.Nonce)
	if e != nil {
		return out, e
	}
	latest, e := tx.Reconciliation().Latest(ctx, account, nonce)
	if e == nil && latest.Slot.Generation == out.Generation && latest.Anchor == anchor {
		out.ChainState = string(latest.State)
		out.ChainReason = string(latest.Reason)
		if latest.Head.Hash != [32]byte{} {
			out.ObservedHead = &latest.Head.Number
		}
		if latest.ReceiptBlock.Hash != [32]byte{} {
			out.ReceiptBlock = &latest.ReceiptBlock.Number
		}
		if latest.FinalityAnchor.Hash != [32]byte{} {
			out.FinalityAnchor = &latest.FinalityAnchor.Number
		}
	} else if e != nil && !errors.Is(e, core.ErrNotFound) {
		return out, e
	}
	finalized, e := tx.Reconciliation().Finalized(ctx, account, nonce)
	if e == nil && finalized.Body.Slot.Generation == out.Generation && finalized.Body.Anchor == anchor {
		out.ReceiptBlock = &finalized.Body.EVM.ReceiptBlock.Number
		out.FinalityAnchor = &finalized.Body.EVM.FinalityAnchor.Number
		out.NonceFinalized = true
		out.Finalized = finalized.Body.Winner != nil
		if finalized.Body.Winner == nil {
			out.ExecutionStatus = "EXTERNAL_UNACCOUNTED"
		} else if *finalized.Body.Winner == ref {
			out.ExecutionStatus = "EXECUTED"
			out.ActualFeeWei, _ = finalized.Body.EVM.ActualGas.Decimal()
			out.TokenTransferProven = &finalized.Body.EVM.TokenTransferProven
			success := finalized.Body.EVM.Success
			out.ReceiptSuccess = &success
		} else {
			out.ExecutionStatus = "SUPERSEDED"
		}
		out.WinnerHash = "0x" + hex.EncodeToString(finalized.Body.EVM.TransactionHash[:])
		out.ChainState = "FINALIZED"
		out.ChainReason = ""
		if out.ExecutionStatus == "SUPERSEDED" {
			out.ChainState = "SUPERSEDED"
		}
	} else if e != nil && !errors.Is(e, core.ErrNotFound) {
		return out, e
	}
	reason, e := tx.Reconciliation().QuarantineReason(ctx, account)
	if e != nil {
		return out, e
	}
	if reason != "" {
		out.RecoveryRequired = true
		out.Finalized = false
		out.ExecutionStatus = "RECOVERY_REQUIRED"
		out.ChainReason = reason
		out.ChainState = "RECOVERY_REQUIRED"
	}
	return out, nil
}
func publicTransactionEvent(k audit.Kind) bool {
	switch k {
	case audit.ReservationReleased, audit.ExposureMirrored, audit.ChainObserved, audit.BroadcastReported, audit.Prepared, audit.Confirmed, audit.Authorized, audit.ExposureLocked, audit.Signed, audit.SignatureUnknown, audit.Settled, audit.Cancelled, audit.Expired:
		return true
	}
	return false
}

// Reuse observations only within one long poll. Job and audit progress are
// still reread on every tick, without opening a new TLS connection per tick.
type paymentObservation struct {
	checked     time.Time
	request     string
	policy      pairingapp.PeerPaymentView
	reservation string
}

func (s *Service) querySnapshot(ctx context.Context, b evm.QueryBody, p identity.PrincipalContext, observation *paymentObservation) (out evm.QueryResult, err error) {
	if e := s.enter(ctx); e != nil {
		return out, e
	}
	locked := true
	defer func() {
		if locked {
			s.leave()
		}
	}()
	var ordinaryMPC, ordinaryLocal bool
	out.WalletID = b.Wallet.WalletID
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		credential, e := s.d.Auth.CurrentAgent(c, tx, p)
		if e != nil {
			return e
		}
		chain := audit.Chain{Environment: b.Environment, Wallet: b.Wallet, Actor: core.RoleLocal}
		head, e := tx.Audits().Head(c, chain)
		if e != nil {
			return e
		}
		if b.After > uint64(head.Sequence) {
			return core.ErrVersionConflict
		}
		out.Cursor = uint64(head.Sequence)
		out.Changed = out.Cursor > b.After
		if b.Action == identity.ActionEventsRead {
			events, e := tx.Audits().ListAfter(c, chain, b.After, int(b.Limit))
			if e != nil {
				return e
			}
			out.Events = []evm.PublicEvent{}
			out.Cursor = b.After
			for _, v := range events {
				out.Cursor = uint64(v.Event.Sequence)
				if !publicTransactionEvent(v.Event.Fact.Kind) {
					continue
				}
				j, e := tx.Transactions().FindEventJob(c, job.JobRef{Environment: b.Environment, Wallet: b.Wallet}, v.Event.Fact)
				if errors.Is(e, core.ErrNotFound) || errors.Is(e, core.ErrScopeMismatch) {
					r, x := tx.Replacements().Get(c, job.JobRef{Environment: b.Environment, Wallet: b.Wallet, RequestID: v.Event.Fact.SubjectID})
					if errors.Is(x, core.ErrNotFound) || errors.Is(x, core.ErrScopeMismatch) {
						continue
					}
					if x != nil {
						return x
					}
					if x = s.checkVariantAgent(c, tx, r, credential); x != nil {
						if errors.Is(x, core.ErrAuthorizationDenied) {
							continue
						}
						return x
					}
					out.Events = append(out.Events, evm.PublicEvent{ID: v.Event.EventID, Cursor: uint64(v.Event.Sequence), Kind: string(v.Event.Fact.Kind), RequestID: r.Ref.RequestID, Version: v.Event.Fact.Version, CreatedAt: v.Event.CreatedAt})
					continue
				}
				if e != nil {
					return e
				}
				if !originalAgent(j, p) {
					continue
				}
				out.Events = append(out.Events, evm.PublicEvent{ID: v.Event.EventID, Cursor: uint64(v.Event.Sequence), Kind: string(v.Event.Fact.Kind), RequestID: j.Ref.RequestID, Version: v.Event.Fact.Version, CreatedAt: v.Event.CreatedAt})
			}
			out.Changed = out.Cursor > b.After
			return nil
		}
		if b.RequestID != "" {
			j, e := tx.Transactions().GetJob(c, job.JobRef{Environment: b.Environment, Wallet: b.Wallet, RequestID: b.RequestID})
			if errors.Is(e, core.ErrNotFound) {
				r, e := tx.Replacements().Get(c, job.JobRef{Environment: b.Environment, Wallet: b.Wallet, RequestID: b.RequestID})
				if e != nil {
					return e
				}
				if e = s.checkVariantAgent(c, tx, r, credential); e != nil {
					return e
				}
				view, e := s.variantView(c, tx, r)
				if e != nil {
					return e
				}
				out.Transaction = &view
				return nil
			}
			if e != nil {
				return e
			}
			if !originalAgent(j, p) {
				return core.ErrAuthorizationDenied
			}
			view, e := s.transactionView(c, tx, j)
			if e != nil {
				return e
			}
			view.Trace = op.RequestTraceID(j.Ref.RequestID)
			ordinaryMPC = j.Binding.BackendID == wallet.MPCBackendID
			ordinaryLocal = j.Binding.BackendID == wallet.LocalHDBackendID
			if j.State == job.Signed {
				confirmation, e := tx.Transactions().GetConfirmation(c, j.Ref)
				if e != nil {
					return e
				}
				view.ConfirmedAt = confirmation.Event.CreatedAt.UnixMilli()
				if dt := view.SignedPayloadAt - view.ConfirmedAt; dt >= 0 {
					view.ConfirmationToPayloadMS = &dt
				}
				if view.LocalSigningSession != "" {
					sess, e := tx.MPCSessions().Get(c, view.LocalSigningSession)
					if e != nil {
						return e
					}
					if dt := int64(sess.Record.UpdatedAt) - sess.RunningSinceMS; sess.Record.State == mpcsession.Completed && sess.RunningSinceMS > 0 && dt >= 0 {
						view.MPCSigningMS = &dt
					}
				}
			}
			if ordinaryMPC && view.State == string(job.AgentConfirmed) {
				confirmation, e := tx.Transactions().GetConfirmation(c, j.Ref)
				if e != nil {
					return e
				}
				block, e := tx.Peering().Get(c, s.d.Instance, peering.PaymentBlocked, peering.PaymentRecoveryID(j.Ref.Wallet, j.Ref.RequestID))
				if e == nil {
					var last core.PaymentBlockView
					if json.Unmarshal(block.Body.Payload, &last) != nil {
						return core.ErrStorageFailure
					}
					view.LastBlocked = &last
				} else if !errors.Is(e, core.ErrNotFound) {
					return e
				}
				view.ConfirmedAt = confirmation.Event.CreatedAt.UnixMilli()
				view.PlanExpires = confirmation.Request.Body.ValidUntil.UnixMilli()
				view.ConfirmationExpires = int64(confirmation.Request.Proof.Message.Replay.Expiry)
				renewed, e := tx.Peering().Get(c, s.d.Instance, peering.PaymentRecovery, peering.PaymentRecoveryID(j.Ref.Wallet, j.Ref.RequestID))
				if e == nil && renewed.Body.State == "RENEWED" {
					var evidence peering.PaymentRecoveryEvidence
					if json.Unmarshal(renewed.Body.Payload, &evidence) != nil {
						return core.ErrStorageFailure
					}
					msg, e := s.d.Identity.DecodeSignedAgentRequest(evidence.Proof)
					if e != nil {
						return e
					}
					view.ConfirmationExpires = int64(msg.Message.Replay.Expiry)
				} else if e != nil && !errors.Is(e, core.ErrNotFound) {
					return e
				}
			}
			out.Transaction = &view
			return nil
		}
		binding := job.AgentBinding{Credential: credential.Ref, BindingVersion: credential.BindingVersion, KeyID: credential.Key.KeyID}
		rows, e := tx.Transactions().List(c, job.Query{Environment: b.Environment, Wallet: b.Wallet, Agent: binding, AfterID: b.AfterID, Limit: b.Limit})
		if e != nil {
			return e
		}
		w, e := tx.Wallets().Get(c, b.Wallet)
		if e != nil {
			return e
		}
		out.Transactions = []evm.TransactionView{}
		for _, j := range rows {
			if !originalAgent(j, p) {
				return core.ErrAuthorizationDenied
			}
			view, e := s.transactionViewForWallet(c, tx, j, w)
			if e != nil {
				return e
			}
			out.Transactions = append(out.Transactions, view)
		}
		variants, e := tx.Replacements().List(c, job.Query{Environment: b.Environment, Wallet: b.Wallet, Agent: binding, AfterID: b.AfterID, Limit: b.Limit})
		if e != nil {
			return e
		}
		for _, r := range variants {
			if e = s.checkVariantAgent(c, tx, r, credential); e != nil {
				if errors.Is(e, core.ErrAuthorizationDenied) {
					continue
				}
				return e
			}
			view, e := s.variantViewForWallet(c, tx, r, w)
			if e != nil {
				return e
			}
			out.Transactions = append(out.Transactions, view)
		}
		sort.Slice(out.Transactions, func(i, j int) bool { return out.Transactions[i].RequestID < out.Transactions[j].RequestID })
		if len(out.Transactions) >= int(b.Limit) {
			out.Transactions = out.Transactions[:b.Limit]
			out.NextID = out.Transactions[len(out.Transactions)-1].RequestID
		}
		return nil
	})
	if err != nil {
		return evm.QueryResult{}, err
	}
	s.leave()
	locked = false
	if ordinaryLocal && out.Transaction != nil {
		v := out.Transaction
		v.FinalityRule = s.d.FinalityRules[v.ChainID]
		leases := s.walletLeases(ctx, b.Wallet, false)
		v.Leases = &leases
		if v.State == string(job.AgentConfirmed) && leases.Blocker() != nil {
			v.BlockedReason = leases.Blocker().Error()
			v.NextAction = leases.NextAction()
			wait := false
			v.ShouldWait = &wait
		}
	}
	if ordinaryMPC && out.Transaction != nil {
		v := out.Transaction
		req := ""
		if v.State == string(job.AgentConfirmed) || v.LocalSigningSession != "" {
			req = b.RequestID
		}
		local := s.d.ReadWalletLease(ctx, b.Wallet)
		if observation.request != req || time.Since(observation.checked) >= time.Second {
			observation.policy, observation.reservation = s.TaskParticipant().PeerPaymentObservation(ctx, b.Wallet, req)
			observation.request = req
			observation.checked = time.Now()
		}
		remote, reservation := observation.policy, observation.reservation
		leases := core.WalletLeaseView{Local: local, Policy: &remote.NodeLeaseView}
		if req != "" {
			v.PolicyReservation = reservation
			v.PolicySigningMS = remote.SigningMS
			v.FinalityRule = remote.Finality
			v.ReservedFeeWei = remote.ReservedFee
		}
		v.Leases = &leases
		if v.State == string(job.AgentConfirmed) && v.QuotaState == "NONE" {
			now := s.d.Now().UnixMilli()
			switch {
			case reservation == "RESERVATION_RECORDED":
				v.BlockedReason = "RESERVATION_RECEIPT_PENDING"
				v.NextAction = "reconcile_original_request"
			case reservation == "UNKNOWN" && leases.Local.Instance != "SEALED" && leases.Local.Wallet != "LOCKED":
				v.BlockedReason = "POLICY_LEASE_UNKNOWN"
				v.NextAction = "check_policy_connection"
			case now >= v.PlanExpires:
				v.BlockedReason = "PLAN_EXPIRED"
				v.NextAction = "cancel_original_request"
			case leases.Blocker() != nil:
				v.BlockedReason = leases.Blocker().Error()
				v.NextAction = leases.NextAction()
			case now >= v.ConfirmationExpires:
				v.BlockedReason = "CONFIRMATION_EXPIRED"
				v.NextAction = "confirm_original_plan"
			}
		}
		if v.BlockedReason != "" {
			wait := false
			v.ShouldWait = &wait
		}
		if e := s.d.Authorize.Authorize(ctx, p, b.Action, p.Resource()); e != nil {
			return evm.QueryResult{}, e
		}
	}
	return out, nil
}
func (s *Service) Query(ctx context.Context, b evm.QueryBody, proof identity.SignedAgentRequest) (evm.QueryResult, error) {
	if s == nil || ctx == nil || b.Validate() != nil || b.Environment != s.d.Environment || b.Wallet.InstanceID != s.d.Instance || proof.Message.Request.RequestID != string(b.OperationID) {
		return evm.QueryResult{}, core.ErrInvalidArgument
	}
	hash, e := s.d.Queries.HashQuery(b)
	if e != nil {
		return evm.QueryResult{}, e
	}
	resource := identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: b.Wallet.InstanceID, WalletID: b.Wallet.WalletID}
	p, e := func() (identity.PrincipalContext, error) {
		if e := s.enter(ctx); e != nil {
			return nil, e
		}
		defer s.leave()
		p, e := s.agent(ctx, proof, b.Action, resource, hash)
		if e != nil {
			return nil, e
		}
		// ACK consumes the read proof, never a state-changing transaction command.
		_, e = s.d.Replay.Execute(ctx, p, identity.ReplayExecution{OperationID: b.OperationID, BodyType: proof.Message.Header.BodyType, BodyHash: hash}, func(context.Context, storage.TxPorts, core.OperationRef) ([]byte, error) {
			// Replay validates the current credential before and after this read acknowledgement.
			return json.Marshal(struct {
				Operation core.OperationID
				Hash      identity.MessageDigest
			}{b.OperationID, hash})
		})
		if e != nil {
			return nil, e
		}
		return p, nil
	}()
	if e != nil {
		return evm.QueryResult{}, e
	}
	if b.Action == identity.ActionTransactionQuota {
		view, err := s.agentQuota(ctx, b, p, proof)
		if err != nil {
			return evm.QueryResult{}, err
		}
		if err = s.d.Authorize.Authorize(ctx, p, b.Action, resource); err != nil {
			return evm.QueryResult{}, err
		}
		return evm.QueryResult{WalletID: b.Wallet.WalletID, Quota: &view}, nil
	}
	deadline := time.NewTimer(time.Duration(b.TimeoutSeconds) * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	var observation paymentObservation
	for {
		out, e := s.querySnapshot(ctx, b, p, &observation)
		if e != nil && (!errors.Is(e, core.ErrTransactionInUse) || b.Action != identity.ActionTransactionWait) {
			return evm.QueryResult{}, e
		}
		if e == nil && (b.Action != identity.ActionTransactionWait || out.Changed || out.Transaction != nil && out.Transaction.BlockedReason != "") {
			return out, nil
		}
		select {
		case <-ctx.Done():
			return evm.QueryResult{}, ctx.Err()
		case <-deadline.C:
			if e != nil {
				return evm.QueryResult{}, e
			}
			out, e = s.querySnapshot(ctx, b, p, &observation)
			if e != nil {
				return evm.QueryResult{}, e
			}
			out.TimedOut = !out.Changed && (out.Transaction == nil || out.Transaction.BlockedReason == "")
			return out, nil
		case <-ticker.C:
		}
	}
}

// The same remote reservation and exposure records back transfers and replacements.
func pendingMPCStatus(ctx context.Context, tx storage.TxPorts, ref job.JobRef, out *evm.TransactionView) error {
	mirror, e := tx.Peering().Get(ctx, ref.Wallet.InstanceID, peering.SpendAuthorization, ref.RequestID)
	if e == nil {
		out.QuotaState = string(quota.Reserved)
		sess, x := tx.MPCSessions().Get(ctx, signing.MPCSessionForReceipt(mirror.Body.SourceHash))
		if x != nil && !errors.Is(x, core.ErrNotFound) {
			return x
		}
		if x == nil {
			if sess.Record.State == mpcsession.Unknown {
				out.State = string(job.SignatureUnknown)
				out.QuotaState = "UNKNOWN"
			} else if sess.Record.State == mpcsession.Running {
				out.State = string(job.SigningPending)
			}
		}
	} else if !errors.Is(e, core.ErrNotFound) {
		return e
	}
	_, e = tx.Peering().Get(ctx, ref.Wallet.InstanceID, peering.ExposureMirror, ref.RequestID)
	if e == nil {
		out.QuotaState = string(quota.Exposed)
	} else if !errors.Is(e, core.ErrNotFound) {
		return e
	}
	return nil
}

func applyMPCClose(ctx context.Context, tx storage.TxPorts, ref job.JobRef, ph [32]byte, view *evm.TransactionView) error {
	row, e := tx.Peering().Get(ctx, ref.Wallet.InstanceID, peering.QuotaDecision, ref.RequestID)
	if errors.Is(e, core.ErrNotFound) {
		return nil
	}
	if e != nil {
		return e
	}
	var saved struct{ Resolution quota.MPCResolution }
	if json.Unmarshal(row.Body.Payload, &saved) != nil {
		return core.ErrStorageFailure
	}
	v := saved.Resolution
	h, e := v.Hash()
	if e != nil || row.Body.SourceHash != h || v.Ref.RequestID != ref.RequestID || v.Ref.Wallet.WalletID != ref.Wallet.WalletID || v.PlanHash != ph {
		return core.ErrStorageFailure
	}
	view.QuotaState = row.Body.State
	if v.Final == nil {
		view.State = "ABORTED"
		return nil
	}
	view.Finalized = true
	view.ReceiptBlock = &v.Final.ReceiptBlock.Number
	view.FinalityAnchor = &v.Final.FinalityAnchor.Number
	view.NonceFinalized = true
	view.WinnerHash = "0x" + hex.EncodeToString(v.Final.TransactionHash[:])
	view.ChainState = "FINALIZED"
	if v.Winner != "" {
		view.ChainState = "SUPERSEDED"
		view.ExecutionStatus = "SUPERSEDED"
	} else {
		view.ActualFeeWei, _ = v.Final.ActualGas.Decimal()
		view.TokenTransferProven = &v.Final.TokenTransferProven
		success := v.Final.Success
		view.ReceiptSuccess = &success
		view.ExecutionStatus = "EXECUTED"
	}
	return nil
}

func (s *Service) agentQuota(ctx context.Context, b evm.QueryBody, p identity.PrincipalContext, proof identity.SignedAgentRequest) (view evm.QuotaView, err error) {
	var mpc bool
	err = s.d.Store.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		c := tx.Context()
		w, e := tx.Wallets().Get(c, b.Wallet)
		if e != nil {
			return e
		}
		if w.Mode == core.WalletMPC2of2 {
			mpc = true
			return nil
		}
		if w.Mode != core.WalletLocalHD || (w.State != core.WalletActive && w.State != core.WalletLocked) {
			return core.ErrAuthorizationDenied
		}
		f, e := s.d.Auth.CurrentLocalAgentPolicy(c, tx, p, b.Wallet)
		if e != nil {
			return e
		}
		now := s.d.Now().UTC()
		ms := identity.MessageTime(now.UnixMilli())
		if f.Agent.Status != identity.CredentialActive || ms < f.NotBefore || ms >= f.ExpiresAt || !slices.Contains(f.Agent.Scopes, string(b.Action)) {
			return core.ErrAuthorizationDenied
		}
		view, e = quotaapp.ReadView(c, tx, quota.Scope{Environment: b.Environment, Wallet: b.Wallet}, f, now)
		return e
	})
	if err == nil && mpc {
		return s.TaskParticipant().LiveQuota(ctx, b, proof)
	}
	return view, err
}
