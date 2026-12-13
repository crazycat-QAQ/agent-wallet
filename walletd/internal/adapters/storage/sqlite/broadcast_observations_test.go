//go:build linux || darwin

package sqlite

import (
	"context"
	"crypto/ed25519"
	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	app "github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/transaction"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	evm "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	storage "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"reflect"
	"testing"
)

func reportService(t *testing.T, f *prepareFixture) *app.EVMBroadcastReporter {
	t.Helper()
	c, e := canonical.NewBroadcastReportCodec()
	checkError(t, e, nil)
	s, e := app.NewEVMBroadcastReporter(app.EVMBroadcastDependencies{Store: f.s, Authenticate: f.deps.Authenticate, Authorize: f.deps.Authorize, Replay: f.deps.Replay, Codec: c, Now: f.deps.Now})
	checkError(t, e, nil)
	return s
}
func reportRequest(t *testing.T, f *prepareFixture, p evm.PreparedRecord, id string, outcome evm.BroadcastOutcome) evm.BroadcastRequest {
	t.Helper()
	hash := evm.NewTransactionHash([32]byte{90})
	b := evm.BroadcastReport{Ref: p.Job.Ref, ReportID: id, PlanHash: p.Job.Plan.Hash, Generation: p.NonceGeneration, SigningAttemptID: "attempt", Outcome: outcome, TransactionHash: &hash, Failure: evm.BroadcastNoFailure}
	if outcome != evm.BroadcastSubmitted {
		b.Failure = evm.BroadcastUnknown
	}
	c, _ := canonical.NewBroadcastReportCodec()
	h, e := c.HashBroadcastReport(b)
	checkError(t, e, nil)
	proof := f.request(t, p.Intent, "report-"+id).Proof
	f.sequence--
	proof.Message.Header.BodyType = evm.BroadcastReportBodyType
	proof.Message.Header.BodyHash = identity.MessageDigest(h)
	proof.Message.Replay.MessageID = "report-message-" + id
	proof.Message.Replay.SessionID = "report-session-" + id
	proof.Message.Replay.Sequence = 1
	signing, e := f.codec.HashAgentRequest(proof.Message)
	checkError(t, e, nil)
	proof.Signature = identity.MessageSignature(ed25519.Sign(f.private, signing[:]))
	return evm.BroadcastRequest{Body: b, Proof: proof}
}
func reportFixture(t *testing.T) (*quotaFixture, evm.PreparedRecord) {
	t.Helper()
	q := newQuotaFixture(t, "transaction.report-broadcast")
	q.h.activate(t, q.h.fields)
	p, state := reservedQuota(t, q, "report-job")
	gate, e := q.service.LocalHDGate(q.lease)
	checkError(t, e, nil)
	_, e = gate.Commit(context.Background(), state, "attempt")
	checkError(t, e, nil)
	return q, p
}
func TestBroadcastReportsAreOnlyObservationsAndRestart(t *testing.T) {
	q, p := reportFixture(t)
	ctx := context.Background()
	before := quotaCounts(t, q.h.f.s)
	var originalJobVersion uint64
	checkError(t, q.h.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		j, e := tx.Transactions().GetJob(tx.Context(), p.Job.Ref)
		originalJobVersion = uint64(j.Version)
		return e
	}), nil)
	s := reportService(t, q.h.f)
	for i, kind := range []evm.BroadcastOutcome{evm.BroadcastSubmitted, evm.BroadcastFailed, evm.BroadcastTimedOut} {
		id := []string{"submitted", "failed", "timeout"}[i]
		request := reportRequest(t, q.h.f, p, id, kind)
		r, e := s.Report(ctx, request)
		checkError(t, e, nil)
		if r.Sequence != uint64(i+1) {
			t.Fatal("bad sequence")
		}
		same, e := s.Report(ctx, request)
		checkError(t, e, nil)
		if same != r {
			t.Fatal("repeat report changed")
		}
		fresh := request
		fresh.Proof.Message.Request.IdempotencyKey += "-fresh"
		fresh.Proof.Message.Request.RequestID += "-fresh"
		fresh.Proof.Message.Replay.MessageID += "-fresh"
		fresh.Proof.Message.Replay.SessionID += "-fresh"
		hash, e := q.h.f.codec.HashAgentRequest(fresh.Proof.Message)
		checkError(t, e, nil)
		fresh.Proof.Signature = identity.MessageSignature(ed25519.Sign(q.h.f.private, hash[:]))
		same, e = s.Report(ctx, fresh)
		checkError(t, e, nil)
		if same != r {
			t.Fatal("fresh proof duplicated original observation")
		}

	}
	if !reflect.DeepEqual(before, quotaCounts(t, q.h.f.s)) {
		t.Fatal("report mutated risk ledger")
	}
	checkError(t, q.h.f.s.Close(ctx), nil)
	q.h.f.s = openStore(t, q.h.f.opts)
	checkError(t, q.h.f.s.WithinTransaction(ctx, func(tx storage.TxPorts) error {
		rows, e := tx.Observations().Reports(tx.Context(), p.Job.Ref, 0, 100)
		if e != nil {
			return e
		}
		if len(rows) != 3 {
			t.Fatal("lost reports")
		}
		page, e := tx.Observations().Reports(tx.Context(), p.Job.Ref, 1, 1)
		if e != nil || len(page) != 1 || page[0].Receipt.Sequence != 2 {
			t.Fatal("bad cursor", e)
		}
		j, e := tx.Transactions().GetJob(tx.Context(), p.Job.Ref)
		if uint64(j.Version) != originalJobVersion {
			t.Fatal("report changed job")
		}
		return e
	}), nil)
}
func TestBroadcastReportAuthenticationAndBinding(t *testing.T) {
	for _, mode := range []string{"scope", "signature", "body", "attempt", "generation", "collision"} {
		t.Run(mode, func(t *testing.T) {
			var q *quotaFixture
			var p evm.PreparedRecord
			if mode == "scope" {
				q = newQuotaFixture(t)
				q.h.activate(t, q.h.fields)
				prepared, state := reservedQuota(t, q, "no-report-scope")
				p = prepared
				g, e := q.service.LocalHDGate(q.lease)
				checkError(t, e, nil)
				_, e = g.Commit(context.Background(), state, "attempt")
				checkError(t, e, nil)
			} else {
				q, p = reportFixture(t)
			}
			request := reportRequest(t, q.h.f, p, "reject", evm.BroadcastSubmitted)
			switch mode {
			case "signature":
				request.Proof.Signature[0] ^= 1
			case "body":
				request.Body.Outcome = evm.BroadcastFailed
				request.Body.Failure = evm.BroadcastUnknown
			case "attempt":
				request.Body.SigningAttemptID = "other"
			case "generation":
				request.Body.Generation++
			case "collision":
				_, e := reportService(t, q.h.f).Report(context.Background(), request)
				checkError(t, e, nil)
				request.Body.Failure = evm.BroadcastUnknown
				request.Body.Outcome = evm.BroadcastFailed
				request.Proof.Message.Request.IdempotencyKey = "changed-report"
				request.Proof.Message.Request.RequestID = "changed-report"
				request.Proof.Message.Replay.MessageID = "changed-report"
				request.Proof.Message.Replay.SessionID = "changed-report-session"
			}
			if mode == "attempt" || mode == "generation" || mode == "collision" {
				c, _ := canonical.NewBroadcastReportCodec()
				h, e := c.HashBroadcastReport(request.Body)
				checkError(t, e, nil)
				request.Proof.Message.Header.BodyHash = identity.MessageDigest(h)
				h2, e := q.h.f.codec.HashAgentRequest(request.Proof.Message)
				checkError(t, e, nil)
				request.Proof.Signature = identity.MessageSignature(ed25519.Sign(q.h.f.private, h2[:]))
			}
			out, e := reportService(t, q.h.f).Report(context.Background(), request)
			if e == nil || out != (evm.BroadcastReceipt{}) {
				t.Fatal("invalid report accepted")
			}
		})
	}
}
func TestBroadcastReportEveryWriteFaultAndUnknownCommit(t *testing.T) {
	for _, mode := range []string{"head", "record", "commit", "rollback"} {
		t.Run(mode, func(t *testing.T) {
			q, p := reportFixture(t)
			request := reportRequest(t, q.h.f, p, "fault", evm.BroadcastTimedOut)
			native := q.h.f.s.connector.native
			if mode == "head" || mode == "record" {
				table := "broadcast_report_heads_v2"
				if mode == "record" {
					table = "broadcast_observations_v2"
				}
				_, e := q.h.f.s.db.Exec("CREATE TRIGGER fail_report BEFORE INSERT ON " + table + " BEGIN SELECT RAISE(ABORT,'test'); END")
				checkError(t, e, nil)
			} else {
				wrapper := &prepareReplayFault{base: q.h.f.deps.Replay, store: q.h.f.s, mode: mode, armed: true}
				q.h.f.deps.Replay = wrapper
			}
			before := quotaCounts(t, q.h.f.s)
			out, e := reportService(t, q.h.f).Report(context.Background(), request)
			if e == nil || out != (evm.BroadcastReceipt{}) {
				t.Fatal("published failed/unknown report")
			}
			q.h.f.s.connector.native = native
			if mode == "commit" || mode == "rollback" {
				checkError(t, e, core.ErrCommitUnknown)
			}
			var count int
			checkError(t, q.h.f.s.db.QueryRow("SELECT count(*) FROM broadcast_observations_v2").Scan(&count), nil)
			want := 0
			if mode == "commit" {
				want = 1
			}
			if count != want {
				t.Fatal("wrong unknown outcome")
			}
			if !reflect.DeepEqual(before, quotaCounts(t, q.h.f.s)) {
				t.Fatal("report changed quota")
			}
		})
	}
}
