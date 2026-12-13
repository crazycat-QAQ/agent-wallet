//go:build linux || darwin

package composition

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	opsport "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/operations"
	peer "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/workers"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	canonical "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/canonicalcbor"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/peertls"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/transport"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/address"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/audit"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/chain"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	m "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/mpcsession"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/outbox"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/peering"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/policy"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/quota"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/signing"
	job "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/transaction"
	evmport "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/evm"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/mpc"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
	"github.com/ethereum/go-ethereum/core/types"
)

type boundSign struct {
	dropFinal bool
	role      core.NodeRole
	n         atomic.Int32
	live      func(context.Context, m.Descriptor) error
}

func (b *boundSign) Execute(ctx context.Context, d m.Descriptor, io mpc.MessageIO) (mpc.Result, error) {
	b.n.Add(1)
	if b.live != nil {
		if e := b.live(ctx, d); e != nil {
			return mpc.Result{}, e
		}
	}
	if b.role == core.RoleLocal {
		if e := io.Send(ctx, m.Round{Number: 1, Type: "sign", ID: "local-round"}, []byte{1}); e != nil {
			return mpc.Result{}, e
		}
		if _, e := io.Receive(ctx); e != nil {
			return mpc.Result{}, e
		}
	} else {
		if _, e := io.Receive(ctx); e != nil {
			return mpc.Result{}, e
		}
		if b.dropFinal {
			return mpc.Result{}, core.ErrSigningUncertain
		}
		if e := io.Send(ctx, m.Round{Number: 1, Type: "sign", ID: "policy-round"}, []byte{2}); e != nil {
			return mpc.Result{}, e
		}
	}
	return mpc.Result{State: m.Completed, Evidence: identity.MessageDigest(sha256.Sum256([]byte(d.Scope.SessionID)))}, nil
}

func TestMPCSignSessionStaysOnOneSocket(t *testing.T) {
	runMPCSign(t, false, "")
}

// Keep the result endpoint unreachable during the original confirm. After
// restart lose one acknowledgement response *after* B processed it.
type recoveryTestClient struct {
	tamper atomic.Bool
	*transport.SigningClient
	offline bool
	loseAck atomic.Bool
}

func (d *recoveryTestClient) DialResult(c context.Context, pair, remote, id string) (peer.ResultChannel, error) {
	if d.offline {
		return nil, core.ErrAuthenticationUnavailable
	}
	ch, err := d.SigningClient.DialResult(c, pair, remote, id)
	if err != nil {
		return nil, err
	}
	return lostAckChannel{ch, d}, nil
}

type lostAckChannel struct {
	peer.ResultChannel
	owner *recoveryTestClient
}

func (ch lostAckChannel) Call(c context.Context, pair, profile string, q peering.PeerRequest) (peering.Result, error) {
	r, e := ch.ResultChannel.Call(c, pair, profile, q)
	if e == nil && q.Body.Action == peering.ResultFetch && ch.owner.tamper.CompareAndSwap(true, false) {
		r.Payload = append(r.Payload, 32)
		return r, nil
	}
	if e == nil && q.Body.Action == peering.ResultAck && ch.owner.loseAck.CompareAndSwap(true, false) {
		return peering.Result{}, core.ErrAuthenticationUnavailable
	}
	return r, e
}

type dropLocalCheckpoint struct {
	storage.UnitOfWork
	dropped atomic.Bool
}
type dropLocalTx struct {
	storage.TxPorts
	owner *dropLocalCheckpoint
}

func (s *dropLocalCheckpoint) WithinTransaction(c context.Context, f func(storage.TxPorts) error) error {
	return s.UnitOfWork.WithinTransaction(c, func(tx storage.TxPorts) error { return f(dropLocalTx{tx, s}) })
}
func (t dropLocalTx) MPCSessions() storage.MPCSessionStore {
	return dropLocalSessions{t.TxPorts.MPCSessions(), t.owner}
}

type dropLocalSessions struct {
	storage.MPCSessionStore
	owner *dropLocalCheckpoint
}

func (t dropLocalSessions) PutCommitment(c context.Context, v signing.SignatureCommitment) error {
	if t.owner.dropped.CompareAndSwap(false, true) {
		return core.ErrStorageFailure
	}
	return t.MPCSessionStore.PutCommitment(c, v)
}
func TestMPCFetchOriginalResult(t *testing.T) { runMPCSign(t, true, "lost-local") }
func TestMPCDirectSignReportsExposure(t *testing.T) {
	runMPCSign(t, true, "")
}

func TestMPCOneWayFinalShareLoss(t *testing.T)                 { runMPCSign(t, false, "lost-final") }
func TestMPCLiveGateCannotBeReleasedConcurrently(t *testing.T) { runMPCSign(t, false, "release-race") }

func TestMPCJournalEvidenceBlocksUnsignedRelease(t *testing.T) {
	runMPCSign(t, false, "orphan-evidence")
}

func TestMPCSignGateRollbackDropsTheShare(t *testing.T) {
	runMPCSign(t, false, "rollback")
}

func TestMPCSignGateUnknownCommitStaysLocked(t *testing.T) {
	runMPCSign(t, false, "unknown")
}

func TestMPCSignGateRejectsSuspendedAgent(t *testing.T) {
	runMPCSign(t, false, "suspended")
}

func TestW1AsyncR10TimeoutBeforeGate(t *testing.T) {
	runMPCSign(t, false, "async-timeout")
}

func TestMPCSignInterruptedSessionDoesNotResign(t *testing.T) {
	runMPCSign(t, false, "interrupted")
}

func TestMPCPolicyFinalitySuccess(t *testing.T) { runMPCSign(t, true, "settle-success") }
func TestMPCSpeedupSettlement(t *testing.T)     { runMPCSign(t, true, "settle-speedup") }
func TestMPCSpeedupOriginalWins(t *testing.T)   { runMPCSign(t, true, "settle-speedup-original") }
func TestMPCSpeedupGateRollback(t *testing.T)   { runMPCSign(t, true, "settle-speedup-rollback") }

func TestMPCCancelSettlement(t *testing.T) { runMPCSign(t, true, "settle-cancel") }
func TestMPCCancelLostReservationAfterExpiry(t *testing.T) {
	runMPCSign(t, true, "settle-cancel-lost")
}
func TestMPCPolicyFinalityRevert(t *testing.T) { runMPCSign(t, true, "settle-revert") }

func TestDeviceRecoveryBeforeFinalGate(t *testing.T)        { runMPCSign(t, false, "freeze-before-gate") }
func TestDeviceRecoveryKeepsLiveExposure(t *testing.T)      { runMPCSign(t, true, "device-recovery") }
func TestOwnerRefreshKeepsLiveExposure(t *testing.T)        { runMPCSign(t, true, "refresh-accounting") }
func TestW1FinalityTimeoutReorgAndReinclusion(t *testing.T) { runMPCSign(t, true, "settle-reorg") }
func runMPCSign(t *testing.T, production bool, fault string) {
	lostCompletion := fault == "lost-completion"
	if lostCompletion {
		fault = "base-policy-completion"
	}
	leaseRecovery := fault == "lease-recovery"
	if leaseRecovery {
		fault = ""
	}
	basePolicy := strings.TrimPrefix(fault, "base-policy-")
	if basePolicy == fault {
		basePolicy = ""
	}
	baseSettlement := strings.HasPrefix(basePolicy, "final-")
	asyncBaseOriginal := basePolicy == "final-cancel"
	baseVariant := basePolicy == "final-speedup" || basePolicy == "final-original" || basePolicy == "final-cancel"
	basePrepareOnly := fault == "base-quote"
	baseQuote := basePrepareOnly || basePolicy != ""
	var quoteRPC, policyQuote quoteTestRPC
	if baseQuote {
		fault = ""
	}
	customNetwork := fault == "custom-network"
	if customNetwork {
		fault = ""
	}
	staleDelivery := fault == "stale-release-delivery"
	if staleDelivery {
		fault = "rollback"
	}
	deploy := fault == "container-release"
	if deploy {
		fault = "settle-success"
	}
	var sweep *releaseCanary
	if fault == "release-canary" {
		sweep = newReleaseCanary(t)
		fault = "lost-local"
	}
	drainRole := core.NodeRole(strings.TrimPrefix(fault, "drain-"))
	drainDrill := fault == "drain-local" || fault == "drain-policy"
	if drainDrill {
		fault = "lost-local"
	}
	lostResultDrill := fault == "lost-local"
	rateDrill := fault == "ops-rate"
	if rateDrill {
		fault = ""
	}
	opsDrill := fault == "ops-isolation"
	if opsDrill {
		fault = ""
	}
	asyncTimeout := fault == "async-timeout"
	reorgDrill := fault == "settle-reorg"
	var timeoutRPC atomic.Bool
	outboxDrill := fault == "outbox-restart"
	authorityDrill := fault == "authority-drill" || outboxDrill
	if authorityDrill {
		fault = ""
	}
	var remote *remoteFixture
	if fault == "remote-disk-loss" {
		remote = newRemoteFixture(t)
	}
	originalWins := fault == "recovery-cancel-original"
	asyncRecovery := fault == "recovery-async-r10"
	cancelRecovery := strings.HasPrefix(fault, "recovery-cancel") || asyncRecovery
	deviceRecovery := fault == "device-recovery"
	bindingRenewal := fault == "binding-renewal"
	refreshAccounting := bindingRenewal || authorityDrill || cancelRecovery || remote != nil || fault == "refresh-accounting" || deviceRecovery
	if refreshAccounting {
		fault = ""
	}
	if baseVariant {
		fault = "settle-" + strings.TrimPrefix(basePolicy, "final-")
		if basePolicy == "final-original" {
			fault = "settle-speedup-original"
		}
	}
	variantKind := fault
	variantRun := strings.HasPrefix(fault, "settle-speedup") || strings.HasPrefix(fault, "settle-cancel")
	settlement := baseSettlement || customNetwork || strings.HasPrefix(fault, "settle-")
	revert := fault == "settle-revert" || basePolicy == "final-revert"
	if settlement {
		fault = ""
	}

	c := storage.PeerAdmission(context.Background())
	as, af := namedNodeFixture(t, core.RoleLocal, "sign-local")
	bs, bf := namedNodeFixture(t, core.RolePolicy, "sign-policy")
	q := taskDeclaration(t, af, bf)
	var backupService *remoteFixture
	if deploy {
		backupService = newRemoteFixture(t)
		backupService.drop.Store(false)
		q.Destinations = backupService.configure(t, af, bf)
	}
	if remote != nil {
		q.Destinations = remote.configure(t, af, bf)
	}
	if sweep != nil {
		q.Destinations = sweep.configure(t, af, bf)
	}
	f := &peerPairFixture{a: &pairingHTTP{f: af}, b: &pairingHTTP{f: bf}, pair: q.Pair.PairingID}
	raw, _, _ := mpcManifest(t, f, q.Wallet, 1, policy.ManifestHash{})
	mc, _ := canonical.NewPolicyManifestCodec()
	manifest, e := mc.DecodeSignedManifest(raw)
	if e != nil {
		t.Fatal(e)
	}
	fields := manifest.Manifest.Fields()
	fields.Agent.Scopes = []string{"address.derive", "events.read", "transaction.confirm", "transaction.nonce-repair.prepare", "transaction.prepare", "transaction.quota", "transaction.read", "transaction.reconcile", "transaction.report-broadcast", "transaction.signed-payload", "transaction.speedup", "transaction.wait"}
	rule := &fields.Rules.EVM[0]
	if deploy {
		rule.FeeContract = evm.ExecutionCapV1
		rule.NativeMetadata.Decimals = 18
	}
	if customNetwork {
		rule.Selection.Chain.Reference = "73571"
		rule.NativeMetadata.Decimals = 8
		rule.FeeContract = evm.ExecutionCapV1
	}
	rule.NativeValue.PerTransaction = apiAmount(t, "5")
	rule.NativeValue.PerWindow = apiAmount(t, "20")
	rule.AllowNativeTransfer = true
	rule.MaxOutstanding = 8
	gas, _ := evm.NewGasLimit(21000)
	fees := evm.EIP1559FeeBounds{MaxGasLimit: gas, MaxFeePerGas: apiAmount(t, "2"), MaxPriorityFeePerGas: apiAmount(t, "1")}
	if baseQuote {
		rule.Selection.Chain.Reference = "8453"
		rule.NativeMetadata.Decimals = 18
		rule.FeeContract = evm.AdditiveEstimateV1
		if basePolicy == "hard-cap" {
			rule.FeeContract = evm.AdditiveCapV1
		}
		fees.MaxGasLimit, _ = evm.NewGasLimit(50000)
		fees.MaxFeePerGas = apiAmount(t, "2000000000")
		fees.MaxPriorityFeePerGas = apiAmount(t, "200000000")
	}
	rule.Fees = fees
	transferAmount := "1"
	if baseQuote || settlement || refreshAccounting || lostResultDrill || rateDrill || staleDelivery || isPolicyCrashChild() {
		transferAmount = "50000000000000000"
		if customNetwork {
			transferAmount = "5000000"
		}
		rule.NativeValue.PerTransaction = apiAmount(t, transferAmount)
		rule.NativeValue.PerWindow = apiAmount(t, "80000000000000000")
	}
	if variantRun {
		fields.Rules.Rate.WindowSeconds = 3600
		rule.MaxVariantsPerNonce = 4
		rule.Fees.MaxFeePerGas = apiAmount(t, "8")
		rule.Fees.MaxPriorityFeePerGas = apiAmount(t, "4")
	}
	rule.GasBudget.PerWindow = apiAmount(t, "1000000")
	rule.GasBudget.PerTransaction = apiAmount(t, "168000")
	if strings.HasPrefix(variantKind, "settle-speedup") {
		rule.GasBudget.PerTransaction = apiAmount(t, "84000")
		rule.GasBudget.PerWindow = apiAmount(t, "84000")
	}
	to, _ := evm.ParseCanonicalAddress("0x1111111111111111111111111111111111111111")
	rule.Recipients = []evm.Address{to}
	rule.DeniedRecipients = nil
	header := types.Header{Number: big.NewInt(1), Difficulty: big.NewInt(0), GasLimit: 30000000, Time: 100, BaseFee: big.NewInt(1)}
	if baseQuote {
		header.BaseFee = big.NewInt(800000000)
		rule.GasBudget.PerTransaction = apiAmount(t, "1000000000000000")
		if basePolicy != "" {
			quoteRPC.l1.Store(8000000000000)
			if basePolicy == "a-higher" {
				quoteRPC.l1.Store(10000000000000)
			}
			rule.GasBudget.PerTransaction = apiAmount(t, "30000000000000")
		}
		rule.GasBudget.PerWindow = rule.GasBudget.PerTransaction
	}
	if baseVariant {
		rule.Fees.MaxFeePerGas = apiAmount(t, "4000000000")
		rule.Fees.MaxPriorityFeePerGas = apiAmount(t, "400000000")
		rule.GasBudget.PerTransaction = apiAmount(t, "34200000000000")
		rule.GasBudget.PerWindow = rule.GasBudget.PerTransaction
		if basePolicy == "final-cancel" {
			rule.GasBudget.PerWindow = apiAmount(t, "64200000000000")
		}
	}
	sim := &apiChain{header: &header, revert: revert}
	if baseSettlement {
		sim.l1Fee = 14000000000000
		if basePolicy == "final-low" {
			sim.l1Fee = 4000000000000
		}
		if basePolicy == "final-equal" {
			sim.l1Fee = 9000000000000
		}
	}

	if settlement || cancelRecovery || authorityDrill {
		header.Number = big.NewInt(42)
	}
	data, _ := json.Marshal(header)
	var block map[string]any
	json.Unmarshal(data, &block)
	block["hash"] = header.Hash()
	var higherBlock map[string]any
	if baseQuote {
		next := types.CopyHeader(&header)
		next.ParentHash = header.Hash()
		next.Number = new(big.Int).Add(header.Number, big.NewInt(1))
		next.BaseFee = big.NewInt(1500000000)
		higherBlock = chainMap(next)
		higherBlock["hash"] = next.Hash()
	}
	rpc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage
			Method string
			Params []json.RawMessage
		}
		json.NewDecoder(r.Body).Decode(&req)
		if timeoutRPC.Load() {
			<-r.Context().Done()
			return
		}
		if baseQuote || customNetwork || deploy {
			if v, ok := quoteRPC.reply(req.Method, req.Params, baseQuote); ok {
				json.NewEncoder(w).Encode(map[string]any{"id": req.ID, "jsonrpc": "2.0", "result": v})
				return
			}
		}
		var v any
		if (settlement || cancelRecovery || authorityDrill) && req.Method == "eth_sendRawTransaction" {
			sim.acceptBroadcast(w, r, req.ID, req.Params)
			return
		}
		if value, ok := sim.reply(req.Method, req.Params); (settlement || cancelRecovery || authorityDrill) && ok {
			json.NewEncoder(w).Encode(map[string]any{"id": req.ID, "jsonrpc": "2.0", "result": value})
			return
		}
		switch req.Method {
		case "eth_chainId":
			n, _ := new(big.Int).SetString(rule.Selection.Chain.Reference, 10)
			v = "0x" + n.Text(16)
		case "eth_getBlockByNumber":
			v = block
			if baseQuote && quoteRPC.raised.Load() && len(req.Params) > 0 && (string(req.Params[0]) == `"latest"` || string(req.Params[0]) == `"0x2"`) {
				v = higherBlock
			}
		case "eth_getTransactionByHash", "eth_getTransactionReceipt":
			v = nil
		case "eth_getBalance":
			v = "0x1000000000000000000"
		case "eth_getTransactionCount":
			v = "0x0"
			if baseQuote || refreshAccounting || lostResultDrill || rateDrill || staleDelivery || isPolicyCrashChild() {
				v = "0x9"
			}
			if asyncTimeout {
				v = "0xa"
			}
		default:
			t.Errorf("unexpected RPC %s", req.Method)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"id": req.ID, "jsonrpc": "2.0", "result": v})
	}))
	defer rpc.Close()
	af.cfg.EVMRPCProfiles = []evm.RPCSettings{{Selection: rule.Selection, Endpoint: rpc.URL, AllowLoopbackHTTP: true, RequestTimeout: time.Second, QueryTimeout: 3 * time.Second, MaxResponseBytes: 1 << 20, MaxScanBlocks: 4, MaxBlockTransactions: 32, Finality: evm.FinalityConfirmations, Confirmations: 2}}
	if reorgDrill {
		af.cfg.EVMRPCProfiles[0].Confirmations = 3
	}
	af.cfg.EVMPreparation = &config.EVMPreparation{Fees: evm.PrepareFeeSchedule{Native: fees, ERC20: fees, Contract: fees}, MaxOutstanding: 8}
	if deploy {
		af.cfg.EVMRPCProfiles[0].Network, _ = evm.NetworkPreset(rule.Selection.Chain.Reference)
		af.cfg.EVMPreparation.Fees = evm.PrepareFeeSchedule{}
	}
	if settlement || cancelRecovery || authorityDrill || opsDrill {
		bf.cfg.EVMRPCProfiles = af.cfg.EVMRPCProfiles
	}
	var customBReads atomic.Int32
	if customNetwork {
		raw := fmt.Sprintf(`{"node_role":"local","data_directory":"/wallet","evm_rpc_profiles":[{"network_v1":{"name":"Network-X","native_symbol":"X","native_decimals":8,"fee_rule":"execution/v1"},"chain_id":"73571","endpoint":%q,"request_timeout":"1s","query_timeout":"3s","max_response_bytes":1048576,"max_scan_blocks":4,"max_block_transactions":32,"finality":"confirmations","confirmations":2,"allow_loopback_http":true}]}`, rpc.URL)
		parsed, err := config.DecodeConfig(strings.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		af.cfg.EVMRPCProfiles = parsed.EVMRPCProfiles
		policyRPC := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			customBReads.Add(1)
			rpc.Config.Handler.ServeHTTP(w, r)
		}))
		defer policyRPC.Close()
		policyConfig := strings.Replace(strings.Replace(raw, `"local"`, `"policy"`, 1), rpc.URL, policyRPC.URL, 1)
		parsed, err = config.DecodeConfig(strings.NewReader(policyConfig))
		if err != nil {
			t.Fatal(err)
		}
		bf.cfg.EVMRPCProfiles = parsed.EVMRPCProfiles
	}
	if baseQuote {
		af.cfg.EVMRPCProfiles[0].Network, _ = evm.NetworkPreset("8453")
		policyProfile := af.cfg.EVMRPCProfiles[0]
		if basePolicy == "final-high" {
			policyQuote.receiptOperator.Store(3)
			sim.l1Fee -= 3
		}
		if basePolicy == "excess" {
			policyQuote.l1.Store(9000000000001)
		}
		policyQuote.missing.Store(basePolicy == "missing")
		separate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			quoteRPC.policyCalls.Add(1)
			if basePrepareOnly {
				http.Error(w, "unexpected B RPC", 503)
				return
			}
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				return
			}
			var req struct {
				ID     json.RawMessage
				Method string
				Params []json.RawMessage
			}
			if json.Unmarshal(raw, &req) != nil {
				t.Error("invalid RPC request")
				return
			}
			if v, ok := policyQuote.reply(req.Method, req.Params, true); ok {
				json.NewEncoder(w).Encode(map[string]any{"id": req.ID, "jsonrpc": "2.0", "result": v})
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
			rpc.Config.Handler.ServeHTTP(w, r)
		}))
		defer separate.Close()
		policyProfile.Endpoint = separate.URL
		bf.cfg.EVMRPCProfiles = []evm.RPCSettings{policyProfile}
	}
	var swapPolicyChain func(bool)
	if opsDrill {
		bf.cfg.PeerListenAddress = "127.0.0.1:0"
		bf.cfg.EVMRPCProfiles, swapPolicyChain = policyReadinessProfiles(t, af.cfg.EVMRPCProfiles[0])
	}

	policyStore := storage.UnitOfWork(bs)
	if fault == "rollback" || fault == "unknown" || fault == "orphan-evidence" {
		mode := "mpc-gate-rollback"
		if fault == "unknown" {
			mode = "mpc-gate-unknown"
		}
		if fault == "orphan-evidence" {
			mode = "mpc-incomplete-gate"
		}
		policyStore = &signingFaultStore{base: bs, mode: mode}
	}
	if variantKind == "settle-speedup-rollback" {
		policyStore = &signingFaultStore{base: bs, mode: "speedup-rollback"}
	}
	if isPolicyCrashChild() {
		policyStore = &signingFaultStore{base: bs, mode: "mpc-process-kill"}
	}
	localStore := storage.UnitOfWork(as)
	lost := fault == "lost-local"
	if lost {
		localStore = &dropLocalCheckpoint{UnitOfWork: as}
		fault = ""
	}
	var operationLogs bytes.Buffer
	var admissionMS atomic.Int64
	admissionClock := time.Now
	if rateDrill {
		// Make two submissions in the same admission window even under -race.
		// Business deadlines, authentication and the MPC transport keep real time.
		admissionMS.Store(time.Now().UnixMilli())
		admissionClock = func() time.Time { return time.UnixMilli(admissionMS.Load()) }
		logger := slog.New(slog.NewJSONHandler(&operationLogs, nil))
		af.cfg.Logger = logger
		bf.cfg.Logger = logger
		af.cfg.ResourceLimits = map[string]core.ResourceBudget{"wallet": {Rate: 1, Burst: 1, Active: 1}}
	}
	f.a = startPairingHTTPWithClocks(t, localStore, af, admissionClock, time.Now)
	f.b = startPairingHTTP(t, policyStore, bf)
	if fault != "" || settlement || variantRun || cancelRecovery || authorityDrill || isPolicyCrashChild() {
		f.b.policyNode.quotaWorker.Close()
	} // Fault tests drive the same reconciler explicitly before and after replay.
	if production {
		f.a.agent.Timeout = 90 * time.Second
	}
	f.a.unseal(t)
	f.b.unseal(t)
	q = deliverProtected(t, f, q)
	a, b := nodesFor(f)
	creation := creationEndpoint(t, f, a, b, nil)
	if remote != nil {
		requireLostReceiptRecovery(t, f, q, remote, creation)
	} else if e = creation.Run(c, q.ID); e != nil {
		t.Fatal(e)
	}
	pc, _ := canonical.NewPeeringCodec()
	idc, _ := canonical.New()
	localAlg := &boundSign{role: core.RoleLocal}
	policyAlg := &boundSign{role: core.RolePolicy, dropFinal: fault == "lost-final" || fault == "release-race"}
	var localProto, policyProto mpc.Protocol = localAlg, policyAlg
	if production {
		localProto, e = newMPCSignProtocol(af.keys, f.a.provider.(taskHost).TaskParticipant(), core.RoleLocal)
		if e != nil {
			t.Fatal(e)
		}
		policyProto, e = newMPCSignProtocol(bf.keys, f.b.provider.(taskHost).TaskParticipant(), core.RolePolicy)
		if e != nil {
			t.Fatal(e)
		}
	}
	if sweep != nil {
		localProto = sweep.watchShare(t, localProto)
		policyProto = sweep.watchShare(t, policyProto)
	}
	if isPolicyCrashChild() {
		signer := policyProto
		policyProto = protocolFunc(func(ctx context.Context, d m.Descriptor, wire mpc.MessageIO) (mpc.Result, error) {
			return signer.Execute(ctx, d, crashSignWire{wire})
		})
	}
	var reservedSnapshot chan string
	if authorityDrill && !outboxDrill {
		reservedSnapshot = make(chan string, 1)
		policyProto = beforeSignProtocol{policyProto, func() {
			// B has reserved R9 and opened S9. The same live run will next
			// cross the real gate; this verified old image cannot see that fact.
			backup, err := bs.Backup(c)
			if err != nil {
				t.Error(err)
				reservedSnapshot <- ""
				return
			}
			reservedSnapshot <- filepath.Join(filepath.Dir(bf.cfg.DataDirectory), "snapshots", string(backup), localfs.DatabaseFileName)
		}}
	}
	drainStarted := make(chan (<-chan struct{}), 1)
	if drainDrill {
		policyProto = beforeSignProtocol{policyProto, func() {
			h := f.a
			var drained <-chan struct{}
			if drainRole == core.RoleLocal {
				drained = h.localNode.StopNew()
			} else {
				h = f.b
				drained = h.policyNode.StopNew()
			}
			drainStarted <- drained
			select {
			case <-drained:
				t.Error("drained while W1 protocol executing")
			default:
			}
			code, _ := h.send(t, h.client, "GET", "/ready", nil, nil, nil)
			if code != 503 {
				t.Error("stopping node readiness", code)
			}
			code, raw := h.send(t, h.client, "POST", "/v1/admin/peer-control", []byte("{}"), nil, nil)
			if code != 503 || !strings.Contains(string(raw), "NODE_STOPPING") {
				t.Error("new operation escaped shutdown fence", code, string(raw))
			}
		}}
	}
	localTransport, e := newWalletTaskTransport(as, f.a.provider.(taskHost), af.cfg, a)
	if e != nil {
		t.Fatal(e)
	}
	localTransport.UseSignProtocol(localProto)
	bh, e := newWalletTaskTransport(bs, f.b.provider.(taskHost), bf.cfg, b)
	if e != nil {
		t.Fatal(e)
	}
	bh.UseSignProtocol(policyProto)
	var server *peertls.Server
	if opsDrill {
		server, e = NewPolicyPeerAPI(c, f.b.policyNode, bf.cfg)
	} else {
		server, e = peertls.StartWithMPC(opsport.With(c, f.b.policyNode.limits), "127.0.0.1:0", f.b.provider, pc, idc, bh)
	}
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close(c)
	resultPeer := server
	client, e := transport.NewSigningClient(map[string]string{"policy": "https://" + server.Address()}, f.a.provider, pc, idc)
	if e != nil {
		t.Fatal(e)
	}
	if e = client.EnableSign(localTransport.Gate(), f.a.localNode.management.TaskParticipant(), localProto); e != nil {
		t.Fatal(e)
	}
	var lostAuditAck *auditAckFault
	caller := peer.Caller(client)
	if variantKind == "settle-cancel-lost" {
		caller = &dropReceiptClient{SigningClient: client, variantsOnly: true}
	}
	var completion *lostCompletionClient
	if lostCompletion {
		completion = &lostCompletionClient{SigningClient: client}
		completion.resultOffline.Store(true)
		caller = completion
	}
	if outboxDrill {
		lostAuditAck = &auditAckFault{SigningClient: client}
		caller = lostAuditAck
	}
	if lost {
		caller = &recoveryTestClient{SigningClient: client, offline: true}
	}
	if e = f.a.localNode.management.InstallPeerCaller(caller); e != nil {
		t.Fatal(e)
	}
	raw, pop, policyHash := signMPCManifest(t, fields, 44, time.Now().Add(-time.Second), time.Now().Add(3*time.Minute))
	if code, _, out := installMPCPolicy(t, f, f.pair, q.Wallet, 1, raw, pop, "policy-for-sign-session"); code != 200 {
		t.Fatal(code, string(out))
	}
	if e = f.a.localNode.management.TaskParticipant().EnsurePolicyCurrent(c, f.pair, q.Wallet.WalletID, "policy"); e != nil {
		t.Fatal(e)
	}
	cap, _, _ := storedCandidate(t, f.a, q)
	unlock := func(h *pairingHTTP, op string) {
		cmd, proof := makeUnlock(t, h, q, cap.ConfigID, 300, op, testWalletPassword(h))
		w, _ := pc.EncodePeerCommand(cmd)
		if code, out := h.call(t, h.client, "POST", "/v1/admin/peer-control", w, proof, ""); code != 200 {
			t.Fatal(code, string(out))
		}
	}
	unlock(f.a, "unlock-sign-session")
	unlock(f.b, "unlock-sign-session")
	var endReadA, endReadB func()
	if sweep != nil {
		endReadA = retainCanaryWAL(t, af.cfg.DataDirectory)
		endReadB = retainCanaryWAL(t, bf.cfg.DataDirectory)
		sweep.configs(t, f, cap.ConfigID)
	}
	if production {
		policyHandle, e := bf.keys.OpenMPCConfigKey(c, core.WalletRef{InstanceID: bf.cfg.InstanceID, WalletID: q.Wallet.WalletID}, cap.ConfigID)
		if e != nil {
			t.Fatal(e)
		}
		denied, e := policyHandle.Derive(secret.PurposeRawTransaction)
		if denied.Len() != 0 {
			denied.Destroy()
		}
		policyHandle.Destroy()
		if e == nil {
			t.Fatal("policy lease can derive the raw-result key")
		}
	}
	ref := core.WalletRef{InstanceID: af.cfg.InstanceID, WalletID: q.Wallet.WalletID}
	mf := &managementFixture{cfg: af, id: idc}
	key := ed25519.NewKeyFromSeed(bytesRepeat(t))
	defer clear(key)
	proof := func(action identity.APIAction, op string, hash identity.MessageDigest) []byte {
		v := mf.agentProof(t, action, op, ref, hash)
		v.Message.AgentID = fields.Agent.AgentID
		h, _ := idc.HashAgentRequest(v.Message)
		v.Signature = identity.MessageSignature(ed25519.Sign(key, h[:]))
		p, _ := idc.EncodeSignedAgentRequest(v)
		return p
	}
	post := func(path string, body, proof []byte) (int, []byte) {
		payload, _ := json.Marshal(map[string][]byte{"body": body, "proof": proof})
		if deploy && path == "/v1/transactions:prepare" {
			return drillPrepare(t, f.a, payload)
		}
		return f.a.send(t, f.a.agent, "POST", path, payload, nil, nil)
	}
	dc, _ := canonical.NewAddressDerivationCodec()
	db := address.DeriveBody{Environment: q.Pair.Environment, Wallet: ref, Selection: rule.Selection, OperationID: "derive-sign-session"}
	draw, _ := dc.EncodeDerivation(db)
	dh, _ := dc.HashDerivation(db)
	code, out := post("/v1/wallets/W1/addresses:derive", draw, proof(identity.ActionAddressDerive, "derive-sign-session", dh))
	if code != 200 {
		t.Fatal(code, string(out))
	}
	var derived address.DeriveResult
	if e = json.Unmarshal(out, &derived); e != nil {
		t.Fatal(e)
	}
	prepare := func(op string) (string, string, []byte, []byte) {
		scope := evm.IntentScope{FeeContract: rule.FeeContract, Selection: rule.Selection, From: address.Ref{Wallet: ref, AddressID: derived.AddressID}}
		if baseQuote || customNetwork || deploy {
			scope.Units.Native = rule.NativeMetadata
		}
		if deploy {
			scope.FeeSelection = evm.FeesExact
		}
		native, e := evm.NewEVMNativeTransferIntent(evm.NativeTransferFields{Scope: scope, To: to, Amount: apiAmount(t, transferAmount), Fees: fees})
		if e != nil {
			t.Fatal(e)
		}
		intent, _ := evm.NativeIntent(native)
		ic, _ := canonical.NewEVMIntentCodec()
		wire, _ := ic.EncodeIntent(intent)
		digest, _ := ic.HashIntent(intent)
		if reorgDrill {
			var calls atomic.Int32
			foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
			defer foreign.Close()
			sig := proof(identity.ActionTransactionPrepare, op, digest)
			packet, _ := json.Marshal(map[string]any{"body": wire, "proof": sig, "rpc_url": foreign.URL})
			status, _ := f.a.send(t, f.a.agent, "POST", "/v1/transactions:prepare", packet, nil, nil)
			if status != 400 || calls.Load() != 0 {
				t.Fatal("Agent RPC override was accepted", status, calls.Load())
			}
		}
		signedPrepare := proof(identity.ActionTransactionPrepare, op, digest)
		if basePrepareOnly {
			exerciseLostBaseQuote(t, f.a, wire, signedPrepare, proof(identity.ActionTransactionPrepare, "fresh-higher-price", digest), &quoteRPC)
			return "", "", nil, nil
		}
		code, out := post("/v1/transactions:prepare", wire, signedPrepare)
		if code != 200 {
			t.Fatalf("prepare %s %d %s", op, code, out)
		}
		var result evm.PrepareResult
		if e = json.Unmarshal(out, &result); e != nil {
			t.Fatal(e)
		}
		cc, _ := canonical.NewEVMConfirmationCodec()
		conf, e := cc.DecodeConfirmation(result.ConfirmationBody)
		if e != nil {
			t.Fatal(e)
		}
		digest, _ = cc.HashConfirmation(conf)
		return result.RequestID, "/v1/transactions/" + result.RequestID + ":confirm", result.ConfirmationBody, proof(identity.ActionTransactionConfirm, op+"-confirm", digest)
	}
	policyNode := f.b.provider.(taskHost).TaskParticipant()
	// Provision the replacement before the transaction starts. The security
	// boundary under test is the Owner freeze between reserve and FinalGate.
	var replacementDevice pairing.Device
	if fault == "freeze-before-gate" {
		_, fresh := namedNodeFixture(t, core.RoleLocal, "pre-gate-replacement")
		replacementDevice = pairingDevice(t, fresh)
	}
	if fault != "" {
		policyAlg.live = func(ctx context.Context, d m.Descriptor) error {
			if fault == "freeze-before-gate" {
				params, e := policyNode.SignParameters(ctx, d)
				if e != nil {
					return e
				}
				frozen, proof := freezeFixture(t, f, q, replacementDevice)
				code, out := postFreeze(t, f.b, frozen, proof)
				if code != 200 {
					return fmt.Errorf("freeze rejected %d: %s", code, out)
				}
				if _, e = policyNode.FinalGate(ctx, d, params.Input); e == nil {
					t.Error("late gate succeeded after freeze")
				}
				return core.ErrInvalidTransition
			}
			if asyncTimeout {
				ref := job.JobRef{Environment: d.Scope.Environment, Wallet: core.WalletRef{InstanceID: d.Policy.Device.Instance, WalletID: d.Scope.WalletID}, RequestID: d.Scope.Operation.RequestID}
				if err := policyNode.ReconcilePolicyQuota(ctx, ref, nil); !errors.Is(err, core.ErrAuthorizationUnavailable) {
					t.Errorf("live pre-Gate release: %v", err)
				}
				step, stop := context.WithDeadline(ctx, time.Now())
				defer stop()
				<-step.Done()
				return step.Err()
			}
			if fault == "interrupted" {
				return core.ErrInvalidTransition
			}
			params, e := policyNode.SignParameters(ctx, d)
			if e != nil {
				return e
			}
			if fault == "lost-final" || fault == "release-race" {
				var waiting chan error
				if fault == "release-race" {
					waiting = make(chan error, 1)
					ref := job.JobRef{Environment: d.Scope.Environment, Wallet: core.WalletRef{InstanceID: d.Policy.Device.Instance, WalletID: d.Scope.WalletID}, RequestID: d.Scope.Operation.RequestID}
					go func() { waiting <- policyNode.ReconcilePolicyQuota(ctx, ref, nil) }()
				}
				_, err := policyNode.FinalGate(ctx, d, params.Input)
				if waiting != nil {
					if rejected := <-waiting; rejected == nil {
						t.Error("live authorization released while gate could still commit")
					}
				}
				return err
			}
			if fault == "suspended" {
				fields.PolicyVersion = 2
				fields.PreviousPolicyHash = policyHash
				fields.Agent.Status = identity.CredentialSuspended
				next, _, _ := signMPCManifest(t, fields, 44, time.Now().Add(-time.Second), time.Now().Add(3*time.Minute))
				if code, _, out := installMPCPolicy(t, f, f.pair, q.Wallet, 2, next, nil, "suspend-sign-agent"); code != 200 {
					t.Fatalf("suspend %d %s", code, out)
				}
			}
			commit, e := policyNode.FinalGate(ctx, d, params.Input)
			if commit != (mpc.GateCommit{}) {
				return core.ErrAuthorizationDenied
			}
			if e == nil {
				return core.ErrAlreadyExists
			}
			return e
		}
	} else if !production {
		policyAlg.live = func(ctx context.Context, d m.Descriptor) error {
			if d.Scope.Operation.Kind != m.Sign {
				return core.ErrAuthorizationDenied
			}
			params, e := policyNode.SignParameters(ctx, d)
			if e != nil {
				return e
			}
			commit, e := policyNode.FinalGate(ctx, d, params.Input)
			if e != nil || commit.Validate(d, params.Input, time.Now().Add(time.Second)) != nil {
				return e
			}
			if _, e = policyNode.FinalGate(ctx, d, params.Input); e == nil {
				return core.ErrAlreadyExists
			}
			return nil
		}
	}
	if deploy {
		verifyContainerDeployment(t, f, q, cap.ConfigID, backupService, rpc.URL, sim, prepare, post, proof)
		return
	}
	okID, path, body, sig := prepare("signed")
	if basePrepareOnly {
		return
	}
	if asyncTimeout || asyncBaseOriginal || leaseRecovery {
		cfg := *f.a.f
		cfg.cfg.PeerEndpoints = map[string]string{"policy": "https://" + server.Address()}
		db := reopenDrainedWallet(t, f.a, as)
		cfg.keys, e = NewKeyRuntime(db, cfg.cfg.InstanceID, cfg.cfg)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { cfg.keys.Close(context.Background()) })
		prev := f.a
		f.a = startPairingHTTP(t, db, &cfg)
		f.a.pin = prev.pin
		f.a.unsealOperation(t, "reopen-async-signing")
		unlock(f.a, "unlock-async-signing")
		if leaseRecovery {
			f.a.localNode.taskWorker.Close()
			// A's restarted Agent endpoint is used for all subsequent requests.
			f.a.reconnectAgent(prev.agent)
			cc, _ := canonical.NewEVMConfirmationCodec()
			conf, err := cc.DecodeConfirmation(body)
			if err != nil {
				t.Fatal(err)
			}
			ch, _ := cc.HashConfirmation(conf)
			short := mf.agentProof(t, identity.ActionTransactionConfirm, "async-before-lock", ref, ch)
			short.Message.AgentID = fields.Agent.AgentID
			short.Message.Replay.Expiry = identity.MessageTime(time.Now().Add(4 * time.Second).UnixMilli())
			hash, _ := idc.HashAgentRequest(short.Message)
			short.Signature = identity.MessageSignature(ed25519.Sign(key, hash[:]))
			wire, _ := idc.EncodeSignedAgentRequest(short)
			if code, raw := post(path+"-async", body, wire); code != 202 {
				t.Fatal("accept", code, string(raw))
			}
			if err = bf.keys.WalletLocker().Lock(c, core.WalletRef{InstanceID: bf.cfg.InstanceID, WalletID: ref.WalletID}); err != nil {
				t.Fatal(err)
			}
			worker := f.a.localNode.management.TaskParticipant()
			if err = worker.ResumeAsyncMPC(c, conf.Ref); err == nil {
				t.Fatal("signed with B locked")
			}
			queryCodec, _ := canonical.NewQueryCodec()
			wait := evm.QueryBody{Environment: conf.Ref.Environment, Wallet: ref, RequestID: okID, OperationID: "wait-for-owner", Action: identity.ActionTransactionWait, TimeoutSeconds: 2}
			qw, _ := queryCodec.EncodeQuery(wait)
			qh, _ := queryCodec.HashQuery(wait)
			code, reply := f.a.send(t, f.a.agent, "GET", "/v1/transactions/"+okID+"/wait", nil, qw, proof(wait.Action, string(wait.OperationID), qh))
			var result evm.QueryResult
			if code != 200 || json.Unmarshal(reply, &result) != nil || result.Transaction == nil || result.Transaction.NextAction != "owner_unlock_policy_wallet" || result.Transaction.LastBlocked == nil || result.Transaction.ShouldWait == nil || *result.Transaction.ShouldWait {
				t.Fatal("wait for Owner", code, string(reply))
			}
			unlock(f.b, "unlock-for-renewal")
			time.Sleep(time.Until(time.UnixMilli(int64(short.Message.Replay.Expiry))))
			if code, raw := post(path+"-async", body, proof(identity.ActionTransactionConfirm, "renew-async", ch)); code != 202 {
				t.Fatal("renew", code, string(raw))
			}
			if err = worker.ResumeAsyncMPC(c, conf.Ref); err != nil {
				t.Fatal("sign renewed confirmation", err)
			}
			cp := storedCommitment(t, db, ref, okID)
			ph, _ := canonical.NewEVMPlanCodec()
			expected, _ := ph.HashPlan(conf.Plan)
			if cp.PlanHash != expected {
				t.Fatal("signed a different plan")
			}
			return
		}
		if asyncTimeout {
			exerciseAsyncTimeout(t, f, body, sig, policyAlg)
			return
		}
		f.a.reconnectAgent(prev.agent)
		as, af = db, &cfg
	}
	if isPolicyCrashChild() {
		writePolicyCrashRef(t, job.JobRef{Wallet: core.WalletRef{InstanceID: bf.cfg.InstanceID, WalletID: q.Wallet.WalletID}, Environment: q.Pair.Environment, RequestID: okID})
	}
	var oldSnapshot string
	if authorityDrill {
		snapshot, e := bs.Backup(c)
		if e != nil {
			t.Fatal(e)
		}
		oldSnapshot = filepath.Join(filepath.Dir(bf.cfg.DataDirectory), "snapshots", string(snapshot), localfs.DatabaseFileName)
	}
	if opsDrill {
		exerciseWalletIsolation(t, f, ref, swapPolicyChain, func() {
			if e := server.Close(c); e != nil {
				t.Fatal(e)
			}
		}, func() {
			code, raw := post(path, body, sig)
			if code == 200 && strings.Contains(string(raw), `"authorization_status":"EXPOSED"`) {
				t.Fatal("offline W1 signed")
			}
			if e := as.WithinTransaction(c, func(tx storage.TxPorts) error {
				_, e := tx.MPCSessions().Commitment(tx.Context(), ref, okID)
				if !errors.Is(e, core.ErrNotFound) {
					return core.ErrInvalidTransition
				}
				return nil
			}); e != nil {
				t.Fatal(e)
			}
		})
		return
	}
	var first, agentOriginal []byte
	if asyncBaseOriginal {
		code, first, agentOriginal = confirmBaseOriginal(t, f, okID, body, sig, proof)
	} else {
		code, first = post(path, body, sig)
	}
	if completion != nil {
		completion.resultOffline.Store(false)
	}
	if basePolicy != "" {
		bRef := job.JobRef{Environment: q.Pair.Environment, Wallet: core.WalletRef{InstanceID: bf.cfg.InstanceID, WalletID: q.Wallet.WalletID}, RequestID: okID}
		if basePolicy != "hard-cap" && quoteRPC.policyCalls.Load() == 0 {
			t.Fatalf("no B RPC traffic: %d %s", code, first)
		}
		err := bs.WithinTransaction(c, func(tx storage.TxPorts) error {
			entry, err := tx.Quota().Get(tx.Context(), bRef)
			if basePolicy == "missing" || basePolicy == "excess" || basePolicy == "hard-cap" {
				if !errors.Is(err, core.ErrNotFound) || strings.Contains(string(first), `"authorization_status":"EXPOSED"`) {
					t.Fatalf("rejected request left a grant: %v %s", err, first)
				}
				return nil
			}
			if err != nil {
				return err
			}
			if entry.State != quota.Exposed || entry.Slot.Nonce != 9 || entry.EVM.MaximumGasCost != apiAmount(t, "30000000000000") || entry.EVM.NativeValue != apiAmount(t, "50000000000000000") {
				t.Fatalf("incorrect Base reservation %+v", entry)
			}
			return tx.Quota().Verify(tx.Context(), bRef)
		})
		if err != nil {
			t.Fatalf("Base admission: %v %d %s", err, code, first)
		}
		if !baseSettlement && !lostCompletion {
			return
		}
	}
	if fault != "" {
		if code != 200 || !strings.Contains(string(first), `"authorization_status":"UNKNOWN"`) || policyAlg.n.Load() != 1 || localAlg.n.Load() > 1 {
			t.Fatalf("fault %s %d local=%d policy=%d %s", fault, code, localAlg.n.Load(), policyAlg.n.Load(), first)
		}
		ref := job.JobRef{Environment: q.Pair.Environment, Wallet: core.WalletRef{InstanceID: bf.cfg.InstanceID, WalletID: q.Wallet.WalletID}, RequestID: okID}
		if fault == "freeze-before-gate" {
			before := readPolicySignLedger(t, bs, ref)
			if before.Gate || before.State != quota.Reserved {
				t.Fatal("unexpected frozen state", before)
			}
			if e := policyNode.ReconcilePolicyQuota(c, ref, nil); e != nil {
				t.Fatal(e)
			}
			after := readPolicySignLedger(t, bs, ref)
			if after.Gate || after.State != quota.Released {
				t.Fatal("pre-Gate reservation not released", after)
			}
			return
		}
		localRef := core.WalletRef{InstanceID: af.cfg.InstanceID, WalletID: q.Wallet.WalletID}
		if e = as.WithinTransaction(c, func(tx storage.TxPorts) error {
			_, e := tx.MPCSessions().Commitment(tx.Context(), localRef, okID)
			if !errors.Is(e, core.ErrNotFound) {
				t.Fatal("local kept a signature checkpoint", e)
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
		if fault == "orphan-evidence" {
			if err := policyNode.ReconcilePolicyQuota(c, ref, nil); err == nil {
				t.Fatal("signed gate evidence allowed an unsigned release")
			}
			if err := bs.WithinTransaction(c, func(tx storage.TxPorts) error {
				entry, e := tx.Quota().Get(tx.Context(), ref)
				if e != nil {
					return e
				}
				if entry.State != quota.Reserved {
					return core.ErrInvalidTransition
				}
				_, e = tx.Journal().Get(tx.Context(), audit.Chain{Environment: ref.Environment, Wallet: ref.Wallet, Actor: core.RolePolicy}, quota.EventID(ref, "gate"))
				return e
			}); err != nil {
				t.Fatal(err)
			}
			return
		}
		before := readPolicySignLedger(t, bs, ref)
		if fault == "lost-final" {
			rejectUncertainRenewal(t, f, q, cap.ConfigID)
		}
		locked := fault == "unknown" || fault == "lost-final" || fault == "release-race"
		if locked {
			if err := f.a.localNode.management.TaskParticipant().MirrorExposure(c, job.JobRef{Wallet: localRef, Environment: q.Pair.Environment, RequestID: okID}); err != nil {
				t.Fatal("missing independent exposure evidence for lost result", err)
			}
			if before.State != quota.Exposed || !before.Gate {
				t.Fatalf("unknown commit did not stay locked: %+v", before)
			}
		} else if before.State != quota.Reserved || before.Gate {
			t.Fatalf("rolled-back gate left %s gate=%v", before.State, before.Gate)
		}
		localN, policyN := localAlg.n.Load(), policyAlg.n.Load()
		code, replay := post(path, body, sig)
		after := readPolicySignLedger(t, bs, ref)
		retryStatus := strings.Contains(string(replay), `"authorization_status":"UNKNOWN"`)
		if fault == "suspended" {
			retryStatus = retryStatus || strings.Contains(string(replay), `"authorization_status":"NOT_AUTHORIZED"`)
		}
		if code != 200 || !retryStatus || localAlg.n.Load() != localN || policyAlg.n.Load() != policyN || after != before {
			t.Fatalf("retry %s %d local=%d policy=%d before=%+v after=%+v %s", fault, code, localAlg.n.Load(), policyAlg.n.Load(), before, after, replay)
		}
		if !locked {
			for i := 0; i < 2; i++ {
				if err := policyNode.ReconcilePolicyQuota(c, ref, nil); err != nil {
					t.Fatal("pre-gate release", err)
				}
			}
			aRef := ref
			aRef.Wallet = localRef
			if staleDelivery {
				checkBlockedReleaseDelivery(t, f, bs, ref, aRef)
				return
			}
			if err := f.a.localNode.management.TaskParticipant().SyncQuotaDecision(c, aRef); err != nil {
				t.Fatal("A receiving released reservation", err)
			}
			if err := as.WithinTransaction(c, func(tx storage.TxPorts) error {
				l, e := tx.Nonces().Get(tx.Context(), evm.NonceLeaseRef{Wallet: aRef.Wallet, RequestID: aRef.RequestID})
				if e != nil {
					return e
				}
				slot, e := tx.Nonces().Slot(tx.Context(), l.Account, l.Nonce)
				if e != nil {
					return e
				}
				if slot.State != evm.NonceReusable {
					return core.ErrInvalidTransition
				}
				return nil
			}); err != nil {
				t.Fatal("released nonce cannot be reused", err)
			}
			end := readPolicySignLedger(t, bs, ref)
			if end.State != quota.Released || end.Gate || end.JournalSeq != before.JournalSeq+1 {
				t.Fatal("release", end)
			}
		} else if err := policyNode.ReconcilePolicyQuota(c, ref, nil); err == nil || readPolicySignLedger(t, bs, ref).State != quota.Exposed {
			t.Fatal("unknown gate released")
		}

		return
	}
	if lost {
		if strings.Contains(string(first), `"authorization_status":"EXPOSED"`) {
			t.Fatal("lost result was advertised")
		}
		requestRef := job.JobRef{Wallet: ref, Environment: q.Pair.Environment, RequestID: okID}
		originalPlan, e := localNodePlanForReconnect(c, as, requestRef)
		if e != nil {
			t.Fatal(e)
		}
		nonce, _ := originalPlan.Parameters().Nonce.Uint64()
		if nonce != 9 || originalPlan.Value() != apiAmount(t, "50000000000000000") {
			t.Fatal("incorrect W1 original plan", nonce)
		}
		originalSession, e := f.a.provider.(taskHost).TaskParticipant().SignDescriptor(c, okID)
		if e != nil {
			t.Fatal(e)
		}
		if drainDrill {
			var drained <-chan struct{}
			select {
			case drained = <-drainStarted:
			default:
				t.Fatal("never reached shutdown boundary")
			}
			select {
			case <-drained:
			case <-time.After(10 * time.Second):
				t.Fatal("in-flight W1 did not drain")
			}
		}
		// Tear down both key runtimes. Only the original SQLite stores survive.
		deadline := time.Now().Add(10 * time.Second)
		for {
			e := bs.WithinTransaction(c, func(tx storage.TxPorts) error {
				_, x := tx.Peering().Get(tx.Context(), bf.cfg.InstanceID, peering.ResultDelivery, okID)
				return x
			})
			if e == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("missing policy ciphertext", e)
			}
			time.Sleep(30 * time.Millisecond)
		}
		policyRef := requestRef
		policyRef.Wallet.InstanceID = bf.cfg.InstanceID
		beforeFetch := readPolicySignLedger(t, bs, policyRef)
		if beforeFetch.Entries != 1 || beforeFetch.Nonce != 9 || beforeFetch.State != quota.Exposed || beforeFetch.Principal != originalPlan.Value() || !beforeFetch.Gate {
			t.Fatal("wrong exposure before result fetch", beforeFetch)
		}
		if sweep != nil {
			sweep.capture(t, "before-restart", f, okID, as, bs)
			endReadA()
			endReadB()
		}
		if e = server.Close(c); e != nil {
			t.Fatal(e)
		}
		if drainDrill || sweep != nil {
			as = reopenDrainedWallet(t, f.a, as)
			bs = reopenDrainedWallet(t, f.b, bs)
			if sweep != nil {
				retainCanaryWAL(t, af.cfg.DataDirectory)
				retainCanaryWAL(t, bf.cfg.DataDirectory)
			}
		}
		restart := func(h *pairingHTTP, store storage.UnitOfWork) *pairingHTTP {
			if h.localNode != nil {
				h.localNode.Close()
			} else {
				h.policyNode.Close()
			}
			if err := h.f.keys.Close(c); err != nil {
				t.Fatal(err)
			}
			next := *h.f
			next.keys, e = NewKeyRuntime(store, next.cfg.InstanceID, next.cfg)
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { next.keys.Close(context.Background()) })
			fresh := startPairingHTTP(t, store, &next)
			fresh.pin = h.pin
			fresh.unsealOperation(t, "unseal-result-restart")
			return fresh
		}
		f.b = restart(f.b, bs)
		f.a = restart(f.a, as)
		af, bf = f.a.f, f.b.f
		unlock(f.a, "resume-result-lease")
		handler, err := newWalletTaskTransport(bs, f.b.provider.(taskHost), bf.cfg, f.b.provider.(taskHost).TaskParticipant().Keygen())
		if err != nil {
			t.Fatal(err)
		}
		again, err := peertls.StartWithMPC(c, "127.0.0.1:0", f.b.provider, pc, idc, handler)
		if err != nil {
			t.Fatal(err)
		}
		defer again.Close(c)
		resultPeer = again
		client, err := transport.NewSigningClient(map[string]string{"policy": "https://" + again.Address()}, f.a.provider, pc, idc)
		if err != nil {
			t.Fatal(err)
		}
		restored := &recoveryTestClient{SigningClient: client}
		restored.loseAck.Store(true)
		if err = f.a.localNode.management.InstallPeerCaller(restored); err != nil {
			t.Fatal(err)
		}
		node := f.a.localNode.management.TaskParticipant()
		restored.tamper.Store(true)
		if err = node.RecoverSign(c, requestRef); err == nil || restored.tamper.Load() {
			t.Fatal("forged response accepted or fetch missing", err)
		}
		if err = as.WithinTransaction(c, func(tx storage.TxPorts) error {
			_, e := tx.MPCSessions().Commitment(tx.Context(), ref, okID)
			if !errors.Is(e, core.ErrNotFound) {
				return core.ErrInvalidTransition
			}
			return nil
		}); err != nil {
			t.Fatal("forged response published a result", err)
		}
		rows, _, err := node.PendingResults(c, "", 32)
		if err != nil || len(rows) != 1 || rows[0] != requestRef {
			t.Fatal("missing durable obligation", rows, err)
		}
		call, cancel := context.WithTimeout(c, 150*time.Second)
		stopped := make(chan struct{})
		registry, err := workers.Start(call, as, af.cfg.InstanceID, 1, workers.SigningResults(node))
		if err != nil {
			t.Fatal(err)
		}
		go func() { defer close(stopped); <-call.Done(); registry.Close() }()
		for {
			err = as.WithinTransaction(c, func(tx storage.TxPorts) error {
				_, x := tx.Peering().Get(tx.Context(), af.cfg.InstanceID, peering.ResultReceived, okID)
				return x
			})
			if err == nil {
				break
			}
			if call.Err() != nil {
				cancel()
				<-stopped
				t.Fatal("result worker", err)
			}
			time.Sleep(100 * time.Millisecond)
		}
		cancel()
		<-stopped
		// The old UNKNOWN attempt remains immutable. The dual signed delivery
		// now permits a different request to acquire this wallet's key slot.
		stopTrial := errors.New("rollback provisional slot probe")
		err = as.WithinTransaction(c, func(tx storage.TxPorts) error {
			call := tx.Context()
			cp, e := tx.MPCSessions().Commitment(call, ref, okID)
			if e != nil {
				return e
			}
			old, e := tx.MPCSessions().Get(call, cp.SessionID)
			if e != nil {
				return e
			}
			if old.Record.State != m.Unknown {
				return core.ErrInvalidTransition
			}
			other := old.Record.Descriptor
			other.Scope.SessionID = strings.Repeat("b", 64)
			other.Scope.Operation.RequestID = "next-sign"
			_, e = tx.MPCSessions().Create(call, other, other.ExpiresAt)
			if e != nil {
				return e
			}
			return stopTrial
		})
		if !errors.Is(err, stopTrial) {
			t.Fatal("recovered key slot still fenced", err)
		}
		afterFetch := readPolicySignLedger(t, bs, policyRef)
		if afterFetch.Entries != beforeFetch.Entries || afterFetch.State != beforeFetch.State ||
			afterFetch.Principal != beforeFetch.Principal || afterFetch.Gas != beforeFetch.Gas ||
			afterFetch.Receipt != beforeFetch.Receipt || !afterFetch.Gate || afterFetch.Nonce != beforeFetch.Nonce {
			t.Fatal("result fetch changed the original exposure", beforeFetch, afterFetch)
		}
		if cp := storedCommitment(t, as, ref, okID); cp.SessionID != originalSession.Scope.SessionID || cp.RequestID != okID {
			t.Fatal("reconnect changed original request or session")
		}
		if restored.loseAck.Load() {
			t.Fatal("ack loss not exercised")
		}
		code, first = post(path, body, sig)
	}
	if !asyncBaseOriginal {
		var firstResult struct {
			State  string
			Status string `json:"authorization_status"`
			Error  *struct{ Code string }
		}
		if err := json.Unmarshal(first, &firstResult); err != nil {
			t.Fatal(err)
		}
		if code != 200 {
			t.Fatal("confirmation response", code)
		}
		if production {
			if firstResult.Status != "EXPOSED" || firstResult.State != "SIGNED" || firstResult.Error != nil {
				t.Fatalf("published confirmation: state=%s authorization=%s error=%v", firstResult.State, firstResult.Status, firstResult.Error)
			}
		} else {
			// The one-socket fixture commits the Gate but intentionally emits
			// no signature. Neither the first reply nor a replay can offer one.
			if firstResult.Status != "UNKNOWN" || firstResult.State != "AGENT_CONFIRMED" || firstResult.Error == nil || firstResult.Error.Code != "SIGNING_UNCERTAIN" || localAlg.n.Load() != 1 || policyAlg.n.Load() != 1 {
				t.Fatalf("checkpoint-missing confirmation: state=%s authorization=%s error=%v", firstResult.State, firstResult.Status, firstResult.Error)
			}
		}
	}

	if rateDrill {
		ref := job.JobRef{Environment: q.Pair.Environment, Wallet: core.WalletRef{InstanceID: bf.cfg.InstanceID, WalletID: q.Wallet.WalletID}, RequestID: okID}
		before := readPolicySignLedger(t, bs, ref)
		local := core.WalletRef{InstanceID: af.cfg.InstanceID, WalletID: q.Wallet.WalletID}
		commit := storedCommitment(t, as, local, okID)
		if before.State != quota.Exposed || before.Entries != 1 || before.Nonce != 9 || before.Principal != apiAmount(t, "50000000000000000") || before.Gas != apiAmount(t, "42000") {
			t.Fatal("incorrect Nonce 9 exposure", before)
		}
		code, reply := post(path, body, sig)
		if code != 429 || !strings.Contains(string(reply), "RESOURCE_LIMITED") {
			t.Fatal("same-window retry", code, string(reply))
		}
		admissionMS.Add(1000)
		code, reply = post(path, body, sig)
		if code != 200 || !bytes.Equal(reply, first) {
			t.Fatal("original retry", code, string(reply))
		}
		// A cached success is still bound to every field of the signed Plan.
		admissionMS.Add(1000)
		code, reply = post(path, changedW1Confirmation(t, body), sig)
		if code != http.StatusUnauthorized || !bytes.Contains(reply, []byte(`"code":"AUTHENTICATION_FAILED"`)) {
			t.Fatal("altered R9 confirmation", code, string(reply))
		}
		if got := readPolicySignLedger(t, bs, ref); got != before || storedCommitment(t, as, local, okID) != commit {
			t.Fatal("retry changed original quota or signature")
		}
		assertW1Telemetry(t, f, okID, operationLogs.String(), body, sig)
		return
	}
	if production {
		localRef := core.WalletRef{InstanceID: af.cfg.InstanceID, WalletID: q.Wallet.WalletID}
		policyRef := core.WalletRef{InstanceID: bf.cfg.InstanceID, WalletID: q.Wallet.WalletID}
		commitment := storedCommitment(t, as, localRef, okID)
		if e = bs.WithinTransaction(c, func(tx storage.TxPorts) error {
			_, e := tx.MPCSessions().Commitment(tx.Context(), policyRef, okID)
			if !errors.Is(e, core.ErrNotFound) {
				t.Fatal("policy published signature metadata", e)
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
		localNode := f.a.localNode.management.TaskParticipant()
		opened, e := localNode.OpenSignature(c, localRef, okID)
		if e != nil {
			t.Fatal(e)
		}
		if opened.PlanHash != commitment.PlanHash || opened.Hash() == [32]byte{} {
			t.Fatal("opened checkpoint does not match its commitment")
		}
		if bytes.Contains(first, opened.Signature[:]) || bytes.Contains(first, []byte(base64.StdEncoding.EncodeToString(opened.Signature[:]))) {
			t.Fatal("confirm response published the signature")
		}
		assertNoPlainSignature(t, af.cfg.DataDirectory, opened.Signature)
		assertNoPlainSignature(t, bf.cfg.DataDirectory, opened.Signature)
		if e = af.keys.WalletLocker().Lock(c, localRef); e != nil {
			t.Fatal(e)
		}
		if _, e = localNode.OpenSignature(c, localRef, okID); e == nil {
			t.Fatal("locked wallet recovered the signature")
		}
		unlock(f.a, "reopen-sign-session")
		reopened, e := localNode.OpenSignature(c, localRef, okID)
		if e != nil || reopened.Signature != opened.Signature || reopened.PublicKey != opened.PublicKey || reopened.SigningDigest != opened.SigningDigest {
			t.Fatal("re-unlock did not recover the sealed signature", e)
		}
		if sweep != nil {
			sweep.signature(t, opened.Signature[:])
		}
		clear(opened.Signature[:])
		clear(reopened.Signature[:])
		expectedSender, err := evm.ParseCanonicalAddress(derived.Address)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := localNode.SignedPayload(c, localRef, okID)
		if err != nil || payload.Plan().Parameters().From != expectedSender {
			t.Fatalf("verified MPC payload: %v", err)
		}
		wire, err := payload.RawSignedBytes()
		if err != nil || len(wire) == 0 || wire[0] != 2 {
			t.Fatal("missing signed type-2 bytes", err)
		}
		if asyncBaseOriginal && !bytes.Equal(wire, agentOriginal) {
			t.Fatal("Base Agent payload differs from the original verified transaction")
		}
		requestRef := job.JobRef{Environment: q.Pair.Environment, Wallet: localRef, RequestID: okID}
		// A signed payload can reach the Agent before the receipt worker mirrors
		// B's exposure. Exercise the public speedup route with that ordering.
		if !variantRun || variantKind != "settle-speedup" {
			for i := 0; i < 2; i++ {
				if err := localNode.MirrorExposure(c, job.JobRef{Wallet: localRef, RequestID: okID, Environment: q.Pair.Environment}); err != nil {
					t.Fatal("mirror signed exposure and audit", err)
				}
			}
			if err := localNode.RecoverSign(c, job.JobRef{Wallet: localRef, RequestID: okID, Environment: q.Pair.Environment}); err != nil {
				t.Fatal("authenticated receipt acknowledgement", err)
			}
			if err := localNode.RecoverSign(c, job.JobRef{Wallet: localRef, RequestID: okID, Environment: q.Pair.Environment}); err != nil {
				t.Fatal("duplicate acknowledgement", err)
			}
		}

		if sweep != nil {
			sweep.capture(t, "after-restart", f, okID, as, bs)
			sweep.finish(t, wire)
			return
		}

		if authorityDrill {
			var beforeGate string
			if reservedSnapshot != nil {
				select {
				case beforeGate = <-reservedSnapshot:
				default:
					t.Fatal("missing snapshot at original reservation")
				}
				if beforeGate == "" {
					t.Fatal("old reservation was not backed up")
				}
			}
			exerciseAuthorityRestart(t, f, q, requestRef, wire, server, oldSnapshot, beforeGate, sim, rpc.URL, unlock, prepare, post, lostAuditAck)
			return
		}
		if refreshAccounting {
			bRef := requestRef
			bRef.Wallet.InstanceID = bf.cfg.InstanceID
			type preserved struct {
				entry quota.Entry
				slot  evm.NonceSlot
			}
			snapshot := func() preserved {
				var entry quota.Entry
				var slot evm.NonceSlot
				if e := bs.WithinTransaction(c, func(tx storage.TxPorts) error { var x error; entry, x = tx.Quota().Get(tx.Context(), bRef); return x }); e != nil {
					t.Fatal(e)
				}
				if e := as.WithinTransaction(c, func(tx storage.TxPorts) error {
					l, x := tx.Nonces().Get(tx.Context(), evm.NonceLeaseRef{Wallet: requestRef.Wallet, RequestID: okID})
					if x != nil {
						return x
					}
					slot, x = tx.Nonces().Slot(tx.Context(), l.Account, l.Nonce)
					return x
				}); e != nil {
					t.Fatal(e)
				}
				if entry.State != quota.Exposed || entry.Slot.Nonce != 9 {
					t.Fatal("missing live Nonce 9 exposure", entry.State, entry.Slot.Nonce)
				}
				return preserved{entry, slot}
			}
			before := snapshot()
			if bindingRenewal {
				q.Wallet = renewTestBinding(t, f, q, cap.ConfigID, "renew-outstanding")
				if !reflect.DeepEqual(before, snapshot()) {
					t.Fatal("renewal changed the original exposure or nonce")
				}
				for _, node := range []*pairingHTTP{f.a, f.b} {
					unlock(node, "renewed-spend-lease")
				}
				if err := f.a.localNode.management.TaskParticipant().EnsurePolicyCurrent(c, f.pair, q.Wallet.WalletID, "policy"); err != nil {
					t.Fatal(err)
				}
				transferAmount = "10000000000000000"
				next, path, body, sig := prepare("next-payment")
				status, out := post(path, body, sig)
				if status != 200 {
					t.Fatalf("next payment: %d %s", status, out)
				}
				nextPayload, err := localNode.SignedPayload(c, localRef, next)
				if err != nil || nextPayload.Plan().Parameters().From != expectedSender {
					t.Fatalf("next signature: %v %s", err, out)
				}
				if !reflect.DeepEqual(before, snapshot()) {
					t.Fatal("next transaction changed outstanding R9")
				}
				return
			}
			if remote != nil {
				remote.generations(t, f, q, creation)
				if !reflect.DeepEqual(snapshot(), before) {
					t.Fatal("exposure changed before replacement")
				}
				// Restoring from the lost disk is a new operation after the three generations.
				// B must be unsealed for its share and S for the new backup receipts.
				f.b.unsealOperation(t, "unseal-policy-for-remote-restore")
				remote.unsealService(t)
				replaceCreatedWallet(t, f, q, remote)
				if e := bs.WithinTransaction(c, func(tx storage.TxPorts) error {
					after, e := tx.Quota().Get(tx.Context(), bRef)
					if e != nil {
						return e
					}
					if !reflect.DeepEqual(after, before.entry) {
						return core.ErrScopeMismatch
					}
					return tx.Quota().Verify(tx.Context(), bRef)
				}); e != nil {
					t.Fatal("old signed 0.05 ETH/nonce 9 exposure changed", e)
				}
				return
			}
			if asyncRecovery {
				fresh, x := replaceCreatedWallet(t, f, q, nil)
				exerciseRecoveredOriginal(t, fresh, x, bRef, sim, rpc.URL, wire)
				return
			}
			if cancelRecovery {
				evidence := captureOriginalA(t, f.a, requestRef)
				fresh, x := replaceCreatedWallet(t, f, q, nil, originalWins)
				exerciseRecoveryCancel(t, fresh, x, sim, rpc.URL, wire, originalWins, evidence, fault)
				return
			}
			if deviceRecovery {
				_, newLocal := namedNodeFixture(t, core.RoleLocal, "lost-a-replacement")
				freeze, frProof := freezeFixture(t, f, q, pairingDevice(t, newLocal))
				if code, out := postFreeze(t, f.b, freeze, frProof); code != 200 {
					t.Fatal(code, string(out))
				}
				// A is still powered on, with its old credentials, and initiates a
				// new connection to B after the Owner froze this wallet.
				if e := f.a.localNode.management.TaskParticipant().EnsurePolicyCurrent(c, f.pair, q.Wallet.WalletID, "policy"); e == nil {
					t.Fatal("old Local reconnected to frozen W1")
				}
				req := peering.Command{Action: peering.RecoveryRisks, Environment: q.Pair.Environment, Instance: bf.cfg.InstanceID, PairingID: f.pair, WalletID: q.Wallet.WalletID, Version: q.Wallet.Version, OperationID: "read-old-nonce", Payload: []byte(freeze.ID)}
				body, e := pc.EncodePeerCommand(req)
				if e != nil {
					t.Fatal(e)
				}
				hash, _ := pc.HashPeerCommand(req)
				own := pairingProofIssued(t, bs, bf, "mpc.recovery.risks", string(req.OperationID), hash, time.Now().Add(-time.Second), identity.MessageResource{Kind: identity.ResourceWallet, InstanceID: req.Instance, WalletID: req.WalletID})
				code, out := f.b.call(t, f.b.client, "POST", "/v1/admin/peer-control", body, own, "")
				var result peering.Result
				var report struct {
					Groups []struct {
						Nonce    uint64
						Sender   string
						AtRisk   bool `json:"at_risk"`
						Versions []struct {
							State  string
							Amount string `json:"native_value"`
							TxHash string `json:"tx_hash"`
						}
					}
				}
				if code != 200 || json.Unmarshal(out, &result) != nil || json.Unmarshal(result.Payload, &report) != nil || len(report.Groups) != 1 {
					t.Fatal("risk report", code, string(out))
				}
				g := report.Groups[0]
				if g.Nonce != 9 || !g.AtRisk || len(g.Versions) != 1 || g.Versions[0].State != string(quota.Exposed) || g.Versions[0].Amount != "50000000000000000" || !reflect.DeepEqual(before, snapshot()) {
					t.Fatal("lost or misclassified exposure", g)
				}
				return
			}
			creator := creationEndpoint(t, f, a, b, nil)
			current := identity.MessageDigest(cap.ConfigID)
			for i, label := range []string{"ledger-F1", "ledger-historical"} {
				for _, h := range []*pairingHTTP{f.a, f.b} {
					unlockActiveTestWallet(t, h, q, current, "lease-"+label)
				}
				id := approveRefresh(t, f, q, current, cap.ConfigID, label)
				if e := creator.RunRefresh(c, id); e != nil {
					t.Fatal(label, e)
				}
				if !reflect.DeepEqual(before, snapshot()) {
					t.Fatal("ledger or physical nonce changed", label)
				}
				if e := bs.WithinTransaction(c, func(tx storage.TxPorts) error {
					mat, x := tx.MPCConfigs().Active(tx.Context(), bRef.Wallet)
					if x != nil {
						return x
					}
					if mat.Config == current || mat.Config == cap.ConfigID {
						return core.ErrScopeMismatch
					}
					current = mat.Config
					return nil
				}); e != nil {
					t.Fatal(i, e)
				}
			}
			return
		}
		if variantRun {
			if basePolicy == "final-original" {
				// The second signed fee cap rises but its current L1 estimate falls.
				policyQuote.l1.Store(1000000000000)
			}
			cc, _ := canonical.NewEVMConfirmationCodec()
			original, e := cc.DecodeConfirmation(body)
			if e != nil {
				t.Fatal(e)
			}
			exerciseMPCVariant(t, f, variantKind, original, commitment.PlanHash, wire, proof, post, policyNode, sim, af.cfg.EVMRPCProfiles[0])
			return
		}
		if err := resultPeer.Close(c); err != nil {
			t.Fatal(err)
		}
		readCodec, _ := canonical.NewPayloadReadCodec()
		readBody := evm.PayloadReadBody{Ref: requestRef, OperationID: "fetch-original", PlanHash: commitment.PlanHash}
		readWire, _ := readCodec.EncodePayloadRead(readBody)
		readHash, _ := readCodec.HashPayloadRead(readBody)
		readProof := proof(identity.ActionTransactionSignedPayload, string(readBody.OperationID), readHash)
		wantHash, _ := payload.ExpectedTxHash().Hex()
		for i := 0; i < 2; i++ {
			code, answer := f.a.send(t, f.a.agent, "GET", "/v1/transactions/"+okID+"/signed-payload", nil, readWire, readProof)
			var result struct {
				Hash string `json:"transaction_hash"`
				Raw  string `json:"raw_signed_transaction"`
			}
			if code != 200 || json.Unmarshal(answer, &result) != nil || result.Hash != wantHash || result.Raw != "0x"+hex.EncodeToString(wire) {
				t.Fatalf("signed payload status=%d matches=%v", code, result.Hash == wantHash)
			}
		}
		wrongRead := readBody
		wrongRead.OperationID = "wrong-plan-payload"
		wrongRead.PlanHash[0] ^= 1
		badBody, _ := readCodec.EncodePayloadRead(wrongRead)
		badHash, _ := readCodec.HashPayloadRead(wrongRead)
		if code, _ := f.a.send(t, f.a.agent, "GET", "/v1/transactions/"+okID+"/signed-payload", nil, badBody, proof(identity.ActionTransactionSignedPayload, string(wrongRead.OperationID), badHash)); code == 200 {
			t.Fatal("cross-plan payload returned")
		}
		queryCodec, _ := canonical.NewQueryCodec()
		var view evm.TransactionView
		for _, act := range []identity.APIAction{identity.ActionTransactionRead, identity.ActionTransactionWait, identity.ActionEventsRead} {
			qb := evm.QueryBody{Action: act, Environment: q.Pair.Environment, Wallet: localRef, RequestID: okID, OperationID: core.OperationID("inspect-" + string(act))}
			endpoint := "/v1/transactions/" + okID
			if act == identity.ActionTransactionWait {
				qb.TimeoutSeconds = 1
				endpoint += "/wait"
			}
			if act == identity.ActionEventsRead {
				qb.RequestID = ""
				qb.Limit = 50
				endpoint = "/v1/events"
			}
			qw, _ := queryCodec.EncodeQuery(qb)
			qh, _ := queryCodec.HashQuery(qb)
			status, answer := f.a.send(t, f.a.agent, "GET", endpoint, nil, qw, proof(act, string(qb.OperationID), qh))
			var result evm.QueryResult
			if status != 200 || json.Unmarshal(answer, &result) != nil {
				t.Fatalf("query %s: %d %s", act, status, answer)
			}
			if act == identity.ActionEventsRead {
				found := false
				mirrors := 0
				for _, v := range result.Events {
					if v.RequestID == okID && v.Kind == "EXPOSURE_MIRRORED" {
						mirrors++
					}
					if v.RequestID == okID && v.Kind == "SIGNED" {
						found = true
					}
				}
				if !found || mirrors != 1 {
					t.Fatalf("missing signed or unique mirror event %+v", result.Events)
				}
			} else {
				if result.Transaction == nil || result.Transaction.State != "SIGNED" || result.Transaction.TransactionHash != wantHash {
					t.Fatalf("wrong result %+v", result.Transaction)
				}
				view = *result.Transaction
				if fault == "settle-success" && (view.MPCSigningMS == nil || view.PolicySigningMS == nil || view.ConfirmationToPayloadMS == nil || view.ReservedFeeWei == "") {
					t.Fatalf("missing dual-node signing evidence: %+v", view)
				}
			}
		}
		bc, _ := canonical.NewBroadcastReportCodec()
		report := evm.BroadcastReport{Ref: requestRef, ReportID: "client-report", PlanHash: commitment.PlanHash, Generation: view.Generation, SigningAttemptID: view.Attempt, Outcome: evm.BroadcastFailed, Failure: evm.BroadcastTransportFailure}
		rw, _ := bc.EncodeBroadcastReport(report)
		rh, _ := bc.HashBroadcastReport(report)
		status, answer := post("/v1/transactions/"+okID+":report-broadcast", rw, proof(identity.ActionTransactionReportBroadcast, report.ReportID, identity.MessageDigest(rh)))
		if status != 200 {
			t.Fatalf("broadcast observation %d %s", status, answer)
		}
		if settlement {
			bRef := requestRef
			bRef.Wallet.InstanceID = bf.cfg.InstanceID
			verify, closeReader, err := newEVMChainEvidence(c, bf.cfg.EVMRPCProfiles[0])
			if err != nil {
				t.Fatal(err)
			}
			defer closeReader()
			readers := map[chain.Selection]evmport.ChainEvidenceVerifier{rule.Selection: verify}
			clientBroadcastRaw(t, rpc.URL, "0x"+hex.EncodeToString(wire))
			var signed types.Transaction
			if err = signed.UnmarshalBinary(wire); err != nil {
				t.Fatal(err)
			}
			if reorgDrill {
				if signed.Nonce() != 9 || signed.Value().String() != "50000000000000000" {
					t.Fatal("incorrect W1 fixture")
				}
				before := readPolicySignLedger(t, bs, bRef)
				observe := func(state evm.EvidenceState, reason evm.EvidenceReason) [32]byte {
					t.Helper()
					if e := policyNode.ReconcilePolicyQuota(c, bRef, readers); !errors.Is(e, core.ErrAuthorizationUnavailable) {
						t.Fatal("nonfinal poll", e)
					}
					pollErr := policyNode.PollPolicyQuota(c, bRef, readers)
					if reason == evm.ReasonUnavailable {
						if !errors.Is(pollErr, core.ErrAuthorizationUnavailable) {
							t.Fatalf("unavailable RPC must back off: %v", pollErr)
						}
					} else if pollErr != nil {
						t.Fatalf("normal chain progress must keep polling: %v", pollErr)
					}
					var block [32]byte
					if e := bs.WithinTransaction(c, func(tx storage.TxPorts) error {
						v, e := tx.Quota().MPCObservation(tx.Context(), bRef)
						if e != nil {
							return e
						}
						if v.State != state || reason != "" && v.Reason != reason || v.Slot.Nonce != 9 {
							return core.ErrScopeMismatch
						}
						block = v.ReceiptBlock.Hash
						return nil
					}); e != nil {
						t.Fatal("wrong observation", state, e)
					}
					if after := readPolicySignLedger(t, bs, bRef); after != before {
						t.Fatal("changed gate, audit, quota or journal before finality")
					}
					return block
				}
				timeoutRPC.Store(true)
				observe(evm.EvidenceUnknown, evm.ReasonUnavailable)
				timeoutRPC.Store(false)
				sim.set(nil, 0)
				observe(evm.EvidenceUnknown, evm.ReasonNotObserved)
				sim.set(&signed, 2)
				first := observe(evm.EvidenceConfirming, "")
				sim.mu.Lock()
				sim.fork = true
				sim.phase = 1
				sim.mu.Unlock()
				if h := observe(evm.EvidencePending, ""); h != ([32]byte{}) {
					t.Fatal("orphan receipt retained")
				}
				sim.set(&signed, 3)
				second := observe(evm.EvidenceConfirming, "")
				if first == second {
					t.Fatal("old block counted")
				}
				sim.set(&signed, 4)
			} else {
				for phase := 1; phase <= 2; phase++ {
					sim.set(&signed, phase)
					if err = policyNode.ReconcilePolicyQuota(c, bRef, readers); err == nil || readPolicySignLedger(t, bs, bRef).State != quota.Exposed {
						t.Fatal("nonfinal receipt changed quota", phase, err)
					}
				}
				sim.set(&signed, 3)
			}
			if baseSettlement {
				if basePolicy == "final-high" {
					before := readPolicySignLedger(t, bs, bRef)
					sim.mu.Lock()
					fee := sim.l1Fee
					sim.l1Fee = 0
					sim.mu.Unlock()
					if err = policyNode.ReconcilePolicyQuota(c, bRef, readers); err == nil {
						t.Fatal("settled without L1 evidence")
					}
					sim.mu.Lock()
					sim.l1Fee = fee
					sim.mu.Unlock()
					policyQuote.omitPaidOperator.Store(true)
					if err = policyNode.ReconcilePolicyQuota(c, bRef, readers); err == nil {
						t.Fatal("settled without operator evidence")
					}
					policyQuote.omitPaidOperator.Store(false)
					if readPolicySignLedger(t, bs, bRef) != before {
						t.Fatal("partial evidence changed ledger")
					}
				}
				if err = policyNode.ReconcilePolicyQuota(c, bRef, readers); err != nil {
					t.Fatal("Base reconciliation", err)
				}
			}
			if !revert && !baseSettlement {
				// Start the real worker once the fixture publishes the final block.
				// Earlier, intentionally nonfinal polls are driven above. Their
				// exponential backoff must not race this 25-second observation.
				workerCtx := opsport.With(c, f.b.policyNode.limits)
				maintenance := maintenanceWorkers(bs, bf.keys, bf.cfg, policyNode.ReconcileRecovery)
				registry, closeReaders, err := startPolicyQuota(workerCtx, bs, bf.cfg, policyNode, maintenance...)
				if err != nil {
					t.Fatal(err)
				}
				defer closeReaders()
				defer registry.Close()
				deadline := time.Now().Add(25 * time.Second)
				for {
					var state quota.State
					if err := bs.WithinTransaction(c, func(tx storage.TxPorts) error {
						entry, e := tx.Quota().Get(tx.Context(), bRef)
						state = entry.State
						return e
					}); err != nil {
						t.Fatal(err)
					}
					if state == quota.Settled {
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("B worker did not settle finalized transaction")
					}
					time.Sleep(100 * time.Millisecond)
				}
			}
			for i := 0; i < 2; i++ {
				if err = policyNode.ReconcilePolicyQuota(c, bRef, readers); err != nil {
					t.Fatal("finalized settlement", err)
				}
			}
			if err = bs.WithinTransaction(c, func(tx storage.TxPorts) error {
				entry, e := tx.Quota().Get(tx.Context(), bRef)
				if e != nil {
					return e
				}
				if customNetwork {
					res, err := tx.Quota().MPCResolution(tx.Context(), bRef)
					if customBReads.Load() == 0 || err != nil || entry.EVM.FeeContract != evm.ExecutionCapV1 || res.FeeContract != evm.ExecutionCapV1 || res.Final == nil || res.Final.FeeContract != evm.ExecutionCapV1 || signed.ChainId().String() != "73571" || signed.Nonce() != 9 || signed.Value().String() != "5000000" {
						t.Fatal("lost fee contract or chain at settlement", err)
					}
				}
				wantFee := apiAmount(t, "42000")
				if baseSettlement {
					res, err := tx.Quota().MPCResolution(tx.Context(), bRef)
					if err != nil {
						return err
					}
					if res.Final == nil || signed.ChainId().String() != "8453" || signed.Nonce() != 9 || res.Final.Fees.L1Data != apiAmount(t, fmt.Sprint(sim.l1Fee)) || res.Final.Fees.Execution != apiAmount(t, "21000000000000") || res.Final.Fees.Operator != apiAmount(t, fmt.Sprint(policyQuote.receiptOperator.Load())) {
						t.Fatal("wrong included fee evidence", res)
					}
					wantFee = apiAmount(t, fmt.Sprint(21000000000000+sim.l1Fee+policyQuote.receiptOperator.Load()))
					if res.Adjustment == nil || res.Adjustment.Held != entry.EVM.MaximumGasCost || res.Adjustment.Additional != quota.Remaining(wantFee, entry.EVM.MaximumGasCost) || res.Adjustment.Released != quota.Remaining(entry.EVM.MaximumGasCost, wantFee) || res.Adjustment.WindowExcess != quota.Remaining(wantFee, rule.GasBudget.PerWindow) {
						t.Fatal("wrong settlement adjustment", res.Adjustment)
					}
					snap, err := tx.Quota().Snapshot(tx.Context(), quota.ScopeOf(bRef))
					if err != nil {
						return err
					}
					bal, err := quota.Available(fields.Rules, snap, rule.Selection, nil, time.Now().UTC())
					if err != nil {
						return err
					}
					wantNative := apiAmount(t, "30000000000000000")
					if revert {
						wantNative = rule.NativeValue.PerWindow
					}
					if bal.Native != wantNative || bal.Gas != quota.Remaining(rule.GasBudget.PerWindow, wantFee) {
						t.Fatal("incorrect final balance", bal)
					}
				}
				if entry.State != quota.Settled || entry.Settlement.Success == revert || entry.Settlement.ActualGas != wantFee {
					t.Fatal("wrong settlement", entry.Settlement)
				}
				return tx.Quota().Verify(tx.Context(), bRef)
			}); err != nil {
				t.Fatal(err)
			}
		}
		if basePolicy == "final-high" {
			bRef := requestRef
			bRef.Wallet.InstanceID = bf.cfg.InstanceID
			before := readPolicySignLedger(t, bs, bRef)
			bs = reopenDrainedWallet(t, f.b, bs)
			next := *bf
			next.keys, e = NewKeyRuntime(bs, next.cfg.InstanceID, next.cfg)
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { next.keys.Close(context.Background()) })
			restarted := startPairingHTTP(t, bs, &next)
			restarted.pin = f.b.pin
			restarted.unsealOperation(t, "unseal-final-base")
			if err := restarted.provider.(taskHost).TaskParticipant().ReconcilePolicyQuota(c, bRef, nil); err != nil {
				t.Fatal(err)
			}
			if after := readPolicySignLedger(t, bs, bRef); after != before {
				t.Fatal("reopening settled ledger changed gate, ledger or journals")
			}
			return
		}
		clear(wire)
		before := commitment
		defer func() {
			if storedCommitment(t, as, localRef, okID) != before {
				t.Fatal("replay changed the signature commitment")
			}
		}()
	}
	e = bs.WithinTransaction(c, func(tx storage.TxPorts) error {
		ref := job.JobRef{Environment: q.Pair.Environment, Wallet: core.WalletRef{InstanceID: bf.cfg.InstanceID, WalletID: q.Wallet.WalletID}, RequestID: okID}
		entry, e := tx.Quota().Get(tx.Context(), ref)
		if e != nil {
			return e
		}
		if (!settlement && entry.State != quota.Exposed) || (settlement && entry.State != quota.Settled) {
			t.Fatalf("ledger %s", entry.State)
		}
		_, e = tx.Quota().Exposure(tx.Context(), ref)
		return e
	})
	if e != nil {
		t.Fatal(e)
	}
	code, replay := post(path, body, sig)
	if code != 200 || string(replay) != string(first) || !production && (localAlg.n.Load() != 1 || policyAlg.n.Load() != 1) {
		t.Fatalf("original confirmation replay changed: HTTP %d local=%d policy=%d", code, localAlg.n.Load(), policyAlg.n.Load())
	}
	if lostCompletion && completion.completions.Load() != 1 {
		t.Fatal("unexpected number of signing completions", completion.completions.Load())
	}
}

type policySignLedger struct {
	Nonce                                         uint64
	Principal, Gas                                evm.Uint256
	State                                         quota.State
	Entries                                       int
	Gate                                          bool
	AuditSeq, JournalSeq                          uint64
	Receipt                                       [32]byte
	AuthAudit, GateAudit, GateJournal, GateOutbox bool
}

func readPolicySignLedger(t *testing.T, s storage.UnitOfWork, ref job.JobRef) policySignLedger {
	t.Helper()
	var out policySignLedger
	chain := audit.Chain{Environment: ref.Environment, Wallet: ref.Wallet, Actor: core.RolePolicy}
	e := s.WithinTransaction(storage.PeerAdmission(context.Background()), func(tx storage.TxPorts) error {
		c := tx.Context()
		entry, e := tx.Quota().Get(c, ref)
		if e != nil {
			return e
		}
		out.State = entry.State
		out.Nonce = entry.Slot.Nonce
		out.Principal = entry.EVM.NativeValue
		out.Gas = entry.EVM.MaximumGasCost
		snap, e := tx.Quota().Snapshot(c, quota.ScopeOf(ref))
		if e != nil {
			return e
		}
		out.Entries = len(snap.Entries)
		if _, e = tx.Quota().Exposure(c, ref); e == nil {
			out.Gate = true
		} else if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		receipt, e := tx.Peering().Get(c, ref.Wallet.InstanceID, peering.SpendAuthorization, ref.RequestID)
		if e != nil {
			return e
		}
		out.Receipt = receipt.Proof.Message.Header.BodyHash
		if head, e := tx.Audits().Head(c, chain); e == nil {
			out.AuditSeq = uint64(head.Sequence)
		} else {
			return e
		}
		if _, e = tx.Audits().Get(c, chain, quota.EventID(ref, "auth")); e == nil {
			out.AuthAudit = true
		} else if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		if _, e = tx.Audits().Get(c, chain, quota.EventID(ref, "gate")); e == nil {
			out.GateAudit = true
		} else if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		if head, e := tx.Journal().Head(c, chain); e == nil {
			out.JournalSeq = uint64(head.Sequence)
		} else if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		if _, e = tx.Journal().Get(c, chain, quota.EventID(ref, "gate")); e == nil {
			out.GateJournal = true
		} else if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		if _, e = tx.Outbox().Get(c, outbox.Ref{Chain: chain, EventID: quota.EventID(ref, "gate"), Destination: outbox.Destination{ID: "policy-events", Kind: outbox.CLI}}); e == nil {
			out.GateOutbox = true
		} else if !errors.Is(e, core.ErrNotFound) {
			return e
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	if !out.AuthAudit || out.Entries != 1 || out.Gate != (out.GateAudit && out.GateJournal && out.GateOutbox) {
		t.Fatalf("ledger mismatch %+v", out)
	}
	return out
}

func storedCommitment(t *testing.T, s storage.UnitOfWork, ref core.WalletRef, request string) signing.SignatureCommitment {
	t.Helper()
	var out signing.SignatureCommitment
	e := s.WithinTransaction(context.Background(), func(tx storage.TxPorts) error {
		var err error
		out, err = tx.MPCSessions().Commitment(tx.Context(), ref, request)
		return err
	})
	if e != nil {
		t.Fatal(e)
	}
	return out
}

func assertNoPlainSignature(t *testing.T, dir string, sig [65]byte) {
	t.Helper()
	for _, name := range []string{localfs.DatabaseFileName, localfs.DatabaseFileName + "-wal", localfs.DatabaseFileName + "-shm"} {
		b, e := os.ReadFile(filepath.Join(dir, name))
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			t.Fatal(e)
		}
		if bytes.Contains(b, sig[:]) {
			t.Fatalf("plaintext signature in %s", name)
		}
	}
}

func bytesRepeat(t *testing.T) []byte {
	t.Helper()
	return bytes.Repeat([]byte{44}, 32)
}

func localNodePlanForReconnect(c context.Context, db storage.UnitOfWork, ref job.JobRef) (plan evm.TransactionPlan, err error) {
	err = db.WithinTransaction(c, func(tx storage.TxPorts) error {
		var e error
		plan, _, e = storage.LocalSignPlan(tx.Context(), tx, ref)
		return e
	})
	return
}

func TestRepeatedW1NonceNineRateLimited(t *testing.T) { runMPCSign(t, true, "ops-rate") }

type beforeSignProtocol struct {
	mpc.Protocol
	before func()
}

func (p beforeSignProtocol) Execute(ctx context.Context, d m.Descriptor, stream mpc.MessageIO) (mpc.Result, error) {
	p.before()
	return p.Protocol.Execute(ctx, d, stream)
}

func TestW1ShutdownRecoversOriginal(t *testing.T) {
	for _, role := range []string{"local", "policy"} {
		t.Run(role, func(t *testing.T) { runMPCSign(t, true, "drain-"+role) })
	}
}

func reopenDrainedWallet(t *testing.T, h *pairingHTTP, old *sqlite.Store) *sqlite.Store {
	t.Helper()
	c := context.Background()
	h.stop()
	if err := old.WithinTransaction(c, func(tx storage.TxPorts) error {
		return tx.MPCSessions().Interrupt(tx.Context(), identity.MessageTime(time.Now().UnixMilli()))
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.f.keys.Close(c); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(c); err != nil {
		t.Fatal(err)
	}
	cfg := h.f.cfg
	fresh, err := sqlite.Open(c, sqlite.Options{BackupDirectory: filepath.Join(filepath.Dir(cfg.DataDirectory), "snapshots"), Directory: localfs.Options{Path: cfg.DataDirectory, ExistingOnly: true, DevelopmentMode: true}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fresh.Close(c) })
	if err = fresh.VerifyAuthorityState(c, cfg.InstanceID, cfg.NodeRole, cfg.Environment, cfg.TrustedJournalHeads); err != nil {
		t.Fatal(err)
	}
	return fresh
}

func TestW1CustomNetworkFromConfig(t *testing.T) { runMPCSign(t, true, "custom-network") }

func changedW1Confirmation(t *testing.T, body []byte) []byte {
	t.Helper()
	codec, err := canonical.NewEVMConfirmationCodec()
	if err != nil {
		t.Fatal(err)
	}
	confirmation, err := codec.DecodeConfirmation(body)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := confirmation.Plan.NativeTransfer()
	if err != nil || fields.Amount != apiAmount(t, "50000000000000000") {
		t.Fatal("unexpected original W1 transfer", err)
	}
	fields.Amount = apiAmount(t, "50000000000000001")
	confirmation.Plan, err = evm.NewNativeTransferPlan(confirmation.Plan.Header(), confirmation.Plan.Parameters(), fields)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := codec.EncodeConfirmation(confirmation)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}
