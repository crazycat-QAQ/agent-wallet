// Package peering contains public node-control declarations and signed records.
// Encoding/shape checks never establish TLS, Owner or Wallet authority.
package peering

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
)

const CommandDomain = "agent-wallet/peer-control/v1"
const RecordDomain = "agent-wallet/peer-control-record/v1"
const CertificateDomain = "agent-wallet/peer-certificate/v1"
const CertificateBodyType identity.BodyType = "pairing.certificate.v1"
const RecordBodyType identity.BodyType = "peer.control.record.v1"
const MaxPayload = 48 << 10

type Action string

const CertificateIssue Action = "certificate.issue"
const PairConnect Action = "pair.connect"
const PairClaim Action = "pair.claim"
const PairCommit Action = "pair.commit"
const PairAck Action = "pair.ack"
const BindingRenewInspect Action = "wallet.binding.renew.inspect"
const BindingRenewPrepare Action = "wallet.binding.renew.prepare"
const BindingRenewCommit Action = "wallet.binding.renew.commit"

const WalletPrepare Action = "wallet.prepare"
const WalletApply Action = "wallet.apply"
const WalletConnect Action = "wallet.connect"
const WalletClaim Action = "wallet.claim"
const WalletCommit Action = "wallet.commit"
const WalletAck Action = "wallet.ack"
const WalletRevoke Action = "wallet.revoke"
const DeviceRevoke Action = "device.revoke"
const PolicySync Action = "policy.sync"
const PolicyFence Action = "policy.install.abort"
const PolicyRelease Action = "policy.reserve.release"
const PolicyFenced Kind = "POLICY_FENCED"
const PolicyReserve Action = "policy.reserve"
const PolicyReservation Kind = "POLICY_RESERVATION"
const PolicyInstall Action = "policy.install"
const ResultStatus Action = "sign.result.status"
const ResultFetch Action = "sign.result.fetch"
const ResultAck Action = "sign.result.ack"

func (a Action) IsSignResult() bool { return a == ResultStatus || a == ResultFetch || a == ResultAck }

const QuotaRead Action = "quota.read"
const SignReserve Action = "sign.reserve"
const AuditDeliveryList Action = "mpc.audit.delivery.list"
const AuditDeliveryRead Action = "mpc.audit.delivery.read"
const AuditExchange Action = "audit.exchange"
const AuditAck Action = "audit.ack"
const PaymentReceipt Action = "payment.receipt"
const RecoverPayment Action = "payment.recover"
const LeaseProbe Action = "wallet.lease-probe"
const ReadyProbe Action = "wallet.ready-probe"
const PolicyHead Action = "policy.head"
const PolicyDeliver Action = "policy.deliver"
const CompletionReady Action = "mpc.recovery.complete.ready"
const CompleteRecovery Action = "mpc.recovery.complete"
const RecoveryReady Kind = "RECOVERY_DEVICE_READY"
const RecoveryCompleted Kind = "RECOVERY_DEVICE_COMPLETED"
const CancelPayload Action = "mpc.recovery.cancel.payload"
const CancelReport Action = "mpc.recovery.cancel.report"
const CancelReconcile Action = "mpc.recovery.cancel.reconcile"
const PrepareCancellations Action = "mpc.recovery.cancel.prepare"
const RecoveryRisks Action = "mpc.recovery.risks"
const RefreshInspect Action = "mpc.refresh.inspect"
const ReplaceLocal Action = "mpc.recovery.replace"
const RefreshWallet Action = "mpc.wallet.refresh"
const RecoveryUnlock Action = "mpc.recovery.unlock"
const MPCWalletUnlock Action = "mpc.wallet.unlock"
const WalletInspect Action = "wallet.inspect"
const WalletState Action = "wallet.state"
const KeygenInspect Action = "keygen.inspect"
const KeygenEvents Action = "keygen.events"
const KeygenPeerState Action = "keygen.peer-state"
const TaskRenew Action = "task.renew"
const TaskInspect Action = "task.inspect"
const TaskReceipt Action = "task.receipt"
const TaskEvents Action = "task.events"
const TaskPeerState Action = "task.peer-state"
const KeygenReauthorize Action = "keygen.reauthorize"

func (a Action) Valid() bool {
	switch a {
	case BindingRenewInspect, BindingRenewPrepare, BindingRenewCommit, PaymentReceipt, RecoverPayment, LeaseProbe, ReadyProbe, AuditDeliveryList, AuditDeliveryRead, AuditExchange, AuditAck, CompletionReady, CompleteRecovery, CancelPayload, CancelReport, CancelReconcile, PrepareCancellations, RecoveryRisks, ReplaceLocal, RefreshInspect, RefreshWallet, ResultStatus, ResultFetch, ResultAck, QuotaRead, SignReserve, RecoveryUnlock, MPCWalletUnlock, TaskReceipt, TaskRenew, PolicyHead, TaskInspect, TaskEvents, TaskPeerState, KeygenReauthorize, KeygenInspect, KeygenEvents, KeygenPeerState, PolicyFence, PolicyRelease, PolicyReserve, PolicySync, WalletInspect, WalletPrepare, CertificateIssue, PairConnect, PairClaim, PairCommit, PairAck, WalletApply, WalletConnect, WalletClaim, WalletCommit, WalletAck, WalletRevoke, DeviceRevoke, PolicyInstall, PolicyDeliver, WalletState:
		return true
	}
	return false
}

type Command struct {
	Action      Action
	Environment string
	Instance    core.InstanceID
	PairingID   string
	OperationID core.OperationID
	WalletID    core.WalletID
	Version     core.StateVersion
	Profile     string
	Payload     []byte
	Possession  []byte
}

func (c Command) Clone() Command {
	c.Payload = append([]byte(nil), c.Payload...)
	c.Possession = append([]byte(nil), c.Possession...)
	return c
}
func (c Command) Validate() error {
	if !c.Action.Valid() || !core.ValidToken(c.Environment, core.MaxEnvironmentBytes) || !c.Instance.Valid() || !c.OperationID.Valid() || !validPairID(c.PairingID) || uint64(c.Version) > core.MaxVersion || len(c.Payload) > MaxPayload || len(c.Possession) > 8192 {
		return core.ErrInvalidArgument
	}

	wallet := c.Action == BindingRenewInspect || c.Action == BindingRenewPrepare || c.Action == BindingRenewCommit || c.Action == AuditDeliveryList || c.Action == PaymentReceipt || c.Action == RecoverPayment || c.Action == LeaseProbe || c.Action == ReadyProbe || c.Action == AuditDeliveryRead || c.Action == AuditExchange || c.Action == AuditAck || c.Action == CompletionReady || c.Action == CompleteRecovery || c.Action == CancelPayload || c.Action == CancelReport || c.Action == CancelReconcile || c.Action == PrepareCancellations || c.Action == RecoveryRisks || c.Action == ReplaceLocal || c.Action == RefreshInspect || c.Action == RefreshWallet || c.Action.IsSignResult() || c.Action == QuotaRead || c.Action == SignReserve || c.Action == RecoveryUnlock || c.Action == MPCWalletUnlock || c.Action == TaskReceipt || c.Action == TaskRenew || c.Action == PolicyHead || c.Action == TaskInspect || c.Action == TaskEvents || c.Action == TaskPeerState || c.Action == KeygenReauthorize || c.Action == KeygenInspect || c.Action == KeygenEvents || c.Action == KeygenPeerState || c.Action == PolicySync || c.Action == WalletInspect || c.Action == WalletPrepare || c.Action == WalletApply || c.Action == WalletConnect || c.Action == WalletClaim || c.Action == WalletCommit || c.Action == WalletAck || c.Action == WalletRevoke || c.Action == PolicyFence || c.Action == PolicyRelease || c.Action == PolicyReserve || c.Action == PolicyInstall || c.Action == PolicyDeliver || c.Action == WalletState
	if wallet != c.WalletID.Valid() || !wallet && c.WalletID != "" {
		return core.ErrInvalidArgument
	}
	connect := ((c.Action == KeygenInspect || c.Action == TaskInspect) && c.Profile != "") || c.Action == PolicySync || c.Action == WalletInspect || c.Action == PairConnect || c.Action == WalletConnect
	if connect != core.ValidToken(c.Profile, 128) || !connect && c.Profile != "" {
		return core.ErrInvalidArgument
	}
	if c.Action != ReplaceLocal && c.Action != RefreshWallet && c.Action != RecoveryUnlock && c.Action != MPCWalletUnlock && c.Action != TaskRenew && c.Action != PolicyReserve && c.Action != PolicyInstall && c.Action != PolicyDeliver && len(c.Possession) != 0 {
		return core.ErrInvalidArgument
	}
	if (c.Action == CertificateIssue || c.Action == PairConnect || c.Action == WalletConnect || c.Action == WalletRevoke || c.Action == DeviceRevoke || c.Action == WalletState) && len(c.Payload) != 0 {
		return core.ErrInvalidArgument
	}
	if (c.Action == PolicyHead || c.Action == PolicySync || c.Action == PolicyDeliver || c.Action == WalletInspect) && len(c.Payload) != 0 {
		return core.ErrInvalidArgument
	}
	if (c.Action == WalletPrepare || c.Action == WalletApply || c.Action == PolicyFence || c.Action == PolicyRelease || c.Action == PolicyReserve || c.Action == PolicyInstall || c.Action == PairClaim || c.Action == PairCommit || c.Action == PairAck || c.Action == WalletClaim || c.Action == WalletCommit || c.Action == WalletAck) && len(c.Payload) == 0 {
		return core.ErrInvalidArgument
	}
	if c.Action != PairConnect && c.Action != PairClaim && c.Action != PairCommit && c.Action != PairAck && c.Version == 0 {
		return core.ErrInvalidArgument
	}
	switch c.Action {
	case BindingRenewInspect, BindingRenewPrepare:
		if len(c.Payload) <= 32 || len(c.Payload) > 8224 {
			return core.ErrInvalidArgument
		}
	case BindingRenewCommit:
		if len(c.Payload) == 0 {
			return core.ErrInvalidArgument
		}
	case RefreshInspect:
		if string(c.Payload) != "active" && !validPairID(string(c.Payload)) {
			return core.ErrInvalidArgument
		}
		return nil
	case RecoveryRisks:
		if !core.OperationID(c.Payload).Valid() {
			return core.ErrInvalidArgument
		}
		return nil
	case ReplaceLocal:
		if len(c.Payload) == 0 || len(c.Payload) > 16384 || len(c.Possession) != 0 && len(c.Possession) != 64 {
			return core.ErrInvalidArgument
		}
		return nil
	case RefreshWallet:
		if (len(c.Payload) != 96 && len(c.Payload) != 160) || len(c.Possession) != 0 && len(c.Possession) != 64 {
			return core.ErrInvalidArgument
		}
		return nil
	case PaymentReceipt:
		if !core.ValidToken(string(c.Payload), core.MaxIdentifierBytes) {
			return core.ErrInvalidArgument
		}
	case RecoverPayment:
		if len(c.Payload) == 0 || len(c.Payload) > 4096 {
			return core.ErrInvalidArgument
		}
	case LeaseProbe:
		if len(c.Payload) != 0 && !core.ValidToken(string(c.Payload), core.MaxIdentifierBytes) {
			return core.ErrInvalidArgument
		}
	case ReadyProbe, SignReserve:
		if len(c.Payload) != 32 {
			return core.ErrInvalidArgument
		}
	case RecoveryUnlock, MPCWalletUnlock:
		_, _, err := MPCUnlockPayload(c.Payload)
		return err
	case KeygenReauthorize:
		_, e := DecodeKeygenRetryIntent(c.Payload)
		return e
	case TaskRenew:
		_, _, _, e := RenewalPayload(c.Payload)
		return e
	case TaskEvents:
		if len(c.Payload) < 17 || binary.BigEndian.Uint64(c.Payload) > core.MaxVersion || binary.BigEndian.Uint64(c.Payload[8:]) > core.MaxVersion || !core.OperationID(string(c.Payload[16:])).Valid() {
			return core.ErrInvalidArgument
		}
	case TaskReceipt, TaskInspect, TaskPeerState, KeygenInspect, KeygenPeerState:
		if !core.ValidToken(string(c.Payload), core.MaxIdentifierBytes) {
			return core.ErrInvalidArgument
		}
	case KeygenEvents:
		if len(c.Payload) != 8 || binary.BigEndian.Uint64(c.Payload) > core.MaxVersion {
			return core.ErrInvalidArgument
		}
	}
	return nil
}

type OwnerRequest struct {
	Body  Command
	Proof identity.SignedOwnerCommand
}
type PeerRequest struct {
	Body  Command
	Proof identity.SignedPeerEnvelope
}
type CertificateStatement struct {
	Environment         string
	PairingID           string
	Devices             pairing.Devices
	Issuer              core.InstanceID
	AuthorizationHash   identity.MessageDigest
	SPKIHash            identity.MessageDigest
	Serial              string
	Version             core.StateVersion
	NotBefore, NotAfter identity.MessageTime
}

func (s CertificateStatement) Validate() error {
	if !core.ValidToken(s.Environment, 64) || !validPairID(s.PairingID) || s.Devices.Validate() != nil || (s.Issuer != s.Devices.Local.Instance && s.Issuer != s.Devices.Policy.Instance) || s.AuthorizationHash == (identity.MessageDigest{}) || s.SPKIHash == (identity.MessageDigest{}) || !core.ValidToken(s.Serial, 128) || s.Version == 0 || uint64(s.Version) > core.MaxVersion || s.NotBefore == 0 || s.NotAfter <= s.NotBefore || s.NotAfter > identity.MaxMessageTime || s.NotAfter-s.NotBefore > 24*60*60*1000 {
		return core.ErrInvalidArgument
	}
	return nil
}

type Certificate struct {
	Statement      CertificateStatement
	DER            []byte
	DeviceProof    identity.SignedPeerEnvelope
	Secret         secret.SecretKey
	DataKeyVersion secret.DataKeyVersion
}

func (c Certificate) Clone() Certificate { c.DER = append([]byte(nil), c.DER...); return c }
func (c Certificate) Validate() error {
	if c.Statement.Validate() != nil || len(c.DER) < 64 || len(c.DER) > 16384 || c.DeviceProof.Validate() != nil || c.Secret.Validate() != nil || c.Secret.Type != secret.SecretMTLS || c.Secret.Scope.InstanceID != c.Statement.Issuer || !c.DataKeyVersion.Valid() {
		return core.ErrInvalidArgument
	}
	return nil
}

type Kind string

const DeviceRevocation Kind = "DEVICE_REVOCATION"
const CertificateRecord Kind = "CERTIFICATE"
const PairRuntime Kind = "PAIR_RUNTIME"
const InstanceBinding Kind = "INSTANCE_BINDING"
const WalletBinding Kind = "WALLET_BINDING"
const CreationRecord Kind = "TASK_CREATION"
const ExposureMirror Kind = "SIGN_EXPOSURE_MIRROR"
const ResultDelivery Kind = "SIGN_RESULT_DELIVERY"
const ResultReceived Kind = "SIGN_RESULT_RECEIVED"
const QuotaDecision Kind = "SIGN_QUOTA_DECISION"
const PaymentBlocked Kind = "PAYMENT_BLOCKED"
const PaymentRecovery Kind = "PAYMENT_RECOVERY"
const SpendAuthorization Kind = "SPEND_AUTHORIZATION"
const PolicyRecord Kind = "POLICY"

func PaymentRecoveryID(wallet core.WalletRef, request string) string {
	h := sha256.Sum256([]byte(string(wallet.InstanceID) + "\x00" + string(wallet.WalletID) + "\x00" + request))
	return hex.EncodeToString(h[:])
}

type PaymentRecoveryEvidence struct {
	Wallet  core.WalletID
	Plan    [32]byte
	Proof   []byte
	Receipt []byte
}

type Record struct {
	Instance     core.InstanceID
	Environment  string
	PairingID    string
	Kind         Kind
	ID           string
	Version      core.StateVersion
	PreviousHash identity.MessageDigest
	State        string
	Payload      []byte
	SourceHash   identity.MessageDigest
	UpdatedAt    identity.MessageTime
}

func (r Record) Clone() Record { r.Payload = append([]byte(nil), r.Payload...); return r }
func (r Record) Validate() error {
	if !r.Instance.Valid() || !core.ValidToken(r.Environment, 64) || !validPairID(r.PairingID) || !core.ValidToken(r.ID, 128) || r.Version == 0 || uint64(r.Version) > core.MaxVersion || (r.Version == 1) != (r.PreviousHash == identity.MessageDigest{}) || !core.ValidToken(r.State, 64) || len(r.Payload) == 0 || len(r.Payload) > MaxPayload || r.SourceHash == (identity.MessageDigest{}) || r.UpdatedAt == 0 || r.UpdatedAt > identity.MaxMessageTime {
		return core.ErrInvalidArgument
	}
	switch r.Kind {
	case PaymentBlocked, PaymentRecovery, PolicyFenced, PolicyReservation, RecoveryReady, RecoveryCompleted, QuotaDecision, ExposureMirror, ResultDelivery, ResultReceived, SpendAuthorization, CreationRecord, DeviceRevocation, CertificateRecord, PairRuntime, InstanceBinding, WalletBinding, PolicyRecord:
		return nil
	}
	return core.ErrInvalidArgument
}

type SignedRecord struct {
	Body  Record
	Proof identity.SignedPeerEnvelope
}

func (r SignedRecord) Clone() SignedRecord { r.Body = r.Body.Clone(); return r }

type Head struct {
	Instance core.InstanceID
	Kind     Kind
	ID       string
	Version  core.StateVersion
	Hash     identity.MessageDigest
}
type RequestReceipt struct {
	Instance  core.InstanceID
	Source    core.InstanceID
	MessageID string
	Hash      identity.MessageDigest
	Request   []byte
	Response  []byte
}
type Result struct {
	State   string            `json:"state"`
	Hash    string            `json:"hash"`
	Version core.StateVersion `json:"version"`
	Payload []byte            `json:"payload,omitempty"`
	Receipt []byte            `json:"receipt,omitempty"`
}

func validPairID(id string) bool {
	if len(id) != 64 {
		return false
	}
	nonzero := false
	for _, v := range id {
		if !(v >= '0' && v <= '9' || v >= 'a' && v <= 'f') {
			return false
		}
		if v != '0' {
			nonzero = true
		}
	}
	return nonzero
}
