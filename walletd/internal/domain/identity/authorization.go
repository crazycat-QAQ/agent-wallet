package identity

import (
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

// APIAction is selected by the trusted route/use case, never inferred from an
// untrusted HTTP role/header or accepted as a permission supplied by the client.
// This is a closed MINIMAL catalog, not a declaration that its handlers exist.
type APIAction string

const ActionWalletRead APIAction = "wallet.read"

const ActionAddressDerive APIAction = "address.derive"

const ActionTransactionQuota APIAction = "transaction.quota"
const ActionTransactionPrepare APIAction = "transaction.prepare"

const ActionTransactionConfirm APIAction = "transaction.confirm"

const ActionTransactionRead APIAction = "transaction.read"

const ActionTransactionWait APIAction = "transaction.wait"

const ActionTransactionSignedPayload APIAction = "transaction.signed-payload"

const ActionTransactionReportBroadcast APIAction = "transaction.report-broadcast"

const ActionTransactionReconcile APIAction = "transaction.reconcile"

const ActionCancelOwn APIAction = "transaction.cancel-own"
const ActionTransactionSpeedup APIAction = "transaction.speedup"
const ActionNonceRepairGrant APIAction = "transaction.nonce-repair.grant"
const ActionNonceRepairPrepare APIAction = "transaction.nonce-repair.prepare"
const ActionOwnerNonceRepairPrepare APIAction = "transaction.owner-nonce-repair.prepare"
const ActionOwnerNonceRepairConfirm APIAction = "transaction.owner-nonce-repair.confirm"
const ActionOwnerNonceRepairPayload APIAction = "transaction.owner-nonce-repair.signed-payload"
const ActionOwnerTransactionRead APIAction = "transaction.owner.read"
const ActionOwnerNonceRepairReconcile APIAction = "transaction.owner-nonce-repair.reconcile"

const ActionTransactionAbort APIAction = "transaction.abort"

const ActionTransactionCancel APIAction = "transaction.cancel"

const ActionEventsRead APIAction = "events.read"

const ActionInstanceSeal APIAction = "instance.seal"

const ActionInstanceUnseal APIAction = "instance.unseal"

const ActionOwnerRotate APIAction = "owner.rotate"

const ActionDeviceRotate APIAction = "device.rotate"

const ActionCredentialRotationResolve APIAction = "credential.rotation.resolve"

const ActionWalletCreate APIAction = "wallet.create"

const ActionWalletImport APIAction = "wallet.import"
const ActionWalletActivate APIAction = "wallet.activate"
const ActionWalletBackup APIAction = "wallet.backup"
const ActionWalletVerifyBackup APIAction = "wallet.verify-backup"
const ActionWalletExportMnemonic APIAction = "wallet.export-mnemonic"
const ActionWalletAdminRead APIAction = "wallet.admin.read"
const ActionWalletAdminList APIAction = "wallet.admin.list"

const ActionAgentEnroll APIAction = "agent.enroll"

const ActionAgentRotate APIAction = "agent.rotate"

const ActionAgentRevoke APIAction = "agent.revoke"

const ActionWalletLock APIAction = "wallet.lock"

const ActionWalletUnlock APIAction = "wallet.unlock"

const ActionPolicyRead APIAction = "policy.read"

const ActionPolicyWrite APIAction = "policy.write"

const ActionPolicyActivationResolve APIAction = "policy.activation.resolve"

const ActionRecoveryStart APIAction = "recovery.start"

const ActionPolicyReserve APIAction = "instance.peer.policy.reserve"
const ActionPeerPolicyInstall APIAction = "instance.peer.policy.install"
const ActionPeerPolicySync APIAction = "instance.peer.policy.sync"

const ActionPeerWalletRevoke APIAction = "instance.peer.wallet.revoke"
const ActionPeerDeviceRevoke APIAction = "instance.peer.device.revoke"

const ActionMPCWalletUnlock APIAction = "mpc.wallet.unlock"

const ActionPeerWalletRead APIAction = "instance.peer.wallet.read"

const ActionPeerWalletConnect APIAction = "instance.peer.wallet.connect"

const ActionPeerWalletApply APIAction = "instance.peer.wallet.apply"

const ActionPeerWalletPrepare APIAction = "instance.peer.wallet.prepare"

const ActionPeerConnect APIAction = "instance.peer.connect"

const ActionPeerCertificate APIAction = "instance.peer.certificate"

const ActionPairingAuthorize APIAction = "instance.pair"

const ActionPairingDraft APIAction = "instance.pair.prepare"
const ActionPairingRead APIAction = "instance.pair.read"

const ActionPeerPairingClaim APIAction = "peer.pairing.claim"

const ActionOwnerTaskRead APIAction = "wallet.task.read"
const ActionOwnerKeygenRead APIAction = "mpc.keygen.read"
const ActionOwnerKeygenReauthorize APIAction = "mpc.keygen.reauthorize"

const ActionPeerWalletState APIAction = "peer.wallet.state"

const ActionPeerAuthorizationEvaluate APIAction = "peer.authorization.evaluate"

// APIPermission is a detached value describing a fixed rule. Authorizers always
// look it up themselves; callers cannot pass a replacement rule to Authorize.
// WalletMode restricts applicable existing-wallet actions, not future payloads.
type APIPermission struct {
	Principal    PrincipalType
	Domain       MessageDomain
	BodyType     BodyType
	ResourceKind ResourceKind
	AgentScope   string
	Local        bool
	Policy       bool
	WalletMode   domaincore.WalletMode
	SenderRole   domaincore.NodeRole
}

func (r APIPermission) AllowsRole(role domaincore.NodeRole) bool {
	return role == domaincore.RoleLocal && r.Local || role == domaincore.RolePolicy && r.Policy
}

// Permission has no wildcard, prefix fallback, Owner-as-Agent fallback or
// mutable configuration. Adding a route requires an explicit reviewed entry.
func (a APIAction) Permission() (APIPermission, bool) {
	r := APIPermission{BodyType: BodyType(string(a) + ".v1")}
	switch a {
	case ActionTransactionQuota, ActionWalletRead, ActionAddressDerive, ActionTransactionPrepare,
		ActionTransactionConfirm, ActionTransactionRead, ActionTransactionWait,
		ActionTransactionSignedPayload, ActionTransactionReportBroadcast,
		ActionTransactionReconcile, ActionCancelOwn, ActionTransactionSpeedup, ActionTransactionCancel,
		ActionEventsRead, ActionNonceRepairPrepare:
		r.Principal, r.Domain, r.ResourceKind = PrincipalAgent, DomainAgentRequest, ResourceWallet
		r.AgentScope, r.Local = string(a), true
	case "instance.peer.wallet.binding.renew.inspect", "instance.peer.wallet.binding.renew.prepare", "instance.peer.wallet.binding.renew.commit", "owner.command-progress", "agent.binding.installation.read", "policy.install.abort", "policy.reserve.release", ActionPolicyReserve, ActionOwnerTaskRead, ActionOwnerKeygenReauthorize, ActionOwnerKeygenRead, ActionPeerPolicyInstall, ActionPeerPolicySync, ActionPeerWalletRevoke, ActionPeerDeviceRevoke, ActionPeerWalletRead, ActionPeerWalletConnect, ActionPeerWalletApply, ActionPeerWalletPrepare, ActionPeerConnect, ActionPeerCertificate, ActionPairingAuthorize, ActionPairingDraft, ActionPairingRead, ActionInstanceSeal, ActionInstanceUnseal, ActionOwnerRotate, ActionDeviceRotate, ActionCredentialRotationResolve:
		r.Principal, r.Domain, r.ResourceKind = PrincipalOwner, DomainOwnerCommand, ResourceInstance
		r.Local, r.Policy = true, true
	case "owner.operation.read.instance", "owner.operation.read.wallet":
		r.BodyType = "owner.operation.read.v1"
		r.Principal, r.Domain, r.Local = PrincipalOwner, DomainOwnerCommand, true
		r.ResourceKind = ResourceInstance
		if a == "owner.operation.read.wallet" {
			r.ResourceKind, r.WalletMode = ResourceWallet, domaincore.WalletLocalHD
		}
	case "wallet.lease-receipt", "wallet.admin.snapshot", "wallet.backup.sealed", "wallet.unlock.sealed", "wallet.verify-backup.sealed":
		r.Principal, r.Domain, r.ResourceKind, r.Local, r.WalletMode = PrincipalOwner, DomainOwnerCommand, ResourceWallet, true, domaincore.WalletLocalHD
	case "wallet.create.sealed", ActionWalletCreate, ActionWalletImport, ActionWalletAdminList:
		r.Principal, r.Domain, r.ResourceKind = PrincipalOwner, DomainOwnerCommand, ResourceInstance
		r.Local = true
	case "agent.binding.draft", "agent.binding.read":
		r.Principal, r.Domain, r.ResourceKind, r.Local = PrincipalOwner, DomainOwnerCommand, ResourceWallet, true
	case "wallet.restore-status", "wallet.backup-health", "wallet.verify-stored", "wallet.restore", ActionWalletActivate, ActionWalletBackup, ActionWalletVerifyBackup, ActionWalletExportMnemonic, ActionWalletAdminRead:
		r.Principal, r.Domain, r.ResourceKind = PrincipalOwner, DomainOwnerCommand, ResourceWallet
		r.Local = true
		r.WalletMode = domaincore.WalletLocalHD
	case "wallet.endpoint-check", "wallet.recovery-progress", "wallet.backup-list", ActionAgentEnroll, ActionAgentRotate, ActionAgentRevoke, ActionWalletLock,
		ActionWalletUnlock, ActionPolicyRead, ActionPolicyWrite, ActionPolicyActivationResolve:
		r.Principal, r.Domain, r.ResourceKind = PrincipalOwner, DomainOwnerCommand, ResourceWallet
		r.Local, r.Policy = true, true
	case ActionNonceRepairGrant, ActionOwnerTransactionRead:
		r.Principal, r.Domain, r.ResourceKind = PrincipalOwner, DomainOwnerCommand, ResourceWallet
		r.Local = true
	case ActionOwnerNonceRepairReconcile, ActionOwnerNonceRepairPayload, ActionTransactionAbort, ActionOwnerNonceRepairPrepare, ActionOwnerNonceRepairConfirm:
		r.Principal, r.Domain, r.ResourceKind = PrincipalOwner, DomainOwnerCommand, ResourceWallet
		r.Local = true
		r.WalletMode = domaincore.WalletLocalHD
	case "mpc.recovery.cancel.payload", "mpc.recovery.cancel.report":
		r.Principal, r.Domain, r.ResourceKind = PrincipalOwner, DomainOwnerCommand, ResourceWallet
		r.Local = true
		r.WalletMode = domaincore.WalletMPC2of2
	case "mpc.recovery.cancel.reconcile", "mpc.recovery.cancel.prepare", "mpc.recovery.risks":
		r.Principal, r.Domain, r.ResourceKind = PrincipalOwner, DomainOwnerCommand, ResourceWallet
		r.Policy = true
		r.WalletMode = domaincore.WalletMPC2of2
	case "wallet.verify-stored.sealed":
		r.Principal, r.Domain, r.ResourceKind = PrincipalOwner, DomainOwnerCommand, ResourceWallet
		r.Local, r.WalletMode = true, domaincore.WalletLocalHD
	case "mpc.verify-stored.sealed":
		r.Principal, r.Domain, r.ResourceKind = PrincipalOwner, DomainOwnerCommand, ResourceWallet
		r.Local, r.Policy, r.WalletMode = true, true, domaincore.WalletMPC2of2
	case "wallet.backup-result", "wallet.protector-result":
		r.BodyType = "owner.operation.read.v1"
		r.Principal, r.Domain, r.ResourceKind = PrincipalOwner, DomainOwnerCommand, ResourceWallet
		r.Local, r.Policy = true, true
	case "wallet.usage", "wallet.usage-detail", "wallet.policy-head", "wallet.protector-status":
		r.Principal, r.Domain, r.ResourceKind = PrincipalOwner, DomainOwnerCommand, ResourceWallet
		r.Local, r.Policy = true, true
	case "wallet.change-protector":
		r.BodyType = "wallet.change-protector.sealed.v1"
		r.Principal, r.Domain, r.ResourceKind = PrincipalOwner, DomainOwnerCommand, ResourceWallet
		r.Local, r.Policy = true, true
	case "wallet.readiness":
		r.Principal, r.Domain, r.ResourceKind = PrincipalOwner, DomainOwnerCommand, ResourceWallet
		r.Local, r.Policy = true, true
	case "mpc.wallet.unlock.read", "mpc.audit.delivery.list", "mpc.audit.delivery.read", "mpc.recovery.complete.ready", "mpc.recovery.complete", "mpc.recovery.unlock", "mpc.refresh.inspect", "mpc.restore-status", "mpc.backup-health", "mpc.verify-stored", "mpc.backup", "mpc.restore", ActionMPCWalletUnlock:
		r.Principal, r.Domain, r.ResourceKind = PrincipalOwner, DomainOwnerCommand, ResourceWallet
		r.Local, r.Policy, r.WalletMode = true, true, domaincore.WalletMPC2of2
	case "recovery.cancel.confirm", ActionRecoveryStart:
		r.Principal, r.Domain, r.ResourceKind = PrincipalOwner, DomainRecoveryCommand, ResourceWallet
		r.Local, r.Policy, r.WalletMode = true, true, domaincore.WalletMPC2of2
	case ActionPeerPairingClaim:
		r.Principal, r.Domain, r.ResourceKind = PrincipalDevice, DomainPeerEnvelope, ResourceInstance
		r.BodyType, r.Policy, r.SenderRole = "pairing.claim.v1", true, domaincore.RoleLocal
	case ActionPeerWalletState, ActionPeerAuthorizationEvaluate:
		r.Principal, r.Domain, r.ResourceKind = PrincipalDevice, DomainPeerEnvelope, ResourceWallet
		r.Policy, r.SenderRole, r.WalletMode = true, domaincore.RoleLocal, domaincore.WalletMPC2of2
		if a == ActionPeerWalletState {
			r.BodyType = "wallet.state.v1"
		} else {
			r.BodyType = "authorization.evaluate.v1"
		}
	default:
		return APIPermission{}, false
	}
	return r, true
}

func (a APIAction) Valid() bool { _, ok := a.Permission(); return ok }
