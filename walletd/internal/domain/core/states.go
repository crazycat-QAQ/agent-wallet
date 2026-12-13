package core

// InstanceState tracks durable initialization, not runtime readiness or unlock.
// SEALED/READY do not belong here: a process restart must not imply an unlocked key.
const InstanceUninitialized InstanceState = "UNINITIALIZED"

// InstanceState tracks durable initialization, not runtime readiness or unlock.
// SEALED/READY do not belong here: a process restart must not imply an unlocked key.
const InstanceInitialized InstanceState = "INITIALIZED"

func (s InstanceState) Valid() bool {
	return s == InstanceUninitialized || s == InstanceInitialized
}

func (s InstanceState) CanTransitionTo(next InstanceState) bool {
	return s.Valid() && next.Valid() &&
		(s == next || s == InstanceUninitialized && next == InstanceInitialized)
}

const WalletLocalHD WalletMode = "local_hd"

const WalletMPC2of2 WalletMode = "mpc_2of2"

func (m WalletMode) Valid() bool {
	return m == WalletLocalHD || m == WalletMPC2of2
}

func (m WalletMode) ValidForRole(role NodeRole) bool {
	return m.Valid() && role.Valid() && (role == RoleLocal || m == WalletMPC2of2)
}

// Wallet states follow architecture section 8.2. These checks enforce structural
// ordering only; they are not proof of backup verification, authorization, unlock
// or remote commitment. Application workflows must check those prerequisites.
const WalletCreatePending WalletState = "CREATE_PENDING"

// Wallet states follow architecture section 8.2. These checks enforce structural
// ordering only; they are not proof of backup verification, authorization, unlock
// or remote commitment. Application workflows must check those prerequisites.
const WalletMaterialStaged WalletState = "MATERIAL_STAGED"

// Wallet states follow architecture section 8.2. These checks enforce structural
// ordering only; they are not proof of backup verification, authorization, unlock
// or remote commitment. Application workflows must check those prerequisites.
const WalletBackupReady WalletState = "BACKUP_READY"

// Wallet states follow architecture section 8.2. These checks enforce structural
// ordering only; they are not proof of backup verification, authorization, unlock
// or remote commitment. Application workflows must check those prerequisites.
const WalletCommitting WalletState = "COMMITTING"

// Wallet states follow architecture section 8.2. These checks enforce structural
// ordering only; they are not proof of backup verification, authorization, unlock
// or remote commitment. Application workflows must check those prerequisites.
const WalletActive WalletState = "ACTIVE"

// Wallet states follow architecture section 8.2. These checks enforce structural
// ordering only; they are not proof of backup verification, authorization, unlock
// or remote commitment. Application workflows must check those prerequisites.
const WalletLocked WalletState = "LOCKED"

// Wallet states follow architecture section 8.2. These checks enforce structural
// ordering only; they are not proof of backup verification, authorization, unlock
// or remote commitment. Application workflows must check those prerequisites.
const WalletAborting WalletState = "ABORTING"

// Wallet states follow architecture section 8.2. These checks enforce structural
// ordering only; they are not proof of backup verification, authorization, unlock
// or remote commitment. Application workflows must check those prerequisites.
const WalletAborted WalletState = "ABORTED"

// Wallet states follow architecture section 8.2. These checks enforce structural
// ordering only; they are not proof of backup verification, authorization, unlock
// or remote commitment. Application workflows must check those prerequisites.
const WalletCommitUnknown WalletState = "COMMIT_UNKNOWN"

// Wallet states follow architecture section 8.2. These checks enforce structural
// ordering only; they are not proof of backup verification, authorization, unlock
// or remote commitment. Application workflows must check those prerequisites.
const WalletCreateRecoveryRequired WalletState = "CREATE_RECOVERY_REQUIRED"

// Wallet states follow architecture section 8.2. These checks enforce structural
// ordering only; they are not proof of backup verification, authorization, unlock
// or remote commitment. Application workflows must check those prerequisites.
const WalletRecoveryLocked WalletState = "RECOVERY_LOCKED"

// Wallet states follow architecture section 8.2. These checks enforce structural
// ordering only; they are not proof of backup verification, authorization, unlock
// or remote commitment. Application workflows must check those prerequisites.
const WalletRefreshCommitting WalletState = "REFRESH_COMMITTING"

// Wallet states follow architecture section 8.2. These checks enforce structural
// ordering only; they are not proof of backup verification, authorization, unlock
// or remote commitment. Application workflows must check those prerequisites.
const WalletArchived WalletState = "ARCHIVED"

func (s WalletState) Valid() bool {
	switch s {
	case WalletCreatePending, WalletMaterialStaged, WalletBackupReady,
		WalletCommitting, WalletActive, WalletLocked, WalletAborting, WalletAborted,
		WalletCommitUnknown, WalletCreateRecoveryRequired, WalletRecoveryLocked,
		WalletRefreshCommitting, WalletArchived:
		return true
	default:
		return false
	}
}

func (s WalletState) Terminal() bool {
	return s == WalletAborted || s == WalletArchived
}

func (s WalletState) CanTransitionTo(next WalletState) bool {
	if !s.Valid() || !next.Valid() || s.Terminal() {
		return false
	}
	if s == next {
		return true
	}
	switch s {
	case WalletCreatePending:
		return next == WalletMaterialStaged || next == WalletAborting
	case WalletMaterialStaged:
		return next == WalletBackupReady || next == WalletAborting
	case WalletBackupReady:
		return next == WalletCommitting || next == WalletAborting
	case WalletCommitting:
		return next == WalletActive || next == WalletCommitUnknown
	case WalletCommitUnknown:
		return next == WalletCreateRecoveryRequired
	case WalletAborting:
		return next == WalletAborted
	case WalletActive:
		return next == WalletLocked || next == WalletRecoveryLocked ||
			next == WalletRefreshCommitting || next == WalletArchived
	case WalletLocked:
		return next == WalletActive
	default:
		// Recovery and refresh exits require workflow-specific evidence. They
		// remain closed until the respective lifecycle steps implement that proof.
		return false
	}
}

// The two legacy creation kinds remain instance-scoped. Authenticated requests
// have an explicit instance or existing-wallet scope and separate v7 storage.
const OperationInstanceInit OperationKind = "INSTANCE_INIT"

// The two legacy creation kinds remain instance-scoped. Authenticated requests
// have an explicit instance or existing-wallet scope and separate v7 storage.
const OperationWalletCreate OperationKind = "WALLET_CREATE"

// The two legacy creation kinds remain instance-scoped. Authenticated requests
// have an explicit instance or existing-wallet scope and separate v7 storage.
// A durable envelope for authenticated application requests. The trusted
// handler still selects the exact signed BodyType and enforces authorization.
const OperationAuthenticatedRequest OperationKind = "AUTHENTICATED_REQUEST"

func (k OperationKind) Valid() bool {
	return k == OperationInstanceInit || k == OperationWalletCreate || k == OperationAuthenticatedRequest
}

const OperationPending OperationState = "PENDING"

const OperationRunning OperationState = "RUNNING"

const OperationSucceeded OperationState = "SUCCEEDED"

const OperationFailed OperationState = "FAILED"

const OperationRecoveryRequired OperationState = "RECOVERY_REQUIRED"

func (s OperationState) Valid() bool {
	switch s {
	case OperationPending, OperationRunning, OperationSucceeded, OperationFailed, OperationRecoveryRequired:
		return true
	default:
		return false
	}
}

func (s OperationState) Terminal() bool {
	return s == OperationSucceeded || s == OperationFailed
}

func (s OperationState) CanTransitionTo(next OperationState) bool {
	if !s.Valid() || !next.Valid() || s.Terminal() {
		return false
	}
	if s == next {
		return true
	}
	switch s {
	case OperationPending:
		return next == OperationRunning || next == OperationFailed
	case OperationRunning:
		return next == OperationSucceeded || next == OperationFailed || next == OperationRecoveryRequired
	case OperationRecoveryRequired:
		// Only reconciliation of the SAME operation with conclusive evidence
		// may finalize it. This transition check does not supply that evidence.
		return next == OperationSucceeded || next == OperationFailed
	default:
		return false
	}
}
