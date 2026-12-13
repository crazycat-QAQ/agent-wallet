package core

// PolicySyncPending describes an observation, never an authorization.
type PolicySyncPending struct {
	Reason          string
	LastPeerLeaseAt int64
	LastVersion     StateVersion
	LastVerifiedAt  int64
}

func (e *PolicySyncPending) Error() string { return ErrPolicySyncPending.Error() }
func (e *PolicySyncPending) Unwrap() error { return ErrPolicySyncPending }

// NodeLeaseView contains public observations only. Zero expiry means unknown.
type NodeLeaseView struct {
	LastVerifiedAt    int64  `json:"last_verified_at_ms,omitempty"`
	InstanceLifetime  string `json:"instance_lifetime,omitempty"`
	InstanceExpiresAt int64  `json:"instance_expires_at_ms,omitempty"`
	Instance          string `json:"instance_state"`
	Wallet            string `json:"wallet_state"`
	ObservedAt        int64  `json:"observed_at_ms,omitempty"`
	ExpiresAt         int64  `json:"wallet_expires_at_ms,omitempty"`
}

func UnknownLease() NodeLeaseView { return NodeLeaseView{Instance: "UNKNOWN", Wallet: "UNKNOWN"} }

type WalletLeaseView struct {
	Local  NodeLeaseView  `json:"local"`
	Policy *NodeLeaseView `json:"policy,omitempty"`
}

type PaymentBlockView struct {
	Reason     string          `json:"reason"`
	Leases     WalletLeaseView `json:"leases"`
	ObservedAt int64           `json:"observed_at_ms"`
}

type WalletBlock string

func (b WalletBlock) Error() string { return string(b) }

const (
	BothWalletsLocked  WalletBlock = "BOTH_WALLETS_LOCKED"
	LocalWalletLocked  WalletBlock = "LOCAL_WALLET_LOCKED"
	PolicyWalletLocked WalletBlock = "POLICY_WALLET_LOCKED"
	LocalLeaseUnknown  WalletBlock = "LOCAL_LEASE_UNKNOWN"
	PolicyLeaseUnknown WalletBlock = "POLICY_LEASE_UNKNOWN"
)

func (v WalletLeaseView) Blocker() error {
	if v.Local.Instance == "SEALED" {
		return ErrInstanceSealed
	}
	if v.Local.Wallet == "LOCKED" && v.Policy != nil && v.Policy.Wallet == "LOCKED" {
		return BothWalletsLocked
	}
	if v.Local.Wallet == "LOCKED" {
		return LocalWalletLocked
	}
	if v.Local.Wallet != "UNLOCKED" {
		return LocalLeaseUnknown
	}
	if v.Policy != nil {
		if v.Policy.Wallet == "LOCKED" {
			return PolicyWalletLocked
		}
		if v.Policy.Wallet != "UNLOCKED" {
			return PolicyLeaseUnknown
		}
	}
	return nil
}

func (v WalletLeaseView) NextAction() string {
	switch v.Blocker() {
	case BothWalletsLocked:
		return "owner_unlock_both_wallets"
	case LocalWalletLocked:
		return "owner_unlock_local_wallet"
	case PolicyWalletLocked:
		return "owner_unlock_policy_wallet"
	case LocalLeaseUnknown:
		return "check_local_node"
	case PolicyLeaseUnknown:
		return "check_policy_connection"
	case ErrInstanceSealed:
		return "owner_unseal_local_node"
	}
	return ""
}
