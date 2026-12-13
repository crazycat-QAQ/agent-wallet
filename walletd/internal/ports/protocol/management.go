package protocol

import management "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
import identity "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"

import core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"

type ManagementCodec interface {
	InputInfoForRole(management.Body, core.NodeRole, uint32, identity.MessageDigest) ([]byte, error)
	DecodeProtectorLookup([]byte, core.NodeRole) (management.Body, string, identity.MessageDigest, bool, error)
	RemoteInputInfo(management.Body, uint32, identity.MessageDigest) ([]byte, error)
	DecodeOperationLookup([]byte) (management.Body, string, identity.MessageDigest, bool, error)
	DecodeBindingApplication([]byte, bool) (management.BindingApplication, error)
	EncodeManagement(management.Body) ([]byte, error)
	DecodeManagement([]byte) (management.Body, error)
	HashManagement(management.Body) (identity.MessageDigest, error)
}
