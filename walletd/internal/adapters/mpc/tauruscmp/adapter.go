// Package tauruscmp owns the walletd wire and secret-material boundary for the
// pinned Taurus implementation. Admission, encryption and activation belong
// to the wallet task and its storage services.
package tauruscmp

import "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"

// Version tags accompany persisted Config bytes. A new encoding needs an
// explicit reader or migration, even when its public wallet address is unchanged.
const (
	ProtocolID            = pairing.ProtocolCMP
	AdapterVersion        = 1
	ConfigEncodingVersion = 1
	LibraryCommit         = "d489e309bba491d9cfb565dee14d76900948e497"
)
