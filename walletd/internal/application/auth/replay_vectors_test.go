package auth

import (
	"encoding/hex"
	"encoding/json"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"os"
	"testing"
)

func TestReplayBindingsMatchIndependentPython(t *testing.T) {
	var catalog struct {
		Version int
		Vectors []struct {
			Name, Instance, Kind, Principal, SubjectWallet, Domain, Environment, ResourceKind, Wallet, BodyType, BodyHash, RequestID, Caller, RequestHash string
			Credential                                                                                                                                    uint64
		}
	}
	b, e := os.ReadFile("../../../../protocol/testdata/v1/replay_bindings_v1.json")
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(b, &catalog); e != nil {
		t.Fatal(e)
	}
	if catalog.Version != 1 || len(catalog.Vectors) != 6 {
		t.Fatal("incomplete replay vectors")
	}
	for _, v := range catalog.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			subject := identitymodel.ReplaySubject{InstanceID: domaincore.InstanceID(v.Instance), WalletID: domaincore.WalletID(v.SubjectWallet), Kind: identitymodel.PrincipalType(v.Kind), PrincipalID: v.Principal, CredentialVersion: identitymodel.CredentialVersion(v.Credential)}
			if subject.Validate() != nil {
				t.Fatal("invalid independent subject")
			}
			raw, e := hex.DecodeString(v.BodyHash)
			if e != nil || len(raw) != 32 {
				t.Fatal("bad body hash")
			}
			p := &principalContext{resource: identitymodel.MessageResource{Kind: identitymodel.ResourceKind(v.ResourceKind), InstanceID: subject.InstanceID, WalletID: domaincore.WalletID(v.Wallet)}, header: identitymodel.MessageHeader{Domain: identitymodel.MessageDomain(v.Domain), Environment: v.Environment, BodyType: identitymodel.BodyType(v.BodyType), BodyHash: identitymodel.MessageDigest(raw)}, request: identitymodel.RequestBinding{RequestID: v.RequestID}}
			if replayCaller(subject, p.header.Domain) != v.Caller {
				t.Fatal("caller binding changed")
			}
			h := replayRequestHash(p)
			if hex.EncodeToString(h[:]) != v.RequestHash {
				t.Fatal("stable request commitment changed")
			}
		})
	}
}
