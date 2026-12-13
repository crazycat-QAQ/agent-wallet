package canonicalcbor

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	signatures "github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/management"
)

type remoteSample struct {
	Node, Action, Operation string
	Body, Proof, Package    []byte
	Input                   []byte `json:"sealed_input"`
	Hash                    string `json:"body_hash"`
	Lookup                  *struct{ Body, Proof []byte }
}

// Open a TS packet with the node's own role, identity and public management body.
func openManagementFixture(t *testing.T, codec *ManagementCodec, node string, b management.Body, box []byte) ([]byte, error) {
	t.Helper()
	role, seed := "local", byte(31)
	if node == "B" {
		role, seed = "policy", 32
	}
	if string(b.Instance) != node || (b.Action != management.ChangeProtector && !strings.HasPrefix(string(b.Action), "mpc.") && role != "local") {
		return nil, core.ErrScopeMismatch
	}
	digest := sha256.Sum256(box)
	if len(box) < 84 || len(box) > 2136 || binary.BigEndian.Uint32(box) != 2 || hex.EncodeToString(digest[:]) != b.InputID {
		return nil, core.ErrAuthenticationFailed
	}
	sk, err := hpke.DHKEM(ecdh.X25519()).NewPrivateKey(bytes.Repeat([]byte{seed}, 32))
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(append([]byte("agent-wallet/owner-recipient/x25519/v1\x00"), sk.PublicKey().Bytes()...))
	if !bytes.Equal(pin[:], box[4:36]) {
		return nil, core.ErrAuthenticationFailed
	}
	b.InputID = strings.Repeat("0", 64)
	base, err := codec.HashManagement(b)
	if err != nil {
		return nil, err
	}
	info, err := codec.m.enc.Marshal(map[int]any{1: "agent-wallet/owner-management-input/v1", 2: 1, 3: role, 4: base[:], 5: 2, 6: pin[:]})
	if err != nil {
		t.Fatal(err)
	}
	return hpke.Open(sk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, box[36:])
}

func TestOwnerRemoteManagementVectors(t *testing.T) {
	var fixture struct {
		Owner      string `json:"owner_public"`
		AgentProof []byte `json:"agent_proof"`
		Samples    []remoteSample
	}
	raw, err := os.ReadFile("../../../../protocol/testdata/owner-remote-management-v1/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &fixture); err != nil || len(fixture.Samples) != 12 {
		t.Fatal("bad fixture", err)
	}
	codec, _ := NewManagementCodec()
	wire, _ := New()
	verifier, _ := signatures.New(wire)
	pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)).Public().(ed25519.PublicKey)
	if hex.EncodeToString(pub) != fixture.Owner {
		t.Fatal("fixture Owner")
	}
	owner := identity.IdentityPublicKey(pub)
	verify := func(t *testing.T, proof []byte, b management.Body, hash identity.MessageDigest, typ, op string) identity.OwnerCommand {
		t.Helper()
		p, e := wire.DecodeSignedOwnerCommand(proof)
		if e != nil {
			t.Fatal(e)
		}
		m := p.Message
		if m.Header.BodyHash != hash || string(m.Header.BodyType) != typ || m.Header.CredentialVersion != 2 ||
			m.Header.Environment != b.Environment || m.Header.Resource != b.Resource() || m.Request.RequestID != op ||
			m.Request.IdempotencyKey != op || m.MessageID != op || m.Expiry-m.IssuedAt != 300000 {
			t.Fatal("invalid Owner scope")
		}
		if err := verifier.VerifyOwnerCommand(context.Background(), owner, p); err != nil {
			t.Fatal(err)
		}
		other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{44}, 32)).Public().(ed25519.PublicKey)
		if verifier.VerifyOwnerCommand(context.Background(), identity.IdentityPublicKey(other), p) == nil {
			t.Fatal("wrong Owner accepted")
		}
		if _, err := wire.DecodeSignedAgentRequest(proof); err == nil {
			t.Fatal("Owner proof accepted as Agent")
		}
		return m
	}
	agentProof, err := wire.DecodeSignedAgentRequest(fixture.AgentProof)
	agent := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{44}, 32)).Public().(ed25519.PublicKey)
	if err != nil || verifier.VerifyAgentRequest(context.Background(), identity.IdentityPublicKey(agent), agentProof) != nil {
		t.Fatal("invalid Agent test proof", err)
	}
	if _, err = wire.DecodeSignedOwnerCommand(fixture.AgentProof); err == nil {
		t.Fatal("Agent proof accepted as Owner")
	}
	for _, s := range fixture.Samples {
		t.Run(s.Node+"/"+s.Action, func(t *testing.T) {
			b, e := codec.DecodeManagement(s.Body)
			if e != nil {
				t.Fatal(e)
			}
			rule, ok := b.Action.Permission()
			role := core.RoleLocal
			if s.Node == "B" {
				role = core.RolePolicy
			}
			if !ok || !rule.AllowsRole(role) || rule.Principal != identity.PrincipalOwner || b.Environment != "test" ||
				string(b.Action) != s.Action || string(b.Operation) != s.Operation || string(b.Instance) != s.Node {
				t.Fatal("wrong scope")
			}
			h, e := codec.HashManagement(b)
			if e != nil || hex.EncodeToString(h[:]) != s.Hash {
				t.Fatal("body hash", e)
			}
			typ := string(rule.BodyType)
			if b.Action != management.HDHealth && b.Action != management.MPCHealth {
				typ = string(b.Action) + ".sealed.v1"
			}
			m := verify(t, s.Proof, b, h, typ, s.Operation)
			if b.Action != management.ChangeProtector && len(s.Input) > 0 && m.Header.BodyType == rule.BodyType {
				t.Fatal("sealed proof accepted by plaintext management action")
			}
			if b.Action == management.HDHealth || b.Action == management.MPCHealth {
				if m.CommandSequence != 1 || m.PreviousCommandHash != (identity.MessageDigest{}) {
					t.Fatal("health read slot")
				}
			} else if m.CommandSequence != 3 || !bytes.Equal(m.PreviousCommandHash[:], bytes.Repeat([]byte{5}, 32)) {
				t.Fatal("command chain")
			}
			var password, recovery []byte
			switch b.Action {
			case management.ChangeProtector:
				if b.ExpectedVersion != 3 || m.Header.BodyType != rule.BodyType {
					t.Fatal("wrong protector change scope")
				}
				password = []byte("public-test-wallet-password")
				recovery = []byte("public-new-password")
			case management.VerifyBackup, management.Backup:
				password = []byte("public-test-wallet-password")
				recovery = bytes.Repeat([]byte{9}, 32)
			case identity.ActionWalletCreate, identity.ActionWalletUnlock:
				password = []byte("public-test-wallet-password")
			case management.VerifyStored, management.MPCVerify:
				recovery = bytes.Repeat([]byte{9}, 32)
			case management.HDHealth, management.MPCHealth:
				if len(s.Input) > 0 || b.InputID != "" {
					t.Fatal("unexpected health input")
				}
			default:
				t.Fatal("unexpected action")
			}
			if b.Action == management.VerifyBackup {
				if len(s.Package) == 0 || sha256.Sum256(s.Package) != b.PackageHash {
					t.Fatal("package mismatch")
				}
			} else if len(s.Package) != 0 {
				t.Fatal("unexpected package")
			}
			if password != nil || recovery != nil {
				plain, e := openManagementFixture(t, codec, s.Node, b, s.Input)
				want := binary.BigEndian.AppendUint16(nil, uint16(len(password)))
				want = append(want, password...)
				want = binary.BigEndian.AppendUint16(want, uint16(len(recovery)))
				want = append(want, recovery...)
				if e != nil || !bytes.Equal(plain, want) {
					t.Fatal("wrong HPKE plaintext", e)
				}
				other := "B"
				if s.Node == "B" {
					other = "A"
				}
				alternate := b
				alternate.Instance = core.InstanceID(other)
				if _, e = openManagementFixture(t, codec, other, alternate, s.Input); e == nil {
					t.Fatal("wrong node accepted")
				}
				if b.Action == management.ChangeProtector {
					alternate = b
					alternate.Wallet = "W2"
					if _, e = openManagementFixture(t, codec, s.Node, alternate, s.Input); e == nil {
						t.Fatal("wrong wallet accepted")
					}
					alternate = b
					alternate.Action = identity.ActionWalletUnlock
					if _, e = openManagementFixture(t, codec, s.Node, alternate, s.Input); e == nil {
						t.Fatal("wrong purpose accepted")
					}
					tampered := bytes.Clone(s.Input)
					tampered[len(tampered)-1] ^= 1
					if _, e = openManagementFixture(t, codec, s.Node, b, tampered); e == nil {
						t.Fatal("modified ciphertext accepted")
					}
				}
				if b.Action == identity.ActionWalletUnlock {
					alternate = b
					alternate.Action = management.VerifyStored
					alternate.DurationSeconds = 0
					alternate.PackageHash = sha256.Sum256([]byte("package"))
					if _, e = openManagementFixture(t, codec, s.Node, alternate, s.Input); e == nil {
						t.Fatal("unlock box accepted for verification")
					}
				}
			}
			if s.Lookup != nil {
				const domain = "agent-wallet/owner-operation-read/v1"
				id := "find-" + s.Operation
				encoded, e := codec.m.enc.Marshal(map[int]any{1: domain, 2: 1, 3: string(role), 4: id, 5: s.Body})
				if e != nil || !bytes.Equal(encoded, s.Lookup.Body) {
					t.Fatal("lookup body", e)
				}
				h := identity.MessageDigest(auditDigest(domain, encoded))
				m := verify(t, s.Lookup.Proof, b, h, "owner.operation.read.v1", id)
				if m.CommandSequence != 1 || m.PreviousCommandHash != (identity.MessageDigest{}) {
					t.Fatal("lookup consumed write slot")
				}
			}
		})
	}
}
