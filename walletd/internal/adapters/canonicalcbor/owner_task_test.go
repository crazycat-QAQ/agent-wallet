package canonicalcbor

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	model "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/pairing"
	"os"
	"path/filepath"
	"testing"
)

func TestOwnerTaskReferenceVectors(t *testing.T) {
	for file, count := range map[string]int{"vectors.json": 4, "protected-v1.json": 3, "sealed-v1.json": 3} {
		t.Run(file, func(t *testing.T) {
			raw, e := os.ReadFile(filepath.Join("..", "..", "..", "..", "protocol", "testdata", "owner-task-v1", file))
			if e != nil {
				t.Fatal(e)
			}
			var vs []struct {
				ID, Kind string
				Body     string `json:"body_hex"`
				Hash     string `json:"hash_hex"`
			}
			if json.Unmarshal(raw, &vs) != nil || len(vs) != count {
				t.Fatal("bad reference cases")
			}
			c, _ := NewPairingCodec()
			for _, v := range vs {
				b, e := hex.DecodeString(v.Body)
				if e != nil {
					t.Fatal(e)
				}
				task, e := c.DecodeOwnerTask(b)
				if e != nil || string(task.ID) != v.ID || string(task.Kind) != v.Kind {
					t.Fatal(v.ID, e)
				}
				if file == "protected-v1.json" {
					a, _ := model.CommitProtection([]byte("test wallet A"), bytes.Repeat([]byte{18}, 32))
					b, _ := model.CommitProtection([]byte("test wallet B"), bytes.Repeat([]byte{87}, 32))
					if task.Protection != (model.TaskProtection{Local: a, Policy: b}) || task.BodyType() != model.ProtectedTaskBodyType {
						t.Fatal("wrong node commitments")
					}
					reused := task
					reused.Protection.Policy.RecoveryID = a.RecoveryID
					if _, e := c.EncodeOwnerTask(reused); e == nil {
						t.Fatal("reused offline key")
					}
				}
				expected, e := c.EncodeOwnerTask(task)
				if e != nil || !bytes.Equal(expected, b) {
					t.Fatal(v.ID, e)
				}
				h, e := c.HashOwnerTask(task)
				if e != nil || hex.EncodeToString(h[:]) != v.Hash {
					t.Fatal("wrong Owner signing input")
				}
				if _, e = c.DecodeOwnerTask(append(b, 0)); e == nil {
					t.Fatal("accepted trailing fields")
				}
			}
		})
	}
}
