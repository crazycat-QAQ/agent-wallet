package wallet

import "testing"

func TestReadyRequiresSameCandidatePublicFields(t *testing.T) {
	a := CreationMaterial{Public: CreationPublic{Root: [33]byte{2}, Parties: [2]string{"party-a", "party-b"}}}
	a.Config[0] = 1
	a.Backup[0] = 2
	a.Public.Chain[0] = 3
	b := a
	b.Backup[0]++
	if !a.SameConfig(b) {
		t.Fatal("independent backups must differ")
	}
	for _, change := range []func(*CreationMaterial){func(v *CreationMaterial) { v.Config[0]++ }, func(v *CreationMaterial) { v.Public.Root[0]++ }, func(v *CreationMaterial) { v.Public.Chain[0]++ }, func(v *CreationMaterial) { v.Public.Parties[1] = "other" }} {
		b = a
		change(&b)
		if a.SameConfig(b) {
			t.Fatal("mixed public identity")
		}
	}
}
