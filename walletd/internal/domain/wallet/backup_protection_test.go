package wallet

import "testing"

func TestBackupReferencesRequireIndependentKMSKeys(t *testing.T) {
	const mrk = "key/mrk-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	a := BackupProtection{BackupAWSKMS, "arn:aws:kms:us-east-1:123456789012:" + mrk}
	b := BackupProtection{BackupAWSKMS, "arn:aws:kms:us-west-2:123456789012:" + mrk}
	if !a.Valid() || !b.Valid() || a.IndependentOf(b) {
		t.Fatal("related region keys")
	}
	b.KeyRef = "arn:aws:kms:us-west-2:123456789012:key/00112233-4455-6677-8899-aabbccddeeff"
	if !b.Valid() || !a.IndependentOf(b) {
		t.Fatal("distinct key reference")
	}
	for _, ref := range []string{"alias/w1", "arn:aws:kms:us-east-1:123456789012:alias/test", "arn:aws:kms:us-east-1:123456789012:key/example"} {
		if (BackupProtection{BackupAWSKMS, ref}).Valid() {
			t.Fatal("non-key ARN accepted")
		}
	}
}
