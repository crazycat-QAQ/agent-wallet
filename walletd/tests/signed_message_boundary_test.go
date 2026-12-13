package tests

import (
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	"reflect"
	"testing"
)

func TestSignedMessagesHaveClosedValueTypes(t *testing.T) {
	var visit func(reflect.Type)
	visit = func(typ reflect.Type) {
		switch typ.Kind() {
		case reflect.String, reflect.Uint64:
		case reflect.Array:
			if typ != reflect.TypeFor[identitymodel.SigningKeyID]() && typ != reflect.TypeFor[identitymodel.MessageDigest]() && typ != reflect.TypeFor[identitymodel.MessageSignature]() {
				t.Errorf("unreviewed byte array in signed DTO: %s", typ)
			}
		case reflect.Struct:
			for i := range typ.NumField() {
				f := typ.Field(i)
				if !f.IsExported() || f.Anonymous || f.Tag.Get("cbor") != "" {
					t.Errorf("unexpected wire/opaque field %s.%s", typ, f.Name)
				}
				visit(f.Type)
			}
		default:
			t.Errorf("signed DTO contains mutable, dynamic or floating-point field: %s", typ)
		}
	}
	for _, typ := range []reflect.Type{reflect.TypeFor[identitymodel.SignedAgentRequest](), reflect.TypeFor[identitymodel.SignedOwnerCommand](), reflect.TypeFor[identitymodel.SignedRecoveryCommand](), reflect.TypeFor[identitymodel.SignedPeerEnvelope]()} {
		visit(typ)
	}
}
