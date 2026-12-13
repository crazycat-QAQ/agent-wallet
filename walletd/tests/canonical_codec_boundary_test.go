package tests

import (
	protocolports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/protocol"
	"reflect"
	"strings"
	"testing"
)

func TestCanonicalCodecOnlyAcceptsTypedMessages(t *testing.T) {
	codec := reflect.TypeFor[protocolports.CanonicalCodec]()
	for i := range codec.NumMethod() {
		method := codec.Method(i)
		if method.Type.NumIn() != 1 {
			t.Fatalf("%s permits extra domain/options arguments", method.Name)
		}
		input := method.Type.In(0)
		if strings.HasPrefix(method.Name, "DecodeSigned") {
			if input != reflect.TypeFor[[]byte]() {
				t.Fatalf("%s must parse bounded wire bytes", method.Name)
			}
		} else if input.Kind() != reflect.Struct || input.PkgPath() != modulePath+"/internal/domain/identity" {
			t.Errorf("%s accepts arbitrary value/domain/raw bytes", method.Name)
		}
	}
}
