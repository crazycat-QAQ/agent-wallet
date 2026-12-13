package canonicalcbor

import (
	"strconv"
	"testing"
)

// Canonical syntax alone is insufficient: the fixed protocol schema requires
// integer field numbers, including in every nested map. Text aliases must not
// decode to the same signed message and then silently re-encode differently.
func TestSignedMessagesRejectTextFieldNumberAliases(t *testing.T) {
	m := testModes(t)
	for _, tc := range messageCases(t, m) {
		for _, path := range mapPaths(tc.fields) {
			fields := cloneFields(tc.fields)
			text := make(map[string]any)
			for k, v := range fieldsAt(fields, path) {
				text[strconv.FormatUint(k, 10)] = v
			}
			var input any = text
			if len(path) != 0 {
				fieldsAt(fields, path[:len(path)-1])[path[len(path)-1]] = text
				input = fields
			}
			rejectMessage(t, tc, marshalFixture(t, m, input))
		}
	}
}
