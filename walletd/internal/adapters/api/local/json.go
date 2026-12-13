package local

import (
	"bytes"
	"encoding/json"
	"errors"
	core "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	"io"
	"mime"
	"net/http"
	"reflect"
	"strings"
	"unicode/utf8"
)

var errMedia = errors.New("unsupported media type")

// DecodeJSON returns a fresh DTO or zero, never a partially decoded request.
// maxBytes is a fixed server bound, not a body-selected option.
func DecodeJSON[T any](w http.ResponseWriter, r *http.Request, maxBytes int64) (out T, err error) {
	bad := core.ErrInvalidMessageEncoding
	if r == nil || r.Body == nil || w == nil || maxBytes < 1 || maxBytes > 4<<20 {
		return out, core.ErrInvalidArgument
	}
	media, params, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/json" || len(params) > 1 || params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8") || r.Header.Get("Content-Encoding") != "" {
		return out, errMedia
	}
	for name := range params {
		if name != "charset" {
			return out, errMedia
		}
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
	defer clear(raw)
	if e != nil {
		return out, e
	}
	if !utf8.Valid(raw) {
		return out, bad
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if token, e := d.Token(); e != nil || token != json.Delim('{') {
		return out, bad
	}
	if e = objectTokens(d, 0); e != nil {
		return out, bad
	}
	if _, e = d.Token(); e != io.EOF {
		return out, bad
	}
	t := reflect.TypeFor[T]()
	if t.Kind() != reflect.Struct || exactFields(raw, t) != nil {
		return out, bad
	}
	var temp T
	defer func() {
		if err != nil {
			clearDTOBytes(reflect.ValueOf(&temp).Elem())
		}
	}()
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&temp) != nil || d.Decode(new(any)) != io.EOF {
		return out, bad
	}
	if e = r.Context().Err(); e != nil {
		return out, e
	}
	return temp, nil
}

func objectTokens(d *json.Decoder, depth int) error {
	seen := map[string]bool{}
	for d.More() {
		t, e := d.Token()
		key, ok := t.(string)
		if e != nil || !ok || seen[key] || strings.ContainsRune(key, utf8.RuneError) || len(seen) >= 4096 {
			return core.ErrInvalidMessageEncoding
		}
		seen[key] = true
		if e = valueTokens(d, depth+1); e != nil {
			return e
		}
	}
	t, e := d.Token()
	if e != nil || t != json.Delim('}') {
		return core.ErrInvalidMessageEncoding
	}
	return nil
}
func valueTokens(d *json.Decoder, depth int) error {
	if depth > 32 {
		return core.ErrInvalidMessageEncoding
	}
	t, e := d.Token()
	if e != nil || t == nil {
		return core.ErrInvalidMessageEncoding
	}
	switch v := t.(type) {
	case json.Delim:
		if v == '{' {
			return objectTokens(d, depth)
		}
		if v != '[' {
			return core.ErrInvalidMessageEncoding
		}
		for d.More() {
			if e = valueTokens(d, depth+1); e != nil {
				return e
			}
		}
		t, e = d.Token()
		if e != nil || t != json.Delim(']') {
			return core.ErrInvalidMessageEncoding
		}
	case string:
		if strings.ContainsRune(v, utf8.RuneError) {
			return core.ErrInvalidMessageEncoding
		}
	case json.Number:
		if strings.ContainsAny(string(v), "-.eE") {
			return core.ErrInvalidMessageEncoding
		}
	}
	return nil
}
func exactFields(raw json.RawMessage, t reflect.Type) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if reflect.PointerTo(t).Implements(reflect.TypeFor[json.Unmarshaler]()) {
		return nil
	}
	switch t.Kind() {
	case reflect.Struct:
		var values map[string]json.RawMessage
		if json.Unmarshal(raw, &values) != nil {
			return core.ErrInvalidMessageEncoding
		}
		fields := map[string]reflect.Type{}
		required := map[string]bool{}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if f.PkgPath != "" {
				continue
			}
			name := strings.Split(f.Tag.Get("json"), ",")[0]
			if name == "-" {
				continue
			}
			if name == "" {
				name = f.Name
			}
			fields[name] = f.Type
			if !strings.Contains(f.Tag.Get("json"), ",omitempty") && !strings.Contains(f.Tag.Get("json"), ",omitzero") {
				required[name] = true
			}
		}
		for k, v := range values {
			field, ok := fields[k]
			if !ok {
				return core.ErrInvalidMessageEncoding
			}
			if e := exactFields(v, field); e != nil {
				return e
			}
			delete(required, k)
		}
		if len(required) != 0 {
			return core.ErrInvalidMessageEncoding
		}
	case reflect.Array, reflect.Slice:
		if t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Uint8 {
			var encoded string
			if json.Unmarshal(raw, &encoded) != nil {
				return core.ErrInvalidMessageEncoding
			}
			return nil
		}
		var values []json.RawMessage
		if json.Unmarshal(raw, &values) != nil || t.Kind() == reflect.Array && len(values) != t.Len() {
			return core.ErrInvalidMessageEncoding
		}
		for _, v := range values {
			if e := exactFields(v, t.Elem()); e != nil {
				return e
			}
		}
	case reflect.Map:
		var values map[string]json.RawMessage
		if t.Key().Kind() != reflect.String || json.Unmarshal(raw, &values) != nil {
			return core.ErrInvalidMessageEncoding
		}
		for _, v := range values {
			if e := exactFields(v, t.Elem()); e != nil {
				return e
			}
		}
	}
	return nil
}

// Clear owned decoded byte slices if a later field/context check fails. This
// does not claim to erase copies inside Go's JSON/runtime/network buffers.
func clearDTOBytes(v reflect.Value) {
	if !v.IsValid() {
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			clearDTOBytes(v.Elem())
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).PkgPath == "" {
				clearDTOBytes(v.Field(i))
			}
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			clear(v.Bytes())
		} else {
			for i := 0; i < v.Len(); i++ {
				clearDTOBytes(v.Index(i))
			}
		}
	}
}
