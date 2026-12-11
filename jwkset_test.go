/*-
 * Copyright 2026 The Go JOSE Authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package jose

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"testing"
)

func marshalJWKForTest(t *testing.T, k JSONWebKey) string {
	t.Helper()
	b, err := k.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func mldsaPublicJWKForTest(t *testing.T, kid string) JSONWebKey {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	return JSONWebKey{Key: priv.PublicKey(), KeyID: kid, Algorithm: string(MLDSA44)}
}

func TestParseJSONWebKeySetMixed(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecJWK := marshalJWKForTest(t, JSONWebKey{Key: &ec.PublicKey, KeyID: "ec1", Algorithm: "ES256"})
	akpJWK := marshalJWKForTest(t, mldsaPublicJWKForTest(t, "akp1"))

	// The unknown key has members that would fail if they were decoded.
	unknown := `{"kty":"FUTURE","kid":"fut1","n":"!!not base64!!","x5c":["@@@"]}`
	badCurve := `{"kty":"EC","kid":"p224","crv":"P-224","x":"AQ","y":"AQ"}`

	data := fmt.Sprintf(`{"keys":[%s,%s,%s,%s]}`, ecJWK, unknown, akpJWK, badCurve)
	set, err := ParseJSONWebKeySet([]byte(data))
	if err != nil {
		t.Fatal(err)
	}

	keys := set.Keys()
	if len(keys) != 2 || keys[0].KeyID != "ec1" || keys[1].KeyID != "akp1" {
		t.Fatalf("unexpected keys: %+v", keys)
	}
	if _, ok := keys[1].Key.(*mldsa.PublicKey); !ok {
		t.Errorf("AKP key is %T, want *mldsa.PublicKey", keys[1].Key)
	}

	// The same set is an error in strict mode.
	if _, err := ParseJSONWebKeySet([]byte(data), FailOnUnsupportedKeys()); !errors.Is(err, ErrUnsupportedKeyType) {
		t.Errorf("FailOnUnsupportedKeys: got %v, want ErrUnsupportedKeyType", err)
	}
	for _, only := range []string{unknown, badCurve} {
		_, err := ParseJSONWebKeySet([]byte(`{"keys":[`+only+`]}`), FailOnUnsupportedKeys())
		if !errors.Is(err, ErrUnsupportedKeyType) {
			t.Errorf("FailOnUnsupportedKeys with %s: got %v", only, err)
		}
	}
}

func TestParseJSONWebKeySetUnknownAKPAlgorithm(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecJWK := marshalJWKForTest(t, JSONWebKey{Key: &ec.PublicKey, KeyID: "ec1", Algorithm: "ES256"})
	// An AKP key for an algorithm go-jose doesn't know about, such as one from a
	// future specification, is skipped like any other unsupported key.
	slh := `{"kty":"AKP","alg":"SLH-DSA-SHA2-128s","kid":"slh","pub":"AQ"}`
	data := `{"keys":[` + ecJWK + `,` + slh + `]}`

	set, err := ParseJSONWebKeySet([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Keys()) != 1 || set.Keys()[0].KeyID != "ec1" {
		t.Errorf("unexpected keys: %+v", set.Keys())
	}

	_, err = ParseJSONWebKeySet([]byte(data), FailOnUnsupportedKeys())
	if !errors.Is(err, ErrUnsupportedKeyType) {
		t.Errorf("FailOnUnsupportedKeys: got %v, want ErrUnsupportedKeyType", err)
	}
}

func TestParseJSONWebKeySetErrors(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privateEC := marshalJWKForTest(t, JSONWebKey{Key: ec})
	akp := mldsaPublicJWKForTest(t, "akp")
	badAKP := fmt.Sprintf(`{"kty":"AKP","alg":%q,"pub":"AQ"}`, akp.Algorithm)

	tests := []struct {
		name string
		data string
	}{
		{"missing keys", `{}`},
		{"null keys", `{"keys":null}`},
		{"keys not an array", `{"keys":{}}`},
		{"not an object", `[]`},
		{"not json", `{"keys":`},
		{"key not an object", `{"keys":[1]}`},
		{"kty not a string", `{"keys":[{"kty":1}]}`},
		{"missing kty", `{"keys":[{"kid":"a"}]}`},
		{"malformed EC", `{"keys":[{"kty":"EC","crv":"P-256","x":"AQ","y":"AQ"}]}`},
		{"malformed AKP", `{"keys":[` + badAKP + `]}`},
		{"private key", `{"keys":[` + privateEC + `]}`},
		{"error after a skipped key", `{"keys":[{"kty":"FUTURE"},{"kty":"EC","crv":"P-256","x":"AQ","y":"AQ"}]}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			set, err := ParseJSONWebKeySet([]byte(tc.data))
			if err == nil {
				t.Fatalf("expected an error, got set %+v", set)
			}
			if set != nil {
				t.Errorf("expected nil set on error, got %v", set)
			}
		})
	}

	// The private parser accepts the private key that the public one rejects.
	set, err := ParseJSONWebKeySet([]byte(`{"keys":[`+privateEC+`]}`), AllowPrivateKeys())
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Keys()) != 1 {
		t.Errorf("got %d keys, want 1", len(set.Keys()))
	}
}

func TestParseJSONWebKeySetEmpty(t *testing.T) {
	for _, data := range []string{`{"keys":[]}`, `{"keys":[],"other":1}`} {
		set, err := ParseJSONWebKeySet([]byte(data))
		if err != nil {
			t.Fatalf("%s: %v", data, err)
		}
		if len(set.Keys()) != 0 {
			t.Errorf("%s: got %d keys", data, len(set.Keys()))
		}
	}
}

func TestParseJSONWebKeySetAllSkipped(t *testing.T) {
	set, err := ParseJSONWebKeySet([]byte(`{"keys":[{"kty":"A"},{"kty":"B","kid":"b"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Keys()) != 0 {
		t.Errorf("got %d keys, want 0", len(set.Keys()))
	}
}

func TestVerifyWithParsedSetContainingAKP(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecJWK := marshalJWKForTest(t, JSONWebKey{Key: &ec.PublicKey, KeyID: "ec1", Algorithm: "ES256"})
	akpJWK := marshalJWKForTest(t, mldsaPublicJWKForTest(t, "akp1"))
	set, err := ParseJSONWebKeySet([]byte(`{"keys":[` + akpJWK + `,` + ecJWK + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Keys()) != 2 {
		t.Fatalf("got %d keys, want 2", len(set.Keys()))
	}

	signer, err := NewSigner(SigningKey{Algorithm: ES256, Key: JSONWebKey{Key: ec, KeyID: "ec1"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := signer.Sign([]byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	compact, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseSigned(compact, []SignatureAlgorithm{ES256})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := parsed.Verify(set)
	if err != nil {
		t.Fatal(err)
	}
	if string(payload) != "payload" {
		t.Errorf("got payload %q", payload)
	}
}

func TestParseJSONWebKeySetOnSkippedKeyUnknownAKPAlgorithm(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecJWK := marshalJWKForTest(t, JSONWebKey{Key: &ec.PublicKey, KeyID: "ec1", Algorithm: "ES256"})
	data := `{"keys":[` + ecJWK + `,{"kty":"AKP","alg":"SLH-DSA-SHA2-128s","kid":"slh","pub":"AQ"}]}`

	var calls int
	set, err := ParseJSONWebKeySet([]byte(data), OnSkippedKey(func(kid, kty string, err error) {
		calls++
		if kid != "slh" || kty != "AKP" || !errors.Is(err, ErrUnsupportedKeyType) {
			t.Errorf("OnSkippedKey(%q, %q, %v), want slh, AKP, ErrUnsupportedKeyType", kid, kty, err)
		}
	}))
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || len(set.Keys()) != 1 || set.Keys()[0].KeyID != "ec1" {
		t.Errorf("got %d callbacks and keys %+v, want 1 callback and only ec1", calls, set.Keys())
	}
}

func TestParseJSONWebKeySetOnSkippedKey(t *testing.T) {
	type skip struct{ kid, kty string }
	var got []skip
	data := `{"keys":[
		{"kty":"FUTURE","kid":"fut1","n":"!!not base64!!"},
		{"kty":"oct","kid":"sym","k":"AAAA"},
		{"kty":"EC","kid":"p224","crv":"P-224","x":"AQ","y":"AQ"}]}`
	set, err := ParseJSONWebKeySet([]byte(data), AllowPrivateKeys(), OnSkippedKey(func(kid, kty string, err error) {
		if !errors.Is(err, ErrUnsupportedKeyType) {
			t.Errorf("%s: got %v, want ErrUnsupportedKeyType", kid, err)
		}
		got = append(got, skip{kid, kty})
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Keys()) != 1 || set.Keys()[0].KeyID != "sym" {
		t.Errorf("unexpected keys: %+v", set.Keys())
	}
	want := []skip{{"fut1", "FUTURE"}, {"p224", "EC"}}
	if !slices.Equal(got, want) {
		t.Errorf("skipped %v, want %v", got, want)
	}

	// In strict mode the set fails and nothing is reported as skipped.
	got = nil
	_, err = ParseJSONWebKeySet([]byte(data), FailOnUnsupportedKeys(), AllowPrivateKeys(), OnSkippedKey(func(kid, kty string, err error) {
		got = append(got, skip{kid, kty})
	}))
	if !errors.Is(err, ErrUnsupportedKeyType) || len(got) != 0 {
		t.Errorf("strict mode: err=%v, callbacks=%v", err, got)
	}
}
