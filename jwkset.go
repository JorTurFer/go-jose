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
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
)

// JWKSetOption changes how [ParseJSONWebKeySet] behaves.
type JWKSetOption func(*jwkSetOptions)

type jwkSetOptions struct {
	failOnUnsupported bool
	allowPrivate      bool
	onSkipped         func(kid, kty string, err error)
}

func (o *jwkSetOptions) skipped(kid, kty string, err error) {
	if o.onSkipped != nil {
		o.onSkipped(kid, kty, err)
	}
}

// FailOnUnsupportedKeys makes ParseJSONWebKeySet fail if the set contains a key
// that is not supported: one with an unknown "kty", or one that decodes to
// [ErrUnsupportedKeyType]. By default such keys are left out of the result.
//
// The default is the right choice for a set you don't control, such as one
// fetched from a jwks_uri. Skipping a key doesn't reduce security: a token
// signed with a key that was skipped fails verification with
// [ErrJWKSKidNotFound], like a token signed with any other key that isn't in
// the set. Use this option only to validate strictly a set that you produce
// yourself.
func FailOnUnsupportedKeys() JWKSetOption {
	return func(o *jwkSetOptions) { o.failOnUnsupported = true }
}

// AllowPrivateKeys makes ParseJSONWebKeySet accept keys with private
// parameters. By default they are rejected, which makes the function safe to
// use with untrusted input. Do not use this option with untrusted input.
func AllowPrivateKeys() JWKSetOption {
	return func(o *jwkSetOptions) { o.allowPrivate = true }
}

// OnSkippedKey registers a function that ParseJSONWebKeySet calls for each key
// it leaves out of the result, in the order they appear in the set. kid and kty
// are the key's "kid" and "kty" members; kid is empty if the key has none, and
// kty is never empty. err satisfies errors.Is(err, ErrUnsupportedKeyType). The
// function is never called when [FailOnUnsupportedKeys] is set.
func OnSkippedKey(f func(kid, kty string, err error)) JWKSetOption {
	return func(o *jwkSetOptions) { o.onSkipped = f }
}

// knownKeyTypes are the "kty" values go-jose may be able to decode. Whether a
// particular key of such a type is supported (curve, size, Go version) is
// decided while decoding it.
var knownKeyTypes = map[string]bool{
	"EC":  true,
	"RSA": true,
	"oct": true,
	"OKP": true,
	"AKP": true,
}

// ParseJSONWebKeySet parses a JWK Set (RFC 7517, Section 5).
//
// RFC 7517, Section 5 says that implementations SHOULD ignore keys in a set
// whose "kty" they do not understand, or whose parameters are out of the
// supported ranges. By default such keys are left out of the returned set; use
// [FailOnUnsupportedKeys] to make them an error instead. A key of a known type
// that is malformed is always an error. If every key is skipped, the result is
// an empty set and no error, so callers that need at least one usable key
// should check for that.
//
// By default a key with private parameters is an error, so the function is
// safe to use with untrusted input; see [AllowPrivateKeys].
//
// The input must be a JSON object with a "keys" array.
func ParseJSONWebKeySet(data []byte, opts ...JWKSetOption) (*JSONWebKeySet, error) {
	var o jwkSetOptions
	for _, opt := range opts {
		opt(&o)
	}

	var doc struct {
		Keys *[]jsontext.Value `json:"keys"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid JWK Set: %w", err)
	}
	if doc.Keys == nil {
		return nil, errors.New("go-jose/go-jose: invalid JWK Set: missing \"keys\" member")
	}

	set := &JSONWebKeySet{keys: make([]JSONWebKey, 0, len(*doc.Keys))}

	for i, member := range *doc.Keys {
		// Look at kty and kid before anything else. Decoding a whole key
		// validates members like "n" and "x5c" first, and a key of a type we
		// don't know about must not fail because of how its members are shaped.
		var head struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
		}
		if err := json.Unmarshal(member, &head); err != nil {
			return nil, fmt.Errorf("go-jose/go-jose: invalid JWK Set: key %d: %w", i, err)
		}

		// An empty kty is left to unmarshalJSON, which reports it as missing.
		if head.Kty != "" && !knownKeyTypes[head.Kty] {
			if o.failOnUnsupported {
				return nil, fmt.Errorf("go-jose/go-jose: invalid JWK Set: key %d: %w", i, ErrUnsupportedKeyType)
			}
			o.skipped(head.Kid, head.Kty, ErrUnsupportedKeyType)
			continue
		}

		var key JSONWebKey
		if err := key.unmarshalJSON(member, o.allowPrivate); err != nil {
			if errors.Is(err, ErrUnsupportedKeyType) && !o.failOnUnsupported {
				o.skipped(head.Kid, head.Kty, err)
				continue
			}
			return nil, fmt.Errorf("go-jose/go-jose: invalid JWK Set: key %d: %w", i, err)
		}
		set.keys = append(set.keys, key)
	}

	return set, nil
}

// ErrJWKSJSONUnsupported is returned by the JSON marshaling methods of
// [JSONWebKeySet]. A JWK Set can't be read or written through encoding/json
// directly, so a struct that embeds a JSONWebKeySet fails loudly instead of
// losing its other fields.
var ErrJWKSJSONUnsupported = errors.New("go-jose/go-jose: JSONWebKeySet does not support encoding/json; use ParseJSONWebKeySet and MarshalJSONWebKeySet")

// UnmarshalJSON always returns [ErrJWKSJSONUnsupported]. Use
// [ParseJSONWebKeySet] instead.
//
// The method exists so that deserializing into a JSONWebKeySet, or into a type
// that embeds one, is an error. Without it, a method promoted from an embedded
// JSONWebKeySet would silently take over decoding of the outer type and ignore
// any additional fields it declares. Embedding JSONWebKeySet is not supported;
// use a named field and parse the set yourself.
func (s *JSONWebKeySet) UnmarshalJSON([]byte) error {
	return ErrJWKSJSONUnsupported
}

// MarshalJSON always returns [ErrJWKSJSONUnsupported]. Use
// [MarshalJSONWebKeySet] instead. See [JSONWebKeySet.UnmarshalJSON] for why.
func (s JSONWebKeySet) MarshalJSON() ([]byte, error) {
	return nil, ErrJWKSJSONUnsupported
}

// MarshalJSONWebKeySet encodes a JWK Set as {"keys":[...]}. An empty or nil
// set is encoded with an empty array.
func MarshalJSONWebKeySet(s *JSONWebKeySet) ([]byte, error) {
	doc := struct {
		Keys []JSONWebKey `json:"keys"`
	}{Keys: []JSONWebKey{}}
	if s != nil && len(s.keys) > 0 {
		doc.Keys = s.keys
	}
	return json.Marshal(doc)
}
