package login

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// This file reproduces the output of the game's JSON writer, Json::FastWriter (jsoncpp), so the fork
// can sign the client-data token byte-for-byte the way a real 1.26.x client does. FastWriter:
//   - writes a compact document (no spaces) and appends a single trailing '\n';
//   - orders object keys by byte value (jsoncpp keeps members in a std::map ordered by
//     CZString::operator<, which is a byte compare — the same as Go's string order);
//   - quotes strings with jsoncpp's valueToQuotedStringN (emitUTF8 = false): a fast path with no
//     escaping when every byte is a printable ASCII character other than '"' and '\\', otherwise the
//     short escapes \" \\ \b \f \n \r \t, \u00xx for the other control characters, and, because
//     emitUTF8 is off, \uXXXX (UTF-16, surrogate pairs above U+FFFF) for every non-ASCII code point.
//
// The hex in \u escapes is lower case, matching jsoncpp. Numbers are passed through from the source
// JSON unchanged (client data holds only integers; the real client has no real-number fields in a
// normal login). This was cross-checked byte-for-byte against jsoncpp 1.9.5's FastWriter over a
// battery of inputs including a real 1.26.63 client's 49-field client data (see vanilla_shape_test.go).

// fastWriterMarshal marshals v the way Json::FastWriter would. It first marshals v with encoding/json
// to obtain the canonical key set (honouring the struct tags and omitempty, exactly as the previous
// go-jose path did), then re-emits it in FastWriter form.
func fastWriterMarshal(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return fastWriterFromJSON(raw)
}

// fastWriterFromJSON re-emits the JSON document in raw the way Json::FastWriter would: keys sorted by
// byte, compact, jsoncpp string escaping, a trailing newline. Numbers are preserved as written.
func fastWriterFromJSON(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var b strings.Builder
	fastWriterValue(&b, v)
	b.WriteByte('\n')
	return []byte(b.String()), nil
}

// fastWriterValue writes one value in FastWriter form.
func fastWriterValue(b *strings.Builder, v any) {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case json.Number:
		b.WriteString(string(x))
	case string:
		fastWriterString(b, x)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			fastWriterValue(b, e)
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys) // Go's byte order == jsoncpp CZString order
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			fastWriterString(b, k)
			b.WriteByte(':')
			fastWriterValue(b, x[k])
		}
		b.WriteByte('}')
	}
}

const hexDigits = "0123456789abcdef"

// fastWriterNeedsEscape reports whether s has any byte jsoncpp's isAnyCharRequiredQuoting flags: a
// quote, a backslash, a control character, or a byte >= 0x80 (emitUTF8 off escapes non-ASCII).
func fastWriterNeedsEscape(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c == '"' || c == '\\' || c < 0x20 || c >= 0x80 {
			return true
		}
	}
	return false
}

// fastWriterString writes s as jsoncpp valueToQuotedStringN would (emitUTF8 = false).
func fastWriterString(b *strings.Builder, s string) {
	if !fastWriterNeedsEscape(s) {
		b.WriteByte('"')
		b.WriteString(s)
		b.WriteByte('"')
		return
	}
	b.WriteByte('"')
	for i := 0; i < len(s); {
		c := s[i]
		switch c {
		case '"':
			b.WriteString(`\"`)
			i++
		case '\\':
			b.WriteString(`\\`)
			i++
		case '\b':
			b.WriteString(`\b`)
			i++
		case '\f':
			b.WriteString(`\f`)
			i++
		case '\n':
			b.WriteString(`\n`)
			i++
		case '\r':
			b.WriteString(`\r`)
			i++
		case '\t':
			b.WriteString(`\t`)
			i++
		default:
			if c < 0x20 {
				fastWriterU(b, rune(c))
				i++
			} else if c < 0x80 {
				b.WriteByte(c)
				i++
			} else {
				r, size := utf8.DecodeRuneInString(s[i:])
				if r == utf8.RuneError && size == 1 {
					// Not valid UTF-8; jsoncpp would read the raw byte. Keep it verbatim.
					b.WriteByte(c)
					i++
					continue
				}
				if r < 0x10000 {
					fastWriterU(b, r)
				} else {
					r -= 0x10000
					fastWriterU(b, 0xd800+(r>>10))
					fastWriterU(b, 0xdc00+(r&0x3ff))
				}
				i += size
			}
		}
	}
	b.WriteByte('"')
}

// fastWriterU writes a \uXXXX escape with lower-case hex, as jsoncpp does.
func fastWriterU(b *strings.Builder, r rune) {
	b.WriteString(`\u`)
	b.WriteByte(hexDigits[(r>>12)&0xf])
	b.WriteByte(hexDigits[(r>>8)&0xf])
	b.WriteByte(hexDigits[(r>>4)&0xf])
	b.WriteByte(hexDigits[r&0xf])
}

// signClientDataVanilla builds the client-data JWS the way a real client does. Both the protected
// header and the payload are serialized with Json::FastWriter (keys sorted by byte, a trailing
// newline), so each segment is byte-shaped like the client's: the header is exactly
// {"alg":"ES384","x5u":<keyData>} followed by a newline, and the payload is the FastWriter client
// data. It is signed with ES384 (ECDSA P-384 + SHA-384) over the standard JWS signing input, with
// the signature encoded as the fixed-width R||S pair JWS uses. keyData must be the base64 public key
// matching key, which is how the server verifies the token.
func signClientDataVanilla(key *ecdsa.PrivateKey, keyData string, data ClientData) (string, bool) {
	header, err := fastWriterMarshal(map[string]string{"alg": "ES384", "x5u": keyData})
	if err != nil {
		return "", false
	}
	payload, err := vanillaClientDataJSON(data)
	if err != nil {
		return "", false
	}
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha512.Sum384([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return "", false
	}
	size := (key.Params().BitSize + 7) / 8
	sig := make([]byte, 2*size)
	r.FillBytes(sig[:size])
	s.FillBytes(sig[size:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), true
}

// vanillaClientDataJSON returns the client data payload the way the real client writes it: the
// FastWriter form of data with only the keys the game's writers emit. ConnectionRequest::create,
// _fillPersonaJson and write_synced_client_options_json never write PlayFabId (the id travels only in
// the multiplayer token), and PartyId with IsPartyLeader are written only inside a party, so those
// keys are dropped when empty: outside a party the payload has the game's 46 keys.
func vanillaClientDataJSON(data ClientData) ([]byte, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if data.PlayFabID == "" {
		delete(m, "PlayFabId")
	}
	if data.PartyID == "" {
		delete(m, "PartyId")
		delete(m, "IsPartyLeader")
	}
	if raw, err = json.Marshal(m); err != nil {
		return nil, err
	}
	return fastWriterFromJSON(raw)
}

// VanillaClientDataJSON returns the client data JSON exactly as EncodeToken signs it in the
// ClientLogin path (Json::FastWriter form, the game's key set). Proxies that sign their own client
// data token can use it, or SignClientDataVanilla, to log in the way the game does.
func VanillaClientDataJSON(data ClientData) ([]byte, error) { return vanillaClientDataJSON(data) }

// SignClientDataVanilla returns the client data token (a compact JWS) the way the game writes it:
// Json::FastWriter header {"alg":"ES384","x5u":...} and payload, each with a trailing newline, signed
// ES384 with key.
func SignClientDataVanilla(key *ecdsa.PrivateKey, data ClientData) (string, error) {
	tok, ok := signClientDataVanilla(key, MarshalPublicKey(&key.PublicKey), data)
	if !ok {
		return "", fmt.Errorf("sign client data")
	}
	return tok, nil
}
