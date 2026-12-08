package login

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

// TestEncodeTokenVanillaShape checks that EncodeToken (the ClientLogin path) produces a request the
// way a real 1.26.x client does: the outer auth JSON has exactly AuthenticationType and Token (no
// Certificate), and the client-data token's header and payload are both Json::FastWriter output (keys
// sorted, trailing newline), signed so the token verifies against the signing key.
func TestEncodeTokenVanillaShape(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	data := ClientData{
		ServerAddress:  "example.com:19132",
		DeviceOS:       7,
		GameVersion:    "1.26.60",
		ThirdPartyName: "Zebra",
		DeviceModel:    "Example Model",
	}
	req := EncodeToken(data, key, "the-multiplayer-token")

	r := bytes.NewReader(req)
	var authLen int32
	if err := binary.Read(r, binary.LittleEndian, &authLen); err != nil {
		t.Fatal(err)
	}
	auth := make([]byte, authLen)
	if _, err := io.ReadFull(r, auth); err != nil {
		t.Fatal(err)
	}
	var tokLen int32
	if err := binary.Read(r, binary.LittleEndian, &tokLen); err != nil {
		t.Fatal(err)
	}
	rawTok := make([]byte, tokLen)
	if _, err := io.ReadFull(r, rawTok); err != nil {
		t.Fatal(err)
	}

	// Outer auth JSON: exactly AuthenticationType and Token.
	var m map[string]json.RawMessage
	if err := json.Unmarshal(auth, &m); err != nil {
		t.Fatalf("outer auth is not JSON: %v (%s)", err, auth)
	}
	if _, ok := m["Certificate"]; ok {
		t.Errorf("outer request still has a Certificate key: %s", auth)
	}
	if len(m) != 2 || m["AuthenticationType"] == nil || m["Token"] == nil {
		t.Errorf("outer request keys must be exactly AuthenticationType, Token: %s", auth)
	}

	// Client-data token: FastWriter payload and header, trailing newlines, verifies with the key.
	parts := strings.Split(string(rawTok), ".")
	if len(parts) != 3 {
		t.Fatalf("client-data token is not a compact JWS: %s", rawTok)
	}
	header, _ := base64.RawURLEncoding.DecodeString(parts[0])
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])

	wantPayload, err := vanillaClientDataJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(payload, wantPayload) {
		t.Fatalf("payload not FastWriter bytes\n got=%q\nwant=%q", payload, wantPayload)
	}
	for _, k := range []string{`"PlayFabId"`, `"PartyId"`, `"IsPartyLeader"`} {
		if bytes.Contains(wantPayload, []byte(k)) {
			t.Fatalf("%s must not be written outside a party / ever: %s", k, wantPayload)
		}
	}
	wantHeader, err := fastWriterMarshal(map[string]string{"alg": "ES384", "x5u": MarshalPublicKey(&key.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(header, wantHeader) {
		t.Fatalf("header not FastWriter bytes\n got=%q\nwant=%q", header, wantHeader)
	}
	if n := len(header); n == 0 || header[n-1] != '\n' {
		t.Fatalf("header must end with a newline, got %q", header)
	}

	pub := &ecdsa.PublicKey{}
	*pub = key.PublicKey
	var round ClientData
	if err := parseFullClaim(string(rawTok), pub, &round); err != nil {
		t.Fatalf("client-data token failed to verify/parse: %v", err)
	}
	if round.ServerAddress != data.ServerAddress || round.ThirdPartyName != data.ThirdPartyName {
		t.Fatalf("round-tripped client data mismatch: %+v", round)
	}
}

// TestFillPlatformDefaultsPort checks the platform-default filler and that it never overwrites
// caller-set values.
func TestFillPlatformDefaultsPort(t *testing.T) {
	win := ClientData{DeviceOS: 7} // Win10
	win.FillPlatformDefaults()
	if !win.ClientIsEditorCapable || win.GUIScale != -1 || win.MemoryTier != 3 || win.ArmSize != "wide" || !win.TrustedSkin {
		t.Fatalf("Win10 defaults not filled: %+v", win)
	}
	custom := ClientData{DeviceOS: 7, MemoryTier: 4, ArmSize: "slim", GUIScale: 2}
	custom.FillPlatformDefaults()
	if custom.MemoryTier != 4 || custom.ArmSize != "slim" || custom.GUIScale != 2 {
		t.Fatalf("FillPlatformDefaults overwrote caller values: %+v", custom)
	}
}

// TestStableClientValuesPort checks the per-identity derivations are deterministic and seed-sensitive.
func TestStableClientValuesPort(t *testing.T) {
	var d ClientData
	a1, r1, s1 := d.StableClientValues([]byte("xuid:123"))
	a2, r2, s2 := d.StableClientValues([]byte("xuid:123"))
	if a1 != a2 || r1 != r2 || s1 != s2 {
		t.Fatal("StableClientValues not deterministic for one seed")
	}
	b1, q1, u1 := d.StableClientValues([]byte("xuid:456"))
	if a1 == b1 || r1 == q1 || s1 == u1 {
		t.Fatal("StableClientValues collided across seeds")
	}
	if DeviceIDFormatUUID.GenerateFrom([]byte("x")) != DeviceIDFormatUUID.GenerateFrom([]byte("x")) {
		t.Fatal("GenerateFrom not deterministic")
	}
}
