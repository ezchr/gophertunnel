package login

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// gameClientDataKeys are the 46 keys the 1.26.x client always writes in its client data
// (ConnectionRequest::create, _fillPersonaJson, write_synced_client_options_json). Optional keys
// (Nonce, PlatformUserId, PartyId with IsPartyLeader, Edu keys) are only written in their cases.
var gameClientDataKeys = []string{"AnimatedImageData", "ArmSize", "CapeData", "CapeId", "CapeImageHeight", "CapeImageWidth",
	"CapeOnClassicSkin", "ClientEditorConnectionIntent", "ClientIsEditorCapable", "ClientRandomId",
	"CompatibleWithClientSideChunkGen", "CurrentInputMode", "DefaultInputMode", "DeviceId", "DeviceModel", "DeviceOS",
	"FilterProfanity", "GameVersion", "GraphicsMode", "GuiScale", "LanguageCode", "MaxViewDistance", "MemoryTier",
	"OverrideSkin", "PersonaPieces", "PersonaSkin", "PieceTintColors", "PlatformOfflineId", "PlatformOnlineId",
	"PlatformType", "PremiumSkin", "ProfileHash", "SelfSignedId", "ServerAddress", "SkinAnimationData", "SkinColor",
	"SkinData", "SkinGeometryData", "SkinGeometryDataEngineVersion", "SkinId", "SkinImageHeight", "SkinImageWidth",
	"SkinResourcePatch", "ThirdPartyName", "TrustedSkin", "UIProfile"}

func topKeys(t *testing.T, b []byte) []string {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(b))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("not a JSON object: %q", b)
	}
	var keys []string
	for d.More() {
		tok, _ := d.Token()
		keys = append(keys, tok.(string))
		var skip json.RawMessage
		if err := d.Decode(&skip); err != nil {
			t.Fatal(err)
		}
	}
	return keys
}

// TestEncodeTokenGameShape reproduces a server-side vanilla conformance check of the login request:
// request keys, token header and payload newlines, header keys, byte-ordered keys, the exact key set
// and no PlayFabId in the client data.
func TestEncodeTokenGameShape(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	for _, party := range []bool{false, true} {
		data := ClientData{ServerAddress: "example.com:19132", DeviceOS: 7, GameVersion: "1.26.60",
			ThirdPartyName: "Zebra", DeviceModel: "Example Model"}
		if party {
			data.PartyID, data.PartyLeader = "party-1", true
		}
		data.FillPlatformDefaults()
		req := EncodeToken(data, key, "the-multiplayer-token")
		r := bytes.NewBuffer(req)
		var n int32
		_ = binary.Read(r, binary.LittleEndian, &n)
		if got := topKeys(t, r.Next(int(n))); !slices.Equal(got, []string{"AuthenticationType", "Token"}) {
			t.Fatalf("request keys %v", got)
		}
		_ = binary.Read(r, binary.LittleEndian, &n)
		parts := strings.Split(string(r.Next(int(n))), ".")
		header, _ := base64.RawURLEncoding.DecodeString(parts[0])
		payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
		if !bytes.HasSuffix(header, []byte("\n")) || !bytes.HasSuffix(payload, []byte("\n")) {
			t.Fatal("header or payload has no trailing newline")
		}
		if got := topKeys(t, header); !slices.Equal(got, []string{"alg", "x5u"}) {
			t.Fatalf("header keys %v", got)
		}
		keys := topKeys(t, payload)
		if !slices.IsSorted(keys) {
			t.Fatalf("keys not in byte order: %v", keys)
		}
		want := slices.Clone(gameClientDataKeys)
		if party {
			want = append(want, "IsPartyLeader", "PartyId")
		}
		slices.Sort(want)
		if !slices.Equal(keys, want) {
			t.Fatalf("party=%v key set\n got %v\nwant %v", party, keys, want)
		}
	}
}
