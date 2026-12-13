package minecraft

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sandertv/gophertunnel/minecraft/protocol/login"
	"github.com/sandertv/gophertunnel/minecraft/protocol/packet"
)

// vanillaCapture is a redacted join log of the 1.26.70 Windows client (testdata/vanilla_26_70_*.txt).
type vanillaCapture struct {
	identity   map[string]string
	keys       []string
	values     map[string]string
	afterLogin []capturedPacket
}

type capturedPacket struct {
	name    string
	payload []byte // nil when the log does not show it
}

var (
	captureKeyRe    = regexp.MustCompile(`^    ([A-Za-z][A-Za-z.]*) = (.*)$`)
	capturePacketRe = regexp.MustCompile(`^  \+\s*[\d.]+s\s+id\s+\d+\s+0x[0-9a-f]+\s+(\S*)\s+\d+ bytes$`)
	captureHexRe    = regexp.MustCompile(`^      ([0-9a-f]{2}( [0-9a-f]{2})*)$`)
)

func readVanillaCapture(t *testing.T, name string) vanillaCapture {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	c := vanillaCapture{identity: map[string]string{}, values: map[string]string{}}
	part, after := "", false
	s := bufio.NewScanner(f)
	for s.Scan() {
		l := s.Text()
		switch {
		case strings.HasPrefix(l, "  -- identity"):
			part = "identity"
		case strings.HasPrefix(l, "  [client data]"):
			part = "client data"
		case strings.HasPrefix(l, "== 4."):
			part = "packets"
		case strings.HasPrefix(l, "  -- after Login"):
			after = true
		}
		if m := captureKeyRe.FindStringSubmatch(l); m != nil && part != "packets" {
			if part == "client data" && !strings.HasPrefix(m[1], "header.") {
				c.keys = append(c.keys, m[1])
				c.values[m[1]] = m[2]
			} else if _, ok := c.identity[m[1]]; !ok {
				c.identity[m[1]] = m[2]
			}
		}
		if after {
			if m := capturePacketRe.FindStringSubmatch(l); m != nil {
				c.afterLogin = append(c.afterLogin, capturedPacket{name: m[1]})
			} else if m := captureHexRe.FindStringSubmatch(l); m != nil && len(c.afterLogin) > 0 {
				c.afterLogin[len(c.afterLogin)-1].payload, _ = hex.DecodeString(strings.ReplaceAll(m[1], " ", ""))
			}
		}
		if l == "  AuthenticationType = 0" || l == "  (no certificate chain)" {
			c.identity[strings.TrimSpace(l)] = "seen"
		}
	}
	if len(c.keys) == 0 {
		t.Fatalf("%s: no client data keys", name)
	}
	return c
}

var vanillaCaptures = []struct {
	file          string
	network       Network
	address       string
	nonce         string
	wantAddressRe string
}{
	{"vanilla_26_70_hive_raknet.txt", RakNet{}, "geo.example.com:19132", "", `^https://geo\.example\.com:19132:19132$`},
	{"vanilla_26_70_encrypted_raknet.txt", RakNet{}, "192.0.2.1:19132", "", `^https://192\.0\.2\.1:19132:19132$`},
	{"vanilla_26_70_hive_nethernet.txt", NetherNet{}, "https://nethernet.example.com:19132", "", `^https://nethernet\.example\.com:19132:19132$`},
	{"vanilla_26_70_session_nethernet.txt", NetherNet{}, "9876543210123456789", "0123456789abcdef", `^:0$`},
}

// vanillaDialClientData is the client data an online dial sends with ClientData left zero.
func vanillaDialClientData(network Network, address, nonce string) login.ClientData {
	var data login.ClientData
	addr := loginServerAddress(network, address)
	if addr == ":0" {
		data.Nonce = nonce
	}
	defaultVanillaClientData(addr, "Steve", &data, login.IdentityData{XUID: "2535400000000000", DisplayName: "Steve"})
	data.FillPlatformDefaults()
	return data
}

// TestVanillaClientDataMatchesCaptures checks the default client data of an online dial against real
// 1.26.70 joins: the same keys in the same order, the same literal values, the same shapes for the
// redacted ones and the ServerAddress format of each route.
func TestVanillaClientDataMatchesCaptures(t *testing.T) {
	sameLength := map[string]bool{"DeviceId": true, "ProfileHash": true, "SkinId": true, "Nonce": true, "SkinData": true,
		"SkinGeometryDataEngineVersion": true}
	for _, vc := range vanillaCaptures {
		t.Run(vc.file, func(t *testing.T) {
			c := readVanillaCapture(t, vc.file)
			if c.identity["AuthenticationType = 0"] == "" || c.identity["(no certificate chain)"] == "" {
				t.Fatal("capture is not a token-only login")
			}
			if c.identity["header.alg"] != `"RS256"` || c.identity["aud"] != `"api://auth-minecraft-services/multiplayer"` {
				t.Fatalf("capture token: %v", c.identity)
			}
			data := vanillaDialClientData(vc.network, vc.address, vc.nonce)
			if err := data.Validate(); err != nil {
				t.Fatalf("default client data invalid: %v", err)
			}
			raw, err := login.VanillaClientDataJSON(data)
			if err != nil {
				t.Fatal(err)
			}
			keys, values := orderedKeys(t, raw)
			if !slices.Equal(keys, c.keys) {
				t.Fatalf("key set/order\n got %v\nwant %v", keys, c.keys)
			}
			for _, k := range keys {
				want, got := c.values[k], values[k]
				switch {
				case k == "ServerAddress":
					var s string
					_ = json.Unmarshal(got, &s)
					if !regexp.MustCompile(vc.wantAddressRe).MatchString(s) {
						t.Errorf("ServerAddress %q, want %s", s, vc.wantAddressRe)
					}
					if want != `":0"` && !regexp.MustCompile(`^"https://[^"]+:(\d+):(\d+)"$`).MatchString(want) {
						t.Errorf("capture ServerAddress %s has an unexpected shape", want)
					}
				case k == "ThirdPartyName" || k == "DeviceModel":
					var s string
					if json.Unmarshal(got, &s) != nil || s == "" {
						t.Errorf("%s = %s, want a non-empty string", k, got)
					}
				case want == "<redacted int>":
					if _, err := strconv.ParseInt(string(got), 10, 64); err != nil {
						t.Errorf("%s = %s, want an integer", k, got)
					}
				case strings.HasPrefix(want, "<redacted, ") || regexp.MustCompile(`^<\d+ chars>$`).MatchString(want):
					var s string
					if json.Unmarshal(got, &s) != nil {
						t.Errorf("%s = %s, want a string", k, got)
						break
					}
					n, _ := strconv.Atoi(regexp.MustCompile(`(\d+) chars`).FindStringSubmatch(want)[1])
					if (sameLength[k] || n == 0) && len(s) != n {
						t.Errorf("%s has %d chars, the client sends %d", k, len(s), n)
					}
				case strings.HasSuffix(want, " items]"):
					var a []json.RawMessage
					n, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(want, "["), " items]"))
					if json.Unmarshal(got, &a) != nil || len(a) != n {
						t.Errorf("%s = %s, want %s", k, got, want)
					}
				default:
					if string(got) != want {
						t.Errorf("%s = %s, the client sends %s", k, got, want)
					}
				}
			}
			if _, err := base64.StdEncoding.DecodeString(data.SkinData); err != nil || data.SkinImageWidth != 64 || data.SkinImageHeight != 64 {
				t.Errorf("default skin is not 64x64")
			}
		})
	}
}

// TestVanillaClientDataOverrides checks values set by the caller are sent as they are.
func TestVanillaClientDataOverrides(t *testing.T) {
	data := login.ClientData{ServerAddress: "play.example.com:19132", DeviceOS: 7, LanguageCode: "de_DE",
		DeviceModel: "Model", SelfSignedID: "8c8a46a5-2f5a-4f4e-9d2a-6e2b0b1c2d3e", ArmSize: "slim"}
	defaultVanillaClientData("https://other.example.com:1:1", "Steve", &data, login.IdentityData{})
	data.FillPlatformDefaults()
	if data.ServerAddress != "play.example.com:19132" || data.DeviceOS != 7 || data.LanguageCode != "de_DE" ||
		data.DeviceModel != "Model" || data.SelfSignedID == "" || data.ArmSize != "slim" || data.FilterProfanity {
		t.Fatalf("caller values overwritten: %+v", data)
	}
}

func orderedKeys(t *testing.T, b []byte) ([]string, map[string]json.RawMessage) {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(b))
	if _, err := d.Token(); err != nil {
		t.Fatal(err)
	}
	var keys []string
	values := map[string]json.RawMessage{}
	for d.More() {
		tok, _ := d.Token()
		var v json.RawMessage
		if err := d.Decode(&v); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, tok.(string))
		values[tok.(string)] = v
	}
	return keys, values
}

// loginSequenceNames are the packets of the login sequence a dialed connection sends itself, by the
// names the join logs use.
var loginSequenceNames = map[uint32]string{
	packet.IDClientToServerHandshake:     "ClientToServerHandshake",
	packet.IDClientCacheStatus:           "ClientCacheStatus",
	packet.IDResourcePackClientResponse:  "ResourcePackClientResponse",
	packet.IDRequestChunkRadius:          "RequestChunkRadius",
	packet.IDServerBoundLoadingScreen:    "ServerboundLoadingScreen",
	packet.IDSetLocalPlayerAsInitialised: "SetLocalPlayerAsInitialized",
}

// loginSequence keeps the login sequence packets of ps, with one ResourcePackClientResponse for each run
// of them (the number depends on the server's packs).
func loginSequence(ps []capturedPacket) []capturedPacket {
	var out []capturedPacket
	for _, p := range ps {
		known := false
		for _, n := range loginSequenceNames {
			known = known || n == p.name
		}
		if !known || (len(out) > 0 && p.name == "ResourcePackClientResponse" && out[len(out)-1].name == p.name) {
			continue
		}
		out = append(out, p)
	}
	return out
}

// TestVanillaLoginPacketSequence dials a Listener and checks the packets the connection sends after
// Login against the real joins: the same order, ClientToServerHandshake only after the server started
// encryption, and the same bytes for ClientCacheStatus, RequestChunkRadius and ServerboundLoadingScreen.
func TestVanillaLoginPacketSequence(t *testing.T) {
	l, err := ListenConfig{AuthenticationDisabled: true}.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		_ = c.(*Conn).StartGame(GameData{})
		for {
			if _, err := c.(*Conn).ReadPacket(); err != nil {
				return
			}
		}
	}()

	var mu sync.Mutex
	var sent []capturedPacket
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := Dialer{
		EnableClientCache: true,
		PacketFunc: func(h packet.Header, payload []byte, src, dst net.Addr) {
			if name, ok := loginSequenceNames[h.PacketID]; ok && dst.String() == l.Addr().String() {
				mu.Lock()
				sent = append(sent, capturedPacket{name: name, payload: slices.Clone(payload)})
				mu.Unlock()
			}
		},
	}.DialContext(ctx, "tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.DoSpawnContext(ctx); err != nil {
		t.Fatal(err)
	}
	_ = conn.Flush()
	mu.Lock()
	ours := loginSequence(sent)
	mu.Unlock()

	for _, vc := range vanillaCaptures {
		c := readVanillaCapture(t, vc.file)
		want := loginSequence(c.afterLogin)
		got := ours
		if len(want) == 0 || want[0].name != "ClientToServerHandshake" {
			// This server did not start encryption, so the client sent no handshake.
			got = got[1:]
		}
		if n := min(len(got), len(want)); n < 4 {
			t.Fatalf("%s: sequence too short: got %v want %v", vc.file, got, want)
		}
		for i := range min(len(got), len(want)) {
			if got[i].name != want[i].name {
				t.Fatalf("%s: packet %d is %s, the client sends %s\n got %v\nwant %v", vc.file, i, got[i].name, want[i].name, got, want)
			}
			if p := want[i].payload; p != nil && got[i].name != "ResourcePackClientResponse" && got[i].name != "SetLocalPlayerAsInitialized" && !bytes.Equal(p, got[i].payload) {
				t.Errorf("%s: %s payload %x, the client sends %x", vc.file, got[i].name, got[i].payload, p)
			}
		}
	}
	if ours[0].name != "ClientToServerHandshake" || ours[len(ours)-1].name != "SetLocalPlayerAsInitialized" {
		t.Fatalf("sequence %v", ours)
	}
}
