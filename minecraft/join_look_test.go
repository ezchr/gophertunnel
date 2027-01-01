package minecraft

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/sandertv/gophertunnel/minecraft/protocol"
	"github.com/sandertv/gophertunnel/minecraft/protocol/packet"
)

// TestJoinLookPackets checks the bytes against those recorded from the game.
func TestJoinLookPackets(t *testing.T) {
	want := []string{"c102000100", "21040000"}
	for i, pk := range joinLookPackets() {
		buf := &bytes.Buffer{}
		_ = (&packet.Header{PacketID: pk.ID()}).Write(buf)
		pk.Marshal(protocol.NewWriter(buf, 0))
		if got := hex.EncodeToString(buf.Bytes()); got != want[i] {
			t.Errorf("%T: %s, the game sends %s", pk, got, want[i])
		}
	}
}
