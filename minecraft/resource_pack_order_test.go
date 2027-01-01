package minecraft

import (
	"bytes"
	"testing"

	"github.com/sandertv/gophertunnel/minecraft/protocol/packet"
)

func TestResourcePackChunksOutOfOrder(t *testing.T) {
	pack := &downloadingPack{chunkSize: 1, size: 4, newFrag: make(chan []byte, resourcePackWindow)}
	conn := &Conn{packQueue: &resourcePackQueue{awaitingPacks: map[string]*downloadingPack{"p": pack}}}
	chunk := func(i uint32) error {
		return conn.handleResourcePackChunkData(&packet.ResourcePackChunkData{UUID: "p", ChunkIndex: i, Data: []byte{byte('a' + i)}})
	}
	for _, i := range []uint32{2, 0, 3, 1} {
		if err := chunk(i); err != nil {
			t.Fatal(err)
		}
	}
	var got bytes.Buffer
	for len(pack.newFrag) > 0 {
		got.Write(<-pack.newFrag)
	}
	if got.String() != "abcd" {
		t.Fatalf("chunks written as %q", got.String())
	}
	if chunk(1) == nil {
		t.Fatal("a repeated chunk was taken")
	}
	if chunk(4+resourcePackWindow) == nil {
		t.Fatal("a chunk that was never asked for was taken")
	}
}
