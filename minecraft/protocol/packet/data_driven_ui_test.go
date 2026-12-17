package packet

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/sandertv/gophertunnel/minecraft/protocol"
)

// roundTrip writes pk, checks the bytes against want (if set) and reads them back into a fresh packet
// of the same ID, which must equal pk and use every byte.
func roundTrip(t *testing.T, pk Packet, want []byte) {
	t.Helper()
	buf := new(bytes.Buffer)
	pk.Marshal(protocol.NewWriter(buf, 0))
	if want != nil && !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("%T: wrote % x, want % x", pk, buf.Bytes(), want)
	}
	out := NewClientPool()[pk.ID()]
	if out == nil {
		out = NewServerPool()[pk.ID()]
	}
	got := out()
	r := bytes.NewReader(buf.Bytes())
	got.Marshal(protocol.NewReader(r, 0, true))
	if r.Len() != 0 {
		t.Fatalf("%T: %d bytes left after reading", pk, r.Len())
	}
	if !reflect.DeepEqual(got, pk) {
		t.Fatalf("%T: read %+v, want %+v", pk, got, pk)
	}
}

// The layouts follow Mojang's 1.26.70 schemas (protocol 2259): flat variable names, primitive values
// behind a varuint32 type, little-endian uint32 update counts and form IDs, string close reasons.
func TestDataDrivenUIRoundTrip(t *testing.T) {
	roundTrip(t, &ClientBoundDataDrivenUIShowScreen{
		ScreenID: "a:b", FormID: 7, DataInstanceID: protocol.Option[uint32](3),
	}, []byte{3, 'a', ':', 'b', 7, 0, 0, 0, 1, 3, 0, 0, 0})
	roundTrip(t, &ClientBoundDataDrivenUIShowScreen{ScreenID: "a:b", FormID: 1}, []byte{3, 'a', ':', 'b', 1, 0, 0, 0, 0})
	roundTrip(t, &ClientBoundDataDrivenUICloseScreen{FormID: protocol.Option[uint32](2)}, []byte{1, 2, 0, 0, 0})
	roundTrip(t, &ClientBoundDataDrivenUICloseScreen{}, []byte{0})
	roundTrip(t, &ClientBoundDataDrivenUIReload{}, []byte{})
	roundTrip(t, &ServerBoundDataDrivenScreenClosed{FormID: 9, CloseReason: DataDrivenScreenCloseReasonClientCanceled},
		append([]byte{9, 0, 0, 0, 14}, "clientcanceled"...))

	roundTrip(t, &ClientBoundDataStore{Updates: []protocol.DataStoreChangeEntry{
		{ChangeType: protocol.DataStoreChangeTypeChange, Change: protocol.DataStoreChange{
			VariableName: "s.p.x", UpdateCount: 1,
			NewValue: protocol.DataStoreValue{ControlType: protocol.DataStoreControlBoolean, BoolValue: true},
		}},
		{ChangeType: protocol.DataStoreChangeTypeUpdate, Update: protocol.DataStoreUpdate{
			VariableName: "s.p.y",
			Value:        protocol.DataStoreValue{ControlType: protocol.DataStoreControlString, StringValue: "hi"},
			UpdateCount:  2,
		}},
		{ChangeType: protocol.DataStoreChangeTypeRemoval, Removal: protocol.DataStoreRemoval{VariableName: "s.p.z"}},
	}}, []byte{
		3,
		1, 5, 's', '.', 'p', '.', 'x', 1, 0, 0, 0, 1, 1,
		0, 5, 's', '.', 'p', '.', 'y', 2, 2, 'h', 'i', 2, 0, 0, 0,
		2, 5, 's', '.', 'p', '.', 'z',
	})
	roundTrip(t, &ServerBoundDataStore{Update: protocol.DataStoreUpdate{
		VariableName: "s.p.n",
		Value:        protocol.DataStoreValue{ControlType: protocol.DataStoreControlDouble, DoubleValue: 1.5},
		UpdateCount:  4,
	}}, []byte{5, 's', '.', 'p', '.', 'n', 0, 0, 0, 0, 0, 0, 0, 0xf8, 0x3f, 4, 0, 0, 0})
}
