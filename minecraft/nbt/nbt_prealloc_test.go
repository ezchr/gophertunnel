package nbt

import (
	"bytes"
	"reflect"
	"runtime"
	"testing"
)

// A list or int array that claims far more elements than the data holds must be refused without
// allocating for the claimed length.
func TestTruncatedLengthsDoNotPreallocate(t *testing.T) {
	cases := map[string]byte{"list": byte(tagSlice), "int array": byte(tagInt32Array), "long array": byte(tagInt64Array)}
	for name, tag := range cases {
		t.Run(name, func(t *testing.T) {
			var raw bytes.Buffer
			w := &offsetWriter{Writer: &raw, WriteByte: raw.WriteByte}
			_ = w.WriteByte(byte(tagStruct))
			_ = NetworkLittleEndian.WriteString(w, "")
			_ = w.WriteByte(tag)
			_ = NetworkLittleEndian.WriteString(w, "x")
			if tag == byte(tagSlice) {
				_ = w.WriteByte(byte(tagStruct))
			}
			_ = NetworkLittleEndian.WriteInt32(w, 1<<24)

			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			var data map[string]any
			err := NewDecoderWithEncoding(bytes.NewReader(raw.Bytes()), NetworkLittleEndian).Decode(&data)
			runtime.ReadMemStats(&after)
			if err == nil {
				t.Fatal("truncated data was accepted")
			}
			if n := after.TotalAlloc - before.TotalAlloc; n > 1<<20 {
				t.Fatalf("allocated %d bytes for %d bytes of input", n, raw.Len())
			}
		})
	}
}

// Network NBT writes each int and long of an array as a varint, so small values take one byte
// each and a valid array can hold fewer bytes than four or eight per element.
func TestNetworkSmallValueArraysDecode(t *testing.T) {
	in := map[string]any{
		"i":  []int32{0, 1, 2, -1, 5, 0, 3, 7},
		"l":  []int64{0, 1, 2, -1, 5, 0, 3, 7},
		"li": []any{int32(1), int32(2), int32(3)},
		"ll": []any{int64(1), int64(2), int64(3)},
		"ls": []any{"", "", ""},
	}
	b, err := MarshalEncoding(in, NetworkLittleEndian)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := NewDecoderWithEncoding(bytes.NewReader(b), NetworkLittleEndian).Decode(&out); err != nil {
		t.Fatalf("valid network NBT refused: %v", err)
	}
	if got := out["i"].([]int32); len(got) != 8 || got[3] != -1 || got[7] != 7 {
		t.Fatalf("int array = %v", got)
	}
	if got := out["l"].([]int64); len(got) != 8 || got[3] != -1 || got[7] != 7 {
		t.Fatalf("long array = %v", got)
	}
	for _, k := range []string{"li", "ll", "ls"} {
		if got := out[k]; reflect.ValueOf(got).Len() != 3 {
			t.Fatalf("%s = %v", k, got)
		}
	}
}

// The fixed-width encodings keep the tighter bound: an int, long or list element needs its full
// width, so a length that only fits at one byte per element is refused up front.
func TestFixedWidthArraysKeepWidthBound(t *testing.T) {
	cases := []struct {
		name  string
		tag   tagType
		elem  tagType
		width int
	}{
		{"int array", tagInt32Array, 0, 4},
		{"long array", tagInt64Array, 0, 8},
		{"int list", tagSlice, tagInt32, 4},
		{"long list", tagSlice, tagInt64, 8},
	}
	for encName, enc := range map[string]Encoding{"LittleEndian": LittleEndian, "BigEndian": BigEndian} {
		for _, c := range cases {
			t.Run(encName+"/"+c.name, func(t *testing.T) {
				const n = 16
				var raw bytes.Buffer
				w := &offsetWriter{Writer: &raw, WriteByte: raw.WriteByte}
				_ = w.WriteByte(byte(tagStruct))
				_ = enc.WriteString(w, "")
				_ = w.WriteByte(byte(c.tag))
				_ = enc.WriteString(w, "x")
				if c.tag == tagSlice {
					_ = w.WriteByte(byte(c.elem))
				}
				_ = enc.WriteInt32(w, n)
				// Enough bytes for n one-byte elements but not n full-width ones.
				raw.Write(make([]byte, n*c.width-1))
				var data map[string]any
				if err := NewDecoderWithEncoding(bytes.NewReader(raw.Bytes()), enc).Decode(&data); err == nil {
					t.Fatal("short fixed-width data was accepted")
				}
			})
		}
	}
}
