package login

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// fastWriterGoldens are inputs paired with the exact bytes Json::FastWriter (jsoncpp 1.9.5)
// produces for them, captured from the real writer. They cover key sorting by byte (including
// the real 1.26.x client's 49 client-data fields, shuffled), the short escapes, control
// characters, a raw DEL (0x7f, which FastWriter leaves unescaped), a BMP code point, an astral
// code point as a UTF-16 surrogate pair, a literal '/', and nested arrays/objects. The values
// are synthetic; no real player data appears here.
var fastWriterGoldens = []struct {
	name string
	in   string
	hex  string // hex of the exact jsoncpp FastWriter output, trailing newline included
}{
	{"empty_obj", "{}", "7b7d0a"},
	{"empty_arr", "[]", "5b5d0a"},
	{"sort_simple", "{\"b\":1,\"a\":2}", "7b2261223a322c2262223a317d0a"},
	{"sort_case", "{\"a\":1,\"B\":2,\"Z\":3,\"c\":4}", "7b2242223a322c225a223a332c2261223a312c2263223a347d0a"},
	{"ints", "{\"g\":-1,\"m\":3,\"big\":1234567890123,\"zero\":0}", "7b22626967223a313233343536373839303132332c2267223a2d312c226d223a332c227a65726f223a307d0a"},
	{"bools_null", "{\"t\":true,\"f\":false,\"n\":null}", "7b2266223a66616c73652c226e223a6e756c6c2c2274223a747275657d0a"},
	{"escapes", "{\"s\":\"quote\\\"back\\\\slash\"}", "7b2273223a2271756f74655c226261636b5c5c736c617368227d0a"},
	{"ctrl", "{\"s\":\"\\u0001\\u001f\\b\\f\\n\\r\\t\"}", "7b2273223a225c75303030315c75303031665c625c665c6e5c725c74227d0a"},
	{"del", "{\"s\":\"d\\u007fe\"}", "7b2273223a22647f65227d0a"},
	{"bmp", "{\"s\":\"\\u00e9\\u4f60\"}", "7b2273223a225c75303065395c7534663630227d0a"},
	{"emoji", "{\"s\":\"x\\ud83d\\ude00y\"}", "7b2273223a22785c75643833645c756465303079227d0a"},
	{"slash", "{\"s\":\"a/b c~d\"}", "7b2273223a22612f6220637e64227d0a"},
	{"nested", "{\"nested\":{\"z\":[1,2,{\"y\":false,\"x\":null}],\"a\":\"v\"}}", "7b226e6573746564223a7b2261223a2276222c227a223a5b312c322c7b2278223a6e756c6c2c2279223a66616c73657d5d7d7d0a"},
	{"unsorted_arr_obj", "{\"z\":[{\"b\":2,\"a\":1}],\"a\":[3,2,1]}", "7b2261223a5b332c322c315d2c227a223a5b7b2261223a312c2262223a327d5d7d0a"},
	{"clientdata49", "{\"OverrideSkin\":false,\"SkinId\":\"\",\"DeviceModel\":\"\",\"DeviceOS\":\"\",\"CompatibleWithClientSideChunkGen\":false,\"TrustedSkin\":false,\"CurrentInputMode\":\"\",\"FilterProfanity\":false,\"PremiumSkin\":false,\"PieceTintColors\":[],\"SkinResourcePatch\":\"\",\"PlatformType\":1,\"PlatformOfflineId\":\"\",\"ClientIsEditorCapable\":false,\"AnimatedImageData\":[],\"SkinGeometryData\":\"\",\"GuiScale\":1,\"DefaultInputMode\":\"\",\"LanguageCode\":\"\",\"SkinData\":\"\",\"ThirdPartyName\":\"\",\"MaxViewDistance\":1,\"UIProfile\":1,\"PlatformOnlineId\":\"\",\"SkinColor\":\"\",\"GraphicsMode\":1,\"ArmSize\":\"\",\"ServerAddress\":\"\",\"GameVersion\":\"\",\"SelfSignedId\":\"\",\"ClientEditorConnectionIntent\":\"\",\"SkinImageHeight\":1,\"PersonaPieces\":[],\"PersonaSkin\":false,\"CapeImageWidth\":1,\"CapeData\":\"\",\"DeviceId\":\"\",\"PlayFabId\":\"\",\"SkinImageWidth\":1,\"SkinAnimationData\":\"\",\"MemoryTier\":1,\"CapeOnClassicSkin\":false,\"ProfileHash\":\"\",\"CapeImageHeight\":1,\"CapeId\":\"\",\"SkinGeometryDataEngineVersion\":\"\",\"PartyId\":\"\",\"ClientRandomId\":1,\"IsPartyLeader\":false}", "7b22416e696d61746564496d61676544617461223a5b5d2c2241726d53697a65223a22222c224361706544617461223a22222c22436170654964223a22222c2243617065496d616765486569676874223a312c2243617065496d6167655769647468223a312c22436170654f6e436c6173736963536b696e223a66616c73652c22436c69656e74456469746f72436f6e6e656374696f6e496e74656e74223a22222c22436c69656e744973456469746f7243617061626c65223a66616c73652c22436c69656e7452616e646f6d4964223a312c22436f6d70617469626c6557697468436c69656e74536964654368756e6b47656e223a66616c73652c2243757272656e74496e7075744d6f6465223a22222c2244656661756c74496e7075744d6f6465223a22222c224465766963654964223a22222c224465766963654d6f64656c223a22222c224465766963654f53223a22222c2246696c74657250726f66616e697479223a66616c73652c2247616d6556657273696f6e223a22222c2247726170686963734d6f6465223a312c224775695363616c65223a312c22497350617274794c6561646572223a66616c73652c224c616e6775616765436f6465223a22222c224d61785669657744697374616e6365223a312c224d656d6f727954696572223a312c224f76657272696465536b696e223a66616c73652c2250617274794964223a22222c22506572736f6e61506965636573223a5b5d2c22506572736f6e61536b696e223a66616c73652c22506965636554696e74436f6c6f7273223a5b5d2c22506c6174666f726d4f66666c696e654964223a22222c22506c6174666f726d4f6e6c696e654964223a22222c22506c6174666f726d54797065223a312c22506c61794661624964223a22222c225072656d69756d536b696e223a66616c73652c2250726f66696c6548617368223a22222c2253656c665369676e65644964223a22222c2253657276657241646472657373223a22222c22536b696e416e696d6174696f6e44617461223a22222c22536b696e436f6c6f72223a22222c22536b696e44617461223a22222c22536b696e47656f6d6574727944617461223a22222c22536b696e47656f6d6574727944617461456e67696e6556657273696f6e223a22222c22536b696e4964223a22222c22536b696e496d616765486569676874223a312c22536b696e496d6167655769647468223a312c22536b696e5265736f757263655061746368223a22222c22546869726450617274794e616d65223a22222c2254727573746564536b696e223a66616c73652c22554950726f66696c65223a317d0a"},
	{"persona_pieces", "{\"PersonaPieces\":[{\"IsDefault\":false,\"PackId\":\"p\",\"PieceId\":\"pi\",\"PieceType\":\"pt\",\"ProductId\":\"\"}],\"PieceTintColors\":[{\"Colors\":[\"#0\",\"#1\"],\"PieceType\":\"skin\"}]}", "7b22506572736f6e61506965636573223a5b7b22497344656661756c74223a66616c73652c225061636b4964223a2270222c2250696563654964223a227069222c22506965636554797065223a227074222c2250726f647563744964223a22227d5d2c22506965636554696e74436f6c6f7273223a5b7b22436f6c6f7273223a5b222330222c222331225d2c22506965636554797065223a22736b696e227d5d7d0a"},
}

// TestFastWriterMatchesJSONCPP checks fastWriterFromJSON is byte-for-byte identical to the
// game's JSON writer over the captured goldens.
func TestFastWriterMatchesJSONCPP(t *testing.T) {
	for _, c := range fastWriterGoldens {
		want, err := hex.DecodeString(c.hex)
		if err != nil {
			t.Fatalf("%s: bad golden hex: %v", c.name, err)
		}
		got, err := fastWriterFromJSON([]byte(c.in))
		if err != nil {
			t.Fatalf("%s: fastWriterFromJSON(%q): %v", c.name, c.in, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: not byte-identical to jsoncpp\n in=%s\n got=%x\nwant=%x", c.name, c.in, got, want)
		}
		if len(got) == 0 || got[len(got)-1] != '\n' {
			t.Errorf("%s: missing trailing newline", c.name)
		}
	}
}

// TestFastWriterSortsAndTerminates is a direct check that object keys come out byte-sorted
// (upper case before lower case) and the document ends in a single newline.
func TestFastWriterSortsAndTerminates(t *testing.T) {
	got, err := fastWriterFromJSON([]byte(`{"b":1,"A":2,"a":3}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := "{\"A\":2,\"a\":3,\"b\":1}\n"; string(got) != want {
		t.Fatalf("got %q want %q", got, want)
	}
}
