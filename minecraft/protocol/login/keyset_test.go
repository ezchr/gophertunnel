package login

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
)

func TestKeySetVsRealClient(t *testing.T) {
	real := []string{"AnimatedImageData", "ArmSize", "CapeData", "CapeId", "CapeImageHeight", "CapeImageWidth", "CapeOnClassicSkin", "ClientEditorConnectionIntent", "ClientIsEditorCapable", "ClientRandomId", "CompatibleWithClientSideChunkGen", "CurrentInputMode", "DefaultInputMode", "DeviceId", "DeviceModel", "DeviceOS", "FilterProfanity", "GameVersion", "GraphicsMode", "GuiScale", "IsPartyLeader", "LanguageCode", "MaxViewDistance", "MemoryTier", "OverrideSkin", "PartyId", "PersonaPieces", "PersonaSkin", "PieceTintColors", "PlatformOfflineId", "PlatformOnlineId", "PlatformType", "PlayFabId", "PremiumSkin", "ProfileHash", "SelfSignedId", "ServerAddress", "SkinAnimationData", "SkinColor", "SkinData", "SkinGeometryData", "SkinGeometryDataEngineVersion", "SkinId", "SkinImageHeight", "SkinImageWidth", "SkinResourcePatch", "ThirdPartyName", "TrustedSkin", "UIProfile"}
	sort.Strings(real)

	raw, _ := json.Marshal(ClientData{})
	var m map[string]json.RawMessage
	_ = json.Unmarshal(raw, &m)
	var got []string
	for k := range m {
		got = append(got, k)
	}
	sort.Strings(got)

	t.Logf("fork emits %d keys, real client %d", len(got), len(real))
	// element-wise compare, report first mismatch
	rset := map[string]bool{}
	for _, k := range real {
		rset[k] = true
	}
	gset := map[string]bool{}
	for _, k := range got {
		gset[k] = true
	}
	var missing, extra []string
	for _, k := range real {
		if !gset[k] {
			missing = append(missing, k)
		}
	}
	for _, k := range got {
		if !rset[k] {
			extra = append(extra, k)
		}
	}
	if len(missing) > 0 {
		t.Errorf("fork MISSING real keys: %s", strings.Join(missing, ", "))
	}
	if len(extra) > 0 {
		t.Errorf("fork has EXTRA keys not in real client: %s", strings.Join(extra, ", "))
	}
	// first positional mismatch in sorted order
	n := len(got)
	if len(real) < n {
		n = len(real)
	}
	for i := 0; i < n; i++ {
		if got[i] != real[i] {
			t.Errorf("first order mismatch at index %d: fork=%q real=%q", i, got[i], real[i])
			break
		}
	}
}
