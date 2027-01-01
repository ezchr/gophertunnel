package minecraft

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
)

func TestFetchResourcePack(t *testing.T) {
	id := uuid.MustParse("11111111-2222-3333-4444-555555555555")
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	w, _ := z.Create("manifest.json")
	_, _ = w.Write([]byte(`{"format_version":2,"header":{"name":"p","uuid":"` + id.String() + `","version":[1,0,0]},"modules":[{"type":"resources","uuid":"66666666-2222-3333-4444-555555555555","version":[1,0,0]}]}`))
	_ = z.Close()
	s := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != "libhttpclient/1.0.0.0" {
			http.Error(rw, "who", http.StatusForbidden)
			return
		}
		_, _ = rw.Write(buf.Bytes())
	}))
	defer s.Close()
	pack, err := fetchResourcePack(context.Background(), s.URL, id)
	if err != nil {
		t.Fatal(err)
	}
	if pack.Len() != buf.Len() {
		t.Fatalf("pack of %d bytes, sent %d", pack.Len(), buf.Len())
	}
	if _, err := fetchResourcePack(context.Background(), s.URL, uuid.New()); err == nil {
		t.Fatal("another pack was taken")
	}
	if _, err := fetchResourcePack(context.Background(), "file:///etc/passwd", id); err == nil {
		t.Fatal("a file URL was fetched")
	}
}
