package minecraft

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/sandertv/gophertunnel/minecraft/resource"
)

// maxURLPack bounds a pack fetched from a URL a server named.
const maxURLPack = 1 << 30

var packHTTP = &http.Client{Timeout: 5 * time.Minute}

// fetchResourcePack downloads the resource pack with the UUID passed from url.
func fetchResourcePack(ctx context.Context, url string, id uuid.UUID) (*resource.Pack, error) {
	if !strings.HasPrefix(url, "https://") && !strings.HasPrefix(url, "http://") {
		return nil, fmt.Errorf("not an HTTP URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	// The game's HTTP library names itself so.
	req.Header.Set("User-Agent", "libhttpclient/1.0.0.0")
	resp, err := packHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP status %d", resp.StatusCode)
	}
	pack, err := resource.Read(io.LimitReader(resp.Body, maxURLPack))
	if err != nil {
		return nil, err
	}
	if pack.UUID() != id {
		return nil, fmt.Errorf("the URL holds pack %v", pack.UUID())
	}
	return pack, nil
}
