package auth

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type fixedTransport string

func (f fixedTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(f)))}, nil
}

func TestRecordAgeRange(t *testing.T) {
	for _, c := range []struct{ url, body, want string }{
		{"https://xsts.auth.xboxlive.com/xsts/authorize", `{"DisplayClaims":{"xui":[{"agg":"Adult"}]}}`, "Adult"},
		{"https://sisu.xboxlive.com/authorize", `{"AuthorizationToken":{"DisplayClaims":{"xui":[{"agg":"Teen"}]}}}`, "Teen"},
		{"https://xsts.auth.xboxlive.com/xsts/authorize", `{"DisplayClaims":{"xui":[{"uhs":"1"}]}}`, "Unknown"},
		{"https://example.com/", `{"DisplayClaims":{"xui":[{"agg":"Adult"}]}}`, "Unknown"},
	} {
		_, client, age := RecordAgeRange(context.Background(), &http.Client{Transport: fixedTransport(c.body)})
		resp, err := client.Get(c.url)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := io.ReadAll(resp.Body); string(got) != c.body {
			t.Fatalf("body changed: %s", got)
		}
		if age() != c.want {
			t.Fatalf("%s %s: age %q, want %q", c.url, c.body, age(), c.want)
		}
	}
}
