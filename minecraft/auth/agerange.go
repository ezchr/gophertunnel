package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/df-mc/go-xsapi/v2/xal"
	"golang.org/x/oauth2"
)

// RecordAgeRange watches Xbox Live's token responses for the account's age group ('agg'),
// which the game sends when it logs in and which go-xsapi does not keep.
//
// The returned context and client must be used for the Xbox Live requests. The function
// returns the age group seen, or "Unknown" (what the game sends without one).
func RecordAgeRange(ctx context.Context, client *http.Client) (context.Context, *http.Client, func() string) {
	if existing, ok := contextClient(ctx); ok {
		client = existing
	}
	if client == nil {
		client = http.DefaultClient
	}
	r := &ageRecorder{base: client.Transport}
	if r.base == nil {
		r.base = http.DefaultTransport
	}
	wrapped := *client
	wrapped.Transport = r
	ctx = context.WithValue(ctx, oauth2.HTTPClient, &wrapped)
	ctx = context.WithValue(ctx, xal.HTTPClient, &wrapped)
	return ctx, &wrapped, r.ageRange
}

type ageRecorder struct {
	base http.RoundTripper

	mu  sync.Mutex
	age string
}

func (r *ageRecorder) ageRange() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.age == "" {
		return "Unknown"
	}
	return r.age
}

// ageClaims is the part of a token response that holds the age group. XSTS answers with
// the claims at the top, SISU inside AuthorizationToken.
type ageClaims struct {
	DisplayClaims struct {
		UserInfo []struct {
			AgeGroup string `json:"agg"`
		} `json:"xui"`
	}
}

// RoundTrip implements [http.RoundTripper].
func (r *ageRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := r.base.RoundTrip(req)
	host := req.URL.Hostname()
	if err != nil || resp.StatusCode != http.StatusOK ||
		(host != "sisu.xboxlive.com" && !strings.HasSuffix(host, ".auth.xboxlive.com")) {
		return resp, err
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))

	var v struct {
		ageClaims
		AuthorizationToken ageClaims
	}
	if json.Unmarshal(body, &v) == nil {
		for _, c := range []ageClaims{v.ageClaims, v.AuthorizationToken} {
			for _, u := range c.DisplayClaims.UserInfo {
				if u.AgeGroup != "" {
					r.mu.Lock()
					r.age = u.AgeGroup
					r.mu.Unlock()
				}
			}
		}
	}
	return resp, nil
}
