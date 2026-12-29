// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/grafana/db-auth-gateway/pkg/middleware/clientip"
)

func newForwardServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv, srv.URL
}

func TestForwardAuthenticator_200(t *testing.T) {
	_, url := newForwardServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Scope-OrgID", "t1|t2")
		w.Header().Set("X-Prom-Label-Policy", `t1:%7Benv%3D%22prod%22%7D`)
		w.WriteHeader(http.StatusOK)
	})

	a := NewForwardAuthenticator(ForwardConfig{URL: url, Timeout: 5 * time.Second})
	req, _ := http.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "1.2.3.4:5678"

	result, err := a.Authenticate(context.Background(), req, ScopeMetricsRead)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	require.ElementsMatch(t, []string{"t1", "t2"}, result.TenantIDs())
	require.ElementsMatch(t, []LabelPolicy{{TenantID: "t1", Selector: `{env="prod"}`}}, result.LabelPolicies())
}

func TestForwardAuthenticator_401(t *testing.T) {
	_, url := newForwardServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})

	a := NewForwardAuthenticator(ForwardConfig{URL: url, Timeout: 5 * time.Second})
	req, _ := http.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "1.2.3.4:5678"

	_, err := a.Authenticate(context.Background(), req, ScopeMetricsRead)
	if !IsUnauthorized(err) {
		t.Errorf("expected unauthorized error, got %v", err)
	}
}

func TestForwardAuthenticator_403(t *testing.T) {
	_, url := newForwardServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})

	a := NewForwardAuthenticator(ForwardConfig{URL: url, Timeout: 5 * time.Second})
	req, _ := http.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "1.2.3.4:5678"

	_, err := a.Authenticate(context.Background(), req, ScopeMetricsRead)
	if !IsForbidden(err) {
		t.Errorf("expected forbidden error, got %v", err)
	}
}

func TestForwardAuthenticator_Timeout(t *testing.T) {
	_, url := newForwardServer(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(100 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	})

	a := NewForwardAuthenticator(ForwardConfig{URL: url, Timeout: 1 * time.Millisecond})
	req, _ := http.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "1.2.3.4:5678"

	_, err := a.Authenticate(context.Background(), req, ScopeMetricsRead)
	if err == nil {
		t.Error("expected error due to timeout, got nil")
	}
}

func TestForwardAuthenticator_UnexpectedStatus(t *testing.T) {
	_, url := newForwardServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})

	a := NewForwardAuthenticator(ForwardConfig{URL: url, Timeout: 5 * time.Second})
	req, _ := http.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "1.2.3.4:5678"

	_, err := a.Authenticate(context.Background(), req, ScopeMetricsRead)
	if err == nil {
		t.Error("expected error for 500 status")
	}
	if IsUnauthorized(err) || IsForbidden(err) {
		t.Errorf("expected generic error, got %v", err)
	}
}

func TestForwardAuthenticator_CacheHit(t *testing.T) {
	var callCount atomic.Int32
	_, url := newForwardServer(t, func(w http.ResponseWriter, r *http.Request) {
		callCount.Add(1)
		w.Header().Set("X-Scope-OrgID", "t1")
		w.WriteHeader(http.StatusOK)
	})

	a := NewForwardAuthenticator(ForwardConfig{URL: url, Timeout: 5 * time.Second, CacheTTL: time.Minute})
	req, _ := http.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer token123")
	req.RemoteAddr = "1.2.3.4:5678"

	_, err := a.Authenticate(context.Background(), req, ScopeMetricsRead)
	if err != nil {
		t.Fatalf("first call: unexpected error: %v", err)
	}
	_, err = a.Authenticate(context.Background(), req, ScopeMetricsRead)
	if err != nil {
		t.Fatalf("second call: unexpected error: %v", err)
	}

	if callCount.Load() != 1 {
		t.Errorf("expected 1 server call due to cache hit, got %d", callCount.Load())
	}
}

func TestForwardAuthenticator_CacheDisabled(t *testing.T) {
	var callCount atomic.Int32
	_, url := newForwardServer(t, func(w http.ResponseWriter, r *http.Request) {
		callCount.Add(1)
		w.Header().Set("X-Scope-OrgID", "t1")
		w.WriteHeader(http.StatusOK)
	})

	a := NewForwardAuthenticator(ForwardConfig{URL: url, Timeout: 5 * time.Second, CacheTTL: 0})
	req, _ := http.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer token123")
	req.RemoteAddr = "1.2.3.4:5678"

	_, err := a.Authenticate(context.Background(), req, ScopeMetricsRead)
	if err != nil {
		t.Fatalf("first call: unexpected error: %v", err)
	}
	_, err = a.Authenticate(context.Background(), req, ScopeMetricsRead)
	if err != nil {
		t.Fatalf("second call: unexpected error: %v", err)
	}

	if callCount.Load() != 2 {
		t.Errorf("expected 2 server calls with cache disabled, got %d", callCount.Load())
	}
}

func TestForwardAuthenticator_MissingOrgID(t *testing.T) {
	_, url := newForwardServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	a := NewForwardAuthenticator(ForwardConfig{URL: url, Timeout: 5 * time.Second})
	req, _ := http.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "1.2.3.4:5678"

	_, err := a.Authenticate(context.Background(), req, ScopeMetricsRead)
	require.ErrorIs(t, err, ErrInvalidTenant)
}

func TestForwardAuthenticator_EmptyOrgIDEntry(t *testing.T) {
	_, url := newForwardServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Scope-OrgID", "t1||t2")
		w.WriteHeader(http.StatusOK)
	})

	a := NewForwardAuthenticator(ForwardConfig{URL: url, Timeout: 5 * time.Second})
	req, _ := http.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "1.2.3.4:5678"

	_, err := a.Authenticate(context.Background(), req, ScopeMetricsRead)
	require.ErrorIs(t, err, ErrInvalidTenant)
}

func TestForwardAuthenticator_MalformedLabelPolicy(t *testing.T) {
	_, url := newForwardServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Scope-OrgID", "t1")
		w.Header().Set("X-Prom-Label-Policy", "notavalidpolicy")
		w.WriteHeader(http.StatusOK)
	})

	a := NewForwardAuthenticator(ForwardConfig{URL: url, Timeout: 5 * time.Second})
	req, _ := http.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "1.2.3.4:5678"

	_, err := a.Authenticate(context.Background(), req, ScopeMetricsRead)
	require.ErrorIs(t, err, ErrInvalidPolicy)
}

func TestForwardAuthenticator_PolicyUnknownTenant(t *testing.T) {
	_, url := newForwardServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Scope-OrgID", "t1")
		w.Header().Set("X-Prom-Label-Policy", `t2:%7Benv%3D%22prod%22%7D`)
		w.WriteHeader(http.StatusOK)
	})

	a := NewForwardAuthenticator(ForwardConfig{URL: url, Timeout: 5 * time.Second})
	req, _ := http.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "1.2.3.4:5678"

	_, err := a.Authenticate(context.Background(), req, ScopeMetricsRead)
	require.ErrorIs(t, err, ErrInvalidTenant)
}

func TestForwardAuthenticator_ExtraResponseHeadersPassthrough(t *testing.T) {
	_, url := newForwardServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Scope-OrgID", "t1")
		w.Header().Set("X-Custom-User-Id", "u-42")
		w.Header().Add("X-Audit-Tag", "tag-a")
		w.Header().Add("X-Audit-Tag", "tag-b")
		// Transport-level headers that must NOT be passed through.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
	})

	a := NewForwardAuthenticator(ForwardConfig{URL: url, Timeout: 5 * time.Second})
	req, _ := http.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "1.2.3.4:5678"

	result, err := a.Authenticate(context.Background(), req, ScopeMetricsRead)
	require.NoError(t, err)

	extras := result.ExtraHeaders()
	require.Equal(t, "u-42", extras.Get("X-Custom-User-Id"))
	require.ElementsMatch(t, []string{"tag-a", "tag-b"}, extras.Values("X-Audit-Tag"))

	// Transport headers Go's server adds (or that describe the auth response
	// body) must be stripped so they don't corrupt the proxied upstream request.
	for _, k := range []string{"Content-Length", "Content-Type", "Date"} {
		require.Empty(t, extras.Values(k), "expected %s to be stripped", k)
	}
}

func TestForwardAuthenticator_HeadersForwarded(t *testing.T) {
	var gotAuth, gotXFF string
	_, url := newForwardServer(t, func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotXFF = r.Header.Get(clientip.XForwardedForHeader)
		w.Header().Set("X-Scope-OrgID", "t1")
		w.WriteHeader(http.StatusOK)
	})

	a := NewForwardAuthenticator(ForwardConfig{URL: url, Timeout: 5 * time.Second})
	req, _ := http.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer mytoken")
	req.RemoteAddr = "10.0.0.1:9090"

	_, err := a.Authenticate(context.Background(), req, ScopeMetricsRead)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotAuth != "Bearer mytoken" {
		t.Errorf("expected Authorization header 'Bearer mytoken', got %q", gotAuth)
	}
	if gotXFF != "10.0.0.1" {
		t.Errorf("expected X-Forwarded-For '10.0.0.1', got %q", gotXFF)
	}
}

func TestForwardAuthenticator_CacheKey(t *testing.T) {
	newReq := func(method, path, clientIP string, headers map[string]string) *http.Request {
		req, _ := http.NewRequest(method, path, nil)
		req.RemoteAddr = clientIP + ":5678"
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		return req
	}

	base := newReq(http.MethodGet, "/a", "1.2.3.4", map[string]string{"Authorization": "Bearer t"})

	tests := map[string]struct {
		other      *http.Request
		wantShared bool
	}{
		"identical request shares an entry": {
			other:      newReq(http.MethodGet, "/a", "1.2.3.4", map[string]string{"Authorization": "Bearer t"}),
			wantShared: true,
		},
		"different path does not share": {
			other: newReq(http.MethodGet, "/b", "1.2.3.4", map[string]string{"Authorization": "Bearer t"}),
		},
		"different method does not share": {
			other: newReq(http.MethodPost, "/a", "1.2.3.4", map[string]string{"Authorization": "Bearer t"}),
		},
		"different client IP does not share": {
			other: newReq(http.MethodGet, "/a", "5.6.7.8", map[string]string{"Authorization": "Bearer t"}),
		},
		"different credential does not share": {
			other: newReq(http.MethodGet, "/a", "1.2.3.4", map[string]string{"Authorization": "Bearer u"}),
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			var callCount atomic.Int32
			_, url := newForwardServer(t, func(w http.ResponseWriter, r *http.Request) {
				callCount.Add(1)
				w.Header().Set("X-Scope-OrgID", "t1")
				w.WriteHeader(http.StatusOK)
			})
			a := NewForwardAuthenticator(ForwardConfig{URL: url, Timeout: 5 * time.Second, CacheTTL: time.Minute})

			_, err := a.Authenticate(context.Background(), base, ScopeMetricsRead)
			require.NoError(t, err)
			_, err = a.Authenticate(context.Background(), tc.other, ScopeMetricsRead)
			require.NoError(t, err)

			if tc.wantShared {
				require.EqualValues(t, 1, callCount.Load())
			} else {
				require.EqualValues(t, 2, callCount.Load())
			}
		})
	}
}

func TestForwardCacheKey_ShouldKeepFieldBoundaries(t *testing.T) {
	type fields struct{ scope, method, path, clientIP string }

	tests := map[string]struct {
		first, second fields
	}{
		"boundary between path and client IP": {
			first:  fields{scope: "s", method: "GET", path: "/a", clientIP: "1.2.3.4"},
			second: fields{scope: "s", method: "GET", path: "/a1", clientIP: ".2.3.4"},
		},
		"boundary between method and path": {
			first:  fields{scope: "s", method: "GET", path: "/a", clientIP: "1.2.3.4"},
			second: fields{scope: "s", method: "GET/", path: "a", clientIP: "1.2.3.4"},
		},
		"boundary between scope and method": {
			first:  fields{scope: "metrics", method: "GET", path: "/a", clientIP: "1.2.3.4"},
			second: fields{scope: "metricsG", method: "ET", path: "/a", clientIP: "1.2.3.4"},
		},
	}

	keyFor := func(f fields) string {
		req, err := http.NewRequest(http.MethodGet, "/", nil)
		require.NoError(t, err)
		req.Method, req.URL.Path = f.method, f.path
		return forwardCacheKey(req, f.scope, f.clientIP, nil)
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			require.NotEqual(t, keyFor(tc.first), keyFor(tc.second))
		})
	}
}

func TestForwardAuthenticator_CacheShouldNotShareAcrossCookieCredentials(t *testing.T) {
	var callCount atomic.Int32
	_, url := newForwardServer(t, func(w http.ResponseWriter, r *http.Request) {
		callCount.Add(1)
		w.Header().Set("X-Scope-OrgID", r.Header.Get("Cookie"))
		w.WriteHeader(http.StatusOK)
	})
	a := NewForwardAuthenticator(ForwardConfig{URL: url, Timeout: 5 * time.Second, CacheTTL: time.Minute})

	for _, tenant := range []string{"tenant-a", "tenant-b"} {
		req, _ := http.NewRequest(http.MethodGet, "/metrics", nil)
		req.RemoteAddr = "1.2.3.4:5678"
		req.Header.Set("Cookie", tenant)

		result, err := a.Authenticate(context.Background(), req, ScopeMetricsRead)
		require.NoError(t, err)
		require.Equal(t, []string{tenant}, result.TenantIDs())
	}
	require.EqualValues(t, 2, callCount.Load())
}

func TestForwardAuthenticator_CacheShouldNotRetainRawCredential(t *testing.T) {
	_, url := newForwardServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Scope-OrgID", "t1")
		w.WriteHeader(http.StatusOK)
	})
	a := NewForwardAuthenticator(ForwardConfig{URL: url, Timeout: 5 * time.Second, CacheTTL: time.Minute})

	req, _ := http.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "1.2.3.4:5678"
	req.Header.Set("Authorization", "Bearer super-secret-token")
	_, err := a.Authenticate(context.Background(), req, ScopeMetricsRead)
	require.NoError(t, err)

	keys := a.cache.Keys()
	require.Len(t, keys, 1)
	require.NotContains(t, keys[0], "super-secret-token")
}

func TestCacheKeyHeaderNames_ShouldResolveEffectiveHeaders(t *testing.T) {
	tests := map[string]struct {
		cfg  ForwardConfig
		want []string
	}{
		"defaults when nothing is configured": {
			cfg:  ForwardConfig{},
			want: defaultCacheKeyHeaders,
		},
		"configured headers are added to the defaults": {
			cfg:  ForwardConfig{CacheKeyHeaders: []string{"x-jwt-assertion"}},
			want: append([]string{"X-Jwt-Assertion"}, defaultCacheKeyHeaders...),
		},
		"a configured default is not repeated": {
			cfg:  ForwardConfig{CacheKeyHeaders: []string{"cookie"}},
			want: defaultCacheKeyHeaders,
		},
		"names are canonicalised, trimmed and de-duplicated": {
			cfg:  ForwardConfig{CacheKeyHeaders: []string{" x-api-key", "X-API-KEY", ""}},
			want: append([]string{"X-Api-Key"}, defaultCacheKeyHeaders...),
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got := cacheKeyHeaderNames(tc.cfg)
			require.ElementsMatch(t, tc.want, got)
			require.True(t, sort.StringsAreSorted(got))
		})
	}
}

func TestForwardAuthenticator_CacheKeyHeaders_ShouldControlWhichHeadersSplitTheCache(t *testing.T) {
	tests := map[string]struct {
		cfg        ForwardConfig
		firstHdr   map[string][]string
		secondHdr  map[string][]string
		wantShared bool
	}{
		"unlisted header does not split the cache": {
			firstHdr:   map[string][]string{"Authorization": {"Bearer t"}, "X-Request-Id": {"1"}},
			secondHdr:  map[string][]string{"Authorization": {"Bearer t"}, "X-Request-Id": {"2"}},
			wantShared: true,
		},
		"default organisation header splits the cache": {
			firstHdr:  map[string][]string{"X-Grafana-Org-Id": {"1"}},
			secondHdr: map[string][]string{"X-Grafana-Org-Id": {"2"}},
		},
		"default requested tenant header splits the cache": {
			firstHdr:  map[string][]string{"Authorization": {"Bearer t"}, "X-Scope-Orgid": {"tenant-a"}},
			secondHdr: map[string][]string{"Authorization": {"Bearer t"}, "X-Scope-Orgid": {"tenant-b"}},
		},
		"default credential header splits the cache": {
			firstHdr:  map[string][]string{"X-Grafana-Id": {"a"}},
			secondHdr: map[string][]string{"X-Grafana-Id": {"b"}},
		},
		"configured header splits the cache": {
			cfg:       ForwardConfig{CacheKeyHeaders: []string{"X-Jwt-Assertion"}},
			firstHdr:  map[string][]string{"Authorization": {"Bearer t"}, "X-Jwt-Assertion": {"a"}},
			secondHdr: map[string][]string{"Authorization": {"Bearer t"}, "X-Jwt-Assertion": {"b"}},
		},
		"default header still splits the cache when headers are configured": {
			cfg:       ForwardConfig{CacheKeyHeaders: []string{"X-Api-Key"}},
			firstHdr:  map[string][]string{"Authorization": {"Bearer a"}, "X-Api-Key": {"k"}},
			secondHdr: map[string][]string{"Authorization": {"Bearer b"}, "X-Api-Key": {"k"}},
		},
		"configured header splits the cache beside the defaults": {
			cfg:       ForwardConfig{CacheKeyHeaders: []string{"X-Api-Key"}},
			firstHdr:  map[string][]string{"Authorization": {"Bearer t"}, "X-Api-Key": {"k1"}},
			secondHdr: map[string][]string{"Authorization": {"Bearer t"}, "X-Api-Key": {"k2"}},
		},
		"value order splits the cache": {
			firstHdr:  map[string][]string{"Cookie": {"a", "b"}},
			secondHdr: map[string][]string{"Cookie": {"b", "a"}},
		},
		"value boundaries split the cache": {
			firstHdr:  map[string][]string{"Cookie": {"a", "b"}},
			secondHdr: map[string][]string{"Cookie": {"ab"}},
		},
		"value boundaries split the cache with equal counts": {
			firstHdr:  map[string][]string{"Cookie": {"ab", "c"}},
			secondHdr: map[string][]string{"Cookie": {"a", "bc"}},
		},
		"header present versus absent splits the cache": {
			firstHdr:  map[string][]string{"Cookie": {""}},
			secondHdr: map[string][]string{},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			var callCount atomic.Int32
			_, url := newForwardServer(t, func(w http.ResponseWriter, r *http.Request) {
				callCount.Add(1)
				w.Header().Set("X-Scope-OrgID", "t1")
				w.WriteHeader(http.StatusOK)
			})
			cfg := tc.cfg
			cfg.URL, cfg.Timeout, cfg.CacheTTL = url, 5*time.Second, time.Minute
			a := NewForwardAuthenticator(cfg)

			for _, hdr := range []map[string][]string{tc.firstHdr, tc.secondHdr} {
				req, _ := http.NewRequest(http.MethodGet, "/metrics", nil)
				req.RemoteAddr = "1.2.3.4:5678"
				for k, vs := range hdr {
					req.Header[k] = vs
				}
				_, err := a.Authenticate(context.Background(), req, ScopeMetricsRead)
				require.NoError(t, err)
			}

			if tc.wantShared {
				require.EqualValues(t, 1, callCount.Load())
			} else {
				require.EqualValues(t, 2, callCount.Load())
			}
		})
	}
}

func TestForwardAuthenticator_CacheShouldIsolateScopes(t *testing.T) {
	var callCount atomic.Int32
	_, url := newForwardServer(t, func(w http.ResponseWriter, r *http.Request) {
		callCount.Add(1)
		w.Header().Set("X-Scope-OrgID", "t1")
		w.WriteHeader(http.StatusOK)
	})
	a := NewForwardAuthenticator(ForwardConfig{URL: url, Timeout: 5 * time.Second, CacheTTL: time.Minute})

	req, _ := http.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "1.2.3.4:5678"
	req.Header.Set("Authorization", "Bearer t")
	for _, scope := range []string{ScopeMetricsRead, ScopeMetricsWrite} {
		_, err := a.Authenticate(context.Background(), req, scope)
		require.NoError(t, err)
	}
	require.EqualValues(t, 2, callCount.Load())
}

func TestForwardAuthenticator_CacheShouldKeyOnContextClientIPOverRemoteAddr(t *testing.T) {
	var callCount atomic.Int32
	_, url := newForwardServer(t, func(w http.ResponseWriter, r *http.Request) {
		callCount.Add(1)
		w.Header().Set("X-Scope-OrgID", "t1")
		w.WriteHeader(http.StatusOK)
	})
	a := NewForwardAuthenticator(ForwardConfig{URL: url, Timeout: 5 * time.Second, CacheTTL: time.Minute})

	for _, clientIP := range []string{"9.9.9.1", "9.9.9.2"} {
		req, _ := http.NewRequest(http.MethodGet, "/metrics", nil)
		req.RemoteAddr = "1.2.3.4:5678"
		req.Header.Set("Authorization", "Bearer t")
		ctx := clientip.InjectClientIP(context.Background(), clientIP)

		_, err := a.Authenticate(ctx, req, ScopeMetricsRead)
		require.NoError(t, err)
	}
	require.EqualValues(t, 2, callCount.Load())
}

func TestForwardAuthenticator_CacheLifetime_ShouldDecideWhetherAndHowLongToCache(t *testing.T) {
	tests := map[string]struct {
		ttl          time.Duration
		cacheControl []string
		wantCached   bool
		wantLifetime time.Duration
	}{
		"no Cache-Control uses the configured TTL":      {ttl: time.Minute, wantCached: true, wantLifetime: time.Minute},
		"no-store is not cached":                        {ttl: time.Minute, cacheControl: []string{"no-store"}},
		"no-cache is not cached":                        {ttl: time.Minute, cacheControl: []string{"no-cache"}},
		"private is not cached":                         {ttl: time.Minute, cacheControl: []string{"private"}},
		"directive names are case-insensitive":          {ttl: time.Minute, cacheControl: []string{"No-Store"}},
		"no-store in a later header value is honoured":  {ttl: time.Minute, cacheControl: []string{"max-age=30", "no-store"}},
		"no-store among other directives":               {ttl: time.Minute, cacheControl: []string{"max-age=30, no-store"}},
		"max-age zero is not cached":                    {ttl: time.Minute, cacheControl: []string{"max-age=0"}},
		"max-age shortens the lifetime":                 {ttl: time.Minute, cacheControl: []string{"max-age=10"}, wantCached: true, wantLifetime: 10 * time.Second},
		"max-age with surrounding whitespace":           {ttl: time.Minute, cacheControl: []string{"  max-age = 10 "}, wantCached: true, wantLifetime: 10 * time.Second},
		"smallest of several max-age values wins":       {ttl: time.Minute, cacheControl: []string{"max-age=30", "max-age=10"}, wantCached: true, wantLifetime: 10 * time.Second},
		"max-age cannot extend the configured TTL":      {ttl: time.Minute, cacheControl: []string{"max-age=3600"}, wantCached: true, wantLifetime: time.Minute},
		"max-age equal to the TTL":                      {ttl: time.Minute, cacheControl: []string{"max-age=60"}, wantCached: true, wantLifetime: time.Minute},
		"unknown directive is not cached":               {ttl: time.Minute, cacheControl: []string{"public"}},
		"unknown directive beside max-age not cached":   {ttl: time.Minute, cacheControl: []string{"max-age=10, must-revalidate"}},
		"unknown directive in a later value not cached": {ttl: time.Minute, cacheControl: []string{"max-age=10", "immutable"}},
		"directive with a colon is not cached":          {ttl: time.Minute, cacheControl: []string{"max-age:0"}},
		"empty list elements are ignored":               {ttl: time.Minute, cacheControl: []string{" , max-age=10,, "}, wantCached: true, wantLifetime: 10 * time.Second},
		"empty header value uses the configured TTL":    {ttl: time.Minute, cacheControl: []string{""}, wantCached: true, wantLifetime: time.Minute},
		"max-age without an argument is not cached":     {ttl: time.Minute, cacheControl: []string{"max-age"}},
		"max-age with an empty argument is not cached":  {ttl: time.Minute, cacheControl: []string{"max-age="}},
		"max-age that is not a number is not cached":    {ttl: time.Minute, cacheControl: []string{"max-age=soon"}},
		"negative max-age is not cached":                {ttl: time.Minute, cacheControl: []string{"max-age=-5"}},
		"signed max-age is not cached":                  {ttl: time.Minute, cacheControl: []string{"max-age=+5"}},
		"fractional max-age is not cached":              {ttl: time.Minute, cacheControl: []string{"max-age=1.5"}},
		"max-age too large for an integer not cached":   {ttl: time.Minute, cacheControl: []string{"max-age=99999999999999999999"}},
		"max-age one past 63 bits is not cached":        {ttl: time.Minute, cacheControl: []string{"max-age=9223372036854775808"}},
		"largest 63-bit max-age cannot extend the TTL":  {ttl: time.Minute, cacheControl: []string{"max-age=9223372036854775807"}, wantCached: true, wantLifetime: time.Minute},
		"overflowing max-age cannot extend the TTL":     {ttl: time.Minute, cacheControl: []string{"max-age=10000000000"}, wantCached: true, wantLifetime: time.Minute},
		"quoted max-age is not cached":                  {ttl: time.Minute, cacheControl: []string{`max-age="10"`}},
		"unbalanced quote in max-age is not cached":     {ttl: time.Minute, cacheControl: []string{`max-age="10`}},
		"quote in an unrelated directive is not cached": {ttl: time.Minute, cacheControl: []string{`ext="a", max-age=10`}},
		"quote in a later header value is not cached":   {ttl: time.Minute, cacheControl: []string{"max-age=10", `ext="a"`}},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			a := &ForwardAuthenticator{cfg: ForwardConfig{CacheTTL: tc.ttl}}

			h := http.Header{}
			for _, v := range tc.cacheControl {
				h.Add("Cache-Control", v)
			}

			lifetime, cached := a.cacheLifetime(h)
			require.Equal(t, tc.wantCached, cached)
			if tc.wantCached {
				require.Equal(t, tc.wantLifetime, lifetime)
			}
		})
	}
}

func TestForwardAuthenticator_CacheControl_ShouldControlStoredEntry(t *testing.T) {
	tests := map[string]struct {
		cacheControl string
		wantCached   bool
		wantMaxLife  time.Duration
	}{
		"no-store stores nothing":       {cacheControl: "no-store"},
		"unparseable value stores none": {cacheControl: `max-age="10"`},
		"max-age shortens the entry":    {cacheControl: "max-age=10", wantCached: true, wantMaxLife: 10 * time.Second},
		"absent uses the TTL":           {wantCached: true, wantMaxLife: time.Minute},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			_, url := newForwardServer(t, func(w http.ResponseWriter, r *http.Request) {
				if tc.cacheControl != "" {
					w.Header().Set("Cache-Control", tc.cacheControl)
				}
				w.Header().Set("X-Scope-OrgID", "t1")
				w.WriteHeader(http.StatusOK)
			})
			a := NewForwardAuthenticator(ForwardConfig{URL: url, Timeout: 5 * time.Second, CacheTTL: time.Minute})

			req, _ := http.NewRequest(http.MethodGet, "/metrics", nil)
			req.RemoteAddr = "1.2.3.4:5678"
			req.Header.Set("Authorization", "Bearer t")

			before := time.Now()
			result, err := a.Authenticate(context.Background(), req, ScopeMetricsRead)
			after := time.Now()
			require.NoError(t, err)
			require.Empty(t, result.ExtraHeaders().Values("Cache-Control"), "Cache-Control is a directive to the gateway and must not reach the upstream")

			items := a.cache.Items()
			if !tc.wantCached {
				require.Empty(t, items)
				return
			}
			require.Len(t, items, 1)
			for _, item := range items {
				require.False(t, item.ExpiresAt().Before(before.Add(tc.wantMaxLife)), "entry expires too early")
				require.False(t, item.ExpiresAt().After(after.Add(tc.wantMaxLife)), "entry outlives the allowed lifetime")
			}
		})
	}
}

func newCacheTestAuthenticator(t *testing.T, cfg ForwardConfig, handler func(r *http.Request, w http.ResponseWriter)) (*ForwardAuthenticator, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	_, url := newForwardServer(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if handler != nil {
			handler(r, w)
		}
		if w.Header().Get("X-Scope-OrgID") == "" {
			w.Header().Set("X-Scope-OrgID", "t1")
		}
		w.WriteHeader(http.StatusOK)
	})
	cfg.URL, cfg.Timeout = url, 5*time.Second
	return NewForwardAuthenticator(cfg), &calls
}

func cacheTestRequest(path string) *http.Request {
	req, _ := http.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = "1.2.3.4:5678"
	req.Header.Set("Authorization", "Bearer t")
	return req
}

func TestForwardAuthenticator_CacheMaxEntries_ShouldEvictLeastRecentlyUsed(t *testing.T) {
	a, calls := newCacheTestAuthenticator(t, ForwardConfig{CacheTTL: time.Minute, CacheMaxEntries: 2}, nil)

	authenticate := func(path string) {
		t.Helper()
		_, err := a.Authenticate(context.Background(), cacheTestRequest(path), ScopeMetricsRead)
		require.NoError(t, err)
	}

	authenticate("/a")
	authenticate("/b")
	require.EqualValues(t, 2, calls.Load())

	authenticate("/a") // Hit: makes /a more recently used than /b.
	require.EqualValues(t, 2, calls.Load())

	authenticate("/c") // Miss: the cache is full, so /b is evicted.
	require.EqualValues(t, 3, calls.Load())
	require.Equal(t, 2, a.cache.Len())

	authenticate("/a")
	require.EqualValues(t, 3, calls.Load(), "/a was recently used and must survive")

	authenticate("/b")
	require.EqualValues(t, 4, calls.Load(), "/b was least recently used and must have been evicted")
}

func TestForwardAuthenticator_CacheMaxEntries_ShouldBoundTheNumberOfEntries(t *testing.T) {
	a, calls := newCacheTestAuthenticator(t, ForwardConfig{CacheTTL: time.Minute, CacheMaxEntries: 5}, nil)

	for i := 0; i < 50; i++ {
		_, err := a.Authenticate(context.Background(), cacheTestRequest(fmt.Sprintf("/p%d", i)), ScopeMetricsRead)
		require.NoError(t, err)
	}

	require.EqualValues(t, 50, calls.Load())
	require.Equal(t, 5, a.cache.Len())
}

func TestForwardAuthenticator_CacheShouldNotServeExpiredEntries(t *testing.T) {
	t.Parallel()

	const ttl = time.Second
	a, calls := newCacheTestAuthenticator(t, ForwardConfig{CacheTTL: ttl, CacheMaxEntries: 10}, nil)

	authenticate := func() {
		t.Helper()
		_, err := a.Authenticate(context.Background(), cacheTestRequest("/a"), ScopeMetricsRead)
		require.NoError(t, err)
	}

	authenticate()
	authenticate()
	require.EqualValues(t, 1, calls.Load(), "the second request is a hit")

	time.Sleep(ttl + 100*time.Millisecond)
	authenticate()
	require.EqualValues(t, 2, calls.Load(), "the entry passed its TTL and must be fetched again")
}

func TestForwardAuthenticator_CacheShouldDropExpiredEntriesWhenStoringANewResult(t *testing.T) {
	t.Parallel()

	const ttl = time.Second
	a, _ := newCacheTestAuthenticator(t, ForwardConfig{CacheTTL: ttl, CacheMaxEntries: 10}, nil)

	_, err := a.Authenticate(context.Background(), cacheTestRequest("/a"), ScopeMetricsRead)
	require.NoError(t, err)
	require.EqualValues(t, 0, a.cache.Metrics().Evictions)

	time.Sleep(ttl + 100*time.Millisecond)
	_, err = a.Authenticate(context.Background(), cacheTestRequest("/b"), ScopeMetricsRead)
	require.NoError(t, err)

	require.EqualValues(t, 1, a.cache.Metrics().Evictions, "/a expired before /b was stored and must have been dropped")
}

func TestForwardAuthenticator_CacheHitShouldNotExtendTheEntryLifetime(t *testing.T) {
	a, calls := newCacheTestAuthenticator(t, ForwardConfig{CacheTTL: time.Minute, CacheMaxEntries: 10}, nil)

	expiry := func() time.Time {
		t.Helper()
		items := a.cache.Items()
		require.Len(t, items, 1)
		for _, item := range items {
			return item.ExpiresAt()
		}
		return time.Time{}
	}

	_, err := a.Authenticate(context.Background(), cacheTestRequest("/a"), ScopeMetricsRead)
	require.NoError(t, err)
	stored := expiry()

	time.Sleep(20 * time.Millisecond)
	_, err = a.Authenticate(context.Background(), cacheTestRequest("/a"), ScopeMetricsRead)
	require.NoError(t, err)

	require.EqualValues(t, 1, calls.Load(), "the second request is a hit")
	require.True(t, stored.Equal(expiry()), "a hit must not push the expiry back")
}

func TestForwardAuthenticator_CacheExpiredEntryShouldNotEvictFreshEntries(t *testing.T) {
	t.Parallel()

	var aCalls atomic.Int32
	a, calls := newCacheTestAuthenticator(t, ForwardConfig{CacheTTL: time.Minute, CacheMaxEntries: 2}, func(r *http.Request, w http.ResponseWriter) {
		var body authRequestBody
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Path != "/a" {
			return
		}
		if aCalls.Add(1) == 1 {
			w.Header().Set("Cache-Control", "max-age=1")
		} else {
			w.Header().Set("Cache-Control", "no-store")
		}
	})

	authenticate := func(path string) {
		t.Helper()
		_, err := a.Authenticate(context.Background(), cacheTestRequest(path), ScopeMetricsRead)
		require.NoError(t, err)
	}

	authenticate("/b") // Lives for the full minute.
	authenticate("/a") // Lives for one second, and is now the most recently used.
	time.Sleep(1100 * time.Millisecond)
	require.EqualValues(t, 2, calls.Load())

	authenticate("/a") // Expired. The refetch is not cached because of no-store.
	authenticate("/c") // The cache has room only if /a's expired entry is dropped first.
	require.EqualValues(t, 4, calls.Load())

	authenticate("/b")
	require.EqualValues(t, 4, calls.Load(), "/b is fresh and must not have been evicted for /c")
}

func TestForwardAuthenticator_CacheShouldBeSafeForConcurrentUse(t *testing.T) {
	const (
		workers    = 8
		iterations = 200
		paths      = 16
		maxEntries = 4
	)
	a, _ := newCacheTestAuthenticator(t, ForwardConfig{CacheTTL: time.Minute, CacheMaxEntries: maxEntries}, func(r *http.Request, w http.ResponseWriter) {
		var body authRequestBody
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("X-Scope-OrgID", strings.TrimPrefix(body.Path, "/"))
	})

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				tenant := fmt.Sprintf("p%d", (w+i)%paths)
				result, err := a.Authenticate(context.Background(), cacheTestRequest("/"+tenant), ScopeMetricsRead)
				if err != nil {
					t.Errorf("authenticate: %v", err)
					return
				}
				if got := result.TenantIDs(); len(got) != 1 || got[0] != tenant {
					t.Errorf("request for %s got tenants %v", tenant, got)
					return
				}
				runtime.Gosched()
			}
		}(w)
	}
	wg.Wait()

	require.Equal(t, maxEntries, a.cache.Len())
}

func TestForwardAuthenticator_CacheShouldServeConcurrentHits(t *testing.T) {
	const (
		workers    = 8
		iterations = 200
		paths      = 4
	)
	a, calls := newCacheTestAuthenticator(t, ForwardConfig{CacheTTL: time.Minute, CacheMaxEntries: paths * 2}, func(r *http.Request, w http.ResponseWriter) {
		var body authRequestBody
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("X-Scope-OrgID", strings.TrimPrefix(body.Path, "/"))
	})

	for p := 0; p < paths; p++ {
		_, err := a.Authenticate(context.Background(), cacheTestRequest(fmt.Sprintf("/p%d", p)), ScopeMetricsRead)
		require.NoError(t, err)
	}
	require.EqualValues(t, paths, calls.Load())

	start := make(chan struct{})
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			<-start
			for i := 0; i < iterations; i++ {
				tenant := fmt.Sprintf("p%d", (w+i)%paths)
				result, err := a.Authenticate(context.Background(), cacheTestRequest("/"+tenant), ScopeMetricsRead)
				if err != nil {
					t.Errorf("authenticate: %v", err)
					return
				}
				if got := result.TenantIDs(); len(got) != 1 || got[0] != tenant {
					t.Errorf("request for %s got tenants %v", tenant, got)
					return
				}
				runtime.Gosched()
			}
		}(w)
	}
	close(start)
	wg.Wait()

	require.EqualValues(t, paths, calls.Load(), "every concurrent request must be served from the cache")
}

func TestForwardAuthenticator_ShouldSendCacheKeyHeadersToAuthService(t *testing.T) {
	tests := map[string]struct {
		cfg    ForwardConfig
		want   string
		wantIn bool
	}{
		"caching on sends the effective key headers": {
			cfg:    ForwardConfig{CacheTTL: time.Minute, CacheKeyHeaders: []string{"x-api-key"}},
			want:   "Authorization,Cookie,X-Access-Token,X-Api-Key,X-Ds-Authorization,X-Grafana-Id,X-Grafana-Org-Id,X-Grafana-User,X-Id-Token,X-Scope-Orgid",
			wantIn: true,
		},
		"caching off sends nothing": {
			cfg: ForwardConfig{},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			var got []string
			_, url := newForwardServer(t, func(w http.ResponseWriter, r *http.Request) {
				got = r.Header.Values(cacheKeyHeadersRequestHeader)
				w.Header().Set("X-Scope-OrgID", "t1")
				w.WriteHeader(http.StatusOK)
			})
			tc.cfg.URL, tc.cfg.Timeout = url, 5*time.Second
			a := NewForwardAuthenticator(tc.cfg)

			req, _ := http.NewRequest(http.MethodGet, "/metrics", nil)
			req.RemoteAddr = "1.2.3.4:5678"
			req.Header.Set(cacheKeyHeadersRequestHeader, "X-Spoofed")
			_, err := a.Authenticate(context.Background(), req, ScopeMetricsRead)
			require.NoError(t, err)

			if tc.wantIn {
				require.Equal(t, []string{tc.want}, got)
			} else {
				require.Empty(t, got, "a client-supplied value must not reach the auth service")
			}
		})
	}
}
