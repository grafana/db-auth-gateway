// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func BenchmarkForwardAuthenticator_CacheHit(b *testing.B) {
	tests := map[string]struct {
		authorization string
		cookie        string
		otherHeaders  int
	}{
		"small token":                 {authorization: "Bearer " + strings.Repeat("a", 40), otherHeaders: 5},
		"JWT and cookie, many header": {authorization: "Bearer " + strings.Repeat("a", 1024), cookie: strings.Repeat("c", 512), otherHeaders: 30},
	}

	for name, tc := range tests {
		b.Run(name, func(b *testing.B) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Scope-OrgID", "t1")
				w.WriteHeader(http.StatusOK)
			}))
			b.Cleanup(srv.Close)

			a := NewForwardAuthenticator(ForwardConfig{URL: srv.URL, Timeout: 5 * time.Second, CacheTTL: time.Hour})

			req, _ := http.NewRequest(http.MethodGet, "/loki/api/v1/query_range", nil)
			req.RemoteAddr = "1.2.3.4:5678"
			req.Header.Set("Authorization", tc.authorization)
			if tc.cookie != "" {
				req.Header.Set("Cookie", tc.cookie)
			}
			for i := 0; i < tc.otherHeaders; i++ {
				req.Header.Set(fmt.Sprintf("X-Other-%d", i), strings.Repeat("v", 64))
			}

			ctx := context.Background()
			if _, err := a.Authenticate(ctx, req, ScopeLogsRead); err != nil {
				b.Fatal(err)
			}

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := a.Authenticate(ctx, req, ScopeLogsRead); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
