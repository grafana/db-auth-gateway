// SPDX-License-Identifier: AGPL-3.0-only

package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-kit/log"
	"github.com/gorilla/mux"
	"github.com/grafana/dskit/user"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/grafana/db-auth-gateway/pkg/auth"
	"github.com/grafana/db-auth-gateway/pkg/router"
)

func TestPyroscopeAdminRoutes(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Empty(t, r.Header.Values(user.OrgIDHeaderName))
		assert.Empty(t, r.Header.Values("Authorization"))
		w.Header().Set("X-Upstream-Method", r.Method)
		w.Header().Set("X-Upstream-Path", r.URL.Path)
		w.Header().Set("X-Upstream-Custom", r.Header.Get("X-Custom-Admin"))
	}))
	defer upstream.Close()

	routes := []struct {
		method, path  string
		enabledStatus int
	}{
		{http.MethodGet, "/admin", http.StatusOK},
		{http.MethodGet, "/admin/subpage", http.StatusOK},
		{http.MethodGet, "/static/bootstrap-5.3.3.min.css", http.StatusOK},
		{http.MethodGet, "/assets/admin.js", http.StatusOK},
		{http.MethodGet, "/api/v1/status/buildinfo", http.StatusOK},
		{http.MethodGet, "/api/swagger.json", http.StatusOK},
		{http.MethodGet, "/api/v1/status/config", http.StatusOK},
		{http.MethodGet, "/api/v1/status/config/new/subpath", http.StatusOK},
		{http.MethodGet, "/metastore-nodes", http.StatusOK},
		{http.MethodPost, "/metastore-nodes", http.StatusOK},
		{http.MethodPost, "/metastore-client-test", http.StatusOK},
		{http.MethodGet, "/query-diagnostics", http.StatusOK},
		{http.MethodGet, "/query-diagnostics/new/subpath", http.StatusOK},
		{http.MethodPost, "/query-diagnostics/api/import", http.StatusOK},
		{http.MethodGet, "/ops/object-store/tenants", http.StatusOK},
		{http.MethodGet, "/ops/object-store/tenants/new/subpath", http.StatusOK},

		{http.MethodGet, "/ops/object-store/unknown", http.StatusNotFound},
		{http.MethodGet, "/api/v1/status/config-other", http.StatusNotFound},
		{http.MethodGet, "/query-diagnostics-other", http.StatusNotFound},
		{http.MethodGet, "/ops/object-store/tenants-other", http.StatusNotFound},
		{http.MethodGet, "/metrics", http.StatusNotFound},
		{http.MethodGet, "/debug/pprof", http.StatusNotFound},
		{http.MethodGet, "/debug/pprof/profile", http.StatusNotFound},

		{http.MethodPost, "/admin", http.StatusMethodNotAllowed},
		{http.MethodPost, "/query-diagnostics/new/subpath", http.StatusMethodNotAllowed},
	}
	for _, mode := range []struct {
		name, url string
	}{
		{"disabled", ""},
		{"enabled", upstream.URL},
	} {
		t.Run(mode.name, func(t *testing.T) {
			a := &API{
				cfg:        Config{Backend: Pyroscope, Auth: AuthConfig{Type: AuthForward}, PyroscopeAdminURL: mode.url},
				auth:       &mockAuthenticator{result: auth.NewTenantlessResult(http.Header{"X-Custom-Admin": {"audit-ok"}})},
				logger:     log.NewNopLogger(),
				queryProxy: http.NotFoundHandler(),
			}
			r := mux.NewRouter()
			require.NoError(t, a.RegisterRoutes(r))
			for _, route := range routes {
				t.Run(route.method+" "+route.path, func(t *testing.T) {
					req := httptest.NewRequest(route.method, route.path, nil)
					req.Header.Set(user.OrgIDHeaderName, "client-tenant")
					req.Header.Set("Authorization", "secret")
					w := httptest.NewRecorder()
					r.ServeHTTP(w, req)

					want := http.StatusNotFound
					if mode.url != "" {
						want = route.enabledStatus
					}
					require.Equal(t, want, w.Code)
					if want == http.StatusOK {
						assert.Equal(t, route.method, w.Header().Get("X-Upstream-Method"))
						assert.Equal(t, route.path, w.Header().Get("X-Upstream-Path"))
						if strings.HasPrefix(route.path, "/static/") || strings.HasPrefix(route.path, "/assets/") {
							assert.Empty(t, w.Header().Get("X-Upstream-Custom"))
						} else {
							assert.Equal(t, "audit-ok", w.Header().Get("X-Upstream-Custom"))
						}
					} else {
						assert.Empty(t, w.Header().Get("X-Upstream-Path"))
					}
				})
			}
		})
	}
}

func TestPyroscopeAdminRoutesRejectTrustMode(t *testing.T) {
	a := &API{cfg: Config{
		Backend: Pyroscope, Auth: AuthConfig{Type: AuthTrust}, PyroscopeAdminURL: "http://localhost:4042",
	}, logger: log.NewNopLogger()}
	require.Error(t, a.RegisterRoutes(mux.NewRouter()))
}

func TestProfilesAdminAuthorization(t *testing.T) {
	const clientTenant = "client-tenant"
	for _, tc := range []struct {
		name, scope string
		trust       bool
		authStatus  int
		authOrgIDs  []string
		wantStatus  int
		wantOrgID   string
	}{
		{name: "admin grant", scope: auth.ScopeProfilesAdmin, authStatus: http.StatusOK, authOrgIDs: []string{""}, wantStatus: http.StatusNoContent},
		{name: "read grant", scope: auth.ScopeProfilesRead, authStatus: http.StatusOK, authOrgIDs: []string{"real-tenant"}, wantStatus: http.StatusNoContent, wantOrgID: "real-tenant"},
		{name: "denied admin grant", scope: auth.ScopeProfilesAdmin, authStatus: http.StatusForbidden, wantStatus: http.StatusForbidden},
		{name: "denied read grant", scope: auth.ScopeProfilesRead, authStatus: http.StatusForbidden, wantStatus: http.StatusForbidden},
		{name: "non-empty admin tenant", scope: auth.ScopeProfilesAdmin, authStatus: http.StatusOK, authOrgIDs: []string{"real-tenant"}, wantStatus: http.StatusBadGateway},
		{name: "missing admin tenant header", scope: auth.ScopeProfilesAdmin, authStatus: http.StatusOK, wantStatus: http.StatusBadGateway},
		{name: "duplicate admin tenant headers", scope: auth.ScopeProfilesAdmin, authStatus: http.StatusOK, authOrgIDs: []string{"", ""}, wantStatus: http.StatusBadGateway},
		{name: "empty read tenant", scope: auth.ScopeProfilesRead, authStatus: http.StatusOK, authOrgIDs: []string{""}, wantStatus: http.StatusBadGateway},
		{name: "trust rejects admin", scope: auth.ScopeProfilesAdmin, trust: true, wantStatus: http.StatusForbidden},
		{name: "trust allows read", scope: auth.ScopeProfilesRead, trust: true, wantStatus: http.StatusNoContent, wantOrgID: clientTenant},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const credential = "Bearer test-token"
			a := &API{logger: log.NewNopLogger()}
			if tc.trust {
				a.auth = auth.NewTrust()
			} else {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					var body struct{ RequiredScope string }
					if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&body)) {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					assert.Equal(t, tc.scope, body.RequiredScope)
					assert.Equal(t, credential, r.Header.Get("Authorization"))
					if tc.scope == auth.ScopeProfilesAdmin {
						assert.Equal(t, []string{clientTenant}, r.Header.Values(user.OrgIDHeaderName))
						assert.Equal(t, "client-policy", r.Header.Get(auth.LabelPolicyHeader))
						w.Header().Set("X-Auth-Principal", "operator")
					}
					for _, orgID := range tc.authOrgIDs {
						w.Header().Add(user.OrgIDHeaderName, orgID)
					}
					w.WriteHeader(tc.authStatus)
				}))
				defer server.Close()
				a.auth = auth.NewForwardAuthenticator(auth.ForwardConfig{URL: server.URL})
			}

			const path = "/test"
			r := mux.NewRouter()
			downstreamCalled := false
			require.NoError(t, a.registerRoutes(r, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				downstreamCalled = true
				assert.Empty(t, req.Header.Values("Authorization"))
				if tc.wantOrgID == "" {
					assert.Empty(t, req.Header.Values(auth.LabelPolicyHeader))
					assert.Empty(t, req.Header.Values(user.OrgIDHeaderName))
					assert.Equal(t, "operator", req.Header.Get("X-Auth-Principal"))
					_, err := user.ExtractOrgID(req.Context())
					assert.Error(t, err)
				} else {
					assert.Equal(t, []string{tc.wantOrgID}, req.Header.Values(user.OrgIDHeaderName))
				}
				w.WriteHeader(http.StatusNoContent)
			}), []router.Route{router.NewRoute(path, []string{http.MethodPost}, tc.scope)}))

			req := httptest.NewRequest(http.MethodPost, path, nil)
			if !tc.trust {
				req.Header.Set("Authorization", credential)
				req.Header.Set(auth.LabelPolicyHeader, "client-policy")
			}
			req.Header.Set(user.OrgIDHeaderName, clientTenant)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			assert.Equal(t, tc.wantStatus, w.Code)
			assert.Equal(t, tc.wantStatus == http.StatusNoContent, downstreamCalled)
		})
	}
}
