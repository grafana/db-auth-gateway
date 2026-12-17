// SPDX-License-Identifier: AGPL-3.0-only

package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-kit/log"
	"github.com/gorilla/mux"
	"github.com/grafana/dskit/user"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/grafana/db-auth-gateway/pkg/auth"
)

func TestTrustPyroscopeUI(t *testing.T) {
	a := &API{
		cfg:  Config{Backend: Pyroscope, Auth: AuthConfig{Type: AuthTrust}},
		auth: auth.NewTrust(), logger: log.NewNopLogger(),
		queryProxy: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "tenant", r.Header.Get(user.OrgIDHeaderName))
			w.WriteHeader(http.StatusNoContent)
		}),
	}
	r := mux.NewRouter()
	require.NoError(t, a.RegisterRoutes(r))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set(user.OrgIDHeaderName, "tenant")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNoContent, w.Code)
}

func TestForwardAuthPyroscopeUI(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct{ RequiredScope string }
		if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&req)) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		grant := r.Header.Get("Authorization")
		switch {
		case req.RequiredScope == auth.ScopeProfilesRead && grant == "reader":
			w.Header().Set(user.OrgIDHeaderName, "tenant")
		case req.RequiredScope == auth.ScopeProfilesAdmin && grant == "admin":
			w.Header().Set(user.OrgIDHeaderName, "")
		default:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer server.Close()

	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Empty(t, r.Header.Values("Authorization"))
		assert.Empty(t, r.Header.Values(user.OrgIDHeaderName))
		w.Header().Set("X-Test-Upstream", "admin")
	}))
	defer admin.Close()

	a := &API{
		cfg:    Config{Backend: Pyroscope, Auth: AuthConfig{Type: AuthForward}, QueryURL: "http://query.example", PyroscopeAdminURL: admin.URL},
		auth:   auth.NewForwardAuthenticator(auth.ForwardConfig{URL: server.URL}),
		logger: log.NewNopLogger(),
		queryProxy: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Empty(t, r.Header.Values("Authorization"))
			assert.Empty(t, r.Header.Values("Cookie"))
			assert.Empty(t, r.Header.Values(auth.LabelPolicyHeader))
			w.Header().Set("X-Test-Upstream", "query")
			w.Header().Set("X-Test-Tenant", r.Header.Get(user.OrgIDHeaderName))
		}),
	}
	r := mux.NewRouter()
	require.NoError(t, a.RegisterRoutes(r))
	for _, tc := range []struct {
		path, grant, tenant, upstream string
		status                        int
	}{
		{"/", "reader", "tenant", "query", http.StatusOK},
		{"/", "admin", "", "", http.StatusForbidden},
		{"/assets/app.js", "reader", "", "query", http.StatusOK},
		{"/assets/admin.js", "", "", "query", http.StatusOK},
		{"/assets/shared-chunk.js", "", "", "query", http.StatusOK},
		{"/icons/logo.svg", "", "", "query", http.StatusOK},
		{"/public/build/img/logo.svg", "", "", "query", http.StatusOK},
		{"/public/index.html", "", "", "", http.StatusNotFound},
		{"/static/bootstrap.css", "", "", "admin", http.StatusOK},
		{"/admin", "admin", "", "admin", http.StatusOK},
		{"/admin", "reader", "", "", http.StatusForbidden},
	} {
		t.Run(tc.path+"/"+tc.grant, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.Header.Set("Authorization", tc.grant)
			req.Header.Set(user.OrgIDHeaderName, "client-supplied")
			if tc.path == "/assets/app.js" {
				req.Header.Set("Cookie", "session=secret")
				req.Header.Set(auth.LabelPolicyHeader, "client-policy")
			}
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			assert.Equal(t, tc.status, w.Code)
			assert.Equal(t, tc.tenant, w.Header().Get("X-Test-Tenant"))
			assert.Equal(t, tc.upstream, w.Header().Get("X-Test-Upstream"))
		})
	}

	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{http.MethodHead, "/assets/shared-chunk.js", http.StatusOK},
		{http.MethodPost, "/assets/shared-chunk.js", http.StatusMethodNotAllowed},
		{http.MethodGet, "/assets/%2e%2e/admin", http.StatusNotFound},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			// With encoded matching, the public handler still validates the decoded path.
			a.cfg.MatchEncodedPaths = true
			encoded := mux.NewRouter()
			require.NoError(t, a.RegisterRoutes(encoded))
			w := httptest.NewRecorder()
			encoded.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
			assert.Equal(t, tc.status, w.Code)
		})
	}
}
