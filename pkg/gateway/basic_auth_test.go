// SPDX-License-Identifier: AGPL-3.0-only

package gateway

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-kit/log"
	"github.com/gorilla/mux"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"github.com/grafana/db-auth-gateway/pkg/auth"
)

func TestBasicAuthProxy(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("secret"), 10)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "users.yaml")
	require.NoError(t, os.WriteFile(path, fmt.Appendf(nil, `users:
  alice:
    bcrypt_hash: '%[1]s'
    assignments:
      - tenant_id: team-a
        scopes: [profiles:read]
      - tenant_id: team-a
        scopes: [profiles:write]
  bob:
    bcrypt_hash: '%[1]s'
    assignments:
      - tenant_id: team-a
        scopes: [profiles:write]
      - tenant_id: team-b
        scopes: [profiles:read]
  operator:
    bcrypt_hash: '%[1]s'
    assignments:
      - tenant_id: ""
        scopes: [profiles:admin]
  writer:
    bcrypt_hash: '%[1]s'
    assignments:
      - tenant_id: team-a
        scopes: [profiles:write]
  reader:
    bcrypt_hash: '%[1]s'
    assignments:
      - tenant_id: team-a
        scopes: [profiles:read, profiles-ad-hoc:read, profiles-config:read]
`, hash), 0600))

	forwarded := make(chan http.Header, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded <- r.Header
		w.WriteHeader(http.StatusNoContent)
	}))
	defer backend.Close()
	cfg := Config{Backend: Pyroscope, QueryURL: backend.URL, WriteURL: backend.URL, PyroscopeAdminURL: backend.URL,
		PyroscopeAdHocProfilesURL: backend.URL, PyroscopeTenantSettingsURL: backend.URL,
		Auth: AuthConfig{Type: AuthBasic, Basic: auth.BasicConfig{ConfigFile: path}}}
	a, err := NewAuthenticator(cfg.Auth)
	require.NoError(t, err)
	api, err := NewAPI(cfg, a, prometheus.NewRegistry(), log.NewNopLogger())
	require.NoError(t, err)
	r := mux.NewRouter()
	require.NoError(t, api.RegisterRoutes(r))

	const read = "/querier.v1.QuerierService/SelectMergeProfile"
	const write = "/ingest"
	for _, tc := range []struct {
		name, user, password, route string
		selectors                   []string
		status                      int
		tenant                      string
	}{
		{"UI requires credentials", "", "", "/", nil, 401, ""},
		{"UI for reader", "reader", "secret", "/", nil, 204, ""},
		{"UI denied to write-only user", "writer", "secret", "/", nil, 403, ""},
		{"UI for multi-tenant user", "bob", "secret", "/", nil, 204, ""},
		{"UI assets for reader", "reader", "secret", "/assets/app.js", nil, 204, ""},
		{"admin UI denied to reader", "reader", "secret", "/admin", nil, 403, ""},
		{"admin UI for operator", "operator", "secret", "/admin", []string{"spoofed"}, 204, ""},
		{"admin grant cannot query tenant", "operator", "secret", read, []string{"team-a"}, 403, ""},
		{"missing credentials", "", "", read, nil, 401, ""},
		{"bad password", "alice", "wrong", read, nil, 401, ""},
		{"unknown account", "nobody", "secret", read, nil, 401, ""},
		{"auto-select merged tenant", "alice", "secret", read, nil, 204, "team-a"},
		{"merged write grant", "alice", "secret", write, nil, 204, "team-a"},
		{"missing selector despite one matching scope", "bob", "secret", write, nil, 403, ""},
		{"empty selector", "alice", "secret", read, []string{""}, 403, ""},
		{"repeated selector", "bob", "secret", read, []string{"team-b", "team-b"}, 403, ""},
		{"combined selector", "bob", "secret", read, []string{"team-a, team-b"}, 403, ""},
		{"federated selector", "bob", "secret", read, []string{"team-a|team-b"}, 403, ""},
		{"unassigned selector", "alice", "secret", read, []string{"team-b"}, 403, ""},
		{"write does not imply read", "bob", "secret", read, []string{"team-a"}, 403, ""},
		{"read does not imply write", "bob", "secret", write, []string{"team-b"}, 403, ""},
		{"explicit read", "bob", "secret", read, []string{"team-b"}, 204, "team-b"},
		{"explicit write", "bob", "secret", write, []string{"team-a"}, 204, "team-a"},
		{"reader cannot ingest", "reader", "secret", write, nil, 403, ""},
		{"ad hoc read", "reader", "secret", "/adhocprofiles.v1.AdHocProfileService/List", nil, 204, "team-a"},
		{"ad hoc upload denied", "reader", "secret", "/adhocprofiles.v1.AdHocProfileService/Upload", nil, 403, ""},
		{"settings read", "reader", "secret", "/settings.v1.SettingsService/Get", nil, 204, "team-a"},
		{"settings write denied", "reader", "secret", "/settings.v1.SettingsService/Set", nil, 403, ""},
		{"recording rules read", "reader", "secret", "/settings.v1.RecordingRulesService/ListRecordingRules", nil, 204, "team-a"},
		{"profile read does not imply config read", "alice", "secret", "/settings.v1.SettingsService/Get", nil, 403, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			method := http.MethodPost
			if tc.route == "/" || tc.route == "/assets/app.js" || tc.route == "/admin" {
				method = http.MethodGet
			}
			req := httptest.NewRequest(method, tc.route, nil)
			if tc.user != "" {
				req.SetBasicAuth(tc.user, tc.password)
			}
			for _, selector := range tc.selectors {
				req.Header.Add("X-Scope-OrgID", selector)
			}
			req.Header.Set("Proxy-Authorization", "Basic private")
			req.Header.Set(auth.LabelPolicyHeader, "spoofed")
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			require.Equal(t, tc.status, w.Code, w.Body.String())
			if tc.status == 401 {
				require.Contains(t, w.Header().Get("WWW-Authenticate"), "Basic ")
			}
			if tc.name == "missing selector despite one matching scope" {
				require.Equal(t, "true", w.Header().Get("X-Pyroscope-Tenant-Required"))
			}
			if tc.status != 204 {
				require.Empty(t, forwarded)
				return
			}
			require.Len(t, forwarded, 1)
			h := <-forwarded
			if tc.tenant == "" {
				require.Empty(t, h.Values("X-Scope-OrgID"))
			} else {
				require.Equal(t, []string{tc.tenant}, h.Values("X-Scope-OrgID"))
			}
			for _, name := range []string{"Authorization", "Proxy-Authorization", auth.LabelPolicyHeader} {
				require.Empty(t, h.Values(name), name)
			}
		})
	}
}
