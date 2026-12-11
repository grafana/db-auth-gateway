// SPDX-License-Identifier: AGPL-3.0-only

package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-kit/log"
	"github.com/gorilla/mux"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/grafana/db-auth-gateway/pkg/auth"
)

func TestPyroscopeTenantRPCs(t *testing.T) {
	upstream := func(name string) *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Destination", name)
			w.Header().Set("RPC-Path", r.URL.Path)
			w.Header().Set("Tenant", r.Header.Get("X-Scope-OrgID"))
		}))
		t.Cleanup(s.Close)
		return s
	}
	adHoc, settings, generic := upstream("adhoc"), upstream("settings"), upstream("generic")
	authService := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct{ RequiredScope string }
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+body.RequiredScope {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("X-Scope-OrgID", "tenant")
	}))
	defer authService.Close()

	cfg := Config{
		Backend: Pyroscope, PyroscopeAdHocProfilesURL: adHoc.URL, PyroscopeTenantSettingsURL: settings.URL,
		QueryURL: generic.URL, WriteURL: generic.URL, RuleURL: generic.URL,
	}
	makeRouter := func(cfg Config) *mux.Router {
		a := auth.NewForwardAuthenticator(auth.ForwardConfig{URL: authService.URL, Timeout: time.Second, CacheTTL: time.Minute})
		api, err := NewAPI(cfg, a, prometheus.NewRegistry(), log.NewNopLogger())
		require.NoError(t, err)
		r := mux.NewRouter()
		require.NoError(t, api.RegisterRoutes(r))
		return r
	}
	request := func(r *mux.Router, method, path, scope string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer "+scope)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}

	const (
		adHocRPC    = "/adhocprofiles.v1.AdHocProfileService/"
		settingsRPC = "/settings.v1.SettingsService/"
		rulesRPC    = "/settings.v1.RecordingRulesService/"
		adHocRead   = "profiles-ad-hoc:read"
		adHocWrite  = "profiles-ad-hoc:write"
		configRead  = "profiles-config:read"
		configWrite = "profiles-config:write"
	)
	r := makeRouter(cfg)
	for _, tc := range []struct{ path, scope, dest string }{
		{adHocRPC + "Get", adHocRead, "adhoc"},
		{adHocRPC + "List", adHocRead, "adhoc"},
		{adHocRPC + "Diff", adHocRead, "adhoc"},
		{adHocRPC + "Upload", adHocWrite, "adhoc"},
		{settingsRPC + "Get", configRead, "settings"},
		{settingsRPC + "Set", configWrite, "settings"},
		{settingsRPC + "Delete", configWrite, "settings"},
		{rulesRPC + "GetRecordingRule", configRead, "settings"},
		{rulesRPC + "ListRecordingRules", configRead, "settings"},
		{rulesRPC + "UpsertRecordingRule", configWrite, "settings"},
		{rulesRPC + "DeleteRecordingRule", configWrite, "settings"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			w := request(r, http.MethodPost, tc.path, tc.scope)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			require.Equal(t, tc.dest, w.Header().Get("Destination"))
			require.Equal(t, tc.path, w.Header().Get("RPC-Path"))
			require.Equal(t, "tenant", w.Header().Get("Tenant"))
			for _, scope := range []string{adHocRead, adHocWrite, configRead, configWrite, "profiles:read", "profiles:write", "profiles:admin"} {
				if scope != tc.scope {
					w := request(r, http.MethodPost, tc.path, scope)
					require.Equal(t, http.StatusForbidden, w.Code, scope)
					require.Empty(t, w.Header().Get("Destination"))
				}
			}
			require.Equal(t, http.StatusMethodNotAllowed, request(r, http.MethodGet, tc.path, tc.scope).Code)
		})
	}
	for _, path := range []string{adHocRPC + "Delete", settingsRPC + "Unknown", rulesRPC + "Unknown", "/settings.v1.CollectionRulesService/ListCollectionRules", "/api/v1/config-manager/ingestlimits/config"} {
		require.Equal(t, http.StatusNotFound, request(r, http.MethodPost, path, configWrite).Code, path)
	}

	cfg.PyroscopeTenantSettingsURL = ""
	r = makeRouter(cfg)
	require.Equal(t, http.StatusNotFound, request(r, http.MethodPost, settingsRPC+"Get", configRead).Code)
	require.Equal(t, http.StatusOK, request(r, http.MethodPost, adHocRPC+"Get", adHocRead).Code)
	cfg.Backend = Mimir
	require.Equal(t, http.StatusNotFound, request(makeRouter(cfg), http.MethodPost, adHocRPC+"Get", adHocRead).Code)
}
