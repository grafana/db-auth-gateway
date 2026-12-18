// SPDX-License-Identifier: AGPL-3.0-only

package gateway

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/gorilla/mux"

	"github.com/grafana/db-auth-gateway/pkg/auth"
	"github.com/grafana/db-auth-gateway/pkg/router"
)

func (a *API) registerPyroscopeAdminRoutes(r *mux.Router) error {
	upstream := a.cfg.PyroscopeAdminURL
	if upstream == "" {
		return nil
	}
	if a.cfg.Backend != Pyroscope || a.cfg.Auth.Type == AuthTrust {
		return fmt.Errorf("gateway.pyroscope.admin-url requires Pyroscope and is not supported in trust mode")
	}
	u, err := url.Parse(upstream)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil ||
		(u.EscapedPath() != "" && u.EscapedPath() != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("gateway.pyroscope.admin-url must be an HTTP(S) origin")
	}
	proxy, err := newReverseProxy("pyroscope-admin", upstream, a.cfg.DialTimeout, a.logger)
	if err != nil {
		return err
	}

	// The admin listener also serves routes that are not intended for this gateway.
	// Allow only the explicit admin UI/assets, status, and operational endpoints.
	routes := []router.Route{
		router.NewRoute("/admin", []string{http.MethodGet}, auth.ScopeProfilesAdmin),
		router.NewRoute("/admin/", []string{http.MethodGet}, auth.ScopeProfilesAdmin, router.PathPrefix()),
		router.NewRoute("/api/v1/status/buildinfo", []string{http.MethodGet}, auth.ScopeProfilesAdmin),
		router.NewRoute("/api/swagger.json", []string{http.MethodGet}, auth.ScopeProfilesAdmin),
		router.NewRoute("/api/v1/status/config", []string{http.MethodGet}, auth.ScopeProfilesAdmin),
		router.NewRoute("/api/v1/status/config/", []string{http.MethodGet}, auth.ScopeProfilesAdmin, router.PathPrefix()),
		router.NewRoute("/metastore-nodes", []string{http.MethodGet, http.MethodPost}, auth.ScopeProfilesAdmin),
		router.NewRoute("/metastore-client-test", []string{http.MethodGet, http.MethodPost}, auth.ScopeProfilesAdmin),
		router.NewRoute("/query-diagnostics", []string{http.MethodGet}, auth.ScopeProfilesAdmin),
		router.NewRoute("/query-diagnostics/", []string{http.MethodGet}, auth.ScopeProfilesAdmin, router.PathPrefix()),
		router.NewRoute("/query-diagnostics/api/import", []string{http.MethodPost}, auth.ScopeProfilesAdmin),
		router.NewRoute("/ops/object-store/tenants", []string{http.MethodGet}, auth.ScopeProfilesAdmin),
		router.NewRoute("/ops/object-store/tenants/", []string{http.MethodGet}, auth.ScopeProfilesAdmin, router.PathPrefix()),
		router.NewRoute("/static/", []string{http.MethodGet}, auth.ScopeProfilesAdmin, router.PathPrefix()),
		router.NewRoute("/assets/", []string{http.MethodGet}, auth.ScopeProfilesAdmin, router.PathPrefix()),
	}
	return a.registerRoutes(r, proxy, routes)
}
