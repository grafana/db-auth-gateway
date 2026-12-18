// SPDX-License-Identifier: AGPL-3.0-only

package gateway

import (
	"net/http"
	"path"

	"github.com/gorilla/mux"
	"github.com/grafana/dskit/user"

	"github.com/grafana/db-auth-gateway/pkg/auth"
	"github.com/grafana/db-auth-gateway/pkg/router"
)

func (a *API) registerPyroscopeUI(r *mux.Router) error {
	methods := []string{http.MethodGet, http.MethodHead}
	scope := auth.ScopeProfilesRead
	if a.cfg.Auth.Type == AuthBasic {
		scope = auth.ScopeBasicProfilesUI
	}
	var routes []router.Route
	for _, path := range []string{"/", "/explore", "/comparison", "/comparison-diff"} {
		routes = append(routes, router.NewRoute(path, methods, scope))
	}
	if err := a.registerRoutes(r, a.queryProxy, routes); err != nil {
		return err
	}
	prefixes := []string{"/icons/", "/public/build/"}
	if a.cfg.QueryURL != "" || a.cfg.PyroscopeAdminURL == "" {
		prefixes = append(prefixes, "/assets/")
	}
	return a.registerPublicPyroscopeAssets(r, a.queryProxy, prefixes...)
}

// Only register prefixes backed by Pyroscope file servers, never UI or API handlers.
func (a *API) registerPublicPyroscopeAssets(r *mux.Router, upstream http.Handler, prefixes ...string) error {
	var routes []router.Route
	for _, prefix := range prefixes {
		routes = append(routes, router.NewRoute(prefix, []string{http.MethodGet, http.MethodHead}, "", router.PathPrefix()))
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		// Check the decoded path as the upstream may normalize it differently.
		if path.Clean(req.URL.Path) != req.URL.Path {
			http.NotFound(w, req)
			return
		}
		req = req.Clone(req.Context())
		for _, name := range []string{"Authorization", "Cookie", "Proxy-Authorization", user.OrgIDHeaderName, "X-Profile-Tenant", auth.LabelPolicyHeader, "X-Authorized-Scope"} {
			req.Header.Del(name)
		}
		upstream.ServeHTTP(w, req)
	})
	return a.registerRoutesWithAuth(r, h, routes, false)
}
