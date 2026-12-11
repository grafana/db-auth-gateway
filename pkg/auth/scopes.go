// SPDX-License-Identifier: AGPL-3.0-only

package auth

const (
	ScopeMetricsRead   = "metrics:read"
	ScopeMetricsWrite  = "metrics:write"
	ScopeMetricsExport = "metrics:export"

	ScopeLogsRead   = "logs:read"
	ScopeLogsWrite  = "logs:write"
	ScopeLogsDelete = "logs:delete"

	ScopeTracesRead  = "traces:read"
	ScopeTracesWrite = "traces:write"

	ScopeProfilesRead  = "profiles:read"
	ScopeProfilesWrite = "profiles:write"
	ScopeProfilesAdmin = "profiles:admin"

	ScopeProfilesAdHocRead   = "profiles-ad-hoc:read"
	ScopeProfilesAdHocWrite  = "profiles-ad-hoc:write"
	ScopeProfilesConfigRead  = "profiles-config:read"
	ScopeProfilesConfigWrite = "profiles-config:write"

	ScopeRulesRead  = "rules:read"
	ScopeRulesWrite = "rules:write"

	ScopeAlertsRead  = "alerts:read"
	ScopeAlertsWrite = "alerts:write"
)

// scopeDefinition describes the authorization requirements for a scope.
type scopeDefinition struct {
	// tenantless allows the scope to be granted without a tenant.
	// Tenantless scopes are not supported in trust mode.
	// The authorizer must return exactly one empty X-Scope-OrgID header.
	// By default, scopes require a tenant.
	tenantless bool
}

// scopeRegister lists supported scopes and their authorization settings.
var scopeRegister = map[string]scopeDefinition{
	ScopeMetricsRead:   {},
	ScopeMetricsWrite:  {},
	ScopeMetricsExport: {},

	ScopeLogsRead:   {},
	ScopeLogsWrite:  {},
	ScopeLogsDelete: {},

	ScopeTracesRead:  {},
	ScopeTracesWrite: {},

	ScopeProfilesRead:  {},
	ScopeProfilesWrite: {},
	ScopeProfilesAdmin: {tenantless: true},

	ScopeProfilesAdHocRead:   {},
	ScopeProfilesAdHocWrite:  {},
	ScopeProfilesConfigRead:  {},
	ScopeProfilesConfigWrite: {},

	ScopeRulesRead:  {},
	ScopeRulesWrite: {},

	ScopeAlertsRead:  {},
	ScopeAlertsWrite: {},
}

// IsKnownScope reports whether scope has a registered tenancy policy.
func IsKnownScope(scope string) bool {
	_, ok := scopeRegister[scope]
	return ok
}

// IsTenantlessScope reports whether scope explicitly allows access without a tenant.
// Unregistered scopes never get tenantless authorization.
func IsTenantlessScope(scope string) bool {
	return scopeRegister[scope].tenantless
}
