# Native Basic Auth for Pyroscope

Run the existing gateway binary with Basic Auth enabled:

```sh
db-auth-gateway -backend=pyroscope -auth.type=basic \
  -basic-auth.config-file=/path/to/users.yaml \
  -gateway.query.endpoint=http://localhost:4040 \
  -gateway.distributor.endpoint=http://localhost:4040
```

The gateway reads the file at startup. Restart it to apply changes. Use TLS on the client-facing connection, keep the file out of version control with restricted permissions, and rate-limit requests at the edge. The gateway verifies bcrypt credentials on every request; it uses no auth result cache or external auth service. The default auth mode remains `trust`.

```yaml
users:
  alice:
    bcrypt_hash: '<replace with a bcrypt hash>'
    assignments:
      - tenant_id: team-a
        scopes: [profiles:read]
  bob:
    bcrypt_hash: '<replace with a bcrypt hash>'
    assignments:
      - tenant_id: team-a
        scopes: [profiles:read, profiles:write]
      - tenant_id: team-b
        scopes: [profiles:read]
  admin:
    bcrypt_hash: '<replace with a bcrypt hash>'
    assignments:
      - tenant_id: ""
        scopes: [profiles:admin]
```

Use bcrypt hashes with cost 10–14 and passwords no longer than 72 bytes. The gateway rejects invalid config at startup, including unknown fields, duplicate keys, multiple YAML documents, invalid single-tenant IDs, and empty assignments or scope lists. Supported scopes are `profiles:read` and `profiles:write`, `profiles-ad-hoc:read` and `profiles-ad-hoc:write`, and `profiles-config:read` and `profiles-config:write` (tenant settings and recording rules). Each scope is exact; none implies another. Configure `-pyroscope.ad-hoc-profiles.endpoint` and `-pyroscope.tenant-settings.endpoint` to expose the corresponding routes. Assignments for the same tenant are combined.

A tenantless admin assignment is written as `tenant_id: ""` (or omit `tenant_id`) with `scopes: [profiles:admin]`. It cannot contain any other scope, and a nonempty tenant ID cannot be used with `profiles:admin`. This grant authorizes only the dedicated admin routes, enabled by setting `-gateway.pyroscope.admin-url` to the Pyroscope admin listener. It does not grant tenant read or write access.

- Missing or invalid Basic credentials return `401`.
- With one assigned tenant, the gateway selects it if `X-Scope-OrgID` is absent. With multiple assigned tenants, tenant-scoped requests must send exactly one `X-Scope-OrgID` value, even if only one tenant has the requested scope.
- An empty, repeated, invalid, or unassigned selector, or a missing grant on the selected tenant, returns `403`. The gateway does not fall back to another tenant.
- The gateway treats incoming `X-Scope-OrgID` only as a selector, validates it against the authenticated user's grants, and forwards only the authorized tenant. It removes credentials even when generic sensitive-header removal is disabled.
- The UI pages need a `profiles:read` grant on at least one assigned tenant, but do not require or forward a tenant ID. Static UI assets are public. Tenant-scoped API calls still enforce tenant selection. When a selection is missing, the gateway sends `403` with `X-Pyroscope-Tenant-Required: true` so the UI can open its tenant dialog. Readiness is at `/ready`.
