# Forward Auth Contract

## Overview

When `--auth.type=forward_auth` is set, the proxy delegates every inbound
request to an external HTTP auth service of your choice. On each request the
proxy POSTs a JSON sub-request to `--forward-auth.url`, inspects the response,
and either allows or rejects the original request. The auth service is
responsible for validating credentials and returning the tenant IDs and
(optionally) label policies that the proxy should enforce.

Relevant flags:

| Flag | Default | Description |
|---|---|---|
| `--forward-auth.url` | _(required)_ | URL the proxy POSTs to for every request |
| `--forward-auth.timeout` | `5s` | Per-request timeout for calls to the auth service |
| `--forward-auth.cache-ttl` | `0` (disabled) | How long to cache a successful auth result |

---

## Quick Start

**Minimal compliant exchange:**

```bash
# What the proxy sends (abbreviated):
curl -s -X POST https://my-auth-service/auth \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer eyJ..." \
  -H "X-Forwarded-For: 203.0.113.5" \
  -d '{"path":"/loki/api/v1/push","method":"POST","requiredScope":"logs:write"}'

# Minimal compliant response:
# HTTP/1.1 200 OK
# X-Scope-OrgID: tenant-a
```

---

## Request Specification

The proxy sends a `POST` request to `--forward-auth.url`.

### Method and Content-Type

```
POST <forward-auth.url>
Content-Type: application/json
```

### Forwarded Headers

All headers from the original inbound request are copied to the sub-request
**before** `Content-Type` and `X-Forwarded-For` are set, so those two values
always reflect the proxy's view of the request.

| Header | Value |
|---|---|
| `Authorization` | Copied verbatim from the original request |
| `X-Forwarded-For` | Client IP address (port stripped) |
| _(all others)_ | Copied verbatim from the original request |

### JSON Body

```json
{
  "path": "/loki/api/v1/push",
  "method": "POST",
  "requiredScope": "logs:write"
}
```

| Field | Type | Description |
|---|---|---|
| `path` | string | URL path of the original request |
| `method` | string | HTTP method of the original request (`GET`, `POST`, etc.) |
| `requiredScope` | string | The scope the proxy requires for this endpoint (see [Scope Reference](#scope-reference)) |

---

## Response Specification

### Status Codes

| Status | Proxy behaviour |
|---|---|
| `200 OK` | Request is allowed. Proxy reads tenant IDs and label policies from response headers. |
| `401 Unauthorized` | Proxy returns `401` to the client. |
| `403 Forbidden` | Proxy returns `403` to the client. |
| Any other | Proxy returns `502 Bad Gateway` to the client. |

### Scopes without a tenant

For a tenantless scope such as `profiles:admin`, a forward-auth `200` must
include exactly one empty `X-Scope-OrgID` header (`X-Scope-OrgID:`) and must
omit `X-Prom-Label-Policy`. The authorizer must check `requiredScope`
independently of any tenant permissions before returning `200`.

The gateway forwards client-supplied `X-Scope-OrgID` and `X-Prom-Label-Policy`
to the auth service. It sends neither header to the tenantless backend, including
the empty `X-Scope-OrgID` from the auth response. Other custom response headers are forwarded
as usual. Successful responses follow normal `--forward-auth.cache-ttl` caching,
keyed by `Authorization` and the required scope. Trust mode does not authorize
tenantless scopes. Tenant-scoped routes still require a tenant.

#### Pyroscope admin (`profiles:admin`)

On the Pyroscope backend, set `-gateway.pyroscope.admin-url` to the dedicated
Pyroscope admin HTTP listener origin to enable these routes. They are not
supported in trust mode. Leave the URL unset to disable them.

| Methods | Match | Paths |
|---|---|---|
| GET | Exact | `/admin`, `/api/v1/status/buildinfo`, `/api/swagger.json`, `/api/v1/status/config`, `/query-diagnostics`, `/ops/object-store/tenants` |
| GET | Prefix | `/admin/`, `/api/v1/status/config/`, `/query-diagnostics/`, `/ops/object-store/tenants/` |
| GET, POST | Exact | `/metastore-nodes`, `/metastore-client-test` |
| POST | Exact | `/query-diagnostics/api/import` |

Configuration dumps can be sensitive; grant this scope only to trusted administrators.

### Response Headers (on 200, tenant-scoped routes)

| Header | Format | Required | Description |
|---|---|---|---|
| `X-Scope-OrgID` | Pipe-separated string | Yes | One or more tenant IDs to route the request under |
| `X-Prom-Label-Policy` | `tenantID:<percent-encoded selector>` — repeated once per policy | No | Label selector policies to enforce per tenant |

The response body is ignored.

### Format Rules

- **`X-Scope-OrgID`** must be a single header with pipe-separated tenant IDs
  (`X-Scope-OrgID: t1|t2`). This matches the [dskit](https://github.com/grafana/dskit)
  / backend-enterprise convention. Whitespace around pipes is trimmed. Empty
  values (e.g. from stray pipes) are rejected and cause the proxy to return
  `502 Bad Gateway`.
- **`X-Prom-Label-Policy`** may appear as a repeated header or as a single
  header with comma-separated entries (both forms are equivalent, matching
  backend-enterprise convention). Each entry is parsed at the **first colon**:
  everything before is the tenant ID, everything after is the label selector
  **percent-encoded per RFC 3986** (consistent with `url.PathEscape` in Go).
  For example, `tenant-a:{env="prod"}` is encoded as
  `tenant-a:%7Benv%3D%22prod%22%7D`. Malformed entries — including empty
  entries from stray commas, entries with no colon, an empty tenant ID, an
  invalid percent-encoding, or an invalid PromQL selector — are rejected and
  cause the proxy to return `502 Bad Gateway`.

---

## Scope Reference

The `requiredScope` field in the request body will always be one of the
following values:

### Metrics

| Scope | Typical endpoints |
|---|---|
| `metrics:read` | Prometheus query / query-range / series / labels |
| `metrics:write` | Remote-write ingestion |
| `metrics:export` | Native histogram / exemplar export paths |

### Logs

| Scope | Typical endpoints |
|---|---|
| `logs:read` | Loki query / query-range / tail |
| `logs:write` | Loki push |
| `logs:delete` | Loki delete |

### Traces

| Scope | Typical endpoints |
|---|---|
| `traces:read` | Tempo query |
| `traces:write` | OTLP/Jaeger/Zipkin ingestion |

### Profiles

| Scope | Typical endpoints |
|---|---|
| `profiles:read` | Pyroscope query and UI |
| `profiles:write` | Pyroscope push |
| `profiles:admin` | Tenantless Pyroscope administration. Grant only to trusted operators. |
| `profiles-ad-hoc:read` | Pyroscope ad hoc profile reads |
| `profiles-ad-hoc:write` | Pyroscope ad hoc profile uploads |
| `profiles-config:read` | Pyroscope tenant settings and recording rule reads |
| `profiles-config:write` | Pyroscope tenant settings and recording rule mutations |

### Pyroscope tenant RPCs

All entries below are exact `POST` routes. Each method is appended to the
listed service path with `/`. The routes are enabled only with
`--backend=pyroscope` and the corresponding upstream endpoint configured.
There is no fallback to the query, distributor, or ruler endpoint.

| Service path | RPC methods | Exact `requiredScope` | Upstream flag |
|---|---|---|---|
| `/adhocprofiles.v1.AdHocProfileService` | `Get`, `List`, `Diff` | `profiles-ad-hoc:read` | `--pyroscope.ad-hoc-profiles.endpoint` |
| `/adhocprofiles.v1.AdHocProfileService` | `Upload` | `profiles-ad-hoc:write` | `--pyroscope.ad-hoc-profiles.endpoint` |
| `/settings.v1.SettingsService` | `Get` | `profiles-config:read` | `--pyroscope.tenant-settings.endpoint` |
| `/settings.v1.SettingsService` | `Set`, `Delete` | `profiles-config:write` | `--pyroscope.tenant-settings.endpoint` |
| `/settings.v1.RecordingRulesService` | `GetRecordingRule`, `ListRecordingRules` | `profiles-config:read` | `--pyroscope.tenant-settings.endpoint` |
| `/settings.v1.RecordingRulesService` | `UpsertRecordingRule`, `DeleteRecordingRule` | `profiles-config:write` | `--pyroscope.tenant-settings.endpoint` |

Authorize against the exact scope: read does not grant write, write does not
grant read, and neither `profiles:read` nor `profiles:write` grants any of these
scopes. The configured `--pyroscope.tenant-settings.endpoint` upstream must have
recording rules enabled if `RecordingRulesService` RPCs are used.

### Pyroscope query UI and static assets

The query UI is enabled automatically for `--backend=pyroscope`. With forward auth, UI pages (`GET` and `HEAD` on `/`, `/explore`, `/comparison`, and `/comparison-diff`) use `profiles:read` and the authorizer must return a tenant. Readiness is at `/ready`, not `/`, on the main Pyroscope port. The optional dedicated readiness port also accepts `/`.

Static assets are public on `GET` and `HEAD`. The query frontend serves `/assets/`, `/icons/`, and `/public/build/`. When configured, the admin listener serves `/static/` and also serves `/assets/` if no query frontend is configured. Use the same Pyroscope build on both upstreams so entry points and shared chunks match. Public asset requests bypass forward auth and do not forward credentials or tenant headers.

### Rules and Alerts

| Scope | Typical endpoints |
|---|---|
| `rules:read` | Ruler GET |
| `rules:write` | Ruler PUT / POST / DELETE |
| `alerts:read` | Alertmanager GET |
| `alerts:write` | Alertmanager PUT / POST / DELETE |

---

## Label Policy Format

`X-Prom-Label-Policy` lets the auth service attach a PromQL-style label
selector to a tenant, restricting which series/streams that tenant can read or
write. The selector portion must be percent-encoded per RFC 3986 (equivalent to
Go's `url.PathEscape`).

**Single tenant, single policy:**
```
X-Prom-Label-Policy: tenant-a:%7Benv%3D%22prod%22%7D
```
(decoded selector: `{env="prod"}`)

**Multi-tenant with per-tenant policies:**
```
X-Scope-OrgID: tenant-a|tenant-b
X-Prom-Label-Policy: tenant-a:%7Benv%3D%22prod%22%7D
X-Prom-Label-Policy: tenant-b:%7Benv%3D%22staging%22%2Cteam%3D%22ops%22%7D
```

**Multi-value selector:**
```
X-Prom-Label-Policy: tenant-a:%7Benv%3D~%22prod%7Cstaging%22%7D
```
(decoded selector: `{env=~"prod|staging"}`)

Rules:
- The tenant ID in `X-Prom-Label-Policy` must match one of the IDs returned in
  `X-Scope-OrgID`. A policy for an unknown tenant is rejected and causes the
  proxy to return `502 Bad Gateway`.
- Multiple policies for the same tenant are not deduplicated; behaviour depends
  on how the downstream signal backend interprets them.
- If no `X-Prom-Label-Policy` is returned for a tenant, no label enforcement is
  applied for that tenant.

---

## Caching Behaviour

When `--forward-auth.cache-ttl` is set to a positive duration, the proxy caches
successful (`200`) auth results.

**Cache key:** `Authorization header value` + `|` + `requiredScope`

Implications for auth service design:

- Results are cached **per-credential per-scope**. A user with a token that has
  multiple scopes will generate a separate cache entry for each scope.
- The cache is only populated on `200` responses. `401` and `403` responses are
  **not** cached — every rejected request hits the auth service.
- If a credential is revoked, cached grants remain valid until the TTL expires.
  Set `--forward-auth.cache-ttl` accordingly or leave it at `0` to disable
  caching for security-sensitive environments.
- The cache is in-process only (no external store). It is lost on proxy restart.
- The cleanup interval is `2 × cache-ttl`.

---

## Example Implementations

These are minimal handler examples — not full servers.

### Go

```go
package main

import (
    "encoding/json"
    "net/http"
)

type authRequest struct {
    Path          string `json:"path"`
    Method        string `json:"method"`
    RequiredScope string `json:"requiredScope"`
}

func authHandler(w http.ResponseWriter, r *http.Request) {
    if r.Method != http.MethodPost {
        http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
        return
    }

    var req authRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        http.Error(w, "bad request", http.StatusBadRequest)
        return
    }

    token := r.Header.Get("Authorization")
    tenantID, ok := validateToken(token, req.RequiredScope)
    if !ok {
        w.WriteHeader(http.StatusUnauthorized)
        return
    }

    w.Header().Set("X-Scope-OrgID", tenantID)
    // Optionally restrict to prod data only:
    // w.Header().Add("X-Prom-Label-Policy", tenantID+":%7Benv%3D%22prod%22%7D")
    w.WriteHeader(http.StatusOK)
}

// validateToken is a placeholder — implement your own credential logic.
func validateToken(token, scope string) (tenantID string, ok bool) {
    // ...
    return "", false
}
```

### Python

```python
from http.server import BaseHTTPRequestHandler, HTTPServer
import json

class AuthHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length))

        token = self.headers.get("Authorization", "")
        tenant_id, ok = validate_token(token, body.get("requiredScope", ""))

        if not ok:
            self.send_response(401)
            self.end_headers()
            return

        self.send_response(200)
        self.send_header("X-Scope-OrgID", tenant_id)
        # Optionally add label policy (selector must be percent-encoded):
        # self.send_header("X-Prom-Label-Policy", f"{tenant_id}:%7Benv%3D%22prod%22%7D")
        self.end_headers()

def validate_token(token: str, scope: str) -> tuple[str, bool]:
    # Implement your own credential logic here.
    return "", False

if __name__ == "__main__":
    HTTPServer(("", 9000), AuthHandler).serve_forever()
```

---

## OpenAPI 3.0 Spec

The following is a machine-readable spec for the single endpoint the proxy
calls. You can paste it into [Swagger Editor](https://editor.swagger.io/) or
import it into Postman to generate a server stub or test collection.

```yaml
openapi: "3.0.3"
info:
  title: db-auth-gateway Forward Auth Service
  version: "1.0"
  description: >
    Contract that a forward-auth service must implement when used with
    db-auth-gateway (--auth.type=forward_auth).

paths:
  /auth:
    post:
      summary: Authenticate and authorise a proxy request
      description: >
        Called by db-auth-gateway for every inbound request.
        All original request headers (including Authorization) are forwarded.
        The X-Forwarded-For header is set to the client IP (port stripped).
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/AuthRequest"
            example:
              path: /loki/api/v1/push
              method: POST
              requiredScope: logs:write
      responses:
        "200":
          description: >
            Request is allowed. Tenant-scoped routes require X-Scope-OrgID;
            tenantless scopes (such as profiles:admin) require exactly one empty X-Scope-OrgID header
            and must omit X-Prom-Label-Policy.
          headers:
            X-Scope-OrgID:
              required: false
              description: >
                For tenant-scoped routes, one or more tenant IDs pipe-separated in a
                single header (dskit/backend-enterprise convention). For tenantless
                scopes such as profiles:admin, exactly one header with an empty value.
              schema:
                type: string
              example: tenant-a|tenant-b
            X-Prom-Label-Policy:
              required: false
              description: >
                Label selector policy per tenant. May be repeated or
                comma-separated within a single header (both forms equivalent).
                Format per entry: tenantID:<percent-encoded selector> where the
                selector is encoded per RFC 3986 (url.PathEscape in Go).
                Example decoded: tenant-a:{env="prod"}
              schema:
                type: string
              example: 'tenant-a:%7Benv%3D%22prod%22%7D,tenant-b:%7Benv%3D%22staging%22%7D'
        "401":
          description: Proxy returns 401 to the client.
        "403":
          description: Proxy returns 403 to the client.
        default:
          description: Any other status causes the proxy to return 502 to the client.

components:
  schemas:
    AuthRequest:
      type: object
      required:
        - path
        - method
        - requiredScope
      properties:
        path:
          type: string
          description: URL path of the original request.
          example: /loki/api/v1/push
        method:
          type: string
          description: HTTP method of the original request.
          example: POST
        requiredScope:
          type: string
          description: >
            Scope required for this endpoint. One of:
            metrics:read, metrics:write, metrics:export,
            logs:read, logs:write, logs:delete,
            traces:read, traces:write,
            profiles:read, profiles:write, profiles:admin,
            profiles-ad-hoc:read, profiles-ad-hoc:write,
            profiles-config:read, profiles-config:write,
            rules:read, rules:write,
            alerts:read, alerts:write.
          example: logs:write
```
