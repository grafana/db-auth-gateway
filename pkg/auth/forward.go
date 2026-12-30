// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/grafana/dskit/flagext"
	"github.com/grafana/dskit/user"
	"github.com/jellydator/ttlcache/v3"
	"golang.org/x/net/http/httpguts"

	"github.com/grafana/db-auth-gateway/pkg/middleware/clientip"
)

// ForwardConfig holds configuration for the ForwardAuthenticator.
type ForwardConfig struct {
	URL             string
	Timeout         time.Duration
	CacheTTL        time.Duration
	CacheMaxEntries int
	CacheKeyHeaders flagext.StringSliceCSV
}

const defaultCacheMaxEntries = 10000

// defaultCacheKeyHeaders lists the headers Grafana uses to carry credentials,
// caller identity or the requested tenant to a data source: Authorization
// (basic, API key, OAuth pass-through or route token), X-DS-Authorization
// (rewritten to Authorization by the data source proxy), X-Id-Token (OAuth ID
// token), X-Grafana-Id (signed-in user ID token), X-Access-Token (exchanged
// access token), Cookie (data sources with keepCookies), X-Grafana-User
// (login, when send_user_header is on), X-Grafana-Org-Id (organisation, set on
// alert evaluations) and X-Scope-OrgID (tenant a Loki or Mimir data source
// asks for, which the auth service may check). X-Grafana-Request-Id and
// X-Grafana-Signed-Request-Id are left out because Grafana generates a fresh
// value for every request.
var defaultCacheKeyHeaders = []string{
	"Authorization",
	"Cookie",
	"X-Access-Token",
	"X-Ds-Authorization",
	"X-Grafana-Id",
	"X-Grafana-Org-Id",
	"X-Grafana-User",
	"X-Id-Token",
	"X-Scope-Orgid",
}

// RegisterFlags registers CLI flags for ForwardConfig.
func (c *ForwardConfig) RegisterFlags(f *flag.FlagSet) {
	f.StringVar(&c.URL, "forward-auth.url", "", "URL of the external auth service (required when auth.type=forward_auth)")
	f.DurationVar(&c.Timeout, "forward-auth.timeout", 5*time.Second, "Timeout for requests to the external auth service")
	f.DurationVar(&c.CacheTTL, "forward-auth.cache-ttl", 0, "TTL for caching auth results, in whole seconds (0 disables caching)")
	f.IntVar(&c.CacheMaxEntries, "forward-auth.cache-max-entries", defaultCacheMaxEntries, "Maximum number of auth results to cache. The least recently used entry is evicted when the cache is full")
	f.Var(&c.CacheKeyHeaders, "forward-auth.cache-key-headers", "Comma-separated request headers added to the auth cache key, on top of the built-in Grafana credential headers")
}

// ForwardAuthenticator calls an external HTTP service to authenticate requests.
type ForwardAuthenticator struct {
	cfg    ForwardConfig
	client *http.Client
	cache  *ttlcache.Cache[string, AuthResult]

	cacheKeyHeaders []string
}

// Validate returns an error if CacheTTL is negative or not a whole number of
// seconds, if caching is enabled and CacheMaxEntries is less than 1, or if any
// configured cache key header name is empty or is not a valid HTTP header
// field name.
func (c ForwardConfig) Validate() error {
	if c.CacheTTL < 0 || c.CacheTTL%time.Second != 0 {
		return fmt.Errorf("invalid forward-auth.cache-ttl %s: must be a whole number of seconds, zero or more", c.CacheTTL)
	}
	if c.CacheTTL > 0 && c.CacheMaxEntries < 1 {
		return fmt.Errorf("invalid forward-auth.cache-max-entries %d: must be at least 1 when caching is enabled", c.CacheMaxEntries)
	}
	for _, name := range c.CacheKeyHeaders {
		if !httpguts.ValidHeaderFieldName(strings.TrimSpace(name)) {
			return fmt.Errorf("invalid forward-auth.cache-key-headers entry %q: must be a valid HTTP header name", name)
		}
	}
	return nil
}

// NewForwardAuthenticator creates a new ForwardAuthenticator.
func NewForwardAuthenticator(cfg ForwardConfig) *ForwardAuthenticator {
	a := &ForwardAuthenticator{
		cfg: cfg,
		client: &http.Client{
			Timeout: cfg.Timeout,
		},
	}
	if cfg.CacheTTL > 0 {
		maxEntries := cfg.CacheMaxEntries
		if maxEntries < 1 {
			maxEntries = defaultCacheMaxEntries
		}
		// A hit must not extend an entry's lifetime, or a credential in
		// continuous use would never be checked again.
		a.cache = ttlcache.New(
			ttlcache.WithCapacity[string, AuthResult](uint64(maxEntries)),
			ttlcache.WithDisableTouchOnHit[string, AuthResult](),
		)
		a.cacheKeyHeaders = cacheKeyHeaderNames(cfg)
	}
	return a
}

// CacheKeyHeaders returns the canonical names of the request headers that form
// the cache key, or nil when caching is disabled. The caller owns the result.
func (a *ForwardAuthenticator) CacheKeyHeaders() []string {
	return slices.Clone(a.cacheKeyHeaders)
}

// cacheKeyHeaderNames returns the sorted, de-duplicated canonical names of the
// headers that form the cache key: defaultCacheKeyHeaders plus
// cfg.CacheKeyHeaders.
func cacheKeyHeaderNames(cfg ForwardConfig) []string {
	seen := make(map[string]struct{}, len(defaultCacheKeyHeaders)+len(cfg.CacheKeyHeaders))
	out := make([]string, 0, len(defaultCacheKeyHeaders)+len(cfg.CacheKeyHeaders))
	for _, group := range [][]string{defaultCacheKeyHeaders, cfg.CacheKeyHeaders} {
		for _, name := range group {
			name = http.CanonicalHeaderKey(strings.TrimSpace(name))
			if _, ok := seen[name]; ok || name == "" {
				continue
			}
			seen[name] = struct{}{}
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// cacheKeyHeadersRequestHeader is the request header that tells the auth
// service which request headers form the cache key. It holds a comma-separated
// list of canonical header names and is sent only when caching is enabled.
const cacheKeyHeadersRequestHeader = "X-Auth-Cache-Key-Headers"

// responseHeadersToStrip lists headers added by Go's HTTP server stack,
// describing the auth response body, or directing the gateway's cache
// (Cache-Control) that must not be forwarded onto the upstream proxied
// request. X-Scope-OrgID and X-Prom-Label-Policy are not stripped here because
// AuthResultHeaders overwrites them with the parsed versions.
var responseHeadersToStrip = []string{
	"Content-Length",
	"Content-Type",
	"Content-Encoding",
	"Cache-Control",
	"Transfer-Encoding",
	"Date",
	"Server",
}

type authRequestBody struct {
	Path          string `json:"path"`
	Method        string `json:"method"`
	RequiredScope string `json:"requiredScope"`
}

// cacheLifetime returns how long a 200 response with the given headers may be
// cached and whether it may be cached at all. Caching is refused for the
// Cache-Control directives no-store, no-cache and private, for any directive
// other than max-age, for a max-age whose argument is not one or more digits
// that fit 63 bits, and for any value containing a double quote. Empty list
// elements are ignored. A valid max-age shortens the lifetime below the
// configured TTL but never extends it.
func (a *ForwardAuthenticator) cacheLifetime(h http.Header) (time.Duration, bool) {
	ttl := a.cfg.CacheTTL
	for _, value := range h.Values("Cache-Control") {
		if strings.Contains(value, `"`) {
			return 0, false
		}
		for _, directive := range strings.Split(value, ",") {
			directive = strings.TrimSpace(directive)
			if directive == "" {
				continue
			}
			name, arg, hasArg := strings.Cut(directive, "=")
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "no-store", "no-cache", "private":
				return 0, false
			case "max-age":
				seconds, err := strconv.ParseUint(strings.TrimSpace(arg), 10, 63)
				if !hasArg || err != nil || seconds == 0 {
					return 0, false
				}
				if seconds <= uint64(ttl/time.Second) {
					ttl = time.Duration(seconds) * time.Second
				}
			default:
				return 0, false
			}
		}
	}
	return ttl, true
}

// resolveClientIP returns the client IP stored in ctx by the client IP
// middleware, falling back to the host part of the request's TCP remote
// address when none is set.
func resolveClientIP(ctx context.Context, req *http.Request) string {
	if ip := clientip.ExtractClientIP(ctx); ip != "" {
		return ip
	}
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		return req.RemoteAddr
	}
	return host
}

// forwardCacheKey returns a SHA-256 digest of the scope, method, path, resolved
// client IP and the values of the given headers. Fields are length-prefixed,
// so distinct inputs never share a key, and the credential is never used as
// the key itself. headerNames must be canonical and sorted.
func forwardCacheKey(req *http.Request, requiredScope, clientIP string, headerNames []string) string {
	buf := make([]byte, 0, 512)
	buf = appendKeyField(buf, requiredScope)
	buf = appendKeyField(buf, req.Method)
	buf = appendKeyField(buf, req.URL.Path)
	buf = appendKeyField(buf, clientIP)

	for _, name := range headerNames {
		vals := req.Header[name]
		buf = appendKeyField(buf, name)
		buf = binary.AppendUvarint(buf, uint64(len(vals)))
		for _, v := range vals {
			buf = appendKeyField(buf, v)
		}
	}

	sum := sha256.Sum256(buf)
	return string(sum[:])
}

// appendKeyField appends s to buf, prefixed with its length as a uvarint.
func appendKeyField(buf []byte, s string) []byte {
	buf = binary.AppendUvarint(buf, uint64(len(s)))
	return append(buf, s...)
}

// Authenticate calls the external auth service and returns an AuthResult.
func (a *ForwardAuthenticator) Authenticate(ctx context.Context, req *http.Request, requiredScope string) (AuthResult, error) {
	clientIP := resolveClientIP(ctx, req)

	var cacheKey string
	if a.cache != nil {
		cacheKey = forwardCacheKey(req, requiredScope, clientIP, a.cacheKeyHeaders)
		if item := a.cache.Get(cacheKey); item != nil {
			return item.Value(), nil
		}
	}

	bodyBytes, err := json.Marshal(authRequestBody{
		Path:          req.URL.Path,
		Method:        req.Method,
		RequiredScope: requiredScope,
	})
	if err != nil {
		return AuthResult{}, fmt.Errorf("forward auth: marshal request body: %w", err)
	}

	authReq, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.URL, bytes.NewReader(bodyBytes))
	if err != nil {
		return AuthResult{}, fmt.Errorf("forward auth: create request: %w", err)
	}

	// Copy all original request headers.
	for key, vals := range req.Header {
		for _, v := range vals {
			authReq.Header.Add(key, v)
		}
	}

	// Set X-Forwarded-For from the resolved client IP (set by clientIPMiddleware if enabled),
	// falling back to the raw TCP remote address.
	authReq.Header.Set(clientip.XForwardedForHeader, clientIP)

	authReq.Header.Del(cacheKeyHeadersRequestHeader)
	if a.cache != nil {
		authReq.Header.Set(cacheKeyHeadersRequestHeader, strings.Join(a.cacheKeyHeaders, ","))
	}

	// Set Content-Type after copying headers so it isn't overwritten.
	authReq.Header.Set("Content-Type", "application/json")

	resp, err := a.client.Do(authReq)
	if err != nil {
		return AuthResult{}, fmt.Errorf("forward auth: request failed: %w", err)
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return AuthResult{}, ErrUnauthorized
	case http.StatusForbidden:
		return AuthResult{}, ErrForbidden
	case http.StatusOK:
		// handled below
	default:
		return AuthResult{}, fmt.Errorf("forward auth: unexpected status %d", resp.StatusCode)
	}

	extra := resp.Header.Clone()
	for _, k := range responseHeadersToStrip {
		extra.Del(k)
	}
	result, err := NewAuthResult(
		resp.Header.Values(user.OrgIDHeaderName),
		resp.Header.Values(LabelPolicyHeader),
		extra,
	)
	if err != nil {
		return AuthResult{}, fmt.Errorf("forward auth: %w", err)
	}

	if a.cache != nil {
		if ttl, ok := a.cacheLifetime(resp.Header); ok {
			// ttl is always positive: ttlcache treats zero or negative as no expiry.
			a.cache.DeleteExpired()
			a.cache.Set(cacheKey, result, ttl)
		}
	}

	return result, nil
}
