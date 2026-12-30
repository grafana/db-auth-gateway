// SPDX-License-Identifier: AGPL-3.0-only

package gateway

import (
	"bytes"
	"flag"
	"testing"
	"time"

	"github.com/go-kit/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/grafana/db-auth-gateway/pkg/auth"
)

func TestNewAuthenticator_Trust(t *testing.T) {
	a, err := NewAuthenticator(AuthConfig{Type: AuthTrust}, log.NewNopLogger())
	require.NoError(t, err)
	assert.IsType(t, auth.TrustAuthenticator{}, a)
}

func TestNewAuthenticator_Forward(t *testing.T) {
	a, err := NewAuthenticator(AuthConfig{
		Type:    AuthForward,
		Forward: auth.ForwardConfig{URL: "http://auth.example/verify"},
	}, log.NewNopLogger())
	require.NoError(t, err)
	assert.IsType(t, &auth.ForwardAuthenticator{}, a)
}

func TestNewAuthenticator_ForwardMissingURL(t *testing.T) {
	a, err := NewAuthenticator(AuthConfig{Type: AuthForward}, log.NewNopLogger())
	require.Error(t, err)
	assert.Nil(t, a)
	assert.Contains(t, err.Error(), "invalid forward-auth.url")
}

func TestNewAuthenticator_ForwardShouldRejectInvalidCacheKeyHeaders(t *testing.T) {
	tests := map[string]struct {
		forward     auth.ForwardConfig
		wantInError string
	}{
		"list of only commas": {
			forward:     auth.ForwardConfig{CacheKeyHeaders: []string{"", ""}},
			wantInError: "forward-auth.cache-key-headers",
		},
		"list of only whitespace": {
			forward:     auth.ForwardConfig{CacheKeyHeaders: []string{"  "}},
			wantInError: "forward-auth.cache-key-headers",
		},
		"list with an empty entry": {
			forward:     auth.ForwardConfig{CacheKeyHeaders: []string{"X-Ok", ""}},
			wantInError: "forward-auth.cache-key-headers",
		},
		"header name with a space": {
			forward:     auth.ForwardConfig{CacheKeyHeaders: []string{"X Bad"}},
			wantInError: `"X Bad"`,
		},
		"header name with a colon": {
			forward:     auth.ForwardConfig{CacheKeyHeaders: []string{"X-Bad:"}},
			wantInError: `"X-Bad:"`,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			tc.forward.URL = "http://auth.example/verify"
			tc.forward.CacheTTL = time.Minute
			tc.forward.CacheMaxEntries = 10

			a, err := NewAuthenticator(AuthConfig{Type: AuthForward, Forward: tc.forward}, log.NewNopLogger())
			require.Error(t, err)
			assert.Nil(t, a)
			assert.Contains(t, err.Error(), tc.wantInError)
		})
	}
}

func TestNewAuthenticator_ForwardShouldRejectInvalidCacheTTL(t *testing.T) {
	tests := map[string]time.Duration{
		"fractional seconds": 1500 * time.Millisecond,
		"sub-second":         500 * time.Millisecond,
		"negative":           -time.Second,
	}

	for name, ttl := range tests {
		t.Run(name, func(t *testing.T) {
			a, err := NewAuthenticator(AuthConfig{
				Type:    AuthForward,
				Forward: auth.ForwardConfig{URL: "http://auth.example/verify", CacheTTL: ttl},
			}, log.NewNopLogger())
			require.Error(t, err)
			assert.Nil(t, a)
			assert.Contains(t, err.Error(), "forward-auth.cache-ttl")
		})
	}
}

func TestNewAuthenticator_ForwardShouldAcceptWholeSecondCacheTTL(t *testing.T) {
	for _, ttl := range []time.Duration{0, time.Second, 90 * time.Second, time.Hour} {
		a, err := NewAuthenticator(AuthConfig{
			Type:    AuthForward,
			Forward: auth.ForwardConfig{URL: "http://auth.example/verify", CacheTTL: ttl, CacheMaxEntries: 10},
		}, log.NewNopLogger())
		require.NoError(t, err, "ttl %s", ttl)
		assert.NotNil(t, a)
	}
}

func TestNewAuthenticator_ForwardShouldRejectInvalidCacheMaxEntries(t *testing.T) {
	for name, maxEntries := range map[string]int{"zero": 0, "negative": -1} {
		t.Run(name, func(t *testing.T) {
			a, err := NewAuthenticator(AuthConfig{
				Type:    AuthForward,
				Forward: auth.ForwardConfig{URL: "http://auth.example/verify", CacheTTL: time.Minute, CacheMaxEntries: maxEntries},
			}, log.NewNopLogger())
			require.Error(t, err)
			assert.Nil(t, a)
			assert.Contains(t, err.Error(), "forward-auth.cache-max-entries")
		})
	}
}

func TestNewAuthenticator_ForwardShouldIgnoreCacheMaxEntriesWhenCachingIsOff(t *testing.T) {
	a, err := NewAuthenticator(AuthConfig{
		Type:    AuthForward,
		Forward: auth.ForwardConfig{URL: "http://auth.example/verify", CacheMaxEntries: 0},
	}, log.NewNopLogger())
	require.NoError(t, err)
	assert.NotNil(t, a)
}

func TestNewAuthenticator_ForwardShouldLogCacheSettings(t *testing.T) {
	tests := map[string]struct {
		forward      auth.ForwardConfig
		wantContains []string
		wantAbsent   []string
	}{
		"disabled cache logs only the duration": {
			forward:      auth.ForwardConfig{},
			wantContains: []string{"caching disabled", "cache_ttl=0s"},
			wantAbsent:   []string{"cache_key_headers"},
		},
		"enabled cache logs the duration and the default headers": {
			forward:      auth.ForwardConfig{CacheTTL: 30 * time.Second, CacheMaxEntries: 500},
			wantContains: []string{"caching enabled", "cache_ttl=30s", "cache_max_entries=500", "cache_key_headers=Authorization,Cookie,X-Access-Token,X-Ds-Authorization,X-Grafana-Id,X-Grafana-Org-Id,X-Grafana-User,X-Id-Token,X-Scope-Orgid"},
		},
		"enabled cache logs the configured headers beside the defaults": {
			forward: auth.ForwardConfig{
				CacheTTL:        time.Minute,
				CacheMaxEntries: 10,
				CacheKeyHeaders: []string{"x-api-key", "X-Jwt-Assertion"},
			},
			wantContains: []string{"cache_ttl=1m0s", "cache_key_headers=Authorization,Cookie,X-Access-Token,X-Api-Key,X-Ds-Authorization,X-Grafana-Id,X-Grafana-Org-Id,X-Grafana-User,X-Id-Token,X-Jwt-Assertion,X-Scope-Orgid"},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			tc.forward.URL = "http://auth.example/verify"

			_, err := NewAuthenticator(AuthConfig{Type: AuthForward, Forward: tc.forward}, log.NewLogfmtLogger(&buf))
			require.NoError(t, err)

			for _, want := range tc.wantContains {
				assert.Contains(t, buf.String(), want)
			}
			for _, absent := range tc.wantAbsent {
				assert.NotContains(t, buf.String(), absent)
			}
		})
	}
}

func TestNewAuthenticator_InvalidType(t *testing.T) {
	a, err := NewAuthenticator(AuthConfig{Type: "bogus"}, log.NewNopLogger())
	require.Error(t, err)
	assert.Nil(t, a)
	assert.Contains(t, err.Error(), `"bogus"`)
}

func TestAuthConfig_RegisterFlags(t *testing.T) {
	cfg := AuthConfig{}
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	cfg.RegisterFlags(fs)

	for _, name := range []string{"auth.type", "forward-auth.url", "forward-auth.timeout", "forward-auth.cache-ttl", "forward-auth.cache-max-entries", "forward-auth.cache-key-headers"} {
		assert.NotNil(t, fs.Lookup(name), "flag %q should be registered", name)
	}

	require.NoError(t, fs.Parse([]string{
		"-auth.type=forward_auth",
		"-forward-auth.url=http://auth.example/verify",
		"-forward-auth.timeout=2s",
		"-forward-auth.cache-ttl=30s",
		"-forward-auth.cache-max-entries=500",
		"-forward-auth.cache-key-headers=X-Api-Key,Cookie",
	}))

	assert.Equal(t, AuthForward, cfg.Type)
	assert.Equal(t, "http://auth.example/verify", cfg.Forward.URL)
	assert.Equal(t, 2*time.Second, cfg.Forward.Timeout)
	assert.Equal(t, 30*time.Second, cfg.Forward.CacheTTL)
	assert.Equal(t, 500, cfg.Forward.CacheMaxEntries)
	assert.Equal(t, []string{"X-Api-Key", "Cookie"}, []string(cfg.Forward.CacheKeyHeaders))
}

func TestAuthConfig_RegisterFlags_Defaults(t *testing.T) {
	cfg := AuthConfig{}
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	cfg.RegisterFlags(fs)
	require.NoError(t, fs.Parse(nil))

	assert.Equal(t, AuthTrust, cfg.Type)
	assert.Equal(t, "", cfg.Forward.URL)
	assert.Equal(t, 5*time.Second, cfg.Forward.Timeout)
	assert.Equal(t, time.Duration(0), cfg.Forward.CacheTTL)
	assert.Equal(t, 10000, cfg.Forward.CacheMaxEntries)
}
