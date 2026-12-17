// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"unicode"

	"github.com/grafana/dskit/tenant"
	"github.com/grafana/dskit/user"
	"go.yaml.in/yaml/v4"
	"golang.org/x/crypto/bcrypt"
)

// ScopeBasicProfilesUI is an internal route permission, not a configurable grant.
// It allows loading the UI shell before selecting a tenant for API calls.
const ScopeBasicProfilesUI = "internal:basic-profiles-ui"

var ErrBasicTenantRequired = fmt.Errorf("tenant selection required: %w", ErrForbidden)

var (
	basicHashFormat = regexp.MustCompile(`^\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$`)
	bcryptEncoding  = base64.NewEncoding("./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789").WithPadding(base64.NoPadding).Strict()
)

type BasicConfig struct {
	ConfigFile string
}

func (c *BasicConfig) RegisterFlags(f *flag.FlagSet) {
	f.StringVar(&c.ConfigFile, "basic-auth.config-file", "", "Path to the YAML user configuration (required when auth.type=basic)")
}

type basicAssignment struct {
	TenantID string   `yaml:"tenant_id"`
	Scopes   []string `yaml:"scopes"`
}

type basicUserConfig struct {
	Hash        string            `yaml:"bcrypt_hash"`
	Assignments []basicAssignment `yaml:"assignments"`
}

type basicAccount struct {
	profilesAdmin bool
	hash          []byte
	tenants       map[string]map[string]bool
}

// BasicAuthenticator checks credentials and exact per-tenant grants on each request.
type BasicAuthenticator struct {
	users     map[string]basicAccount
	dummyHash []byte
}

func NewBasicAuthenticator(cfg BasicConfig) (*BasicAuthenticator, error) {
	if cfg.ConfigFile == "" {
		return nil, errors.New("basic-auth.config-file is required when auth.type=basic")
	}
	f, err := os.Open(cfg.ConfigFile)
	if err != nil {
		return nil, fmt.Errorf("opening basic-auth.config-file: %w", err)
	}
	defer f.Close()
	a, err := loadBasicConfig(f)
	if err != nil {
		return nil, fmt.Errorf("loading basic-auth.config-file: %w", err)
	}
	return a, nil
}

func validBasicTenant(id string) bool {
	return id != "" && tenant.ValidTenantID(id) == nil
}

func validBasicHash(hash string) (int, bool) {
	if !basicHashFormat.MatchString(hash) {
		return 0, false
	}
	if _, err := bcryptEncoding.DecodeString(hash[7:29]); err != nil {
		return 0, false
	}
	if _, err := bcryptEncoding.DecodeString(hash[29:]); err != nil {
		return 0, false
	}
	cost, err := bcrypt.Cost([]byte(hash))
	return cost, err == nil && cost >= 10 && cost <= 14
}

// Reject constructs that can silently skip values or combine mappings during
// typed YAML decoding. This file is a declarative list of explicit grants.
func validBasicYAML(n *yaml.Node) bool {
	switch n.Kind {
	case yaml.AliasNode:
		return false
	case yaml.ScalarNode:
		return n.ShortTag() == "!!str"
	}
	for _, child := range n.Content {
		if !validBasicYAML(child) {
			return false
		}
	}
	return true
}

func loadBasicConfig(r io.Reader) (*BasicAuthenticator, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	// YAML errors may quote config values, including credentials.
	invalidYAML := errors.New("invalid config YAML (check field names, types, and duplicate keys)")
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := decoder.Decode(&doc); err != nil || !validBasicYAML(&doc) {
		return nil, invalidYAML
	}
	if err := decoder.Decode(new(yaml.Node)); err != io.EOF {
		return nil, errors.New("expected a single YAML document")
	}
	decoder = yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var cfg struct {
		Users map[string]basicUserConfig `yaml:"users"`
	}
	if err := decoder.Decode(&cfg); err != nil {
		return nil, invalidYAML
	}
	if len(cfg.Users) == 0 {
		return nil, errors.New("at least one user is required")
	}
	a := &BasicAuthenticator{users: make(map[string]basicAccount, len(cfg.Users))}
	maxCost := 0
	for name, u := range cfg.Users {
		if strings.TrimSpace(name) == "" || strings.Contains(name, ":") || strings.ContainsFunc(name, unicode.IsControl) {
			return nil, errors.New("invalid Basic Auth username")
		}
		cost, ok := validBasicHash(u.Hash)
		if !ok {
			return nil, fmt.Errorf("user %q: expected a bcrypt hash with cost between 10 and 14", name)
		}
		maxCost = max(maxCost, cost)
		if len(u.Assignments) == 0 {
			return nil, fmt.Errorf("user %q: no assignments", name)
		}
		account := basicAccount{hash: []byte(u.Hash), tenants: make(map[string]map[string]bool)}
		for i, grant := range u.Assignments {
			id := grant.TenantID
			if id == "" && len(grant.Scopes) == 1 && grant.Scopes[0] == ScopeProfilesAdmin {
				account.profilesAdmin = true
				continue
			}
			if !validBasicTenant(id) || len(grant.Scopes) == 0 {
				return nil, fmt.Errorf("user %q assignment %d: expected a valid tenant and nonempty scopes", name, i+1)
			}
			if account.tenants[id] == nil {
				account.tenants[id] = make(map[string]bool)
			}
			for _, scope := range grant.Scopes {
				switch scope {
				case ScopeProfilesRead, ScopeProfilesWrite,
					ScopeProfilesAdHocRead, ScopeProfilesAdHocWrite,
					ScopeProfilesConfigRead, ScopeProfilesConfigWrite:
					account.tenants[id][scope] = true
				default:
					return nil, fmt.Errorf("user %q assignment %d: invalid scope %q", name, i+1, scope)
				}
			}
		}
		a.users[name] = account
	}
	a.dummyHash, err = bcrypt.GenerateFromPassword([]byte("not a configured account"), maxCost)
	if err != nil {
		return nil, fmt.Errorf("generating dummy bcrypt hash: %w", err)
	}
	return a, nil
}

func (a *BasicAuthenticator) Authenticate(_ context.Context, r *http.Request, scope string) (AuthResult, error) {
	if len(r.Header.Values("Authorization")) != 1 {
		return AuthResult{}, ErrUnauthorized
	}
	name, password, ok := r.BasicAuth()
	if !ok || len(password) > 72 {
		return AuthResult{}, ErrUnauthorized
	}
	account, found := a.users[name]
	hash := account.hash
	if !found {
		hash = a.dummyHash
	}
	if bcrypt.CompareHashAndPassword(hash, []byte(password)) != nil || !found {
		return AuthResult{}, ErrUnauthorized
	}

	if scope == ScopeProfilesAdmin {
		if account.profilesAdmin {
			return NewTenantlessResult(nil), nil
		}
		return AuthResult{}, ErrForbidden
	}

	if scope == ScopeBasicProfilesUI {
		for _, grants := range account.tenants {
			if grants[ScopeProfilesRead] {
				return NewTenantlessResult(nil), nil
			}
		}
		return AuthResult{}, ErrForbidden
	}

	selectors := r.Header.Values(user.OrgIDHeaderName)
	if len(selectors) == 0 && len(account.tenants) > 1 {
		return AuthResult{}, ErrBasicTenantRequired
	}
	var id string
	switch {
	case len(selectors) == 1 && validBasicTenant(selectors[0]):
		id = selectors[0]
	case len(selectors) == 0 && len(account.tenants) == 1:
		for assigned := range account.tenants {
			id = assigned
		}
	default:
		return AuthResult{}, ErrForbidden
	}
	if !account.tenants[id][scope] {
		return AuthResult{}, ErrForbidden
	}
	return NewAuthResult([]string{id}, nil, nil)
}
